"""Quorum lease client: acquire/renew a writer lease from N witnesses, require Q.

Safety: a token is only used while the witness-signed ``not_after`` says it is
still valid (with a 500 ms margin). Liveness: a failed *renew* does not throw
away tokens that are still inside their signed window — a single slow or
restarted witness must not turn a healthy quorum lease into a hard 503. The
quorum is re-established on the next loop iteration (refresh + acquire).
"""
from __future__ import annotations
import concurrent.futures as _cf
import threading, time
import httpx
from . import common as C

MARGIN_MS = 500

def renew_threshold(ttl_ms: int, renew_ms: int) -> int:
    """Remaining-TTL at which the loop must renew, in ms.

    The loop only looks every ``renew_ms``; the threshold has to be crossed on a
    tick that still has time left, otherwise the token expires during the gap.
    With the old fixed 1500 ms and ttl=6000/renew=2000 the tick at t=4 s saw
    2000 ms left, skipped the renew, and the next tick found an expired token.
    """
    return max(renew_ms, ttl_ms - int(renew_ms * 1.5))

class QuorumLeaseLost(RuntimeError):
    pass

class QuorumLease:
    def __init__(self, urls: list[str], token_file: str, holder: str, pub_path: str,
                 quorum: int = 2, ttl_ms: int = 6000, renew_ms: int = 2000):
        self.urls = [u.rstrip("/") for u in urls if u.strip()]
        self.token_file = token_file; self.holder = holder; self.pub_path = pub_path
        self.quorum = quorum; self.ttl_ms = ttl_ms; self.renew_ms = renew_ms
        self._threshold = renew_threshold(ttl_ms, renew_ms)
        self._tokens: list[tuple[str, dict]] = []
        self._lock = threading.Lock(); self._stop = False; self._thread = None

    # -- helpers ------------------------------------------------------------
    def _token(self):
        try: return open(self.token_file).read().strip()
        except Exception: return ""

    def _verify(self, tok):
        core = {k: v for k, v in tok.items() if k != "sig"}
        return C.verify_sig(core, tok.get("sig", {}), self.pub_path)

    def _timeout(self) -> float:
        # A single witness call must never eat the whole lease TTL.
        return max(0.5, min(2.0, self.ttl_ms / 3000.0))

    def _post(self, url, path, body):
        try:
            return httpx.post(url + path, json=body,
                              headers={"X-SIGIL-Token": self._token()},
                              timeout=self._timeout())
        except Exception:
            return None

    @staticmethod
    def _usable(toks: list[tuple[str, dict]]) -> list[tuple[str, dict]]:
        now = C.now_ms()
        return [(u, t) for (u, t) in toks if t.get("not_after", 0) > now + MARGIN_MS]

    def _parallel(self, path: str, build, toks):
        if not toks:
            return []
        with _cf.ThreadPoolExecutor(max_workers=len(toks)) as ex:
            return list(ex.map(lambda item: self._one(path, build, item), toks))

    def _one(self, path: str, build, item):
        url, old = item
        r = self._post(url, path, build(old))
        if r is None or r.status_code != 200:
            return None
        try:
            tok = r.json()["lease"]
        except Exception:
            return None
        return (url, tok) if self._verify(tok) else None

    # -- protocol -----------------------------------------------------------
    def acquire(self) -> bool:
        items = [(u, None) for u in self.urls]
        got = [g for g in self._parallel(
            "/acquire", lambda _t: {"holder": self.holder, "ttl_ms": self.ttl_ms}, items) if g]
        with self._lock:
            if len(got) >= self.quorum:
                self._tokens = got
                return True
            # Keep whatever is still inside its signed window; the loop retries.
            self._tokens = self._usable(self._tokens)
            return False

    def renew(self) -> bool:
        with self._lock: toks = list(self._tokens)
        if not toks: return False
        got = [g for g in self._parallel(
            "/renew", lambda t: {"lease_id": t["lease_id"], "holder": self.holder,
                                 "ttl_ms": self.ttl_ms}, toks) if g]
        with self._lock:
            if len(got) >= self.quorum:
                self._tokens = got
                return True
            fresh = {u for u, _ in got}
            merged = got + [(u, t) for (u, t) in self._usable(self._tokens) if u not in fresh]
            self._tokens = merged
            return False

    def _loop(self):
        while not self._stop:
            with self._lock:
                toks = self._usable(self._tokens)
                self._tokens = toks
            if len(toks) < self.quorum:
                self.acquire()
            else:
                # Renew on the first loop tick that leaves less than half the TTL.
                # With renew_ms=2000 / ttl=6000 a 1500 ms threshold skips the tick
                # at t=4 s (2000 ms left) and only tries at t=6 s, when the token
                # has already expired -- a systematic 0-2 s hole every cycle.
                exp = min(t.get("not_after", 0) for _, t in toks)
                if exp - C.now_ms() < self._threshold:
                    self.renew()
            time.sleep(self.renew_ms / 1000)

    def start(self, sync: bool = True):
        if not self.valid() and sync:
            deadline = time.time() + 30
            while time.time() < deadline and not self.acquire():
                time.sleep(0.5)
        if not self._thread:
            self._thread = threading.Thread(target=self._loop, daemon=True)
            self._thread.start()
        return self.valid()

    def valid(self) -> bool:
        with self._lock:
            return len(self._usable(self._tokens)) >= self.quorum

    def require(self) -> dict:
        with self._lock:
            toks = self._usable(self._tokens)
            self._tokens = toks
        if len(toks) < self.quorum:
            raise QuorumLeaseLost("quorum lease lost")
        fence = max(t.get("fencing_token", 0) for _, t in toks)
        return {"holder": self.holder, "fencing_token": fence,
                "quorum": {"required": self.quorum, "acquired": len(toks),
                           "witnesses": [u for u, _ in toks],
                           "proofs": [t for _, t in toks]}}

    def release(self):
        self._stop = True
        with self._lock: toks = list(self._tokens)
        for u, t in toks:
            self._post(u, "/release", {"lease_id": t["lease_id"]})
        with self._lock: self._tokens = []
