# Changelog

## 0.22.14 — 2026-12-03

- The lease loop renewed only when fewer than 1500 ms remained, but it wakes every 2000 ms:
  with the default ttl=6000 the tick at t=4 s saw 2000 ms left and skipped the renew, so the
  token expired before the next tick and the gate answered `E_LEASE_LOST` for a short window.
  The threshold is now `max(renew_ms, ttl - 1.5*renew_ms)` and is covered by
  `tests/test_lease_renewal.py`.
- Quorum lease client no longer drops a still-valid writer lease when one renew attempt
  fails: renewal/acquire run in parallel with a per-witness timeout bounded by the lease
  TTL, and `require()` asks for **Q valid tokens** instead of requiring all N to be fresh.
  On its own this was not enough: three consecutive stack runs passed, then the fourth
  failed again on checks 38–39, which is how the threshold bug above surfaced. With both
  changes in place, five consecutive `pytest tests/test_conformance_stack.py` runs each
  reported 46/46 passed, 3 documented skips, and the full suite 18 passed.
- `sigil.a2a.record_echo` retries a 503 (lease being re-established) up to 3 times instead of
  silently returning no receipt.
- Single-witness `Lease` keeps its token until the signed expiry, same reasoning.

## 0.22.13 — 2026-12-03

- Metadata only: PyPI project links now include the writing (dev.to), X and the site.
  No code change; numbers identical to 0.22.12. Published through the API-token workflow, so this
  version carries no PEP 740 attestation; 0.22.12 remains the attested build.

## 0.22.12 — 2026-12-01 (claims)

- `README.md` said "a verifier is 30 lines"; `sigil/verify.py` is 102. The sentence now points at the file.
- "Security model" now states the boundary: a receipt attests the result the executor returned, and SIGIL cannot
  tell a true result from a fabricated one.
- It also names the MCP authorization spec (2026-07-28) and the A2A card-signing guidance it profiles, and says
  that no MCP/A2A conformance report is shipped — a mapping, not a certification.
- The stack line no longer hard-codes a proofgate version.

## 0.22.11 — 2026-12-01 (documentation)

- The test table said the unit suite was **8 passed** ("7 unit + 1 offline"); it collects **15** (6
  approval-identity, 7 strict-receipt, 1 version, 1 offline round-trip). Re-measured today: 15 passed, offline
  conformance 12/12, vectors 13/13, stack 46/46 passed with 3 documented skips.
- The stack row is honest about its host requirement: on a machine where :18100-:18114 are occupied the same test
  fails with `address already in use`, which is why the measurement names `SIGIL_CI_PORT_BASE`.

## 0.22.10 — 2026-11-30

- **PyPI metadata was empty**: no `license`, no project URLs, no classifiers, on the only package of the eight
  with none. A buyer could not see the license or the repository from the package page. Added: PEP 639
  `license = "Apache-2.0"` with `LICENSE` shipped, Homepage/Repository/Issues, and five classifiers.
- No code change.

## 0.22.8 — 2026-11-29

- Documentation only: removed the older one-line stack sentence that the shared block replaces, so the PyPI page shows one list instead of two.

## 0.22.7 — 2026-11-29

- Documentation only: the README now carries the same stack block as every other package in the set (the list had drifted into three versions). No code change.

## [0.22.3] - 2026-11-27

### Security
- **`/verify` refuses ambiguous JSON.** `{"a":1,"a":2}` parses to `{"a":2}` in Python,
  JavaScript and Go, so a receipt could cover one value and a verifier read another.
  The endpoint now parses the raw body strictly and answers
  `E_JSON_DUPLICATE_KEY`, `E_JSON_NON_FINITE`, `E_JSON_INT_RANGE`,
  `E_JSON_LONE_SURROGATE`, `E_JSON_DEPTH` or `E_JSON_INVALID_UTF8` before any hash is
  computed. Same rules as `gama-mandate`; idea from Tracekit's `loads_strict` (MIT).
- Error details escape non-ASCII, so a refusal cannot itself fail to serialise.


## [0.22.2] - 2026-11-26

### Added
- `sigil-conformance --offline`: 12 library-only checks (JCS, hashes, sign/verify, tamper,
  chain truncation, suffix proof, path prefix, HMAC downgrade, P-256, ctx/handoff lifecycle,
  vectors) that need no services and no `/data`.
- A CI job that starts the full stack (gate, verifier, anchor + TSA, KMS, replica, three
  lease witnesses, MCP proxy, A2A, context gateway) with generated keys and runs the
  conformance suite: 46 pass, 0 fail, 3 skipped with reasons.
- `deploy/build.sh` and a multi-stage `deploy/Dockerfile`; `docker build` now works from a
  fresh clone instead of expecting `dist/*.whl`.

### Fixed
- The offline checks failed on a machine without `/data` because `sigil.ctx`/`handoff`
  build their paths from `SIGIL_DATA` at import time.
- Two tamper mutations in the conformance suite could self-collide (1/64) and pass a
  tampered receipt.
- `__version__` said 0.22.0 while the package was 0.22.1 (a test now keeps them equal).
- The README implied a 49/49 conformance run was CI-verified; it now states exactly what
  CI runs and which three checks need infrastructure this repository does not ship.