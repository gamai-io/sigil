"""The lease loop must renew on a tick that still has time left.

A token is signed with ``not_after = now + ttl``; the client renews only when the
loop wakes up (every ``renew_ms``). If the renewal threshold is smaller than what
is left at the last tick before expiry, the token lapses and the gate answers 503
``E_LEASE_LOST`` for a window -- which is what made the stack suite flap on
checks 37-39.
"""
from __future__ import annotations

import unittest

from sigil.quorum_lease import renew_threshold


class Threshold(unittest.TestCase):
    CASES = [(6000, 2000), (6000, 1000), (3000, 1000), (1200, 400), (10000, 2000)]

    def test_threshold_is_crossed_on_a_tick_before_expiry(self):
        for ttl, renew in self.CASES:
            with self.subTest(ttl=ttl, renew=renew):
                thr = renew_threshold(ttl, renew)
                remaining_at_last_tick = ttl - ((ttl - 1) // renew) * renew
                self.assertGreaterEqual(thr, renew)
                self.assertLess(remaining_at_last_tick, thr)

    def test_the_old_fixed_threshold_was_unreachable(self):
        # ttl=6000, renew=2000, old threshold 1500: 2000 ms left at t=4 s > 1500,
        # so the loop skipped the renew and found the token expired at t=6 s.
        ttl, renew = 6000, 2000
        remaining_at_last_tick = ttl - ((ttl - 1) // renew) * renew
        self.assertGreater(remaining_at_last_tick, 1500)
        self.assertLess(remaining_at_last_tick, renew_threshold(ttl, renew))


if __name__ == "__main__":
    unittest.main()
