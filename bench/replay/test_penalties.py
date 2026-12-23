#!/usr/bin/env python3
"""Unit checks of the PerSourcePenalties simulator against cases worked out by hand from OpenSSH 10.2p1 srclimit.c.
Run: python3 bench/replay/test_penalties.py  (prints OK or raises)."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from penalties import simulate  # noqa: E402

T = 1_800_000_000


def att(t0, t1, kind, src="A", port=None):
    return (T + t0, src, port if port is not None else int(t0 * 10), None if t1 is None else T + t1, kind)


# 1. noauth (1 s) sessions closing in the same second: the 16th close makes expiry - now = 16 > 15 -> active.
a = [att(-1, 0, "noauth", port=i) for i in range(16)] + [att(0.5, 1, "noauth", port=99)]
assert simulate(a) == {16}, simulate(a)

# 2. only 15 of them: expiry - now = 15, not > 15 -> never active, nothing refused.
a = [att(-1, 0, "noauth", port=i) for i in range(15)] + [att(0.5, 1, "noauth", port=99)]
assert simulate(a) == set(), simulate(a)

# 3. one noauth per 2 s: each entry expires before the next adds to it -> never active.
a = [att(2 * i - 0.5, 2 * i, "noauth", port=i) for i in range(100)]
assert simulate(a) == set()

# 4. grace timeouts (10 s): closes at 100 and 105 -> expiry 110, then 120; 120 - 105 = 15, not > 15 -> inactive.
#    A third at 106 -> 130 - 106 = 24 > 15 -> active; a connection at 107 is refused, one at 131 is allowed.
a = [att(-20, 100, "grace-exceeded", port=1), att(-15, 105, "grace-exceeded", port=2),
     att(-14, 106, "grace-exceeded", port=3), att(107, 108, "noauth", port=4), att(131, 132, "noauth", port=5)]
assert simulate(a) == {3}, simulate(a)

# 5. a successful login adds nothing; a crash (90 s) alone activates immediately (90 > 15).
a = [att(0, 1, "none", port=1), att(2, 3, "noauth", port=2), att(4, 5, "crash", port=3), att(6, 7, "noauth", port=4),
     att(96, 97, "noauth", port=5)]
assert simulate(a) == {3}, simulate(a)          # refused at 6 (expiry 95); 96 > 95 -> expired, allowed

# 6. the cap: many crashes -> expiry capped at now + 600.
a = [att(-1, i, "crash", port=i) for i in range(20)]                       # all open first; closes at 0..19
a += [att(620, 621, "noauth", port=100), att(618, 619, "noauth", port=101)]
r = simulate(a)
assert 21 in r and 20 not in r, r   # last crash at 19: expiry <= 619; open at 618 refused, open at 620 allowed

# 7. per-source: another source is unaffected.
a = [att(-1, 0, "noauth", port=i) for i in range(16)] + [att(0.5, 1, "noauth", src="B", port=99)]
assert simulate(a) == set()

print("OK: 7 hand-worked cases match the srclimit.c rules")
