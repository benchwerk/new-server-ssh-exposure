#!/usr/bin/env python3
"""Session keys with source-port reuse (task 42): every session counts once in the session table, in the penalties
simulator's attempts, and in the refused keys, even when a bot reuses a source port within the window.

    python bench/replay/test_session_keys.py
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import penalties  # noqa: E402
import replay  # noqa: E402


def ev(t, kind, src="a" * 16, sport=40000, **kw):
    return {"t": t, "ev": kind, "src": src, "sport": sport, **kw}


def main():
    bad = []
    # three sessions on one (source, port): two closed in turn, the third reuses it while the second is still open
    events = [ev(0, "session-open"), ev(2, "preauth-close", dur=2),
              ev(100, "session-open"), ev(101, "invalid-user", user="other"),
              ev(150, "session-open"), ev(152, "preauth-close", dur=2),
              ev(200, "session-open", sport=40001), ev(203, "maxauth", sport=40001, user="root"),
              ev(203.1, "maxauth-close", sport=40001, user="root", ua="authenticating", dur=3.1)]
    table = replay.session_table(events)
    if len(table) != 4:
        bad.append(f"session_table has {len(table)} sessions, want 4: {sorted(table)}")
    if sorted(k[2] for k in table if k[1] == 40000) != [1, 2, 3]:
        bad.append(f"occurrence numbers {sorted(table)}")
    if not table.get(("a" * 16, 40000, 2), {}).get("attempted"):
        bad.append("second session lost its login attempt")
    if not table.get(("a" * 16, 40001, 1), {}).get("attempted") or table[("a" * 16, 40001, 1)]["dur"] != 3.1:
        bad.append(f"maxauth session: {table.get(('a' * 16, 40001, 1))}")
    att = penalties.sessions_from_events(events)
    kinds = sorted(a[4] for a in att)
    if len(att) != 4 or kinds.count("unclosed") != 1:
        bad.append(f"penalties attempts {att}")
    print(f"{'OK' if not bad else 'FAILED'}: session keys with source-port reuse" + "".join(f"\n  {b}" for b in bad))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
