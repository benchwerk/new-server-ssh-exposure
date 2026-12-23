#!/usr/bin/env python3
"""Was a legitimate login ever refused? One real key login per minute and VM, from the controller, in every round.

    python analysis/logins.py .

Input: results/2026-10-01_controller_logins/<vm>.jsonl (bench/exposure.py probe). Counted: the full UTC days each
round's analysis uses. The controller's address was exempt from every ban tool and from PerSourcePenalties, so this
shows that no round broke access, not that the tools never ban a real user. Writes results/findings_logins.json.
"""

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(sys.argv[1] if len(sys.argv) > 1 else ".").resolve()
WINDOWS = {"L0": [("2026-10-01", "2026-10-08")], "L1": [("2026-10-09", "2026-10-13"), ("2026-10-14", "2026-10-18")],
           "L2": [("2026-10-22", "2026-10-26"), ("2026-10-27", "2026-10-31")],
           "L3": [("2026-11-02", "2026-11-06"), ("2026-11-07", "2026-11-11")],
           "L4": [("2026-11-12", "2026-11-16"), ("2026-11-18", "2026-11-22")],
           "L5": [("2026-11-30", "2026-12-04"), ("2026-12-06", "2026-12-10")],
           "L6": [("2026-12-14", "2026-12-17")], "L0p": [("2026-12-19", "2026-12-22")]}


def ts(day):
    return datetime.fromisoformat(day).replace(tzinfo=timezone.utc).timestamp()


def main():
    per, refused = {}, []
    for vm in ("oci-micro-a", "oci-micro-b"):
        rows = [json.loads(l) for l in
                (ROOT / "results" / "2026-10-01_controller_logins" / f"{vm}.jsonl").read_text().splitlines() if l]
        for rnd, spans in WINDOWS.items():
            x = [r for r in rows if any(ts(a) <= r["t"] < ts(b) for a, b in spans)]
            f = [r for r in x if not r["login_ok"]]
            per[f"{rnd} {vm}"] = {"logins": len(x), "failed": len(f),
                                  "minutes_in_window": round(sum(ts(b) - ts(a) for a, b in spans) / 60)}
            refused += [{"round": rnd, "vm": vm, "utc": datetime.fromtimestamp(r["t"], timezone.utc).isoformat()} for r in f]
    out = {"measurement": "one key login per minute and VM from the controller (address exempt from every defence)",
           "headline": {"logins": sum(v["logins"] for v in per.values()), "failed": len(refused)},
           "prediction": {"legitimate_logins_refused": {"predicted": 0, "falsified_if": "any", "measured": len(refused),
                                                        "falsified": len(refused) > 0}},
           "failed": refused, "per_round_vm": per}
    (ROOT / "results" / "findings_logins.json").write_bytes((json.dumps(out, indent=1) + "\n").encode())
    print(json.dumps(out["headline"]), refused)


main()
