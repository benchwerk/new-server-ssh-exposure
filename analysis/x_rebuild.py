#!/usr/bin/env python3
"""Round X: wall time to throw a VM away and get back a hardened, recording one.

    python analysis/x_rebuild.py .

Input: results/2026-12-23_oci-micro-b_rebuild/rebuilds.jsonl, one line per rebuild, written by bench/x_rebuild.py.
All durations use one clock (the laptop's); its offset to the VM's chrony time is reported, not applied.
  delete    terminate request seen (API state TERMINATING) -> TERMINATED
  form      TERMINATED -> the new instance exists in the API (console form filled in by an AI agent)
  boot      instance exists -> RUNNING with a public IP
  ssh       RUNNING -> SSH answers with the key
  harden    SSH answers -> setup script finished
  check     setup finished -> every exposure.py check passes and the recorder runs
The API is polled every 2 s, so each boundary is late by up to about that much plus the call.
A failed rebuild is counted and listed, never averaged in. `machine_s` = total without the form.
Writes results/findings_x.json.
"""

import json
import statistics as st
import sys
from pathlib import Path

ROOT = Path(sys.argv[1] if len(sys.argv) > 1 else ".").resolve()
SRC = ROOT / "results" / "2026-12-23_oci-micro-b_rebuild" / "rebuilds.jsonl"
STAMPS = ("t0_terminate", "t1_terminated", "t2_create", "t3_running", "t_ssh", "t_hardened", "t4_check")
PARTS = ("delete", "form", "boot", "ssh", "harden", "check")


def summary(xs):
    return {"median": round(st.median(xs), 1), "min": min(xs), "max": max(xs), "n": len(xs)}


def main():
    rows = [json.loads(l) for l in SRC.read_text().splitlines() if l.strip()]
    ok, failed = [], []
    for r in rows:
        if "failed" in r:
            failed.append({"k": r["k"], "reason": r["failed"], "reached_s": r["t0_offset_s"]})
            continue
        t = [r[s] for s in STAMPS]
        assert t == sorted(t) and r["check_tries"][-1][1] == 0, r["k"]
        parts = {p: round(b - a, 1) for p, a, b in zip(PARTS, t, t[1:])}
        ok.append({"k": r["k"], "total_s": round(t[-1] - t[0], 1), "machine_s": round(t[-1] - t[0] - (t[2] - t[1]), 1),
                   "parts_s": parts, "vm_minus_laptop_s": r["vm_minus_laptop_s"], **({"note": r["note"]} if "note" in r else {})})
    total = summary([r["total_s"] for r in ok])
    med_min = total["median"] / 60
    out = {
        "round": "X", "vm": "oci-micro-b", "date": "2026-12-23",
        "method": "B: plain relaunch in the console; the laptop pushes the setup script as soon as SSH answers",
        "rebuilds_tried": len(rows), "rebuilds_valid": len(ok), "rebuilds_failed": len(failed),
        "total_s": total, "machine_s": summary([r["machine_s"] for r in ok]),
        "parts_s": {p: summary([r["parts_s"][p] for r in ok]) for p in PARTS},
        "prediction": {"range_min": [3, 10], "miss_above_min": 20, "median_min": round(med_min, 2),
                       "met": 3 <= med_min <= 10, "falsified": med_min > 20},
        "rebuilds": ok, "failed": failed,
    }
    (ROOT / "results" / "findings_x.json").write_text(json.dumps(out, indent=2) + "\n", newline="\n")
    print(json.dumps({k: out[k] for k in ("total_s", "machine_s", "parts_s", "prediction")}, indent=1))


main()
