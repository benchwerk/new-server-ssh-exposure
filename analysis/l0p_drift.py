#!/usr/bin/env python3
"""L0', drift check: the unshaped baseline repeated at the end of the study, against L0.

    python analysis/l0p_drift.py .

L0: full UTC days 2026-10-01..07. L0': full UTC days 2026-12-19..21 (window fixed before the data was seen,
editorial log 2026-12-18; 2026-12-22 was also recorded and is reported as an extra day, outside the comparison).
Same two VMs, same arm (`baseline`), port 22, key-only, PerSourcePenalties off. Other sources only
(synth.tag_own_logins). Per VM-day:
  sessions   sshd sessions opened            sources    distinct sources that opened a session
  syn_22     SYNs to TCP 22                  attempts   sessions with a login attempt (replay.session_table, as in R1)
Drift rule per VM and metric: "outside" when the L0' median lies outside that VM's own L0 min-max over its 7 days.
Between the two rounds both VMs carried other arms, and their IPs aged about 11 weeks, so a difference is a
difference over time on these addresses; its cause is not measured.
Writes results/findings_l0p.json.
"""

import json
import statistics as st
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(sys.argv[1] if len(sys.argv) > 1 else ".").resolve()
sys.path.insert(0, str(ROOT / "bench" / "replay"))
import replay  # noqa: E402
import synth  # noqa: E402

VMS = ("oci-micro-a", "oci-micro-b")
ROUNDS = {"L0": ("2026-09-30_{}_baseline", [f"2026-10-0{d}" for d in range(1, 8)]),
          "L0p": ("2026-12-18_{}_drift", [f"2026-12-{d}" for d in (19, 20, 21)])}
EXTRA = "2026-12-22"
METRICS = ("sessions", "sources", "syn_22", "attempts")


def jl(p):
    return [json.loads(l) for l in Path(p).read_text().splitlines() if l.strip()]


def summary(xs):
    xs = list(xs)
    return {"median": st.median(xs), "min": min(xs), "max": max(xs), "n": len(xs)}


def day_metrics(ev):
    o = [e for e in ev if not e.get("own") and "src" in e]
    sess = [e for e in o if e["ev"] == "session-open"]
    return {"sessions": len(sess), "sources": len({e["src"] for e in sess}),
            "syn_22": sum(1 for e in o if e["ev"] == "syn" and e.get("dport") == 22),
            "attempts": sum(v["attempted"] for v in replay.session_table(ev).values())}


def main():
    per, src, minutes = {}, {}, {}
    for rnd, (tpl, days) in ROUNDS.items():
        for vm in VMS:
            folder = ROOT / "results" / tpl.format(vm)
            events = synth.tag_own_logins(jl(folder / "events.jsonl"))
            stats = jl(folder / "stats.jsonl")
            for day in days + ([EXTRA] if rnd == "L0p" else []):
                t0 = datetime.fromisoformat(day).replace(tzinfo=timezone.utc).timestamp()
                ev = [e for e in events if t0 <= e["t"] < t0 + 86400]
                if {e["arm"] for e in ev} != {"baseline"}:
                    sys.exit(f"{vm} {day}: arms {({e['arm'] for e in ev})}")
                per[(rnd, vm, day)] = day_metrics(ev)
                minutes[f"{vm} {day}"] = sum(1 for s in stats if t0 <= s["t"] < t0 + 86400)
                if day != EXTRA:
                    src.setdefault((rnd, vm), set()).update(
                        e["src"] for e in ev if e["ev"] == "session-open" and not e.get("own"))

    def vals(rnd, vm, m):
        return [per[(rnd, vm, d)][m] for d in ROUNDS[rnd][1]]

    cmp_ = {}
    for vm in VMS:
        for m in METRICS:
            a, b = summary(vals("L0", vm, m)), summary(vals("L0p", vm, m))
            cmp_.setdefault(vm, {})[m] = {"L0": a, "L0p": b, "ratio_of_medians": round(b["median"] / a["median"], 3),
                                          "outside_L0_range": not a["min"] <= b["median"] <= a["max"]}
    pooled = {m: {r: summary(x for vm in VMS for x in vals(r, vm, m)) for r in ROUNDS} for m in METRICS}
    aa = {r: {m: summary(round((per[(r, VMS[1], d)][m] / per[(r, VMS[0], d)][m] - 1) * 100, 1)
                         for d in ROUNDS[r][1]) for m in METRICS} for r in ROUNDS}
    out = {"measurement": "L0' drift check: unshaped baseline at the end of the study vs L0",
           "runs": {r: [t.format(vm) for vm in VMS] for r, (t, _) in ROUNDS.items()},
           "days": {r: d for r, (_, d) in ROUNDS.items()} | {"extra_not_compared": EXTRA},
           "rule": "outside = the L0' median lies outside that VM's own L0 daily min-max",
           "scope": "2 OCI VM.Standard.E2.1.Micro, eu-frankfurt-1, IPv4, OpenSSH 10.2 key-only on :22, "
                    "PerSourcePenalties off, no ban tool",
           "headline": {f"{m}_per_vm_day_median": {r: pooled[m][r]["median"] for r in ROUNDS} for m in METRICS}
           | {"sources_seen_in_L0_and_L0p": {vm: {"L0": len(src[("L0", vm)]), "L0p": len(src[("L0p", vm)]),
                                                  "both": len(src[("L0", vm)] & src[("L0p", vm)])} for vm in VMS}},
           "per_vm": cmp_, "pooled": pooled, "same_day_b_vs_a_pct": aa,
           "recorder_minutes_per_day": minutes,
           "per_vm_day": {f"{r} {vm} {d}": v for (r, vm, d), v in per.items()}}
    (ROOT / "results" / "findings_l0p.json").write_bytes((json.dumps(out, indent=1) + "\n").encode())
    print(json.dumps({k: out[k] for k in ("headline", "per_vm", "same_day_b_vs_a_pct", "recorder_minutes_per_day")}))
    print([(k, v) for k, v in out["per_vm_day"].items() if "2026-12" in k])


if __name__ == "__main__":
    main()
