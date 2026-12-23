#!/usr/bin/env python3
"""L4, tarpit on :22 vs closed :22, real sshd on the high port in both arms (live crossover).

    python analysis/l4_tarpit.py .

Design (methodology.md, editorial log 2026-11-11/17): phase 1 = UTC days 2026-11-12..15 (`tarpit` on oci-micro-a,
`highport` on oci-micro-b); 2026-11-16 is an extra phase-1 day (the swap ran a day late) reported as a sensitivity day,
not in the 4+4 design; changeover 2026-11-17 (excluded); phase 2 = 2026-11-18..21 (swapped). 8 same-day pairs.
Both arms: sshd on :22 (own IPs only) and 47613. `tarpit`: other sources' :22 is redirected to endlessh-go 2026.0730.0
on :2222 (upstream defaults: 1 s interval, 32-byte lines); `highport`: other sources' :22 gets the closed-port answer.

Per VM-day, from results/2026-11-11_<vm>_tarpit/ (recorder v0.2.9, round L4), other sources only:
  sessions        sshd sessions opened by other sources ("Connection from ..."): what reaches the REAL sshd
  syn_22          SYNs aimed at :22 (on tarpit days logged after the redirect, so as DPT 2222)
  syn_sources_22  distinct sources of those SYNs
  syn_47613       SYNs to the high port
  tarpit_*        endlessh-go connections: closes, distinct sources, hold time (median, p90, max), bytes sent
  memory, cpu_s   endlessh-go.service cgroup memory (median / max of the day, includes page cache) and CPU seconds
Writes results/findings_l4.json (headline fields named).
"""

import json
import statistics as st
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(sys.argv[1] if len(sys.argv) > 1 else ".").resolve()
sys.path.insert(0, str(ROOT / "bench" / "replay"))
import synth  # noqa: E402

HIGH, TARPIT = 47613, 2222
VMS = ("oci-micro-a", "oci-micro-b")
RUN = {vm: f"2026-11-11_{vm}_tarpit" for vm in VMS}
PHASE = {**{f"2026-11-{d:02d}": "oci-micro-a" for d in range(12, 16)},       # day -> VM with the tarpit
         **{f"2026-11-{d:02d}": "oci-micro-b" for d in range(18, 22)}}
EXTRA = {"2026-11-16": "oci-micro-a"}
UNIT = "endlessh-go.service"
PREDICTION = {   # prediction.md (2026-09-29, before any run)
    "real_sshd_sessions_tarpit_vs_highport": {"predicted": "no difference beyond the A/A spread",
                                              "falsified_if": "reduction outside the A/A spread"},
    "median_tarpit_hold_s": {"predicted": "under 60 s", "falsified_if": "median above 5 min"},
}


def jl(p):
    return [json.loads(l) for l in Path(p).read_text().splitlines() if l.strip()]


def ts(day):
    return datetime.fromisoformat(day).replace(tzinfo=timezone.utc).timestamp()


def summary(xs):
    xs = [x for x in xs if x is not None]
    return {"median": round(st.median(xs), 4), "min": round(min(xs), 4), "max": round(max(xs), 4), "n": len(xs)} \
        if xs else None


def pct(xs, q):
    xs = sorted(xs)
    return round(xs[min(len(xs) - 1, int(q * len(xs)))], 3) if xs else None


def resources(stats, t0, t1):
    mem, cpu, last = [], 0, None
    for s in (s for s in stats if t0 <= s["t"] < t1):
        v = s["units"].get(UNIT, {})
        if v.get("ActiveState") != "active" or not isinstance(v.get("MemoryCurrent"), int):
            continue
        mem.append(v["MemoryCurrent"] / 2**20)
        c = v.get("CPUUsageNSec")
        if isinstance(c, int):
            if last is not None and c >= last:
                cpu += c - last
            last = c
    return {"memory_mb_median": round(st.median(mem), 2) if mem else None,
            "memory_mb_max": round(max(mem), 2) if mem else None,
            "cpu_s": round(cpu / 1e9, 2) if mem else None, "minutes_active": len(mem)}


def day_metrics(ev, stats, arm, t0):
    o = [e for e in ev if not e.get("own") and "src" in e]
    p22 = TARPIT if arm == "tarpit" else 22
    syn22 = [e for e in o if e["ev"] == "syn" and e.get("dport") == p22]
    closes = [e for e in o if e["ev"] == "tarpit-close"]
    hold = [e["dur"] for e in closes]
    out = {"arm": arm, "sessions": sum(1 for e in o if e["ev"] == "session-open"),
           f"sessions_{HIGH}": sum(1 for e in o if e["ev"] == "session-open" and e.get("dport") == HIGH),
           "syn_22": len(syn22), "syn_sources_22": len({e["src"] for e in syn22}),
           f"syn_{HIGH}": sum(1 for e in o if e["ev"] == "syn" and e.get("dport") == HIGH),
           "tarpit_closes": len(closes), "tarpit_sources": len({e["src"] for e in closes}),
           "tarpit_hold_s_median": round(st.median(hold), 3) if hold else None,
           "tarpit_hold_s_p90": pct(hold, 0.9), "tarpit_hold_s_max": round(max(hold), 3) if hold else None,
           "tarpit_hold_s_total": round(sum(hold), 1), "tarpit_bytes_total": sum(e["bytes"] for e in closes)}
    if arm == "tarpit":
        out.update(resources(stats, t0, t0 + 86400))
    return out, hold


def main():
    events = {vm: synth.tag_own_logins(jl(ROOT / "results" / RUN[vm] / "events.jsonl")) for vm in VMS}
    stats = {vm: jl(ROOT / "results" / RUN[vm] / "stats.jsonl") for vm in VMS}
    per, holds, extra = {}, [], {}
    for days, sink in ((PHASE, per), (EXTRA, extra)):
        for day, tp in days.items():
            t0 = ts(day)
            for vm in VMS:
                arm = "tarpit" if vm == tp else "highport"
                ev = [e for e in events[vm] if t0 <= e["t"] < t0 + 86400]
                arms = {e["arm"] for e in ev}
                if arms != {arm}:
                    sys.exit(f"{vm} {day}: arms {arms}, expected {arm}")
                sink[f"{vm} {day}"], h = day_metrics(ev, stats[vm], arm, t0)
                if sink is per and arm == "tarpit":
                    holds += h

    pairs = {}
    for m in ("sessions", "syn_22", "syn_sources_22"):
        r = {}
        for day, tp in PHASE.items():
            hp = [v for v in VMS if v != tp][0]
            a, b = per[f"{tp} {day}"][m], per[f"{hp} {day}"][m]
            r[day] = round(a / b - 1, 4) if b else None
        pairs[m] = {"per_day_tarpit_vs_highport": r, "summary": summary(r.values())}
    by_arm = {a: {m: summary(v[m] for v in per.values() if v["arm"] == a)
                  for m in ("sessions", f"sessions_{HIGH}", "syn_22", "syn_sources_22", f"syn_{HIGH}")}
              for a in ("tarpit", "highport")}
    tp_days = [v for v in per.values() if v["arm"] == "tarpit"]
    by_arm["tarpit"].update({m: summary(v[m] for v in tp_days) for m in (
        "tarpit_closes", "tarpit_sources", "tarpit_hold_s_median", "tarpit_hold_s_p90", "tarpit_hold_s_max",
        "tarpit_hold_s_total", "tarpit_bytes_total", "memory_mb_median", "memory_mb_max", "cpu_s")})
    hold_all = {"connections": len(holds), "median_s": round(st.median(holds), 3), "p90_s": pct(holds, 0.9),
                "p99_s": pct(holds, 0.99), "max_s": round(max(holds), 3),
                "share_under_60s": round(sum(h < 60 for h in holds) / len(holds), 4),
                "share_over_300s": round(sum(h > 300 for h in holds) / len(holds), 4)}

    aa = json.loads((ROOT / "results" / "findings_r1.json").read_text())["l0"]["sessions"]["same_day_difference_b_vs_a_pct"]
    s_tp = sum(v["sessions"] for v in per.values() if v["arm"] == "tarpit")
    s_hp = sum(v["sessions"] for v in per.values() if v["arm"] == "highport")
    testable = min(s_tp, s_hp) >= 50              # the L0 A/A spread was measured on ~1000 sessions/day
    rel = round(s_tp / s_hp - 1, 4) if s_hp else None
    med = hold_all["median_s"]
    headline = {
        "real_sshd_sessions_total_tarpit_arm": s_tp, "real_sshd_sessions_total_highport_arm": s_hp,
        "tarpit_hold_s_median": med, "tarpit_hold_s_p90": hold_all["p90_s"], "tarpit_connections": len(holds),
        "tarpit_share_held_under_60s": hold_all["share_under_60s"],
        "syn_22_tarpit_vs_highport_median": pairs["syn_22"]["summary"]["median"],
        "syn_22_per_day_tarpit_median": by_arm["tarpit"]["syn_22"]["median"],
        "syn_22_per_day_highport_median": by_arm["highport"]["syn_22"]["median"],
        "endlessh_memory_mb_median": by_arm["tarpit"]["memory_mb_median"]["median"],
        "endlessh_cpu_s_per_day_median": by_arm["tarpit"]["cpu_s"]["median"],
        f"first_syn_{HIGH}_in_l4": min((datetime.fromtimestamp(e["t"], timezone.utc).isoformat(timespec="seconds")
                                        for vm in VMS for e in events[vm] if e["ev"] == "syn" and e.get("dport") == HIGH
                                        and not e.get("own") and "src" in e), default=None),
    }
    pred = {
        "real_sshd_sessions_tarpit_vs_highport": PREDICTION["real_sshd_sessions_tarpit_vs_highport"] | {
            "measured": {"tarpit_arm_total": s_tp, "highport_arm_total": s_hp, "relative": rel},
            "testable": testable,
            "within_prediction": (abs(rel) * 100 <= max(abs(aa["min"]), abs(aa["max"]))) if testable and rel is not None
            else None,
            "falsified": (rel * 100 < -max(abs(aa["min"]), abs(aa["max"]))) if testable and rel is not None else None,
            "note": "with sshd on the high port, a handful of sessions per VM-day reach it in either arm: too few to "
                    "compare with the L0 A/A spread (~1000 sessions/day); reported, not judged"},
        "median_tarpit_hold_s": PREDICTION["median_tarpit_hold_s"] | {
            "measured": hold_all, "within_prediction": med < 60, "falsified": med > 300},
    }
    out = {"measurement": "L4 endlessh-go 2026.0730.0 tarpit on :22 vs closed :22, real sshd on high port "
                          f"{HIGH} in both arms, live crossover",
           "runs": [RUN[vm] for vm in VMS],
           "phases": {"1": "2026-11-12..15: tarpit on oci-micro-a, highport on oci-micro-b",
                      "2": "2026-11-18..21: swapped", "excluded": "2026-11-17 (changeover)",
                      "sensitivity": "2026-11-16 (extra phase-1 day, swap ran a day late), in extra_days only"},
           "scope": "2 OCI VM.Standard.E2.1.Micro (1 GB), eu-frankfurt-1, IPv4, key-only sshd, PerSourcePenalties off, "
                    "no ban tool; endlessh-go upstream defaults (1 s interval, 32-byte lines); closed :22 answers ICMP "
                    "host-prohibited (the image's iptables default)",
           "headline": headline, "prediction": pred, "per_arm": by_arm, "tarpit_hold_all_connections": hold_all,
           "same_day_tarpit_vs_highport": pairs, "l0_aa_sessions_same_day_pct": aa, "per_vm_day": per,
           "extra_days": extra}
    (ROOT / "results" / "findings_l4.json").write_bytes((json.dumps(out, indent=1) + "\n").encode())
    print(json.dumps({"headline": headline, "prediction": {k: {"within": v["within_prediction"],
                      "falsified": v["falsified"]} for k, v in pred.items()}}, indent=1))


if __name__ == "__main__":
    main()
