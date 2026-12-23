#!/usr/bin/env python3
"""L3, sshd on :22 vs a fixed high port (live crossover).

    python analysis/l3_port_change.py .

Design (methodology.md, editorial log 2026-11-01/06): phase 1 = UTC days 2026-11-02..05 (`highport` on oci-micro-a,
`port22` on oci-micro-b), changeover 2026-11-06 (excluded), phase 2 = 2026-11-07..10 (swapped). 8 same-day pairs.
`highport`: sshd listens on :22 and HIGH_PORT; other sources' SYNs to :22 get the image's closed-port answer (ICMP
host-prohibited), our own IPs still reach :22. `port22`: sshd on :22 only; HIGH_PORT open at the cloud firewall, no
listener (the image's iptables answers ICMP host-prohibited).

Per VM-day, from results/2026-11-01_<vm>_port-change/events.jsonl (recorder v0.2.8, round L3), other sources only
(own IPs and any source that logged in successfully excluded: synth.tag_own_logins):
  sessions        sshd sessions opened ("Connection from ..."), any port: what reaches sshd
  sessions_<p>    the same per destination port (22, HIGH_PORT)
  sources         distinct sources that opened a session
  syn_<p>         SYNs to :22 and to HIGH_PORT (the offered load, logged before the closed-port rule)
  syn_sources_<p> distinct SYN sources per port
Primary metric: sessions per day, highport vs port22 on the same day (relative difference), against the L0 A/A spread
of the two VMs (results/findings_r1.json, l0). First contact on the high port: first SYN, first session from another
source to HIGH_PORT on the highport VM, counted from the listener start (set_arm.sh times in the editorial log),
censored at the end of that VM's highport window.
Writes results/findings_l3.json (headline fields named).
"""

import json
import statistics as st
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(sys.argv[1] if len(sys.argv) > 1 else ".").resolve()
sys.path.insert(0, str(ROOT / "bench" / "replay"))
import synth  # noqa: E402

HIGH = 47613
VMS = ("oci-micro-a", "oci-micro-b")
RUN = {vm: f"2026-11-01_{vm}_port-change" for vm in VMS}
PHASE = {**{f"2026-11-{d:02d}": "oci-micro-a" for d in range(2, 6)},        # day -> VM with the high port
         **{f"2026-11-{d:02d}": "oci-micro-b" for d in range(7, 11)}}
# highport windows: listener start (editorial log, set_arm.sh) -> end of that VM's highport time in the analysis
HIGH_WINDOW = {"oci-micro-a": ("2026-11-01T10:35:53", "2026-11-06T05:37:34"),
               "oci-micro-b": ("2026-11-06T05:36:50", "2026-11-11T00:00:00")}
PREDICTION = {   # prediction.md (2026-09-29, before any run)
    "sessions_highport_vs_port22": {"predicted": "-90% or more", "falsified_if": "reduction under 50%"},
    "first_contact_high_port": {"predicted": "within 48 h", "falsified_if": "none within the 8-day round"},
}


def jl(p):
    return [json.loads(l) for l in Path(p).read_text().splitlines() if l.strip()]


def ts(s):
    return datetime.fromisoformat(s).replace(tzinfo=timezone.utc).timestamp()


def summary(xs):
    xs = [x for x in xs if x is not None]
    return {"median": round(st.median(xs), 4), "min": round(min(xs), 4), "max": round(max(xs), 4), "n": len(xs)}


def day_metrics(ev):
    other = [e for e in ev if not e.get("own") and "src" in e]
    out = {"sessions": 0, "sources": len({e["src"] for e in other if e["ev"] == "session-open"})}
    for p in (22, HIGH):
        sess = [e for e in other if e["ev"] == "session-open" and e.get("dport") == p]
        syn = [e for e in other if e["ev"] == "syn" and e.get("dport") == p]
        out[f"sessions_{p}"] = len(sess)
        out[f"syn_{p}"] = len(syn)
        out[f"syn_sources_{p}"] = len({e["src"] for e in syn})
    out["sessions"] = sum(1 for e in other if e["ev"] == "session-open")
    return out


def first_contact(ev, vm):
    t0, t1 = (ts(x) for x in HIGH_WINDOW[vm])
    res = {"window_utc": list(HIGH_WINDOW[vm]), "window_h": round((t1 - t0) / 3600, 2)}
    for kind in ("syn", "session-open"):
        hit = [e["t"] for e in ev if t0 <= e["t"] < t1 and e["ev"] == kind and e.get("dport") == HIGH
               and not e.get("own") and "src" in e]
        res[kind] = ({"after_h": round((min(hit) - t0) / 3600, 2), "count_in_window": len(hit)} if hit
                     else {"after_h": None, "censored_at_h": res["window_h"], "count_in_window": 0})
    return res


def main():
    events = {vm: synth.tag_own_logins(jl(ROOT / "results" / RUN[vm] / "events.jsonl")) for vm in VMS}
    per = {}
    for day, high in PHASE.items():
        t0 = ts(day)
        for vm in VMS:
            arm = "highport" if vm == high else "port22"
            ev = [e for e in events[vm] if t0 <= e["t"] < t0 + 86400]
            arms = {e["arm"] for e in ev}
            if arms != {arm}:
                sys.exit(f"{vm} {day}: arms {arms}, expected {arm}")
            per[f"{vm} {day}"] = {"arm": arm, **day_metrics(ev)}

    pairs = {}
    for m in ("sessions", "sources", "syn_22"):
        r = {}
        for day, high in PHASE.items():
            low = [v for v in VMS if v != high][0]
            h, p = per[f"{high} {day}"][m], per[f"{low} {day}"][m]
            r[day] = round(h / p - 1, 4) if p else None
        pairs[m] = {"per_day_highport_vs_port22": r, "summary": summary(r.values())}

    l0 = json.loads((ROOT / "results" / "findings_r1.json").read_text())["l0"]["sessions"]
    aa = l0["same_day_difference_b_vs_a_pct"]
    by_arm = {a: {m: summary(v[m] for v in per.values() if v["arm"] == a)
                  for m in ("sessions", "sessions_22", f"sessions_{HIGH}", "sources", "syn_22", f"syn_{HIGH}",
                            "syn_sources_22", f"syn_sources_{HIGH}")}
              for a in ("highport", "port22")}
    fc = {vm: first_contact(events[vm], vm) for vm in VMS}
    any_contact = any(v["syn"]["after_h"] is not None for v in fc.values())
    red = pairs["sessions"]["summary"]["median"]
    headline = {
        "sessions_highport_vs_port22_median": red,
        "sessions_per_day_highport_median": by_arm["highport"]["sessions"]["median"],
        "sessions_per_day_port22_median": by_arm["port22"]["sessions"]["median"],
        "syn_22_per_day_highport_median": by_arm["highport"]["syn_22"]["median"],
        "syn_22_per_day_port22_median": by_arm["port22"]["syn_22"]["median"],
        f"syn_{HIGH}_total_highport_arm": sum(v[f"syn_{HIGH}"] for v in per.values() if v["arm"] == "highport"),
        f"syn_{HIGH}_total_port22_arm": sum(v[f"syn_{HIGH}"] for v in per.values() if v["arm"] == "port22"),
        "first_syn_high_port_after_h": {vm: v["syn"]["after_h"] for vm, v in fc.items()},
        "first_session_high_port_after_h": {vm: v["session-open"]["after_h"] for vm, v in fc.items()},
        "l0_aa_sessions_same_day_pct_range": [aa["min"], aa["max"]],
    }
    pred = {
        "sessions_highport_vs_port22": PREDICTION["sessions_highport_vs_port22"] | {
            "measured": pairs["sessions"]["summary"], "within_prediction": red <= -0.90, "falsified": red > -0.50},
        "first_contact_high_port": PREDICTION["first_contact_high_port"] | {
            "measured": {vm: v["syn"] for vm, v in fc.items()},
            "within_prediction": all(v["syn"]["after_h"] is not None and v["syn"]["after_h"] <= 48 for v in fc.values()),
            "falsified": not any_contact,
            "note": "per VM: hours from listener start to the first SYN from another source on the high port"},
    }
    out = {"measurement": f"L3 sshd on :22 vs fixed high port {HIGH} (:22 closed to other sources), live crossover",
           "runs": [RUN[vm] for vm in VMS],
           "phases": {"1": "2026-11-02..05: highport on oci-micro-a, port22 on oci-micro-b",
                      "2": "2026-11-07..10: swapped", "excluded": "2026-11-06 (changeover)"},
           "scope": "2 OCI VM.Standard.E2.1.Micro (1 GB), eu-frankfurt-1, IPv4, key-only sshd, PerSourcePenalties off, "
                    "no ban tool; closed port answers ICMP host-prohibited (the image's iptables default)",
           "headline": headline, "prediction": pred, "per_arm": by_arm, "same_day_highport_vs_port22": pairs,
           "first_contact_high_port": fc, "l0_aa_sessions_same_day_pct": aa, "per_vm_day": per}
    (ROOT / "results" / "findings_l3.json").write_bytes((json.dumps(out, indent=1) + "\n").encode())
    print(json.dumps({"headline": headline, "prediction": {k: {"within": v["within_prediction"],
                      "falsified": v["falsified"]} for k, v in pred.items()}}, indent=1))


if __name__ == "__main__":
    main()
