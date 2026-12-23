#!/usr/bin/env python3
"""D, time to detect our own harmless test events: auditd (rules published) vs AIDE (hourly check).

    python analysis/d_detection.py .

Design (methodology.md, editorial log 2026-12-17): oci-micro-a, arm `detect`; bench/server/d_events.sh makes 6 event types
x 5 repetitions, 10 minutes apart, writing the VM time just before each event. From results/<D_RUN>/d/:
  events.jsonl       event and revert times
  audit_hits.jsonl   arrival time of each audit line with one of our keys (d_watch.py) and the record's own time
  aide.jsonl         each hourly AIDE check: start, end, changed paths
auditd: time to detect = arrival of the first matching line after the event (before its revert or the next event of
that type) minus the event time; missed if none within 2 h. AIDE: the first check that starts after the event and
reports one of the event's paths; its delay is a design parameter (cron interval + check time). AIDE's database is not
updated during D, so a detection counts only if the check newly reports a matching path (absent from the last
check before the event); only repetition 1 (reverted after 30 s) and repetition 5 (left in place) are read for AIDE.
None = AIDE showed nothing new that could be told apart from earlier traces.
Writes results/findings_d.json.
"""

import json
import re
import statistics as st
import sys
from pathlib import Path

ROOT = Path(sys.argv[1] if len(sys.argv) > 1 else ".").resolve()
D_RUN = "2026-12-17_oci-micro-a_detection"           # recorder data (cut_run)
D_DIR = "2026-12-17_oci-micro-a_detection-events"   # d_events / d_watch / AIDE files
TYPES = ("user", "suid", "sshd", "cron", "canary", "egress")
KEY = {t: f"bw-{t}" for t in TYPES}
AIDE_PATHS = {"user": ("/etc/passwd", "/etc/shadow", "/etc/group", "/etc/gshadow"), "suid": ("/tmp/bw-d",),
              "sshd": ("/etc/ssh/sshd_config",), "cron": ("/etc/cron.d",)}
MISS_AFTER = 7200
PREDICTION = {"auditd": {"predicted": "under 2 s for all 6 event types", "falsified_if": "above 10 s"},
              "aide": {"predicted": "equals the cron interval (design parameter)", "falsified_if": "n/a"}}


def jl(p):
    return [json.loads(l) for l in Path(p).read_text().splitlines() if l.strip()]


def summary(xs):
    xs = [x for x in xs if x is not None]
    return {"median": round(st.median(xs), 4), "min": round(min(xs), 4), "max": round(max(xs), 4), "n": len(xs)} \
        if xs else None


def aide_checks(p):
    """Each hourly check from the raw reports (aide.jsonl is unusable: dash's echo mangled backslashes in it)."""
    out = []
    for block in Path(p).read_text(errors="replace").split("=== check ")[1:]:
        head, *lines = block.splitlines()
        t0, t1, rc = head.split()
        paths = sorted({m[1] for l in lines if (m := re.match(r"^[fdlbcps][^:]*: (/.*)$", l))})
        out.append({"t0": float(t0), "t1": float(t1), "rc": int(rc.removeprefix("rc=")), "paths": paths})
    return out


def main():
    d = ROOT / "results" / D_DIR
    ev = jl(d / "events.jsonl")
    hits = [h for h in jl(d / "audit_hits.jsonl") if h["ev"] == "audit-hit" and h["type"] == "SYSCALL"]  # not rule loads
    checks = aide_checks(d / "aide-reports.txt")
    events = [e for e in ev if e["ev"] == "event"]
    reverts = {(e["type"], e["rep"]): e["t"] for e in ev if e["ev"] == "revert"}

    per_event = []
    for e in events:
        typ, rep, t = e["type"], e["rep"], e["t"]
        nxt = [x["t"] for x in events if x["type"] == typ and x["t"] > t]
        end = min([t + MISS_AFTER, reverts.get((typ, rep), 1e18)] + nxt[:1])
        m = sorted((h for h in hits if h["key"] == KEY[typ] and t <= h["t_audit"] + 0.002 and h["t_arrival"] < end),
                   key=lambda h: h["t_arrival"])
        r = {"type": typ, "rep": rep, "t": t,
             "auditd_s": round(m[0]["t_arrival"] - t, 4) if m else None,
             "auditd_record_s": round(m[0]["t_audit"] - t, 4) if m else None,
             "auditd_lines": len(m)}
        if typ in AIDE_PATHS:
            before = [c for c in checks if c["t0"] <= t]
            seen = set(before[-1]["paths"]) if before else set()   # AIDE's db is never updated: count only new paths
            c = [c for c in checks if t < c["t0"] < (nxt[0] if nxt else 1e18)       # before the next event of this type
                 and any(p.startswith(AIDE_PATHS[typ]) and p not in seen for p in c["paths"])]
            r["aide_s"] = round(c[0]["t1"] - t, 1) if c else None
            r["aide_check_start_wait_s"] = round(c[0]["t0"] - t, 1) if c else None
        per_event.append(r)

    auditd = {t: {"time_s": summary(r["auditd_s"] for r in per_event if r["type"] == t),
                  "missed": sum(r["auditd_s"] is None for r in per_event if r["type"] == t),
                  "n": sum(r["type"] == t for r in per_event)} for t in TYPES}
    aide = {t: {f"rep{k}": next((r["aide_s"] for r in per_event if r["type"] == t and r["rep"] == k), None)
                for k in (1, 5)} for t in AIDE_PATHS}
    aide.update({t: "not visible to AIDE by design (nothing on disk changes)" for t in ("canary", "egress")})
    all_a = [r["auditd_s"] for r in per_event if r["auditd_s"] is not None]
    missed = sum(r["auditd_s"] is None for r in per_event)
    worst = max(all_a) if all_a else None
    durations = [c["t1"] - c["t0"] for c in checks]
    headline = {"auditd_median_s": summary(all_a)["median"] if all_a else None, "auditd_max_s": worst,
                "auditd_missed": missed, "auditd_events": len(per_event),
                "aide_check_duration_median_s": round(st.median(durations), 1) if durations else None,
                "aide_checks": len(checks), "aide_interval_s": 3600}
    pred = {"auditd": PREDICTION["auditd"] | {
                "measured_max_s": worst, "missed": missed,
                "within_prediction": missed == 0 and worst is not None and worst < 2,
                "falsified": missed > 0 or worst is None or worst > 10},
            "aide": PREDICTION["aide"] | {"measured": aide}}
    out = {"measurement": "D time to detect own harmless test events: auditd vs AIDE (hourly)",
           "runs": [D_RUN, D_DIR], "events_per_type": 5, "gap_s": 600,
           "scope": "1 OCI VM.Standard.E2.1.Micro (1 GB), Ubuntu 26.04, auditd and AIDE from the Ubuntu archive, "
                    "rules in bench/server/d_install.sh, VM's own clock for both times",
           "headline": headline, "prediction": pred, "auditd_per_type": auditd, "aide_per_type": aide,
           "aide_checks": [{"t0": c["t0"], "duration_s": round(c["t1"] - c["t0"], 1), "entries_reported": len(c["paths"])}
                           for c in checks],
           "per_event": per_event}
    (ROOT / "results" / "findings_d.json").write_bytes((json.dumps(out, indent=1) + "\n").encode())
    print(json.dumps({"headline": headline, "auditd_per_type": auditd, "aide": aide}, indent=1))


if __name__ == "__main__":
    main()
