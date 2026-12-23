#!/usr/bin/env python3
"""L6, cloud firewall allowlist (oci-micro-a) vs open (oci-micro-b, same-day reference).

    python analysis/l6_allowlist.py .

Design (methodology.md, editorial log 2026-12-13): setup 2026-12-13 (excluded); measured UTC days 2026-12-14..16.
oci-micro-a: NSG bw-002-allowlist (TCP 22 and 47613 from the laptop's and the controller's /32 only), arm `allowlist`.
oci-micro-b: NSG bw-002-open, arm `port22`. Both: OpenSSH 10.2 defaults on :22, key-only, PerSourcePenalties off.

Per VM-day, from results/2026-12-13_<vm>_allowlist/ (round L6), other sources only (own = exempt list or any source
that logged in, synth.tag_own_logins):
  sessions   sshd sessions opened by other sources            <- primary metric on oci-micro-a, prediction 0
  syn        SYNs from other sources, any port (the VM sees only what passed the cloud firewall)
  sources    distinct other sources with a session or a SYN
  attempts   sessions with a login attempt (replay.session_table, as in every other round)
  own_logins successful logins by own sources (the allowlist must keep these working)
Rejected packets at the cloud firewall are not measurable (no VCN flow logs on the Free Tier).
Writes results/findings_l6.json.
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

VMS = {"oci-micro-a": "allowlist", "oci-micro-b": "port22"}
RUN = {vm: f"2026-12-13_{vm}_allowlist" for vm in VMS}
DAYS = ("2026-12-14", "2026-12-15", "2026-12-16")
PREDICTION = {"sessions_other_allowlist": {"predicted": "0 sessions from non-allowed sources",
                                           "falsified_if": "any session from a non-allowed source"}}


def jl(p):
    return [json.loads(l) for l in Path(p).read_text().splitlines() if l.strip()]


def ts(day):
    return datetime.fromisoformat(day).replace(tzinfo=timezone.utc).timestamp()


def summary(xs):
    xs = list(xs)
    return {"median": st.median(xs), "min": min(xs), "max": max(xs), "n": len(xs)} if xs else None


def day_metrics(ev):
    o = [e for e in ev if not e.get("own") and "src" in e]
    syn = [e for e in o if e["ev"] == "syn"]
    sess = [e for e in o if e["ev"] == "session-open"]
    return {"sessions": len(sess), "syn": len(syn),
            "syn_by_port": {str(p): sum(1 for e in syn if e.get("dport") == p)
                            for p in sorted({e.get("dport") for e in syn}, key=str)},
            "sources": len({e["src"] for e in sess + syn}),
            "attempts": sum(v["attempted"] for v in replay.session_table(ev).values()),
            "own_logins": sum(1 for e in ev if e.get("own") and e["ev"] == "login-ok")}


def main():
    per = {}
    for vm, arm in VMS.items():
        events = synth.tag_own_logins(jl(ROOT / "results" / RUN[vm] / "events.jsonl"))
        for day in DAYS:
            t0 = ts(day)
            ev = [e for e in events if t0 <= e["t"] < t0 + 86400]
            arms = {e["arm"] for e in ev}
            if arms != {arm}:
                sys.exit(f"{vm} {day}: arms {arms}, expected {arm}")
            per[f"{vm} {day}"] = {"arm": arm, **day_metrics(ev)}

    metrics = ("sessions", "syn", "sources", "attempts", "own_logins")
    by_arm = {arm: {m: summary(per[f"{vm} {d}"][m] for d in DAYS) for m in metrics} for vm, arm in VMS.items()}
    total = {arm: {m: sum(per[f"{vm} {d}"][m] for d in DAYS) for m in metrics} for vm, arm in VMS.items()}
    a = total["allowlist"]["sessions"]
    headline = {
        "sessions_other_allowlist_total": a,
        "sessions_other_open_total": total["port22"]["sessions"],
        "syn_other_allowlist_total": total["allowlist"]["syn"],
        "syn_other_open_total": total["port22"]["syn"],
        "sessions_other_open_median_day": by_arm["port22"]["sessions"]["median"],
        "attempts_other_open_total": total["port22"]["attempts"],
        "own_logins_allowlist_total": total["allowlist"]["own_logins"],
        "own_logins_allowlist_min_day": by_arm["allowlist"]["own_logins"]["min"],
    }
    pred = {"sessions_other_allowlist": PREDICTION["sessions_other_allowlist"] | {
        "measured": a, "within_prediction": a == 0, "falsified": a > 0}}
    out = {"measurement": "L6 cloud firewall allowlist (OCI NSG, own /32s only) vs open, same days",
           "runs": [RUN[vm] for vm in VMS],
           "days": {"measured": list(DAYS), "excluded": "2026-12-13 (setup)"},
           "arms": {"oci-micro-a": "allowlist: NSG bw-002-allowlist, TCP 22 and 47613 from 2 own /32s",
                    "oci-micro-b": "port22: NSG bw-002-open, TCP 22 and 47613 from 0.0.0.0/0"},
           "not_measured": "packets rejected at the cloud firewall (VCN flow logs not available on the Free Tier); "
                           "the open VM's same-day counts stand in for what the allowlist kept out",
           "scope": "2 OCI VM.Standard.E2.1.Micro (1 GB), eu-frankfurt-1, IPv4, OpenSSH 10.2 key-only on :22, "
                    "PerSourcePenalties off, no ban tool",
           "headline": headline, "prediction": pred, "per_arm": by_arm, "totals": total, "per_vm_day": per}
    (ROOT / "results" / "findings_l6.json").write_bytes((json.dumps(out, indent=1) + "\n").encode())
    print(json.dumps({"headline": headline, "prediction": {k: {"within": v["within_prediction"],
                      "falsified": v["falsified"]} for k, v in pred.items()}}, indent=1))


if __name__ == "__main__":
    main()
