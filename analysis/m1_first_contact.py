#!/usr/bin/env python3
"""M1, time to first contact on fresh public IPs: results/*_first-contact/ -> findings.

    python analysis/m1_first_contact.py .

Per run (one VM) and pooled over both VMs, for every fresh IP (cycle):
  t0      = OCI's time_created for the new public IP (Oracle's clock; the VMs' event clock is NTP-synced to OCI)
  syn     = first inbound TCP SYN to port 22 from any source other than our own (kernel log, nftables)
  session = first sshd session opened (sshd "Connection from ...")
  auth    = first login attempt: "Invalid user", "Failed ...", or a pre-auth close that names a user
Every time is recomputed from the recorded events; the cycle script's own timings are only a cross-check.
The window of a cycle ends at the next IP's time_created on that VM (or at the end of the round).

Statistics: median with a distribution-free 95% confidence interval from order statistics (binomial, p = 0.5;
the exact coverage is reported), quartiles, and the share of IPs contacted within 1, 5, 15 and 60 minutes.
No IP was censored, so the survival curve is the empirical distribution; censored cycles would be handled
Kaplan-Meier style (reported, never dropped).
Sensitivity: the same statistics without IPs whose first SYN came within 10 s. A hit that fast may be traffic meant for
an earlier holder of the address (recycled cloud IPs, Pauley et al. 2022) or simply a scan in progress; the data
cannot tell which, so both versions are reported.
Writes results/<run>/findings.json per VM and results/findings_m1.json pooled (headline fields named).
"""

import json
import math
import statistics as st
import sys
from datetime import datetime
from pathlib import Path

KINDS = ("syn", "session", "auth")
FAST_S = 10.0
PREDICTION = {   # prediction.md (2026-09-29, before any run)
    "median_first_syn_s": {"predicted": "under 300 s", "falsified_if": "above 1800 s", "limit": 1800},
    "median_first_auth_s": {"predicted": "under 3600 s", "falsified_if": "above 21600 s", "limit": 21600},
    "share_contacted_within_24h": {"predicted": "1.0", "falsified_if": "any IP censored at 24 h", "limit": 1.0},
}


def jl(p):
    return [json.loads(l) for l in Path(p).read_text().splitlines() if l.strip()]


def ts(s):
    return datetime.fromisoformat(s).timestamp()


def is_auth(e):
    return e["ev"] in ("invalid-user", "auth-fail") or (e["ev"] == "preauth-close" and "user" in e)


def cycles_of(run):
    recs = jl(run / "cycles.jsonl")
    starts = [r for r in recs if r.get("cycle_start")]
    ends = {r["ip"]: r for r in recs if "cycle_end" in r}
    events = jl(run / "events.jsonl")
    t_round_end = events[-1]["t"]
    starts.sort(key=lambda r: ts(r["t_created_api"]))
    out = []
    for i, s in enumerate(starts):
        t0 = ts(s["t_created_api"])
        # window end on OCI's clock: the next IP's time_created. Between the old IP's deletion and the new IP's creation
        # the VM has no public IP, so nothing arrives in that gap. (t_delete_requested is a laptop timestamp; the laptop
        # clock ran about 4 s slow, so it must not be mixed with the VM's NTP-synced event times.)
        t1 = ts(starts[i + 1]["t_created_api"]) if i + 1 < len(starts) else t_round_end
        first = {}
        for e in events:
            if e["t"] < t0 or e["t"] >= t1 or e.get("own"):
                continue
            k = ("syn" if e["ev"] == "syn" and e.get("dport") == 22 else
                 "session" if e["ev"] == "session-open" else "auth" if is_auth(e) else None)
            if k and k not in first:
                first[k] = e["t"] - t0
        script = ends.get(s["ip"], {}).get("observed_s", {})
        out.append({"ip": s["ip"], "t0": s["t_created_api"], "window_s": round(t1 - t0, 1),
                    "repeat": s.get("ip_repeat", False),
                    **{f"first_{k}_s": round(first[k], 3) if k in first else None for k in KINDS},
                    "censored": [k for k in KINDS if k not in first],
                    "script_minus_recomputed_s": {k: round(script[k] - first[k], 3)
                                                  for k in KINDS if k in script and k in first}})
    return out


def median_ci(xs, conf=0.95):
    """Distribution-free CI for the median: order statistics x_(l), x_(n-l+1) with the exact binomial coverage."""
    n = len(xs)
    xs = sorted(xs)
    cdf = lambda k: sum(math.comb(n, i) for i in range(k + 1)) / 2 ** n
    l = 0
    while cdf(l) <= (1 - conf) / 2:     # largest l with P(B <= l-1) <= alpha/2 -> ranks l..n-l+1 (1-based)
        l += 1
    if l == 0:
        return None
    coverage = 1 - 2 * cdf(l - 1)
    return {"lower_s": xs[l - 1], "upper_s": xs[n - l], "ranks": [l, n - l + 1], "coverage": round(coverage, 4)}


def stats(vals):
    xs = sorted(v for v in vals if v is not None)
    n = len(xs)
    if not n:
        return {"n": 0}
    q = st.quantiles(xs, n=4, method="inclusive") if n > 1 else [xs[0]] * 3
    return {"n": n, "median_s": round(st.median(xs), 1), "ci95": median_ci(xs), "q1_s": round(q[0], 1),
            "q3_s": round(q[2], 1), "min_s": round(xs[0], 1), "max_s": round(xs[-1], 1),
            "share_within": {f"{m}min": round(sum(x <= m * 60 for x in xs) / n, 4) for m in (1, 5, 15, 60)},
            "ecdf": [[round(x, 1), round((i + 1) / n, 4)] for i, x in enumerate(xs)]}


def summarise(cyc):
    good = [c for c in cyc if not c["repeat"]]
    res = {"ips": len(cyc), "repeats_excluded": len(cyc) - len(good),
           "censored": {k: sum(k in c["censored"] for c in good) for k in KINDS}}
    for k in KINDS:
        res[k] = stats(c[f"first_{k}_s"] for c in good)
    fast = [c for c in good if c["first_syn_s"] is not None and c["first_syn_s"] < FAST_S]
    rest = [c for c in good if c not in fast]
    res["sensitivity_without_first_syn_under_10s"] = {"ips_excluded": len(fast),
                                                      **{k: stats(c[f"first_{k}_s"] for c in rest) for k in KINDS}}
    diffs = [abs(v) for c in cyc for v in c["script_minus_recomputed_s"].values()]
    res["crosscheck_script_vs_recomputed_max_abs_s"] = round(max(diffs), 3) if diffs else None
    return res


def strip_ecdf(d):
    return {k: (strip_ecdf(v) if isinstance(v, dict) else v) for k, v in d.items() if k != "ecdf"}


def main():
    root = Path(sys.argv[1] if len(sys.argv) > 1 else ".")
    runs = sorted(p for p in (root / "results").glob("*_first-contact") if p.is_dir())
    pooled = []
    per_vm = {}
    for run in runs:
        cyc = cycles_of(run)
        pooled += cyc
        f = {"run": run.name, "cycles": cyc, "summary": summarise(cyc)}
        (run / "findings.json").write_bytes((json.dumps(f, indent=1) + "\n").encode())
        per_vm[run.name] = strip_ecdf(f["summary"])
    s = summarise(pooled)
    headline = {
        "fresh_ips": s["ips"] - s["repeats_excluded"],
        "median_first_syn_s": s["syn"]["median_s"], "median_first_syn_ci95_s": [s["syn"]["ci95"]["lower_s"],
                                                                                 s["syn"]["ci95"]["upper_s"]],
        "median_first_session_s": s["session"]["median_s"],
        "median_first_auth_s": s["auth"]["median_s"], "median_first_auth_ci95_s": [s["auth"]["ci95"]["lower_s"],
                                                                                   s["auth"]["ci95"]["upper_s"]],
        "share_contacted_within_24h": round(1 - s["censored"]["syn"] / max(1, s["ips"] - s["repeats_excluded"]), 4),
    }
    pred = {}
    for k, p in PREDICTION.items():
        v = headline[k]
        falsified = (v < p["limit"]) if k == "share_contacted_within_24h" else (v > p["limit"])
        pred[k] = {**{x: y for x, y in p.items() if x != "limit"}, "measured": v, "falsified": falsified}
    out = {"measurement": "M1 time to first contact", "runs": [r.name for r in runs],
           "scope": "2 OCI VM.Standard.E2.1.Micro, eu-frankfurt-1, IPv4, port 22 only open, key-only sshd, "
                    "2026-09-29/30",
           "headline": headline, "prediction": pred, "pooled": s, "per_vm": per_vm}
    (root / "results" / "findings_m1.json").write_bytes((json.dumps(out, indent=1) + "\n").encode())
    print(json.dumps({"headline": headline, "prediction": pred,
                      "sensitivity": strip_ecdf(s["sensitivity_without_first_syn_under_10s"]),
                      "crosscheck_max_abs_s": s["crosscheck_script_vs_recomputed_max_abs_s"],
                      "per_vm_median_syn_s": {k: v["syn"]["median_s"] for k, v in per_vm.items()},
                      "per_vm_median_auth_s": {k: v["auth"]["median_s"] for k, v in per_vm.items()}}, indent=1))


if __name__ == "__main__":
    main()
