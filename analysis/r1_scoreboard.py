#!/usr/bin/env python3
"""L0 traffic and the R1 replay scoreboard: results/*_baseline/ + replay outputs -> findings.

    python analysis/r1_scoreboard.py .

Inputs (all produced by bench/replay/, see its README):
  results/<date>_<vm>_baseline/r1/scoreboard_<day>.json  `replay.py scoreboard`, one UTC day of one VM
  results/<date>_<vm>_baseline/r1/runs.sha256            sha256 of its 5 repeated runs; must be identical (checked)
  results/<date>_<vm>_baseline/r1/compare_<vm>_<day>.json  `replay.py compare`: rebuilt vs real sshd lines
  results/<date>_<vm>_baseline/events.jsonl              the L0 run folders; the scoreboard's session count per day
                                                         is checked against them
The analysis window is the 7 full UTC days 2026-10-01 to 2026-10-07 (methodology.md: L0, 7 days, 14 VM-days).

Per defence and VM-day: share of sessions refused, of login attempts refused and of pre-auth connection-seconds
refused, and the share of sources that never trigger the defence. Summaries: median over the 14 VM-days with min-max,
and per VM. Noise floor (L0 is an A/A round): the same-day difference between the two VMs.
fail2ban rows carry their measured fidelity (rebuilt vs real lines, 6 VM-days); the penalties row is a simulator and
was validated against sshd in L1 (methodology.md: more than 10% disagreement = not publishable).
CrowdSec bans only on alerts its default profile remediates (Alert.Remediation == true), as live (replay.py, 2026-10-22).
Writes results/findings_r1.json (headline fields named).
"""

import hashlib
import json
import statistics as st
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

DAYS = [f"2026-10-0{d}" for d in range(1, 8)]
VMS = ("oci-micro-a", "oci-micro-b")
RUN = {vm: f"2026-09-30_{vm}_baseline" for vm in VMS}
F2B_N, F2B_A, F2B_M = "fail2ban normal defaults", "fail2ban aggressive defaults", "fail2ban normal matched"
CS, PEN, NONE = "crowdsec defaults", "PerSourcePenalties (simulator)", "none"
DEFENCES = [F2B_N, F2B_A, F2B_M, CS, PEN]
FIDELITY_KEY = {F2B_N: "normal/defaults", F2B_A: "aggressive/defaults", CS: "crowdsec/defaults"}
PREDICTION = {   # prediction.md (2026-09-29, before any run)
    "l0_sessions_per_vm_day": {"predicted": "500-5000", "falsified_if": "outside that range"},
    "l0_sources_per_vm_day": {"predicted": "100-1000", "falsified_if": "outside that range"},
    "l0_same_day_vm_difference": {"predicted": "within +-30% on most days",
                                  "falsified_if": "typical difference above 50%"},
    "f2b_sources_never_triggered_share": {"predicted": ">= 0.70", "falsified_if": "below 0.50"},
    "f2b_sessions_refused_share": {"predicted": "0.20-0.50", "falsified_if": "above 0.70"},
    "f2b_aggressive_minus_normal_pp": {"predicted": "+5 to +15 pp", "falsified_if": "above +25 pp"},
    "crowdsec_minus_f2b_pp": {"predicted": "within +-10 pp", "falsified_if": "differ by more than 20 pp"},
    "penalties_vs_f2b_sessions_refused": {"predicted": "at least as many as fail2ban defaults",
                                          "falsified_if": "fewer than fail2ban"},
}


def jl(p):
    return [json.loads(l) for l in Path(p).read_text().splitlines() if l.strip()]


def day_bounds(day):
    t0 = datetime.fromisoformat(day).replace(tzinfo=timezone.utc)
    return t0.timestamp(), (t0 + timedelta(days=1)).timestamp()


def summary(xs):
    xs = [x for x in xs if x is not None]
    return {"median": round(st.median(xs), 4), "min": round(min(xs), 4), "max": round(max(xs), 4), "n": len(xs)}


def main():
    root = Path(sys.argv[1] if len(sys.argv) > 1 else ".").resolve()

    # 1. scoreboards: 5 identical runs per VM-day; session counts match the run folders
    board, determinism, syn_sources = {}, {}, {}
    for vm in VMS:
        ev = jl(root / "results" / RUN[vm] / "events.jsonl")
        for day in DAYS:
            t0, t1 = day_bounds(day)
            syn_sources[(vm, day)] = len({e["src"] for e in ev if t0 <= e["t"] < t1 and e["ev"] == "syn"
                                          and not e.get("own") and "src" in e})
            r1 = root / "results" / RUN[vm] / "r1"
            runs = [l.split()[0] for l in (r1 / "runs.sha256").read_text().splitlines() if f" {day} " in l]
            file = r1 / f"scoreboard_{day}.json"
            hashes = {*runs, hashlib.sha256(file.read_bytes()).hexdigest()}
            if len(runs) != 5 or len(hashes) != 1:
                sys.exit(f"{vm} {day}: the 5 scoreboard runs differ")
            determinism[f"{vm} {day}"] = hashes.pop()
            b = json.loads(file.read_text())
            opens = sum(1 for e in ev if t0 <= e["t"] < t1 and e["ev"] == "session-open" and not e.get("own")
                        and "src" in e)
            rows = {r["defence"]: r for r in b["rows"]}
            if rows[NONE]["sessions"] != opens:
                sys.exit(f"{vm} {day}: scoreboard has {rows[NONE]['sessions']} sessions, run folder {opens}")
            board[(vm, day)] = rows

    # 2. fidelity: every real-line export compared
    fidelity = {}
    for p in sorted((root / "results").glob("*_baseline/r1/compare_*.json"), key=lambda q: q.name):
        vm, day = p.stem.split("_")[1], p.stem.split("_")[2]
        r = json.loads(p.read_text())
        fidelity[f"{vm} {day}"] = {
            k: {"bans_rebuilt": x["synth"]["bans"], "bans_real": x["raw"]["bans"],
                "refused_rebuilt": x["synth"]["sessions_refused"], "refused_real": x["raw"]["sessions_refused"],
                "banned_sources_only_one_side": x["banned_sources"]["only_synth"] + x["banned_sources"]["only_raw"],
                "refused_sessions_only_one_side": x["refused_sessions"]["only_synth"] + x["refused_sessions"]["only_raw"]}
            for k, x in r.items() if "/" in k}

    def fid_gap(defence):
        key = FIDELITY_KEY.get(defence)
        if key is None:
            return None
        gaps = [abs(v[key]["refused_rebuilt"] - v[key]["refused_real"]) / v[key]["refused_real"]
                for v in fidelity.values() if v[key]["refused_real"]]
        return {"vm_days_checked": len(gaps), "max_relative_gap_sessions_refused": round(max(gaps), 4),
                "vm_days_identical": sum(1 for v in fidelity.values()
                                         if v[key]["refused_rebuilt"] == v[key]["refused_real"]
                                         and v[key]["banned_sources_only_one_side"] == 0)}

    # 3. per defence: shares per VM-day, summaries, between-VM same-day differences
    metrics = ("sessions_refused_share", "attempts_refused_share", "preauth_s_refused_share")
    per_def = {}
    for d in DEFENCES:
        vals = {m: {f"{vm} {day}": board[(vm, day)][d][m] for vm in VMS for day in DAYS} for m in metrics}
        vals["sources_never_triggered_share"] = {
            f"{vm} {day}": round(board[(vm, day)][d]["sources_never_triggered"] / board[(vm, day)][d]["sources"], 4)
            for vm in VMS for day in DAYS}
        per_def[d] = {
            "per_vm_day": vals,
            "all_14": {m: summary(v.values()) for m, v in vals.items()},
            "per_vm": {vm: {m: summary([v[f"{vm} {day}"] for day in DAYS]) for m, v in vals.items()} for vm in VMS},
            "same_day_vm_difference_pp": {m: summary([100 * (v[f"oci-micro-b {day}"] - v[f"oci-micro-a {day}"])
                                                      for day in DAYS]) for m, v in vals.items()},
            "bans_per_vm_day": summary([board[(vm, day)][d].get("bans") for vm in VMS for day in DAYS])
            if d != PEN else None,
            "fidelity": fid_gap(d),
        }
    per_def[PEN]["status"] = ("simulator; validated against sshd's own decisions in L1 (results/findings_l1.json: "
                              "per attempt and per source)")

    # 4. L0 traffic (the "none" row) and the A/A spread
    l0 = {}
    for m in ("sessions", "attempts", "preauth_s", "sources"):
        per = {f"{vm} {day}": board[(vm, day)][NONE][m] for vm in VMS for day in DAYS}
        rel = [100 * (per[f"oci-micro-b {day}"] / per[f"oci-micro-a {day}"] - 1) for day in DAYS]
        l0[m] = {"per_vm_day": per, "all_14": summary(per.values()),
                 "same_day_difference_b_vs_a_pct": summary(rel),
                 "days_within_30pct": sum(1 for x in rel if abs(x) <= 30)}
    per = {f"{vm} {day}": syn_sources[(vm, day)] for vm in VMS for day in DAYS}
    rel = [100 * (per[f"oci-micro-b {day}"] / per[f"oci-micro-a {day}"] - 1) for day in DAYS]
    l0["sources_any_syn"] = {"per_vm_day": per, "all_14": summary(per.values()),
                             "same_day_difference_b_vs_a_pct": summary(rel),
                             "days_within_30pct": sum(1 for x in rel if abs(x) <= 30)}
    l0["definitions"] = {"sessions": "sshd sessions opened (Connection from), own excluded",
                         "sources": "distinct sources (HMAC) that opened at least one sshd session",
                         "sources_any_syn": "distinct sources (HMAC) that sent at least one SYN to port 22",
                         "attempts": "sessions with a login attempt", "preauth_s": "pre-auth connection-seconds"}

    # 5. headline and prediction lines
    def med(d, m="sessions_refused_share"):
        return per_def[d]["all_14"][m]["median"]

    def diff_pp(d1, d2):
        return round(st.median(100 * (per_def[d1]["per_vm_day"]["sessions_refused_share"][k]
                                      - per_def[d2]["per_vm_day"]["sessions_refused_share"][k])
                               for k in per_def[d1]["per_vm_day"]["sessions_refused_share"]), 2)

    headline = {
        "l0_sessions_per_vm_day_median": l0["sessions"]["all_14"]["median"],
        "l0_sources_with_session_per_vm_day_median": l0["sources"]["all_14"]["median"],
        "l0_sources_any_syn_per_vm_day_median": l0["sources_any_syn"]["all_14"]["median"],
        "f2b_normal_sessions_refused_share_median": med(F2B_N),
        "f2b_aggressive_sessions_refused_share_median": med(F2B_A),
        "f2b_matched_4h_sessions_refused_share_median": med(F2B_M),
        "crowdsec_sessions_refused_share_median": med(CS),
        "penalties_simulator_sessions_refused_share_median": med(PEN),
        "f2b_normal_sources_never_triggered_share_median": per_def[F2B_N]["all_14"]["sources_never_triggered_share"]["median"],
        "f2b_aggressive_minus_normal_pp_median": diff_pp(F2B_A, F2B_N),
        "crowdsec_minus_f2b_normal_pp_median": diff_pp(CS, F2B_N),
        "penalties_minus_f2b_normal_pp_median": diff_pp(PEN, F2B_N),
    }
    l0_diff = l0["sessions"]["same_day_difference_b_vs_a_pct"]
    checks = {
        "l0_sessions_per_vm_day": (l0["sessions"]["all_14"],
                                   500 <= l0["sessions"]["all_14"]["min"] and l0["sessions"]["all_14"]["max"] <= 5000),
        "l0_sources_per_vm_day": ({"with_session": l0["sources"]["all_14"],
                                   "any_syn": l0["sources_any_syn"]["all_14"]},
                                  all(100 <= l0[k]["all_14"]["min"] and l0[k]["all_14"]["max"] <= 1000
                                      for k in ("sources", "sources_any_syn"))),
        "l0_same_day_vm_difference": ({"sessions_days_within_30pct": l0["sessions"]["days_within_30pct"],
                                       "median_abs_pct": round(st.median(
                                           abs(100 * (l0["sessions"]["per_vm_day"][f"oci-micro-b {d}"]
                                                      / l0["sessions"]["per_vm_day"][f"oci-micro-a {d}"] - 1))
                                           for d in DAYS), 2)},
                                      l0["sessions"]["days_within_30pct"] >= 4),
        "f2b_sources_never_triggered_share": (headline["f2b_normal_sources_never_triggered_share_median"],
                                              headline["f2b_normal_sources_never_triggered_share_median"] >= 0.70),
        "f2b_sessions_refused_share": (headline["f2b_normal_sessions_refused_share_median"],
                                       0.20 <= headline["f2b_normal_sessions_refused_share_median"] <= 0.50),
        "f2b_aggressive_minus_normal_pp": (headline["f2b_aggressive_minus_normal_pp_median"],
                                           5 <= headline["f2b_aggressive_minus_normal_pp_median"] <= 15),
        "crowdsec_minus_f2b_pp": (headline["crowdsec_minus_f2b_normal_pp_median"],
                                  abs(headline["crowdsec_minus_f2b_normal_pp_median"]) <= 10),
        "penalties_vs_f2b_sessions_refused": (headline["penalties_minus_f2b_normal_pp_median"],
                                              headline["penalties_minus_f2b_normal_pp_median"] >= 0),
    }
    falsified = {
        "l0_sessions_per_vm_day": not (500 <= l0["sessions"]["all_14"]["median"] <= 5000),
        "l0_sources_per_vm_day": not all(100 <= l0[k]["all_14"]["median"] <= 1000
                                         for k in ("sources", "sources_any_syn")),
        "l0_same_day_vm_difference": checks["l0_same_day_vm_difference"][0]["median_abs_pct"] > 50,
        "f2b_sources_never_triggered_share": headline["f2b_normal_sources_never_triggered_share_median"] < 0.50,
        "f2b_sessions_refused_share": headline["f2b_normal_sessions_refused_share_median"] > 0.70,
        "f2b_aggressive_minus_normal_pp": headline["f2b_aggressive_minus_normal_pp_median"] > 25,
        "crowdsec_minus_f2b_pp": abs(headline["crowdsec_minus_f2b_normal_pp_median"]) > 20,
        "penalties_vs_f2b_sessions_refused": headline["penalties_minus_f2b_normal_pp_median"] < 0,
    }
    pred = {k: PREDICTION[k] | {"measured": checks[k][0], "within_prediction": checks[k][1],
                                "falsified": falsified[k]} for k in PREDICTION}
    pred["penalties_vs_f2b_sessions_refused"]["note"] = "simulator, validated in L1 (results/findings_l1.json)"

    out = {"measurement": "L0 traffic and R1 replay scoreboard",
           "runs": [RUN[vm] for vm in VMS], "window_utc": [DAYS[0], DAYS[-1]], "vm_days": len(board),
           "scope": "2 OCI VM.Standard.E2.1.Micro, eu-frankfurt-1, IPv4, port 22 only open, key-only sshd, "
                    "PerSourcePenalties off (unshaped baseline), 2026-10-01 to 2026-10-07; replay = what a defence "
                    "would have refused on identical traffic, not how bots react to being refused",
           "tools": json.loads(
               (root / "results" / RUN[VMS[0]] / "r1" / f"scoreboard_{DAYS[0]}.json").read_text())["tool_versions"],
           "headline": headline, "prediction": pred, "l0": l0, "defences": per_def,
           "fidelity_per_vm_day": fidelity, "determinism_sha256": determinism}
    (root / "results" / "findings_r1.json").write_bytes((json.dumps(out, indent=1) + "\n").encode())   # LF
    print(json.dumps({"headline": headline,
                      "prediction": {k: {"measured": v["measured"], "within": v["within_prediction"],
                                         "falsified": v["falsified"]} for k, v in pred.items()}}, indent=1))


if __name__ == "__main__":
    main()
