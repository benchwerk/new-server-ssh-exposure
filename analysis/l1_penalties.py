#!/usr/bin/env python3
"""L1, OpenSSH PerSourcePenalties on vs off (live crossover), and the validation of the R1 penalties simulator.

    python analysis/l1_penalties.py .

Design (methodology.md, editorial log 2026-10-13): phase 1 = UTC days 2026-10-09..12 with penalties on `oci-micro-a`,
phase 2 = 2026-10-14..17 with penalties on `oci-micro-b` (2026-10-13 is the changeover day, excluded). Each day has one
VM per arm, so there are 8 same-day pairs (on / off).

Per VM-day, from the run folders results/2026-10-08_<vm>_penalties/events.jsonl (recorder v0.2.4):
  sessions          sshd sessions opened by other sources ("Connection from ..."); refused connections never open one
  attempts          sessions with a login attempt
  preauth_s         pre-auth connection-seconds of those sessions (closed sessions)
  syn               SYNs to port 22 from other sources (the offered load, before sshd)
  drops_logged      sshd "drop connection ... penalty" lines (one per refused connection, logged in bursts only)
  drops_unlogged    refused connections sshd counted only in "PerSourcePenalties logging rate-limited" lines
Primary metrics (methodology.md): pre-auth connection-seconds and sessions reaching auth, on vs off; the same-day
ratio on/off is compared with the A/A spread of the two VMs in L0 (results/findings_r1.json, l0).

Simulator validation (harness rule: more than 10% disagreement = the R1 penalties row is not publishable):
  per attempt, on the penalties arm: penalties.validate(), simulator decisions vs sshd's logged drops; on days where
    sshd stopped logging individual drops (rate limit) refused connections are missing from the events, so the
    per-attempt comparison there is reported but not used;
  per source, on days with an exported journal (results/<run>/l1/raw_<vm>_<day>.log): the sources the simulator
    activates and when, vs sshd's own "srclimit_penalise: ... activating" lines.
Also: what the simulator would have refused on the penalties-off arm (the same replay as R1).
Own traffic: events tagged own by the recorder (exempt IPs) plus every source that logged in successfully (key-only
servers with one key: only us; covers the laptop after its public IP changed on 2026-10-13).
Writes results/findings_l1.json (headline fields named).
"""

import json
import math
import re
import statistics as st
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(sys.argv[1] if len(sys.argv) > 1 else ".").resolve()
sys.path.insert(0, str(ROOT / "bench" / "replay"))
import penalties  # noqa: E402
import synth  # noqa: E402

VMS = ("oci-micro-a", "oci-micro-b")
RUN = {vm: f"2026-10-08_{vm}_penalties" for vm in VMS}
PHASE = {**{f"2026-10-{d:02d}": "oci-micro-a" for d in range(9, 13)},       # day -> VM with penalties on
         **{f"2026-10-{d:02d}": "oci-micro-b" for d in range(14, 18)}}
PREDICTION = {   # prediction.md (2026-09-29, before any run)
    "preauth_s_on_vs_off": {"predicted": "-30% or more", "falsified_if": "within the A/A spread"},
}


def jl(p):
    return [json.loads(l) for l in Path(p).read_text().splitlines() if l.strip()]


def bounds(day):
    t0 = datetime.fromisoformat(day).replace(tzinfo=timezone.utc).timestamp()
    return t0, t0 + 86400


def summary(xs):
    xs = list(xs)
    return {"median": round(st.median(xs), 4), "min": round(min(xs), 4), "max": round(max(xs), 4), "n": len(xs)}


def day_metrics(ev):
    sess = {}
    for e in sorted(ev, key=lambda x: x["t"]):          # same per-session key as replay.py (task 42)
        if e.get("own") or "src" not in e:
            continue
        pk = (e["src"], e.get("sport"))
        if e["ev"] == "session-open":
            n = sum(1 for k in sess if k[:2] == pk) + 1
            sess[pk + (n,)] = {"att": False, "dur": None}
            continue
        ks = [k for k in sess if k[:2] == pk]
        if not ks:
            continue
        s = sess[max(ks, key=lambda k: k[2])]
        if e["ev"] in ("invalid-user", "auth-fail", "maxauth") or (e["ev"] == "preauth-close" and "user" in e):
            s["att"] = True
        if e["ev"] in penalties.CLOSING and s["dur"] is None and "dur" in e:
            s["dur"] = e["dur"]
    return {"sessions": len(sess), "attempts": sum(v["att"] for v in sess.values()),
            "preauth_s": round(sum(v["dur"] or 0 for v in sess.values()), 1),
            "syn": sum(1 for e in ev if e["ev"] == "syn" and not e.get("own") and "src" in e),
            "drops_logged": sum(1 for e in ev if e["ev"] == "penalty-drop" and not e.get("own")),
            "drops_unlogged": sum(e.get("n", 0) for e in ev if e["ev"] == "drops-unlogged"
                                  and e.get("what") == "PerSourcePenalties"),
            "maxstartups_drops": sum(1 for e in ev if e["ev"] == "maxstartups-drop" and not e.get("own"))}


def sim_activations(att, cfg=penalties.DEFAULTS):
    """penalties.simulate() with the times each source becomes active (same rules, srclimit.c)."""
    table, act, tl, refused = {}, {}, [], set()
    for i, (a0, _, _, a1, kind) in enumerate(att):
        tl.append((a0, 1, i))
        if a1 is not None and kind not in ("refused-live", "maxstartups"):
            tl.append((a1, 0, i))
    for t, is_open, i in sorted(tl):
        now = math.floor(t)
        for s in [s for s, (exp, _) in table.items() if exp < now]:
            del table[s]
        _, src, _, _, kind = att[i]
        if is_open:
            ent = table.get(src)
            if ent and ent[1] and ent[0] >= now:
                refused.add(i)
            continue
        if i in refused or kind in ("none", "unclosed", "maxstartups"):
            continue
        secs = cfg[kind]
        ent = table.get(src)
        if ent is None:
            table[src] = [now + secs, secs > cfg["min"]]
            if secs > cfg["min"]:
                act.setdefault(src, []).append(now)
        else:
            was = ent[1]
            ent[0] = min(ent[0] + secs, now + cfg["max"])
            if ent[0] - now > cfg["min"] and not was:
                ent[1] = True
                act.setdefault(src, []).append(now)
    return act, refused


def main():
    # sources that logged in successfully are ours (laptop IP changed during L1; synth.tag_own_logins)
    events = {vm: synth.tag_own_logins(jl(ROOT / "results" / RUN[vm] / "events.jsonl")) for vm in VMS}
    days, val_attempt, val_source, sim_off = {}, {}, {}, {}
    for day, on in PHASE.items():
        t0, t1 = bounds(day)
        for vm in VMS:
            ev = [e for e in events[vm] if t0 <= e["t"] < t1]
            arms = {e["arm"] for e in ev}
            want = "penalties-default" if vm == on else "baseline"
            if arms != {want}:
                sys.exit(f"{vm} {day}: arms {arms}, expected only {want}")
            days[f"{vm} {day}"] = {"arm": want, **day_metrics(ev)}
            att = penalties.sessions_from_events(ev)
            if vm == on:
                v = penalties.validate(ev)
                v["usable"] = v["refused_live_unlogged"] == 0
                val_attempt[f"{vm} {day}"] = v
                raw = ROOT / "results" / RUN[vm] / "l1" / f"raw_{vm}_{day}.log"
                if raw.exists():
                    act, _ = sim_activations(att)
                    live = {}
                    for l in raw.read_text(encoding="utf-8").splitlines():
                        m = re.search(r"srclimit_penalise: H([0-9a-f]{16})/\d+: activating", l)
                        if m:
                            live.setdefault(m.group(1), []).append(datetime.fromisoformat(l.split()[0]).timestamp())
                    s, lv = set(act), set(live)
                    lag = [min(abs(x - y) for y in act[k]) for k in s & lv for x in live[k]]
                    val_source[f"{vm} {day}"] = {
                        "sources_activated_live": len(lv), "sources_activated_sim": len(s), "both": len(s & lv),
                        "activations_live": sum(map(len, live.values())), "activations_sim": sum(map(len, act.values())),
                        "max_abs_time_difference_s": round(max(lag), 3) if lag else None}
            else:
                _, ref = sim_activations(att)
                sim_off[f"{vm} {day}"] = {"sessions": days[f"{vm} {day}"]["sessions"], "sim_refused": len(ref),
                                          "share": round(len(ref) / days[f"{vm} {day}"]["sessions"], 4)}

    # crossover: same-day ratio on / off, against the L0 A/A spread
    ratios = {}
    for m in ("sessions", "attempts", "preauth_s", "syn"):
        r = {}
        for day, on in PHASE.items():
            off = [v for v in VMS if v != on][0]
            r[day] = round(days[f"{on} {day}"][m] / days[f"{off} {day}"][m] - 1, 4)
        ratios[m] = {"per_day_on_vs_off": r, "summary": summary(r.values())}
    l0 = json.loads((ROOT / "results" / "findings_r1.json").read_text())["l0"]
    aa = {}
    for m in ("sessions", "attempts", "preauth_s"):
        per = l0[m]["per_vm_day"]
        rel = [per[f"oci-micro-b 2026-10-0{d}"] / per[f"oci-micro-a 2026-10-0{d}"] - 1 for d in range(1, 8)]
        aa[m] = {"same_day_b_vs_a": summary(rel), "max_abs": round(max(abs(x) for x in rel), 4)}

    usable = [v for v in val_attempt.values() if v["usable"]]
    agree_attempt = sum(v["both"] for v in usable)
    total_attempt = sum(v["refused_live"] for v in usable)
    mism_attempt = sum(v["only_live"] + v["only_sim"] for v in usable)
    src_both = sum(v["both"] for v in val_source.values())
    src_live = sum(v["sources_activated_live"] for v in val_source.values())
    src_sim = sum(v["sources_activated_sim"] for v in val_source.values())
    disagreement = (mism_attempt / total_attempt) if total_attempt else 0.0
    validated = disagreement <= 0.10 and src_both == src_live == src_sim

    pre = ratios["preauth_s"]["summary"]
    headline = {
        "preauth_s_on_vs_off_median": pre["median"],
        "sessions_on_vs_off_median": ratios["sessions"]["summary"]["median"],
        "attempts_on_vs_off_median": ratios["attempts"]["summary"]["median"],
        "l0_aa_preauth_s_same_day_max_abs": aa["preauth_s"]["max_abs"],
        "drops_logged_on_arm_total": sum(v["drops_logged"] for v in days.values() if v["arm"] != "baseline"),
        "drops_unlogged_on_arm_total": sum(v["drops_unlogged"] for v in days.values() if v["arm"] != "baseline"),
        "days_with_penalty_drops_on_arm": sum(1 for v in days.values() if v["arm"] != "baseline"
                                              and v["drops_logged"] + v["drops_unlogged"] > 0),
        "simulator_validated": validated,
        "simulator_attempt_disagreement": round(disagreement, 4),
        "simulator_sources_activated_live_sim_both": [src_live, src_sim, src_both],
        "sim_refused_share_on_off_arm_median": summary(v["share"] for v in sim_off.values())["median"],
    }
    pred = {"preauth_s_on_vs_off": PREDICTION["preauth_s_on_vs_off"] | {
        "measured": {"median": pre["median"], "min": pre["min"], "max": pre["max"],
                     "l0_aa_max_abs": aa["preauth_s"]["max_abs"]},
        "within_prediction": pre["median"] <= -0.30,
        "falsified": abs(pre["median"]) <= aa["preauth_s"]["max_abs"]}}
    out = {"measurement": "L1 PerSourcePenalties default vs off (live crossover) and R1 simulator validation",
           "runs": [RUN[vm] for vm in VMS], "phases": {"1": "2026-10-09..12 on oci-micro-a",
                                                       "2": "2026-10-14..17 on oci-micro-b",
                                                       "excluded": "2026-10-13 (changeover)"},
           "scope": "2 OCI VM.Standard.E2.1.Micro, eu-frankfurt-1, IPv4, port 22, key-only sshd (OpenSSH 10.2p1), "
                    "PerSourcePenalties sshd defaults vs off, own IPs exempt; 8 same-day pairs",
           "headline": headline, "prediction": pred, "per_vm_day": days, "crossover": ratios, "l0_aa": aa,
           "validation": {"per_attempt": val_attempt, "per_source_journal": val_source,
                          "rule": "more than 10% disagreement = R1 penalties row not publishable",
                          "note": "per-attempt comparison only on days where sshd logged every drop"},
           "simulator_on_off_arm": sim_off}
    (ROOT / "results" / "findings_l1.json").write_bytes((json.dumps(out, indent=1) + "\n").encode())
    print(json.dumps({"headline": headline, "prediction": pred}, indent=1))


if __name__ == "__main__":
    main()
