#!/usr/bin/env python3
"""L2, fail2ban vs CrowdSec live (crossover): resource cost, bans, traffic, and the replay-vs-live validation.

    python analysis/l2_ban_tools.py .

Design (methodology.md, editorial log): phase 1 = UTC days 2026-10-22..25 (fail2ban on oci-micro-a, CrowdSec + nftables
bouncer on oci-micro-b), changeover 2026-10-26 (excluded), phase 2 = 2026-10-27..30 (swapped). 8 VM-days per tool.

Per VM-day, from results/2026-10-21_<vm>_ban-tools/ (recorder v0.2.7, round L2):
  memory      systemd cgroup memory of the tool's units (MemoryCurrent, per-minute samples; includes page cache, so it is
              an upper bound on resident memory): median and max of the day; MemoryPeak as reported by systemd
  cpu_s       CPU seconds used by the tool's units that day (sum of increases of CPUUsageNSec between samples)
  bans        `ban` events of the tool (live decisions; fail2ban also logs unbans, CrowdSec bans expire after 4 h)
  traffic     sessions, sessions with a login attempt, pre-auth connection-seconds, SYNs (own traffic excluded,
              including any source that logged in successfully: synth.tag_own_logins)
Validation: results/<run>/l2/replay_vs_live_<vm>_phase<k>.json (analysis/l2_replay_live.py, run under WSL).
Writes results/findings_l2.json (headline fields named).
"""

import json
import statistics as st
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(sys.argv[1] if len(sys.argv) > 1 else ".").resolve()
sys.path.insert(0, str(ROOT / "bench" / "replay"))
import penalties  # noqa: E402
import synth  # noqa: E402

VMS = ("oci-micro-a", "oci-micro-b")
RUN = {vm: f"2026-10-21_{vm}_ban-tools" for vm in VMS}
UNITS = {"fail2ban": ["fail2ban.service"], "crowdsec": ["crowdsec.service", "crowdsec-firewall-bouncer.service"]}
DAYS = {**{f"2026-10-{d}": {"oci-micro-a": "fail2ban", "oci-micro-b": "crowdsec"} for d in range(22, 26)},
        **{f"2026-10-{d}": {"oci-micro-a": "crowdsec", "oci-micro-b": "fail2ban"} for d in range(27, 31)}}
PREDICTION = {   # prediction.md (2026-09-29, before any run)
    "fail2ban_memory_mb": {"predicted": "30-60 MB (RSS, steady state)", "falsified_if": "above 100 MB"},
    "crowdsec_bouncer_memory_mb": {"predicted": "120-220 MB (about 3-5x fail2ban)", "falsified_if": "below 2x fail2ban"},
}


def jl(p):
    return [json.loads(l) for l in Path(p).read_text().splitlines() if l.strip()]


def bounds(day):
    t0 = datetime.fromisoformat(day).replace(tzinfo=timezone.utc).timestamp()
    return t0, t0 + 86400


def med(xs):
    xs = [x for x in xs if x is not None]
    return round(st.median(xs), 3) if xs else None


def summary(xs):
    xs = [x for x in xs if x is not None]
    return {"median": round(st.median(xs), 3), "min": round(min(xs), 3), "max": round(max(xs), 3), "n": len(xs)}


def resources(stats, tool, t0, t1):
    rows = [s for s in stats if t0 <= s["t"] < t1]
    mem, peak, cpu = [], [], 0
    last = {}
    for s in rows:
        total, ok = 0, True
        for u in UNITS[tool]:
            v = s["units"].get(u, {})
            m, c = v.get("MemoryCurrent"), v.get("CPUUsageNSec")
            if not isinstance(m, int) or not isinstance(c, int):
                ok = False
                continue
            total += m
            if u in last and c >= last[u]:
                cpu += c - last[u]
            last[u] = c
            if isinstance(v.get("MemoryPeak"), int):
                peak.append((u, v["MemoryPeak"]))
        if ok:
            mem.append(total / 2**20)
    peaks = {}
    for u, p in peak:
        peaks[u] = max(peaks.get(u, 0), p)
    return {"memory_mb_median": med(mem), "memory_mb_max": round(max(mem), 1) if mem else None,
            "memory_peak_mb": round(sum(peaks.values()) / 2**20, 1) if peaks else None,
            "cpu_s": round(cpu / 1e9, 1), "minutes_sampled": len(mem), "minutes_expected": 1440}


def traffic(ev):
    sess = {}
    for e in sorted(ev, key=lambda x: x["t"]):
        if e.get("own") or "src" not in e:
            continue
        pk = (e["src"], e.get("sport"))
        if e["ev"] == "session-open":
            sess[pk + (sum(1 for k in sess if k[:2] == pk) + 1,)] = {"att": False, "dur": None}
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
            "syn": sum(1 for e in ev if e["ev"] == "syn" and not e.get("own") and "src" in e)}


def main():
    events = {vm: synth.tag_own_logins(jl(ROOT / "results" / RUN[vm] / "events.jsonl")) for vm in VMS}
    stats = {vm: jl(ROOT / "results" / RUN[vm] / "stats.jsonl") for vm in VMS}
    per = {}
    for day, arms in DAYS.items():
        t0, t1 = bounds(day)
        for vm in VMS:
            tool = arms[vm]
            ev = [e for e in events[vm] if t0 <= e["t"] < t1]
            if {e["arm"] for e in ev} != {tool}:
                sys.exit(f"{vm} {day}: arms {({e['arm'] for e in ev})}, expected {tool}")
            bans = [e for e in ev if e["ev"] == "ban" and e.get("tool") == tool]
            per[f"{vm} {day}"] = {"tool": tool, **resources(stats[vm], tool, t0, t1), **traffic(ev),
                                  "bans": len(bans), "banned_sources": len({e["src"] for e in bans}),
                                  "bans_of_own_ips": sum(1 for e in bans if e.get("own"))}
    by_tool = {}
    for tool in UNITS:
        rows = [v for v in per.values() if v["tool"] == tool]
        by_tool[tool] = {k: summary(r[k] for r in rows) for k in ("memory_mb_median", "memory_mb_max", "memory_peak_mb",
                                                                   "cpu_s", "bans", "banned_sources", "sessions",
                                                                   "attempts", "preauth_s", "syn")}
    pairs = {}
    for m in ("sessions", "attempts", "preauth_s", "syn"):
        r = {}
        for day, arms in DAYS.items():
            f, c = [per[f"{vm} {day}"][m] for vm in sorted(VMS, key=lambda v: arms[v] != "fail2ban")]
            r[day] = round(c / f - 1, 4) if f else None
        pairs[m] = {"per_day_crowdsec_vs_fail2ban": r, "summary": summary(r.values())}
    val = {}
    for p in sorted((ROOT / "results").glob("*_ban-tools/l2/replay_vs_live_*.json"), key=lambda q: q.name):
        val[p.stem.replace("replay_vs_live_", "")] = json.loads(p.read_text())
    f_mem = by_tool["fail2ban"]["memory_mb_median"]["median"]
    c_mem = by_tool["crowdsec"]["memory_mb_median"]["median"]
    headline = {
        "fail2ban_memory_mb_median": f_mem, "crowdsec_bouncer_memory_mb_median": c_mem,
        "crowdsec_to_fail2ban_memory_ratio": round(c_mem / f_mem, 2),
        "fail2ban_cpu_s_per_day_median": by_tool["fail2ban"]["cpu_s"]["median"],
        "crowdsec_bouncer_cpu_s_per_day_median": by_tool["crowdsec"]["cpu_s"]["median"],
        "fail2ban_bans_per_day_median": by_tool["fail2ban"]["bans"]["median"],
        "crowdsec_bans_per_day_median": by_tool["crowdsec"]["bans"]["median"],
        "bans_of_own_ips": sum(v["bans_of_own_ips"] for v in per.values()),
        "replay_vs_live_bans_matched": {k: [v["bans_matched"], v["bans_live"]] for k, v in val.items()},
        "replay_vs_live_sources_both": {k: [v["sources_both"], v["sources_live"]] for k, v in val.items()},
    }
    pred = {
        "fail2ban_memory_mb": PREDICTION["fail2ban_memory_mb"] | {
            "measured": by_tool["fail2ban"]["memory_mb_median"], "within_prediction": 30 <= f_mem <= 60,
            "falsified": f_mem > 100, "note": "cgroup memory incl. page cache (upper bound on RSS)"},
        "crowdsec_bouncer_memory_mb": PREDICTION["crowdsec_bouncer_memory_mb"] | {
            "measured": by_tool["crowdsec"]["memory_mb_median"], "within_prediction": 120 <= c_mem <= 220,
            "falsified": c_mem < 2 * f_mem, "note": "cgroup memory incl. page cache (upper bound on RSS)"},
    }
    out = {"measurement": "L2 fail2ban 1.1.1 vs CrowdSec v1.8.1 + nftables bouncer, live crossover",
           "runs": [RUN[vm] for vm in VMS],
           "phases": {"1": "2026-10-22..25: fail2ban on oci-micro-a, CrowdSec on oci-micro-b",
                      "2": "2026-10-27..30: swapped", "excluded": "2026-10-26 (changeover)"},
           "scope": "2 OCI VM.Standard.E2.1.Micro (1 GB), eu-frankfurt-1, IPv4, port 22, key-only sshd, "
                    "PerSourcePenalties off, tools on upstream defaults (fail2ban mode normal; CrowdSec not enrolled), "
                    "own IPs ignored/whitelisted",
           "headline": headline, "prediction": pred, "per_tool": by_tool, "per_vm_day": per,
           "same_day_crowdsec_vs_fail2ban": pairs, "replay_vs_live": val}
    (ROOT / "results" / "findings_l2.json").write_bytes((json.dumps(out, indent=1) + "\n").encode())
    print(json.dumps({"headline": headline, "prediction": {k: {"measured": v["measured"]["median"],
                      "within": v["within_prediction"], "falsified": v["falsified"]} for k, v in pred.items()}},
                     indent=1))


if __name__ == "__main__":
    main()
