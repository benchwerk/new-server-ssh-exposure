#!/usr/bin/env python3
"""L2: does the R1 replay reproduce the live bans? (runs under WSL with the pinned tools, like bench/replay/)

    python3 analysis/l2_replay_live.py .            -> results/<run>/l2/replay_vs_live_<vm>_phase<k>.json

For each VM and phase, the recorded events of the whole phase (4 UTC days, continuous, so ban state carries over
midnight as it did live) are rebuilt into sshd lines and run through the tool that was live on that VM in that phase:
fail2ban 1.1.1 `normal` with upstream defaults, or CrowdSec v1.8.1 defaults (bans only on alerts with remediation, as
its default profile does). The replay's bans are compared with the live `ban` events of the same window: same source
(HMAC) and ban time within TOL_S.

Built-in asymmetry, reported not hidden: once a source is banned live, its traffic is dropped at the firewall and never
reaches sshd, so the recorded events contain nothing from it until the ban ends. The replay sees the same gap. A
live ban the replay misses therefore cannot be "caught up" from later lines.
"""

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(sys.argv[1] if len(sys.argv) > 1 else ".").resolve()
sys.path.insert(0, str(ROOT / "bench" / "replay"))
import replay  # noqa: E402
import synth  # noqa: E402

TOL_S = 60
PHASES = {1: ("2026-10-22", "2026-10-26", {"oci-micro-a": "fail2ban", "oci-micro-b": "crowdsec"}),
          2: ("2026-10-27", "2026-10-31", {"oci-micro-a": "crowdsec", "oci-micro-b": "fail2ban"})}
RUN = {vm: f"2026-10-21_{vm}_ban-tools" for vm in ("oci-micro-a", "oci-micro-b")}


def ts(day):
    return datetime.fromisoformat(day).replace(tzinfo=timezone.utc).timestamp()


def match(live, rep):
    """Greedy one-to-one matching of (src, t) bans: same source, |dt| <= TOL_S, nearest first."""
    pairs = sorted(((abs(a[1] - b[1]), i, j) for i, a in enumerate(live) for j, b in enumerate(rep)
                    if a[0] == b[0] and abs(a[1] - b[1]) <= TOL_S))
    ui, uj, dts = set(), set(), []
    for d, i, j in pairs:
        if i not in ui and j not in uj:
            ui.add(i)
            uj.add(j)
            dts.append(d)
    return ui, uj, dts


def main():
    only = sys.argv[2:]                                     # optional: e.g. "oci-micro-a:1"
    for k, (d0, d1, arms) in PHASES.items():
        t0, t1 = ts(d0), ts(d1)
        for vm, tool in arms.items():
            if only and f"{vm}:{k}" not in only:
                continue
            ev = synth.load_events([ROOT / "results" / RUN[vm] / "events.jsonl"], t0, t1)
            bad = {e["arm"] for e in ev} - {tool}
            if bad:
                sys.exit(f"{vm} phase {k}: unexpected arms {bad}")
            table = synth.StandIn({e["src"] for e in ev if "src" in e})
            back = {ip: h for h, ip in table.map.items()}
            lines = [(t, l) for t, _, l in synth.synth_lines(ev, table)]
            if tool == "fail2ban":
                r = replay.run_f2b(lines, "normal", replay.F2B_CONFIGS["defaults"])
                rep = [(back[b["ip"]], b["t"]) for b in r["bans"]]
            else:
                r = replay.run_cs(lines)
                rep = [(back[b["ip"]], b["t"]) for b in r["bans"]]
            live = [(e["src"], e["t"]) for e in ev if e["ev"] == "ban" and e.get("tool") == tool and not e.get("own")
                    and not e.get("restored")]
            ui, uj, dts = match(live, rep)
            ls, rs = {s for s, _ in live}, {s for s, _ in rep}
            res = {"vm": vm, "phase": k, "tool": tool, "window": [d0, d1], "lines_rebuilt": len(lines),
                   "bans_live": len(live), "bans_replay": len(rep), "bans_matched": len(ui),
                   "bans_only_live": len(live) - len(ui), "bans_only_replay": len(rep) - len(uj),
                   "sources_live": len(ls), "sources_replay": len(rs), "sources_both": len(ls & rs),
                   "matched_abs_dt_s": {"median": sorted(dts)[len(dts) // 2] if dts else None,
                                        "max": max(dts) if dts else None},
                   "tolerance_s": TOL_S}
            if tool == "crowdsec":
                res["replay_scenarios"] = r["scenarios"]
                res["replay_iterations"] = r["iterations"]
            out_dir = ROOT / "results" / RUN[vm] / "l2"
            out_dir.mkdir(exist_ok=True)
            (out_dir / f"replay_vs_live_{vm}_phase{k}.json").write_bytes((json.dumps(res, indent=1) + "\n").encode())
            print(json.dumps(res))


if __name__ == "__main__":
    main()
