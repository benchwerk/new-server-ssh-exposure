#!/usr/bin/env python3
"""cut_run: freeze one VM's data for one round into an immutable run folder results/<date>_<vm>_<experiment>/.

    python bench/cut_run.py --vm oci-micro-a --round M1 --experiment first-contact --date 2026-09-29 \
        --cycles results/_live/m1_cycles.jsonl

Copies from the latest pull in results/_live/<vm>/:
  events.jsonl   every event of that VM with that round label, in time order (hashed sources, no raw IPs)
  stats.jsonl    per-minute resource stats with that round label
  env/           environment snapshots taken during the round, plus the last one before it
  cycles.jsonl   (optional) that VM's records from a cycle log (M1)
  run.json       window, counts, recorder tool versions, harness pointer, sha256 of every file
Refuses to write into an existing folder: results are never edited; a new cut is a new folder.
"""

import argparse
import hashlib
import json
import re
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path

STUDY = Path(__file__).resolve().parent.parent
RAW_IP = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def jl(path):
    return [json.loads(l) for l in Path(path).read_text().splitlines() if l.strip()]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--vm", required=True)
    ap.add_argument("--round", required=True)
    ap.add_argument("--experiment", required=True)
    ap.add_argument("--date", required=True, help="run start date (UTC), YYYY-MM-DD")
    ap.add_argument("--cycles")
    ap.add_argument("--harness", default="bench/", help="where the harness that recorded this round lives")
    a = ap.parse_args()

    live = STUDY / "results" / "_live" / a.vm
    out = STUDY / "results" / f"{a.date}_{a.vm}_{a.experiment}"
    if out.exists():
        sys.exit(f"{out} exists; results are never overwritten")

    events = sorted((e for f in sorted((live / "events").glob("*.jsonl")) for e in jl(f)
                     if e.get("round") == a.round and e.get("vm") == a.vm), key=lambda e: e["t"])
    if not events:
        sys.exit("no events with that round label")
    t0, t1 = events[0]["t"], events[-1]["t"]
    stats = sorted((s for f in sorted((live / "stats").glob("*.jsonl")) for s in jl(f)
                    if s.get("round") == a.round), key=lambda s: s["t"])

    def snap_time(p):
        return datetime.strptime(p.name[:18], "%Y-%m-%dT%H%M%SZ").replace(tzinfo=timezone.utc).timestamp()

    snaps = sorted((live / "env").glob("*.json"), key=snap_time)
    chosen = [p for p in snaps if t0 <= snap_time(p) <= t1]
    before = [p for p in snaps if snap_time(p) < t0]
    if before:
        chosen.insert(0, before[-1])

    out.mkdir(parents=True)
    (out / "env").mkdir()
    (out / "events.jsonl").write_text("".join(json.dumps(e, separators=(",", ":")) + "\n" for e in events))
    (out / "stats.jsonl").write_text("".join(json.dumps(s, separators=(",", ":")) + "\n" for s in stats))
    for p in chosen:
        shutil.copy2(p, out / "env" / p.name)
    if a.cycles:
        cyc = [c for c in jl(a.cycles) if c.get("vm") == a.vm]
        (out / "cycles.jsonl").write_text("".join(json.dumps(c) + "\n" for c in cyc))

    files = sorted(p for p in out.rglob("*") if p.is_file())
    for p in files:                                  # privacy guard: nothing that looks like a raw IPv4 outside env
        if p.parent.name != "env" and RAW_IP.search(p.read_text()):
            shutil.rmtree(out)
            sys.exit(f"raw IPv4 found in {p.name}; run folder not created")
    run = {
        "run": out.name, "vm": a.vm, "round": a.round, "experiment": a.experiment,
        "window_utc": [datetime.fromtimestamp(t, timezone.utc).isoformat() for t in (t0, t1)],
        "events": len(events), "stats_minutes": len(stats), "env_snapshots": [p.name for p in chosen],
        "recorder_versions": sorted({e.get("tool") for e in events if e["ev"] == "recorder-start"} - {None}),
        "harness": a.harness,
        "cut_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "sha256": {str(p.relative_to(out)).replace("\\", "/"): hashlib.sha256(p.read_bytes()).hexdigest()
                   for p in files},
    }
    (out / "run.json").write_text(json.dumps(run, indent=1) + "\n")
    print(json.dumps({k: v for k, v in run.items() if k != "sha256"}, indent=1))


if __name__ == "__main__":
    main()
