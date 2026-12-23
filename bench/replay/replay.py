#!/usr/bin/env python3
"""replay: run recorded SSH traffic through defences, offline (measurement R1). Runs on x86-laptop under WSL Ubuntu.

  f2b      fail2ban 1.1.1's own filter code (config/filter.d/sshd.conf, chosen mode) and its own FailManager, driven
           line by line with the log's timestamps (MyTime.setTime: the injected clock). A ban starts when fail2ban
           hands a ticket to the jail; while a source is banned its lines are not fed on (a real ban would have blocked
           them) and its new sessions are counted as refused.
  compare  the same tool on rebuilt lines (synth.py, from events) and on the VM's real journal (pseudo_raw.py):
           the fidelity check. Replay results are publishable only where the two agree.

What replay can and cannot say: it measures what a defence WOULD have refused on identical traffic. It cannot show
how bots react to being refused (fewer retries, other ports); live rounds measure that.

Environment: FAIL2BAN_SRC=/opt/bw-replay/fail2ban-1.1.1 (sha256 of the release archive recorded in the output).
"""

import argparse
import json
import os
import re
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import synth  # noqa: E402

F2B_SRC = os.environ.get("FAIL2BAN_SRC", "/opt/bw-replay/fail2ban-1.1.1")
HTOK = re.compile(r"H([0-9a-f]{16})")
TS = re.compile(r"^(\S+) ")
OPEN = re.compile(r"sshd-session\[\d+\]: Connection from (\S+) port (\d+) on ")

# fail2ban jail.conf defaults (1.1.1) and the like-for-like "matched" configuration (harness_plan.md §5.3)
F2B_CONFIGS = {
    "defaults": {"maxretry": 5, "findtime": 600, "bantime": 600},
    "matched": {"maxretry": 5, "findtime": 600, "bantime": 4 * 3600},   # ban length matched to CrowdSec's default
}


def f2b_modules():
    sys.path.insert(0, F2B_SRC)
    from fail2ban.client.filterreader import FilterReader
    from fail2ban.server.filter import Filter
    from fail2ban.server.mytime import MyTime
    from fail2ban.tests.dummyjail import DummyJail
    import fail2ban.version
    return FilterReader, Filter, MyTime, DummyJail, fail2ban.version.version


def make_filter(mode, cfg):
    """Build fail2ban's Filter exactly as its own sample tests do (tests/samplestestcase.py _readFilter)."""
    FilterReader, Filter, MyTime, DummyJail, _ = f2b_modules()
    jail = DummyJail()
    flt = Filter(jail)
    flt.active = True
    flt.setMaxRetry(cfg["maxretry"])
    flt.setFindTime(cfg["findtime"])
    fr = FilterReader("sshd", "sshd", {"mode": mode}, share_config={}, basedir=os.path.join(F2B_SRC, "config"))
    if not fr.read():
        raise RuntimeError("could not read filter.d/sshd.conf")
    fr.getOptions({})
    for opt in fr.convert():
        vals = opt[3] if opt[0] == "multi-set" else [opt[3]]
        for v in vals:
            if opt[2] == "prefregex":
                flt.prefRegex = v
            elif opt[2] == "addfailregex":
                flt.addFailRegex(v)
            elif opt[2] == "addignoreregex":
                flt.addIgnoreRegex(v)
            elif opt[2] == "maxlines":
                flt.setMaxLines(v)
            elif opt[2] == "datepattern":
                flt.setDatePattern(v)
    return flt, jail, MyTime


def run_f2b(lines, mode, cfg):
    """lines: [(t, line)] in time order, stand-in IPs. Returns bans, refused sessions and counts."""
    flt, jail, MyTime = make_filter(mode, cfg)
    ban_until, bans = {}, []
    sessions = refused = 0
    refused_keys = set()
    fed = skipped = 0
    occ = Counter()                             # (ip, port) -> sessions opened so far: a key per session
    for t, line in lines:
        MyTime.setTime(t)
        # live, the polling loop runs fail2ban's service task about every 10 s (filterpoll.py), which purges failure
        # records older than findtime; without it a stale record is rate-scaled (FailData.adjustTime) and suppresses
        # later bans. performSvc() throttles itself to 5 s of (injected) time. Found in L2, editorial log 2026-10-31.
        flt.performSvc()
        m = OPEN.search(line)
        ip = m.group(1) if m else next((w for w in re.findall(r"(?:from|by|with|\[)\s*(\d+\.\d+\.\d+\.\d+)", line)),
                                       None)
        if m:
            sessions += 1
            occ[(ip, m.group(2))] += 1
        if ip and ban_until.get(ip, 0) > t:
            skipped += 1
            if m:
                refused += 1
                refused_keys.add((ip, m.group(2), occ[(ip, m.group(2))]))
            continue
        flt.processLineAndAdd(line)
        fed += 1
        while jail.queue:
            tick = jail.queue.pop()
            bip = tick.getID()
            ban_until[bip] = t + cfg["bantime"]
            bans.append({"t": round(t, 3), "ip": bip, "failures": tick.getRetry()})
    return {"lines_fed": fed, "lines_blocked": skipped, "sessions": sessions, "sessions_refused": refused,
            "bans": bans, "refused_keys": refused_keys}


CS_ENV = os.environ.get("CROWDSEC_ENV", "/opt/bw-replay/cs/env")    # built by CrowdSec's own test_env.sh
CS_BAN_S = 4 * 3600                                                 # profiles.yaml default_ip_remediation: ban 4h


def cs_replay_once(lines, tries=3):
    """One CrowdSec replay (-dsn, log timestamps) against a local API; returns the alerts.
    Every CrowdSec command must succeed: a failed call is retried, then raises. (Until 2026-10-08 a failed call
    looked like "no alerts" and silently ended the sequential replay early; editorial log.)"""
    import subprocess
    import tempfile
    from datetime import datetime
    with tempfile.NamedTemporaryFile("w", suffix=".log", dir="/tmp", delete=False) as f:
        f.write("\n".join(l for _, l in lines) + "\n")
        path = f.name
    cs = lambda *a: subprocess.run([f"{CS_ENV}/cscli", "-c", f"{CS_ENV}/dev.yaml", *a], capture_output=True,
                                   text=True)
    try:
        for attempt in range(1, tries + 1):
            d = cs("alerts", "delete", "--all")
            r = subprocess.run([f"{CS_ENV}/crowdsec", "-c", f"{CS_ENV}/dev.yaml", "-dsn", f"file://{path}", "-type",
                                "syslog", "-no-api"], capture_output=True, text=True, cwd=CS_ENV)
            o = cs("alerts", "list", "-o", "json", "--limit", "0")
            try:
                alerts = json.loads(o.stdout) if o.returncode == 0 else None
            except ValueError:
                alerts = None
            if d.returncode == 0 and r.returncode == 0 and alerts is not None:
                break
            print(f"crowdsec replay attempt {attempt} failed (delete {d.returncode}, replay {r.returncode}, "
                  f"list {o.returncode}): {(r.stderr or o.stderr)[-300:]}", file=sys.stderr)
            wait_lapi()
        else:
            raise RuntimeError("CrowdSec replay failed after retries")
    finally:
        os.unlink(path)
    return [{"ip": a["source"]["value"], "scenario": a["scenario"],
             "t": datetime.fromisoformat(a["stop_at"].replace("Z", "+00:00")).timestamp(),
             "events": a["events_count"], "remediation": a.get("remediation") is True} for a in (alerts or [])]


def wait_lapi(timeout=90):
    """Block until the local API answers (`cscli lapi status`), instead of a fixed pause."""
    import subprocess
    import time as _t
    t_end = _t.time() + timeout
    while _t.time() < t_end:
        if subprocess.run([f"{CS_ENV}/cscli", "-c", f"{CS_ENV}/dev.yaml", "lapi", "status"],
                          capture_output=True).returncode == 0:
            return
        _t.sleep(1)
    raise RuntimeError("CrowdSec local API not reachable")


def line_ip(line):
    m = OPEN.search(line)
    if m:
        return m.group(1)
    return next(iter(re.findall(r"(?:from|by|with|\[)\s*(\d+\.\d+\.\d+\.\d+)", line)), None)


def run_cs(lines, max_iter=5000):
    """CrowdSec with bans enforced, sequentially: replay, confirm only the EARLIEST alert not covered by a confirmed
    ban, withhold that source's lines for 4 h, replay again. An alert depends only on earlier lines, and all earlier
    bans are already confirmed, so each confirmed ban is exactly what a live system would have done (a fixed-point
    iteration can oscillate: withholding lines drains CrowdSec's buckets and can remove later alerts)."""
    import subprocess
    if subprocess.run(["pgrep", "-f", f"crowdsec -c {CS_ENV}/dev.yaml"], capture_output=True).returncode == 0:
        raise RuntimeError("another CrowdSec instance is running on this environment; stop it first")
    lapi = subprocess.Popen([f"{CS_ENV}/crowdsec", "-c", f"{CS_ENV}/dev.yaml", "-no-cs"], cwd=CS_ENV,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        wait_lapi()
        bans, windows = [], {}
        banned = lambda ip, t: any(s <= t < e for s, e in windows.get(ip, ()))
        last_t = float("-inf")
        for it in range(1, max_iter + 1):
            cur = [(t, l) for t, l in lines if not banned(line_ip(l), t)]
            # only alerts CrowdSec's own profile turns into a ban: profiles.yaml default_ip_remediation filters on
            # Alert.Remediation == true (ssh-time-based-bf alerts carry none; L2 live, editorial log 2026-10-22)
            fresh = [a for a in cs_replay_once(cur) if a["remediation"] and a["t"] >= last_t
                     and not banned(a["ip"], a["t"]) and (a["ip"], a["t"]) not in {(b["ip"], b["t"]) for b in bans}]
            if not fresh:
                break
            t_min = min(a["t"] for a in fresh)
            for a in sorted(fresh, key=lambda a: (a["t"], a["ip"], a["scenario"])):
                if a["t"] == t_min and not banned(a["ip"], a["t"]):
                    bans.append(a)
                    windows.setdefault(a["ip"], []).append((a["t"], a["t"] + CS_BAN_S))
            last_t = t_min
        else:
            raise RuntimeError("CrowdSec sequential replay did not finish")
        nxt = [(t, l) for t, l in lines if not banned(line_ip(l), t)]
        refused_keys, occ = set(), Counter()
        for t, l in lines:
            if m := OPEN.search(l):
                occ[(m.group(1), m.group(2))] += 1
                if banned(m.group(1), t):
                    refused_keys.add((m.group(1), m.group(2), occ[(m.group(1), m.group(2))]))
        sessions = sum(1 for _, l in lines if OPEN.search(l))
        return {"iterations": it, "sessions": sessions, "sessions_refused": len(refused_keys),
                "lines_blocked": len(lines) - len(nxt), "bans": bans,
                "scenarios": dict(Counter(b["scenario"] for b in bans)), "refused_keys": refused_keys}
    finally:
        lapi.terminate()
        lapi.wait()


def read_raw(path, table):
    out = []
    for line in Path(path).read_text().splitlines():
        m = TS.match(line)
        if not m:
            continue
        from datetime import datetime
        t = datetime.fromisoformat(m.group(1)).timestamp()
        out.append((t, HTOK.sub(lambda h: table[h.group(1)], line)))
    return out


def cmd_compare(args):
    events = synth.load_events(args.events, args.t0, args.t1)
    raw_hashes = set()
    for p in args.raw:
        raw_hashes |= set(HTOK.findall(Path(p).read_text()))
    table = synth.StandIn({e["src"] for e in events if "src" in e} | raw_hashes)
    syn = [(t, l) for t, _, l in synth.synth_lines(events, table)]
    raw = sorted(x for p in args.raw for x in read_raw(p, table))
    raw = [x for x in raw if args.t0 <= x[0] < args.t1]
    *_, version = f2b_modules()
    rep = {"fail2ban": version, "window": [args.t0, args.t1], "lines": {"synth": len(syn), "raw": len(raw)}}
    for mode in args.modes:
        for cname in args.configs:
            r_s, r_r = run_f2b(syn, mode, F2B_CONFIGS[cname]), run_f2b(raw, mode, F2B_CONFIGS[cname])
            bs, br = {b["ip"] for b in r_s["bans"]}, {b["ip"] for b in r_r["bans"]}
            rep[f"{mode}/{cname}"] = {
                "synth": {k: v for k, v in r_s.items() if k not in ("bans", "refused_keys")} | {"bans": len(r_s["bans"])},
                "raw": {k: v for k, v in r_r.items() if k not in ("bans", "refused_keys")} | {"bans": len(r_r["bans"])},
                "banned_sources": {"both": len(bs & br), "only_synth": len(bs - br), "only_raw": len(br - bs)},
                "refused_sessions": {"both": len(r_s["refused_keys"] & r_r["refused_keys"]),
                                     "only_synth": len(r_s["refused_keys"] - r_r["refused_keys"]),
                                     "only_raw": len(r_r["refused_keys"] - r_s["refused_keys"])},
            }
    if args.crowdsec:
        c_s, c_r = run_cs(syn), run_cs(raw)
        bs, br = {b["ip"] for b in c_s["bans"]}, {b["ip"] for b in c_r["bans"]}
        rep["crowdsec/defaults"] = {
            "synth": {k: v for k, v in c_s.items() if k not in ("bans", "refused_keys")} | {"bans": len(c_s["bans"])},
            "raw": {k: v for k, v in c_r.items() if k not in ("bans", "refused_keys")} | {"bans": len(c_r["bans"])},
            "banned_sources": {"both": len(bs & br), "only_synth": len(bs - br), "only_raw": len(br - bs)},
            "refused_sessions": {"both": len(c_s["refused_keys"] & c_r["refused_keys"]),
                                 "only_synth": len(c_s["refused_keys"] - c_r["refused_keys"]),
                                 "only_raw": len(c_r["refused_keys"] - c_s["refused_keys"])},
        }
    print(json.dumps(rep, indent=1))
    if args.out:
        Path(args.out).write_text(json.dumps(rep, indent=1) + "\n")
    return 0


def session_table(events):
    """(src, sport, n) -> {"t", "attempted": a login attempt was made, "dur": pre-auth seconds (None if not closed)}.
    n counts the sessions a (src, sport) pair has opened so far: some bots reuse a source port within a day, and
    keying on (src, sport) alone merged those sessions (up to 2.2% of a VM's L0 sessions; editorial log 2026-10-08)."""
    import penalties
    s, cur = {}, {}
    for e in sorted(events, key=lambda x: x["t"]):
        if e.get("own") or "src" not in e:
            continue
        pk = (e["src"], e.get("sport"))
        if e["ev"] == "session-open":
            cur[pk] = cur.get(pk, 0) + 1
            s[pk + (cur[pk],)] = {"t": e["t"], "attempted": False, "dur": None}
            continue
        k = pk + (cur.get(pk, 0),)
        if k in s:
            if e["ev"] in ("invalid-user", "auth-fail", "maxauth") or (e["ev"] == "preauth-close" and "user" in e):
                s[k]["attempted"] = True
            if e["ev"] in penalties.CLOSING and s[k]["dur"] is None and "dur" in e:
                s[k]["dur"] = e["dur"]
    return s


def score(name, sessions, refused, triggered_sources):
    """Shares refused, by sessions, login attempts and pre-auth seconds; plus sources that never triggered."""
    tot_att = sum(1 for v in sessions.values() if v["attempted"])
    tot_sec = sum(v["dur"] or 0 for v in sessions.values())
    ref = [sessions[k] for k in refused if k in sessions]
    srcs = {k[0] for k in sessions}
    never = srcs - triggered_sources
    vol_never = sum(1 for k in sessions if k[0] in never)
    r = lambda a, b: round(a / b, 4) if b else None
    return {"defence": name, "sessions": len(sessions), "sessions_refused": len(ref),
            "sessions_refused_share": r(len(ref), len(sessions)),
            "attempts": tot_att, "attempts_refused": sum(1 for v in ref if v["attempted"]),
            "attempts_refused_share": r(sum(1 for v in ref if v["attempted"]), tot_att),
            "preauth_s": round(tot_sec, 1), "preauth_s_refused": round(sum(v["dur"] or 0 for v in ref), 1),
            "preauth_s_refused_share": r(sum(v["dur"] or 0 for v in ref), tot_sec),
            "sources": len(srcs), "sources_never_triggered": len(never),
            "sessions_from_never_triggered_share": r(vol_never, len(sessions))}


def cmd_scoreboard(args):
    """One VM-day (or any window) through every defence, on identical traffic. Deterministic: same input, same bytes."""
    import penalties
    events = synth.load_events(args.events, args.t0, args.t1)
    table = synth.StandIn({e["src"] for e in events if "src" in e})
    back = {ip: h for h, ip in table.map.items()}
    lines = [(t, l) for t, _, l in synth.synth_lines(events, table)]
    sess = session_table(events)
    to_key = lambda keys: {(back[ip], int(p), n) for ip, p, n in keys}
    out = {"window": [args.t0, args.t1], "vm": args.vm, "tool_versions": {}, "rows": []}
    out["rows"].append(score("none", sess, set(), set()))
    *_, f2b_version = f2b_modules()
    out["tool_versions"]["fail2ban"] = f2b_version
    for mode, cname in (("normal", "defaults"), ("aggressive", "defaults"), ("normal", "matched")):
        r = run_f2b(lines, mode, F2B_CONFIGS[cname])
        out["rows"].append(score(f"fail2ban {mode} {cname}", sess, to_key(r["refused_keys"]),
                                 {back[b["ip"]] for b in r["bans"]}) | {"bans": len(r["bans"])})
    if not args.no_crowdsec:
        r = run_cs(lines)
        out["tool_versions"]["crowdsec"] = "v1.8.1"
        out["rows"].append(score("crowdsec defaults", sess, to_key(r["refused_keys"]),
                                 {back[b["ip"]] for b in r["bans"]}) | {"bans": len(r["bans"]),
                                                                       "scenarios": r["scenarios"]})
    att = penalties.sessions_from_events(events)
    ref = penalties.simulate(att)
    occ, keys = Counter(), []                   # the same per-session key as session_table (attempts in open order)
    for a in att:
        if a[4] not in ("refused-live", "maxstartups"):     # those never opened a session
            occ[(a[1], a[2])] += 1
        keys.append((a[1], a[2], occ[(a[1], a[2])]))
    refk = {keys[i] for i in ref}
    out["rows"].append(score("PerSourcePenalties (simulator)", sess, refk, {k[0] for k in refk}))
    text = json.dumps(out, indent=1, sort_keys=True) + "\n"
    if args.out:
        Path(args.out).write_text(text)
    print(text)
    return 0


def main():
    ap = argparse.ArgumentParser(prog="replay")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("compare")
    s.add_argument("--events", nargs="+", required=True)
    s.add_argument("--raw", nargs="+", required=True)
    s.add_argument("--t0", type=float, required=True)
    s.add_argument("--t1", type=float, required=True)
    s.add_argument("--modes", nargs="+", default=["normal", "aggressive"])
    s.add_argument("--configs", nargs="+", default=["defaults"])
    s.add_argument("--crowdsec", action="store_true", help="also replay through CrowdSec (needs CROWDSEC_ENV)")
    s.add_argument("--out")
    s.set_defaults(f=cmd_compare)
    s = sub.add_parser("scoreboard")
    s.add_argument("--vm", required=True)
    s.add_argument("--events", nargs="+", required=True)
    s.add_argument("--t0", type=float, required=True)
    s.add_argument("--t1", type=float, required=True)
    s.add_argument("--no-crowdsec", action="store_true")
    s.add_argument("--out")
    s.set_defaults(f=cmd_scoreboard)
    args = ap.parse_args()
    sys.exit(args.f(args))


if __name__ == "__main__":
    main()
