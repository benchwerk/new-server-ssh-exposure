#!/usr/bin/env python3
"""L5, OpenSSH 10.2 default algorithms vs a modern-only set (live crossover).

    python analysis/l5_algorithms.py .

Design (methodology.md, editorial log 2026-11-29 / 2026-12-05): phase 1 = UTC days 2026-11-30..12-03 (`modern` on
oci-micro-a, `port22` = defaults on oci-micro-b); 2026-12-04 is an extra phase-1 day (the swap ran a day late), reported
as a sensitivity day, not in the 4+4 design; changeover 2026-12-05 (excluded); phase 2 = 2026-12-06..09 (swapped).
8 same-day pairs. Both arms: sshd on :22 for everyone, key-only, PerSourcePenalties off, no ban tool.

Per VM-day, from results/2026-11-29_<vm>_algorithms/ (recorder v0.2.10, round L5), other sources only. A session is
keyed like l1_penalties.py / replay.py (source, source port, n-th open):
  sessions         sshd sessions opened by other sources
  kex_fail         sessions that ended in "Unable to negotiate ... no matching <what> found"
  kex_fail_share   kex_fail / sessions                                       <- primary metric
  kex_fail_what    kex_fail split by what did not match (key exchange method, host key type, cipher, MAC)
  attempts         sessions reaching auth (invalid user, failed auth, max auth, or a close while authenticating)
  attempts_share   attempts / sessions
  fatal_mac        "message authentication code incorrect" fatals (counted, not part of the primary metric)
  syn              SYNs to :22
Writes results/findings_l5.json (headline fields named).
"""

import json
import statistics as st
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(sys.argv[1] if len(sys.argv) > 1 else ".").resolve()
sys.path.insert(0, str(ROOT / "bench" / "replay"))
import synth  # noqa: E402

VMS = ("oci-micro-a", "oci-micro-b")
RUN = {vm: f"2026-11-29_{vm}_algorithms" for vm in VMS}
PHASE = {**{d: "oci-micro-a" for d in ("2026-11-30", "2026-12-01", "2026-12-02", "2026-12-03")},  # day -> modern VM
         **{d: "oci-micro-b" for d in ("2026-12-06", "2026-12-07", "2026-12-08", "2026-12-09")}}
EXTRA = {"2026-12-04": "oci-micro-a"}
ATTEMPT = ("invalid-user", "auth-fail", "maxauth")
PREDICTION = {   # prediction.md (2026-09-29, before any run)
    "kex_fail_share_modern": {"predicted": "5-25% of sessions fail key exchange with modern-only algorithms",
                              "falsified_if": "above 50% or under 1%"},
}


def jl(p):
    return [json.loads(l) for l in Path(p).read_text().splitlines() if l.strip()]


def ts(day):
    return datetime.fromisoformat(day).replace(tzinfo=timezone.utc).timestamp()


def summary(xs):
    xs = [x for x in xs if x is not None]
    return {"median": round(st.median(xs), 4), "min": round(min(xs), 4), "max": round(max(xs), 4), "n": len(xs)} \
        if xs else None


def day_metrics(ev, arm):
    sess = {}
    for e in sorted(ev, key=lambda x: x["t"]):
        if e.get("own") or "src" not in e:
            continue
        pk = (e["src"], e.get("sport"))
        if e["ev"] == "session-open":
            n = sum(1 for k in sess if k[:2] == pk) + 1
            sess[pk + (n,)] = {"att": False, "kex": None, "src": e["src"]}
            continue
        ks = [k for k in sess if k[:2] == pk]
        if not ks:
            continue
        s = sess[max(ks, key=lambda k: k[2])]
        if e["ev"] in ATTEMPT or (e["ev"] == "preauth-close" and "user" in e):
            s["att"] = True
        if e["ev"] == "kex-fail" and s["kex"] is None:
            s["kex"] = e.get("what", "?")
    o = [e for e in ev if not e.get("own") and "src" in e]
    n = len(sess)
    kex = [v["kex"] for v in sess.values() if v["kex"] is not None]
    att = sum(v["att"] for v in sess.values())
    return {"arm": arm, "sessions": n, "kex_fail": len(kex),
            "kex_fail_share": round(len(kex) / n, 5) if n else None,
            "kex_fail_what": dict(sorted(Counter(kex).items())),
            "kex_fail_events_unkeyed": sum(1 for e in o if e["ev"] == "kex-fail") - len(kex),
            "attempts": att, "attempts_share": round(att / n, 5) if n else None,
            "fatal_mac": sum(1 for e in o if e["ev"] == "fatal" and "message authentication code" in e.get("msg", "")),
            "syn": sum(1 for e in o if e["ev"] == "syn" and e.get("dport") == 22),
            "sources": len({v["src"] for v in sess.values()}),
            "kex_fail_sources": len({v["src"] for v in sess.values() if v["kex"] is not None}),
            "kex_fail_top_source_sessions": max(Counter(v["src"] for v in sess.values() if v["kex"]).values(), default=0),
            "_src": {v["src"] for v in sess.values()}, "_kex_src": {v["src"] for v in sess.values() if v["kex"]}}


def main():
    events = {vm: synth.tag_own_logins(jl(ROOT / "results" / RUN[vm] / "events.jsonl")) for vm in VMS}
    per, extra = {}, {}
    for days, sink in ((PHASE, per), (EXTRA, extra)):
        for day, mod in days.items():
            t0 = ts(day)
            for vm in VMS:
                arm = "modern" if vm == mod else "port22"
                ev = [e for e in events[vm] if t0 <= e["t"] < t0 + 86400]
                arms = {e["arm"] for e in ev}
                if arms != {arm}:
                    sys.exit(f"{vm} {day}: arms {arms}, expected {arm}")
                sink[f"{vm} {day}"] = day_metrics(ev, arm)

    metrics = ("sessions", "kex_fail", "kex_fail_share", "attempts", "attempts_share", "syn", "sources", "fatal_mac")
    by_arm = {a: {m: summary(v[m] for v in per.values() if v["arm"] == a) for m in metrics}
              for a in ("modern", "port22")}
    pooled = {}
    for a in ("modern", "port22"):
        days = [v for v in per.values() if v["arm"] == a]
        s, k, t = sum(v["sessions"] for v in days), sum(v["kex_fail"] for v in days), sum(v["attempts"] for v in days)
        what = Counter()
        for v in days:
            what.update(v["kex_fail_what"])
        src = set().union(*(v["_src"] for v in days))
        ksrc = set().union(*(v["_kex_src"] for v in days))
        pooled[a] = {"sources": len(src), "kex_fail_sources": len(ksrc),
                     "kex_fail_source_share": round(len(ksrc) / len(src), 5),
                     "kex_fail_top_source_day_max": max(v["kex_fail_top_source_sessions"] for v in days),
                     "sessions": s, "kex_fail": k, "kex_fail_share": round(k / s, 5), "attempts": t,
                     "attempts_share": round(t / s, 5), "kex_fail_what": dict(sorted(what.items()))}

    pairs = {}
    for m, kind in (("kex_fail_share", "diff"), ("attempts_share", "diff"), ("sessions", "ratio"), ("syn", "ratio")):
        r = {}
        for day, mod in PHASE.items():
            dflt = [v for v in VMS if v != mod][0]
            a, b = per[f"{mod} {day}"][m], per[f"{dflt} {day}"][m]
            r[day] = round(a - b, 5) if kind == "diff" else (round(a / b - 1, 4) if b else None)
        pairs[m] = {"per_day_modern_vs_port22": r, "kind": "modern minus port22 (share points)" if kind == "diff"
                    else "modern / port22 - 1", "summary": summary(r.values())}

    for d in (per, extra):
        for v in d.values():
            v.pop("_src"), v.pop("_kex_src")
    med = by_arm["modern"]["kex_fail_share"]["median"]
    headline = {
        "kex_fail_share_modern_median_day": med,
        "kex_fail_share_port22_median_day": by_arm["port22"]["kex_fail_share"]["median"],
        "kex_fail_share_modern_pooled": pooled["modern"]["kex_fail_share"],
        "kex_fail_share_port22_pooled": pooled["port22"]["kex_fail_share"],
        "kex_fail_source_share_modern_pooled": pooled["modern"]["kex_fail_source_share"],
        "kex_fail_source_share_port22_pooled": pooled["port22"]["kex_fail_source_share"],
        "kex_fail_share_modern_minus_port22_median_pair": pairs["kex_fail_share"]["summary"]["median"],
        "attempts_share_modern_median_day": by_arm["modern"]["attempts_share"]["median"],
        "attempts_share_port22_median_day": by_arm["port22"]["attempts_share"]["median"],
        "sessions_per_day_modern_median": by_arm["modern"]["sessions"]["median"],
        "sessions_per_day_port22_median": by_arm["port22"]["sessions"]["median"],
    }
    pred = {"kex_fail_share_modern": PREDICTION["kex_fail_share_modern"] | {
        "measured": {"median_day": med, "pooled": pooled["modern"]["kex_fail_share"],
                     "per_day": by_arm["modern"]["kex_fail_share"]},
        "within_prediction": 0.05 <= med <= 0.25, "falsified": med > 0.50 or med < 0.01}}
    out = {"measurement": "L5 OpenSSH 10.2 default algorithms vs modern-only KEX/ciphers/MACs/host keys, live crossover",
           "runs": [RUN[vm] for vm in VMS],
           "phases": {"1": "2026-11-30..12-03: modern on oci-micro-a, port22 (defaults) on oci-micro-b",
                      "2": "2026-12-06..09: swapped", "excluded": "2026-12-05 (changeover)",
                      "sensitivity": "2026-12-04 (extra phase-1 day, swap ran a day late), in extra_days only"},
           "modern_set": {"KexAlgorithms": "mlkem768x25519-sha256,sntrup761x25519-sha512,"
                                           "sntrup761x25519-sha512@openssh.com,curve25519-sha256,"
                                           "curve25519-sha256@libssh.org",
                          "Ciphers": "chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com",
                          "MACs": "hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com",
                          "HostKeyAlgorithms": "ssh-ed25519"},
           "scope": "2 OCI VM.Standard.E2.1.Micro (1 GB), eu-frankfurt-1, IPv4, OpenSSH 10.2 key-only on :22 open to "
                    "all, PerSourcePenalties off, no ban tool",
           "headline": headline, "prediction": pred, "per_arm": by_arm, "pooled": pooled,
           "same_day_modern_vs_port22": pairs, "per_vm_day": per, "extra_days": extra}
    (ROOT / "results" / "findings_l5.json").write_bytes((json.dumps(out, indent=1) + "\n").encode())
    print(json.dumps({"headline": headline, "pooled": pooled, "prediction": {k: {"within": v["within_prediction"],
                      "falsified": v["falsified"]} for k, v in pred.items()}}, indent=1))


if __name__ == "__main__":
    main()
