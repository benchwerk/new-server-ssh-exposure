#!/usr/bin/env python3
"""Recorder patterns (exposure.py SSHD_PATTERNS) on OpenSSH 10.2p1 line shapes seen on the study VMs, and the round
trip: every line synth.py rebuilds must parse back to the event it came from. Addresses are documentation ranges.

    python bench/test_patterns.py
"""

import importlib.util
import sys
from pathlib import Path

HERE = Path(__file__).parent
sys.path.insert(0, str(HERE / "replay"))
spec = importlib.util.spec_from_file_location("exposure", HERE / "exposure.py")
ex = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ex)
import synth  # noqa: E402

IP = "198.51.100.7"


def parse(msg):
    for kind, rx in ex.SSHD_PATTERNS:
        m = rx.search(msg)
        if m:
            return kind, {k: v for k, v in m.groupdict().items() if v is not None}
    return "other", {}


# (line as logged, expected kind, expected fields): shapes from the 2026-10-01/06/07 journal exports
CASES = [
    (f"drop connection #11 from [{IP}]:34616 on [192.0.2.10]:22 Maxstartups", "maxstartups-drop", {"port": "34616"}),
    (f"drop connection #3 from [{IP}]:5001 on [192.0.2.10]:22 past MaxStartups", "maxstartups-drop", {}),
    (f"drop connection #2 from [{IP}]:5002 on [192.0.2.10]:22 penalty: failed authentication", "penalty-drop",
     {"reason": "failed authentication"}),
    (f"drop connection #2 from [{IP}]:5003 on [192.0.2.10]:22 too many penalised addresses", "penalty-drop",
     {"reason": "too many penalised addresses"}),
    ("PerSourcePenalties logging rate-limited: additional 17 connections dropped", "drops-unlogged",
     {"what": "PerSourcePenalties", "n": "17"}),
    ("Maxstartups logging rate-limited: additional 4 connections dropped", "drops-unlogged",
     {"what": "Maxstartups", "n": "4"}),
    (f"error: maximum authentication attempts exceeded for invalid user admin from {IP} port 11589 ssh2 [preauth]",
     "maxauth", {"ua": "invalid", "user": "admin", "port": "11589"}),
    (f"error: maximum authentication attempts exceeded for root from {IP} port 11590 ssh2 [preauth]", "maxauth",
     {"user": "root"}),
    (f"Disconnecting invalid user admin {IP} port 11589: Too many authentication failures [preauth]",
     "maxauth-close", {"ua": "invalid", "user": "admin"}),
    (f"Disconnecting authenticating user root {IP} port 11590: Too many authentication failures [preauth]",
     "maxauth-close", {"ua": "authenticating", "user": "root"}),
    (f"Disconnecting invalid user  {IP} port 11591: Too many authentication failures [preauth]", "maxauth-close",
     {"user": ""}),
    (f"srclimit_penalise: ipv4: new {IP}/32 deferred penalty of 1 seconds for penalty: connections without "
     "attempting authentication", "penalty-new", {"state": "deferred", "secs": "1",
                                                  "reason": "connections without attempting authentication"}),
    (f"srclimit_penalise: ipv4: new {IP}/32 deferred penalty of 10 seconds for penalty: exceeded LoginGraceTime",
     "penalty-new", {"secs": "10", "reason": "exceeded LoginGraceTime"}),
    (f"srclimit_penalise: ipv4: new {IP}/32 active penalty of 90 seconds for penalty: caused crash", "penalty-new",
     {"state": "active", "secs": "90"}),
    (f"srclimit_penalise: {IP}/32: activating ipv4 penalty of 16 seconds for penalty: connections without "
     "attempting authentication", "penalty-activate", {"secs": "16"}),
    (f"srclimit_penalise: ipv4 penalty table full, cannot penalise {IP}/32 for penalty: failed authentication",
     "penalty-table-full", {"reason": "failed authentication"}),
    # still deliberately unparsed (kept as templates): no address, and neither fail2ban nor CrowdSec reads them
    ("userauth_pubkey: signature algorithm ssh-rsa not in PubkeyAcceptedAlgorithms [preauth]", "other", {}),
    ("error: Protocol major versions differ: 2 vs. 1", "other", {}),
]


# live defences (v0.2.6): message text as the tools log it (fail2ban 1.1.1 actions.py; CrowdSec v1.8.1 replay logs)
BAN_CASES = [
    ("fail2ban-server", f"[sshd] Ban {IP}", {"ev": "ban", "tool": "fail2ban", "jail": "sshd"}),
    ("fail2ban-server", f"fail2ban.actions        [1234]: NOTICE  [sshd] Restore Ban {IP}",
     {"ev": "ban", "restored": True}),
    ("fail2ban-server", f"[sshd] Unban {IP}", {"ev": "unban", "tool": "fail2ban"}),
    ("fail2ban-server", f"[sshd] Found {IP} - 2026-10-21 10:00:00", None),
    ("crowdsec", f'time="2026-10-21T10:00:00Z" level=info msg="(host/crowdsec) crowdsecurity/ssh-bf by ip {IP} '
                 f'(/0) : 4h ban on Ip {IP}" module=db',
     {"ev": "ban", "tool": "crowdsec", "scenario": "crowdsecurity/ssh-bf", "dur": "4h"}),
    ("crowdsec", f"Ip {IP} performed 'crowdsecurity/ssh-bf' (6 events over 4.9s)", None),
    # tarpit (v0.2.9): endlessh-go 2026.0730.0 client/client.go via glog -logtostderr -v=1
    ("endlessh", f"I1112 10:00:00.123456    4242 client.go:75] ACCEPT host={IP} port=51234 n=3/4096",
     {"ev": "tarpit-open", "sport": 51234, "n": 3}),
    ("endlessh", f"I1112 10:00:16.623456    4242 client.go:120] CLOSE host={IP} port=51234 time=16.5 bytes=528",
     {"ev": "tarpit-close", "sport": 51234, "dur": 16.5, "bytes": 528}),
    ("endlessh", f"I1112 10:00:00.000001    4242 main.go:98] Listening on 0.0.0.0:2222", None),
]


class _Rec(ex.Recorder):
    """The real Recorder's handle(), with config and output stubbed."""

    def __init__(self):
        self.cfg, self.key, self.exempt = {"vm": "t", "round": "x", "arm": "y"}, b"k", set()
        self.sessions, self.pids, self.own_pids, self.out = {}, {}, set(), []

    def write(self, ev):
        self.out.append(ev)


def main():
    bad = 0
    for comm, msg, want in BAN_CASES:
        r = _Rec()
        r.handle(1.0, comm, msg)
        got = r.out[0] if r.out else None
        if (want is None) != (got is None) or (want and any(got.get(k) != v for k, v in want.items()))                 or (got and got.get("src") != r.h(IP)):
            bad += 1
            print(f"FAIL {comm} {msg!r}: got {got}, want {want}")
    for line, kind, fields in CASES:
        k, g = parse(line)
        if k != kind or any(g.get(f) != v for f, v in fields.items()):
            bad += 1
            print(f"FAIL {line!r}: got {k} {g}, want {kind} {fields}")
    # round trip: event -> synth line -> recorder pattern -> same kind and port
    table = synth.StandIn(["a" * 16])
    ip = table["a" * 16]
    events = [
        {"ev": "maxstartups-drop", "src": "a" * 16, "sport": 40001},
        {"ev": "penalty-drop", "src": "a" * 16, "sport": 40002, "reason": "connections without attempting authentication"},
        {"ev": "penalty-drop", "src": "a" * 16, "sport": 40003, "reason": "too many penalised addresses"},
        {"ev": "maxauth", "src": "a" * 16, "sport": 40004, "ua": "invalid", "user": "other"},
        {"ev": "maxauth", "src": "a" * 16, "sport": 40005, "user": "root"},
        {"ev": "maxauth-close", "src": "a" * 16, "sport": 40004, "ua": "invalid", "user": "other"},
    ]
    for e in events:
        msg = synth.message(e, ip)
        k, g = parse(msg)
        if k != e["ev"] or int(g.get("port", -1)) != e["sport"] or g.get("reason", e.get("reason")) != e.get("reason"):
            bad += 1
            print(f"FAIL round trip {e}: {msg!r} -> {k} {g}")
    n = len(CASES) + len(events) + len(BAN_CASES)
    print(f"{'OK' if not bad else 'FAILED'}: {n - bad}/{n} cases (recorder v{ex.TOOL_VERSION})")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
