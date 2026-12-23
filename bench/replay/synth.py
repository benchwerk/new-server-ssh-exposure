#!/usr/bin/env python3
"""synth: rebuild sshd log lines (OpenSSH 10.2p1, rsyslog ISO format) from recorded events, for replay.

The recorder keeps hashed events, not raw lines, so fail2ban and CrowdSec (which read raw sshd lines) are fed lines
rebuilt from events. Each hashed source gets a stand-in IPv4 from 100.64.0.0/10 (not a private range: CrowdSec
whitelists private ranges by default), assigned from one shared table in sorted order of the hashes, so there are no
collisions and every run is identical. Each session gets a stand-in process id, because fail2ban's sshd filter links
lines of one session through the sshd-session pid.

How faithful the rebuilt lines are is checked, not assumed: `pseudo_raw.py` exports the VM's real journal with every IP
replaced by the same hash, and both versions go through the same tools (`compare` in replay.py).

Usage (library):  table = StandIn(hashes); lines = list(synth_lines(events, table, host="vm"))
"""

import hashlib
import ipaddress
import json
from datetime import datetime, timezone
from pathlib import Path

NET = ipaddress.ip_network("100.64.0.0/10")
LISTENER_PID = 1000          # the sshd listener's lines (timeouts, penalty drops)
LOCAL = "192.0.2.10"         # stand-in for the VM's own private address (TEST-NET-1)


class StandIn:
    """hash16 -> stand-in IPv4, assigned in sorted order of all hashes (collision-free, deterministic)."""

    def __init__(self, hashes):
        self.map = {h: str(NET.network_address + 1 + i) for i, h in enumerate(sorted(set(hashes)))}
        if len(self.map) >= NET.num_addresses - 2:
            raise ValueError("too many sources for the stand-in range")

    def __getitem__(self, h):
        return self.map[h]


def session_pid(src, sport):
    """Stable stand-in pid for one session (src hash, source port)."""
    return 2000 + int(hashlib.sha256(f"{src}:{sport}".encode()).hexdigest()[:7], 16) % 4_000_000


def iso(t):
    return datetime.fromtimestamp(t, timezone.utc).isoformat(timespec="microseconds")


def user_of(e):
    u = e.get("user")
    return "other" if u in (None, "other") else (u or "")


def message(e, ip, invalid=False):
    """The sshd message for one event, in OpenSSH 10.2p1 wording (LogLevel VERBOSE). None if not rebuildable.
    `invalid`: the session logged "Invalid user" earlier (decides "invalid user" vs "authenticating user")."""
    ev, p, u = e["ev"], e.get("sport"), user_of(e)
    if ev == "session-open":
        return f'Connection from {ip} port {p} on {LOCAL} port {e.get("dport", 22)} rdomain ""'
    if ev == "invalid-user":
        return f"Invalid user {u} from {ip} port {p}"
    if ev == "auth-fail":
        who = f"invalid user {u}" if u == "other" else u
        return f"Failed {e.get('method', 'none')} for {who} from {ip} port {p} ssh2"
    if ev == "login-ok":
        return f"Accepted {e.get('method', 'publickey')} for {u} from {ip} port {p} ssh2"
    if ev == "preauth-close":
        # v0.2.3+ events keep the wording ("how", "ua"); older events: "closed", and invalid/authenticating inferred
        ua = e.get("ua") or ("invalid" if invalid else "authenticating")
        who = f"{ua} user {u} " if "user" in e else ""
        verb = {"closed": "Connection closed by", "disconnected": "Disconnected from",
                "reset": "Connection reset by"}[e.get("how", "closed")]
        return f"{verb} {who}{ip} port {p} [preauth]"
    if ev == "client-disconnect":
        return f"Received disconnect from {ip} port {p}:{e.get('code', '11')}: {e.get('msg', '')} [preauth]"
    if ev == "kex-fail":
        return f"Unable to negotiate with {ip} port {p}: no matching {e.get('what', 'key exchange method')} found. " \
               f"Their offer: <omitted> [preauth]"
    if ev == "banner-fail":
        return f"banner exchange: Connection from {ip} port {p}: {e.get('msg', 'invalid format')}"
    if ev == "grace-timeout":
        return f"Timeout before authentication for connection from {ip} to {LOCAL}, pid = {session_pid(e['src'], p)}"
    if ev == "ident-closed":
        return f"kex_exchange_identification: {e.get('msg', 'Connection closed by remote host')}"
    if ev == "read-error":
        return f"Read error from remote host {ip} port {p}: {e.get('msg', 'Connection reset by peer')}"
    if ev == "conn-reset":
        return f"Connection reset by {ip} port {p}"
    if ev == "fatal":
        return f"ssh_dispatch_run_fatal: Connection from {ip} port {p}: {e.get('msg', '')}"
    if ev == "session-close":
        return f"Connection closed by {ip} port {p}"
    if ev == "penalty-drop":
        r = e.get("reason", "")
        return f"drop connection #0 from [{ip}]:{p} on [{LOCAL}]:22 " +             (r if r == "too many penalised addresses" else f"penalty: {r}")
    if ev == "maxstartups-drop":                       # 10.2 wording (sshd.c drop_connection)
        return f"drop connection #0 from [{ip}]:{p} on [{LOCAL}]:22 Maxstartups"
    if ev == "maxauth":                                # recorded from v0.2.4
        who = f"invalid user {u}" if e.get("ua") == "invalid" else u
        return f"error: maximum authentication attempts exceeded for {who} from {ip} port {p} ssh2 [preauth]"
    if ev == "maxauth-close":                          # recorded from v0.2.4; the session's last line
        ua = e.get("ua") or ("invalid" if invalid else "authenticating")
        return f"Disconnecting {ua} user {u} {ip} port {p}: Too many authentication failures [preauth]"
    return None


def synth_lines(events, table, host="vm"):
    """Yield (t, src_hash, line) for every rebuildable, non-own sshd event, in time order."""
    invalid = set()                                    # sessions that logged "Invalid user"
    for e in sorted(events, key=lambda x: x["t"]):
        if e.get("own") or "src" not in e or e["ev"] in ("syn", "egress-drop", "other"):
            continue
        key = (e["src"], e.get("sport"))
        if e["ev"] == "invalid-user":
            invalid.add(key)
        msg = message(e, table[e["src"]], key in invalid)
        if msg is None:
            continue
        listener = e["ev"] in ("grace-timeout", "penalty-drop", "maxstartups-drop")
        comm, pid = ("sshd", LISTENER_PID) if listener else ("sshd-session", session_pid(e["src"], e.get("sport")))
        yield e["t"], e["src"], f"{iso(e['t'])} {host} {comm}[{pid}]: {msg}"


def load_events(paths, t0=None, t1=None):
    """Events in [t0, t1). A source that logged in successfully is ours: the servers are key-only and hold one key
    (`check`: "one authorized key"), so no other party can log in. All its events are tagged own, which covers our
    laptop after its public IP changed and left the exempt list (2026-10-13 onwards; editorial log 2026-10-18)."""
    out = []
    for p in paths:
        for l in Path(p).read_text().splitlines():
            if l.strip():
                e = json.loads(l)
                if (t0 is None or e["t"] >= t0) and (t1 is None or e["t"] < t1):
                    out.append(e)
    return tag_own_logins(out)


def tag_own_logins(events):
    """Tag every event of a source that logged in successfully as own (see load_events). Returns the events."""
    ours = {e["src"] for e in events if e["ev"] == "login-ok" and not e.get("own") and "src" in e}
    for e in events:
        if e.get("src") in ours:
            e["own"] = True
    return events
