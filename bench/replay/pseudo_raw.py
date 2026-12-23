#!/usr/bin/env python3
"""pseudo_raw: export a VM's real sshd journal lines for a time window, pseudonymised, for the replay fidelity check.

Runs on the VM as root (sent over ssh; not installed), using the recorder's module and HMAC key (tmpfs):
    ssh <vm> 'sudo python3 - <t0> <t1>' < pseudo_raw.py > raw_<vm>.log
Every IPv4/IPv6 address becomes "H<hash16>" (the same hash the recorder writes as `src`); usernames outside the
published generic list become "other"; lines of the owner's own sessions are dropped. Output format matches
synth.py (ISO time, host "vm", comm[pid]: message), so both go through the replay tools identically.
"""

import importlib.util
import ipaddress
import json
import re
import subprocess
import sys
from datetime import datetime, timezone

spec = importlib.util.spec_from_file_location("ex", "/opt/benchwerk/exposure.py")
ex = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ex)

t0, t1 = float(sys.argv[1]), float(sys.argv[2])
cfg = ex.load_config()
own = set(ex.exempt_ips(cfg))
key = ex.KEY_FILE.read_bytes().strip()
rec = ex.Recorder(cfg, key)                      # only for .h() (the recorder's own hashing)

# username positions only ("for" only after Failed/Accepted/Postponed <method>: "Timeout ... for connection from"
# must stay intact)
USER_RX = re.compile(r"(?P<pre>\b(?:Invalid user|invalid user|authenticating user|Disconnected from user|"
                     r"(?:Failed|Accepted|Postponed) \S+ for(?: invalid user)?)) (?P<u>\S*)(?P<post> (?:from )?)")


def hash_ip(m):
    """Replace only real addresses: "port 5555:11:" also matches the loose IPv6 pattern and must stay as it is."""
    s = m.group(0)
    try:
        ipaddress.ip_address(s)
    except ValueError:
        return s
    return "H" + rec.h(s)


def bucket(m):
    u = m["u"]
    return f"{m['pre']} {u if u in ex.USER_BUCKETS or u == '' else 'other'}{m['post']}"


since = datetime.fromtimestamp(t0, timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
p = subprocess.Popen(["journalctl", "-o", "json", "--since", since, "_COMM=sshd", "+", "_COMM=sshd-session", "+",
                      "_COMM=sshd-auth"], stdout=subprocess.PIPE, text=True)
own_pids = set()
for line in p.stdout:
    e = json.loads(line)
    t = int(e["__REALTIME_TIMESTAMP"]) / 1e6
    if t >= t1:
        break
    if t < t0:
        continue
    msg = e.get("MESSAGE")
    if isinstance(msg, list):
        msg = bytes(msg).decode("utf-8", "replace")
    if not msg:
        continue
    pid = e.get("_PID")
    if any(ip in msg for ip in own):
        if e.get("_COMM") == "sshd":                 # the listener serves every connection: drop only this line
            continue
        own_pids.add(pid)                            # a session process of ours: drop all its lines
    if pid in own_pids:
        continue
    msg = ex.IP_ANY.sub(hash_ip, msg)
    msg = USER_RX.sub(bucket, msg)
    ts = datetime.fromtimestamp(t, timezone.utc).isoformat(timespec="microseconds")
    print(f"{ts} vm {e.get('_COMM')}[{pid}]: {msg}")
