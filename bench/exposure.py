#!/usr/bin/env python3
"""exposure: measure what reaches a new server's SSH port, and what each defence changes.

Standard library only. One file, two sides:

  server (run as root on the VM, installed at /opt/benchwerk/exposure.py)
    check     safety pre-flight; prints each check, writes an environment snapshot, exit 1 on any failure
    record    follow the journal (sshd, sshd-session, kernel SYN log), write hashed events + per-minute stats;
              refuses to start unless `check` passes, and stops itself if a safety check fails later
    maint     on|off: open or close outbound HTTP/HTTPS for package updates (maintenance window)

  laptop (run from the study folder)
    keygen    create the HMAC key (outside the repository)
    deploy    copy the tool and baseline config to a VM, apply it with an automatic rollback, confirm a new login
    pushkey   put the HMAC key into the VM's tmpfs (/run), never on disk
    confirm   record a manual safety step on a VM (serial console tested, budget alert set)
    status    run `check` remotely and show the recorder's state
    pull      copy events, stats and environment snapshots into results/_live/<vm>/

Privacy: source IPs are replaced at ingest by HMAC-SHA256 (key only in RAM on the VM, and on the laptop outside the
repository). Usernames are reduced to a fixed list of generic names, anything else becomes "other". Passwords are
never logged by sshd with password authentication off, and never collected.
"""

import argparse
import datetime as dt
import hashlib
import hmac
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

TOOL_VERSION = "0.2.12"

# ---- paths on the server --------------------------------------------------------------------------------------------
ETC = Path("/etc/benchwerk")
CONFIG = ETC / "config.json"               # vm name, exempt IPs, round, arm, manual confirmations (never pulled)
NFT_FILE = ETC / "benchwerk.nft"
KEY_FILE = Path("/run/benchwerk/hmac.key")  # tmpfs: gone after a reboot, by design
DATA = Path("/var/lib/benchwerk")
EVENTS = DATA / "events"
STATS = DATA / "stats"
ENVDIR = DATA / "env"
CURSOR = DATA / "journal.cursor"
STOPPED = DATA / "STOPPED"                 # written when record stops itself; explains why

# ---- paths on the laptop --------------------------------------------------------------------------------------------
STUDY = Path(__file__).resolve().parent.parent
LAPTOP_KEY = Path.home() / ".benchwerk" / "new-server-ssh-exposure" / "hmac.key"

DATA_CAP_BYTES = 1_500_000_000             # record stops when /var/lib/benchwerk exceeds this
MIN_FREE_BYTES = 3_000_000_000

# Arms: what sshd must look like for each round's arm (checked by `check`). More arms are added per round.
ARMS = {
    "baseline": {"persourcepenalties": "no"},
    "fail2ban": {"persourcepenalties": "no"},          # round L2: fail2ban 1.1.1 running, CrowdSec stopped (v0.2.7)
    "crowdsec": {"persourcepenalties": "no"},          # round L2: CrowdSec v1.8.1 + nftables bouncer, fail2ban stopped
    "port22": {"persourcepenalties": "no"},            # round L3: sshd on :22 only (v0.2.8)
    "highport": {"persourcepenalties": "no"},          # round L3: sshd on :22 and HIGH_PORT, :22 resets all but own IPs
    "tarpit": {"persourcepenalties": "no"},            # round L4: as highport, other sources' :22 -> endlessh-go (v0.2.9)
    "allowlist": {"persourcepenalties": "no"},         # round L6: as port22; the cloud NSG admits own IPs only (v0.2.11)
    "detect": {"persourcepenalties": "no"},            # round D: as port22 + auditd running, AIDE hourly (v0.2.12, d_plan.md)
    "modern": {"persourcepenalties": "no",             # round L5: port22 + modern-only algorithms (v0.2.10, l5_plan.md)
               "kexalgorithms": "mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,"
                                "curve25519-sha256,curve25519-sha256@libssh.org",
               "ciphers": "chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com",
               "macs": "hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com",
               "hostkeyalgorithms": "ssh-ed25519"},
    "penalties-default": {"persourcepenalties": "crash:90 authfail:5 noauth:1 grace-exceeded:10 refuseconnection:10 "
                                                "max:600 min:15 max-sources4:65536 max-sources6:65536 "
                                                "overflow:permissive overflow6:permissive"},
}
HIGH_PORT = 47613                                     # L3 (l3_plan.md); named in the study repo and the video
TARPIT_PORT = 2222                                    # L4: endlessh-go listens here; other sources' :22 is redirected
ARM_UNITS = {"fail2ban": ["fail2ban.service"], "crowdsec": ["crowdsec.service", "crowdsec-firewall-bouncer.service"],
             "tarpit": ["endlessh-go.service"], "detect": ["auditd.service"]}
SSHD_REQUIRED = {"passwordauthentication": "no", "kbdinteractiveauthentication": "no", "permitrootlogin": "no",
                 "loglevel": "VERBOSE"}

# Generic usernames published with counts; every other name is stored as "other".
USER_BUCKETS = {
    "root", "admin", "administrator", "ubuntu", "debian", "centos", "ec2-user", "opc", "oracle", "user", "test",
    "guest", "pi", "postgres", "mysql", "git", "ftp", "ftpuser", "www-data", "deploy", "dev", "support", "ubnt",
    "hadoop", "jenkins", "docker", "minecraft", "steam", "nagios", "sol", "solana", "validator", "node", "es",
    "elasticsearch", "tomcat", "backup", "server", "demo", "student", "odoo", "gitlab", "kafka", "redis",
}

UNITS = ["ssh.service", "benchwerk-record.service", "rsyslog.service", "systemd-journald.service",
         "fail2ban.service", "crowdsec.service", "crowdsec-firewall-bouncer.service", "endlessh-go.service",
         "auditd.service", "osqueryd.service"]


# =====================================================================================================================
# helpers
# =====================================================================================================================

def sh(cmd, check=False, input=None, timeout=60):
    """Run a command, return (returncode, stdout). stderr is folded into stdout."""
    p = subprocess.run(cmd, input=input, capture_output=True, text=True, timeout=timeout,
                       shell=isinstance(cmd, str))
    out = (p.stdout or "") + (p.stderr or "")
    if check and p.returncode != 0:
        raise RuntimeError(f"command failed ({p.returncode}): {cmd}\n{out}")
    return p.returncode, out


def load_config():
    return json.loads(CONFIG.read_text()) if CONFIG.exists() else {}


def save_config(cfg):
    ETC.mkdir(parents=True, exist_ok=True)
    tmp = CONFIG.with_suffix(".tmp")
    tmp.write_text(json.dumps(cfg, indent=2, sort_keys=True) + "\n")
    os.chmod(tmp, 0o600)
    tmp.replace(CONFIG)


def utcnow():
    return dt.datetime.now(dt.timezone.utc)


def sha256_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def dir_bytes(p):
    total = 0
    for root, _, files in os.walk(p):
        for f in files:
            try:
                total += os.path.getsize(os.path.join(root, f))
            except OSError:
                pass
    return total


def sshd_T():
    rc, out = sh(["sshd", "-T"])
    conf = {}
    for line in out.splitlines():
        k, _, v = line.partition(" ")
        if k:
            conf[k.lower()] = v.strip()
    return rc, conf, out


def exempt_ips(cfg):
    """Our own client IPs (laptop first, then the controller): never counted, never penalised, never published."""
    return cfg.get("exempt_ips") or ([cfg["laptop_ip"]] if cfg.get("laptop_ip") else [])


def redact(text, cfg):
    """Remove our own public IPs (laptop, controller) and the VM's private addresses from text that may be published."""
    for i, ip in enumerate(exempt_ips(cfg)):
        text = text.replace(ip, f"<own-{i}>")
    return re.sub(r"\b10\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", "<vm-private>", text)


# =====================================================================================================================
# server: check
# =====================================================================================================================

def run_checks(cfg):
    """Return a list of (name, ok, detail)."""
    res = []

    def add(name, ok, detail=""):
        res.append((name, bool(ok), detail))

    add("root", os.geteuid() == 0, "")
    add("config", bool(cfg.get("vm")) and bool(exempt_ips(cfg)) and cfg.get("arm") in ARMS,
        f"vm={cfg.get('vm')} round={cfg.get('round')} arm={cfg.get('arm')}")

    rc, conf, _ = sshd_T()
    add("sshd -T runs", rc == 0, "")
    for k, want in SSHD_REQUIRED.items():
        add(f"sshd {k}", conf.get(k) == want, f"is {conf.get(k)!r}, want {want!r}")
    arm = ARMS.get(cfg.get("arm"), {})
    for k, want in arm.items():
        add(f"sshd {k} (arm)", conf.get(k) == want, f"is {conf.get(k)!r}")
    if cfg.get("arm") != "modern":                        # every other arm runs the default algorithm lists (v0.2.10)
        add("sshd default algorithms (arm)", "ecdh-sha2-nistp256" in conf.get("kexalgorithms", ""), "")
    for tool, units in ARM_UNITS.items():                 # exactly the arm's defence runs, no other (v0.2.7)
        for u in units:
            want = cfg.get("arm") == tool
            _, state = sh(["systemctl", "is-active", u])
            add(f"{u} {'running' if want else 'stopped'} (arm)", (state.strip() == "active") == want, state.strip())

    if cfg.get("arm") in ("port22", "highport", "tarpit", "modern", "allowlist", "detect"):  # L3-L5 arms: ports and the :22 rules (v0.2.8, v0.2.9)
        _, listen = sh(["ss", "-Hltn"])
        ports = {int(l.split()[3].rsplit(":", 1)[1]) for l in listen.splitlines() if l.strip()}
        high = cfg.get("arm") in ("highport", "tarpit")
        tarpit = cfg.get("arm") == "tarpit"
        add("sshd listens on :22", 22 in ports, "")
        add(f"listener on :{HIGH_PORT} {'present' if high else 'absent'} (arm)", (HIGH_PORT in ports) == high, "")
        add(f"listener on :{TARPIT_PORT} {'present' if tarpit else 'absent'} (arm)", (TARPIT_PORT in ports) == tarpit, "")
        rc, l3 = sh(["nft", "list", "table", "inet", "benchwerk_l3"])   # bench/server/bw-l3-fw.sh
        l3 = l3 if rc == 0 else ""
        add(f":22 closed-port rule {'present' if high and not tarpit else 'absent'} (arm)",
            ("tcp dport 22" in l3 and "reject" in l3) == (high and not tarpit), "")
        add(f":22 tarpit redirect {'present' if tarpit else 'absent'} (arm)",
            (f"redirect to :{TARPIT_PORT}" in l3) == tarpit, "")
        _, ipt = sh(["iptables", "-S", "INPUT"])
        add(f"iptables accepts :{HIGH_PORT} {'yes' if high else 'no'} (arm)",
            (f"--dport {HIGH_PORT} -j ACCEPT" in ipt) == high, "")
        add(f"iptables accepts :{TARPIT_PORT} {'yes' if tarpit else 'no'} (arm)",
            (f"--dport {TARPIT_PORT} -j ACCEPT" in ipt) == tarpit, "")

    keys = [l for l in Path("/home/ubuntu/.ssh/authorized_keys").read_text().splitlines()
            if l.strip() and not l.startswith("#")] if Path("/home/ubuntu/.ssh/authorized_keys").exists() else []
    add("one authorized key", len(keys) == 1, f"{len(keys)} key(s)")
    # the cloud image's stub for root (forced command "Please login as the user ubuntu") is allowed; nothing else
    rk = Path("/root/.ssh/authorized_keys")
    rlines = [l for l in rk.read_text().splitlines() if l.strip() and not l.startswith("#")] if rk.exists() else []
    add("root keys only forced-command stub", all(l.startswith("no-port-forwarding") and 'command="echo ' in l
                                                  for l in rlines), f"{len(rlines)} line(s)")

    rc, ruleset = sh(["nft", "list", "table", "inet", "benchwerk"])
    add("nft table benchwerk", rc == 0, "")
    add("egress policy drop", "hook output priority filter; policy drop;" in ruleset, "")
    add("SYN log rule", 'log prefix "bw-syn "' in ruleset, "")
    add("maintenance off", "bw-maint" not in ruleset, "outbound HTTP/HTTPS closed")

    for host, port in (("1.1.1.1", 443), ("8.8.8.8", 53), ("9.9.9.9", 80)):
        blocked = True
        try:
            s = socket.create_connection((host, port), timeout=3)
            s.close()
            blocked = False
        except OSError:
            pass
        add(f"egress blocked {host}:{port}", blocked, "")

    try:
        socket.getaddrinfo("ubuntu.com", 443)
        add("DNS works", True, "")
    except OSError as e:
        add("DNS works", False, str(e))

    add("HMAC key in tmpfs", KEY_FILE.exists() and KEY_FILE.stat().st_size >= 32
        and (KEY_FILE.stat().st_mode & 0o077) == 0, str(KEY_FILE))

    rc, out = sh(["timedatectl", "show", "-p", "NTPSynchronized", "--value"])
    add("time synchronised", out.strip() == "yes", "")
    rc, out = sh(["systemctl", "is-active", "unattended-upgrades"])
    add("unattended-upgrades stopped", out.strip() != "active", out.strip())
    add("journald cap", Path("/etc/systemd/journald.conf.d/benchwerk.conf").exists(), "")

    free = shutil.disk_usage("/").free
    add("disk free", free > MIN_FREE_BYTES, f"{free / 1e9:.1f} GB")
    used = dir_bytes(DATA) if DATA.exists() else 0
    add("data under cap", used < DATA_CAP_BYTES, f"{used / 1e6:.0f} MB of {DATA_CAP_BYTES / 1e6:.0f} MB")

    manual = cfg.get("manual", {})
    add("serial console tested (manual)", bool(manual.get("serial-console")), manual.get("serial-console") or "not yet")
    add("budget alert set (manual)", bool(manual.get("budget-alert")), manual.get("budget-alert") or "not yet")
    return res


def env_snapshot(cfg, checks):
    files = ["/usr/sbin/sshd", "/usr/lib/openssh/sshd-session", "/usr/lib/openssh/sshd-auth", "/etc/ssh/sshd_config",
             str(NFT_FILE), "/opt/benchwerk/exposure.py", "/etc/systemd/journald.conf.d/benchwerk.conf"]
    files += sorted(str(p) for p in Path("/etc/ssh/sshd_config.d").glob("*.conf"))
    hashes = {f: sha256_file(f) for f in files if os.path.exists(f)}
    _, _, sshd_t = sshd_T()
    _, sshd_v = sh(["sshd", "-V"])
    _, pkgs = sh(["dpkg-query", "-W", "-f", "${Package}\t${Version}\n"])
    _, nft = sh(["nft", "-s", "list", "table", "inet", "benchwerk"])
    _, ipt = sh(["iptables", "-S"])
    _, units = sh(["systemctl", "list-units", "--type=service", "--state=running", "--no-legend", "--plain"])
    snap = {
        "tool_version": TOOL_VERSION,
        "time_utc": utcnow().isoformat(),
        "vm": cfg.get("vm"), "round": cfg.get("round"), "arm": cfg.get("arm"),
        "os_release": Path("/etc/os-release").read_text(),
        "kernel": os.uname().release,
        "sshd_V": sshd_v.strip(),
        "sshd_T": sshd_t,
        "sha256": hashes,
        "packages_sha256": hashlib.sha256(pkgs.encode()).hexdigest(),
        "packages": pkgs,
        "nft_benchwerk": nft,
        "iptables": ipt,
        "running_units": units,
        "journald_conf": Path("/etc/systemd/journald.conf.d/benchwerk.conf").read_text()
        if Path("/etc/systemd/journald.conf.d/benchwerk.conf").exists() else "",
        "checks": [{"name": n, "ok": ok, "detail": d} for n, ok, d in checks],
    }
    return json.loads(redact(json.dumps(snap), cfg))


def cmd_check(args):
    cfg = load_config()
    checks = run_checks(cfg)
    bad = [c for c in checks if not c[1]]
    if not args.quiet:
        for n, ok, d in checks:
            print(f"{'PASS' if ok else 'FAIL'}  {n:34s} {d}")
        print(f"\n{len(checks) - len(bad)}/{len(checks)} passed" + ("" if not bad else " - NOT safe to record"))
    if os.geteuid() == 0:
        ENVDIR.mkdir(parents=True, exist_ok=True)
        snap = env_snapshot(cfg, checks)
        name = ENVDIR / f"{utcnow():%Y-%m-%dT%H%M%SZ}_{cfg.get('round')}_{cfg.get('arm')}.json"
        name.write_text(json.dumps(snap, indent=1) + "\n")
    return 1 if bad else 0


# =====================================================================================================================
# server: record
# =====================================================================================================================

IP = r"(?P<ip>[0-9a-fA-F:.]+)"
PORT = r"port (?P<port>\d+)"
# Order matters: the first match wins. Patterns are for OpenSSH 10.2p1 (Ubuntu 26.04) at LogLevel VERBOSE and are
# versioned with the tool; anything unmatched is kept as an "other" event with its template, never dropped.
SSHD_PATTERNS = [
    ("session-open", re.compile(rf"^Connection from {IP} {PORT} on \S+ port (?P<dport>\d+)")),
    ("login-ok", re.compile(rf"^Accepted (?P<method>\S+) for (?P<user>\S+) from {IP} {PORT}")),
    ("auth-fail", re.compile(rf"^Failed (?P<method>\S+) for (?:invalid user )?(?P<user>\S*) from {IP} {PORT}")),
    ("invalid-user", re.compile(rf"^Invalid user (?P<user>.*?) from {IP} {PORT}")),
    # the wording is kept ("how", "ua"): the replay rebuilds the exact line, and fail2ban's modes treat them differently
    ("preauth-close", re.compile(rf"^(?P<how>Connection closed by|Disconnected from|Connection reset by) "
                                 rf"(?:(?P<ua>invalid|authenticating) user (?P<user>.*?) )?{IP} {PORT} \[preauth\]")),
    ("client-disconnect", re.compile(rf"^Received disconnect from {IP} {PORT}:(?P<code>\d+): (?P<msg>.*?)"
                                     rf"(?: \[preauth\])?$")),
    ("kex-fail", re.compile(rf"^Unable to negotiate with {IP} {PORT}: no matching (?P<what>.+?) found")),
    ("banner-fail", re.compile(rf"^banner exchange: Connection from {IP} {PORT}: (?P<msg>.*)")),
    # logged by the listener (sshd), naming the session's process: "... from <ip> to <ip>, pid = <n>" (no port)
    ("grace-timeout", re.compile(rf"^Timeout before authentication for connection from {IP} to \S+, "
                                 rf"pid = (?P<cpid>\d+)")),
    ("grace-timeout", re.compile(rf"^Timeout before authentication for {IP} {PORT}")),
    ("fatal", re.compile(rf"^ssh_dispatch_run_fatal: Connection from {IP} {PORT}: (?P<msg>.*)")),
    # sshd.c drop_connection(): "... on [<ip>]:<port> <reason>"; reason "penalty: ..." or "too many penalised
    # addresses" (PerSourcePenalties), "Maxstartups" (10.2; older releases wrote "past MaxStartups", v0.2.3 missed it)
    ("penalty-drop", re.compile(r"^drop connection #\d+ from \[(?P<ip>[^\]]+)\]:(?P<port>\d+) on \[[^\]]+\]:"
                                r"(?P<dport>\d+) penalty: (?P<reason>.*)")),
    ("penalty-drop", re.compile(r"^drop connection #\d+ from \[(?P<ip>[^\]]+)\]:(?P<port>\d+) on \[[^\]]+\]:"
                                r"(?P<dport>\d+) (?P<reason>too many penalised addresses)$")),
    ("maxstartups-drop", re.compile(r"^drop connection #\d+ from \[(?P<ip>[^\]]+)\]:(?P<port>\d+) on \[[^\]]+\]:"
                                    r"(?P<dport>\d+) (?:past )?Max[sS]tartups$")),
    # beyond a burst sshd logs drops at DEBUG3 only and then one summary line without addresses (v0.2.4)
    ("drops-unlogged", re.compile(r"^(?P<what>PerSourcePenalties|Maxstartups) logging rate-limited: additional "
                                  r"(?P<n>\d+) connections dropped")),
    # sshd's own penalty bookkeeping (srclimit.c srclimit_penalise, v0.2.5): a new entry per source ("active" when its
    # penalty alone exceeds PerSourcePenalties min, else "deferred"), and an existing entry becoming active
    ("penalty-new", re.compile(r"^srclimit_penalise: ipv[46]: new (?P<ip>[0-9a-fA-F:.]+)/\d+ (?P<state>active|deferred) "
                               r"penalty of (?P<secs>\d+) seconds for (?:penalty: )?(?P<reason>.*)$")),
    ("penalty-activate", re.compile(r"^srclimit_penalise: (?P<ip>[0-9a-fA-F:.]+)/\d+: activating ipv[46] penalty of "
                                    r"(?P<secs>\d+) seconds for (?:penalty: )?(?P<reason>.*)$")),
    ("penalty-table-full", re.compile(r"^srclimit_penalise: ipv[46] penalty table full, cannot penalise "
                                      r"(?P<ip>[0-9a-fA-F:.]+)/\d+ for (?:penalty: )?(?P<reason>.*)$")),
    # too many authentication requests in one session; the "Disconnecting" line is the session's last (v0.2.4)
    ("maxauth", re.compile(rf"^error: maximum authentication attempts exceeded for (?:(?P<ua>invalid) user )?"
                           rf"(?P<user>.*?) from {IP} {PORT} ssh2 \[preauth\]")),
    ("maxauth-close", re.compile(rf"^Disconnecting (?P<ua>invalid|authenticating) user (?P<user>.*?) {IP} {PORT}: "
                                 rf"Too many authentication failures \[preauth\]")),
    ("read-error", re.compile(rf"^Read error from remote host {IP} {PORT}: (?P<msg>.*)")),
    ("ident-closed", re.compile(r"^(?:error: )?kex_exchange_identification: (?P<msg>.*)")),  # no address: via pid
    ("session-close", re.compile(rf"^Disconnected from user (?P<user>\S+) {IP} {PORT}$")),
    ("session-close", re.compile(rf"^Connection closed by {IP} {PORT}$")),
    ("conn-reset", re.compile(rf"^Connection reset by {IP} {PORT}$")),
]
CLOSING = {"preauth-close", "kex-fail", "banner-fail", "grace-timeout", "session-close", "read-error", "fatal",
           "maxauth-close",
           "ident-closed", "conn-reset"}
SYN_RE = re.compile(r"bw-syn .*?SRC=(?P<ip>\S+) DST=\S+ .*?PROTO=TCP SPT=(?P<port>\d+) DPT=(?P<dport>\d+)")
EGRESS_RE = re.compile(r"bw-egress-drop .*?DST=(?P<ip>\S+) .*?PROTO=(?P<proto>\S+)(?: SPT=\d+ DPT=(?P<dport>\d+))?")
SSHD_COMMS = ("sshd", "sshd-session", "sshd-auth")
UNIT_COMM = {"fail2ban.service": "fail2ban-server", "crowdsec.service": "crowdsec",     # selected by unit (v0.2.6)
             "endlessh-go.service": "endlessh"}                                         # v0.2.9
# live defences (round L2, v0.2.6): one event per ban decision, source hashed like every other event
F2B_RE = re.compile(r"\[(?P<jail>[\w.-]+)\] (?P<what>Restore Ban|Ban|Unban) (?P<ip>[0-9a-fA-F:.]+)\s*$")
CS_BAN_RE = re.compile(r"\((?P<origin>[^)]*)\) (?P<scenario>\S+) by ip (?P<ip>[0-9a-fA-F:.]+) \([^)]*\) : "
                       r"(?P<dur>\S+) ban on Ip ")
# tarpit (round L4, v0.2.9): endlessh-go 2026.0730.0 client/client.go, glog -v=1; one event per connection open/close
TARPIT_RE = re.compile(r"\b(?P<what>ACCEPT|CLOSE) host=(?P<ip>[0-9a-fA-F:.]+) port=(?P<port>\d+)"
                       r"(?: n=(?P<n>\d+)/\d+| time=(?P<dur>[0-9.e+-]+) bytes=(?P<bytes>\d+))")
IP_ANY = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b|\b[0-9a-fA-F]{0,4}(?::[0-9a-fA-F]{0,4}){2,7}\b")


class Recorder:
    def __init__(self, cfg, key):
        self.cfg, self.key = cfg, key
        self.exempt = set(exempt_ips(cfg))
        self.sessions = {}          # (ip, port) -> open time
        self.pids = {}              # sshd-session pid -> (ip, port): each connection has its own process
        self.own_pids = set()       # sessions from our own IPs: all their lines are tagged own
        self.lock = threading.Lock()
        self.fh, self.fh_day = None, None
        self.stop_reason = None

    def h(self, ip):
        return hmac.new(self.key, ip.encode(), hashlib.sha256).hexdigest()[:16]

    def write(self, ev):
        day = dt.datetime.fromtimestamp(ev["t"], dt.timezone.utc).strftime("%Y-%m-%d")
        with self.lock:
            if day != self.fh_day:
                if self.fh:
                    self.fh.close()
                EVENTS.mkdir(parents=True, exist_ok=True)
                self.fh, self.fh_day = open(EVENTS / f"{day}.jsonl", "a", buffering=1), day
            self.fh.write(json.dumps(ev, separators=(",", ":")) + "\n")

    def base(self, t, kind, ip=None, port=None):
        ev = {"t": round(t, 6), "vm": self.cfg["vm"], "round": self.cfg.get("round"), "arm": self.cfg.get("arm"),
              "ev": kind}
        if ip is not None:
            ev["src"] = self.h(ip)
            if ip in self.exempt:
                ev["own"] = True
        if port is not None:
            ev["sport"] = int(port)
        return ev

    def handle(self, t, comm, msg, pid=None):
        if comm in ("sshd", "sshd-session", "sshd-auth"):
            for kind, rx in SSHD_PATTERNS:
                m = rx.search(msg)
                if not m:
                    continue
                g = m.groupdict()
                ip, port = g.get("ip"), g.get("port")
                spid = g.get("cpid") or (pid if comm != "sshd" else None)   # the session's own process
                if ip is None and spid in self.pids:                     # line without address: from its session
                    ip, port = self.pids[spid]
                elif port is None and spid in self.pids and self.pids[spid][0] == ip:
                    port = self.pids[spid][1]
                ev = self.base(t, kind, ip, port)
                if spid in self.own_pids:
                    ev["own"] = True
                if g.get("dport"):
                    ev["dport"] = int(g["dport"])
                if "user" in g and g["user"] is not None:
                    ev["user"] = g["user"] if g["user"] in USER_BUCKETS else ("" if g["user"] == "" else "other")
                for k in ("method", "reason", "what", "code", "ua"):
                    if g.get(k):
                        ev[k] = g[k]
                if g.get("n"):
                    ev["n"] = int(g["n"])
                if g.get("secs"):
                    ev["secs"] = int(g["secs"])
                if g.get("state"):
                    ev["state"] = g["state"]
                if g.get("how"):
                    ev["how"] = {"Connection closed by": "closed", "Disconnected from": "disconnected",
                                 "Connection reset by": "reset"}[g["how"]]
                if kind in ("banner-fail", "client-disconnect", "read-error", "ident-closed", "fatal"):
                    ev["msg"] = IP_ANY.sub("<ip>", g.get("msg", ""))[:80]
                key = (ip, port)
                if kind == "session-open":
                    self.sessions[key] = t
                    if spid:
                        self.pids[spid] = key
                        if ip in self.exempt:
                            self.own_pids.add(spid)
                elif kind in CLOSING and key in self.sessions:
                    ev["dur"] = round(t - self.sessions.pop(key), 3)
                self.write(ev)
                return
            if pid in self.own_pids or any(ip in msg for ip in self.exempt):
                self.write({**self.base(t, "other"), "comm": comm, "own": True})   # our own session bookkeeping
                return
            # unmatched sshd line: keep the template (IPs, ports, numbers and names removed)
            tpl = IP_ANY.sub("<ip>", msg)
            tpl = re.sub(r"\b(user|for)\s+(?:(?:invalid|authenticating)\s+)?(?:user\s+)?\S+", r"\1 <u>", tpl)
            tpl = re.sub(r"\b(user|ruser|rhost|logname)=\S*", r"\1=<u>", tpl)
            tpl = re.sub(r"\bSHA256:\S+|\bMD5:\S+", "<fp>", tpl)      # key fingerprints first, then numbers
            tpl = re.sub(r"\d+", "<n>", tpl)[:160]
            self.write({**self.base(t, "other"), "comm": comm, "tpl": tpl})
        elif comm == "fail2ban-server":
            m = F2B_RE.search(msg)
            if m:
                ev = self.base(t, "unban" if m["what"] == "Unban" else "ban", m["ip"])
                ev["tool"], ev["jail"] = "fail2ban", m["jail"]
                if m["what"] == "Restore Ban":
                    ev["restored"] = True
                self.write(ev)
        elif comm == "crowdsec":
            m = CS_BAN_RE.search(msg)
            if m:
                ev = self.base(t, "ban", m["ip"])
                ev["tool"], ev["scenario"], ev["dur"] = "crowdsec", m["scenario"], m["dur"]
                self.write(ev)
        elif comm == "endlessh":
            m = TARPIT_RE.search(msg)
            if m:
                ev = self.base(t, "tarpit-open" if m["what"] == "ACCEPT" else "tarpit-close", m["ip"], m["port"])
                if m["n"]:
                    ev["n"] = int(m["n"])
                if m["dur"]:
                    ev["dur"], ev["bytes"] = round(float(m["dur"]), 3), int(m["bytes"])
                self.write(ev)
        elif comm == "kernel":
            m = SYN_RE.search(msg)
            if m:
                ev = self.base(t, "syn", m["ip"], m["port"])
                ev["dport"] = int(m["dport"])
                self.write(ev)
                return
            m = EGRESS_RE.search(msg)
            if m:
                ev = self.base(t, "egress-drop")
                ev["dst"] = self.h(m["ip"])
                ev["proto"] = m["proto"]
                if m["dport"]:
                    ev["dport"] = int(m["dport"])
                self.write(ev)

    def expire(self, now):
        for k, t0 in list(self.sessions.items()):
            if now - t0 > 3600:
                del self.sessions[k]
        live = set(self.sessions)
        for p, k in list(self.pids.items()):
            if k not in live:
                del self.pids[p]
                self.own_pids.discard(p)

    def stats_loop(self):
        while self.stop_reason is None:
            try:
                self.write_stats()
                if int(time.time()) % 600 < 60:        # every ~10 min: re-run the safety checks
                    bad = [c for c in run_checks(load_config()) if not c[1]]
                    if bad:
                        self.stop_reason = "safety check failed: " + ", ".join(n for n, _, _ in bad)
            except Exception as e:                    # stats must never kill the recorder silently
                self.write({**self.base(time.time(), "recorder-error"), "msg": str(e)[:200]})
            if dir_bytes(DATA) > DATA_CAP_BYTES:
                self.stop_reason = "data cap reached"
            time.sleep(60 - time.time() % 60)

    def write_stats(self):
        st = {"t": round(time.time(), 3), "vm": self.cfg["vm"], "round": self.cfg.get("round"),
              "arm": self.cfg.get("arm"), "units": {}}
        for u in UNITS:
            rc, out = sh(["systemctl", "show", u, "-p", "LoadState,ActiveState,MemoryCurrent,MemoryPeak,CPUUsageNSec,"
                                                        "TasksCurrent"])
            p = dict(l.split("=", 1) for l in out.splitlines() if "=" in l)
            if p.get("LoadState") != "loaded":
                continue
            st["units"][u] = {k: (int(v) if v.isdigit() else v) for k, v in p.items() if k != "LoadState"}
        mi = dict(l.split(":", 1) for l in Path("/proc/meminfo").read_text().splitlines())
        st["mem_available_kb"] = int(mi["MemAvailable"].split()[0])
        st["load1"] = float(Path("/proc/loadavg").read_text().split()[0])
        rc, out = sh(["nft", "-j", "list", "counters", "table", "inet", "benchwerk"])
        try:
            st["nft"] = {c["counter"]["name"]: c["counter"]["packets"]
                         for c in json.loads(out)["nftables"] if "counter" in c}
        except (ValueError, KeyError):
            st["nft"] = None
        st["data_bytes"] = dir_bytes(DATA)
        STATS.mkdir(parents=True, exist_ok=True)
        with open(STATS / f"{utcnow():%Y-%m-%d}.jsonl", "a") as f:
            f.write(json.dumps(st, separators=(",", ":")) + "\n")

    def run(self):
        threading.Thread(target=self.stats_loop, daemon=True).start()
        cmd = ["journalctl", "-f", "-o", "json", "--cursor-file", str(CURSOR)]
        # first start: only new entries (-n 0); later starts resume at the cursor (journalctl saves it on exit, so
        # after a hard crash a few events may repeat: analysis de-duplicates on (t, ev, src, sport))
        if not CURSOR.exists():
            cmd += ["-n", "0"]
        cmd += ["_COMM=sshd", "+", "_COMM=sshd-session", "+", "_COMM=sshd-auth", "+", "_TRANSPORT=kernel",
                "+", "_SYSTEMD_UNIT=fail2ban.service", "+", "_SYSTEMD_UNIT=crowdsec.service",
                "+", "_SYSTEMD_UNIT=endlessh-go.service"]
        self.write({**self.base(time.time(), "recorder-start"), "tool": TOOL_VERSION})
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, text=True, bufsize=1)
        last_expire = time.time()
        try:
            for line in proc.stdout:
                if self.stop_reason:
                    break
                try:
                    e = json.loads(line)
                except ValueError:
                    continue
                msg = e.get("MESSAGE")
                if isinstance(msg, list):            # journald encodes non-UTF-8 messages as byte arrays
                    msg = bytes(msg).decode("utf-8", "replace")
                if not msg:
                    continue
                t = int(e.get("__REALTIME_TIMESTAMP", "0")) / 1e6
                comm = e.get("_COMM", "")
                if e.get("_TRANSPORT") == "kernel":
                    comm = "kernel"
                elif comm not in SSHD_COMMS:
                    comm = UNIT_COMM.get(e.get("_SYSTEMD_UNIT"), comm)
                self.handle(t, comm, msg, e.get("_PID"))
                if t - last_expire > 300:
                    self.expire(t)
                    last_expire = t
        finally:
            proc.terminate()
        reason = self.stop_reason or "journal stream ended"
        self.write({**self.base(time.time(), "recorder-stop"), "msg": reason})
        STOPPED.write_text(f"{utcnow().isoformat()} {reason}\n")
        return 1


def cmd_record(args):
    cfg = load_config()
    bad = [c for c in run_checks(cfg) if not c[1]]
    if bad:
        msg = "refusing to record, failed: " + ", ".join(n for n, _, _ in bad)
        print(msg, file=sys.stderr)
        DATA.mkdir(parents=True, exist_ok=True)
        STOPPED.write_text(f"{utcnow().isoformat()} {msg}\n")
        return 1
    STOPPED.unlink(missing_ok=True)
    return Recorder(cfg, KEY_FILE.read_bytes().strip()).run()


# =====================================================================================================================
# server: maintenance window
# =====================================================================================================================

def cmd_maint(args):
    cfg = load_config()
    if args.state == "on":
        sh(["systemctl", "stop", "benchwerk-record"])
        sh('nft add rule inet benchwerk out tcp dport "{ 80, 443 }" accept comment \\"bw-maint\\"', check=True)
        cfg.setdefault("maint_log", []).append({"on": utcnow().isoformat()})
        print("maintenance ON: recorder stopped, outbound HTTP/HTTPS open. Run `maint off` when done.")
    else:
        sh(["nft", "-f", str(NFT_FILE)], check=True)          # reload the pinned ruleset: removes the maint rule
        if cfg.get("maint_log") and "off" not in cfg["maint_log"][-1]:
            cfg["maint_log"][-1]["off"] = utcnow().isoformat()
        print("maintenance OFF: outbound HTTP/HTTPS closed. Start the recorder with `systemctl start benchwerk-record`.")
    save_config(cfg)
    return 0


# =====================================================================================================================
# laptop side
# =====================================================================================================================

def ssh(host, remote, input=None, timeout=120):
    return subprocess.run(["ssh", "-o", "BatchMode=yes", host, remote], input=input, capture_output=True,
                          text=True, timeout=timeout)


def cmd_keygen(args):
    if LAPTOP_KEY.exists():
        print(f"key exists: {LAPTOP_KEY}")
        return 0
    LAPTOP_KEY.parent.mkdir(parents=True, exist_ok=True)
    LAPTOP_KEY.write_text(os.urandom(32).hex() + "\n")
    print(f"key written: {LAPTOP_KEY}  (keep it off the repository; destroy it when the study ends)")
    return 0


def cmd_pushkey(args):
    key = LAPTOP_KEY.read_text().strip()
    p = ssh(args.host, "sudo install -d -m 700 /run/benchwerk && sudo sh -c 'umask 077; cat > /run/benchwerk/hmac.key'",
            input=key + "\n")
    print(p.stdout + p.stderr or f"key pushed to {args.host}:/run/benchwerk/hmac.key")
    return p.returncode


def cmd_deploy(args):
    """Copy files, apply the baseline with a 3-minute automatic rollback, confirm a NEW login, then cancel it."""
    bench = STUDY / "bench"
    files = [bench / "exposure.py", bench / "server" / "setup.sh", bench / "server" / "benchwerk-record.service",
             bench / "server" / "oci-osn-eu-frankfurt-1.txt"]
    p = subprocess.run(["scp", "-q", "-o", "BatchMode=yes", *map(str, files), f"{args.host}:/tmp/"],
                       capture_output=True, text=True)
    if p.returncode:
        print(p.stderr)
        return 1
    extra = "".join("," + ip for ip in (args.exempt or []))       # e.g. the controller's public egress IP
    p = ssh(args.host, f"sudo bash /tmp/setup.sh {args.host} \"${{SSH_CLIENT%% *}}{extra}\"", timeout=300)
    print(p.stdout, p.stderr, sep="")
    if p.returncode:
        print("setup failed; the rollback timer (if armed) restores the old firewall and sshd config in 3 minutes")
        return 1
    print("confirming with a NEW ssh session ...")
    p = ssh(args.host, "sudo systemctl stop bw-rollback.timer && echo confirmed", timeout=60)
    if "confirmed" not in p.stdout:
        print("new login FAILED - not confirming; the rollback runs automatically within 3 minutes\n", p.stderr)
        return 1
    print(f"{args.host}: baseline applied and confirmed; rollback cancelled")
    return 0


def cmd_confirm(args):
    what = args.what
    p = ssh(args.host, f"sudo python3 /opt/benchwerk/exposure.py _set-manual {what}")
    print(p.stdout + p.stderr)
    return p.returncode


def cmd_set_manual(args):
    cfg = load_config()
    cfg.setdefault("manual", {})[args.what] = utcnow().isoformat()
    save_config(cfg)
    print(f"{args.what} confirmed at {cfg['manual'][args.what]}")
    return 0


def cmd_setround(args):
    if args.arm not in ARMS:
        print(f"unknown arm {args.arm}; known: {', '.join(ARMS)}")
        return 1
    cfg = load_config()
    cfg["round"], cfg["arm"] = args.round, args.arm
    save_config(cfg)
    print(f"round={args.round} arm={args.arm}")
    return 0


def cmd_status(args):
    p = ssh(args.host, "sudo python3 /opt/benchwerk/exposure.py check; echo; systemctl is-active benchwerk-record; "
                       "sudo cat /var/lib/benchwerk/STOPPED 2>/dev/null; "
                       "sudo sh -c 'tail -n1 /var/lib/benchwerk/events/$(date -u +%F).jsonl 2>/dev/null'")
    print(p.stdout + p.stderr)
    return 0


TG_DIR = Path.home() / ".config" / "benchwerk"         # controller only: telegram_token, telegram_chat (0600)


def notify(text):
    """Send a Telegram message to the owner (controller only). Never includes IPs. Failures are logged, not raised."""
    try:
        tok = (TG_DIR / "telegram_token").read_text().strip()
        chat = (TG_DIR / "telegram_chat").read_text().strip()
    except OSError:
        return False
    import urllib.parse
    import urllib.request
    data = urllib.parse.urlencode({"chat_id": chat, "text": "[benchwerk 002] " + text[:3500]}).encode()
    try:
        urllib.request.urlopen(f"https://api.telegram.org/bot{tok}/sendMessage", data=data, timeout=20).read()
        return True
    except Exception as e:                                       # alerting must never break the probe
        log = STUDY / "results" / "_live" / "notify_errors.log"
        log.parent.mkdir(parents=True, exist_ok=True)
        with open(log, "a") as f:
            f.write(f"{utcnow().isoformat()} {type(e).__name__}\n")   # no URL: it contains the token
        return False


def cmd_notify(args):
    return 0 if notify(" ".join(args.text)) else 1


def cmd_summary(args):
    """Daily Telegram summary of the previous UTC day: recorder uptime and traffic counts per VM (aggregates only)."""
    day = (utcnow() - dt.timedelta(days=1)).strftime("%Y-%m-%d")
    t0 = dt.datetime.fromisoformat(day + "T00:00:00+00:00").timestamp()
    live = STUDY / "results" / "_live"
    lines = [f"daily summary {day} (UTC)"]
    for vm in args.hosts:
        ep = live / vm / "events" / f"{day}.jsonl"
        ev = [e for e in (json.loads(l) for l in open(ep)) if not e.get("own")] if ep.exists() else []
        hp = live / "health" / f"{vm}.jsonl"
        hl = [h for h in (json.loads(l) for l in open(hp)) if t0 <= h["t"] < t0 + 86400] if hp.exists() else []
        up = sum(1 for h in hl if h["login_ok"] and h.get("recorder") == "active")
        rounds = sorted({e.get("round") for e in ev} - {None})
        lines.append(f"{vm}: recorder up {up}/{len(hl)} probe minutes; round {','.join(rounds) or '-'}; "
                     f"SYN {sum(e['ev'] == 'syn' for e in ev)}, sessions {sum(e['ev'] == 'session-open' for e in ev)}, "
                     f"sources {len({e['src'] for e in ev if e.get('src')})}, "
                     f"unparsed lines {sum(e['ev'] == 'other' for e in ev)}")
    if (live / "ALERT").exists():
        lines.append(f"ALERT file: {len((live / 'ALERT').read_text().splitlines())} line(s)")
    msg = "\n".join(lines)
    print(msg)
    notify(msg)
    return 0


def cmd_probe(args):
    """Controller loop: every minute, a real key login to each VM (can the owner still get in?) plus the recorder's
    state. Writes results/_live/health/<vm>.jsonl; after 5 failed minutes in a row writes results/_live/ALERT."""
    out = STUDY / "results" / "_live" / "health"
    out.mkdir(parents=True, exist_ok=True)
    fails = {h: 0 for h in args.hosts}
    alerted = {}
    notify(f"probe started for {', '.join(args.hosts)}")
    while True:
        for host in args.hosts:
            t0 = time.time()
            try:
                p = subprocess.run(["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", host,
                                    "systemctl is-active benchwerk-record; cat /var/lib/benchwerk/STOPPED 2>/dev/null; "
                                    "true"], capture_output=True, text=True, timeout=45)
                ok, lines = p.returncode == 0, p.stdout.split("\n")   # ssh itself fails with 255
                rec = {"t": round(t0, 3), "vm": host, "login_ok": ok, "rtt_s": round(time.time() - t0, 3),
                       "recorder": lines[0].strip() if ok else None}
                if ok and len(lines) > 1 and lines[1].strip():
                    rec["stopped"] = lines[1].strip()[:200]
            except subprocess.TimeoutExpired:
                ok, rec = False, {"t": round(t0, 3), "vm": host, "login_ok": False, "rtt_s": None, "recorder": None}
            with open(out / f"{host}.jsonl", "a") as f:
                f.write(json.dumps(rec) + "\n")
            bad = not ok or rec.get("recorder") != "active"
            fails[host] = fails[host] + 1 if bad else 0
            if fails[host] == 5:
                with open(out.parent / "ALERT", "a") as f:
                    f.write(f"{utcnow().isoformat()} {host}: 5 minutes of failed login or inactive recorder "
                            f"({json.dumps(rec)})\n")
                why = ("login fails" if not ok else f"recorder {rec.get('recorder')}") + \
                      (f" ({rec['stopped']})" if rec.get("stopped") else "")
                notify(f"ALERT {host}: {why} for 5 minutes. Check: ssh {host}")
            if not bad and alerted.get(host):
                notify(f"OK {host}: login and recorder back to normal")
            alerted[host] = fails[host] >= 5 or (alerted.get(host, False) and bad)
        time.sleep(60 - time.time() % 60)


def cmd_pull(args):
    dest = STUDY / "results" / "_live" / args.host
    dest.mkdir(parents=True, exist_ok=True)
    tar = subprocess.run(["ssh", "-o", "BatchMode=yes", args.host,
                          "sudo tar -C /var/lib/benchwerk -cz events stats env 2>/dev/null"],
                         capture_output=True)
    if tar.returncode not in (0, 2) or not tar.stdout:
        print("pull failed", tar.stderr.decode(errors="replace"))
        notify(f"ALERT pull from {args.host} failed")
        return 1
    tmp = dest / ".pull.tgz"
    tmp.write_bytes(tar.stdout)
    subprocess.run(["tar", "-xzf", tmp.name], cwd=dest, check=True)
    tmp.unlink()
    n = sum(1 for _ in dest.rglob("*.jsonl"))
    print(f"pulled {args.host} -> {dest} ({n} jsonl files)")
    return 0


# =====================================================================================================================

def main():
    ap = argparse.ArgumentParser(prog="exposure", description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("check"); s.add_argument("--quiet", action="store_true"); s.set_defaults(f=cmd_check)
    sub.add_parser("record").set_defaults(f=cmd_record)
    s = sub.add_parser("maint"); s.add_argument("state", choices=["on", "off"]); s.set_defaults(f=cmd_maint)
    s = sub.add_parser("round"); s.add_argument("round"); s.add_argument("arm"); s.set_defaults(f=cmd_setround)
    s = sub.add_parser("_set-manual"); s.add_argument("what"); s.set_defaults(f=cmd_set_manual)
    sub.add_parser("keygen").set_defaults(f=cmd_keygen)
    for name, fn in (("deploy", cmd_deploy), ("pushkey", cmd_pushkey), ("status", cmd_status), ("pull", cmd_pull)):
        s = sub.add_parser(name); s.add_argument("host"); s.set_defaults(f=fn)
        if name == "deploy":
            s.add_argument("--exempt", action="append", help="extra own IP to exempt (repeatable)")
    s = sub.add_parser("probe"); s.add_argument("hosts", nargs="+"); s.set_defaults(f=cmd_probe)
    s = sub.add_parser("summary"); s.add_argument("hosts", nargs="+"); s.set_defaults(f=cmd_summary)
    s = sub.add_parser("notify"); s.add_argument("text", nargs="+"); s.set_defaults(f=cmd_notify)
    s = sub.add_parser("confirm"); s.add_argument("host"); s.add_argument("what", choices=["serial-console",
                                                                                           "budget-alert"])
    s.set_defaults(f=cmd_confirm)
    args = ap.parse_args()
    sys.exit(args.f(args))


if __name__ == "__main__":
    main()
