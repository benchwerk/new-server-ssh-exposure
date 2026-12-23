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

TOOL_VERSION = "0.1.0"

# ---- paths on the server --------------------------------------------------------------------------------------------
ETC = Path("/etc/benchwerk")
CONFIG = ETC / "config.json"               # vm name, laptop IP, round, arm, manual confirmations (never pulled)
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
    "penalties-default": {"persourcepenalties": "crash:90 authfail:5 noauth:1 grace-exceeded:10 refuseconnection:10 "
                                                "max:600 min:15 max-sources4:65536 max-sources6:65536 "
                                                "overflow:permissive overflow6:permissive"},
}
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


def redact(text, cfg):
    """Remove the laptop's public IP and the VM's private addresses from text that may be published."""
    lip = cfg.get("laptop_ip")
    if lip:
        text = text.replace(lip, "<laptop>")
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
    add("config", bool(cfg.get("vm")) and bool(cfg.get("laptop_ip")) and cfg.get("arm") in ARMS,
        f"vm={cfg.get('vm')} round={cfg.get('round')} arm={cfg.get('arm')}")

    rc, conf, _ = sshd_T()
    add("sshd -T runs", rc == 0, "")
    for k, want in SSHD_REQUIRED.items():
        add(f"sshd {k}", conf.get(k) == want, f"is {conf.get(k)!r}, want {want!r}")
    arm = ARMS.get(cfg.get("arm"), {})
    for k, want in arm.items():
        add(f"sshd {k} (arm)", conf.get(k) == want, f"is {conf.get(k)!r}")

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
    ("preauth-close", re.compile(rf"^Connection closed by (?:(?:invalid|authenticating) user (?P<user>.*?) )?{IP} "
                                 rf"{PORT} \[preauth\]")),
    ("preauth-close", re.compile(rf"^Disconnected from (?:(?:invalid|authenticating) user (?P<user>.*?) )?{IP} "
                                 rf"{PORT} \[preauth\]")),
    ("preauth-close", re.compile(rf"^Connection reset by (?:(?:invalid|authenticating) user (?P<user>.*?) )?{IP} "
                                 rf"{PORT} \[preauth\]")),
    ("client-disconnect", re.compile(rf"^Received disconnect from {IP} {PORT}:(?P<code>\d+): (?P<msg>.*?)"
                                     rf"(?: \[preauth\])?$")),
    ("kex-fail", re.compile(rf"^Unable to negotiate with {IP} {PORT}: no matching (?P<what>.+?) found")),
    ("banner-fail", re.compile(rf"^banner exchange: Connection from {IP} {PORT}: (?P<msg>.*)")),
    ("grace-timeout", re.compile(rf"^Timeout before authentication for {IP} {PORT}")),
    ("penalty-drop", re.compile(r"^drop connection #\d+ from \[(?P<ip>[^\]]+)\]:(?P<port>\d+) on \[[^\]]+\]:"
                                r"(?P<dport>\d+) penalty: (?P<reason>.*)")),
    ("maxstartups-drop", re.compile(r"^drop connection #\d+ from \[(?P<ip>[^\]]+)\]:(?P<port>\d+) on \[[^\]]+\]:"
                                    r"(?P<dport>\d+) past MaxStartups")),
    ("read-error", re.compile(rf"^Read error from remote host {IP} {PORT}: (?P<msg>.*)")),
    ("ident-closed", re.compile(r"^kex_exchange_identification: (?P<msg>.*)")),     # no address in this line
    ("session-close", re.compile(rf"^Disconnected from user (?P<user>\S+) {IP} {PORT}$")),
    ("session-close", re.compile(rf"^Connection closed by {IP} {PORT}$")),
]
CLOSING = {"preauth-close", "kex-fail", "banner-fail", "grace-timeout", "session-close", "read-error"}
SYN_RE = re.compile(r"bw-syn .*?SRC=(?P<ip>\S+) DST=\S+ .*?PROTO=TCP SPT=(?P<port>\d+) DPT=(?P<dport>\d+)")
EGRESS_RE = re.compile(r"bw-egress-drop .*?DST=(?P<ip>\S+) .*?PROTO=(?P<proto>\S+)(?: SPT=\d+ DPT=(?P<dport>\d+))?")
IP_ANY = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b|\b[0-9a-fA-F]{0,4}(?::[0-9a-fA-F]{0,4}){2,7}\b")


class Recorder:
    def __init__(self, cfg, key):
        self.cfg, self.key = cfg, key
        self.laptop = cfg["laptop_ip"]
        self.sessions = {}          # (ip, port) -> open time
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
            if ip == self.laptop:
                ev["own"] = True
        if port is not None:
            ev["sport"] = int(port)
        return ev

    def handle(self, t, comm, msg):
        if comm in ("sshd", "sshd-session", "sshd-auth"):
            for kind, rx in SSHD_PATTERNS:
                m = rx.search(msg)
                if not m:
                    continue
                g = m.groupdict()
                ip, port = g.get("ip"), g.get("port")
                ev = self.base(t, kind, ip, port)
                if g.get("dport"):
                    ev["dport"] = int(g["dport"])
                if "user" in g and g["user"] is not None:
                    ev["user"] = g["user"] if g["user"] in USER_BUCKETS else ("" if g["user"] == "" else "other")
                for k in ("method", "reason", "what", "code"):
                    if g.get(k):
                        ev[k] = g[k]
                if kind in ("banner-fail", "client-disconnect", "read-error", "ident-closed"):
                    ev["msg"] = IP_ANY.sub("<ip>", g.get("msg", ""))[:80]
                key = (ip, port)
                if kind == "session-open":
                    self.sessions[key] = t
                elif kind in CLOSING and key in self.sessions:
                    ev["dur"] = round(t - self.sessions.pop(key), 3)
                self.write(ev)
                return
            # unmatched sshd line: keep the template (IPs, ports, numbers and names removed)
            tpl = IP_ANY.sub("<ip>", msg)
            tpl = re.sub(r"\b(user|for)\s+(?:(?:invalid|authenticating)\s+)?(?:user\s+)?\S+", r"\1 <u>", tpl)
            tpl = re.sub(r"\b(user|ruser|rhost|logname)=\S*", r"\1=<u>", tpl)
            tpl = re.sub(r"\bSHA256:\S+|\bMD5:\S+", "<fp>", tpl)      # key fingerprints first, then numbers
            tpl = re.sub(r"\d+", "<n>", tpl)[:160]
            self.write({**self.base(t, "other"), "comm": comm, "tpl": tpl})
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
        cmd += ["_COMM=sshd", "+", "_COMM=sshd-session", "+", "_COMM=sshd-auth", "+", "_TRANSPORT=kernel"]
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
                comm = "kernel" if e.get("_TRANSPORT") == "kernel" else e.get("_COMM", "")
                self.handle(t, comm, msg)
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
    p = ssh(args.host, f"sudo bash /tmp/setup.sh {args.host} \"${{SSH_CLIENT%% *}}\"", timeout=300)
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


def cmd_pull(args):
    dest = STUDY / "results" / "_live" / args.host
    dest.mkdir(parents=True, exist_ok=True)
    tar = subprocess.run(["ssh", "-o", "BatchMode=yes", args.host,
                          "sudo tar -C /var/lib/benchwerk -cz events stats env 2>/dev/null"],
                         capture_output=True)
    if tar.returncode not in (0, 2) or not tar.stdout:
        print("pull failed", tar.stderr.decode(errors="replace"))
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
    s = sub.add_parser("confirm"); s.add_argument("host"); s.add_argument("what", choices=["serial-console",
                                                                                           "budget-alert"])
    s.set_defaults(f=cmd_confirm)
    args = ap.parse_args()
    sys.exit(args.f(args))


if __name__ == "__main__":
    main()
