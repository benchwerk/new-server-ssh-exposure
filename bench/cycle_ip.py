#!/usr/bin/env python3
"""cycle_ip: time to first contact on fresh public IPs (measurement M1). Runs on the laptop.

  discover            map the ssh aliases (oci-micro-a/b) to OCI instances by their current public IP
  series VM --n N     N cycles on one VM: delete the ephemeral public IP, assign a new one, then wait for first contact
                      (first SYN on :22, first sshd session, first login attempt) for at least --min-hours, at most
                      --max-hours (then censored)

Needs the OCI Python SDK (installed with oci-cli) and ~/.oci/config for a user that can only manage public IPs.
The raw public IP is written only to ~/.ssh/config (so `ssh oci-micro-a` follows it); the study log keeps
HMAC-SHA256 hashes made with the same key as the recorder, so a repeat IP is detectable without storing it.
The recorder on the VM does the measuring; this script only changes the IP, logs when, and decides when a cycle ends.
Analysis recomputes every first-contact time from the pulled events, never from this script's own summary.
"""

import argparse
import datetime as dt
import hashlib
import hmac
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

import oci

STUDY = Path(__file__).resolve().parent.parent
HOME_DIR = Path.home() / ".benchwerk" / "new-server-ssh-exposure"
KEY = HOME_DIR / "hmac.key"
VMS = HOME_DIR / "vms.json"                       # alias -> instance OCID (local only)
SSH_CONFIG = Path.home() / ".ssh" / "config"
LOG = STUDY / "results" / "_live" / "m1_cycles.jsonl"


def now():
    return dt.datetime.now(dt.timezone.utc)


def h(ip):
    return hmac.new(KEY.read_bytes().strip(), ip.encode(), hashlib.sha256).hexdigest()[:16]


def log(rec):
    LOG.parent.mkdir(parents=True, exist_ok=True)
    rec = {"logged": now().isoformat(), **rec}
    with open(LOG, "a") as f:
        f.write(json.dumps(rec) + "\n")
    print(json.dumps(rec))


def clients():
    cfg = oci.config.from_file()
    return cfg, oci.core.ComputeClient(cfg), oci.core.VirtualNetworkClient(cfg)


def primary_private_ip(compute, vcn, instance):
    att = [a for a in compute.list_vnic_attachments(instance.compartment_id, instance_id=instance.id).data
           if a.lifecycle_state == "ATTACHED"]
    for a in att:
        for p in vcn.list_private_ips(vnic_id=a.vnic_id).data:
            if p.is_primary:
                return p
    raise RuntimeError("no primary private IP found")


def public_ip_of(vcn, private_ip_id):
    try:
        return vcn.get_public_ip_by_private_ip_id(
            oci.core.models.GetPublicIpByPrivateIpIdDetails(private_ip_id=private_ip_id)).data
    except oci.exceptions.ServiceError as e:
        if e.status == 404:
            return None
        raise


def ssh_hostname(alias):
    m = re.search(rf"^Host {re.escape(alias)}\s*\n\s*HostName (\S+)", SSH_CONFIG.read_text(), re.M)
    return m.group(1) if m else None


def set_ssh_hostname(alias, ip):
    # two series (one per VM) may run at once: serialise the read-modify-write with a lock file (added after M1)
    lock = SSH_CONFIG.with_name("config.benchwerk.lock")
    for _ in range(300):
        try:
            fd = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            break
        except FileExistsError:
            time.sleep(0.1)
    else:
        raise RuntimeError(f"could not lock {SSH_CONFIG}")
    try:
        text = SSH_CONFIG.read_text()
        new, n = re.subn(rf"^(Host {re.escape(alias)}\s*\n\s*HostName )\S+", rf"\g<1>{ip}", text, flags=re.M)
        if n != 1:
            raise RuntimeError(f"alias {alias} not found in {SSH_CONFIG}")
        SSH_CONFIG.write_text(new)
    finally:
        os.close(fd)
        os.unlink(lock)


def cmd_discover(args):
    cfg, compute, vcn = clients()
    found = {}
    wanted = {ssh_hostname(a): a for a in ("oci-micro-a", "oci-micro-b")}
    for inst in compute.list_instances(cfg["tenancy"]).data:
        if inst.lifecycle_state != "RUNNING":
            continue
        pub = public_ip_of(vcn, primary_private_ip(compute, vcn, inst).id)
        if pub and pub.ip_address in wanted:
            found[wanted[pub.ip_address]] = {"instance_id": inst.id, "display_name": inst.display_name,
                                             "compartment_id": inst.compartment_id}
    HOME_DIR.mkdir(parents=True, exist_ok=True)
    VMS.write_text(json.dumps(found, indent=2) + "\n")
    for a, v in found.items():
        print(f"{a} -> {v['display_name']}")
    return 0 if len(found) == 2 else 1


def seen_hashes():
    if not LOG.exists():
        return set()
    return {json.loads(l).get("ip") for l in LOG.read_text().splitlines() if l.strip()}


def reassign(alias):
    """Delete the VM's ephemeral public IP and assign a fresh one. Returns (new_ip, record)."""
    cfg, compute, vcn = clients()
    v = json.loads(VMS.read_text())[alias]
    inst = compute.get_instance(v["instance_id"]).data
    priv = primary_private_ip(compute, vcn, inst)
    old = public_ip_of(vcn, priv.id)
    rec = {"vm": alias, "old_ip": h(old.ip_address) if old else None}
    if old:
        if old.lifetime != "EPHEMERAL":
            raise RuntimeError("the current public IP is RESERVED; refusing to touch it")
        vcn.delete_public_ip(old.id)
        rec["t_delete_requested"] = now().isoformat()
        for _ in range(60):
            if public_ip_of(vcn, priv.id) is None:
                break
            time.sleep(2)
        else:
            raise RuntimeError("old public IP did not go away within 2 minutes")
        rec["t_deleted_seen"] = now().isoformat()
    new = vcn.create_public_ip(oci.core.models.CreatePublicIpDetails(
        compartment_id=inst.compartment_id, lifetime="EPHEMERAL", private_ip_id=priv.id)).data
    rec["t_create_requested"] = now().isoformat()
    for _ in range(60):
        cur = vcn.get_public_ip(new.id).data
        if cur.lifecycle_state == "ASSIGNED":
            break
        time.sleep(2)
    else:
        raise RuntimeError("new public IP did not reach ASSIGNED within 2 minutes")
    rec["t_assigned_seen"] = now().isoformat()
    rec["t_created_api"] = cur.time_created.astimezone(dt.timezone.utc).isoformat()
    rec["ip"] = h(cur.ip_address)
    rec["ip_repeat"] = rec["ip"] in seen_hashes()
    old_host = ssh_hostname(alias)
    set_ssh_hostname(alias, cur.ip_address)
    if old_host:
        subprocess.run(["ssh-keygen", "-R", old_host], capture_output=True)
    return cur.ip_address, rec


REMOTE_FIRSTS = r"""
import json, glob, sys
t0 = float(sys.argv[1]); first = {}
for f in sorted(glob.glob('/var/lib/benchwerk/events/*.jsonl')):
    for l in open(f):
        try: e = json.loads(l)
        except ValueError: continue
        if e['t'] < t0 or e.get('own'): continue
        ev = e['ev']
        k = ('syn' if ev == 'syn' and e.get('dport') == 22 else
             'session' if ev == 'session-open' else
             'auth' if ev in ('invalid-user', 'auth-fail') or (ev == 'preauth-close' and 'user' in e) else None)
        if k and (k not in first or e['t'] < first[k]): first[k] = e['t']
print(json.dumps(first))
"""


def firsts(alias, t0):
    p = subprocess.run(["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=20", alias,
                        f"sudo python3 -c \"$(cat)\" {t0}"], input=REMOTE_FIRSTS, capture_output=True, text=True,
                       timeout=120)
    if p.returncode:
        return None
    try:
        return json.loads(p.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        return None


def one_cycle(alias, min_h, max_h, poll):
    ip, rec = reassign(alias)
    rec["cycle_start"] = True
    log(rec)
    t0 = dt.datetime.fromisoformat(rec["t_created_api"]).timestamp()
    got = {}
    while True:
        elapsed = time.time() - t0
        f = firsts(alias, t0)
        if f is not None:
            got = f
        if elapsed >= min_h * 3600 and all(k in got for k in ("syn", "session", "auth")):
            end = "complete"
            break
        if elapsed >= max_h * 3600:
            end = "censored"
            break
        time.sleep(poll)
    log({"vm": alias, "ip": rec["ip"], "cycle_end": end, "t_created_api": rec["t_created_api"],
         "observed_s": {k: round(v - t0, 1) for k, v in got.items()}})


def cmd_series(args):
    for i in range(args.n):
        print(f"--- {args.vm}: cycle {i + 1}/{args.n}")
        one_cycle(args.vm, args.min_hours, args.max_hours, args.poll)
    return 0


def main():
    ap = argparse.ArgumentParser(prog="cycle_ip")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("discover").set_defaults(f=cmd_discover)
    s = sub.add_parser("series")
    s.add_argument("vm", choices=["oci-micro-a", "oci-micro-b"])
    s.add_argument("--n", type=int, required=True)
    s.add_argument("--min-hours", type=float, default=1.0)
    s.add_argument("--max-hours", type=float, default=24.0)
    s.add_argument("--poll", type=int, default=60)
    s.set_defaults(f=cmd_series)
    args = ap.parse_args()
    sys.exit(args.f(args))


if __name__ == "__main__":
    main()
