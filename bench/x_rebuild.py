#!/usr/bin/env python3
"""Round X: time one rebuild of oci-micro-b, from "terminate" to "hardened and recording". Runs on the laptop.

    <oci-venv>/python bench/x_rebuild.py --k 1 [--precheck]

Started before the click on Terminate; it only watches (read-only OCI API, then SSH). Times are the laptop clock:
  t0_terminate    API first shows the old instance TERMINATING/TERMINATED (polled every 2 s)
  t1_terminated   old instance TERMINATED
  t2_create       new instance bw-002-b-x<k> first seen
  t3_running      new instance RUNNING with a public IP
  t_ssh           first SSH login that works
  t_hardened      setup script finished with exit code 0
  t4_check        recorder active and `exposure.py check` passes (exit code 0); polled every 5 s
Method B of x_plan.md: the console did not take the script as cloud-init (2026-12-23), so the laptop copies the same
file (bench/x_userdata.py, kept outside the repo because it holds our own IPs) over SSH and runs it as soon as SSH answers.
Between t_hardened and t4 the laptop pushes the recorder's HMAC key (not in the user-data on purpose) and starts the
recorder. vm_minus_laptop_s is the clock offset at the end (the VM is NTP-synchronised).
Raw IPs go only to ~/.ssh/config. Appends one line per rebuild to results/_live/x_rebuilds.jsonl.
"""
import argparse
import json
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cycle_ip as c  # noqa: E402

VM = "oci-micro-b"
OUT = c.STUDY / "results" / "_live" / "x_rebuilds.jsonl"


def ssh(cmd, timeout=60):
    try:
        return subprocess.run(["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=5", "-o", "ControlPath=none", VM, cmd],
                              capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(cmd, 255, "", "timeout")


def poll(f, every, limit, what):
    end = time.time() + limit
    while time.time() < end:
        try:
            r = f()
        except Exception as e:                                       # one failed API call must not end the watch
            print("  retry:", type(e).__name__, flush=True)
            r = None
        if r:
            return r
        time.sleep(every)
    sys.exit(f"gave up waiting for: {what}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--k", type=int, required=True)
    ap.add_argument("--precheck", action="store_true", help="show the current instance and leave")
    a = ap.parse_args()
    cfg, compute, vcn = c.clients()
    vms = json.loads(c.VMS.read_text())
    old = compute.get_instance(vms[VM]["instance_id"]).data
    print(f"old instance: {old.display_name} {old.lifecycle_state}", flush=True)
    if a.precheck:
        return
    if old.lifecycle_state != "RUNNING":
        sys.exit("expected the old instance to be RUNNING")
    name, rec = f"bw-002-b-x{a.k}", {"k": a.k, "vm": VM, "old": old.display_name}

    def stamp(key):
        rec[key] = round(time.time(), 3)
        print(f"{key} +{rec[key] - rec['t0_terminate']:.0f}s", flush=True)

    def state():
        return compute.get_instance(old.id).data.lifecycle_state

    poll(lambda: state() in ("TERMINATING", "TERMINATED"), 2, 3600, "terminate")
    stamp("t0_terminate")
    poll(lambda: state() == "TERMINATED", 2, 1800, "terminated")
    stamp("t1_terminated")

    def new():
        return next((i for i in compute.list_instances(old.compartment_id, display_name=name).data
                     if i.lifecycle_state not in ("TERMINATING", "TERMINATED")), None)

    inst = poll(new, 2, 5400, "new instance")
    stamp("t2_create")
    rec["created_api"] = inst.time_created.timestamp()
    poll(lambda: compute.get_instance(inst.id).data.lifecycle_state == "RUNNING", 2, 1800, "running")
    pub = poll(lambda: c.public_ip_of(vcn, c.primary_private_ip(compute, vcn, inst).id), 2, 600, "public IP")
    stamp("t3_running")
    rec["ip"] = c.h(pub.ip_address)
    subprocess.run(["ssh-keygen", "-R", c.ssh_hostname(VM)], capture_output=True)
    subprocess.run(["ssh-keygen", "-R", pub.ip_address], capture_output=True)
    c.set_ssh_hostname(VM, pub.ip_address)
    vms[VM] = {"instance_id": inst.id, "display_name": name, "compartment_id": inst.compartment_id}
    c.VMS.write_text(json.dumps(vms, indent=2) + "\n")

    poll(lambda: ssh("true", 15).returncode == 0, 2, 1800, "ssh")
    stamp("t_ssh")
    script = (c.HOME_DIR / "x_userdata.sh").read_bytes()

    def setup():
        p = subprocess.run(["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=5", VM,
                            "cat > /tmp/x.sh && sudo bash /tmp/x.sh; r=$?; sudo tail -n 3 /var/log/bw-x.log; exit $r"],
                           input=script, capture_output=True, timeout=240)
        rec.setdefault("setup_exit", []).append(p.returncode)
        if p.returncode:
            print("  setup exit", p.returncode, p.stdout.decode(errors="replace")[-400:], flush=True)
        return p.returncode == 0

    poll(setup, 5, 1200, "setup script")
    stamp("t_hardened")
    subprocess.run([sys.executable, str(c.STUDY / "bench" / "exposure.py"), "pushkey", VM], check=True, timeout=90)
    ssh("sudo systemctl restart benchwerk-record")
    tries = []

    def passed():
        p = ssh("sudo python3 /opt/benchwerk/exposure.py check; r=$?; "
                "systemctl is-active -q benchwerk-record || { sudo systemctl restart benchwerk-record; exit 9; }; exit $r", 90)
        tries.append([round(time.time(), 1), p.returncode, [l for l in p.stdout.splitlines() if l.startswith("FAIL")]])
        return p.returncode == 0

    poll(passed, 5, 1800, "check")
    stamp("t4_check")
    rec["check_tries"] = tries
    best = None
    for _ in range(5):                                               # clock offset: the sample with the shortest trip
        b = time.time()
        p = ssh("date +%s.%N; cat /var/log/bw-x.start /var/log/bw-x.done", 20)
        e = time.time()
        if p.returncode == 0:
            v = [float(x) for x in p.stdout.split()]
            if best is None or e - b < best[0]:
                best = (e - b, v[0] - (b + e) / 2)
            rec["script_start_vm"], rec["script_done_vm"] = v[1], v[2]
    if best:
        rec["vm_minus_laptop_s"], rec["offset_trip_s"] = round(best[1], 2), round(best[0], 2)
    rec["total_s"] = round(rec["t4_check"] - rec["t0_terminate"], 1)
    with open(OUT, "a", newline="") as f:
        f.write(json.dumps(rec) + "\n")
    print(json.dumps(rec), flush=True)


if __name__ == "__main__":
    main()
