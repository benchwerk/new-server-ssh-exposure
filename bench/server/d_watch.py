#!/usr/bin/env python3
"""benchwerk D watcher (d_plan.md): follow /var/log/audit/audit.log and write the arrival time of every line that
carries one of our keys (key="bw-...") to /var/log/bw-d/audit_hits.jsonl, with the record's own audit timestamp and
serial. Arrival time = when the alert line could first be read on the VM; both times come from the VM's clock."""

import json
import os
import re
import time

LOG = "/var/log/audit/audit.log"
OUT = "/var/log/bw-d/audit_hits.jsonl"
REC = re.compile(r'msg=audit\((?P<t>\d+\.\d+):(?P<serial>\d+)\).*?key="(?P<key>bw-[a-z]+)"')


def follow():
    f, ino = None, None
    while True:
        try:
            st = os.stat(LOG)
        except FileNotFoundError:
            time.sleep(0.05)
            continue
        if st.st_ino != ino:                      # first open or log rotated
            if f:
                for line in f:                    # drain the old file
                    yield line
                f.close()
            f, ino = open(LOG, errors="replace"), st.st_ino
            if ino is not None and f.tell() == 0 and not hasattr(follow, "started"):
                f.seek(0, os.SEEK_END)            # at start: only new lines
                follow.started = True
        line = f.readline()
        if line:
            yield line
        else:
            time.sleep(0.02)


def main():
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    with open(OUT, "a", buffering=1) as out:
        out.write(json.dumps({"ev": "watch-start", "t": time.time()}) + "\n")
        for line in follow():
            m = REC.search(line)
            if m:
                out.write(json.dumps({"ev": "audit-hit", "t_arrival": time.time(), "t_audit": float(m["t"]),
                                      "serial": int(m["serial"]), "key": m["key"],
                                      "type": line.split(" ", 1)[0].removeprefix("type=")}) + "\n")


if __name__ == "__main__":
    main()
