#!/usr/bin/env python3
"""Round X: build the first-boot script (OCI "cloud-init script") that hardens a new VM by itself.

    python bench/x_userdata.py --own <laptop-ip>,<controller-ip> --out <file outside the repo>   # real, never published
    python bench/x_userdata.py --out bench/server/x_userdata.example.sh                          # placeholders

Used 2026-12-23 over SSH instead (x_plan.md method B: the console did not take it as cloud-init); same file either way.

The script unpacks the study's own files (xz + base85, checked by sha256), runs setup.sh without its rollback timer and
labels the VM round X, arm baseline. It holds no secret: user-data is readable from inside the VM, so the recorder's
HMAC key is pushed by the laptop over SSH afterwards (bench/x_rebuild.py).
"""
import argparse
import base64
import hashlib
import io
import lzma
import sys
import tarfile
from pathlib import Path

BENCH = Path(__file__).resolve().parent
FILES = [BENCH / "exposure.py", BENCH / "server" / "setup.sh", BENCH / "server" / "benchwerk-record.service",
         BENCH / "server" / "oci-osn-eu-frankfurt-1.txt"]
LIMIT = 32000                                            # OCI: total metadata size, user_data counted as base64
TPL = """#!/bin/bash
# benchwerk round X: harden this VM at first boot. Log: /var/log/bw-x.log
exec >/var/log/bw-x.log 2>&1
set -eux
date -u +%s.%N > /var/log/bw-x.start
D=/root/bw-x; mkdir -p "$D"; cd "$D"
python3 - <<'BWEOF'
import base64, hashlib, io, lzma, tarfile
b = base64.b85decode('''@PAYLOAD@''')
assert hashlib.sha256(b).hexdigest() == "@SHA@"
tarfile.open(fileobj=io.BytesIO(lzma.decompress(b))).extractall(".", filter="data")
BWEOF
BW_SRC="$D" BW_NO_ROLLBACK=1 bash setup.sh @VM@ "@OWN@"
python3 /opt/benchwerk/exposure.py round X baseline
# two manual confirmations carried over, not repeated: the budget alert covers the whole tenancy; the serial console was
# tested on the first instance only
python3 - <<'BWEOF'
import json
p = "/etc/benchwerk/config.json"
c = json.load(open(p))
c["manual"] = {k: "carried over, confirmed 2026-09-29 on the first instance" for k in ("budget-alert", "serial-console")}
open(p, "w").write(json.dumps(c, indent=2, sort_keys=True) + "\\n")
BWEOF
date -u +%s.%N > /var/log/bw-x.done
"""


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--vm", default="oci-micro-b")
    ap.add_argument("--own", default="<laptop-ip>,<controller-ip>")
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as t:
        for f in FILES:
            data = f.read_bytes().replace(b"\r\n", b"\n")
            ti = tarfile.TarInfo(f.name)
            ti.size, ti.mode = len(data), 0o644
            t.addfile(ti, io.BytesIO(data))
    blob = lzma.compress(buf.getvalue(), preset=9 | lzma.PRESET_EXTREME)
    text = (TPL.replace("@PAYLOAD@", base64.b85encode(blob).decode()).replace("@SHA@", hashlib.sha256(blob).hexdigest())
            .replace("@VM@", a.vm).replace("@OWN@", a.own))
    n = len(base64.b64encode(text.encode()))
    if n > LIMIT - 1000:                                  # leave room for the SSH key, also metadata
        sys.exit(f"too large: {n} bytes as base64, limit {LIMIT}")
    Path(a.out).write_bytes(text.encode())
    print(f"{a.out}: {len(text)} bytes, {n} as base64 (limit {LIMIT})")


if __name__ == "__main__":
    main()
