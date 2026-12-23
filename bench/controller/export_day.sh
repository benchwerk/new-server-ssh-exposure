#!/bin/bash
# one-off: export the pseudonymised journal of one UTC day from both VMs (final R1 fidelity check)
# lives at bench/replay/export_day.sh on the controller; scheduled there for 2026-10-02 04:00 UTC with:
#   systemd-run --user --unit=bw-fidelity-export --on-calendar="2026-10-02 04:00:00 UTC" \
#     bench/replay/export_day.sh 2026-10-01
# each VM gets up to 3 attempts, 2 minutes apart (transient SSH failures happen); alert only if all fail
cd ~/new-server-ssh-exposure
T0=$(date -u -d "$1 00:00:00" +%s); T1=$((T0 + 86400))
for h in oci-micro-a oci-micro-b; do
  out="results/_live/fidelity/raw_${h}_$1.log"
  for try in 1 2 3; do
    if ssh -o BatchMode=yes -o ConnectTimeout=30 "$h" "sudo python3 - $T0 $T1" < bench/replay/pseudo_raw.py > "$out" \
       && [ -s "$out" ]; then
      n=$(wc -l < "$out"); ip=$(grep -cE '\b[0-9]{1,3}(\.[0-9]{1,3}){3}\b' "$out")
      python3 bench/exposure.py notify "fidelity export $1 $h: $n lines, raw IPv4 found: $ip (attempt $try)"
      continue 2
    fi
    [ "$try" -lt 3 ] && sleep 120
  done
  python3 bench/exposure.py notify "ALERT fidelity export $1 $h failed after 3 attempts"
done
