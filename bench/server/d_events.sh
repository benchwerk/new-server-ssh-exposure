#!/usr/bin/env bash
# benchwerk D test events (d_plan.md): 6 harmless event types x 5 repetitions, one every 10 minutes (~5 h).
# Run from an ssh login so the audit login uid stays ours:  sudo setsid nohup bash d_events.sh >/dev/null 2>&1 &
# Each line in /var/log/bw-d/events.jsonl holds the VM time (date +%s.%N) taken just before the event.
# Changes are reverted 30 s later, except repetition 5 of types 1-4: those stay until the next hourly AIDE check has
# finished, then are reverted. Do not run `exposure.py check` while this runs: its blocked test connects also match
# the bw-egress rule.
set -uo pipefail
D=/var/log/bw-d
GAP=${GAP:-600}
mkdir -p "$D" /tmp/bw-d
cp -p /etc/ssh/sshd_config "$D/sshd_config.orig"
SHA0=$(sha256sum /etc/ssh/sshd_config | cut -d' ' -f1)
log() { echo "{\"ev\":\"$1\",\"type\":\"$2\",\"rep\":$3,\"t\":$4}" >> "$D/events.jsonl"; }

act() {   # type rep
  case "$1" in
    user)   t=$(date +%s.%N); useradd -M -s /usr/sbin/nologin "bwdtest$2" ;;
    suid)   cp /bin/true "/tmp/bw-d/true$2"; t=$(date +%s.%N); chmod u+s "/tmp/bw-d/true$2" ;;
    sshd)   t=$(date +%s.%N); echo "# benchwerk D test $2" >> /etc/ssh/sshd_config; sshd -t ;;
    cron)   t=$(date +%s.%N); echo "# benchwerk D test $2" > "/etc/cron.d/bw-d-test$2" ;;
    canary) t=$(date +%s.%N); cat /etc/bw-canary > /dev/null ;;
    egress) t=$(date +%s.%N); python3 -c 'import socket; s=socket.socket(); s.setblocking(False); s.connect_ex(("9.9.9.9", 80)); s.close()' ;;
  esac
  log event "$1" "$2" "$t"
}

revert() {   # type rep
  case "$1" in
    user) userdel "bwdtest$2" ;;
    suid) rm -f "/tmp/bw-d/true$2" ;;
    sshd) cp "$D/sshd_config.orig" /etc/ssh/sshd_config; sshd -t ;;
    cron) rm -f "/etc/cron.d/bw-d-test$2" ;;
    *) return ;;
  esac
  log revert "$1" "$2" "$(date +%s.%N)"
}

log start - 0 "$(date +%s.%N)"
for rep in 1 2 3 4 5; do
  for type in user suid sshd cron canary egress; do
    act "$type" "$rep"
    if [ "$rep" -lt 5 ] || [ "$type" = canary ] || [ "$type" = egress ]; then sleep 30; revert "$type" "$rep"; sleep $((GAP - 30))
    else sleep "$GAP"; fi
  done
done

# repetition 5 of types 1-4 stays until an AIDE check that started after the last of them has finished
last=$(grep '"rep":5' "$D/events.jsonl" | grep '"type":"cron"' | sed -E 's/.*"t":([0-9.]+).*/\1/')
until [ -f "$D/aide.jsonl" ] && python3 - "$last" "$D/aide.jsonl" <<'PY'
import json, sys
t = float(sys.argv[1])
sys.exit(0 if any(r.get("ev") == "aide-check" and r["t0"] > t for r in map(json.loads, open(sys.argv[2]))) else 1)
PY
do sleep 60; done
for type in user suid sshd cron; do revert "$type" 5; done
[ "$(sha256sum /etc/ssh/sshd_config | cut -d' ' -f1)" = "$SHA0" ] && ok=true || ok=false
echo "{\"ev\":\"done\",\"t\":$(date +%s.%N),\"sshd_config_restored\":$ok}" >> "$D/events.jsonl"
