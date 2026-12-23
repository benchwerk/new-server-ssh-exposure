#!/usr/bin/env bash
# D setup on one VM (d_plan.md). Run as: sudo bash d_install.sh   (from the folder holding d_watch.py)
# Installs auditd and AIDE from the Ubuntu archive in a maintenance window, writes the published audit rules, builds
# the AIDE database, replaces AIDE's daily timer with an hourly check, and starts the watcher that stamps the arrival
# time of every matching audit line. Then: set_arm.sh D detect. Removal: d_install.sh purge.
set -euo pipefail
D=/var/log/bw-d
if [ "${1:-}" = purge ]; then
  systemctl disable --now bw-d-watch.service 2>/dev/null || true
  rm -f /etc/systemd/system/bw-d-watch.service /etc/cron.d/bw-aide /usr/local/sbin/bw-aide-check
  python3 /opt/benchwerk/exposure.py maint on
  DEBIAN_FRONTEND=noninteractive apt-get purge -y auditd aide aide-common
  DEBIAN_FRONTEND=noninteractive apt-get autoremove -y
  python3 /opt/benchwerk/exposure.py maint off
  rm -rf /var/lib/aide /etc/audit /var/log/audit /tmp/bw-d /etc/bw-canary
  systemctl daemon-reload
  systemctl start benchwerk-record
  echo "d purged (results kept in $D)"
  exit 0
fi

python3 /opt/benchwerk/exposure.py maint on
DEBIAN_FRONTEND=noninteractive apt-get update -q
DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends auditd aide aide-common
python3 /opt/benchwerk/exposure.py maint off
systemctl start benchwerk-record
dpkg-query -W auditd aide aide-common

mkdir -p "$D" /tmp/bw-d
echo "benchwerk D canary: reading this file is a test event" > /etc/bw-canary
chmod 600 /etc/bw-canary

# ---- auditd rules (published as-is) -----------------------------------------------------------------------------------
cat > /etc/audit/rules.d/bw-d.rules <<'RULES'
## benchwerk D (d_plan.md): one key per test event type
-w /etc/passwd -p wa -k bw-user
-w /etc/shadow -p wa -k bw-user
-a always,exit -F arch=b64 -S chmod,fchmod,fchmodat,fchmodat2 -F dir=/tmp -k bw-suid
-w /etc/ssh/sshd_config -p wa -k bw-sshd
-w /etc/cron.d -p wa -k bw-cron
-a always,exit -F arch=b64 -S open,openat,openat2 -F path=/etc/bw-canary -F auid>=1000 -F auid!=unset -k bw-canary
-a always,exit -F arch=b64 -S connect -F a2=16 -F success=0 -F auid>=1000 -F auid!=unset -k bw-egress
RULES
augenrules --load
systemctl enable --now auditd
auditctl -l

# ---- AIDE: Ubuntu's default config + the /tmp test folder; hourly check instead of the daily timer ---------------------
echo "/tmp/bw-d Full" > /etc/aide/aide.conf.d/99_bw_d
systemctl disable --now dailyaidecheck.timer 2>/dev/null || true
t0=$(date +%s.%N)
nice -n 19 ionice -c3 aideinit -y -f >/dev/null
cp -f /var/lib/aide/aide.db.new /var/lib/aide/aide.db
echo "{\"ev\":\"aide-init\",\"t0\":$t0,\"t1\":$(date +%s.%N)}" >> "$D/aide.jsonl"
cat > /usr/local/sbin/bw-aide-check <<'CHK'
#!/bin/sh
# hourly AIDE check (benchwerk D): the report's changed paths, with the check's start and end time
D=/var/log/bw-d
t0=$(date +%s.%N)
out=$(nice -n 19 ionice -c3 aide --config /etc/aide/aide.conf --check 2>&1)
rc=$?
t1=$(date +%s.%N)
paths=$(printf '%s\n' "$out" | sed -nE 's/^(f|d|l)[^:]*: (\/[^ ]*)$/\2/p; s/^(added|removed|changed): (\/[^ ]*)$/\2/p' | sort -u \
        | python3 -c 'import json,sys; print(json.dumps([l.strip() for l in sys.stdin if l.strip()]))')
echo "{\"ev\":\"aide-check\",\"t0\":$t0,\"t1\":$t1,\"rc\":$rc,\"paths\":$paths}" >> $D/aide.jsonl
{ echo "=== check $t0 $t1 rc=$rc"; printf '%s\n' "$out"; } >> $D/aide-reports.txt
CHK
chmod 755 /usr/local/sbin/bw-aide-check
echo "0 * * * * root /usr/local/sbin/bw-aide-check" > /etc/cron.d/bw-aide

# ---- watcher ----------------------------------------------------------------------------------------------------------
install -m 755 "$(dirname "$0")/d_watch.py" /usr/local/sbin/bw-d-watch
cat > /etc/systemd/system/bw-d-watch.service <<'UNIT'
[Unit]
Description=benchwerk D: arrival time of matching audit lines
After=auditd.service

[Service]
ExecStart=/usr/bin/python3 /usr/local/sbin/bw-d-watch
Restart=on-failure

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable --now bw-d-watch.service
echo "d installed: auditd $(dpkg-query -W -f='${Version}' auditd), aide $(dpkg-query -W -f='${Version}' aide)"
