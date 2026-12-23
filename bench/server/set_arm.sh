#!/usr/bin/env bash
# Switch one study VM to a round and arm (live rounds, e.g. L1). Run as: sudo bash set_arm.sh <round> <arm>
# Safety order as in setup.sh: back up -> arm a 3-minute rollback -> validate (sshd -t) -> apply -> the laptop
# confirms with a NEW login and stops bw-rollback.timer. If that login fails, the rollback restores the previous sshd
# drop-ins and config by itself. Only the arm's settings change (L3: sshd ports and bw-l3-fw); own-IP list stays.
set -euo pipefail

ROUND="${1:?round}"
ARM="${2:?arm}"
CONF=/etc/ssh/sshd_config.d/00-benchwerk.conf
BK=/var/backups/benchwerk/$(date -u +%Y%m%dT%H%M%SZ)-$ROUND-$ARM
mkdir -p "$BK"

# ---- 1. back up what we touch -----------------------------------------------------------------------------------------
cp -a /etc/ssh/sshd_config.d "$BK/"
cp -a /etc/benchwerk/config.json "$BK/"
echo "backup: $BK"

# ---- 2. arm the rollback ----------------------------------------------------------------------------------------------
L3FW_WAS=off                                   # L3/L4 firewall mode to restore (an empty file from v0.2.8 = on)
if [ -e /etc/benchwerk/l3-highport ]; then L3FW_WAS=$(cat /etc/benchwerk/l3-highport); [ -n "$L3FW_WAS" ] || L3FW_WAS=on; fi
cat > /usr/local/sbin/bw-rollback <<EOF
#!/bin/sh
rm -rf /etc/ssh/sshd_config.d && cp -a $BK/sshd_config.d /etc/ssh/
cp -a $BK/config.json /etc/benchwerk/config.json
systemctl disable --now fail2ban.service crowdsec-firewall-bouncer.service crowdsec.service endlessh-go.service 2>/dev/null
[ -x /usr/local/sbin/bw-l3-fw ] && /usr/local/sbin/bw-l3-fw $L3FW_WAS
systemctl daemon-reload
systemctl restart ssh.socket
systemctl reload ssh
systemctl restart benchwerk-record
logger -t benchwerk "rollback executed (backup $BK)"
EOF
chmod 700 /usr/local/sbin/bw-rollback
systemctl stop bw-rollback.timer 2>/dev/null || true
systemctl reset-failed bw-rollback.service bw-rollback.timer 2>/dev/null || true
systemd-run --quiet --unit=bw-rollback --on-active=180 /usr/local/sbin/bw-rollback
echo "rollback armed: runs in 180 s unless cancelled"

# ---- 3. the arm's sshd setting ------------------------------------------------------------------------------------------
# baseline: "PerSourcePenalties no" (the unshaped baseline). penalties-default: the line is removed, so sshd's own
# default applies; `check` then confirms the effective value equals ARMS["penalties-default"] in exposure.py.
# L2 arms (fail2ban, crowdsec): sshd on the baseline, exactly one defence running (bench/server/l2_install.sh)
# L3 arms (port22, highport): sshd on the baseline; highport adds a second Port (01-benchwerk-l3.conf, picked up by
# Ubuntu's sshd-socket-generator on daemon-reload) and bw-l3-fw (bench/server/bw-l3-fw.sh)
L3CONF=/etc/ssh/sshd_config.d/01-benchwerk-l3.conf
# L6 arm allowlist: same VM settings as port22; the cloud NSG does the filtering (l6_plan.md)
# D arm detect: same sshd settings as port22; auditd (d_install.sh) runs, every other arm leaves it as it is (d_plan.md)
# L5 arm modern: port22 plus the algorithm drop-in (l5_plan.md); every other arm removes it
L5CONF=/etc/ssh/sshd_config.d/02-benchwerk-l5.conf
if [ "$ARM" = modern ]; then
  cat > "$L5CONF" <<'L5'
KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org
Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com
MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com
HostKeyAlgorithms ssh-ed25519
L5
else
  rm -f "$L5CONF"
fi
case "$ARM" in
  port22|highport|tarpit|modern|allowlist|detect)
    grep -qx "PerSourcePenalties no" "$CONF" || sed -i '/^PerSourcePenaltyExemptList /i PerSourcePenalties no' "$CONF"
    if [ "$ARM" = highport ] || [ "$ARM" = tarpit ]; then printf 'Port 22\nPort 47613\n' > "$L3CONF"; else rm -f "$L3CONF"; fi ;;
  baseline|fail2ban|crowdsec)
    grep -qx "PerSourcePenalties no" "$CONF" || sed -i '/^PerSourcePenaltyExemptList /i PerSourcePenalties no' "$CONF" ;;
  penalties-default)
    sed -i '/^PerSourcePenalties no$/d' "$CONF" ;;
  *) echo "unknown arm $ARM"; exit 1 ;;
esac
sshd -t
case "$ARM" in
  port22|highport|tarpit|modern|allowlist|detect)
    case "$ARM" in highport) /usr/local/sbin/bw-l3-fw on ;; tarpit) /usr/local/sbin/bw-l3-fw tarpit ;;
                   *) /usr/local/sbin/bw-l3-fw off ;; esac
    systemctl daemon-reload
    systemctl restart ssh.socket ;;
esac
systemctl reload ssh

# ---- 4. round label, recorder restart (it reads the round at start; resumes at the journal cursor) --------------------
if [ "$ARM" = fail2ban ]; then
  systemctl disable --now crowdsec-firewall-bouncer.service crowdsec.service endlessh-go.service 2>/dev/null || true
  systemctl enable --now fail2ban.service
elif [ "$ARM" = tarpit ]; then
  systemctl disable --now fail2ban.service crowdsec-firewall-bouncer.service crowdsec.service 2>/dev/null || true
  systemctl enable --now endlessh-go.service
elif [ "$ARM" = crowdsec ]; then
  systemctl disable --now fail2ban.service endlessh-go.service 2>/dev/null || true
  systemctl enable --now crowdsec.service crowdsec-firewall-bouncer.service
else
  systemctl disable --now fail2ban.service crowdsec-firewall-bouncer.service crowdsec.service endlessh-go.service \
    2>/dev/null || true
fi
python3 /opt/benchwerk/exposure.py round "$ROUND" "$ARM"
systemctl restart benchwerk-record
sleep 8
python3 /opt/benchwerk/exposure.py check --quiet && echo "check passed" || echo "CHECK FAILED"
grep -E "^PerSourcePenalt" "$CONF" | sed -E 's/(ExemptList ).*/\1<own IPs>/'
