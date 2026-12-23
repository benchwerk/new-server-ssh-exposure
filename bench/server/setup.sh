#!/usr/bin/env bash
# Baseline configuration for one study VM (Ubuntu 26.04, OCI VM.Standard.E2.1.Micro). Idempotent.
# Run by `exposure.py deploy <vm> [--exempt IP]` as: sudo bash /tmp/setup.sh <vm-name> <own-ip>[,<own-ip>...]
# (own IPs: the laptop first, then the controller; never counted, never penalised)
# Safety order: back up -> arm a 3-minute rollback -> validate (sshd -t, nft -c) -> apply -> the laptop confirms with a
# NEW login and cancels the rollback. If the new login fails, the rollback restores the previous state by itself.
set -euo pipefail

VM="${1:?vm name}"
EXEMPT="${2:?own public ip(s), comma-separated}"
IFS=, read -ra EXEMPT_LIST <<< "$EXEMPT"
for ip in "${EXEMPT_LIST[@]}"; do
  [[ "$ip" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || { echo "own ip looks wrong: $ip"; exit 1; }
done
SRC=${BW_SRC:-/tmp}              # round X: cloud-init unpacks the files elsewhere
BK=/var/backups/benchwerk/$(date -u +%Y%m%dT%H%M%SZ)
mkdir -p "$BK" /etc/benchwerk /opt/benchwerk /var/lib/benchwerk

# ---- 1. back up what we touch -----------------------------------------------------------------------------------------
cp -a /etc/ssh/sshd_config.d "$BK/" 2>/dev/null || true
cp -a /etc/chrony/sources.d "$BK/" 2>/dev/null || true
cp -a /etc/logrotate.d/rsyslog "$BK/" 2>/dev/null || true
nft list table inet benchwerk > "$BK/benchwerk.nft.before" 2>/dev/null || true
echo "backup: $BK"

# ---- 2. arm the rollback (restores sshd drop-ins and removes our firewall table) ---------------------------------------
cat > /usr/local/sbin/bw-rollback <<EOF
#!/bin/sh
nft delete table inet benchwerk 2>/dev/null
rm -f /etc/ssh/sshd_config.d/00-benchwerk.conf
cp -a $BK/sshd_config.d/. /etc/ssh/sshd_config.d/ 2>/dev/null
systemctl reload ssh
logger -t benchwerk "rollback executed (backup $BK)"
EOF
chmod 700 /usr/local/sbin/bw-rollback
systemctl stop bw-rollback.timer 2>/dev/null || true
systemctl reset-failed bw-rollback.service bw-rollback.timer 2>/dev/null || true
if [ "${BW_NO_ROLLBACK:-0}" = 1 ]; then   # round X, first boot only: no earlier state to return to, nobody to confirm
  echo "rollback not armed (first boot)"
else
  systemd-run --quiet --unit=bw-rollback --on-active=180 /usr/local/sbin/bw-rollback
  echo "rollback armed: runs in 180 s unless cancelled"
fi

# ---- 3. tool, config, recorder unit ------------------------------------------------------------------------------------
install -m 755 "$SRC/exposure.py" /opt/benchwerk/exposure.py
install -m 644 "$SRC/benchwerk-record.service" /etc/systemd/system/benchwerk-record.service
python3 - "$VM" "$EXEMPT" <<'EOF'
import json, os, sys
p = "/etc/benchwerk/config.json"
cfg = json.load(open(p)) if os.path.exists(p) else {}
cfg.setdefault("round", "setup"); cfg.setdefault("arm", "baseline")
cfg["vm"], cfg["exempt_ips"] = sys.argv[1], sys.argv[2].split(",")
cfg.pop("laptop_ip", None)
open(p, "w").write(json.dumps(cfg, indent=2, sort_keys=True) + "\n"); os.chmod(p, 0o600)
EOF

# ---- 4. sshd: key-only, verbose logging, penalties off (unshaped baseline), own IPs exempt -----------------------------
# 00- sorts before the image's 50-cloud-init.conf / 60-cloudimg-settings.conf; in sshd the first value wins.
cat > /etc/ssh/sshd_config.d/00-benchwerk.conf <<EOF
# benchwerk study baseline (new-server-ssh-exposure). Round-specific settings are changed by the round, not here.
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin no
LogLevel VERBOSE
PerSourcePenalties no
PerSourcePenaltyExemptList $EXEMPT
EOF
sshd -t
systemctl reload ssh

# ---- 5. time from OCI's own NTP instead of public pools (egress stays closed) -----------------------------------------
if [ -f /etc/chrony/sources.d/ubuntu-ntp-pools.sources ]; then
  mv /etc/chrony/sources.d/ubuntu-ntp-pools.sources /etc/chrony/sources.d/ubuntu-ntp-pools.sources.disabled
fi
echo "server 169.254.169.254 iburst" > /etc/chrony/sources.d/oci.sources
chronyc reload sources >/dev/null || systemctl restart chrony

# ---- 6. no automatic package changes during rounds (updates happen in maintenance windows, logged) --------------------
systemctl disable --now unattended-upgrades.service apt-daily.timer apt-daily-upgrade.timer >/dev/null 2>&1 || true
# background fetchers that would only produce blocked egress (fwupd metadata, Ubuntu motd news)
systemctl disable --now fwupd-refresh.timer motd-news.timer >/dev/null 2>&1 || true

# ---- 7. logs: journald without rate limiting (no silently dropped lines), capped; short retention of raw logs ----------
mkdir -p /etc/systemd/journald.conf.d
cat > /etc/systemd/journald.conf.d/benchwerk.conf <<'EOF'
[Journal]
RateLimitIntervalSec=0
SystemMaxUse=300M
MaxRetentionSec=3day
EOF
systemctl restart systemd-journald
# raw auth/kern logs contain unhashed IPs: rotate daily, keep 2
sed -i -E 's/^\s*weekly/\tdaily/; s/^\s*rotate [0-9]+/\trotate 2/' /etc/logrotate.d/rsyslog

# ---- 8. firewall: SYN logging on every port + egress allowlist ---------------------------------------------------------
OSN=$(tr -d '\r' < "$SRC/oci-osn-eu-frankfurt-1.txt" | grep -vE '^\s*(#|$)' | paste -sd, -)
cat > /etc/benchwerk/benchwerk.nft <<EOF
# benchwerk: log new inbound TCP connections (all ports), restrict outbound traffic. Loaded after the image's iptables.
table inet benchwerk
delete table inet benchwerk
table inet benchwerk {
  counter syn_all {}
  counter syn_logged {}
  counter egress_dropped {}
  set osn4 { type ipv4_addr; flags interval; elements = { $OSN } }

  chain in_log {
    type filter hook input priority -10; policy accept;
    iif "lo" accept
    ip saddr { $EXEMPT } accept
    tcp flags & (syn | ack | fin | rst) == syn ct state new counter name syn_all limit rate 200/second burst 400 packets counter name syn_logged log prefix "bw-syn " level info
  }

  chain out {
    type filter hook output priority filter; policy drop;
    oif "lo" accept
    ct state established,related accept
    ip daddr 169.254.0.0/16 accept comment "OCI metadata, DNS, NTP, iSCSI, DHCP"
    udp dport 67 accept comment "DHCP"
    meta l4proto ipv6-icmp accept
    ip daddr @osn4 tcp dport 443 accept comment "OCI services, Frankfurt (oracle-cloud-agent, monitoring)"
    limit rate 10/minute log prefix "bw-egress-drop " level info
    counter name egress_dropped
  }
}
EOF
nft -c -f /etc/benchwerk/benchwerk.nft
nft -f /etc/benchwerk/benchwerk.nft
cat > /etc/systemd/system/benchwerk-fw.service <<'EOF'
[Unit]
Description=benchwerk firewall table (SYN logging, egress allowlist)
After=netfilter-persistent.service network-pre.target
Before=network-online.target
[Service]
Type=oneshot
ExecStart=/usr/sbin/nft -f /etc/benchwerk/benchwerk.nft
RemainAfterExit=yes
[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable benchwerk-fw.service >/dev/null 2>&1
systemctl enable benchwerk-record.service >/dev/null 2>&1

echo "setup applied on $VM. sshd -T summary:"
sshd -T | grep -iE '^(passwordauthentication|kbdinteractiveauthentication|permitrootlogin|loglevel|persourcepenalties|persourcepenaltyexemptlist) '
