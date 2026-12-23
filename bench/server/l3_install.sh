#!/usr/bin/env bash
# L3 setup, once per VM, before set_arm.sh L3 <arm>. Run as: sudo bash l3_install.sh  (from the folder with bw-l3-fw.sh)
# Installs bw-l3-fw and a boot unit that re-applies the highport firewall after a reboot (the image's iptables rules
# and the nft table are not persistent otherwise). Changes nothing on the running system until set_arm.sh runs.
set -euo pipefail
install -m 700 "$(dirname "$0")/bw-l3-fw.sh" /usr/local/sbin/bw-l3-fw
cat > /etc/systemd/system/benchwerk-l3.service <<'UNIT'
[Unit]
Description=benchwerk L3/L4 firewall (bw-l3-fw boot)
ConditionPathExists=/etc/benchwerk/l3-highport
After=benchwerk-fw.service netfilter-persistent.service

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/bw-l3-fw boot
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable benchwerk-l3.service
echo "l3 installed: $(sha256sum /usr/local/sbin/bw-l3-fw | cut -c1-12)"
