#!/usr/bin/env bash
# Round L2: install fail2ban 1.1.1 and CrowdSec v1.8.1 + nftables bouncer v0.0.36 on one study VM, all DISABLED.
# Offline: the VM's egress allowlist reaches no mirror or hub. Run as: sudo bash l2_install.sh /tmp/l2
# /tmp/l2 holds the release archives (sha256 checked below) and cs_env.tgz: the CrowdSec environment the replay used
# (built by CrowdSec's own test_env.sh from the same release: same hub items and versions, bench/replay/README.md).
# Nothing starts here; `set_arm.sh L2 fail2ban|crowdsec` switches one stack on (with rollback and login confirmation).
set -euo pipefail

D="${1:?bundle dir}"
cd "$D"
sha256sum -c <<'EOF'
4be0ea0488e32de260058462a44a040f0542cd26a9fb6fa6d2514f9dd8ec1609  fail2ban-1.1.1.tar.gz
f86e4b72693549d99f40a9402abefb894108f047a3fbe6e72fada25ee17ce88b  crowdsec-firewall-bouncer-linux-amd64-v0.0.36.tgz
EOF
sha256sum -c cs_env.tgz.sha256
OWN=$(python3 -c "import json;print(' '.join(json.load(open('/etc/benchwerk/config.json'))['exempt_ips']))")

# ---- fail2ban 1.1.1 from the release source, upstream defaults ---------------------------------------------------------
# upstream jail.conf: maxretry 5, findtime 10m, bantime 10m, banaction iptables-multiport; sshd jail mode normal,
# log /var/log/auth.log (paths-debian.conf, rsyslog). Local changes only: the jail is enabled, our own IPs are ignored,
# and the log goes to the journal (the recorder reads ban lines there).
tar -xzf fail2ban-1.1.1.tar.gz -C /opt
ln -sfn /opt/fail2ban-1.1.1 /opt/fail2ban
mkdir -p /etc/fail2ban
cp -a /opt/fail2ban/config/. /etc/fail2ban/
cat > /etc/fail2ban/fail2ban.local <<EOF
[Definition]
logtarget = SYSTEMD-JOURNAL
EOF
cat > /etc/fail2ban/jail.local <<EOF
# benchwerk L2: upstream defaults; only the jail switch and our own IPs (laptop, controller)
[DEFAULT]
ignoreip = 127.0.0.1/8 ::1 $OWN

[sshd]
enabled = true
EOF
cat > /etc/systemd/system/fail2ban.service <<'EOF'
[Unit]
Description=fail2ban 1.1.1 (benchwerk L2, release source)
After=network.target rsyslog.service

[Service]
Type=simple
Environment=PYTHONPATH=/opt/fail2ban
ExecStartPre=/bin/mkdir -p /run/fail2ban
ExecStart=/usr/bin/python3 /opt/fail2ban/bin/fail2ban-server -xf -c /etc/fail2ban start
ExecStop=/usr/bin/python3 /opt/fail2ban/bin/fail2ban-client -c /etc/fail2ban stop
Restart=on-failure

[Install]
WantedBy=multi-user.target
EOF
PYTHONPATH=/opt/fail2ban python3 /opt/fail2ban/bin/fail2ban-client -c /etc/fail2ban -t

# ---- CrowdSec v1.8.1: the replay's environment, live: LAPI + agent on auth.log, not enrolled (D5) ---------------------
rm -rf /opt/crowdsec
mkdir -p /opt/crowdsec
tar -xzf cs_env.tgz -C /opt/crowdsec
sed -i 's#/opt/bw-replay/cs/env#/opt/crowdsec#g; s#user: "\$USER"#user: nobody#; s#group: "\$USER"#group: nogroup#' \
  /opt/crowdsec/dev.yaml
find /opt/crowdsec/config -type l | while read -r l; do
  ln -sfn "$(readlink "$l" | sed 's#^/opt/bw-replay/cs/env#/opt/crowdsec#')" "$l"
done
: > /opt/crowdsec/config/online_api_credentials.yaml          # central API off: no enrolment, no signal sharing
cat > /opt/crowdsec/config/acquis.yaml <<'EOF'
# benchwerk L2: the same sshd lines fail2ban reads (rsyslog), parsed as syslog like the replay
filenames:
  - /var/log/auth.log
labels:
  type: syslog
EOF
mkdir -p /opt/crowdsec/config/parsers/s02-enrich
{
  echo "name: benchwerk/own-ips"
  echo "description: \"our own IPs (laptop, controller): never banned\""
  echo "whitelist:"
  echo "  reason: \"own access\""
  echo "  ip:"
  for ip in $OWN; do echo "    - \"$ip\""; done
} > /opt/crowdsec/config/parsers/s02-enrich/benchwerk-own-ips.yaml
rm -f /opt/crowdsec/data/crowdsec.db*
CS="/opt/crowdsec/cscli -c /opt/crowdsec/dev.yaml"
$CS machines add benchwerk --auto --force >/dev/null
KEY=$($CS bouncers add benchwerk-fw -o raw)
cat > /etc/systemd/system/crowdsec.service <<'EOF'
[Unit]
Description=CrowdSec v1.8.1 (benchwerk L2, not enrolled)
After=network.target rsyslog.service

[Service]
Type=notify
ExecStartPre=/opt/crowdsec/crowdsec -c /opt/crowdsec/dev.yaml -t -error
ExecStart=/opt/crowdsec/crowdsec -c /opt/crowdsec/dev.yaml
Restart=always
RestartSec=60

[Install]
WantedBy=multi-user.target
EOF

# ---- CrowdSec firewall bouncer v0.0.36, nftables mode ------------------------------------------------------------------
tar -xzf crowdsec-firewall-bouncer-linux-amd64-v0.0.36.tgz -C /tmp
B=/tmp/crowdsec-firewall-bouncer-v0.0.36
install -m 755 "$B/crowdsec-firewall-bouncer" /usr/local/bin/crowdsec-firewall-bouncer
mkdir -p /etc/crowdsec/bouncers
sed -e "s#^mode:.*#mode: nftables#" -e "s#^api_url:.*#api_url: http://127.0.0.1:8081/#" \
    -e "s#^api_key:.*#api_key: $KEY#" "$B/config/crowdsec-firewall-bouncer.yaml" \
    > /etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml
chmod 600 /etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml
sed -e "s#\${BIN}#/usr/local/bin/crowdsec-firewall-bouncer#g" -e "s#\${CFG}#/etc/crowdsec/bouncers#g" \
    "$B/config/crowdsec-firewall-bouncer.service" > /etc/systemd/system/crowdsec-firewall-bouncer.service

systemctl daemon-reload
systemctl disable --now fail2ban.service crowdsec.service crowdsec-firewall-bouncer.service 2>/dev/null || true
echo "installed, all disabled: fail2ban $(PYTHONPATH=/opt/fail2ban python3 /opt/fail2ban/bin/fail2ban-client -V | head -1)," \
     "$(/opt/crowdsec/crowdsec -version 2>&1 | grep -m1 -i version), bouncer v0.0.36"
