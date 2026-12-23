#!/usr/bin/env bash
# L4 setup, once per VM, before set_arm.sh L4 tarpit. Run as: sudo bash l4_install.sh <endlessh binary>
# Installs endlessh-go 2026.0730.0 (the binary from the project's Docker image shizunge/endlessh-go:2026.0730.0,
# amd64 digest sha256:837c7e6b...; the release has no other binaries) and its unit, disabled. Flags as in that image
# (-logtostderr -v=1, so one ACCEPT and one CLOSE line per connection reach the journal), upstream defaults otherwise
# (1 s interval, 32-byte lines, 4096 clients, no Prometheus, no GeoIP: the VM has no internet). Listens on :2222;
# bw-l3-fw tarpit redirects other sources' :22 there. Also refreshes bw-l3-fw (tarpit and boot modes).
set -euo pipefail
BIN="${1:?endlessh binary}"
WANT=1362f8cd00ed4769cf786777dd7d5600328d391600eaf5cd4bfec3424634cb4c
[ "$(sha256sum "$BIN" | cut -d' ' -f1)" = "$WANT" ] || { echo "endlessh binary sha256 mismatch"; exit 1; }
install -m 755 "$BIN" /usr/local/bin/endlessh-go
install -m 700 "$(dirname "$0")/bw-l3-fw.sh" /usr/local/sbin/bw-l3-fw
sed -i 's#^ExecStart=/usr/local/sbin/bw-l3-fw on$#ExecStart=/usr/local/sbin/bw-l3-fw boot#' /etc/systemd/system/benchwerk-l3.service
cat > /etc/systemd/system/endlessh-go.service <<'UNIT'
[Unit]
Description=endlessh-go SSH tarpit (benchwerk L4)
After=network.target

[Service]
ExecStart=/usr/local/bin/endlessh-go -logtostderr -v=1 -host=0.0.0.0 -port=2222
DynamicUser=yes
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
Restart=on-failure

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
echo "l4 installed: endlessh-go $(sha256sum /usr/local/bin/endlessh-go | cut -c1-12), bw-l3-fw $(sha256sum /usr/local/sbin/bw-l3-fw | cut -c1-12)"
