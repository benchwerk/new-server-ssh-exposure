#!/bin/sh
# L3/L4 firewall for the `highport` and `tarpit` arms (installed as /usr/local/sbin/bw-l3-fw). As root: bw-l3-fw on|tarpit|off
#   on      (L3 highport) the image's iptables accepts the high port; a separate nft table answers every other source's
#           SYN to :22 the way this image answers any closed port (ICMP host-prohibited, the image's final iptables
#           REJECT), so to a scanner :22 looks exactly like a port nobody listens on. Own IPs (exempt list) still reach :22.
#   tarpit  (L4) as `on`, but other sources' connections to :22 are redirected (nat prerouting) to endlessh-go on
#           TARPIT, which the image's iptables then accepts. Own IPs still reach the real sshd on :22.
#   off     removes all of it (the `port22` arm, and the rollback)
# The SYN log (table inet benchwerk, input, priority -10) runs before the input rules, so every SYN is still logged;
# after the redirect its destination port reads TARPIT instead of 22.
# benchwerk-l3.service runs `bw-l3-fw boot` at boot: the mode stored in /etc/benchwerk/l3-highport.
set -eu
HIGH=47613
TARPIT=2222
acc() { echo "-p tcp -m state --state NEW -m tcp --dport $1 -j ACCEPT"; }

ipt_on()  { iptables -C INPUT $(acc $1) 2>/dev/null || iptables -I INPUT 5 $(acc $1); }
ipt_off() { while iptables -C INPUT $(acc $1) 2>/dev/null; do iptables -D INPUT $(acc $1); done; }

MODE="${1:?on|tarpit|off}"
if [ "$MODE" = boot ]; then           # benchwerk-l3.service: re-apply the stored mode (empty file = on, as in v0.2.8)
  MODE=$(cat /etc/benchwerk/l3-highport 2>/dev/null || echo off); [ -n "$MODE" ] || MODE=on
fi
case "$MODE" in
  on|tarpit)
    EXEMPT=$(python3 -c 'import json; c = json.load(open("/etc/benchwerk/config.json")); print(", ".join(c.get("exempt_ips") or [c["laptop_ip"]]))')
    ipt_on $HIGH
    if [ "$MODE" = tarpit ]; then
      ipt_on $TARPIT
      RULES="  chain pre22 {
    type nat hook prerouting priority dstnat; policy accept;
    ip saddr { $EXEMPT } accept
    meta nfproto ipv4 tcp dport 22 redirect to :$TARPIT
  }"
    else
      ipt_off $TARPIT
      RULES="  chain in22 {
    type filter hook input priority -5; policy accept;
    iif \"lo\" accept
    ip saddr { $EXEMPT } accept
    tcp dport 22 ct state new meta nfproto ipv4 reject with icmp type host-prohibited
    tcp dport 22 ct state new meta nfproto ipv6 reject with icmpv6 type admin-prohibited
  }"
    fi
    nft -f - <<EOF
table inet benchwerk_l3
delete table inet benchwerk_l3
table inet benchwerk_l3 {
$RULES
}
EOF
    echo "$MODE" > /etc/benchwerk/l3-highport ;;
  off)
    ipt_off $HIGH
    ipt_off $TARPIT
    nft delete table inet benchwerk_l3 2>/dev/null || true
    rm -f /etc/benchwerk/l3-highport ;;
  *) echo "usage: bw-l3-fw on|tarpit|off"; exit 1 ;;
esac
