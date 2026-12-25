#!/bin/bash
# Automatic IPv6 in real VMs: address and prefix from a simulated provider, the inside network, prefix
# change, loss of the link, and the prefix moving between two nodes.   usage: ARGOS_LAB_DIR=... lab/test_ipv6.sh [lab]
# Without the ha and firewall modules: the role comes from /run/role, the shared file is copied here, and a small
# nftables table does what the firewall does. A scan from outside belongs to the whole system's test.
set -u
cd "$(dirname "$0")/.."
LAB=${1:-wan}
lab() { "${PYTHON:-python3}" lab/lab.py "$@"; }
on() { lab ssh "$LAB" "$@"; }
failed=0
check() { if [ "$2" = 0 ]; then echo "PASS $1"; else echo "FAIL $1"; failed=1; fi; }
finish() { [ -n "${KEEP:-}" ] || lab down "$LAB"; exit $failed; }
trap 'failed=1; finish' INT TERM
lab up "$LAB" fw1 fw2 client isp || { failed=1; finish; }
P1=2804:14c:aa00:: P2=2804:14c:bb00::
# VirtualBox's own network announces itself as an IPv6 router on mgmt0, and leads nowhere. The provider hears
# its own announcements on wan0 and wan1.
for v in fw1 fw2 client isp; do on $v 'c=mgmt0; [ $(hostname) = isp ] && c="mgmt0 wan0 wan1"
  for i in $c; do d=/etc/systemd/network/10-netplan-$i.network.d; mkdir -p $d; printf "[Network]\nIPv6AcceptRA=no\n" > $d/ra.conf; done
  networkctl reload; for i in $(seq 40); do ip -6 route show default | grep -q mgmt0 || exit 0; ip -6 route del default dev mgmt0; sleep .25; done; exit 1'; check "$v: no router from the lab itself" $?; done
for v in fw1 fw2 isp; do on $v 'mkdir -p /opt/argos-test'; lab push "$LAB" $v argos/ /opt/argos-test/argos/; done
lab push "$LAB" isp tests/provider6.py /root/provider6.py
for v in fw1 fw2; do
  lab push "$LAB" $v lab/wan_driver.py /root/drv.py
  on $v 'cat > /root/n.nft; sysctl -qw net.ipv6.conf.all.forwarding=1 net.ipv4.ip_forward=1; nft -f /root/n.nft; echo backup > /run/role; python3 /root/drv.py conf ipv6
    systemd-run -q --unit=drv python3 /root/drv.py run' <<'E2'
table inet argos {
  set pd6_wan0 { type ipv6_addr; flags interval; }
  set pd6_wan1 { type ipv6_addr; flags interval; }
  chain pre { type filter hook prerouting priority mangle; ct mark and 0xfff != 0 iifname "lan0" meta mark set ct mark and 0xfff
  }
  chain post { type filter hook postrouting priority mangle
    fib saddr type != local ct state new ct mark and 0xfff == 0 oifname "wan0" ct mark set 0x101
    fib saddr type != local ct state new ct mark and 0xfff == 0 oifname "wan1" ct mark set 0x102
  }
  chain nat { type nat hook postrouting priority srcnat
    oifname "wan0" ip6 saddr != @pd6_wan0 ip6 saddr != fe80::/10 masquerade
    oifname "wan1" ip6 saddr != @pd6_wan1 ip6 saddr != fe80::/10 masquerade
  }
}
E2
done
on isp 'cat > /root/server.py; sysctl -qw net.ipv6.conf.all.forwarding=1
  for i in wan0 wan1; do sysctl -qw net.ipv6.conf.$i.disable_ipv6=0; ip addr replace fe80::1/64 dev $i nodad; done
  for a in 2606:4700:4700::1111 2606:4700:4700::1001 2620:fe::9; do ip addr replace $a/128 dev lo; done
  ip addr replace 2804:14c:1::1/64 dev wan0 nodad; ip addr replace 2804:14c:2::1/64 dev wan1 nodad
  echo "{\"wan\": \"2804:14c:1::/64\", \"prefix\": \"'$P1'/56\", \"address\": null, \"life\": 60}" > /root/p0.json
  echo "{\"wan\": \"2804:14c:2::/64\", \"prefix\": \"2804:14c:cc00::/56\", \"address\": \"2804:14c:2::1000\", \"life\": 600}" > /root/p1.json
  systemd-run -q --unit=server python3 /root/server.py
  for n in 0 1; do systemd-run -q --unit=p$n -p Environment=PYTHONPATH=/opt/argos-test python3 /root/provider6.py wan$n /root/p$n.json; done' <<'E2'
import socket, socketserver
class H(socketserver.StreamRequestHandler):
    def handle(self):
        self.wfile.write((self.client_address[0] + "\n").encode())
class S(socketserver.ThreadingTCPServer):
    allow_reuse_address = daemon_threads = True
    address_family = socket.AF_INET6
S(("::", 80), H).serve_forever()
E2
on client 'cat > /root/w.py; sysctl -qw net.ipv6.conf.lan0.disable_ipv6=0 net.ipv6.conf.lan0.accept_ra=2 net.ipv6.conf.lan0.autoconf=1; ip addr replace fe80::100/64 dev lan0 nodad' <<'E2'
"""w.py: one connection, prints the address the server saw. w.py FILE: five a second, forever."""
import socket, sys, time
def ask():
    s = socket.create_connection(("2620:fe::9", 80), 0.5)
    try: return s.makefile().readline().strip()
    finally: s.close()
if len(sys.argv) == 1:
    sys.exit(print(ask()))
out = open(sys.argv[1], "w", buffering=1)
while True:
    try: print(time.time(), ask(), file=out)
    except OSError: pass
    time.sleep(0.2)
E2
# until SECONDS VM COMMAND: wait for the command to succeed
until_ok() { on "$2" "for i in \$(seq $(($1 * 4))); do { $3; } >/dev/null 2>&1 && exit 0; sleep .25; done; exit 1"; }
seen() { on client 'python3 /root/w.py 2>&1 | tail -1'; }
watch() { on client "systemctl stop watch 2>/dev/null; systemd-run -q --collect --unit=watch python3 /root/w.py $1"; sleep 2; }
gap() { on client "awk 'NR>1 && \$1-p>m {m=\$1-p} {p=\$1} END {printf \"%.1f\", (systime()-p>m ? systime()-p : m)}' $1"; }
under() { awk -v a="$1" -v b="$2" 'BEGIN{exit !(a!="" && a+0<b)}'; }

echo "== prefix and inside network"
for v in fw1 fw2; do until_ok 20 $v 'grep -qx ok /run/done'; check "$v: apply" $?; done
until_ok 20 fw2 'ip -6 addr show dev wan0 | grep -q 2804:14c:1:'; check "standby takes its own address from the announcement" $?
until_ok 20 fw1 'ip -6 addr show dev wan1 | grep -q "2804:14c:2::[0-9a-f]*/128"'; check "address by DHCPv6 where the provider gives one" $?
on isp 'journalctl -u p0 -u p1 -o cat | grep -q pd=True'; [ $? = 1 ]; check "standby does not ask for a prefix" $?
on fw1 'echo master > /run/role'
until_ok 20 fw1 "ip -6 addr show dev lan0 | grep -q '${P1}1/64'"; check "active node holds the inside address" $?
on fw1 "ip -6 route show type unreachable | grep -q '^unreachable $P1/56' && nft list set inet argos pd6_wan0 | grep -q '$P1/56'"; check "unused part of the prefix is unreachable, firewall knows the prefix" $?
on fw1 'ip -6 route show default | grep -q "via fe80::1 dev wan0 proto 241" && ! ip -6 route show default | grep -q "proto ra"'; check "default route belongs to wan, none from networkd in the main table" $?
until_ok 20 client "ip -6 addr show dev lan0 | grep ${P1%::}: | grep -qv tentative && ip -6 route show default | grep -q lan0"; check "client got address and router" $?
w=$(seen); [[ "$w" == ${P1%::}:* ]]; check "client leaves with its own address ($w)" $?
if [[ "$w" != ${P1%::}:* ]]; then       # where does the packet stop?
  for v in fw1 isp; do on $v 'timeout 8 tcpdump -nli any "ip6 and (tcp port 80 or icmp6)" 2>/dev/null | head -60' | sed "s/^/  $v: /" & done; sleep 3; seen; seen; wait
  on fw1 'ip -6 rule; ip -6 route show table all | grep -v "^local\|^ff00\|^anycast\|^multicast"; ip -6 neigh; nft list table inet argos' | sed 's/^/  fw1: /'
  a=$(on client "ip -6 -o addr show dev lan0 | grep -o '${P1%::}:[0-9a-f:]*' | head -1")
  on isp "ip -6 addr; ip -6 route; ip -6 route get $a; ip -6 neigh; ss -6tnl; journalctl -b -u systemd-networkd -o cat | tail -20" | sed 's/^/  isp: /'
fi

echo "== link lost"
until_ok 30 fw1 'ip -6 rule | grep -q ^1102:'; watch /root/g1; lab link "$LAB" fw1 wan0 off; sleep 6
g=$(gap /root/g1); w=$(seen); under "$g" 4 && [[ "$w" == 2804:14c:2:* ]]; check "traffic moved to wan1 with the address of wan1, outage ${g}s (limit 4) ($w)" $?
lab link "$LAB" fw1 wan0 on
until_ok 60 fw1 'ip -6 route show default | grep -q "dev wan0 proto 241"'; check "back on wan0" $?; sleep 2
g=$(gap /root/g1); w=$(seen); [[ "$w" == ${P1%::}:* ]]; check "client leaves with its own address again ($w), longest gap ${g}s" $?

echo "== provider changes the prefix"
on isp "sed -i 's|$P1|$P2|' /root/p0.json"
until_ok 50 fw1 "ip -6 addr show dev lan0 | grep -q '${P2}1/64' && ! ip -6 addr show dev lan0 | grep -q '${P1}1/64'"; check "inside address follows at the next renewal" $?
until_ok 10 client "ip -6 addr show dev lan0 | grep ${P1%::}: | grep -q deprecated && ip -6 addr show dev lan0 | grep ${P2%::}: | grep -qv 'deprecated\|tentative'"; check "client: old address deprecated, new one in use" $?
w=$(seen); [[ "$w" == ${P2%::}:* ]]; check "new connections use the new prefix ($w)" $?

echo "== the pair"
share() { on "$1" 'cat /var/lib/argos/shared/ipv6.json' | on "$2" 'mkdir -p /var/lib/argos/shared; cat > /var/lib/argos/shared/.t; mv /var/lib/argos/shared/.t /var/lib/argos/shared/ipv6.json'; }
share fw1 fw2; watch /root/g2
on fw1 'echo backup > /run/role' & on fw2 'echo master > /run/role'; wait; sleep 12
g=$(gap /root/g2); w=$(seen); under "$g" 8 && [[ "$w" == ${P2%::}:* ]]; check "planned switch keeps the prefix, outage ${g}s (limit 8) ($w)" $?
on fw1 "! ip -6 addr show dev lan0 | grep -q '${P2}1/64' && ! ip -6 route show type unreachable | grep -q $P2"; check "node that left holds nothing" $?
n=$(on isp 'journalctl -u p0 -o cat | grep pd=True | grep -o "client=[0-9a-f]*" | sort -u | wc -l'); f=$(on isp 'journalctl -u p0 -o cat | grep pd=True | grep -o "from=[0-9a-f:]*" | sort -u | wc -l'); [ "$n $f" = "1 2" ]; check "provider saw one client identity from two nodes ($n, $f)" $?
share fw2 fw1; watch /root/g3; lab kill "$LAB" fw2; on fw1 'echo master > /run/role'; sleep 25
g=$(gap /root/g3); w=$(seen); under "$g" 8 && [[ "$w" == ${P2%::}:* ]]; r=$?; check "power loss of the active node, outage ${g}s (limit 8) ($w)" $r
[ $r = 0 ] || { on client 'ip -6 route; ip -6 neigh show dev lan0' | sed 's/^/  client: /'; on fw1 'ip -6 addr show dev lan0; ip -6 route; cat /run/events.log' | sed 's/^/  fw1: /'; }
n=$(on client 'ip -6 route show default | grep "dev lan0" | grep -o "via [0-9a-f:]*" | sort -u | wc -l'); [ "$n" = 1 ]; check "clients know a single router, the same on both firewalls ($n)" $?

echo "== PPPoE"
lab push "$LAB" fw1 packaging/units/ /root/units/; on fw1 'cp /root/units/argos-pppoe@.service /etc/systemd/system/; systemctl daemon-reload'
on isp "systemctl stop p0; modprobe pppoe; echo '\"cartorio@lab\" * \"se#nha'\''1\" *' > /etc/ppp/chap-secrets
  printf 'require-chap\n+ipv6\n' > /etc/ppp/pppoe-server-options
  echo '{\"wan\": \"2804:14c:3::/64\", \"prefix\": \"2804:14c:dd00::/56\", \"address\": null, \"life\": 600}' > /root/p2.json
  systemd-run -q --collect --unit=pppoes pppoe-server -F -I wan0 -L 10.20.0.1 -R 10.20.0.100 -N 5"
on fw1 'rm -f /run/done; python3 /root/drv.py conf ipv6ppp'; until_ok 20 fw1 'grep -qx ok /run/done'; check "apply" $?
until_ok 30 isp 'ip -6 addr show dev ppp0 | grep -q fe80'; check "IPv6 negotiated inside the PPPoE session" $?
on isp 'systemd-run -q --unit=p2 -p Environment=PYTHONPATH=/opt/argos-test python3 /root/provider6.py ppp0 /root/p2.json'
until_ok 60 fw1 'ip -6 addr show dev lan0 | grep -q "2804:14c:dd00::1/64"'; check "prefix over PPPoE reaches the LAN" $?
until_ok 60 fw1 'ip -6 route show default | grep -q "dev ppp_wan0 proto 241"'; check "PPPoE link monitored and in use" $?
until_ok 15 client 'python3 /root/w.py | grep -q ^2804:14c:dd00:'; w=$(seen); [[ "$w" == 2804:14c:dd00:* ]]; check "client leaves over PPPoE with its own address ($w)" $?
on fw1 'ip addr show dev ppp_wan0 | grep -q "inet 10.20.0"'; check "IPv4 of the session untouched" $?

echo "== events"; on fw1 'cat /run/events.log'; on isp 'journalctl -u p0 -o cat | tail -15'
[ $failed = 0 ] && echo "ALL PASS"
finish
