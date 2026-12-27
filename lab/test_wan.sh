#!/bin/bash
# Links in real VMs: addresses, failover (cable, then loss beyond the cable), stable return,
# open connections, balancing and DHCP.   usage: ARGOS_LAB_DIR=... lab/test_wan.sh [lab name]
# Runs network and wan through a small driver, without the daemon, with a minimal nftables
# table that marks connections the way the firewall module does. PYTHON picks the interpreter.
set -u
cd "$(dirname "$0")/.."
LAB=${1:-wan}
lab() { "${PYTHON:-python3}" lab/lab.py "$@"; }
fw() { lab ssh "$LAB" fw1 "$@"; }
failed=0
check() { if [ "$2" = 0 ]; then echo "PASS $1"; else echo "FAIL $1"; failed=1; fi; }
finish() { [ -n "${KEEP:-}" ] || lab down "$LAB"; exit $failed; }
trap 'failed=1; finish' INT TERM
lab up "$LAB" fw1 client isp || { failed=1; finish; }
# Only downloaded in the base image: once installed, cloud-init would configure the network through it.
fw 'DEBIAN_FRONTEND=noninteractive apt-get install -yq --no-download ifupdown >/root/apt.log 2>&1 || { tail -5 /root/apt.log; exit 1; }'
fw 'modprobe pppoe && command -v pppd ifup >/dev/null' && lab ssh "$LAB" isp 'modprobe pppoe && command -v pppoe-server >/dev/null'; check "ppp, pppoe and ifupdown available in the VMs" $?
fw "mkdir -p /opt/argos-test"
for l in wan0 wan1; do lab link "$LAB" fw1 $l on; done
lab push "$LAB" fw1 argos/ /opt/argos-test/argos/ || { failed=1; finish; }

lab ssh "$LAB" isp 'cat > /root/server.py; for a in 1.1.1.1 1.0.0.1 $(seq -f 9.9.9.%g 1 40); do ip addr replace $a/32 dev lo; done
  systemctl stop server 2>/dev/null; nft delete table inet cut 2>/dev/null; systemd-run -q --collect --unit=server python3 /root/server.py' <<'E2'
import socketserver
class H(socketserver.StreamRequestHandler):
    def handle(self):                      # say which address the client arrived from, then echo
        self.wfile.write((self.client_address[0] + "\n").encode())
        for line in self.rfile:
            self.wfile.write(line)
class S(socketserver.ThreadingTCPServer):
    allow_reuse_address = daemon_threads = True
S(("0.0.0.0", 80), H).serve_forever()
E2

lab ssh "$LAB" client 'cat > /root/c.py' <<'E2'
"""watch FILE: new connection five times a second. hold FILE: one connection kept open. spread: 40 destinations."""
import socket, sys, time
def ask(ip="9.9.9.9"):
    s = socket.create_connection((ip, 80), 0.5)
    return s, s.makefile().readline().strip()
if sys.argv[1] == "spread":
    print(*sorted({ask(f"9.9.9.{i}")[1] for i in range(1, 41)}))
    sys.exit()
out = open(sys.argv[2], "w", buffering=1)
if sys.argv[1] == "hold":
    s, who = ask()
    s.settimeout(3)
    while True:
        s.sendall(b"x\n")
        if not s.recv(10):
            sys.exit("closed")
        print(time.time(), who, file=out)
        time.sleep(0.3)
while True:
    try:
        s, who = ask(); s.close()
        print(time.time(), who, file=out)
    except OSError:
        pass
    time.sleep(0.2)
E2

lab push "$LAB" fw1 lab/wan_driver.py /root/drv.py

fw 'cat > /root/marks.nft; sysctl -qw net.ipv4.ip_forward=1; nft delete table inet argos 2>/dev/null; nft -f /root/marks.nft' <<'E2'
table inet argos {
  chain pre { type filter hook prerouting priority mangle; ct mark and 0xfff != 0 iifname "lan0" meta mark set ct mark and 0xfff
  }
  chain post { type filter hook postrouting priority mangle
    fib saddr type != local ct state new ct mark and 0xfff == 0 oifname "wan0" ct mark set 0x101
    fib saddr type != local ct state new ct mark and 0xfff == 0 oifname "wan1" ct mark set 0x102
  }
  chain nat { type nat hook postrouting priority srcnat; iifname "lan0" oifname { "wan0", "wan1" } masquerade
  }
}
E2

driver() { fw 'systemctl reset-failed drv 2>/dev/null; systemctl stop drv 2>/dev/null; rm -f /run/done; systemd-run -q --unit=drv python3 /root/drv.py run
  for i in $(seq 200); do [ -s /run/done ] && break; sleep .1; done'; }       # its first apply is over: the next answer is of the next one
apply() { fw "rm -f /run/done; python3 /root/drv.py conf $1; for i in \$(seq 500); do [ -s /run/done ] && break; sleep .1; done; cat /run/done
  grep -qx ok /run/done || { journalctl -u drv -u systemd-networkd -o short-precise --since -70s | tail -60; networkctl --no-pager; ip -br a; } >&2; echo"; }
client() { lab ssh "$LAB" client "$@"; }
# wait_event TEXT SECONDS: seconds until fw1 logs the text, counted from $T0; fails on timeout
wait_event() { fw "for i in \$(seq $(($2 * 5))); do t=\$(awk -v t0=$T0 '\$1>=t0 && /$1/ {print \$1; exit}' /run/events.log 2>/dev/null)
  [ -n \"\$t\" ] && { awk -v a=\$t -v b=$T0 'BEGIN{printf \"%.1f\\n\", a-b}'; exit 0; }; sleep .2; done; echo timeout; exit 1"; }
now() { fw 'date +%s.%N'; }
# gap FILE: longest silence, in seconds, in a client log; also the last address seen
gap() { client "awk 'NR>1 && \$1-p>m {m=\$1-p} {p=\$1; w=\$2} END {printf \"%.1f %s\\n\", m, w}' $1"; }
under() { awk -v a="$1" -v b="$2" 'BEGIN{exit !(a!="" && a+0<b)}'; }
watch() { client "systemctl stop watch 2>/dev/null; systemd-run -q --collect --unit=watch python3 /root/c.py watch $1"; sleep 1; }

echo "== addresses, VLAN, routes"
fw 'rm -f /run/events.log /run/state.json; for p in $(ip rule | grep -oP "^1[0-3]\d\d(?=:)"); do ip rule del pref $p; done'
fw 'python3 /root/drv.py conf failover'; driver; sleep 1; r=$(apply failover); [ "$r" = ok ]; check "apply ($r)" $?
fw 'ip -br a show lan0 | grep -q "192.168.50.2/24.*192.168.50.1/24" && ip -d link show lan0.20 | grep -q "vlan protocol 802.1Q id 20" && ip a show lan0.20 | grep -q 192.168.20.1/24'; check "static addresses and VLAN 20" $?
fw 'ip route get 10.99.1.1 | grep -q "via 192.168.50.100 dev lan0"'; check "static route" $?
fw 'ip route show default | head -1 | grep -q "via 10.10.1.1 dev wan0"'; check "default route through tier 1" $?
fw 'ip addr add 10.10.1.50/24 dev wan0'
r=$(apply dhcp); r2=$(apply failover); [ "$r$r2" = okok ]; check "reapply with another shape and back ($r, $r2)" $?
fw 'ip a show wan0 | grep -q 10.10.1.50/24'; check "a virtual IP added by keepalived survives an apply" $?
fw 'ip a show lan0.20 | grep -q 192.168.20.1/24'; check "VLAN removed and created again" $?
fw 'ip addr del 10.10.1.50/24 dev wan0; systemctl restart systemd-networkd; sleep 3; ip rule | grep -c "lookup 10[12]" | grep -qx 4 && ip route show default | grep -q "dev wan0 proto 241"'; check "rules and routes survive a networkd restart" $?
driver; sleep 3

echo "== cable cut"
watch /root/w1; sleep 3; T0=$(now); lab link "$LAB" fw1 wan0 off
r=$(wait_event 'Link 1 caiu' 20); check "down detected after ${r}s" $?; sleep 3
read -r g w < <(gap /root/w1); under "$g" 3 && [ "$w" = 10.10.2.2 ]; check "new connections moved to wan1, outage ${g}s (limit 3)" $?
client "systemd-run -q --collect --unit=hold python3 /root/c.py hold /root/h1"; sleep 1
fw 'systemctl restart drv; sleep 3; ip route show default | grep -q "dev wan1 proto 241"'; check "a daemon restart keeps traffic away from the dead link" $?
watch /root/w2; T0=$(now); lab link "$LAB" fw1 wan0 on
r=$(wait_event 'Link 1 voltou' 60); check "back after ${r}s of clean probes" $?; under 19 "$r"; check "return waited for stability" $?; sleep 3
read -r g w < <(gap /root/w2); under "$g" 1.5 && [ "$w" = 10.10.1.2 ]; check "return without outage, longest gap ${g}s" $?
read -r g w < <(gap /root/h1); client "systemctl is-active -q hold && [ \$(awk -v n=\$(date +%s) 'END{print (n-\$1<3)}' /root/h1) = 1 ]"; check "connection opened on wan1 survived the return, gap ${g}s" $?

echo "== loss beyond the cable"
watch /root/w3; sleep 2; T0=$(now)
lab ssh "$LAB" isp 'nft add table inet cut; nft add chain inet cut in "{ type filter hook input priority 0; }"; nft add rule inet cut in iifname wan0 drop'
r=$(wait_event 'Link 1 caiu' 30); check "down detected after ${r}s" $?; sleep 3
read -r g w < <(gap /root/w3); under "$g" 8 && [ "$w" = 10.10.2.2 ]; check "new connections moved to wan1, outage ${g}s (limit 8)" $?
watch /root/w4; T0=$(now); lab ssh "$LAB" isp 'nft delete table inet cut'
r=$(wait_event 'Link 1 voltou' 90); check "back after ${r}s of clean probes" $?; sleep 3
read -r g w < <(gap /root/w4); under "$g" 1.5 && [ "$w" = 10.10.1.2 ]; check "return without outage, longest gap ${g}s" $?

echo "== both links down"
T0=$(now); lab link "$LAB" fw1 wan0 off; lab link "$LAB" fw1 wan1 off
r=$(wait_event 'Nenhum link' 20); check "reported as critical after ${r}s" $?
T0=$(now); lab link "$LAB" fw1 wan1 on; r=$(wait_event 'Link 2 voltou' 20); check "first link to answer is used at once, ${r}s" $?
sleep 1; fw 'ip route show default | grep -q "dev wan1 proto 241"'; check "default route through the only live link" $?
lab link "$LAB" fw1 wan0 on; driver; sleep 1; fw 'systemctl stop drv; for p in 1101 1102 1301 1302; do ip rule del pref $p 2>/dev/null; done'; driver

echo "== balancing"
r=$(apply balance); sleep 2; w=$(client 'python3 /root/c.py spread'); [ "$r" = ok ] && [ "$w" = "10.10.1.2 10.10.2.2" ]; check "40 destinations leave by both links ($w)" $?
lab link "$LAB" fw1 wan1 off; sleep 3; w=$(client 'python3 /root/c.py spread'); [ "$w" = 10.10.1.2 ]; check "with wan1 out everything uses wan0 ($w)" $?
lab link "$LAB" fw1 wan1 on

echo "== DHCP on wan1"
lab ssh "$LAB" isp 'pkill dnsmasq; dnsmasq --port=0 --interface=wan1 --bind-interfaces --dhcp-range=10.10.2.100,10.10.2.120,2m --dhcp-option=3,10.10.2.1'
r=$(apply dhcp); [ "$r" = ok ]; check "apply ($r)" $?
fw 'for i in $(seq 100); do ip route show table 102 | grep -q "via 10.10.2.1 dev wan1" && break; sleep .2; done; ip -br a show wan1 | grep -q "10.10.2.1[0-2]" && ! ip -br a show wan1 | grep -q 10.10.2.2/ && ip route show table 102 | grep -q "via 10.10.2.1 dev wan1"'; check "address and gateway from the lease, old address gone" $?
fw 'for i in $(seq 100); do ip rule | grep -q "^1102:" && exit 0; sleep .1; done; exit 1'; check "DHCP link ready within 10 s of its lease" $?
T0=$(now); lab link "$LAB" fw1 wan0 off; wait_event 'Link 1 caiu' 20 >/dev/null; sleep 1
w=$(client 'python3 /root/c.py spread'); [[ "$w" == 10.10.2.1[0-2]? ]]; check "traffic leaves by the DHCP link ($w)" $?
lab link "$LAB" fw1 wan0 on

echo "== MAC address and link aggregation"
r=$(apply failover); own=$(fw 'cat /sys/class/net/wan0/address'); [ "$r" = ok ] && [ -n "$own" ]; check "back to fixed addresses ($r)" $?
fw 'ip netns add sw; for n in 0 1; do ip link add la$n type veth peer name lb$n netns sw; done; ip netns exec sw sh -c "
  ip link add sw0 type bond mode 802.3ad miimon 100 lacp_rate fast; for n in 0 1; do ip link set lb\$n down; ip link set lb\$n master sw0; done
  ip addr add 172.30.0.2/24 dev sw0; ip link set sw0 up; ip link set lb0 up; ip link set lb1 up"'
r=$(apply lacp); [ "$r" = ok ]; check "apply ($r)" $?
fw 'grep -qx 02:aa:00:00:00:01 /sys/class/net/wan0/address && grep -qx 02:aa:00:00:00:02 /sys/class/net/bond1/address'; check "card and bond use the chosen MAC" $?
# VirtualBox's virtio card keeps receiving only for the MAC the VM was created with; promiscuous mode stands in for a real card
T0=$(now); fw 'ip link set wan0 promisc on; for i in $(seq 15); do ping -c1 -W1 10.10.1.1 >/dev/null && exit 0; done; exit 1'; r=$?; check "the provider answers the new MAC, after $(awk "BEGIN{printf \"%.1f\", $(now) - $T0}")s" $r
lab ssh "$LAB" isp 'ip neigh show 10.10.1.2 | tee /dev/stderr | grep -q 02:aa:00:00:00:01'; check "the provider sees the new MAC" $?
[ $r = 0 ] || fw 'ip neigh show dev wan0; ip -s link show wan0; ip a show wan0'; fw 'ip link set wan0 promisc off'
fw 'for i in $(seq 75); do [ "$(cat /sys/class/net/bond1/bonding/ad_num_ports)" = 2 ] && break; sleep .2; done; [ "$(cat /sys/class/net/bond1/bonding/ad_num_ports)" = 2 ] && ping -c2 -W1 172.30.0.2 >/dev/null'; check "LACP with the switch, two ports in the group" $?
fw 'ip netns exec sw ip link set lb0 down; sleep 1; ping -c3 -W1 172.30.0.2 >/dev/null; r=$?; ip netns exec sw ip link set lb0 up; exit $r'; check "one port out, the other carries the traffic" $?
fw '! grep -q "não aceitou" /run/net.json; r=$?; ip netns exec sw ip link set lb1 nomaster; ip netns exec sw ip link set lb1 up
  for i in $(seq 60); do grep -q "não aceitou no grupo a porta la1" /run/net.json && exit $r; sleep .5; done; cat /run/net.json; exit 1'; check "warns about a port the switch left out" $?
r=$(apply xor); [ "$r" = ok ] && fw 'for i in $(seq 25); do [ $(ip -o link show master bond1 | wc -l) = 2 ] && break; sleep .2; done; grep -q balance-xor /sys/class/net/bond1/bonding/mode && [ $(ip -o link show master bond1 | wc -l) = 2 ] && ip a show bond1 | grep -q 172.30.0.1/24'; check "changing the mode recreates the bond with its ports ($r)" $?
r=$(apply failover); [ "$r" = ok ] && [ "$(fw 'cat /sys/class/net/wan0/address')" = "$own" ] && fw '! ip link show bond1 >/dev/null 2>&1 && ping -c2 -W1 10.10.1.1 >/dev/null'; check "card has its own MAC back, bond gone ($r)" $?
fw 'ip link del la0; ip link del la1; ip netns del sw'

echo "== bridge, bond, PPPoE, IPv6"
fw 'systemctl stop drv'
lab push "$LAB" fw1 packaging/units/ /root/units/; fw 'cp /root/units/argos-pppoe@.service /etc/systemd/system/; systemctl daemon-reload'
lab ssh "$LAB" isp "pkill dnsmasq; modprobe pppoe; echo '\"cartorio@lab\" * \"se#nha'\''1\" *' > /etc/ppp/chap-secrets
  printf 'require-chap\nlcp-echo-interval 5\nlcp-echo-failure 3\nnoipv6\n' > /etc/ppp/pppoe-server-options
  systemctl stop pppoes 2>/dev/null; systemd-run -q --collect --unit=pppoes pppoe-server -F -I wan1 -L 10.20.0.1 -R 10.20.0.100 -N 5"
client 'sysctl -qw net.ipv6.conf.lan0.disable_ipv6=0 net.ipv6.conf.lan0.accept_ra=2 net.ipv6.conf.lan0.autoconf=1; ip addr replace fe80::100/64 dev lan0 nodad'
fw 'systemctl start drv 2>/dev/null'; driver; r=$(apply second); [ "$r" = ok ]; check "apply ($r)" $?
fw 'ip link show master br0 | grep -q lan0 && ip link show master bond0 | grep -q sync0 && ip a show bond0 | grep -q 172.31.0.1/30'; check "bridge and bond hold their ports and addresses" $?
fw 'for i in $(seq 100); do ip a show ppp_wan1 2>/dev/null | grep -q "10.20.0.1/32" && break; sleep .3; done; ip a show ppp_wan1 | grep -q "10.20.0.1/32"'; check "PPPoE session with user and password" $?
fw 'for i in $(seq 100); do ip route show table 102 | grep -q "dev ppp_wan1" && ip rule | grep -q "^1102:" && exit 0; sleep .3; done; exit 1'; check "PPPoE link up and routed" $?
fw "nft add rule inet argos nat iifname br0 masquerade; nft add rule inet argos post ct state new oifname ppp_wan1 ct mark set 0x102"
fw 'for i in $(seq 100); do grep -q 3 /sys/class/net/lan0/brport/state && exit 0; sleep .1; done; exit 1'; check "bridge forwards within 10 s" $?
# The cable of link 1 was out a moment ago: it takes the traffic back after its 20 s of clean probes.
for _ in $(seq 40); do w=$(client 'python3 /root/c.py spread'); [ "$w" = 10.10.1.2 ] && break; sleep 1; done; [ "$w" = 10.10.1.2 ]; check "clients reach the internet through the bridge ($w)" $?
T0=$(now); lab link "$LAB" fw1 wan0 off; r=$(wait_event 'Link 1 caiu' 20); sleep 1
w=$(client 'python3 /root/c.py spread'); [[ "$w" == 10.20.0.1* ]]; check "failover from cable to PPPoE ($w)" $?
lab link "$LAB" fw1 wan0 on
client 'for i in $(seq 50); do ip -6 a show lan0 | grep 2001:db8:50: | grep -qv tentative && ip -6 route show default | grep -q "dev lan0" && exit 0; sleep .2; done; exit 1'; check "client got its IPv6 address and router" $?
client 'ping -6 -c2 -W2 2001:db8:50::1 >/dev/null'; check "client reaches ARGOS over IPv6" $?
fw 'echo backup > /run/role'; client 'for i in $(seq 50); do ip -6 route show default | grep -q "dev lan0" || exit 0; sleep .2; done; exit 1'; check "standby node stops being the IPv6 router" $?
fw 'rm /run/role'
T0=$(now); lab ssh "$LAB" isp 'systemctl stop pppoes; pkill pppd'; r=$(wait_event 'Link 2 caiu' 40); check "PPPoE session lost, noticed after ${r}s" $?
fw 'systemctl show -p ActiveState argos-pppoe@wan1 | grep -q =active'; check "pppd keeps redialing" $?

echo "== undoing a first installation"
r=$(apply failover); [ "$r" = ok ]; check "back to plain cards, bridge and PPPoE gone ($r)" $?
fw '! ip link show br0 2>/dev/null && ! ip link show bond0 2>/dev/null && ! systemctl is-active -q argos-pppoe@wan1 && ip a show lan0 | grep -q 192.168.50.2/24'; check "devices removed, address back on the card" $?
fw 'systemctl stop drv; cat > /root/clean.py; python3 /root/clean.py' <<'E2'
import sys
sys.path.insert(0, "/opt/argos-test")
from argos.modules import network, wan
wan.module.unload(); network.module.unload()
E2
# Only ifupdown may own these cards: netplan writes its files again at every daemon-reload.
fw 'python3 -' <<'E2'
import glob, yaml
for f in glob.glob("/etc/netplan/*.yaml"):
    d = yaml.safe_load(open(f))
    for card in "sync0", "wan0":
        d["network"]["ethernets"].pop(card, None)
    yaml.safe_dump(d, open(f, "w"))
E2
fw 'printf "auto sync0\nallow-hotplug sync0\niface sync0 inet static\n  address 172.31.0.1/30\nauto wan0\niface wan0 inet static\n  address 10.10.1.2/24\n  gateway 10.10.1.1\n" > /etc/network/interfaces; systemctl daemon-reload; networkctl reload; ip addr flush dev sync0; ip addr flush dev wan0; ifup sync0 wan0; sleep 1; ip route show default | grep -q "via 10.10.1.1 dev wan0"'; check "ifupdown owns the cards" $?
r=$(fw 'python3 /root/drv.py conf ifupdown; for i in 1 2 3 4 5 6 7 8; do r=$(python3 /root/drv.py unload); [ "$r" = ok ] || break; done; echo "$r"'); [ "$r" = ok ]; check "unload gives cards, addresses and default route back" $?; [ "$r" = ok ] || echo "$r"
fw 'ifquery --state sync0 >/dev/null'; check "ifupdown has its card back" $?
driver; r=$(apply ifupdown); [ "$r" = ok ]; check "apply again ($r)" $?
fw 'cmd() { ifup -a "$@" -n -v 2>&1 | grep -q 172.31.0.1; }
  set -a; . /etc/default/networking; cmd && ! cmd --read-environment && ! systemctl start ifup@sync0 2>/dev/null && ! ifquery --state sync0 >/dev/null'; check "ifupdown leaves the card alone at boot, auto and allow-hotplug" $?
echo "== events on fw1"; fw 'cat /run/events.log'
[ $failed = 0 ] && echo "ALL PASS"
finish
