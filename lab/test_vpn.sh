#!/bin/bash
# VPN in real VMs: two firewalls and "isp", which plays every other side: a phone and a branch (WireGuard), a person
# and three servers, two of them with compression (OpenVPN), and another brand's router (IPsec).
#   usage: ARGOS_LAB_DIR=... lab/lab.py turn vpn lab/test_vpn.sh vpn
# Runs the vpn module through lab/vpn_node.py, without the daemon. keepalived and the gateway module are played by
# promote/demote and by the ip rules in links(). PYTHON picks the interpreter, KEEP=1 leaves the lab up.
# Needs internet in the VMs for the packages, about two minutes.
set -u
cd "$(dirname "$0")/.." || exit 1
L=${1:-vpn}; failed=0
lab() { "${PYTHON:-python3}" lab/lab.py "$@"; }
on() { lab ssh "$L" "$@"; }
ok() { if [ "$1" = 0 ]; then echo "PASS $2"; else echo "FAIL $2"; failed=1; fi; }
finish() { [ -n "${KEEP:-}" ] || lab down "$L"; exit $failed; }
trap 'failed=1; finish' INT TERM
within() { # SECONDS TEXT VM COMMAND: retry inside the VM until it works, and say how long it took
    local t; t=$(on "$3" "s=\$(date +%s%N); while :; do ( $4 ) >/dev/null 2>&1 && break; [ \$(( (\$(date +%s%N)-s)/1000000000 )) -lt $1 ] || exit 1; sleep .3; done
      echo \$(( (\$(date +%s%N)-s)/100000000 )) | sed 's/.\$/.&/; s/^\./0./'"); local r=$?
    ok $r "$2${t:+ (${t}s)}"; return $r; }

lab up "$L" fw1 fw2 isp || { failed=1; finish; }
echo "== packages"
prepare() { on "$1" "ip route replace default via 10.0.2.2 dev mgmt0; rm -f /etc/resolv.conf; echo nameserver 10.0.2.3 >/etc/resolv.conf
  export DEBIAN_FRONTEND=noninteractive; $2; { apt-get update -q && apt-get install -yq --no-install-recommends wireguard-tools openvpn charon-systemd \
  strongswan-swanctl libstrongswan-standard-plugins python3-cryptography $3; } >/root/apt.log 2>&1 || { tail -5 /root/apt.log; exit 1; }
  ip route del default via 10.0.2.2 dev mgmt0"; }
# As ARGOS installs them: Debian's own units masked first.
MASK='systemctl mask openvpn.service strongswan.service >/dev/null 2>&1'
prepare fw1 "$MASK" "qrencode zbar-tools librsvg2-bin" & p1=$!; prepare fw2 "$MASK" qrencode & p2=$!; prepare isp : "" & p3=$!
wait $p1 && wait $p2 && wait $p3; ok $? "packages installed in the three VMs" || { failed=1; finish; }
[ $failed = 0 ] || finish

links() { # NODE_ADDRESS_SUFFIX: what the wan module leaves in the kernel
  echo "sysctl -qw net.ipv4.ip_forward=1; ip route replace default via 10.10.1.1 dev wan0
  ip route replace default via 10.10.1.1 dev wan0 table 101; ip route replace default via 10.10.2.1 dev wan1 table 102
  ip rule add pref 1000 lookup main suppress_prefixlength 0; ip rule add pref 1301 oif wan0 lookup 101; ip rule add pref 1302 oif wan1 lookup 102
  echo '9.9.9.9 filial.example.org' >>/etc/hosts; mkdir -p /opt/argos-test /root/units /run/argos; echo backup >/run/role"; }
for v in fw1 fw2; do
  on $v "$(links)"
  lab push "$L" $v argos/ /opt/argos-test/argos/ && lab push "$L" $v lab/vpn_node.py /root/vpn_node.py && lab push "$L" $v packaging/units/ /root/units/
  on $v 'cp /root/units/argos-openvpn@.service /root/units/argos-charon.service /etc/systemd/system/ && systemctl daemon-reload'
done
on fw1 'python3 /root/vpn_node.py make'; ok $? "keys, certificates and profiles made on Debian 12"
for v in fw2 isp; do on fw1 'tar c -C /root lab' | on $v 'tar x -C /root'; done
for v in fw1 fw2; do on $v "systemd-run -q --unit=drv python3 /root/vpn_node.py run $([ $v = fw1 ] && echo a || echo b)"; done

echo "== QR code"
on fw1 'cd /root/lab; rsvg-convert -w 900 -b white ana.svg -o ana.png && zbarimg -q --raw ana.png >ana.read; diff -B ana.read ana.conf >/dev/null'
ok $? "a reader gets from the QR code exactly the file"

# The other sides. As a provider does, isp drops an address of one link that arrives by the other.
on isp 'ip addr add 9.9.9.9/32 dev lo; for a in 10.7.0.1 10.71.0.1 10.72.0.1 10.73.0.1; do ip addr add $a/32 dev lo; done
  ip route replace 10.10.2.4/32 dev wan1 src 9.9.9.9
  nft add table inet isp; nft add chain inet isp in "{ type filter hook prerouting priority -300; }"
  nft add rule inet isp in iifname wan0 ip saddr 10.10.2.0/24 drop; nft add rule inet isp in iifname wan1 ip saddr 10.10.1.0/24 drop
  cd /root/lab; for s in livre lzo lz4; do systemd-run -q --unit=srv-$s openvpn --config /root/lab/$s.srv; done
  for n in ana filial; do ip netns add $n; ip link add wg$n type wireguard; done
  wg-quick strip ./ana.conf >ana.wg; wg setconf wgana ana.wg; wg setconf wgfilial filial.conf
  ip link set wgana netns ana; ip link set wgfilial netns filial
  ip -n ana addr add 10.99.0.2/32 dev wgana; ip -n ana link set wgana up; ip -n ana route add default dev wgana
  ip -n filial link set lo up; ip -n filial addr add 10.50.0.1/24 dev lo; ip -n filial addr add 10.99.0.9/24 dev wgfilial; ip -n filial link set wgfilial up
  ip -n filial route add 192.168.50.0/24 dev wgfilial
  mkdir -p /etc/swanctl/conf.d; cp matriz.swanctl /etc/swanctl/conf.d/argos.conf; chmod 600 /etc/swanctl/conf.d/argos.conf
  systemctl restart strongswan && swanctl --load-all >/dev/null'; ok $? "the other sides are up"

VIPS="192.168.50.1/24,lan0 10.10.1.4/24,wan0 10.10.2.4/24,wan1"
promote() { on "$1" "for v in $VIPS; do ip addr replace \${v%,*} dev \${v#*,}; arping -q -U -c1 -I \${v#*,} \${v%/*}; done; echo master >/run/role"; }
demote() { on "$1" "echo backup >/run/role; for v in $VIPS; do ip addr del \${v%,*} dev \${v#*,}; done"; }
BIG='ping -q -c2 -i.2 -W1 -s 1000 -p 00'                 # one repeated byte: compresses well
all_pass() { # NODE SECONDS: every tunnel carries traffic both ways
  within "$2" "$1: phone by WireGuard, through the link that is not the default" isp "ip netns exec ana ping -c1 -W1 192.168.50.1"
  within 40 "$1: branch by WireGuard, called by name" "$1" "ping -c1 -W1 10.50.0.1"
  on isp "ip netns exec filial ping -c1 -W2 192.168.50.1 >/dev/null"; ok $? "$1: the branch reaches the office"
  within "$2" "$1: person by OpenVPN" isp "ping -c1 -W1 10.98.0.1"
  on "$1" "ping -c1 -W2 10.98.0.20 >/dev/null"; ok $? "$1: the person has the fixed address"
  for s in "livre 1" "lzo 2" "lz4 3"; do set -- "$1" "$2" $s
    within 40 "$1: as a client, server \"$3\"" "$1" "$BIG 10.7$4.0.1"; done
  within 40 "$1: IPsec from the office" "$1" "ping -c1 -W1 10.7.0.1"
  on isp "ping -c1 -W2 -I 10.7.0.1 192.168.50.1 >/dev/null"; ok $? "$1: IPsec from the other side"; }
nothing_left() { # NODE
  within 15 "$1: nothing of the VPN is left on the standby" "$1" "! ip -br link | grep -E '^(wg|xf|ov|oc)_' && ! ip rule | grep -E '^14[0-9][0-9]:' \
    && [ -z \"\$(ip route show proto 242)\" ] && ! systemctl is-active -q argos-charon && ! systemctl list-units --plain --no-legend --state=active 'argos-openvpn@*' | grep ."; }

echo "== the standby does nothing"
sleep 5; nothing_left fw1

echo "== everything up on fw1"
promote fw1; on isp 'systemd-run -q --unit=ana openvpn --config /root/lab/ana.ovpn'
all_pass fw1 30; nothing_left fw2
on fw1 'for u in argos-charon argos-openvpn@ov_pessoas argos-openvpn@oc_livre argos-openvpn@oc_lzo argos-openvpn@oc_lz4; do
  systemctl is-active -q $u && [ "$(systemctl show -p NRestarts --value $u)" = 0 ] || { echo "$u"; systemctl status -n5 $u; exit 1; }; done'; ok $? "units active, none restarted"
echo "MEASURED charon runs under: $(on fw1 'tr -d "\0" </proc/$(systemctl show -p MainPID --value argos-charon)/attr/current')"
on fw1 '! journalctl -k --no-pager | grep -E "DENIED.*(charon|swanctl|openvpn)"'; ok $? "AppArmor refused nothing"
within 25 "the panel sees every tunnel up and who is connected" fw1 "python3 -c '
import json; t = json.load(open(\"/run/status.json\"))[\"tunnels\"]
assert all(x[\"up\"] is not False for x in t.values()) and t[\"matriz\"][\"up\"] and t[\"livre\"][\"up\"] and t[\"casa\"][\"up\"]
assert t[\"casa\"][\"peers\"][\"ana\"][\"online\"] and t[\"pessoas\"][\"peers\"][\"ana\"][\"online\"]'"
on isp 'systemd-run -q --unit=saiu openvpn --config /root/lab/saiu.ovpn; sleep 8; ! ip -br a show tunp1 2>/dev/null | grep -q 10.98'; ok $? "a revoked person stays out"
on isp 'systemctl stop saiu'
on fw1 'ip route get 10.50.0.1 | grep -q "dev wg_casa" && ip link del wg_casa && ! ip route get 10.50.0.1 >/dev/null 2>&1'; ok $? "with the tunnel gone its network does not leak to the internet"
within 40 "the tunnel is made again by itself" isp "ip netns exec ana ping -c1 -W1 192.168.50.1"

echo "== the internet moves to the other link"
on fw1 'ip route replace default via 10.10.2.1 dev wan1; echo g1 >/run/gw'; lab link "$L" fw1 wan0 off
within 15 "the outgoing OpenVPN connects again" fw1 "ping -c1 -W1 10.71.0.1"
lab link "$L" fw1 wan0 on; on fw1 'ip route replace default via 10.10.1.1 dev wan0; echo g0 >/run/gw'
within 15 "and again when the link returns" fw1 "ping -c1 -W1 10.71.0.1"

echo "== planned switch to fw2"
demote fw1; promote fw2; all_pass fw2 45; nothing_left fw1

echo "== fw2 loses power"
lab kill "$L" fw2; promote fw1; all_pass fw1 90          # a person's OpenVPN notices after 60 s of silence

echo "== nothing secret in the logs"
on fw1 '! { journalctl --no-pager; cat /run/events.log /run/status.json 2>/dev/null; } | grep -F -f /root/lab/secrets.txt | grep -q .'; ok $? "no key in the logs"
on fw1 'stat -c "%a %n" $(find /etc/argos/rendered/vpn -type f) | grep -v "^600 "; [ $? = 1 ]'; ok $? "every file is 0600"

echo "== unload"
on fw1 'systemctl stop drv; python3 /root/vpn_node.py unload'; nothing_left fw1
echo "== events on fw1"; on fw1 'cat /run/events.log 2>/dev/null'
[ $failed = 0 ] && echo "ALL PASS"
finish
