#!/bin/bash
# UPnP, IGMP, OSPF, BGP and RADIUS on real Debian, with the whole ARGOS daemon and the real programs.
#   usage: ARGOS_LAB_DIR=... lab/lab.py turn extras lab/test_extras.sh extras
# PYTHON: interpreter with pycdlib. ARGOS_SRC: tree to test, with every module (default: this one). KEEP=1: leave the lab up.
# client is the office's computer and Wi-Fi equipment; isp is the internet and the router that talks OSPF and BGP.
# Needs internet through mgmt0 for the packages. Not covered: the switch between two firewalls, a real phone on Wi-Fi, IPv6 BGP.
set -u
L=${1:?lab name}; ROOT=$(cd "$(dirname "$0")/.." && pwd); SRC=${ARGOS_SRC:-$ROOT}
T=$(mktemp -d); FAILED=0
PASSWORD=senha-de-laboratorio; OSPF=chave-ospf-lab; BGP=chave-bgp-lab; SECRET=segredo-radius-lab; ODD="a%{x}'\$b#c&d8"
lab() { "${PYTHON:-python3}" "$ROOT/lab/lab.py" "$@"; }
on() { lab ssh "$L" "$@" </dev/null; }
finish() { rm -rf "$T"; [ -n "${KEEP:-}" ] || lab down "$L"; }
trap finish EXIT
ok() { if [ "$1" = 0 ]; then echo "PASS $2"; else echo "FAIL $2${3:+ -- got: $(tail -c 400 <<<"$3")}"; FAILED=1; fi; }
yes() { local t=$1 out; shift; out=$("$@" 2>&1); ok $? "$t" "$out"; }
no() { local t=$1 out; shift; out=$("$@" 2>&1); [ $? != 0 ]; ok $? "$t" "$out"; }
within() { # SECONDS TEXT COMMAND...: retry until true
    local end=$((SECONDS + $1)) text=$2 out; shift 2
    until out=$("$@" 2>&1); do [ $SECONDS -lt $end ] || { ok 1 "$text" "$out"; return 1; }; sleep 1; done
    ok 0 "$text"
}
api() { on fw1 "curl -sk -m 30 -b /root/jar -c /root/jar -H 'X-Argos: 1' -X $1 ${3:+-H 'Content-Type: application/json' -d $(printf %q "$3")} 'https://127.0.0.1:8443$2'"; }
for f in argos/engine.py argos/modules/firewall.py argos/modules/extras.py packaging/units/argos-frr.service; do
    [ -e "$SRC/$f" ] || { echo "FAIL $SRC is not a tree with every module: set ARGOS_SRC"; exit 1; }
done

cat >"$T/make.py" <<'PY'
import json, sys
hash_, ospf, bgp, secret, odd, *packages = sys.argv[1:]
print(json.dumps({"schema_version": 1, "packages": packages,
    "system": {"web_interfaces": ["lan", "mgmt"], "users": [{"username": "root", "role": "admin", "password_hash": hash_}]},
    "interfaces": [
        {"id": "wan1", "device": "wan0", "role": "wan", "mode": "static", "addresses": {"a": ["10.10.1.2/24"]}},
        {"id": "lan", "device": "lan0", "role": "lan", "mode": "static", "addresses": {"a": ["192.168.50.1/24"]}},
        {"id": "mgmt", "device": "mgmt0", "role": "sync"}],
    "gateways": [{"id": "g1", "interface": "wan1", "address": "10.10.1.1", "monitor": "10.10.1.1"}],
    "firewall": {"rules": [{"id": "out", "action": "allow", "interfaces": ["lan"]}]},
    "routing": {"upnp": {"interfaces": ["lan"]}, "igmp": {"upstream": "wan1", "downstream": ["lan"]},
        "frr": {"router_id": "10.10.1.2", "ospf_interfaces": ["wan1"], "ospf_password": ospf, "bgp_as": 65001, "announce": ["192.168.50.0/24"],
                "bgp_neighbors": [{"id": "isp", "address": "10.10.1.1", "remote_as": 65002, "password": bgp}]},
        "radius": {"clients": [{"id": "ap", "network": "192.168.50.100", "secret": secret}],
                   "users": [{"id": "ana", "username": "ana", "password": "senha-da-ana"}, {"id": "odd", "username": "odd", "password": odd}]}}}))
PY
cat >"$T/fw.sh" <<'SH'
set -e
mkdir -p /etc/argos /var/lib/argos
cd /opt/argos/current/packaging
install -m 644 *.service units/*.service /etc/systemd/system/
install -m 644 argos.tmpfiles /etc/tmpfiles.d/argos.conf; systemd-tmpfiles --create /etc/tmpfiles.d/argos.conf
for f in journald@*.conf; do install -m 644 "$f" /etc/systemd/; done
printf '#!/bin/sh\nPYTHONPATH=/opt/argos/current exec /usr/bin/python3 -P -m argos "$@"\n' >/usr/local/bin/argos; chmod 755 /usr/local/bin/argos
# As the installer does: unbound may read ARGOS's files, and nothing else holds port 53.
for f in apparmor/*; do
    p=/etc/apparmor.d/${f#apparmor/}; [ -f "$p" ] || continue
    cat "$f" >>"/etc/apparmor.d/local/${f#apparmor/}"; apparmor_parser -r "$p"
done
mkdir -p /etc/systemd/resolved.conf.d; printf '[Resolve]\nDNSStubListener=no\n' >/etc/systemd/resolved.conf.d/argos.conf
if systemctl is-active -q systemd-resolved; then systemctl restart systemd-resolved; ln -sf /run/systemd/resolve/resolv.conf /etc/resolv.conf; fi
systemctl daemon-reload
systemctl enable -q argos argos-firewall argos-unbound
systemctl mask -q miniupnpd igmpproxy frr freeradius
SH
cat >"$T/isp.sh" <<'SH'
set -e
sed -i 's/^bgpd=no/bgpd=yes/; s/^ospfd=no/ospfd=yes/' /etc/frr/daemons
cat >/etc/frr/frr.conf <<CONF
ip route 203.0.113.0/24 blackhole
ip route 192.168.50.128/25 blackhole
ip route 198.51.100.0/24 blackhole
interface wan0
 ip ospf area 0.0.0.0
 ip ospf authentication message-digest
 ip ospf message-digest-key 1 md5 $1
exit
ip prefix-list o permit 198.51.100.0/24
route-map o permit 10
 match ip address prefix-list o
exit
router ospf
 ospf router-id 10.10.1.1
 redistribute static route-map o
 default-information originate always
exit
router bgp 65002
 bgp router-id 10.10.1.1
 no bgp ebgp-requires-policy
 neighbor 10.10.1.2 remote-as 65001
 neighbor 10.10.1.2 password $2
 address-family ipv4 unicast
  network 203.0.113.0/24
  network 192.168.50.128/25
  neighbor 10.10.1.2 default-originate
 exit-address-family
exit
CONF
chown frr:frr /etc/frr/frr.conf; chmod 640 /etc/frr/frr.conf; systemctl restart frr
SH
cat >"$T/net.py" <<'PY'
"""net.py serve | get HOST PORT | cast | hear"""
import socket, struct, sys, threading, time
GROUP = "239.10.10.10"
what, *a = sys.argv[1:]
if what == "serve":
    def port(n):
        s = socket.create_server(("", n))
        while True:
            c = s.accept()[0]; c.sendall(b"%d" % n); c.close()
    for n in (6000, 22000): threading.Thread(target=port, args=(n,)).start()
elif what == "get":
    print(socket.create_connection((a[0], int(a[1])), 2).recv(9).decode())
elif what == "cast":
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 8)
    s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton("10.10.1.1"))
    while True:
        s.sendto(b"tv", (GROUP, 5555)); time.sleep(0.2)
elif what == "hear":
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((GROUP, 5555)); s.settimeout(20)
    s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, socket.inet_aton(GROUP) + socket.inet_aton("192.168.50.100"))
    print(s.recv(9))
PY
printf 'network={\n ssid="x"\n key_mgmt=WPA-EAP\n eap=PEAP\n identity="ana"\n password="%s"\n phase2="auth=MSCHAPV2"\n ca_cert="/root/ca.pem"\n}\n' senha-da-ana >"$T/good.conf"
sed 's/senha-da-ana/errada-errada/' "$T/good.conf" >"$T/bad.conf"

# ---------- machines ----------
lab up "$L" fw1 client isp || { echo "FAIL lab did not start"; exit 1; }
mkdir "$T/tree"; for d in argos packaging web web_portal; do [ ! -d "$SRC/$d" ] || cp -r "$SRC/$d" "$T/tree/"; done
on fw1 "mkdir -p /opt/argos/current"
lab push "$L" fw1 "$T/tree/" /opt/argos/current/ && lab push "$L" fw1 "$T/fw.sh" /root/fw.sh && on fw1 "sh /root/fw.sh"; ok $? "ARGOS is in place"
prepare() { local v=$1; shift
    on "$v" "ip route replace default via 10.0.2.2 dev mgmt0; rm -f /etc/resolv.conf; echo nameserver 10.0.2.3 >/etc/resolv.conf; export DEBIAN_FRONTEND=noninteractive
        { apt-get update -q && apt-get install -yq --no-install-recommends $*; } >/root/apt.log 2>&1 || { tail -5 /root/apt.log; exit 1; }; ip route del default via 10.0.2.2 dev mgmt0"; }
DEBS=$(python3 -c 'import json, sys; print(*(d for p in json.load(open(sys.argv[1])) if p["id"] in ("upnp", "igmp", "frr", "radius") for d in p["debs"]))' "$SRC/argos/data/packages.json")
prepare fw1 "$DEBS" >"$T/p1" 2>&1 & p1=$!
prepare client miniupnpc freeradius-utils eapoltest >"$T/p2" 2>&1 & p2=$!
prepare isp frr >"$T/p3" 2>&1 & p3=$!
R=0; for p in $p1 $p2 $p3; do wait $p || R=1; done
ok $R "Debian's packages are installed" "$(cat "$T"/p?)"
[ $R = 0 ] || exit 1
for v in client isp; do lab push "$L" $v "$T/net.py" /root/net.py; done
for f in good bad; do lab push "$L" client "$T/$f.conf" /root/$f.conf; done
lab push "$L" isp "$T/isp.sh" /root/isp.sh && yes "the other router runs" on isp "sh /root/isp.sh $OSPF $BGP; systemd-run -q --unit=tv python3 /root/net.py cast"
yes "the office is ready" on client "ip route replace default via 192.168.50.1; sysctl -qw net.ipv4.conf.all.force_igmp_version=2; systemd-run -q --unit=server python3 /root/net.py serve"
HASH=$(on fw1 "cd /opt/argos/current && python3 -c 'from argos.auth import hash_password; print(hash_password(\"$PASSWORD\"))'")
configure() { python3 "$T/make.py" "$HASH" "$OSPF" "$BGP" "$SECRET" "$ODD" "$@" >"$T/config.json" && lab push "$L" fw1 "$T/config.json" /root/config.json && on fw1 "argos apply /root/config.json"; }
yes "without the packages the configuration applies" configure
on fw1 "systemctl start argos"
listening() { on fw1 "ss -Hlntu | grep -E ':(1900|5351|5000|179|1812|1813)\b'"; }
no "and nothing listens" listening
yes "with all four too" configure upnp igmp frr radius
running() { on fw1 "for u in miniupnpd@wan1 igmpproxy frr radius; do systemctl is-active -q argos-\$u || { systemctl status -n12 --no-pager argos-\$u; exit 1; }; done"; }
within 60 "the four services run" running || on fw1 "journalctl -b --no-pager -u 'argos-*' | tail -60"
login() { api POST /api/login "{\"username\": \"root\", \"password\": \"$PASSWORD\"}" | grep -q root; }
within 30 "the panel answers" login

# ---------- UPnP ----------
get() { on isp "python3 /root/net.py get 10.10.1.2 $1"; }
ask() { on client "upnpc -m 192.168.50.100 $*"; }
gets() { [ "$(get "$1")" = "$2" ]; }
closed() { ! get "$1"; }
no "UPnP: closed before anybody asks" get 6001
within 30 "a device opens a port for itself" eval 'ask -a 192.168.50.100 6000 6001 tcp 0; gets 6001 6000'
api GET /api/extras/upnp | grep -q '"port":6001'; ok $? "the panel lists it"
[ "${VERBOSE:-}" ] && on fw1 "nft -j list chain inet argos_upnp opened_nat; nft list chain inet argos_upnp opened_nat; nft --debug=netlink list chain inet argos_upnp opened_nat | head -30"
ask -a 192.168.50.100 6000 6005 tcp 120 >/dev/null; TERM_AT=$SECONDS
yes "another one with a term" gets 6005 6000
ask -a 192.168.50.77 6000 6002 tcp 0 >"$T/other" 2>&1; no "not for another device" on fw1 "nft list chain inet argos_upnp opened_nat | grep 6002"
ask -a 192.168.50.100 22 6003 tcp 0 >/dev/null 2>&1; no "not its port below 1024" get 6003
ask -a 192.168.50.100 6000 8443 tcp 0 >/dev/null 2>&1; no "not the panel's port" on fw1 "nft list chain inet argos_upnp opened_nat | grep 8443"
no "the internet cannot ask" on isp "curl -s -m 3 http://10.10.1.2:5000/rootDesc.xml"
yes "the device closes it" ask -d 6001 tcp
within 5 "and new connections stop at once" closed 6001
api GET '/api/logs/events?limit=200' >"$T/ev"; grep -q 'abriu a porta 6001/tcp' "$T/ev"; ok $? "the opening is in the log" "$(cat "$T/ev")"

# ---------- IGMP ----------
yes "IGMP: a group from the internet reaches who joined" on client "python3 /root/net.py hear"

# ---------- OSPF and BGP ----------
route() { on "$1" "ip route show $2 | grep -E 'proto $3'"; }
within 90 "BGP: the neighbor's network arrives" route fw1 203.0.113.0/24 bgp
within 90 "OSPF: the same" route fw1 198.51.100.0/24 ospf
no "a piece of our own network is refused" on fw1 "ip route show 192.168.50.128/25 | grep ."
no "and the default route too" on fw1 "ip route show default | grep -E 'proto (bgp|ospf)'"
within 30 "our network is announced" on isp "vtysh -c 'show bgp ipv4 unicast 192.168.50.0/24 json' | grep -q '\"valid\":true'"
no "and nothing else" on isp "vtysh -c 'show bgp ipv4 unicast neighbors 10.10.1.2 routes' | grep -E '^ [*][> =]* *(10\.10\.|10\.0\.2|0\.0\.0\.0/0)'"
api GET /api/extras/neighbors | tee "$T/n" | grep -q Established && grep -q Full "$T/n"; ok $? "the panel shows both neighbors" "$(cat "$T/n")"
# What an active and a waiting node say to FRR, without a second machine.
say() { on fw1 "cd /opt/argos/current && python3 -c 'from argos.modules.extras import *; r = vtysh(\"configure terminal\", *announcing($1), \"router ospf\", \"$2max-metric router-lsa administrative\"); print(r.stdout, r.stderr); raise SystemExit(r.returncode)'"; }
yes "a waiting node goes quiet" say False ""
within 30 "and its network leaves the neighbor" on isp "! vtysh -c 'show bgp ipv4 unicast 192.168.50.0/24 json' | grep -q '\"valid\":true'"
yes "an active one speaks" say True "no "
yes "and may repeat itself" say True "no "
within 30 "and the network comes back" on isp "vtysh -c 'show bgp ipv4 unicast 192.168.50.0/24 json' | grep -q '\"valid\":true'"
on isp "vtysh -c 'configure terminal' -c 'router bgp 65002' -c 'neighbor 10.10.1.2 password errada' -c 'end' -c 'clear bgp *'"
within 30 "a wrong password gets nothing" on fw1 "! ip route show 203.0.113.0/24 | grep bgp"

# ---------- RADIUS ----------
rad() { on client "radtest -t $1 $2 $(printf %q "$3") 192.168.50.1 0 $SECRET | grep Access-Accept"; }
yes "RADIUS: user and password" rad pap ana senha-da-ana
[ -z "$FAILED" ] || [ "$FAILED" = 0 ] || { on fw1 "systemctl status --no-pager argos-radius | tail -25; ss -Hlnup | grep 1812; nft list ruleset | grep -n 1812; journalctl -u argos --no-pager -o cat | grep -i radius | tail"; on client "ping -c1 -W1 192.168.50.1 | grep loss; radtest -x -t pap ana senha-da-ana 192.168.50.1 0 $SECRET 2>&1 | tail -20"; }
yes "MS-CHAP" rad mschap ana senha-da-ana
yes "a password full of symbols" rad pap odd "$ODD"
no "a wrong password" rad pap ana errada-errada
no "an unknown user" rad pap jose senha-da-ana
api GET /api/extras/radius/certificate >"$T/ca.pem"; lab push "$L" client "$T/ca.pem" /root/ca.pem
yes "Wi-Fi with user and password, checking the certificate" on client "eapol_test -c /root/good.conf -a 192.168.50.1 -s $SECRET -t 10 | tail -1 | grep SUCCESS"
no "the same with a wrong password" on client "eapol_test -c /root/bad.conf -a 192.168.50.1 -s $SECRET -t 10 | tail -1 | grep SUCCESS"
no "who is not registered gets no answer" on client "ip addr add 192.168.50.101/24 dev lan0; printf 'User-Name=ana\nUser-Password=senha-da-ana\nPacket-Src-IP-Address=192.168.50.101\n' | radclient -t 2 -r 1 192.168.50.1 auth $SECRET | grep Accept"

# ---------- faults ----------
sleep $((TERM_AT + 125 - SECONDS > 0 ? TERM_AT + 125 - SECONDS : 0))
within 60 "UPnP: when the term ends, new connections stop" closed 6005
ask -a 192.168.50.100 6000 6006 tcp 0 >/dev/null
yes "open again" gets 6006 6000
on fw1 "systemctl kill -s KILL argos-miniupnpd@wan1"
within 5 "the program died: its openings close" closed 6006
within 20 "and it comes back" running
yes "removing the packages" configure
within 30 "stops everything" on fw1 "! systemctl is-active argos-miniupnpd@wan1 argos-igmpproxy argos-frr argos-radius | grep -x active && ! nft list table inet argos_upnp"
no "no secret in the system's log" on fw1 "journalctl -b --no-pager | grep -v 'sshd\|COMMAND' | grep -F -e $OSPF -e $BGP -e $SECRET -e senha-da-ana"
[ $FAILED = 0 ] && echo "ALL PASS"
exit $FAILED
