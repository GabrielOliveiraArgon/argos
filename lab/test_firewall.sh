#!/bin/bash
# Real-traffic test of the firewall module: lab/test_firewall.sh [lab name]
# client -- fw1 -- isp, plus a second LAN host ("srv") in a network namespace of the client VM.
# KEEP=1 leaves the VMs up afterwards.
set -u
cd "$(dirname "$0")/.."
LAB=${1:-fw}
PY=${PYTHON:-python3}
FAILED=0
TMP=$(mktemp -d)
lab() { "$PY" lab/lab.py "$@"; }
on() { local vm=$1; shift; lab ssh "$LAB" "$vm" "$@" </dev/null; }
finish() { [ -n "${KEEP:-}" ] || lab down "$LAB"; rm -rf "$TMP"; }
trap finish EXIT
ok() { echo "PASS  $1"; }
bad() { echo "FAIL  $1 -- got: ${2:0:300}"; FAILED=1; }
# marked MASK VALUE: a filter for conntrack -L. The other bits, such as the edition of the rules, change with each apply.
marked() { echo "grep -o 'mark=[0-9]*' | cut -d= -f2 | while read -r m; do [ \$((m & $1)) = $2 ] && echo yes; done | sort -u"; }
is() { if [[ "$3" == $2 ]]; then ok "$1"; else bad "$1" "$3"; fi; }        # name, glob, actual
# try NAME GLOB COMMAND...: like `is`, in the background; `gather` waits and prints in order.
N=0
try() { local f; printf -v f '%s/try%03d' "$TMP" $((N += 1)); { local name=$1 want=$2; shift 2; is "$name" "$want" "$("$@" 2>&1)" >"$f"; } & }
gather() {
  wait; cat "$TMP"/try* 2>/dev/null
  [ "$(cat "$TMP"/try* 2>/dev/null | grep -c '^PASS')" = "$N" ] || FAILED=1     # a lost result is a failure too
  rm -f "$TMP"/try*; N=0
}
isnt() { if [[ "$3" != $2 ]]; then ok "$1"; else bad "$1" "$3"; fi; }

lab up "$LAB" fw1 client isp || exit 2

# ---------- programs that run inside the VMs ----------
cat >"$TMP/server.py" <<'E'
"""server.py PORT...: TCP on every port, v4 and v6. "who" answers the peer address, "stream N" sends N numbered lines."""
import socketserver, sys, threading, time, socket
class H(socketserver.StreamRequestHandler):
    def handle(self):
        cmd = self.rfile.readline().split()
        if not cmd: return
        if cmd[0] == b"who":
            self.wfile.write(f"{self.client_address[0].replace('::ffff:', '')} on {self.server.server_address[1]}\n".encode())
        elif cmd[0] == b"mss":                              # what the other side was told it may send
            self.wfile.write(b"mss %d\n" % self.connection.getsockopt(socket.IPPROTO_TCP, socket.TCP_MAXSEG))
        elif cmd[0] == b"hold":
            self.wfile.write(b"held\n"); self.rfile.readline()
        elif cmd[0] == b"stream":
            for n in range(int(cmd[1])):
                self.wfile.write(b"%06d %s\n" % (n, b"x" * 1000)); time.sleep(0.01)
class S(socketserver.ThreadingTCPServer):
    address_family = socket.AF_INET6
    allow_reuse_address = daemon_threads = True
    request_queue_size = 512
    def server_bind(self):
        self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0); super().server_bind()
for p in sys.argv[1:]:
    threading.Thread(target=S(("::", int(p)), H).serve_forever).start()
E
cat >"$TMP/probe.py" <<'E'
"""probe.py HOST PORT [who|mss|udp|hold N|stream N|burst N] [--from ADDRESS]"""
import socket, sys, time
a = sys.argv[1:]
src = None
if "--from" in a:
    i = a.index("--from"); src = (a[i + 1], 0); del a[i:i + 2]
host, port, cmd = a[0], int(a[1]), a[2:] or ["who"]
def connect(t=2):
    return socket.create_connection((host, port), timeout=t, source_address=src)
t0 = time.time()
try:
    if cmd[0] == "hold":
        opened = []
        for _ in range(int(cmd[1])):
            try:
                s = connect(1.5); s.sendall(b"hold\n"); assert s.recv(9) == b"held\n"; opened.append(s)
            except OSError: pass
        print("opened", len(opened))
    elif cmd[0] == "burst":
        socks = []
        for _ in range(int(cmd[1])):
            s = socket.socket(); s.setblocking(False); s.connect_ex((host, port)); socks.append(s)
        time.sleep(0.8)
        good = 0
        for s in socks:
            try: s.getpeername(); good += 1
            except OSError: pass
        print("connected", good, "of", len(socks), f"in {time.time() - t0:.2f}s")
    elif cmd[0] == "stream":
        s = connect(); s.settimeout(8); s.sendall(b"stream %d\n" % int(cmd[1]))
        want, longest, last = 0, 0, time.time()
        for line in s.makefile("rb"):
            longest = max(longest, time.time() - last); last = time.time()
            assert int(line[:6]) == want and len(line) == 1008, "corrupted"
            want += 1
        print(f"received {want} of {cmd[1]} longest pause {longest * 1000:.0f} ms")
    elif cmd[0] == "udp":                                   # nobody answers: a refusal is an error at once, else a timeout
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(1.5); s.connect((host, port)); s.send(b"x"); s.recv(9)
    else:
        s = connect(); s.sendall(cmd[0].encode() + b"\n"); print(s.makefile().readline().strip())
except Exception as e:
    print(f"FAILED {type(e).__name__} after {time.time() - t0:.1f}s {e}")
E
cat >"$TMP/apply.py" <<'E'
"""apply.py [JSON|@FILE]: renders, checks and applies the base configuration with firewall keys merged in.
"top" holds other top-level keys, "links" more interfaces."""
import json, pathlib, sys, tempfile, time
sys.path.insert(0, "/opt/argos")
from argos.model import Config
from argos.modules.firewall import module
arg = sys.argv[1] if len(sys.argv) > 1 else "{}"
extra = json.loads(pathlib.Path(arg[1:]).read_text() if arg[0] == "@" else arg)
top, links = extra.pop("top", {}), extra.pop("links", [])
fw = {**extra, "rules": extra.get("rules", []) + [{"id": "lan_out", "action": "allow", "interfaces": ["lan"]}]}
cfg = Config.parse_obj({
    "interfaces": [
        {"id": "lan", "device": "lan0", "role": "lan"},
        {"id": "wan1", "device": "wan0", "role": "wan"},
        {"id": "wan2", "device": "wan1", "role": "wan", "mode": "static", "addresses": {"a": ["10.10.2.2/24"]}},
        {"id": "sync", "device": "sync0", "role": "sync"},
        {"id": "mgmt", "device": "mgmt0", "role": "sync"}, *links],
    "gateways": [{"id": "gw1", "interface": "wan1", "address": "10.10.1.1", "monitor": "10.10.1.1"},
                 {"id": "gw2", "interface": "wan2", "address": "10.10.2.1", "monitor": "10.10.2.1"}],
    "system": {"web_interfaces": ["lan", "mgmt"]},
    "firewall": fw, **top})
[f] = module.render(cfg, "a")
path = pathlib.Path(f.path); path.parent.mkdir(parents=True, exist_ok=True)
with tempfile.TemporaryDirectory() as d:
    staged = pathlib.Path(d) / "argos.nft"; staged.write_text(f.content)
    errors = module.check({f.path: staged})
if errors:
    sys.exit("\n".join(errors))
path.write_text(f.content)
t = time.time(); module.apply(cfg, "a", [f.path])
print(f"applied in {(time.time() - t) * 1000:.0f} ms")
E
cat >"$TMP/fw.sh" <<'E'
set -e
ip addr replace 192.168.50.1/24 dev lan0
ip -6 addr replace fd00:50::1/64 dev lan0 nodad; ip -6 addr replace fd00:1::2/64 dev wan0 nodad
ip route replace default via 10.10.1.1 dev wan0; ip -6 route replace default via fd00:1::1 dev wan0
for n in 1 2; do ip route replace default via 10.10.$n.1 table 10$n; ip rule del pref 10$n 2>/dev/null || true
  ip rule add pref 10$n fwmark 0x10$n/0xfff lookup 10$n; done
for f in /proc/sys/net/ipv4/conf/*/rp_filter; do echo 2 >$f; done
ip link del ppp_thin 2>/dev/null || true; ip link add link wan0 name ppp_thin type vlan id 7
ip link set ppp_thin mtu 1400 up; ip addr replace 10.10.7.2/24 dev ppp_thin
systemctl stop t-dns t-web 2>/dev/null || true; systemctl reset-failed
systemd-run -q -u t-dns dnsmasq -k --no-resolv --no-hosts --address=/argos.test/192.0.2.53 --bind-dynamic
systemd-run -q -u t-web python3 /root/t/server.py 8443
E
cat >"$TMP/isp.sh" <<'E'
set -e
for a in 203.0.113.10 1.1.1.1; do ip addr replace $a/32 dev lo; done
ip -6 addr replace fd00:1::1/64 dev wan0 nodad; ip -6 route replace fd00:50::/64 via fd00:1::2
ip route replace 192.168.50.0/24 via 10.10.1.2
for f in /proc/sys/net/ipv4/conf/*/rp_filter; do echo 0 >$f; done
systemctl stop t-srv 2>/dev/null || true; systemctl reset-failed
ip link del thin 2>/dev/null || true; ip link add link wan0 name thin type vlan id 7
ip link set thin mtu 1400 up; ip addr replace 10.10.7.1/24 dev thin
systemd-run -q -u t-srv python3 /root/t/server.py 23 25 80 443 853 8081 9000
E
cat >"$TMP/client.sh" <<'E'
set -e
# Only one IPv6 way out, and let frames for the second host's MAC in.
sysctl -qw net.ipv6.conf.mgmt0.accept_ra=0; while ip -6 route del default 2>/dev/null; do :; done; ip link set lan0 promisc on
ip -6 addr replace fd00:50::100/64 dev lan0 nodad; ip -6 route add default via fd00:50::1
ip netns del srv 2>/dev/null || true
ip netns add srv; ip link add srv0 link lan0 type macvlan mode private; ip link set srv0 netns srv
ip -n srv addr add 192.168.50.101/24 dev srv0; ip -n srv link set srv0 up; ip -n srv link set lo up
ip -n srv route add default via 192.168.50.1
systemctl stop t-srv 2>/dev/null || true; systemctl reset-failed
systemd-run -q -u t-srv python3 /root/t/server.py 8080 6000 6001 6002
E
for vm in fw1 client isp; do lab push "$LAB" "$vm" "$TMP/" /root/t/ || exit 2; done
on fw1 "mkdir -p /opt/argos" && lab push "$LAB" fw1 argos /opt/argos/ || exit 2
# Stand-in for the dns module's list while that module is not in the tree.
[ -f argos/lists.py ] || on fw1 "echo 'data = lambda name: {\"addresses\": [\"1.1.1.1\", \"2620:fe::fe\"]}' >/opt/argos/argos/lists.py" || exit 2
on isp "bash /root/t/isp.sh" && on client "bash /root/t/client.sh" && on fw1 "bash /root/t/fw.sh" || exit 2
sleep 1

PROBE='python3 /root/t/probe.py'
apply() { on fw1 "python3 /root/t/apply.py '$1'" 2>&1; }
client() { on client "$PROBE $*"; }
isp() { on isp "$PROBE $*"; }
count() { on fw1 "cd /opt/argos && python3 -c 'from argos.modules.firewall import module; print(module.counters().get(\"$1\", {}).get(\"packets\", 0))'"; }

echo "# default policy, output NAT, panel"
is "ruleset loads" "applied in*" "$(apply '{}')"
is "routing is on" "1" "$(on fw1 cat /proc/sys/net/ipv4/ip_forward)"
try "LAN reaches the internet, masqueraded" "10.10.1.2 on 80" client 203.0.113.10 80
try "LAN reaches the internet over IPv6" "fd00:50::100 on 80" client fd00:1::1 80
try "nothing comes in from the WAN" "FAILED*" isp 192.168.50.100 8080
try "nothing comes in from the WAN over IPv6" "FAILED*" isp fd00:50::100 8080
try "panel is closed on the WAN" "FAILED*" isp 10.10.1.2 8443
try "panel opens from the LAN" "192.168.50.100 on 8443" client 192.168.50.1 8443
is "WAN does not answer ping" "1" "$(on isp 'ping -c1 -W1 10.10.1.2 >/dev/null; echo $?')"
gather
isnt "default drop is counted" "0" "$(count default)"

echo "# port and address blocking"
is "blocking rules load" "applied in*" "$(apply '{"aliases":[{"id":"mail","kind":"port","values":["25","465"]},{"id":"bad","kind":"address","values":["10.10.2.0/24","fd00:9::/64"]}],
 "rules":[{"id":"smtp","action":"drop","protocol":"tcp","destination":{"port_aliases":["mail"]},"log":true},
 {"id":"telnet","action":"reject","protocol":"tcp","destination":{"ports":["23"]}},
 {"id":"ok81","action":"allow","protocol":"tcp","destination":{"addresses":["10.10.2.1"],"ports":["8081"]}},
 {"id":"badnet","action":"drop","destination":{"address_aliases":["bad"]}},
 {"id":"nopanel","action":"drop","direction":"input"}]}')"
on fw1 "timeout 8 tcpdump -U -i nflog:5 -w /root/log.pcap >/dev/null 2>&1 &"
sleep 1
try "blocked port 25" "FAILED TimeoutError*" client 203.0.113.10 25
try "blocked port 25 over IPv6" "FAILED TimeoutError*" client fd00:1::1 25
try "rejected port 23 answers at once" "FAILED ConnectionRefusedError after 0.*" client 203.0.113.10 23
try "other ports stay open" "10.10.1.2 on 80" client 203.0.113.10 80
try "blocked network" "FAILED TimeoutError*" client 10.10.2.1 80
try "an earlier allow wins" "10.10.2.2 on 8081" client 10.10.2.1 8081
try "panel survives a rule that drops all input" "192.168.50.100 on 8443" client 192.168.50.1 8443
gather
isnt "rule counter counts" "0" "$(count smtp)"
is "log carries the rule and the action" "argos:smtp:drop" "$(on fw1 "grep -a -o -m1 'argos:smtp:drop' /root/log.pcap | head -1")"

echo "# schedule, in local time (fw1 clock set to Monday 22:30 in Sao Paulo = Tuesday 01:30 UTC)"
on fw1 "date -u -s '2026-12-22 01:30:00' >/dev/null"
night() { apply "{\"rules\":[{\"id\":\"night\",\"action\":\"drop\",\"protocol\":\"tcp\",\"destination\":{\"ports\":[\"80\"]},\"schedule\":{\"days\":[$1],\"start\":\"$2\",\"end\":\"$3\"}}]}" >/dev/null; }
night 0 22:00 23:00; is "Monday 22:00-23:00 blocks" "FAILED*" "$(client 203.0.113.10 80)"
night 1 22:00 23:00; is "Tuesday 22:00-23:00 does not" "10.10.1.2*" "$(client 203.0.113.10 80)"
night 0 22:00 06:00; is "Monday 22:00-06:00 blocks" "FAILED*" "$(client 203.0.113.10 80)"
night 0 08:00 18:00; is "Monday 08:00-18:00 does not" "10.10.1.2*" "$(client 203.0.113.10 80)"

echo "# port forwards"
is "forwards load" "applied in*" "$(apply '{"port_forwards":[{"id":"web","interface":"wan1","external_port":"3390","target":"192.168.50.100","target_port":8080},
 {"id":"range","interface":"wan1","external_port":"7000-7002","target":"192.168.50.100","target_port":6000},
 {"id":"only","interface":"wan1","external_port":"3391","target":"192.168.50.100","target_port":8080,"source":["203.0.113.10"]},
 {"id":"steal","interface":"wan1","external_port":"8443","target":"192.168.50.100","target_port":8080},
 {"id":"wan2","interface":"wan2","external_port":"3390","target":"192.168.50.100","target_port":8080}],"ping_wan":true}')"
try "forward from the WAN keeps the source" "10.10.1.1 on 8080" isp 10.10.1.2 3390
try "range keeps the offset" "10.10.1.1 on 6002" isp 10.10.1.2 7002
try "source restriction blocks" "FAILED*" isp 10.10.1.2 3391
try "source restriction lets in" "203.0.113.10 on 8080" isp 10.10.1.2 3391 --from 203.0.113.10
is "reflection, address known only at run time" "* on 8080" "$(on client "ip netns exec srv $PROBE 10.10.1.2 3390")"
is "reflection, configured address" "* on 8080" "$(on client "ip netns exec srv $PROBE 10.10.2.2 3390")"
try "a forward cannot take the panel from the LAN" "192.168.50.100 on 8443" client 192.168.50.1 8443

gather
echo "# links"
on fw1 "timeout 5 tcpdump -nn -i wan0 'src host 10.10.2.2' 2>/dev/null; true" >"$TMP/leak" &
sleep 1.5
try "WAN2 forward answers a remote client" "203.0.113.10 on 8080" isp 10.10.2.2 3390 --from 203.0.113.10
is "WAN2 ping answers a remote client" "0" "$(on isp 'ping -c1 -W1 -I 203.0.113.10 10.10.2.2 >/dev/null; echo $?')"
gather
is "neither answer leaves by WAN1" "" "$(cat "$TMP/leak")"
is "pinned rule loads" "applied in*" "$(apply '{"rules":[{"id":"pin","action":"allow","protocol":"tcp","destination":{"ports":["8081"]},"gateway":"gw2"}]}')"
try "rule pinned to link 2" "10.10.2.2 on 8081" client 203.0.113.10 8081
try "the rest stays on link 1" "10.10.1.2 on 80" client 203.0.113.10 80
gather
client 203.0.113.10 9000 stream 400 >"$TMP/s1" &
sleep 1.5
on fw1 "ip route replace default via 10.10.2.1 dev wan1"
try "a new connection follows the new default route" "10.10.2.2 on 80" client 203.0.113.10 80
gather
is "an open connection stays on its link" "received 400 of 400*" "$(cat "$TMP/s1")"
on fw1 "ip route replace default via 10.10.1.1 dev wan0"

echo "# automatic IPv6: fd00:50::/56 plays the prefix that WAN1 received"
AUTO='{"top":{"interfaces":[{"id":"lan","device":"lan0","role":"lan","ipv6_from":"wan1"},{"id":"wan1","device":"wan0","role":"wan","ipv6":"auto"},
 {"id":"wan2","device":"wan1","role":"wan","ipv6":"auto"},{"id":"sync","device":"sync0","role":"sync"},{"id":"mgmt","device":"mgmt0","role":"sync"}],
 "gateways":[{"id":"gw1","interface":"wan1","address":"10.10.1.1","monitor":"10.10.1.1"},{"id":"gw2","interface":"wan2","address":"10.10.2.1","monitor":"10.10.2.1"},
 {"id":"six1","interface":"wan1","address":"ra","monitor":"fd00:1::1"}]}}'
# The lab's links have no link-local address, which every real one has and neighbour discovery of routed packets needs.
on isp "ip -6 addr replace fd00:2::1/64 dev wan1 nodad; for d in wan0 wan1; do ip -6 addr replace fe80::1/64 dev \$d nodad; done"
on fw1 "ip -6 addr replace fd00:2::2/64 dev wan1 nodad; for d in lan0 wan0 wan1; do ip -6 addr replace fe80::2/64 dev \$d nodad; done"
is "loads" "applied in*" "$(apply "$AUTO")"
is "no prefix yet: goes out with the link's address" "fd00:1::2 on 80" "$(client fd00:1::1 80)"
on fw1 "nft 'flush set inet argos pd6_wan1; add element inet argos pd6_wan1 { fd00:50::/56 }'"
is "with the prefix: the computer's own address" "fd00:50::100 on 80" "$(client fd00:1::1 80)"
is "a reload" "applied in*" "$(apply "$AUTO")"
is "does not forget the prefix" "fd00:50::100 on 80" "$(client fd00:1::1 80)"
is "IPv6 carries the mark of the IPv6 gateway" "yes" "$(on fw1 "conntrack -L -f ipv6 -p tcp --dport 80 2>/dev/null | $(marked 0xfff 259)")"
u6() { on isp "python3 -c 'import socket
s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM); s.settimeout(1.5); s.connect((\"$1\", $2, 0, socket.if_nametoindex(\"wan0\"))); s.send(b\"x\"); s.recv(9)' 2>&1 | tail -1"; }
# Nobody listens on fw1: "refused" means the packet got in, a timeout that it was dropped.
is "DHCPv6 answers get in from the link" "*refused*" "$(u6 fe80::2 546)"
is "but not from further away" "*timed out*" "$(u6 fd00:1::2 546)"
is "and no other port" "*timed out*" "$(u6 fe80::2 547)"
try "scan from outside: a computer inside" "FAILED TimeoutError*" isp fd00:50::100 8080
try "scan from outside: the panel on the inside address" "FAILED TimeoutError*" isp fd00:50::1 8443
gather
on fw1 "ip -6 route replace default via fd00:2::1 dev wan1"
is "failover: goes out by WAN2 with the address of WAN2" "fd00:2::2 on 80" "$(client fd00:2::1 80)"
on fw1 "ip -6 route replace default via fd00:1::1 dev wan0"

echo "# ports asked for through UPnP: a table like the one of the extras module"
UPNP='{"top":{"packages":["upnp"],"routing":{"upnp":{"interfaces":["lan"]}}}'
on fw1 "nft 'add table inet up; add chain inet up n { type nat hook prerouting priority dstnat + 5; }; add rule inet up n iifname wan0 fib daddr type local tcp dport 6000-6001 ct mark set ct mark | 0x1000000 dnat ip to 192.168.50.100; add rule inet up n iifname wan0 fib daddr type local tcp dport 6002 dnat ip to 192.168.50.100'"
is "loads" "applied in*" "$(apply "$UPNP}")"
try "a port the computer asked for opens" "203.0.113.10 on 6000" isp 10.10.1.2 6000 --from 203.0.113.10
try "a translation without the mark does not" "FAILED TimeoutError*" isp 10.10.1.2 6002
gather
is "loads with a block" "applied in*" "$(apply "$UPNP"',"rules":[{"id":"no","action":"drop","protocol":"tcp","destination":{"ports":["6001"]}}]}')"
try "the user's block wins" "FAILED TimeoutError*" isp 10.10.1.2 6001
try "and the other port stays open" "10.10.1.1 on 6000" isp 10.10.1.2 6000
gather
is "loads without the package" "applied in*" "$(apply '{}')"
is "nothing opens" "FAILED TimeoutError*" "$(isp 10.10.1.2 6000)"
on fw1 "nft delete table inet up"

echo "# 1:1 NAT"
PAIR='"one_to_one":[{"id":"srv","interface":"wan1","external":"10.10.1.50","internal":"192.168.50.100"}]'
on fw1 "ip addr replace 10.10.1.50/24 dev wan0"
is "1:1 loads" "applied in*" "$(apply "{$PAIR}")"
try "translation alone opens nothing" "FAILED*" isp 10.10.1.50 8080
try "the inside address goes out as the outside one" "10.10.1.50 on 80" client 203.0.113.10 80
try "reached from inside by the outside address" "* on 8080" on client "ip netns exec srv $PROBE 10.10.1.50 8080"
gather
apply "{$PAIR,\"rules\":[{\"id\":\"in\",\"action\":\"allow\",\"interfaces\":[\"wan1\"],\"protocol\":\"tcp\",\"destination\":{\"addresses\":[\"192.168.50.100\"],\"ports\":[\"8080\"]}}]}" >/dev/null
try "a rule opens one port" "10.10.1.1 on 8080" isp 10.10.1.50 8080
try "and only that one" "FAILED*" isp 10.10.1.50 6000
gather
on fw1 "ip addr del 10.10.1.50/24 dev wan0"

echo "# lists fed from outside"
FED='{"aliases":[{"id":"feed","kind":"url","values":["https://example.com/list.txt"]}],"rules":[{"id":"fed","action":"drop","destination":{"address_aliases":["feed"]}}]}'
is "loads without the feed file" "applied in*" "$(apply "$FED")"
is "nothing blocked yet" "10.10.1.2 on 80" "$(client 203.0.113.10 80)"
on fw1 "mkdir -p /etc/argos/rendered/feeds; echo 'add element inet argos alias_feed { 203.0.113.0/24, 203.0.113.10 }' >/etc/argos/rendered/feeds/feed.nft; nft -f /etc/argos/rendered/feeds/feed.nft"
is "a refreshed list blocks without a reload" "FAILED*" "$(client 203.0.113.10 80)"
is "loads with the feed file" "applied in*" "$(apply "$FED")"
is "and still blocks" "FAILED*" "$(client 203.0.113.10 80)"
on fw1 "rm -r /etc/argos/rendered/feeds"
NOT='{"aliases":[{"id":"feed","kind":"url","values":["https://example.com/list.txt"]}],"rules":[{"id":"fed","action":"drop","destination":{"address_aliases":["feed"],"invert":true}}]}'
is "all but the list: loads without the feed file" "applied in*" "$(apply "$NOT")"
is "and cuts nothing while there is no list" "10.10.1.2 on 80" "$(client 203.0.113.10 80)"
on fw1 "mkdir -p /etc/argos/rendered/feeds; printf 'add element inet argos alias_feed { 198.18.0.0/15 }\nadd element inet argos ready_feed { ipv4, ipv6 }\n' >/etc/argos/rendered/feeds/feed.nft; nft -f /etc/argos/rendered/feeds/feed.nft"
is "the list arrives: the rest is blocked without a reload" "FAILED*" "$(client 203.0.113.10 80)"
on fw1 "nft flush table inet argos; nft delete table inet argos"
is "loads again as after a restart" "applied in*" "$(apply "$NOT")"
is "and blocks at once" "FAILED*" "$(client 203.0.113.10 80)"
on fw1 "nft add element inet argos alias_feed '{ 203.0.113.0/24 }'"
is "what is on the list passes" "10.10.1.2 on 80" "$(client 203.0.113.10 80)"
on fw1 "rm -r /etc/argos/rendered/feeds"

echo "# thin links, bandwidth class, service ports"
is "loads" "applied in*" "$(apply '{"links":[{"id":"thin","device":"wan0.7","role":"wan","mode":"pppoe","pppoe_user":"u","pppoe_password":"p"}],
 "top":{"qos":{"classes":[{"id":"bulk"},{"id":"voice"}]},"packages":["frr"],"routing":{"frr":{"ospf_interfaces":["lan"],"bgp_neighbors":[{"id":"n","address":"10.10.1.1","remote_as":65001}]}}},
 "rules":[{"id":"voice","action":"allow","protocol":"tcp","destination":{"ports":["9000"]},"qos_class":"voice"}]}')"
try "segments fit a 1400-byte link" "mss 13[0-6]*" client 10.10.7.1 80 mss
try "a normal link is not clamped" "mss 14*" client 203.0.113.10 80 mss
gather
on fw1 "nft add table inet spy; nft 'add chain inet spy c { type filter hook postrouting priority 300; }'; nft 'add rule inet spy c oifname wan0 meta mark & 0xf00000 == 0x200000 counter'; nft 'add rule inet spy c oifname lan0 meta mark & 0xf00000 == 0x200000 counter'"
client 203.0.113.10 9000 stream 20 >/dev/null
spy=$(on fw1 "nft list chain inet spy c | grep -o 'packets [0-9]*' | tr '\n' ' '; nft delete table inet spy")
isnt "the class marks both directions ($spy)" "*packets 0 *" "$spy"
is "the class and the link share the connection mark" "yes" "$(on fw1 "conntrack -L -p tcp --dport 9000 2>/dev/null | $(marked 0xf00fff 2097409)")"
is "service ports are open as listed" "2" "$(on fw1 "nft list chain inet argos input | grep -c -E 'ospf|l4proto 89|dport 179'")"

echo "# DNS"
apply '{}' >/dev/null
is "DNS to any server is answered by ARGOS" "192.0.2.53" "$(on client 'dig +short +time=2 +tries=1 @203.0.113.10 argos.test')"
is "DNS over TCP too" "192.0.2.53" "$(on client 'dig +tcp +short +time=2 +tries=1 @203.0.113.10 argos.test')"
try "DNS over TLS refused" "FAILED* after 0.*" client 203.0.113.10 853
try "known DNS over HTTPS refused" "FAILED* after 0.*" client 1.1.1.1 443
try "other HTTPS works" "10.10.1.2 on 443" client 203.0.113.10 443

gather
echo "# DNS by client group: the client is restricted, the second host is exempt"
is "groups load" "applied in*" "$(apply '{"top":{"dns":{"force_dns":false,"block_encrypted_dns":false,"policies":[{"id":"default","name":"Todos"},
 {"id":"caixa","name":"Caixa","clients":["192.168.50.100"],"default_action":"deny","only_resolved":false},{"id":"livre","name":"Livre","clients":["192.168.50.101"],"filtering":false}]}}}')"
try "restricted: DNS is forced" "192.0.2.53" on client 'dig +short +time=2 +tries=1 @203.0.113.10 argos.test'
try "restricted: DNS over TLS refused" "FAILED*No route to host*" client 203.0.113.10 853
# "No route to host" is the refusal of ARGOS; "connection refused" comes from the far server, so the packet got there.
try "restricted: QUIC refused" "FAILED*No route to host*" client 203.0.113.10 443 udp
try "restricted: HTTPS over TCP works" "10.10.1.2 on 443" client 203.0.113.10 443
try "exempt: DNS goes where it was sent" "*connection refused*" on client 'ip netns exec srv dig +short +time=1 +tries=1 @203.0.113.10 argos.test'
try "exempt: DNS over TLS works" "10.10.1.2 on 853" on client "ip netns exec srv $PROBE 203.0.113.10 853"
try "exempt: QUIC passes" "FAILED*Connection refused*" on client "ip netns exec srv $PROBE 203.0.113.10 443 udp"
gather

echo "# restricted group that only reaches what the DNS gave out: the client is in it, the second host is not"
LOCK='{"top":{"dns":{"policies":[{"id":"default","name":"Todos"},{"id":"caixa","name":"Caixa","clients":["192.168.50.100","fd00:50::100"],"default_action":"deny","allowed_addresses":["1.1.1.1"]}]}}}'
on fw1 "systemctl stop t-lock 2>/dev/null; systemd-run -q -u t-lock python3 /root/t/server.py 5401"
is "locked group loads" "applied in*" "$(apply "$LOCK")"
try "address nobody asked for: refused" "FAILED*No route to host*" client 203.0.113.10 80
try "the same over IPv6" "FAILED*" client fd00:1::1 80
try "allowed address" "10.10.1.2 on 80" client 1.1.1.1 80
try "the other host is not locked" "10.10.1.2 on 80" on client "ip netns exec srv $PROBE 203.0.113.10 80"
try "the group's DNS goes to its own port" "192.168.50.100 on 5401" client 192.168.50.1 53
try "nobody else reaches that port" "FAILED TimeoutError*" on client "ip netns exec srv $PROBE 192.168.50.1 5401"
gather
on fw1 "nft 'add element inet argos ok4_caixa { 203.0.113.10 expires 60s }; add element inet argos ok6_caixa { fd00:1::1 expires 60s }'"
try "address the DNS gave out" "10.10.1.2 on 80" client 203.0.113.10 80
try "and over IPv6" "fd00:50::100 on 80" client fd00:1::1 80
gather
is "use renews it for an hour" "1" "$(on fw1 "nft list set inet argos ok4_caixa | grep -c 'expires 59m'")"
on fw1 "python3 -c \"print('add element inet argos ok4_caixa { ' + ', '.join(f'10.{a}.{b}.1' for a in range(20, 100) for b in range(250)) + ' }')\" | nft -f -"
took=$(apply "$LOCK"); is "a reload with 20000 addresses ($took)" "applied in*" "$took"
is "forgets none of them" "20001" "$(on fw1 "nft -j list set inet argos ok4_caixa | grep -o '\"val\"' | wc -l")"
is "and the address still opens" "10.10.1.2 on 80" "$(client 203.0.113.10 80)"
on fw1 "systemctl stop t-lock"

echo "# limits"
is "limits load" "applied in*" "$(apply '{"rules":[{"id":"few","action":"allow","protocol":"tcp","destination":{"ports":["9000"]},"max_conn_per_source":3}],
 "port_forwards":[{"id":"web","interface":"wan1","external_port":"3390","target":"192.168.50.100","target_port":8080}]}')"
try "connections per source" "opened 3" client 203.0.113.10 9000 hold 5
gather
burst=$(isp 10.10.1.2 3390 burst 600)
n=$(cut -d' ' -f2 <<<"$burst")
if [[ "$n" =~ ^[0-9]+$ ]] && [ "$n" -ge 150 ] && [ "$n" -lt 500 ]; then ok "a flood from one source is cut ($burst)"; else bad "a flood from one source is cut" "$burst"; fi

echo "# changing rules under load"
FWD='"port_forwards":[{"id":"web","interface":"wan1","external_port":"3390","target":"192.168.50.100","target_port":8080}]'
apply "{$FWD}" >/dev/null
sleep 3                                              # lets the flood's rate limit recover
client 203.0.113.10 9000 stream 1200 >"$TMP/out" & P1=$!
isp 10.10.1.2 3390 stream 1200 >"$TMP/in" & P2=$!
sleep 1
on fw1 "for i in \$(seq 12); do python3 /root/t/apply.py '{$FWD,\"rules\":[{\"id\":\"n'\$i'\",\"action\":\"drop\",\"protocol\":\"tcp\",\"destination\":{\"ports\":[\"25\"]}}]}'; done" >"$TMP/swaps" 2>&1
is "transfers still running after the last change" "2" "$(jobs -r | wc -l)"
wait $P1 $P2
is "12 rule changes applied" "12" "$(grep -c '^applied' "$TMP/swaps")"
is "outgoing transfer survived" "received 1200 of 1200*" "$(cat "$TMP/out")"
is "incoming transfer survived" "received 1200 of 1200*" "$(cat "$TMP/in")"
sed 's/^/      /' "$TMP/out" "$TMP/in" "$TMP/swaps"

echo "# safety"
on fw1 "sed 's/chain forward/chain forward broken/' /etc/argos/rendered/argos.nft >/root/broken.nft"
is "a broken ruleset is refused with a message" "Regras de firewall recusadas*" "$(on fw1 "cd /opt/argos && python3 -c '
import pathlib
from argos.modules.firewall import module, PATH
print(module.check({PATH: pathlib.Path(\"/root/broken.nft\")})[0])'" | head -1)"
try "the running rules did not change" "10.10.1.2 on 80" client 203.0.113.10 80
gather
is "other tables are left alone" "*table inet other*" "$(on fw1 'nft add table inet other; python3 /root/t/apply.py >/dev/null; nft list tables; nft delete table inet other' | tr '\n' ' ')"
on fw1 "python3 -c '
import json
print(json.dumps({\"aliases\": [{\"id\": \"big\", \"kind\": \"address\", \"values\": [f\"11.{a}.{b}.1\" for a in range(80) for b in range(250)]}],
  \"rules\": [{\"id\": \"big\", \"action\": \"drop\", \"destination\": {\"address_aliases\": [\"big\"]}}]}))' >/root/big.json"
big=$(on fw1 'python3 /root/t/apply.py @/root/big.json' 2>&1)
is "alias with 20000 addresses (${big:0:60})" "applied in*" "$big"

is "unload removes the rules and stops routing" "0 none" "$(on fw1 "cd /opt/argos && python3 -c '
from argos.model import Config
from argos.modules import firewall as f
f.module.apply(Config(), \"a\", [])
f.module.before = {p: \"0\" for p in f.FORWARDING}
f.module.unload()'; echo \$(cat /proc/sys/net/ipv4/ip_forward) \$(nft list table inet argos 2>/dev/null || echo none)")"

[ $FAILED = 0 ] && echo "ALL PASSED" || echo "SOME FAILED"
exit $FAILED
