#!/bin/bash
# The guest portal on real Debian, with the whole ARGOS daemon: guests on a VLAN of their own (lan0.20), the office on lan0.
#   usage: ARGOS_LAB_DIR=... lab/lab.py turn portal lab/test_portal.sh portal
# PYTHON: interpreter with pycdlib. ARGOS_SRC: tree to test, with every module (default: this one). KEEP=1: leave the lab up.
# In the client VM, "g1" and "g2" are namespaces with a guest each; the VM itself is a computer of the office.
# Not covered: the switch between two firewalls, and real phones opening the page by themselves.
set -u
L=${1:?lab name}; ROOT=$(cd "$(dirname "$0")/.." && pwd); SRC=${ARGOS_SRC:-$ROOT}
T=$(mktemp -d); FAILED=0
G1=02:00:00:00:00:01; G2=02:00:00:00:00:02; PASSWORD=senha-de-laboratorio
lab() { "${PYTHON:-python3}" "$ROOT/lab/lab.py" "$@"; }
on() { lab ssh "$L" "$@" </dev/null; }
finish() { rm -rf "$T"; [ -n "${KEEP:-}" ] || lab down "$L"; }
trap finish EXIT
ok() { if [ "$1" = 0 ]; then echo "PASS $2"; else echo "FAIL $2${3:+ -- got: $(tail -c 300 <<<"$3")}"; FAILED=1; fi; }
same() { [ "$2" = "$3" ]; ok $? "$1" "$2"; }                 # TEXT GOT WANT
within() { # SECONDS TEXT COMMAND...: retry until true
    local end=$((SECONDS + $1)) text=$2; shift 2
    until "$@" >/dev/null 2>&1; do [ $SECONDS -lt $end ] || { ok 1 "$text"; return 1; }; sleep 0.5; done
    ok 0 "$text"
}
api() { # METHOD PATH [JSON]
    on fw1 "curl -sk -m 30 -b /root/jar -c /root/jar -H 'X-Argos: 1' -X $1 ${3:+-H 'Content-Type: application/json' -d $(printf %q "$3")} 'https://127.0.0.1:8443$2'"; }
json() { python3 -c 'import json, sys; d = json.load(sys.stdin); print(eval(sys.argv[1]))' "$1"; }
as() { [ "$1" = office ] || echo "ip netns exec $1"; }
web() { local who=$1; shift; on client "$(as "$who") curl -gsk -m 4 -o /dev/null -w '%{http_code} %{redirect_url}' $*"; }   # an empty answer means ssh failed
ping6_() { on client "$(as "$1") ping -n -c2 -W1 $2 >/dev/null && echo yes || echo no"; }
SITE=http://203.0.113.10/; PAGE=http://192.168.60.1:8081/
passes() { [ "$(web "$1" $SITE)" = "200 " ]; }
outside() { [ "$(web "$1" $SITE)" = "302 $PAGE" ]; }
serving() { on fw1 "systemctl is-active -q argos-portal"; }
configure() { # METHOD: applies the configuration through the command line
    python3 "$T/make.py" "$1" "$HASH" >"$T/config.json" && lab push "$L" fw1 "$T/config.json" /root/config.json && on fw1 "argos apply /root/config.json"; }

for f in argos/engine.py argos/modules/firewall.py argos/modules/portal.py web_portal/page.html; do
    [ -e "$SRC/$f" ] || { echo "FAIL $SRC is not a tree with every module: set ARGOS_SRC"; exit 1; }
done
cat >"$T/make.py" <<'PY'
import json, sys
print(json.dumps({"schema_version": 1, "packages": ["portal"],
    "system": {"web_interfaces": ["lan", "mgmt"], "users": [{"username": "root", "role": "admin", "password_hash": sys.argv[2]}]},
    "interfaces": [
        {"id": "wan1", "device": "wan0", "role": "wan", "mode": "static", "addresses": {"a": ["10.10.1.2/24", "fd00:1::2/64"]}},
        {"id": "lan", "device": "lan0", "role": "lan", "mode": "static", "addresses": {"a": ["192.168.50.1/24"]}},
        {"id": "guest", "device": "lan0.20", "role": "opt", "vlan_parent": "lan0", "vlan_id": 20, "mode": "static",
         "addresses": {"a": ["192.168.60.1/24", "fd00:60::1/64"]}},
        {"id": "mgmt", "device": "mgmt0", "role": "sync"}],
    "gateways": [{"id": "g1", "interface": "wan1", "address": "10.10.1.1", "monitor": "10.10.1.1"}],
    "firewall": {"rules": [{"id": "all", "action": "allow", "interfaces": ["lan", "guest"]}]},     # careless on purpose
    "dns": {"records": [{"id": "site", "name": "site.example.org", "value": "203.0.113.10"}]},
    "dhcp": [{"id": "guests", "interface": "guest", "range_start": "192.168.60.100", "range_end": "192.168.60.200"}],
    "portal": {"interfaces": ["guest"], "method": sys.argv[1], "session_minutes": 60, "terms": "Condições de laboratório"}}))
PY
cat >"$T/server.py" <<'PY'
import socket, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
class H(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.send_header("Content-Length", "4"); self.end_headers(); self.wfile.write(b"REAL")
    def log_message(self, *a): pass
class S(ThreadingHTTPServer):
    address_family = socket.AF_INET6
    def server_bind(self):
        self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0); super().server_bind()
threading.Thread(target=S(("::", 8000), H).serve_forever).start()
S(("::", 80), H).serve_forever()
PY
cat >"$T/fw.sh" <<'SH'
set -e
mkdir -p /etc/argos /var/lib/argos
cd /opt/argos/current/packaging
install -m 644 *.service units/*.service /etc/systemd/system/
install -m 644 argos.tmpfiles /etc/tmpfiles.d/argos.conf; systemd-tmpfiles --create /etc/tmpfiles.d/argos.conf
for f in journald@*.conf; do install -m 644 "$f" /etc/systemd/; done
printf '#!/bin/sh\nPYTHONPATH=/opt/argos/current exec /usr/bin/python3 -P -m argos "$@"\n' >/usr/local/bin/argos; chmod 755 /usr/local/bin/argos
# The lab gives no link-local address, and without one the kernel cannot ask who a forwarded packet is for.
cat >/root/link-local.sh <<'LL'
for d in lan0.20 wan0; do ip -6 addr replace fe80::1/64 dev $d nodad; done
ip -6 route replace default via fd00:1::1 dev wan0
LL
# As the installer does: unbound may read ARGOS's files, and nothing else holds port 53.
for f in apparmor/*; do
    p=/etc/apparmor.d/${f#apparmor/}; [ -f "$p" ] || continue
    cat "$f" >>"/etc/apparmor.d/local/${f#apparmor/}"; apparmor_parser -r "$p"
done
mkdir -p /etc/systemd/resolved.conf.d; printf '[Resolve]\nDNSStubListener=no\n' >/etc/systemd/resolved.conf.d/argos.conf
if systemctl is-active -q systemd-resolved; then systemctl restart systemd-resolved; ln -sf /run/systemd/resolve/resolv.conf /etc/resolv.conf; fi
systemctl daemon-reload
systemctl enable -q argos argos-firewall argos-unbound
SH
cat >"$T/isp.sh" <<'SH'
set -e
ip addr replace 203.0.113.10/32 dev lo; ip -6 addr replace fd00:9::10/128 dev lo
ip -6 addr replace fd00:1::1/64 dev wan0 nodad; ip -6 addr replace fe80::2/64 dev wan0 nodad; ip -6 route replace fd00:60::/64 via fd00:1::2
systemd-run -q --unit=server python3 /root/server.py
SH
cat >"$T/client.sh" <<'SH'
set -e
ip link set lan0 promisc on
ip link add link lan0 name lan0.20 type vlan id 20; ip link set lan0.20 up promisc on
n=11
for who in "g1 $1" "g2 $2"; do
    set -- $who
    ip netns add $1; ip link add m$n link lan0.20 address $2 type macvlan mode private; ip link set m$n netns $1
    ip -n $1 link set lo up; ip -n $1 link set m$n up; ip -n $1 addr add 192.168.60.$n/24 dev m$n; ip -n $1 route add default via 192.168.60.1
    ip -n $1 addr add fd00:60::$n/64 dev m$n nodad; ip -n $1 -6 route add default via fd00:60::1
    n=$((n + 1))
done
systemd-run -q --unit=server python3 /root/server.py
SH
cat >"$T/crowd.py" <<'PY'
"""One guest who opens connections and says nothing."""
import socket, time
s = [socket.socket() for _ in range(400)]
for x in s:
    x.setblocking(False); x.connect_ex(("192.168.60.1", 8081))
time.sleep(4)
PY

lab up "$L" fw1 client isp || { echo "FAIL lab did not start"; exit 1; }
mkdir "$T/tree"; cp -r "$SRC/argos" "$SRC/packaging" "$SRC/web" "$SRC/web_portal" "$T/tree/"
on fw1 "mkdir -p /opt/argos/current"
lab push "$L" fw1 "$T/tree/" /opt/argos/current/ && lab push "$L" fw1 "$T/fw.sh" /root/fw.sh && on fw1 "sh /root/fw.sh"; ok $? "ARGOS is in place"
lab push "$L" client "$T/crowd.py" /root/crowd.py
for v in client isp; do lab push "$L" $v "$T/server.py" /root/server.py; lab push "$L" $v "$T/$v.sh" /root/$v.sh; on $v "sh /root/$v.sh '$G1' '$G2'"; ok $? "$v is ready"; done
HASH=$(on fw1 "cd /opt/argos/current && python3 -c 'from argos.auth import hash_password; print(hash_password(\"$PASSWORD\"))'")
OUT=$(configure accept 2>&1); ok $? "the configuration applies" "$OUT"
on fw1 "systemctl start argos; sh /root/link-local.sh"
within 40 "the page is served" serving
api POST /api/login "{\"username\": \"root\", \"password\": \"$PASSWORD\"}" >/dev/null

# ---------- accept ----------
within 20 "a guest is taken to the page" outside g1
same "the same over IPv6" "$(web g1 'http://[fd00:9::10]/')" "302 http://[fd00:60::1]:8081/"
same "no other port before that" "$(web g1 http://203.0.113.10:8000/)" "000 "
same "nor ping, over IPv6" "$(ping6_ g1 fd00:9::10)" no
on client "ip netns exec g1 dig +time=2 +tries=1 +short @192.168.60.1 site.example.org" | grep -qx 203.0.113.10; ok $? "but names resolve"
on client "ip netns exec g1 timeout 20 dhclient -1 -sf /bin/true -lf /var/lib/dhcp/dhclient.g1.leases -pf /run/dhclient.g1.pid m11; ip netns exec g1 dhclient -x -pf /run/dhclient.g1.pid; grep -q 'fixed-address 192.168.60.1' /var/lib/dhcp/dhclient.g1.leases"; ok $? "and DHCP answers"
on client "ip netns exec g1 curl -s -m 4 $PAGE" | grep -q "Condições de laboratório"; ok $? "the page shows the terms"
same "accepting" "$(web g1 -d ok=1 $PAGE)" "303 $PAGE"
same "the internet opens" "$(web g1 $SITE)$(web g1 http://203.0.113.10:8000/)$(web g1 'http://[fd00:9::10]/')" "200 200 200 "
outside g2; ok $? "only for that guest"
for to in 192.168.50.100:80 192.168.50.100:8000; do same "a guest does not reach the office, $to" "$(web g1 http://$to/)" "000 "; done
for a in 192.168.60.1 192.168.50.1 10.10.1.2 '[fd00:60::1]'; do same "a guest does not reach the panel, $a" "$(web g1 "https://$a:8443/")" "000 "; done
on client "ip netns exec g1 nc -z -w2 192.168.60.1 22"; [ $? = 1 ]; ok $? "nor SSH"
same "the office does not see the portal" "$(web office $SITE)" "200 "
same "and opens the panel" "$(web office https://192.168.50.1:8443/)" "200 "

# ---------- the panel ----------
same "the panel shows who is connected" "$(api GET /api/portal | json "[s['mac'] for s in d['sessions']]")" "['$G1']"
same "disconnecting" "$(api DELETE /api/portal/sessions/$G1)" '{"ok":true}'
outside g1; ok $? "takes the guest back to the page"

# ---------- codes ----------
OUT=$(configure voucher 2>&1); ok $? "changing to codes" "$OUT"; sleep 4      # the daemon follows the command line within a second or two
CODES=$(api POST /api/portal/vouchers '{"count": 2, "minutes": 30}'); CODE=$(json "d['vouchers'][0]['code']" <<<"$CODES"); ID=$(json "d['vouchers'][0]['id']" <<<"$CODES")
same "a wrong code" "$(web g1 -d code=AAAAAAAA $PAGE)" "403 "
same "the right one" "$(web g1 -d "code=$CODE" $PAGE)" "303 $PAGE"
within 5 "opens the internet" passes g1
same "but not to another device" "$(web g2 -d "code=$CODE" $PAGE)" "403 "
on fw1 "journalctl -b --no-pager | grep -qF -e '$CODE' -e '${CODE/-/}'"; [ $? = 1 ]; ok $? "no code in the system's log"

# ---------- faults ----------
on fw1 "ps -o user= -p \$(systemctl show -P MainPID argos-portal) | grep -qx www-data"; ok $? "the page runs without privileges"
on client "ip netns exec g2 python3 /root/crowd.py & sleep 2; ip netns exec g1 curl -s -m 4 -o /dev/null -w '%{http_code}' $PAGE; wait" | grep -q 200; ok $? "one guest with 400 connections does not take the page from the others"
on fw1 "systemctl kill -s KILL argos-portal"; within 15 "the page comes back after a crash" serving
on fw1 "systemctl stop argos"; passes g1; ok $? "without the daemon, who was in stays in"
same "and who was out stays out" "$(web g2 http://203.0.113.10:8000/)" "000 "
on fw1 "systemctl start argos"; within 40 "the daemon brings the page back" outside g2
BEFORE=$(on fw1 "cat /proc/sys/kernel/random/boot_id")
on fw1 "systemd-run -q --on-active=1 systemctl reboot"
rebooted() { local now; now=$(on fw1 "cat /proc/sys/kernel/random/boot_id"); [ -n "$now" ] && [ "$now" != "$BEFORE" ]; }
within 90 "the firewall restarts" rebooted
# Between the rules of the boot and the daemon, only argos-firewall-load can hold the guests.
on fw1 "grep -q "for part in .*portal" /opt/argos/current/packaging/argos-firewall-load"; ok $? "the portal's rules are loaded at boot"
within 60 "after the restart, the guest with a code still passes" passes g1
within 20 "and the other does not" outside g2
within 20 "the panel answers again" api GET /api/session
api POST /api/login "{\"username\": \"root\", \"password\": \"$PASSWORD\"}" >/dev/null
same "deleting the code" "$(api DELETE "/api/portal/vouchers/$ID")" '{"ok":true}'
within 5 "disconnects who used it" outside g1

exit $FAILED
