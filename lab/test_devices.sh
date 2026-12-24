#!/bin/bash
# The devices module next to the real firewall and ha modules, on two firewalls. Behind them "pc" (the client VM) and,
# in namespaces of that VM, "tv" and "guest"; beyond them "isp", which also holds "phone", a WireGuard client.
#   usage: ARGOS_LAB_DIR=... lab/lab.py turn devices lab/test_devices.sh devices
# PYTHON: interpreter with pycdlib. ARGOS_SRC: tree to test, with every module (default: this one). KEEP=1: leave the lab up.
# Needs internet in the VMs for wireguard-tools. About ten minutes.
set -u
L=${1:?lab name}; ROOT=$(cd "$(dirname "$0")/.." && pwd); SRC=${ARGOS_SRC:-$ROOT}
T=$(mktemp -d); FAILED=0
PC=; TV=02:00:00:00:00:01; GUEST=02:00:00:00:00:02
lab() { "${PYTHON:-python3}" "$ROOT/lab/lab.py" "$@"; }
on() { lab ssh "$L" "$@" </dev/null; }
finish() { rm -rf "$T"; [ -n "${KEEP:-}" ] || lab down "$L"; }
trap finish EXIT
ok() { if [ "$1" = 0 ]; then echo "PASS $2"; else echo "FAIL $2${3:+ -- got: ${3:0:300}}"; FAILED=1; fi; }
check() { local text=$1; shift; "$@" >/dev/null 2>&1; ok $? "$text"; }
within() { # SECONDS TEXT COMMAND...: retry until true
    local start=$SECONDS end=$((SECONDS + $1)) text=$2; shift 2
    until "$@" >/dev/null 2>&1; do [ $SECONDS -lt $end ] || { ok 1 "$text"; return 1; }; sleep 0.5; done
    ok 0 "$text ($((SECONDS - start)) s)"
}
json() { python3 -c 'import json, sys; d = json.load(sys.stdin); print(eval(sys.argv[1]))' "$1"; }
api() { # NODE METHOD PATH [JSON]
    on "$1" "curl -sk -m 100 -X $2 ${4:+-H 'Content-Type: application/json' -d $(printf %q "$4")} 'https://127.0.0.1:8443$3'"; }
device() { api "$1" GET /api/devices | json "next(x for x in d['devices'] if x['id'] == '$2')$3"; }     # NODE ID EXPRESSION
state_is() { [ "$(device "$1" "$2" "['state']")" = "$3" ]; }
address_is() { [ "$(device "$1" "$2" "['addresses'][0]")" = "$3" ]; }
stranger() { api fw1 GET /api/devices | grep -q "$1"; }
role() { on "$1" "grep -qx $2 /run/argos/ha.state"; }
synced() { on "$1" "curl -sk https://127.0.0.1:8443/test/state" | grep -q '"in_sync":true'; }
at_least() { [ -n "$1" ] && [ "$1" -ge "$2" ]; }
# ---- who reaches what. An empty answer (ssh failed) is neither "can" nor "cant".
as() { [ "$1" = pc ] || echo "ip netns exec $1"; }
at() { case $1 in phone) echo isp ;; *) echo client ;; esac; }
web() { on "$(at "$1")" "$(as "$1") curl -gsk -m 3 -o /dev/null -w '%{http_code}' '${2:-http://203.0.113.10/small}'"; }
can() { [ "$(web "$@")" = 200 ]; }
cant() { [ "$(web "$@")" = 000 ]; }
download() { on "$(at "$1")" "$(as "$1") curl -s -m 60 -o /dev/null -w '%{size_download}' http://203.0.113.10/big"; }
V6='http://[fd00:1::1]/small'; PANEL=https://192.168.50.1:8443/test/state
slow() { on "$(at "$1")" "systemctl stop slow-$1 2>/dev/null; rm -f /tmp/slow-$1; systemd-run -q --collect --unit=slow-$1 $(as "$1") curl -sN -o /tmp/slow-$1 http://203.0.113.10/slow"; }
grown() { on "$(at "$1")" "a=\$(stat -c%s /tmp/slow-$1); sleep 2; b=\$(stat -c%s /tmp/slow-$1); echo \$((b - a))"; }
flows() { on fw1 "conntrack -L -s $1 2>/dev/null | grep -c dport=80; true"; }
restricted() { on "$1" "nft list table inet argos_devices" | grep -q "$2.*$3"; }                         # NODE KEY CHAIN
apply() { # JSON TEXT: top-level keys of the configuration to replace, on fw1
    local r; r=$(api fw1 POST /test/apply "$1"); [[ $r == *'"revision"'* ]]; ok $? "$2" "$r"; }
known() { # EXTRA_FOR_TV EXTRA_FOR_PHONE [MORE DEVICES]
    echo "\"known\": [{\"id\": \"pc\", \"name\": \"pc\", \"macs\": [\"$PC\"]}, {\"id\": \"tv\", \"name\": \"tv\", \"macs\": [\"$TV\"]$1}, {\"id\": \"phone\", \"name\": \"phone\", \"addresses\": [\"10.99.0.2\"]$2}${3:-}]"; }

[ -e "$SRC/argos/engine.py" ] && [ -e "$SRC/argos/modules/ha.py" ] || { echo "FAIL $SRC is not a tree with every module: set ARGOS_SRC"; exit 1; }

# ---------- programs that run inside the VMs ----------
cat >"$T/server.py" <<'PY'
import socket, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
class H(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        if self.path == "/slow":                     # paced here: a slow reader would leave megabytes in its own buffers
            self.end_headers()
            while True:
                self.wfile.write(b"x" * 20000); time.sleep(0.1)
        size = 100_000_000 if self.path == "/big" else 10
        self.send_header("Content-Length", str(size)); self.end_headers()
        for _ in range(size // 1_000_000 or 1):
            self.wfile.write(b"x" * min(size, 1_000_000))
    def log_message(self, *a): pass
class S(ThreadingHTTPServer):
    address_family = socket.AF_INET6
    def server_bind(self):
        self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0); super().server_bind()
S(("::", 80), H).serve_forever()
PY
cat >"$T/lab_node.py" <<'PY'
"""The real engine, store, sync and metrics with the firewall, devices and ha modules: `first`, then `daemon`."""
import asyncio, base64, os, sys, time
import uvicorn
from fastapi import Body, FastAPI
from fastapi.responses import JSONResponse
from argos import metrics, sync
from argos.contracts import Context
from argos.engine import ApplyError, Engine
from argos.model import Config
from argos.modules import devices, firewall, ha
from argos.store import Store
CONFIG = {
    "packages": ["wireguard", "qos"], "dns": {"enabled": False}, "system": {"web_interfaces": ["lan", "sync", "mgmt"]},
    "interfaces": [
        {"id": "wan1", "device": "wan0", "role": "wan", "mode": "static", "addresses": {"a": ["10.10.1.2/24"], "b": ["10.10.1.3/24"]}},
        {"id": "lan", "device": "lan0", "role": "lan", "mode": "static", "addresses": {"a": ["192.168.50.2/24"], "b": ["192.168.50.3/24"]}},
        {"id": "sync", "device": "sync0", "role": "sync", "mode": "static", "addresses": {"a": ["172.31.0.1/30"], "b": ["172.31.0.2/30"]}},
        {"id": "mgmt", "device": "mgmt0", "role": "sync"}],
    "firewall": {"rules": [
        {"id": "no9999", "action": "drop", "protocol": "udp", "destination": {"ports": ["9999"]}},
        {"id": "lan_out", "action": "allow", "interfaces": ["lan"]}, {"id": "vpn_out", "action": "allow", "interfaces": ["vpn_office"]}]},
    # The script sets the tunnel up by hand; this only makes the modules know it.
    "vpn": {"wireguard": [{"id": "office", "private_key": base64.b64encode(os.urandom(32)).decode(), "address": "10.99.0.1/24"}]},
    "ha": {"enabled": True, "sync_interface": "sync", "secret": "lab-only-" + "0" * 32,
           "nodes": {"a": {"name": "fw1", "sync_address": "172.31.0.1", "priority": 150},
                     "b": {"name": "fw2", "sync_address": "172.31.0.2", "priority": 100}},
           "virtual_ips": [{"id": "vlan", "interface": "lan", "address": "192.168.50.1/24", "vrid": 10},
                           {"id": "vwan", "interface": "wan1", "address": "10.10.1.4/24", "vrid": 11}]}}
def daemon():
    store = Store()
    eng = Engine([firewall.module, devices.module, ha.module], store)
    ctx = Context(eng.node, eng.running_config, store)
    app = FastAPI()
    app.include_router(sync.router(eng, ctx))
    app.include_router(devices.module.router(eng, ctx), prefix="/api/devices")
    @app.middleware("http")
    async def admin(request, call_next):             # signing in belongs to the core's tests
        request.scope["argos_user"] = ("lab", "admin")
        return await call_next(request)
    @app.get("/test/state")
    def state():
        return {k: ctx.state.get(k) for k in ("ha_role", "peer")}
    @app.post("/test/apply")
    def apply(part: dict = Body(...)):
        many = part.pop("many", 0)
        doc = eng.current()[1].document()
        doc.update(part)
        doc["devices"].setdefault("known", []).extend(
            {"id": f"d{n}", "name": f"d{n}", "macs": [f"02:00:00:01:{n >> 8:02x}:{n & 255:02x}"]} for n in range(many))
        t = time.monotonic()
        try:
            rev = eng.apply(Config.parse_obj(doc), "lab", "lab", confirm=False)
        except (ApplyError, ValueError) as e:
            return JSONResponse({"error": repr(getattr(e, "errors", e))}, 422)
        return {"revision": rev, "ms": round((time.monotonic() - t) * 1000)}
    @app.get("/test/tick")
    def tick():
        out = []
        for _ in range(5):
            t = time.monotonic(); devices.module.tick(); out.append(round((time.monotonic() - t) * 1000))
        return out
    @app.on_event("startup")
    async def start():
        async def ticks():
            while True:
                await asyncio.to_thread(eng.tick)
                await asyncio.sleep(1)
        app.state.tasks = [asyncio.create_task(c) for c in (ticks(), ha.module.run(ctx), devices.module.run(ctx), metrics.run(ctx))]
    print("start:", eng.start(), flush=True)
    uvicorn.run(app, host="0.0.0.0", port=8443, ssl_certfile="/etc/argos/tls.crt", ssl_keyfile="/etc/argos/tls.key", access_log=False)
if sys.argv[1] == "daemon":
    daemon()
else:
    eng = Engine([firewall.module, devices.module, ha.module])
    eng.set_node("a")
    print(eng.apply(Config.parse_obj(CONFIG), "lab", "first", confirm=False))
PY
cat >"$T/node.sh" <<'SH'
set -e
mkdir -p /etc/argos /run/argos
echo 'd /run/argos 0755 root root' >/etc/tmpfiles.d/argos.conf
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 30 -subj /CN=argos -keyout /etc/argos/tls.key -out /etc/argos/tls.crt 2>/dev/null
printf 'net.ipv4.ip_forward=1\nnet.netfilter.nf_conntrack_tcp_loose=0\n' >/etc/sysctl.d/90-argos.conf
echo nf_conntrack >/etc/modules-load.d/argos.conf; modprobe nf_conntrack; sysctl -q --system
cat >/root/net.sh <<'NET'
ip route replace default via 10.10.1.1 dev wan0
if ip -br addr show dev sync0 | grep -q 172.31.0.1; then
    # The lab gives no link-local address, and without one the kernel cannot ask who a forwarded packet is for.
    for d in lan0 wan0; do ip -6 addr replace fe80::1/64 dev $d nodad; done
    ip -6 addr replace fd00:50::1/64 dev lan0 nodad; ip -6 addr replace fd00:1::2/64 dev wan0 nodad
    ip -6 route replace default via fd00:1::1 dev wan0
fi
NET
cp /root/units/argos-conntrackd.service /root/units/argos-keepalived.service /etc/systemd/system/
printf '[Unit]\nAfter=network-online.target argos-keepalived.service\n[Service]\nWorkingDirectory=/opt/argos\nExecStartPre=/bin/sh /root/net.sh\nExecStart=/usr/bin/python3 lab_node.py daemon\nRestart=on-failure\n[Install]\nWantedBy=multi-user.target\n' >/etc/systemd/system/lab-argos.service
systemctl daemon-reload
systemctl enable -q argos-conntrackd argos-keepalived lab-argos
SH
cat >"$T/wg.sh" <<'SH'
set -e
ip route replace default via 10.0.2.2 dev mgmt0; rm -f /etc/resolv.conf; echo nameserver 10.0.2.3 >/etc/resolv.conf
export DEBIAN_FRONTEND=noninteractive
{ apt-get update -q && apt-get install -yq --no-install-recommends wireguard-tools; } >/root/apt.log 2>&1 || { tail -5 /root/apt.log >&2; exit 1; }
ip route del default via 10.0.2.2 dev mgmt0
umask 077; wg genkey >/root/wg.key; wg pubkey </root/wg.key
SH
cat >"$T/isp.sh" <<'SH'
set -e
ip addr replace 203.0.113.10/32 dev lo
ip -6 addr replace fd00:1::1/64 dev wan0 nodad; ip -6 route replace fd00:50::/64 via fd00:1::2
systemd-run -q --unit=server python3 /root/server.py
systemd-run -q --unit=iperf iperf3 -s
SH
cat >"$T/client.sh" <<'SH'
set -e
# Let in the frames for the other MAC addresses of this VM.
ip link set lan0 promisc on
n=101
for who in "tv $1" "guest $2"; do
    set -- $who
    ip netns add $1; ip link add m$n link lan0 address $2 type macvlan mode private; ip link set m$n netns $1
    ip -n $1 link set lo up; ip -n $1 link set m$n up; ip -n $1 addr add 192.168.50.$n/24 dev m$n
    ip -n $1 route add default via 192.168.50.1
    ip -n $1 addr add fd00:50::$n/64 dev m$n nodad; ip -n $1 -6 route add default via fd00:50::1
    n=$((n + 1))
done
SH
cat >"$T/fill.py" <<'PY'
"""As many addresses as a big network has in the counters."""
import subprocess
ips = [f"10.200.{n >> 8}.{n & 255}" for n in range(4000)]
ups = ", ".join(f"02:00:00:02:{n >> 8:02x}:{n & 255:02x} . {ip}" for n, ip in enumerate(ips))
subprocess.run(["nft", "-f", "-"], text=True, check=True, input=f"add element inet argos_devices up4 {{ {ups} }}\n"
               f"add element inet argos_devices down4 {{ {', '.join(ips)} }}\n")
PY

# ---------- the machines ----------
lab up "$L" fw1 fw2 client isp || { echo "FAIL lab did not start"; exit 1; }
mkdir "$T/tree" "$T/units"; cp -r "$SRC/argos" "$T/lab_node.py" "$T/fill.py" "$T/tree/"; cp "$SRC"/packaging/*.service "$T/units/"
(lab push "$L" fw1 "$T/wg.sh" /root/wg.sh && on fw1 "sh /root/wg.sh" >"$T/fw1.pub") & w1=$!
(lab push "$L" isp "$T/wg.sh" /root/wg.sh && on isp "sh /root/wg.sh" >"$T/isp.pub") & w2=$!
for n in fw1 fw2; do
    (lab push "$L" $n "$T/tree/" /opt/argos && lab push "$L" $n "$T/units/" /root/units && lab push "$L" $n "$T/node.sh" /root/node.sh && on $n "sh /root/node.sh") &
done
(lab push "$L" client "$T/client.sh" /root/client.sh && on client "sh /root/client.sh $TV $GUEST") &
wait $w1 && wait $w2; ok $? "WireGuard installed"
wait
lab push "$L" isp "$T/server.py" /root/server.py && lab push "$L" isp "$T/isp.sh" /root/isp.sh && on isp "sh /root/isp.sh"
PC=$(on client "cat /sys/class/net/lan0/address")

on fw1 "cd /opt/argos && python3 lab_node.py first"; ok $? "firewall, devices and ha apply together"
on fw1 "systemctl start lab-argos"; on fw2 "systemctl start lab-argos"
within 25 "fw1 alone becomes master" role fw1 MASTER
within 20 "fw1 answers" api fw1 GET /test/state
CODE=$(api fw1 GET /api/ha/token | json "d['token']")
within 20 "fw2 answers" api fw2 GET /test/state
PAIR=$(api fw2 POST /api/ha/pair "{\"address\": \"172.31.0.1\", \"token\": \"$CODE\"}"); [[ $PAIR == *'"node":"b"'* ]]; ok $? "fw2 joins" "$PAIR"
within 20 "fw2 is backup" role fw2 BACKUP
within 20 "configurations in sync" synced fw1

on fw1 "ip link add wg_office type wireguard && wg set wg_office listen-port 51820 private-key /root/wg.key peer $(cat "$T/isp.pub") allowed-ips 10.99.0.2/32 &&
    ip addr add 10.99.0.1/24 dev wg_office && ip link set wg_office up"
on isp "ip netns add phone; ip link add wg0 type wireguard && wg set wg0 private-key /root/wg.key peer $(cat "$T/fw1.pub") allowed-ips 0.0.0.0/0 endpoint 10.10.1.2:51820 &&
    ip link set wg0 netns phone && ip -n phone addr add 10.99.0.2/32 dev wg0 && ip -n phone link set wg0 up && ip -n phone route add default dev wg0"

echo "== both tables"
on fw1 "nft list tables" >"$T/tables"; grep -q "inet argos$" "$T/tables" && grep -q "inet argos_devices$" "$T/tables"
ok $? "both loaded by $(on fw1 "nft --version; uname -r" | tr '\n' ' ')"
apply "{\"devices\": {$(known '' '')}}" "devices registered"
for who in pc tv guest phone; do within 10 "$who reaches the internet" can $who; done
check "tv reaches it over IPv6" can tv "$V6"
within 25 "the panel sees tv's address" address_is fw1 tv 192.168.50.101
within 15 "the guest is listed as a stranger" stranger $GUEST

echo "== counting"
measure() { # WHO: 100 MB downloaded against what was counted
    local before after n; before=$(device fw1 "$1" "['day']['down']"); n=$(download "$1"); sleep 12
    after=$(device fw1 "$1" "['day']['down']"); echo "MEASURED $1: downloaded $n, counted $((after - before))"
    [ "$n" = 100000000 ] && [ $((after - before)) -ge 100000000 ] && [ $((after - before)) -le 107000000 ]
    ok $? "$1: counted the download and at most 7% more, the headers"
}
measure tv
measure phone
before=$(device fw1 pc "['day']['up']")
on client "for i in \$(seq 200); do head -c 1000 /dev/zero; done | timeout 5 nc -u -w1 203.0.113.10 9999; true"; sleep 12
after=$(device fw1 pc "['day']['up']"); refused=$(on fw1 "nft -j list counter inet argos r_no9999" | json "[x['counter']['bytes'] for x in d['nftables'] if 'counter' in x][0]")
echo "MEASURED pc: $refused bytes refused by the firewall, $((after - before)) counted as usage"
[ "${refused:-0}" -gt 100000 ] && [ $((after - before)) -lt 50000 ]; ok $? "what the firewall drops is not usage"

echo "== speed class"
within 15 "tv's address has tv's class" on fw1 "nft list map inet argos_devices class_4 | grep -q '192.168.50.101 : 1:1002'"
on fw1 "nft 'add table inet seen; add chain inet seen f { type filter hook forward priority 20; }; add rule inet seen f iifname wan0 meta priority 1:1002 counter'"
can tv; on fw1 "nft list table inet seen" | grep -q "packets [1-9]"; ok $? "tv's download carries it"
on fw1 "nft delete table inet seen"

echo "== real connections"
slow tv; slow pc; slow phone; sleep 3
check "tv's download runs" at_least "$(grown tv)" 100000
for who in tv phone; do
    r=$(api fw1 GET /api/devices/$who/connections)
    found=$(json "any(c['remote'] == '203.0.113.10' and c['port'] == 80 and c['down'] > 100000 and c['direction'] == 'out' for c in d['connections'])" <<<"$r")
    [ "$found" = True ]; ok $? "$who's connection is listed, with bytes" "$r"
done
r=$(api fw1 POST /api/devices/tv/pause '{"minutes": 30}'); [[ $r == *paused_until* ]]; ok $? "tv paused" "$r"
sleep 1; g=$(grown tv); [ "$g" = 0 ]; ok $? "its running download stops" "$g"
n=$(flows 192.168.50.101); [ "$n" = 0 ]; ok $? "its connections are gone from the kernel" "$n"
check "pc's download goes on" at_least "$(grown pc)" 100000
check "phone's download goes on" at_least "$(grown phone)" 100000
check "tv: nothing new either" cant tv
check "tv: nor over IPv6" cant tv "$V6"
check "tv: nor the panel" cant tv "$PANEL"
used=$(device fw1 tv "['day']['down']")
apply '{"firewall": {"rules": [{"id": "lan_out", "action": "allow", "interfaces": ["lan"]}, {"id": "vpn_out", "action": "allow", "interfaces": ["vpn_office"]}]}}' "firewall rules changed meanwhile"
check "tv is still paused" cant tv
sleep 11; check "and its usage was kept" at_least "$(device fw1 tv "['day']['down']")" "$used"
api fw1 DELETE /api/devices/tv/pause >/dev/null; within 5 "tv resumed" can tv
check "tv resumed over IPv6" can tv "$V6"

echo "== VPN"
apply "{\"devices\": {$(known '' ', "blocked": true')}}" "phone blocked by its VPN address"
sleep 1; g=$(grown phone); [ "$g" = 0 ]; ok $? "phone's running download stops" "$g"
check "phone: no internet" cant phone
on isp "ip netns exec phone ping -c1 -W2 192.168.50.100 >/dev/null; [ \$? = 1 ]"; ok $? "phone: no office network"
check "pc is not affected" can pc
apply "{\"devices\": {$(known '' '')}}" "phone unblocked"
within 10 "phone is back" can phone
on isp "ip netns exec phone ping -c1 -W2 192.168.50.100 >/dev/null"; ok $? "phone reaches the office network again"

echo "== approval"
apply "{\"devices\": {$(known '' ''), \"approval\": \"enforce\", \"approval_interfaces\": [\"lan\"]}}" "approval required on the LAN"
sleep 8
check "the guest waits" cant guest
check "the guest does not reach the panel" cant guest "$PANEL"
check "pc passes" can pc
check "tv passes" can tv
role fw1 MASTER && role fw2 BACKUP; ok $? "the firewalls still hear each other"
apply "{\"devices\": {$(known '' '' ", {\"id\": \"guest\", \"name\": \"guest\", \"macs\": [\"$GUEST\"]}"), \"approval\": \"enforce\", \"approval_interfaces\": [\"lan\"]}}" "guest approved"
within 5 "the guest passes" can guest

echo "== speed, with 1000 devices and 4000 addresses counted"
on client "systemctl stop slow-pc"; on isp "systemctl stop slow-phone"
r=$(api fw1 POST /test/apply "{\"devices\": {$(known '' '')}, \"many\": 1000}"); [[ $r == *'"revision"'* ]]; ok $? "1000 devices applied: $r"
on fw1 "python3 /opt/argos/fill.py"; ok $? "counters filled"
r=$(api fw1 GET /test/tick); echo "MEASURED sampling: $r ms"; [ "$(json "max(d) < 2000" <<<"$r")" = True ]; ok $? "a sample takes less than the 2 s between them"
speed() { on client "iperf3 -c 203.0.113.10 -R -t 6 -J" | json "round(d['end']['sum_received']['bits_per_second'] / 1e6)"; }
with=0; without=0
for round in 1 2 3; do
    s=$(speed); echo "MEASURED with: $s Mbit/s"; [ "${s:-0}" -gt $with ] && with=$s
    on fw1 "nft delete table inet argos_devices"
    s=$(speed); echo "MEASURED without: $s Mbit/s"; [ "${s:-0}" -gt $without ] && without=$s
    on fw1 "nft -f /etc/argos/rendered/devices.nft"
done
[ $without -gt 0 ] && [ $((with * 100)) -ge $((without * 80)) ]; ok $? "forwarding keeps at least 80% of its speed ($with of $without Mbit/s)"

echo "== power loss of the master with a pause running"
used=$(device fw1 tv "['day']" | tr "'" '"' | json "d['up'] + d['down']")
QUOTA="{\"devices\": {$(known ", \"limits\": {\"quota\": {\"megabytes\": $((used / 1000000 + 60)), \"action\": \"block\"}}" '')}}"
apply "$QUOTA" "tv has a quota it did not reach yet: $((used / 1000000)) MB used, 60 MB left"
shared() { [ "$(on fw2 "cat /var/lib/argos/shared/usage-a.json" | json "sum(d['devices']['tv'][:2]) >= $used")" = True ]; }
within 80 "fw2 knows what tv used on fw1" shared
within 20 "in sync" synced fw1
until=$(($(date +%s) + 90))
r=$(api fw1 POST /api/devices/tv/pause "{\"until\": $until}"); [[ $r == *paused_until* ]]; ok $? "tv paused for 90 s" "$r"
within 20 "fw2 holds the pause in its kernel" restricted fw2 "$TV" blocked
lab kill "$L" fw1
within 15 "fw2 is master" role fw2 MASTER
within 15 "pc is served by fw2" can pc
check "tv is still paused" cant tv
state_is fw2 tv paused; ok $? "and the panel of fw2 says so"
left=$((until - $(date +%s))); [ $left -gt 0 ]; ok $? "all of it before the pause ended ($left s left)"
within $((left > 0 ? left + 8 : 8)) "the pause ends by itself" can tv
late=$(($(date +%s) - until)); [ $late -ge -3 ]; ok $? "and not before its time ($late s after)"
[ "$(download tv)" = 100000000 ]; ok $? "tv downloads 100 MB through fw2"
within 20 "fw2 adds what both nodes counted: quota reached" state_is fw2 tv quota
check "tv: no internet" cant tv
check "tv: the panel still opens" can tv "$PANEL"

echo "== the failed node returns"
lab up "$L" fw1
within 100 "fw1 is master again" role fw1 MASTER
within 80 "fw1 also knows the quota was reached" state_is fw1 tv quota
check "tv: no internet" cant tv
within 10 "pc is served" can pc

echo "== unload"
on fw1 "cd /opt/argos && python3 -c 'from argos.modules.devices import module; module.unload(); module.unload()'"; ok $? "unload, twice in a row"
on fw1 "nft list tables" >"$T/tables"; ! grep -q argos_devices "$T/tables" && grep -q "inet argos$" "$T/tables"; ok $? "only the firewall's table is left"
check "tv is free" can tv

for n in fw1 fw2; do
    r=$(on $n "journalctl -b -u lab-argos --no-pager" | grep -A25 -m2 Traceback); [ -z "$r" ]; ok $? "no exception in the log of $n"; [ -z "$r" ] || echo "$r"
done
[ $FAILED = 0 ] && echo "ALL PASS" || { echo "SOME FAILED"; for n in fw1 fw2; do echo "-- $n"; on $n "journalctl -b -u argos-keepalived -u argos-conntrackd -u lab-argos --no-pager | tail -${LOGS:-40}"; done; }
exit $FAILED
