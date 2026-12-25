#!/bin/bash
# Two firewalls, one client behind them, one server beyond them. A single TCP download runs
# through every scenario; it must never break. Usage: ARGOS_LAB_DIR=... lab/test_ha.sh NAME
# PYTHON: interpreter with pycdlib. ARGOS_SRC: tree to test (default: this one). KEEP=1: leave the lab up.
set -u
L=${1:?lab name}; ROOT=$(cd "$(dirname "$0")/.." && pwd); SRC=${ARGOS_SRC:-$ROOT}
T=$(mktemp -d); FAILED=0
lab() { "${PYTHON:-python3}" "$ROOT/lab/lab.py" "$@"; }
on() { lab ssh "$L" "$@"; }
finish() { rm -rf "$T"; [ -n "${KEEP:-}" ] || lab down "$L"; }
trap finish EXIT
ok() { if [ "$1" = 0 ]; then echo "PASS $2"; else echo "FAIL $2"; FAILED=1; fi; }
within() { # SECONDS TEXT COMMAND...: retry until true
    local end=$((SECONDS + $1)) text=$2; shift 2
    until "$@" >/dev/null 2>&1; do [ $SECONDS -lt $end ] || { ok 1 "$text"; return 1; }; sleep 0.5; done
    ok 0 "$text"
}
role() { on "$1" "grep -qx $2 /run/argos/ha.state"; }
vips() { # the node holds both addresses (yes) or neither (no)
    local n; n=$(on "$1" "ip -br a | grep -cE '192.168.50.1/24|10.10.1.4/24'"); [ "$n" = "$([ "$2" = yes ] && echo 2 || echo 0)" ]; }
revision() { on "$1" "python3 -c 'import json;print(json.load(open(\"/etc/argos/config.json\"))[\"revision\"])'"; }
at_revision() { [ "$(revision "$1")" = "$2" ]; }
save() { on "$1" "cd /opt/argos && python3 lab_node.py save '$2'"; }
synced() { on "$1" "curl -sk https://127.0.0.1:8443/test/state | grep -q '\"in_sync\":true'"; }
gap() { # the longest silence since the last call: TCP download, ping to the virtual IP. A dead download fails.
    alive; ok $? "$1: the same download goes on"
    local r; r=$(on client "python3 /root/client.py gaps"); echo "MEASURED $1: $r"
    python3 -c "import sys;d=dict(x.split('=') for x in sys.argv[1].split());sys.exit(not float(d['tcp_s'])<=float(sys.argv[2]))" "$r" "$2"
    ok $? "$1: download silent for at most $2 s"
}
alive() { on client "python3 /root/client.py alive"; }

cat >"$T/server.py" <<'PY'
import socket, struct, threading, time
def serve(c):
    n = 0
    while True:
        c.sendall(struct.pack("!Q", n) + b"x" * 1016); n += 1; time.sleep(0.01)
s = socket.create_server(("", 9000))
while True:
    threading.Thread(target=serve, args=(s.accept()[0],), daemon=True).start()
PY
cat >"$T/client.py" <<'PY'
import os, socket, struct, subprocess, sys, threading, time
LOG, BEAT = "/tmp/gaps", "/tmp/beat"
def note(kind, last):
    now = time.monotonic()
    if now - last > 0.1:
        with open(LOG, "a") as f: f.write(f"{kind} {now - last:.2f}\n")
    return now
if sys.argv[1] == "run":
    def ping():
        last = time.monotonic()
        for line in subprocess.Popen(["ping", "-i", "0.05", "192.168.50.1"], stdout=subprocess.PIPE, text=True).stdout:
            if "bytes from" in line: last = note("ping", last)
    s = socket.create_connection(("10.10.1.1", 9000), 10)
    s.settimeout(60)
    threading.Thread(target=ping, daemon=True).start()
    want, last = 0, time.monotonic()
    f = s.makefile("rb")
    while True:
        b = f.read(1024)
        if len(b) < 1024 or struct.unpack("!Q", b[:8])[0] != want: sys.exit(f"stream broken at block {want}")
        want += 1; last = note("tcp", last)
        if want % 50 == 0: open(BEAT, "w").write(str(want))
elif sys.argv[1] == "gaps":
    rows = [l.split() for l in open(LOG)] if os.path.exists(LOG) else []
    open(LOG, "w").close()
    print(*(f"{k}_s={max([float(v) for q, v in rows if q == k], default=0):.2f}" for k in ("tcp", "ping")))
else:                                                # the first connection is still delivering, in order
    a = int(open(BEAT).read()); time.sleep(2); b = int(open(BEAT).read())
    print("blocks", b); sys.exit(not b > a)
PY
cat >"$T/lab_node.py" <<'PY'
"""The real engine, sync and ha module, without the other modules: `daemon`, `first`, or `save TEXT`."""
import asyncio, json, os, sys, types
import uvicorn
from fastapi import BackgroundTasks, FastAPI
from argos import sync
from argos.contracts import Context
from argos.engine import Engine
from argos.model import Config
from argos.modules import ha
from argos.auth import Denied
from argos.power import Power
log = lambda *a: print("EVENT", *a, flush=True)
eng = Engine([ha.module])
CONFIG = {
    "interfaces": [
        {"id": "wan1", "device": "wan0", "role": "wan", "mode": "static", "addresses": {"a": ["10.10.1.2/24"], "b": ["10.10.1.3/24"]}},
        {"id": "wan2", "device": "wan1", "role": "wan", "mode": "static", "addresses": {"a": ["10.10.2.2/24"], "b": ["10.10.2.3/24"]}},
        {"id": "lan", "device": "lan0", "role": "lan", "mode": "static", "addresses": {"a": ["192.168.50.2/24"], "b": ["192.168.50.3/24"]}},
        {"id": "sync", "device": "sync0", "role": "sync", "mode": "static", "addresses": {"a": ["172.31.0.1/30"], "b": ["172.31.0.2/30"]}}],
    "ha": {"enabled": True, "sync_interface": "sync", "secret": "lab-only-" + "0" * 32,
           "nodes": {"a": {"name": "fw1", "sync_address": "172.31.0.1", "priority": 150},
                     "b": {"name": "fw2", "sync_address": "172.31.0.2", "priority": 100}},
           "virtual_ips": [{"id": "vlan", "interface": "lan", "address": "192.168.50.1/24", "vrid": 10},
                           {"id": "vwan", "interface": "wan1", "address": "10.10.1.4/24", "vrid": 11}]}}
def main():
    ctx = Context(eng.node, eng.running_config, types.SimpleNamespace(event=log))
    app = FastAPI()
    app.include_router(sync.router(eng, ctx))
    @app.get("/test/state")
    def state(): return ctx.state
    power = Power(eng, ctx, lambda: sync.peer)
    @app.post("/test/power/{action}")
    def go(action: str, tasks: BackgroundTasks):
        try:
            power.prepare()
        except Denied as e:
            return {"refused": e.code, "why": str(e)}
        tasks.add_task(power.go, action)
        return {"ok": True}
    @app.on_event("startup")
    async def start():
        async def ticks():
            while True:
                await asyncio.to_thread(eng.tick)
                if os.path.exists("/run/argos/test-gw"):
                    up = open("/run/argos/test-gw").read().strip() == "up"
                    ctx.state["gateways"] = {"g": {"up": up, "dead": not up, "latency_ms": 5.0 if up else None}}
                await asyncio.sleep(0.5)
        app.state.tasks = [asyncio.create_task(ticks()), asyncio.create_task(ha.module.run(ctx))]
    uvicorn.run(app, host="0.0.0.0", port=8443, ssl_certfile="/etc/argos/tls.crt", ssl_keyfile="/etc/argos/tls.key", access_log=False)
if sys.argv[1] == "daemon":
    main()
elif sys.argv[1] == "first":
    eng.set_node("a")
    print(eng.apply(Config.parse_obj(CONFIG), "lab", "first", confirm=False))
else:
    doc = json.loads(eng.current()[1].json()); doc["system"]["site_name"] = sys.argv[2]
    print(eng.apply(Config.parse_obj(doc), "lab", sys.argv[2], confirm=False))
PY
cat >"$T/node.sh" <<'SH'
set -e
mkdir -p /etc/argos /run/argos
echo 'd /run/argos 0755 root root' >/etc/tmpfiles.d/argos.conf
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 30 -subj /CN=argos -keyout /etc/argos/tls.key -out /etc/argos/tls.crt 2>/dev/null
printf 'net.ipv4.ip_forward=1\nnet.netfilter.nf_conntrack_tcp_loose=0\n' >/etc/sysctl.d/90-argos.conf
echo nf_conntrack >/etc/modules-load.d/argos.conf; modprobe nf_conntrack; sysctl -q --system
# Input from the WAN is dropped, as the firewall module does: a packet that arrives before the mirrored
# connections are loaded must be ignored. A reset from the kernel would kill the connection.
# loose=0 and the drop below: a connection that was not mirrored cannot survive by accident
cat >/etc/argos/lab.nft <<'NFT'
table inet lab {
  chain input { type filter hook input priority 0; policy accept; iifname "wan0" ct state established,related accept; iifname "wan0" drop; }
  chain forward { type filter hook forward priority 0; policy drop; ct state established,related accept; iifname "lan0" tcp flags & (syn|ack) == syn ct state new accept; }
  chain post { type nat hook postrouting priority 100; oifname "wan0" ip saddr 192.168.50.0/24 snat ip to 10.10.1.4; }
}
NFT
unit() { printf '[Unit]\nAfter=network.target %s\n%s\n[Service]\n%s\n[Install]\nWantedBy=multi-user.target\n' "$2" "$3" "$4" >/etc/systemd/system/$1.service; }
unit argos-conntrackd "lab-nft.service" "ConditionPathExists=/etc/argos/rendered/conntrackd.conf" 'ExecStart=/usr/sbin/conntrackd -C /etc/argos/rendered/conntrackd.conf
Restart=on-failure'
unit argos-keepalived "argos-conntrackd.service" "ConditionPathExists=/etc/argos/rendered/keepalived.conf" 'ExecStart=/usr/sbin/keepalived -n -l -f /etc/argos/rendered/keepalived.conf
ExecReload=/bin/kill -HUP $MAINPID
Restart=on-failure'
unit lab-nft "" "" 'Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/nft -f /etc/argos/lab.nft'
unit lab-argos "argos-keepalived.service" "" 'WorkingDirectory=/opt/argos
ExecStart=/usr/bin/python3 lab_node.py daemon
Restart=on-failure'
systemctl daemon-reload
systemctl enable -q argos-conntrackd argos-keepalived lab-nft lab-argos
systemctl start lab-nft
SH

[ -e "$SRC/argos/engine.py" ] || { echo "FAIL argos/engine.py is not in $SRC"; exit 1; }
lab up "$L" fw1 fw2 client isp || { echo "FAIL lab did not start"; exit 1; }
mkdir "$T/tree"; cp -r "$SRC/argos" "$T/lab_node.py" "$T/tree/"
for n in fw1 fw2; do
    (lab push "$L" $n "$T/tree/" /opt/argos && lab push "$L" $n "$T/node.sh" /root/node.sh && on $n "sh /root/node.sh") &
done
(lab push "$L" isp "$T/server.py" /root/server.py && on isp "systemd-run -q --unit=server python3 /root/server.py") &
lab push "$L" client "$T/client.py" /root/client.py
wait

on fw1 "cd /opt/argos && python3 lab_node.py first && systemctl start lab-argos"
on fw2 "systemctl start lab-argos"
within 15 "fw1 alone becomes master" role fw1 MASTER
CODE=$(on fw1 "for i in 1 2 3 4 5 6 7 8; do curl -sk https://127.0.0.1:8443/api/ha/token && break; sleep 1; done" | sed 's/.*"token":"\([^"]*\)".*/\1/')
PAIR=$(on fw2 "for i in 1 2 3 4 5 6 7 8; do curl -sk -XPOST -H 'Content-Type: application/json' -d '{\"address\":\"172.31.0.1\",\"token\":\"$CODE\"}' https://127.0.0.1:8443/api/ha/pair && break; sleep 1; done")
[ "$PAIR" = '{"revision":1,"node":"b"}' ]; ok $? "fw2 joins with the pairing code ($PAIR)"
within 15 "fw2 is backup" role fw2 BACKUP
within 15 "configurations in sync" synced fw1
vips fw1 yes && vips fw2 no; ok $? "both virtual IPs on fw1 only"
save fw1 "from fw1" >/dev/null
within 10 "a change on fw1 reaches fw2" at_revision fw2 2

on fw1 "mkdir -p /var/lib/argos/shared && echo '{\"tv\": 1}' >/var/lib/argos/shared/pauses.json"
within 5 "live state reaches fw2 within 5 s" on fw2 "grep -q tv /var/lib/argos/shared/pauses.json"

on client "systemd-run -q --unit=stream python3 /root/client.py run"; sleep 3
gap "steady state" 1

echo "== sync cable cut"
lab link "$L" fw1 sync0 off; sleep 10
role fw1 MASTER && role fw2 BACKUP && vips fw2 no; ok $? "no second master without the sync cable"
save fw1 "edited apart" >/dev/null; sleep 3
at_revision fw2 2; ok $? "the change waits while the cable is out"
gap "sync cable cut" 1
lab link "$L" fw1 sync0 on
within 20 "cable back: fw2 catches up" at_revision fw2 3
within 10 "in sync again" synced fw1
sleep 5                                              # conntrackd resends what it could not deliver

echo "== power loss of the master in the middle of the download"
on client "ss -tnH state established dst 10.10.1.1" | grep -q 9000; ok $? "one established connection before"
lab kill "$L" fw1
within 15 "fw2 is master" role fw2 MASTER
vips fw2 yes; ok $? "fw2 holds both virtual IPs"
sleep 6; gap "master power loss" 10
save fw2 "edited on fw2 alone" >/dev/null; on fw2 "echo '{\"radio\": 1}' >/var/lib/argos/shared/pauses.json"

echo "== the failed node returns"
lab up "$L" fw1
within 40 "fw1 returns as backup" role fw1 BACKUP
within 20 "fw1 pulls the revision saved meanwhile" at_revision fw1 4
within 5 "and the live state changed meanwhile" on fw1 "grep -q radio /var/lib/argos/shared/pauses.json"
role fw2 MASTER; ok $? "fw2 still in command while fw1 catches up"
within 60 "fw1 takes the command back" role fw1 MASTER
sleep 3; vips fw1 yes && vips fw2 no; ok $? "virtual IPs back on fw1 only"
gap "return of the node" 3

echo "== planned switchover"
within 15 "in sync before the switchover" synced fw1
on fw1 "curl -sk -XPOST -H 'Content-Type: application/json' -d '{\"action\":\"release\"}' https://127.0.0.1:8443/api/ha/role" | grep -q true; ok $? "release accepted"
within 10 "fw2 is master" role fw2 MASTER
sleep 3; gap "planned switchover" 3
on fw1 "curl -sk -XPOST -H 'Content-Type: application/json' -d '{\"action\":\"resume\"}' https://127.0.0.1:8443/api/ha/role" >/dev/null
within 60 "resume: fw1 is master" role fw1 MASTER
sleep 3; gap "resume" 3

echo "== every link of the master down"
on fw1 "echo down >/run/argos/test-gw"; sleep 6
role fw1 MASTER && role fw2 BACKUP; ok $? "fw1 stays while fw2 has not proved its own links"
on fw2 "echo up >/run/argos/test-gw"
within 15 "fw2 takes over" role fw2 MASTER
on fw2 "echo down >/run/argos/test-gw"
within 60 "provider down for both: someone still serves the LAN" role fw1 MASTER
on fw1 "echo up >/run/argos/test-gw"; on fw2 "echo up >/run/argos/test-gw"; sleep 3; gap "loss of the links" 3

echo "== LAN cable of the master"
lab link "$L" fw1 lan0 off
within 15 "fw2 takes over" role fw2 MASTER
within 10 "fw1 lets the addresses go" vips fw1 no
sleep 3; gap "LAN cable" 10
lab link "$L" fw1 lan0 on

echo "== restart and power off from the panel"
power() { on "$1" "curl -sk -m 40 -XPOST https://127.0.0.1:8443/test/power/$2"; }
boot() { on "$1" "cat /proc/sys/kernel/random/boot_id" 2>/dev/null; }
booted() { local now; now=$(boot "$1"); [ -n "$now" ] && [ "$now" != "$2" ]; }
proven() { on "$1" "test -d /run/argos && echo up >/run/argos/test-gw"; }
within 60 "fw1 in command before it" role fw1 MASTER; within 15 "in sync" synced fw1; sleep 3; gap "before the restart" 10
old=$(boot fw1); r=$(power fw1 restart); [ "$r" = '{"ok":true}' ]; ok $? "the master accepts a restart ($r)"
role fw2 MASTER; ok $? "and by then fw2 is already in command"
within 120 "fw1 really restarted" booted fw1 "$old"
sleep 3; gap "restart of the master" 3
proven fw1; within 90 "fw1 takes the command back" role fw1 MASTER; within 15 "in sync again" synced fw1
sleep 3; gap "return after the restart" 3

olds="$(boot fw1) $(boot fw2)"
power fw1 restart >"$T/one" & p1=$!; power fw2 restart >"$T/two" & p2=$!; wait $p1 $p2
echo "both asked at once: $(cat "$T/one") $(cat "$T/two")"
[ "$(cat "$T/one" "$T/two" | grep -o '"ok":true' | wc -l)" -le 1 ] && grep -q peer_not_ready "$T/one" "$T/two"; ok $? "asked on both at once: at most one goes"
sleep 20; ran=0; set -- $olds; booted fw1 "$1" && ran=1; booted fw2 "$2" && ran=$((ran + 1)); [ $ran -le 1 ]; ok $? "$ran restarted"
gap "asked on both" 3
within 60 "fw1 answers" proven fw1; within 60 "fw2 answers" proven fw2
within 90 "fw1 in command" role fw1 MASTER; within 30 "in sync" synced fw1

lab kill "$L" fw2; sleep 2
r=$(power fw1 poweroff); echo "$r" | grep -q peer_not_ready; ok $? "with the other one off, it refuses ($r)"
sleep 5; role fw1 MASTER && vips fw1 yes; ok $? "and goes on serving"
gap "refused" 3
lab up "$L" fw2; within 60 "fw2 returns" role fw2 BACKUP

echo "== unload"
on fw2 "cd /opt/argos && for i in 1 2; do python3 -c 'from argos.modules.ha import module; module.unload()' || exit 1; done; ! systemctl is-active -q argos-keepalived && ! systemctl is-active -q argos-conntrackd && [ ! -e /run/argos/ha.state ]"
ok $? "unload stops both services, twice in a row"
vips fw2 no; ok $? "and leaves no virtual IP behind"

[ $FAILED = 0 ] && echo "ALL PASS" || { echo "SOME FAILED"; for n in fw1 fw2; do echo "-- $n"; on $n "journalctl -b -u argos-keepalived -u argos-conntrackd -u lab-argos --no-pager | tail -${LOGS:-40}"; done; }
exit $FAILED
