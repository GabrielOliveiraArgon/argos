#!/bin/bash
# The pair must never give two computers the same address: the active firewall dies, the other serves, the first returns.
# The computers here do not answer ping, like a Windows with its firewall on. Usage: lab.py turn NAME lab/test_dhcp.sh NAME
set -u
L=${1:?lab name}; ROOT=$(cd "$(dirname "$0")/.." && pwd); SRC=${ARGOS_SRC:-$ROOT}
T=$(mktemp -d); FAILED=0
lab() { "${PYTHON:-python3}" "$ROOT/lab/lab.py" "$@"; }
on() { lab ssh "$L" "$@"; }
trap 'rm -rf "$T"; lab down "$L"' EXIT
ok() { if [ "$1" = 0 ]; then echo "PASS $2"; else echo "FAIL $2"; FAILED=1; fi; }
within() { local end=$((SECONDS + $1)) text=$2; shift 2
    until "$@" >/dev/null 2>&1; do [ $SECONDS -lt $end ] || { ok 1 "$text"; return 1; }; sleep 0.5; done; ok 0 "$text"; }
serving() { on "$1" "grep -qx MASTER /run/argos/ha.state && systemctl is-active -q argos-dnsmasq"; }
backup() { on "$1" "grep -qx BACKUP /run/argos/ha.state && ! systemctl is-active -q argos-dnsmasq"; }

cat >"$T/client.py" <<'PY'
"""new FIRST LAST: computers with these numbers ask for an address. renew FIRST LAST: each asks again for the one it has."""
import hashlib, json, os, socket, sys, time
BOOK = "/root/book.json"
book = json.load(open(BOOK)) if os.path.exists(BOOK) else {}
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, b"lan0"); s.bind(("", 68)); s.settimeout(1)
def talk(mac, kind, extra=b""):
    for _ in range(12):
        xid = os.urandom(4)
        s.sendto(b"\1\1\6\0" + xid + b"\0\0\x80\0" + bytes(16) + mac + bytes(202) + b"\x63\x82\x53\x63" + bytes([53, 1, kind]) + extra + b"\xff",
                 ("255.255.255.255", 67))
        end = time.time() + 4
        while time.time() < end:
            try: d = s.recv(2000)
            except socket.timeout: continue
            if d[4:8] != xid: continue
            o, i = {}, 240
            while i < len(d) and d[i] != 255:
                if d[i] == 0: i += 1; continue
                o[d[i]] = d[i + 2:i + 2 + d[i + 1]]; i += 2 + d[i + 1]
            return o[53][0], socket.inet_ntoa(d[16:20]), o.get(54, b"")
    sys.exit("no answer")
bad = 0
for n in range(int(sys.argv[2]), int(sys.argv[3]) + 1):
    mac = b"\x52" + hashlib.md5(b"%d" % n).digest()[:5]     # dnsmasq picks by the MAC: ones in a row would never meet
    if sys.argv[1] == "new":
        _, a, server = talk(mac, 1)
        kind, a, _ = talk(mac, 3, b"\x32\4" + socket.inet_aton(a) + b"\x36\4" + server)
        taken = [k for k, v in book.items() if v == a]
        if kind != 5 or taken: bad += 1; print("computer", n, "got", a, "already in use by", taken)
        book[str(n)] = a
    else:                                            # a computer that starts again
        kind, a, _ = talk(mac, 3, b"\x32\4" + socket.inet_aton(book[str(n)]))
        if kind != 5 or a != book[str(n)]: bad += 1; print("computer", n, "lost", book[str(n)], kind, a)
json.dump(book, open(BOOK, "w"))
print(len(book), "computers,", bad, "wrong"); sys.exit(bad > 0)
PY
cat >"$T/lab_node.py" <<'PY'
"""The real engine, sync, ha and dhcp, without the other modules: `daemon`, `first`, `known MAC` or `relay SERVER`."""
import asyncio, sys, types
import uvicorn
from fastapi import FastAPI
from argos import sync
from argos.contracts import Context
from argos.engine import Engine
from argos.model import Config
from argos.modules import dhcp, ha
eng = Engine([dhcp.module, ha.module])
CONFIG = {
    "interfaces": [
        {"id": "lan", "device": "lan0", "role": "lan", "mode": "static", "addresses": {"a": ["192.168.50.2/24"], "b": ["192.168.50.3/24"]}},
        {"id": "sync", "device": "sync0", "role": "sync", "mode": "static", "addresses": {"a": ["172.31.0.1/30"], "b": ["172.31.0.2/30"]}}],
    "dhcp": [{"id": "lan", "interface": "lan", "range_start": "192.168.50.100", "range_end": "192.168.50.139"}],
    "ha": {"enabled": True, "sync_interface": "sync", "secret": "lab-only-" + "0" * 32,
           "nodes": {"a": {"name": "fw1", "sync_address": "172.31.0.1", "priority": 150},
                     "b": {"name": "fw2", "sync_address": "172.31.0.2", "priority": 100}},
           "virtual_ips": [{"id": "vlan", "interface": "lan", "address": "192.168.50.1/24", "vrid": 10}]}}
if sys.argv[1] == "first":
    eng.set_node("a")
    print(eng.apply(Config.parse_obj(CONFIG), "lab", "first", confirm=False)); sys.exit()
if sys.argv[1] in ("known", "relay"):
    if sys.argv[1] == "known":
        CONFIG["dhcp"][0]["known_only"] = True
        CONFIG["devices"] = {"known": [{"id": "um", "name": "Um", "macs": [sys.argv[2]]}]}
    else:
        CONFIG["dhcp"] = []; CONFIG["dhcp_relays"] = [{"id": "r", "interface": "lan", "servers": [sys.argv[2]]}]
    print(eng.apply(Config.parse_obj(CONFIG), "lab", "", confirm=False)); sys.exit()
ctx = Context(eng.node, eng.running_config, types.SimpleNamespace(event=lambda *a: print("EVENT", *a, flush=True)))
app = FastAPI()
app.include_router(sync.router(eng, ctx))
@app.on_event("startup")
async def start():
    app.state.tasks = [asyncio.create_task(m.run(ctx)) for m in (ha.module, dhcp.module)]
uvicorn.run(app, host="0.0.0.0", port=8443, ssl_certfile="/etc/argos/tls.crt", ssl_keyfile="/etc/argos/tls.key", access_log=False)
PY
cat >"$T/node.sh" <<'SH'
set -e
mkdir -p /etc/argos /run/argos
echo 'd /run/argos 0755 root root' >/etc/tmpfiles.d/argos.conf
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 30 -subj /CN=argos -keyout /etc/argos/tls.key -out /etc/argos/tls.crt 2>/dev/null
echo nf_conntrack >/etc/modules-load.d/argos.conf; modprobe nf_conntrack
cp /opt/argos/packaging/argos-dnsmasq.service /opt/argos/packaging/argos-conntrackd.service /opt/argos/packaging/argos-keepalived.service /etc/systemd/system/
printf '[Unit]\nAfter=network.target\n[Service]\nWorkingDirectory=/opt/argos\nExecStart=/usr/bin/python3 lab_node.py daemon\nRestart=on-failure\n[Install]\nWantedBy=multi-user.target\n' >/etc/systemd/system/lab-argos.service
systemctl daemon-reload; systemctl enable -q lab-argos argos-keepalived argos-conntrackd
SH
lab up "$L" fw1 fw2 client || { echo "FAIL lab did not start"; exit 1; }
mkdir "$T/tree"; cp -r "$SRC/argos" "$SRC/packaging" "$T/lab_node.py" "$T/tree/"
for n in fw1 fw2; do lab push "$L" $n "$T/tree/" /opt/argos && lab push "$L" $n "$T/node.sh" /root/node.sh && on $n "sh /root/node.sh"; done
lab push "$L" client "$T/client.py" /root/client.py
on fw1 "cd /opt/argos && python3 lab_node.py first && systemctl start lab-argos"; on fw2 "systemctl start lab-argos"
within 30 "fw1 serves" serving fw1
CODE=$(on fw1 "curl -sk --retry 8 --retry-all-errors https://127.0.0.1:8443/api/ha/token" | sed 's/.*"token":"\([^"]*\)".*/\1/')
on fw2 "curl -sk --retry 8 --retry-all-errors -XPOST -H 'Content-Type: application/json' -d '{\"address\":\"172.31.0.1\",\"token\":\"$CODE\"}' https://127.0.0.1:8443/api/ha/pair" | grep -q '"node":"b"'; ok $? "fw2 joins"
within 30 "fw2 waits, without serving" backup fw2
on client "python3 /root/client.py new 1 12"; ok $? "12 computers get different addresses"
sleep 6
echo "== fw1 loses power"
lab kill "$L" fw1
within 30 "fw2 serves" serving fw2
on client "python3 /root/client.py new 13 22"; ok $? "10 new computers get addresses nobody uses"
on client "python3 /root/client.py renew 1 12"; ok $? "the first 12 keep theirs"
echo "== fw1 returns with its old list"
lab up "$L" fw1
within 120 "fw1 serves again" serving fw1
within 20 "fw2 stops serving" backup fw2
on client "python3 /root/client.py new 23 32"; ok $? "10 more get addresses nobody uses"
on client "python3 /root/client.py renew 1 22"; ok $? "the first 22 keep theirs"
echo "== only known computers"
MAC=$(python3 -c 'import hashlib; print(":".join("%02x" % b for b in b"\x52" + hashlib.md5(b"41").digest()[:5]))')
on fw1 "cd /opt/argos && python3 lab_node.py known $MAC && systemctl restart lab-argos argos-dnsmasq"; sleep 6
on client "python3 /root/client.py new 41 41"; ok $? "a registered computer gets an address"
! on client "timeout 20 python3 /root/client.py new 42 42"; ok $? "an unknown one gets none"
echo "== handing the questions to another server"
on fw2 "systemctl stop lab-argos argos-keepalived argos-dnsmasq; ip addr del 192.168.50.1/24 dev lan0 2>/dev/null
    systemd-run -q --unit=other dnsmasq -k -p0 -C /dev/null --interface=sync0 --bind-interfaces --dhcp-range=192.168.50.200,192.168.50.210,255.255.255.0,1h --dhcp-leasefile=/run/other.leases"
on fw1 "cd /opt/argos && python3 lab_node.py relay 172.31.0.2 && systemctl restart lab-argos argos-dnsmasq"; sleep 6
on client "python3 /root/client.py new 51 52 && grep -q 192.168.50.20 /root/book.json"; ok $? "the answer of the other server arrives through ARGOS"

if [ $FAILED = 1 ]; then for n in fw1 fw2; do echo "--- $n"; on $n "journalctl -u lab-argos -u argos-dnsmasq -n 25 -o cat --no-pager; grep -v "^#" /etc/argos/rendered/dnsmasq.conf; ls -l /var/lib/argos /var/lib/argos/shared"; done; fi
exit $FAILED
