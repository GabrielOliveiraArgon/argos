#!/bin/bash
# Firewall log and metrics under load, in Debian 13: lab/test_logs.sh LAB  (needs ARGOS_LAB_DIR; PYTHON with pycdlib)
set -u
LAB=${1:?lab name}
cd "$(dirname "$0")/.."
PYTHON=${PYTHON:-python3}
lab() { "$PYTHON" lab/lab.py "$@"; }
fw1() { lab ssh "$LAB" fw1 "$@"; }
client() { lab ssh "$LAB" client "$@"; }
FAILED=0
ok() { if [ "$2" "$3" "$4" ]; then echo "PASS $1 ($2 $3 $4)"; else echo "FAIL $1 ($2 $3 $4)"; FAILED=1; fi; }
OUT=$(mktemp)
trap 'rm -f "$OUT"; lab down "$LAB"' EXIT

lab up "$LAB" fw1 client || exit 1
fw1 'mkdir -p /opt/argos /etc/argos/rendered' && lab push "$LAB" fw1 argos/ /opt/argos/argos/ || exit 1

fw1 'cat > /opt/argos/driver.py' <<'E'
# Stands in for the daemon: apply, then run logs and metrics, and publish figures about itself.
import asyncio, json, resource, time
from argos import logs, metrics
from argos.contracts import Context
from argos.model import Config
from argos.store import Store

cfg = Config(interfaces=[{"id": "lan", "device": "lan0", "role": "lan"}], system={"syslog_remote": "192.168.50.100:5514"})
ctx = Context(node="a", get_config=lambda: cfg, store=Store())

async def main():
    changed = []
    for f in logs.module.render(cfg, "a"):
        if not logs.CONF.exists() or logs.CONF.read_text() != f.content:
            logs.CONF.write_text(f.content)
            changed.append(f.path)
    await asyncio.to_thread(logs.module.apply, cfg, "a", changed)
    ctx.store.event("info", "teste", "daemon iniciado")
    tasks = [asyncio.create_task(logs.run(ctx)), asyncio.create_task(metrics.run(ctx))]
    lag = slow = n = 0
    while True:
        t = time.perf_counter()
        await asyncio.sleep(0.05)
        lag = max(lag, time.perf_counter() - t - 0.05)
        n += 1
        if n % 10 == 0:
            t = time.perf_counter()
            await asyncio.to_thread(lambda: (ctx.store.fw(limit=100), ctx.store.top("fw_sources"), metrics.snapshot(ctx)))
            slow = max(slow, time.perf_counter() - t)
            u = resource.getrusage(resource.RUSAGE_SELF)
            tmp = logs.RUN / "test.tmp"
            tmp.write_text(json.dumps({**logs.module.status(), "lag_ms": round(lag * 1000),
                "query_ms": round(slow * 1000), "rss_mb": u.ru_maxrss // 1024, "cpu_s": round(u.ru_utime + u.ru_stime, 1),
                "metrics": metrics.snapshot(ctx)}))
            tmp.rename(logs.RUN / "test.json")
asyncio.run(main())
E
fw1 'cat > /etc/systemd/system/argos-ulogd.service' <<'E'
[Service]
ExecStart=/usr/sbin/ulogd -c /etc/argos/rendered/ulogd.conf
Restart=always
E
fw1 'cat > /etc/systemd/system/argos-test.service' <<'E'
[Service]
WorkingDirectory=/opt/argos
ExecStart=/usr/bin/python3 driver.py
Restart=always
RestartSec=1
E
fw1 'mkdir -p /run/argos; nft -f - && systemctl daemon-reload && systemctl start argos-test' <<'E'
table inet argos {
  counter r_default { }
  chain i {
    type filter hook input priority 0; policy accept;
    iifname lan0 udp dport 1-20000 counter name r_default log prefix "argos:default:drop " group 5 drop
  }
}
E
client 'cat > /root/send.py' <<'E'
import random, socket, sys, time
total, rate = int(sys.argv[1]), int(sys.argv[2])          # rate 0: as fast as possible
s, t0 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM), time.perf_counter()
for i in range(total):
    s.sendto(b"x", ("192.168.50.2", random.randrange(1, 20001)))
    if rate and i % 20 == 19:
        time.sleep(max(0, t0 + (i + 1) / rate - time.perf_counter()))
print(round(total / (time.perf_counter() - t0)))
E
client 'cat > /root/sink.py; systemd-run -q --unit sink python3 /root/sink.py' <<'E'
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 23)
s.bind(("", 5514))
n = 0
while True:
    n += b" fw - rule=default action=drop" in s.recv(4096)
    if n % 100 == 0:
        open("/root/sunk", "w").write(str(n))
E

field() { fw1 "python3 -c 'import json; print(int(json.load(open(\"/run/argos/test.json\"))[\"$1\"]))'"; }
sql() { echo "$1" | fw1 "python3 -c 'import sqlite3, sys; print(sqlite3.connect(\"/var/lib/argos/argos.db\").execute(sys.stdin.read()).fetchone()[0])'"; }
rows() { sql 'SELECT count(*) FROM fw'; }
packets() { fw1 "nft list counter inet argos r_default" | sed -n 's/.*packets \([0-9]*\).*/\1/p'; }
sleep 2

echo "== 2000 lines per second for 20 s"
rate=$(client "python3 /root/send.py 40000 2000")
sleep 3
seen=$(packets)
ok "rate reached" "$rate" -ge 1950
ok "every packet stored" "$(rows)" -eq "$seen"
ok "packets seen by the kernel" "$seen" -ge 39990
ok "nothing reported lost" "$(field fw_lost)" -eq 0
ok "remote syslog got them" "$(client 'cat /root/sunk')" -ge 39600
ok "event loop never held, ms" "$(field lag_ms)" -lt 200
ok "slowest panel query, ms" "$(field query_ms)" -lt 1000
ok "memory, MB" "$(field rss_mb)" -lt 150
fw1 cat /run/argos/test.json; echo

echo "== export of the whole log"
fw1 'cd /opt/argos && python3 -' <<'E'
import csv, io, resource, time
from zoneinfo import ZoneInfo
from argos import logs
from argos.contracts import VAR
from argos.store import Store

class Reading(Store):                                      # the service owns the database; this only reads it
    def __init__(self):
        self.path = VAR / "argos.db"

before, t = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss, time.monotonic()
with open("/root/fw.csv", "wb") as f:
    for part in logs.export_csv(Reading(), "fw", {"status": "drop"}, ZoneInfo("America/Sao_Paulo"), False):
        f.write(part)
print("seconds", round(time.monotonic() - t, 1))
with open("/root/fw.csv", encoding="utf-8-sig", newline="") as f:
    n = sum(1 for r in csv.reader(f, delimiter=";") if r[1:3] == ["Bloqueado", "default"] and len(r) == 11)
open("/run/argos/export", "w").write(f"{n} {(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss - before) // 1024}")
E
read -r exported grew < <(fw1 'cat /run/argos/export')
ok "every row in the file" "$exported" -eq "$seen"
ok "memory the export took, MB" "$grew" -lt 20

echo "== flood: whatever is not stored is counted"
rate=$(client "python3 /root/send.py 90000 0")
for _ in $(seq 25); do
  # A gap shows only when a later line arrives, and that one needs room in the queue: keep probing while it drains.
  client "python3 /root/send.py 1 100" >/dev/null; sleep 1.5
  seen=$(packets); stored=$(rows); lost=$(field fw_lost)
  [ $((stored + lost)) -eq "$seen" ] && break
done
echo "sent $rate/s, seen $seen, stored $stored, counted as lost $lost"
ok "stored + lost = seen" $((stored + lost)) -eq "$seen"
ok "the flood did overflow" "$lost" -gt 0
ok "the loss became an event" "$(sql "SELECT count(*) FROM events WHERE message LIKE '%perdidos por excesso%'")" -ge 1
ok "still responsive, ms" "$(field lag_ms)" -lt 500

echo "== daemon killed under load; ulogd restarted"
pid=$(fw1 'systemctl show -p MainPID --value argos-ulogd')
client "python3 /root/send.py 12000 2000" >/dev/null & sleep 1
fw1 'systemctl kill -s KILL argos-test'
wait; sleep 3
ok "ulogd outlived the daemon" "$pid" -eq "$(fw1 'systemctl show -p MainPID --value argos-ulogd')"
before=$(rows); client "python3 /root/send.py 1000 1000" >/dev/null; sleep 2
ok "log goes on after the daemon returns" $(($(rows) - before)) -eq 1000
fw1 'systemctl restart argos-ulogd; sleep 1'
before=$(rows); client "python3 /root/send.py 1000 1000" >/dev/null; sleep 2
ok "log goes on after ulogd restarts" $(($(rows) - before)) -eq 1000
ok "metrics sampled" "$(sql 'SELECT count(DISTINCT name) FROM metric')" -ge 9

echo "== new device on the LAN"
fw1 'systemctl stop argos-test; python3 -' <<'E'           # the learning hour goes by
import sqlite3
db = sqlite3.connect("/var/lib/argos/argos.db")
print("known devices:", db.execute("SELECT mac, address, interface FROM devices").fetchall())
db.execute("UPDATE devices SET first_seen = first_seen - 7200")
db.commit()
E
fw1 'systemctl start argos-test'
client 'sysctl -qw net.ipv4.conf.all.arp_ignore=1 net.ipv4.conf.all.arp_announce=2 net.ipv4.conf.all.rp_filter=0
  ip link add link lan0 name mv0 address 52:54:00:aa:bb:cc type macvlan mode bridge
  ip addr add 192.168.50.77/24 dev mv0; ip link set mv0 up; ping -q -c 12 -I mv0 192.168.50.2 >/dev/null'
sleep 3
ok "one alert, for the new device only" "$(sql "SELECT group_concat(message, '|') FROM events WHERE source='rede'")" = \
  "Dispositivo novo na rede lan: 192.168.50.77, MAC 52:54:00:aa:bb:cc (endereço MAC aleatório)"

echo "== power cut"
fw1 'systemctl stop argos-test'
before=$(rows)
fw1 'cd /opt/argos && python3 -' > "$OUT" <<'E' &
import time
from argos.store import Store
Store().event("critical", "teste", "antes da queda")
time.sleep(1.5)
print("written", flush=True)
time.sleep(60)
E
for _ in $(seq 40); do grep -q written "$OUT" && break; sleep 0.2; done
lab kill "$LAB" fw1; wait; sleep 1
lab up "$LAB" fw1 >/dev/null
ok "event survived" "$(sql "SELECT count(*) FROM events WHERE level='critical'")" -eq 1
ok "rows survived" "$(rows)" -ge "$before"
ok "database intact" "$(sql 'PRAGMA integrity_check')" = ok
exit $FAILED
