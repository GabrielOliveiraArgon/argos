#!/bin/bash
# The ids module with the real Suricata 8 next to the real firewall, devices and ha modules, on Debian 13.
#   usage: ARGOS_LAB_DIR=... ARGOS_SRC=... ARGOS_LAB_LIMIT=2700 $ARGOS_SRC/lab/lab.py turn ids lab/test_ids.sh ids
# ARGOS_SRC: tree with every module and the Debian 13 lab.py (default: this one); ids.py and its unit always come from this tree.
# With little memory, run it twice; together they prove the same as one full run:
#   REAL=only   the real rules, on fw1 alone: 2.8 GB of VMs          REAL=0   everything else, like the full run: 4.8 GB of VMs
# PYTHON: interpreter with pycdlib. FW_MEM: memory of each firewall in MB (default 2048, the least the module accepts). SMALL_MEM: client and isp (384).
# KEEP=1: leave the lab up. Needs internet in the VMs. MEASURED lines are figures, not verdicts.
set -u
L=${1:?lab name}; ROOT=$(cd "$(dirname "$0")/.." && pwd); SRC=${ARGOS_SRC:-$ROOT}
T=$(mktemp -d); FAILED=0; REAL=${REAL:-1}
FW_MEM=${FW_MEM:-2048}; SMALL_MEM=${SMALL_MEM:-384}
LAB_URL=https://rules.lab.invalid/lab.rules
REAL_URL=https://rules.emergingthreats.net/open/suricata-7.0.3/emerging.rules.tar.gz
lab() { "${PYTHON:-python3}" "$SRC/lab/lab.py" "$@"; }
on() { lab ssh "$L" "$@" </dev/null; }
finish() { rm -rf "$T"; [ -n "${KEEP:-}" ] || lab down "$L"; }
trap finish EXIT
ok() { if [ "$1" = 0 ]; then echo "PASS $2"; else echo "FAIL $2${3:+ -- got: ${3:0:400}}"; FAILED=1; fi; }
check() { local text=$1; shift; "$@" >/dev/null 2>&1; ok $? "$text"; }
within() { # SECONDS TEXT COMMAND...: retry until true
    local start=$SECONDS end=$((SECONDS + $1)) text=$2; shift 2
    until "$@" >/dev/null 2>&1; do [ $SECONDS -lt $end ] || { ok 1 "$text"; return 1; }; sleep 0.5; done
    ok 0 "$text ($((SECONDS - start)) s)"
}
json() { python3 -c 'import json, sys; d = json.load(sys.stdin); print(eval(sys.argv[1]))' "$1"; }
api() { # NODE METHOD PATH [JSON]
    on "$1" "curl -sk -m 100 -X $2 ${4:+-H 'Content-Type: application/json' -d $(printf %q "$4")} 'https://127.0.0.1:8443$3'"; }
state() { api "$1" GET /test/state | json "$2"; }                    # NODE EXPRESSION
ids_is() { [ "$(state "$1" "d['ids']['state']")" = "$2" ]; }
told() { [ "$(state "$1" "any('$2' in e for e in d['events'])")" = True ]; }
warned() { [ "$(state "$1" "any('$2' in w for w in d['ids']['warnings'])")" = True ]; }
role() { on "$1" "grep -qx $2 /run/argos/ha.state"; }
synced() { [ "$(state "$1" "d['peer']['in_sync']")" = True ]; }
apply() { local r; r=$(api fw1 POST /test/apply "$1"); [[ $r == *'"revision"'* ]]; ok $? "$2" "$r"; }     # JSON TEXT
mode() { echo "{\"ids\": {\"rule_urls\": [\"$LAB_URL\"], \"mode\": \"$1\"${2:-}}}"; }
# ---- the office. An empty answer (ssh failed) is neither "can" nor "cant".
web() { on client "curl -s -m 4 -o /dev/null -w '%{http_code}' http://203.0.113.10/$1"; }
can() { [ "$(web "$1")" = 200 ]; }
cant() { [ "$(web "$1")" = 000 ]; }
count() { api "$1" GET /api/ids/alerts | json "sum(a['$3'] for a in d if a['sid'] == $2)"; }              # NODE SID count|blocked
more() { [ "$(count "$1" "$2" "$3")" -gt "$4" ]; }                                                      # NODE SID FIELD BEFORE
probe() { on client "systemctl stop probe 2>/dev/null; rm -f /tmp/gap; systemd-run -q --collect --unit=probe python3 /root/probe.py"; sleep 2; }
gap() { # LIMIT TEXT: the longest time without a new connection working since probe
    local g; sleep 1; g=$(on client "cat /tmp/gap"); echo "MEASURED $2: ${g:-?} s without internet"
    [ -n "$g" ] && [ "$(python3 -c "print($g <= $1)")" = True ]; ok $? "$2: at most $1 s without internet" "$g"; }
slow() { on client "systemctl stop slow 2>/dev/null; rm -f /tmp/slow; systemd-run -q --collect --unit=slow curl -sN -o /tmp/slow http://203.0.113.10/slow"; }
flowing() { [ "$(on client "a=\$(stat -c%s /tmp/slow); sleep 3; b=\$(stat -c%s /tmp/slow); echo \$((b > a + 50000))")" = 1 ]; }
seen() { on fw1 "nft -j list counters table inet seen" | json "{x['counter']['name']: x['counter']['packets'] for x in d['nftables'] if 'counter' in x}['$1']"; }
around() { on fw1 "nft -j list counters table inet seen" | json "'{before} {after}'.format(**{x['counter']['name']: x['counter']['packets'] for x in d['nftables'] if 'counter' in x})"; }
untouched() { # TEXT: odd and normal traffic, and not one packet less after Suricata than before
    local b0 a0 b a
    # Nothing else may be running: neither our own downloads, nor what an attack that was cut keeps sending again.
    on client "systemctl stop slow probe 2>/dev/null; ss -K dst 203.0.113.10 >/dev/null"; sleep 2; read -r b0 a0 <<<"$(around)"
    on client "python3 /root/odd.py; for i in 1 2 3 4 5; do curl -s -m 5 -o /dev/null http://203.0.113.10/small; done; curl -s -m 60 -o /dev/null http://203.0.113.10/big"
    sleep 2; read -r b a <<<"$(around)"; b=$((b - b0)); a=$((a - a0))
    [ "$b" -gt 1000 ] && [ "$b" = "$a" ]; ok $? "$1 ($b packets before, $a after)"; }
speed() { on client "iperf3 -c 203.0.113.10 -R -t 8 -J" | json "round(d['end']['sum_received']['bits_per_second'] / 1e6)"; }
memory() { on "$1" 'p=$(systemctl show -P MainPID argos-ids); awk "/VmRSS|VmHWM/ {printf \"%s %d MB  \", \$1, \$2 / 1024}" /proc/$p/status; free -m | awk "/Mem/ {print \"available\", \$7, \"MB of\", \$2}"'; }

for f in engine.py sync.py store.py modules/firewall.py modules/devices.py modules/ha.py; do
    [ -e "$SRC/argos/$f" ] || { echo "FAIL $SRC is not a tree with every module (no argos/$f): set ARGOS_SRC"; exit 1; }
done

# ---------- what runs inside the VMs ----------
cat >"$T/lab.rules" <<'R'
alert tcp any any -> any any (msg:"LAB attack"; flow:established; content:"ARGOS-ATTACK"; classtype:trojan-activity; sid:9000001; rev:1;)
alert icmp any any -> any any (msg:"LAB ping"; itype:8; classtype:misc-activity; sid:9000002; rev:1;)
alert tcp any any -> any any (msg:"LAB rule Suricata refuses"; nosuchkeyword:1; classtype:trojan-activity; sid:9000003; rev:1;)
R
cat >"$T/server.py" <<'PY'
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
class H(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        if self.path == "/slow":
            self.end_headers()
            while True:
                self.wfile.write(b"x" * 20000); time.sleep(0.1)
        size = 30_000_000 if self.path == "/big" else 10
        self.send_header("Content-Length", str(size)); self.end_headers()
        self.wfile.write(b"x" * size)
    def log_message(self, *a): pass
ThreadingHTTPServer(("0.0.0.0", 80), H).serve_forever()
PY
cat >"$T/probe.py" <<'PY'
"""A new connection five times a second; /tmp/gap holds the longest time between two that worked."""
import time, urllib.request
last, worst = time.monotonic(), 0.0
while True:
    try:
        urllib.request.urlopen("http://203.0.113.10/small", timeout=1).read()
        now = time.monotonic(); worst = max(worst, now - last); last = now
    except OSError:
        worst = max(worst, time.monotonic() - last)
    open("/tmp/gap", "w").write(f"{worst:.1f}")
    time.sleep(0.2)
PY
cat >"$T/odd.py" <<'PY'
"""Packets a careless inspector would refuse: bad checksums, impossible flags, options, fragments that overlap."""
import socket, struct, sys
SRC, DST = sys.argv[1:3] if len(sys.argv) > 2 else ("192.168.50.100", "203.0.113.10")
s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
n = 0
def send(proto, body, frag=0, opts=b"", ident=None):
    global n
    n += 1
    head = struct.pack("!BBHHHBBH4s4s", 0x40 | 5 + len(opts) // 4, 0, 0, ident or 40000 + n, frag, 64, proto, 0, socket.inet_aton(SRC), socket.inet_aton(DST))
    s.sendto(head + opts + body, (DST, 0))
def tcp(port, flags, data=b"", offset=5):
    return struct.pack("!HHIIBBHHH", port, 80, 1, 1, offset << 4, flags, 1000, 0xbad, 0) + data
for i in range(300):
    send(6, tcp(20000 + i, 0x02))                                    # SYN with a bad checksum
    send(6, tcp(20000 + i, 0x10, b"middle of a connection"))
for flags in (0x00, 0x01, 0x03, 0x06, 0x29, 0x3f, 0xff):
    send(6, tcp(30000 + flags, flags, b"x"))
send(6, tcp(31000, 0x02, b"", 15)); send(6, tcp(31001, 0x02)[:12])   # header longer, and shorter, than the packet
for i in range(300):
    send(17, struct.pack("!HHHH", 21000 + i, 5000, 20, 0xbad) + b"bad checksum")
send(17, struct.pack("!HHHH", 32000, 5000, 9999, 0) + b"length lies")
send(17, struct.pack("!HHHH", 32001, 5000, 12, 0) + b"opts", opts=b"\x07\x07\x04" + b"\0" * 5)
send(47, b"\0\0\x08\0" + b"x" * 30); send(253, b"unknown protocol")
data = struct.pack("!HHHH", 33000, 5000, 72, 0) + b"f" * 64
send(17, data[:40], 0x2000, ident=7); send(17, data[24:48], 0x2000 | 3, ident=7); send(17, data[40:], 5, ident=7)
print(n)
PY
cat >"$T/node.sh" <<'SH'
set -e
. /etc/os-release; [ "$VERSION_ID" = 13 ] || { echo "this test is for Debian 13, not $PRETTY_NAME" >&2; exit 1; }
cat >/root/net.sh <<'NET'
ip route replace default via 10.10.1.1 dev wan0
for d in lan0 wan0; do ethtool -K $d gro off lro off tso off gso off rx-gro-hw off 2>/dev/null || true; done
NET
cat >/root/internet.sh <<'NET'
ip route replace default via 10.0.2.2 dev mgmt0; rm -f /etc/resolv.conf; echo nameserver 10.0.2.3 >/etc/resolv.conf
NET
sh /root/internet.sh
export DEBIAN_FRONTEND=noninteractive
systemctl mask suricata.service 2>/dev/null
echo 'deb http://deb.debian.org/debian trixie-backports main' >/etc/apt/sources.list.d/backports.list
{ apt-get update -q && apt-get install -yq --no-install-recommends -t trixie-backports suricata; } >/root/apt.log 2>&1 || { tail -5 /root/apt.log >&2; exit 1; }
mkdir -p /etc/argos /run/argos
echo 'd /run/argos 0711 root root' >/etc/tmpfiles.d/argos.conf
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 30 -subj /CN=argos -keyout /etc/argos/tls.key -out /etc/argos/tls.crt 2>/dev/null
# checksum=0: let conntrack pass the bad checksums on, so that Suricata sees them.
printf 'net.ipv4.ip_forward=1\nnet.netfilter.nf_conntrack_tcp_loose=0\nnet.netfilter.nf_conntrack_checksum=0\n' >/etc/sysctl.d/90-argos.conf
echo nf_conntrack >/etc/modules-load.d/argos.conf; modprobe nf_conntrack; sysctl -q --system
cp /root/units/*.service /etc/systemd/system/
printf '[Unit]\nAfter=network-online.target argos-keepalived.service\n[Service]\nWorkingDirectory=/opt/argos\nEnvironment=PYTHONPATH=/opt/argos\nExecStartPre=/bin/sh /root/net.sh\nExecStart=/usr/bin/python3 lab/ids_node.py daemon\nRestart=on-failure\n[Install]\nWantedBy=multi-user.target\n' >/etc/systemd/system/lab-argos.service
systemctl daemon-reload
systemctl enable -q argos-conntrackd argos-keepalived lab-argos
cd /opt/argos && PYTHONPATH=. python3 lab/ids_node.py rules /root/lab.rules
sh /root/net.sh
SH
cat >"$T/seen.nft" <<'N'
table inet seen {
	counter before { }
	counter after { }
	counter marked { }
	counter classed { }
	chain classify { type filter hook forward priority filter - 20; policy accept; iifname "wan0" meta priority set 0x11002; }
	chain ahead { type filter hook forward priority filter + 4; policy accept; iifname "wan0" counter name before; oifname "wan0" counter name before; }
	chain behind {
		type filter hook forward priority filter + 6; policy accept
		iifname "wan0" counter name after
		oifname "wan0" counter name after
		iifname "lan0" meta mark & 0xfff == 0x101 counter name marked
		iifname "wan0" meta priority 0x11002 counter name classed
	}
}
N
cat >"$T/hog.py" <<'PY'
import time
kept = []
while True:
    kept.append(bytearray(b"x" * 8_000_000)); time.sleep(0.02)
PY
prepare() { # NODE
    lab push "$L" "$1" "$T/tree/" /opt/argos && lab push "$L" "$1" "$T/units/" /root/units && lab push "$L" "$1" "$T/lab.rules" /root/lab.rules &&
        lab push "$L" "$1" "$T/node.sh" /root/node.sh && on "$1" "sh /root/node.sh"; }

# ---------- the machines ----------
ARGOS_LAB_MEM=$FW_MEM lab up "$L" fw1 && ARGOS_LAB_MEM=$SMALL_MEM lab up "$L" client isp || { echo "FAIL lab did not start"; exit 1; }
mkdir -p "$T/tree/lab" "$T/units"
cp -r "$SRC/argos" "$T/tree/"; cp "$ROOT/argos/modules/ids.py" "$T/tree/argos/modules/"; cp "$ROOT/lab/ids_node.py" "$T/tree/lab/"
cp "$SRC/packaging/argos-conntrackd.service" "$SRC/packaging/argos-keepalived.service" "$ROOT/packaging/units/argos-ids.service" "$T/units/"
prepare fw1; ok $? "fw1 prepared: $(on fw1 "suricata -V; nft --version; uname -r" | tr '\n' ' ')" || exit 1
[ $FAILED = 0 ] || exit 1
lab push "$L" isp "$T/server.py" /root/server.py
on isp "ethtool -K wan0 tso off gso off; ip addr replace 203.0.113.10/32 dev lo; systemd-run -q --unit=server python3 /root/server.py; systemd-run -q --unit=iperf iperf3 -s"
for f in probe odd; do lab push "$L" client "$T/$f.py" /root/$f.py; done
on client "ethtool -K lan0 tso off gso off"
lab push "$L" fw1 "$T/seen.nft" /root/seen.nft; lab push "$L" fw1 "$T/hog.py" /root/hog.py

echo "== configuration accepted, fewest privileges"
on fw1 "cd /opt/argos && PYTHONPATH=. python3 lab/ids_node.py first" >"$T/first" 2>&1; ok $? "the engine checks and applies it, suricata -T included" "$(tail -3 "$T/first")"
r=$(on fw1 "echo 'alert ip any any -> any any (msg:\"x\"; sid:1;)' >/tmp/one.rules; suricata -T -c /etc/argos/rendered/ids/suricata.yaml -S /tmp/one.rules -l /tmp 2>&1")
c=$(grep -iE '^[WE]: |warning|error|deprecat' <<<"$r" | grep -v 'Error connecting to socket "/run/argos/ids.sock"')     # no daemon yet
[ -n "$r" ] && [ -z "$c" ]; ok $? "suricata -T has no complaint about it" "$c"
on fw1 "systemctl start lab-argos"
within 25 "fw1 is master" role fw1 MASTER
within 60 "protection is on" ids_is fw1 on
r=$(on fw1 'p=$(systemctl show -P MainPID argos-ids); grep -E "^(Uid|CapEff|CapBnd|NoNewPrivs|Seccomp):" /proc/$p/status | tr -s "\t\n" " "; cat /proc/$p/oom_score_adj')
echo "MEASURED process: $r"
[[ $r != *"Uid: 0 "* && $r == *"CapEff: 0000000000001000 "* && $r == *"CapBnd: 0000000000001000 "* && $r == *"NoNewPrivs: 1 Seccomp: 2 "*900 ]]
ok $? "Suricata is not root, holds only CAP_NET_ADMIN, and is the first to go without memory" "$r"
[ "$(on fw1 "grep -cE '^ *4[0-3] ' /proc/net/netfilter/nfnetlink_queue")" = 4 ]; ok $? "four queues are being read"
on fw1 "nft -f /root/seen.nft"; ok $? "counters around the queue"

if [ "$REAL" != 0 ]; then
    echo "== the real rules, downloaded by the module, with $FW_MEM MB"
    on fw1 "sh /root/internet.sh"; t=$SECONDS
    apply "{\"ids\": {\"rule_urls\": [\"$REAL_URL\"], \"mode\": \"block\"}}" "real rules asked for"
    many() { [ "$(state fw1 "d['ids']['rules']")" -gt 20000 ]; }
    within 120 "downloaded and filtered" many
    on fw1 "sh /root/net.sh"
    reloads() { on fw1 "journalctl -b -u argos-ids --no-pager | grep -c 'rule reload complete'"; }
    newer() { [ "$(reloads)" -gt "$1" ]; }
    # Suricata does not say how many it loaded at this log level. With three rules it uses 51 MB, with these over 500.
    loaded() { on fw1 '! journalctl -b -u argos-ids --no-pager | grep "rule reload" | tail -1 | grep -q starting &&
        [ "$(awk "/VmRSS/ {print \$2}" /proc/$(systemctl show -P MainPID argos-ids)/status)" -gt 300000 ]'; }
    within 400 "loaded by Suricata" loaded; echo "MEASURED in use $((SECONDS - t)) s after asking for them"
    echo "MEASURED rules sent: $(state fw1 "d['ids']['rules']"), refused by Suricata: $(on fw1 "journalctl -b -u argos-ids --no-pager | grep 'error parsing signature' | grep -vc 'sid:9000003'")"
    sleep 5; echo "MEASURED memory after the first load: $(memory fw1)"
    within 300 "protection is on" ids_is fw1 on; echo "MEASURED on $((SECONDS - t)) s after asking for them"
    probe; n=$(reloads)
    apply "{\"ids\": {\"rule_urls\": [\"$REAL_URL\"], \"mode\": \"detect\"}}" "all of them loaded again, beside the ones in use"
    within 400 "and are in use" newer "$n"
    sleep 5; echo "MEASURED memory after a reload: $(memory fw1)"
    ids_is fw1 on; ok $? "protection is on after it" "$(state fw1 "d['ids']")"
    gap 3 "reload of the real rules"
    r=$(on fw1 "dmesg | grep 'Out of memory: Killed'"); echo "MEASURED killed for lack of memory: ${r:-none}"
    on client "systemctl stop probe"; echo "MEASURED real rules: $(speed) Mbit/s"
    [ "$REAL" = only ] && { [ $FAILED = 0 ] && echo "ALL PASS" || echo "SOME FAILED"; exit $FAILED; }
    on fw1 "cd /opt/argos && PYTHONPATH=. python3 lab/ids_node.py rules /root/lab.rules"
    apply "$(mode detect)" "back to the three rules"
    few() { [ "$(state fw1 "d['ids']['rules']")" = 3 ]; }
    within 20 "three rules" few
    on fw1 "systemctl restart argos-ids"; within 60 "protection is on" ids_is fw1 on
fi

echo "== detecting drops nothing"
c=$(count fw1 9000001 count)
check "the attack passes" can ARGOS-ATTACK
within 10 "and is reported" more fw1 9000001 count "$c"
[ "$(count fw1 9000001 blocked)" = 0 ]; ok $? "as detected, not as blocked"
check "the event is in the log" told fw1 "Detectado: LAB attack"
ok "$([ "$(state fw1 "d['ids']['blocking_rules']")" = 0 ]; echo $?)" "no rule blocks"
on fw1 "journalctl -b -u argos-ids --no-pager | grep -i nosuchkeyword" >/dev/null; ok $? "the bad rule was refused, and the others work"
untouched "detecting: every packet goes on, broken ones included"
m0=$(seen marked); p0=$(seen classed); can small; sleep 1
[ "$(seen marked)" -gt "$m0" ]; ok $? "the gateway mark survives the queue"
[ "$(seen classed)" -gt "$p0" ]; ok $? "the bandwidth class survives the queue"

echo "== the daemon comes and goes"
on fw1 "systemctl restart lab-argos"; within 25 "protection is still on" ids_is fw1 on
c=$(count fw1 9000001 count); can ARGOS-ATTACK; within 10 "alerts reach the new daemon" more fw1 9000001 count "$c"
on fw1 "systemctl stop lab-argos; systemctl restart argos-ids"; sleep 8
check "internet with no daemon" can small
on fw1 "systemctl start lab-argos"; within 25 "protection is on" ids_is fw1 on
c=$(count fw1 9000001 count); can ARGOS-ATTACK; within 20 "alerts also reach a daemon that started after Suricata" more fw1 9000001 count "$c"

echo "== blocking"
slow; probe
apply "$(mode block)" "block mode"
within 30 "the attack is cut" cant ARGOS-ATTACK
check "other traffic passes" can small
check "a download that was already open goes on" flowing
within 10 "it is reported as blocked" told fw1 "Bloqueado: LAB attack"
on client "ping -c3 -W2 203.0.113.10 >/dev/null"; ok $? "a rule below the severity still does not block"
gap 1.5 "changing to block mode"
untouched "blocking: what matches no rule goes on, broken packets included"
apply "$(mode block ', "disabled_sids": [9000001]')" "the rule is turned off, as for a false alarm"
within 30 "the site opens again" can ARGOS-ATTACK
apply "$(mode block)" "and on again"
within 30 "the attack is cut again" cant ARGOS-ATTACK

echo "== Suricata dies"
slow; probe
on fw1 "mv /usr/bin/suricata /usr/bin/suricata.off; systemctl kill -s KILL argos-ids"
within 15 "the panel says it fell" ids_is fw1 down
check "with a warning" warned fw1 "parou"
check "and an event" told fw1 "parou"
sleep 5; check "the open download goes on" flowing
gap 1.5 "Suricata dead"
on fw1 "mv /usr/bin/suricata.off /usr/bin/suricata"
within 40 "it comes back by itself" ids_is fw1 on
within 10 "and blocks" cant ARGOS-ATTACK

echo "== Suricata freezes"
slow; probe
on fw1 "systemctl kill -s STOP argos-ids"
within 25 "it is killed" told fw1 "travou"
sleep 5; gap 10 "Suricata frozen"
check "the open download goes on" flowing
within 40 "protection is back" ids_is fw1 on
within 10 "and blocks" cant ARGOS-ATTACK

echo "== out of memory"
pid=$(on fw1 "systemctl show -P MainPID lab-argos"); probe
on fw1 "dmesg -C; systemd-run -q --unit=hog -p RuntimeMaxSec=60 python3 /root/hog.py"      # it ends by itself: without memory ssh may not get in to stop it
oom() { on fw1 "dmesg | grep -q 'Out of memory: Killed'"; }
within 90 "memory ran out" oom
hog_over() { on fw1 "! systemctl is-active -q hog"; }
within 90 "the program that eats the memory is gone" hog_over
r=$(on fw1 "dmesg | grep 'Out of memory: Killed'"); echo "MEASURED killed, in order: $(sed 's/, UID.*//' <<<"$r" | tr '\n' ';')"
grep -m1 . <<<"$r" | grep -qi suricata; ok $? "Suricata was the first to go" "$r"
now=$(on fw1 "systemctl show -P MainPID lab-argos"); [ "$now" = "$pid" ]; ok $? "the ARGOS service was not touched" "$pid, now $now"
# Linux may read the same files over and over before it kills anyone: 1 to 53 s measured. lru_gen/min_ttl_ms ends that, but with
# 1 GB it kills ARGOS itself while a big list is being loaded, so it stays off.
gap 75 "out of memory"
within 60 "protection is back" ids_is fw1 on

echo "== speed, one CPU, one connection"
on client "systemctl stop slow probe"
echo "MEASURED three rules: $(speed) Mbit/s, $(memory fw1)"
on fw1 "nft delete table inet argos_ids"; echo "MEASURED without inspection: $(speed) Mbit/s"
within 15 "a table that vanished comes back by itself" on fw1 "nft list table inet argos_ids"

echo "== the other firewall takes over"
ARGOS_LAB_MEM=$FW_MEM lab up "$L" fw2 && prepare fw2; ok $? "fw2 prepared"
on fw2 "systemctl start lab-argos"
within 25 "fw2 answers" state fw2 "d['ids']"
CODE=$(api fw1 GET /api/ha/token | json "d['token']")
PAIR=$(api fw2 POST /api/ha/pair "{\"address\": \"172.31.0.1\", \"token\": \"$CODE\"}"); [[ $PAIR == *'"node":"b"'* ]]; ok $? "fw2 joins" "$PAIR"
within 30 "configurations in sync" synced fw1
within 60 "fw2 is already protecting while it waits" ids_is fw2 on
[ "$(state fw2 "d['ids']['mode']")" = block ]; ok $? "in the same mode"
slow; sleep 3; probe
lab kill "$L" fw1
within 15 "fw2 is master" role fw2 MASTER
sleep 3; check "the open download goes on through fw2, in block mode" flowing
gap 10 "power loss of the master"
check "fw2 cuts the attack" cant ARGOS-ATTACK
within 10 "and reports it" told fw2 "Bloqueado: LAB attack"
r=$(api fw2 POST /test/apply "$(mode detect)"); echo "MEASURED fw2 alone, asked to detect only: ${r:0:120}"
within 30 "detecting, on fw2" can ARGOS-ATTACK
check "the open download still goes on" flowing

echo "== removed"
on fw2 "systemctl stop lab-argos"                                    # or it would put back, as it should, what vanished
on fw2 "cd /opt/argos && PYTHONPATH=. python3 -c 'from argos.modules.ids import module; module.unload(); module.unload()'"; ok $? "unload, twice in a row"
r=$(on fw2 "systemctl is-active argos-ids; nft list tables"); [[ $r == inactive* && $r != *argos_ids* && $r == *argos* ]]; ok $? "nothing of it is left" "$r"
check "internet" can ARGOS-ATTACK

r=$(on fw2 "journalctl -b -u lab-argos --no-pager" | grep -A25 -m2 Traceback); [ -z "$r" ]; ok $? "no exception in the log of fw2" "$r"
[ $FAILED = 0 ] && echo "ALL PASS" || { echo "SOME FAILED"; on fw2 "journalctl -b -u argos-ids -u lab-argos --no-pager | tail -${LOGS:-60}"; }
exit $FAILED
