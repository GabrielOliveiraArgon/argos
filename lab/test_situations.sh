#!/bin/bash
# Complaints about other tools (P01 to P47), tried against the real unbound and dnsmasq: under load, with a slow list, a full disk,
# no internet, a hung DNS, 500 leases in a minute. Usage: lab.py turn NAME lab/test_situations.sh NAME
# The firewall gets the 2 GB that ARGOS asks for, if this machine has them now; the others stay small.
export ARGOS_LAB_MEM=512 ARGOS_LAB_MEM_FW=2048
free_mb() { awk '/MemAvailable/{print int($2/1024)}' /proc/meminfo; }
for _ in $(seq 60); do [ "$(free_mb)" -gt 3950 ] && break; sleep 10; done
[ "$(free_mb)" -gt 3950 ] || export ARGOS_LAB_MEM_FW=1024
echo "firewall with $ARGOS_LAB_MEM_FW MB; host: $(free_mb) MB free, load $(cut -d' ' -f1-3 /proc/loadavg), $(nproc) processors"
host() { echo "host load $(cut -d' ' -f1 /proc/loadavg), waiting $(awk -F'[= ]' '/some/{printf "%s %s%%  ", FILENAME, $3}' /proc/pressure/cpu /proc/pressure/io /proc/pressure/memory | sed 's,/proc/pressure/,,g')"; }
SETUP_ONLY=1 . "$(dirname "$0")/test_dns.sh"
lab push "$N" fw1 "$HERE/packaging/argos-unbound.service" /etc/systemd/system/
lab ssh "$N" fw1 "systemctl daemon-reload; sed -i 's/^if sys.argv\[1\] == \"apply\"/if sys.argv[1] == \"forget\": dns.module.forget(sys.argv[2])\n&/' /opt/argos/driver.py"
on fw1 <<'EOF'
cat >> /opt/argos/driver.py <<'X'
if sys.argv[1] == "many":                   # 50 records saved one after the other, in one process, as in the panel
    c = json.load(open("/tmp/cfg.json")); first = list(c["dns"]["records"])
    apply(Config(**c))
    print("pid", dns.run("systemctl", "show", "-p", "MainPID", "--value", "argos-unbound").stdout.strip(), flush=True)
    for n in range(1, 51):
        c["dns"]["records"] = first + [dict(id=f"n{k}", name=f"novo{k}.lan", value="192.168.50.9") for k in range(n)]
        apply(Config(**c)); time.sleep(0.5)
    json.dump(c, open("/tmp/cfg.json", "w"))
X
EOF

on client <<'EOF'
cat > /root/q.py <<'X'
"""q.py SECONDS PER_SECOND TYPE NAME SOURCE,...: steady questions; {n} in the name is the number of the question.
A question without an answer is asked again after 2 and 4 seconds, as computers do. Prints one line of JSON."""
import collections, json, os, selectors, socket, struct, sys, time
secs, rate, kind, name, sources = float(sys.argv[1]), float(sys.argv[2]), sys.argv[3], sys.argv[4], sys.argv[5].split(",")
code = {"A": 1, "AAAA": 28, "HTTPS": 65}[kind]
sel, socks = selectors.DefaultSelector(), []
for s in sources:
    k = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); k.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 22)
    k.bind((s, 0)); k.connect(("192.168.50.2", 53)); k.setblocking(False); sel.register(k, 1); socks.append(k)
def packet(i, n):
    q = b"".join(bytes([len(p)]) + p.encode() for p in name.replace("{n}", str(n)).split("."))
    return struct.pack(">6H", i, 0x100, 1, 0, 0, 0) + q + b"\0" + struct.pack(">2H", code, 1)
def skip(d, i):
    while d[i]:
        if d[i] >= 192: return i + 2
        i += d[i] + 1
    return i + 1
def read(d):
    i, out = skip(d, 12) + 4, []
    for _ in range(struct.unpack(">H", d[6:8])[0]):
        i = skip(d, i); t, _, _, n = struct.unpack(">HHIH", d[i:i + 10]); i += 10
        if t in (1, 28): out.append(socket.inet_ntop(socket.AF_INET if t == 1 else socket.AF_INET6, d[i:i + n]))
        i += n
    return ["NOERROR", "FORMERR", "SERVFAIL", "NXDOMAIN", "NOTIMP", "REFUSED"][d[3] & 15] + "".join(" " + a for a in sorted(out))
wait, sent, lost, times, got, start = {}, 0, 0, [], collections.Counter(), time.time()
while True:
    now = time.time()
    if now - start >= secs and not wait: break
    while now - start < secs and sent < (now - start) * rate:
        k = socks[sent % len(socks)]; i = sent & 0xffff
        if (k, i) not in wait:
            wait[k, i] = [now, 1, sent]
            try: k.send(packet(i, sent))
            except OSError: pass
        sent += 1
    for key, _ in sel.select(0.002):
        for _ in range(500):
            try: d = key.fileobj.recv(4096)
            except OSError: break
            w = wait.pop((key.fileobj, struct.unpack(">H", d[:2])[0]), None)
            if w: times.append(time.time() - w[0]); got[read(d)] += 1
    if len(wait) and int(now * 10) != int(start * 10):
        for (k, i), w in list(wait.items()):
            if now - w[0] > 2 * w[1]:
                if w[1] == 3: del wait[k, i]; lost += 1; continue
                w[1] += 1
                try: k.send(packet(i, w[2]))
                except OSError: pass
times.sort()
print(json.dumps(dict(sent=sent, lost=lost, max_ms=round(1000 * (times or [9e9])[-1]), p50_ms=round(1000 * (times or [9e9])[len(times) // 2], 1), answers=dict(got.most_common(5)))))
X
cat > /root/leases.py <<'X'
"""leases.py COUNT: that many different computers get an address and give it back. leases.py odd: computers that ask in strange ways."""
import os, selectors, socket, struct, sys, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
for o in (socket.SO_BROADCAST, socket.SO_REUSEADDR): s.setsockopt(socket.SOL_SOCKET, o, 1)
s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, b"lan0"); s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 22); s.bind(("", 68)); s.settimeout(0.2)
def send(mac, xid, kind, extra=b"", ciaddr=bytes(4)):
    s.sendto(b"\1\1\6\0" + xid + b"\0\0\x80\0" + ciaddr + bytes(12) + mac + bytes(202) + b"\x63\x82\x53\x63" + bytes([53, 1, kind]) + extra + b"\xff", ("255.255.255.255", 67))
def answer():
    d = s.recv(2000); o, i = {}, 240
    while i < len(d) and d[i] != 255:
        if d[i] == 0: i += 1; continue
        o[d[i]] = d[i + 2:i + 2 + d[i + 1]]; i += 2 + d[i + 1]
    return d[4:8], o[53][0], d[16:20], o.get(54, b"")
def full(mac, extra=b"", had=None):
    """The address, through offer and request, or None. had: the address it got in another network, asked for first."""
    xid, end, last, step, more = os.urandom(4), time.time() + 20, 0, 3 if had else 1, b"\x32\4" + had if had else b""
    while time.time() < end:
        if time.time() - last > 4: send(mac, xid, step, extra + more); last = time.time()
        try: x, kind, a, server = answer()
        except socket.timeout: continue
        if x != xid: continue
        if kind == 2 and step == 1: step, last, more = 3, 0, b"\x32\4" + a + b"\x36\4" + server
        elif kind == 6: step, last, more = 1, 0, b""
        elif kind == 5: return socket.inet_ntoa(a)
if sys.argv[1] == "odd":
    m = lambda n: b"\x52\x0d\xdd\0\0" + bytes([n])
    name = lambda b: bytes([12, len(b)]) + b
    seen = {"sem dizer nada": full(m(1)), "nome com acento e sinais": full(m(2), name("câmera 01!".encode())), "nome gigante": full(m(3), name(b"c" * 200)),
            "pede IP de outra rede": full(m(4), had=b"\x0a\0\0\1"), "nome repetido 1": full(m(5), name(b"camera")), "nome repetido 2": full(m(6), name(b"camera")),
            "nome vazio": full(m(7), b"\x0c\1\0"), "identificador estranho": full(m(8), b"\x3d\3\xff\0\1")}
    print(seen); sys.exit(None in seen.values() or len(set(seen.values())) != len(seen))
want, busy, done, n, start = int(sys.argv[1]), {}, 0, 0, time.time()
while done < want and time.time() - start < 120:
    while n < want and len(busy) < 40:
        mac = b"\x52\xaa" + struct.pack(">I", n); xid = b"\xaa\0" + struct.pack(">H", n); busy[xid] = [mac, time.time(), 1, b""]; send(mac, xid, 1); n += 1
    try: xid, kind, a, server = answer()
    except socket.timeout: xid = None
    if xid in busy:
        w = busy[xid]
        if kind == 2 and w[2] == 1: w[1:] = [time.time(), 3, b"\x32\4" + a + b"\x36\4" + server]; send(w[0], xid, 3, w[3])
        elif kind == 5: send(w[0], os.urandom(4), 7, b"\x36\4" + server, a); del busy[xid]; done += 1
        elif kind == 6: w[1:] = [time.time(), 1, b""]; send(w[0], xid, 1)
    for x, w in busy.items():
        if time.time() - w[1] > 4: w[1] = time.time(); send(w[0], x, w[2], w[3])
print(done, "leases in", round(time.time() - start), "s"); sys.exit(done < want or time.time() - start > 60)
X
for a in 61 62 63 64 65 66; do ip addr add 192.168.50.$a/24 dev lan0 2>/dev/null; done; true
EOF
D=192.168.50.100
with() { "$PY" -c 'import json, sys
c = json.load(sys.stdin); d = c["dns"]; P = {p["id"]: p for p in d["policies"]}
exec(sys.argv[1]); json.dump(c, sys.stdout)' "$1"; }         # changes a configuration in Python
q() { lab ssh "$N" client "python3 /root/q.py $*"; }
of() { "$PY" -c 'import json, sys; r = json.loads(sys.argv[1]); print(bool(eval(sys.argv[2])))' "$1" "$2"; }
good() { if [ "$(of "$2" "$3")" = True ]; then ok "$1 ($2)"; else bad "$1: $2"; fi; echo "   $(host)"; }        # label, line of q.py, condition on r
pid() { lab ssh "$N" fw1 "systemctl show -p MainPID --value argos-unbound"; }
WAN='c["interfaces"] += [{"id": "wan1", "device": "wan0", "role": "wan"}, {"id": "mgmt", "device": "mgmt0", "role": "sync"}]; c["firewall"] = {"rules": [{"id": "lan_out", "action": "allow", "interfaces": ["lan"]}]}'
ready() { wait_for 's["dns"]["domains_blocked"]>2 and not s["dns"]["updating"]' >/dev/null; }
on isp <<'EOF'
printf '||loja.example^\n@@||nota.loja.example^\n0.0.0.0 www.meu.example\n/banner/*\nisto nao e um site\n' > /srv/www/ads2.txt
EOF
LISTS="$LISTS"',{"id":"ads2","name":"Ads2","url":"http://10.10.1.1/ads2.txt"}'
MINE='P["default"]["blocklists"].append("ads2"); d["records"] += [{"id": "m", "name": "www.meu.example", "value": "192.168.50.7"}, {"id": "w", "name": "empresa.example", "value": "192.168.50.8", "wildcard": True}, {"id": "e", "name": "site.empresa.example", "type": "CNAME", "value": "site.empresa.example"}]; d["forward_zones"] = [{"id": "z1", "domain": "rede.interna", "servers": ["10.10.2.1"]}]; P["default"]["allowed_domains"].append("com_sublinhado.ads.example.com")'

echo "--- names"
base | with "$MINE" | put; apply; daemon; ready
asks <<EOF
P16: own record beats a block list | $D | www.meu.example | A | NOERROR 192.168.50.7
P17: no address of its own in IPv6: empty, never the public one | $D | www.meu.example | AAAA | NOERROR
P21: own wildcard | $D | erp.empresa.example | A | NOERROR 192.168.50.8
P21: the exception to it answers from outside | $D | site.empresa.example | A | NOERROR 203.0.113.80
P23: name with an underscore, allowed | $D | x.com_sublinhado.ads.example.com | A | NOERROR 203.0.113.80
an exception of a list opens the name | $D | nota.loja.example | A | NOERROR 203.0.113.80
and all under it | $D | a.b.nota.loja.example | A | NOERROR 203.0.113.80
but not its parent | $D | www.loja.example | A | NXDOMAIN
P18: internal domain | $D | pc.rede.interna | A | NOERROR 10.9.9.9
EOF
is "P32: lines that are no site are counted" "$(lab ssh "$N" fw1 "python3 -c 'import json; print([l[\"unused\"] for l in json.load(open(\"/tmp/status\"))[\"lists\"] if l[\"id\"] == \"ads2\"])'")" "[[]2]"
for t in A AAAA HTTPS; do
    R=$(q 5 200 $t www.meu.example $D,192.168.50.60,192.168.50.61,192.168.50.62)
    good "P17: 1000 questions of type $t, four computers: never the public answer" "$R" 'r["lost"] == 0 and list(r["answers"]) == ["'"$([ $t = A ] && echo "NOERROR 192.168.50.7" || echo NOERROR)"'"]'
done
R=$(q 20 500 A 'n{n}.dezmil.example' $D,192.168.50.61); good "P19: 10 thousand answers, all right" "$R" 'r["lost"] == 0 and list(r["answers"]) == ["NOERROR 203.0.113.80"]'

echo "--- P20: forgetting one domain"
on isp <<<"sed -i 's/^  local-zone: \"assinado/  local-zone: \"mudou.example.\" redirect\n  local-data: \"mudou.example. 3600 IN A 203.0.113.50\"\n&/' /etc/unbound/isp.conf; systemctl kill -s HUP isp-dns; sleep 2"
A1=$(ask $D www.mudou.example)
on isp <<<"sed -i 's/^  local-data: \"mudou.example. 3600 IN A .*/  local-data: \"mudou.example. 3600 IN A 203.0.113.99\"/' /etc/unbound/isp.conf; systemctl kill -s HUP isp-dns; sleep 2"
P0=$(pid); A2=$(ask $D www.mudou.example); F=$(lab ssh "$N" fw1 "python3 /opt/argos/driver.py forget mudou.example" 2>&1)
is "P20: the old answer goes with the button, without a restart" "$A1/$A2/$F/$(ask $D www.mudou.example)/$([ "$P0" = "$(pid)" ] && echo same)" "NOERROR 203.0.113.50/NOERROR 203.0.113.50//NOERROR 203.0.113.99/same"
is "P20: only root and unbound reach the control socket" "$(lab ssh "$N" fw1 "stat -c '%a' /run/unbound.ctl; setpriv --reuid nobody --regid nogroup --clear-groups unbound-control -c /etc/argos/rendered/unbound.conf status >/dev/null 2>&1 && echo open || echo closed")" "660?closed"

echo "--- P42: group by MAC, periods, capture"
MAC=$(lab ssh "$N" client cat /sys/class/net/lan0/address)
base | with "$MINE; $WAN; d['policies'].append({'id': 'mac', 'name': 'Mac', 'clients': ['$MAC'], 'blocked_domains': ['so-mac.example']})" | put; echo "$(apply)" | grep -v applied; daemon; ready; sleep 7
is "P42: the group follows the MAC" "$(ask $D so-mac.example) $(ask 192.168.50.61 so-mac.example)" "NXDOMAIN NXDOMAIN"
lab ssh "$N" client "ip addr add 192.168.50.88/24 dev lan0"; ask 192.168.50.88 www.example.net >/dev/null; sleep 9
is "P42: the computer changed its address, and is still in the group" "$(ask 192.168.50.88 so-mac.example)" "NXDOMAIN"
is "P42: the firewall chooses by MAC too" "$(lab ssh "$N" fw1 "nft list table inet argos | grep -c 'ether saddr $MAC'")" "[1-9]*"
lab ssh "$N" client "ip route replace 8.8.8.8 via 192.168.50.2; ip route replace 1.0.0.1 via 192.168.50.2"
is "P25: a question to 8.8.8.8 is answered by ARGOS" "$(ask $D servidor.lan A 8.8.8.8) $(ask $D so-mac.example A 1.0.0.1)" "NOERROR 192.168.50.7 NXDOMAIN"
is "P25: over TCP too" "$(lab ssh "$N" client "dig +tcp +short -b $D @8.8.8.8 servidor.lan")" "192.168.50.7"
NOW=$(lab ssh "$N" fw1 "TZ=America/Sao_Paulo date +%-H")
span() { printf '%02d:00-%02d:59' $(((NOW + $1 + 24) % 24)) $(((NOW + $1 + 24) % 24)); }
lab ssh "$N" fw1 "systemctl stop drv"         # in the product one process does both; here the daemon would put the old schedule back
base | with "$WAN; P['balcao']['schedule'] = {'start': '$(span 3 | cut -d- -f1)', 'end': '$(span 3 | cut -d- -f2)', 'also': ['$(span 0)']}" | put; echo "$(apply)" | grep -v applied
daemon; ready; sleep 2
is "P29: the second period of the day filters now" "$(ask 192.168.50.5 www.youtube.com)" "NXDOMAIN"; lab ssh "$N" fw1 "systemctl stop drv"
base | with "$WAN; P['balcao']['schedule'] = {'start': '$(span 3 | cut -d- -f1)', 'end': '$(span 3 | cut -d- -f2)', 'also': ['$(span 5)']}" | put; echo "$(apply)" | grep -v applied
daemon; ready; sleep 2
is "P29: outside both, it does not" "$(ask 192.168.50.5 www.youtube.com)" "NOERROR 203.0.113.80"
lab ssh "$N" fw1 "nft delete table inet argos; systemctl stop drv"

echo "--- changes while people browse"
base | with "$MINE" | put; apply >/dev/null
q 25 100 A 'servidor.lan' $D > /tmp/argos-q-$$ & sleep 3
base | with "$MINE; P['default']['allowed_domains'].append('ads.example.com')" | put; S=$(date +%s%N); apply >/dev/null; A=$(ask $D ads.example.com); S=$((($(date +%s%N) - S) / 1000000)); wait $!
is "P04: a site allowed opens" "$A" "NOERROR 203.0.113.80"; [ $S -lt 5000 ] && ok "P04: in $S ms" || bad "P04: took $S ms"
good "P04: no question failed meanwhile" "$(cat /tmp/argos-q-$$)" 'r["lost"] == 0 and len(r["answers"]) == 1'
base | with "$MINE" | put; q 60 50 A 'servidor.lan' $D > /tmp/argos-q-$$ & W=$!; sleep 2
lab ssh "$N" fw1 "systemctl stop drv"; P0=$(lab ssh "$N" fw1 "python3 /opt/argos/driver.py many" | sed -n 's/^pid //p')
is "P05: 50 records, one after the other: the last answers, same process" "$(ask $D novo49.lan) $([ "$P0" = "$(pid)" ] && echo same)" "NOERROR 192.168.50.9 same"; wait $W; daemon
good "P05: no question failed meanwhile" "$(cat /tmp/argos-q-$$)" 'r["lost"] == 0 and len(r["answers"]) == 1'

echo "--- P06: a big list over a slow link"
lab ssh "$N" isp "tc qdisc add dev wan0 root tbf rate 1mbit burst 32kb latency 400ms"
BIG=',{"id":"big","name":"Big","url":"http://10.10.1.1/big.txt"}'; BIGID=',"big"'
base | with "$MINE" | put; apply >/dev/null; daemon
R=$(q 45 20 A 'lento{n}.example' $D); U=$(lab ssh "$N" fw1 cat /tmp/status); good "P06: outside names answer during the download" "$R" 'r["lost"] == 0 and list(r["answers"]) == ["NOERROR 203.0.113.80"]'
is "P06: the download leaves room on the link" "$(lab ssh "$N" isp "tc -s qdisc show dev wan0")" "*dropped 0,*"
is "P06: the list was still coming" "$U" '*"updating": true*'
lab ssh "$N" isp "tc qdisc del dev wan0 root"
wait_for 's["dns"]["domains_blocked"]>200000 and not s["dns"]["updating"]' >/dev/null && ok "P06: the list ends up loaded" || bad "P06: the list ends up loaded"

echo "--- load"
base | with "$MINE; $WAN" | put; echo "$(apply)" | grep -v applied; sleep 2
q 60 5000 A 'a{n}.robo.example' 192.168.50.66 > /tmp/argos-f-$$ & W=$!; sleep 3
R=$(q 40 20 A 'pessoa{n}.example' $D); wait $W
good "P11: one computer asking 5000 times a second does not stop the others" "$R" 'r["lost"] == 0 and r["p50_ms"] < 200'
good "P41: 300 thousand questions from one computer: only its share is answered" "$(cat /tmp/argos-f-$$)" 'r["sent"] > 290000 and sum(r["answers"].values()) < 75000'
is "P41: the administrator is told who it is, once" "$(lab ssh "$N" fw1 "journalctl -u drv -o cat --no-pager | grep -c '192.168.50.66 passou de 1000 '")" 1
R=$(q 2 200 A 'manha{n}.example' 192.168.50.62); good "limit of 1000: 400 questions in 2 seconds, as when a computer starts: nothing is lost" "$R" 'r["lost"] == 0 and r["max_ms"] < 1500'
R=$(q 20 300 A 'rot{n}.example' 192.168.50.63); good "limit of 1000: a router asking for a whole office, 300 a second: nothing is lost" "$R" 'r["lost"] == 0 and r["max_ms"] < 1500'
R=$(q 20 900 A 'cem{n}.example' 192.168.50.61); good "limit of 1000: 900 a second, all the time, from one address: nothing is lost" "$R" 'r["lost"] == 0'
is "limit of 1000: and nobody is told about those three" "$(lab ssh "$N" fw1 "journalctl -u drv -o cat --no-pager | grep -c '192.168.50.6[123] passou de'")" 0
R=$(q 15 1500 A 'srv{n}.example' 192.168.50.64); good "limit of 1000: a server with 1500 a second: the excess waits or is lost" "$R" 'r["lost"] > 0 or r["max_ms"] > 1500'
base | with "$MINE; $WAN; d['rate_limit_exempt'] = ['192.168.50.64']" | put; echo "$(apply)" | grep -v applied; sleep 1
R=$(q 15 1500 A 'srv2{n}.example' 192.168.50.64); good "limit of 1000: the same server, in the exceptions: nothing is lost" "$R" 'r["lost"] == 0'
lab ssh "$N" fw1 "nft delete table inet argos"
base | with "$MINE" | put; echo "$(apply)" | grep -v applied; sleep 2
sleep 5; lab ssh "$N" fw1 "grep -c robo.example /tmp/rows; ls -la /tmp/rows; du -sh /run/log/journal 2>/dev/null; free -m | sed -n 2p"
is "P11: the DNS was not restarted for being busy" "$(lab ssh "$N" fw1 "journalctl -u drv -o cat --no-pager | grep -c 'parou de responder'")" 0
RSS='awk "/VmRSS/{print int(\$2/1024)}" /proc/$(systemctl show -p MainPID --value argos-unbound)/status'
SRC=$D,192.168.50.5,192.168.50.9,192.168.50.60,192.168.50.61,192.168.50.62,192.168.50.63,192.168.50.64
q 20 2000 A 'm{n}.um.example' $SRC >/dev/null; M1=$(lab ssh "$N" fw1 "$RSS"); q 20 2000 A 'm{n}.dois.example' $SRC >/dev/null; M2=$(lab ssh "$N" fw1 "$RSS")
[ "$M2" -le $((M1 + M1 / 5)) ] && ok "P13: memory steady under the same load ($M1 MB, then $M2 MB)" || bad "P13: memory grew from $M1 to $M2 MB"
good "P12: the same questions before the disk is busy" "$(q 15 100 A 'calmo{n}.example' $D)" 'r["lost"] == 0 and r["p50_ms"] < 200'
lab ssh "$N" fw1 "for i in 1 2 3 4; do timeout 50 sh -c 'while :; do dd if=/dev/zero of=/var/tmp/x\$0 bs=1M count=60 oflag=dsync conv=notrunc 2>/dev/null; done' \$i & done; wait; rm -f /var/tmp/x?" & W=$!; sleep 2
(sleep 9; lab ssh "$N" fw1 'cat /proc/pressure/{io,memory}; free -m | sed -n 2p; for t in /proc/$(systemctl show -p MainPID --value argos-unbound)/task/*; do cat $t/wchan; echo; done; journalctl -u drv -n 3 -o cat') &
R=$(q 20 100 A 'servidor.lan' 192.168.50.61); good "P12: busy disk, the own names answer" "$R" 'r["lost"] == 0 and r["p50_ms"] < 100'
R=$(q 20 100 A 'disco{n}.example' $D); wait $W; good "P12: busy disk, the names answer" "$R" 'r["lost"] == 0 and r["p50_ms"] < 200'

echo "--- P01: no internet"
lab ssh "$N" fw1 "nft 'add table inet corta; add chain inet corta o { type filter hook output priority 0; }; add rule inet corta o ip daddr 10.10.1.1 drop'"
q 12 30 A 'fora{n}.example' 192.168.50.61 >/dev/null & W=$!; sleep 1
for x in servidor.lan www.meu.example 'pc{n}.rede.interna'; do good "P01: $x without internet" "$(q 3 50 A "$x" $D)" 'r["lost"] == 0 and r["p50_ms"] < 100 and r["max_ms"] < 400 and len(r["answers"]) == 1 and list(r["answers"])[0] != "SERVFAIL"'; done
wait $W; lab ssh "$N" fw1 "nft delete table inet corta"
is "P01: and the internet is back by itself" "$(for i in $(seq 10); do a=$(ask $D "volta$i.example"); [ "$a" = "NOERROR 203.0.113.80" ] && break; sleep 2; done; echo "$a")" "NOERROR 203.0.113.80"

echo "--- P02: the DNS dies, and hangs"
back() { local s=$SECONDS; until [ "$(lab ssh "$N" client "dig +time=1 +tries=1 +short -b $D @192.168.50.2 servidor.lan")" = 192.168.50.7 ] || [ $((SECONDS - s)) -gt 60 ]; do sleep 0.5; done; echo $((SECONDS - s)); }
lab ssh "$N" fw1 "systemctl kill -s KILL argos-unbound"; T=$(back); [ "$T" -le 10 ] && ok "P02: killed, back in $T s" || bad "P02: killed, $T s"
lab ssh "$N" fw1 "systemctl kill -s STOP argos-unbound"; T=$(back); [ "$T" -le 45 ] && ok "P02: hung, back in $T s" || bad "P02: hung, $T s"
is "P02: and the log says it" "$(lab ssh "$N" fw1 "journalctl -u drv -o cat --no-pager | grep -c 'parou de responder'")" "[1-9]*"
is "P09: short of memory, the DNS goes last" "$(lab ssh "$N" fw1 "cat /proc/\$(systemctl show -p MainPID --value argos-unbound)/oom_score_adj")" "-500"
BIG=; BIGID=

echo "--- DHCP"
scope() { echo "c['dhcp'] = [{'id': 'lan', 'interface': 'lan', 'range_start': '192.168.50.120', 'range_end': '192.168.50.$1', 'router': '192.168.50.2'}]$2"; }
base | with "$(scope 220 '')" | put; apply >/dev/null; daemon; wait_for 's["dhcp"]["serving"]'; P0=$(pid)
R=$(lab ssh "$N" client "python3 /root/leases.py odd") && ok "P37: computers that ask in strange ways get addresses ($R)" || bad "P37: $R"
q 60 20 A 'dhcp{n}.example' $D > /tmp/argos-q-$$ & W=$!
R=$(lab ssh "$N" client "python3 /root/leases.py 500") && ok "P10: $R" || bad "P10: $R"; wait $W
good "P10: the names answer meanwhile" "$(cat /tmp/argos-q-$$)" 'r["lost"] == 0'; is "P10: the DNS did not restart" "$([ "$P0" = "$(pid)" ] && echo same)" "same"
GET='dhclient -1 -v -sf /bin/true -lf /var/lib/dhcp/dhclient.lab.leases -pf /run/dhclient.lab.pid lan0 >/tmp/o 2>&1; pkill dhclient; awk "/fixed-address/{gsub(/;/,\"\"); a=\$2}END{print a}" /var/lib/dhcp/dhclient.lab.leases'
A=$(lab ssh "$N" client "rm -f /var/lib/dhcp/dhclient.lab.leases; $GET")
lab ssh "$N" client "ip link add link lan0 name lan0.20 address 52:54:00:20:20:20 type vlan id 20; ip link set lan0.20 up; ip link set lan0 promisc on"; lab ssh "$N" fw1 "ip link add link lan0 name lan0.20 type vlan id 20; ip addr add 192.168.70.1/24 dev lan0.20; ip link set lan0.20 up"
TWO="c['interfaces'].append({'id': 'opt1', 'device': 'lan0.20', 'role': 'opt', 'mode': 'static', 'addresses': {'a': ['192.168.70.1/24']}}); c['dhcp'].append({'id': 'adm', 'interface': 'opt1', 'range_start': '192.168.70.10', 'range_end': '192.168.70.20'})"
base | with "$(scope 230 "; $TWO")" | put; apply; sleep 2
is "P34: another range added: the address stays" "$(lab ssh "$N" client "$GET")" "$A"
is "P38: the second network has its own range" "$(lab ssh "$N" client "$(sed 's/ lan0 / lan0.20 /; s/dhclient.lab/dhclient.adm/g' <<<"$GET")")" "192.168.70.1?"
base | with "$(scope 225 '')" | put; apply >/dev/null; sleep 2
is "P34: the range removed: the address stays" "$(lab ssh "$N" client "$GET")" "$A"
base | with "$(scope 225 '')"$'\n'"c['dhcp'][0]['reservations'] = [{'id': 'r', 'mac': '$MAC', 'address': '192.168.50.77'}]" | put; apply >/dev/null; sleep 2
is "P33: a reservation wins at the next renewal" "$(lab ssh "$N" client "$GET; $GET" | tail -1)" "192.168.50.77"
lab ssh "$N" fw1 "systemctl stop argos-dnsmasq drv; ip link set lan0 down; systemctl start argos-dnsmasq"; daemon; sleep 60; lab ssh "$N" fw1 "ip link set lan0 up; ip addr add 192.168.50.2/24 dev lan0 2>/dev/null"; sleep 5
is "P36: the card came up 60 s after the service" "$(lab ssh "$N" client "$GET")" "192.168.50.77"

rm -f /tmp/argos-?-$$
is "AppArmor stopped nothing" "$(lab ssh "$N" fw1 "journalctl -k --no-pager | grep DENIED | grep -v 'dhclient\|net_admin' | tail -3")" ""
if [ $FAILED = 1 ]; then echo "--- for debugging"; on fw1 <<<'journalctl --namespace=* -u argos-unbound -n 400 -o cat --no-pager | grep -v reply: | tail -15; journalctl -u argos-dnsmasq -u drv -n 25 -o cat --no-pager; journalctl -k | grep DENIED | tail -3'; fi
exit $FAILED
