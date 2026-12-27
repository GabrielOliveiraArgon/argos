#!/bin/bash
# DNS filter and DHCP against real unbound and dnsmasq, asked from the client VM.
#   ARGOS_LAB_DIR=... lab/test_dns.sh LABNAME        KEEP=1 leaves the lab up
# The last part (DNSSEC, public DoT, recursion) needs internet through the VM's NAT port.
set -u
N=${1:?lab name}; HERE=$(cd "$(dirname "$0")/.." && pwd); PY=${PYTHON:-python3}
lab() { "$PY" "$HERE/lab/lab.py" "$@"; }
on() { lab ssh "$N" "$1" bash -s; }                  # script on stdin
FAILED=0
ok() { echo "PASS $1"; }
bad() { echo "FAIL $1"; FAILED=1; }
is() { if [[ "$2" == $3 ]]; then ok "$1"; else bad "$1: got '$2', wanted '$3'"; fi; }
[ -n "${KEEP:-}" ] || trap 'lab down "$N" >/dev/null 2>&1' EXIT

ARGOS_LAB_MEM=1024 lab up "$N" fw1 && lab up "$N" client isp || exit 2     # the smallest machine that holds the 200 thousand domains below
lab ssh "$N" fw1 mkdir -p /opt/argos/argos
lab push "$N" fw1 "$HERE/argos/" /opt/argos/argos/ || exit 2
lab push "$N" fw1 "$HERE/packaging/units/argos-locked@.service" /etc/systemd/system/ && lab push "$N" fw1 "$HERE/packaging/units/argos-doh.service" /etc/systemd/system/ || exit 2

# ---------- a fake internet: DNS over TLS with its own CA, plain DNS, and a list server ----------
on isp <<'EOF' >/dev/null 2>&1
mkdir -p /srv/www /srv/ca; cd /srv/ca
apparmor_parser -R /etc/apparmor.d/usr.sbin.unbound   # only here: this one plays the internet
[ -f ca.crt ] || {
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 -keyout ca.key -out ca.crt -subj /CN=lab-ca
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout s.key -out s.csr -subj /CN=dns.isp.test
openssl x509 -req -in s.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 30 -out s.crt -extfile <(echo subjectAltName=DNS:dns.isp.test)
}
cp ca.crt /srv/www/; chmod 644 s.key
cat > /etc/unbound/isp.conf <<X
server:
  interface: 10.10.1.1@53
  interface: 10.10.1.1@853
  tls-port: 853
  tls-service-key: /srv/ca/s.key
  tls-service-pem: /srv/ca/s.crt
  access-control: 0.0.0.0/0 allow
  module-config: "iterator"
  chroot: ""
  pidfile: ""
  log-queries: yes
  use-syslog: no
  logfile: "/srv/q.log"
  unblock-lan-zones: yes
  local-zone: "test." nodefault
  local-zone: "." redirect
  local-data: ". 60 IN A 203.0.113.80"
  local-data: ". 60 IN AAAA 2001:db8::80"
  local-zone: "forcesafesearch.google.com." redirect
  local-data: "forcesafesearch.google.com. 60 IN A 203.0.113.99"
  local-zone: "interno.example.net." redirect
  local-data: "interno.example.net. 60 IN A 192.168.77.7"
  local-data: "interno.example.net. 60 IN AAAA fd00::7"
  local-zone: "confiavel.example.net." redirect
  local-data: "confiavel.example.net. 60 IN A 192.168.77.8"
  local-zone: "www.orgao.blocked.test." transparent
  local-data: "www.orgao.blocked.test. 60 IN CNAME cdn.ads.example.com."
  local-zone: "www.orgao.example.net." transparent
  local-data: "www.orgao.example.net. 60 IN CNAME cdn.ads.example.com."
  local-zone: "assinado.example.net." transparent
auth-zone:
  name: "assinado.example.net"
  zonefile: "/etc/unbound/assinado.zone"
  for-upstream: no
X
python3 - /srv/www/anchor > /etc/unbound/assinado.zone <<'X'
# A small signed zone (ECDSA P-256): Debian's image has no tool that signs one.
import base64, struct, sys, time
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
ZONE, b64 = "assinado.example.net", lambda b: base64.b64encode(b).decode()
key = ec.generate_private_key(ec.SECP256R1()); n = key.public_key().public_numbers()
dnskey = struct.pack(">HBB", 257, 3, 13) + n.x.to_bytes(32, "big") + n.y.to_bytes(32, "big")
tag = sum(b << 8 * (i % 2 == 0) for i, b in enumerate(dnskey)); tag = (tag + (tag >> 16)) & 0xffff
now = int(time.time()); since, until = now - 86400, now + 30 * 86400
wire = lambda name: b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0"
def rr(name, kind, code, text, rdata, broken=False):
    head = struct.pack(">HBBIIIH", code, 13, name.count(".") + 1, 60, until, since, tag) + wire(ZONE)
    r, s = decode_dss_signature(key.sign(head + wire(name) + struct.pack(">HHIH", code, 1, 60, len(rdata)) + rdata, ec.ECDSA(hashes.SHA256())))
    sig = (r ^ broken).to_bytes(32, "big") + s.to_bytes(32, "big")
    print(f"{name}. 60 IN {kind} {text}\n{name}. 60 IN RRSIG {kind} 13 {name.count('.') + 1} 60 {until} {since} {tag} {ZONE}. {b64(sig)}")
def a(name, ip, broken=False): rr(f"{name}.{ZONE}", "A", 1, ip, bytes(map(int, ip.split("."))), broken)
print(f"{ZONE}. 60 IN SOA ns. adm. 1 3600 600 86400 60\n{ZONE}. 60 IN NS ns.{ZONE}.")
rr(ZONE, "DNSKEY", 48, f"257 3 13 {b64(dnskey[4:])}", dnskey)
a("publico", "203.0.113.80"); a("interno", "192.168.77.9"); a("quebrado", "203.0.113.80", True)
open(sys.argv[1], "w").write(f'server:\ntrust-anchor: "{ZONE}. IN DNSKEY 257 3 13 {b64(dnskey[4:])}"\n')
X
touch /srv/q.log; chown unbound /srv/q.log
printf '0.0.0.0 ads.example.com\n0.0.0.0 tracker.example.net\n' > /srv/www/ads.txt
printf '||casino.example.org^\n' > /srv/www/bad.txt
python3 -c "
for i in range(200000): print(f'host{i:06d}.blocked{i%977}.example')" > /srv/www/big.txt
cat > /etc/unbound/office.conf <<X
server:
  interface: 10.10.2.1
  access-control: 0.0.0.0/0 allow
  chroot: ""
  pidfile: ""
  unblock-lan-zones: yes
  local-zone: "test." nodefault
  local-zone: "." redirect
  local-data: ". 60 IN A 10.9.9.9"
  local-data: ". 60 IN PTR pc.rede.interna."
X
for a in 50 80 99; do ip addr add 203.0.113.$a/32 dev lo; done
systemctl reset-failed; systemd-run -q --unit=office-dns unbound -d -c /etc/unbound/office.conf; systemd-run -q --unit=isp-dns unbound -d -c /etc/unbound/isp.conf
systemd-run -q --unit=isp-web python3 -m http.server 80 --bind 0.0.0.0 -d /srv/www
EOF
on client <<'EOF' >/dev/null 2>&1
apparmor_parser -R /etc/apparmor.d/sbin.dhclient     # the test keeps its lease file apart
cat > /root/answer.awk <<'X'
/status:/ {sub(/,.*/, "", $6); s = $6}
!/^;/ && NF {a = a " " $NF}
END {print s a}
X
for a in 5 9 60; do ip addr add 192.168.50.$a/24 dev lan0; done
EOF

# ---------- the module's driver, in place of the daemon ----------
on fw1 <<'EOF' >/dev/null
mkdir -p /etc/argos/rendered /var/lib/argos /run/argos; chmod 711 /etc/argos /etc/argos/rendered /var/lib/argos
printf '[Unit]\nAfter=network.target\n[Service]\nExecStart=/usr/sbin/unbound -d -c /etc/argos/rendered/unbound.conf\nExecReload=/bin/kill -HUP $MAINPID\nRestart=on-failure\nLogNamespace=argos-dns\n' > /etc/systemd/system/argos-unbound.service
printf '[Service]\nExecStart=/usr/sbin/dnsmasq -k -C /etc/argos/rendered/dnsmasq.conf\nRestart=on-failure\n' > /etc/systemd/system/argos-dnsmasq.service
printf '[Journal]\nStorage=volatile\nRuntimeMaxUse=16M\nRateLimitIntervalSec=0\n' > /etc/systemd/journald@argos-dns.conf
# The cloud image runs systemd-resolved, which holds port 53 on loopback; the installer turns that off too.
mkdir -p /etc/systemd/resolved.conf.d; printf '[Resolve]\nDNSStubListener=no\n' > /etc/systemd/resolved.conf.d/argos.conf; systemctl restart systemd-resolved
# Debian confines unbound with AppArmor to /etc/unbound; the installer ships this same file.
printf '/etc/argos/rendered/unbound.conf r,\n/etc/argos/tls.* r,\n/var/lib/argos/lists/ r,\n/var/lib/argos/lists/* r,\n/etc/unbound/ r,\n#include <abstractions/python>\n/usr/lib/python3/dist-packages/** mr,\n' > /etc/apparmor.d/local/usr.sbin.unbound
dpkg -s python3-re2 python3-unbound dnscrypt-proxy >/dev/null 2>&1 || {
    ip route replace default via 10.0.2.2 dev mgmt0; cp -L /etc/resolv.conf /root/resolv.lab; rm -f /etc/resolv.conf; echo nameserver 10.0.2.3 > /etc/resolv.conf
    systemctl mask dnscrypt-proxy.service dnscrypt-proxy.socket dnscrypt-proxy-resolvconf.service
    apt-get update -q; DEBIAN_FRONTEND=noninteractive apt-get install -yq --no-install-recommends python3-re2 python3-unbound dnscrypt-proxy
    ip route del default via 10.0.2.2 dev mgmt0; rm -f /etc/resolv.conf; cp /root/resolv.lab /etc/resolv.conf; }
apparmor_parser -r /etc/apparmor.d/usr.sbin.unbound
systemctl daemon-reload; systemctl stop argos-unbound argos-dnsmasq drv 2>/dev/null; systemctl reset-failed; rm -rf /var/lib/argos/lists
for i in $(seq 20); do curl -sf http://10.10.1.1/ca.crt -o /usr/local/share/ca-certificates/lab.crt && break; sleep 1; done
update-ca-certificates >/dev/null 2>&1
cat > /opt/argos/driver.py <<'X'
import asyncio, json, os, pathlib, resource, shutil, sys, tempfile, time
sys.path.insert(0, "/opt/argos")
from argos.contracts import Context
from argos.model import Config
from argos.modules import dhcp, dns
try:
    from argos.modules import firewall
except ImportError:                      # this branch alone
    firewall = None

class Store:
    def event(self, *a): print("event", *a, flush=True)
    def add_dns(self, rows):
        with open("/tmp/rows", "a") as f: f.writelines(json.dumps(r) + "\n" for r in rows)

def role():
    r = pathlib.Path("/run/argos/role")
    return r.read_text().strip() if r.exists() else "standalone"

def load(): return Config(**json.load(open("/tmp/cfg.json")))

def apply(cfg):
    dhcp.module.state = {"ha_role": role()}
    for m in ([firewall.module] if cfg.by_role("wan") else []) + [dns.module, dhcp.module]:
        changed = []
        for f in m.render(cfg, "a"):
            t = pathlib.Path(tempfile.mkdtemp()) / "x"; t.write_text(f.content)
            err = m.check({f.path: t})
            if err: sys.exit("check: " + "; ".join(err))
            p = pathlib.Path(f.path)
            if not p.exists() or p.read_text() != f.content:
                p.write_text(f.content); shutil.chown(p, *f.owner.split(":")); p.chmod(f.mode); changed.append(f.path)
        t0 = time.time(); m.apply(cfg, "a", changed); print(m.name, "applied in %.1fs" % (time.time() - t0), flush=True)

cfg = load()
if sys.argv[1] == "apply": apply(cfg)
if sys.argv[1] == "daemon":
    async def main():
        c = Context(node="a", get_config=load, store=Store())
        async def api():
            while True:
                await asyncio.sleep(0.3)
                c.state["ha_role"] = role()
                s = {"dns": dns.module.status(), "lists": dns.module.lists_status(), "leases": dhcp.module.leases(), "dhcp": dhcp.module.status(),
                     "peak_mb": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss // 1024}
                pathlib.Path("/tmp/status.new").write_text(json.dumps(s)); os.replace("/tmp/status.new", "/tmp/status")
        await asyncio.gather(dns.module.run(c), dhcp.module.run(c), api())
    asyncio.run(main())
X
EOF
put() { lab ssh "$N" fw1 "cat > /tmp/cfg.json"; }
daemon() { lab ssh "$N" fw1 "systemctl stop drv 2>/dev/null; rm -f /tmp/rows /tmp/status; systemd-run -q --collect --unit=drv python3 /opt/argos/driver.py daemon"; }
apply() { lab ssh "$N" fw1 "python3 /opt/argos/driver.py apply" 2>&1; }
wait_for() { lab ssh "$N" fw1 "for i in \$(seq 200); do python3 -c 'import json;s=json.load(open(\"/tmp/status\"));raise SystemExit(not($1))' 2>/dev/null && exit 0; sleep 0.5; done; journalctl -u drv -n 20 --no-pager; exit 1"; }
ANSWER='awk -f /root/answer.awk'                     # status and the last field of each answer
ask() { lab ssh "$N" client "dig +time=4 +tries=2 +noall +comments +answer -b $1 @${4:-192.168.50.2} $2 ${3:-A} | $ANSWER"; }
# stdin: what | source | name | type | wanted answer. All asked at once, over one ssh connection.
asks() {
  local t; t=$(cat); local i=0 got
  mapfile -t got < <(awk -F' *[|] *' -v a="$ANSWER" 'NF>4{printf "dig +time=4 +tries=2 +noall +comments +answer -b %s @%s %s %s | %s\n",$2,S,$3,$4,a}' S="${1:-192.168.50.2}" <<<"$t" | on client)
  while IFS='|' read -r what _ _ _ want; do read -r what <<<"$what"; read -r want <<<"$want"; is "$what" "${got[i++]:-}" "$want"; done <<<"$t"
}

IFACES='"interfaces":[{"id":"lan","device":"lan0","role":"lan","mode":"static","addresses":{"a":["192.168.50.2/24"]}}]'
LISTS='{"id":"ads","name":"Ads","url":"http://10.10.1.1/ads.txt"},{"id":"bad","name":"Bad","url":"http://10.10.1.1/bad.txt"}'
base() {  # $1 extra dns keys, $2 extra top-level keys
cat <<EOF
{$IFACES,"dns":{"dnssec":false,"upstreams":["10.10.1.1@853#dns.isp.test"],"blocklists":[$LISTS${BIG:-}],
"policies":[{"id":"default","name":"Todos","blocklists":["ads"${BIGID:-}],"blocked_domains":["blocked.test"],"allowed_domains":["ok.blocked.test","orgao.blocked.test"],"blocked_services":["tiktok"]},
 {"id":"balcao","name":"Balcao","clients":["192.168.50.5"],"blocklists":["bad"],"safe_search":true,"blocked_domains":["youtube.com"]},
 {"id":"ti","name":"TI","clients":["192.168.50.9"],"filtering":false}],
"records":[{"id":"r1","name":"servidor.lan","value":"192.168.50.7"},{"id":"r2","name":"sistema.lan","type":"CNAME","value":"servidor.lan"},
 {"id":"r3","name":"fora.lan","type":"CNAME","value":"www.example.net"}]${1:-}}${2:-}}
EOF
}

[ -z "${SETUP_ONLY:-}" ] || return 0            # test_situations.sh sources this file for what is above

echo "--- lists, blocking, policies"
base | put; apply; daemon
wait_for 's["dns"]["domains_blocked"]==3 and not s["dns"]["updating"]' && ok "lists downloaded and loaded by the daemon" || bad "lists downloaded"
D=192.168.50.100
asks <<EOF
plain name resolves over TLS upstream | $D | www.example.net | A | NOERROR 203.0.113.80
domain from a list is blocked | $D | ads.example.com | A | NXDOMAIN
its subdomain is blocked | $D | x.y.ads.example.com | A | NXDOMAIN
its parent is not | $D | example.com | A | NOERROR 203.0.113.80
manually blocked domain | $D | www.blocked.test | A | NXDOMAIN
blocked for AAAA too | $D | www.blocked.test | AAAA | NXDOMAIN
allowed name under a blocked one | $D | ok.blocked.test | A | NOERROR 203.0.113.80
allowed name that is an alias to a blocked one | $D | www.orgao.blocked.test | A | NOERROR cdn.ads.example.com. 203.0.113.80
service blocked | $D | www.tiktok.com | A | NXDOMAIN
browser DoH canary | $D | use-application-dns.net | A | NXDOMAIN
another group is not under those lists | 192.168.50.5 | ads.example.com | A | NOERROR 203.0.113.80
that group has its own list | 192.168.50.5 | casino.example.org | A | NXDOMAIN
and the default group does not | $D | casino.example.org | A | NOERROR 203.0.113.80
unfiltered group | 192.168.50.9 | ads.example.com | A | NOERROR 203.0.113.80
safe search answers with the alias | 192.168.50.5 | www.google.com | A | NOERROR forcesafesearch.google.com. 203.0.113.99
safe search on a country domain | 192.168.50.5 | www.google.com.br | A | NOERROR forcesafesearch.google.com. 203.0.113.99
a block beats safe search | 192.168.50.5 | www.youtube.com | A | NXDOMAIN
no safe search for the others | $D | www.google.com | A | NOERROR 203.0.113.80
own record | $D | servidor.lan | A | NOERROR 192.168.50.7
alias of an own record | $D | sistema.lan | A | NOERROR 192.168.50.7
alias to an outside name | $D | fora.lan | A | NOERROR www.example.net. 203.0.113.80
EOF
is "over TCP" "$(lab ssh "$N" client "dig +tcp +short -b $D @192.168.50.2 www.example.net")" "203.0.113.80"
lab ssh "$N" fw1 "ip addr add 192.168.50.1/24 dev lan0"
is "a virtual address added later answers" "$(ask $D www.example.net A 192.168.50.1)" "NOERROR 203.0.113.80"
is "outside networks are refused" "$(lab ssh "$N" isp "ip addr add 198.51.100.9/32 dev lo; dig +time=2 +tries=1 -b 10.10.1.1 @10.10.1.2 www.example.net | grep -c 'status: NOERROR'")" "1"
is "a public source is refused" "$(lab ssh "$N" fw1 "ip route add 198.51.100.9 via 10.10.1.1"; lab ssh "$N" isp "dig +time=2 +tries=1 -b 198.51.100.9 @10.10.1.2 www.example.net | grep -o 'status: REFUSED'")" "status: REFUSED"

echo "--- query log"
sleep 1
ROWS=$(lab ssh "$N" fw1 cat /tmp/rows)
row() { "$PY" -c '
import json,sys
r=[x for x in map(json.loads,sys.stdin) if x["name"]==sys.argv[1] and x["client"]==sys.argv[2]]
print("/".join(r[0][k] for k in ("status","reason","policy","qtype")) if r else "none")' "$1" "$2" <<<"$ROWS"; }
is "log: blocked by a list" "$(row x.y.ads.example.com $D)" "blocked/list:ads/default/A"
is "log: blocked by hand" "$(row www.blocked.test $D)" "blocked/rule/default/A"
is "log: service" "$(row www.tiktok.com $D)" "blocked/service:tiktok/default/A"
is "log: allowed" "$(row ok.blocked.test $D)" "allowed/allowed/default/A"
is "log: other group" "$(row casino.example.org 192.168.50.5)" "blocked/list:bad/balcao/A"
is "log: safe search" "$(row forcesafesearch.google.com 192.168.50.5)" "*/safe_search/balcao/A"

echo "--- blocking by expression, a list that lets through"
on isp <<<'printf "cdn.ads.example.com\n" > /srv/www/ok.txt' >/dev/null
base | sed 's/"blocklists":\[{"id":"ads"/"blocklists":[{"id":"ok","name":"Ok","url":"http:\/\/10.10.1.1\/ok.txt","allows":true},{"id":"ads"/; s/"blocklists":\["ads"/"blocklists":["ok","ads"/; s/"blocked_domains":\["blocked.test"\]/"blocked_patterns":["cassino","(^|[.-])bets?[0-9]*[.-]"],&/; s/"ok.blocked.test"/&,"cassino.gov.br"/' | put
apply; daemon; wait_for 's["dns"]["domains_blocked"]==3 and not s["dns"]["updating"] and not s["dns"]["warnings"]' && ok "expressions loaded" || bad "expressions loaded"
asks <<X
an exempt computer asks first | 192.168.50.9 | www.cassino1.example.net | A | NOERROR 203.0.113.80
the same name, now in the cache if it were stored, is blocked for the others | $D | www.cassino1.example.net | A | NXDOMAIN
and again | $D | www.cassino1.example.net | A | NXDOMAIN
for AAAA too | $D | www.cassino1.example.net | AAAA | NXDOMAIN
another group is not under the expression | 192.168.50.5 | www.cassino1.example.net | A | NOERROR 203.0.113.80
in capitals | $D | WWW.CASSINO2.example.net | A | NXDOMAIN
a short word between dots | $D | bet365.example.net | A | NXDOMAIN
but not inside another word | $D | alphabet.example.net | A | NOERROR 203.0.113.80
an allowed site stays open | $D | www.cassino.gov.br | A | NOERROR 203.0.113.80
the list lets through a part of a blocked site | $D | cdn.ads.example.com | A | NOERROR 203.0.113.80
the rest of it stays blocked | $D | ads.example.com | A | NXDOMAIN
other names go on | $D | www.example.net | A | NOERROR 203.0.113.80
X
lab ssh "$N" fw1 "cat /tmp/status; cat /var/lib/argos/lists/ok.txt; cut -c1-300 /var/lib/argos/lists/patterns.json; journalctl --namespace='*' -u argos-unbound -o cat -n 40 | grep -iE 'patterns|python|error'; journalctl -k --no-pager | grep DENIED | tail -3"
sleep 1; ROWS=$(lab ssh "$N" fw1 cat /tmp/rows)
is "log: blocked by expression" "$(row www.cassino1.example.net $D) $(row www.cassino1.example.net 192.168.50.9)" "blocked/pattern/default/A* allowed//ti/A"
echo "MEASURED unbound with expressions: $(lab ssh "$N" fw1 'grep VmRSS /proc/$(pgrep -x unbound)/status; dig @127.0.0.1 a1.example.net >/dev/null; dig @127.0.0.1 a2.example.net | grep time:')"
is "AppArmor refused nothing" "$(lab ssh "$N" fw1 "journalctl -k --no-pager | grep DENIED | grep -v net_admin | grep -c unbound")" "0"

echo "--- encrypted upstream"
is "no plain DNS left the firewall" "$(lab ssh "$N" isp "(timeout 4 tcpdump -ni wan0 -c1 src 10.10.1.2 and dst port 53 2>/dev/null) & sleep 1; wait" & sleep 1.5; ask $D "n$RANDOM.example.net" >/dev/null; wait)" ""
base ',"upstreams":["10.10.1.1@853#wrong.name.test"]' | sed 's/"upstreams":\["10.10.1.1@853#dns.isp.test"\],//' | put; apply >/dev/null
is "an upstream with the wrong certificate name is not used" "$(ask $D "n$RANDOM.example.net")" "SERVFAIL"
base ',"upstreams":["10.10.1.1"]' | sed 's/"upstreams":\["10.10.1.1@853#dns.isp.test"\],//' | put
is "an upstream without a TLS name is refused" "$(apply)" "*nome TLS*"

echo "--- block mode, DHCP"
base ',"block_mode":"zero","upstream_mode":"forward"' ',"dhcp":[{"id":"lan","interface":"lan","range_start":"192.168.50.150","range_end":"192.168.50.160","router":"192.168.50.1","domain":"cartorio.lan"}]' | sed 's/"blocked_domains":\["blocked.test"\]/"blocked_patterns":["cassino"],&/' | put
apply; daemon; wait_for 's["dhcp"]["serving"]'
is "zero mode, by expression" "$(ask $D www.cassino1.example.net)|$(ask $D www.cassino1.example.net AAAA)|$(ask $D www.cassino1.example.net TXT)" "NOERROR 0.0.0.0|NOERROR ::|NOERROR"
is "zero mode, plain forwarding" "$(ask $D ads.example.com)$(ask $D ads.example.com AAAA)$(ask $D www.example.net)" "NOERROR 0.0.0.0NOERROR ::NOERROR 203.0.113.80"
# Debian 13 (AppArmor) lets dhclient write its leases only there.
LEASE='rm -f /var/lib/dhcp/dhclient.lab.leases; dhclient -1 -v -sf /bin/true -lf /var/lib/dhcp/dhclient.lab.leases -pf /run/dhclient.lab.pid lan0 >/tmp/o 2>&1; pkill dhclient; awk "/fixed-address|routers|domain-name/{gsub(/[;\"]/,\"\"); printf \"%s \", \$NF}" /var/lib/dhcp/dhclient.lab.leases'
is "lease from the range, router, DNS and domain" "$(lab ssh "$N" client "$LEASE")" "192.168.50.15? 192.168.50.1 192.168.50.1 cartorio.lan *"
MAC=$(lab ssh "$N" client cat /sys/class/net/lan0/address)
is "lease shown" "$(lab ssh "$N" fw1 "sleep 1; cat /tmp/status")" "*$MAC*192.168.50.15*"
base '' ',"dhcp":[{"id":"lan","interface":"lan","range_start":"192.168.50.150","range_end":"192.168.50.160","router":"192.168.50.1","reservations":[{"id":"r","mac":"'$MAC'","address":"192.168.50.77","hostname":"balcao1"}]}]' | put
apply; is "reservation" "$(lab ssh "$N" client "$LEASE")" "192.168.50.77 *"

base '' ',"dhcp":[{"id":"lan","interface":"lan","range_start":"192.168.50.150","range_end":"192.168.50.160"}]' | put
apply; daemon
is "a standby node does not serve DHCP" "$(lab ssh "$N" fw1 "echo backup > /run/argos/role; sleep 3; systemctl is-active argos-dnsmasq")" "inactive"
is "it starts when it becomes master" "$(lab ssh "$N" fw1 "echo master > /run/argos/role; sleep 4; systemctl is-active argos-dnsmasq")" "active"

echo "--- inside addresses from outside, TXT, MX and SRV, DHCP options, pause"
base ',"rebind_exceptions":["confiavel.example.net"]' ',"dhcp":[{"id":"lan","interface":"lan","range_start":"192.168.50.150","range_end":"192.168.50.160","router":"192.168.50.1","boot_server":"192.168.50.9","boot_file":"pxelinux.0","boot_file_uefi":"efi/x64.efi","options":[{"code":66,"value":"10.0.0.5"},{"code":42,"kind":"ip","value":"10.0.0.5,10.0.0.6"},{"code":26,"kind":"number","value":"1400"}]}]' |
  sed 's/"records":\[/&{"id":"t","name":"cartorio.example.net","type":"TXT","value":"v=spf1 -all"},{"id":"m","name":"cartorio.example.net","type":"MX","value":"mail.example.net"},{"id":"s","name":"_sip._tcp.lan","type":"SRV","value":"servidor.lan","port":5060},{"id":"i","name":"apelido.lan","type":"CNAME","value":"x.interno.example.net"},/' | put
apply; daemon; wait_for 's["dns"]["domains_blocked"]==3 and not s["dns"]["updating"] and s["dhcp"]["serving"]'
asks <<EOF
an outside name does not give an inside address | $D | interno.example.net | A | NOERROR
nor in IPv6 | $D | interno.example.net | AAAA | NOERROR
nor to the unfiltered group, from the cache | 192.168.50.9 | interno.example.net | A | NOERROR
an exception does | $D | www.confiavel.example.net | A | NOERROR 192.168.77.8
and again from the cache | $D | www.confiavel.example.net | A | NOERROR 192.168.77.8
an own alias too | $D | apelido.lan | A | NOERROR x.interno.example.net. 192.168.77.7
own TXT | $D | cartorio.example.net | TXT | NOERROR -all"
own MX | $D | cartorio.example.net | MX | NOERROR mail.example.net.
its address still comes from outside | $D | cartorio.example.net | A | NOERROR 203.0.113.80
own SRV | $D | _sip._tcp.lan | SRV | NOERROR servidor.lan.
EOF
sleep 1; ROWS=$(lab ssh "$N" fw1 cat /tmp/rows)
is "log: inside address dropped" "$(row interno.example.net $D) $(row www.confiavel.example.net $D)" "blocked/rebind/default/A* allowed//default/A"
# SECONDS, as the panel or the other node writes it
pause() { lab ssh "$N" fw1 "mkdir -p /var/lib/argos/shared; echo '{\"until\": '\$((\$(date +%s) + $1))'}' > /var/lib/argos/shared/dns_pause.json; sleep 5"; }
boots() { # ARCH: what a machine that boots from the network gets
  on client <<X
printf 'option arch code 93 = unsigned integer 16;\nsend arch $1;\nrequest subnet-mask, routers, tftp-server-name, ntp-servers, interface-mtu, bootfile-name;\n' > /etc/dhcp/dhclient.conf
$LEASE >/dev/null
grep -oE '(bootfile-name|tftp-server-name|ntp-servers|interface-mtu) [^;]+' /var/lib/dhcp/dhclient.lab.leases | sort -u | tr '\n' ' '
X
}
is "DHCP options, boot file for BIOS" "$(boots 0)" 'bootfile-name "pxelinux.0"*interface-mtu 1400*ntp-servers 10.0.0.5,10.0.0.6*tftp-server-name "10.0.0.5"*'
is "boot file for UEFI" "$(boots 7)" '*bootfile-name "efi/x64.efi"*'
BEFORE=$(ask $D ads.example.com); pause 15
is "a pause opens blocked names" "$BEFORE $(ask $D ads.example.com) $(ask $D www.tiktok.com)" "NXDOMAIN NOERROR 203.0.113.80 NOERROR 203.0.113.80"
lab ssh "$N" fw1 "sleep 16"
is "and ends by itself" "$(ask $D ads.example.com)" "NXDOMAIN"

# A signed zone, with its key as an extra anchor: the invented internet has no signed root. Only names of that zone validate here.
lab ssh "$N" fw1 "curl -sf http://10.10.1.1/anchor > /var/lib/argos/lists/filters.conf-lab"
base | sed 's/"dnssec":false/"dnssec":true/' | put; apply
signed() { lab ssh "$N" client "dig +time=4 +tries=2 -b $D @192.168.50.2 $1.assinado.example.net" | awk '/flags: qr/{ad = / ad;/ ? " ad" : ""} /status:/{sub(/,.*/, "", $6); s = $6} !/^;/ && NF {a = " " $NF} END {print s a ad}'; }
is "signed zone: a public address validates" "$(signed publico)" "NOERROR 203.0.113.80 ad"
is "signed zone: a false signature is refused" "$(signed quebrado)" "SERVFAIL"
# Without the address the signature no longer fits, so the answer is an error, not an empty one.
is "signed zone: an inside address does not pass" "$(signed interno) $(signed interno)" "SERVFAIL SERVFAIL"
base ',"rebind_exceptions":["assinado.example.net"]' | sed 's/"dnssec":false/"dnssec":true/' | put; apply
is "signed zone: the exception lets it pass, still validated" "$(signed interno) $(signed interno)" "NOERROR 192.168.77.9 ad NOERROR 192.168.77.9 ad"
is "signed zone: the exception does not excuse a false signature" "$(signed quebrado)" "SERVFAIL"
lab ssh "$N" fw1 "rm /var/lib/argos/lists/filters.conf-lab"

echo "--- second stage"
lab ssh "$N" fw1 "[ -f /etc/argos/tls.key ] || openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 -keyout /etc/argos/tls.key -out /etc/argos/tls.crt -subj /CN=argos -addext subjectAltName=DNS:argos.lan 2>/dev/null; chmod 600 /etc/argos/tls.key"
DAY=$(lab ssh "$N" fw1 "TZ=America/Sao_Paulo python3 -c 'import datetime;print(datetime.date.today().weekday())'")
FZ='"forward_zones":[{"id":"z1","domain":"rede.interna","servers":["10.10.2.1"]},{"id":"z2","domain":"60.168.192.in-addr.arpa","servers":["10.10.2.1"]}]'
base ",\"serve_dot\":true,\"serve_doh\":true,\"anonymize_clients\":true,\"extra_clients\":[\"198.51.100.0/24\"],$FZ" |
  sed 's/"id":"r1",/"id":"r1","wildcard":true,/; s/"id":"balcao",/"id":"balcao","schedule":{"days":['$(((DAY + 3) % 7))']},/' | put
apply; daemon; wait_for 's["dns"]["domains_blocked"]==2 and not s["dns"]["updating"]'
asks <<EOF
wildcard record | $D | qualquer.servidor.lan | A | NOERROR 192.168.50.7
domain with its own server | $D | pc.rede.interna | A | NOERROR 10.9.9.9
reverse names with their own server | $D | 5.60.168.192.in-addr.arpa | PTR | NOERROR pc.rede.interna.
others still go to the main one | $D | www.example.net | A | NOERROR 203.0.113.80
group outside its schedule is not filtered | 192.168.50.5 | casino.example.org | A | NOERROR 203.0.113.80
the default group still is | $D | ads.example.com | A | NXDOMAIN
EOF
is "DNS over TLS for clients" "$(lab ssh "$N" client "dig +tls +short @192.168.50.2 www.example.net; dig +tls @192.168.50.2 ads.example.com | grep -o NXDOMAIN")" "203.0.113.80?NXDOMAIN"
is "DNS over HTTPS for clients" "$(lab ssh "$N" client "dig +https -p 8053 +short @192.168.50.2 www.example.net; dig +https -p 8053 @192.168.50.2 ads.example.com | grep -o NXDOMAIN")" "203.0.113.80?NXDOMAIN"
is "extra client network" "$(lab ssh "$N" isp "dig +time=2 +tries=1 +short -b 198.51.100.9 @10.10.1.2 www.example.net")" "203.0.113.80"
is "log without client addresses" "$(lab ssh "$N" fw1 "sleep 1; grep -c . /tmp/rows; grep -c 192.168.50 /tmp/rows")" "[1-9]*?0"

if grep -qs set4 "$HERE/argos/modules/firewall.py"; then
echo "--- only what is allowed"
base ',"danger_domains":["golpe.gov.br"]' | sed 's/"name":"Bad",/"name":"Bad","beats_allowed":true,/; s/"clients":\["192.168.50.5"\],/&"default_action":"deny","allowed_domains":["gov.br","example.org","www.google.com","orgao.example.net"],/; s/"192.168.50.2\/24"\]}}\]/"192.168.50.2\/24"]}},{"id":"wan1","device":"wan0","role":"wan"},{"id":"mgmt","device":"mgmt0","role":"sync"}],"firewall":{"rules":[{"id":"lan_out","action":"allow","interfaces":["lan"]}]}/' > /tmp/argos-deny-$$; put < /tmp/argos-deny-$$
lab ssh "$N" fw1 "ip route replace 203.0.113.0/24 via 10.10.1.1"
reach() { lab ssh "$N" client "curl -s -o /dev/null -m 4 --interface $1 http://$2/ads.txt && echo open || echo closed"; }
apply; daemon; wait_for 's["dns"]["domains_blocked"]==3 and not s["dns"]["updating"]'
is "restricted group: no address before a lookup" "$(reach 192.168.50.5 203.0.113.80)" "closed"
asks <<EOF
allowed domain | 192.168.50.5 | www.receita.gov.br | A | NOERROR 203.0.113.80
anything else is closed | 192.168.50.5 | www.example.com | A | NXDOMAIN
danger list inside an allowed domain | 192.168.50.5 | www.casino.example.org | A | NXDOMAIN
danger name inside an allowed domain | 192.168.50.5 | login.golpe.gov.br | A | NXDOMAIN
allowed alias to a name that is not allowed | 192.168.50.5 | www.orgao.example.net | A | NOERROR cdn.ads.example.com. 203.0.113.80
allowed search is still the safe one | 192.168.50.5 | www.google.com | A | NOERROR forcesafesearch.google.com. 203.0.113.99
search that is not allowed | 192.168.50.5 | www.bing.com | A | NXDOMAIN
own record | 192.168.50.5 | servidor.lan | A | NOERROR 192.168.50.7
danger name in the default group | $D | golpe.gov.br | A | NXDOMAIN
the default group stays open | $D | www.example.com | A | NOERROR 203.0.113.80
EOF
# SOURCE QUESTIONS PER_SECOND: how many were answered.
load() { lab ssh "$N" client "python3 -c '
import select, socket, struct, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4000000); s.bind((\"$1\", 0))
start, sent, got, end = time.time(), 0, 0, None
while end is None or time.time() < end:
    while sent < $2 and sent <= (time.time() - start) * $3:
        s.sendto(struct.pack(\">6H\", sent, 256, 1, 0, 0, 0) + b\"\\x08servidor\\x03lan\\0\" + struct.pack(\">2H\", 1, 1), (\"192.168.50.2\", 53)); sent += 1
    if sent == $2 and end is None: end = time.time() + 2
    while select.select([s], [], [], 0.0002)[0]: s.recv(512); got += 1
print(got)'"; }
enough() { [ "$2" -ge "$3" ] && [ "$2" -le "$4" ] && ok "$1 ($2)" || bad "$1: $2 answers, wanted $3 to $4"; }
enough "a server with 300 questions a second loses none" "$(load $D 1800 300)" 1790 1800
FLOOD=$(mktemp); load 192.168.50.9 15000 5000 >"$FLOOD" & sleep 1
is "during a flood another computer is answered" "$(ask $D www.example.net)" "NOERROR 203.0.113.80"
wait $!; enough "a flood of 5000 a second is cut" "$(cat "$FLOOD"; rm -f "$FLOOD")" 1000 11000
is "the limit is counted" "$(lab ssh "$N" fw1 "nft list counter inet argos r_dns_limit" | grep -o 'packets [1-9]')" "packets ?"
sleep 6
SETS='nft list set inet argos ok4_balcao | grep -oE "[0-9]+(\.[0-9]+){3}" | sort | tr "\n" " "'
is "only addresses of allowed names enter the set" "$(lab ssh "$N" fw1 "$SETS")" "192.168.50.7 203.0.113.80 203.0.113.99 "
is "restricted group: the address of an allowed name opens" "$(reach 192.168.50.5 203.0.113.80)" "open"
is "restricted group: any other address stays closed" "$(reach 192.168.50.5 203.0.113.50)" "closed"
is "the default group reaches it" "$(reach $D 203.0.113.50)" "open"
is "lookup and connection at once, 50 times" "$(lab ssh "$N" client 'f=0; for i in $(seq 50); do a=$(dig +short -b 192.168.50.5 @192.168.50.2 n$i.gov.br | tail -1); curl -s -o /dev/null -m 4 --interface 192.168.50.5 http://$a/ads.txt || f=$((f+1)); done; echo $f')" "0"
pause 600
is "pause: the restricted group opens, addresses too" "$(ask 192.168.50.5 www.bing.com) $(reach 192.168.50.5 203.0.113.50)" "NOERROR 203.0.113.80 open"
is "pause: danger names stay blocked" "$(ask 192.168.50.5 login.golpe.gov.br) $(ask 192.168.50.5 www.casino.example.org) $(ask $D golpe.gov.br)" "NXDOMAIN NXDOMAIN NXDOMAIN"
is "pause: the kernel holds its end" "$(lab ssh "$N" fw1 "nft list set inet argos dns_paused")" "*ipv4 timeout*expires*ipv6 timeout*"
pause -1
is "resumed: closed again" "$(ask 192.168.50.5 www.bing.com) $(reach 192.168.50.5 203.0.113.50)" "NXDOMAIN closed"
sleep 1; ROWS=$(lab ssh "$N" fw1 cat /tmp/rows)
is "restricted group in the log, with its client" "$(row www.example.com 192.168.50.5) $(row www.google.com 192.168.50.5)" "blocked/not_allowed/balcao/A */safe_search/balcao/A"
is "nothing in the log from the resolver itself" "$(grep -c '127\.0\.1\.' <<<"$ROWS")" "0"
sed 's/^{/{"devices":{"unrecorded_policies":["balcao"]},"ha":{"enabled":true,"secret":"0123456789012345678901234567890123","nodes":{"a":{"sync_address":"172.31.0.1"},"b":{"sync_address":"172.31.0.2"}}},/' /tmp/argos-deny-$$ | put; rm -f /tmp/argos-deny-$$
lab ssh "$N" fw1 "echo master > /run/argos/role"; apply; daemon; wait_for 's["dns"]["domains_blocked"]==3 and not s["dns"]["updating"]'
ask 192.168.50.5 www.receita.gov.br >/dev/null; ask $D www.example.com >/dev/null
is "a group that is not recorded" "$(lab ssh "$N" fw1 "sleep 1; grep -c '\"default\"' /tmp/rows; grep -c '\"balcao\"' /tmp/rows")" "[1-9]*?0"
is "the active node shares the addresses" "$(lab ssh "$N" fw1 "sleep 5; cat /var/lib/argos/shared/resolved.json")" '*"ok4_balcao": *"203.0.113.80"*'
is "a standby node loads them" "$(lab ssh "$N" fw1 "nft flush set inet argos ok4_balcao; echo backup > /run/argos/role; sleep 7; $SETS")" "*203.0.113.80 *"
base | put; apply
is "its resolver stops with the restriction" "$(lab ssh "$N" fw1 "systemctl is-active argos-locked@balcao; nft delete table inet argos; echo standalone > /run/argos/role")" "inactive"
else
  echo "SKIP restricted group: needs a firewall module with the address lock"
fi

echo "--- 200 thousand domains"
BIG=',{"id":"big","name":"Big","url":"http://10.10.1.1/big.txt"}'; BIGID=',"big"'
base | put; apply; daemon
wait_for 's["dns"]["domains_blocked"]==200003 and not s["dns"]["updating"]' && ok "200 thousand domains loaded" || bad "200 thousand domains loaded"
is "first and last blocked" "$(ask $D host000000.blocked0.example)$(ask $D www.host199999.blocked691.example)" "NXDOMAINNXDOMAIN"
is "others resolve" "$(ask $D host200000.blocked1.example)" "NOERROR 203.0.113.80"
cat > /tmp/argos-mem-$$ <<'EOF'
rss() { awk '/VmRSS/{r=$2}/VmHWM/{h=$2}END{printf "%d MB (peak %d)\n", r/1024, h/1024}' /proc/$1/status; }
U=$(systemctl show -p MainPID --value argos-unbound)
echo "unbound: $(rss $U)"; echo "daemon: $(rss $(systemctl show -p MainPID --value drv))"
for i in 1 2 3; do systemctl reload argos-unbound; s=$(date +%s%N); sleep 0.05
  until dig +time=1 +tries=1 @127.0.0.1 argos-check.invalid TXT 2>/dev/null | grep -q 'status: NOERROR'; do :; done; echo "reload $i: $(( ($(date +%s%N)-s)/1000000 )) ms"; done
echo "unbound after 3 reloads: $(rss $(systemctl show -p MainPID --value argos-unbound))"
free -m | sed -n 2p; journalctl -k --no-pager | grep -ci 'out of memory' | sed 's/^/oom kills: /'
R=$(awk '/VmHWM/{print int($2/1024)}' /proc/$(systemctl show -p MainPID --value argos-unbound)/status)
P=$(python3 -c 'import json;print(json.load(open("/tmp/status"))["peak_mb"])')
echo "TOTAL $((R + P))"
EOF
MEM=$(on fw1 < /tmp/argos-mem-$$); rm -f /tmp/argos-mem-$$; echo "$MEM"
T=$(sed -n 's/^TOTAL //p' <<<"$MEM"); [ "${T:-9999}" -lt 600 ] && ok "peak of unbound plus daemon is $T MB" || bad "peak is $T MB"
is "service was never restarted by a crash" "$(lab ssh "$N" fw1 "systemctl show -p NRestarts --value argos-unbound")" "0"
BIG=; BIGID=

echo "--- internet: DNSSEC, public DoT, recursion"
if lab ssh "$N" fw1 "ip route replace default via 10.0.2.2 dev mgmt0; timeout 5 bash -c '</dev/tcp/1.1.1.1/853'" 2>/dev/null; then
  check() {
    is "$1: signed name validates" "$(lab ssh "$N" client "dig +time=10 -b $D @192.168.50.2 cloudflare.com" | grep -o 'flags: [a-z ]*')" "*ad*"
    is "$1: broken signature is refused" "$(ask $D dnssec-failed.org)" "SERVFAIL"
  }
  echo "{$IFACES}" | put; apply; check "public DoT"
  echo "{$IFACES,\"packages\":[\"doh\"],\"dns\":{\"upstream_mode\":\"forward_https\"}}" | put; apply; sleep 3; check "public DoH"
  is "DoH: the questions leave through port 443 only" "$(lab ssh "$N" fw1 "timeout 6 tcpdump -nni mgmt0 -c1 '(port 53 or port 853) and (host 1.1.1.1 or host 9.9.9.9)' >/tmp/leak 2>/dev/null & sleep 1; dig +time=4 @192.168.50.2 debian.org | grep -o 'status: [A-Z]*'; wait; grep -c . /tmp/leak; systemctl is-active argos-doh" | tr '\n' ' ')" "status: NOERROR 0 active "
  lab ssh "$N" fw1 "cat /tmp/leak; ss -tunp | grep -E ':(53|853) '; journalctl -u argos-doh -o cat --no-pager | tail -8; systemctl show -p MemoryCurrent argos-doh"
  echo "{$IFACES,\"dns\":{\"upstream_mode\":\"recursive\",\"dnssec\":false}}" | put; apply
  is "recursion without DNSSEC" "$(lab ssh "$N" client "dig +time=15 -b $D @192.168.50.2 cloudflare.com" | grep -o 'status: [A-Z]*')" "status: NOERROR"
  # The root keys do not fit in one UDP answer. Some providers block TCP to port 53, and there nothing can validate.
  if lab ssh "$N" fw1 "dig +tcp +time=4 +tries=2 +norec @198.41.0.4 com NS | grep -q gtld-servers"; then
    echo "{$IFACES,\"dns\":{\"upstream_mode\":\"recursive\"}}" | put; apply; check "recursion"
  else
    echo "SKIP recursion with DNSSEC: this network blocks TCP port 53"
  fi
else
  echo "SKIP no internet in the lab"
fi
if [ $FAILED = 1 ]; then echo "--- for debugging"; on fw1 <<<'journalctl --namespace=* -u argos-unbound -n 400 -o cat --no-pager | grep -v reply: | tail -15; journalctl -u argos-dnsmasq -u drv -n 15 -o cat --no-pager; dmesg | grep DENIED | grep -v dhclient | tail -3'; fi
exit $FAILED
