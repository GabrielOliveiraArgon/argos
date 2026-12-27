#!/bin/bash
# Core in a real Debian 13 VM: the real daemon, TLS and CLI over fake modules that load real nftables tables.
#   ARGOS_LAB_DIR=... PYTHON=... lab/test_core.sh LAB
set -u
LAB=${1:?lab name}; cd "$(dirname "$0")/.."; PY=${PYTHON:-python3}; bad=0
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"; $PY lab/lab.py down $LAB' EXIT
$PY lab/lab.py up $LAB fw1 || exit 1
vm() { $PY lab/lab.py ssh $LAB fw1 "$@"; }
is() { if [ "$2" = "$3" ]; then echo "PASS $1"; else echo "FAIL $1: got '$2', want '$3'"; bad=1; fi; }
vm mkdir -p /opt/argos
mkdir -p "$tmp/argos/modules" "$tmp/web"
cp argos/{__init__,__main__,analysis,api,auth,contracts,engine,migrate,model,power,unbound_filter}.py "$tmp/argos/"; sed -n "s/^CapabilityBoundingSet=//p" packaging/argos.service > "$tmp/caps"; cp -r tests lab/core_ldap.py "$tmp/"
echo '<p>argos' > "$tmp/web/index.html"
cat > "$tmp/argos/modules/fake.py" <<'EOF'
import subprocess
from argos.contracts import File
class Fake:
    def __init__(self, name): self.name = name
    def path(self): return f"/etc/argos/rendered/{self.name}.nft"
    def render(self, cfg, node):
        t = f"coretest_{self.name}"
        return [File(self.path(), f"table inet {t}\ndelete table inet {t}\ntable inet {t} {{\n chain c {{\n"
                                  f"  tcp dport {cfg.system.web_port} accept\n }}\n}}\n")]
    def check(self, staged):
        r = subprocess.run(["nft", "-c", "-f", str(staged[self.path()])], capture_output=True, text=True)
        return [r.stderr] if r.returncode else []
    def apply(self, cfg, node, changed):
        subprocess.run(["nft", "-f", self.path()], check=True)
        if self.name == "ha" and cfg.system.site_name == "quebra": raise RuntimeError("quebrou")
    def unload(self): subprocess.run(["nft", "delete", "table", "inet", f"coretest_{self.name}"], check=True)
    async def run(self, ctx): pass
    def status(self): return {}
    def locks_out(self, cfg, address): return "seu aparelho" if cfg.system.site_name == "trava" else None
EOF
for m in network feeds firewall devices wan qos dns dhcp vpn ids portal services extras ha; do echo "from .fake import Fake; module = Fake('$m')" > "$tmp/argos/modules/$m.py"; done
echo "from .modules.fake import Fake; module = Fake('logs')" > "$tmp/argos/logs.py"
echo "async def run(ctx): pass
def snapshot(ctx): return {}" > "$tmp/argos/metrics.py"
for m in packages updater; do printf 'import fastapi\ndef router(e, c): return fastapi.APIRouter()\nservice = None\ndef busy(): return False\n' > "$tmp/argos/$m.py"; done
echo "def check_kernel(cfg): pass" > "$tmp/argos/setup_cli.py"
echo "def build(a): raise ValueError('x')" > "$tmp/argos/wizard.py"
echo "import fastapi
def router(e, c): return fastapi.APIRouter()
def writable(c): return True, ''
peer = None" > "$tmp/argos/sync.py"
echo "class Store:
    def __init__(self, p): pass
    def event(self, level, source, message, data=None): print('EVENT', level, message, flush=True)
    def subscribe(self, cb): pass
    def close(self): print('CLOSED', flush=True)" > "$tmp/argos/store.py"
cat > "$tmp/t.sh" <<'EOF'
A="curl -sk -b /root/j -c /root/j -H X-Argos:1 -H Content-Type:application/json"
U=https://127.0.0.1:8443/api
port() { nft list table inet coretest_$1 2>/dev/null | grep -o 'dport [0-9]*' | cut -d' ' -f2; }
code() { curl -sk -m 5 -o /dev/null -w '%{http_code}' "$@"; }
doc() { $A $U/config | python3 -c "import json,sys; d=json.load(sys.stdin); d['config']['system'].update($1); print(json.dumps({'base_revision':d['revision'],'config':d['config']}))"; }
start() { systemd-run -q --unit argos-core -p "CapabilityBoundingSet=$(cat /opt/argos/caps)" -p NoNewPrivileges=yes -p WorkingDirectory=/opt/argos python3 -m argos daemon; }
case $1 in
wait) start; for i in $(seq 40); do [ "$(code $U/session)" = 200 ] && break; sleep .5; done; code $U/session;;
login) $A $U/login -d '{"username":"chefe","password":"senha-de-teste-1"}';;
anon) code $U/config;;
http) code http://127.0.0.1:8443/;;
tls11) curl -sk --tls-max 1.1 https://127.0.0.1:8443/ -o /dev/null; [ $? -ne 0 ] && echo refused;;
key) stat -c %a /etc/argos/tls.key /etc/argos/config.json;;
broken) doc "{'site_name':'quebra','web_port':9000}" | $A $U/config/apply -d @- | grep -o '"code":"[a-z]*"' | head -1; for m in network firewall ha; do port $m; done;;
lockout) doc "{'site_name':'trava'}" | $A $U/config/apply -d @- | grep -o '"code":"[a-z_]*"';;
apply) doc "{'web_port':9443}" | $A $U/config/apply -d @- | grep -o '"revision":[0-9]*'; sleep 2.5; port ha; code https://127.0.0.1:9443/; code $U/session;;
confirm) $A -X POST $U/config/confirm;;
after) sleep 6; code https://127.0.0.1:9443/; code $U/session;;
apply2) U=https://127.0.0.1:9443/api; doc "{'web_port':9500}" | $A $U/config/apply -d @- | grep -o '"revision":[0-9]*'; port ha;;
expired) sleep 7; port network; port ha; code https://127.0.0.1:9443/; code https://127.0.0.1:9500/; $A https://127.0.0.1:9443/api/config | grep -o '"pending":[a-z]*';;
crash) U=https://127.0.0.1:9443/api; doc "{'web_port':9600}" | $A $U/config/apply -d @- >/dev/null; port ha; systemctl kill -s KILL argos-core; sleep 1; port ha
  systemctl reset-failed argos-core; start; sleep 5; port ha;;
tools) U=https://127.0.0.1:9443/api; $A $U/login -d '{"username":"chefe","password":"senha-de-teste-1"}' >/dev/null
  for t in ping traceroute connections; do $A $U/tools/$t -d '{"target":"127.0.0.1"}' | grep -o '"ok":[a-z]*'; done; $A $U/system/devices | grep -o '"device":"lan0"';;
backup) U=https://127.0.0.1:9443/api; P='"passphrase":"frase bem longa"'
  $A $U/backup -d "{$P}" >/root/b; grep -c '"nonce"' /root/b; grep -c 'password_hash\|chefe' /root/b; python3 -c "import json; print(json.dumps({'file':open('/root/b').read(),'passphrase':'frase bem longa'}))" >/root/r
  sed 's/bem longa/bem errada/' /root/r | $A $U/backup/restore -d @- | grep -o '"code":"[a-z]*"' | head -1
  $A $U/backup/restore -d @/root/r | grep -o '"revision":[0-9]*'; $A -X POST $U/config/rollback | grep -o '"revision":[0-9]*';;
capture) U=https://127.0.0.1:9443/api; doc "{}); d['config']['interfaces']=[{'id':'lan','device':'lan0','role':'lan'}]; (0" | $A $U/config/apply -d @- >/dev/null; $A -X POST $U/config/confirm >/dev/null
  $A $U/tools/capture -d '{"interface":"lan","protocol":"udp","port":9,"seconds":4}' >/root/p & sleep 2
  $A $U/tools/wol -d '{"interface":"lan","mac":"aa:bb:cc:dd:ee:ff"}' | grep -o '"ok":[a-z]*'; wait; tcpdump -nr /root/p | grep -c '255.255.255.255.9: '
  $A $U/tools/port -d '{"target":"127.0.0.1","port":9443}' | grep -o '"ok":[a-z]*'; $A $U/tools/port -d '{"target":"127.0.0.1","port":1}' | grep -o '"ok":[a-z]*';;
rollback) cd /opt/argos; python3 -m argos rollback >/dev/null 2>&1; port ha; sleep 2; journalctl -u argos-core -o cat | grep -c 'EVENT info Revisão';;
stop) U=https://127.0.0.1:9443/api; sleep 5; (timeout 20 $A -N $U/stream >/root/s &) ; sleep 3; S=$(date +%s); systemctl stop argos-core; E=$(($(date +%s)-S)); [ $E -lt 8 ] && echo fast; grep -q 'event: status' /root/s && echo streamed; journalctl -u argos-core -o cat | grep -c CLOSED; port ha;;
power) U=https://127.0.0.1:9443/api; start; for i in $(seq 40); do [ "$(code $U/session)" = 200 ] && break; sleep .5; done
  $A $U/login -d '{"username":"chefe","password":"senha-de-teste-1"}' >/dev/null
  $A $U/system/power -d "{\"action\":\"$2\",\"confirm\":\"outro\"}" | grep -o '"code":"[a-z]*"'
  $A $U/system/power -d "{\"action\":\"$2\",\"confirm\":\"argos-a\"}"; echo; journalctl -u argos-core -o cat | grep -c "EVENT warn chefe mandou";;
esac 2>/dev/null
EOF
$PY lab/lab.py push $LAB fw1 "$tmp/" /opt/argos
t() { vm "bash /opt/argos/t.sh $*" | xargs; }

echo '{"system":{"site_name":"um"}}' > "$tmp/c.json"; $PY lab/lab.py push $LAB fw1 "$tmp/c.json" /root/c.json
vm 'ip route add default via 10.0.2.2 dev mgmt0; rm -f /etc/resolv.conf; echo nameserver 10.0.2.3 >/etc/resolv.conf; export DEBIAN_FRONTEND=noninteractive
  printf "slapd slapd/%s\n" "password1 password labpass" "password2 password labpass" "domain string lab" "internal/adminpw password labpass" | debconf-set-selections
  apt-get update -q && apt-get install -yq --no-install-recommends slapd ldap-utils python3-ldap3 python3-cryptography' >"$tmp/apt.log" 2>&1 & apt=$!
vm 'cd /opt/argos; sed s/um/quebra/ /root/c.json >/root/q.json; python3 -m argos apply /root/q.json; [ $? = 1 ] && ! nft list tables | grep -q coretest && [ -z "$(ls /etc/argos/rendered)" ]' 2>/dev/null
is "failed first install leaves nothing loaded" $? 0
vm 'cd /opt/argos; python3 -m argos apply /root/c.json && echo senha-de-teste-1 | python3 -m argos passwd chefe'
is "CLI apply and passwd" $? 0
is "daemon answers over TLS" "$(t wait)" 200
is "no session, no configuration" "$(t anon)" 401
is "plain HTTP is not served" "$(t http)" 000
is "TLS 1.1 refused" "$(t tls11)" refused
is "key and configuration readable by root only" "$(t key)" "600 600"
is "login" "$(t login)" '{setup_needed:false,user:chefe,role:admin,version:'"$(sed -n 's/^__version__ = "\(.*\)"/\1/p' argos/__init__.py)}"
is "failure in the last module puts every table back" "$(t broken)" "code:failed 8443 8443 8443"
is "blocking the computer in use is refused" "$(t lockout)" code:self_lockout
is "new port served beside the old one until confirmed" "$(t apply)" "revision:3 9443 200200"
is "confirm" "$(t confirm)" '{revision:3}'
is "old port closed after confirmation" "$(t after)" "200000"
is "second change loaded" "$(t apply2)" "revision:4 9500"
wait $apt || { echo "FAIL packages for the test"; tail -5 "$tmp/apt.log"; bad=1; }
# The wait is real, so the unit tests run meanwhile, on Debian's own Python and libraries.
sleep 58 & wait_60=$!
vm 'cd /opt/argos && python3 -m pytest -q -p no:cacheprovider tests/test_core.py tests/test_api.py 2>&1 | tail -15 >&2; exit ${PIPESTATUS[0]}'
is "unit tests" $? 0
wait $wait_60
is "not confirmed: back after 60 s" "$(t expired)" "9443 9443 200000pending:null"
is "daemon killed while waiting: rules stay, restart rolls back" "$(t crash)" "9600 9600 9443"
is "tools and devices" "$(t tools)" "ok:true ok:true ok:true device:lan0"
is "encrypted backup, wrong passphrase refused" "$(t backup)" "1 0 code:invalid revision:4 revision:3"
is "Wake-on-LAN seen by the packet capture, port test" "$(t capture)" "ok:true 1 ok:true ok:false"
vm 'python3 /opt/argos/core_ldap.py' || bad=1
is "CLI rollback, noticed by the daemon" "$(t rollback)" "9443 3"
is "stops quickly with a stream open, rules stay" "$(t stop)" "fast streamed 1 9443"
# The unit's own capabilities, without CAP_SYS_BOOT: systemd has to do it. Last, because the machine really goes.
boot=$(vm cat /proc/sys/kernel/random/boot_id)
is "restart needs the name, answers first and is recorded" "$(t power restart)" "code:invalid {ok:true} 1"
for i in $(seq 30); do sleep 3; now=$(vm cat /proc/sys/kernel/random/boot_id 2>/dev/null); [ -n "$now" ] && [ "$now" != "$boot" ] && break; done
[ -n "$boot" ] && [ -n "$now" ] && [ "$boot" != "$now" ]; is "the machine restarted" $? 0
is "power off answers first" "$(t power poweroff | cut -d' ' -f1,2)" "code:invalid {ok:true}"
for i in $(seq 30); do off=$(VBoxManage list runningvms | grep -c "argoslab-$LAB-fw1\""); [ "$off" = 0 ] && break; sleep 2; done
is "the machine is off" "$off" 0
exit $bad
