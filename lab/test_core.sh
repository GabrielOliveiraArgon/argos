#!/bin/bash
# Core in a real Debian 12 VM: the real daemon, TLS and CLI over fake modules that load real nftables tables.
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
cp argos/{__init__,__main__,api,auth,contracts,engine,model}.py "$tmp/argos/"; cp -r tests "$tmp/"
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
    async def run(self, ctx): pass
    def status(self): return {}
EOF
for m in network firewall wan dns dhcp ha; do echo "from .fake import Fake; module = Fake('$m')" > "$tmp/argos/modules/$m.py"; done
echo "from .modules.fake import Fake; module = Fake('logs')" > "$tmp/argos/logs.py"
echo "async def run(ctx): pass
def snapshot(ctx): return {}" > "$tmp/argos/metrics.py"
echo "def build(a): raise ValueError('x')" > "$tmp/argos/wizard.py"
echo "import fastapi
def router(e, c): return fastapi.APIRouter()
def writable(c): return True, ''" > "$tmp/argos/sync.py"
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
start() { systemd-run -q --unit argos-core -p WorkingDirectory=/opt/argos python3 -m argos daemon; }
case $1 in
wait) start; for i in $(seq 40); do [ "$(code $U/session)" = 200 ] && break; sleep .5; done; code $U/session;;
login) $A $U/login -d '{"username":"chefe","password":"senha-de-teste-1"}';;
anon) code $U/config;;
http) code http://127.0.0.1:8443/;;
tls11) curl -sk --tls-max 1.1 https://127.0.0.1:8443/ -o /dev/null; [ $? -ne 0 ] && echo refused;;
key) stat -c %a /etc/argos/tls.key /etc/argos/config.json;;
broken) doc "{'site_name':'quebra','web_port':9000}" | $A $U/config/apply -d @- | grep -o '"code":"[a-z]*"' | head -1; for m in network firewall ha; do port $m; done;;
apply) doc "{'web_port':9443}" | $A $U/config/apply -d @- | grep -o '"revision":[0-9]*'; sleep 2.5; port ha; code https://127.0.0.1:9443/; code $U/session;;
confirm) $A -X POST $U/config/confirm;;
after) sleep 6; code https://127.0.0.1:9443/; code $U/session;;
apply2) U=https://127.0.0.1:9443/api; doc "{'web_port':9500}" | $A $U/config/apply -d @- | grep -o '"revision":[0-9]*'; port ha;;
expired) sleep 3; port network; port ha; code https://127.0.0.1:9443/; code https://127.0.0.1:9500/; $A https://127.0.0.1:9443/api/config | grep -o '"pending":[a-z]*';;
crash) U=https://127.0.0.1:9443/api; doc "{'web_port':9600}" | $A $U/config/apply -d @- >/dev/null; port ha; systemctl kill -s KILL argos-core; sleep 1; port ha
  systemctl reset-failed argos-core; start; sleep 5; port ha;;
tools) U=https://127.0.0.1:9443/api; $A $U/login -d '{"username":"chefe","password":"senha-de-teste-1"}' >/dev/null
  for t in ping traceroute connections; do $A $U/tools/$t -d '{"target":"127.0.0.1"}' | grep -o '"ok":[a-z]*'; done; $A $U/system/devices | grep -o '"device":"lan0"';;
rollback) cd /opt/argos; python3 -m argos rollback >/dev/null 2>&1; port ha; sleep 2; journalctl -u argos-core -o cat | grep -c 'EVENT info Revisão';;
stop) sleep 5; (timeout 20 $A -N $U/stream >/root/s &) ; sleep 3; S=$(date +%s); systemctl stop argos-core; E=$(($(date +%s)-S)); [ $E -lt 8 ] && echo fast; grep -q 'event: status' /root/s && echo streamed; journalctl -u argos-core -o cat | grep -c CLOSED; port ha;;
esac 2>/dev/null
EOF
$PY lab/lab.py push $LAB fw1 "$tmp/" /opt/argos
t() { vm "bash /opt/argos/t.sh $1" | xargs; }

echo '{"system":{"site_name":"um"}}' > "$tmp/c.json"; $PY lab/lab.py push $LAB fw1 "$tmp/c.json" /root/c.json
vm 'cd /opt/argos; python3 -m argos apply /root/c.json && echo senha-de-teste-1 | python3 -m argos passwd chefe'
is "CLI apply and passwd" $? 0
is "daemon answers over TLS" "$(t wait)" 200
is "no session, no configuration" "$(t anon)" 401
is "plain HTTP is not served" "$(t http)" 000
is "TLS 1.1 refused" "$(t tls11)" refused
is "key and configuration readable by root only" "$(t key)" "600 600"
is "login" "$(t login)" '{ok:true}'
is "failure in the last module puts every table back" "$(t broken)" "code:failed 8443 8443 8443"
is "new port served beside the old one until confirmed" "$(t apply)" "revision:3 9443 200200"
is "confirm" "$(t confirm)" '{revision:3}'
is "old port closed after confirmation" "$(t after)" "200000"
is "second change loaded" "$(t apply2)" "revision:4 9500"
# The wait is real, so the unit tests run meanwhile, on Debian's own Python and libraries.
sleep 58 & wait_60=$!
vm 'cd /opt/argos && python3 -m pytest -q -p no:cacheprovider tests/test_core.py tests/test_api.py 2>&1 | tail -15 >&2; exit ${PIPESTATUS[0]}'
is "unit tests" $? 0
wait $wait_60
is "not confirmed: back after 60 s" "$(t expired)" "9443 9443 200000pending:null"
is "daemon killed while waiting: rules stay, restart rolls back" "$(t crash)" "9600 9600 9443"
is "tools and devices" "$(t tools)" "ok:true ok:true ok:true device:lan0"
is "CLI rollback, noticed by the daemon" "$(t rollback)" "8443 2"
is "stops quickly with a stream open, rules stay" "$(t stop)" "fast streamed 1 8443"
exit $bad
