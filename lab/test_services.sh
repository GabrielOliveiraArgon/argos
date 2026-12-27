#!/bin/bash
# Services on real Debian 13: fw1 runs the module, isp is the internet (DDNS provider, Telegram, time, Nagios and Prometheus
# servers, remote UPS) and client is the office's server.
#
#   ARGOS_LAB_DIR=... lab.py turn svc lab/test_services.sh svc [SOURCE]     SOURCE: the integrated tree, default this one
#
# Through lab/services_node.py: the real engine, without the firewall module. So this proves that each program limits who may
# ask where it can (NRPE, SNMP); that the ports are closed to everybody else is the firewall's test.
# Not covered: a certificate from Let's Encrypt, a USB UPS and e-mail. KEEP=1 leaves the VMs up. Needs internet through mgmt0.
set -u
L=${1:?lab name}
HERE=$(cd "$(dirname "$0")/.." && pwd)
SRC=$(cd "${2:-$HERE}" && pwd)
T=$(mktemp -d); FAILS=0
[ -f "$SRC/argos/engine.py" ] && [ -f "$SRC/argos/packages.py" ] || { echo "SOURCE has to be the integrated tree"; exit 2; }

lab() { "${PY:-python3}" "$HERE/lab/lab.py" "$@"; }
cleanup() { rm -rf "$T"; [ -n "${KEEP:-}" ] || lab down "$L"; }
trap cleanup EXIT
on() { lab ssh "$L" "$@"; }
check() { local t=$1; shift; if "$@" >"$T/out" 2>&1; then echo "PASS $t"; else echo "FAIL $t"; tail -15 "$T/out" | sed 's/^/     /'; FAILS=$((FAILS + 1)); fi; }
within() { local end=$((SECONDS + $1)); shift; until "$@" >"$T/last" 2>&1; do [ $SECONDS -lt $end ] || { cat "$T/last"; return 1; }; sleep 2; done; }
no() { ! "$@"; }
stop_here() { echo "sem isso não há o que testar"; exit 1; }

# ---------- configuration ----------
cat >"$T/make.py" <<'PY'
"""make.py OUT [NAME=JSON ...]: the configuration, with fields of "services" replaced and "packages=" for the list."""
import json, sys
services = {
    "ntp_upstreams": ["10.10.1.1"], "nrpe_clients": ["10.10.1.1"], "exporter_clients": ["10.10.1.1"],
    "snmp_community": "leitura", "snmp_clients": ["10.10.1.1"], "mdns_interfaces": ["lan", "opt"], "zabbix_clients": ["10.10.1.1"], "netflow_collector": "10.10.1.1:2055", "netflow_interface": "lan", "lldp_interfaces": ["w0"],
    "ddns": [{"id": "casa", "provider": "dyndns2", "hostname": "fw.example.org", "server": "ddns.example.net", "token": "senha-de-laboratorio"}],
    "notifications": {"telegram_token": "123:robo-de-laboratorio", "telegram_chat": "42", "min_level": "warn"},
    "load_balancers": [
        {"id": "site", "interface": "w0", "port": 443, "mode": "https", "hosts": ["www.example.org"], "servers": [{"address": "192.168.50.100", "port": 443}]},
        {"id": "antigo", "interface": "w0", "port": 8080, "servers": [{"address": "192.168.50.100", "port": 80}]}],
    "auto_backup_passphrase": "frase de laboratorio"}
doc = {"schema_version": 1, "packages": ["nrpe", "node_exporter", "snmp", "mdns", "lldp", "haproxy", "zabbix", "netflow"],
       "interfaces": [{"id": "lan", "device": "lan0", "role": "lan"}, {"id": "opt", "device": "opt0", "role": "opt"},
                      {"id": "w0", "device": "wan0", "role": "wan"}, {"id": "w1", "device": "wan1", "role": "wan"}],
       "gateways": [{"id": "g0", "interface": "w0", "address": "10.10.1.1", "monitor": "10.10.1.1"},
                    {"id": "g1", "interface": "w1", "address": "10.10.2.1", "monitor": "10.10.2.1", "tier": 2}], "services": services}
for change in sys.argv[2:]:
    name, _, value = change.partition("=")
    if name == "packages":
        doc["packages"] = json.loads(value)
    else:
        services[name] = json.loads(value)
json.dump(doc, open(sys.argv[1], "w"))
PY
applied() { on fw1 "tail -1 /run/apply.log; test \$(wc -l </run/apply.log) -gt $1 && tail -1 /run/apply.log | grep -q '^ok'"; }
configure() { # changes: a new configuration goes through the engine
    local n; n=$(on fw1 "cat /run/apply.log 2>/dev/null | wc -l")
    python3 "$T/make.py" "$T/config.json" "$@" && lab push "$L" fw1 "$T/config.json" /root/config.json && on fw1 "touch /root/config.json" && within 60 applied "$n"; }
state() { # ROLE ACTIVE_GATEWAY
    on fw1 "python3 -c 'import json, sys
g = lambda n: {\"up\": True, \"active\": n == sys.argv[2], \"latency_ms\": 3.0, \"loss_pct\": 0.0}
print(json.dumps({\"ha_role\": sys.argv[1], \"gateways\": {n: g(n) for n in (\"g0\", \"g1\")}, \"peer\": {\"reachable\": True, \"in_sync\": True}}))' $1 $2 >/root/state.new && mv /root/state.new /root/state.json"; }
units() { on fw1 "for u in $*; do systemctl is-active argos-\$u || { systemctl status -n8 --no-pager argos-\$u; exit 1; }; done"; }
nrpe() { on isp "/usr/lib/nagios/plugins/check_nrpe -H 10.10.1.2 -c check_$1"; }
says() { nrpe "$1" | tee /dev/stderr | grep -q "$2"; }       # the text, whatever the exit code
basics() { local c r; for c in load root var swap ram uptime zombie_procs total_procs users temperature version; do nrpe $c; r=$?; [ $r -le 1 ] || { echo "$c: $r"; return 1; }; done; }
unplugged() { local r; lab link "$L" fw1 wan1 off; within 30 says interface_status_wan1 "sem conexão"; r=$?; lab link "$L" fw1 wan1 on; on fw1 "sleep 4; $ROUTES"; return $r; }
asks() { on isp "snmpget -v2c -c leitura -t2 -r0 $* 10.10.1.2 .1.3.6.1.2.1.1.3.0"; }
updates() { on isp "grep -c nic/update /root/req.log || true"; }
updated_to() { on isp "tail -5 /root/req.log; grep nic/update /root/req.log | tail -1 | grep -q 'myip=$1.*\"source\": \"$2'"; }
warned() { on fw1 "python3 -c 'import json; print(*json.load(open(\"/run/status.json\"))[\"warnings\"], sep=\"\n\")'" | tee /dev/stderr | grep -q "$1"; }

# ---------- machines ----------
lab up "$L" fw1 isp client || exit 2
for v in fw1 isp client; do lab push "$L" $v "$HERE/lab/services_peer.py" /root/peer.py; done
on fw1 "mkdir -p /opt/argos/current /root/units"
lab push "$L" fw1 "$SRC/argos/" /opt/argos/current/argos/
lab push "$L" fw1 "$SRC/packaging/units/" /root/units/
lab push "$L" fw1 "$HERE/lab/services_node.py" /root/services_node.py
[ ! -d "$SRC/packaging/apparmor" ] || lab push "$L" fw1 "$SRC/packaging/apparmor/" /root/apparmor/
NODE="PYTHONPATH=/opt/argos/current python3 -P /root/services_node.py"
prepare() { # VM PACKAGES...
    local v=$1; shift
    on "$v" "ip route replace default via 10.0.2.2 dev mgmt0; rm -f /etc/resolv.conf; echo nameserver 10.0.2.3 >/etc/resolv.conf
        export DEBIAN_FRONTEND=noninteractive; { apt-get update -q && apt-get install -yq --no-install-recommends $*; } >/root/apt.log 2>&1 || { tail -5 /root/apt.log; exit 1; }
        ip route del default via 10.0.2.2 dev mgmt0"; }
on fw1 "systemctl mask \$($NODE units) >/dev/null 2>&1"
prepare fw1 chrony haproxy avahi-daemon snmpd lldpd nut-client nut-server nagios-nrpe-server monitoring-plugins-basic \
    prometheus-node-exporter zabbix-agent softflowd python3-cryptography >"$T/p1" 2>&1 & p1=$!
prepare isp chrony nagios-nrpe-plugin snmp lldpd nut-client nut-server >"$T/p2" 2>&1 & p2=$!
wait $p1; r1=$?; wait $p2; r2=$?
check "pacotes do Debian instalados" eval "cat $T/p1 $T/p2; [ $r1 = 0 ] && [ $r2 = 0 ]"
[ "$FAILS" = 0 ] || stop_here
check "nenhum serviço do Debian subiu sozinho" on fw1 "for u in chrony haproxy avahi-daemon snmpd lldpd nut-server nagios-nrpe-server prometheus-node-exporter zabbix-agent softflowd; do ! systemctl is-active \$u || exit 1; done"

# isp: its own authority, trusted by fw1 as the real ones are, so nothing in ARGOS is changed for the test.
on isp "ip addr add 1.1.1.1/32 dev lo; cd /root
  openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj '/CN=lab' -addext 'subjectAltName=DNS:ddns.example.net,DNS:api.telegram.org,DNS:www.example.org,IP:1.1.1.1' \
    -keyout key.pem -out crt.pem 2>/dev/null
  systemd-run -q --unit=web python3 /root/peer.py web
  printf 'local stratum 8\nallow\n' >/etc/chrony/chrony.conf; systemctl restart chrony
  echo 'configure lldp tx-interval 5' >/etc/lldpd.d/lab.conf; systemctl restart lldpd
  printf 'MODE=netserver\n' >/etc/nut/nut.conf; printf '[rack]\n driver = dummy-ups\n port = rack.dev\n mode = dummy-loop\n' >/etc/nut/ups.conf
  printf 'LISTEN 0.0.0.0 3493\n' >/etc/nut/upsd.conf; printf 'ups.status: OL\nbattery.charge: 100\nTIMER 2\n' >/etc/nut/rack.dev; chown root:nut /etc/nut/*
  systemd-tmpfiles --create /usr/lib/tmpfiles.d/nut-common-tmpfiles.conf; upsdrvctl start rack; systemctl restart nut-server; for n in 1 2 3 4 5; do upsc rack@localhost ups.status && exit; sleep 2; done; journalctl -n 20 --no-pager -u nut-server; exit 1" >"$T/isp" 2>&1 || cat "$T/isp"
check "a internet de mentira está no ar" within 20 on isp "curl -sk https://1.1.1.1/cdn-cgi/trace && upsc rack@localhost ups.status"
for f in crt key; do on isp "cat /root/$f.pem" | on client "cat >/root/$f.pem"; done
on client "systemd-run -q --unit=site python3 /root/peer.py site"
on isp "cat /root/crt.pem" | on fw1 "cat >/usr/local/share/ca-certificates/lab.crt; update-ca-certificates >/dev/null"
# fw1: what the wan and network modules leave, and a second inside network in a namespace.
ROUTES="ip route replace default via 10.10.1.1 dev wan0; ip route replace default via 10.10.1.1 dev wan0 table 101; ip route replace default via 10.10.2.1 dev wan1 table 102"
on fw1 "sysctl -qw net.ipv4.conf.all.rp_filter=2 net.ipv4.ip_forward=1; $ROUTES
  ip rule add pref 1301 oif wan0 lookup 101; ip rule add pref 1302 oif wan1 lookup 102
  printf '10.10.1.1 ddns.example.net\n10.10.1.1 api.telegram.org\n' >>/etc/hosts
  ip netns add visita; ip link add opt0 type veth peer name eth0 netns visita; ip addr add 192.168.60.1/24 dev opt0; ip link set opt0 up
  ip -n visita addr add 192.168.60.9/24 dev eth0; ip -n visita link set eth0 up; ip -n visita link set lo up; ip -n visita route add default via 192.168.60.1
  cp /root/units/*.service /etc/systemd/system/; systemctl daemon-reload; mkdir -p /run/argos /etc/argos
  if [ -f /root/apparmor/usr.sbin.chronyd ] && [ -f /etc/apparmor.d/usr.sbin.chronyd ]; then
    cat /root/apparmor/usr.sbin.chronyd >>/etc/apparmor.d/local/usr.sbin.chronyd; apparmor_parser -r /etc/apparmor.d/usr.sbin.chronyd; fi
  systemctl stop systemd-timesyncd 2>/dev/null; date -s '1 hour ago' >/dev/null"

# ---------- everything on ----------
state standalone g0
python3 "$T/make.py" "$T/config.json" && lab push "$L" fw1 "$T/config.json" /root/config.json
on fw1 "systemd-run -q --unit=drv -E PYTHONPATH=/opt/argos/current python3 -P /root/services_node.py run"
n=$FAILS
check "a configuração é aceita" within 60 applied 0
[ "$FAILS" = "$n" ] || { on fw1 "journalctl -u drv --no-pager | tail -20"; stop_here; }
ALL="chrony haproxy avahi snmpd nrpe node-exporter lldpd zabbix softflowd"
check "todos os serviços sobem" within 20 units $ALL
off() { on isp "date +%s" >"$T/a"; on fw1 "date +%s" >"$T/b"; echo "$(cat "$T/a") $(cat "$T/b")"; [ $(($(cat "$T/b") - $(cat "$T/a"))) -lt 4 ] && [ $(($(cat "$T/a") - $(cat "$T/b"))) -lt 4 ]; }
check "o relógio, uma hora errado, é acertado" within 60 off
check "a rede interna recebe a hora" within 60 on client "python3 /root/peer.py ntp 192.168.50.2"

check "Nagios: carga, disco, memória e processos respondem" basics
check "Nagios: link, IP externo e papel" within 40 eval 'says wan_connection_wan0 "no ar" && says wan_ip_wan0 10.10.1.2 && says lan_ip_lan0 192.168.50.2 && says ip_externo 8.8.8.1 && says ha_role "sem alta"'
check "Nagios: porta sem cabo é apontada" unplugged
check "Nagios: a mesma pergunta, de outro endereço, é recusada" eval 'says version ARGOS && no on isp "/usr/lib/nagios/plugins/check_nrpe -b 1.1.1.1 -H 10.10.1.2 -c check_version | grep ARGOS"'
check "Nagios: argumento de fora não é aceito" no on isp "/usr/lib/nagios/plugins/check_nrpe -H 10.10.1.2 -c check_ram -a x | grep '^OK: mem'"
check "Prometheus lê as métricas" on isp "curl -fsS http://10.10.1.2:9100/metrics | grep -q ^node_load1"
check "SNMP lê o tráfego, mas não os programas" on isp "snmpwalk -v2c -c leitura 10.10.1.2 .1.3.6.1.2.1.2.2.1.10 | grep -q Counter32 && ! snmpwalk -v2c -c leitura 10.10.1.2 .1.3.6.1.2.1.25.4 | grep -i string"
check "SNMP recusa outra origem" eval 'asks && no asks --clientaddr=1.1.1.1'
check "vizinho de rede aparece" within 40 on fw1 "lldpcli -f json0 show neighbors | grep -q isp"
check "e o firewall não se anuncia" on isp "sleep 5; ! lldpcli show neighbors | grep -q fw1"
zabbix() { on isp "python3 -c '
import socket, sys
s = socket.create_connection((\"10.10.1.2\", 10050), 5, (sys.argv[2], 0)); s.settimeout(8); s.sendall(sys.argv[1].encode() + b\"\\n\"); d = b\"\"
try:
    while (x := s.recv(4096)): d += x
except OSError: pass
print(d[13:].decode())' '$1' ${2:-10.10.1.1}" | tee /dev/stderr; }
check "Zabbix lê a versão e os links" eval 'zabbix argos.version | grep -q ARGOS && zabbix argos.ha_role | grep -q "sem alta" && zabbix system.uptime | grep -qE "^[0-9]+$"'
check "Zabbix: outra origem não recebe nada" eval '! zabbix argos.version 1.1.1.1 | grep ARGOS'
check "Zabbix: comando de fora não é aceito" eval '! zabbix "system.run[id]" | grep uid='
flows() { on isp "python3 -c '
import socket, struct
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind((\"\", 2055)); s.settimeout(20)
print(struct.unpack(\">H\", s.recv(4096)[:2])[0], \"NetFlow\")'" & local p=$!; sleep 2
    on client "ping -c3 192.168.50.2 >/dev/null"; on fw1 "softflowctl -c /run/argos-softflowd/ctl expire-all"; wait $p; }
check "o coletor recebe NetFlow versão 9" eval 'flows | tee /dev/stderr | grep -q "^9 NetFlow"'
hear() { on fw1 "ip netns exec visita python3 /root/peer.py mdns-hear 192.168.60.9" & local p=$!; sleep 3
    for _ in 1 2 3; do on client "python3 /root/peer.py mdns-ask 192.168.50.100"; sleep 2; done; wait $p; }
check "descoberta passa de uma rede para a outra" hear

echo "== balanceador"
site() { on isp "curl -fsS --max-time 8 --cacert /root/crt.pem --resolve $1:443:$2 https://$1/"; }
check "o site responde pelo link" within 20 site www.example.org 10.10.1.2
check "outro nome não entra" no site ddns.example.net 10.10.1.2
check "nem pelo outro link" no site www.example.org 10.10.2.2
check "porta simples também funciona" on isp "curl -fsS --max-time 8 http://10.10.1.2:8080/"
on client "systemctl stop site"
check "servidor parado vira aviso" within 30 warned "nenhum servidor responde"

echo "== DDNS"
check "o nome recebe o IP externo do link" within 60 updated_to 8.8.8.1 10.10.1.
check "com o usuário e a senha certos" on isp "grep nic/update /root/req.log | tail -1 | grep -q \"Basic \$(printf fw.example.org:senha-de-laboratorio | base64)\""
n=$(updates); sleep 20
check "sem mudança, nenhum pedido a mais" test "$(updates)" = "$n"
state standalone g1
check "troca de link: o nome muda, saindo pelo link novo" within 30 updated_to 8.8.4.2 10.10.2.
state backup g0; n=$(updates); sleep 12
check "o reserva não atualiza" test "$(updates)" = "$n"
state master g0
check "ao assumir, atualiza" within 30 updated_to 8.8.8.1 10.10.1.
on isp "echo badauth >/root/reply"; state master g1
check "senha recusada vira aviso" within 30 warned "senha recusados"
check "e o aviso chega ao Telegram" within 90 on isp "grep sendMessage /root/req.log | grep -q 'senha recusados'"
on isp "rm /root/reply"

echo "== cópia diária"
check "a cópia abre com a senha e é igual" within 90 on fw1 "$NODE unseal"

echo "== mudanças"
check "sem servir a hora, o relógio continua certo" eval 'configure ntp_server=false && within 60 on fw1 "chronyc tracking | tee /dev/stderr | grep -q \"Leap status *: Normal\"" && no on client "python3 /root/peer.py ntp 192.168.50.2" && no on fw1 "ss -Hlun sport = :123 | grep ."'
check "nobreak USB ausente não impede a configuração" eval 'configure "packages=[\"ups\"]" && within 20 units upsd && on fw1 "test -d /run/nut" && within 30 warned "nobreak não responde\|serviço argos-ups"'
stopped() { on fw1 "for u in haproxy avahi snmpd nrpe node-exporter lldpd zabbix softflowd; do ! systemctl is-active argos-\$u || exit 1; done; ! ss -Hltn | grep -E ':(5666|9100|443|8080|10050) '"; }
check "pacote removido: serviço para e porta fecha" stopped
n=$(on fw1 "wc -l </run/apply.log")
python3 "$T/make.py" "$T/config.json" 'ddns=[{"id": "x", "provider": "dyndns2", "hostname": "fw.example.org"}]' && lab push "$L" fw1 "$T/config.json" /root/config.json
check "DDNS sem servidor é recusado com explicação" within 30 on fw1 "test \$(wc -l </run/apply.log) -gt $n && tail -1 /run/apply.log | grep -q 'refused.*informe o servidor'"

echo "== certificado próprio"
quoted() { on isp "python3 -c 'import json; print(json.dumps(open(\"/root/$1.pem\").read()))'"; }
same() { on fw1 "openssl x509 -in /etc/argos/tls.crt -noout -subject; openssl x509 -in /etc/argos/tls.crt -noout -subject | grep -q 'CN *= *lab'"; }
on fw1 "openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 30 -subj /CN=argos -keyout /etc/argos/tls.key -out /etc/argos/tls.crt 2>/dev/null"
check "o certificado enviado passa a valer no painel" eval 'configure "panel_certificate=$(quoted crt)" "panel_key=$(quoted key)" && within 60 same'
check "tirado, ele sai (o ARGOS cria outro ao iniciar, e aqui ele não roda)" eval 'configure && within 60 on fw1 "! test -e /etc/argos/tls.crt && ! test -e /etc/argos/tls.key"'

echo "== o que ficou nos registros"
check "nenhuma senha" on fw1 "! { journalctl --no-pager; cat /run/events.log /run/status.json; } | grep -E 'senha-de-laboratorio|robo-de-laboratorio|frase de laboratorio|leitura'"
check "o AppArmor não barrou nada" on fw1 "! journalctl -k --no-pager | grep -E 'DENIED.*(chron|haproxy|avahi|lldp|snmp|nrpe|ups|zabbix|softflow)'"
check "nenhum serviço reiniciou por falha" on fw1 "! journalctl --no-pager | grep -E 'argos-(chrony|haproxy|avahi|snmpd|nrpe|node-exporter|lldpd|upsd|zabbix|softflowd)\.service: (Failed|Scheduled restart)'"

echo "== nobreak no fim: desliga"
check "nobreak de outro servidor é lido" eval 'configure "packages=[\"ups\"]" "ups_host=\"10.10.1.1\"" && within 30 on fw1 "python3 -c \"import json; u = json.load(open(\\\"/run/status.json\\\"))[\\\"ups\\\"]; print(u); assert u[\\\"connected\\\"] and u[\\\"charge\\\"] == 100\""'
on isp "printf 'ups.status: OB DISCHRG\nbattery.charge: 12\nTIMER 2\n' >/etc/nut/rack.dev"
gone() { ! on isp "ping -c1 -W1 10.10.1.2"; }
check "com 12% de bateria o firewall desliga" within 90 gone
check "e avisou antes" on isp "grep sendMessage /root/req.log | grep -q 'vai desligar'"

echo "$FAILS falha(s)"
[ "$FAILS" = 0 ]
