#!/bin/bash
# The whole system: installs the pair as a person would and uses it through the panel's API and from a computer behind it.
#   ARGOS_LAB_DIR=... ARGOS_LAB_LIMIT=3600 lab/lab.py turn int lab/test_all.sh int      PYTHON: interpreter with pycdlib. KEEP=1 leaves it up.
# PART: 1 (default) installs, uses and cuts cables; humano and humano2 are a person who does it wrong, energia cuts the power during imports and updates; publicada updates a pair from the version OLD by the button; 2 is attack, bad luck and load; small measures one firewall with FW_MEM MB; mixed starts with the pair in version OLD and updates one at a time; import brings an invented pfSense backup to a single firewall, pair to two, ui opens the panel, crowd slows both links, solo starts with one firewall.
set -u
L=${1:?lab name}; ROOT=$(cd "$(dirname "$0")/.." && pwd); T=$(mktemp -d); FAILS=0; PART=${PART:-1}
[ "$PART" = 2 ] && export ARGOS_LAB_MEM=${ARGOS_LAB_MEM:-1024}
lab() { "${PYTHON:-python3}" "$ROOT/lab/lab.py" "$@"; }
finish() { rm -rf "$T"; [ -n "${KEEP:-}" ] || lab down "$L"; }
trap finish EXIT
ok() { if [ "$1" = 0 ]; then echo "PASS $2"; else echo "FAIL $2"; FAILS=$((FAILS + 1)); fi; }
phase() { echo "== $* ($(date +%T))"; lab ssh "$L" client "python3 /root/all_client.py $(printf '%q ' "$@")" || FAILS=$((FAILS + 1)); }
KEY="ssh -n -i /root/id_lab -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=4 -o BatchMode=yes"
fw() { lab ssh "$L" client "$KEY root@192.168.50.$(($1 + 1)) $(printf %q "$2")"; }
isp() { lab ssh "$L" isp "$@"; }

to_client() { "${PYTHON:-python3}" -c 'import sys; sys.path.insert(0, "'"$ROOT"'/lab"); import lab; print(*lab.ssh_args(lab.port(sys.argv[1], "client")))' "$L"; }
screen() {                                           # [VAR=VALUE] FILE [ARGS]: the panel in a browser of this computer, through the client
    local var=X=; case $1 in *=*) var=$1; shift;; esac
    ssh -N -L 127.0.0.1:18443:192.168.50.1:8443 $(to_client) root@127.0.0.1 & local tunnel=$!; sleep 3
    env REAL=https://127.0.0.1:18443 PASSWORD=senha-de-laboratorio VERBOSE=1 "$var" node "$ROOT/$1" "${@:2}" || FAILS=$((FAILS + 1))
    kill $tunnel
}

if [ "$PART" = small ] || [ "$PART" = diag1 ]; then ARGOS_LAB_MEM=${FW_MEM:-512} lab up "$L" fw1 && lab up "$L" client isp || exit 2
else lab up "$L" fw1 fw2 client isp || exit 2; fi
mkdir "$T/push"
tar -czf "$T/push/argos.tar.gz" -C "$ROOT" --exclude .git --exclude __pycache__ --exclude .pytest_cache --transform 's,^\.,argos-main,' .
cp "$ROOT/install.sh" "$T/push/"
if [ "$PART" = energia ] || [ "$PART" = publicada ]; then     # signed releases of this same code
    ssh-keygen -q -t ed25519 -N '' -f "$T/key"
    ours() { # tree: it trusts the key made here and asks this lab for updates
        echo "argos namespaces=\"argos-release\" $(cat "$T/key.pub")" >"$1/packaging/update/allowed_signers"
        sed -i 's#^API = .*#API = "http://127.0.0.1:9900/latest.json"#; s#^DOWNLOAD = .*#DOWNLOAD = "http://127.0.0.1:9900"#' "$1/argos/updater.py"; }
    mkdir "$T/repo"; tar -xzf "$T/push/argos.tar.gz" -C "$T/repo" --strip-components 1; ours "$T/repo"; first=$T/repo
    if [ "$PART" = publicada ]; then first=$T/old; mkdir "$first"; git -C "$ROOT" archive "${OLD:-v0.2.2}" | tar -x -C "$first" && ours "$first" || exit 2; fi
    tar -czf "$T/push/argos.tar.gz" -C "$first" --transform 's,^\.,argos-main,' .
    git -C "$T/repo" init -qb main
    for v in $(seq 1 7); do
        sed -i "s/^__version__ = .*/__version__ = \"90.0.$v\"/" "$T/repo/argos/__init__.py"
        git -C "$T/repo" add -A && git -C "$T/repo" -c user.name=lab -c user.email=lab@example.com commit -qm "$v" &&
            ARGOS_RELEASE_KEY=$T/key bash "$T/repo/packaging/release.sh" build "90.0.$v" "$T/push" || exit 2
    done
fi
if [ "$PART" = mixed ]; then                         # the pair starts in the published version; the tree is the next one
    mv "$T/push/argos.tar.gz" "$T/push/new.tar.gz"; mkdir "$T/new"; tar -xzf "$T/push/new.tar.gz" -C "$T/new"
    sed -i 's/^__version__ = .*/__version__ = "9.9.9"/' "$T"/new/argos-main/argos/__init__.py; tar -czf "$T/push/new.tar.gz" -C "$T/new" argos-main
    git -C "$ROOT" archive --prefix=argos-main/ -o "$T/push/argos.tar.gz" "${OLD:-v0.2.2}" || exit 2
fi
sed -n '/^cat >"\$TMP\/push\/drive.py"/,/^PY$/p' "$ROOT/lab/test_install.sh" | sed '1d;$d' >"$T/push/drive.py"
cat >"$T/push/answers.json" <<'J'
{"site_name": "Cartorio de Teste", "state": "SP", "class": 3,
 "wans": [{"device": "wan0", "name": "Fibra", "mode": "static", "address": "10.10.1.2/24", "gateway": "10.10.1.1"},
          {"device": "wan1", "name": "Reserva", "mode": "dhcp"}],
 "lan": {"device": "lan0", "address": "192.168.50.2/24"}, "sync": {"device": "sync0", "address": "172.31.0.1/30"},
 "ha": {"enabled": true, "peer_lan": "192.168.50.3/24", "lan_vip": "192.168.50.1/24", "peer_sync": "172.31.0.2/30",
        "wans": [{"peer_address": "10.10.1.3/24", "vip": "10.10.1.4/24"}]},
 "dhcp": {"enabled": true, "start": "192.168.50.110", "end": "192.168.50.200"}, "filter": {"mode": "deny"},
 "admin": {"username": "admin", "password": "senha-de-laboratorio"}}
J
lab push "$L" client "$ARGOS_LAB_DIR/id_lab" /root/id_lab
lab push "$L" client "$ROOT/lab/all_client.py" /root/all_client.py; lab push "$L" client "$ROOT/lab/diagnosis_client.py" /root/diagnosis_client.py
lab ssh "$L" client 'ip link set lan0 promisc on; ip netns add pc2; ip link add m1 link lan0 address 02:00:00:00:01:01 type macvlan mode bridge; ip link set m1 netns pc2
    ip -n pc2 link set lo up; ip -n pc2 addr add 192.168.50.101/24 dev m1; ip -n pc2 link set m1 up; ip -n pc2 route add default via 192.168.50.1'

# ---------- the internet: two providers, names, web, long downloads ----------
isp 'cat >/root/isp.py' <<'P'
import socket, struct, threading, time
def hello(c, who): c.sendall((who[0] + "\n").encode())
def stream(c, who):
    n = 0
    while True: c.sendall(struct.pack("!Q", n) + b"x" * 1016); n += 1; time.sleep(0.01)
def flood(c, who):
    while True: c.sendall(b"x" * 65536)
def run(port, what):
    def one(c, who):
        try: what(c, who)
        except OSError: pass
        finally: c.close()
    s = socket.create_server(("", port))
    while True: threading.Thread(target=one, args=s.accept(), daemon=True).start()
for port, what in ((80, hello), (443, hello), (8443, hello), (9000, stream), (9001, flood)):
    threading.Thread(target=run, args=(port, what)).start()
P
isp 'for a in 1.1.1.1 8.8.8.8 9.9.9.9 203.0.113.80 203.0.113.81; do ip addr add $a/32 dev lo; done
  systemd-run -q --unit=isp python3 /root/isp.py
  systemd-run -q --unit=names dnsmasq -k --conf-file=/dev/null --no-resolv --no-hosts --port=53 --address=/#/203.0.113.80 --user=root \
    --interface=wan1 --dhcp-range=10.10.2.50,10.10.2.60,255.255.255.0,1h --dhcp-option=3,10.10.2.1 --interface=wan0 --interface=lo --bind-dynamic
  sleep 1; systemctl is-active isp names' >/dev/null; ok $? "provedores de teste no ar"

# ---------- install ----------
for n in fw1 $([ "$PART" = small ] || [ "$PART" = diag1 ] || echo fw2); do
    lab push "$L" $n "$T/push/" /root/push/
    lab ssh "$L" $n "ip route add default via 10.0.2.2 dev mgmt0; rm -f /etc/resolv.conf; echo nameserver 10.0.2.3 >/etc/resolv.conf
        apt-get update -q >/root/apt.log 2>&1; DEBIAN_FRONTEND=noninteractive apt-get install -yq --no-install-recommends wireguard-tools qrencode tcpdump >>/root/apt.log 2>&1; command -v wg >/dev/null"; ok $? "$n: pacotes da VPN baixados"
done
wait_install() { fw "$1" 'for i in $(seq 200); do test -e /root/inst.rc && break; sleep 1; done; tail -12 /root/inst.log; exit $(cat /root/inst.rc)'; }
if [ "$PART" = import ]; then
    sed -i 's/"ha": {"enabled": true/"ha": {"enabled": false/; s,192.168.50.2/24,192.168.50.1/24,' "$T/push/answers.json"; lab push "$L" fw1 "$T/push/" /root/push/
    lab ssh "$L" fw1 "systemd-run -q sh -c 'umask 077; bash /root/push/install.sh --source /root/push/argos.tar.gz --answers /root/push/answers.json >/root/inst.log 2>&1'"
    lab ssh "$L" client 'for i in $(seq 120); do curl -ksf -m 3 -o /dev/null https://192.168.50.1:8443/api/session && exit; sleep 1; done; exit 1'; ok $? "firewall sozinho no ar"
    phase import
    isp 'timeout 4 python3 -c "import socket; print(socket.create_connection((\"10.10.1.2\", 8080), 3).recv(50))"' | grep -q "cliente viu 10.10.1.1"; ok $? "o redirecionamento importado funciona de fora"
    echo "== $FAILS falha(s)"; [ "$FAILS" = 0 ]; exit
fi
if [ "$PART" = small ]; then                         # the packages come before, while the machine still reaches Debian
    lab ssh "$L" fw1 "echo 'deb http://deb.debian.org/debian trixie-backports main' >/etc/apt/sources.list.d/argos-backports.list; systemctl mask suricata.service 2>/dev/null
        apt-get update -q >/dev/null; DEBIAN_FRONTEND=noninteractive apt-get install -yq --no-install-recommends suricata/trixie-backports >/root/apt2.log 2>&1; command -v suricata >/dev/null"; ok $? "detecção de intrusão baixada"
    isp 'mkdir -p /srv/www; cd /srv/www; ip route add default via 10.0.2.2 dev mgmt0 2>/dev/null
        echo 1 >/proc/sys/net/ipv4/ip_forward; nft "add table ip out; add chain ip out p { type nat hook postrouting priority 100; }; add rule ip out p oifname mgmt0 masquerade"
        names=$(tr "\0" " " </proc/$(systemctl show -P MainPID names)/cmdline); systemctl stop names; sleep 1
        systemd-run -q --unit=names2 $names --server=/emergingthreats.net/10.0.2.3 --log-queries
        python3 -c "
for n, name in (200000, \"big\"), (1000000, \"huge\"):
    open(name + \".txt\", \"w\").writelines(f\"host{i:07d}.blocked{i % 977}.example\\n\" for i in range(n))"
        ip addr add 203.0.113.82/32 dev lo; systemd-run -q --unit=www --working-directory=/srv/www python3 -m http.server --bind 203.0.113.82 8088; ls -l /srv/www; sleep 1; dig +short @127.0.0.1 rules.emergingthreats.net | grep -v 203.0.113.80'; ok $? "listas e regras prontas"
fi
if [ "$PART" = solo ] || [ "$PART" = small ] || [ "$PART" = diag1 ]; then   # one firewall, no SYNC card; the second one comes later
    sed -i 's/"ha": {"enabled": true/"ha": {"enabled": false/; s,192.168.50.2/24,192.168.50.1/24,; s/, "sync": {[^}]*}//' "$T/push/answers.json"; lab push "$L" fw1 "$T/push/" /root/push/
fi
start=$SECONDS
lab ssh "$L" fw1 "systemd-run -q sh -c 'umask 077; bash /root/push/install.sh --source /root/push/argos.tar.gz --answers /root/push/answers.json >/root/inst.log 2>&1; echo \$? >/root/inst.rc'"
[ "$PART" != solo ] && [ "$PART" != small ] && [ "$PART" != diag1 ] || fw() { lab ssh "$L" "fw$1" "$2"; }      # alone, it has the address the pair would share
wait_install 1 >"$T/out" 2>&1; r=$?; ok $r "instala o firewall 1 com as respostas"; [ $r = 0 ] || { cat "$T/out"; exit 1; }
echo "MEASURED instalação do firewall 1: $((SECONDS - start)) s"
own_addresses() { [ "$(lab ssh "$L" client "$KEY root@192.168.50.$1 cat /proc/sys/net/ipv4/conf/all/arp_ignore")" = 1 ]; ok $? "cada placa responde só pelos seus endereços"; }
case $PART in small|solo|diag1) own_addresses 1 ;; publicada|mixed) ;; *) own_addresses 2 ;; esac      # 0.2.2 did not have it: there, after the update
if [ "$PART" = small ]; then phase small; echo "== $FAILS falha(s)"; [ "$FAILS" = 0 ]; exit; fi
if [ "$PART" = diag1 ]; then                         # the self-diagnosis, one firewall: DIAG=... picks the phases
    for p in ${DIAG:-start changing truth causes network links fixes heals names cost absent insists}; do
        [ "$p" = links ] || { phase diag ${p/:/ }; continue; }
        lab link "$L" fw1 wan0 off; phase diag link link.down "cabo está desconectado"; lab link "$L" fw1 wan0 on; phase diag fine
        isp 'nft "add table ip stop; add chain ip stop i { type filter hook input priority 0; }; add rule ip stop i iifname wan0 ip daddr 1.1.1.1 drop"'
        phase diag link link.down "Testar com"; isp 'nft delete table ip stop'; phase diag fine
        isp 'nft "add table ip stop; add chain ip stop i { type filter hook input priority 0; }; add rule ip stop i iifname wan0 ip daddr != 10.10.1.1 drop"'
        phase diag link link.down "problema é da operadora"; isp 'nft delete table ip stop'; phase diag fine
        isp 'ip link set wan0 down; ip link set wan1 down'; phase diag link internet.down ""; isp 'ip link set wan0 up; ip link set wan1 up'; phase diag fine
    done
    echo "== $FAILS falha(s)"; [ "$FAILS" = 0 ]; exit
fi
swap() { lab cable "$L" fw1 "$1" "$2"; lab cable "$L" fw1 "$2" "$1"; }
if [ "$PART" = solo ]; then
    phase filter
    for pair in "lan0 wan0" "lan0 wan1" "wan0 wan1"; do        # nobody takes over: what matters is that it comes back
        set -- $pair; swap $1 $2; sleep 25; lab cable "$L" fw1 $1 $1; lab cable "$L" fw1 $2 $2; sleep 25
        phase broken "um firewall: cabos $1 e $2 de volta"
    done
    for pair in "wan1 lan0" "wan1 wan0" "sync0 lan0"; do
        set -- $pair; lab cable "$L" fw1 $1 $2; sleep 25; phase broken "um firewall: $1 no mesmo switch de $2"; lab cable "$L" fw1 $1 $1; sleep 25
        phase broken "um firewall: $1 de volta ao seu switch"
    done
    phase solo; phase extra; screen STEP=grow tests/ui/pair.mjs
fi
code=$(lab ssh "$L" client 'python3 - <<P
import json, ssl, urllib.request as u, http.cookiejar as c, time
o = u.build_opener(u.HTTPSHandler(context=ssl._create_unverified_context()), u.HTTPCookieProcessor(c.CookieJar()))
B, H = "https://192.168.50.1:8443", {"X-Argos": "1", "Content-Type": "application/json"}
for _ in range(60):
    try: o.open(u.Request(B + "/api/login", json.dumps(dict(username="admin", password="senha-de-laboratorio")).encode(), H), timeout=5); break
    except OSError: time.sleep(1)
d = json.load(o.open(B + "/api/ha/token")); print(d.get("token") or d["code"])
P')
second=172.31.0.2; [ "$PART" != solo ] || second=172.31.255.2     # what the panel suggests
lab ssh "$L" fw2 "systemd-run -q sh -c $(printf %q "python3 /root/push/drive.py '2|sync0|$second/30||$code' 'cat /root/push/install.sh | bash -s -- --source /root/push/argos.tar.gz' >/root/inst.log 2>&1; echo \$? >/root/inst.rc")"
wait_install 2 >"$T/out" 2>&1; r=$?; ok $r "o firewall 2 entra com o código"; [ $r = 0 ] || { cat "$T/out"; exit 1; }

if [ "$PART" = solo ]; then
    fw() { lab ssh "$L" client "$KEY root@192.168.50.$(($1 + 1)) $(printf %q "$2")"; }
    phase role 1 master; phase role 2 backup; phase state; phase leave
    lab kill "$L" fw1; phase role 2 master; phase link 10.10.1
    screen STEP=alone tests/ui/pair.mjs; phase alone
    echo "== $FAILS falha(s)"; [ "$FAILS" = 0 ]; exit
fi
if [ "$PART" = pair ]; then
    phase role 1 master; phase import_pair; phase state
    lab kill "$L" fw1; phase role 2 master; phase broken "importado, firewall 1 desligado"
    echo "== $FAILS falha(s)"; [ "$FAILS" = 0 ]; exit
fi
if [ "$PART" = diag ]; then                          # the self-diagnosis, two firewalls
    phase role 1 master; phase diag start; phase diag pair; phase diag changing; phase diag heals 2; phase diag heals 1
    fw 1 "systemctl stop argos-unbound"; sleep 40; lab kill "$L" fw1; phase role 2 master; phase diag lonely; lab up "$L" fw1 >/dev/null 2>&1; phase role 1 master; phase role 2 backup; phase diag fine 240; phase diag pair
    lab link "$L" fw1 sync0 off; phase diag lonely; lab link "$L" fw1 sync0 on; phase diag fine 240
    echo "== $FAILS falha(s)"; [ "$FAILS" = 0 ]; exit
fi
if [ "$PART" = mixed ]; then
    phase role 1 master; phase filter; phase role 2 backup
    to() { # firewall, tarball, words: one firewall changes version while the office works
        echo "== $3 ($(date +%T))"; fw $1 "rm -f /root/up.rc; systemd-run -q sh -c 'umask 077; bash /root/push/install.sh --source /root/push/$2 >/root/up.log 2>&1; echo \$? >/root/up.rc'"
        phase one_gateway "$3" 75
        fw $1 'cat /root/up.rc; grep -h ^__version__ /opt/argos/current/argos/__init__.py; tail -2 /root/up.log' | tee "$T/up"; [ "$(head -1 "$T/up")" = 0 ]; ok $? "$3: a troca terminou"; }
    reboots() { echo "== $1"; lab kill "$L" fw1; phase role 2 master; lab up "$L" fw1 >/dev/null 2>&1 & phase one_gateway "$1" 120; wait; phase role 1 master; phase role 2 backup; }
    to 2 new.tar.gz "só o reserva na versão nova"; reboots "o principal, na antiga, cai e volta"
    to 2 argos.tar.gz "o reserva volta para a antiga"
    to 1 new.tar.gz "só o principal na versão nova"; reboots "o principal, na nova, cai e volta"; own_addresses 2
    to 2 new.tar.gz "os dois na versão nova"
    to 1 argos.tar.gz "o principal volta para a antiga"
    phase role 1 master; phase role 2 backup
    echo "== $FAILS falha(s)"; [ "$FAILS" = 0 ]; exit
fi
if [ "$PART" = crowd ]; then                         # both providers crowded: slow and losing, but answering
    phase role 1 master; phase filter
    turns() { for n in 1 2; do fw $n "journalctl -b -u argos-keepalived -o cat --no-pager | grep -c 'Entering'"; done | paste -sd' '; }
    before=$(turns)
    for w in wan0 wan1; do isp "tc qdisc add dev $w root netem delay 600ms 500ms loss 35%"; done
    sleep 100; after=$(turns)
    [ "$before" = "$after" ]; ok $? "links lotados por 100 s: o comando não troca de firewall ($before; $after)"
    phase events caiu; phase role 1 master
    for w in wan0 wan1; do isp "tc qdisc del dev $w root"; done; phase link 10.10.      # by either link, the internet is back at once
    phase link 10.10.1 330; phase state                  # a link that fell many times waits up to 5 minutes (HOLD_MAX_S)
    echo "== $FAILS falha(s)"; [ "$FAILS" = 0 ]; exit
fi
if [ "$PART" = ui ]; then                            # the panel in a browser of this computer, through the client
    phase role 1 master; phase filter; phase devices
    screen tests/ui/screens.mjs real; screen CUT="ssh $(to_client) root@127.0.0.1 'ip link set lan0 down; sleep 12; ip link set lan0 up; ip route replace default via 192.168.50.1'" tests/ui/real.mjs
    phase protocols
    fw 1 'grep -h "^dhcp-option=tag:lan,160," -r /etc/argos/rendered; journalctl -u argos -p warning -o cat | tail -20'
    echo "== $FAILS falha(s)"; [ "$FAILS" = 0 ]; exit
fi
on() { VBoxManage list runningvms | grep "\"argoslab-$L-$1\"" >/dev/null; }
up() { # the installed firewall closes the port that `up` waits for, and another lab may hold its lock: what counts is that the machine runs
    local i; for i in $(seq 20); do timeout 15 "${PYTHON:-python3}" "$ROOT/lab/lab.py" up "$L" "$1" >"$T/up.$1" 2>&1; on "$1" && return; sleep 3; done
    cat "$T/up.$1"; echo "FAIL laboratório: $1 não ligou de novo, a rodada para aqui"; exit 2; }
off() { on "$1" || { echo "FAIL laboratório: $1 já estava desligado antes do corte"; exit 2; }; lab kill "$L" "$1"; }
cut() { # what, seconds after the click, firewalls that lose power
    local x; echo "== $1: energia cai $2 s depois do clique ($3)"
    lab ssh "$L" client "systemctl stop cut 2>/dev/null; rm -f /root/antes.json; systemd-run -q --collect --unit=cut python3 /root/all_client.py cut $1; for i in \$(seq 100); do test -s /root/antes.json && exit; sleep 0.1; done"
    sleep "$2"; for x in $3; do on "$x" || { echo "FAIL laboratório: $x já estava desligado antes do corte"; exit 2; }; done; for x in $3; do off "$x" & done; wait; for x in $3; do up "$x"; done; phase sane "$1, corte em $2 s ($3)"
}
if [ "$PART" = humano ]; then                        # a person who presses the wrong thing at the worst moment
    phase role 1 master; phase filter; phase wrong_files
    lab kill "$L" fw2; sleep 5; phase lockout; up fw2; phase role 2 backup; phase both; phase state
    for d in 0 0.4 1 2 4; do cut aplicar $d "fw1 fw2"; done
    for d in 0.2 1.5 3; do cut confirmar $d "fw1 fw2"; done
    for d in 0 0.7 2 5; do cut restaurar $d "fw1 fw2"; done
    for d in 0.5 2; do cut importar $d "fw1 fw2"; done
    cut aplicar 1 fw1; phase role 1 master; phase state
    echo "== $FAILS falha(s)"; [ "$FAILS" = 0 ]; exit
fi
if [ "$PART" = espera ]; then                        # the LAN address changed and not confirmed yet, with computers on the network
    phase role 1 master; phase filter; phase role 2 backup
    for kind in "mesma faixa" "outra faixa" "outra faixa com o IP virtual"; do
        lab ssh "$L" client 'systemctl stop stream 2>/dev/null; rm -f /tmp/gap; systemd-run -q --collect --unit=stream python3 /root/all_client.py stream; sleep 4'
        phase waiting "$kind"
        for n in 1 2; do echo "  acontecimentos do firewall $n:"; fw $n "python3 -c 'import sqlite3, time; [print(\"    \", time.strftime(\"%T\", time.gmtime(t)), m) for t, m in sqlite3.connect(\"file:/var/lib/argos/argos.db?mode=ro\", uri=True).execute(\"select ts, message from events order by ts desc limit 12\")]'"; done
    done
    echo "== $FAILS falha(s)"; [ "$FAILS" = 0 ]; exit
fi
if [ "$PART" = energia ] || [ "$PART" = publicada ]; then     # the power cut in the middle of an import and of an update
    phase role 1 master; phase filter; phase role 2 backup
    if [ "$PART" = energia ] && [ -z "${SOLO:-}" ]; then
    for d in ${CUTS:-0.5 0.3 0.5 0.8 0.5 1.2 0.4 0.6}; do cut importar $d "fw1 fw2"; done
    echo "== o certificado do firewall 2 volta vazio, como um corte deixa"
    fw 2 'truncate -s 0 /etc/argos/tls.crt /etc/argos/tls.key; sync'; off fw2; up fw2; phase role 2 backup; phase sane "certificado vazio" 0
    fw 2 'openssl x509 -in /etc/argos/tls.crt -noout -subject; journalctl -b -u argos -o cat --no-pager | grep -i certificado'
    fi
    current() { fw $1 'basename $(readlink /opt/argos/current)'; }
    quiet() { fw $1 'for i in $(seq 200); do test -e /etc/systemd/system/argos-update.service || exit 0; sleep 2; done; exit 1'; }
    look() { fw $1 'cut -c1-900 /var/lib/argos/update/job.json; echo; find /etc/systemd/system /etc/apparmor.d /opt/argos/current/argos -name "*argos*" -type f -size 0
        for u in argos argos-firewall argos-keepalived argos-unbound argos-update; do echo "$u $(systemctl is-active $u)"; done
        journalctl --namespace="*" -b --no-pager -o short-precise -u argos -u argos-update | cut -c1-400 | tail -60'; }
    for n in 1 2; do     # the releases, on each firewall, there again after a power cut
        fw $n 'mkdir -p /root/www; printf "[Service]\nExecStart=/usr/bin/python3 -m http.server 9900 --bind 127.0.0.1 --directory /root/www\n[Install]\nWantedBy=multi-user.target\n" >/etc/systemd/system/loja.service; systemctl daemon-reload; systemctl enable -q --now loja'
    done
    offer() { # version
        local k x; for x in "" .sig; do lab push "$L" client "$T/push/argos-$1.tar.gz$x" "/root/argos-$1.tar.gz$x"; done
        for k in 1 2; do fw $k "mkdir -p /root/www/v$1; echo '{\"tag_name\": \"v$1\", \"body\": \"notas\", \"assets\": [{\"name\": \"argos-$1.tar.gz\"}, {\"name\": \"argos-$1.tar.gz.sig\"}]}' >/root/www/latest.json"
            lab ssh "$L" client "for x in '' .sig; do scp -q $(echo "$KEY" | sed 's/^ssh -n //') /root/argos-$1.tar.gz\$x root@192.168.50.$((k + 1)):/root/www/v$1/; done"; fw $k sync; done
    }
    settled() { # seconds to wait for both in one version, with no helper at work
        local i; for i in $(seq $(($1 / 10))); do sleep 10; a=$(current 1) b=$(current 2)
            [ -n "$a" ] && [ "$a" = "$b" ] && quiet 1 && quiet 2 && [ "$(current 1) $(current 2)" = "$a $a" ] && return; done; return 1; }
    if [ "$PART" = publicada ]; then     # the published updater takes the pair to this code, by the button
        site() { fw 1 "grep -o '\"site_name\": *\"[^\"]*\"' /etc/argos/config.json"; }
        was=$(current 1); name=$(site); offer 90.0.1; phase update 90.0.1; settled 900; [ "$was $a $b" = "$(o=${OLD:-v0.2.2}; echo "${o#v}") 90.0.1 90.0.1" ]; ok $? "a versão publicada atualiza os dois ($was, agora $a e $b)"
        own_addresses 2
        [ "$name" ] && [ "$(site)" = "$name" ]; ok $? "a configuração continua ($name)"
        phase role 1 master; phase role 2 backup; phase sane "depois de atualizar" 0; phase state; [ "$FAILS" = 0 ] || { look 1; look 2; }
        echo "== $FAILS falha(s)"; [ "$FAILS" = 0 ]; exit
    fi
    n=0; [ -n "${SOLO:-}" ] || for c in "2 4" "1 4" "1 9"; do     # by the panel: the firewall that loses power, seconds after its helper starts
        set -- $c; n=$((n + 1)); v=90.0.$n; echo "== pelo painel para a $v: o firewall $1 perde a energia em $2 s ($(date +%T))"
        offer $v; phase update $v
        for i in $(seq 300); do fw $1 'test -e /etc/systemd/system/argos-update.service' 2>/dev/null && break; sleep 1; done
        sleep $2; off fw$1; up fw$1; sleep 60; before=$FAILS
        settled 600; ok $? "pelo painel, corte no $1 em $2 s: os dois ficam na mesma versão ($a e $b)"
        phase role 1 master; phase role 2 backup; phase state
        if [ "$a" != "$v" ]; then     # taken back: the person presses the button again
            phase update $v; for i in $(seq 40); do sleep 10; [ "$(current 1) $(current 2)" = "$v $v" ] && break; done
            settled 200; [ "$a $b" = "$v $v" ]; ok $? "pelo painel, corte no $1 em $2 s: apertar de novo atualiza os dois ($a e $b)"; phase role 1 master
        fi
        [ "$FAILS" = "$before" ] || { look 1; look 2; }
    done
    for d in 1 8 14 25; do                           # the helper alone; SOLO=1 runs only this
        n=$((n + 1)); v=90.0.$n; old=$(current 1); before=$FAILS; echo "== atualização para a $v: energia cai em $d s ($(date +%T))"
        offer $v; fw 1 "cp /root/www/v$v/* /var/lib/argos/update/; sync; cd /; PYTHONPATH=/opt/argos/current python3 -P -c 'from argos import updater; updater.launch(\"install\", \"$v\")'"; ok $? "a atualização começa"
        sleep $d; off fw1; up fw1; for i in $(seq 60); do fw 1 true 2>/dev/null && break; sleep 2; done
        quiet 1; ok $? "corte em $d s: a atualização termina ou desfaz sozinha"
        now=$(current 1); [ -n "$now" ] && { [ "$now" = "$v" ] || [ "$now" = "$old" ]; }; ok $? "corte em $d s: fica uma versão inteira (era $old, ficou $now)"
        fw 1 "systemctl is-active -q argos argos-firewall argos-keepalived"; ok $? "corte em $d s: serviços no ar"
        phase role 1 master; phase sane "atualização cortada em $d s" 0 $([ "$now" = "$(current 2)" ] && echo 1 || echo 0); [ "$FAILS" = "$before" ] || look 1
    done
    echo "== $FAILS falha(s)"; [ "$FAILS" = 0 ]; exit
fi
if [ "$PART" = humano2 ]; then                       # cables in the wrong card
    phase role 1 master; phase filter
    phase role 2 backup
    for pair in "lan0 wan0" "wan0 wan1" "lan0 sync0" "lan0 wan1" "wan0 sync0" "wan1 sync0"; do
        set -- $pair; echo "== cabos trocados no firewall 1: $1 e $2"; swap $1 $2; sleep 25
        phase broken "cabos $1 e $2 trocados"; lab cable "$L" fw1 $1 $1; lab cable "$L" fw1 $2 $2
        phase role 1 master; phase sane "cabos $1 e $2 de volta" 0
    done
    for pair in "sync0 lan0" "wan1 lan0" "wan1 wan0"; do       # the switch of another network, in both firewalls
        set -- $pair; for n in fw1 fw2; do lab cable "$L" $n $1 $2; done; sleep 25
        phase broken "$1 no mesmo switch de $2, nos dois"; for n in fw1 fw2; do lab cable "$L" $n $1 $1; done
        phase role 1 master; phase sane "$1 de volta ao seu switch" 0
    done; phase state
    echo "== $FAILS falha(s)"; [ "$FAILS" = 0 ]; exit
fi
if [ "$PART" = 2 ]; then
    phase role 1 master; phase locked; phase pause; sleep 12  # the addresses and the pause go to the other firewall every 5 s
    lab kill "$L" fw1; phase role 2 master; phase pause_held "firewall 1 desligado"; phase still_locked "firewall 1 desligado"
    lab up "$L" fw1 >/dev/null 2>&1; phase role 1 master; phase still_locked "firewall 1 de volta"
    phase restore; phase daily_copy; phase hostile; sleep 60

    isp 'tc qdisc add dev wan0 root netem loss 60%'; phase link 10.10.2; isp 'tc qdisc del dev wan0 root'; phase link 10.10.1; phase events caiu

    fw 1 'dd if=/dev/zero of=/var/enche bs=1M 2>/dev/null; dd if=/dev/zero of=/var/enche2 bs=1k 2>/dev/null; df -h /var | tail -1'
    phase broken "disco cheio"; phase full; fw 1 'rm -f /var/enche /var/enche2'; phase after "disco liberado"

    fw 1 'date -s "-400 days"'; phase broken "relógio 400 dias atrasado"
    fw 1 'date -s "+800 days"'; phase broken "relógio 400 dias adiantado"
    fw 1 'date -s "-400 days"'; phase after "relógio certo"

    names=$(isp 'tr "\0" " " </proc/$(systemctl show -P MainPID names)/cmdline')
    isp 'systemctl stop names'; phase broken "DNS do provedor fora"
    isp "systemd-run -q --unit=names2 $names"; phase after "DNS de volta"

    isp 'ip addr add 203.0.113.82/32 dev lo; mkdir -p /srv/www; cd /srv/www; python3 -c "
for i in range(200000): print(f\"host{i:06d}.blocked{i%977}.example\")" >big.txt
        systemctl stop isp; sed "s/((\"\", port))/((\"203.0.113.80\", port))/" /root/isp.py >/root/isp80.py; sed s/203.0.113.80/203.0.113.81/ /root/isp80.py >/root/isp81.py
        systemd-run -q --unit=isp80 python3 /root/isp80.py; systemd-run -q --unit=isp81 python3 /root/isp81.py
        systemd-run -q --unit=www --working-directory=/srv/www python3 -m http.server --bind 203.0.113.82 80'
    phase biglist; phase flood 100000; phase state

    lab kill "$L" fw1; lab kill "$L" fw2; echo "== queda de energia nos dois"
    lab up "$L" fw1 >/dev/null 2>&1; lab up "$L" fw2 >/dev/null 2>&1
    phase role 1 master; phase broken "energia de volta"; phase after "energia de volta"; phase state
    echo "== $FAILS falha(s)"; [ "$FAILS" = 0 ]; exit
fi

# ---------- use ----------
phase role 1 master; phase role 2 backup
phase api; phase filter; phase firewall
isp 'timeout 4 python3 -c "import socket; print(socket.create_connection((\"10.10.1.4\", 8080), 3).recv(50))"' | grep -q "cliente viu 10.10.1.1"; ok $? "o redirecionamento funciona de fora, com o endereço real de quem chega"
open=$(isp 'python3 - <<P
import socket
for a in "10.10.1.2", "10.10.1.3", "10.10.1.4":
    for p in 22, 53, 80, 179, 443, 853, 1812, 3780, 5000, 5666, 8000, 8053, 8081, 8443, 9100:
        try: socket.create_connection((a, p), 0.4).close(); print(a, p)
        except OSError: pass
P'); [ -z "$open" ]; ok $? "nada aberto do lado da internet $open"
phase devices; phase more; phase names; phase state

stream() { lab ssh "$L" client 'systemctl stop stream 2>/dev/null; rm -f /tmp/gap; systemd-run -q --collect --unit=stream python3 /root/all_client.py stream; sleep 4'; }
# ---------- failures, with one download running through all of them ----------
stream
phase gap começo 2
lab link "$L" fw1 wan0 off; phase link 10.10.2; phase role 1 master
lab link "$L" fw2 wan0 off; sleep 8; phase link 10.10.2; phase role 1 master      # the modem is off: both lose the card
lab link "$L" fw1 wan0 on; lab link "$L" fw2 wan0 on; phase link 10.10.1
stream   # the address seen by the server changed with the link: that download ended, as in any firewall
phase gap "de volta ao link principal" 2
phase ghost
# What is in the kernel before the daemon starts, written at the next boot.
fw 1 "printf '[Unit]\nAfter=argos-firewall.service\nBefore=argos.service\n[Service]\nType=oneshot\nExecStart=/bin/sh -c \"nft list ruleset >/root/boot.nft\"\n[Install]\nWantedBy=multi-user.target\n' >/etc/systemd/system/lab-boot.service; systemctl enable -q lab-boot; rm -f /root/boot.nft; sync"
lab kill "$L" fw1; phase role 2 master; phase gap "firewall 1 desligado na força" 8
phase link 10.10.1
lab up "$L" fw1 >/dev/null; phase role 1 master; phase gap "firewall 1 de volta" 5
fw 1 'grep -q "table inet argos {" /root/boot.nft && grep -q 02:00:00:00:00:99 /root/boot.nft'; ok $? "ao ligar, as regras e o aparelho bloqueado entram antes do serviço"
lab link "$L" fw1 sync0 off; sleep 15
both=$(for n in 1 2; do fw $n "cat /run/argos/ha.state"; done | grep -ci master); [ "$both" = 1 ]; ok $? "cabo SYNC cortado: só um ativo ($both)"
phase gap "cabo SYNC cortado" 5; lab link "$L" fw1 sync0 on; sleep 5
lab link "$L" fw1 wan1 off; lab link "$L" fw2 wan1 off; sleep 5; lab link "$L" fw1 wan0 off; phase role 2 master; phase link 10.10.1; phase gap "o ativo fica sem nenhum link" 5
for n in fw1 fw2; do lab link "$L" $n wan0 on; lab link "$L" $n wan1 on; done; phase role 1 master
fw 1 'systemctl kill -s KILL argos; nft list table inet argos | grep -q "hook forward"'; ok $? "serviço ARGOS morto: as regras ficam"
phase gap "serviço ARGOS morto" 3; phase state

echo "== $FAILS falha(s)"
[ "$FAILS" = 0 ]
