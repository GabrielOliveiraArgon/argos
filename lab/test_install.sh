#!/bin/bash
# Installs ARGOS on a clean Debian 13, answers the questions in a terminal, reboots and checks that
# the firewall comes back. Then a rolled back update, a good one, and the removal.
#
#   ARGOS_LAB_DIR=... lab/test_install.sh LAB [SOURCE]     SOURCE: tree to install, default this repository
#   KEEP=1 leaves the VMs up. PY=... picks the Python that has pycdlib.
#
# Once installed, fw1 refuses the management port, so it is reached through the LAN, from the client.
set -u
LABNAME=${1:?lab name}
HERE=$(cd "$(dirname "$0")/.." && pwd)
SRC=$(cd "${2:-$HERE}" && pwd)
TMP=$(mktemp -d)
FAILS=0
PASSWORD=senha-de-laboratorio

lab() { "${PY:-python3}" "$HERE/lab/lab.py" "$@"; }
cleanup() { rm -rf "$TMP"; [ -n "${KEEP:-}" ] || lab down "$LABNAME"; }
trap cleanup EXIT
SSH="ssh -n -i /root/id_lab -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=4 -o BatchMode=yes"
client() { lab ssh "$LABNAME" client "$@"; }
fw() { client "$SSH root@192.168.50.2 $(printf %q "$1")"; }
pass() { echo "PASS $1"; }
fail() { echo "FAIL $1"; sed 's/^/     /' "$TMP/out" | tail -30; FAILS=$((FAILS + 1)); }
check() { local text=$1; shift; if "$@" >"$TMP/out" 2>&1; then pass "$text"; else fail "$text"; fi; }
refuse() { local text=$1; shift; if "$@" >"$TMP/out" 2>&1; then fail "$text"; else pass "$text"; fi; }
wait_job() { # name seconds: jobs run detached, since the installer may cut the connection that started it
    for _ in $(seq "$2"); do fw "test -e /root/$1.rc" >/dev/null 2>&1 && break; sleep 1; done
    fw "cat /root/$1.log; exit \$(cat /root/$1.rc)"
}
job() { # name, installer arguments
    fw "rm -f /root/$1.rc; systemd-run -q sh -c $(printf %q "umask 077; bash /root/push/install.sh $2 >/root/$1.log 2>&1; echo \$? >/root/$1.rc")"
    wait_job "$1" 120
}
reboot_fw() {
    local before now
    before=$(fw "cat /proc/sys/kernel/random/boot_id")
    fw "systemd-run -q --on-active=1 systemctl reboot"
    SECONDS=0
    while [ $SECONDS -lt 300 ]; do
        now=$(fw "cat /proc/sys/kernel/random/boot_id" 2>/dev/null)
        if [ -n "$now" ] && [ "$now" != "$before" ]; then break; fi
        sleep 1
    done
    echo "SSH back after $SECONDS s"
    [ $SECONDS -lt 90 ] || { fw "systemd-analyze critical-chain ssh.service; systemd-analyze blame | head -8"; return 1; }
}

lab up "$LABNAME" fw1 client || exit 2
mkdir "$TMP/push"
# same layout as the GitHub archive: everything under one directory
tar -czf "$TMP/push/argos.tar.gz" -C "$SRC" --exclude .git --exclude __pycache__ --exclude .pytest_cache --transform 's,^\.,argos-main,' .
cp "$SRC/install.sh" "$TMP/push/"
cat >"$TMP/push/drive.py" <<'PY'
"""Runs a command in a terminal and types the next answer at each prompt."""
import os, pty, re, select, sys, time
answers = sys.argv[1].split("|")
pid, fd = pty.fork()
if pid == 0:
    os.execvp("bash", ["bash", "-c", sys.argv[2]])
seen, end = "", time.time() + 280
while time.time() < end:
    if select.select([fd], [], [], 0.4)[0]:
        try:
            data = os.read(fd, 4096).decode(errors="replace")
        except OSError:
            break
        if not data:
            break
        sys.stdout.write(data); sys.stdout.flush(); seen += data
    elif answers and re.search(r": $", seen):
        os.write(fd, (answers.pop(0) + "\n").encode()); seen = ""
print("unused answers:", answers)
sys.exit(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]) or bool(answers))
PY
lab push "$LABNAME" fw1 "$TMP/push/" /root/push/
lab push "$LABNAME" client "$ARGOS_LAB_DIR/id_lab" /root/id_lab

internet="ip route add default via 10.0.2.2 dev mgmt0 2>/dev/null; rm -f /etc/resolv.conf; echo nameserver 10.0.2.3 >/etc/resolv.conf"
# Packages missing, so that the apt part runs for real.
lab ssh "$LABNAME" fw1 "$internet
    apt-get purge -yq traceroute ethtool >/dev/null 2>&1; ! dpkg -s ethtool >/dev/null 2>&1" || echo "note: could not remove the packages"
# As a power cut in the middle of apt leaves it: apt-get refuses to work until dpkg finishes.
check "o Debian ficou no meio de uma instalação cortada" lab ssh "$LABNAME" fw1 "dpkg-query -s bash >/var/lib/dpkg/updates/0001; apt-get install -yq ethtool 2>&1 | grep 'dpkg was interrupted'"

A="|Cartorio de Teste|||wan0|wan1|lan0|sync0"                 # firewall 1, name, state, class, ports
A="$A|Fibra|2|10.10.1.2/24|10.10.1.1||1"                    # WAN1 static, WAN2 DHCP
A="$A|192.168.50.1/24|s|||172.31.0.1/30||n"                 # LAN, two firewalls, sync
A="$A||||||||$PASSWORD|$PASSWORD"                             # DHCP, filter, confirm, user, password
lab ssh "$LABNAME" fw1 "systemd-run -q sh -c $(printf %q "python3 /root/push/drive.py '$A' 'cat /root/push/install.sh | bash -s -- --source /root/push/argos.tar.gz' >/root/inst.log 2>&1; echo \$? >/root/inst.rc")"
check "instala do zero respondendo às perguntas" wait_job inst 200
check "avisa que o endereço monitorado não responde (o laboratório não tem operadora)" fw "tail -15 /root/inst.log; grep -q '1.1.1.1 não respondeu ao ping' /root/inst.log"
lab ssh "$LABNAME" fw1 true >/dev/null 2>&1 && echo "note: the management port still answers"

rules='nft list table inet argos'
check "avisa que a memória é pouca (as máquinas do laboratório têm 512 MB)" fw "grep 'menos de 1 GB' /root/inst.log && systemctl show -P OOMPolicy argos | grep continue"
check "regras carregadas" fw "$rules | grep -q 'hook forward'"
check "pacotes que faltavam foram instalados" fw "dpkg -s traceroute ethtool"
check "serviços do Debian não sobem sozinhos" fw "for u in nftables unbound keepalived conntrackd; do test \$(systemctl is-enabled \$u) = masked || exit 1; done"
check "IP próprio e IP virtual na LAN" fw "for i in \$(seq 40); do ip -4 addr show lan0 | grep -q '192.168.50.1/' && break; sleep 1; done; ip -4 addr show lan0; ip -4 addr show lan0 | grep -q '192.168.50.1/' && ip -4 addr show lan0 | grep -q '192.168.50.2/24'"
check "segredos fechados" fw "cd /etc/argos; ls -l; for f in config.json tls.key; do test \$(stat -c %a:%U \$f) = 600:root || exit 1; done"
check "programa legível por todos, configuração e registros não" fw "as='setpriv --reuid nobody --regid nogroup --clear-groups'; \$as cat /opt/argos/current/argos/__init__.py && ! \$as ls /etc/argos && ! \$as cat /etc/argos/config.json && ! \$as ls /var/lib/argos"
refuse "senha não fica no disco" fw "grep -rs '$PASSWORD' /etc/argos /var/lib/argos"
panel="curl -ksf --max-time 5 https://192.168.50.1:8443/api/session"
check "painel responde na LAN pelo IP virtual, já com usuário" client "$panel; $panel | grep -q '\"setup_needed\": *false'"
check "login com o usuário criado" client "curl -ks --fail-with-body --max-time 5 -H 'X-Argos: 1' -H 'Content-Type: application/json' -d '{\"username\":\"admin\",\"password\":\"$PASSWORD\"}' https://192.168.50.1:8443/api/login"
check "DHCP entrega IP da faixa escolhida" client "timeout 25 dhclient -1 -v -sf /bin/true -lf /var/lib/dhcp/dhclient.lab.leases -pf /run/dhclient.lab.pid lan0 >/tmp/dh 2>&1; pkill dhclient; cat /tmp/dh; grep -qE 'DHCPACK of 192\.168\.50\.(1[0-9][0-9]|200) ' /tmp/dh"

check "reinicia" reboot_fw
check "firewall volta carregado" fw "$rules | grep -q 'hook forward' && systemctl is-active argos-firewall argos"
check "regras entram antes da rede" fw "a=\$(systemctl show -P ActiveEnterTimestampMonotonic argos-firewall); b=\$(systemctl show -P ActiveEnterTimestampMonotonic network-pre.target); echo \$a \$b; test \$a -gt 0 && test \$a -le \$b"
check "painel volta" client "for i in \$(seq 40); do $panel && exit 0; sleep 1; done; exit 1"
check "nenhum serviço do ARGOS com falha" fw "systemctl --failed --no-legend; ! systemctl --failed --no-legend | grep -q argos"

# second firewall: joins with a code made by the first one
lab up "$LABNAME" fw2 && lab push "$LABNAME" fw2 "$TMP/push/" /root/push/ && lab ssh "$LABNAME" fw2 "$internet"
code=$(client "curl -ksf -c /tmp/jar -o /dev/null -H 'X-Argos: 1' -H 'Content-Type: application/json' -d '{\"username\":\"admin\",\"password\":\"$PASSWORD\"}' https://192.168.50.1:8443/api/login
    curl -ksf -b /tmp/jar https://192.168.50.1:8443/api/ha/token" | python3 -c 'import json, sys; d = json.load(sys.stdin); print(d.get("token") or d["code"])')
B="2|sync0|172.31.0.2/30||$code"
lab ssh "$LABNAME" fw2 "systemd-run -q sh -c $(printf %q "python3 /root/push/drive.py '$B' 'cat /root/push/install.sh | bash -s -- --source /root/push/argos.tar.gz' >/root/inst.log 2>&1; echo \$? >/root/inst.rc")"
fw2() { client "$SSH root@192.168.50.3 $(printf %q "$1")"; }
check "segundo firewall entra com o código" fw2 "for i in \$(seq 200); do test -e /root/inst.rc && break; sleep 1; done; cat /root/inst.log; exit \$(cat /root/inst.rc)"
doc="python3 -c 'import json, hashlib; d = json.load(open(\"/etc/argos/config.json\")); print(d[\"revision\"], hashlib.sha256(json.dumps(d[\"config\"], sort_keys=True).encode()).hexdigest())'"
check "mesma configuração nos dois" test "$(fw "$doc")" = "$(fw2 "$doc")"
check "segundo firewall com regras e sem o IP virtual" fw2 "grep '\"b\"' /etc/argos/node.json && $rules | grep -q 'hook forward' && ! ip -4 addr show lan0 | grep '192.168.50.1/'"
if [ -s "$TMP/out" ] && grep -q '192.168.50.1/' "$TMP/out"; then # who is serving, and since when
    seen='date; ip -4 addr show lan0; cat /run/argos/ha.state; journalctl -b --no-pager -o short-precise -u argos-keepalived | tail -25; journalctl -b --no-pager -u argos | tail -25; curl -ks --max-time 3 https://127.0.0.1:8443/api/session; timeout 4 tcpdump -nni lan0 -v proto 112 2>&1 | head -12; nft list table inet argos | grep "l4proto 112"'
    for n in fw fw2; do echo "== $n"; $n "$seen"; done
fi
lab kill "$LABNAME" fw2

fw "systemctl disable argos" >/dev/null 2>&1
check "reinicia sem o daemon" reboot_fw
check "sem o daemon, regras e roteamento continuam" fw "$rules | grep -q 'hook forward' && ! systemctl is-active -q argos && test \$(cat /proc/sys/net/ipv4/ip_forward) = 1"
check "regras corrompidas: bloqueio total" fw "cd /etc/argos/rendered; cp -p argos.nft /root/ok.nft; echo lixo >argos.nft
    ! /opt/argos/current/packaging/argos-firewall-load && test \$(cat /proc/sys/net/ipv4/ip_forward) = 0 && test \$($rules | grep -c 'policy drop') = 2; r=\$?
    cat /root/ok.nft >argos.nft; /opt/argos/current/packaging/argos-firewall-load; systemctl enable --now argos; exit \$r"
check "um serviço acerta a hora" fw "systemctl is-active argos-chrony chrony; systemctl is-active -q argos-chrony || systemctl is-active -q chrony"
echo "     ativo: $(fw 'for u in argos-chrony chrony systemd-timesyncd; do systemctl is-active -q $u && echo $u; done' | tr '\n' ' ')"
check "aparelhos bloqueados e portal entram no boot, e com defeito não derrubam o resto" fw "cd /etc/argos/rendered; load=/opt/argos/current/packaging/argos-firewall-load; bad=0
    systemctl stop argos     # it was just started, and writes these files itself
    up() { test \$(cat /proc/sys/net/ipv4/ip_forward) = 1 && $rules | grep -q 'hook forward'; }
    for p in devices portal; do
        rm -f /root/part; test ! -e \$p.nft || cp -p \$p.nft /root/part
        echo 'table inet argos_boot { }' >\$p.nft; \$load && up && nft delete table inet argos_boot || bad=1
        echo lixo >\$p.nft; \$load && up || bad=1
        if test -e /root/part; then cat /root/part >\$p.nft; else rm \$p.nft; fi
    done; \$load; systemctl start argos; exit \$bad"

fw "mkdir /root/bad && tar -xzf /root/push/argos.tar.gz -C /root/bad --strip-components=1 && echo 'broken = True' >/root/bad/argos/api.py"
state='cd / && sha256sum etc/argos/config.json etc/argos/node.json etc/argos/tls.key var/lib/argos/revisions/*'
before=$(fw "$state")
refuse "atualização com defeito é recusada" job bad "--source /root/bad"
check "e a versão anterior volta ao ar" client "for i in \$(seq 30); do $panel && exit 0; sleep 1; done; exit 1"
refuse "sem origem local, só o atualizador que confere a assinatura (aqui sem versão publicada)" job signed ""
grep -q "já está instalado" "$TMP/out" || { echo "FAIL o atualizador não foi chamado"; FAILS=$((FAILS + 1)); }
check "atualiza" job good "--source /root/push/argos.tar.gz"
check "configuração e revisões intactas" test "$before" = "$(fw "$state")"
check "programa continua legível depois de atualizar com umask 077" fw "setpriv --reuid nobody --regid nogroup --clear-groups cat /opt/argos/current/argos/__init__.py"
check "guarda a versão anterior" fw "ls /opt/argos/releases; test \$(ls /opt/argos/releases | wc -l) = 2 && test -e /opt/argos/current/argos/__main__.py"
check "regras continuam carregadas" fw "$rules | grep -q 'hook forward'"
fw "echo '# teste' >/etc/apt/sources.list.d/argos-backports.list; systemctl mask snmpd"
check "remove" job gone "--uninstall --purge"
check "o Debian volta a acertar a hora sozinho" fw "systemctl is-enabled chrony && systemctl is-active chrony"
check "nada sobra" fw "find /etc/systemd/system -lname /dev/null | grep -v /apt-daily && exit 1; nft list tables | grep argos && exit 1; systemctl list-units --all --no-legend '*argos*' | grep . && exit 1; for f in /opt/argos* /etc/argos /var/lib/argos /etc/systemd/system/argos* /etc/systemd/network/05-argos-* /etc/apt/sources.list.d/argos* /run/log/journal/*.argos-dns; do test ! -e \$f || { ls -d \$f; exit 1; }; done"

# again on the same machine, with the answers in a file
fw "cat >/root/answers.json <<'J'
{\"site_name\": \"Cartorio de Teste\", \"state\": \"SP\", \"wans\": [{\"device\": \"wan0\", \"mode\": \"dhcp\"}],
 \"lan\": {\"device\": \"lan0\", \"address\": \"192.168.50.2/24\"}, \"dhcp\": {\"enabled\": false},
 \"filter\": {\"mode\": \"allow\"}, \"admin\": {\"username\": \"admin\", \"password\": \"$PASSWORD\"}}
J"
check "instala de novo, sem perguntas" job again "--source /root/push/argos.tar.gz --answers /root/answers.json"
check "e o painel responde" client "for i in \$(seq 30); do curl -ksf --max-time 5 https://192.168.50.2:8443/api/session && exit 0; sleep 1; done; exit 1"

echo "$FAILS falha(s)"
[ "$FAILS" = 0 ]
