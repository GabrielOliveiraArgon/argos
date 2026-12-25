#!/bin/bash
# A pair of ARGOS on Debians installed with the GNOME desktop: NetworkManager hands the cards over, and gets them back when
# the installation stops halfway or ARGOS is removed.
#   ARGOS_LAB_MEM=900 lab.py turn desk lab/test_desktop.sh      downloads about 900 MB per firewall; GUI= tests NetworkManager alone
set -u
N=desk; HERE=$(cd "$(dirname "$0")/.." && pwd); TMP=$(mktemp -d); FAILS=0; PW=senha-de-laboratorio; GUI=${GUI-gdm3}
PKGS="network-manager${GUI:+ task-desktop task-gnome-desktop task-brazilian-portuguese-desktop}"
lab() { python3 "$HERE/lab/lab.py" "$@"; }
client() { lab ssh $N client "$@"; }
SSH="ssh -n -i /root/id_lab -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=4 -o BatchMode=yes"
fw1() { client "$SSH root@192.168.50.2 $(printf %q "$1")"; }
fw2() { client "$SSH root@192.168.50.3 $(printf %q "$1")"; }
check() { local t=$1; shift; if "$@" >"$TMP/out" 2>&1; then echo "PASS $t"; else echo "FAIL $t"; sed 's/^/     /' "$TMP/out" | tail -30; FAILS=$((FAILS + 1)); fi; }
wait_for() { local n=$1; shift; for _ in $(seq "$n"); do "$@" && return 0; sleep 2; done; return 1; }

lab up $N fw1 fw2 client || exit 2
lab push $N client "$ARGOS_LAB_DIR/id_lab" /root/id_lab; client "chmod 600 /root/id_lab"
sed -n '/^"""Runs a command in a terminal/,/^PY$/p' "$HERE/lab/test_install.sh" | sed '$d' >"$TMP/drive.py"
prepare() { # machine LAN-address: as the Debian installer leaves it, every card is NetworkManager's. The LAN has an address only for this test.
    lab push $N $1 "$TMP/drive.py" /root/drive.py; lab push $N $1 "$HERE/" /root/argos
    lab ssh $N $1 "ip route add default via 10.0.2.2 dev mgmt0; echo nameserver 10.0.2.3 >/root/dns; cp --remove-destination /root/dns /etc/resolv.conf
        export DEBIAN_FRONTEND=noninteractive; apt-get update -q >/dev/null && apt-get install -yq $PKGS >/root/gnome.log 2>&1; tail -1 /root/gnome.log; apt-get clean; df -h / | tail -1
        touch /etc/cloud/cloud-init.disabled; mkdir -p /root/before; mv /etc/netplan/*.yaml /root/before/; systemctl disable systemd-networkd systemd-networkd.socket >/dev/null 2>&1
        for c in mgmt0 lan0 wan0 wan1 sync0; do printf '[Match]\nMACAddress=%s\n[Link]\nName=%s\n' \$(cat /sys/class/net/\$c/address) \$c >/etc/systemd/network/10-\$c.link; done; update-initramfs -u >/dev/null 2>&1
        systemctl enable NetworkManager $GUI >/dev/null 2>&1; systemctl set-default graphical.target >/dev/null 2>&1
        printf '[connection]\nid=lan\ntype=ethernet\ninterface-name=lan0\n[ipv4]\nmethod=manual\naddress1=$2\n' >/etc/NetworkManager/system-connections/lan.nmconnection; chmod 600 /etc/NetworkManager/system-connections/lan.nmconnection
        systemd-run -q --on-active=2 systemctl reboot"
}
prepare fw1 192.168.50.2/24 & prepare fw2 192.168.50.3/24 & wait; sleep 12
NM="systemctl is-active NetworkManager $GUI && ip -4 a show mgmt0 | grep 'inet ' && curl -sSf -m 8 -o /dev/null https://www.debian.org/"
for h in fw1 fw2; do check "$h: rede do NetworkManager e área de trabalho no ar" wait_for 60 $h "$NM"; done

echo "== parar no meio devolve a rede"
fw1 "echo '{}' >/root/bad.json; bash /root/argos/install.sh --source /root/argos --answers /root/bad.json >/root/quit.log 2>&1"
check "o instalador chegou à troca de rede e parou" fw1 "tail -5 /root/quit.log; grep -q 'passa dele para o ARGOS' /root/quit.log && ! test -e /etc/argos/config.json"
check "NetworkManager de volta e com internet" wait_for 15 fw1 "$NM"

echo "== instalar os dois"
run() { # machine answers
    $1 "systemd-run -q sh -c $(printf %q "python3 /root/drive.py '$2' 'bash /root/argos/install.sh --source /root/argos' >/root/inst.log 2>&1; echo \$? >/root/inst.rc")"
    wait_for 200 $1 "test -e /root/inst.rc"; check "$1: instalado" $1 "tail -45 /root/inst.log; exit \$(cat /root/inst.rc)"
}
run fw1 "|Cartorio de Teste|||mgmt0|wan1|lan0|sync0|Fibra|1||1|192.168.50.1/24|s|||172.31.0.1/30|||||||||$PW|$PW"
client "ip route replace default via 192.168.50.1 dev lan0; echo nameserver 192.168.50.1 >/root/dns; cp --remove-destination /root/dns /etc/resolv.conf"
wait_for 20 client "curl -ksf -m 5 -o /dev/null https://192.168.50.1:8443/api/session"
client "curl -ksf -c /root/jar -o /dev/null -H 'X-Argos: 1' -H 'Content-Type: application/json' -d '{\"username\":\"admin\",\"password\":\"$PW\"}' https://192.168.50.1:8443/api/login"
code=$(client "curl -ksf -b /root/jar https://192.168.50.1:8443/api/ha/token" | python3 -c 'import json, sys; d = json.load(sys.stdin); print(d.get("token") or d["code"])')
run fw2 "2|sync0|172.31.0.2/30||$code"
state() {
    for h in fw1 fw2; do
        check "$1, $h: NetworkManager parado, placas com o ARGOS, área de trabalho no ar" wait_for 15 $h "networkctl list --no-pager; ! systemctl is-active NetworkManager && { [ -z \"$GUI\" ] || systemctl is-active $GUI; } && networkctl list --no-pager | grep -E 'mgmt0.*configured' && networkctl list --no-pager | grep -E 'lan0.*configured'"
        check "$1, $h: com internet" wait_for 15 $h "curl -sS -m 8 -o /dev/null https://www.gov.br/"
        check "$1, $h: nenhum serviço com falha" $h "systemctl --failed --no-legend; ! systemctl --failed --no-legend | grep -q ."
    done
    check "$1: firewall 1 no comando, 2 de reserva" wait_for 45 roles
    check "$1: painel responde" wait_for 20 client "curl -ksSf -m 5 https://192.168.50.1:8443/api/session"
    check "$1: computador da rede abre um site do governo" wait_for 15 client "curl -sS -m 8 -o /dev/null https://www.gov.br/"
}
roles() { local r; r="$(fw1 'cat /run/argos/ha.state') $(fw2 'cat /run/argos/ha.state')"; echo "$r"; [ "$r" = "MASTER BACKUP" ]; }
state "instalado"
for h in fw1 fw2; do $h "systemd-run -q --on-active=1 systemctl reboot"; done; sleep 15; for h in fw1 fw2; do wait_for 60 $h true; done; state "depois de reiniciar"

echo "== remover o ARGOS devolve a rede"
fw2 "bash /root/argos/install.sh --uninstall; systemd-run -q --on-active=1 systemctl reboot"; sleep 15
check "firewall 2 sem o ARGOS: NetworkManager de volta e com internet" wait_for 60 fw2 "$NM"
echo "== $FAILS falha(s)"; [ $FAILS = 0 ]
