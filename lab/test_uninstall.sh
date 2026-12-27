#!/bin/bash
# P63 and P64: an installation that fails at any step, and a removal, leave Debian with its network, its DNS and its packages.
# Usage: lab.py turn NAME lab/test_uninstall.sh NAME
set -u
L=${1:?lab name}; ROOT=$(cd "$(dirname "$0")/.." && pwd); T=$(mktemp -d); FAILED=0; PASSWORD=senha-de-laboratorio
lab() { "${PYTHON:-python3}" "$ROOT/lab/lab.py" "$@"; }
fw() { lab ssh "$L" fw1 "$@"; }
trap 'rm -rf "$T"; lab down "$L"' EXIT
ok() { echo "PASS $1"; }; bad() { echo "FAIL $1"; FAILED=1; }
is() { if [[ "$2" == $3 ]]; then ok "$1"; else bad "$1: got '$2', wanted '$3'"; fi; }
export ARGOS_LAB_MEM=512 ARGOS_LAB_MEM_FW=2048         # what ARGOS asks for: with 512 MB and the real lists the kernel kills it
lab up "$L" fw1 isp || exit 2
tar -czf "$T/argos.tar.gz" -C "$ROOT" --exclude .git --exclude __pycache__ --exclude .pytest_cache --transform 's,^\.,argos-main,' .
mkdir "$T/push"; cp "$T/argos.tar.gz" "$ROOT/install.sh" "$T/push/"
cat >"$T/push/answers.json" <<J
{"site_name": "Cartorio de Teste", "state": "SP", "wans": [{"device": "wan0", "mode": "dhcp"}],
 "lan": {"device": "lan0", "address": "192.168.50.2/24"}, "dhcp": {"enabled": false},
 "filter": {"mode": "allow"}, "admin": {"username": "admin", "password": "$PASSWORD"}}
J
echo '{"site_name": "x"}' >"$T/push/wrong.json"
lab push "$L" fw1 "$T/push/" /root/push/
# A machine in use: its own resolver of names, its own firewall, a package nobody else needs.
fw "systemctl enable --now systemd-resolved >/dev/null 2>&1; ln -sf ../run/systemd/resolve/stub-resolv.conf /etc/resolv.conf
    printf '[Resolve]\nDNS=10.0.2.3\n' >/etc/systemd/resolved.conf; systemctl restart systemd-resolved; ip route replace default via 10.0.2.2 dev mgmt0
    printf '#!/usr/sbin/nft -f\nflush ruleset\ntable inet meu { chain c { type filter hook input priority 0; policy accept; tcp dport 9999 drop; }; }\n' >/etc/nftables.conf
    systemctl unmask nftables >/dev/null 2>&1; systemctl enable --now nftables >/dev/null 2>&1
    mkdir /root/bad && tar -xzf /root/push/argos.tar.gz -C /root/bad --strip-components=1 && echo 'broken = True' >/root/bad/argos/api.py
    mkdir /root/ugly && echo x >/root/ugly/x" >/dev/null 2>&1
NET="ip -4 -o addr show | awk '{print \$2, \$4}' | sort; ip route | sed 's/ metric.*//; s/expires.*//' | sort"
STATE="$NET; readlink /etc/resolv.conf; cat /etc/resolv.conf | grep -v '^#'; for u in systemd-resolved nftables; do echo \$u \$(systemctl is-active \$u) \$(systemctl is-enabled \$u); done; nft list tables; cat /proc/sys/net/ipv4/ip_forward; systemctl list-units --all --plain --no-legend 'argos*'; resolvectl query -4 localhost 2>/dev/null | head -1 | cut -d' ' -f1,2"
PKG="dpkg-query -W -f='\${Package} \${db:Status-Status}\n' | awk '\$2 == \"installed\" {print \$1}'"
fw "$STATE" >"$T/before"; fw "$PKG" >"$T/pkg"; echo "--- before"; cat "$T/before"
broken() { # label, arguments, words the person must see
    fw "cd /; timeout 300 bash /root/push/install.sh $2" >"$T/out" 2>&1; local code=$?
    [ $code != 0 ] && grep -q "$3" "$T/out" && ok "P64: $1: stops and says why" || { bad "P64: $1: code $code"; tail -5 "$T/out"; }
    sleep 3; fw "$STATE" >"$T/after"; if diff "$T/before" "$T/after"; then ok "P64: $1: network, DNS and firewall as they were"; else bad "P64: $1: something changed"; fi
}
broken "the file is not ARGOS" "--source /root/ugly" "não parece ser o ARGOS"
broken "answers refused" "--source /root/push/argos.tar.gz --answers /root/push/wrong.json" "respostas não foram aceitas"
broken "the panel does not open" "--source /root/bad --answers /root/push/answers.json" "nao foram aceitas\|não foram aceitas\|não respondeu\|não abre"
fw "systemd-run -q --unit=outro-dns python3 -c 'import socket,time; s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind((\"192.168.50.9\" if 0 else \"127.0.0.1\", 53)); time.sleep(9999)'"
broken "another program has port 53" "--source /root/push/argos.tar.gz --answers /root/push/answers.json" "porta 53"
fw "systemctl stop outro-dns"
fw "cd /; systemd-run -q --unit=meio bash /root/push/install.sh --source /root/push/argos.tar.gz --answers /root/push/answers.json; for i in \$(seq 200); do test -e /opt/argos/current && break; sleep 0.1; done; systemctl kill -s TERM meio; for i in \$(seq 90); do systemctl is-active -q meio || break; sleep 1; done; sleep 5; journalctl -u meio -o cat -n 8"
fw "$STATE" >"$T/after"; diff "$T/before" "$T/after" && ok "P64: installation interrupted half way: as it was" || bad "P64: installation interrupted half way"

setsid "${PYTHON:-python3}" "$ROOT/lab/lab.py" ssh "$L" fw1 "cd /; bash /root/push/install.sh --source /root/push/argos.tar.gz --answers /root/push/answers.json" >/dev/null 2>&1 &
for _ in $(seq 60); do fw "test -e /opt/argos/current" && break; sleep 0.3; done; kill -KILL -- -$! 2>/dev/null
for _ in $(seq 90); do fw "! pgrep -f push/install.sh" >/dev/null 2>&1 && break; sleep 1; done; sleep 2      # no answer from the machine is not an end
if fw "test -e /opt/argos/current"; then ok "P64: the terminal was closed: the installation went on to the end"; fw "bash /root/push/install.sh --uninstall --purge" >/dev/null; else
fw "$STATE" >"$T/after"; diff "$T/before" "$T/after" && ok "P64: the terminal was closed half way: as it was" || bad "P64: the terminal was closed half way"; fi

echo "--- P63"
inst() { fw "rm -f /root/i.rc; systemd-run -q sh -c 'cd /; bash /root/push/install.sh $1 >/root/i.log 2>&1; echo \$? >/root/i.rc'"
    for _ in $(seq 200); do fw "test -e /root/i.rc" 2>/dev/null && break; sleep 1; done; fw "tail -4 /root/i.log; exit \$(cat /root/i.rc)"; }
# The firewall closes the management port: the way in stays open only for this test.
fw "cat >/root/abre.sh <<'X'
while :; do nft list chain inet argos input 2>/dev/null | grep -q mgmt0 || nft insert rule inet argos input iifname mgmt0 accept 2>/dev/null; sleep 0.3; done
X
systemd-run -q --unit=abre bash /root/abre.sh"
inst "--source /root/push/argos.tar.gz --answers /root/push/answers.json" && ok "after five failures, it installs" || bad "after five failures, it installs"
is "and the panel answers" "$(fw "curl -ksf -o /dev/null -w '%{http_code}' https://127.0.0.1:8443/api/session")" 200
inst "--uninstall" && ok "P63: it is removed" || bad "P63: it is removed"
fw "$PKG" >"$T/pkg2"; is "P63: no package of the owner left, only the clock was traded" "$(comm -23 <(sort "$T/pkg") <(sort "$T/pkg2") | xargs)" "systemd-timesyncd"      # chrony took its place: Debian keeps only one of the two
is "P63: the names go back to the resolver of before, at once" "$(fw "readlink /etc/resolv.conf; systemctl is-active systemd-resolved" | xargs)" "*stub-resolv.conf active"
fw "systemd-run -q --on-active=1 systemctl reboot"; sleep 20; for _ in $(seq 60); do fw true >/dev/null 2>&1 && break; sleep 2; done; sleep 5
is "P63: something still sets the clock" "$(fw "systemctl is-active chrony")" active
fw "ip route replace default via 10.0.2.2 dev mgmt0"; fw "$STATE" >"$T/after"
diff "$T/before" "$T/after" && ok "P63: after a restart, network, DNS and firewall as before ARGOS" || bad "P63: after a restart"
fw "ip route replace default via 10.0.2.2 dev mgmt0; systemd-run -q --unit=abre bash /root/abre.sh"
inst "--source /root/push/argos.tar.gz" && ok "P63: installed again over the configuration that was kept" || bad "P63: installed again over the configuration that was kept"
is "P63: with the same site and user" "$(fw "grep -c 'Cartorio de Teste' /etc/argos/config.json; curl -ksf https://127.0.0.1:8443/api/session" | xargs)" "[1-9]*setup_needed:*false*"
sleep 60; is "P63: and a minute later it was never restarted" "$(fw "systemctl show -p NRestarts --value argos")" 0
exit $FAILED
