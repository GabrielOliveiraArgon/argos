#!/bin/bash
# Packages and updates on real Debian 13: one firewall, then the pair. Releases are built by packaging/release.sh with a
# throwaway key and served from fw1's own loopback, so fw2 can only get them from fw1.
#
#   ARGOS_LAB_DIR=... lab.py turn pkg lab/test_packages.sh pkg [SOURCE]     SOURCE: the integrated tree, default this one
#   PY=... picks the Python that has pycdlib. KEEP=1 leaves the VMs up. The isp gives the firewalls real internet.
#
# Once installed, the firewalls refuse the management port: they are reached through the LAN, from the client.
set -u
L=${1:?lab name}
HERE=$(cd "$(dirname "$0")/.." && pwd)
SRC=$(cd "${2:-$HERE}" && pwd)
T=$(mktemp -d); FAILS=0; PASSWORD=senha-de-laboratorio

lab() { "${PY:-python3}" "$HERE/lab/lab.py" "$@"; }
cleanup() { rm -rf "$T"; [ -n "${KEEP:-}" ] || lab down "$L"; }
trap cleanup EXIT
SSH="ssh -n -i /root/id_lab -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=4 -o BatchMode=yes"
fw() { lab ssh "$L" client "$SSH root@192.168.50.$(($1 + 1)) $(printf %q "$2")"; }          # 1 | 2, command
check() { local t=$1; shift; if "$@" >"$T/out" 2>&1; then echo "PASS $t"; else echo "FAIL $t"; tail -15 "$T/out" | sed 's/^/     /'; FAILS=$((FAILS + 1)); fi; }
within() { local end=$((SECONDS + $1)); shift; until "$@" >"$T/last" 2>&1; do [ $SECONDS -lt $end ] || { cat "$T/last"; return 1; }; sleep 2; done; }
api() { fw "$1" "python3 -P /root/api.py $2 $3"; }                                          # node METHOD path
field() { api "$1" GET "$2" | python3 -c "import json, sys; d = json.load(sys.stdin); print($3)"; }   # node path expression
is() { [ "$(field "$1" "$2" "$3")" = "$4" ] || { api "$1" GET "$2"; return 1; }; }
version_is() { is "$1" update "d['current'] + ' ' + d['state']" "$2 idle"; }
failed_with() { field "$1" update 'd["error"]' | tee /dev/stderr | grep -q "$2"; }
same() { [ -n "$1" ] && [ "$1" = "$2" ] || { diff <(echo "$1") <(echo "$2"); return 1; }; }
# what an update must never touch; the revision files and every event and audit row older than $cut stand for the rest
kept() { fw "$1" "set -e; cd /; sha256sum etc/argos/config.json etc/argos/node.json etc/argos/tls.key var/lib/argos/revisions/*
    python3 -c 'import sqlite3; print(sqlite3.connect(\"file:/var/lib/argos/argos.db?mode=ro\", uri=True).execute(\"select id, ts, message from (select * from events union all select * from audit) where ts < $cut order by id\").fetchall())'"; }
offer() { fw 1 "echo '{\"tag_name\": \"v$1\", \"body\": \"notas\", \"assets\": [{\"name\": \"argos-$1.tar.gz\"}, {\"name\": \"argos-$1.tar.gz.sig\"}]}' >/root/www/latest.json"; }
update_to() { offer "$1"; api 1 POST update/check >/dev/null; api 1 POST update/install; }

# ---------- releases ----------
mkdir -p "$T/repo" "$T/push/www"
cp -r "$SRC/argos" "$SRC/web" "$SRC/web_portal" "$SRC/packaging" "$SRC/install.sh" "$SRC/README.md" "$T/repo/"
find "$T/repo" -name __pycache__ -prune -exec rm -rf {} +
cp "$HERE/packaging/release.sh" "$T/repo/packaging/"
sed -i 's#^API = .*#API = "http://127.0.0.1:9900/latest.json"#; s#^DOWNLOAD = .*#DOWNLOAD = "http://127.0.0.1:9900"#' "$T/repo/argos/updater.py"
ssh-keygen -q -t ed25519 -N '' -f "$T/key"
echo "argos namespaces=\"argos-release\" $(cat "$T/key.pub")" >"$T/repo/packaging/update/allowed_signers"
git -C "$T/repo" init -qb main
release() { # version, then an optional sed script and file: how this one is broken
    [ $# = 1 ] || { cp "$T/repo/$3" "$T/whole"; sed -i "$2" "$T/repo/$3"; }
    sed -i "s/^__version__ = .*/__version__ = \"$1\"/" "$T/repo/argos/__init__.py"
    git -C "$T/repo" add -A && git -C "$T/repo" -c user.name=lab -c user.email=lab@example.com commit -qm "$1" || return 1
    mkdir "$T/push/www/v$1"
    ARGOS_RELEASE_KEY=$T/key bash "$T/repo/packaging/release.sh" build "$1" "$T/push/www/v$1" || return 1
    [ $# = 1 ] || cp "$T/whole" "$T/repo/$3"
}
for v in 0.0.9 0.1.0 0.2.0; do release "$v" || exit 2; done
release 0.3.0 '1i raise RuntimeError("quebrada")' argos/api.py || exit 2                    # the panel never answers
release 0.3.1 's/"version": __version__/"version": "x"/' argos/api.py || exit 2             # it answers, but is not sound
release 0.4.0 || exit 2
cp -r "$T/push/www/v0.4.0" "$T/push/www/v0.3.2"                                             # good signature, false name
for f in "$T"/push/www/v0.3.2/*; do mv "$f" "${f//0.4.0/0.3.2}"; done
mkdir "$T/push/www/v0.3.3" "$T/push/www/v0.3.4"
cp "$T/push/www/v0.4.0/argos-0.4.0.tar.gz" "$T/push/www/v0.3.3/argos-0.3.3.tar.gz"; : >"$T/push/www/v0.3.3/argos-0.3.3.tar.gz.sig"
cp "$T/push/www/v0.4.0/argos-0.4.0.tar.gz.sig" "$T/push/www/v0.3.4/argos-0.3.4.tar.gz.sig"
{ cat "$T/push/www/v0.4.0/argos-0.4.0.tar.gz"; echo x; } >"$T/push/www/v0.3.4/argos-0.3.4.tar.gz"
cp "$T/push/www/v0.1.0/argos-0.1.0.tar.gz" "$SRC/install.sh" "$T/push/"

cat >"$T/push/api.py" <<PY
import http.client, json, ssl, sys
sys.excepthook = lambda kind, e, _: sys.exit(f"{kind.__name__}: {e}")     # no traceback: the panel restarts during a test
c = http.client.HTTPSConnection("127.0.0.1", 8443, timeout=60, context=ssl._create_unverified_context())
h = {"X-Argos": "1", "Content-Type": "application/json"}
c.request("POST", "/api/login", json.dumps({"username": "admin", "password": "$PASSWORD"}), h)
r = c.getresponse(); r.read()
h["Cookie"] = r.getheader("Set-Cookie", "").split(";")[0]
c.request(sys.argv[1], "/api/" + sys.argv[2], sys.argv[3] if len(sys.argv) > 3 else "{}" if sys.argv[1] == "POST" else None, h)
r = c.getresponse(); print(r.read().decode()); sys.exit(r.status != 200)
PY
cat >"$T/push/watch.py" <<'PY'
import subprocess, time
n = bad = 0
while True:                                          # the filter must never be missing, not even for a moment
    n += 1; bad += subprocess.run(["nft", "-t", "list", "table", "inet", "argos"], capture_output=True).returncode != 0
    open("/root/watch", "w").write(f"{n} {bad}"); time.sleep(0.2)
PY
cat >"$T/push/a.json" <<EOT
{"site_name": "Cartorio de Teste", "node": "a", "lan": {"device": "lan0", "address": "192.168.50.2/24"},
 "wans": [{"device": "wan0", "mode": "static", "address": "10.10.1.2/24", "gateway": "10.10.1.1", "name": "Link 1", "monitor": "10.10.1.1"}],
 "sync": {"device": "sync0", "address": "172.31.0.1/30"}, "dhcp": {"enabled": false},
 "ha": {"enabled": HA, "lan_vip": "192.168.50.1/24", "peer_lan": "192.168.50.3/24", "peer_sync": "172.31.0.2/30", "wans": [{"vip": null, "peer_address": "10.10.1.3/24"}]},
 "admin": {"username": "admin", "password": "$PASSWORD"}}
EOT
sed 's/HA,/true,/' "$T/push/a.json" >"$T/push/pair.json"
python3 - "$T/push/a.json" <<'PY'
import json, pathlib, sys
p = pathlib.Path(sys.argv[1]); d = json.loads(p.read_text().replace("HA,", "false,")); d["ha"] = None; p.write_text(json.dumps(d))
PY
start() { # VMs besides the client and the isp, which routes the firewalls to the internet
    ARGOS_LAB_MEM=$MEM lab up "$L" "$@" && ARGOS_LAB_MEM=512 lab up "$L" client isp || return 1
    lab push "$L" client "$ARGOS_LAB_DIR/id_lab" /root/id_lab
    lab ssh "$L" isp "ip route replace default via 10.0.2.2 dev mgmt0; sysctl -qw net.ipv4.ip_forward=1; nft 'add table ip nat; add chain ip nat post { type nat hook postrouting priority 100; }; add rule ip nat post oifname mgmt0 masquerade'"
}
install_argos() { # vm node answers
    lab ssh "$L" "$1" "ip route replace default via 10.10.1.1 dev wan0; rm -f /etc/resolv.conf; echo nameserver 10.0.2.3 >/etc/resolv.conf"
    lab push "$L" "$1" "$T/push/" /root/push/
    lab ssh "$L" "$1" "cp -r /root/push/www /root/push/*.py /root/; systemd-run -q sh -c 'bash /root/push/install.sh --source /root/push/argos-0.1.0.tar.gz --answers $3 >/root/inst.log 2>&1; echo \$? >/root/inst.rc'"
    within 180 fw "$2" "test -e /root/inst.rc" && fw "$2" "cat /root/inst.log; exit \$(cat /root/inst.rc)"
}

# ---------- one firewall ----------
MEM=2048 start fw1 || exit 2                          # the least the intrusion detection asks for
check "instala a 0.1.0" install_argos fw1 1 /root/push/a.json
[ "$FAILS" = 0 ] || { echo "sem instalação não há o que testar"; exit 1; }
fw 1 "systemd-run -q --unit=lab-www -p WorkingDirectory=/root/www python3 -m http.server 9900 --bind 127.0.0.1; systemd-run -q --unit=lab-watch python3 /root/watch.py"

if within 90 fw 1 "curl -fsS -o /dev/null --max-time 20 http://deb.debian.org/debian/dists/trixie/InRelease"; then
    job() { local id; id=$(api 1 POST "packages/$1/$2" | python3 -c 'import json, sys; print(json.load(sys.stdin)["id"])') || return 1
        within 300 is 1 "packages/jobs/$id" 'd["state"] != "running"' True; is 1 "packages/jobs/$id" 'd["state"]' done; }
    for p in snmp mdns nrpe; do check "instala o pacote $p" job "$p" install; done
    check "serviços do Debian não sobem sozinhos" fw 1 "for u in snmpd avahi-daemon avahi-daemon.socket nagios-nrpe-server; do test \$(systemctl is-enabled \$u) = masked && ! systemctl is-active \$u || exit 1; done"
    check "remove um pacote e guarda o resto" job mdns remove
    bpo() { fw 1 "dpkg-query -W -f='\${Package} \${Version}\n' | grep '~bpo'" | sort; }
    old=$(bpo)
    check "instala a detecção de intrusão" job ids install
    new=$(comm -13 <(echo "$old") <(bpo)); echo "$new"
    check "do backports vem só o suricata, da linha 8" eval '[ "$(wc -l <<<"$new")" = 1 ] && [[ $new == "suricata 1:8."* ]]'
    check "o suricata.service do Debian fica mascarado" fw 1 "test \$(systemctl is-enabled suricata) = masked && ! systemctl is-active suricata"
    check "o backports fica num arquivo do ARGOS" fw 1 "cat /etc/apt/sources.list.d/argos-backports.list"
    check "remove a detecção de intrusão" job ids remove
    check "e o arquivo do backports sai junto" within 60 fw 1 "! test -e /etc/apt/sources.list.d/argos-backports.list && apt-get -q update"
    check "a configuração tem os pacotes certos" is 1 config 'd["config"]["packages"]' "['nrpe', 'snmp']"
else
    echo "FAIL pacotes: sem internet no laboratório, nada foi testado"; FAILS=$((FAILS + 1))
fi

cut=$(fw 1 "date -d -10sec +%s"); before=$(kept 1)
refused() { update_to "$1"; within 60 failed_with 1 "$2" && version_is 1 0.1.0; }
check "recusa versão sem assinatura" refused 0.3.3 "assinatura"
check "recusa versão adulterada" refused 0.3.4 "assinatura"
check "recusa versão com nome trocado" refused 0.3.2 "inesperado"
offer 0.0.9; api 1 POST update/check >/dev/null
check "não oferece versão mais antiga" is 1 update 'd["latest"]' 0.1.0
check "versão que não sobe: a anterior volta" eval 'update_to 0.3.0; within 240 failed_with 1 "0.3.0" && within 60 version_is 1 0.1.0'
check "e não é tentada de novo" eval 'api 1 POST update/check; is 1 update "d[\"rejected\"]" True && ! api 1 POST update/install'
check "versão que sobe com defeito: a anterior volta" eval 'update_to 0.3.1; within 300 failed_with 1 "0.3.1" && within 60 version_is 1 0.1.0'
check "atualiza para a 0.2.0" eval 'update_to 0.2.0; within 240 version_is 1 0.2.0'
check "configuração, registros e usuários iguais" same "$before" "$(kept 1)"
check "duas versões guardadas e nada pendente" fw 1 "ls -A /opt/argos/releases; test \$(ls -A /opt/argos/releases | wc -l) = 2 && ! ls /opt/argos/.incoming /etc/systemd/system/argos-update.service"
check "atualiza pelo terminal" eval 'offer 0.4.0; fw 1 "PYTHONPATH=/opt/argos/current python3 -P -m argos.updater now" && version_is 1 0.4.0'
check "o filtro nunca saiu do ar" fw 1 "cat /root/watch; read n bad </root/watch; test \$n -gt 100 && test \$bad = 0"

# ---------- the pair ----------
lab down "$L" >/dev/null
MEM=1024 start fw1 fw2 || exit 2                     # all new machines again
stage=$FAILS
check "dupla: instala o primeiro" install_argos fw1 1 /root/push/pair.json
[ "$FAILS" = "$stage" ] || exit 1
within 60 is 1 status 'd["ha_role"]' master
code=$(field 1 ha/token 'd["token"]')
echo "{\"node\": \"b\", \"sync\": {\"device\": \"sync0\", \"address\": \"172.31.0.2/30\"}, \"pair\": {\"address\": \"172.31.0.1\", \"token\": \"$code\"}}" >"$T/push/b.json"
check "dupla: instala o segundo" install_argos fw2 2 /root/push/b.json
[ "$FAILS" = "$stage" ] || exit 1
fw 1 "systemd-run -q --unit=lab-www -p WorkingDirectory=/root/www python3 -m http.server 9900 --bind 127.0.0.1"
fw 2 "rm -rf /root/www"
in_sync() { is 1 status 'd["ha_role"], d["peer"]["in_sync"]' "master True"; }
check "dupla: sincronizada" within 90 in_sync
cut=$(fw 1 "date -d -10sec +%s"); before=$(kept 1; kept 2)
# time of every start of the daemon, to see the order and that they never overlap
fw 1 "journalctl --rotate -q; journalctl --vacuum-time=1s -q"; fw 2 "journalctl --rotate -q; journalctl --vacuum-time=1s -q"
check "dupla: os dois chegam à 0.2.0" eval 'update_to 0.2.0; within 420 version_is 2 0.2.0 && within 420 version_is 1 0.2.0'
span() { fw "$1" "journalctl -u argos-update -o short-unix -q | awk 'NR==1{a=\$1} {b=\$1} END{print a, b}'"; }
check "dupla: primeiro o reserva, nunca os dois juntos" eval 'read -r a1 a2 <<<"$(span 1)"; read -r b1 b2 <<<"$(span 2)"; echo "$b1 $b2 / $a1 $a2"; python3 -c "import sys; b, a = map(float, sys.argv[1:]); sys.exit(not b < a)" "$b2" "$a1"'
check "dupla: o principal volta ao comando, tudo sincronizado" within 120 in_sync
check "dupla: configuração e registros iguais" same "$before" "$(kept 1; kept 2)"
check "dupla: versão ruim para no reserva" eval 'update_to 0.3.1; within 420 failed_with 1 "outro firewall" && within 60 version_is 1 0.2.0 && version_is 2 0.2.0'
check "dupla: continua no ar" within 120 in_sync

echo "$FAILS falha(s)"
[ "$FAILS" = 0 ]
