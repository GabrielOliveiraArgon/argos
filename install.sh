#!/bin/bash
# ARGOS installer for Debian 13. On a machine that has it, looks for a newer signed version:
#   curl -fsSL https://raw.githubusercontent.com/GabrielOliveiraArgon/argos/main/install.sh | sudo bash
#
# Options (after "bash -s --"):
#   --answers FILE   answers in JSON, no questions
#   --source PATH    local directory or .tar.gz instead of GitHub, trusted as it is
#   --ref NAME       branch or tag to download (default: main)
#   --uninstall      remove ARGOS and keep its configuration
#   --purge          with --uninstall, delete configuration and logs too
set -euo pipefail

REPO=GabrielOliveiraArgon/argos
DEST=/opt/argos
RELEASES=$DEST/releases            # one directory per version; $DEST/current points to the one in use
UNITS=/etc/systemd/system
JOURNAL=/etc/systemd/journald@argos-dns.conf
TMPFILES=/etc/tmpfiles.d/argos.conf
RESOLV_OLD=/etc/resolv.conf.before-argos
APPARMOR=/etc/apparmor.d/local
PACKAGES="nftables unbound python3-unbound python3-re2 dns-root-data keepalived conntrackd conntrack dnsmasq-base ulogd2 chrony
python3-fastapi python3-uvicorn python3-pydantic python3-httpx python3-cryptography python3-ldap3 iproute2 iputils-ping iputils-arping
traceroute iperf3 bind9-dnsutils tcpdump ethtool ppp curl ca-certificates openssl openssh-client"
# ARGOS runs these programs with its own units. Debian's nftables.service flushes every rule when it stops.
DISTRO_UNITS="nftables unbound unbound-resolvconf keepalived conntrackd ulogd2 chrony chronyd-restricted"
NM_UNITS="NetworkManager NetworkManager-wait-online"

say() { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
die() { printf '\033[1;31mErro:\033[0m %s\n' "$*" >&2; exit 1; }

uninstall() {
    say "Removendo o ARGOS"
    local u
    systemctl stop 'argos*' 'system-argos*.slice' 2>/dev/null || true         # running instances of argos-pppoe@ too
    for u in "$UNITS"/argos*.service; do
        [ -e "$u" ] || continue
        systemctl disable --now "$(basename "$u")" >/dev/null 2>&1 || true
        rm -f "$u"
    done
    systemctl reset-failed 'argos*' 2>/dev/null || true
    # The sites people looked up pass through this journal.
    systemctl stop 'systemd-journald*@argos-dns.*' 2>/dev/null || true
    rm -rf /run/log/journal/*.argos-dns
    sysctl -qw net.ipv4.ip_forward=0
    nft list tables 2>/dev/null | awk '$3 ~ /^argos/ { print "delete", $0 }' | nft -f - || true
    local optional                                      # the units of the optional packages were masked too
    optional=$(python3 -c 'import json, sys; print(*{u for p in json.load(open(sys.argv[1])) for u in p["units"]})' \
        "$DEST/current/argos/data/packages.json" 2>/dev/null || true)
    rm -rf "$DEST" /usr/local/bin/argos /run/argos "$JOURNAL" "$TMPFILES" /var/lib/argos/ids   # downloaded rules, not configuration
    for u in unbound chronyd; do
        if [ -f "$APPARMOR/usr.sbin.$u" ]; then sed -i '/# BEGIN ARGOS/,/# END ARGOS/d' "$APPARMOR/usr.sbin.$u"; fi
        if command -v apparmor_parser >/dev/null; then apparmor_parser -r "/etc/apparmor.d/usr.sbin.$u" 2>/dev/null || true; fi
    done
    if [ -e "$RESOLV_OLD" ] || [ -L "$RESOLV_OLD" ]; then
        mv -f "$RESOLV_OLD" /etc/resolv.conf
        case $(readlink /etc/resolv.conf) in */systemd/resolve/*) systemctl enable --now systemd-resolved >/dev/null 2>&1 ;; esac
    fi
    # What the network module took over goes back to Debian at the next boot.
    rm -f /etc/systemd/network/05-argos-* /etc/systemd/networkd.conf.d/argos.conf /etc/apt/sources.list.d/argos-backports.list
    for u in "$UNITS"/ifup@*.service; do
        if [ "$(readlink "$u" || true)" = /dev/null ]; then rm -f "$u"; fi
    done
    if [ -f /etc/default/networking ]; then sed -i '/^# ARGOS$/,/^EXCLUDE_INTERFACES=/d' /etc/default/networking; fi
    for u in $DISTRO_UNITS systemd-networkd-wait-online $NM_UNITS; do systemctl unmask "$u.service" >/dev/null 2>&1 || true; done
    for u in $optional; do systemctl unmask "$u" >/dev/null 2>&1 || true; done
    systemctl daemon-reload
    # apt took systemd-timesyncd out when chrony came in, so Debian's own chrony keeps the clock from here on.
    systemctl enable --now chrony >/dev/null 2>&1 || true
    if [ -n "$1" ]; then
        rm -rf /etc/argos /var/lib/argos
        say "ARGOS removido, com configuração e registros."
    else
        say "ARGOS removido. A configuração ficou em /etc/argos e /var/lib/argos."
    fi
    say "Esta máquina está sem firewall. Reinicie para a rede voltar à configuração do Debian."
}

install_packages() {
    local u p gone missing=""
    # Masked first, so that none of them starts with its default configuration during apt.
    for u in $DISTRO_UNITS; do systemctl mask --now "$u.service" >/dev/null 2>&1 || true; done
    for p in $PACKAGES; do
        dpkg-query -W -f='${db:Status-Status}' "$p" 2>/dev/null | grep -qx installed || missing="$missing $p"
    done
    [ -n "$missing" ] || return 0
    say "Instalando os pacotes do Debian:$missing"
    export DEBIAN_FRONTEND=noninteractive
    dpkg --configure -a </dev/null || true          # finishes what a power cut interrupted; apt-get refuses to work before it
    apt-get update -q
    # Another program that keeps the clock would leave to make room for chrony. Only Debian's default may go.
    # shellcheck disable=SC2086
    gone=$(apt-get -s install --no-install-recommends $missing | awk '$1 == "Remv" && $2 != "systemd-timesyncd" { print $2 }' | xargs)
    [ -z "$gone" ] || die "Para instalar o ARGOS, o Debian removeria: $gone. Remova você mesmo, se puder ficar sem, e rode de novo."
    # shellcheck disable=SC2086
    apt-get install -yq --no-install-recommends $missing </dev/null
}

fetch() { # source ref -> $RELEASES/.new, and VERSION
    local src=$1 tmp=$WORK/src new=$RELEASES/.new part
    mkdir "$tmp"
    if [ -z "$src" ]; then
        say "Baixando o ARGOS de github.com/$REPO ($2)"
        src=$WORK/argos.tar.gz
        curl -fsSL --retry 3 --proto '=https' -o "$src" "https://github.com/$REPO/archive/$2.tar.gz" ||
            die "Não consegui baixar do GitHub. Confira a internet e tente de novo."
    fi
    if [ -d "$src" ]; then
        tmp=$src
    else
        tar -xzf "$src" -C "$tmp" --strip-components=1 --no-same-owner
    fi
    [ -f "$tmp/argos/__main__.py" ] || die "Isto não parece ser o ARGOS: falta argos/__main__.py."
    rm -rf "$new"
    mkdir -p "$new"
    for part in argos web web_portal packaging install.sh README.md; do
        if [ -e "$tmp/$part" ]; then cp -r "$tmp/$part" "$new/"; fi
    done
    chown -R root:root "$new"
    chmod -R u=rwX,go=rX "$new"
    VERSION=$(PYTHONPATH=$new python3 -P -c 'import argos, argos.__main__; print(argos.__version__)') ||
        die "Esta versão do ARGOS não abre neste Debian. Nada foi trocado."
    [[ $VERSION =~ ^[0-9]+\.[0-9]+\.[0-9]+[a-z0-9.-]*$ ]] || die "Número de versão inesperado: $VERSION"
    python3 -m compileall -q "$new/argos"
    sync                                       # a power cut after the switch must not find empty files
}

point_to() { # release name; the link changes in one step
    ln -sfn "releases/$1" "$DEST/current.new"
    mv -T "$DEST/current.new" "$DEST/current"
}

# Sets PREVIOUS to the release that was in use, if any.
switch_release() {
    PREVIOUS=$(basename "$(readlink "$DEST/current" || true)")
    if [ -d "$RELEASES/$VERSION" ]; then       # the same version again
        rm -rf "$RELEASES/$VERSION.previous"
        mv "$RELEASES/$VERSION" "$RELEASES/$VERSION.previous"
        if [ "$PREVIOUS" = "$VERSION" ]; then
            PREVIOUS=$VERSION.previous
            point_to "$PREVIOUS"
        fi
    fi
    mv "$RELEASES/.new" "$RELEASES/$VERSION"
    point_to "$VERSION"
}

place_files() {
    local unit
    for unit in "$DEST"/current/packaging/*.service "$DEST"/current/packaging/units/*.service; do
        if [ -e "$unit" ]; then install -m 644 "$unit" "$UNITS/"; fi
    done
    install -m 644 "$DEST/current/packaging/$(basename "$JOURNAL")" "$JOURNAL"
    install -m 644 "$DEST/current/packaging/argos.tmpfiles" "$TMPFILES"
    systemd-tmpfiles --create "$TMPFILES"
    # -P: never import from the directory the command is typed in
    printf '#!/bin/sh\nPYTHONPATH=/opt/argos/current exec /usr/bin/python3 -P -m argos "$@"\n' >/usr/local/bin/argos
    chmod 755 /usr/local/bin/argos
    journalctl --namespace=argos-dns --vacuum-size=8M >/dev/null 2>&1 || true      # a full one, of up to 0.2.2, makes the next line fail with little memory
    systemctl daemon-reload
    local add profile
    for add in "$DEST"/current/packaging/apparmor/*; do
        profile=$(basename "$add")
        [ -f "/etc/apparmor.d/$profile" ] || continue
        touch "$APPARMOR/$profile"
        sed -i '/# BEGIN ARGOS/,/# END ARGOS/d' "$APPARMOR/$profile"
        { echo "# BEGIN ARGOS"; cat "$add"; echo "# END ARGOS"; } >>"$APPARMOR/$profile"
        if command -v apparmor_parser >/dev/null; then apparmor_parser -r "/etc/apparmor.d/$profile" || true; fi
    done
    sync                                       # an empty unit file reads as masked, and ARGOS would not start again
}

# argos-dnsmasq and argos-ulogd stay out: ARGOS starts them, DHCP only on the active firewall.
enable_units() {
    if [ -n "$NM_STOPPED" ]; then systemctl mask $NM_UNITS >/dev/null 2>&1; NM_STOPPED=""; fi
    systemctl enable argos-firewall argos argos-unbound argos-conntrackd argos-keepalived >/dev/null 2>&1
    # chrony took the place of systemd-timesyncd: one of the two must always be setting the clock.
    if [ -e "$UNITS/argos-chrony.service" ]; then
        systemctl enable argos-chrony >/dev/null 2>&1
    else
        systemctl unmask chrony >/dev/null 2>&1 && systemctl enable --now chrony >/dev/null 2>&1
    fi
}

# A Debian with a desktop. The cards keep the addresses they have while NetworkManager is stopped.
stop_network_manager() {
    systemctl is-active -q NetworkManager || return 0
    say "Este Debian usa o NetworkManager. A rede passa dele para o ARGOS"
    NM_STOPPED=1
    systemctl mask --runtime --now $NM_UNITS >/dev/null 2>&1
    systemctl reset-failed NetworkManager-wait-online >/dev/null 2>&1 || true      # stopped while waiting: not a fault
}

at_exit() {
    set +e                                     # a closed terminal, or an impatient Ctrl+C, must not stop this half way
    trap '' HUP INT TERM PIPE
    rm -rf "$WORK"
    if [ -n "$FRESH" ]; then                   # a first installation that did not finish leaves nothing running
        say "A instalação não terminou. Desfazendo, para a rede voltar ao que era"
        uninstall "$FRESH_CONFIG" >/dev/null 2>&1 || true
        sysctl -qw net.ipv4.ip_forward="$FORWARDED" || true
        # Whoever kept the network before takes the cards back now, not at the next boot.
        networkctl reload >/dev/null 2>&1 || true
        if command -v ifup >/dev/null; then ifup -a >/dev/null 2>&1; ifup -a --allow=hotplug >/dev/null 2>&1; fi
        # What somebody had typed in by hand is in no file. What is already there is left alone.
        sleep 3
        ip addr restore <"$ROUTES/addr" 2>/dev/null
        ip route restore <"$ROUTES/route4" 2>/dev/null
        ip -6 route restore <"$ROUTES/route6" 2>/dev/null
        rm -rf "$ROUTES"
        systemctl unmask --runtime $NM_UNITS >/dev/null 2>&1 || true
        local u
        for u in $WERE_ON; do systemctl enable --now "$u" >/dev/null 2>&1 || true; done
        return 0
    fi
    [ -n "$NM_STOPPED" ] || return 0           # not finished: the network goes back to how it was
    systemctl unmask --runtime $NM_UNITS >/dev/null 2>&1 || true
    systemctl start NetworkManager || true
}

# ARGOS answers on port 53. The machine itself asks ARGOS first and a public server if it is off.
take_dns() {
    if [ ! -e "$RESOLV_OLD" ] && [ ! -L "$RESOLV_OLD" ]; then
        if [ -e /etc/resolv.conf ] || [ -L /etc/resolv.conf ]; then mv /etc/resolv.conf "$RESOLV_OLD"; fi
        printf 'nameserver 127.0.0.1\nnameserver 1.1.1.1\noptions timeout:2\n' >/etc/resolv.conf
    fi
    if systemctl is-active -q systemd-resolved; then systemctl disable --now systemd-resolved >/dev/null 2>&1; fi
    local other
    other=$(ss -Hlnup 'sport = :53' | grep -v '"unbound"' || true)
    [ -z "$other" ] || die "Outro programa já usa a porta 53 (DNS). Remova-o antes de instalar: $other"
}

make_tls() {
    if [ -s /etc/argos/tls.key ] && [ -s /etc/argos/tls.crt ]; then return 0; fi
    (umask 077 && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 3650 \
        -subj "/CN=ARGOS" -addext "subjectAltName=DNS:argos,DNS:argos.lan" \
        -keyout /etc/argos/tls.key -out /etc/argos/tls.crt 2>/dev/null)
}

panel_answers() {
    local port
    port=$(grep -oE '"web_port": *[0-9]+' /etc/argos/config.json 2>/dev/null | grep -oE '[0-9]+$' | head -1) || true
    for _ in $(seq 40); do
        if curl -ksf -o /dev/null --max-time 2 "https://127.0.0.1:${port:-8443}/api/session"; then return 0; fi
        sleep 1
    done
    return 1
}

main() {
    local answers="" source="" ref=main remove="" purge=""
    while [ $# -gt 0 ]; do
        case $1 in
            --answers) answers=${2:?--answers FILE}; shift ;;
            --source) source=${2:?--source PATH}; shift ;;
            --ref) ref=${2:?--ref NAME}; shift ;;
            --uninstall) remove=1 ;;
            --purge) purge=1 ;;
            *) die "Opção desconhecida: $1" ;;
        esac
        shift
    done
    [ "$(id -u)" = 0 ] || die "Rode como administrador: ... | sudo bash"
    if [ -n "$remove" ]; then uninstall "$purge"; return; fi
    # shellcheck disable=SC1091
    [ "$(. /etc/os-release && echo "$ID $VERSION_ID")" = "debian 13" ] || die "O ARGOS precisa do Debian 13."
    [ -d /run/systemd/system ] || die "O ARGOS precisa do systemd."
    if [ -n "$answers" ] && [ ! -r "$answers" ]; then die "Não encontrei o arquivo $answers."; fi
    if [ -n "$source" ] && [ ! -e "$source" ]; then die "Não encontrei $source."; fi
    # The updater checks the release's signature; a plain download does not.
    # Without the program, the configuration is what an uninstall left: install again, and it is used.
    if [ -e /etc/argos/config.json ] && [ -e "$DEST/current/argos/updater.py" ] && [ -z "$source" ]; then
        say "O ARGOS já está instalado. Procurando uma versão nova assinada"
        PYTHONPATH=$DEST/current exec /usr/bin/python3 -P -m argos.updater now
    fi

    WORK=$(mktemp -d)
    NM_STOPPED=""
    FRESH="" WERE_ON="" FRESH_CONFIG="" FORWARDED=0 ROUTES=""
    if [ ! -e "$DEST/current" ]; then
        FRESH=1
        # The answers of an attempt that failed go with it, or the next one would not listen to new ones.
        [ -e /etc/argos/config.json ] || FRESH_CONFIG=1
        FORWARDED=$(cat /proc/sys/net/ipv4/ip_forward)
        ROUTES=$(mktemp -d)
        ip addr save >"$ROUTES/addr" 2>/dev/null || true
        ip -4 route save table main >"$ROUTES/route4" 2>/dev/null || true
        ip -6 route save table main >"$ROUTES/route6" 2>/dev/null || true
        local u
        for u in $DISTRO_UNITS systemd-resolved NetworkManager; do
            if systemctl is-active -q "$u"; then WERE_ON="$WERE_ON $u"; fi
        done
    fi
    trap at_exit EXIT
    # 1 and 2 GB of RAM show up as a little less here.
    local memory; memory=$(awk '/^MemTotal/ { print $2 }' /proc/meminfo)
    if [ "$memory" -lt 900000 ]; then
        say "Aviso: esta máquina tem menos de 1 GB de memória, o mínimo recomendado para o ARGOS. A instalação continua, mas as listas de bloqueio que não couberem ficam de fora, com um aviso no painel."
    elif [ "$memory" -lt 1800000 ]; then
        say "Esta máquina tem menos de 2 GB de memória. O ARGOS funciona, mas a detecção de invasões fica indisponível."
    fi
    umask 022                                 # the monitoring agent, not root, reads its checks in here
    install_packages
    fetch "$source" "$ref"
    install -d -m 711 /etc/argos /var/lib/argos
    switch_release
    place_files
    make_tls
    stop_network_manager
    take_dns
    sync                                      # certificate and resolv.conf: a power cut soon after would empty them

    if [ -e /etc/argos/config.json ]; then
        say "Atualizando"
        enable_units
        systemctl restart argos
        if ! panel_answers; then
            [ -n "$PREVIOUS" ] || die "O painel não respondeu. Veja: journalctl -u argos"
            say "A versão nova não respondeu. Voltando para a anterior"
            point_to "$PREVIOUS"
            rm -rf "${RELEASES:?}/$VERSION"
            place_files
            systemctl restart argos
            die "A atualização foi desfeita e a versão anterior voltou. Veja: journalctl -u argos"
        fi
        local old
        for old in "$RELEASES"/*; do
            case $(basename "$old") in "$VERSION" | "$PREVIOUS") ;; *) rm -rf "$old" ;; esac
        done
        FRESH=""
        rm -rf "$ROUTES"
        say "ARGOS atualizado para a versão $VERSION."
        return
    fi

    if [ -n "$answers" ]; then
        argos setup --answers "$answers" || die "As respostas não foram aceitas."
    elif { : </dev/tty; } 2>/dev/null; then
        argos setup </dev/tty || die "Configuração não concluída. Rode a mesma linha de novo para continuar."
    else
        # Nobody to ask: the questions are answered in the browser, with this code.
        (umask 077 && openssl rand -hex 16 >/etc/argos/setup.token)
    fi
    enable_units
    systemctl start argos-firewall
    systemctl restart argos
    panel_answers || die "O painel não respondeu. Veja: journalctl -u argos"
    FRESH=""
    rm -rf "$ROUTES"
    if [ -e /etc/argos/setup.token ]; then
        say "Abra https://$(hostname -I | cut -d' ' -f1):8443 e use este código: $(cat /etc/argos/setup.token)"
    else
        # Node b may have no address of its own on the internet side.
        if grep -q '"a"' /etc/argos/node.json; then argos setup --links || true; fi
        say "ARGOS instalado e no ar."
    fi
}

main "$@"
