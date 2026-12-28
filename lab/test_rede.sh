#!/bin/bash
# The network cases of lab/rede in one Debian 13 VM: the office, the providers and the firewalls are namespaces inside it.
#   usage: ARGOS_LAB_DIR=... ARGOS_LAB_MEM=2048 ARGOS_LAB_CPUS=4 lab/lab.py turn rede lab/test_rede.sh rede "links:24 nat:4" [REGEX]
# AREA:WORLDS says in how many worlds at once an area runs. One JSON per world goes to $OUT (default lab/rede/resultado).
# ARGOS_SRC=directory tests another copy of argos/, for example the version before a fix.
# Needs internet in the VM for the VPN packages.
# banda is not in the default list: it needs a VM with one processor (ARGOS_LAB_CPUS=1, "banda:1"). With four, some VMs of VirtualBox
# wake up to a second late, and then even the kernel's own limiter, without ARGOS, delivers from 0 to 94% of its speed.
set -u
cd "$(dirname "$0")/.." || exit 1
L=${1:-rede}; areas=${2:-"regras:4 nat:4 rotas:4 links:24 ha:8 vpn:6 ipv6:4 diversos:3 parear:1 havpn:6 nomes:5 modem:1"}; only=${3:-}; failed=0
out=${OUT:-lab/rede/resultado}; mkdir -p "$out"
lab() { "${PYTHON:-python3}" lab/lab.py "$@"; }
finish() { [ -n "${KEEP:-}" ] || lab down "$L"; exit $failed; }
trap 'failed=1; finish' INT TERM
# The laptop is in use: take what is free (lab.py wants 1200 MB left over), and fewer worlds in a smaller VM.
want=${ARGOS_LAB_MEM:-2048}; free=$(($(awk '/^MemAvailable/{print int($2/1024)}' /proc/meminfo) - 1200 - 200))
mem=$((free < want ? free : want)); [ $mem -ge 1536 ] || mem=1536
export ARGOS_LAB_MEM=$mem; echo "== VM of $mem MB"
lab up "$L" fw1 || { failed=1; finish; }
lab ssh "$L" fw1 'ip route replace default via 10.0.2.2 dev mgmt0; rm -f /etc/resolv.conf; echo nameserver 10.0.2.3 >/etc/resolv.conf
  export DEBIAN_FRONTEND=noninteractive; systemctl mask openvpn.service strongswan.service >/dev/null 2>&1
  { apt-get update -q && apt-get install -yq --no-install-recommends wireguard-tools openvpn charon-systemd strongswan-swanctl \
    libstrongswan-standard-plugins python3-cryptography python3-uvicorn python3-unbound python3-re2; } >/root/apt.log 2>&1 || { tail -5 /root/apt.log; exit 1; }
  modprobe -a sctp wireguard ifb nf_conntrack nfnetlink_log veth sch_netem sch_cake sch_htb xfrm_interface 2>&1 | head -3
  apparmor_parser -R /etc/apparmor.d/usr.sbin.unbound   # it knows the real paths, not the ones of a firewall in a namespace; test_dns.sh runs with it
  sysctl -qw fs.inotify.max_user_instances=4096 fs.file-max=1000000; mkdir -p /opt/a/lab' || { failed=1; finish; }
lab push "$L" fw1 "${ARGOS_SRC:-argos}/" /opt/a/argos/ && lab push "$L" fw1 packaging/ /opt/a/packaging/ && lab push "$L" fw1 lab/rede/ /opt/a/lab/rede/ || { failed=1; finish; }
[ -z "${HOLD:-}" ] || { echo ready; while [ -e "$HOLD" ]; do sleep 1; done; finish; }      # a VM to work in by hand while the file exists
for spec in $areas; do
  area=${spec%:*}; n=${spec#*:}; n=$((n * mem / want)); [ $n -ge 1 ] || n=1
  own="--pid --fork --kill-child --mount-proc"; [ $area != modem ] || own=      # modem reaches the cards of the VM through its process 1
  lab ssh "$L" fw1 "cd /opt/a; ulimit -n 65536; mkdir -p /root/r; for i in \$(seq $n); do REDE_ESPERA=${REDE_ESPERA:-0.8} REDE_PARTE=\$i/$n \
    unshare -nm $own python3 lab/rede/rodar.py $area '$only' /root/r/$area-\$i.json >/root/r/$area-\$i.log 2>&1 & done; wait
    cat /root/r/$area-*.log | grep -v '^==' | sort -k2; cat /root/r/$area-*.log | grep '^=='" || failed=1
done
lab ssh "$L" fw1 'tar c -C /root r; rm -r /root/r' | { run=$out/$(date +%m%d-%H%M%S); mkdir -p "$run"; tar x -C "$run" --strip-components=1; }      # a round of a few cases must not erase the others
finish
