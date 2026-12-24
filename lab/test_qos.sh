#!/bin/bash
# Bandwidth control in Debian 13's kernel, tc and nft.   usage: ARGOS_LAB_DIR=... lab/test_qos.sh [lab name]
# One VM is enough: lab/qos_netns.py builds the clients and two internet links in namespaces inside it.
set -u
cd "$(dirname "$0")/.."
LAB=${1:-qos}
lab() { "${PYTHON:-python3}" lab/lab.py "$@"; }
finish() { [ -n "${KEEP:-}" ] || lab down "$LAB"; exit "$1"; }
trap 'finish 1' INT TERM
lab up "$LAB" fw1 || finish 1
lab ssh "$LAB" fw1 "mkdir -p /opt/argos-test" || finish 1
for d in argos lab; do lab push "$LAB" fw1 $d/ /opt/argos-test/$d/ || finish 1; done
lab ssh "$LAB" fw1 "unshare -nm python3 /opt/argos-test/lab/qos_netns.py"
finish $?
