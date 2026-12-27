#!/bin/bash
# Address lists on a real kernel: lab/test_feeds.sh [lab name]
# client -- fw1 -- isp. The isp serves the lists. The rules are the real firewall module's, so argos/modules/firewall.py must be in the tree.
# Country data comes from the real source, through the VM's management link: that part needs internet.
set -u
cd "$(dirname "$0")/.."
LAB=${1:-feeds}
PY=${PYTHON:-python3}
FAILED=0
TMP=$(mktemp -d)
lab() { "$PY" lab/lab.py "$@"; }
on() { local vm=$1; shift; lab ssh "$LAB" "$vm" "$@" </dev/null; }
finish() { [ -n "${KEEP:-}" ] || lab down "$LAB"; rm -rf "$TMP"; }
trap finish EXIT
is() { if [[ "$3" == $2 ]]; then echo "PASS  $1${4:+ ($4)}"; else echo "FAIL  $1 -- got: ${3:0:300}"; FAILED=1; fi; }     # name, glob, actual

# 100 000 ranges take about 150 MB of nft for a moment, besides the old and the new set in the kernel: 512 MB is not enough.
lab down "$LAB"                                      # a VM left by an interrupted run would keep its old memory
ARGOS_LAB_MEM=1024 lab up "$LAB" fw1 && lab up "$LAB" client isp || exit 2

cat >"$TMP/lists.py" <<'E'
"""a.txt and b.txt: 100 000 networks each, nothing in common but 198.51.100.66, which both block."""
for name, base in ("a", 1 << 24), ("b", 5 << 24):
    with open(f"/srv/{name}.txt", "w") as f:
        f.write("198.51.100.66\n2001:db8:66::/48\n")
        for i in range(100_000):
            n = base + i * 16
            f.write(f"{n >> 24}.{n >> 16 & 255}.{n >> 8 & 255}.{n & 255}/29\n")
E
cat >"$TMP/stream.py" <<'E'
"""stream.py serve | stream.py HOST SECONDS: numbered lines over one connection; prints the longest pause."""
import socket, sys, time
if sys.argv[1] == "serve":
    s = socket.create_server(("", 9000))
    while True:
        c, _ = s.accept()
        try:
            for n in range(10**9):
                c.sendall(b"%09d\n" % n); time.sleep(0.005)
        except OSError:
            pass
c = socket.create_connection((sys.argv[1], 9000), timeout=5)
end, longest, last = time.time() + float(sys.argv[2]), 0, time.time()
for want, line in enumerate(c.makefile("rb")):
    assert int(line) == want
    longest, last = max(longest, time.time() - last), time.time()
    if last > end: break
print("unbroken" if last > end else "closed early", want, "lines, longest pause %.2f s" % longest)
E
cat >"$TMP/drive.py" <<'E'
"""drive.py url URL... | country CODE... | host NAME_OR_ADDRESS...: what the daemon does, once. Prints a summary.
SYSTEM_DNS=1: as if the DNS of ARGOS were off."""
import os, resource, sys, time
sys.path.insert(0, "/opt/argos")
from argos.model import Config
from argos.modules import feeds
cfg = Config.parse_obj({"firewall": {"aliases": [{"id": "x", "kind": sys.argv[1], "values": sys.argv[2:]}]},
                        "dns": {"enabled": "SYSTEM_DNS" not in os.environ}})
state = feeds.load_state()                           # due now, whatever the interval says
for s in state.values(): s["tried"] = 0
if state: feeds.write(feeds.DIR / "state.json", [feeds.json.dumps(state)])
t0 = time.time(); feeds.module.resolve(cfg, "a", ["x"]) if sys.argv[1] == "host" else feeds.module.refresh(cfg)
t1 = time.time()
try: feeds.module.apply(cfg, "a", [])
except RuntimeError as e: sys.exit(f"apply: {e}")
st = feeds.module.status()["lists"][0]
print("entries", st["entries"], "error", st["error"], "| fetch %.1f s, build and swap %.1f s, peak %d MB" % (
    t1 - t0, time.time() - t1, resource.getrusage(resource.RUSAGE_SELF).ru_maxrss // 1024))
E
cat >"$TMP/age.py" <<'E'
"""age.py [ADDRESS...]: what node a saw becomes two hours older, all of it or only these addresses."""
import json, pathlib, sys
f = pathlib.Path("/var/lib/argos/shared/hosts-a.json"); doc = json.loads(f.read_text())
for h in doc.values():
    h["seen"] = {a: t - 7200 * (a in sys.argv[1:] or not sys.argv[1:]) for a, t in h["seen"].items()}
f.write_text(json.dumps(doc))
E
cat >"$TMP/rules.py" <<'E'
"""rules.py list|allbut: the firewall module with one rule, "drop what is on the list" or "drop all but the list"."""
import pathlib, sys
sys.path.insert(0, "/opt/argos")
from argos.model import Config
from argos.modules.firewall import module
cfg = Config.parse_obj({
    "interfaces": [{"id": "lan", "device": "lan0", "role": "lan"}, {"id": "wan1", "device": "wan0", "role": "wan"},
                   {"id": "mgmt", "device": "mgmt0", "role": "sync"}],
    "system": {"web_interfaces": ["lan", "mgmt"]},
    "firewall": {"aliases": [{"id": "x", "kind": "url", "values": ["https://example.com/x"]}], "rules": [
        {"id": "feed", "action": "drop", "destination": {"address_aliases": ["x"], "invert": sys.argv[1] == "allbut"}},
        {"id": "lan_out", "action": "allow", "interfaces": ["lan"]}]}})
[f] = module.render(cfg, "a")
errors = module.check({f.path: pathlib.Path(f.path)}) if pathlib.Path(f.path).write_text(f.content) else []
if errors: sys.exit("\n".join(errors))
module.apply(cfg, "a", [f.path])
print("loaded")
E
for vm in fw1 client isp; do on $vm mkdir -p /opt/argos/argos /srv /etc/argos/rendered /root/t & done; wait
lab push "$LAB" fw1 argos/ /opt/argos/argos/ &
for vm in fw1 client isp; do lab push "$LAB" $vm "$TMP/" /root/t/ & done; wait
on fw1 'ip addr add 192.168.50.1/24 dev lan0; ip route add 198.51.100.0/24 via 10.10.1.1'
on isp 'ip addr add 198.51.100.1/24 dev wan0; ip addr add 198.51.100.66/24 dev wan0; ip route add 192.168.50.0/24 via 10.10.1.2
        python3 /root/t/lists.py
        systemd-run -q --unit=web --working-directory=/srv python3 -m http.server 8000
        systemd-run -q --unit=stream python3 /root/t/stream.py serve; sleep 1'
drive() { on fw1 "python3 /root/t/drive.py $*" 2>&1; }
# Counted by the kernel side of the tool, not by our module.
count() { on fw1 'nft -j list set inet argos alias_x' | "$PY" -c 'import json,sys; print(sum(len(x["set"].get("elem", [])) for x in json.load(sys.stdin)["nftables"] if "set" in x))'; }
has() { on fw1 "nft get element inet argos alias_x '{ $1 }' >/dev/null 2>&1 && echo yes || echo no"; }
A=http://10.10.1.1:8000/a.txt B=http://10.10.1.1:8000/b.txt

rules() { on fw1 "python3 /root/t/rules.py $1" 2>&1; }
reach() { on client "ping -c3 -i0.2 -W1 198.51.100.$1 >/dev/null 2>&1 && echo open || echo blocked"; }

is "fw1 has the memory asked for" yes "$(on fw1 "free -m | awk '/^Mem/{print (\$2 > 900 ? \"yes\" : \$2)}'")"

# ---------- "all but this list" before and after the first download ----------
is "the rules load without a list" loaded "$(rules allbut)"
is "all but the list: cuts nothing while there is no list" "open open" "$(reach 1) $(reach 66)"
r=$(drive url $A)
is "first download of 100 000 networks, live" "entries 100002 error None*" "$r" "${r#*| }"
is "now it counts, without a reload" "blocked open" "$(reach 1) $(reach 66)"
is "and as soon as the rules are loaded again" "loaded blocked open" "$(rules allbut) $(reach 1) $(reach 66)"

# ---------- what is on the list ----------
is "the rules load with the file" loaded "$(rules list)"
is "the set holds it" 100001 "$(count)"
is "a listed address is blocked, the others are not" "blocked open" "$(reach 66) $(reach 1)"

# ---------- swaps under traffic ----------
on client 'python3 /root/t/stream.py 198.51.100.1 75' >"$TMP/stream.out" 2>&1 & STREAM=$!
on client 'ping -i0.01 -w75 -q 198.51.100.66' >"$TMP/ping.out" 2>&1 & PING=$!
sleep 2
for u in $B $A $B $A; do
  r=$(drive url $u)
  is "live swap of 100 000 networks" "entries 100002 error None*" "$r" "${r#*| }"
  [ $u = $B ] && is "new content in, old out" "yes no" "$(has 5.0.0.1) $(has 1.0.0.1)"
done
is "the traffic ran during all the swaps" yes "$(kill -0 $STREAM $PING 2>/dev/null && echo yes || echo no)"
wait $STREAM $PING
s=$(cat "$TMP/stream.out")
is "an open connection went through every swap" "unbroken*" "$s" "$s"
is "never a moment without the block" "*, 0 received,*" "$(cat "$TMP/ping.out")"

# ---------- without memory ----------
r=$(on fw1 "systemd-run -q --pipe --wait -p MemoryMax=130M -p MemorySwapMax=0 -p OOMPolicy=continue python3 /root/t/drive.py url $B" 2>&1)
is "too little memory: only nft dies, and the reason is said" "apply: lista x: @(faltou|o nftables demorou)*" "$r" "$r"
is "the list in use stays whole" "100001 yes no" "$(count) $(has 1.0.0.1) $(has 5.0.0.1)"

# ---------- without internet ----------
sum() { on fw1 'sha256sum /etc/argos/rendered/feeds/x.nft'; }
before=$(sum)
lab link "$LAB" fw1 wan0 off
r=$(drive url $A)
is "source unreachable: the last good copy stays" "entries 100002 error falha ao baixar*" "$r" "${r#*| }"
is "same file on disk" "$before" "$(sum)"
is "same content in the kernel" 100001 "$(count)"
on fw1 'nft delete table inet argos && nft -f /etc/argos/rendered/argos.nft'
is "and after a restart of the rules" 100001 "$(count)"
lab link "$LAB" fw1 wan0 on
on fw1 'sleep 2; ip route replace 198.51.100.0/24 via 10.10.1.1'       # networkd drops it with the cable
is "the way out is back" open "$(reach 1)"

# ---------- names ----------
# The isp knows the names; a small forwarder stands in for ARGOS's own DNS on fw1.
SITE=site.example
names() { on isp "printf '%s $SITE\n' $* >/srv/names; systemctl kill -s HUP names 2>/dev/null; sleep 0.5"; }
ready() { on fw1 'nft list set inet argos ready_x' | grep -q 'ipv4, ipv6' && echo ready || echo waiting; }
names 198.51.100.66 2001:db8:66::66
on isp 'systemd-run -q --unit=names dnsmasq -k -C /dev/null --no-resolv --no-hosts --addn-hosts=/srv/names --bind-interfaces --listen-address=10.10.1.1; sleep 1'
on fw1 'systemd-run -q --unit=own-dns dnsmasq -k -C /dev/null --no-resolv --no-hosts --cache-size=0 --bind-interfaces --listen-address=127.0.0.1 --server=10.10.1.1; sleep 1'
r=$(drive host nada.example 203.0.113.0/24)
is "a name that never resolved: the rest of the group counts, but it is not ready" "entries 1 error o nome nada.example não resolve* waiting" "$r $(ready)"
r=$(drive host $SITE 203.0.113.0/24)
is "a name and a network in one group" "entries 3 error None* ready" "$r $(ready)" "${r#*| }"
is "both are in the set" "yes yes no" "$(has 198.51.100.66) $(has 203.0.113.7) $(has 198.51.100.1)"
is "the address of the name is blocked, the others are not" "blocked open" "$(reach 66) $(reach 1)"
names 198.51.100.1
r=$(drive host $SITE)
is "the name moved: the new address counts, the old one stays for an hour" "entries 3 error None* blocked blocked" "$r $(reach 1) $(reach 66)"
on fw1 'python3 /root/t/age.py 198.51.100.66 2001:db8:66::66'
r=$(drive host $SITE)
is "after the hour only the new one is left" "entries 1 error None* blocked open" "$r $(reach 1) $(reach 66)"
on isp 'systemctl stop names'; on fw1 'python3 /root/t/age.py'
r=$(drive host $SITE)
is "the name stops resolving: its last address stays, with a warning" "entries 1 error o nome $SITE não resolve* ready blocked" "$r $(ready) $(reach 1)"
on fw1 'cd /var/lib/argos/shared && mv hosts-a.json hosts-b.json'
r=$(drive host $SITE)
is "a node that never resolved it uses what the other one saw" "entries 1 error* ready blocked" "$r $(ready) $(reach 1)"
on fw1 'rm -f /var/lib/argos/shared/hosts-*.json /etc/resolv.conf; systemctl stop own-dns; echo nameserver 10.10.1.1 >/etc/resolv.conf'
names 198.51.100.66
on isp 'systemd-run -q --unit=names dnsmasq -k -C /dev/null --no-resolv --no-hosts --addn-hosts=/srv/names --bind-interfaces --listen-address=10.10.1.1; sleep 1'
r=$(on fw1 "SYSTEM_DNS=1 python3 /root/t/drive.py host $SITE" 2>&1)
is "with the DNS of ARGOS off, the system's is used" "entries 1 error None* blocked open" "$r $(reach 66) $(reach 1)"

# ---------- countries, from the real source ----------
on fw1 'ip route add default via 10.0.2.2 dev mgmt0; rm -f /etc/resolv.conf; echo nameserver 10.0.2.3 >/etc/resolv.conf'
r=$(drive country BR)
is "Brazil from the official registry" "entries [1-9][0-9][0-9][0-9]* error None*" "$r" "$r"
is "registro.br is in it, 8.8.8.8 is not" "yes no" "$(has 200.160.2.3) $(has 8.8.8.8)"
on fw1 'ip route del default; sysctl -qw net.ipv6.conf.mgmt0.disable_ipv6=1'      # VirtualBox gives IPv6 too, when the host has it
r=$(drive country US)
is "another country without internet" "entries [1-9][0-9][0-9][0-9]* error falha*" "$r" "$r"
is "8.8.8.8 is in it, registro.br is not" "yes no" "$(has 8.8.8.8) $(has 200.160.2.3)"

echo "INFO  $(on fw1 'uname -r; nft --version; free -m | sed -n 2p; dmesg | grep -c "Out of memory"' | tr '\n' ' ')"
[ $FAILED = 0 ] && echo "ALL PASS" || echo "SOME FAILED"
exit $FAILED
