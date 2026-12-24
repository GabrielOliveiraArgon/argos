#!/bin/bash
# Address lists on a real kernel: lab/test_feeds.sh [lab name]
# client -- fw1 -- isp. The isp serves the lists. The table is a minimal one with the sets the firewall module declares.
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

lab up "$LAB" fw1 client isp || exit 2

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
"""drive.py url URL... | country CODE...: what the daemon does, once. Prints a summary."""
import resource, sys, time
sys.path.insert(0, "/opt/argos")
from argos.model import Config
from argos.modules import feeds
cfg = Config.parse_obj({"firewall": {"aliases": [{"id": "x", "kind": sys.argv[1], "values": sys.argv[2:]}]}})
state = feeds.load_state()                           # due now, whatever the interval says
for s in state.values(): s["tried"] = 0
if state: feeds.write(feeds.DIR / "state.json", [feeds.json.dumps(state)])
t0 = time.time(); feeds.module.refresh(cfg)
t1 = time.time(); feeds.module.apply(cfg, "a", [])
st = feeds.module.status()["lists"][0]
print("entries", st["entries"], "error", st["error"], "| fetch %.1f s, build and swap %.1f s, peak %d MB" % (
    t1 - t0, time.time() - t1, resource.getrusage(resource.RUSAGE_SELF).ru_maxrss // 1024))
E
cat >"$TMP/argos.nft" <<'E'
table inet argos { }
delete table inet argos
table inet argos {
	set alias_x { type ipv4_addr; flags interval; auto-merge; }
	set alias6_x { type ipv6_addr; flags interval; auto-merge; }
	chain forward {
		type filter hook forward priority filter; policy accept;
		ip daddr @alias_x counter drop
		ip6 daddr @alias6_x counter drop
	}
}
include "/etc/argos/rendered/feeds/x.nf[t]"
E
for vm in fw1 client isp; do on $vm mkdir -p /opt/argos/argos /srv /etc/argos/rendered /root/t & done; wait
lab push "$LAB" fw1 argos/ /opt/argos/argos/ &
for vm in fw1 client isp; do lab push "$LAB" $vm "$TMP/" /root/t/ & done; wait
on fw1 'ip addr add 192.168.50.1/24 dev lan0; ip route add 198.51.100.0/24 via 10.10.1.1; sysctl -qw net.ipv4.ip_forward=1'
on isp 'ip addr add 198.51.100.1/24 dev wan0; ip addr add 198.51.100.66/24 dev wan0; ip route add 192.168.50.0/24 via 10.10.1.2
        python3 /root/t/lists.py
        systemd-run -q --unit=web --working-directory=/srv python3 -m http.server 8000
        systemd-run -q --unit=stream python3 /root/t/stream.py serve; sleep 1'
drive() { on fw1 "python3 /root/t/drive.py $*" 2>&1; }
# Counted by the kernel side of the tool, not by our module.
count() { on fw1 'nft -j list set inet argos alias_x' | "$PY" -c 'import json,sys; print(sum(len(x["set"].get("elem", [])) for x in json.load(sys.stdin)["nftables"] if "set" in x))'; }
has() { on fw1 "nft get element inet argos alias_x '{ $1 }' >/dev/null 2>&1 && echo yes || echo no"; }
A=http://10.10.1.1:8000/a.txt B=http://10.10.1.1:8000/b.txt

# ---------- first load: the file is ready before the rules ----------
r=$(drive url $A)
is "100 000 networks validated before the table exists" "entries 100002 error None*" "$r" "${r#*| }"
is "the firewall's ruleset loads with the file" "" "$(on fw1 'nft -f /root/t/argos.nft' 2>&1)"
is "the set holds them" 100001 "$(count)"
is "a listed address is blocked" "*100% packet loss*" "$(on client 'ping -c3 -i0.2 -W1 198.51.100.66')"
is "the others are not" "* 0% packet loss*" "$(on client 'ping -c3 -i0.2 -W1 198.51.100.1')"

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

# ---------- without internet ----------
sum() { on fw1 'sha256sum /etc/argos/rendered/feeds/x.nft'; }
before=$(sum)
lab link "$LAB" fw1 wan0 off
r=$(drive url $A)
is "source unreachable: the last good copy stays" "entries 100002 error falha ao baixar*" "$r" "${r#*| }"
is "same file on disk" "$before" "$(sum)"
is "same content in the kernel" 100001 "$(count)"
on fw1 'nft delete table inet argos && nft -f /root/t/argos.nft'
is "and after a restart of the rules" 100001 "$(count)"
lab link "$LAB" fw1 wan0 on

# ---------- countries, from the real source ----------
on fw1 'ip route add default via 10.0.2.2 dev mgmt0; echo nameserver 10.0.2.3 >/etc/resolv.conf'
r=$(drive country BR)
is "Brazil from the official registry" "entries [1-9][0-9][0-9][0-9]* error None*" "$r" "$r"
is "registro.br is in it, 8.8.8.8 is not" "yes no" "$(has 200.160.2.3) $(has 8.8.8.8)"
on fw1 'ip route del default'
r=$(drive country US)
is "another country without internet" "entries [1-9][0-9][0-9][0-9]* error falha*" "$r" "$r"
is "8.8.8.8 is in it, registro.br is not" "yes no" "$(has 8.8.8.8) $(has 200.160.2.3)"

[ $FAILED = 0 ] && echo "ALL PASS" || echo "SOME FAILED"
exit $FAILED
