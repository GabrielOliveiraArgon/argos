#!/bin/bash
# Links in real VMs: addresses, failover (cable, then loss beyond the cable), stable return,
# open connections, balancing and DHCP.   usage: ARGOS_LAB_DIR=... lab/test_wan.sh [lab name]
# Runs network and wan through a small driver, without the daemon, with a minimal nftables
# table that marks connections the way the firewall module does. PYTHON picks the interpreter.
set -u
cd "$(dirname "$0")/.."
LAB=${1:-wan}
lab() { "${PYTHON:-python3}" lab/lab.py "$@"; }
fw() { lab ssh "$LAB" fw1 "$@"; }
failed=0
check() { if [ "$2" = 0 ]; then echo "PASS $1"; else echo "FAIL $1"; failed=1; fi; }
finish() { [ -n "${KEEP:-}" ] || lab down "$LAB"; exit $failed; }
trap 'failed=1; finish' INT TERM
lab up "$LAB" fw1 client isp || { failed=1; finish; }
# Not in the base image: ppp and ifupdown here, a PPPoE server on the provider's side, and
# Debian's normal kernel (the cloud one has no PPPoE). Needs internet, about three minutes.
prepare() { lab ssh "$LAB" "$1" "dpkg -s ${*:2} >/dev/null 2>&1 && modprobe pppoe 2>/dev/null && exit 0
  ip route replace default via 10.0.2.2 dev mgmt0; rm -f /etc/resolv.conf; echo nameserver 10.0.2.3 > /etc/resolv.conf
  export DEBIAN_FRONTEND=noninteractive; { apt-get update -q && apt-get install -yq --no-install-recommends linux-image-amd64 ${*:2}; } >/root/apt.log 2>&1 || { tail -5 /root/apt.log; exit 1; }
  rm -f /boot/vmlinuz-*cloud* /boot/initrd.img-*cloud*; update-grub >/dev/null 2>&1; ip route del default via 10.0.2.2 dev mgmt0; systemd-run -q --on-active=1 reboot"; }
prepare fw1 ppp ifupdown & prepare isp ppp pppoe & wait; sleep 12
lab up "$LAB" fw1 client isp >/dev/null
fw 'modprobe pppoe && command -v pppd ifup >/dev/null' && lab ssh "$LAB" isp 'modprobe pppoe && command -v pppoe-server >/dev/null'; check "ppp, pppoe and ifupdown available in the VMs" $?
fw "mkdir -p /opt/argos-test"
for l in wan0 wan1; do lab link "$LAB" fw1 $l on; done
lab push "$LAB" fw1 argos/ /opt/argos-test/argos/ || { failed=1; finish; }

lab ssh "$LAB" isp 'cat > /root/server.py; for a in 1.1.1.1 1.0.0.1 $(seq -f 9.9.9.%g 1 40); do ip addr replace $a/32 dev lo; done
  systemctl stop server 2>/dev/null; nft delete table inet cut 2>/dev/null; systemd-run -q --collect --unit=server python3 /root/server.py' <<'E2'
import socketserver
class H(socketserver.StreamRequestHandler):
    def handle(self):                      # say which address the client arrived from, then echo
        self.wfile.write((self.client_address[0] + "\n").encode())
        for line in self.rfile:
            self.wfile.write(line)
class S(socketserver.ThreadingTCPServer):
    allow_reuse_address = daemon_threads = True
S(("0.0.0.0", 80), H).serve_forever()
E2

lab ssh "$LAB" client 'cat > /root/c.py' <<'E2'
"""watch FILE: new connection five times a second. hold FILE: one connection kept open. spread: 40 destinations."""
import socket, sys, time
def ask(ip="9.9.9.9"):
    s = socket.create_connection((ip, 80), 0.5)
    return s, s.makefile().readline().strip()
if sys.argv[1] == "spread":
    print(*sorted({ask(f"9.9.9.{i}")[1] for i in range(1, 41)}))
    sys.exit()
out = open(sys.argv[2], "w", buffering=1)
if sys.argv[1] == "hold":
    s, who = ask()
    s.settimeout(3)
    while True:
        s.sendall(b"x\n")
        if not s.recv(10):
            sys.exit("closed")
        print(time.time(), who, file=out)
        time.sleep(0.3)
while True:
    try:
        s, who = ask(); s.close()
        print(time.time(), who, file=out)
    except OSError:
        pass
    time.sleep(0.2)
E2

fw 'cat > /root/drv.py' <<'E2'
"""conf VARIANT writes /root/conf.json; run applies it whenever it changes and runs the links."""
import asyncio, json, subprocess, sys, time
from pathlib import Path
sys.path.insert(0, "/opt/argos-test")
from argos.contracts import Context
from argos.model import Config
from argos.modules import network, wan
MODS = [network.module, wan.module]
CONF, DONE, STATE, EVENTS = Path("/root/conf.json"), Path("/run/done"), Path("/run/state.json"), Path("/run/events.log")

def conf(kind):
    st = lambda i, *a: {"id": i, "device": i, "role": i[:3] if i[:3] in ("lan", "wan") else "sync", "mode": "static", "addresses": {"a": list(a)}}
    ifs = [st("lan0", "192.168.50.2/24", "192.168.50.1/24"), st("wan0", "10.10.1.2/24"), st("wan1", "10.10.2.2/24")]
    if kind == "second":                             # bridge, bond, PPPoE, IPv6 announcements
        ifs[0].update(device="br0", kind="bridge", members=["lan0"], ipv6_ra=True)
        ifs[0]["addresses"]["a"].append("2001:db8:50::1/64")
        ifs[2] = {"id": "wan1", "device": "wan1", "role": "wan", "mode": "pppoe", "pppoe_user": "cartorio@lab", "pppoe_password": "se#nha'1"}
        ifs.append({**st("sync0", "172.31.0.1/30"), "device": "bond0", "kind": "bond", "members": ["sync0"]})
    if kind == "ifupdown":
        ifs = ifs[:2] + [st("sync0", "172.31.0.1/30", "172.31.0.9/30")]
    if kind == "dhcp":
        ifs[2] = {"id": "wan1", "device": "wan1", "role": "wan", "mode": "dhcp"}
    if kind in ("failover", "balance"):
        ifs.append({"id": "vlan20", "device": "lan0.20", "role": "opt", "mode": "static", "vlan_parent": "lan0", "vlan_id": 20,
                    "addresses": {"a": ["192.168.20.1/24"]}})
    gws = [{"id": "g0", "description": "Link 1", "interface": "wan0", "address": "10.10.1.1", "monitor": "1.1.1.1", "tier": 1},
           {"id": "g1", "description": "Link 2", "interface": "wan1", "address": "dhcp" if kind in ("dhcp", "second") else "10.10.2.1",
            "monitor": "1.0.0.1", "tier": 1 if kind == "balance" else 2}]
    if kind == "ifupdown":
        gws = gws[:1]
    routes = [{"id": "r1", "network": "10.99.0.0/16", "via": "192.168.50.100"}]
    CONF.write_text(json.dumps({"system": {"site_name": str(time.time())}, "interfaces": ifs, "gateways": gws, "static_routes": routes}))

class Store:
    def event(self, level, source, message, data=None):
        with EVENTS.open("a") as f:
            print(f"{time.time():.2f} {level} {message}", file=f)

def apply(cfg):
    for m in MODS:
        files = m.render(cfg, "a")
        for f in files:
            Path(f.path).parent.mkdir(parents=True, exist_ok=True)
            Path(f.path).write_text(f.content)
        errors = m.check({f.path: Path(f.path) for f in files})
        if errors:
            raise RuntimeError(errors)
        m.apply(cfg, "a", [f.path for f in files])

async def run():
    cfg, seen = None, None
    ctx = Context("a", lambda: cfg, Store())
    tasks = []
    while True:
        text = CONF.read_text()
        if text != seen:
            seen, cfg = text, Config.parse_raw(text)
            try:
                await asyncio.to_thread(apply, cfg)
                DONE.write_text("ok")
            except Exception as e:
                DONE.write_text(f"erro: {e}")
            tasks = tasks or [asyncio.create_task(m.run(ctx)) for m in MODS]
        ctx.state["ha_role"] = Path("/run/role").read_text().strip() if Path("/run/role").exists() else "standalone"
        STATE.write_text(json.dumps(ctx.state.get("gateways", {})))
        await asyncio.sleep(0.1)

if sys.argv[1] == "conf":
    conf(sys.argv[2])
elif sys.argv[1] == "unload":                        # a first installation that fails: apply, then undo
    def look():
        out = subprocess.run("ip -br -4 a | sed 's/ metric [0-9]*//g' | awk '{$1=$1;print}'; ip rule; ip route show default; ls /etc/systemd/network", shell=True, capture_output=True, text=True)
        return out.stdout
    before = look()
    apply(Config.parse_raw(CONF.read_text()))
    during = look()
    for m in MODS[::-1] * 2:
        m.unload()
    time.sleep(3)
    print("ok" if look() == before != during else f"BEFORE\n{before}\nDURING\n{during}\nAFTER\n{look()}")
else:
    asyncio.run(run())
E2

fw 'cat > /root/marks.nft; sysctl -qw net.ipv4.ip_forward=1; nft delete table inet argos 2>/dev/null; nft -f /root/marks.nft' <<'E2'
table inet argos {
  chain pre { type filter hook prerouting priority mangle; ct mark and 0xfff != 0 iifname "lan0" meta mark set ct mark and 0xfff
  }
  chain post { type filter hook postrouting priority mangle
    fib saddr type != local ct state new ct mark and 0xfff == 0 oifname "wan0" ct mark set 0x101
    fib saddr type != local ct state new ct mark and 0xfff == 0 oifname "wan1" ct mark set 0x102
  }
  chain nat { type nat hook postrouting priority srcnat; iifname "lan0" oifname { "wan0", "wan1" } masquerade
  }
}
E2

driver() { fw 'systemctl reset-failed drv 2>/dev/null; systemctl stop drv 2>/dev/null; systemd-run -q --unit=drv python3 /root/drv.py run'; }
apply() { fw "rm -f /run/done; python3 /root/drv.py conf $1; for i in \$(seq 150); do [ -s /run/done ] && break; sleep .1; done; cat /run/done; echo"; }
client() { lab ssh "$LAB" client "$@"; }
# wait_event TEXT SECONDS: seconds until fw1 logs the text, counted from $T0; fails on timeout
wait_event() { fw "for i in \$(seq $(($2 * 5))); do t=\$(awk -v t0=$T0 '\$1>=t0 && /$1/ {print \$1; exit}' /run/events.log 2>/dev/null)
  [ -n \"\$t\" ] && { awk -v a=\$t -v b=$T0 'BEGIN{printf \"%.1f\\n\", a-b}'; exit 0; }; sleep .2; done; echo timeout; exit 1"; }
now() { fw 'date +%s.%N'; }
# gap FILE: longest silence, in seconds, in a client log; also the last address seen
gap() { client "awk 'NR>1 && \$1-p>m {m=\$1-p} {p=\$1; w=\$2} END {printf \"%.1f %s\\n\", m, w}' $1"; }
under() { awk -v a="$1" -v b="$2" 'BEGIN{exit !(a!="" && a+0<b)}'; }
watch() { client "systemctl stop watch 2>/dev/null; systemd-run -q --collect --unit=watch python3 /root/c.py watch $1"; sleep 1; }

echo "== addresses, VLAN, routes"
fw 'rm -f /run/events.log /run/state.json; for p in $(ip rule | grep -oP "^1[0-3]\d\d(?=:)"); do ip rule del pref $p; done'
fw 'python3 /root/drv.py conf failover'; driver; sleep 1; r=$(apply failover); [ "$r" = ok ]; check "apply ($r)" $?
fw 'ip -br a show lan0 | grep -q "192.168.50.2/24.*192.168.50.1/24" && ip -d link show lan0.20 | grep -q "vlan protocol 802.1Q id 20" && ip a show lan0.20 | grep -q 192.168.20.1/24'; check "static addresses and VLAN 20" $?
fw 'ip route get 10.99.1.1 | grep -q "via 192.168.50.100 dev lan0"'; check "static route" $?
fw 'ip route show default | head -1 | grep -q "via 10.10.1.1 dev wan0"'; check "default route through tier 1" $?
fw 'ip addr add 10.10.1.50/24 dev wan0'
r=$(apply dhcp); r2=$(apply failover); [ "$r$r2" = okok ]; check "reapply with another shape and back ($r, $r2)" $?
fw 'ip a show wan0 | grep -q 10.10.1.50/24'; check "a virtual IP added by keepalived survives an apply" $?
fw 'ip a show lan0.20 | grep -q 192.168.20.1/24'; check "VLAN removed and created again" $?
fw 'ip addr del 10.10.1.50/24 dev wan0; systemctl restart systemd-networkd; sleep 3; ip rule | grep -c "lookup 10[12]" | grep -qx 4 && ip route show default | grep -q "dev wan0 proto 241"'; check "rules and routes survive a networkd restart" $?
driver; sleep 3

echo "== cable cut"
watch /root/w1; sleep 3; T0=$(now); lab link "$LAB" fw1 wan0 off
r=$(wait_event 'Link 1 caiu' 20); check "down detected after ${r}s" $?; sleep 3
read -r g w < <(gap /root/w1); under "$g" 3 && [ "$w" = 10.10.2.2 ]; check "new connections moved to wan1, outage ${g}s (limit 3)" $?
client "systemd-run -q --collect --unit=hold python3 /root/c.py hold /root/h1"; sleep 1
fw 'systemctl restart drv; sleep 3; ip route show default | grep -q "dev wan1 proto 241"'; check "a daemon restart keeps traffic away from the dead link" $?
watch /root/w2; T0=$(now); lab link "$LAB" fw1 wan0 on
r=$(wait_event 'Link 1 voltou' 60); check "back after ${r}s of clean probes" $?; under 19 "$r"; check "return waited for stability" $?; sleep 3
read -r g w < <(gap /root/w2); under "$g" 1.5 && [ "$w" = 10.10.1.2 ]; check "return without outage, longest gap ${g}s" $?
read -r g w < <(gap /root/h1); client "systemctl is-active -q hold && [ \$(awk -v n=\$(date +%s) 'END{print (n-\$1<3)}' /root/h1) = 1 ]"; check "connection opened on wan1 survived the return, gap ${g}s" $?

echo "== loss beyond the cable"
watch /root/w3; sleep 2; T0=$(now)
lab ssh "$LAB" isp 'nft add table inet cut; nft add chain inet cut in "{ type filter hook input priority 0; }"; nft add rule inet cut in iifname wan0 drop'
r=$(wait_event 'Link 1 caiu' 30); check "down detected after ${r}s" $?; sleep 3
read -r g w < <(gap /root/w3); under "$g" 8 && [ "$w" = 10.10.2.2 ]; check "new connections moved to wan1, outage ${g}s (limit 8)" $?
watch /root/w4; T0=$(now); lab ssh "$LAB" isp 'nft delete table inet cut'
r=$(wait_event 'Link 1 voltou' 90); check "back after ${r}s of clean probes" $?; sleep 3
read -r g w < <(gap /root/w4); under "$g" 1.5 && [ "$w" = 10.10.1.2 ]; check "return without outage, longest gap ${g}s" $?

echo "== both links down"
T0=$(now); lab link "$LAB" fw1 wan0 off; lab link "$LAB" fw1 wan1 off
r=$(wait_event 'Nenhum link' 20); check "reported as critical after ${r}s" $?
T0=$(now); lab link "$LAB" fw1 wan1 on; r=$(wait_event 'Link 2 voltou' 20); check "first link to answer is used at once, ${r}s" $?
sleep 1; fw 'ip route show default | grep -q "dev wan1 proto 241"'; check "default route through the only live link" $?
lab link "$LAB" fw1 wan0 on; driver; sleep 1; fw 'systemctl stop drv; for p in 1101 1102 1301 1302; do ip rule del pref $p 2>/dev/null; done'; driver

echo "== balancing"
r=$(apply balance); sleep 2; w=$(client 'python3 /root/c.py spread'); [ "$r" = ok ] && [ "$w" = "10.10.1.2 10.10.2.2" ]; check "40 destinations leave by both links ($w)" $?
lab link "$LAB" fw1 wan1 off; sleep 3; w=$(client 'python3 /root/c.py spread'); [ "$w" = 10.10.1.2 ]; check "with wan1 out everything uses wan0 ($w)" $?
lab link "$LAB" fw1 wan1 on

echo "== DHCP on wan1"
lab ssh "$LAB" isp 'pkill dnsmasq; dnsmasq --port=0 --interface=wan1 --bind-interfaces --dhcp-range=10.10.2.100,10.10.2.120,2m --dhcp-option=3,10.10.2.1'
r=$(apply dhcp); [ "$r" = ok ]; check "apply ($r)" $?
fw 'for i in $(seq 100); do ip route show table 102 | grep -q "via 10.10.2.1 dev wan1" && break; sleep .2; done; ip -br a show wan1 | grep -q "10.10.2.1[01]" && ! ip -br a show wan1 | grep -q 10.10.2.2/ && ip route show table 102 | grep -q "via 10.10.2.1 dev wan1"'; check "address and gateway from the lease, old address gone" $?
fw 'for i in $(seq 100); do ip rule | grep -q "^1102:" && exit 0; sleep .1; done; exit 1'; check "DHCP link ready within 10 s of its lease" $?
T0=$(now); lab link "$LAB" fw1 wan0 off; wait_event 'Link 1 caiu' 20 >/dev/null; sleep 1
w=$(client 'python3 /root/c.py spread'); [[ "$w" == 10.10.2.1[01]? ]]; check "traffic leaves by the DHCP link ($w)" $?
lab link "$LAB" fw1 wan0 on

echo "== bridge, bond, PPPoE, IPv6"
fw 'systemctl stop drv'
lab push "$LAB" fw1 packaging/units/ /root/units/; fw 'cp /root/units/argos-pppoe@.service /etc/systemd/system/; systemctl daemon-reload'
lab ssh "$LAB" isp "pkill dnsmasq; modprobe pppoe; echo '\"cartorio@lab\" * \"se#nha'\''1\" *' > /etc/ppp/chap-secrets
  printf 'require-chap\nlcp-echo-interval 5\nlcp-echo-failure 3\nnoipv6\n' > /etc/ppp/pppoe-server-options
  systemctl stop pppoes 2>/dev/null; systemd-run -q --collect --unit=pppoes pppoe-server -F -I wan1 -L 10.20.0.1 -R 10.20.0.100 -N 5"
client 'sysctl -qw net.ipv6.conf.lan0.disable_ipv6=0 net.ipv6.conf.lan0.accept_ra=2 net.ipv6.conf.lan0.autoconf=1; ip addr replace fe80::100/64 dev lan0 nodad'
fw 'systemctl start drv 2>/dev/null'; driver; r=$(apply second); [ "$r" = ok ]; check "apply ($r)" $?
fw 'ip link show master br0 | grep -q lan0 && ip link show master bond0 | grep -q sync0 && ip a show bond0 | grep -q 172.31.0.1/30'; check "bridge and bond hold their ports and addresses" $?
fw 'for i in $(seq 100); do ip a show ppp_wan1 2>/dev/null | grep -q "10.20.0.1/32" && break; sleep .3; done; ip a show ppp_wan1 | grep -q "10.20.0.1/32"'; check "PPPoE session with user and password" $?
fw 'for i in $(seq 100); do ip route show table 102 | grep -q "dev ppp_wan1" && ip rule | grep -q "^1102:" && exit 0; sleep .3; done; exit 1'; check "PPPoE link up and routed" $?
fw "nft add rule inet argos nat iifname br0 masquerade; nft add rule inet argos post ct state new oifname ppp_wan1 ct mark set 0x102"
fw 'for i in $(seq 100); do grep -q 3 /sys/class/net/lan0/brport/state && exit 0; sleep .1; done; exit 1'; check "bridge forwards within 10 s" $?
w=$(client 'python3 /root/c.py spread'); [ "$w" = 10.10.1.2 ]; check "clients reach the internet through the bridge ($w)" $?
T0=$(now); lab link "$LAB" fw1 wan0 off; r=$(wait_event 'Link 1 caiu' 20); sleep 1
w=$(client 'python3 /root/c.py spread'); [[ "$w" == 10.20.0.1* ]]; check "failover from cable to PPPoE ($w)" $?
lab link "$LAB" fw1 wan0 on
client 'for i in $(seq 50); do ip -6 a show lan0 | grep -q 2001:db8:50: && ip -6 route show default | grep -q "dev lan0" && exit 0; sleep .2; done; exit 1'; check "client got its IPv6 address and router" $?
client 'ping -6 -c2 -W2 2001:db8:50::1 >/dev/null'; check "client reaches ARGOS over IPv6" $?
fw 'echo backup > /run/role'; client 'for i in $(seq 50); do ip -6 route show default | grep -q "dev lan0" || exit 0; sleep .2; done; exit 1'; check "standby node stops being the IPv6 router" $?
fw 'rm /run/role'
T0=$(now); lab ssh "$LAB" isp 'systemctl stop pppoes; pkill pppd'; r=$(wait_event 'Link 2 caiu' 40); check "PPPoE session lost, noticed after ${r}s" $?
fw 'systemctl show -p ActiveState argos-pppoe@wan1 | grep -q =active'; check "pppd keeps redialing" $?

echo "== undoing a first installation"
r=$(apply failover); [ "$r" = ok ]; check "back to plain cards, bridge and PPPoE gone ($r)" $?
fw '! ip link show br0 2>/dev/null && ! ip link show bond0 2>/dev/null && ! systemctl is-active -q argos-pppoe@wan1 && ip a show lan0 | grep -q 192.168.50.2/24'; check "devices removed, address back on the card" $?
fw 'systemctl stop drv; cat > /root/clean.py; python3 /root/clean.py' <<'E2'
import sys
sys.path.insert(0, "/opt/argos-test")
from argos.modules import network, wan
wan.module.unload(); network.module.unload()
E2
fw 'printf "auto sync0\nallow-hotplug sync0\niface sync0 inet static\n  address 172.31.0.1/30\nauto wan0\niface wan0 inet static\n  address 10.10.1.2/24\n  gateway 10.10.1.1\n" > /etc/network/interfaces; rm -f /run/systemd/network/10-netplan-{sync0,wan0}.network; networkctl reload; ip addr flush dev sync0; ip addr flush dev wan0; ifup sync0 wan0; sleep 1'
r=$(fw 'python3 /root/drv.py conf ifupdown; python3 /root/drv.py unload'); [ "$r" = ok ]; check "unload gives cards, addresses and default route back" $?; [ "$r" = ok ] || echo "$r"
fw 'ifquery --state sync0 >/dev/null'; check "ifupdown has its card back" $?
driver; r=$(apply ifupdown); [ "$r" = ok ]; check "apply again ($r)" $?
fw 'cmd() { ifup -a "$@" -n -v 2>&1 | grep -q 172.31.0.1; }
  set -a; . /etc/default/networking; cmd && ! cmd --read-environment && ! systemctl start ifup@sync0 2>/dev/null && ! ifquery --state sync0 >/dev/null'; check "ifupdown leaves the card alone at boot, auto and allow-hotplug" $?
echo "== events on fw1"; fw 'cat /run/events.log'
[ $failed = 0 ] && echo "ALL PASS"
finish
