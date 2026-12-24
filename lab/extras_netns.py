#!/usr/bin/env python3
"""The UPnP table of the extras module with real connections, in network namespaces. miniupnpd is not needed: its rules
are written here by hand, in the shape its source gives them.

Never in the machine's own network: run it as `unshare -rnm python3 lab/extras_netns.py`.
A small table plays the firewall: drops what it does not know, with the two rules the contract asks of it.
"""
import asyncio
import pathlib
import subprocess
import sys
import time
from types import SimpleNamespace

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from argos.model import Config                      # noqa: E402
from argos.modules import extras                    # noqa: E402

extras.ready = lambda package: True
CFG = Config(packages=["upnp"], routing={"upnp": {"interfaces": ["lan"]}},
             interfaces=[{"id": "lan", "device": "l0", "role": "lan"}, {"id": "opt", "device": "o0", "role": "opt"},
                         {"id": "w0", "device": "w0", "role": "wan"}])
FIREWALL = """
table inet fw {
	chain nat_in { type nat hook prerouting priority dstnat; iifname "w0" tcp dport 7000 dnat ip to 10.0.0.10:7001; }
	chain mark_in { type filter hook prerouting priority mangle; iifname "w0" ct state new ct mark set ct mark & 0xfffff000 | 0x101; }
	chain input { type filter hook input priority filter; policy drop; iifname "lo" accept; ct state established accept; tcp dport 5000 accept; }
	chain forward {
		type filter hook forward priority filter; policy drop;
		ct state established,related accept
		iifname "w0" oifname "l0" ct status dnat ct mark & 0x1000000 != 0 accept
	}
}
"""
SERVE = """
import socket, threading
def port(n):
    s = socket.create_server(("", n))
    while True:
        c = s.accept()[0]; c.sendall(str(n).encode()); c.close()
for n in (22, 5000, 7001, 6000, 8443): threading.Thread(target=port, args=(n,)).start()
"""
failed = False


def check(what, ok):
    global failed
    failed |= not ok
    print("PASS" if ok else "FAIL", what, flush=True)


def sh(command, text=None):
    r = subprocess.run(command, shell=True, input=text, capture_output=True, text=True)
    if r.returncode:
        sys.exit(f"{command}: {r.stderr}")
    return r.stdout


def reach(port, ns="net", to="198.51.100.2"):
    r = subprocess.run(["ip", "netns", "exec", ns, sys.executable, "-c",
                        f"import socket; print(socket.create_connection(('{to}', {port}), 1).recv(9).decode())"], capture_output=True, text=True)
    return r.stdout.strip()


def opened(port, address, target):
    """As miniupnpd writes it; returns the handle, by which it is deleted."""
    out = sh(f"nft -e -a add rule inet argos_upnp opened_nat iif w0 ip protocol tcp tcp dport {port} counter dnat ip to {address}:{target}")
    return out.rsplit("handle ", 1)[1].split()[0]


async def main():
    sh("mount -t tmpfs tmpfs /run && ip link set lo up && ip netns add lan && ip netns add opt && ip netns add net")
    for dev, ours, theirs, ns in (("l0", "10.0.0.1/24", "10.0.0.10/24", "lan"), ("o0", "10.0.1.1/24", "10.0.1.10/24", "opt"),
                                  ("w0", "198.51.100.2/24", "198.51.100.1/24", "net")):
        sh(f"ip link add {dev} type veth peer name p0 netns {ns} && ip addr add {ours} dev {dev} && ip link set {dev} up && "
           f"ip -n {ns} addr add {theirs} dev p0 && ip -n {ns} link set p0 up && ip -n {ns} link set lo up && "
           f"ip -n {ns} route add default via {ours[:-3]}")
    sh("echo 1 > /proc/sys/net/ipv4/ip_forward; nft -f -", FIREWALL)
    servers = [subprocess.Popen([*w, sys.executable, "-c", SERVE]) for w in (["ip", "netns", "exec", "lan"], ["ip", "netns", "exec", "opt"], [])]
    m, events = extras.Extras(), []
    m.cfg, m.ctx = CFG, SimpleNamespace(store=SimpleNamespace(event=lambda *a: events.append(a)))
    rules = next(f.content for f in m.render(CFG, "a") if f.path.endswith("upnp.nft"))
    try:
        sh("nft -f -", rules)
        sh("nft -f -", rules)                    # again: the table is replaced, not repeated
        watching = asyncio.create_task(m._record())
        await asyncio.sleep(1)
        check("closed before anybody asks", not reach(6001))
        first = opened(6001, "10.0.0.10", 6000)
        check("an opening lets a new connection in, to that device", reach(6001) == "6000")
        check("and the panel can list it", extras.openings() == [{"port": 6001, "protocol": "tcp", "address": "10.0.0.10", "target_port": 6000}])
        sh(f"nft delete rule inet argos_upnp opened_nat handle {first}")
        check("deleted, by the device or by its term: new connections stop", not reach(6001))
        brief = opened(6002, "10.0.0.10", 6000)
        sh(f"nft delete rule inet argos_upnp opened_nat handle {brief}")
        opened(6003, "10.0.1.10", 6000)
        check("a network that was not chosen stays closed", not reach(6003))
        opened(6004, "10.0.0.10", 22)
        check("a port below 1024 of the device stays closed", not reach(6004))
        opened(443, "10.0.0.10", 6000)
        check("a port below 1024 of the link stays closed", not reach(443))
        opened(8443, "10.0.0.10", 6000)
        check("the panel's port is never handed over", not reach(8443))
        opened(7000, "10.0.0.10", 6000)
        check("a port forward of the user is not taken over, nor opened by us", not reach(7000))
        check("requests from the internet do not get in, even if the firewall let them", not reach(5000))
        check("requests from the chosen network do", reach(5000, "lan", "10.0.0.1") == "5000")
        check("requests from another inside network do not", not reach(5000, "opt", "10.0.1.1"))
        await asyncio.sleep(0.5)
        watching.cancel()
        await asyncio.gather(watching, return_exceptions=True)
        seen = [e[3]["port"] for e in events]
        check("every opening was recorded, the one of an instant too", seen == [6001, 6002, 6003, 6004, 443, 8443, 7000])
        opened(6005, "10.0.0.10", 6000)
        check("open again", reach(6005) == "6000")
        sh("nft delete table inet argos_upnp")
        check("the program stopped: everything closes", not reach(6005))
    finally:
        for p in servers:
            p.kill()


asyncio.run(main())
sys.exit(failed)
