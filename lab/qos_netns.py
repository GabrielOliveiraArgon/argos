#!/usr/bin/env python3
"""The qos module with real traffic, in network namespaces: two internet links, NAT, three clients.

Never in the machine's own network: run it as `unshare -rnm python3 lab/qos_netns.py`, or let lab/test_qos.sh do it
in a VM. A small nft table does what the firewall and devices modules do: NAT, class marks and device priorities.
"""
import pathlib
import socket
import struct
import subprocess
import sys
import threading
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from argos.model import Config                      # noqa: E402
from argos.modules.qos import Qos                   # noqa: E402

SECONDS = 2
MAC = "02:00:00:00:20:10"
OTHERS = """
table inet other {
	chain forward {
		type filter hook forward priority filter; policy accept;
		oifname "w0" ct state new ct mark set 0x101
		oifname "w1" ct state new ct mark set 0x102
		tcp dport 5001 ct mark set ct mark | 0x100000
		tcp dport 5002 ct mark set ct mark | 0x200000
		oifname { "w0", "w1" } meta mark set ct mark & 0xf00000
	}
	chain account {
		type filter hook forward priority filter + 10; policy accept;
		iifname { "w0", "w1" } meta priority set ip daddr map { 10.0.0.10 : 1:1001, 10.0.20.10 : 1:1002 }
	}
	chain nat {
		type nat hook postrouting priority srcnat; policy accept;
		oifname { "w0", "w1" } masquerade
	}
}
"""
failed = False


def check(what, ok, detail=""):
    global failed
    failed |= not ok
    print("PASS" if ok else "FAIL", what, detail, flush=True)


def sh(command, text=None):
    r = subprocess.run(command, shell=True, input=text, capture_output=True, text=True)
    if r.returncode:
        sys.exit(f"{command}: {r.stderr}")
    return r.stdout


def serve():
    def answer(s):
        with s:
            try:
                if s.recv(1) == b"d":
                    while True:
                        s.sendall(bytes(65536))
                while s.recv(65536):
                    pass
            except OSError:
                pass

    def port(n):
        srv = socket.create_server(("", n), backlog=64)
        while True:
            threading.Thread(target=answer, args=(srv.accept()[0],), daemon=True).start()
    for n in (5000, 5001, 5002):
        threading.Thread(target=port, args=(n,)).start()


def client(way, source, dest, port, flows):
    """Prints kbit/s, leaving the first second out. Upload is what the other side confirmed: send() also counts what
    only went to the queue of this machine, and that hides or invents a ceiling."""
    total, start, open_ = [0], time.time(), []

    def confirmed():
        return sum(struct.unpack_from("Q", s.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 128), 120)[0] for s in open_)

    def one():
        s = socket.socket()
        s.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 32768)
        s.bind((source, 0))
        s.connect((dest, int(port)))
        s.sendall(way.encode())
        open_.append(s)
        while time.time() < start + SECONDS + 1:
            n = len(s.recv(65536)) if way == "d" else s.send(bytes(8192))
            if time.time() > start + 1:
                total[0] += n
    threads = [threading.Thread(target=one, daemon=True) for _ in range(int(flows))]
    for t in threads:
        t.start()
    if way == "u":
        time.sleep(max(0, start + 1 - time.time()))
        before = confirmed()
        time.sleep(SECONDS)
        print((confirmed() - before) * 8 // 1000 // SECONDS)
        return
    for t in threads:
        t.join(SECONDS + 3)
    print(total[0] * 8 // 1000 // SECONDS)


def measure(*runs):
    """Each run: (way, source, destination, port, flows). All at the same time."""
    ps = [subprocess.Popen(["ip", "netns", "exec", "lan", sys.executable, __file__, "client", *map(str, r)],
                           stdout=subprocess.PIPE, text=True) for r in runs]
    return [int(p.communicate(timeout=30)[0] or 0) for p in ps]


def config(ceiling=(4000, 2000), packages=("qos",), **qos):
    return Config(
        packages=list(packages),
        interfaces=[{"id": "lan", "device": "l0", "role": "lan"}, {"id": "guests", "device": "l0.20", "role": "opt"},
                    {"id": "w0", "device": "w0", "role": "wan"},
                    {"id": "w1", "device": "w1", "role": "wan"}],
        devices={"known": [{"id": "pc", "name": "pc", "addresses": ["10.0.0.10"],
                            "limits": {"download_kbit": ceiling[0], "upload_kbit": ceiling[1]}},
                           {"id": "guest", "name": "guest", "macs": [MAC], "limits": {"download_kbit": 4000, "upload_kbit": 2000}}]},
        qos={"links": [{"interface": "w0", "download_kbit": 20000, "upload_kbit": 10000},
                       {"interface": "w1", "download_kbit": 20000, "upload_kbit": 10000}],
             "limits": [{"id": "l", "clients": ["10.0.0.11"], "download_kbit": 3000, "upload_kbit": 1500}], **qos})


def network():
    sh("mount -t tmpfs tmpfs /run && ip link set lo up && ip netns add lan && ip netns add net")
    for dev, ours, theirs, ns in (("l0", "10.0.0.1/24", "10.0.0.10/24", "lan"), ("w0", "198.51.100.2/24", "198.51.100.1/24", "net"),
                                  ("w1", "203.0.113.2/24", "203.0.113.1/24", "net")):
        sh(f"ip link add {dev} type veth peer name {dev}p netns {ns} && ip addr add {ours} dev {dev} && ip link set {dev} up && "
           f"ip -n {ns} addr add {theirs} dev {dev}p && ip -n {ns} link set {dev}p up")
    sh("ip link add link l0 name l0.20 type vlan id 20 && ip addr add 10.0.20.1/24 dev l0.20 && ip link set l0.20 up && "
       f"ip -n lan link add link l0p name v20 type vlan id 20 && ip -n lan link set v20 address {MAC} && "
       "ip -n lan addr add 10.0.20.10/24 dev v20 && ip -n lan link set v20 up && "
       "ip -n lan rule add from 10.0.20.10 lookup 20 && ip -n lan route add default via 10.0.20.1 dev v20 table 20")
    sh("for n in 11 12 13; do ip -n lan addr add 10.0.0.$n/24 dev l0p; done; ip -n lan route add default via 10.0.0.1; "
       "echo 1 > /proc/sys/net/ipv4/ip_forward")
    sh("nft -f -", OTHERS)


def near(got, want):
    return 0.75 * want <= got <= 1.1 * want


def nothing_left():
    left = sh("tc qdisc show; nft list tables; ip -br link")
    return not any(x in left for x in ("htb", "clsact", "argos"))


def main():
    if {name for _, name in socket.if_nameindex()} - {"lo"}:
        sys.exit("only inside a namespace of its own: unshare -rnm python3 lab/qos_netns.py")
    network()
    A, B = "198.51.100.1", "203.0.113.1"            # one destination behind each link
    servers = [subprocess.Popen([*where, sys.executable, __file__, "serve"]) for where in (["ip", "netns", "exec", "net"], [])]
    time.sleep(1)
    q = Qos()
    try:
        got = measure(("d", "10.0.0.12", A, 5000, 1))
        check("before: no shaping", got[0] > 100_000, got)
        q.apply(config(), "a", [])
        got = measure(("d", "10.0.0.12", A, 5000, 4), ("d", "10.0.0.12", B, 5000, 4))
        check("download of each link", all(near(x, 20000) for x in got), got)
        got = measure(("u", "10.0.0.12", A, 5000, 4), ("u", "10.0.0.12", B, 5000, 4))
        check("upload of each link", all(near(x, 10000) for x in got), got)
        got = measure(("d", "10.0.0.10", A, 5000, 2), ("d", "10.0.0.10", B, 5000, 2))
        check("device ceiling, download, both links together", near(sum(got), 4000), got)
        got = measure(("u", "10.0.0.10", A, 5000, 2), ("u", "10.0.0.10", B, 5000, 2))
        check("device ceiling, upload, both links together", near(sum(got), 2000), got)
        got = measure(("d", "10.0.0.11", A, 5000, 2), ("u", "10.0.0.11", B, 5000, 2))
        check("address ceiling, download and upload", near(got[0], 3000) and near(got[1], 1500), got)
        got = measure(("d", "10.0.20.10", A, 5000, 2), ("u", "10.0.20.10", B, 5000, 2))
        check("device by MAC on a VLAN of the same port, counted once", near(got[0], 4000) and near(got[1], 2000), got)
        got = measure(("u", "10.0.0.10", "10.0.0.1", 5000, 1))
        check("what does not go to the internet has no ceiling", got[0] > 100_000, got)
        d1, d2, u1, u2 = measure(("d", "10.0.0.12", A, 5000, 12), ("d", "10.0.0.13", A, 5000, 1),
                                 ("u", "10.0.0.12", B, 5000, 12), ("u", "10.0.0.13", B, 5000, 1))
        for way, speed, got in (("download", 20000, (d1, d2)), ("upload", 10000, (u1, u2))):
            check(f"even split between clients behind NAT, 12 connections against 1, {way}",
                  near(sum(got), speed) and min(got) > 0.35 * sum(got), got)

        q.apply(config((8000, 2000)), "a", [])
        got = measure(("d", "10.0.0.10", A, 5000, 2))
        check("ceiling changed while running", near(got[0], 8000), got)

        classes = [{"id": "system", "priority": 1, "min_pct": 30}, {"id": "bulk", "priority": 7, "min_pct": 10, "max_pct": 50}]
        q.apply(config(classes=classes), "a", [])
        d1, d2, u1, u2 = measure(("d", "10.0.0.12", A, 5001, 2), ("d", "10.0.0.13", A, 5002, 8),
                                 ("u", "10.0.0.12", B, 5001, 2), ("u", "10.0.0.13", B, 5002, 8))
        for way, speed, got in (("download", 20000, (d1, d2)), ("upload", 10000, (u1, u2))):
            check(f"the first class goes first and the last keeps its share, {way}",
                  got[0] > 0.7 * speed and got[1] > 0.05 * speed, got)
        got = measure(("d", "10.0.0.13", A, 5002, 4), ("u", "10.0.0.13", B, 5002, 4))
        check("a class stops at its maximum", near(got[0], 10000) and near(got[1], 5000), got)

        q = Qos()                                   # the daemon restarted
        q.apply(config(), "a", [])
        got = measure(("d", "10.0.0.12", A, 5000, 4))
        check("after a restart of the daemon", near(got[0], 20000), got)
        q = Qos()
        q.apply(config(packages=()), "a", [])
        check("package removed after a restart: nothing left", nothing_left())
        q.apply(config(), "a", [])
        q.unload()
        check("unload: nothing left", nothing_left())
        got = measure(("d", "10.0.0.12", A, 5000, 1))
        check("traffic flows after unload", got[0] > 100_000, got)

        many = [{"id": f"n{n}", "clients": [f"10.1.{n * 4}.0/22"], "download_kbit": 3000, "upload_kbit": 3000} for n in range(4)]
        start = time.time()
        q.apply(config(limits=many), "a", [])
        took = time.time() - start
        q.tick()
        check("4096 addresses load in time", took < 20, f"{took:.1f}s, recheck {time.time() - start - took:.2f}s")
        q.unload()
    finally:
        for s in servers:
            s.kill()
    return failed


if __name__ == "__main__":
    if sys.argv[1:2] == ["serve"]:
        serve()
    elif sys.argv[1:2] == ["client"]:
        client(*sys.argv[2:])
    else:
        sys.exit(main())
