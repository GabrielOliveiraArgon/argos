"""Network lab in namespaces: an office, two providers, the internet, a branch and one or two real ARGOS firewalls.

  pc, pc2, srv -- LAN switch --+            +-- isp1 --+
  roteador (to 10.20.0.0/16) --+-- fwa/fwb -+-- isp2 --+-- net (the internet) -- filial
  dmz -------- DMZ switch -----+

Every probe sends real packets through the rules ARGOS made. A case is one situation with what must happen; the
results go to a JSON file that lab/rede/tabela.py turns into docs/TESTES_REDE.md.
Never in the machine's own network: run it as `unshare -nm python3 lab/rede/rodar.py AREA` (-rnm without root).
"""
import concurrent.futures as futures
import contextlib
import json
import os
import re
import select
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import traceback
from pathlib import Path

HERE = Path(__file__).resolve().parent
WAIT = float(os.environ.get("REDE_ESPERA", 0.5))          # silence that counts as "blocked"
FD = {}


def ouvir(socks, seconds):
    """select() stops at descriptor 1023, and here there are thousands."""
    p = select.poll()
    for x in socks:
        p.register(x, select.POLLIN)
    ready = {fd for fd, _ in p.poll(max(0, seconds * 1000))}
    return [x for x in socks if x.fileno() in ready]


HOSTS = ("pc", "pc2", "srv", "roteador", "dmz", "net", "isp1", "isp2", "filial")
LAN6, DMZ6 = "2001:db8:50", "2001:db8:60"


@contextlib.contextmanager
def dentro(ns):
    os.setns(FD[ns], os.CLONE_NEWNET)
    try:
        yield
    finally:
        os.setns(FD["."], os.CLONE_NEWNET)


def sh(ns, command, check=True, text=None):
    with dentro(ns):
        r = subprocess.run(command, shell=True, input=text, capture_output=True, text=True)
    if check and r.returncode:
        raise RuntimeError(f"[{ns}] {command}: {r.stderr.strip()}")
    return r.stdout


# ---------- machines and cables ----------
def maquina(ns):
    subprocess.run(["ip", "netns", "add", ns], check=True)
    FD[ns] = os.open(f"/run/netns/{ns}", os.O_RDONLY)
    sh(ns, "ip link set lo up; sysctl -qw net.ipv6.conf.default.keep_addr_on_down=1 net.ipv6.conf.all.keep_addr_on_down=1 net.ipv6.conf.default.accept_dad=0 net.ipv6.conf.all.accept_dad=0 "
           "net.ipv4.ping_group_range='0 0' 2>/dev/null; true", check=False)


def cabo(a, dev_a, b, dev_b):
    sh(a, f"ip link add {dev_a} type veth peer name {dev_b} netns {b} && ip link set {dev_a} up")
    sh(b, f"ip link set {dev_b} up")


def ponte(ns, name):
    # An address of its own: a bridge borrows one from its ports, and would change it when a firewall is unplugged.
    mac = "02:%02x:%02x:%02x:%02x:%02x" % tuple(os.urandom(5))
    sh(ns, f"ip link add {name} address {mac} type bridge forward_delay 0 && ip link set {name} up")


def na_ponte(ns, bridge, *devs):
    for d in devs:
        sh(ns, f"ip link set {d} master {bridge}")


def predio():
    subprocess.run("mount -t tmpfs tmpfs /run && mkdir -p /run/netns && ip link set lo up", shell=True, check=True)
    FD["."] = os.open("/proc/self/ns/net", os.O_RDONLY)
    for ns in ("sw", *HOSTS):
        maquina(ns)
    for b in ("lan", "dmzsw", "fio"):
        ponte("sw", b)
    for ns, n, br in (("pc", 10, "lan"), ("pc2", 11, "lan"), ("srv", 20, "lan"), ("roteador", 254, "lan"), ("dmz", 10, "dmzsw")):
        cabo(ns, "eth0", "sw", f"p{ns}")
        na_ponte("sw", br, f"p{ns}")
        v4, v6 = ("192.168.50", LAN6) if br == "lan" else ("192.168.60", DMZ6)
        sh(ns, f"ip addr add {v4}.{n}/24 dev eth0; ip addr add {v6}::{n:x}/64 dev eth0 nodad; "
               f"ip route add default via {v4}.1; ip -6 route add default via {v6}::1")
    # the pc has more addresses, for rules that look at the source
    sh("pc", f"for n in 12 13 14 77; do ip addr add 192.168.50.$n/24 dev eth0; ip addr add {LAN6}::$n/64 dev eth0 nodad preferred_lft 0; done")
    sh("roteador", "sysctl -qw net.ipv4.ip_forward=1; ip addr add 10.20.0.1/16 dev lo; ip addr add 10.20.5.5/32 dev lo; ip addr add 10.21.0.1/24 dev lo; ip addr add 2001:db8:70::1/64 dev lo nodad")
    for n, net, net6 in ((1, "198.51.100", "2001:db8:1"), (2, "203.0.113", "2001:db8:2")):
        isp = f"isp{n}"
        ponte(isp, "rua")
        sh(isp, f"ip addr add {net}.1/24 dev rua; ip addr add {net6}::1/64 dev rua nodad; sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1")
        cabo(isp, "sobe", "net", f"isp{n}")
        sh(isp, f"ip addr add 10.255.{n}.2/30 dev sobe; ip addr add 2001:db8:ff{n}::2/64 dev sobe nodad; "
                f"ip route add default via 10.255.{n}.1; ip -6 route add default via 2001:db8:ff{n}::1")
        sh("net", f"ip addr add 10.255.{n}.1/30 dev isp{n}; ip addr add 2001:db8:ff{n}::1/64 dev isp{n} nodad; "
                  f"ip route add {net}.0/24 via 10.255.{n}.2; ip -6 route add {net6}::/64 via 2001:db8:ff{n}::2")
    # The internet: monitors, sites and people outside.
    sh("net", "sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1; "
              "for a in 1.1.1.1 1.0.0.1 9.9.9.9 8.8.4.4 177.10.0.5 177.10.0.6 45.33.32.156 104.16.0.1; do ip addr add $a/32 dev lo; done; ip route add local 104.16.0.0/24 dev lo; "
              "for a in 2600:9::9 2600:9::10 2600:1::1 2600:2::1; do ip addr add $a/128 dev lo nodad; done")
    cabo("filial", "eth0", "net", "filial")
    sh("net", "ip addr add 179.20.0.1/24 dev filial")
    sh("filial", "ip addr add 179.20.0.2/24 dev eth0; ip route add default via 179.20.0.1; ip addr add 10.50.0.1/24 dev lo; sysctl -qw net.ipv4.ip_forward=1")
    sh("isp1", f"ip -6 route add {LAN6[:-2]}00::/40 via 2001:db8:1::2 2>/dev/null; ip -6 route add {LAN6}::/64 via 2001:db8:1::2; ip -6 route add {DMZ6}::/64 via 2001:db8:1::2", check=False)
    sh("net", f"ip -6 route add {LAN6}::/64 via 2001:db8:ff1::2; ip -6 route add {DMZ6}::/64 via 2001:db8:ff1::2")


class No:
    """A firewall. Turning it off loses its network and memory, and keeps its disk."""
    PORTAS = (("lan0", "sw", "lan"), ("dmz0", "sw", "dmzsw"), ("wan0", "isp1", "rua"), ("wan1", "isp2", "rua"), ("sync0", "sw", "fio"))

    def __init__(self, node):
        self.node, self.ns = node, f"fw{node}"
        self.disk = Path(tempfile.mkdtemp(prefix=f"rede-{self.ns}-"))
        self.p = None

    def ligar(self, servindo=False):
        maquina(self.ns)
        for dev, far, bridge in self.PORTAS:
            cabo(self.ns, dev, far, f"{self.ns}{dev[:3]}")
            na_ponte(far, bridge, f"{self.ns}{dev[:3]}")
        # A card keeps its address when the machine is turned on again: neighbours remember it.
        for n, (dev, *_) in enumerate(self.PORTAS):
            sh(self.ns, f"ip link set {dev} address 02:aa:00:00:{ord(self.node):02x}:{n:02x}")
        self.p = subprocess.Popen(["ip", "netns", "exec", self.ns, sys.executable, str(HERE / "no.py"), self.node, str(self.disk)],
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, start_new_session=True)
        if "ready" not in self.p.stdout.readline():
            raise RuntimeError("firewall did not start: " + (self.disk / "no.log").read_text()[-2000:])
        servidores.abrir_todos(self.ns)
        if servindo:
            self.pede("start")
        return self

    def pede(self, op, **k):
        self.p.stdin.write(json.dumps({"op": op, **k}) + "\n")
        self.p.stdin.flush()
        out = json.loads(self.p.stdout.readline() or '{"crash": "the node process died"}')
        if "crash" in out:
            raise RuntimeError(f"{op}: {out['crash']}\n" + (self.disk / "no.log").read_text()[-1500:])
        return out

    def aplica(self, doc, **k):
        out = self.pede("apply", doc=doc, **k)
        if out["errors"]:
            raise RuntimeError("recusada: " + "; ".join(out["errors"]))
        return out["revision"]

    def sh(self, command, check=True):
        r = self.pede("sh", command=command)
        if check and r["code"]:
            raise RuntimeError(f"[{self.ns}] {command}: {r['err'].strip()}")
        return r["out"]

    def estado(self):
        return self.pede("state")

    def desligar(self):
        """The plug is pulled: nothing gets to say goodbye."""
        servidores.fechar(self.ns)
        with contextlib.suppress(ProcessLookupError):
            os.killpg(self.p.pid, signal.SIGSTOP)            # freeze first, so that no child reacts to another's death
        pids = subprocess.run(["ip", "netns", "pids", self.ns], capture_output=True, text=True).stdout.split()
        for pid in {*pids, str(self.p.pid)}:
            with contextlib.suppress(ProcessLookupError):
                os.kill(int(pid), signal.SIGKILL)
        self.p.wait()
        for dev, far, _ in self.PORTAS:
            sh(far, f"ip link del {self.ns}{dev[:3]}", check=False)
        os.close(FD.pop(self.ns))
        subprocess.run(["ip", "netns", "del", self.ns])

    def cabo(self, dev, ligado):
        far = next(f for d, f, _ in self.PORTAS if d == dev)
        sh(far, f"ip link set {self.ns}{dev[:3]} {'up' if ligado else 'down'}")


# ---------- who answers ----------
class Servidores:
    """Answers on every port asked for, in every machine, saying who it is and whom it sees: a blocked probe must have had
    a door to knock at."""

    def __init__(self):
        self.ports, self.socks = {("tcp", 8443)}, {}
        self.raw = {}

    def abrir(self, proto, port):
        self.ports.add((proto, port))
        for ns in [n for n in FD if n not in (".", "sw")]:
            self._abrir(ns, proto, port)

    def abrir_todos(self, ns):
        for proto, port in list(self.ports):
            self._abrir(ns, proto, port)

    def fechar(self, ns):
        for key in [k for k in self.socks if k[0] == ns]:
            self.socks.pop(key).close()

    def _abrir(self, ns, proto, port):
        if proto == "tcp" and port == 8443 and ns.startswith("fw"):
            return                                           # the panel's own
        for fam in (socket.AF_INET, socket.AF_INET6):
            key = (ns, proto, port, fam)
            if key in self.socks:
                continue
            with dentro(ns):
                s = socket.socket(fam, {"tcp": socket.SOCK_STREAM, "udp": socket.SOCK_DGRAM, "sctp": socket.SOCK_STREAM}[proto],
                                  socket.IPPROTO_SCTP if proto == "sctp" else 0)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if fam == socket.AF_INET6:
                s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            if proto == "udp":
                s.setsockopt(*((socket.IPPROTO_IP, 8) if fam == socket.AF_INET else (socket.IPPROTO_IPV6, 49)), 1)   # PKTINFO
            try:
                # SCTP tells the other side every address it has, and picks its own source among them: one, on the internet
                s.bind(("9.9.9.9" if proto == "sctp" and ns == "net" and fam == socket.AF_INET else "", port))
                if proto != "udp":
                    s.listen(256)
            except OSError:                                  # a service of the firewall has it
                s.close()
                continue
            self.socks[key] = s
            threading.Thread(target=self._udp if proto == "udp" else self._tcp, args=(ns, s), daemon=True).start()

    @staticmethod
    def _tcp(ns, s):
        def talk(c, peer):
            with c:
                try:
                    c.sendall(json.dumps([ns, peer[0], c.getsockname()[0], c.getsockname()[1], peer[1]]).encode() + b"\n")
                    while data := c.recv(65536):
                        c.sendall(data)
                except OSError:
                    pass
        while True:
            try:
                c, peer = s.accept()
            except OSError:
                return
            threading.Thread(target=talk, args=(c, peer), daemon=True).start()

    @staticmethod
    def _udp(ns, s):
        v4 = s.family == socket.AF_INET
        while True:
            try:
                data, extra, _, peer = s.recvmsg(4096, 256)
            except OSError:
                return
            info = extra[0][2]
            local = socket.inet_ntoa(info[8:12]) if v4 else socket.inet_ntop(socket.AF_INET6, info[:16])
            back = struct.pack("I4s4s", 0, info[8:12], b"\0" * 4) if v4 else info[:16] + struct.pack("I", 0)
            answer = json.dumps([ns, peer[0], local, s.getsockname()[1], peer[1]]).encode()
            with contextlib.suppress(OSError):
                s.sendmsg([answer], [(*((socket.IPPROTO_IP, 8) if v4 else (socket.IPPROTO_IPV6, 50)), back)], 0, peer)


servidores = Servidores()

# ---------- probes ----------
SONDA = re.compile(r"(\w+) (\w+)(?:@([0-9a-f.:]+))?(?:#(\d+))?>(?:\[([0-9a-f:]+)\]|([0-9.]+))(?::(\d+))?$")
ERROS_RECUSA = (111, 113, 13, 101)                          # refused, no route to host, administratively prohibited


def _echo(v6, seq):
    head = struct.pack("!BBHHH", 128 if v6 else 8, 0, 0, seq, seq)
    s = sum(struct.unpack("!4H", head))
    s = (s & 0xffff) + (s >> 16)
    return head if v6 else head[:2] + struct.pack("!H", ~s & 0xffff) + head[4:]


class Conexao:
    """An open TCP connection that can say later whether it is still alive."""

    def __init__(self, sock, who):
        self.sock, self.who, self.n = sock, who, 0

    def viva(self, wait=3):
        """The same connection still carries data both ways."""
        self.n += 1
        word = f"{self.n:08d}".encode()
        try:
            self.sock.settimeout(wait)
            self.sock.sendall(word)
            got = b""
            while not got.endswith(word):
                more = self.sock.recv(4096)
                if not more:
                    return False
                got += more
            return True
        except OSError:
            return False

    def fecha(self):
        self.sock.close()


def conecta(ns, dest, port, src=None, sport=0, wait=None, proto="tcp"):
    v6 = ":" in dest
    with dentro(ns):
        s = socket.socket(socket.AF_INET6 if v6 else socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_SCTP if proto == "sctp" else 0)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.settimeout(wait or WAIT)
    if src or sport:
        s.bind((src or ("::" if v6 else "0.0.0.0"), int(sport)))
    s.connect((dest, port))
    line = b""
    while not line.endswith(b"\n"):
        c = s.recv(1)
        if not c:
            raise ConnectionResetError(111, "closed")
        line += c
    return Conexao(s, json.loads(line))


_seq = iter(range(1, 60000))


def sonda(text):
    """("abre", who) | ("recusa", error) | ("barra", "")"""
    m = SONDA.match(text)
    if not m:
        raise ValueError(f"probe not understood: {text}")
    proto, ns, src, sport, d6, d4, port = m.groups()
    dest, port, v6 = d6 or d4, int(port or 0), bool(d6)
    try:
        if proto in ("tcp", "sctp"):
            c = conecta(ns, dest, port, src, sport or 0, proto=proto)
            c.fecha()
            return "abre", c.who
        fam = socket.AF_INET6 if v6 else socket.AF_INET
        if proto == "udp":
            with dentro(ns):
                s = socket.socket(fam, socket.SOCK_DGRAM)
            with s:
                s.settimeout(WAIT)
                s.bind((src or ("::" if v6 else "0.0.0.0"), int(sport or 0)))
                s.connect((dest, port))
                s.send(b"x")
                return "abre", json.loads(s.recv(4096))
        if proto == "ping":
            with dentro(ns):
                s = socket.socket(fam, socket.SOCK_RAW, 58 if v6 else 1)
            with s:
                if src:
                    s.bind((src, 0))
                seq, end = next(_seq), time.monotonic() + WAIT
                s.sendto(_echo(v6, seq), (dest, 0))
                while (left := end - time.monotonic()) > 0 and ouvir([s], left):
                    p, peer = s.recvfrom(4096)
                    p = p if v6 else p[(p[0] & 15) * 4:]
                    if p[0] == (129 if v6 else 0) and struct.unpack("!H", p[6:8])[0] == seq:
                        return "abre", ["", "", peer[0], 0, 0]
                    if p[0] == (1 if v6 else 3) and struct.pack("!H", seq) in p[8:]:
                        return "recusa", f"icmp {p[1]}"
                return "barra", ""
        if proto.startswith("ip"):                           # any other protocol, by number: does the packet arrive?
            return _cru(int(proto[2:]), ns, src, dest, v6)
    except TimeoutError:
        return "barra", ""
    except OSError as e:
        return ("recusa", str(e)) if e.errno in ERROS_RECUSA or isinstance(e, ConnectionResetError) else ("barra", str(e))
    raise ValueError(text)


def _cru(number, ns, src, dest, v6):
    fam = socket.AF_INET6 if v6 else socket.AF_INET
    ears = {}
    for who in [n for n in FD if n not in (".", "sw", ns)]:
        with dentro(who):
            ears[socket.socket(fam, socket.SOCK_RAW, number)] = who
    with dentro(ns):
        s = socket.socket(fam, socket.SOCK_RAW, number)
    mark = os.urandom(8)
    # GRE: a version 0 header with a key, so that connection tracking takes it for what it is
    body = {47: b"\x20\x00\x08\x00\x00\x00\x00\x07"}.get(number, b"\0" * 8) + mark
    try:
        if src:
            s.bind((src, 0))
        s.sendto(body, (dest, 0))
        end = time.monotonic() + WAIT
        while (left := end - time.monotonic()) > 0:
            for e in ouvir(list(ears), left):
                p, peer = e.recvfrom(4096)
                # a firewall sees what goes to itself only: raw sockets hear local delivery, not forwarding
                if mark in p:
                    return "abre", [ears[e], peer[0], "", 0, 0]
        return "barra", ""
    finally:
        s.close()
        for e in ears:
            e.close()


def confere(probe, want):
    """None when it is as wanted, else what happened. want: abre [MACHINE[:PORT]] [de ADDRESS] | recusa | barra | nega"""
    kind, who = sonda(probe)
    saw = kind + (f" {who[0]}:{who[3]} de {who[1]}" if kind == "abre" else f" ({who})" if who else "")
    m = re.match(r"(abre|recusa|barra|nega)(?: (\w+))?(?::(\d+))?(?: de ([0-9a-f.:]+))?$", want)
    if not m:
        raise ValueError(f"expectation not understood: {want}")
    ok = kind == m[1] or m[1] == "nega" and kind != "abre"
    if ok and kind == "abre":
        ok = (not m[2] or who[0] == m[2]) and (not m[3] or who[3] == int(m[3])) and (not m[4] or who[1] == m[4])
    return None if ok else f"{probe}: esperado {want}, veio {saw}"


def prepara(probes):
    for p in probes:
        m = SONDA.match(p)
        if m and m[1] in ("tcp", "udp", "sctp"):
            servidores.abrir(m[1], int(m[7]))


pool = futures.ThreadPoolExecutor(24)


def confere_todas(probes):
    prepara(probes)
    for p, w in probes.items():                              # a redirect may lead to another port
        if (port := re.match(r"abre \w+:(\d+)", w)) and p.startswith(("tcp", "udp")):
            servidores.abrir(p[:3], int(port[1]))
    wrong = {p: w for p, w in zip(probes, pool.map(lambda x: confere(*x), probes.items())) if w}
    # A busy machine answers late: what failed must fail again, alone.
    return [w for w in (confere(p, probes[p]) for p in wrong) if w]


def ate(seconds, test, what="condição"):
    """Waits for test() to be true; returns how long it took."""
    start = time.monotonic()
    while True:
        got = test()
        if got:
            return time.monotonic() - start
        if time.monotonic() - start > seconds:
            raise AssertionError(f"{what}: não aconteceu em {seconds} s")
        time.sleep(0.1)


# ---------- cases ----------
CASOS = []


class Caso:
    def __init__(self, area, situacao, esperado, run):
        self.area, self.situacao, self.esperado, self.run = area, situacao, esperado, run
        self.id = f"{area}-{sum(c.area == area for c in CASOS) + 1:03d}"
        if any(c.situacao == situacao and c.area == area for c in CASOS):
            raise ValueError(f"repeated case: {situacao}")
        CASOS.append(self)


def caso(area, situacao, esperado):
    """Decorator of a case written as a function."""
    return lambda f: Caso(area, situacao, esperado, f)


def rodar(only="", out=None, setup=None):
    rows = []
    # REDE_PARTE=2/3: the second of three worlds that share the work
    part, parts = map(int, os.environ.get("REDE_PARTE", "1/1").split("/"))
    for c in [c for c in CASOS if not only or re.search(only, c.id)][part - 1::parts]:
        start, why = time.monotonic(), ""
        try:
            got = c.run()
            why = "; ".join(got) if got else ""
        except Exception as e:
            why = f"{type(e).__name__}: {e}"
            if os.environ.get("REDE_DEBUG"):
                traceback.print_exc()
        rows.append({"id": c.id, "area": c.area, "situacao": c.situacao, "esperado": c.esperado,
                     "passou": not why, "detalhe": why[:6000], "s": round(time.monotonic() - start, 1)})
        print("PASS" if not why else "FAIL", c.id, c.situacao, "" if not why else f"-- {why[:6000]}", flush=True)
        if out:
            Path(out).write_text(json.dumps(rows, ensure_ascii=False, indent=1))
    return rows
