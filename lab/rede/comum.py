"""What the areas share: the firewall under test and the shapes that most cases have."""
import socket
import struct
import threading
import time

from conf import *
from mundo import *
from mundo import prepara as prepara_portas
from mundo import sh as em

no = No("a")
LAN = {"interfaces": ["lan"]}
X = "9.9.9.9"
AREA = ["RG"]


def area(name):
    AREA[0] = name


def R(situacao, esperado, rules, probes, **more):
    """One situation: the rules, and what each probe must find."""
    def run():
        no.aplica(rules if isinstance(rules, dict) else conf(rules=rules, **more))
        return confere_todas(probes)
    return Caso(AREA[0], situacao, esperado, run)


def tcp(*ports, **k):
    return {**LAN, "protocol": "tcp", "destination": {"ports": list(ports), **k}}


def de(*addresses, **k):
    return {**LAN, "source": {"addresses": list(addresses), **k}}


def para(*addresses, **k):
    return {**LAN, "destination": {"addresses": list(addresses), **k}}


def usa(*a, side="source", **k):
    return {**LAN, side: {"address_aliases": list(a), **k}}


def abre_varias(ns, n, port, dest=X, src=None):
    got = []
    for _ in range(n):
        try:
            got.append(conecta(ns, dest, port, src))
        except OSError as e:
            got.append(e)
    return got


def registros(seconds, act):
    """What the kernel hands to log group 5 while act() runs: the prefixes."""
    with dentro("fwa"):
        s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 12)
    with s:
        s.bind((0, 0))
        for command in (struct.pack("=HHB3x", 5, 1, 1),                    # attribute 1 (command): bind to the group
                        struct.pack("=HHIBx", 10, 2, socket.htonl(128), 2) + b"\0\0"):      # attribute 2 (mode): copy the packet
            body = struct.pack("=BBH", 0, 0, socket.htons(5)) + command
            s.send(struct.pack("=IHHII", 16 + len(body), 0x401, 1, 1, 0) + body)
        time.sleep(0.05)
        act()
        found, end = [], time.monotonic() + seconds
        while (left := end - time.monotonic()) > 0 and ouvir([s], left):
            data, at = s.recv(65536), 0
            while at + 16 <= len(data):
                size, kind = struct.unpack("=IH", data[at:at + 6])
                if kind == 0x400:
                    p = at + 20
                    while p + 4 <= at + size:
                        n, attr = struct.unpack("=HH", data[p:p + 4])
                        if n < 4:
                            break
                        if attr & 0x7fff == 10:
                            found.append(data[p + 4:p + n].rstrip(b"\0").decode())
                        p += (n + 3) & ~3
                at += max((size + 3) & ~3, 16)
        return found


def LOG(situacao, esperado, doc, probes, want=(), never=()):
    def run():
        no.aplica(doc)
        prepara_portas(probes)
        for _ in range(3):                           # a stray packet of the lab may be logged once; what the rule does repeats
            got = registros(1.3, lambda: [sonda(p) for p in probes])
            if not set(never) & set(got):
                break
        return [f"faltou {w!r} em {got}" for w in want if w not in got] + [f"apareceu {w!r}" for w in never if w in got]
    Caso(AREA[0], situacao, esperado, run)


def NAO(situacao, doc, words):
    def run():
        no.aplica(conf())
        rev = no.estado()["revision"]
        out = no.pede("apply", doc=doc() if callable(doc) else doc)
        text = "; ".join(out["errors"])
        return ([] if words in text else [f"mensagem: {text or 'aceita'}"]) + ([] if no.estado()["revision"] == rev else ["a revisão mudou"]) \
            + confere_todas({f"tcp pc>{X}:80": "abre"})
    Caso(AREA[0], situacao, f"é recusado com explicação (\"{words}\") e nada muda na rede", run)


def corta(situacao, esperado, before, after, cut, port=5500, src="192.168.50.10", ns="pc", dest=X, others=(), espera=3, reclamacao="R01"):
    """Opens a connection under `before`, loads `after` and looks at it. others: connections that must go on."""
    def run():
        no.aplica(before() if callable(before) else before)
        servidores.abrir("tcp", port)
        c = conecta(ns, dest, port, src)
        rest = []
        for o_ns, o_dest, o_port, o_src in others:
            servidores.abrir("tcp", o_port)
            rest.append(conecta(o_ns, o_dest, o_port, o_src))
        bad = [] if c.viva() and all(o.viva() for o in rest) else ["não abriu antes"]
        doc = after() if callable(after) else after
        if doc is not None:
            no.aplica(doc)
        alive = c.viva(espera)
        if alive == cut:
            bad.append("a conexão aberta continuou" if cut else "a conexão aberta caiu")
        bad += [f"caiu também a conexão {o}" for o, k in zip(others, rest) if not k.viva()]
        for k in [c, *rest]:
            k.fecha()
        return bad
    Caso(AREA[0], f"{situacao} ({reclamacao})" if reclamacao else situacao, esperado, run)
