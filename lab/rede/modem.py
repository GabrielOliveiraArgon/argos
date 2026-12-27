"""Links by DHCP, with the systemd-networkd of the VM: the VM is the firewall, the providers and the office stay in namespaces."""
import os

os.environ["REDE_REAL"] = "1"
from comum import *                                  # noqa: E402

area("DH")
NOMES = {"lan": "clan0", "dmz": "cdmz0", "wan1": "cwan0", "wan2": "cwan1", "sync": "csync0"}
MAC = {n: f"02:aa:00:00:0d:{n:02x}" for n in (1, 2)}


class Real(No):
    PORTAS = (("clan0", "sw", "lan"), ("cwan0", "isp1", "rua"), ("cwan1", "isp2", "rua"))

    def ligar(self):
        FD[self.ns] = os.open("/proc/1/ns/net", os.O_RDONLY)
        for dev, *_ in self.PORTAS:                  # from the run before
            sh(self.ns, f"ip link del {dev}", check=False)
        for n, (dev, far, bridge) in enumerate(self.PORTAS):
            cabo(self.ns, dev, far, f"{self.ns}{dev[1:4]}{n}")
            na_ponte(far, bridge, f"{self.ns}{dev[1:4]}{n}")
            sh(self.ns, f"ip link set {dev} address 02:aa:00:00:0d:{n:02x}")
        self.programa()

    def programa(self):
        """Started again for each case: a link that fell many times in ten minutes waits longer to be trusted, up to 5 minutes."""
        if self.p:
            self.p.stdin.close()
            self.p.wait(30)
        self.p = subprocess.Popen(["nsenter", "-t", "1", "-m", "-n", sys.executable, str(HERE / "no.py"), "a", "/root/dhcp-lab"],
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, start_new_session=True)
        if "ready" not in self.p.stdout.readline():
            raise RuntimeError("firewall did not start")


Path("/root/dhcp-lab").mkdir(exist_ok=True)
no = Real("a")
REDE = {1: "198.51.100", 2: "203.0.113"}


def doc(**k):
    d = conf(gateways=[{"id": f"g{n}", "interface": f"wan{n}", "address": "dhcp", "monitor": m, "tier": n, "interval_s": 0.5}
                       for n, m in ((1, "1.1.1.1"), (2, "1.0.0.1"))], ifs={"dmz": None, "sync": None}, **k)
    for i in d["interfaces"]:
        i["device"] = NOMES[i["id"]]
        if i["role"] == "wan":
            i.update(mode="dhcp", addresses={})
        else:
            i["addresses"]["a"] = i["addresses"]["a"][:1]
    d["interfaces"].append({"id": "mgmt", "device": "mgmt0", "role": "lan", "mode": "unmanaged"})     # the way the lab reaches the VM
    return d


def modem(n, first=100, net=None, lease="2m"):
    """The box of provider n gives addresses from net.first on."""
    net = net or REDE[n]
    desliga_dhcp(n)
    em(f"isp{n}", f"ip addr replace {net}.1/24 dev rua; nft delete table ip saida 2>/dev/null; nft add table ip saida; "
                  "nft 'add chain ip saida o { type nat hook postrouting priority srcnat; }'; "
                  f"nft add rule ip saida o oifname sobe ip saddr {net}.0/24 snat to {REDE[n]}.1")
    em(f"isp{n}", f"dnsmasq --conf-file=/dev/null --port=0 --interface=rua --bind-interfaces --dhcp-authoritative --dhcp-range={net}.{first},{net}.{first + 9},{lease} "
                  f"--dhcp-option=3,{net}.1 --dhcp-leasefile=/run/dhcp{n}.leases --pid-file=/run/dhcp{n}.pid --user=root")


def desliga_dhcp(n):
    sh(f"isp{n}", f"[ -e /run/dhcp{n}.pid ] && kill $(cat /run/dhcp{n}.pid); rm -f /run/dhcp{n}.*; sleep 0.2; true", check=False)


def fio(n, on):
    em(f"isp{n}", f"ip link set fwawan{n} {'up' if on else 'down'}")


def ip_do(n):
    return re.findall(r"inet ([\d.]+)/", no.sh(f"ip -4 addr show dev cwan{n - 1}", check=False))


def quem():
    """The provider the office leaves by, or what it got instead."""
    kind, info = sonda(f"tcp pc>{X}:80")
    return info[1] if kind == "abre" else kind


def pronto():
    for n in (1, 2):
        em(f"isp{n}", "for a in $(ip -4 -o addr show dev rua | awk '{print $4}'); do ip addr del $a dev rua; done", check=False)
        fio(n, True)
        modem(n)
    no.programa()
    no.aplica(doc())
    no.pede("start")
    ate(150, lambda: all(any(a.startswith(REDE[n]) for a in ip_do(n)) for n in (1, 2)) and all(g["up"] for g in no.estado()["gateways"].values())
        and no.estado()["gateways"]["g1"]["active"], "os dois links no ar")


def prepara():
    servidores.abrir("tcp", 80)
    no.ligar()
    servidores.abrir_todos(no.ns)
    no.sh("ip route del default dev mgmt0", check=False)
    no.sh("for d in lan0 wan0 wan1 sync0; do ip addr flush dev $d; ip link set $d down; done")       # the cards of the VM use the same networks


def D(situacao, esperado):
    def wrap(f):
        def run():
            pronto()
            return f()
        return Caso("DH", situacao, esperado, run)
    return wrap


def e(ok, what):
    return [] if ok else [what]


def volta(n, prefix, s=120):
    """How long until link n has an address of prefix and is up and in use."""
    return ate(s, lambda: any(a.startswith(prefix) for a in ip_do(n)) and no.estado()["gateways"][f"g{n}"]["up"], f"link {n} com {prefix}")


@D("Modem do link principal desliga e volta dando outro IP (R20)", "o link se recupera sozinho com o IP novo, e a rede volta a sair por ele")
def _():
    fio(1, False)
    desliga_dhcp(1)
    ate(20, lambda: quem() == "203.0.113.1" or quem().startswith("203.0.113."), "saída pelo 2")
    modem(1, 200)
    fio(1, True)
    volta(1, "198.51.100.20")
    ate(90, lambda: quem().startswith("198.51.100."), "saída pelo 1")
    return e(len(ip_do(1)) == 1, f"IP antigo ficou: {ip_do(1)}")


@D("Cabo do modem volta 30 s antes de ele começar a dar IP (R20)", "o link espera e entra sozinho em até 60 s depois")
def _():
    fio(1, False)
    desliga_dhcp(1)
    no.sh("ip addr flush dev cwan0")
    fio(1, True)
    time.sleep(30)
    modem(1, 120)
    t = volta(1, "198.51.100.12", 150)
    return e(t < 75, f"levou {t:.0f} s")


@D("Cabo do modem oscilando dez vezes seguidas (R20)", "o link termina com um só IP, e entra em uso na hora se for o único que restou")
def _():
    for _ in range(10):
        fio(1, False)
        time.sleep(0.4)
        fio(1, True)
        time.sleep(0.4)
    ate(60, lambda: ip_do(1), "IP no link 1")
    time.sleep(5)
    fio(2, False)
    t = ate(60, lambda: quem() == "198.51.100.1", "saída pelo 1")
    return e(len(ip_do(1)) == 1 and t < 20, f"{ip_do(1)}, levou {t:.0f} s")


@D("Falta luz nos dois modems e o segundo volta primeiro (R20)", "a rede sai pelo segundo e depois passa ao principal")
def _():
    for n in (1, 2):
        fio(n, False)
        desliga_dhcp(n)
    time.sleep(8)
    modem(2, 150)
    fio(2, True)
    ate(90, lambda: quem().startswith("203.0.113."), "saída pelo 2")
    modem(1, 150)
    fio(1, True)
    volta(1, "198.51.100.15")
    ate(90, lambda: quem().startswith("198.51.100."), "saída pelo 1")
    return []


@D("Dois links por DHCP renovando (R22)", "nenhum pacote de um link aparece na operadora do outro")
def _():
    socks = {}
    for n in (1, 2):
        with dentro(f"isp{n}"):
            s = socks[n] = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0800))
        s.setblocking(False)
    seen, wrong, end = {1: 0, 2: 0}, set(), time.monotonic() + 75
    while time.monotonic() < end:
        for s in ouvir(list(socks.values()), 1):
            n = next(k for k, v in socks.items() if v is s)
            p, (dev, *_) = s.recvfrom(2048)
            if dev != "rua" or p[6:12].hex(":") not in ("02:aa:00:00:0d:01", "02:aa:00:00:0d:02"):
                continue
            src = socket.inet_ntoa(p[26:30])
            if p[23] == 17 and p[34:38] == b"\0\x44\0\x43":
                seen[n] += 1
            if p[6:12].hex(":") != f"02:aa:00:00:0d:0{n}" or not src.startswith((REDE[n], "0.0.0.0")):
                wrong.add((n, p[6:12].hex(":"), src))
    for s in socks.values():
        s.close()
    return e(not wrong, f"pacotes no link errado: {wrong}") + e(all(seen.values()), f"não houve renovação nos dois: {seen}")


@D("Operadora troca o IP do link sem derrubar o cabo", "o firewall passa ao IP novo na renovação, e a rede continua saindo")
def _():
    modem(1, 220)
    t = volta(1, "198.51.100.22", 150)
    ate(30, lambda: quem().startswith("198.51.100."), "saída pelo 1")
    return e(t < 130 and len(ip_do(1)) == 1, f"{t:.0f} s, {ip_do(1)}")


@D("Dois modems iguais, os dois dando a rede 192.168.0.0/24", "os dois links ficam no ar e um assume quando o outro cai")
def _():
    for n in (1, 2):
        fio(n, False)
        modem(n, 100 + 20 * n, "192.168.0")
        fio(n, True)
    for n in (1, 2):
        volta(n, "192.168.0.")
    time.sleep(5)
    gw = no.estado()["gateways"]
    one = quem()
    fio(1, False)
    ate(25, lambda: quem() == "203.0.113.1", "saída pelo 2")
    fio(1, True)
    ate(120, lambda: quem() == "198.51.100.1", "saída pelo 1 de novo")
    return e(gw["g1"]["up"] and gw["g2"]["up"] and one == "198.51.100.1", f"{gw} {one}")


@D("Operadora dá um IP compartilhado (100.64.0.0/10) e há um redirecionamento (R15)", "o painel explica que as conexões não vão chegar e o que pedir")
def _():
    fio(1, False)
    modem(1, 100, "100.70.1")
    fio(1, True)
    volta(1, "100.70.1.")
    d = doc(fw={"port_forwards": [{"id": "s", "interface": "wan1", "external_port": "80", "target": "192.168.50.20"}]})
    no.aplica(d)
    w = [x for x in no.pede("status")["firewall"]["warnings"] if "IP público" in x]
    return e(len(w) == 1 and "100.70.1.10" in w[0], str(w))
