"""The pair and its tunnels: only the active one keeps them, and they follow it."""
import tuneis
from tuneis import *
import ha as par_
from ha import a, b, apaga, religa, manda, igual, papel, tem, troca_planejada, V, VW1, VW2, FAST

CASOS.clear()
area("HV")
par_.AREA[0] = "HV"
PELO, IDA = "tcp ana>192.168.50.20:80", "tcp pc>10.50.0.1:80"


def prepara():
    pessoas()
    par_.prepara()


def doc(**k):
    t = {**k}
    return vpn_doc(base=lambda **x: par(gateways=FAST, **x), **t)


def H(situacao, esperado):
    def wrap(f):
        def run():
            limpa()
            par_.pronto()
            try:
                return f()
            finally:
                limpa()
        return Caso("HV", situacao, esperado, run)
    return wrap


def e(ok, what):
    return [] if ok else [what]


def poe(d):
    par_.CFG.clear(), par_.CFG.update(d)
    a.aplica(d)
    igual()


def passa(probe, s=20):
    m = SONDA.match(probe)
    servidores.abrir(m[1], int(m[7]))
    return ate(s, lambda: sonda(probe)[0] == "abre", probe)


def aberta(ns, dest, src=None):
    port = next(par_._port)
    servidores.abrir("tcp", port)
    c = conecta(ns, dest, port, src, wait=3)
    c.viva()
    time.sleep(1.5)
    return c


def filial_ipsec():
    lado_longe(peers=((VW1, PSK, "10.50.0.0/24"),))


@H("Firewall reserva parado, com VPNs configuradas (R32)", "só o ativo mantém túneis: no reserva não há interface nem programa de VPN")
def _():
    filial_ipsec()
    poe(doc(ipsec=[xf()], wireguard=[wg(("ana",))], openvpn=[ov()]))
    passa(IDA, 40)
    left = b.sh("ip -br link; ss -lunp; pgrep -a openvpn; pgrep -a charon; true", check=False)
    names = b.sh("ip -br link")
    return e(not re.search(r"wg_|ov_|xf_", names), names) + e("51820" not in left, "o reserva atende a VPN") + e("wg_casa" in a.sh("ip -br link"), "o ativo não tem")


@H("Troca planejada com o IPsec no ar (R32)", "o outro firewall assume o túnel em até 15 s, com o mesmo IP")
def _():
    filial_ipsec()
    poe(doc(ipsec=[xf()]))
    passa(IDA, 40)
    troca_planejada()
    t = passa(IDA, 60)
    return e(t < 15, f"levou {t:.0f} s") + e("xf_matriz" not in a.sh("ip -br link"), "o antigo ficou com o túnel")


@H("Firewall principal perde a energia com o IPsec no ar (R32)", "o túnel volta pelo outro em até 40 s, sem ninguém mexer na filial")
def _():
    filial_ipsec()
    poe(doc(ipsec=[xf()]))
    passa(IDA, 40)
    apaga(a)
    manda(b)
    t = passa(IDA, 90)
    return e(t < 40, f"levou {t:.0f} s")


@H("Pessoa no WireGuard durante uma troca planejada", "o sistema aberto dela continua, sem reconectar")
def _():
    poe(doc(wireguard=[wg(("ana",))]))
    liga_wg("ana", VW1)
    passa(PELO)
    c = aberta("ana", "192.168.50.20")
    troca_planejada()
    ok = c.viva(25)
    c.fecha()
    return e(ok, "caiu")


@H("Pessoa no WireGuard quando o principal perde a energia", "ela volta a trabalhar em até 25 s sem tocar em nada")
def _():
    poe(doc(wireguard=[wg(("ana",))]))
    liga_wg("ana", VW1)
    passa(PELO)
    apaga(a)
    manda(b)
    t = passa(PELO, 60)
    return e(t < 25, f"levou {t:.0f} s")


@H("Filial no WireGuard quando o principal perde a energia e volta (R27)", "o túnel acompanha o firewall ativo na ida e na volta")
def _():
    poe(doc(wireguard=[wg(("filial",))]))
    liga_wg("filial", VW1, port=51830)
    passa(IDA)
    apaga(a)
    manda(b)
    one = passa(IDA, 60)
    religa(a)
    manda(a, 60)
    two = passa(IDA, 60)
    return e(one < 30 and two < 30, f"ida {one:.0f} s, volta {two:.0f} s")


@H("Pessoa na OpenVPN quando o principal perde a energia", "o aparelho reconecta sozinho no outro firewall, com o mesmo endereço")
def _():
    d = doc(openvpn=[ov()])
    poe(d)
    liga_ov("ana", d, server=VW1, extra="ping 2\nping-restart 8\n")
    passa(PELO, 30)
    apaga(a)
    manda(b)
    t = passa(PELO, 60)
    return e(t < 40, f"levou {t:.0f} s") + confere_todas({PELO: "abre srv de 10.98.0.20"})


@H("VPN da empresa de monitoramento durante uma troca", "o novo ativo chama o servidor em até 20 s, e o antigo desliga a dele")
def _():
    servidor_longe()
    poe(doc(openvpn_links=[oc()]))
    ate(30, lambda: sonda("ping fwa>10.50.0.1")[0] == "abre", "monitoramento no 1")
    troca_planejada()
    t = ate(60, lambda: sonda("ping fwb>10.50.0.1")[0] == "abre", "monitoramento no 2")
    return e(t < 20, f"levou {t:.0f} s") + e("oc_nagios" not in a.sh("ip -br link"), "o antigo continua ligado nela")


@H("VPN criada no principal", "o reserva já a tem pronta para assumir, com as mesmas chaves")
def _():
    poe(doc(wireguard=[wg(("ana",))]))
    one, two = (n.sh("cat /etc/argos/rendered/vpn/wg_casa.conf") for n in (a, b))
    return e(one == two and "PrivateKey" in one, "arquivos diferentes") + e("600" in b.sh("stat -c %a /etc/argos/rendered/vpn/wg_casa.conf"), "arquivo legível por outros")


@H("Dispositivo de VPN apagado, e o firewall troca depois (R30)", "ele não entra pelo outro firewall")
def _():
    poe(doc(wireguard=[wg(("ana", "bia"))]))
    liga_wg("ana", VW1)
    passa(PELO)
    poe(doc(wireguard=[wg(("bia",))]))
    troca_planejada()
    time.sleep(6)
    return e(sonda(PELO)[0] != "abre", "entrou pelo outro")


@H("Link principal cai e, com ele fora, o firewall troca", "o WireGuard da filial continua pelo segundo link no outro firewall")
def _():
    poe(doc(wireguard=[wg(("filial",))]))
    liga_wg("filial", None, port=51830)
    passa(IDA, 30)
    em("isp1", "ip link set sobe down")
    passa(IDA, 60)
    troca_planejada()
    t = passa(IDA, 60)
    return e(t < 30, f"levou {t:.0f} s")
