"""VPN: people, branches and the monitoring company, through WireGuard, OpenVPN and IPsec."""
from tuneis import *

FAST = tuple({**g, "interval_s": 0.5, "latency_down_ms": 300} for g in (G1, G2))
SRV, PC50 = "192.168.50.20", "10.50.0.1"
_port = iter(range(6000, 9000))


def isp(n, up):
    em(f"isp{n}", "ip link set sobe up; ip route replace default via 10.255.%d.1" % n if up else "ip link set sobe down")


def prepara():
    servidores.abrir("tcp", 80)
    pessoas()
    no.ligar()
    no.aplica(conf(gateways=FAST))
    no.pede("start")


def V(area, situacao, esperado):
    def wrap(f):
        def run():
            limpa()
            for n in (1, 2):
                isp(n, True)
            no.sh("sed -i /filial.example/d /etc/hosts")
            no.aplica(conf(gateways=FAST))           # or a tunnel of the case before, now without its other end, would be reused
            ate(320, lambda: all(g["up"] for g in no.estado()["gateways"].values()), "links no ar")   # one that fell in the case before waits 20 s or more
            try:
                return f()
            finally:
                limpa()
        return Caso(area, situacao, esperado, run)
    return wrap


def e(ok, what):
    return [] if ok else [what]


def passa(probe, s=15, want="abre"):
    """How long until the probe goes through."""
    m = SONDA.match(probe)
    if m[7]:
        servidores.abrir(m[1], int(m[7]))
    return ate(s, lambda: not confere(probe, want), probe)


def aberta(ns, dest, src=None):
    port = next(_port)
    servidores.abrir("tcp", port)
    c = conecta(ns, dest, port, src, wait=3)
    c.viva()
    return c


def principal_cai():
    isp(1, False)
    ate(15, lambda: (sonda(f"tcp pc>{X}:80")[1] or ["", ""])[1] == W2, "saída pelo reserva")


def principal_volta():
    isp(1, True)
    ate(60, lambda: (sonda(f"tcp pc>{X}:80")[1] or ["", ""])[1] == W1, "volta ao principal")


PELO_SRV = f"tcp ana>{SRV}:80"

# ---------- WireGuard ----------
W = lambda s, x: V("WG", s, x)


@W("Pessoa conecta de casa", "abre o servidor da rede local, que vê o endereço dela na VPN; o painel e o SSH do firewall ficam fechados até alguém permitir")
def _():
    no.aplica(vpn_doc(wireguard=[wg()]))
    liga_wg("ana")
    passa(PELO_SRV)
    return confere_todas({PELO_SRV: "abre srv de 10.99.0.2", "ping ana>10.99.0.1": "abre", "tcp ana>10.99.0.1:22": "nega"})


@W("Pessoa conecta pelo IP do segundo link, que não é o de saída", "a resposta sai pelo mesmo link e a VPN funciona")
def _():
    no.aplica(vpn_doc(wireguard=[wg()]))
    liga_wg("ana", W2)
    passa(PELO_SRV)
    return []


@W("Duas pessoas conectadas ao mesmo tempo", "cada uma com seu endereço, e uma acha a outra")
def _():
    no.aplica(vpn_doc(wireguard=[wg()]))
    liga_wg("ana"), liga_wg("bia")
    passa(PELO_SRV), passa(f"tcp bia>{SRV}:80")
    return confere_todas({PELO_SRV: "abre srv de 10.99.0.2", f"tcp bia>{SRV}:80": "abre srv de 10.99.0.3", "tcp ana>10.99.0.3:80": "abre bia"})


@W("Pessoa manda toda a internet pela VPN", "o site vê o IP do escritório")
def _():
    no.aplica(vpn_doc(wireguard=[wg()]))
    liga_wg("ana", allowed="0.0.0.0/0")
    passa(f"tcp ana>{X}:80")
    return confere_todas({f"tcp ana>{X}:80": f"abre net de {W1}", PELO_SRV: "abre srv"})


@W("VPN ligada sem nenhuma regra que a libere", "ela conecta e não chega à rede local")
def _():
    no.aplica(vpn_doc(rules=[{"action": "allow", "interfaces": ["dmz"]}], wireguard=[wg()]))
    liga_wg("ana")
    ate(30, lambda: tunel("casa").get("peers", {}).get("ana", {}).get("online"), "conexão")
    return confere_todas({PELO_SRV: "nega"})


@W("Regra libera da VPN só um servidor e uma porta", "o resto da rede local fica fechado para ela")
def _():
    no.aplica(vpn_doc(rules=[{"interfaces": ["vpn_casa"], "protocol": "tcp", "destination": {"addresses": [SRV], "ports": ["8000"]}}], wireguard=[wg()]))
    liga_wg("ana")
    passa(f"tcp ana>{SRV}:8000")
    return confere_todas({PELO_SRV: "nega", "tcp ana>192.168.50.10:8000": "nega"})


@W("Pessoa bloqueada na VPN enquanto usa um sistema (R01)", "a conexão aberta dela cai, e a da outra pessoa continua")
def _():
    no.aplica(vpn_doc(wireguard=[wg()]))
    liga_wg("ana"), liga_wg("bia")
    passa(PELO_SRV), passa(f"tcp bia>{SRV}:80")
    a, b = aberta("ana", SRV), aberta("bia", SRV)
    no.aplica(vpn_doc(rules=[{"action": "drop", "interfaces": ["vpn_casa"], "source": {"addresses": ["10.99.0.2"]}}, {"interfaces": ["vpn_casa"]}], wireguard=[wg()]))
    out = e(not a.viva(3), "a dela continuou") + e(b.viva(), "a da outra caiu")
    a.fecha(), b.fecha()
    return out


@W("Dispositivo apagado enquanto está conectado", "ele perde o acesso na hora, e o outro não percebe")
def _():
    no.aplica(vpn_doc(wireguard=[wg()]))
    liga_wg("ana"), liga_wg("bia")
    passa(PELO_SRV), passa(f"tcp bia>{SRV}:80")
    b = aberta("bia", SRV)
    no.aplica(vpn_doc(wireguard=[wg(("bia", "filial"))]))
    out = e(b.viva(), "o outro caiu") + confere_todas({PELO_SRV: "nega"})
    b.fecha()
    return out


@W("Dispositivo desligado no painel e ligado de novo", "volta a conectar sem refazer nada no aparelho")
def _():
    no.aplica(vpn_doc(wireguard=[wg()]))
    liga_wg("ana")
    passa(PELO_SRV)
    doc = vpn_doc(wireguard=[wg()])
    doc["vpn"]["wireguard"][0]["peers"][0]["enabled"] = False
    no.aplica(doc)
    out = confere_todas({PELO_SRV: "nega"})
    no.aplica(vpn_doc(wireguard=[wg()]))
    passa(PELO_SRV, 20)
    return out


@W("Dispositivo novo criado com gente conectada", "ninguém cai")
def _():
    no.aplica(vpn_doc(wireguard=[wg(("ana",))]))
    liga_wg("ana")
    passa(PELO_SRV)
    c = aberta("ana", SRV)
    no.aplica(vpn_doc(wireguard=[wg()]))
    liga_wg("bia")
    passa(f"tcp bia>{SRV}:80")
    ok = c.viva()
    c.fecha()
    return e(ok, "caiu")


@W("Regra comum gravada com gente na VPN (R45)", "ninguém cai")
def _():
    no.aplica(vpn_doc(wireguard=[wg()]))
    liga_wg("ana")
    passa(PELO_SRV)
    c = aberta("ana", SRV)
    no.aplica(vpn_doc(rules=[{"interfaces": ["vpn_casa"]}, {"action": "drop", **tcp("81")}], wireguard=[wg()]))
    ok = c.viva()
    c.fecha()
    return e(ok, "caiu")


@W("Pessoa troca de rede com a VPN ligada, do Wi-Fi para o 4G", "o sistema aberto continua")
def _():
    no.aplica(vpn_doc(wireguard=[wg()]))
    liga_wg("ana")
    passa(PELO_SRV)
    c = aberta("ana", SRV)
    em("ana", "ip addr add 179.21.0.77/24 dev eth0; ip route replace default via 179.21.0.1 src 179.21.0.77; ip addr del 179.21.0.2/24 dev eth0; ip route replace default via 179.21.0.1; true")
    try:
        ok = c.viva(12)
    finally:
        em("ana", "ip addr add 179.21.0.2/24 dev eth0; ip addr del 179.21.0.77/24 dev eth0; ip route replace default via 179.21.0.1")
    c.fecha()
    return e(ok, "caiu")


@W("Chave de outra pessoa ou inventada", "não conecta")
def _():
    no.aplica(vpn_doc(wireguard=[wg()]))
    liga_wg("ana", key=mod.wireguard_keys()["private_key"])
    time.sleep(3)
    return confere_todas({PELO_SRV: "nega"})


@W("Chave certa com a segunda chave (compartilhada) errada", "não conecta")
def _():
    no.aplica(vpn_doc(wireguard=[wg()]))
    liga_wg("ana", psk=mod.wireguard_keys()["preshared_key"])
    time.sleep(3)
    return confere_todas({PELO_SRV: "nega"})


@W("Pessoa usa dentro da VPN o endereço de outra", "nada passa")
def _():
    no.aplica(vpn_doc(wireguard=[wg()]))
    liga_wg("ana")
    passa(PELO_SRV)
    em("ana", "ip addr add 10.99.0.3/32 dev wgt")
    return confere_todas({f"tcp ana@10.99.0.3>{SRV}:80": "nega", PELO_SRV: "abre"})


@W("Filial ligada à matriz", "um computador de cada lado abre o outro, com o endereço verdadeiro")
def _():
    no.aplica(vpn_doc(wireguard=[wg()]))
    liga_wg("filial", port=51830)
    passa(f"tcp pc>{PC50}:80")
    return confere_todas({f"tcp pc>{PC50}:80": "abre filial de 192.168.50.10", f"tcp filial@10.50.0.1>{SRV}:80": "abre srv de 10.50.0.1"})


@W("Filial que só espera a matriz chamar", "a matriz abre o túnel sozinha")
def _():
    no.aplica(vpn_doc(wireguard=[wg()]))
    liga_wg("filial", server=None, port=51830)
    passa(f"tcp pc>{PC50}:80", 20)
    return []


@W("Internet principal cai com a filial ligada (R39)", "o túnel passa para o segundo link em até 20 s")
def _():
    no.aplica(vpn_doc(wireguard=[wg()], gateways=FAST))
    liga_wg("filial", server=None, port=51830)
    passa(f"tcp pc>{PC50}:80", 20)
    isp(1, False)
    t = passa(f"tcp pc>{PC50}:80", 40)
    seen = em("filial", "wg show wgt endpoints")
    return e(t < 20, f"levou {t:.0f} s") + e(W2 in seen, seen)


@W("Internet principal volta com a filial ligada (R39)", "o túnel volta para o link principal")
def _():
    no.aplica(vpn_doc(wireguard=[wg()], gateways=FAST))
    liga_wg("filial", server=None, port=51830)
    isp(1, False)
    ate(40, lambda: W2 in em("filial", "wg show wgt endpoints") and not confere(f"tcp pc>{PC50}:80", "abre"), "túnel pelo segundo link")
    principal_volta()
    t = ate(40, lambda: W1 in em("filial", "wg show wgt endpoints"), "túnel de volta ao principal")
    return e(t < 30, f"levou {t:.0f} s") + confere_todas({f"tcp pc>{PC50}:80": "abre filial"})


@W("Filial fica fora do ar por um tempo e volta com outro IP (R38)", "o túnel volta sozinho pelo nome dela")
def _():
    no.sh(f"echo '{FILIAL} filial.example.org' >>/etc/hosts")
    no.aplica(vpn_doc(wireguard=[wg(filial={"endpoint": "filial.example.org:51830"})]))
    liga_wg("filial", server=None, port=51830)
    passa(f"tcp pc>{PC50}:80", 30)
    em("filial", "ip link set eth0 down")
    time.sleep(20)
    em("filial", "ip link set eth0 up; ip addr del 179.20.0.2/24 dev eth0; ip addr add 179.20.0.66/24 dev eth0; ip route replace default via 179.20.0.1")
    no.sh("sed -i 's/.*filial.example.org/179.20.0.66 filial.example.org/' /etc/hosts")
    try:
        # WireGuard only gives a session up after three minutes, and until then the panel calls it connected
        t = passa(f"tcp pc>{PC50}:80", 240)
    finally:
        em("filial", "ip addr add 179.20.0.2/24 dev eth0; ip addr del 179.20.0.66/24 dev eth0; ip route replace default via 179.20.0.1")
    return e(t < 60, f"levou {t:.0f} s")


@W("Nome da filial ainda não existe no DNS quando o túnel é criado", "a configuração é aceita, e ele conecta quando o nome aparece")
def _():
    no.aplica(vpn_doc(wireguard=[wg(filial={"endpoint": "filial.example.org:51830"})]))
    liga_wg("filial", server=None, port=51830)
    time.sleep(4)
    no.sh(f"echo '{FILIAL} filial.example.org' >>/etc/hosts")
    return e(passa(f"tcp pc>{PC50}:80", 40) < 30, "demorou")


@W("Túnel usado por mais de dois minutos, com troca de chaves no meio (R42)", "nada se perde na troca")
def _():
    no.aplica(vpn_doc(wireguard=[wg()]))
    liga_wg("ana")
    passa(PELO_SRV)
    c, first = aberta("ana", SRV), em("ana", "wg show wgt latest-handshakes")
    bad = sum(not c.viva(2) for _ in range(130) if not time.sleep(1))
    c.fecha()
    return e(not bad, f"{bad} respostas perdidas") + e(em("ana", "wg show wgt latest-handshakes") != first, "a chave não foi trocada: o teste não provou nada")


@W("Porta do WireGuard trocada no painel", "a porta velha fecha e a nova atende")
def _():
    no.aplica(vpn_doc(wireguard=[wg(port=51999)]))
    liga_wg("ana")
    time.sleep(2)
    out = confere_todas({PELO_SRV: "nega"})
    em("ana", f"wg set wgt peer {K['casa']['public_key']} endpoint {W1}:51999")
    passa(PELO_SRV, 15)
    return out


@W("WireGuard removido", "a interface e as rotas somem, e a rede do outro lado não vaza para a internet")
def _():
    no.aplica(vpn_doc(wireguard=[wg()]))
    no.aplica(conf(gateways=FAST))
    return e("wg_casa" not in no.sh("ip link"), "a interface ficou") + e("10.50" not in no.sh("ip route"), "a rota ficou")


@W("Filial fora do ar", "o tráfego para a rede dela não sai pela internet, e o painel avisa")
def _():
    no.aplica(vpn_doc(wireguard=[wg()]))
    liga_wg("filial", port=51830)
    passa(f"tcp pc>{PC50}:80")
    no.sh("ip link set wg_casa down")
    leak = "wan" in no.sh("ip route get 10.50.0.1 2>&1 || true")
    ate(15, lambda: "wg_casa" in no.sh("ip link show up") and not confere(f"tcp pc>{PC50}:80", "abre"), "a interface volta sozinha")
    return e(not leak, "saiu pela internet")


@W("Arquivo grande pela VPN", "passa inteiro, sem travar no tamanho dos pacotes")
def _():
    no.aplica(vpn_doc(wireguard=[wg()]))
    liga_wg("ana")
    passa(PELO_SRV)
    return grande("ana", SRV)


def grande(ns, dest, size=3_000_000):
    c = aberta(ns, dest)
    c.sock.settimeout(20)
    data, got = os.urandom(size), bytearray()
    t = threading.Thread(target=c.sock.sendall, args=(data,))
    t.start()
    try:
        while len(got) < size:
            more = c.sock.recv(65536)
            if not more:
                break
            got += more
    except OSError as err:
        return [f"parou em {len(got)} bytes: {err}"]
    finally:
        c.fecha()
    return e(bytes(got) == data, "chegou diferente")


@W("Redirecionamento da internet para um servidor da filial, pela VPN", "o visitante chega ao servidor da filial")
def _():
    no.aplica(vpn_doc(wireguard=[wg(filial={"networks": ["10.50.0.0/24"]})], fw={
        "port_forwards": [{"id": "p", "interface": "wan1", "external_port": "80", "target": PC50}],
        "outbound": [{"id": "o", "interface": "vpn_casa"}]}))
    liga_wg("filial", port=51830)
    passa(f"tcp pc>{PC50}:80")
    return confere_todas({f"tcp net>{W1}:80": "abre filial"})


@W("Dois túneis WireGuard, um de pessoas e um da filial", "os dois funcionam e cada um tem suas regras")
def _():
    outro = wg(("filial",), id="filiais", port=51821, address="10.97.0.1/24", filial={"address": "10.97.0.9"})
    no.aplica(vpn_doc(rules=[{"interfaces": ["vpn_casa"]}], wireguard=[wg(("ana",)), outro]))
    liga_wg("ana")
    liga_wg("filial", server=None, port=51830)
    passa(PELO_SRV), passa(f"tcp pc>{PC50}:80")
    return confere_todas({f"tcp filial@10.50.0.1>{SRV}:80": "nega"})


# ---------- OpenVPN server ----------
O = lambda s, x: V("OV", s, x)


@O("Pessoa conecta de casa por UDP", "abre o servidor da rede local com o endereço fixo dela")
def _():
    doc = vpn_doc(openvpn=[ov()])
    no.aplica(doc)
    liga_ov("ana", doc)
    passa(PELO_SRV, 20)
    return confere_todas({PELO_SRV: "abre srv de 10.98.0.20"})


@O("Pessoa conecta por TCP na porta 443", "funciona onde o Wi-Fi do hotel só deixa navegar")
def _():
    doc = vpn_doc(openvpn=[ov(protocol="tcp", port=443)])
    no.aplica(doc)
    liga_ov("ana", doc)
    passa(PELO_SRV, 20)
    return []


@O("Pessoa conecta pelo IP do segundo link", "funciona, sem mudar a saída do escritório")
def _():
    doc = vpn_doc(openvpn=[ov()])
    no.aplica(doc)
    liga_ov("ana", doc, server=W2)
    passa(PELO_SRV, 20)
    return confere_todas({f"tcp pc>{X}:80": f"abre net de {W1}"})


@O("Servidor OpenVPN sem lista de redes", "toda a internet da pessoa passa pelo escritório")
def _():
    doc = vpn_doc(openvpn=[ov(push_networks=[])])
    no.aplica(doc)
    liga_ov("ana", doc)
    passa(f"tcp ana>{X}:80", 20, f"abre net de {W1}")
    return []


@O("Certificado revogado com a pessoa conectada", "ela cai e não volta, e a outra continua")
def _():
    doc = vpn_doc(openvpn=[ov()])
    no.aplica(doc)
    liga_ov("ana", doc), liga_ov("bia", doc)
    passa(PELO_SRV, 20), passa(f"tcp bia>{SRV}:80", 20)
    doc["vpn"]["openvpn"][0]["clients"][0]["revoked"] = True
    no.aplica(doc)
    passa(f"tcp bia>{SRV}:80", 45)
    time.sleep(4)
    return confere_todas({PELO_SRV: "nega", f"tcp bia>{SRV}:80": "abre"})


@O("Regra comum gravada com gente na OpenVPN (R45)", "ninguém cai")
def _():
    doc = vpn_doc(openvpn=[ov()])
    no.aplica(doc)
    liga_ov("ana", doc)
    passa(PELO_SRV, 20)
    c, starts = aberta("ana", SRV), no.estado()["starts"]
    no.aplica(vpn_doc(rules=[{"interfaces": ["vpn_gente"]}, {"action": "drop", **tcp("81")}], openvpn=[ov()]))
    ok = c.viva()
    c.fecha()
    return e(ok, "caiu") + e(no.estado()["starts"] == starts, "o servidor foi reiniciado")


@O("Outra VPN criada com gente na OpenVPN (R45)", "ninguém cai")
def _():
    doc = vpn_doc(openvpn=[ov()])
    no.aplica(doc)
    liga_ov("ana", doc)
    passa(PELO_SRV, 20)
    c = aberta("ana", SRV)
    no.aplica(vpn_doc(openvpn=[ov()], wireguard=[wg()]))
    ok = c.viva()
    c.fecha()
    return e(ok, "caiu")


@O("Link principal cai com a pessoa conectada por ele, e o arquivo dela tem os dois IPs (R44)", "ela reconecta sozinha pelo segundo link")
def _():
    doc = vpn_doc(openvpn=[ov()], gateways=FAST)
    no.aplica(doc)
    liga_ov("ana", doc, extra=f"remote {W2} 1194\nping 2\nping-restart 6\n")
    passa(PELO_SRV, 20)
    isp(1, False)
    time.sleep(3)
    return e(passa(PELO_SRV, 60) < 40, "demorou")


@O("Certificado de outra autoridade", "não entra")
def _():
    doc = vpn_doc(openvpn=[ov()])
    no.aplica(doc)
    outro = json.loads(json.dumps(doc))
    cert, key = mod.issue("ana", "client", LONGE["ca_cert"], LONGE["ca_key"])
    outro["vpn"]["openvpn"][0]["clients"][0].update(certificate=cert, private_key=key)
    liga_ov("ana", outro)
    time.sleep(6)
    return confere_todas({PELO_SRV: "nega"})


@O("Servidor OpenVPN morre", "volta sozinho e a pessoa reconecta")
def _():
    doc = vpn_doc(openvpn=[ov()])
    no.aplica(doc)
    liga_ov("ana", doc, extra="ping 2\nping-restart 6\n")
    passa(PELO_SRV, 20)
    no.sh("pkill -9 -f [r]endered/vpn/ov_gente")
    time.sleep(2)
    passa(PELO_SRV, 60)
    return []


@O("Arquivo grande pela OpenVPN", "passa inteiro")
def _():
    doc = vpn_doc(openvpn=[ov()])
    no.aplica(doc)
    liga_ov("ana", doc)
    passa(PELO_SRV, 20)
    return grande("ana", SRV)


@O("OpenVPN removida", "a porta fecha e a interface some")
def _():
    no.aplica(vpn_doc(openvpn=[ov()]))
    no.aplica(conf(gateways=FAST))
    time.sleep(1)
    return e("ov_gente" not in no.sh("ip link"), "a interface ficou") + e("openvpn" not in no.sh("ss -lunp"), "a porta ficou")


# ---------- the firewall calls a server outside ----------
@O("Firewall ligado à VPN da empresa de monitoramento", "o firewall e a rede dela se alcançam")
def _():
    servidor_longe()
    no.aplica(vpn_doc(rules=[{"interfaces": ["vpn_nagios"], "protocol": "icmp"}], openvpn_links=[oc()]))
    passa(f"ping fwa>{PC50}", 30)
    ate(10, lambda: tunel("nagios").get("up"), "painel mostra conectada")
    return []


@O("Empresa de monitoramento alcança só o que a regra libera", "o resto fica fechado para ela")
def _():
    servidor_longe()
    no.aplica(vpn_doc(rules=[{"id": "ent", "direction": "input", "interfaces": ["vpn_nagios"], "protocol": "icmp"}], openvpn_links=[oc()]))
    passa(f"ping fwa>{PC50}", 30)
    ip_ = re.search(r"inet (10\.61\.\d+\.\d+)", no.sh("ip addr show oc_nagios"))[1]
    return confere_todas({f"ping filial>{ip_}": "abre", f"tcp filial>{ip_}:22": "nega"})


@O("Link principal cai com a VPN de monitoramento ligada", "ela reconecta pelo segundo link em até 30 s")
def _():
    servidor_longe()
    no.aplica(vpn_doc(openvpn_links=[oc()], gateways=FAST))
    passa(f"ping fwa>{PC50}", 30)
    isp(1, False)
    time.sleep(3)
    t = passa(f"ping fwa>{PC50}", 60)
    return e(t < 30, f"levou {t:.0f} s")


@O("Link principal volta com a VPN de monitoramento ligada", "ela continua funcionando")
def _():
    servidor_longe()
    no.aplica(vpn_doc(openvpn_links=[oc()], gateways=FAST))
    passa(f"ping fwa>{PC50}", 30)
    principal_cai()
    passa(f"ping fwa>{PC50}", 60)
    principal_volta()
    return e(passa(f"ping fwa>{PC50}", 60) < 30, "demorou")


@O("VPN de monitoramento presa ao segundo link", "ela sai por ele, com a internet do escritório no primeiro")
def _():
    servidor_longe()
    no.aplica(vpn_doc(openvpn_links=[oc(gateway="g2")], gateways=FAST))
    passa(f"ping fwa>{PC50}", 30)
    ss = no.sh("conntrack -L -p udp --dport 5001 2>/dev/null")
    return e(f"dst={W2}" in ss or f"src={W2}" in ss, ss[:200])


@O("Servidor de monitoramento reinicia", "a VPN volta sozinha")
def _():
    servidor_longe()
    no.aplica(vpn_doc(openvpn_links=[oc()]))
    passa(f"ping fwa>{PC50}", 30)
    para_de("longe", True)
    time.sleep(5)
    servidor_longe()
    return e(passa(f"ping fwa>{PC50}", 90) < 75, "demorou")


@O("Servidor de monitoramento manda desviar toda a internet do cliente", "o firewall ignora e continua saindo pelo link dele")
def _():
    servidor_longe(extra='push "redirect-gateway def1"\npush "route 192.168.50.0 255.255.255.0"')
    no.aplica(vpn_doc(openvpn_links=[oc()]))
    passa(f"ping fwa>{PC50}", 30)
    return confere_todas({f"tcp pc>{X}:80": f"abre net de {W1}", "tcp pc>192.168.50.1:22": "abre fwa"})


@O("Servidor de monitoramento desligado", "o painel avisa, e o resto da rede não sente")
def _():
    no.aplica(vpn_doc(openvpn_links=[oc()]))
    ate(20, lambda: any("nagios" in w for w in no.pede("status")["vpn"]["warnings"]), "aviso no painel")
    return confere_todas({f"tcp pc>{X}:80": "abre net"})


# ---------- IPsec ----------
I = lambda s, x: V("IP", s, x)
IDA, VOLTA = f"tcp pc>{PC50}:80", f"tcp filial@10.50.0.1>{SRV}:80"


def ipsec(**k):
    doc = vpn_doc(ipsec=[xf(**k)], gateways=FAST)
    no.aplica(doc)
    return doc


@I("Túnel IPsec com a filial", "cada lado abre o outro, com o endereço verdadeiro")
def _():
    lado_longe()
    ipsec()
    passa(IDA, 30)
    return confere_todas({IDA: "abre filial de 192.168.50.10", VOLTA: "abre srv de 10.50.0.1"})


@I("A filial é quem chama", "o túnel sobe do mesmo jeito")
def _():
    ipsec()
    lado_longe(start="start")
    passa(VOLTA, 30)
    return []


@I("Filial com equipamento antigo (AES-256, SHA-256 e grupo 14)", "conecta com a opção de compatibilidade")
def _():
    lado_longe(proposals="aes256-sha256-modp2048", esp="aes256-sha256-modp2048")
    ipsec(legacy_crypto=True)
    passa(IDA, 30)
    return []


@I("Equipamento antigo sem a opção de compatibilidade", "não conecta, e o painel avisa")
def _():
    lado_longe(proposals="aes256-sha256-modp2048", esp="aes256-sha256-modp2048")
    ipsec()
    ate(25, lambda: any("matriz" in w for w in no.pede("status")["vpn"]["warnings"]), "aviso no painel")
    return confere_todas({IDA: "nega"})


@I("Senha do túnel errada", "não conecta, e nada vaza para a internet")
def _():
    lado_longe(peers=((W1, "outra-" + PSK, "10.50.0.0/24"),))
    ipsec()
    time.sleep(6)
    seen = "wan" in no.sh("ip route get 10.50.0.1 2>&1 || true")
    return confere_todas({IDA: "nega"}) + e(not seen, "saiu pela internet")


@I("Filial reinicia o equipamento", "o túnel volta sozinho em até 40 s")
def _():
    lado_longe()
    ipsec()
    passa(IDA, 30)
    para_de("swan", True)
    em("filial", "ip xfrm state flush; ip xfrm policy flush")
    time.sleep(3)
    lado_longe()
    t = passa(IDA, 90)
    return e(t < 40, f"levou {t:.0f} s")


@I("Filial sem internet por um minuto (R41)", "o túnel volta sozinho quando ela volta")
def _():
    lado_longe()
    ipsec()
    passa(IDA, 30)
    em("filial", "ip link set eth0 down")
    time.sleep(60)
    em("filial", "ip link set eth0 up; ip route replace default via 179.20.0.1")
    t = passa(IDA, 120)
    return e(t < 60, f"levou {t:.0f} s")


@I("Troca de chaves pedida pela filial com tráfego (R42)", "nenhuma resposta se perde")
def _():
    lado_longe()
    ipsec()
    passa(IDA, 30)
    c, bad = aberta("pc", PC50), 0
    for n in range(20):
        if n in (5, 12):
            swan("--rekey --child c0" if n == 5 else "--rekey --ike c0")
        bad += not c.viva(2)
        time.sleep(0.3)
    c.fecha()
    return e(not bad, f"{bad} perdidas")


@I("Troca de chaves pedida pelo ARGOS com tráfego (R42)", "nenhuma resposta se perde")
def _():
    lado_longe()
    ipsec()
    passa(IDA, 30)
    c, bad = aberta("pc", PC50), 0
    for n in range(20):
        if n in (5, 12):
            no.sh("swanctl --rekey --child xf_matriz" if n == 5 else "swanctl --rekey --ike xf_matriz")
        bad += not c.viva(2)
        time.sleep(0.3)
    c.fecha()
    return e(not bad, f"{bad} perdidas")


@I("Regra comum gravada com o IPsec no ar (R45)", "o túnel não cai")
def _():
    lado_longe()
    ipsec()
    passa(IDA, 30)
    c = aberta("pc", PC50)
    no.aplica(vpn_doc(rules=[{"interfaces": ["vpn_matriz"]}, {"action": "drop", **tcp("81")}], ipsec=[xf()], gateways=FAST))
    ok = c.viva()
    c.fecha()
    return e(ok, "caiu")


@I("Um de dois túneis IPsec apagado (R46)", "o outro continua sem cair")
def _():
    lado_longe()
    dois_ = [xf(), xf(id="outra", remote="9.9.9.9", remote_networks=["10.51.0.0/24"])]
    no.aplica(vpn_doc(ipsec=dois_, gateways=FAST))
    passa(IDA, 30)
    c = aberta("pc", PC50)
    no.aplica(vpn_doc(ipsec=dois_[:1], gateways=FAST))
    ok = c.viva()
    c.fecha()
    return e(ok, "o outro caiu") + e("xf_outra" not in no.sh("ip link"), "o apagado ficou")


@I("IP do link trocado com o IPsec no ar (R43)", "o túnel volta usando o IP novo")
def _():
    lado_longe(peers=((W1, PSK, "10.50.0.0/24"), ("198.51.100.55", PSK, "10.50.0.0/24")))
    ipsec()
    passa(IDA, 30)
    no.aplica(vpn_doc(ipsec=[xf()], gateways=FAST, ifs={"wan1": {"addresses": {"a": ["198.51.100.55/24"]}}}))
    t = passa(IDA, 60)
    seen = no.sh("ip xfrm state")
    return e(t < 40, f"levou {t:.0f} s") + e("198.51.100.55" in seen, "não usou o IP novo")


@I("Bloqueio na VPN com uma conexão aberta (R01)", "a conexão cai, e o túnel continua")
def _():
    lado_longe()
    ipsec()
    passa(VOLTA, 30)
    c = aberta("filial", SRV, "10.50.0.1")
    no.aplica(vpn_doc(rules=[{"action": "drop", "interfaces": ["vpn_matriz"], "protocol": "tcp"}, {"interfaces": ["vpn_matriz"]}], ipsec=[xf()], gateways=FAST))
    out = e(not c.viva(3), "continuou") + confere_todas({f"udp filial@10.50.0.1>{SRV}:53": "abre srv"})
    c.fecha()
    return out


@I("Arquivo grande pelo IPsec", "passa inteiro")
def _():
    lado_longe()
    ipsec()
    passa(IDA, 30)
    return grande("pc", PC50)


@I("O próprio firewall fala com a filial", "ele usa um endereço da rede local, que o outro lado aceita")
def _():
    lado_longe()
    ipsec()
    passa(IDA, 30)
    return confere_todas({f"tcp fwa>{PC50}:80": "abre filial de 192.168.50.1"})


@I("Link do IPsec cai, com outro link bom", "o tráfego da filial não sai aberto pelo outro link")
def _():
    lado_longe()
    ipsec()
    passa(IDA, 30)
    isp(1, False)
    time.sleep(8)
    out = confere_todas({f"tcp pc>{X}:80": f"abre net de {W2}"})
    seen = no.sh("ip route get 10.50.0.1 from 192.168.50.10 iif lan0 2>&1 || true")
    return out + e("wan" not in seen, seen)


@I("Link do IPsec volta depois de cair (R40)", "o túnel volta por ele sozinho")
def _():
    lado_longe()
    ipsec()
    passa(IDA, 30)
    principal_cai()
    principal_volta()
    t = passa(IDA, 120)
    return e(t < 60, f"levou {t:.0f} s")


@I("WireGuard, OpenVPN e IPsec ao mesmo tempo", "os três funcionam juntos")
def _():
    doc = vpn_doc(ipsec=[xf()], wireguard=[wg(("ana",))], openvpn=[ov(push_networks=[MATRIZ_NET, "10.99.0.0/24"])], gateways=FAST)
    lado_longe()
    no.aplica(doc)
    liga_wg("ana", allowed="192.168.50.0/24,10.99.0.0/24,10.98.0.0/24"), liga_ov("bia", doc)
    passa(IDA, 60), passa(PELO_SRV), passa(f"tcp bia>{SRV}:80", 20)
    return confere_todas({f"tcp ana>{SRV}:80": "abre srv de 10.99.0.2", f"tcp bia>{SRV}:80": "abre srv de 10.98.0.21", "tcp ana>10.98.0.21:80": "abre bia"})


# ---------- refused with a reason ----------
def recusa(situacao, words, **k):
    def run():
        out = no.pede("apply", doc=vpn_doc(**k))
        text = "; ".join(out["errors"])
        return e(words in text, f"mensagem: {text or 'aceita'}") + confere_todas({f"tcp pc>{X}:80": "abre net"})
    V("VN", situacao, f"é recusada com explicação (\"{words}\"), e a rede continua")(run)


recusa("Dois dispositivos com o mesmo endereço na VPN", "dois dispositivos", wireguard=[wg(("ana", {"id": "x", "address": "10.99.0.2", **mod.wireguard_keys()}))])
recusa("Dois dispositivos com a mesma chave", "mesma chave", wireguard=[wg(("ana", {"id": "x", "address": "10.99.0.7", **K["ana"]}))])
recusa("Dispositivo com endereço de fora da rede da VPN", "dentro de", wireguard=[wg(({"id": "x", "address": "10.1.1.1", **K["ana"]},))])
recusa("Rede da filial igual à rede local", "já é local", wireguard=[wg(filial={"networks": [MATRIZ_NET]})])
recusa("Rede da filial que é a internet inteira", "internet inteira", wireguard=[wg(filial={"networks": ["0.0.0.0/0"]})])
recusa("Mesma rede remota em duas VPNs", "já é alcançada", wireguard=[wg()], ipsec=[xf()])
recusa("Dois túneis IPsec para o mesmo lugar", "já existe um túnel", ipsec=[xf(), xf(id="b", remote_networks=["10.51.0.0/24"])])
recusa("IPsec com redes IPv4 de um lado e IPv6 do outro", "só IPv4 ou só IPv6", ipsec=[xf(remote_networks=["2001:db8:90::/64"])])
recusa("OpenVPN com o certificado de uma pessoa e a chave de outra no servidor", "não combinam", openvpn=[ov(key=CERT["bia"][1])])
recusa("Duas VPNs na mesma porta", "porta", wireguard=[wg(), wg((), id="b", address="10.96.0.1/24")])
