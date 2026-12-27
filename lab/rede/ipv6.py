"""IPv6: failover, what must keep working for it to work at all, and what it must not open."""
from tuneis import *

area("V6")
FAST = tuple({**g, "interval_s": 0.5, "latency_down_ms": 300} for g in (G1, G2))
A = {**G6, "interval_s": 0.5, "latency_down_ms": 300}
B = {"id": "g6b", "interface": "wan2", "address": "2001:db8:2::1", "monitor": "2600:2::1", "tier": 2, "interval_s": 0.5, "latency_down_ms": 300}
TODOS = (*FAST, A, B)
X6, SITE6, PC6, SRV6, W16, W26 = "2600:9::9", "[2600:9::9]", "2001:db8:50::a", "2001:db8:50::14", "2001:db8:1::2", "2001:db8:2::2"
ABRE = f"tcp pc>{SITE6}:80"


def isp(n, up):
    em(f"isp{n}", f"ip link set sobe up; ip route replace default via 10.255.{n}.1; ip -6 addr replace 2001:db8:ff{n}::2/64 dev sobe nodad; ip -6 route replace default via 2001:db8:ff{n}::1"
       if up else "ip link set sobe down")


def so6(n, up):
    """The provider's IPv6 alone stops."""
    em(f"isp{n}", "nft delete table ip6 corte 2>/dev/null; true" if up else
       "nft add table ip6 corte; nft add chain ip6 corte f '{ type filter hook forward priority 0; policy drop; }'")


def prepara():
    pessoas()
    servidores.abrir("tcp", 80)
    no.ligar()
    no.aplica(conf(gateways=TODOS))
    no.pede("start")


def S6(situacao, esperado):
    def wrap(f):
        def run():
            limpa()
            for n in (1, 2):
                isp(n, True), so6(n, True)
            if any(not g["up"] for g in no.estado()["gateways"].values()):
                no.aplica(conf(gateways=TODOS))
                ate(90, lambda: all(g["up"] for g in no.estado()["gateways"].values()), "links no ar")
            return f()
        return Caso(AREA[0], situacao, esperado, run)
    return wrap


def e(ok, what):
    return [] if ok else [what]


def sai():
    """The address the site sees."""
    kind, who = sonda(ABRE)
    return who[1] if kind == "abre" else kind


def doc6(**k):
    return conf(gateways=k.pop("gateways", TODOS), **k)


@S6("Site em IPv4 e em IPv6 ao mesmo tempo", "os dois abrem, cada um com seu endereço de saída")
def _():
    no.aplica(doc6())
    return confere_todas({ABRE: f"abre net de {PC6}", f"tcp pc>{X}:80": f"abre net de {W1}"})


@S6("Link principal cai por inteiro, com IPv6 fixo nos dois links", "o IPv6 passa para o segundo link e continua abrindo sites")
def _():
    no.aplica(doc6())
    isp(1, False)
    t = ate(20, lambda: sai() == W26, "IPv6 pelo segundo link")
    return e(t < 10, f"levou {t:.0f} s")


@S6("Link principal volta, com IPv6 fixo nos dois links", "o computador volta a sair com o próprio endereço")
def _():
    no.aplica(doc6())
    isp(1, False)
    ate(20, lambda: sai() == W26, "IPv6 pelo segundo link")
    isp(1, True)
    ate(90, lambda: sai() == PC6, "IPv6 de volta")
    return []


@S6("Só o IPv6 do principal cai", "o IPv6 vai pelo segundo link e o IPv4 fica no primeiro")
def _():
    no.aplica(doc6())
    so6(1, False)
    ate(20, lambda: sai() == W26, "IPv6 pelo segundo link")
    return confere_todas({f"tcp pc>{X}:80": f"abre net de {W1}"})


@S6("Só o IPv4 do principal cai, com um download em IPv6", "o download em IPv6 não cai")
def _():
    no.aplica(doc6())
    c = conecta("pc", X6, 80, wait=3)
    em("isp1", "nft add table ip corte; nft add chain ip corte f '{ type filter hook forward priority 0; policy drop; }'")
    try:
        ate(20, lambda: (sonda(f"tcp pc>{X}:80")[1] or ["", ""])[1] == W2, "IPv4 pelo segundo link")
        return e(c.viva(), "caiu")
    finally:
        em("isp1", "nft delete table ip corte")
        c.fecha()


@S6("Nenhum link com IPv6 funcionando", "o computador é avisado na hora de que não há caminho, e o IPv4 funciona")
def _():
    no.aplica(doc6(gateways=FAST))
    t = time.monotonic()
    kind = sonda(f"ping pc>{SITE6}")[0]                    # a ping shows the notice as it came
    return e(kind == "recusa" and time.monotonic() - t < 0.5, kind) + confere_todas({f"tcp pc>{X}:80": "abre net"})


@S6("Conexão IPv6 aberta quando o link dela cai", "ela é encerrada e a nova sai pelo outro link, sem ficar pendurada")
def _():
    no.aplica(doc6())
    c = conecta("pc", X6, 80, wait=3)
    isp(1, False)
    ate(20, lambda: sai() == W26, "IPv6 pelo segundo link")
    out = e(not c.viva(2), "a antiga respondeu") + e("mark=257" not in no.sh("conntrack -L -f ipv6 2>/dev/null"), "a antiga ficou na memória")
    c.fecha()
    return out


@S6("Opção de trazer as conexões de volta, em IPv6 (R16)", "a conexão que ficou no segundo link é encerrada quando o primeiro volta")
def _():
    no.aplica(doc6(gateways=(*FAST, {**A, "take_back": True}, B)))
    isp(1, False)
    ate(20, lambda: sai() == W26, "IPv6 pelo segundo link")
    c = conecta("pc", X6, 80, wait=3)
    isp(1, True)
    ate(90, lambda: sai() == PC6, "IPv6 de volta")
    time.sleep(1)
    ok = c.viva(2)
    c.fecha()
    return e(not ok, "continuou no segundo link")


@S6("Regra manda um computador pelo segundo link IPv6", "ele sai com o endereço do segundo link e os outros não mudam")
def _():
    no.aplica(doc6(rules=[{**LAN, "family": "ipv6", "gateway": "g6b", "source": {"addresses": [PC6]}}, SAIDA]))
    return confere_todas({ABRE: f"abre net de {W26}", f"tcp pc2>{SITE6}:80": "abre net de 2001:db8:50::b"})


@S6("Servidor publicado pelo IPv6 do segundo link", "a resposta volta pelo mesmo link")
def _():
    no.aplica(doc6(fw={"port_forwards": [{"id": "s", "interface": "wan2", "external_port": "80", "target": SRV6}]}))
    return confere_todas({f"tcp net>[{W26}]:80": "abre srv"})


@S6("NAT de saída em IPv6 criado à mão para o primeiro link, no modo automático", "ele vale, e o IPv4 continua automático")
def _():
    no.aplica(doc6(fw={"outbound": [{"id": "o", "interface": "wan1", "source": ["2001:db8:50::/64"]}]}))
    return confere_todas({ABRE: f"abre net de {W16}", f"tcp pc>{X}:80": f"abre net de {W1}"})


@S6("Rede local com endereços IPv6 internos (fd00::), sem prefixo da operadora", "sai para a internet pelo endereço do link, com NAT de saída")
def _():
    em("pc", "ip addr add fd00:50::10/64 dev eth0 nodad")
    try:
        no.aplica(doc6(ifs={"lan": {"addresses": {"a": ["192.168.50.1/24", "2001:db8:50::1/64", "fd00:50::1/64"]}}},
                       fw={"outbound": [{"id": "o", "interface": "wan1", "source": ["fd00:50::/64"]}]}))
        return confere_todas({f"tcp pc@fd00:50::10>{SITE6}:80": f"abre net de {W16}", f"tcp pc@{PC6}>{SITE6}:80": f"abre net de {PC6}"})
    finally:
        em("pc", "ip addr del fd00:50::10/64 dev eth0")


@S6("Bloqueio de todo o ICMP da rede local", "o IPv6 continua funcionando: a descoberta de vizinhos não é cortada")
def _():
    no.aplica(doc6(rules=[{**LAN, "action": "drop", "protocol": "icmp"}, SAIDA]))
    em("pc", "ip -6 neigh flush dev eth0"), no.sh("ip -6 neigh flush dev lan0")
    return confere_todas({ABRE: "abre net", f"ping pc>{SITE6}": "barra"})


@S6("Firewall sem nenhuma regra liberando nada", "o computador ainda acha o roteador IPv6, e nada mais passa")
def _():
    no.aplica(doc6(rules=[{"action": "allow", "interfaces": ["dmz"]}]))
    em("pc", "ip -6 neigh flush dev eth0; ping -6 -c1 -W1 2001:db8:50::1 >/dev/null; true")
    return e("lladdr" in em("pc", "ip -6 neigh show 2001:db8:50::1"), "não achou o roteador") + confere_todas({ABRE: "barra"})


@S6("Caminho com pacotes menores na internet (MTU 1280)", "o download em IPv6 não trava: o aviso de tamanho chega ao computador")
def _():
    no.aplica(doc6())
    servidores.abrir("tcp", 5400)
    em("isp1", "ip link set sobe mtu 1280"), em("net", "ip link set isp1 mtu 1280")
    try:
        c = conecta("pc", X6, 5400, wait=3)
        data, got = os.urandom(400000), 0
        threading.Thread(target=c.sock.sendall, args=(data,), daemon=True).start()
        c.sock.settimeout(6)
        while got < len(data):
            got += len(c.sock.recv(65536))
        c.fecha()
        return []
    except OSError as err:
        return [f"parou em {got}: {err}"]
    finally:
        em("isp1", "ip link set sobe mtu 1500"), em("net", "ip link set isp1 mtu 1500")
        isp(1, True)
        em("pc", "ip -6 route flush cache")


@S6("Pacote IPv6 dividido em pedaços", "passa inteiro")
def _():
    no.aplica(doc6())
    return e(" 0% packet loss" in em("pc", f"ping -6 -c2 -W1 -s 4000 {X6}", check=False), "não passou")


@S6("Rastreio de rota em IPv6", "o firewall aparece como primeiro salto")
def _():
    no.aplica(doc6())
    got = em("pc", f"ping -6 -c1 -W1 -t1 {X6} 2>&1", check=False)
    return e("2001:db8:50::1" in got and "exceeded" in got, got)


@S6("Porta UDP fechada no servidor da internet, em IPv6", "o aviso de porta fechada chega ao computador")
def _():
    no.aplica(doc6())
    return confere("udp pc>%s:9099" % SITE6, "recusa") and ["o aviso não chegou"] or []


@S6("Endereço temporário de privacidade trocado durante uma conexão", "a aberta continua com o antigo e a nova usa o novo")
def _():
    no.aplica(doc6())
    c = conecta("pc", X6, 80, PC6, wait=3)
    em("pc", "ip addr add 2001:db8:50::abcd/64 dev eth0 nodad")
    try:
        return e(c.viva(), "a antiga caiu") + confere_todas({f"tcp pc@2001:db8:50::abcd>{SITE6}:80": "abre net de 2001:db8:50::abcd"})
    finally:
        c.fecha(), em("pc", "ip addr del 2001:db8:50::abcd/64 dev eth0")


@S6("Bloqueio pela rede /64", "vale para qualquer endereço que o computador invente nela")
def _():
    no.aplica(doc6(rules=[{**LAN, "action": "drop", "source": {"addresses": ["2001:db8:50::/64"]}}, SAIDA]))
    return confere_todas({ABRE: "barra", f"tcp pc@2001:db8:50::77>{SITE6}:80": "barra", f"tcp pc>{X}:80": "abre net"})


@S6("Bloqueio feito só pelo IPv4 de um computador", "o IPv6 dele continua aberto: o manual precisa dizer")
def _():
    no.aplica(doc6(rules=[{**LAN, "action": "drop", "source": {"addresses": ["192.168.50.10"]}}, SAIDA]))
    return confere_todas({f"tcp pc>{X}:80": "barra", ABRE: "abre net"})


@S6("Computadores com IPv6 público, vistos da internet", "ninguém de fora alcança, nem por ping")
def _():
    no.aplica(doc6())
    return confere_todas({f"tcp net>[{PC6}]:80": "barra", f"udp net>[{PC6}]:53": "barra", f"ping net>[{PC6}]": "barra", f"tcp net>[2001:db8:60::a]:80": "barra"})


@S6("Painel e SSH pelo IPv6 da internet", "fechados")
def _():
    no.aplica(doc6())
    return confere_todas({f"tcp net>[{W16}]:22": "barra", f"tcp net>[{W16}]:8443": "barra", "tcp net>[2001:db8:50::1]:22": "barra"})


@S6("Painel e SSH pelo IPv6 da rede local", "abrem")
def _():
    no.aplica(doc6())
    return confere_todas({"tcp pc>[2001:db8:50::1]:22": "abre fwa"})


@S6("DMZ tentando a rede local em IPv6", "barrada, e a rede local entra na DMZ")
def _():
    no.aplica(doc6(rules=[{"action": "allow", "interfaces": ["dmz"], "out_interfaces": ["wan1"]}, SAIDA]))
    return confere_todas({f"tcp dmz>[{PC6}]:80": "barra", "tcp pc>[2001:db8:60::a]:80": "abre dmz", f"tcp dmz>{SITE6}:80": "abre net"})


@S6("Limite de conexões por computador, em IPv6", "cada endereço tem sua conta")
def _():
    no.aplica(doc6(rules=[{**LAN, "protocol": "tcp", "destination": {"ports": ["5401"]}, "max_conn_per_source": 3}]))
    servidores.abrir("tcp", 5401)
    many = abre_varias("pc", 5, 5401, X6, PC6)
    other = abre_varias("pc", 2, 5401, X6, "2001:db8:50::77")
    ok = [sum(isinstance(c, Conexao) for c in m) for m in (many, other)]
    [c.fecha() for c in many + other if isinstance(c, Conexao)]
    return e(ok == [3, 2], str(ok))


@S6("Firewall religado", "o IPv6 volta com as mesmas regras, sem ninguém mexer")
def _():
    no.aplica(doc6(rules=[{**LAN, "action": "drop", "family": "ipv6", "protocol": "tcp", "destination": {"ports": ["81"]}}, SAIDA]))
    no.desligar()
    no.ligar(servindo=True)
    ate(20, lambda: sai() == PC6, "IPv6 de volta")
    return confere_todas({f"tcp pc>{SITE6}:81": "barra"})


@S6("Dois links IPv6 no mesmo nível, com NAT de saída nos dois", "todas as conexões abrem e os dois links são usados")
def _():
    no.aplica(doc6(gateways=(*FAST, A, {**B, "tier": 1}), fw={"outbound": [{"id": f"o{n}", "interface": f"wan{n}", "source": ["2001:db8:50::/64"]} for n in (1, 2)]}))
    em("net", "ip -6 route replace local 2600:77::/64 dev lo")
    seen = []
    for n in range(1, 41):
        kind, who = sonda(f"tcp pc>[2600:77::{n:x}]:80")
        seen.append(who[1] if kind == "abre" else kind)
    return e(set(seen) == {W16, W26}, str({x: seen.count(x) for x in seen}))


@S6("NAT 1:1 em IPv6", "de fora chega ao servidor, e ele sai com o endereço de fora")
def _():
    no.aplica(doc6(ifs={"wan1": {"addresses": {"a": ["198.51.100.2/24", "2001:db8:1::2/64", "2001:db8:1::20/64"]}}},
                   fw={"one_to_one": [{"id": "s", "interface": "wan1", "external": "2001:db8:1::20", "internal": SRV6}],
                       "rules": [{"id": "in", "action": "allow", "interfaces": ["wan1"], "protocol": "tcp", "destination": {"addresses": [SRV6], "ports": ["80"]}}, SAIDA]}))
    return confere_todas({"tcp net>[2001:db8:1::20]:80": "abre srv", f"tcp srv>{SITE6}:80": "abre net de 2001:db8:1::20", "tcp net>[2001:db8:1::20]:81": "barra"})


@S6("Aplicar uma regra com o IPv6 em uso", "download em IPv6 não cai e a rota IPv6 não pisca")
def _():
    no.aplica(doc6())
    c, bad = conecta("pc", X6, 80, wait=3), 0
    for n in range(5):
        no.aplica(doc6(rules=[{"action": "drop", **tcp(str(4300 + n))}, SAIDA]))
        bad += not c.viva(1)
    c.fecha()
    return e(not bad, f"{bad} respostas perdidas")


@S6("IPv6 desligado nas interfaces", "o IPv4 segue normal e nada passa em IPv6")
def _():
    ifs = {i: {"addresses": {"a": [x for x in IF[i]["addresses"]["a"] if ":" not in x]}} for i in ("lan", "dmz", "wan1", "wan2")}
    no.aplica(conf(gateways=FAST, ifs=ifs))
    out = confere_todas({f"tcp pc>{X}:80": "abre net", ABRE: "nega"})
    no.aplica(doc6())
    return out


@S6("Pessoa conecta no WireGuard pelo IPv6 do escritório", "a VPN funciona sobre IPv6")
def _():
    em("net", "ip addr add 2600:21::1/64 dev ana nodad; true", check=False)
    em("ana", "ip addr add 2600:21::2/64 dev eth0 nodad; ip -6 route replace default via 2600:21::1; true", check=False)
    no.aplica(vpn_doc(wireguard=[wg(("ana",))], gateways=TODOS))
    liga_wg("ana", server=f"[{W16}]")
    ate(15, lambda: sonda("tcp ana>192.168.50.20:80")[0] == "abre", "servidor pela VPN")
    return []


@S6("Rede IPv6 da filial pela VPN", "os dois lados se alcançam em IPv6")
def _():
    no.aplica(vpn_doc(wireguard=[wg(("filial",), filial={"networks": ["10.50.0.0/24", "2001:db8:90::/64"]})], gateways=TODOS))
    liga_wg("filial", port=51830, allowed="192.168.50.0/24,10.99.0.0/24")
    em("filial", f"wg set wgt peer {K['casa']['public_key']} allowed-ips 192.168.50.0/24,10.99.0.0/24,2001:db8:50::/64; ip -6 route replace 2001:db8:50::/64 dev wgt src 2001:db8:90::1")
    ate(20, lambda: sonda("tcp pc>[2001:db8:90::1]:80")[0] == "abre", "filial em IPv6")
    return confere_todas({f"tcp filial@2001:db8:90::1>[{SRV6}]:80": "abre srv de 2001:db8:90::1"})


@S6("Túnel IPsec com redes IPv6 dos dois lados", "os dois lados se alcançam em IPv6 por dentro do túnel IPv4")
def _():
    lado_longe(peers=((W1, PSK, "2001:db8:90::/64"),))
    f = TMP / "swan" / "swanctl.conf"
    f.write_text(f.read_text().replace(f"remote_ts = {MATRIZ_NET}", "remote_ts = 2001:db8:50::/64"))
    swan("--load-all")
    no.aplica(vpn_doc(ipsec=[xf(local_networks=["2001:db8:50::/64"], remote_networks=["2001:db8:90::/64"])], gateways=TODOS))
    em("filial", "ip -6 route replace 2001:db8:50::/64 via fe80::1 dev eth0 src 2001:db8:90::1; true", check=False)
    ate(60, lambda: sonda("tcp pc>[2001:db8:90::1]:80")[0] == "abre", "filial em IPv6")
    return []


# ---------- refused ----------
def recusa(situacao, doc, words):
    def run():
        text = "; ".join(no.pede("apply", doc=doc)["errors"])
        return e(words in text, f"mensagem: {text or 'aceita'}") + confere_todas({f"tcp pc>{X}:80": "abre net"})
    Caso("V6", situacao, f"é recusado com explicação (\"{words}\")", run)


AUTO = {"wan1": {"ipv6": "auto"}}
recusa("Rede local pedindo prefixo a um link sem IPv6 automático", doc6(ifs={"lan": {"ipv6_from": "wan1"}}), "não existe")
recusa("Duas redes com a mesma parte do prefixo", doc6(ifs={**AUTO, "lan": {"ipv6_from": "wan1"}, "dmz": {"ipv6_from": "wan1"}}), "mesma parte")
recusa("IPv6 automático na rede local", doc6(ifs={"lan": {"ipv6": "auto"}}), "automático")
recusa("Link com roteador IPv6 anunciado, numa interface sem IPv6 automático", doc6(gateways=(*FAST, {**A, "address": "ra"})), "não existe")
recusa("Endereço IPv6 com texto escondido depois do %", doc6(ifs={"lan": {"addresses": {"a": ["2001:db8:50::1%eth0/64"]}}}), "inválid")
recusa("Parte do prefixo acima de 255", doc6(ifs={**AUTO, "lan": {"ipv6_from": "wan1", "ipv6_subnet": 300}}), "255")
recusa("Teste do link IPv6 apontando para um endereço IPv4", doc6(gateways=(*FAST, {**A, "monitor": "1.1.1.1"})), "versões de IP")
