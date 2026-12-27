"""Routing: static routes, the link a rule chooses, answers by the way they came, and what must never leave."""
from comum import *

area("RT")
R20 = {"id": "r20", "network": "10.20.0.0/16", "via": "192.168.50.254"}
F50 = {"id": "f50", "network": "10.50.0.0/24", "via": "198.51.100.1"}
G1_, G2_, G6_ = G1, G2, G6
IGUAIS = ({**G1, "tier": 1}, {**G2, "tier": 1})


def prepara():
    no.ligar()


def T(situacao, esperado, probes, rules=(SAIDA,), **more):
    R(situacao, esperado, conf(rules=rules, **more), probes)


# ---------- static routes ----------
T("Rota para uma rede atrás de outro roteador da rede local", "os computadores alcançam a rede, por TCP, UDP e ping",
  {"tcp pc2>10.20.5.5:80": "abre roteador", "udp pc2>10.20.5.5:80": "abre roteador", "ping pc2>10.20.5.5": "abre"}, static_routes=[R20])
T("A mesma rede sem a rota", "o tráfego não acha o caminho", {"tcp pc2>10.20.5.5:80": "nega"})
T("Rota desativada", "deixa de valer", {"tcp pc2>10.20.5.5:80": "nega"}, static_routes=[{**R20, "enabled": False}])
T("DMZ alcança a rede atrás do roteador da rede local", "passa com regra, com o IP real", {"tcp dmz>10.20.5.5:80": "abre roteador de 192.168.60.10"},
  rules=[{"interfaces": ["dmz"], "destination": {"addresses": ["10.20.0.0/16"]}}], static_routes=[R20])
T("DMZ sem regra para a rede atrás do roteador", "a rota sozinha não abre a passagem", {"tcp dmz>10.20.5.5:80": "barra"}, static_routes=[R20])
T("Rede atrás do roteador sai para a internet", "sai com o IP do link", {f"tcp roteador@10.20.5.5>{X}:80": f"abre net de {W1}"}, static_routes=[R20])
T("Rede atrás do roteador sem rota de volta", "não navega", {f"tcp roteador@10.21.0.1>{X}:80": "nega"}, static_routes=[R20])
T("Duas rotas, uma dentro da outra", "vale a mais específica", {"tcp pc2>10.20.5.5:80": "abre roteador", "tcp pc2>10.20.0.1:80": "nega"},
  static_routes=[{"id": "g", "network": "10.20.0.0/16", "via": "192.168.60.99"}, {"id": "e", "network": "10.20.5.0/24", "via": "192.168.50.254"}])
T("Rota para um único computador (/32)", "só ele é alcançado", {"tcp pc2>10.20.5.5:80": "abre roteador", "tcp pc2>10.20.0.1:80": "nega"},
  static_routes=[{"id": "u", "network": "10.20.5.5/32", "via": "192.168.50.254"}])
T("Rota escrita com o IP de um computador da rede (10.20.5.5/16)", "o ARGOS entende a rede certa", {"tcp pc2>10.20.0.1:80": "abre roteador"}, static_routes=[{**R20, "network": "10.20.5.5/16"}])
T("Rota para a rede de uma filial pelo primeiro link", "sai pelo link escolhido", {"tcp pc>10.50.0.1:80": "nega", f"tcp pc>{X}:80": f"abre net de {W1}"}, static_routes=[F50])
T("Rota para um site por um link, com o padrão no outro", "só aquele site usa o link da rota", {f"tcp pc>{X}:80": f"abre net de {W2}", "tcp pc>8.8.4.4:80": f"abre net de {W1}"},
  static_routes=[{"id": "s", "network": "9.9.9.9/32", "via": "203.0.113.1"}])
T("Regra manda um computador pelo link 1 e há rota do site pelo link 2", "a rota cadastrada vence", {f"tcp pc>{X}:80": f"abre net de {W2}"},
  rules=[{**LAN, "gateway": "g1"}], static_routes=[{"id": "s", "network": "9.9.9.9/32", "via": "203.0.113.1"}])
T("Rota em IPv6 para uma rede atrás do roteador", "a rota entra e o tráfego vai ao roteador", {"tcp pc2>[2001:db8:70::1]:80": "abre roteador"},
  static_routes=[{"id": "r6", "network": "2001:db8:70::/64", "via": "2001:db8:50::fe"}])
T("Rota cujo próximo roteador está desligado", "só aquela rede para, o resto navega", {"tcp pc2>10.77.0.1:80": "nega", f"tcp pc2>{X}:80": "abre"},
  static_routes=[{"id": "d", "network": "10.77.0.0/16", "via": "192.168.50.99"}])


@caso("RT", "Rota trocada de roteador", "a nova vale na mesma gravação e a antiga some (R07)")
def _():
    no.aplica(conf(static_routes=[{**R20, "via": "192.168.50.99"}]))
    before = confere_todas({"tcp pc2>10.20.5.5:80": "nega"})
    no.aplica(conf(static_routes=[R20]))
    after = confere_todas({"tcp pc2>10.20.5.5:80": "abre roteador"})
    no.aplica(conf())
    return before + after + (["a rota ficou no sistema"] if "10.20.0.0/16" in no.sh("ip route show table all") else [])


@caso("RT", "Computador que já usa o outro roteador direto, e a resposta volta por ele (caminho diferente na ida e na volta)", "a conexão abre e continua")
def _():
    # The router answers the pc directly: ARGOS sees only one side of the connection.
    servidores.abrir("tcp", 5601)
    no.aplica(conf(static_routes=[R20]))
    em("pc2", "sysctl -qw net.ipv4.conf.all.accept_redirects=0 net.ipv4.conf.eth0.accept_redirects=0")
    c = conecta("pc2", "10.20.5.5", 5601)
    ok = c.viva() and c.viva()
    time.sleep(1)
    ok = ok and c.viva()
    c.fecha()
    return [] if ok else ["a conexão travou"]


@caso("RT", "Rede atrás do roteador abre um serviço da rede local", "abre e continua, mesmo com a ida direta e a volta pelo firewall")
def _():
    # The server answers through ARGOS, which never saw the question.
    servidores.abrir("tcp", 5602)
    no.aplica(conf(static_routes=[R20]))
    try:
        c = conecta("roteador", "192.168.50.20", 5602, "10.20.5.5")
    except OSError as e:
        return [f"não abriu: {e or type(e).__name__}"]
    ok = c.viva() and c.viva()
    c.fecha()
    return [] if ok else ["a conexão travou"]


T("Bloqueio de um sistema atrás de outro roteador da mesma rede", "a porta bloqueada não abre e a outra abre", {"tcp pc2>10.20.5.5:1433": "barra", "tcp pc2>10.20.5.5:80": "abre roteador"},
  rules=[{"action": "drop", **tcp("1433")}, SAIDA], static_routes=[R20])
T("Pacote solto, sem conexão, entre redes diferentes", "continua barrado: a folga vale só dentro da mesma rede", {"tcp dmz>192.168.50.20:80": "barra"}, static_routes=[R20])
corta("Bloqueio novo de um sistema atrás de outro roteador da mesma rede", "a conexão aberta cai", conf(static_routes=[R20]), conf(static_routes=[R20], rules=[{"action": "drop", **tcp("5500")}, SAIDA]), True,
      ns="pc2", src=None, dest="10.20.5.5")


# ---------- the link a rule chooses ----------
def pelo(g, **k):
    return {**LAN, "gateway": g, **k}


T("Um computador sai pelo segundo link", "só ele", {f"tcp pc@192.168.50.12>{X}:80": f"abre net de {W2}", f"tcp pc@192.168.50.13>{X}:80": f"abre net de {W1}"},
  rules=[pelo("g2", source={"addresses": ["192.168.50.12"]}), SAIDA])
T("Um serviço (porta 25) sai pelo segundo link", "e-mail por um link e sites pelo outro", {f"tcp pc>{X}:25": f"abre net de {W2}", f"tcp pc>{X}:443": f"abre net de {W1}"},
  rules=[pelo("g2", protocol="tcp", destination={"ports": ["25"]}), SAIDA])
T("Um destino sai pelo segundo link", "só aquele destino", {f"tcp pc>{X}:443": f"abre net de {W2}", "tcp pc>8.8.4.4:443": f"abre net de {W1}"}, rules=[pelo("g2", destination={"addresses": [X]}), SAIDA])
T("UDP pelo segundo link", "a resposta volta certa", {f"udp pc>{X}:5060": f"abre net de {W2}", f"tcp pc>{X}:5060": f"abre net de {W1}"}, rules=[pelo("g2", protocol="udp"), SAIDA])
T("Ping pelo segundo link", "responde", {f"ping pc>{X}": "abre"}, rules=[pelo("g2", protocol="icmp")])
T("Regra com link escolhido abaixo de uma liberação geral", "a primeira regra vence e o link escolhido não é usado", {f"tcp pc>{X}:80": f"abre net de {W1}"}, rules=[SAIDA, pelo("g2")])
T("Bloqueio acima da regra com link escolhido", "o bloqueio vale", {f"tcp pc>{X}:80": "barra", f"tcp pc>{X}:81": f"abre net de {W2}"}, rules=[{"action": "drop", **tcp("80")}, pelo("g2")])
T("Regra com link escolhido e destino na DMZ", "a rede interna não é mandada para a internet", {"tcp pc2>192.168.60.10:80": "abre dmz de 192.168.50.11"}, rules=[pelo("g2")])
T("Regra com link escolhido e destino atrás de outro roteador", "a rota interna continua valendo", {"tcp pc2>10.20.5.5:80": "abre roteador"}, rules=[pelo("g2")], static_routes=[R20])
T("Regra com link escolhido e o painel do firewall", "o painel continua abrindo", {"tcp pc>192.168.50.1:22": "abre fwa", "udp pc>192.168.50.1:53": "abre fwa"}, rules=[pelo("g2")])
T("DMZ pelo segundo link e rede local pelo primeiro", "cada rede no seu", {f"tcp dmz>{X}:80": f"abre net de {W2}", f"tcp pc>{X}:80": f"abre net de {W1}"}, rules=[{"interfaces": ["dmz"], "gateway": "g2"}, SAIDA])
T("Regra com link escolhido desativada", "volta ao link padrão", {f"tcp pc>{X}:80": f"abre net de {W1}"}, rules=[pelo("g2", enabled=False), SAIDA])
T("Regra apontando para um link desativado", "sai pelo link padrão em vez de ficar sem internet", {f"tcp pc>{X}:80": f"abre net de {W1}"}, rules=[pelo("g2")], gateways=(G1, {**G2, "enabled": False}))
T("Grupo de computadores pelo segundo link", "todos do grupo e só eles", {f"tcp pc@192.168.50.12>{X}:80": f"abre net de {W2}", f"tcp pc@192.168.50.14>{X}:80": f"abre net de {W2}", f"tcp pc2>{X}:80": f"abre net de {W1}"},
  rules=[pelo("g2", source={"address_aliases": ["g"]}), SAIDA], fw={"aliases": [{"id": "g", "kind": "address", "values": ["192.168.50.12", "192.168.50.14"]}]})
T("Todos menos um computador pelo segundo link", "só ele fica no primeiro", {f"tcp pc@192.168.50.12>{X}:80": f"abre net de {W1}", f"tcp pc2>{X}:80": f"abre net de {W2}"},
  rules=[pelo("g2", source={"addresses": ["192.168.50.12"], "invert": True}), SAIDA])
T("Regra com link IPv4 e um computador que também tem IPv6", "o IPv6 sai pelo link IPv6 normal", {f"tcp pc>{X}:80": f"abre net de {W2}", "tcp pc>[2600:9::9]:80": "abre net"}, rules=[pelo("g2")])
T("NAT de saída manual junto com link escolhido", "sai pelo link escolhido com o IP dele", {f"tcp pc>{X}:80": f"abre net de {W2}"}, rules=[pelo("g2")],
  fw={"outbound_mode": "manual", "outbound": [{"id": "a", "interface": "wan1"}, {"id": "b", "interface": "wan2"}]})


@caso("RT", "Link escolhido na regra trocado com uma conexão aberta", "a aberta segue no link antigo e a nova usa o novo")
def _():
    servidores.abrir("tcp", 5603)
    no.aplica(conf(rules=[pelo("g1")]))
    c = conecta("pc", X, 5603)
    no.aplica(conf(rules=[pelo("g2")]))
    ok = c.viva()
    c.fecha()
    return ([] if ok and c.who[1] == W1 else ["a conexão aberta caiu"]) + confere_todas({f"tcp pc>{X}:5603": f"abre net de {W2}"})


# ---------- sharing ----------
def divide(gateways, n=60):
    # The kernel shares by pair of client and site: many sites.
    no.aplica(conf(gateways=gateways))
    servidores.abrir("tcp", 5604)
    with futures.ThreadPoolExecutor(12) as many:
        got = list(many.map(lambda i: conecta("pc", f"104.16.0.{i + 1}", 5604, "192.168.50.10", wait=2), range(n)))
    by = [c.who[1] for c in got]
    ok = all(c.viva() for c in got)
    [c.fecha() for c in got]
    return by.count(W1), by.count(W2), ok


@caso("RT", "Dois links iguais dividindo a carga", "os dois recebem conexões e nenhuma se perde")
def _():
    a, b, ok = divide(IGUAIS)
    return [] if ok and a >= 15 and b >= 15 else [f"{a} e {b}, todas vivas: {ok}"]


@caso("RT", "Divisão com peso 3 para 1", "o link de peso maior recebe bem mais")
def _():
    a, b, ok = divide(({**G1, "weight": 3}, {**G2, "tier": 1}), 120)
    return [] if ok and a > b * 1.6 and b > 5 else [f"{a} e {b}, todas vivas: {ok}"]


@caso("RT", "Divisão de carga e uma regra com link escolhido", "quem tem link escolhido não entra na divisão")
def _():
    no.aplica(conf(rules=[pelo("g2")], gateways=IGUAIS))
    return confere_todas({f"tcp pc>{X}:{p}": f"abre net de {W2}" for p in range(5610, 5622)})


@caso("RT", "Divisão de carga com serviço publicado nos dois links", "cada resposta volta pelo link em que entrou")
def _():
    no.aplica(conf(gateways=IGUAIS, fw={"port_forwards": [{"id": i, "interface": i, "external_port": "80", "target": "192.168.50.20"} for i in ("wan1", "wan2")]}))
    return confere_todas({f"tcp net@177.10.0.{n}>{w}:80": f"abre srv de 177.10.0.{n}" for n in (5, 6) for w in (W1, W2)})


@caso("RT", "Mesma pessoa abrindo várias conexões com o mesmo site em links divididos", "o site vê sempre o mesmo IP, e o login não cai")
def _():
    no.aplica(conf(gateways=IGUAIS))
    got = {sonda(f"tcp pc@192.168.50.10>{X}:{p}")[1][1] for p in range(5630, 5642) if not servidores.abrir("tcp", p)}
    return [] if len(got) == 1 else [f"o site viu {sorted(got)}"]


# ---------- what must never leave ----------
def ouve_na_rua(isp, filtro, probes, seconds=1.2):
    """What a machine at the provider sees on the street side: [(source, destination)]"""
    with dentro(isp):
        s = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(0x0800))
        s.bind(("rua", 0x0800))
    prepara_portas(probes)
    [pool_.start() for pool_ in [threading.Thread(target=sonda, args=(p,)) for p in probes]]
    found, end = set(), time.monotonic() + seconds
    while (left := end - time.monotonic()) > 0 and ouvir([s], left):
        p = s.recv(2048)
        found.add((socket.inet_ntoa(p[12:16]), socket.inet_ntoa(p[16:20])))
    s.close()
    return {x for x in found if filtro(x)}


@caso("RT", "Computadores navegando por TCP, UDP e ping", "nenhum pacote com IP interno aparece na rua dos dois provedores")
def _():
    no.aplica(conf())
    probes = [f"tcp pc>{X}:80", f"udp pc>{X}:53", f"ping pc>{X}", f"tcp pc2>{X}:81", f"tcp dmz>{X}:80"]
    seen = ouve_na_rua("isp1", lambda x: x[0].startswith("192.168."), probes) | ouve_na_rua("isp2", lambda x: x[0].startswith("192.168."), probes)
    return [f"vazou {sorted(seen)}"] if seen else []


@caso("RT", "Pacote para uma rede interna que não existe (10.99.0.0/16)", "é observado se sai para o provedor")
def _():
    no.aplica(conf())
    seen = ouve_na_rua("isp1", lambda x: x[1].startswith("10.99."), ["tcp pc>10.99.0.1:80", "ping pc>10.99.0.1"])
    return [] if all(a == W1 for a, _ in seen) else [f"saiu com IP interno: {sorted(seen)}"]


@caso("RT", "Rota de saída de cada link", "o teste de cada link sai só pelo próprio link")
def _():
    no.aplica(conf())
    a = no.sh("ip route get 1.0.0.1 oif wan1"), no.sh("ip route get 1.1.1.1 oif wan0")
    return [] if "via 203.0.113.1" in a[0] and "via 198.51.100.1" in a[1] else [str(a)]


@caso("RT", "Traceroute da rede local", "o firewall aparece como primeiro salto")
def _():
    no.aplica(conf())
    with dentro("pc"):
        s = socket.socket(socket.AF_INET, socket.SOCK_RAW, 1)
    with s:
        s.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, 1)
        s.sendto(b"\x08\x00\xf7\xf8\x00\x07\x00\x00", (X, 0))
        end = time.monotonic() + 1
        while (left := end - time.monotonic()) > 0 and ouvir([s], left):
            p, peer = s.recvfrom(2048)
            if p[(p[0] & 15) * 4] == 11:
                return [] if peer[0] == "192.168.50.1" else [f"respondeu {peer[0]}"]
    return ["sem resposta"]


@caso("RT", "Pacote maior que o permitido, com proibição de dividir", "o computador recebe o aviso do tamanho certo")
def _():
    no.aplica(conf())
    no.sh("ip link set wan0 mtu 1400")
    try:
        with dentro("pc"):
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        with s:
            s.setsockopt(socket.IPPROTO_IP, 10, 2)          # IP_MTU_DISCOVER: always
            s.connect((X, 5650))
            s.send(b"x" * 1450)
            time.sleep(0.4)
            mtu = s.getsockopt(socket.IPPROTO_IP, 14)       # IP_MTU
        return [] if mtu == 1400 else [f"tamanho aprendido: {mtu}"]
    finally:
        no.sh("ip link set wan0 mtu 1500"), em("pc", "ip route flush cache")


@caso("RT", "Internet apagada e gravada de novo (R21)", "sempre há rota de saída")
def _():
    bad = []
    for n in range(5):
        no.aplica(conf(gateways=()))
        no.aplica(conf())
        if "default" not in no.sh("ip route show default"):
            bad.append(f"sem rota na volta {n + 1}")
    return bad + confere_todas({f"tcp pc>{X}:80": f"abre net de {W1}"})


@caso("RT", "Rota padrão apagada pelo terminal", "a próxima gravação recoloca")
def _():
    no.aplica(conf())
    no.sh("ip route del default")
    no.aplica(conf(system={"site_name": "Outro"}))
    return confere_todas({f"tcp pc>{X}:80": f"abre net de {W1}"})


NAO("Rota com destino e roteador de versões de IP diferentes", conf(static_routes=[{**R20, "via": "2001:db8:50::fe"}]), "próximo salto")
NAO("Rota com máscara impossível", conf(static_routes=[{**R20, "network": "10.20.0.0/40"}]), "inválid")
NAO("Dois links na mesma interface e mesma versão de IP", conf(gateways=(G1, {**G2, "interface": "wan1"})), "já existe outro link")
NAO("Link IPv4 testado por um endereço IPv6", conf(gateways=({**G1, "monitor": "2600:1::1"},)), "versões de IP")
