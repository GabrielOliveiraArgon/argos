"""Port forwards, one-to-one NAT and the address a connection leaves with."""
from comum import *

area("RD")
P2 = "198.51.100.50"                                    # a second address of the first link
SRV, PC2, DMZ = "192.168.50.20", "192.168.50.11", "192.168.60.10"
VIZ = {"wan1": {"addresses": {"a": ["198.51.100.2/24", "2001:db8:1::2/64", P2 + "/32", "198.51.100.51/32"]}}}


def prepara():
    no.ligar()


def pf(port, target=SRV, **k):
    return {"id": f"p{str(port or 0).replace('-', '_')}", "interface": "wan1", "external_port": str(port) if port else None, "target": target, **k}


def F(situacao, esperado, forwards, probes, rules=(SAIDA,), **more):
    fw = {"port_forwards": [{**f, "id": f"f{n}"} for n, f in enumerate(forwards, 1)], **more.pop("fw", {})}
    R(situacao, esperado, conf(rules=rules, fw=fw, **more), probes)


# ---------- from the internet ----------
F("Um serviço publicado", "abre de fora, o servidor vê o IP real do visitante e a porta ao lado fica fechada", [pf(80)],
  {f"tcp net@177.10.0.5>{W1}:80": "abre srv:80 de 177.10.0.5", f"tcp net>{W1}:81": "barra", f"udp net>{W1}:80": "barra"})
F("Porta de fora diferente da porta do servidor", "entra na de fora e chega na do servidor", [pf(8080, target_port=80)],
  {f"tcp net>{W1}:8080": "abre srv:80", f"tcp net>{W1}:80": "barra"})
F("Faixa de portas mantida", "cada porta chega na mesma do servidor, nas duas pontas", [pf("7000-7010")],
  {f"tcp net>{W1}:7000": "abre srv:7000", f"tcp net>{W1}:7010": "abre srv:7010", f"tcp net>{W1}:7011": "barra"})
F("Faixa de portas deslocada", "a primeira cai na primeira e a última na última", [pf("7000-7010", target_port=9000)],
  {f"tcp net>{W1}:7000": "abre srv:9000", f"tcp net>{W1}:7004": "abre srv:9004", f"tcp net>{W1}:7010": "abre srv:9010"})
F("Faixa deslocada que se sobrepõe a ela mesma", "não embaralha as portas", [pf("7000-7010", target_port=7005)],
  {f"tcp net>{W1}:7000": "abre srv:7005", f"tcp net>{W1}:7005": "abre srv:7010", f"tcp net>{W1}:7010": "abre srv:7015"})
F("Serviço UDP publicado", "UDP abre e TCP da mesma porta não", [pf(1194, protocol="udp")], {f"udp net>{W1}:1194": "abre srv:1194", f"tcp net>{W1}:1194": "barra"})
F("Serviço TCP e UDP na mesma porta", "os dois abrem", [pf(5060, protocol="tcp_udp")], {f"udp net>{W1}:5060": "abre srv", f"tcp net>{W1}:5060": "abre srv"})
F("TCP para um servidor e UDP da mesma porta para outro", "cada um vai para o seu", [pf(443), pf(443, PC2, protocol="udp")],
  {f"tcp net>{W1}:443": "abre srv", f"udp net>{W1}:443": "abre pc2"})
F("Duas portas para o mesmo serviço", "as duas abrem", [pf(8081, target_port=80), pf(8082, target_port=80)], {f"tcp net>{W1}:8081": "abre srv:80", f"tcp net>{W1}:8082": "abre srv:80"})
F("Dois redirecionamentos na mesma porta", "vale o primeiro da lista", [pf(80), pf(80, PC2)], {f"tcp net>{W1}:80": "abre srv"})
F("Porta dentro de uma faixa que vai para outro servidor, com a exceção antes", "a exceção ganha", [pf(7005, PC2), pf("7000-7010")],
  {f"tcp net>{W1}:7005": "abre pc2", f"tcp net>{W1}:7006": "abre srv"})
F("Serviço publicado só para um IP de fora", "outro IP não entra", [pf(3389, source=["177.10.0.5"])],
  {f"tcp net@177.10.0.5>{W1}:3389": "abre srv", f"tcp net@177.10.0.6>{W1}:3389": "barra"})
F("Serviço publicado para uma rede de fora", "vale para a rede e não para o resto", [pf(3389, source=["177.10.0.0/24"])],
  {f"tcp net@177.10.0.6>{W1}:3389": "abre srv", f"tcp net@45.33.32.156>{W1}:3389": "barra"})
F("Mesma porta indo para servidores diferentes conforme quem vem", "cada origem no seu servidor", [pf(22, source=["177.10.0.5"]), pf(22, PC2, source=["177.10.0.6"])],
  {f"tcp net@177.10.0.5>{W1}:22": "abre srv", f"tcp net@177.10.0.6>{W1}:22": "abre pc2", f"tcp net@45.33.32.156>{W1}:22": "barra"})
F("Servidor publicado na DMZ", "abre de fora", [pf(80, DMZ)], {f"tcp net>{W1}:80": "abre dmz:80"})
F("Porta 22 publicada para um servidor", "de fora cai no servidor e a rede local continua no SSH do firewall", [pf(22)],
  {f"tcp net>{W1}:22": "abre srv:22", "tcp pc>192.168.50.1:22": "abre fwa"})
F("Porta 443 publicada e navegação da rede local", "ninguém da rede local é desviado ao abrir outros sites", [pf(443)],
  {f"tcp net>{W1}:443": "abre srv", f"tcp pc>{X}:443": "abre net"})
F("Endereço de destino de fora diferente do link", "o redirecionamento não pega o que é para outro IP", [pf(80, external_address=P2)],
  {f"tcp net>{P2}:80": "abre srv", f"tcp net>{W1}:80": "barra"}, ifs=VIZ)
F("Mesma porta em dois IPs do mesmo link", "cada IP no seu servidor", [pf(80), pf(80, PC2, external_address=P2)][::-1],
  {f"tcp net>{P2}:80": "abre pc2", f"tcp net>{W1}:80": "abre srv"}, ifs=VIZ)
F("Servidor VPN antigo na rede interna (GRE)", "GRE chega ao servidor e ESP não", [pf(None, protocol="gre")], {f"ip47 net@177.10.0.5>{W1}": "abre srv de 177.10.0.5", f"ip50 net>{W1}": "barra"})
F("Servidor IPsec na rede interna (ESP e portas)", "ESP e as portas UDP chegam ao mesmo servidor",
  [pf(None, protocol="esp"), pf(500, protocol="udp"), pf(4500, protocol="udp")], {f"ip50 net>{W1}": "abre srv", f"udp net>{W1}:500": "abre srv", f"udp net>{W1}:4500": "abre srv"})
F("Todas as portas TCP para um servidor", "o painel e o SSH continuam abrindo pela rede local", [pf("1-65535")],
  {f"tcp net>{W1}:12345": "abre srv", f"tcp net>{W1}:22": "abre srv", "tcp pc>192.168.50.1:22": "abre fwa"})
F("Duzentos redirecionamentos", "o primeiro, o do meio e o último funcionam", [pf(20000 + n, target_port=80) for n in range(200)],
  {f"tcp net>{W1}:20000": "abre srv:80", f"tcp net>{W1}:20100": "abre srv:80", f"tcp net>{W1}:20199": "abre srv:80", f"tcp net>{W1}:20200": "barra"})
F("Redirecionamento desativado (R13)", "a porta fica fechada de fato", [pf(80, enabled=False)], {f"tcp net>{W1}:80": "barra", f"tcp pc>{W1}:80": "nega"})
F("Destino desligado", "não abre, e o visitante não cai em outro computador", [pf(80, "192.168.50.99")], {f"tcp net>{W1}:80": "nega"})
F("Interface do redirecionamento desativada", "não passa a valer em outro link", [pf(80)], {f"tcp net>{W2}:80": "barra"}, ifs={"wan1": {"enabled": False}}, gateways=(G2,))


@caso("RD", "Redirecionamento desligado e ligado de novo (R13)", "fecha e reabre junto, sem sobra")
def _():
    on, off = (conf(fw={"port_forwards": [{**pf(80), "enabled": e}]}) for e in (True, False))
    bad = []
    for doc, want in ((on, "abre srv"), (off, "barra"), (on, "abre srv")):
        no.aplica(doc)
        bad += confere_todas({f"tcp net>{W1}:80": want})
    no.aplica(conf())
    return bad + (["sobrou regra"] if SRV in no.sh("nft list table inet argos") else [])


# ---------- two links ----------
DOIS = [pf(80), pf(80, interface="wan2")]
F("Serviço publicado só no segundo link (R11)", "abre por ele, com o tráfego normal saindo pelo primeiro", [pf(80, interface="wan2")],
  {f"tcp net@177.10.0.5>{W2}:80": "abre srv de 177.10.0.5", f"tcp net>{W1}:80": "barra", f"tcp pc>{X}:80": f"abre net de {W1}"})
F("Mesma porta publicada nos dois links (R12)", "as duas entradas abrem ao mesmo tempo, de dentro e de fora", DOIS,
  {f"tcp net@177.10.0.5>{W1}:80": "abre srv de 177.10.0.5", f"tcp net@177.10.0.5>{W2}:80": "abre srv de 177.10.0.5", f"tcp pc>{W1}:80": "abre srv", f"tcp pc>{W2}:80": "abre srv"})
F("Mesma porta nos dois links, para servidores diferentes", "cada link no seu", [pf(80), pf(80, PC2, interface="wan2")], {f"tcp net>{W1}:80": "abre srv", f"tcp net>{W2}:80": "abre pc2"})
F("UDP publicado no segundo link", "a resposta volta pelo link em que entrou", [pf(5060, interface="wan2", protocol="udp")], {f"udp net@177.10.0.5>{W2}:5060": "abre srv de 177.10.0.5"})
F("Servidor da DMZ publicado no segundo link", "abre", [pf(80, DMZ, interface="wan2")], {f"tcp net>{W2}:80": "abre dmz"})
F("Publicado no segundo link, com uma regra mandando o servidor sair pelo primeiro", "a resposta ainda volta pelo segundo", [pf(80, interface="wan2")],
  {f"tcp net@177.10.0.5>{W2}:80": "abre srv de 177.10.0.5", f"tcp srv>{X}:80": f"abre net de {W1}"}, rules=[{**LAN, "gateway": "g1"}])
F("Vizinho do segundo provedor abre o serviço", "a resposta volta direto a ele", [pf(80, interface="wan2")], {f"tcp isp2>{W2}:80": "abre srv de 203.0.113.1"})


# ---------- from the inside ----------
F("Rede local abre o serviço pelo IP da internet (R10)", "funciona sem configuração extra e o servidor vê sempre o IP do firewall", [pf(80)],
  {f"tcp pc>{W1}:80": "abre srv:80 de 192.168.50.1", f"tcp pc2>{W1}:80": "abre srv:80 de 192.168.50.1"})
F("O próprio servidor abre o serviço pelo IP da internet", "funciona", [pf(80)], {f"tcp srv>{W1}:80": "abre srv de 192.168.50.1"})
F("DMZ abre pelo IP da internet um serviço da rede local", "funciona só na porta publicada, e o servidor vê o IP real", [pf(80)],
  {f"tcp dmz>{W1}:80": "abre srv de 192.168.60.10", f"tcp dmz>{W1}:81": "barra", "tcp dmz>192.168.50.20:80": "barra"})
F("Rede local abre pelo IP da internet um serviço da DMZ", "funciona e o servidor vê o IP real", [pf(80, DMZ)], {f"tcp pc@192.168.50.10>{W1}:80": "abre dmz de 192.168.50.10"})
F("Acesso de dentro desligado no redirecionamento", "de fora abre e de dentro não", [pf(80, reflection=False)], {f"tcp net>{W1}:80": "abre srv", f"tcp pc>{W1}:80": "nega"})
F("Acesso de dentro com porta trocada", "chega na porta certa do servidor", [pf(8080, target_port=80)], {f"tcp pc>{W1}:8080": "abre srv:80"})
F("Acesso de dentro com faixa deslocada", "chega na porta certa do servidor", [pf("7000-7010", target_port=9000)], {f"tcp pc>{W1}:7003": "abre srv:9003"})
F("Acesso de dentro por UDP", "funciona", [pf(5060, protocol="udp")], {f"udp pc>{W1}:5060": "abre srv de 192.168.50.1"})
F("Acesso de dentro quando o serviço só aceita um IP de fora", "a rede local não entra pelo IP da internet", [pf(80, source=["177.10.0.5"])], {f"tcp pc>{W1}:80": "nega", f"tcp net@177.10.0.5>{W1}:80": "abre"})
F("Acesso de dentro com o painel na mesma porta", "pelo IP interno abre o firewall, pelo IP da internet abre o servidor", [pf(22)],
  {"tcp pc>192.168.50.1:22": "abre fwa", f"tcp pc>{W1}:22": "abre srv"})
F("Acesso de dentro pelo segundo IP do link", "vai para o servidor daquele IP", [pf(80, PC2, external_address=P2), pf(80)], {f"tcp pc>{P2}:80": "abre pc2", f"tcp pc>{W1}:80": "abre srv"}, ifs=VIZ)

# ---------- with rules ----------
F("Bloqueio de um IP de fora com o serviço publicado", "o IP bloqueado não entra e os outros entram", [pf(80)],
  {f"tcp net@177.10.0.5>{W1}:80": "barra", f"tcp net@177.10.0.6>{W1}:80": "abre srv"}, rules=[{"action": "drop", "source": {"addresses": ["177.10.0.5"]}}, SAIDA])
F("Bloqueio pelo servidor de destino", "nem publicado abre", [pf(80)], {f"tcp net>{W1}:80": "barra"}, rules=[{"action": "drop", "destination": {"addresses": [SRV]}}, SAIDA])
F("Bloqueio pela porta do servidor, e não pela de fora", "vale a porta do servidor", [pf(8080, target_port=80), pf(8443, target_port=443)],
  {f"tcp net>{W1}:8080": "barra", f"tcp net>{W1}:8443": "abre srv:443"}, rules=[{"action": "drop", "interfaces": ["wan1"], "protocol": "tcp", "destination": {"ports": ["80"]}}, SAIDA])
F("Limite de conexões num serviço publicado", "a regra de liberação com limite vale antes do redirecionamento", [pf(80)],
  {f"tcp net>{W1}:80": "abre srv"}, rules=[{"interfaces": ["wan1"], "max_conn_per_source": 5, "destination": {"addresses": [SRV]}}, SAIDA])
F("Servidor sem saída para a internet, mas publicado", "atende quem vem de fora e não inicia nada", [pf(80)], {f"tcp net>{W1}:80": "abre srv", f"tcp srv>{X}:80": "barra"}, rules=[])
F("Ping no link com serviço publicado", "o ping não é redirecionado", [pf("1-65535", protocol="tcp_udp")], {f"ping net>{W1}": "barra"})
LOG("Redirecionamento com registro ligado", "a entrada é registrada com o nome dele", conf(fw={"port_forwards": [{**pf(80), "id": "loja", "log": True}]}), [f"tcp net>{W1}:80"], ["argos:pf_loja:allow "])


@caso("RD", "Contador do redirecionamento", "sobe quando alguém de fora entra")
def _():
    no.aplica(conf(fw={"port_forwards": [{**pf(80), "id": "loja"}, {**pf(81), "id": "outra"}]}))
    confere_todas({f"tcp net>{W1}:80": "abre"})
    c = no.pede("counters")
    return [] if c["pf_loja"]["packets"] and not c["pf_outra"]["packets"] else [str(c)]


@caso("RD", "Redirecionamento removido com um visitante conectado", "a conexão aberta termina normalmente e ninguém novo entra")
def _():
    servidores.abrir("tcp", 5580)
    no.aplica(conf(fw={"port_forwards": [pf(5580)]}))
    c = conecta("net", W1, 5580)
    no.aplica(conf())
    ok = c.viva()
    c.fecha()
    return ([] if ok else ["caiu"]) + confere_todas({f"tcp net>{W1}:5580": "barra"})


@caso("RD", "Servidor de destino trocado com um visitante conectado", "quem já estava fica no servidor antigo, e os novos vão ao novo")
def _():
    servidores.abrir("tcp", 5581)
    no.aplica(conf(fw={"port_forwards": [pf(5581)]}))
    c = conecta("net", W1, 5581)
    no.aplica(conf(fw={"port_forwards": [pf(5581, PC2)]}))
    ok = c.viva()
    c.fecha()
    return ([] if ok else ["caiu"]) + confere_todas({f"tcp net>{W1}:5581": "abre pc2"})


# ---------- IPv6 ----------
S6 = "2001:db8:50::14"
W16 = "2001:db8:1::2"
F("Mesma porta publicada em IPv4 e em IPv6 (R14)", "os dois são aceitos e abrem", [pf(80), pf(80, S6)], {f"tcp net>{W1}:80": "abre srv", f"tcp net>[{W16}]:80": "abre srv"})
F("Redirecionamento em IPv6 com porta trocada", "chega na porta certa", [pf(8080, S6, target_port=80)], {f"tcp net>[{W16}]:8080": "abre srv:80"})
F("Redirecionamento só em IPv4", "a porta não abre em IPv6", [pf(80)], {f"tcp net>[{W16}]:80": "barra", f"tcp net>[{S6}]:80": "barra"})
F("Servidor IPv6 com endereço público, sem redirecionamento", "só abre com uma regra", [], {f"tcp net>[{S6}]:80": "abre srv", f"tcp net>[{S6}]:81": "barra"},
  rules=[{"interfaces": ["wan1"], "protocol": "tcp", "destination": {"addresses": [S6], "ports": ["80"]}}, SAIDA])
F("Rede local abre pelo IPv6 da internet", "funciona como em IPv4", [pf(80, S6)], {f"tcp pc>[{W16}]:80": "abre srv"})

# ---------- one to one ----------
PAR = {"id": "par", "interface": "wan1", "external": P2, "internal": SRV}


def U(situacao, esperado, probes, rules=(SAIDA,), pairs=(PAR,), **more):
    R(situacao, esperado, conf(rules=rules, ifs=VIZ, fw={"one_to_one": list(pairs), **more.pop("fw", {})}, **more), probes)


ENTRA = {"interfaces": ["wan1"], "protocol": "tcp", "destination": {"addresses": [SRV], "ports": ["80"]}}
U("NAT 1:1 na saída", "o servidor sai com o IP dele e os outros com o do link", {f"tcp srv>{X}:80": f"abre net de {P2}", f"tcp pc>{X}:80": f"abre net de {W1}"})
U("NAT 1:1 sem regra de entrada", "o IP exclusivo não abre nada sozinho", {f"tcp net>{P2}:80": "barra", f"tcp net>{P2}:22": "barra"})
U("NAT 1:1 com regra de entrada", "abre só a porta da regra, e o servidor vê o IP real", {f"tcp net@177.10.0.5>{P2}:80": "abre srv de 177.10.0.5", f"tcp net>{P2}:81": "barra"}, rules=[ENTRA, SAIDA])
U("NAT 1:1 acessado de dentro", "a rede local chega ao servidor pelo IP exclusivo", {f"tcp pc>{P2}:80": "abre srv"}, rules=[ENTRA, SAIDA])
U("NAT 1:1 e redirecionamento de uma porta no mesmo IP", "o redirecionamento ganha na porta dele", {f"tcp net>{P2}:80": "abre srv", f"tcp net>{P2}:2525": "abre pc2:25"}, rules=[ENTRA, SAIDA],
  fw={"port_forwards": [pf(2525, PC2, target_port=25, external_address=P2)]})
U("NAT 1:1 desativado", "o servidor volta a sair com o IP do link", {f"tcp srv>{X}:80": f"abre net de {W1}", f"tcp net>{P2}:80": "barra"}, pairs=[{**PAR, "enabled": False}], rules=[ENTRA, SAIDA])
U("NAT 1:1 na saída por UDP e ping", "todos os protocolos saem com o IP exclusivo", {f"udp srv>{X}:53": f"abre net de {P2}", f"ping srv>{X}": "abre", f"ip47 srv>{X}": f"abre net de {P2}"})
U("Dois NAT 1:1", "cada servidor com o seu IP", {f"tcp srv>{X}:80": f"abre net de {P2}", f"tcp pc2>{X}:80": "abre net de 198.51.100.51"},
  pairs=[PAR, {**PAR, "id": "par2", "external": "198.51.100.51", "internal": PC2}])

# ---------- leaving ----------
R("Saída automática", "IPv4 sai com o IP do link e IPv6 com o do próprio computador", conf(), {f"tcp pc>{X}:80": f"abre net de {W1}", "tcp pc2>[2600:9::9]:80": "abre net de 2001:db8:50::b"})
R("Saída automática entre redes internas", "o servidor da DMZ vê o IP real do computador", conf(), {"tcp pc2>192.168.60.10:80": f"abre dmz de {PC2}"})
R("NAT de saída manual sem nenhuma regra", "nada sai com IP interno disfarçado: a internet não responde", conf(fw={"outbound_mode": "manual"}), {f"tcp pc>{X}:80": "barra"})
R("NAT de saída manual só para uma parte da rede", "só ela navega",
  conf(fw={"outbound_mode": "manual", "outbound": [{"id": "o", "interface": "wan1", "source": ["192.168.50.10/32"]}]}), {f"tcp pc@192.168.50.10>{X}:80": f"abre net de {W1}", f"tcp pc2>{X}:80": "barra"})
R("NAT de saída manual com IP fixo", "sai com o IP escolhido", conf(ifs=VIZ, fw={"outbound_mode": "manual", "outbound": [{"id": "o", "interface": "wan1", "to": P2}]}), {f"tcp pc>{X}:80": f"abre net de {P2}"})
R("Duas regras de saída manual", "vale a primeira que combina",
  conf(ifs=VIZ, fw={"outbound_mode": "manual", "outbound": [{"id": "a", "interface": "wan1", "source": [PC2 + "/32"], "to": P2}, {"id": "b", "interface": "wan1"}]}),
  {f"tcp pc2>{X}:80": f"abre net de {P2}", f"tcp pc>{X}:80": f"abre net de {W1}"})
R("NAT de saída manual para a DMZ", "a DMZ passa a ver o IP do firewall", conf(fw={"outbound": [{"id": "o", "interface": "dmz"}]}), {"tcp pc>192.168.60.10:80": "abre dmz de 192.168.60.1"})
R("Regra de saída manual com o modo automático", "o automático continua mandando no link", conf(ifs=VIZ, fw={"outbound": [{"id": "o", "interface": "wan1", "to": P2}]}), {f"tcp pc>{X}:80": f"abre net de {W1}"})
R("Regra manual de saída desativada", "não vale", conf(ifs=VIZ, fw={"outbound_mode": "manual", "outbound": [{"id": "a", "interface": "wan1", "to": P2, "enabled": False}, {"id": "b", "interface": "wan1"}]}),
  {f"tcp pc>{X}:80": f"abre net de {W1}"})


@caso("RD", "Mil conexões ao mesmo tempo saindo por um IP só", "todas abrem e nenhuma recebe a resposta de outra")
def _():
    no.aplica(conf())
    servidores.abrir("udp", 5590)
    with dentro("pc"):
        socks = [socket.socket(socket.AF_INET, socket.SOCK_DGRAM) for _ in range(1000)]
    bad = 0
    for n, s in enumerate(socks):
        s.settimeout(0.3)
        s.connect((X, 5590)), s.send(str(n).encode())
    seen = set()
    for s in socks:
        for _ in range(4):                           # UDP: the far side may lose some of a thousand at once, so ask again
            try:
                seen.add(json.loads(s.recv(4096))[4])
                break
            except (TimeoutError, OSError):
                s.send(b"x")
        else:
            bad += 1
    for s in socks:                                  # only now: a port given back could serve another one
        s.close()
    return [] if not bad and len(seen) == 1000 else [f"{bad} sem resposta, {len(seen)} portas diferentes"]


@caso("RD", "Dois computadores usando a mesma porta de origem para o mesmo site", "os dois abrem ao mesmo tempo")
def _():
    no.aplica(conf())
    servidores.abrir("tcp", 5591)
    a, b = conecta("pc", X, 5591, sport=40001), conecta("pc2", X, 5591, sport=40001)
    ok = a.viva() and b.viva()
    a.fecha(), b.fecha()
    return [] if ok else ["um derrubou o outro"]


# ---------- refused ----------
def RECUSA(situacao, doc, words):
    NAO(situacao, conf(**doc), words)


RECUSA("Redirecionamento sem porta", {"fw": {"port_forwards": [pf(None)]}}, "porta")
RECUSA("GRE com porta", {"fw": {"port_forwards": [pf(80, protocol="gre")]}}, "não")
RECUSA("Faixa deslocada que passa de 65535", {"fw": {"port_forwards": [pf("7000-7010", target_port=65530)]}}, "65535")
RECUSA("Redirecionamento com destino IPv6 e IP externo IPv4", {"fw": {"port_forwards": [pf(80, S6, external_address=W1)]}}, "mesma família")
RECUSA("Redirecionamento numa interface que não existe", {"fw": {"port_forwards": [pf(80, interface="wan9")]}}, "não existe")
RECUSA("NAT 1:1 entre IPv4 e IPv6", {"fw": {"one_to_one": [{**PAR, "internal": S6}]}}, "mesma família")
RECUSA("NAT de saída com origem IPv6 e IP de saída IPv4", {"fw": {"outbound_mode": "manual", "outbound": [{"id": "o", "interface": "wan1", "source": ["2001:db8:50::/64"], "to": W1}]}}, "mesma família")
RECUSA("Destino do redirecionamento escrito com nome", {"fw": {"port_forwards": [pf(80, "servidor")]}}, "endereço")
