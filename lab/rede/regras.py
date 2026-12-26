"""Rules: what passes through the firewall and what reaches the firewall itself."""
import datetime
import socket
import struct
import threading
import time
from zoneinfo import ZoneInfo

from conf import *
from mundo import *
from mundo import sh as em

no = No("a")
LAN = {"interfaces": ["lan"]}


def prepara():
    no.ligar()


def R(situacao, esperado, rules, probes, area="RG", **more):
    """One situation: the rules, and what each probe must find."""
    def run():
        no.aplica(rules if isinstance(rules, dict) else conf(rules=rules, **more))
        return confere_todas(probes)
    return Caso(area, situacao, esperado, run)


def tcp(*ports, **k):
    return {**LAN, "protocol": "tcp", "destination": {"ports": list(ports), **k}}


def de(*addresses, **k):
    return {**LAN, "source": {"addresses": list(addresses), **k}}


def para(*addresses, **k):
    return {**LAN, "destination": {"addresses": list(addresses), **k}}


X = "9.9.9.9"
FECHADO = {"action": "drop", **LAN}

# ---------- protocol and port ----------
R("Firewall sem nenhuma regra criada", "nada sai da rede, e o painel continua abrindo", [],
  {f"tcp pc>{X}:443": "barra", f"udp pc>{X}:123": "barra", f"ping pc>{X}": "barra", "tcp dmz>192.168.50.20:80": "barra", "ping pc>192.168.50.1": "abre"})
R("Liberar só sites seguros (TCP 443)", "443 abre; 80 e UDP 443 não", [tcp("443")],
  {f"tcp pc>{X}:443": "abre net", f"tcp pc>{X}:80": "barra", f"udp pc>{X}:443": "barra"})
R("Bloquear uma porta e liberar o resto", "só a porta bloqueada para", [{"action": "drop", **tcp("3389")}, SAIDA],
  {f"tcp pc>{X}:3389": "barra", f"tcp pc>{X}:3390": "abre", f"udp pc>{X}:3389": "abre"})
R("As mesmas duas regras na ordem trocada", "vale a primeira: a porta abre", [SAIDA, {"action": "drop", **tcp("3389")}],
  {f"tcp pc>{X}:3389": "abre"})
R("Faixa de portas 8000 a 8010", "abre nas duas pontas e fecha logo depois delas", [tcp("8000-8010")],
  {f"tcp pc>{X}:8000": "abre", f"tcp pc>{X}:8010": "abre", f"tcp pc>{X}:7999": "barra", f"tcp pc>{X}:8011": "barra"})
R("Faixas de portas sobrepostas na mesma regra", "a regra carrega e vale para todas", [tcp("100-200", "150-250", "251", "90")],
  {f"tcp pc>{X}:{p}": w for p, w in ((90, "abre"), (91, "barra"), (175, "abre"), (250, "abre"), (251, "abre"), (252, "barra"))})
R("Liberar só UDP numa porta", "o TCP da mesma porta fica fechado", [{**LAN, "protocol": "udp", "destination": {"ports": ["5060"]}}],
  {f"udp pc>{X}:5060": "abre", f"tcp pc>{X}:5060": "barra"})
R("Regra de TCP e UDP juntos", "os dois passam; ping não", [{**LAN, "protocol": "tcp_udp", "destination": {"ports": ["5060"]}}],
  {f"udp pc>{X}:5060": "abre", f"tcp pc>{X}:5060": "abre", f"ping pc>{X}": "barra"})
R("Liberar só ping", "ping responde e sites não abrem", [{**LAN, "protocol": "icmp"}], {f"ping pc>{X}": "abre", f"tcp pc>{X}:443": "barra"})
R("Proibir ping e liberar o resto", "ping para, sites abrem", [{**LAN, "action": "drop", "protocol": "icmp"}, SAIDA],
  {f"ping pc>{X}": "barra", f"tcp pc>{X}:443": "abre"})
R("Regra pela porta de origem", "só passa quem sai por aquela porta", [{**LAN, "protocol": "udp", "source": {"ports": ["5000"]}}],
  {f"udp pc#5000>{X}:700": "abre", f"udp pc#5001>{X}:700": "barra"})
R("Regra com porta de origem e de destino", "exige as duas ao mesmo tempo",
  [{**LAN, "protocol": "udp", "source": {"ports": ["6000-6005"]}, "destination": {"ports": ["701"]}}],
  {f"udp pc#6003>{X}:701": "abre", f"udp pc#6003>{X}:702": "barra", f"udp pc#6010>{X}:701": "barra"})
R("Liberar só GRE (VPN antiga)", "GRE passa e ESP não", [{**LAN, "protocol": "gre"}], {f"ip47 pc>{X}": "abre net", f"ip50 pc>{X}": "barra"})
R("Liberar só ESP (IPsec)", "ESP passa e AH não", [{**LAN, "protocol": "esp"}], {f"ip50 pc>{X}": "abre net", f"ip51 pc>{X}": "barra"})
R("SCTP com porta", "só a porta liberada abre", [{**LAN, "protocol": "sctp", "destination": {"ports": ["36412"]}}],
  {f"sctp pc@192.168.50.10>{X}:36412": "abre net", f"sctp pc@192.168.50.10>{X}:36413": "barra"})
R("Protocolo pelo número (99)", "passa só o protocolo escolhido", [{**LAN, "protocol": "99"}], {f"ip99 pc>{X}": "abre net", f"ip98 pc>{X}": "barra"})
R("OSPF da rede local para a DMZ", "passa pelo nome do protocolo", [{**LAN, "protocol": "ospf", "out_interfaces": ["dmz"]}],
  {"ip89 pc>192.168.60.10": "abre dmz", f"ip89 pc>{X}": "barra"})
R("Bloquear ICMP só na versão 4 (número 1)", "o ping IPv6 continua", [{**LAN, "action": "drop", "protocol": "1"}, SAIDA],
  {f"ping pc>{X}": "barra", "ping pc>[2600:9::9]": "abre"})
R("Bloquear ICMP só na versão 6 (número 58)", "o ping IPv4 continua", [{**LAN, "action": "drop", "protocol": "58"}, SAIDA],
  {f"ping pc>{X}": "abre", "ping pc>[2600:9::9]": "barra"})
R("Primeira e última porta possíveis", "1 e 65535 funcionam na mesma regra", [tcp("1", "65535")],
  {f"tcp pc>{X}:1": "abre", f"tcp pc>{X}:65535": "abre", f"tcp pc>{X}:65534": "barra"})
R("Regra para todas as portas (1-65535) de TCP", "TCP passa inteiro e UDP não", [tcp("1-65535")],
  {f"tcp pc>{X}:9": "abre", f"tcp pc>{X}:60000": "abre", f"udp pc>{X}:60000": "barra"})

# ---------- how it says no ----------
R("Rejeitar TCP", "o computador recebe a recusa na hora", [{"action": "reject", **tcp("25")}, SAIDA], {f"tcp pc>{X}:25": "recusa", f"tcp pc>{X}:26": "abre"})
R("Rejeitar UDP", "o programa recebe erro em vez de esperar", [{**LAN, "action": "reject", "protocol": "udp", "destination": {"ports": ["9999"]}}, SAIDA],
  {f"udp pc>{X}:9999": "recusa", f"udp pc>{X}:9998": "abre"})
R("Rejeitar ping", "o ping mostra bloqueio administrativo", [{**LAN, "action": "reject", "protocol": "icmp"}, SAIDA], {f"ping pc>{X}": "recusa"})
R("Rejeitar qualquer protocolo para um servidor", "TCP, UDP e ping são recusados na hora", [{**para(X), "action": "reject"}, SAIDA],
  {f"tcp pc>{X}:80": "recusa", f"udp pc>{X}:80": "recusa", f"ping pc>{X}": "recusa", "tcp pc>8.8.4.4:80": "abre"})
R("Rejeitar em IPv6", "o aviso chega também em IPv6", [{"action": "reject", **tcp("25")}, {**LAN, "action": "reject", "protocol": "udp"}, SAIDA],
  {"tcp pc>[2600:9::9]:25": "recusa", "udp pc>[2600:9::9]:25": "recusa", "tcp pc>[2600:9::9]:26": "abre"})
R("Bloquear em silêncio e rejeitar em portas vizinhas", "cada uma responde do seu jeito",
  [{"action": "drop", **tcp("1000")}, {"action": "reject", **tcp("1001")}, SAIDA], {f"tcp pc>{X}:1000": "barra", f"tcp pc>{X}:1001": "recusa"})

# ---------- who ----------
R("Só um computador pode sair", "os outros ficam sem internet", [de("192.168.50.10")], {f"tcp pc@192.168.50.10>{X}:80": "abre", f"tcp pc2>{X}:80": "barra"})
R("Um computador proibido e o resto livre", "só ele para", [{**de("192.168.50.77"), "action": "drop"}, SAIDA],
  {f"tcp pc@192.168.50.77>{X}:80": "barra", f"tcp pc@192.168.50.10>{X}:80": "abre"})
R("Pedaço da rede (/30)", "vale do .12 ao .15 e para no .11", [de("192.168.50.12/30")],
  {f"tcp pc@192.168.50.12>{X}:80": "abre", f"tcp pc@192.168.50.14>{X}:80": "abre", f"tcp pc2>{X}:80": "barra"})
R("Rede escrita com o endereço de um computador (192.168.50.13/30)", "o ARGOS entende a rede certa", [de("192.168.50.13/30")],
  {f"tcp pc@192.168.50.12>{X}:80": "abre", f"tcp pc@192.168.50.77>{X}:80": "barra"})
R("Origem: todos menos um computador", "só o citado fica fora", [de("192.168.50.77", invert=True)],
  {f"tcp pc@192.168.50.77>{X}:80": "barra", f"tcp pc2>{X}:80": "abre"})
R("Origem: todos menos dois pedaços da rede", "os dois pedaços ficam fora", [de("192.168.50.12/31", "192.168.50.77", invert=True)],
  {f"tcp pc@192.168.50.13>{X}:80": "barra", f"tcp pc@192.168.50.77>{X}:80": "barra", f"tcp pc@192.168.50.14>{X}:80": "abre"})
R("Destino: todos menos a DMZ", "internet abre e DMZ não", [para("192.168.60.0/24", invert=True)], {f"tcp pc>{X}:80": "abre", "tcp pc>192.168.60.10:80": "barra"})
R("Destino proibido dentro de uma rede liberada", "o específico colocado antes ganha", [{**para("192.168.60.10"), "action": "drop"}, para("192.168.60.0/24")],
  {"tcp pc>192.168.60.10:80": "barra"})
R("Só um servidor da internet liberado", "o vizinho dele não abre", [para("8.8.4.4")], {"tcp pc>8.8.4.4:80": "abre", f"tcp pc>{X}:80": "barra"})
R("Origem, destino e porta na mesma regra", "faltando um dos três, não passa",
  [{**LAN, "protocol": "tcp", "source": {"addresses": ["192.168.50.12"]}, "destination": {"addresses": [X], "ports": ["993"]}}],
  {f"tcp pc@192.168.50.12>{X}:993": "abre", f"tcp pc@192.168.50.13>{X}:993": "barra", "tcp pc@192.168.50.12>8.8.4.4:993": "barra", f"tcp pc@192.168.50.12>{X}:143": "barra"})
R("Regra com endereços IPv4 e IPv6 juntos", "vale para os dois, cada um no seu", [para(X, "2600:9::9")],
  {f"tcp pc>{X}:80": "abre", "tcp pc>[2600:9::9]:80": "abre", "tcp pc>8.8.4.4:80": "barra", "tcp pc>[2600:9::10]:80": "barra"})
R("Regra só com endereço IPv4", "não libera nada em IPv6", [de("192.168.50.0/24")], {f"tcp pc>{X}:80": "abre", "tcp pc>[2600:9::9]:80": "barra"})
R("Regra marcada só para IPv4", "IPv6 fica fechado", [{**LAN, "family": "ipv4"}], {f"tcp pc>{X}:80": "abre", "tcp pc>[2600:9::9]:80": "barra"})
R("Regra marcada só para IPv6", "IPv4 fica fechado", [{**LAN, "family": "ipv6"}], {f"tcp pc>{X}:80": "barra", "tcp pc>[2600:9::9]:80": "abre"})
R("Origem IPv4 com destino IPv6 na mesma regra", "a combinação impossível não libera nada",
  [{**LAN, "source": {"addresses": ["192.168.50.10"]}, "destination": {"addresses": ["2600:9::9"]}}],
  {f"tcp pc@192.168.50.10>{X}:80": "barra", "tcp pc>[2600:9::9]:80": "barra"})


# ---------- aliases ----------
def ALI(situacao, esperado, aliases, rules, probes):
    R(situacao, esperado, conf(rules=rules, fw={"aliases": aliases}), probes)


def usa(*a, side="source", **k):
    return {**LAN, side: {"address_aliases": list(a), **k}}


GRUPO = {"id": "chefia", "kind": "address", "values": ["192.168.50.12", "192.168.50.14"]}
ALI("Grupo de computadores", "vale para todos do grupo e só para eles", [GRUPO], [usa("chefia")],
    {f"tcp pc@192.168.50.12>{X}:80": "abre", f"tcp pc@192.168.50.14>{X}:80": "abre", f"tcp pc@192.168.50.13>{X}:80": "barra"})
ALI("Todos menos um grupo", "só o grupo fica fora", [GRUPO], [usa("chefia", invert=True)],
    {f"tcp pc@192.168.50.12>{X}:80": "barra", f"tcp pc@192.168.50.13>{X}:80": "abre"})
ALI("Grupo desativado usado numa liberação", "a liberação não vale para ninguém", [{**GRUPO, "enabled": False}], [usa("chefia")],
    {f"tcp pc@192.168.50.12>{X}:80": "barra", f"tcp pc@192.168.50.13>{X}:80": "barra"})
ALI("Grupo desativado em \"todos menos o grupo\"", "não vira liberação geral", [{**GRUPO, "enabled": False}], [usa("chefia", invert=True)],
    {f"tcp pc@192.168.50.13>{X}:80": "barra"})
ALI("Grupo vazio usado num bloqueio", "não bloqueia o escritório inteiro", [{**GRUPO, "values": []}], [{**usa("chefia"), "action": "drop"}, SAIDA],
    {f"tcp pc>{X}:80": "abre"})
ALI("Dois grupos e um endereço solto na mesma regra", "qualquer um deles serve", [GRUPO, {"id": "ti", "kind": "address", "values": ["192.168.50.77"]}],
    [{**LAN, "source": {"address_aliases": ["chefia", "ti"], "addresses": ["192.168.50.11"]}}],
    {f"tcp pc@192.168.50.77>{X}:80": "abre", f"tcp pc@192.168.50.14>{X}:80": "abre", f"tcp pc2>{X}:80": "abre", f"tcp pc@192.168.50.13>{X}:80": "barra"})
ALI("Todos menos dois grupos", "quem está em qualquer um dos dois fica fora", [GRUPO, {"id": "ti", "kind": "address", "values": ["192.168.50.77"]}],
    [usa("chefia", "ti", invert=True)],
    {f"tcp pc@192.168.50.77>{X}:80": "barra", f"tcp pc@192.168.50.14>{X}:80": "barra", f"tcp pc2>{X}:80": "abre"})
ALI("Grupo com redes uma dentro da outra", "carrega sem erro e vale para tudo",
    [{"id": "g", "kind": "address", "values": ["192.168.0.0/16", "192.168.50.0/24", "192.168.50.10", "10.0.0.0/8"]}], [usa("g")], {f"tcp pc>{X}:80": "abre"})
ALI("Grupo com IPv4 e IPv6 do mesmo computador", "o computador é reconhecido nos dois",
    [{"id": "g", "kind": "address", "values": ["192.168.50.12", "2001:db8:50::12"]}], [usa("g")],
    {f"tcp pc@192.168.50.12>{X}:80": "abre", "tcp pc@2001:db8:50::12>[2600:9::9]:80": "abre", "tcp pc@2001:db8:50::13>[2600:9::9]:80": "barra"})
ALI("Grupo de portas", "abre as portas do grupo", [{"id": "mail", "kind": "port", "values": ["587", "990-995"]}],
    [{**LAN, "protocol": "tcp", "destination": {"port_aliases": ["mail"]}}], {f"tcp pc>{X}:587": "abre", f"tcp pc>{X}:993": "abre", f"tcp pc>{X}:996": "barra"})
ALI("Grupo de portas somado a uma porta solta", "valem o grupo e a porta", [{"id": "mail", "kind": "port", "values": ["587"]}],
    [{**LAN, "protocol": "tcp", "destination": {"port_aliases": ["mail"], "ports": ["443"]}}],
    {f"tcp pc>{X}:587": "abre", f"tcp pc>{X}:443": "abre", f"tcp pc>{X}:444": "barra"})
ALI("Grupo de portas desativado", "a regra não vira \"todas as portas\"", [{"id": "mail", "kind": "port", "enabled": False, "values": ["587"]}],
    [{**LAN, "protocol": "tcp", "destination": {"port_aliases": ["mail"]}}], {f"tcp pc>{X}:587": "barra", f"tcp pc>{X}:80": "barra"})
ALI("Grupo de portas vazio num bloqueio", "não bloqueia todas as portas", [{"id": "mail", "kind": "port", "values": []}],
    [{**LAN, "action": "drop", "protocol": "tcp", "destination": {"port_aliases": ["mail"]}}, SAIDA], {f"tcp pc>{X}:80": "abre"})
ALI("Grupo de destino, grupo de origem e grupo de portas juntos", "exige os três",
    [GRUPO, {"id": "bancos", "kind": "address", "values": [X]}, {"id": "p", "kind": "port", "values": ["443"]}],
    [{**LAN, "protocol": "tcp", "source": {"address_aliases": ["chefia"]}, "destination": {"address_aliases": ["bancos"], "port_aliases": ["p"]}}],
    {f"tcp pc@192.168.50.12>{X}:443": "abre", f"tcp pc@192.168.50.13>{X}:443": "barra", "tcp pc@192.168.50.12>8.8.4.4:443": "barra", f"tcp pc@192.168.50.12>{X}:80": "barra"})
ALI("Lista com 20 mil endereços", "carrega e reconhece o último da lista",
    [{"id": "g", "kind": "address", "values": [f"10.{a}.{b}.{c}" for a in range(2) for b in range(100) for c in range(0, 200, 2)][:19999] + [X]}],
    [{**usa("g", side="destination"), "action": "drop"}, SAIDA], {f"tcp pc>{X}:80": "barra", "tcp pc>8.8.4.4:80": "abre"})


@caso("RG", "Lista de país que ainda não foi baixada, numa liberação e num bloqueio", "sem lista nada muda; quando ela chega, vale sem recarregar as regras")
def _():
    no.aplica(conf(rules=[{**usa("br", side="destination"), "action": "drop"}, SAIDA], fw={"aliases": [{"id": "br", "kind": "country", "values": ["BR"]}]}))
    before = confere_todas({f"tcp pc>{X}:80": "abre"})
    no.sh(f"nft add element inet argos alias_br '{{ 9.9.9.0/24 }}'; nft add element inet argos ready_br '{{ ipv4 }}'")
    return before + confere_todas({f"tcp pc>{X}:80": "barra", "tcp pc>8.8.4.4:80": "abre"})


@caso("RG", "\"Só o que é do país\" (todos menos a lista, bloqueados) antes de a lista chegar", "o escritório não para enquanto a lista não chega")
def _():
    no.aplica(conf(rules=[{**usa("br", side="destination", invert=True), "action": "drop"}, SAIDA],
                   fw={"aliases": [{"id": "br", "kind": "country", "values": ["BR"]}]}))
    before = confere_todas({f"tcp pc>{X}:80": "abre", "tcp pc>8.8.4.4:80": "abre"})
    no.sh(f"nft add element inet argos alias_br '{{ 9.9.9.0/24 }}'; nft add element inet argos ready_br '{{ ipv4 }}'")
    return before + confere_todas({f"tcp pc>{X}:80": "abre", "tcp pc>8.8.4.4:80": "barra"})


# ---------- where ----------
R("DMZ não alcança a rede local, mas a rede local alcança a DMZ", "a resposta volta e o caminho inverso fica fechado", [SAIDA],
  {"tcp pc>192.168.60.10:80": "abre dmz de 192.168.50.10", "tcp dmz>192.168.50.20:80": "barra", "ping dmz>192.168.50.10": "barra"})
R("DMZ só com internet", "sai para a internet e não entra na rede local", [{"interfaces": ["dmz"], "out_interfaces": ["wan1", "wan2"]}],
  {f"tcp dmz>{X}:80": "abre net", "tcp dmz>192.168.50.20:80": "barra"})
R("Regra que só vale saindo pelo link 2, com o tráfego no link 1", "não libera", [{**LAN, "out_interfaces": ["wan2"]}], {f"tcp pc>{X}:80": "barra"})
R("Regra para duas redes de entrada", "vale para as duas", [{"interfaces": ["lan", "dmz"]}], {f"tcp pc>{X}:80": "abre", f"tcp dmz>{X}:80": "abre"})
R("Regra sem interface nenhuma, com origem na DMZ", "vale pela origem", [{"source": {"addresses": ["192.168.60.0/24"]}}], {f"tcp dmz>{X}:80": "abre", f"tcp pc>{X}:80": "barra"})
R("Uma porta da DMZ para um servidor da rede local", "só essa porta, só esse servidor",
  [{"interfaces": ["dmz"], "protocol": "tcp", "destination": {"addresses": ["192.168.50.20"], "ports": ["1433"]}}],
  {"tcp dmz>192.168.50.20:1433": "abre srv de 192.168.60.10", "tcp dmz>192.168.50.20:80": "barra", "tcp dmz>192.168.50.10:1433": "barra"})
R("Interface da DMZ desativada com regra citando ela", "a regra some em vez de valer para todas",
  conf(rules=[{"interfaces": ["dmz"]}], ifs={"dmz": {"enabled": False}}), {f"tcp pc>{X}:80": "barra"})
R("Regra com uma interface ativa e outra desativada", "continua valendo para a ativa",
  conf(rules=[{"interfaces": ["lan", "dmz"]}], ifs={"dmz": {"enabled": False}}), {f"tcp pc>{X}:80": "abre"})
R("Regra com destino na outra rede local e saída errada", "não passa", [{**para("192.168.60.10"), "out_interfaces": ["wan1"]}], {"tcp pc>192.168.60.10:80": "barra"})


@caso("RG", "Vizinho do provedor tenta falar direto com o IP interno de um servidor", "não entra, mesmo com a rede local toda liberada para sair")
def _():
    em("isp1", f"ip route replace 192.168.50.0/24 via {W1}")
    try:
        no.aplica(conf())
        return confere_todas({"tcp isp1>192.168.50.20:80": "barra", "ping isp1>192.168.50.20": "barra", "udp isp1>192.168.50.20:53": "barra", f"tcp pc>{X}:80": "abre"})
    finally:
        em("isp1", "ip route del 192.168.50.0/24")


@caso("RG", "Um provedor tenta usar o firewall como caminho até o outro provedor", "o firewall não serve de ponte entre links")
def _():
    em("isp1", f"ip route replace 203.0.113.1/32 via {W1}")
    try:
        no.aplica(conf())
        return confere_todas({"tcp isp1>203.0.113.1:80": "barra", "ping isp1>203.0.113.1": "barra"})
    finally:
        em("isp1", "ip route del 203.0.113.1/32")


@caso("RG", "Pacote vindo da internet com endereço da própria rede local (falsificado)", "é descartado antes das regras")
def _():
    no.aplica(conf(rules=[{"interfaces": ["wan1"], "destination": {"addresses": ["192.168.50.20"]}}],
                   ifs={"wan1": {"block_private": True}}))
    em("isp1", f"ip route replace 192.168.50.0/24 via {W1}; ip addr add 192.168.50.99/32 dev lo; ip addr add 45.45.45.45/32 dev lo")
    try:
        # the raw probe only needs the packet to arrive
        return confere_todas({"ip99 isp1@192.168.50.99>192.168.50.20": "barra", "ip99 isp1@45.45.45.45>192.168.50.20": "abre srv"})
    finally:
        em("isp1", "ip route del 192.168.50.0/24; ip addr del 192.168.50.99/32 dev lo; ip addr del 45.45.45.45/32 dev lo")


# ---------- the firewall itself ----------
R("Porta do próprio firewall sem regra", "só painel e SSH respondem para a rede local", [SAIDA],
  {"tcp pc>192.168.50.1:8080": "barra", "udp pc>192.168.50.1:8080": "barra", "tcp pc>192.168.50.1:22": "abre fwa"})
R("Regra de passagem para o IP do firewall", "não abre porta no firewall", [para("192.168.50.1"), SAIDA], {"tcp pc>192.168.50.1:8080": "barra"})
R("Regra de entrada abre um serviço no firewall", "abre só para a rede escolhida",
  [{"direction": "input", "interfaces": ["lan"], "protocol": "tcp", "destination": {"ports": ["8080"]}}],
  {"tcp pc>192.168.50.1:8080": "abre fwa", "tcp dmz>192.168.60.1:8080": "barra", "tcp net>198.51.100.2:8080": "barra"})
R("Regra de entrada que bloqueia tudo", "painel e SSH continuam abrindo para a rede local", [{"direction": "input", "action": "drop"}, SAIDA],
  {"tcp pc>192.168.50.1:22": "abre fwa", f"tcp pc>{X}:80": "abre"})
R("Acesso ao SSH pela internet liberado só para um IP", "só aquele IP entra",
  [{"direction": "input", "interfaces": ["wan1"], "protocol": "tcp", "source": {"addresses": ["177.10.0.5"]}, "destination": {"ports": ["22"]}}],
  {f"tcp net@177.10.0.5>{W1}:22": "abre fwa", f"tcp net@177.10.0.6>{W1}:22": "barra", f"tcp net@177.10.0.5>{W1}:8080": "barra"})
R("Regra de entrada pelo endereço de destino do firewall", "vale só naquele endereço",
  [{"direction": "input", "protocol": "tcp", "destination": {"addresses": ["192.168.60.1"], "ports": ["8081"]}}],
  {"tcp pc>192.168.60.1:8081": "abre fwa", "tcp pc>192.168.50.1:8081": "barra"})
R("Painel permitido só pela rede de sincronismo", "a rede local não abre mais o painel nem o SSH", conf(system={"web_interfaces": ["sync"]}),
  {"tcp pc>192.168.50.1:22": "barra", f"tcp pc>{X}:80": "abre"})
R("Painel permitido também na DMZ", "abre nas duas redes escolhidas", conf(system={"web_interfaces": ["lan", "dmz"]}),
  {"tcp pc>192.168.50.1:22": "abre", "tcp dmz>192.168.60.1:22": "abre"})
R("Rede da DMZ tenta abrir o painel pelo IP da rede local", "não abre", [{"interfaces": ["dmz"]}], {"tcp dmz>192.168.50.1:22": "barra", "tcp dmz>192.168.60.1:22": "barra"})
R("Porta do SSH trocada para 2222", "abre na nova e fecha na antiga", conf(system={"ssh_port": 2222}), {"tcp pc>192.168.50.1:2222": "abre fwa", "tcp pc>192.168.50.1:22": "barra"})
R("Painel pela internet sem regra", "não responde em nenhum dos dois links", [SAIDA],
  {f"tcp net>{W1}:22": "barra", f"tcp net>{W1}:8443": "barra", f"tcp net>{W2}:22": "barra", f"udp net>{W1}:53": "barra"})
R("Ping no firewall", "responde para a rede local e a DMZ, não para a internet", [SAIDA],
  {"ping pc>192.168.50.1": "abre", "ping dmz>192.168.60.1": "abre", f"ping net>{W1}": "barra"})
R("Ping pela internet ligado", "responde nos dois links, e as portas continuam fechadas", conf(fw={"ping_wan": True}),
  {f"ping net>{W1}": "abre", f"ping net>{W2}": "abre", f"tcp net>{W1}:22": "barra"})
R("Rede local acessa o firewall pelo IP da internet dele", "SSH abre como pelo IP interno", [SAIDA], {f"tcp pc>{W1}:22": "abre fwa", f"tcp pc>{W1}:8080": "barra"})
R("Serviço de hora (NTP) do firewall", "a rede local e a DMZ usam; a internet não", [SAIDA],
  {"udp pc>192.168.50.1:123": "abre fwa", "udp dmz>192.168.60.1:123": "abre fwa", f"udp net>{W1}:123": "barra"})
R("Serviço de hora desligado", "a porta fecha", conf(services={"ntp_server": False}), {"udp pc>192.168.50.1:123": "barra"})
R("DNS do firewall", "a rede local pergunta; a internet não", [SAIDA], {"udp pc>192.168.50.1:53": "abre fwa", "tcp pc>192.168.50.1:53": "abre fwa", f"udp net>{W1}:53": "barra", f"tcp net>{W2}:53": "barra"})
R("DNS do firewall desligado", "a porta fecha também para a rede local", conf(dns={"enabled": False}), {"udp pc>192.168.50.1:53": "barra"})
R("Monitoramento Nagios liberado para um servidor", "só o servidor citado chega à porta 5666, por qualquer link",
  conf(packages=["nrpe"], services={"nrpe_clients": ["177.10.0.5"]}),
  {f"tcp net@177.10.0.5>{W1}:5666": "abre fwa", f"tcp net@177.10.0.6>{W1}:5666": "barra", "tcp pc>192.168.50.1:5666": "barra"})
R("Nagios configurado sem o pacote instalado", "a porta não abre", conf(services={"nrpe_clients": ["177.10.0.5"]}), {f"tcp net@177.10.0.5>{W1}:5666": "barra"})


# ---------- open connections ----------
@caso("RG", "Vinte alterações de regras seguidas durante uma transferência", "a transferência não cai")
def _():
    no.aplica(conf())
    c = conecta("pc", X, 443)
    bad = []
    for n in range(20):
        no.aplica(conf(rules=[{"action": "drop", **tcp(str(4000 + n))}, SAIDA]))
        if not c.viva():
            bad.append(f"caiu na alteração {n + 1}")
            break
    c.fecha()
    return bad


@caso("RG", "Alteração recusada por erro", "as regras anteriores continuam valendo por inteiro")
def _():
    no.aplica(conf(rules=[{"action": "drop", **tcp("81")}, SAIDA]))
    out = no.pede("apply", doc=conf(rules=[SAIDA, {**LAN, "source": {"address_aliases": ["nao_existe"]}}]))
    return ([] if out["errors"] else ["foi aceita"]) + confere_todas({f"tcp pc>{X}:81": "barra", f"tcp pc>{X}:80": "abre"})


@caso("RG", "Alteração cancelada antes de confirmar", "as regras voltam a ser as de antes")
def _():
    no.aplica(conf())
    no.aplica(conf(rules=[]), confirm=True)
    during = confere_todas({f"tcp pc>{X}:80": "barra"})
    no.pede("rollback")
    return during + confere_todas({f"tcp pc>{X}:80": "abre"})


@caso("RG", "Alguém apaga as regras pelo terminal", "a próxima gravação recoloca tudo, mesmo sem mudança nas regras")
def _():
    no.aplica(conf(rules=[{"action": "drop", **tcp("81")}, SAIDA]))
    no.sh("nft delete table inet argos")
    no.aplica(conf(rules=[{"action": "drop", **tcp("81")}, SAIDA], system={"site_name": "Cartório"}))
    return confere_todas({f"tcp pc>{X}:81": "barra", f"tcp pc>{X}:80": "abre"})


@caso("RG", "Outro programa tem regras próprias no mesmo servidor", "o ARGOS não apaga nem altera as regras dele")
def _():
    no.sh("nft add table inet vizinho; nft add chain inet vizinho c; nft add rule inet vizinho c tcp dport 9 drop")
    before = no.sh("nft list table inet vizinho")
    no.aplica(conf())
    no.aplica(conf(rules=[]))
    after = no.sh("nft list table inet vizinho")
    no.sh("nft delete table inet vizinho")
    return [] if before == after else ["as regras do outro programa mudaram"]


@caso("RG", "Firewall liga com o painel parado", "o carregador de partida põe as regras salvas e só então libera a passagem")
def _():
    no.aplica(conf(rules=[{"action": "drop", **tcp("81")}, SAIDA]))
    no.sh("nft delete table inet argos; echo 0 >/proc/sys/net/ipv4/ip_forward; sh " + str(HERE.parents[1] / "packaging/argos-firewall-load"))
    return confere_todas({f"tcp pc>{X}:81": "barra", f"tcp pc>{X}:80": "abre", f"tcp net>{W1}:22": "barra"})


@caso("RG", "Arquivo de regras danificado no disco quando o firewall liga", "nada passa e nada entra pela internet, em vez de ficar aberto")
def _():
    no.aplica(conf())
    no.sh("mount -t tmpfs t /opt && mkdir -p /opt/argos/current && ln -s " + str(HERE.parents[1] / "packaging") + " /opt/argos/current/packaging; "
          "cp /etc/argos/rendered/argos.nft /run/bom; nft delete table inet argos; echo 'isto nao e regra {' >/etc/argos/rendered/argos.nft")
    code = no.pede("sh", command="sh /opt/argos/current/packaging/argos-firewall-load")["code"]
    bad = confere_todas({f"tcp pc>{X}:80": "nega", f"tcp net>{W1}:22": "barra", f"tcp net>{W1}:8443": "barra"})
    no.sh("nft delete table inet argos; cp /run/bom /etc/argos/rendered/argos.nft; echo 1 >/proc/sys/net/ipv4/ip_forward; umount /opt", check=False)
    no.sh("nft list tables | sed 's/^/delete /' | nft -f -")
    return bad + ([] if code else ["o carregador disse que deu certo"])


@caso("RG", "500 regras cadastradas", "carregam em menos de 10 s e a última ainda vale")
def _():
    rules = [{"action": "drop", **tcp(str(10000 + n))} for n in range(499)] + [tcp("443")]
    start = time.monotonic()
    no.aplica(conf(rules=rules))
    took = time.monotonic() - start
    return ([] if took < 10 else [f"levou {took:.1f} s"]) + confere_todas({f"tcp pc>{X}:443": "abre", f"tcp pc>{X}:10498": "barra"})


R("Regra desativada no meio da lista", "é como se não existisse", [{"action": "drop", "enabled": False, **tcp("80")}, SAIDA], {f"tcp pc>{X}:80": "abre"})
R("Regra liberando repetida duas vezes", "não atrapalha", [tcp("80"), tcp("80")], {f"tcp pc>{X}:80": "abre", f"tcp pc>{X}:81": "barra"})
R("Exceção para uma pessoa acima de um bloqueio geral", "ela passa e os outros não", [{**tcp("5900"), "source": {"addresses": ["192.168.50.12"]}}, {"action": "drop", **tcp("5900")}, SAIDA],
  {f"tcp pc@192.168.50.12>{X}:5900": "abre", f"tcp pc@192.168.50.13>{X}:5900": "barra", f"tcp pc@192.168.50.13>{X}:80": "abre"})
R("Bloqueio de saída de e-mail (25) com liberação só do servidor", "o servidor envia e os computadores não",
  [{**tcp("25"), "source": {"addresses": ["192.168.50.20"]}}, {"action": "reject", **tcp("25")}, SAIDA],
  {f"tcp srv>{X}:25": "abre", f"tcp pc>{X}:25": "recusa"})


# ---------- number of connections ----------
def abre_varias(ns, n, port, dest=X, src=None):
    got = []
    for _ in range(n):
        try:
            got.append(conecta(ns, dest, port, src))
        except OSError as e:
            got.append(e)
    return got


@caso("RG", "Limite de 3 conexões por computador", "a quarta não abre, e o computador ao lado tem as três dele")
def _():
    servidores.abrir("tcp", 7001)
    no.aplica(conf(rules=[{**LAN, "max_conn_per_source": 3}]))
    a, b = abre_varias("pc", 4, 7001, src="192.168.50.13"), abre_varias("pc2", 3, 7001)
    ok = [isinstance(c, Conexao) for c in a + b]
    [c.fecha() for c in a + b if isinstance(c, Conexao)]
    return [] if ok == [True] * 3 + [False] + [True] * 3 else [f"abriram: {ok}"]


@caso("RG", "Limite de conexões depois que as antigas fecham", "a vaga é liberada e a nova abre")
def _():
    servidores.abrir("tcp", 7002)
    no.aplica(conf(rules=[{**LAN, "max_conn_per_source": 2}]))
    full = abre_varias("pc", 3, 7002, src="192.168.50.14")
    if [isinstance(c, Conexao) for c in full] != [True, True, False]:
        return ["o limite não valeu"]
    full[0].fecha(), full[1].fecha()
    time.sleep(0.5)
    again = abre_varias("pc", 1, 7002, src="192.168.50.14")[0]
    ok = isinstance(again, Conexao)
    if ok:
        again.fecha()
    return [] if ok else ["continuou barrado"]


@caso("RG", "Regra que rejeita acima de 2 conexões, com liberação embaixo", "até 2 passam, a terceira é recusada na hora")
def _():
    servidores.abrir("tcp", 7003)
    no.aplica(conf(rules=[{"action": "reject", **tcp("7003"), "max_conn_per_source": 2}, SAIDA]))
    got = abre_varias("pc", 3, 7003, src="192.168.50.12")
    ok = [isinstance(c, Conexao) for c in got] == [True, True, False] and isinstance(got[2], ConnectionRefusedError)
    [c.fecha() for c in got if isinstance(c, Conexao)]
    return [] if ok else [str(got)]


@caso("RG", "Limite de conexões numa porta só", "o limite não conta as conexões das outras portas")
def _():
    servidores.abrir("tcp", 7004), servidores.abrir("tcp", 7005)
    no.aplica(conf(rules=[{**tcp("7004"), "max_conn_per_source": 1}, SAIDA]))
    others = abre_varias("pc", 4, 7005, src="192.168.50.77")
    mine = abre_varias("pc", 2, 7004, src="192.168.50.77")
    ok = [isinstance(c, Conexao) for c in others + mine]
    [c.fecha() for c in others + mine if isinstance(c, Conexao)]
    return [] if ok == [True] * 4 + [True, False] else [str(ok)]


# ---------- clock ----------
def agora(minutes=0, tz="America/Sao_Paulo"):
    return datetime.datetime.now(ZoneInfo(tz)) + datetime.timedelta(minutes=minutes)


def H(situacao, esperado, schedule, want, tz="America/Sao_Paulo", action="allow", days=None):
    """schedule: function that gives the period, worked out when the case runs."""
    def run():
        r = {**tcp("443"), "action": action, "schedule": schedule()}
        no.aplica(conf(rules=[r] + ([SAIDA] if action != "allow" else []), system={"timezone": tz}))
        return confere_todas({f"tcp pc>{X}:443": want, f"tcp pc>{X}:80": "abre" if action != "allow" else "barra"})
    Caso("RG", situacao, esperado, run)


def periodo(a, b, tz="America/Sao_Paulo", day=0):
    """From a to b minutes from now. The day is the one of the start."""
    s = agora(a, tz)
    return {"days": [(s.weekday() + day) % 7], "start": s.strftime("%H:%M"), "end": agora(b, tz).strftime("%H:%M")}


H("Horário que inclui agora", "a liberação vale", lambda: periodo(-10, 10), "abre")
H("Horário que terminou há 2 minutos", "a liberação já não vale", lambda: periodo(-60, -2), "barra")
H("Horário que começa daqui a 5 minutos", "a liberação ainda não vale", lambda: periodo(5, 60), "barra")
H("Horário certo no dia errado", "não vale hoje", lambda: periodo(-10, 10, day=2), "barra")
H("Dia inteiro só hoje", "vale", lambda: {"days": [agora().weekday()]}, "abre")
H("Todos os dias menos hoje", "não vale", lambda: {"days": [d for d in range(7) if d != agora().weekday()]}, "barra")
H("Período que começou ontem e atravessa a meia-noite até agora", "vale pelo dia em que começou",
  lambda: {"days": [(agora().weekday() - 1) % 7], "start": (agora() + datetime.timedelta(minutes=30)).strftime("%H:%M"), "end": agora(10).strftime("%H:%M")}, "abre")
H("Período que atravessa a meia-noite, mas começaria só hoje mais tarde", "ainda não vale",
  lambda: {"days": [agora().weekday()], "start": agora(30).strftime("%H:%M"), "end": agora(10).strftime("%H:%M")}, "barra" )
H("Escritório em Manaus, com outro fuso", "o horário é o do escritório, não o de Brasília", lambda: periodo(-10, 10, "America/Manaus"), "abre", tz="America/Manaus")
H("Escritório em Manaus com o horário escrito como se fosse Brasília", "não vale, porque lá é uma hora a menos", lambda: periodo(-10, 10), "barra", tz="America/Manaus")
H("Fuso com meia hora (Índia)", "a conta do horário continua certa", lambda: periodo(-5, 5, "Asia/Kolkata"), "abre", tz="Asia/Kolkata")
H("Fuso do outro lado do mundo, com outro dia da semana", "vale o dia de lá", lambda: periodo(-10, 10, "Pacific/Kiritimati"), "abre", tz="Pacific/Kiritimati")
H("Bloqueio só no horário de trabalho, agora dentro dele", "bloqueia, e o resto continua", lambda: periodo(-10, 10), "barra", action="drop")
H("Bloqueio só no horário de trabalho, agora fora dele", "não bloqueia", lambda: periodo(-60, -2), "abre", action="drop")


# ---------- records and counters ----------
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
        got = registros(1.3, lambda: [sonda(p) for p in probes])
        return [f"faltou {w!r} em {got}" for w in want if w not in got] + [f"apareceu {w!r}" for w in never if w in got]
    Caso("RG", situacao, esperado, run)


def prepara_portas(probes):
    import mundo
    mundo.prepara(probes)


LOG("Regra que libera, com registro ligado", "a passagem é registrada com o nome da regra", conf(rules=[{**tcp("80"), "id": "web", "log": True}]), [f"tcp pc>{X}:80"], ["argos:web:allow "])
LOG("Regra que bloqueia, com registro ligado", "o bloqueio é registrado uma vez, e não como bloqueio geral",
    conf(rules=[{**tcp("80"), "id": "web", "action": "drop", "log": True}]), [f"tcp pc>{X}:80"], ["argos:web:drop "], ["argos:default:drop "])
LOG("Regra que rejeita, com registro ligado", "o registro diz que foi rejeitado", conf(rules=[{**tcp("80"), "id": "web", "action": "reject", "log": True}]), [f"tcp pc>{X}:80"], ["argos:web:reject "])
LOG("Tráfego que nenhuma regra libera", "aparece nos registros como bloqueio geral", conf(rules=[]), [f"tcp pc>{X}:80"], ["argos:default:drop "])
LOG("Registro do bloqueio geral desligado", "nada é registrado", conf(rules=[], fw={"log_default_drop": False}), [f"tcp pc>{X}:80"], [], ["argos:default:drop "])
LOG("Regra sem registro ligado", "passa sem registrar", conf(rules=[{**tcp("80"), "id": "web"}]), [f"tcp pc>{X}:80"], [], ["argos:web:allow "])
LOG("Varredura vinda da internet", "fica registrada mesmo sem regra nenhuma", conf(), [f"udp net>{W1}:161", f"tcp net>{W1}:23"], ["argos:default:drop "])


@caso("RG", "Contador de uma regra", "sobe quando ela é usada e não quando outra é")
def _():
    no.aplica(conf(rules=[{**tcp("80"), "id": "web"}, {**tcp("81"), "id": "outra"}, {**tcp("82"), "id": "parada", "enabled": False}]))
    confere_todas({f"tcp pc>{X}:80": "abre"})
    c = no.pede("counters")
    return [] if c["web"]["packets"] > 0 and c["outra"]["packets"] == 0 and "parada" not in c else [str(c)]


@caso("RG", "Contador do bloqueio geral", "conta o que foi barrado, vindo de dentro e da internet")
def _():
    no.aplica(conf(rules=[]))
    a = no.pede("counters")["default"]["packets"]
    confere_todas({f"udp pc>{X}:900": "barra"})
    b = no.pede("counters")["default"]["packets"]
    confere_todas({f"udp net>{W1}:900": "barra"})
    c = no.pede("counters")["default"]["packets"]
    return [] if a < b < c else [f"{a}, {b}, {c}"]


# ---------- refused before doing harm ----------
def NAO(situacao, doc, words, area="RG"):
    def run():
        no.aplica(conf())
        rev = no.estado()["revision"]
        out = no.pede("apply", doc=doc() if callable(doc) else doc)
        text = "; ".join(out["errors"])
        return ([] if words in text else [f"mensagem: {text or 'aceita'}"]) + ([] if no.estado()["revision"] == rev else ["a revisão mudou"]) \
            + confere_todas({f"tcp pc>{X}:80": "abre"})
    Caso(area, situacao, f"é recusado com explicação (\"{words}\") e nada muda na rede", run)


NAO("Faixa de portas invertida (100-50)", conf(rules=[tcp("100-50")]), "porta inválida")
NAO("Porta 0", conf(rules=[tcp("0")]), "porta inválida")
NAO("Porta em regra de ping", conf(rules=[{**LAN, "protocol": "icmp", "destination": {"ports": ["80"]}}]), "portas exigem o protocolo")
NAO("Regra de entrada com link escolhido", conf(rules=[{"direction": "input", "gateway": "g1"}]), "só valem em regras de passagem")
NAO("Regra apontando para interface que não existe", conf(rules=[{"interfaces": ["wifi"]}]), "não existe")
NAO("Regra apontando para link que não existe", conf(rules=[{**LAN, "gateway": "g9"}]), "não existe")
NAO("Grupo de portas usado como endereço", conf(rules=[usa("p")], fw={"aliases": [{"id": "p", "kind": "port", "values": ["80"]}]}), "não existe")
NAO("Duas regras com o mesmo identificador", conf(rules=[{**tcp("80"), "id": "x"}, {**tcp("81"), "id": "x"}]), "id repetido (regra)")
NAO("Máscara impossível (/33)", conf(rules=[de("192.168.50.0/33")]), "valor inválido")
NAO("Hora impossível (25:00)", conf(rules=[{**tcp("80"), "schedule": {"start": "25:00"}}]), "formato inválido")
NAO("Horário sem nenhum dia", conf(rules=[{**tcp("80"), "schedule": {"days": []}}]), "ao menos 1")
NAO("Fuso horário inventado numa regra com horário", conf(rules=[{**tcp("80"), "schedule": {}}], system={"timezone": "Brasil/Peruibe"}), "fuso horário desconhecido")
NAO("Protocolo 256", conf(rules=[{**LAN, "protocol": "256"}]), "protocolo inválido")
NAO("Porta do painel igual à do SSH", conf(system={"ssh_port": 8443}), "já é usada por outro serviço")


# ---------- a block reaches what is already open (complaint R01) ----------
def corta(situacao, esperado, before, after, cut, port=5500, src="192.168.50.10", ns="pc", dest=X, others=(), espera=3, area="RG", reclamacao="R01"):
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
    Caso(area, f"{situacao} ({reclamacao})" if reclamacao else situacao, esperado, run)


BLOQ = {**LAN, "action": "drop", "protocol": "tcp"}
OUTRAS = [("pc", X, 5501, "192.168.50.10"), ("pc2", X, 5500, None)]
UM = {**BLOQ, "source": {"addresses": ["192.168.50.10"]}, "destination": {"ports": ["5500"]}}
corta("Bloqueio novo com a conexão já aberta", "ela cai, e as de outra porta e de outro computador continuam", conf(), conf(rules=[UM, SAIDA]), True, others=OUTRAS)
corta("Bloqueio novo que rejeita, com a conexão já aberta", "ela cai e as outras continuam", conf(), conf(rules=[{**UM, "action": "reject"}, SAIDA]), True, others=OUTRAS)
corta("Bloqueio de um servidor da internet com conexão aberta nele", "cai só a dele", conf(), conf(rules=[{**para(X), "action": "drop"}, SAIDA]), True,
      others=[("pc", "8.8.4.4", 5500, "192.168.50.10")])
corta("Bloqueio novo colocado abaixo da liberação que já valia", "a conexão continua, porque a liberação vem antes", conf(), conf(rules=[SAIDA, UM]), False)
corta("Exceção acima de um bloqueio geral novo", "a conexão da exceção continua e a dos outros cai", conf(), conf(rules=[{**UM, "action": "allow"}, {**BLOQ}, SAIDA]), False)
corta("Regra de bloqueio desativada ao ser criada", "nada cai", conf(), conf(rules=[{**UM, "enabled": False}, SAIDA]), False)
corta("Bloqueio que só vale acima de 5 conexões", "a conexão única continua", conf(), conf(rules=[{**UM, "max_conn_per_source": 5}, SAIDA]), False)
corta("Bloqueio novo por grupo de computadores", "cai a de quem está no grupo", conf(),
      conf(rules=[{**usa("g"), "action": "drop"}, SAIDA], fw={"aliases": [{"id": "g", "kind": "address", "values": ["192.168.50.10"]}]}), True, others=[("pc2", X, 5500, None)])
corta("Computador acrescentado a um grupo já bloqueado", "a conexão aberta dele cai", conf(rules=[{**usa("g"), "action": "drop"}, SAIDA], fw={"aliases": [GRUPO | {"id": "g"}]}),
      conf(rules=[{**usa("g"), "action": "drop"}, SAIDA], fw={"aliases": [{"id": "g", "kind": "address", "values": ["192.168.50.10"]}]}), True, others=[("pc2", X, 5500, None)])
corta("Bloqueio novo da rede local para a DMZ", "a conexão com o servidor da DMZ cai e a da internet continua", conf(), conf(rules=[{**LAN, "action": "drop", "out_interfaces": ["dmz"]}, SAIDA]), True,
      dest="192.168.60.10", others=[("pc", X, 5501, "192.168.50.10")])
corta("Bloqueio novo de um IP da internet que usa um redirecionamento", "a conexão dele cai e a de outro IP continua",
      conf(fw={"port_forwards": [{"id": "web", "interface": "wan1", "external_port": "5500", "target": "192.168.50.20"}]}),
      conf(rules=[{"action": "drop", "interfaces": ["wan1"], "source": {"addresses": ["177.10.0.5"]}}, SAIDA],
           fw={"port_forwards": [{"id": "web", "interface": "wan1", "external_port": "5500", "target": "192.168.50.20"}]}), True,
      ns="net", src="177.10.0.5", dest=W1, others=[("net", W1, 5500, "177.10.0.6")])
corta("Bloqueio novo em IPv6", "a conexão IPv6 cai e a IPv4 continua", conf(), conf(rules=[{**LAN, "action": "drop", "family": "ipv6"}, SAIDA]), True,
      dest="2600:9::9", src=None, others=[("pc", X, 5501, "192.168.50.10")])
corta("Bloqueio novo de quem está no SSH do firewall pela internet", "a sessão dele cai",
      conf(rules=[{"id": "ssh", "direction": "input", "interfaces": ["wan1"], "protocol": "tcp", "destination": {"ports": ["5522"]}}, SAIDA]),
      conf(rules=[{"direction": "input", "action": "drop", "source": {"addresses": ["177.10.0.5"]}},
                  {"id": "ssh", "direction": "input", "interfaces": ["wan1"], "protocol": "tcp", "destination": {"ports": ["5522"]}}, SAIDA]),
      True, port=5522, ns="net", src="177.10.0.5", dest=W1, others=[("net", W1, 5522, "177.10.0.6")])
corta("Bloqueio de entrada geral com o SSH aberto pela rede local", "a sessão de quem administra não cai", conf(), conf(rules=[{"direction": "input", "action": "drop"}, SAIDA]), False,
      port=22, dest="192.168.50.1")


@caso("RG", "Bloqueio novo durante uma chamada por UDP (R01)", "o que o computador manda e o que o outro lado manda param")
def _():
    no.aplica(conf())
    servidores.abrir("udp", 5560)
    with dentro("pc"):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    with s:
        s.settimeout(0.7)
        s.connect((X, 5560))
        s.send(b"oi"), s.recv(500)
        no.aplica(conf(rules=[{**LAN, "action": "drop", "protocol": "udp"}, SAIDA]))
        s.send(b"oi")
        try:
            s.recv(500)
            return ["a chamada continuou"]
        except TimeoutError:
            return []


@caso("RG", "Bloqueio retirado logo depois de cortar uma conexão (R01)", "a mesma conexão volta a passar")
def _():
    no.aplica(conf())
    servidores.abrir("tcp", 5561)
    c = conecta("pc", X, 5561)
    no.aplica(conf(rules=[{"action": "drop", **tcp("5561")}, SAIDA]))
    cut = not c.viva(1)
    no.aplica(conf())
    back = c.viva(8)
    c.fecha()
    return ([] if cut else ["não cortou"]) + ([] if back else ["não voltou"])


def vira(action):
    """A period that changes on the next minute: its start for a block, its end for a permission."""
    def run():
        servidores.abrir("tcp", 5562), servidores.abrir("tcp", 5563)
        if agora().second > 50:
            time.sleep(61 - agora().second)
        s = periodo(1, 30) if action == "drop" else periodo(-30, 0)
        no.pede("start")
        no.aplica(conf(rules=[{**tcp("5562"), "action": action, "schedule": s}] + ([SAIDA] if action == "drop" else [tcp("5563")])))
        c, other = conecta("pc", X, 5562), conecta("pc", X, 5563)
        bad = [] if c.viva() else ["não abriu antes do horário"]
        time.sleep(60 - agora().second + 0.5)
        end = time.monotonic() + 30
        while (alive := c.viva(2)) and time.monotonic() < end:
            time.sleep(1)
        bad += ["continuou aberta 30 s depois da virada"] if alive else []
        bad += [] if other.viva() else ["caiu também a conexão sem horário"]
        c.fecha(), other.fecha()
        return bad
    return run


Caso("RG", "Bloqueio por horário começa com um vídeo já aberto (R01)", "a conexão cai em até 30 s, e as outras continuam", vira("drop"))
Caso("RG", "Liberação por horário termina com a conexão ainda aberta (R01)", "a conexão cai em até 30 s, e as outras continuam", vira("allow"))


@caso("RG", "Gravar outra coisa com os contadores em uso (R08)", "os contadores das regras não zeram nem dobram")
def _():
    rules = [{**tcp("80"), "id": "web"}, SAIDA]
    no.aplica(conf(rules=rules))
    confere_todas({f"tcp pc>{X}:80": "abre"})
    time.sleep(0.3)
    a = no.pede("counters")["web"]
    no.aplica(conf(rules=[{"action": "drop", **tcp("81"), "id": "nova"}, *rules]))
    b = no.pede("counters")
    no.aplica(conf(rules=[{"action": "drop", **tcp("81"), "id": "nova"}, *rules], system={"site_name": "Outro"}))
    c = no.pede("counters")
    return [] if a["packets"] and a == b["web"] == c["web"] and b["nova"]["packets"] == 0 else [f"{a} {b['web']} {c['web']} {b['nova']}"]


@caso("RG", "20 gravações seguidas com ping e chamada em andamento (R03)", "nenhum pacote perdido e nenhuma espera acima de 100 ms")
def _():
    no.aplica(conf())
    servidores.abrir("udp", 5570)
    stop, late, sent = threading.Event(), [], [0]
    with dentro("pc"):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.connect((X, 5570)), s.settimeout(1)
    s.send(b"oi"), s.recv(500)

    def call():
        while not stop.is_set():
            t = time.monotonic()
            sent[0] += 1
            try:
                s.send(b"voz"), s.recv(500)
                took = time.monotonic() - t
            except TimeoutError:
                took = 9
            if took > 0.1:
                late.append(round(took * 1000))
            time.sleep(0.01)
    t = threading.Thread(target=call)
    t.start()
    for n in range(20):
        no.aplica(conf(rules=[{"action": "drop", **tcp(str(4000 + n))}, SAIDA]))
    stop.set(), t.join(), s.close()
    return ([] if sent[0] > 100 else [f"só {sent[0]} pacotes"]) + ([f"atrasos: {late}"] if late else [])
