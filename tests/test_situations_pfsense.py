"""Backups of pfSense as offices have them: with leftovers, odd values, duplicates and accents. All of it invented."""
import html
import json
from types import SimpleNamespace

import pytest
from situations import case, situations
from test_pfsense import ANY, CARP, LAN, SECRET, SYNC, WAN, alias, b64, backup, client, linked, nat, pems, rule, rules, run, said  # noqa: F401

from argos.engine import contradictions

FULL = "<range><from>192.0.2.100</from><to>192.0.2.200</to></range>"
NAME = "Balcão & Cia <1º> \"aspas\" 'simples' 🙂"


def lan_dhcp(more="", span=FULL):
    return f"<dhcpd><lan><enable/>{span}{more}</lan></dhcpd>"


def fixed(mac, ip, host=""):
    return f"<staticmap><mac>{mac}</mac><ipaddr>{ip}</ipaddr><hostname>{host}</hostname></staticmap>"


def link(more="", name="G1", gateway="dynamic", monitor="198.51.100.9"):
    return (f"<gateways><gateway_item><interface>wan</interface><gateway>{gateway}</gateway><name>{name}</name><monitor>{monitor}</monitor>{more}"
            "</gateway_item></gateways>")


def names(*hosts, more=""):
    return "<unbound><enable/>" + "".join(f"<hosts><host>{h}</host><domain>{d}</domain><ip>{ip}</ip></hosts>" for h, d, ip in hosts) + more + "</unbound>"


def squid(default="all", groups="", categories=""):
    return ("<installedpackages><squid><config><enable_squid>on</enable_squid></config></squid><squidguardgeneral><config><squidguard_enable>on</squidguard_enable>"
            f"</config></squidguardgeneral><squidguarddest>{categories}</squidguarddest><squidguarddefault><config><dest>{default}</dest></config></squidguarddefault>"
            f"<squidguardacl>{groups}</squidguardacl></installedpackages>")


def group(name, source, dest="all", more=""):
    return f"<config><name>{name}</name><source>{source}</source><dest>{dest}</dest>{more}</config>"


def ends(source="<any/>", target="<any/>"):
    return f"<source>{source}</source><destination>{target}</destination>"


A, B = "02:00:00:00:00:01", "02:00:00:00:00:02"
TRACK = dict(wan=WAN.replace("</wan>", "<ipaddrv6>dhcp6</ipaddrv6></wan>"), body="<dhcpdv6><lan><enable/></lan></dhcpdv6>",
             lan=LAN.replace("</lan>", "<ipaddrv6>track6</ipaddrv6><track6-interface>wan</track6-interface><track6-prefix-id>1ff</track6-prefix-id></lan>"))


# Each case: the parts of the file, what must be true of the result, what the report must say (piece, status)
@situations(
    "parts, true, says",
    case("P54: link com MTU de 1200", "o link vem, com o MTU padrão e aviso", dict(wan=WAN.replace("<ipaddr>", "<mtu>1200</mtu><ipaddr>")),
         lambda c: c.iface("wan").mtu is None and c.gateways, ("o MTU", "adapted")),
    case("P54: sub-rede IPv6 acima do limite", "a LAN vem, com aviso", TRACK, lambda c: c.iface("lan").ipv6_subnet == 0, ("sub-rede IPv6", "adapted")),
    case("P54: link com limite de perda de 3%", "o link vem, com o limite padrão", dict(body=link("<losshigh>3</losshigh>")), lambda c: c.gateways[0].id == "g1", ("limite de perda", "adapted")),
    case("P54: link com atraso de 20 segundos", "o link vem, com o limite padrão", dict(body=link("<latencyhigh>20000</latencyhigh>")), lambda c: c.gateways[0].id == "g1", ("limite de atraso", "adapted")),
    case("P54: link com três valores fora do limite", "o link vem, os três são citados", dict(body=link("<losshigh>1</losshigh><latencyhigh>1</latencyhigh><weight>9999</weight>")),
         lambda c: c.gateways[0].id == "g1", ("o limite de atraso, o limite de perda, o peso", "adapted")),
    case("P54: DHCP com empréstimo de 60 dias", "a faixa vem, com o tempo padrão", dict(body=lan_dhcp("<defaultleasetime>5184000</defaultleasetime>")), lambda c: c.dhcp[0].lease_minutes == 720, ("tempo de empréstimo", "adapted")),
    case("DHCP com empréstimo de um minuto", "a faixa vem", dict(body=lan_dhcp("<defaultleasetime>60</defaultleasetime>")), lambda c: c.dhcp, None),
    case("link sem endereço de teste", "ganha um e avisa", dict(body=link(monitor="")), lambda c: c.gateways[0].monitor == "1.1.1.1", ("não tinha um endereço de teste", "adapted")),
    case("link com teste desligado", "volta a ser testado, com aviso", dict(body=link("<monitor_disable/>")), lambda c: c.gateways[0].monitor, ("não tinha um endereço de teste", "adapted")),
    case("link desligado no pfSense", "vem desligado", dict(body=link("<disabled/>")), lambda c: not c.gateways[0].enabled, None),
    case("mesmo MAC em duas reservas", "vale a primeira, a outra é citada", dict(body=lan_dhcp(fixed(A, "192.0.2.10", "um") + fixed(A.upper(), "192.0.2.11", "dois"))),
         lambda c: [r.address for r in c.dhcp[0].reservations] == ["192.0.2.10"], ("reserva dois", "skipped")),
    case("mesmo IP em duas reservas", "vale a primeira, a outra é citada", dict(body=lan_dhcp(fixed(A, "192.0.2.10", "um") + fixed(B, "192.0.2.10", "dois"))),
         lambda c: [r.mac for r in c.dhcp[0].reservations] == [A], ("reserva dois", "skipped")),
    case("reserva com o IP do próprio firewall", "fica de fora, sem conflito de IP", dict(body=lan_dhcp(fixed(A, "192.0.2.2", "um"))), lambda c: not c.dhcp[0].reservations, ("do próprio firewall", "skipped")),
    case("reserva sem MAC", "fica de fora, as outras vêm", dict(body=lan_dhcp(fixed("", "192.0.2.10", "um") + fixed(B, "192.0.2.11"))), lambda c: len(c.dhcp[0].reservations) == 1, ("reserva um", "skipped")),
    case("reserva de outra rede", "fica de fora", dict(body=lan_dhcp(fixed(A, "198.51.100.9", "um"))), lambda c: not c.dhcp[0].reservations, ("sem um endereço desta rede", "skipped")),
    case("reserva dentro da faixa distribuída", "vem", dict(body=lan_dhcp(fixed(A, "192.0.2.150", "um"))), lambda c: c.dhcp[0].reservations, None),
    case("reserva com nome de máquina com acento e espaço", "o nome é ajustado", dict(body=lan_dhcp(fixed(A, "192.0.2.10", "Micro da Ana_1"))), lambda c: c.dhcp[0].reservations[0].hostname == "micro-da-ana-1", None),
    case("DHCP desligado no pfSense", "não vem ligado", dict(body=lan_dhcp().replace("<enable/>", "")), lambda c: not c.dhcp, None),
    case("DHCP com servidor de hora e lista de MACs", "as opções sem equivalente são citadas", dict(body=lan_dhcp("<ntpserver>192.0.2.5</ntpserver><mac_deny>02:00</mac_deny>")), lambda c: c.dhcp, ("mac_deny, ntpserver", "skipped")),
    case("DHCP com quatro servidores de DNS", "vêm todos", dict(body=lan_dhcp("".join(f"<dnsserver>192.0.2.{n}</dnsserver>" for n in range(5, 9)))), lambda c: len(c.dhcp[0].dns) == 4, None),
    case("computador em dois grupos do SquidGuard", "fica só no primeiro, como era", dict(body=squid(groups=group("um", "192.0.2.9") + group("dois", "192.0.2.9 192.0.2.10"))),
         lambda c: [p.clients for p in c.dns.policies][1:] == [["192.0.2.9"], ["192.0.2.10"]], ("Grupo dois: 192.0.2.9 já está", "adapted")),
    case("grupo cujos computadores já estão todos em outro", "não vem repetido", dict(body=squid(groups=group("um", "192.0.2.9") + group("dois", "192.0.2.9"))), lambda c: len(c.dns.policies) == 2, ("Grupo dois", "adapted")),
    case("computador num grupo ligado e noutro desligado", "os dois vêm como eram", dict(body=squid(groups=group("um", "192.0.2.9", more="<disabled>on</disabled>") + group("dois", "192.0.2.9"))),
         lambda c: [p.enabled for p in c.dns.policies][1:] == [False, True], None),
    case("grupo do filtro com horário", "vem valendo o tempo todo, com aviso", dict(body=squid(groups=group("um", "192.0.2.9", more="<time>almoco</time>"))), lambda c: len(c.dns.policies) == 2, ("vale o tempo todo", "adapted")),
    case("grupo do filtro por usuário", "fica de fora e é citado", dict(body=squid(groups=group("um", "'maria'"))), lambda c: len(c.dns.policies) == 1, ("a origem tem usuários", "skipped")),
    case("filtro com lista pronta que não está no arquivo", "citada para escolher outra", dict(body=squid("!blk_porn all")), lambda c: c.dns.policies, ("não está no arquivo", "skipped")),
    case("filtro só com o que é permitido (whitelist)", "continua fechado", dict(body=squid("!all")), lambda c: c.dns.policies[0].default_action == "deny", ("Só o que está liberado abre", "adapted")),
    case("Squid instalado e desligado", "o filtro não liga sozinho", dict(body=squid("!all").replace("<enable_squid>on", "<enable_squid>off")), lambda c: all(p.default_action != "deny" for p in c.dns.policies), ("estava desligado", "skipped")),
    case("horário que termina 24:00", "vira 23:59 e a regra vem", dict(body="<schedules><schedule><name>h</name><timerange><position>1</position><hour>22:00-24:00</hour></timerange></schedule></schedules>" + rules(rule("<sched>h</sched>"))),
         lambda c: c.firewall.rules[0].schedule.end == "23:59", None),
    case("horário com dois períodos no dia (P29)", "vira duas regras", dict(body="<schedules><schedule><name>h</name><timerange><position>1</position><hour>8:00-12:00</hour></timerange><timerange><position>1</position><hour>13:00-18:00</hour></timerange></schedule></schedules>"
         + rules(rule("<sched>h</sched>"))), lambda c: len(c.firewall.rules) == 2, None),
    case("horário por data do ano", "a regra fica de fora, nunca vira permanente", dict(body="<schedules><schedule><name>h</name><timerange><month>12</month><day>25</day><hour>8:00-12:00</hour></timerange></schedule></schedules>"
         + rules(rule("<sched>h</sched>"))), lambda c: not c.firewall.rules, ("o horário dela não foi convertido", "skipped")),
    case("grupos de IP que apontam um para o outro", "a volta é cortada, com aviso", dict(body="<aliases>" + alias("a1", "host", "b1 192.0.2.1") + alias("b1", "host", "a1 192.0.2.3") + "</aliases>"), lambda c: len(c.firewall.aliases) == 2, ("veio sem 1 item", "adapted")),
    case("grupo de IP vazio usado numa regra de bloqueio", "a regra não vira bloqueio de tudo", dict(body="<aliases>" + alias("vazio", "host", "") + "</aliases>" + rules(rule(kind="block", ends=ends("<address>vazio</address>")))),
         lambda c: all(r.source.address_aliases for r in c.firewall.rules), None),
    case("dois grupos cujos nomes só mudam no acento", "vêm os dois, sem se misturar", dict(body="<aliases>" + alias("Balcao", "host", "192.0.2.1") + alias("Balcão", "host", "192.0.2.3") + "</aliases>"),
         lambda c: len({a.id for a in c.firewall.aliases}) == 2, None),
    case("regra que usa um link apagado", "fica de fora, não sai por outro link", dict(body=link() + rules(rule("<gateway>SUMIU</gateway>"))), lambda c: not c.firewall.rules, ("o link SUMIU", "skipped")),
    case("regra que usa um grupo de IP apagado", "fica de fora", dict(body=rules(rule(ends=ends("<address>sumiu</address>")))), lambda c: not c.firewall.rules, ("não foi entendido", "skipped")),
    case("bloqueio que não pôde vir", "o relatório diz que era um bloqueio", dict(body=rules(rule(kind="block", ends=ends("<address>sumiu</address>")))), lambda c: not c.firewall.rules, ("Era um bloqueio: refaça à mão", "skipped")),
    case("regra só de IPv6 numa rede sem IPv6", "não faz falta, e diz isso", dict(body=rules(rule(ends=ends("<network>lan</network>")).replace("inet<", "inet6<"))), lambda c: not c.firewall.rules, ("não usa IPv6", "covered")),
    case("regra com limite de conexões por computador", "o limite vem", dict(body=rules(rule("<max-src-conn>50</max-src-conn>"))), lambda c: c.firewall.rules[0].max_conn_per_source == 50, None),
    case("regra desligada", "vem desligada", dict(body=rules(rule("<disabled/>"))), lambda c: not c.firewall.rules[0].enabled, None),
    case("duas regras com a mesma descrição", "vêm as duas, na ordem", dict(body=rules(rule(name="x"), rule(kind="block", name="x"))), lambda c: [r.action for r in c.firewall.rules] == ["allow", "drop"], None),
    case("regra sem descrição", "vem", dict(body=rules(rule(name=""))), lambda c: len(c.firewall.rules) == 1, None),
    case("regra de controle de banda (match)", "fica de fora e é citada", dict(body=rules(rule(kind="match"))), lambda c: not c.firewall.rules, ("controle de banda", "skipped")),
    case("redirecionamento para o próprio firewall", "fica de fora", dict(body=f"<nat>{nat(port='8443', target='192.0.2.2', inside='443')}</nat>"), lambda c: not c.firewall.port_forwards, ("serviço do próprio firewall", "skipped")),
    case("redirecionamento de uma faixa de portas", "a faixa vem", dict(body=f"<nat>{nat('pass', port='5000-5010', inside='5000')}</nat>"), lambda c: c.firewall.port_forwards[0].external_port == "5000-5010", None),
    case("dois redirecionamentos da mesma porta", "a importação não esconde: vêm os dois ou um é citado", dict(body=f"<nat>{nat('pass')}{nat('pass', target='192.0.2.51')}</nat>"), lambda c: 1 <= len(c.firewall.port_forwards) <= 2, None),
    case("nome interno repetido", "aceito", dict(body=names(("a", "x.lan", "192.0.2.7"), ("a", "x.lan", "192.0.2.8"))), lambda c: [r.value for r in c.dns.records] == ["192.0.2.7", "192.0.2.8"], None),
    case("P23: nome interno com sublinhado", "vem", dict(body=names(("_sip._tcp", "x.lan", "192.0.2.7"))), lambda c: c.dns.records[0].name == "_sip._tcp.x.lan", None),
    case("P54: nome interno inválido entre válidos", "só ele fica de fora", dict(body=names(("a b", "x.lan", "192.0.2.7"), ("ok", "x.lan", "192.0.2.8"))), lambda c: [r.name for r in c.dns.records] == ["ok.x.lan"], ("a b.x.lan", "skipped")),
    case("nome interno com IPv4 e IPv6", "vira dois registros", dict(body=names(("a", "x.lan", "192.0.2.7,2001:db8::7"))), lambda c: [r.type for r in c.dns.records] == ["A", "AAAA"], None),
    case("P01: domínio interno com dois servidores", "os dois vêm", dict(body=names(more="".join(f"<domainoverrides><domain>corp.lan</domain><ip>192.0.2.{n}</ip></domainoverrides>" for n in (5, 6)))),
         lambda c: c.dns.forward_zones[0].servers == ["192.0.2.5", "192.0.2.6"], None),
    case("domínio interno em outra porta", "fica de fora e é citado", dict(body=names(more="<domainoverrides><domain>corp.lan</domain><ip>192.0.2.5@5353</ip></domainoverrides>")), lambda c: not c.dns.forward_zones, ("usa outra porta", "skipped")),
    case("fuso horário inventado", "fica o do ARGOS, com aviso", dict(body="<system><timezone>Marte/Base</timezone></system>"), lambda c: c.system.timezone == "America/Sao_Paulo", ("fuso horário", "skipped")),
    case("rota para rede que passa pelo escritório vizinho", "sem próximo salto, é citada", dict(body="<staticroutes><route><network>10.9.0.0/16</network><gateway>X</gateway></route></staticroutes>"), lambda c: not c.static_routes, ("próximo salto", "skipped")),
    case("túneis IPsec e WireGuard", "citados para refazer", dict(body="<ipsec><phase1><a>1</a></phase1></ipsec><wireguard><t>1</t></wireguard>"), lambda c: c, ("Túneis IPsec", "skipped")),
)
def test_import(parts, true, says):
    cfg, notes = run(backup(**parts))
    assert true(cfg), cfg
    assert contradictions(cfg) == []                         # what arrives must also be accepted by the check before applying
    if says:
        assert said(notes, *says), notes


def in_rule(x):
    return dict(body=rules(rule(name=x))), lambda c: c.firewall.rules[0].description


@situations(
    "parts, get",
    case("P55: acento, &, <, aspas e emoji na descrição da regra", "iguais", *in_rule(html.escape(NAME))),
    case("P55: os mesmos caracteres no nome da interface", "iguais", dict(lan=LAN.replace(">LAN<", f">{html.escape(NAME)}<")), lambda c: c.iface("lan").description),
    case("P55: os mesmos caracteres na reserva de DHCP", "iguais", dict(body=lan_dhcp(fixed(A, "192.0.2.9", "x").replace("</staticmap>", f"<descr>{html.escape(NAME)}</descr></staticmap>"))), lambda c: c.dhcp[0].reservations[0].description),
    case("P55: descrição entre CDATA, como o pfSense grava", "igual", *in_rule(f"<![CDATA[{html.escape(NAME)}]]>")),
)
def test_characters(parts, get):
    assert get(run(backup(**parts))[0]) == NAME


@situations(
    "more",
    case("VPN que estava ligada no pfSense", "chega desligada", ""),
    case("VPN com login e senha", "chega desligada, com a senha guardada e fora do relatório", f"<auth_user>u</auth_user><auth_pass>{SECRET}</auth_pass>"),
)
def test_vpn_arrives_off(pems, more):  # noqa: F811
    cfg, notes = run(backup(client(pems, more=more)))
    assert [x.enabled for x in cfg.vpn.openvpn_links] == [False] and said(notes, "veio desligada", "adapted")
    assert SECRET not in json.dumps(notes) and (not more or cfg.vpn.openvpn_links[0].password == SECRET)


@situations(
    "kind",
    case("DDNS do No-IP ligado no pfSense", "chega desligado, a VM ou o ARGOS em teste não toma o nome do cliente", "noip"),
    case("DDNS do Cloudflare", "chega desligado e avisa do token", "cloudflare"),
    case("DDNS do DuckDNS", "chega desligado", "duckdns"),
)
def test_ddns_arrives_off(kind):
    name = "casa.duckdns.org" if kind == "duckdns" else "casa.example.org"
    cfg, notes = run(backup(f"<dyndnses><dyndns><enable/><type>{kind}</type><host>{name}</host><username>u</username><password>{SECRET}</password>"
                            "<interface>wan</interface></dyndns></dyndnses>"))
    assert [d.enabled for d in cfg.services.ddns] == [False] and said(notes, "veio desligado", "adapted") and SECRET not in json.dumps(notes)


def test_every_part_is_counted():
    """P54: o relatório diz quantos itens de cada parte vieram iguais, e um por um os que mudaram ou ficaram de fora"""
    cfg, notes = run(backup(rules(rule(name="a"), rule(name="b"), rule(kind="match", name="c")) + names(("n", "x.lan", "192.0.2.7")) + lan_dhcp(fixed(A, "192.0.2.10", "um"))))
    whole = {n["section"]: n["text"] for n in notes if n["status"] == "imported"}
    assert whole["Regras"].startswith("2: a [LAN], b [LAN]") and whole["Interfaces"].startswith("2: ") and whole["DHCP"].startswith("2: ")
    assert len(said(notes, "c [LAN]", "skipped")) == 1


def test_same_file_twice():
    """importar o mesmo arquivo duas vezes dá a mesma configuração, sem duplicar nada"""
    xml = backup(CARP + rules(rule(name="a"), linked()) + f"<nat>{nat()}</nat>", SYNC)
    one, two = run(xml)[0], run(xml)[0]
    assert one.firewall == two.firewall and one.interfaces == two.interfaces
