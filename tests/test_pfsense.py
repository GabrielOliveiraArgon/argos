"""The pfSense importer, over invented files only: every name, address and secret here is made up."""
import base64
import json
import re
import subprocess
from types import SimpleNamespace

import pytest

from argos import api, pfsense
from argos.auth import unseal
from argos.model import Config
from argos.modules import dhcp, dns, firewall, vpn
from argos.pfsense import Import, Refused, convert, merge
from test_api import X, ready, s, sync_router, writable  # noqa: F401  (fixtures)
from test_core import PW

SECRET = "segredo-inventado-123"


def b64(text):
    return base64.b64encode(text.encode()).decode()


@pytest.fixture(scope="module")
def pems():
    ca = vpn.openvpn_authority()
    cert, key = vpn.issue("cliente", "client", ca["ca_cert"], ca["ca_key"])
    return ca["ca_cert"], cert, key


WAN = "<wan><enable/><if>em0</if><descr>LINK A</descr><ipaddr>dhcp</ipaddr></wan>"
LAN = "<lan><enable/><if>em1</if><descr>LAN</descr><ipaddr>192.0.2.2</ipaddr><subnet>24</subnet></lan>"
ANY = "<source><any/></source><destination><any/></destination>"


def backup(body="", interfaces="", wan=WAN, lan=LAN):
    return f'<?xml version="1.0"?><pfsense><version>23.3</version><interfaces>{wan}{lan}{interfaces}</interfaces>{body}</pfsense>'.encode()


def rule(what="", kind="pass", interface="lan", ends=ANY, name="r"):
    return f"<rule><type>{kind}</type><interface>{interface}</interface><ipprotocol>inet</ipprotocol><descr>{name}</descr>{what}{ends}</rule>"


def rules(*r, more=""):
    return f"{more}<filter>{''.join(r)}</filter>"


def run(xml, **kw):
    """The document always loads, and the real modules can always write their files from it."""
    doc, notes = convert(xml, **kw)
    cfg = Config.parse_obj(doc)
    for module in (firewall, dns, dhcp):
        module.module.render(cfg, kw.get("node", "a"))
    assert {n["status"] for n in notes} <= {"imported", "adapted", "skipped", "covered"}
    return cfg, notes


def said(notes, piece, status=None):
    return [n["text"] for n in notes if piece in n["text"] and status in (None, n["status"])]


# ---------- hostile files ----------
@pytest.mark.parametrize("xml, why", [
    (b'<!DOCTYPE pfsense [<!ENTITY x SYSTEM "file:///etc/passwd">]><pfsense><a>&x;</a></pfsense>', "DOCTYPE"),
    (b'<!DOCTYPE p [<!ENTITY a "ha"><!ENTITY b "&a;&a;">]><pfsense>&b;</pfsense>', "DOCTYPE"),
    ('<?xml version="1.0" encoding="utf-16"?><!DOCTYPE p [<!ENTITY a "h">]><pfsense>&a;</pfsense>'.encode("utf-16"), "DOCTYPE"),
    (b"<pfsense>&x;</pfsense>", "XML válido"),
    (b"<pfsense>" + b"<a>" * 100 + b"</a>" * 100 + b"</pfsense>", "itens demais"),
    (b"<pfsense>" + b"<a/>" * (pfsense.MAX_ELEMENTS + 1) + b"</pfsense>", "itens demais"),
    (b"x" * (pfsense.MAX_BYTES + 1), "10 MB"),
    (b"---- BEGIN config.xml ----\nabc", "protegido por senha"),
    (b'{"format": "argos-backup-1", "salt": ""}', "Envie em Sistema, Backup"),
    (b"<opnsense/>", "backup completo"),
    (b"<pfsense><a></pfsense>", "cortado"),
    (b"", "XML válido"),
])
def test_refuses_the_file(xml, why):
    with pytest.raises(Refused, match=why):
        convert(xml)


def test_almost_empty_file():
    run(b"<pfsense/>")


def test_the_format_of_another_version_is_said():
    assert not said(run(backup())[1], "O formato dele")
    assert said(run(backup().replace(b"23.3", b"24.0"))[1], "O formato dele é o 24.0", "adapted")


def test_quoted_text_is_escaped_only_once():
    xml = (b"<pfsense><a><![CDATA[Jos&eacute; &amp; Cia]]> x</a><b>&amp;eacute;</b><c><![CDATA[&amp;lt;]]><![CDATA[<d>]]></c></pfsense>")
    assert [e.text for e in pfsense.parse(xml)] == ["Jos\u00e9 & Cia x", "&eacute;", "&lt;<d>"]


@pytest.mark.parametrize("sent", [backup().decode(), "---- BEGIN config.xml ----\nabc"])
def test_pfsense_file_on_the_restore_screen(sent):
    with pytest.raises(ValueError, match="Trazer do pfSense"):
        unseal(sent, "qualquer senha")


def test_hostile_text_never_breaks_the_document():
    evil = "a\nb\"; } flush ruleset #"
    cfg, _ = run(backup(rules(rule(name=evil), more=f"<aliases><alias><name>{evil}</name><type>host</type><address>192.0.2.9</address>"
                                                   f"<descr>{evil}</descr></alias></aliases>")))
    assert re.fullmatch(r"[a-z0-9_]+", cfg.firewall.rules[0].id) and "\n" not in cfg.firewall.rules[0].description
    assert "flush ruleset #" not in firewall.module.render(cfg, "a")[0].content


# ---------- network ----------
def test_cards_vlan_bond_pppoe():
    more = ("<opt1><enable/><if>em2.20</if><descr>Visitantes</descr><ipaddr>198.51.100.1</ipaddr><subnet>24</subnet></opt1>"
            "<opt2><enable/><if>pppoe1</if><descr>LINK B</descr><ipaddr>pppoe</ipaddr></opt2>"
            "<opt3><if>lagg0</if><descr>Grupo</descr></opt3><opt4><enable/><if>bridge0</if><descr>Ponte</descr></opt4>")
    body = ("<vlans><vlan><if>em2</if><tag>20</tag><vlanif>em2.20</vlanif></vlan></vlans>"
            "<laggs><lagg><laggif>lagg0</laggif><members>em4,em5</members></lagg></laggs>"
            f"<ppps><ppp><if>pppoe1</if><ports>em3</ports><username>u@example.org</username><password>{b64(SECRET)}</password></ppp></ppps>")
    done = pfsense.Import(backup(body, more), {"em0": "eth0", "em1": "eth1", "em2": "eth2", "em3": "eth3"})
    cfg = Config.parse_obj(done.doc)
    i = {x.id: x for x in cfg.interfaces}
    assert (i["opt1"].device, i["opt1"].vlan_parent, i["opt1"].vlan_id, i["opt1"].role) == ("eth2.20", "eth2", 20, "opt")
    assert (i["opt2"].device, i["opt2"].mode, i["opt2"].pppoe_password, i["opt2"].role) == ("eth3", "pppoe", SECRET, "wan")
    assert (i["opt3"].kind, i["opt3"].members, i["opt3"].enabled) == ("bond", ["em4", "em5"], False)
    assert "opt4" not in i and said(done.notes, "Ponte", "skipped")
    assert set(done.ports) == {"em0", "em1", "em2", "em3", "em4", "em5"}
    assert [(g.id, g.address, g.tier) for g in cfg.gateways] == [("linka_dhcp", "dhcp", 1), ("linkb_pppoe", "dhcp", 2)]
    assert SECRET not in json.dumps(done.notes)


def test_links_follow_the_default_group():
    more = "<opt1><enable/><if>em2</if><descr>B</descr><ipaddr>203.0.113.2</ipaddr><subnet>29</subnet><gateway>GB</gateway></opt1>"
    gws = ("<gateways><defaultgw4>Todos</defaultgw4><gateway_group><name>Todos</name><item>GB|1|address</item><item>GA|2|address</item></gateway_group>"
           "<gateway_item><interface>wan</interface><gateway>dynamic</gateway><name>GA</name></gateway_item>"
           "<gateway_item><interface>opt1</interface><gateway>203.0.113.1</gateway><name>GB</name><monitor>198.51.100.7</monitor></gateway_item>"
           "<gateway_item><interface>lan</interface><gateway>192.0.2.77</gateway><name>Interno</name></gateway_item></gateways>"
           "<staticroutes><route><network>198.51.100.0/25</network><gateway>Interno</gateway></route></staticroutes>")
    cfg, notes = run(backup(gws + rules(rule("<gateway>GA</gateway>"), rule("<gateway>Todos</gateway>"), rule("<gateway>Sumiu</gateway>", name="x")), more))
    assert {g.id: (g.tier, g.address) for g in cfg.gateways} == {"ga": (2, "dhcp"), "gb": (1, "203.0.113.1")}
    assert cfg.static_routes[0].via == "192.0.2.77"
    assert [r.gateway for r in cfg.firewall.rules] == ["ga", None] and said(notes, "Sumiu", "skipped")


def test_ipv6_only_where_the_office_really_had_it():
    wan = WAN.replace("</wan>", "<ipaddrv6>dhcp6</ipaddrv6></wan>")
    lan = LAN.replace("</lan>", "<ipaddrv6>track6</ipaddrv6><track6-interface>wan</track6-interface><track6-prefix-id>a</track6-prefix-id></lan>")
    r = rules("<rule><type>pass</type><interface>lan</interface><ipprotocol>inet6</ipprotocol><source><network>lan</network></source><destination><any/></destination></rule>")
    v6 = "<dhcpdv6><lan><ramode>{}</ramode></lan></dhcpdv6>"
    cfg, notes = run(backup(v6.format("disabled") + r, wan=wan, lan=lan))
    assert all(i.ipv6 == "none" and not i.ipv6_from for i in cfg.interfaces) and not cfg.firewall.rules and said(notes, "IPv6 automático", "covered")
    cfg, _ = run(backup(v6.format("assist") + r, wan=wan, lan=lan))
    assert [(i.ipv6, i.ipv6_from, i.ipv6_subnet) for i in cfg.interfaces] == [("auto", None, 0), ("none", "wan", 10)]
    assert cfg.firewall.rules[0].family == "ipv6" and not cfg.firewall.rules[0].source.addresses


SYNC = "<opt9><enable/><if>em9</if><descr>SYNC</descr><ipaddr>198.51.100.1</ipaddr><subnet>30</subnet></opt9>"
CARP = ("<virtualip><vip><mode>carp</mode><interface>lan</interface><vhid>7</vhid><uniqid>abc</uniqid><password>" + SECRET + "</password>"
        "<subnet>192.0.2.1</subnet><subnet_bits>24</subnet_bits></vip></virtualip>"
        "<hasync><pfsyncinterface>opt9</pfsyncinterface><pfsyncpeerip>198.51.100.2</pfsyncpeerip><password>" + SECRET + "</password></hasync>")


def test_pair():
    cfg, notes = run(backup(CARP, SYNC), peer={"lan": "192.0.2.3/24"})
    assert cfg.ha.enabled and cfg.ha.virtual_ips[0].vrid == 7 and cfg.ha.nodes["b"].sync_address == "198.51.100.2"
    assert cfg.iface("lan").addresses == {"a": ["192.0.2.2/24"], "b": ["192.0.2.3/24"]} and cfg.iface("opt9").role == "sync"
    assert SECRET not in json.dumps(notes) + cfg.json()
    for wrong in ("192.0.2.2/24", "198.51.100.9/24", "x"):
        with pytest.raises(Refused, match="outro firewall em LAN"):
            convert(backup(CARP, SYNC), peer={"lan": wrong})


def test_the_file_of_the_second_firewall_keeps_each_address_in_its_place():
    xml = backup(CARP.replace("<vhid>", "<advskew>100</advskew><vhid>"), SYNC)
    cfg, notes = run(xml, peer={"lan": "192.0.2.3/24"})
    assert cfg.iface("lan").addresses == {"a": ["192.0.2.3/24"], "b": ["192.0.2.2/24"]} and said(notes, "firewall reserva", "adapted")
    assert (cfg.ha.nodes["a"].sync_address, cfg.ha.nodes["b"].sync_address) == ("198.51.100.2", "198.51.100.1")
    assert run(xml, peer={"lan": "192.0.2.3/24"}, node="b")[0].iface("lan").addresses == cfg.iface("lan").addresses
    assert run(xml)[0].iface("lan").addresses == {"a": ["192.0.2.2/24", "192.0.2.1/24"]}


def test_a_working_pair_keeps_its_own_sync_addresses():
    current = run(backup(CARP, SYNC), peer={"lan": "192.0.2.3/24"})[0]
    doc, _ = convert(backup(CARP.replace("198.51.100", "203.0.113"), SYNC.replace("198.51.100", "203.0.113")), peer={"lan": "192.0.2.3/24"})
    merge(doc, current)
    cfg = Config.parse_obj(doc)
    assert cfg.iface("opt9").addresses == current.iface("opt9").addresses and cfg.ha.nodes == current.ha.nodes and cfg.ha.secret == current.ha.secret


def test_name_gateway_and_the_neighbour():
    more = ("<system><hostname>frw01-casa</hostname><domain>casa.example.org</domain></system><unbound><enable/></unbound>"
            "<dhcpd><lan><enable/><range><from>192.0.2.10</from><to>192.0.2.99</to></range><gateway>192.0.2.1</gateway></lan></dhcpd>")
    cfg, notes = run(backup(CARP + more, SYNC), peer={"lan": "192.0.2.3/24"})
    assert [n.name for n in cfg.ha.nodes.values()] == ["frw01-casa", "frw02-casa"] and said(notes, "frw01-casa", "imported")
    assert [(r.name, r.value) for r in cfg.dns.records] == [("frw01-casa.casa.example.org", "192.0.2.2"), ("frw02-casa.casa.example.org", "192.0.2.3")]
    assert cfg.dhcp[0].router == "192.0.2.1" == cfg.ha.virtual_ips[0].address.split("/")[0] and said(notes, "gateway dos computadores", "imported")
    assert Import(backup(CARP + more, SYNC)).suggest() == {"lan": "192.0.2.3/24"}          # .1 is the virtual one
    used = more.replace("</lan></dhcpd>", "<staticmap><mac>02:00:00:00:00:01</mac><ipaddr>192.0.2.3</ipaddr></staticmap></lan></dhcpd>")
    assert Import(backup(CARP + used, SYNC)).suggest() == {"lan": "192.0.2.4/24"}
    assert Import(backup(more)).suggest() == {}


def test_what_argos_already_does_is_not_listed_as_lost():
    packages = "".join(f"<package><name>{n}</name></package>" for n in ("Cron", "ntopng", "node_exporter", "pfBlockerNG", "outro"))
    jobs = "".join(f"<item><minute>1</minute><hour>2</hour><mday>*</mday><month>*</month><wday>*</wday><command>{c}</command></item>"
                   for c in ("/usr/bin/nice -n20 /etc/rc.dyndns.update", "/root/meu.sh " + SECRET))
    r6 = rule(name="seis").replace("inet<", "inet6<").replace("<source><any/></source>", "<source><network>lan</network></source>")
    cfg, notes = run(backup(f"<installedpackages>{packages}<pfblockerng/></installedpackages><cron>{jobs}</cron>" + rules(r6),
                            wan=WAN.replace("</wan>", "<blockpriv/></wan>")))
    assert all(said(notes, x, "covered") for x in ("Cron:", "ntopng:", "pfBlockerNG:", "seis [")) and said(notes, "outro:", "skipped")
    assert "node_exporter" in cfg.packages and said(notes, "servidores Prometheus", "adapted") and cfg.iface("wan").block_private
    assert len(said(notes, "tarefa criada à mão")) == 1 and said(notes, "/root/meu.sh", "skipped") and SECRET not in json.dumps(notes)
    _, notes = run(backup("<installedpackages><package><name>pfBlockerNG</name></package><pfblockerng><config><a>1</a></config></pfblockerng></installedpackages>"))
    assert said(notes, "pfBlockerNG: escolha", "skipped")


def test_one_firewall_keeps_the_address_the_office_uses():
    cfg, notes = run(backup(CARP, SYNC))
    assert not cfg.ha.enabled and cfg.iface("lan").addresses == {"a": ["192.0.2.2/24", "192.0.2.1/24"]}
    assert said(notes, "informe o endereço do outro firewall em LAN", "adapted")


def test_mac_and_bond_modes():
    lagg = "<lagg><laggif>{}</laggif><members>{}</members><proto>{}</proto></lagg>"
    body = ("<laggs>" + lagg.format("lagg0", "em4,em5", "lacp") + lagg.format("lagg1", "em6,em7", "loadbalance") + lagg.format("lagg2", "em8", "failover")
            + "</laggs><vlans><vlan><if>lagg0</if><tag>30</tag><vlanif>lagg0.30</vlanif></vlan><vlan><if>lagg0</if><tag>31</tag><vlanif>lagg0.31</vlanif></vlan></vlans>")
    more = "".join(f"<opt{n}><enable/><if>{d}</if><descr>O{n}</descr><spoofmac>{mac}</spoofmac></opt{n}>" for n, d, mac in (
        (1, "lagg0.30", "02:00:00:00:00:0a"), (2, "lagg0.31", ""), (3, "lagg1", "03:00:00:00:00:01"), (4, "lagg2", "")))
    cfg, notes = run(backup(body, more, wan=WAN.replace("</wan>", "<spoofmac>02:00:00:00:00:AA</spoofmac></wan>")))
    i = {x.device: x for x in cfg.interfaces}
    assert i["em0"].mac_address == {"a": "02:00:00:00:00:aa"} and said(notes, "LINK A: o MAC trocado veio", "adapted")
    assert not i["lagg0.30"].mac_address and said(notes, "uma VLAN usa o MAC", "skipped") and not i["lagg1"].mac_address and said(notes, "que não é válido")
    assert (i["lagg0"].bond_mode, i["lagg0"].members, i["lagg0"].enabled) == ("802.3ad", ["em4", "em5"], True)       # only VLANs used it
    assert i["lagg1"].bond_mode == "balance-xor" and i["lagg2"].bond_mode == "active-backup" and len(said(notes, "O switch precisa")) == 2


# ---------- cards that this computer does not have ----------
def big(pems):
    more = ("<opt1><enable/><if>em2</if><descr>B</descr><ipaddr>dhcp</ipaddr></opt1>"
            "<opt2><enable/><if>em3.20</if><descr>Visitas</descr><ipaddr>198.51.100.129</ipaddr><subnet>25</subnet></opt2>"
            "<opt3><enable/><if>lagg0</if><descr>Grupo</descr><ipaddr>203.0.113.1</ipaddr><subnet>24</subnet></opt3>" + SYNC)
    wan = WAN.replace("</wan>", "<ipaddrv6>dhcp6</ipaddrv6></wan>")
    lan = LAN.replace("</lan>", "<ipaddrv6>track6</ipaddrv6><track6-interface>wan</track6-interface></lan>")
    ddns = "".join(f"<dyndns><enable/><type>noip</type><host>{h}.example.org</host><username>u</username><password>x</password>"
                   f"<interface>{i}</interface></dyndns>" for h, i in (("um", "wan"), ("dois", "opt1")))
    gws = "".join(f"<gateway_item><interface>{i}</interface><gateway>{a}</gateway><name>{n}</name></gateway_item>"
                  for i, a, n in (("wan", "dynamic", "GA"), ("opt1", "dynamic", "GB"), ("opt2", "198.51.100.200", "GV")))
    to = "<source><any/></source><destination><network>{}</network></destination>"
    body = (CARP + "<vlans><vlan><if>em3</if><tag>20</tag><vlanif>em3.20</vlanif></vlan></vlans><laggs><lagg><laggif>lagg0</laggif><members>em4,em5</members></lagg></laggs>"
            f"<gateways>{gws}</gateways><dyndnses>{ddns}</dyndnses><dhcpdv6><lan><ramode>assist</ramode></lan></dhcpdv6>"
            "<staticroutes><route><network>10.9.0.0/16</network><gateway>GV</gateway></route></staticroutes>"
            "<ifgroups><ifgroupentry><ifname>Todas</ifname><members>lan opt2 opt3</members></ifgroupentry></ifgroups>"
            "<dhcpd><opt2><enable/><range><from>198.51.100.140</from><to>198.51.100.150</to></range></opt2></dhcpd>"
            f"<nat>{nat()}{nat(port='90', target='198.51.100.180')}{nat(port='91', interface='opt1')}<outbound><mode>hybrid</mode><rule><interface>opt1</interface>"
            "<source><network>192.0.2.0/24</network></source><destination><any/></destination><descr>saida</descr></rule></outbound>"
            "<onetoone><interface>wan</interface><external>203.0.113.200</external><source><address>198.51.100.181</address></source><destination><any/></destination></onetoone></nat>"
            + client(pems).replace("<interface>wan<", "<interface>opt1<")
            + rules(linked(), rule(interface="opt2", name="visitas"), rule("<gateway>GB</gateway>", name="pelo b"), rule(kind="block", name="para visitas", ends=to.format("opt2")),
                    rule(kind="block", interface="Todas", name="grupo"), rule("<floating>yes</floating><quick>yes</quick>", kind="block", interface="lan,opt2", name="varias")))
    return backup(body, more, wan=wan, lan=lan)


def test_unused_card_takes_what_depends_on_it(pems):
    cfg, notes = run(big(pems), devices={"em3": "", "em5": ""})
    assert not cfg.dhcp and not cfg.static_routes and not cfg.firewall.one_to_one and {i.id for i in cfg.interfaces} == {"wan", "lan", "opt1", "opt3", "opt9"}
    assert cfg.iface("opt3").members == ["em4"] and [p.external_port for p in cfg.firewall.port_forwards] == ["8080", "91"]
    blocks = {r.id: r.interfaces for r in cfg.firewall.rules if r.action == "drop"}
    assert blocks["grupo"] == ["lan", "opt3"] and blocks["varias"] == ["lan"] and set(blocks) == {"grupo", "varias", "varias_2"}
    assert said(notes, "visitas [", "skipped") and said(notes, "Visitas: a placa dela não será usada", "skipped")
    cfg, notes = run(big(pems), devices={"em2": "", "em9": ""})
    assert not cfg.vpn.openvpn_links and [d.hostname for d in cfg.services.ddns] == ["um.example.org"] and [g.id for g in cfg.gateways] == ["ga"]
    assert not cfg.ha.enabled and said(notes, "a placa de SYNC não será usada", "adapted") and said(notes, "vpn_monitoramento: a placa de B", "skipped")
    assert "pelo_b" not in {r.id for r in cfg.firewall.rules} and [p.external_port for p in cfg.firewall.port_forwards] == ["8080", "90"]


def test_any_choice_of_cards_leaves_no_broken_reference(pems):
    xml, cards = big(pems), ["em0", "em2", "em3", "em4", "em5", "em9"]
    for n in range(1 << len(cards)):
        off = {c: "" for i, c in enumerate(cards) if n >> i & 1}
        if {"em0", "em2"} <= set(off):
            with pytest.raises(Refused, match="link de internet"):
                convert(xml, off)
        else:
            assert "em1" not in off and run(xml, devices=off)
    with pytest.raises(Refused, match="placa para LAN"):
        convert(xml, {"em1": ""})


# ---------- aliases and rules ----------
def alias(name, kind, address):
    return f"<alias><name>{name}</name><type>{kind}</type><address>{address}</address></alias>"


def test_aliases():
    a = (alias("Dentro", "host", "192.0.2.9 192.0.2.16-192.0.2.19"), alias("Fora", "network", "Dentro 198.51.100.0/24"),
         alias("Nomes", "host", "nome.example.org Dentro"), alias("Misto", "host", "outro.example.org Lista servidor 192.0.2.8"),
         alias("Portas", "port", "80 8000:8010"), alias("Volta", "host", "Volta 192.0.2.8"),
         "<alias><name>Lista</name><type>urltable</type><url>https://example.org/l.txt</url><updatefreq>2</updatefreq></alias>")
    cfg, notes = run(backup(f"<aliases>{''.join(a)}</aliases>"))
    got = {x.id: x for x in cfg.firewall.aliases}
    assert sorted(got["fora"].values) == ["192.0.2.16/30", "192.0.2.9", "198.51.100.0/24"] and got["portas"].values == ["80", "8000-8010"]
    assert got["volta"].values == ["192.0.2.8"] and (got["lista"].kind, got["lista"].update_hours) == ("url", 48)
    assert (got["nomes"].kind, set(got["nomes"].values)) == ("host", {"nome.example.org", "192.0.2.9", "192.0.2.16/30"})
    assert (got["misto"].kind, set(got["misto"].values)) == ("host", {"outro.example.org", "192.0.2.8"})
    assert said(notes, "Misto: veio sem 2 item(ns)", "adapted") and not said(notes, "nome.example.org")


def test_what_cannot_be_exact_closes():
    a = "<aliases>" + alias("Furado", "host", "192.0.2.9 nome_invalido") + "</aliases>"
    to = "<source><any/></source><destination><address>Furado</address>{}</destination>"
    cfg, notes = run(backup(rules(
        rule(name="menos", ends=to.format("<not/>")),                         # would open what the name used to protect
        rule(name="bloqueia", kind="block", ends=to.format("")),
        rule("<protocol>inventado</protocol>", name="estranho"), rule("<os>Linux</os>", name="so"), rule("<sched>nada</sched>", name="hora"),
        rule("<floating>yes</floating>", kind="block", name="frouxa"), rule(interface="opt5", name="sumida"),
        rule("<protocol>tcp</protocol>", interface="wan", name="painel", ends="<source><any/></source><destination><network>wanip</network><port>443</port></destination>"),
        rule("<protocol>icmp</protocol>", interface="wan", name="ping", ends="<source><any/></source><destination><network>(self)</network></destination>"),
        more=a)))
    assert [r.id for r in cfg.firewall.rules] == ["bloqueia"] and cfg.firewall.ping_wan
    for name in ("menos", "estranho", "so", "hora", "frouxa", "sumida", "painel"):
        assert said(notes, f"{name} [", "skipped"), name
    assert "Era um bloqueio" in said(notes, "frouxa")[0] and said(notes, "bloqueia menos do que antes")


def test_rules_keep_their_meaning_and_order():
    when = "<schedules><schedule><name>Expediente</name><timerange><position>1,5</position><hour>8:00-18:00</hour></timerange></schedule></schedules>"
    end = "<source><network>lan</network><not/></source><destination><address>198.51.100.4</address><port>80-90</port></destination>"
    cfg, _ = run(backup(rules(rule(name="tela"), rule("<protocol>tcp</protocol><sched>Expediente</sched><log/><disabled/>", kind="reject", name="um", ends=end),
                              rule("<floating>yes</floating><quick>yes</quick><direction>out</direction>", kind="block", interface="wan", name="sai"), more=when)))
    out, first, second = cfg.firewall.rules
    assert (out.id, out.action, out.out_interfaces, out.interfaces) == ("sai", "drop", ["wan"], []) and first.id == "tela"
    assert (second.action, second.enabled, second.log, second.source.invert) == ("reject", False, True, True)
    assert second.source.addresses == ["192.0.2.0/24"] and second.destination.ports == ["80-90"]
    assert (second.schedule.days, second.schedule.start, second.schedule.end) == ([0, 4], "08:00", "18:00")


# ---------- NAT ----------
def nat(link="n1", source="<any/>", port="8080", target="192.0.2.50", inside="80", more="", interface="wan"):
    return (f"<rule><source>{source}</source><destination><network>{interface}ip</network><port>{port}</port></destination><protocol>tcp</protocol>"
            f"<target>{target}</target><local-port>{inside}</local-port><interface>{interface}</interface><descr>pf</descr>"
            f"<associated-rule-id>{link}</associated-rule-id>{more}</rule>")


def linked(id_="n1", more=""):
    return rule(f"<associated-rule-id>{id_}</associated-rule-id><protocol>tcp</protocol>{more}", interface="wan", name="auto",
                ends="<source><any/></source><destination><address>192.0.2.50</address><port>80</port></destination>")


def test_port_forwards():
    a = "<aliases>" + alias("Site", "port", "80 443") + alias("Quem", "host", "198.51.100.9") + alias("Nome", "host", "x.example.org") + alias("Mistura", "host", "x.example.org 198.51.100.9") + "</aliases>"
    body = a + "<nat>" + "".join((
        nat(), nat(port="Site", inside="Site", source="<address>Quem</address>"), nat("n2", port="81"), nat("", port="82"),
        nat(port="83", source="<address>Nome</address>"), nat(port="84", target="192.0.2.2"), nat(port="86", source="<address>Mistura</address>"), nat(port="85", more="<disabled/>"),
        nat("pass", port="53", target="127.0.0.1", inside="53", interface="lan"))) + "</nat>"
    cfg, notes = run(backup(body + rules(linked(), linked("n2", "<disabled/>"))))
    got = {p.external_port: (p.target_port, p.source, p.enabled) for p in cfg.firewall.port_forwards}
    assert got == {"8080": (80, [], True), "443": (None, ["198.51.100.9"], True), "80": (None, ["198.51.100.9"], True), "81": (80, [], False),
                   "82": (80, [], False), "85": (80, [], False)}
    assert not cfg.firewall.rules                    # the forwards open the way by themselves
    assert said(notes, "porta 83", "skipped") and said(notes, "porta 84", "skipped") and said(notes, "mistura endereços e nomes", "skipped") and said(notes, "forçar o DNS", "adapted")


def test_protocols_without_ports():
    names = ("GRE", "esp", "ah", "igmp", "ospf", "sctp", "carp", "ipv6", "pim", "47", "200")
    fw = "<rule><source><any/></source><destination><network>wanip</network></destination><protocol>{}</protocol><target>192.0.2.50</target>" \
         "<interface>wan</interface><descr>{}</descr><associated-rule-id>{}</associated-rule-id></rule>"
    cfg, notes = run(backup("<nat>" + fw.format("gre", "pptp", "g1") + fw.format("ESP", "", "pass") + fw.format("ah", "assinado", "pass")
                            + fw.format("tcp", "sem porta", "pass") + "</nat>"
                            + rules(*(rule(f"<protocol>{n}</protocol>", name=n) for n in names),
                                    rule("<protocol>sctp</protocol>", name="porta", ends="<source><any/></source><destination><any/><port>5060</port></destination>"),
                                    linked("g1").replace("<protocol>tcp<", "<protocol>gre<").replace("<port>80</port>", ""),
                                    rule(kind="block", interface="wan", name="fim"))))
    assert [r.protocol for r in cfg.firewall.rules] == ["gre", "esp", "ah", "igmp", "ospf", "sctp", "vrrp", "41", "103", "gre", "200", "sctp", "gre", "any"]
    assert [(p.id, p.protocol, p.external_port, p.target_port, p.enabled) for p in cfg.firewall.port_forwards] == [
        ("pptp", "gre", None, None, True), ("porta_esp", "esp", None, None, True)]
    assert said(notes, "assinado [LINK A, AH]: só TCP, UDP, GRE e ESP", "skipped") and said(notes, "sem porta [LINK A, TCP]: a porta não foi entendida", "skipped")


def test_a_later_block_does_not_close_the_port_forward():
    cfg, _ = run(backup(f"<nat>{nat()}</nat>" + rules(linked(), rule(kind="block", interface="wan", name="fim"))))
    assert [(r.id, r.action) for r in cfg.firewall.rules] == [("auto", "allow"), ("fim", "drop")]


def test_outbound_and_one_to_one():
    out = ("<rule><interface>wan</interface><source><network>192.0.2.0/24</network></source><destination><any/></destination><target>203.0.113.9</target><descr>fixo</descr></rule>"
           "<rule><interface>wan</interface><source><network>192.0.2.0/24</network></source><destination><any/></destination><dstport>500</dstport><descr>ike</descr></rule>")
    one = "<onetoone><interface>wan</interface><external>203.0.113.8</external><source><address>192.0.2.8</address></source><destination><any/></destination></onetoone>"
    wide = one.replace("<address>192.0.2.8</address>", "<any/>")
    cfg, notes = run(backup(f"<nat><outbound><mode>hybrid</mode>{out}</outbound>{one}{wide}</nat>"))
    assert cfg.firewall.outbound_mode == "manual" and [(o.id, o.to) for o in cfg.firewall.outbound] == [("fixo", "203.0.113.9"), ("auto_wan", None)]
    assert [(o.external, o.internal) for o in cfg.firewall.one_to_one] == [("203.0.113.8", "192.0.2.8")] and said(notes, "ike", "skipped")


# ---------- sites, DHCP, DNS ----------
def test_restricted_sites():
    def cat(name, domains, more=""):
        return f"<config><name>{name}</name><domains>{domains}</domains>{more}</config>"
    body = ("<aliases>" + alias("Livres", "host", "192.0.2.10 192.0.2.2") + "</aliases>"
            "<unbound><enable/><dnssec/></unbound><installedpackages><package><name>squid3</name></package><package><name>nmap</name></package>"
            "<squid><config><enable_squid>on</enable_squid><defined_ip_proxy_off>Livres;192.0.2.11</defined_ip_proxy_off></config></squid>"
            f"<squidnac><config><whitelist>{b64('.extra.example.org')}</whitelist><unrestricted_hosts>{b64('192.0.2.12')}</unrestricted_hosts></config></squidnac>"
            "<squidguardgeneral><config><squidguard_enable>on</squidguard_enable></config></squidguardgeneral>"
            "<squidguarddest>" + cat("ruim", "golpe.example.net") + cat("bom", "example.org fab.de 198.51.100.5 a..b", "<expressions>.*/pasta/.*</expressions>")
            + cat("so_eles", "example.com") + cat("jogo", "", "<expressions>(cassino|bingo)</expressions>") + "</squidguarddest>"
            "<squidguarddefault><config><dest>!ruim !jogo bom !all</dest></config></squidguarddefault>"
            "<squidguardacl><config><name>Caixa</name><source>192.0.2.32/28</source><dest>so_eles !all</dest></config>"
            "<config><name>Pessoas</name><source>'maria'</source><dest>all</dest></config></squidguardacl></installedpackages>"
            "<dhcpd><lan><enable/><range><from>192.0.2.100</from><to>192.0.2.200</to></range><gateway>192.0.2.254</gateway><dnsserver>192.0.2.10</dnsserver>"
            "<staticmap><mac>02:00:00:00:00:01</mac><ipaddr>192.0.2.60</ipaddr><hostname>Micro_1</hostname></staticmap>"
            "<staticmap><mac>02:00:00:00:00:02</mac><hostname>solto</hostname></staticmap></lan></dhcpd>")
    cfg, notes = run(backup(body))
    p = {x.id: x for x in cfg.dns.policies}
    assert cfg.dns.danger_domains == ["golpe.example.net"] and cfg.dns.upstream_mode == "recursive"
    assert p["default"].blocked_patterns == ["(cassino|bingo)"] and not said(notes, "cassino", "skipped")
    assert p["default"].default_action == "deny" and p["default"].allowed_addresses == ["198.51.100.5"]
    assert set(p["default"].allowed_domains) == {"example.org", "fab.de", "extra.example.org"}
    assert not p["isentos"].filtering and set(p["isentos"].clients) == {"192.0.2.10", "192.0.2.2", "192.0.2.11", "192.0.2.12"}
    assert (p["caixa"].clients, p["caixa"].allowed_domains, p["caixa"].default_action) == (["192.0.2.32/28"], ["example.com"], "deny")
    assert "pessoas" not in p and said(notes, "Pessoas", "skipped") and said(notes, "pasta", "skipped") and said(notes, "a..b", "skipped")
    scope = cfg.dhcp[0]                              # another machine is the router: the DNS must still be ARGOS, or nothing opens
    assert (scope.router, scope.dns, [r.hostname for r in scope.reservations]) == ("192.0.2.254", ["192.0.2.2"], ["micro-1"])
    assert said(notes, "só o DNS do ARGOS", "adapted") and said(notes, "nmap", "covered") and not said(notes, "squid3")


def test_dns_names_and_servers():
    body = ("<system><dnsserver>198.51.100.53</dnsserver><dns1host>dns.example.org</dns1host><timezone>America/Bahia</timezone></system>"
            "<unbound><enable/><forwarding/><forward_tls_upstream/><hosts><host>srv</host><domain>example.org</domain><ip>192.0.2.9</ip>"
            "<aliases><item><host>www</host><domain>example.org</domain></item></aliases></hosts>"
            "<domainoverrides><domain>interno.example.org</domain><ip>192.0.2.10</ip></domainoverrides></unbound>")
    cfg, _ = run(backup(body))
    assert (cfg.dns.upstream_mode, cfg.dns.upstreams, cfg.dns.dnssec) == ("forward_tls", ["198.51.100.53@853#dns.example.org"], False)
    assert {r.name for r in cfg.dns.records} == {"srv.example.org", "www.example.org"}
    assert cfg.dns.forward_zones[0].servers == ["192.0.2.10"] and cfg.system.timezone == "America/Bahia"


def scope(more):
    return run(backup("<dhcpd><lan><enable/><range><from>192.0.2.100</from><to>192.0.2.200</to></range>" + more + "</lan></dhcpd>"))


def test_dhcp_options():
    def o(code, kind, value):
        return f"<item><number>{code}</number><type>{kind}</type><value>{value}</value></item>"
    cfg, notes = scope("<numberoptions>" + "".join((
        o(66, "text", b64('"tftp.example.org"')), o(150, "ip-address", "192.0.2.5 192.0.2.6"), o(2, "unsigned integer 32", b64("3600")), o(23, "unsigned integer 8", "64"),
        o(19, "boolean", b64("true")), o(43, "string", b64("01:04:c0")), o(6, "ip-address", "192.0.2.5"), o(66, "text", "abcd"), o(67, "text", "abcd"),
        o(160, "text", "a, b"), o("x", "text", "a"))) + "</numberoptions>")
    assert {x.code: (x.kind, x.value) for x in cfg.dhcp[0].options} == {
        66: ("text", "tftp.example.org"), 150: ("ip", "192.0.2.5,192.0.2.6"), 2: ("number", "3600"), 23: ("number", "64"), 19: ("number", "1"), 67: ("text", "abcd")}
    for code, status in ((43, "skipped"), (6, "skipped"), (160, "skipped"), (2, "adapted")):
        assert said(notes, f"opção {code} de LAN:", status), code
    assert said(notes, "opção 66 de LAN: repetida") and not said(notes, "opção 23 de LAN:")


def test_network_boot():
    files = "<nextserver>192.0.2.5</nextserver><filename>pxelinux.0</filename><filename64>efi/boot.efi</filename64><filename32arm>x</filename32arm>"
    cfg, notes = scope("<netboot/>" + files)
    assert (cfg.dhcp[0].boot_server, cfg.dhcp[0].boot_file, cfg.dhcp[0].boot_file_uefi) == ("192.0.2.5", "pxelinux.0", "efi/boot.efi") and said(notes, "ARM", "skipped")
    for wrong, why in ((files, "estava desligado"), ("<netboot/>" + files.replace("192.0.2.5", "nome"), "precisa do IP"), ("<netboot/><nextserver>192.0.2.5</nextserver>", "precisa do IP")):
        cfg, notes = scope(wrong)
        assert cfg.dhcp[0].boot_server is None and said(notes, why, "skipped")


def test_mx_and_inside_answers():
    custom = b64('server:\nprivate-domain: "casa.example.org"\nprivate-domain: example.net # nota\n#private-domain: fora.example.org\n')
    body = ("<system><webgui><nodnsrebindcheck/></webgui></system><unbound><enable/><hosts><domain>example.org</domain><mx>mail.example.org</mx><mxprio>5</mxprio></hosts>"
            "<custom_options>{}</custom_options></unbound>")
    cfg, notes = run(backup(body.format(custom)))
    assert [(r.name, r.type, r.value, r.priority) for r in cfg.dns.records] == [("example.org", "MX", "mail.example.org", 5)]
    assert cfg.dns.rebind_exceptions == ["casa.example.org", "example.net"] and cfg.dns.rebind_protection
    assert said(notes, "por segurança", "adapted") and not said(notes, "Opções personalizadas")
    assert said(run(backup(body.format(b64("server:\nverbosity: 2"))))[1], "Opções personalizadas", "skipped")


# ---------- VPN, DDNS, Nagios ----------
def client(pems, compression="", more=""):
    ca, cert, key = pems
    return (f"<ca><refid>c1</refid><crt>{b64(ca)}</crt></ca><cert><refid>c2</refid><crt>{b64(cert)}</crt><prv>{b64(key)}</prv></cert>"
            "<openvpn><openvpn-client><vpnid>1</vpnid><protocol>UDP4</protocol><dev_mode>tun</dev_mode><interface>wan</interface><mode>p2p_tls</mode>"
            "<server_addr>vpn.example.org</server_addr><server_port>5005</server_port><description>vpn_monitoramento</description><caref>c1</caref>"
            "<certref>c2</certref><digest>SHA256</digest><data_ciphers_fallback>AES-256-CBC</data_ciphers_fallback>"
            f"<allow_compression>yes</allow_compression><compression>{compression}</compression>{more}</openvpn-client></openvpn>")


@pytest.mark.parametrize("compression, lzo, warned", [("lzo", True, False), ("adaptive", True, False), ("", False, False), ("none", False, False), ("lz4-v2", False, True)])
def test_vpn_compression_comes_from_its_own_field(pems, compression, lzo, warned):
    cfg, notes = run(backup(client(pems, compression)))
    assert cfg.vpn.openvpn_links[0].legacy_lzo is lzo and bool(said(notes, "compressão")) is warned


def test_vpn_and_nagios(pems):
    body = client(pems, "lzo", f"<auth_user>u</auth_user><auth_pass>{SECRET}</auth_pass>") + rules(rule(interface="opt1", name="monitor")) + (
        "<installedpackages><nrpe><config><enabled>on</enabled><allowed_hosts>127.0.0.1,10.0.99.1</allowed_hosts>"
        "<row><name>check_load</name></row><row><name>check_wan_ip_em0</name></row><row><name>check_meu</name></row></config></nrpe></installedpackages>")
    cfg, notes = run(backup(body, "<opt1><enable/><if>ovpnc1</if><descr>VPN</descr></opt1>"), devices={"em0": "eth0", "em1": "eth1"})
    link = cfg.vpn.openvpn_links[0]
    assert not link.enabled and said(notes, "vpn_monitoramento: veio desligada", "adapted")
    assert (link.id, link.server, link.port, link.auth, link.fallback_cipher, link.gateway) == (
        "vpnmonitor", "vpn.example.org", 5005, "SHA256", "AES-256-CBC", "linka_dhcp")
    assert link.networks == ["10.0.99.1"] and cfg.firewall.rules[0].interfaces == ["vpn_vpnmonitor"]
    assert sorted(cfg.packages) == ["nrpe", "openvpn"] and cfg.services.nrpe_clients == ["10.0.99.1"]
    assert "check_meu" in said(notes, "que o ARGOS não tem")[0] and "check_wan_ip_em0 para check_wan_ip_eth0" in said(notes, "Troque no Nagios")[0]
    assert SECRET not in json.dumps(notes) and "BEGIN" not in json.dumps(notes)


def test_vpn_with_the_wrong_key_stays_out(pems):
    ca, cert, _ = pems
    another = vpn.openvpn_authority()
    _, other = vpn.issue("outro", "client", another["ca_cert"], another["ca_key"])
    cfg, notes = run(backup(client((ca, cert, other)) + rules(rule(interface="opt1")), "<opt1><enable/><if>ovpnc1</if><descr>VPN</descr></opt1>"))
    assert not cfg.vpn.openvpn_links and not cfg.firewall.rules and said(notes, "vpn_monitoramento", "skipped")


def test_ddns():
    def d(kind, more):
        return f"<dyndns><enable/><type>{kind}</type><username>u</username><password>{SECRET}</password><interface>wan</interface>{more}</dyndns>"
    cfg, notes = run(backup("<dyndnses>" + d("custom", "<updateurl>http://a@members.example.org/nic/update?hostname=casa.example.org</updateurl>")
                            + d("route53", "<host>outro.example.org</host>") + "</dyndnses>"))
    [x] = cfg.services.ddns
    assert (x.provider, x.hostname, x.server, x.token, x.gateway) == ("dyndns2", "casa.example.org", "members.example.org", SECRET, "linka_dhcp")
    assert not x.enabled and said(notes, "casa.example.org: veio desligado", "adapted")        # a test machine must not take the office's name
    assert said(notes, "outro.example.org", "skipped") and SECRET not in json.dumps(notes)


def test_nothing_is_left_out_in_silence():
    _, notes = run(backup("<captiveportal><z><enable/><t>1</t></z></captiveportal><novidade><a>1</a></novidade><shaper/>"
                          "<system><user><name>admin</name><bcrypt-hash>" + SECRET + "</bcrypt-hash></user></system>"))
    assert said(notes, "Portal de visitantes") and said(notes, "novidade") and not said(notes, "Controle de banda") and said(notes, "nunca são importados")
    assert SECRET not in json.dumps(notes)


def test_the_real_nft_accepts_the_rules():
    cfg, _ = run(backup(f"<nat>{nat()}</nat>" + rules(rule(name="a"), linked(), rule(kind="block", interface="wan", name="fim")) + CARP, SYNC))
    r = subprocess.run(["unshare", "-rn", "nft", "-c", "-f", "-"], input=firewall.module.render(cfg, "a")[0].content, capture_output=True, text=True)
    if "unshare" in r.stderr:
        pytest.skip("no user namespaces here")
    assert r.returncode == 0, r.stderr


# ---------- API ----------
def test_route(ready):  # noqa: F811
    app = api.create_app(ready.engine, ready.ctx, metrics=None, wizard=None, setup_cli=None, routers=(pfsense,),
                         sync=SimpleNamespace(router=sync_router, writable=writable))
    for c, name in ((ready.admin, "admin"), (ready.viewer, "ver"), (ready.anon, None)):
        c.app = c._transport.app = app
        if name:
            c.post("/api/login", json={"username": name, "password": PW}, headers=X)
    url, before = "/api/import/pfsense", ready.engine.current()[0]
    ppp = f"<ppps><ppp><if>pppoe0</if><ports>em0</ports><username>u</username><password>{b64(SECRET)}</password></ppp></ppps>"
    xml = backup(ppp, wan=WAN.replace("dhcp", "pppoe").replace("em0", "pppoe0")).decode()
    assert ready.viewer.post(url, json={"file": xml}).status_code == 403 and ready.anon.post(url, json={"file": xml}, headers=X).status_code == 401
    r = ready.admin.post(url, json={"file": xml})
    assert r.status_code == 200 and SECRET not in r.text and "__secret__" in r.text
    assert [p["name"] for p in r.json()["ports"]] == ["em0", "em1"] and [e["path"] for e in r.json()["errors"]] == ["devices.em0", "devices.em1"]
    assert ready.admin.post(url, json={"file": xml, "check": False}).status_code == 422
    send = {"file": xml, "devices": {"em0": "eth0", "em1": "eth1"}}
    assert ready.admin.post(url, json=send).json()["errors"] == [] and ready.engine.current()[0] == before
    assert ready.admin.post(url, json={**send, "check": False, "base_revision": before + 5}).status_code == 409
    r = ready.admin.post(url, json={**send, "check": False, "base_revision": before})
    assert r.status_code == 200 and r.json()["confirm_by"] and SECRET not in r.text
    ready.engine.confirm()
    cfg = ready.engine.current()[1]
    assert cfg.iface("wan").pppoe_password == SECRET and [u.username for u in cfg.system.users] == ["admin", "ver"]
    more = backup(ppp, "<opt1><enable/><if>em7</if><descr>C</descr></opt1>", wan=WAN.replace("dhcp", "pppoe").replace("em0", "pppoe0")).decode()
    r = ready.admin.post(url, json={**send, "file": more, "devices": {**send["devices"], "em7": ""}}).json()
    assert r["errors"] == [] and r["ports"][-1] == {"name": "em7", "interfaces": ["C"], "device": ""}
    r = ready.admin.post(url, json={**send, "devices": {"em0": "eth0", "em1": ""}})
    assert r.status_code == 422 and "LAN" in r.json()["error"]["message"]
    bad = ready.admin.post(url, json={"file": "<!DOCTYPE a><pfsense/>"})
    assert bad.status_code == 422 and "DOCTYPE" in bad.json()["error"]["message"]


def test_dhcp_for_known_computers_and_relay():
    assert scope("<denyunknown>enabled</denyunknown>")[0].dhcp[0].known_only and not scope("")[0].dhcp[0].known_only
    cfg, notes = run(backup("<dhcrelay><enable/><interface>lan</interface><server>198.51.100.7,198.51.100.8</server></dhcrelay>"
                            "<installedpackages><package><name>zabbix-agent6</name></package></installedpackages>"))
    assert cfg.dhcp_relays[0].servers == ["198.51.100.7", "198.51.100.8"] and "zabbix" in cfg.packages and said(notes, "servidor Zabbix", "adapted")
