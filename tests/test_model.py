"""The model is the gate: nothing that could escape into a generated file may pass."""
import pytest
from argos.model import *

EVIL = ["fe80::1%x } ; flush ruleset", "fe80::1%\nfoo", "fe80::1%eth0", "1.1.1.1\n; x", "1.1.1.1/24;", "::1/64%a"]


@pytest.mark.parametrize("bad", EVIL)
@pytest.mark.parametrize("make", [
    lambda b: Gateway(id="g", interface="w", address=b, monitor="1.1.1.1"),
    lambda b: Gateway(id="g", interface="w", address="1.1.1.1", monitor=b),
    lambda b: StaticRoute(id="r", network=b, via="1.1.1.1"),
    lambda b: StaticRoute(id="r", network="10.0.0.0/8", via=b),
    lambda b: Interface(id="i", device="e0", role="lan", addresses={"a": [b]}),
    lambda b: Alias(id="a", kind="address", values=[b]),
    lambda b: Endpoint(addresses=[b]),
    lambda b: PortForward(id="p", interface="w", external_port="80", target=b),
    lambda b: PortForward(id="p", interface="w", external_port="80", target="1.1.1.1", source=[b]),
    lambda b: OutboundNat(id="o", interface="w", to=b),
    lambda b: DnsRecord(id="d", name="a.b", type="AAAA", value=b),
    lambda b: DnsRecord(id="d", name="a.b", type="CNAME", value=b),
    lambda b: DnsPolicy(id="d", name="x", clients=[b]),
    lambda b: Dns(upstreams=[b]),
    lambda b: DhcpScope(id="d", interface="l", range_start=b, range_end="1.1.1.2"),
    lambda b: VirtualIP(id="v", interface="l", address=b, vrid=1),
    lambda b: HaNode(sync_address=b),
    lambda b: System(syslog_remote=b + ":514"),
    lambda b: Interface(id="i", device=b, role="lan"),
    lambda b: Rule(id=b, action="drop"),
])
def test_hostile_text_is_refused(make, bad):
    with pytest.raises(ValueError):
        make(bad)


@pytest.mark.parametrize("make", [
    lambda t: Blocklist(id="b", url="https://x.example/l", name=t),
    lambda t: DnsPolicy(id="b", name=t),
    lambda t: Rule(id="b", action="drop", description=t),
    lambda t: System(site_name=t),
])
def test_free_text_is_one_line(make):
    make("1º Ofício de São José")
    for t in ("a\nb", "a\rb", "a\x00b", "a\u2028b"):
        with pytest.raises(ValueError):
            make(t)


def test_good_values():
    assert norm_net("10.0.0.5/24") == "10.0.0.0/24" and norm_net("FE80::1") == "fe80::1"
    assert Dns().upstreams and Config()
    assert norm_port("80-90") == "80-90"
    with pytest.raises(ValueError):
        norm_port("٣")


K = "A" * 43 + "="


def full(**kw):
    base = dict(
        interfaces=[dict(id="lan", device="lan0", role="lan"), dict(id="wan1", device="wan0", role="wan", mode="pppoe", pppoe_user="u@isp", pppoe_password="x#1")],
        packages=["wireguard", "openvpn", "snmp"],
        vpn=dict(wireguard=[dict(id="casa", private_key=K, address="10.99.0.1/24", peers=[dict(id="ana", public_key=K, address="10.99.0.2")])]),
        firewall=dict(rules=[dict(id="r", action="allow", interfaces=["vpn_casa"])], aliases=[dict(id="br", kind="country", values=["br"])]))
    base.update(kw)
    return Config(**base)


def test_vpn_becomes_an_interface_and_opens_its_port():
    c = full()
    i = c.iface("vpn_casa")
    assert (i.device, i.role) == ("wg_casa", "vpn") and c.iface("wan1").l3_device == "ppp_wan1"
    assert ServiceInput(["wan1"], "udp", 51820) in c.service_inputs()
    assert Config.parse_raw(c.json()) == c and c.firewall.aliases[0].values == ["BR"]


def test_missing_package_is_inert():
    c = full(packages=[])
    assert c.iface("vpn_casa") is None and all(p.port != 51820 for p in c.service_inputs())


@pytest.mark.parametrize("bad", [
    dict(vpn=dict(wireguard=[dict(id="x", private_key="short", address="10.0.0.1/24")])),
    dict(qos=dict(links=[dict(interface="lan", download_kbit=1000, upload_kbit=1000)])),
    dict(qos=dict(classes=[dict(id="a", min_pct=60), dict(id="b", min_pct=60)])),
    dict(services=dict(ddns=[dict(id="d", provider="duckdns", hostname="a.b\nx")])),
    dict(services=dict(ntp_upstreams=["a b"])),
    dict(interfaces=[dict(id="vpn_x", device="e", role="lan")]),
    dict(packages=["../x"]),
])
def test_second_stage_refusals(bad):
    with pytest.raises(ValueError):
        full(**bad)


def test_every_secret_is_marked():
    import re, typing
    seen = set()

    def walk(m):
        if m in seen:
            return
        seen.add(m)
        for f in m.__fields__.values():
            if re.search(r"password|private_key|preshared|secret|token|psk|_key$|^key$|tls_crypt|community", f.name) and f.name != "public_key":
                assert f.field_info.extra.get("secret"), f"{m.__name__}.{f.name}"
            if isinstance(f.type_, type) and issubclass(f.type_, BaseModel):
                walk(f.type_)
    walk(Config)
    assert len(seen) > 30


EVERY = dict(
    packages=["wireguard", "openvpn", "ipsec", "portal", "haproxy", "mdns", "snmp", "acme", "upnp", "igmp", "frr", "radius"],
    dns=dict(serve_dot=True, serve_doh=True),
    vpn=dict(wireguard=[dict(id="casa", private_key=K, address="10.99.0.1/24")],
             ipsec=[dict(id="filial", interface="wan1", remote="1.2.3.4", psk="x" * 20, local_networks=["10.0.0.0/24"], remote_networks=["10.1.0.0/24"])]),
    portal=dict(interfaces=["lan"]),
    services=dict(acme_domain="a.example", mdns_interfaces=["lan"], snmp_community="c", snmp_clients=["10.0.0.9"],
                  load_balancers=[dict(id="b", interface="wan1", port=443, servers=[dict(address="10.0.0.5", port=443)])]),
    routing=dict(upnp=dict(interfaces=["lan"]), igmp=dict(upstream="wan1", downstream=["lan"]),
                 frr=dict(ospf_interfaces=["lan"], bgp_as=1, bgp_neighbors=[dict(id="n", address="10.0.0.7", remote_as=2)]),
                 radius=dict(clients=[dict(id="ap", network="10.0.0.8", secret="s" * 12)])))


@pytest.mark.parametrize("off", [{"lan"}, {"wan1"}, {"lan", "wan1"}])
def test_a_disabled_interface_never_turns_into_any(off):
    ifs = [dict(id="lan", device="lan0", role="lan"), dict(id="wan1", device="wan0", role="wan")]
    everything = full(interfaces=ifs, **EVERY)
    assert {i for x in everything.service_inputs() for i in x.interfaces or []} == {"lan", "wan1", "vpn_casa", "vpn_filial"}
    for x in full(interfaces=[dict(i, enabled=i["id"] not in off) for i in ifs], **EVERY).service_inputs():
        if x.interfaces is None:
            assert x.port == 179 and x.sources            # BGP, only from the neighbor
        else:
            assert x.interfaces and not off & set(x.interfaces)


WG = dict(private_key=K, address="10.99.0.1/24")
SRV = [dict(address="10.0.0.5", port=1)]


@pytest.mark.parametrize("bad", [
    dict(vpn=dict(wireguard=[dict(WG, id="x"), dict(WG, id="y", address="10.98.0.1/24")])),             # same port
    dict(vpn=dict(wireguard=[dict(WG, id="x"), dict(WG, id="y", port=51821)])),                         # same network
    dict(vpn=dict(wireguard=[dict(WG, id="x", port=500)])),
    dict(services=dict(load_balancers=[dict(id="b", interface="wan1", port=8443, servers=SRV)])),       # the panel
    dict(services=dict(load_balancers=[dict(id=i, interface="wan1", port=443, servers=SRV) for i in "bc"])),
    dict(interfaces=[dict(id="lan", device="br0", role="lan", kind="bridge", members=["w0"]), dict(id="wan1", device="w0", role="wan")]),
    dict(interfaces=[dict(id="lan", device="wg_casa", role="lan")]),
    dict(system=dict(web_port=22)), dict(system=dict(web_port=53)), dict(system=dict(ssh_port=8443)),
    dict(interfaces=[dict(id="lan", device="l0", role="lan", mode="static", addresses={"a": ["192.168.0.2/24"], "b": ["192.168.0.3/24"]}),
                     dict(id="wan1", device="w0", role="wan", mode="static", addresses={"a": ["192.168.0.50/24"]})]),
    dict(packages=["wireguard", "haproxy", "upnp"], services=dict(load_balancers=[dict(id="b", interface="wan1", port=5000, servers=SRV)])),
    dict(qos=dict(classes=[dict(id="a", min_pct=80, max_pct=10)])),
])
def test_clashes_are_refused(bad):
    with pytest.raises(ValueError):
        full(**{"firewall": {}, **bad})


def test_two_tunnels_are_fine_when_apart():
    full(vpn=dict(wireguard=[dict(WG, id="casa"), dict(WG, id="y", port=51821, address="10.98.0.1/24")]))


def test_digest_survives_new_fields():
    c = full()
    assert "services" not in c.document() and Config(**c.document()) == c
    assert c.document()["schema_version"] == 1        # migrate.py depends on it
    assert Config(**c.document()).digest() == c.digest() != full(packages=[]).digest()


def test_monitoring_opens_only_to_named_servers():
    c = full(packages=["nrpe", "node_exporter", "wireguard"], services=dict(nrpe_clients=["10.9.9.1"]))
    assert ServiceInput(None, "tcp", 5666, ["10.9.9.1"]) in c.service_inputs()
    assert all(x.port != 9100 for x in c.service_inputs())        # installed, but nobody was named
    with pytest.raises(ValueError):
        full(packages=["nrpe", "wireguard"], system=dict(web_port=5666))


def test_outgoing_openvpn_is_an_interface_without_a_door():
    pem = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
    link = dict(id="monitor", server="vpn.example.org", port=5005, ca_cert=pem, cert=pem, key=pem, networks=["10.9.9.0/24"])
    c = full(vpn=dict(openvpn_links=[link]), firewall={})
    assert c.iface("vpn_monitor").device == "oc_monitor" and all(x.port != 5005 for x in c.service_inputs())
    static = "-----BEGIN OpenVPN Static key V1-----\nab12\n-----END OpenVPN Static key V1-----\n"
    full(vpn=dict(openvpn_links=[dict(link, tls_auth=static, username="u", password="p")]), firewall={})
    for bad in (dict(link, server="a b"), dict(link, gateway="nope"), dict(link, networks=["x"]), dict(link, tls_auth=static, tls_crypt=static),
                dict(link, username="u"), dict(link, auth="MD5"), dict(link, fallback_cipher="BF-CBC"), dict(link, username="u", password="a\nb")):
        with pytest.raises(ValueError):
            full(vpn=dict(openvpn_links=[bad]), firewall={})


def test_restricted_mode_values():
    p = dict(id="default", name="Todos", default_action="deny", allowed_domains=["*.gov.br"], allowed_addresses=["200.1.1.5"])
    d = Dns(policies=[p], danger_domains=["*.Mau.example"])
    assert d.policies[0].allowed_addresses == ["200.1.1.5"] and d.danger_domains == ["mau.example"]
    for bad in (dict(danger_domains=["a b"]), dict(policies=[dict(p, allowed_addresses=["x"])]), dict(policies=[dict(p, default_action="x")])):
        with pytest.raises(ValueError):
            Dns(**bad)


def test_devices():
    pc = dict(id="pc", name="Balcão 1", macs=["02:00:00:00:00:AB"], person="ana")
    def make(known, **kw):
        return full(devices=dict(known=known, people=[dict(id="ana", name="Ana")], **kw))
    c = make([pc], group_limits=[dict(policy="default", limits=dict(quota=dict(megabytes=100)))])
    assert c.devices.known[0].macs == ["02:00:00:00:00:ab"] and c.devices.approval == "learn" and not c.devices.site_reports
    for bad in ([dict(pc, macs=[])], [dict(pc, macs=["ff:ff:ff:ff:ff:ff"])], [dict(pc, macs=["x"])], [dict(pc, person="bia")],
                [pc, dict(pc, id="b", macs=["02:00:00:00:00:ab"])], [pc, dict(pc, macs=["02:00:00:00:00:01"])]):
        with pytest.raises(ValueError):
            make(bad)
    for bad in (dict(group_limits=[dict(policy="nope", limits={})]), dict(unrecorded_policies=["nope"]), dict(approval_interfaces=["wan1"]),
                dict(group_limits=[dict(policy="default", limits={})] * 2)):
        with pytest.raises(ValueError):
            make([pc], **bad)


def test_openvpn_client_addresses():
    pem = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
    static = "-----BEGIN OpenVPN Static key V1-----\nab12\n-----END OpenVPN Static key V1-----\n"
    def make(*addresses):
        return OvpnServer(id="s", network="10.98.0.0/24", ca_cert=pem, ca_key=pem, cert=pem, key=pem, tls_crypt=static,
                          clients=[dict(id=f"c{n}", certificate=pem, address=a) for n, a in enumerate(addresses)])
    make("10.98.0.9", None, None)
    for bad in (["10.98.0.9", "10.98.0.9"], ["10.98.0.1"], ["10.98.0.255"], ["10.97.0.9"], ["x"]):
        with pytest.raises(ValueError):
            make(*bad)


def test_backup_passphrase():
    assert Services().auto_backup_passphrase is None and Services(auto_backup_passphrase="x" * 12)
    for bad in ("short", "x" * 12 + "\n"):
        with pytest.raises(ValueError):
            Services(auto_backup_passphrase=bad)


def test_automatic_ipv6():
    wan = dict(id="wan1", device="wan0", role="wan", mode="dhcp", ipv6="auto")
    lan = dict(id="lan", device="lan0", role="lan", ipv6_from="wan1")
    gw = dict(id="g6", interface="wan1", address="ra", monitor="2606:4700:4700::1111")
    def make(*ifs, gateways=()):
        return Config(interfaces=list(ifs), gateways=list(gateways))
    assert make(wan, lan, gateways=[gw]).interfaces[1].ipv6_subnet == 0
    plain = dict(wan, ipv6="none")
    for ifs, gws in (([plain, lan], []), ([plain], [gw]), ([wan], [dict(gw, monitor="1.1.1.1")]), ([wan, dict(lan, role="sync")], []),
                     ([wan, dict(lan, ipv6="auto", ipv6_from=None)], []), ([wan, lan, dict(lan, id="opt", device="opt0", role="opt")], [])):
        with pytest.raises(ValueError):
            make(*ifs, gateways=gws)


def test_locked_policies():
    def make(*ps, port=8443):
        return Config(dns=dict(policies=[dict(id="default", name="Todos"), *ps]), system=dict(web_port=port))
    deny = dict(id="balcao", name="Balcão", default_action="deny")
    got = locked_policies(make(deny).dns)
    assert [(x.port, x.source, x.set4, x.set6) for x in got] == [(5401, "127.0.1.2", "ok4_balcao", "ok6_balcao")]
    for off in (dict(enabled=False), dict(filtering=False), dict(only_resolved=False), dict(default_action="allow")):
        assert not locked_policies(make(dict(deny, **off)).dns)
    with pytest.raises(ValueError):
        make(deny, port=5401)


def test_radius_interfaces_and_ospf_password():
    ifs = [dict(id="lan", device="eth1", role="lan"), dict(id="opt1", device="eth2", role="opt"), dict(id="wan1", device="eth0", role="wan")]

    def ports(**radius):
        c = Config(interfaces=ifs, packages=["radius"], routing=dict(radius=dict(
            clients=[dict(id="ap", network="10.0.0.0/24", secret="0123456789ab")], **radius)))
        return [x.interfaces for x in c.service_inputs() if x.port == 1812]
    assert ports() == [["lan", "opt1"]] and ports(interfaces=["opt1"]) == [["opt1"]]
    for bad in ("wan1", "nope"):
        with pytest.raises(ValueError):
            ports(interfaces=[bad])
    with pytest.raises(ValueError):
        Config(routing=dict(frr=dict(ospf_password="x" * 17)))


def test_functions_of_the_originals_added_last():
    """Nine additions: what is accepted, what is refused, and nothing changes for who does not use them."""
    def iface(**more):
        return Config(interfaces=[dict(id="wan1", device="wan0", role="wan", **more)]).interfaces[0]
    assert iface(mac_address={"a": "02:00:00:00:00:AA"}).mac_address == {"a": "02:00:00:00:00:aa"}
    assert iface(kind="bond", members=["e1", "e2"], bond_mode="802.3ad").bond_mode == "802.3ad"
    for bad in (dict(mac_address={"a": "01:00:00:00:00:01"}), dict(mac_address={"a": "00:00:00:00:00:00"}), dict(bond_mode="802.3ad"),
                dict(mac_address={"a": "02:00:00:00:00:01", "b": "02:00:00:00:00:01"}),
                dict(vlan_parent="e1", vlan_id=5, mac_address={"a": "02:00:00:00:00:01"})):
        with pytest.raises(ValueError):
            iface(**bad)

    two = [dict(id=f"wan{n}", device=f"wan{n}", role="wan", mac_address={node: "02:00:00:00:00:01"}) for n, node in ((1, "a"), (2, "b"))]
    assert Config(interfaces=two)
    with pytest.raises(ValueError, match="same MAC"):
        Config(interfaces=[two[0], {**two[1], "mac_address": two[0]["mac_address"]}])

    def alias(*values):
        return Config(firewall=dict(aliases=[dict(id="x", kind="host", values=list(values))])).firewall.aliases[0].values
    assert alias("Www.Exemplo.com.br.", "10.0.0.1/8", "exemplo.org") == ["10.0.0.0/8", "exemplo.org", "www.exemplo.com.br"]
    assert alias("abc.de", "FE80::1") == ["abc.de", "fe80::1"]
    for bad in (["*.exemplo.org"], ["a b"], ["1.2.3.4 }"], [f"h{i}.org" for i in range(501)]):
        with pytest.raises(ValueError):
            alias(*bad)

    def record(**r):
        return Config(dns=dict(records=[dict(id="r", name="exemplo.org", **r)])).dns.records[0]
    assert record(type="MX", value="Mail.exemplo.org").priority == 10
    assert record(type="SRV", value="sip.exemplo.org", port=5060).port == 5060
    assert record(type="TXT", value="v=spf1 -all").value == "v=spf1 -all"
    for bad in (dict(type="TXT", value='a"b'), dict(type="TXT", value="a\nb"), dict(type="TXT", value="x" * 256), dict(type="SRV", value="a.org"),
                dict(type="MX", value="*.a.org"), dict(type="A", value="1.1.1.1", port=5)):
        with pytest.raises(ValueError):
            record(**bad)

    def scope(**s):
        return Config(interfaces=[dict(id="lan", device="e0", role="lan")], dhcp=[dict(id="lan", interface="lan", range_start="10.0.0.5", range_end="10.0.0.9", **s)]).dhcp[0]
    assert scope(options=[dict(code=150, kind="ip", value="10.0.0.2, 10.0.0.3")]).options[0].value == "10.0.0.2,10.0.0.3"
    assert scope(boot_server="10.0.0.2", boot_file="pxelinux.0", boot_file_uefi="efi/boot.efi").boot_file_uefi
    assert scope(options=[dict(code=160, kind="number", value="65535", size=16)]).options[0].size == 16
    for bad in (dict(options=[dict(code=160, kind="number", value="256", size=8)]), dict(options=[dict(code=160, kind="number", value="4294967296")]),
                dict(options=[dict(code=160, value="1", size=8)]), dict(options=[dict(code=3, value="x")]), dict(options=[dict(code=66, value="a,b")]), dict(options=[dict(code=66, value="a\nb")]),
                dict(options=[dict(code=66, value="a")] * 2), dict(boot_file="x"), dict(boot_server="10.0.0.2"),
                dict(boot_server="10.0.0.2", boot_file="a b")):
        with pytest.raises(ValueError):
            scope(**bad)
    dns = Config(dns=dict(rebind_exceptions=["Vpn.exemplo.org"], forward_zones=[dict(id="z", domain="ad.local", servers=["10.0.0.4"])],
                          policies=[dict(id="default", name="Todos", allowed_domains=["*.gov.br"])])).dns
    assert dns.rebind_protection and dns.may_be_inside() == ["ad.local", "gov.br", "vpn.exemplo.org"]
    assert Config().document() == {"schema_version": 1}
