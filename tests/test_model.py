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
