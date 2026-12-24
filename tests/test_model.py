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
