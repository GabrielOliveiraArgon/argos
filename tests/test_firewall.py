"""Firewall renderer. What the kernel does with the result is proven by lab/test_firewall.sh."""
import datetime as dt
import json
import re
import subprocess
from types import SimpleNamespace

import pytest

from argos.model import Config, Schedule, ServiceInput
from argos.modules import firewall
from argos.modules.firewall import PATH, _nets, _ports, _schedule, module

BASE = {
    "interfaces": [
        {"id": "lan", "device": "lan0", "role": "lan", "mode": "static", "addresses": {"a": ["192.168.50.1/24"], "b": ["192.168.50.3/24"]}},
        {"id": "wan1", "device": "wan0", "role": "wan", "mode": "static", "addresses": {"a": ["10.10.1.2/24"], "b": ["10.10.1.3/24"]}},
        {"id": "wan2", "device": "wan1", "role": "wan", "mode": "dhcp"},
        {"id": "sync", "device": "sync0", "role": "sync"},
    ],
    "gateways": [
        {"id": "gw1", "interface": "wan1", "address": "10.10.1.1", "monitor": "1.1.1.1"},
        {"id": "gw2", "interface": "wan2", "address": "dhcp", "monitor": "8.8.8.8"},
    ],
}


def nft_check(text):
    """nftables' own verdict, in a network namespace of its own: needs no root and touches no network."""
    return subprocess.run(["unshare", "-rn", "nft", "-c", "-f", "-"], input=text, capture_output=True, text=True)


try:
    NFT = nft_check("table inet t { }").returncode == 0
except FileNotFoundError:
    NFT = False


@pytest.mark.skipif(not NFT, reason="needs nft and unprivileged namespaces: no ruleset here was checked by nftables")
def test_nftables_accepts_every_ruleset_of_this_file():
    assert nft_check("table inet t { chain c { redirect to :53 } }").returncode      # chains() checks the rest


def chains(fw=None, node="a", **top):
    cfg = Config.parse_obj({**BASE, "firewall": fw or {}, **top})
    [f] = module.render(cfg, node)
    assert f.path == PATH
    if NFT:
        r = nft_check(f.content)
        assert not r.returncode, r.stderr
    found = {n: [x.strip() for x in body.splitlines()] for n, body in re.findall(r"chain (\w+) \{\n(.*?)\n\t\}", f.content, re.S)}
    found["text"] = f.content
    return found


def rule(**k):
    return {"id": "x", "action": "drop", **k}


def lines(chain, needle):
    return [x for x in chain if needle in x]


def test_replaces_only_its_table_and_drops_by_default():
    c = chains()
    assert "flush ruleset" not in c["text"]
    assert c["text"].index("delete table inet argos") < c["text"].index("chain input")
    for name in ("input", "forward"):
        assert "policy drop;" in c[name][0] and c[name][-1] == "counter name r_default drop"


def test_block_port_keeps_order():
    c = chains({"rules": [
        rule(id="smtp", interfaces=["lan"], protocol="tcp", destination={"ports": ["25", 465, "8000-8010", "8005-8020"]}, log=True),
        rule(id="off", enabled=False),
        rule(id="out", action="allow", interfaces=["lan"], out_interfaces=["wan1"])]})
    [smtp], [out] = lines(c["forward"], "r_smtp"), lines(c["forward"], "r_out")
    assert smtp == ('iifname { "lan0" } meta l4proto tcp th dport { 25, 465, 8000-8020 } counter name r_smtp '
                    'log prefix "argos:smtp:drop " group 5 snaplen 128 drop')
    assert out == 'iifname { "lan0" } oifname { "wan0" } counter name r_out accept'
    assert c["forward"].index(smtp) < c["forward"].index(out)
    assert "r_off" not in c["text"]


def test_reject():
    assert lines(chains({"rules": [rule(action="reject", protocol="tcp")]})["forward"], "tcp reset")
    assert lines(chains({"rules": [rule(id="u", action="reject")]})["forward"], "counter name r_u reject with icmpx")


def test_aliases_split_by_family_and_merge():
    c = chains({"aliases": [{"id": "srv", "kind": "address", "values": ["10.0.0.0/8", "10.1.1.1", "2001:db8::1"]},
                            {"id": "web", "kind": "port", "values": ["80", "443"]}],
                "rules": [rule(source={"address_aliases": ["srv"], "addresses": ["172.16.0.1"]}, protocol="tcp",
                               destination={"port_aliases": ["web"]})]})
    assert "set alias_srv { type ipv4_addr; flags interval; elements = { 10.0.0.0/8 }; }" in c["text"]
    assert "set alias6_srv { type ipv6_addr; flags interval; elements = { 2001:db8::1/128 }; }" in c["text"]
    got = lines(c["forward"], "r_x")
    assert [re.search(r"ip6? saddr (@\S+|\{.*?\})", x)[1] for x in got] == ["{ 172.16.0.1/32 }", "@alias_srv", "@alias6_srv"]
    assert all("th dport @alias_web" in x for x in got)


def test_empty_alias_matches_nothing():
    for kind, extra in (("address", {"source": {"address_aliases": ["e"]}}),
                        ("port", {"protocol": "tcp", "destination": {"port_aliases": ["e"]}})):
        c = chains({"aliases": [{"id": "e", "kind": kind}], "rules": [rule(action="allow", **extra)]})
        assert not lines(c["forward"], "r_x")


def test_invert_covers_the_other_family():
    got = lines(chains({"rules": [rule(destination={"addresses": ["10.0.0.1", "10.0.0.9"], "invert": True})]})["forward"], "r_x")
    assert got[0].startswith("meta nfproto ipv4 ip daddr != { 10.0.0.1/32, 10.0.0.9/32 }")
    assert got[1].startswith("meta nfproto ipv6 counter")


def test_connection_limit():
    got = lines(chains({"rules": [rule(id="l", action="allow", family="ipv4", max_conn_per_source=5)]})["forward"], "r_l")
    assert "add @limit4_l { ip saddr ct count over 5 }" in got[0] and got[0].endswith("drop")
    assert got[1].endswith("accept")
    assert len(lines(chains({"rules": [rule(id="l", family="ipv4", max_conn_per_source=5)]})["forward"], "r_l")) == 1


def matches(exprs, utc):
    second = utc.hour * 3600 + utc.minute * 60 + utc.second
    for e in exprs:
        days, lo, hi = re.fullmatch(r"meta day \{ ([\d, ]+) \} meta hour (\d+)-(\d+)", e).groups()
        if str(utc.isoweekday() % 7) in days.split(", ") and int(lo) <= second <= int(hi):
            return True
    return False


@pytest.mark.parametrize("days,start,end", [([0, 1, 2, 3, 4], "08:00", "18:00"), ([0], "22:00", "06:00"),
                                            ([6], "20:30", "23:59"), ([0, 1, 2, 3, 4, 5, 6], "00:00", "23:59"), ([2], "10:00", "10:00")])
def test_schedule_every_minute_of_a_week(days, start, end):
    exprs = _schedule(Schedule(days=days, start=start, end=end), "America/Sao_Paulo")
    zone, monday = dt.timezone(dt.timedelta(hours=-3)), dt.datetime(2026, 1, 5)
    for minute in range(7 * 1440):
        local = monday + dt.timedelta(minutes=minute, seconds=59)
        now, day = local.strftime("%H:%M"), local.weekday()
        want = (day in days and start <= now <= end) if start <= end else \
            (day in days and now >= start) or ((day - 1) % 7 in days and now <= end)
        assert matches(exprs, local.replace(tzinfo=zone).astimezone(dt.timezone.utc)) == want, local


def test_unknown_timezone_is_a_clear_error():
    with pytest.raises(ValueError, match="fuso"):
        _schedule(Schedule(), "Nowhere/Land")


def test_panel_cannot_be_locked_out():
    c = chains({"rules": [rule(id="all", direction="input")]})
    panel = lines(c["input"], "tcp dport { 22, 8443 } accept")
    assert panel == ['iifname { "lan0", "sync0" } tcp dport { 22, 8443 } accept']
    assert c["input"].index(panel[0]) < c["input"].index(lines(c["input"], "r_all")[0])
    assert 'iifname { "wan0" } tcp dport { 22, 8443 } accept' in chains(system={"web_interfaces": ["wan1"]})["input"]


FORWARD = {"id": "rdp", "interface": "wan1", "external_port": "3390", "target": "192.168.50.100", "target_port": 3389}


def test_port_forward_with_reflection():
    c = chains({"port_forwards": [{**FORWARD, "source": ["203.0.113.0/24"]}]})
    outside, inside = lines(c["nat_in"], "dnat ip to 192.168.50.100:3389")
    assert outside.startswith('iifname "wan0" meta nfproto ipv4 fib daddr type local ip saddr { 203.0.113.0/24 }')
    assert inside.startswith('iifname { "lan0" } meta nfproto ipv4 ip daddr { 10.10.1.2/32 }')
    assert 'iifname "lan0" oifname "lan0" ct status dnat masquerade' in c["nat_out"]
    assert lines(c["forward"], "ct status dnat ip daddr 192.168.50.100 meta l4proto tcp th dport { 3389 } counter name pf_rdp accept")
    # The panel wins over a port forward on the interface that serves it.
    assert c["nat_in"].index(lines(c["nat_in"], "fib daddr . iif type local")[0]) < c["nat_in"].index(outside)
    assert len(lines(chains({"port_forwards": [{**FORWARD, "reflection": False}]})["nat_in"], "dnat")) == 1


def test_port_forward_range_keeps_offset():
    c = chains({"port_forwards": [{**FORWARD, "external_port": "5000-5002", "target_port": 6000}]})
    assert "th dport map { 5000 : 192.168.50.100 . 6000, 5001 : 192.168.50.100 . 6001, 5002 : 192.168.50.100 . 6002 }" in c["text"]
    with pytest.raises(ValueError, match="65535"):
        chains({"port_forwards": [{**FORWARD, "external_port": "5000-5002", "target_port": 65534}]})
    with pytest.raises(ValueError, match="família"):
        chains({"port_forwards": [{**FORWARD, "external_address": "2001:db8::1"}]})


def test_a_link_refuses_sources_that_are_not_from_the_internet():
    wan = [{**i, "block_private": True} if i["id"] == "wan2" else i for i in BASE["interfaces"]]
    for chain in ("input", "forward"):
        assert not lines(chains()[chain], "192.168.0.0/16, 198.18.0.0/15")
        [four] = lines(chains(interfaces=wan)[chain], "192.168.0.0/16, 198.18.0.0/15")
        assert "ct state new" in four and four.endswith("drop")
    rows = chains(interfaces=wan)["input"]           # the operator's DHCP server may have a private address
    assert rows.index(lines(rows, "udp sport 67")[0]) < rows.index(lines(rows, "198.18.0.0/15")[0])


def test_other_protocols():
    for given, kept, number in (("esp", "esp", 50), (47, "gre", 47), ("OSPF", "ospf", 89), ("200", "200", 200), (1, "1", 1), ("255", "255", 255)):
        c = chains({"rules": [rule(protocol=given)]})
        assert lines(c["forward"], "r_x") == [f"meta l4proto {number} counter name r_x drop"]
        assert Config.parse_obj({**BASE, "firewall": {"rules": [rule(protocol=given)]}}).firewall.rules[0].protocol == kept
    # The number of tcp is tcp, so it takes ports.
    assert "meta l4proto tcp th dport { 443 } counter name r_x drop" in chains({"rules": [rule(protocol="6", destination={"ports": ["443"]})]})["forward"]
    assert "meta l4proto 132 th dport { 5060 } counter name r_x drop" in chains({"rules": [rule(protocol="sctp", destination={"ports": ["5060"]})]})["forward"]
    # In IPv6 it is an extension header, which "meta l4proto" does not see.
    for given, number in (("ah", 51), (0, 0)):
        assert lines(chains({"rules": [rule(protocol=given)]})["forward"], "r_x") == [
            f"meta l4proto {number} meta nfproto ipv4 counter name r_x drop", f"ip6 nexthdr {number} meta nfproto ipv6 counter name r_x drop"]
    for bad in ("256", "-1", "", "foo", "1; accept", "4 7", "²", True, 6.0, None):
        with pytest.raises(ValueError, match="invalid protocol|none is not"):
            Config.parse_obj({**BASE, "firewall": {"rules": [rule(protocol=bad)]}})
    with pytest.raises(ValueError, match="ports need protocol"):
        chains({"rules": [rule(protocol="gre", destination={"ports": ["443"]})]})


def test_redirect_without_ports():
    vpn = {"id": "vpn", "interface": "wan1", "protocol": "esp", "target": "192.168.50.100"}
    c = chains({"port_forwards": [vpn]})
    assert 'iifname "wan0" meta nfproto ipv4 fib daddr type local meta l4proto 50 dnat ip to 192.168.50.100' in c["nat_in"]
    assert "ct status dnat ip daddr 192.168.50.100 meta l4proto 50 counter name pf_vpn accept" in c["forward"]
    assert "meta l4proto 47 dnat ip6 to 2001:db8::5" in chains({"port_forwards": [{**vpn, "protocol": "gre", "target": "2001:db8::5"}]})["text"]
    for wrong in ({"external_port": "500"}, {"target_port": 500}, {"protocol": "tcp"}, {"protocol": "ah"}, {"protocol": "tcp", "external_port": None}):
        with pytest.raises(ValueError):
            chains({"port_forwards": [{**vpn, **wrong}]})


HA = {"enabled": True, "sync_interface": "sync", "secret": "s" * 32,
      "nodes": {"a": {"sync_address": "172.31.0.1"}, "b": {"sync_address": "172.31.0.2"}},
      "virtual_ips": [{"id": "v1", "interface": "wan1", "address": "10.10.1.10/24", "vrid": 1}]}


def test_outbound_nat():
    assert lines(chains()["nat_out"], 'oifname "wan0" meta nfproto ipv4 fib saddr type != local masquerade')
    assert lines(chains(ha=HA)["nat_out"], 'oifname "wan0" meta nfproto ipv4 fib saddr type != local snat ip to 10.10.1.10')
    c = chains({"outbound_mode": "manual", "outbound": [{"id": "o", "interface": "wan1", "source": ["192.168.50.0/24"], "to": "10.10.1.9"}]})
    assert c["nat_out"][1:] == ['oifname "wan0" meta nfproto ipv4 fib saddr type != local ip saddr { 192.168.50.0/24 } snat ip to 10.10.1.9']
    # Automatic answers for the WANs; a VPN link still gets its rule.
    pem = "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n"
    c = chains({"outbound": [{"id": "o", "interface": "wan1", "to": "10.10.1.9"}, {"id": "v", "interface": "vpn_mon"}]}, packages=["openvpn"],
               vpn={"openvpn_links": [{"id": "mon", "server": "vpn.example.com", "ca_cert": pem, "cert": pem, "key": pem}]})
    assert "10.10.1.9" not in c["text"] and lines(c["nat_out"], 'oifname "wan0"') and lines(c["nat_out"], 'oifname "oc_mon"')[0].endswith("masquerade")


def test_fixed_ipv6_leaves_by_the_second_link_with_the_address_of_it():
    six = [{"id": f"six{n}", "interface": f"wan{n}", "address": f"2001:db8:{n}::1", "monitor": f"2600:{n}::1", "tier": n} for n in (1, 2)]
    ifs = [dict(i, mode="static") if i["id"] == "wan2" else i for i in BASE["interfaces"]]
    auto = [x for x in chains(gateways=six, interfaces=ifs)["nat_out"] if "nfproto ipv6" in x]
    assert auto == ['oifname "wan1" meta nfproto ipv6 fib saddr type != local masquerade']
    assert not [x for x in chains({"outbound_mode": "manual"}, gateways=six, interfaces=ifs)["nat_out"] if "ipv6" in x]
    # An IPv6 entry of the user counts in automatic mode, and the IPv4 of the same entry does not.
    own = chains({"outbound": [{"id": "o", "interface": "wan1", "source": ["fd00::/64", "192.168.50.0/24"]}]})["nat_out"]
    assert 'oifname "wan0" meta nfproto ipv6 fib saddr type != local ip6 saddr { fd00::/64 } masquerade' in own
    assert not [x for x in own if "192.168.50.0" in x]


def test_a_link_without_a_public_address_is_explained(monkeypatch):
    """Behind another router, or with an address the provider shares, a redirect is right and still gets nothing."""
    import argos.modules.firewall as fw
    m, live = fw.FirewallModule(), {}
    monkeypatch.setattr(fw, "_nft", lambda *a, **k: SimpleNamespace(returncode=0, stdout="", stderr=""))
    monkeypatch.setattr(fw, "FORWARDING", []), monkeypatch.setattr(fw, "TRACKED", [])
    monkeypatch.setattr(fw, "_addresses", lambda dev: live.get(dev, []))

    def warned(doc=None, **k):
        m.apply(Config.parse_obj({**BASE, "firewall": doc or {}, **k}), "a", [])
        return [w.split()[2] for w in m.status()["warnings"] if "IP público" in w]
    pf = {"port_forwards": [{"id": "s", "interface": "wan2", "external_port": "80", "target": "192.168.50.20"}]}
    for address, want in (("100.70.1.2", ["wan2"]), ("192.168.1.7", ["wan2"]), ("177.10.0.5", [])):
        live["wan1"] = [address]
        assert warned(pf) == want
    live["wan1"] = ["192.168.1.7"]
    assert warned() == []                                    # nothing published: nothing to say
    live["wan1"] = []
    assert warned(pf) == []                                  # no lease yet: another notice covers it
    live["wan0"] = ["10.10.1.2"]
    public = {**HA, "virtual_ips": [{"id": "v1", "interface": "wan1", "address": "177.10.0.9/24", "vrid": 1}]}
    pf["port_forwards"][0]["interface"] = "wan1"
    assert warned(pf) == ["wan1"] and warned(pf, ha=public) == []


def test_ha_accepts_only_the_peer():
    text = "\n".join(chains(ha=HA)["input"])
    # The other node may already be on an address this one does not know: it goes by what the announcement carries.
    assert 'iifname { "lan0", "sync0" } ip ttl 255 meta l4proto 112 @th,64,32 0xa9fe6101 accept' in text
    assert not [x for x in text.splitlines() if "wan0" in x and "112" in x]
    assert 'iifname "sync0" ip saddr 172.31.0.2 udp dport 3780 accept' in text
    assert 'iifname "sync0" ip saddr 172.31.0.1 udp dport 3780 accept' in "\n".join(chains(ha=HA, node="b")["input"])
    assert "112" not in "\n".join(chains()["input"])


def test_gateway_marks():
    c = chains({"rules": [rule(id="local", action="allow", out_interfaces=["wan1"], destination={"addresses": ["10.9.9.9"]}),
                          rule(id="pin", action="allow", interfaces=["lan"], gateway="gw2"),
                          rule(id="after", action="allow")]})
    assert 'iifname "wan0" ct state new ct mark set ct mark & 0xfffff000 | 0x101' in c["mark_in"]
    assert 'oifname "wan1" ct state new ct mark & 0xfff != 0x102 fib saddr type != local ct mark set ct mark & 0xfffff000 | 0x2000102' in c["mark_pin"]
    assert c["route_by_rule"][-1] == 'iifname { "lan0" } ct mark set ct mark & 0xfffff000 | 0x102 meta mark set 0x102 accept'
    assert 'fib daddr oifname { "wan0" }' in c["route_by_rule"][-2] and c["route_by_rule"][-2].endswith("accept")
    # A disabled gateway keeps its number but is not used.
    off = chains(gateways=[{**BASE["gateways"][0], "enabled": False}, BASE["gateways"][1]])["text"]
    assert "0x101" not in off and "0x102" in off
    assert len(chains()["route_by_rule"]) == 1


def test_dns_redirect_and_encrypted_dns(monkeypatch):
    monkeypatch.setattr(firewall, "_doh", lambda: ["1.1.1.1", "2620:fe::fe"])
    c = chains()
    assert lines(c["nat_in"], "th dport 53 fib daddr type != local jump dns_force") and c["dns_force"] == ["meta l4proto { tcp, udp } redirect to :53"]
    assert lines(c["forward"], "th dport { 443, 853 } jump dns_guard") and c["dns_guard"] == ["goto dns_open"]
    assert [x.split(" counter")[0] for x in c["dns_open"]] == ["th dport 853", "ip daddr { 1.1.1.1/32 }", "ip6 daddr { 2620:fe::fe/128 }"]
    monkeypatch.setattr(firewall, "_nft", Nft())
    assert module.status() == {"loaded": True, "warnings": []}
    monkeypatch.setattr(firewall, "_doh", lambda: [])       # list missing: no broken rule, and a warning
    assert len(chains()["dns_open"]) == 1 and "HTTPS" in module.status()["warnings"][0]
    c = chains(dns={"enabled": False})
    assert "dns_force" not in c["text"] and "dns_guard" not in c["text"] and not lines(c["input"], "dport 53")
    c = chains(dns={"force_dns": False, "block_encrypted_dns": False})
    assert "dns_force" not in c["text"] and "dns_guard" not in c["text"]


def test_dns_groups():
    everyone = {"id": "default", "name": "Todos"}
    groups = [everyone, {"id": "caixa", "name": "x", "clients": ["192.168.50.0/25"], "default_action": "deny"},
              {"id": "livre", "name": "x", "clients": ["192.168.50.9", "fd00::9"], "filtering": False},
              {"id": "off", "name": "x", "enabled": False, "clients": ["192.168.50.10"], "filtering": False}]
    c = chains(dns={"policies": groups, "force_dns": False, "block_encrypted_dns": False})
    # Most specific first; a restricted group is always forced; the rest follows the switches.
    assert c["dns_force"] == ["ip6 saddr fd00::9/128 return", "ip saddr 192.168.50.9/32 return",
                              "ip saddr 192.168.50.0/25 meta l4proto { tcp, udp } redirect to :53", "return"]
    assert "ip saddr 192.168.50.0/25 goto dns_strict" in c["dns_guard"] and c["dns_guard"][-1] == "return"
    assert lines(c["dns_strict"], "udp dport 443") and not lines(c["dns_open"], "udp dport 443")
    # Outside its schedule a group is left alone.
    groups[1]["schedule"] = {"days": [0], "start": "08:00", "end": "09:00"}
    c = chains(dns={"policies": groups})
    [on], [off] = lines(c["dns_guard"], "meta hour"), [x for x in c["dns_guard"] if x == "ip saddr 192.168.50.0/25 return"]
    assert on.endswith("goto dns_strict") and c["dns_guard"].index(on) + 1 == c["dns_guard"].index(off)


def test_scoped_ipv6_text_never_reaches_the_ruleset():
    evil = "fe80::1%x } ; flush ruleset ; #"
    for fw in ({"aliases": [{"id": "e", "kind": "address", "values": [evil]}]},
               {"rules": [rule(source={"addresses": [evil]})]},
               {"port_forwards": [{**FORWARD, "target": evil}]},
               {"port_forwards": [{**FORWARD, "source": [evil]}]},
               {"outbound_mode": "manual", "outbound": [{"id": "o", "interface": "wan1", "to": evil}]}):
        with pytest.raises(ValueError):                     # refused by the model or by the renderer
            chains(fw)


def test_link_where_argos_is_the_client_gets_no_service(monkeypatch):
    from argos.model import Interface
    monkeypatch.setattr(Config, "all_interfaces", lambda self: self.interfaces + [
        Interface(id="vpn_mon", device="oc_mon", role="vpn"), Interface(id="vpn_wg", device="wg_wg", role="vpn")])
    pem = "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n"
    c = chains(vpn={"openvpn_links": [{"id": "mon", "server": "vpn.example.com", "ca_cert": pem, "cert": pem, "key": pem}]})
    ours = [x for x in lines(c["input"], "oc_mon") if "dport 123" not in x]     # 123 comes from service_inputs()
    assert not ours and lines(c["input"], '"wg_wg"')


def test_wireguard_never_answers_from_an_address_other_than_the_virtual_one():
    ha = {"enabled": True, "secret": "s" * 32, "nodes": {"a": {"sync_address": "172.31.0.1"}, "b": {"sync_address": "172.31.0.2"}},
          "virtual_ips": [{"id": "w", "interface": "wan1", "address": "198.51.100.4/24", "vrid": 11}]}
    vpn = {"wireguard": [{"id": "casa", "private_key": "A" * 43 + "=", "address": "10.99.0.1/24"}]}
    c = chains(ha=ha, vpn=vpn, packages=["wireguard"])
    [called], [cut] = lines(c["mark_in"], "@wg_called"), lines(c["mark_pin"], "@wg_called")
    assert "ip daddr 198.51.100.4 udp dport { 51820 }" in called and "ip saddr != { 198.51.100.4 }" in cut and cut.endswith("drop")
    assert "wg_called" not in chains(vpn=vpn, packages=["wireguard"])["text"] + chains(ha=ha, vpn=vpn)["text"]


def test_description_is_never_emitted():
    assert "segredo" not in chains({"rules": [rule(description="segredo")]})["text"]


def test_values():
    assert _ports(["80", "81", "90-95", "93-99"]) == ["80-81", "90-99"]
    assert _nets(["10.0.0.0/25", "10.0.0.128/25", "::1"], 4) == ["10.0.0.0/24"]


class Nft:
    """Stands in for the nft command."""
    def __init__(self, fail=()):
        self.calls, self.fail = [], fail

    def __call__(self, *args, text=""):
        self.calls.append(args)
        self.text = text or getattr(self, "text", "")
        return type("R", (), {"returncode": int(args[0] in self.fail), "stderr": "boom", "stdout":
                    '{"nftables": [{"metainfo": {}}, {"counter": {"name": "r_x", "packets": 3, "bytes": 9}}, '
                    '{"counter": {"name": "pf_y", "packets": 1, "bytes": 2}}]}'})()


@pytest.fixture(autouse=True)
def rendered(monkeypatch, tmp_path):
    """The file apply() reads. The path in the renderer's answer stays the real one."""
    file = tmp_path / "argos.nft"
    file.write_text("table inet argos {\n\tcounter r_x { }\n\tcounter r_new { }\n}\n")
    real = firewall.Path
    monkeypatch.setattr(firewall, "Path", lambda p: file if p == PATH else real(p))


def test_apply_loads_only_what_changed(monkeypatch, tmp_path):
    switch = tmp_path / "ip_forward"
    switch.write_text("0")
    buckets, most = tmp_path / "buckets", tmp_path / "max"
    buckets.write_text("8192"), most.write_text("99999999")
    monkeypatch.setattr(firewall, "FORWARDING", [switch])
    monkeypatch.setattr(firewall, "TRACKED", [buckets, most])
    nft = Nft()
    monkeypatch.setattr(firewall, "_nft", nft)
    module.apply(Config.parse_obj(BASE), "a", [])
    assert ("-f", "-") not in nft.calls and switch.read_text() == "1"
    assert int(buckets.read_text()) > 8192 and most.read_text() == "99999999"        # raised, never lowered
    module.apply(Config.parse_obj(BASE), "a", [PATH])
    assert ("-f", "-") in nft.calls
    # The counters go on from where they were.
    assert "counter r_x { packets 3 bytes 9 }" in nft.text and "counter r_new { }" in nft.text
    # Rules refused: routing stays off.
    switch.write_text("0")
    monkeypatch.setattr(firewall, "_nft", Nft(fail=("-f",)))
    with pytest.raises(RuntimeError, match="boom"):
        module.apply(Config.parse_obj(BASE), "a", [PATH])
    assert switch.read_text() == "0"


def test_unload_stops_routing_before_removing_the_rules(monkeypatch, tmp_path):
    was_off, was_on = tmp_path / "v4", tmp_path / "v6"
    was_off.write_text("0\n"), was_on.write_text("1\n")
    monkeypatch.setattr(firewall, "FORWARDING", [was_off, was_on])
    seen = []

    class Watch(Nft):
        def __call__(self, *args, text=""):
            if args[0] == "delete":
                seen.append(was_off.read_text())
            return super().__call__(*args, text=text)
    monkeypatch.setattr(firewall, "_nft", Watch())
    m = firewall.FirewallModule()
    m.apply(Config.parse_obj(BASE), "a", [PATH])
    m.apply(Config.parse_obj(BASE), "a", [PATH])
    assert was_off.read_text() == "1"
    m.unload()
    assert seen == ["0\n"] and was_on.read_text() == "1\n"
    monkeypatch.setattr(firewall, "_nft", nft := Watch(fail=("list",)))
    m.unload()                                              # nothing left to remove
    assert not [c for c in nft.calls if c[0] == "delete"]


def test_one_to_one():
    pair = {"id": "srv", "interface": "wan1", "external": "10.10.1.50", "internal": "192.168.50.100"}
    c = chains({"one_to_one": [pair]})
    assert 'iifname { "lan0", "wan0" } ip daddr 10.10.1.50 dnat ip to 192.168.50.100' in c["nat_in"]
    out = [n for n, x in enumerate(c["nat_out"]) if "snat ip to 10.10.1.50" in x or x.endswith("local masquerade")]
    assert "snat ip to 10.10.1.50" in c["nat_out"][out[0]]  # before the general masquerade
    assert not lines(c["forward"], "192.168.50.100")        # translation alone opens nothing
    with pytest.raises(ValueError, match="família"):
        chains({"one_to_one": [{**pair, "internal": "fd00::1"}]})


def test_fed_aliases():
    c = chains({"aliases": [{"id": "br", "kind": "country", "values": ["BR"]}],
                "rules": [rule(source={"address_aliases": ["br"]})]})
    assert "set alias_br { type ipv4_addr; flags interval; auto-merge; }" in c["text"]
    assert "set alias6_br { type ipv6_addr; flags interval; auto-merge; }" in c["text"]
    assert c["text"].rstrip().endswith('include "/etc/argos/rendered/feeds/br.nf[t]"')
    assert ["@alias_br" in x or "@alias6_br" in x for x in lines(c["forward"], "r_x")] == [True, True]


def test_inverted_fed_alias_waits_for_its_list(monkeypatch, tmp_path):
    fw = {"aliases": [{"id": "br", "kind": "country", "values": ["BR"], "description": "Brasil"}, {"id": "off", "kind": "address", "enabled": False}],
          "rules": [rule(action=a, id=a, source={"address_aliases": ["br"], "invert": True}) for a in ("drop", "allow")]
          + [rule(id="gone", source={"address_aliases": ["off"], "invert": True})]}
    c = chains(fw)
    assert "set ready_br { type nf_proto; }" in c["text"] and not lines(c["forward"], "r_gone")
    for action in ("drop", "allow"):
        # The test for the list stands alone in its rule, or nftables 1.1 (Debian 13) refuses the whole ruleset.
        got = [name for name in c if name.startswith("wait_") and lines(c[name], f"counter name r_{action} ")]
        # By family, and a rule that blocks once more for the open connections.
        assert len(got) == (4 if action == "drop" else 2) and all(any(f"meta nfproto @ready_br jump {name}" in c[x] for x in ("forward", "recheck_forward")) and "@alias" in c[name][0]
                                     for name in got)
    two = {"aliases": [fw["aliases"][0], {"id": "ar", "kind": "country", "values": ["AR"]}],
           "rules": [rule(family="ipv4", source={"address_aliases": ["br", "ar"], "invert": True})]}
    c = chains(two)
    first = next(x for x in c["forward"] if x.startswith("meta nfproto @ready_br jump")).split()[-1]
    assert re.match(r"meta nfproto @ready_ar jump wait_\d+$", c[first][0])
    assert not [x for x in c["text"].splitlines() if "@ready_" in x and "@alias" in x]
    # A plain use needs no marker: an empty list matches nothing.
    assert not lines(chains({**fw, "rules": [rule(source={"address_aliases": ["br"]})]})["forward"], "@ready_br")

    out = [""]
    monkeypatch.setattr(firewall, "_nft", lambda *a: subprocess.CompletedProcess(a, 0, out[0], ""))
    monkeypatch.setattr(firewall, "FORWARDING", [])
    m = firewall.FirewallModule()
    m.apply(Config.parse_obj({**BASE, "firewall": fw}), "a", [])
    assert [w for w in m.status()["warnings"] if "todos menos Brasil" in w]
    out[0] = "elements = { ipv4, ipv6 }"
    assert not [w for w in m.status()["warnings"] if "todos menos" in w]


def test_reject_from_a_wan_warns_only_with_a_pair(monkeypatch):
    monkeypatch.setattr(firewall, "_nft", lambda *a: subprocess.CompletedProcess(a, 0, "", ""))
    monkeypatch.setattr(firewall, "FORWARDING", [])
    rules = [rule(id="any", action="reject"), rule(id="wan", action="reject", interfaces=["lan", "wan1"]),
             rule(id="lan", action="reject", interfaces=["lan"]), rule(id="drop"), rule(id="off", action="reject", enabled=False)]
    m = firewall.FirewallModule()
    warned = lambda: [w.split()[2] for w in m.status()["warnings"] if "troca de firewall" in w]
    m.apply(Config.parse_obj({**BASE, "firewall": {"rules": rules}, "ha": HA}), "a", [])
    assert warned() == ["any", "wan"]
    m.apply(Config.parse_obj({**BASE, "firewall": {"rules": rules}}), "a", [])
    assert not warned()


def test_manual_nat_without_the_virtual_address_warns(monkeypatch):
    monkeypatch.setattr(firewall, "_nft", lambda *a: subprocess.CompletedProcess(a, 0, "", ""))
    monkeypatch.setattr(firewall, "FORWARDING", [])
    m = firewall.FirewallModule()

    def warned(mode="manual", ha=HA):
        out = [{"id": "own", "interface": "wan1"}, {"id": "vip", "interface": "wan1", "to": "10.10.1.10"}, {"id": "novip", "interface": "wan2"},
               {"id": "off", "interface": "wan1", "enabled": False}, {"id": "six", "interface": "wan1", "source": ["fd00::/64"]}]
        m.apply(Config.parse_obj({**BASE, "firewall": {"outbound_mode": mode, "outbound": out}, "ha": ha}), "a", [])
        return [w.split()[4] for w in m.status()["warnings"] if "caem na troca" in w]
    assert warned() == ["own"] and not warned("automatic") and not warned(ha={})


AUTO6 = {"interfaces": [{**i, "ipv6": "auto"} if i["role"] == "wan" else {**i, "ipv6_from": "wan1"} if i["role"] == "lan" else i
                        for i in BASE["interfaces"]],
         "gateways": BASE["gateways"] + [{"id": "six1", "interface": "wan1", "address": "ra", "monitor": "2001:db8::1"}]}


def test_automatic_ipv6(monkeypatch):
    c = chains(**AUTO6)
    assert "set pd6_wan1 { type ipv6_addr; flags interval; }" in c["text"]
    assert lines(c["input"], "546") == ['iifname { "wan0", "wan1" } ip6 saddr fe80::/10 udp dport 546 accept']
    assert c["nat_out"][-2:] == ['oifname "wan0" ip6 saddr != fe80::/10 ip6 saddr != @pd6_wan1 masquerade',
                                 'oifname "wan1" ip6 saddr != fe80::/10 ip6 saddr != @pd6_wan2 masquerade']
    # Nothing new is accepted on its way inside.
    assert c["forward"] == chains()["forward"]
    # Each family has its own routing table, so its own mark.
    assert [(x.split(" ct state")[0], x[-5:]) for x in lines(c["mark_in"], "ct state new")] == [
        ('iifname "wan0" meta nfproto ipv4', "0x101"), ('iifname "wan0" meta nfproto ipv6', "0x103"), ('iifname "wan1"', "0x102")]
    text = chains()["text"]
    assert "pd6_" not in text and "546" not in text and "masquerade" in text and "nfproto ipv6" not in text


LOCK = {"policies": [{"id": "default", "name": "Todos"},
                     {"id": "caixa", "name": "x", "clients": ["192.168.50.0/25", "fd00::/64"], "default_action": "deny", "allowed_addresses": ["203.0.113.7"]},
                     {"id": "livre", "name": "x", "clients": ["192.168.50.9"], "filtering": False}]}


def test_locked_group_reaches_only_what_the_dns_gave_out():
    c = chains({"rules": [rule(action="allow", interfaces=["lan"])]}, dns=LOCK)
    assert "set ok4_caixa { type ipv4_addr; flags dynamic,timeout; timeout 1h; size 65535; }" in c["text"] and "set ok6_caixa" in c["text"]
    # The question goes to the group's own port even when it was meant for ARGOS, before the redirect of everyone else.
    own, force = lines(c["nat_in"], "jump dns_own"), lines(c["nat_in"], "jump dns_force")
    assert "fib" not in own[0] and c["nat_in"].index(own[0]) < c["nat_in"].index(force[0])
    assert c["dns_own"] == ["ip6 saddr fd00::/64 meta l4proto { tcp, udp } redirect to :5401", "ip saddr 192.168.50.9/32 return",
                            "ip saddr 192.168.50.0/25 meta l4proto { tcp, udp } redirect to :5401", "return"]
    # That port is for the group only, whatever the user's rules say.
    assert "ip saddr 192.168.50.0/25 th dport 5401 accept" in c["dns_ports"] and c["dns_ports"][-1] == "return"
    at = [n for n, x in enumerate(c["input"]) if "5401" in x and "@asks" not in x]
    assert len(at) == 2 and at[1] == at[0] + 1 and c["input"][at[1]].endswith("drop")
    # The lock comes before the user's allow, only on the way to a WAN, and ends in a refusal.
    [lock] = lines(c["forward"], "jump dns_lock")
    assert 'oifname { "wan0", "wan1" }' in lock and c["forward"].index(lock) < c["forward"].index(lines(c["forward"], "r_x")[0])
    assert c["lock_caixa"][:3] == ["ip daddr { 203.0.113.7/32 } return", "ip daddr @ok4_caixa update @ok4_caixa { ip daddr } return",
                                   "ip6 daddr @ok6_caixa update @ok6_caixa { ip6 daddr } return"]
    assert "reject" in c["lock_caixa"][3] and len(c["lock_caixa"]) == 4
    c = chains(dns={"policies": [LOCK["policies"][0], {**LOCK["policies"][1], "only_resolved": False}]})
    assert "ok4_" not in c["text"] and "dns_lock" not in c["text"] and "dns_own" not in c["text"]


def test_locked_group_is_free_outside_its_schedule():
    timed = {**LOCK["policies"][1], "schedule": {"days": [0], "start": "08:00", "end": "09:00"}}
    c = chains(dns={"policies": [LOCK["policies"][0], timed]})
    for name in ("dns_own", "dns_ports", "dns_lock"):
        ours = lines(c[name], "192.168.50.0/25")
        assert "meta hour" in ours[0] and ours[-1] == "ip saddr 192.168.50.0/25 return"


def test_reload_keeps_what_was_filled_live(monkeypatch):
    calls, broken = [], []

    def nft(*a, text=""):
        calls.append((a, text))
        elems = {"pd6_wan1": [{"prefix": {"addr": "2001:db8::", "len": 56}}],
                 "ok4_caixa": [{"elem": {"val": "203.0.113.5", "timeout": 3600, "expires": 100}}, {"elem": {"val": "203.0.113.6", "expires": 0}}]}
        found = {"nftables": [{"metainfo": {}}, {"set": {"elem": elems.get(a[-1], [])}}]}
        return subprocess.CompletedProcess(a, int(a == ("-f", "-") and bool(broken)), json.dumps(found), "")
    monkeypatch.setattr(firewall, "_nft", nft)
    monkeypatch.setattr(firewall, "FORWARDING", [])
    cfg = Config.parse_obj({**BASE, **AUTO6, "dns": LOCK})
    firewall.FirewallModule().apply(cfg, "a", [PATH])
    assert calls[-1][0] == ("-f", "-") and (
        "}\nadd element inet argos pd6_wan1 { 2001:db8::/56 }\n"
        "add element inet argos ok4_caixa { 203.0.113.5 expires 100s, 203.0.113.6 expires 1s }\nflush chain inet argos known\n") in calls[-1][1]
    broken.append(1)                                        # the content may not keep the rules from loading
    firewall.FirewallModule().apply(cfg, "a", [PATH])
    assert calls[-1][0] == ("-f", PATH)


def test_rule_open_to_the_ipv6_internet_warns(monkeypatch):
    monkeypatch.setattr(firewall, "_nft", lambda *a: subprocess.CompletedProcess(a, 0, "", ""))
    monkeypatch.setattr(firewall, "FORWARDING", [])
    m, allow = firewall.FirewallModule(), {"action": "allow"}
    rules = [rule(id="open", **allow), rule(id="lan", interfaces=["lan"], **allow), rule(id="v4", family="ipv4", **allow),
             rule(id="out", out_interfaces=["wan1"], **allow), rule(id="one", destination={"addresses": ["192.168.50.9"]}, **allow), rule(id="no")]
    for top, want in ((AUTO6, ["open"]), ({}, [])):
        m.apply(Config.parse_obj({**BASE, **top, "firewall": {"rules": rules}}), "a", [])
        assert [w.split()[2] for w in m.status()["warnings"] if "IPv6" in w] == want


def test_extras_open_only_what_the_contract_says():
    routing = {"upnp": {"interfaces": ["lan"]}, "igmp": {"upstream": "wan2", "downstream": ["lan"]}}
    fw = {"rules": [rule()]}
    c = chains(fw, packages=["upnp", "igmp"], routing=routing)
    at = c["forward"].index('iifname { "wan0", "wan1" } oifname { "lan0" } ct status dnat ct mark & 0x1000000 != 0 accept')
    assert c["forward"][at + 1:] == [
        'iifname { "wan1" } oifname { "lan0" } ip daddr 224.0.0.0/4 ip daddr != { 224.0.0.0/24, 239.255.255.250 } meta l4proto udp accept',
        *chains(fw)["forward"][-(len(c["forward"]) - at - 2):]]
    assert "r_x" in c["forward"][at - 1]                    # the user's rules come first
    off = chains(fw, routing=routing)["text"] + chains(fw, packages=["upnp", "igmp"])["text"]
    assert "0x1000000" not in off and "224.0.0.0/4" not in off
    # Whoever else writes the connection mark keeps the bit.
    marks = [x for name in c if name != "text" for x in c[name] if "ct mark set" in x]
    assert marks and all(re.search(r"ct mark & 0xfff(ff000|00fff) \||ct mark \| 0xff000$", x) for x in marks)


def test_service_inputs(monkeypatch):
    def serve(*items):
        monkeypatch.setattr(Config, "service_inputs", lambda self: list(items))
    serve(ServiceInput(["wan1"], "udp", 51820), ServiceInput(["wan1"], "esp", None),
          ServiceInput(None, "tcp", 179, ["10.0.0.9"]), ServiceInput(["lan"], "udp", 161, ["10.0.0.1", "fd00::1"]))
    c = chains({"rules": [rule(id="all", direction="input")]})["input"]
    wanted = ['iifname { "wan0" } udp dport 51820 accept', 'iifname { "wan0" } meta l4proto 50 accept',
              "ip saddr { 10.0.0.9/32 } tcp dport 179 accept", 'iifname { "lan0" } ip saddr { 10.0.0.1/32 } udp dport 161 accept',
              'iifname { "lan0" } ip6 saddr { fd00::1/128 } udp dport 161 accept']
    assert [x for x in c if x in wanted] == wanted
    assert c.index(wanted[-1]) < c.index(lines(c, "r_all")[0])
    # An empty list must never turn into "every interface".
    for bad in ([], ["vpn_missing"]):
        serve(ServiceInput(bad, "tcp", 8081))
        with pytest.raises(ValueError, match="interface"):
            chains()


def test_pppoe_link_uses_its_own_device_and_clamps_mss():
    links = [BASE["interfaces"][0], {"id": "wan1", "device": "wan0", "role": "wan", "mode": "pppoe", "pppoe_user": "u", "pppoe_password": "p"}]
    c = chains(interfaces=links, gateways=[{**BASE["gateways"][0], "address": "dhcp"}])
    assert "wan0" not in c["text"]
    assert c["forward"][1:3] == [f'{w} {{ "ppp_wan1" }} tcp flags & (syn | rst) == syn tcp option maxseg size set rt mtu'
                                 for w in ("iifname", "oifname")]
    assert lines(c["nat_out"], 'oifname "ppp_wan1" meta nfproto ipv4 fib saddr type != local masquerade')
    assert not lines(chains()["forward"], "maxseg")


def test_rule_without_its_interfaces_vanishes(monkeypatch):
    """A VPN whose package is gone must not leave a rule that matches every interface."""
    plain = Config.all_interfaces
    monkeypatch.setattr(Config, "all_interfaces", lambda self: [i for i in plain(self) if i.id != "sync"])
    c = chains({"rules": [rule(id="gone", action="allow", interfaces=["sync"]), rule(id="out", action="allow", out_interfaces=["sync"]),
                          rule(id="half", action="allow", interfaces=["sync", "lan"])]})
    assert "r_gone" not in c["text"] and "r_out" not in c["text"]
    assert lines(c["forward"], 'iifname { "lan0" } counter name r_half accept')


def test_bandwidth_class_keeps_the_gateway_bits():
    c = chains({"rules": [rule(id="voz", action="allow", protocol="udp", qos_class="voz")]},
               qos={"classes": [{"id": "bulk"}, {"id": "voz"}]})
    [got] = lines(c["forward"], "r_voz")
    assert "ct mark set ct mark & 0xff0fffff | 0x200000 meta mark set meta mark & 0xff0fffff | 0x200000 accept" in got
    assert 'iifname { "wan0", "wan1" } ct mark & 0xf00000 != 0 meta mark set ct mark & 0xf00000' in c["mark_in"]


def test_check_and_counters(monkeypatch, tmp_path):
    monkeypatch.setattr(firewall, "_nft", Nft(fail=("-c",)))
    assert "boom" in module.check({PATH: tmp_path / "x"})[0] and module.check({}) == []
    assert module.counters() == {"x": {"packets": 3, "bytes": 9}, "pf_y": {"packets": 1, "bytes": 2}}


def test_dns_question_limit():
    rules = chains(dns=dict(rate_limit=50, rate_limit_exempt=["192.168.50.10", "2001:db8::1"]))["input"]
    asks = [r for r in rules if "@asks" in r]
    assert len(asks) == 2 and rules.index(asks[-1]) < next(n for n, r in enumerate(rules) if "established" in r)
    assert "ip saddr != { 192.168.50.10/32 } add @asks4 { ip saddr limit rate over 50/second burst 250 packets }" in asks[0]
    assert not lines(chains(dns=dict(rate_limit=0))["input"], "@asks")


# ---------- open connections ----------
def test_open_connections_meet_the_blocking_rules_again():
    rules = [rule(id="ok", action="allow", destination={"ports": ["80"]}, protocol="tcp"), rule(id="no", interfaces=["lan"]), rule(id="out", action="allow")]
    c = chains({"rules": rules})
    again = c["recheck_forward"]
    assert c["forward"][1] == "ct state established goto recheck_forward" and again[0] == "jump known" and again[-1] == "accept"
    # In their order, and nothing after the last one that blocks.
    assert again.index("meta l4proto tcp th dport { 80 } accept") < again.index(lines(again, "r_no")[0]) == len(again) - 2
    assert lines(again, "r_no")[0].endswith("goto cut_drop") and c["cut_drop"] == ["ct mark set ct mark | 0xff000", "drop"]
    assert c["recheck_input"] == ["accept"] and c["mark_pin"][-1] == "jump stamp"
    # A limit of connections only blocks above it, so one that is open is not touched.
    assert chains({"rules": [rule(max_conn_per_source=3)]})["recheck_forward"][-2:] == ["ct direction reply accept", "accept"]


def test_open_connections_when_the_hours_of_a_permission_end():
    c = chains({"rules": [rule(id="t", action="allow", interfaces=["lan"], schedule={"start": "08:00", "end": "18:00"}), rule(id="z", action="allow")]})["recheck_forward"]
    end = c.index('iifname { "lan0" } goto cut_drop')
    # What any other rule or a port forward still lets pass goes on.
    assert c.index("accept") < end and c.index("ct status dnat accept") < end


def test_block_on_input_keeps_the_way_in_of_who_manages():
    c = chains({"rules": [rule(id="all", direction="input")]})["recheck_input"]
    assert c.index(lines(c, "tcp dport { 22, 8443 } accept")[0]) < c.index(lines(c, "r_all")[0])


@pytest.mark.parametrize("start,end,days,when,want", [
    ("08:00", "18:00", [0], "2026-12-21 08:00", True), ("08:00", "18:00", [0], "2026-12-21 18:00", True),
    ("08:00", "18:00", [0], "2026-12-21 18:01", False), ("08:00", "18:00", [1], "2026-12-21 12:00", False),
    ("22:00", "06:00", [0], "2026-12-21 23:00", True), ("22:00", "06:00", [0], "2026-12-22 05:59", True),
    ("22:00", "06:00", [0], "2026-12-21 05:59", False), ("22:00", "06:00", [6], "2026-12-21 05:59", True)])
def test_schedule_now(start, end, days, when, want):
    assert Schedule(days=days, start=start, end=end).covers(dt.datetime.fromisoformat(when)) is want


def test_open_connections_are_checked_again_at_each_period_of_the_day(monkeypatch):
    cfg = Config.parse_obj({**BASE, "firewall": {"rules": [rule(id="t", action="allow", schedule={"start": "08:00", "end": "12:00", "also": ["13:00-18:00"]})]}})
    hours, turns = iter(["11:59", "12:01", "12:30", "13:00"]), []

    class Clock(dt.datetime):
        @classmethod
        def now(cls, tz=None):
            return dt.datetime.fromisoformat("2026-12-21T" + next(hours))

    async def rest(_):
        turns.append(1)
        if len(turns) == 4:
            raise KeyboardInterrupt
    checked = []
    monkeypatch.setattr(firewall, "datetime", Clock)
    monkeypatch.setattr(firewall, "again", lambda: checked.append(len(turns)) or "x")
    monkeypatch.setattr(firewall, "_nft", lambda *a, **k: SimpleNamespace(returncode=0))
    monkeypatch.setattr(firewall.asyncio, "sleep", rest)
    with pytest.raises(KeyboardInterrupt):
        firewall.asyncio.run(module.run(SimpleNamespace(get_config=lambda: cfg)))
    assert checked == [1, 3]                             # when the first period ends and when the second begins


def test_each_edition_is_another_number(monkeypatch):
    live = [""]
    monkeypatch.setattr(firewall, "_nft", lambda *a: subprocess.CompletedProcess(a, 0, live[0], ""))
    assert firewall.again() == ""                           # rules of an older version: nothing to renew
    for now, after in ((1, 2), (254, 1), (255, 2)):         # 255 stands for a connection that was cut
        live[0] = f"ct mark & 0x000ff000 == 0x{now << 12:08x} accept"
        assert f"== {after << 12:#x} accept" in firewall.again()


def test_one_sided_connections_pass_only_inside_one_network():
    c = chains({"rules": [rule(id="no", interfaces=["lan"])]})["forward"]
    loose = lines(c, "ct state invalid goto recheck_forward")
    assert loose == ['iifname "lan0" oifname "lan0" ct state invalid goto recheck_forward'] and c.index(loose[0]) < c.index("ct state invalid drop")
