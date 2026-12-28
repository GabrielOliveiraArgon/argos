import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from argos.model import Config
from argos.modules import network, wan


def config(**over):
    base = {
        "interfaces": [
            {"id": "lan", "device": "eth2", "role": "lan", "mode": "static", "addresses": {"a": ["10.0.0.2/24"], "b": ["10.0.0.3/24"]}},
            {"id": "w0", "device": "eth0", "role": "wan", "mode": "dhcp"},
            {"id": "w1", "device": "eth1", "role": "wan"},
        ],
        "gateways": [
            {"id": "g0", "interface": "w0", "address": "dhcp", "monitor": "1.1.1.1"},
            {"id": "g1", "interface": "w1", "address": "10.9.0.1", "monitor": "1.0.0.1", "tier": 2},
        ],
    }
    return Config(**{**base, **over})


def staged(tmp_path, module, cfg):
    out = {}
    for i, f in enumerate(module.render(cfg, "a")):
        p = tmp_path / str(i)
        p.write_text(f.content)
        out[f.path] = p
    return out


def link(n=1, tier=1, **over):
    gw = config().gateways[1].copy(update={"tier": tier, **over})
    l = wan.Link(n, gw, f"eth{n}")
    l.hop, l.carrier = "10.9.0.1", True
    return l


def play(l, start, answers, alone=False):
    """One probe per second; answers holds the round trip in ms, or None for a lost one."""
    news = []
    for i, rtt in enumerate(answers):
        l.probes.append([i, start + i, rtt])
        r = l.judge(start + i + 0.9, alone)
        if r is not None:
            news.append((i, r))
    return news


def test_network_files_per_node():
    files = {Path(f.path).name: f.content for f in network.module.render(config(), "b")}
    assert "Address=10.0.0.3/24" in files["05-argos-eth2.network"] and "10.0.0.2" not in files["05-argos-eth2.network"]
    assert "DHCP=ipv4" in files["05-argos-eth0.network"] and "UseRoutes=no" in files["05-argos-eth0.network"]
    assert "05-argos-eth1.network" not in files          # unmanaged stays with Debian


def test_vlan_needs_a_managed_parent(tmp_path):
    vlan = {"id": "v", "device": "eth9.7", "role": "opt", "mode": "static", "vlan_parent": "eth2", "vlan_id": 7}
    base = config().dict()["interfaces"]
    good = config(interfaces=base + [vlan])
    assert network.module.check(staged(tmp_path, network.module, good)) == []
    bad = config(interfaces=base + [{**vlan, "vlan_parent": "eth1"}])
    assert "VLAN eth9.7" in network.module.check(staged(tmp_path, network.module, bad))[0]
    trunk = config(interfaces=base + [{**vlan, "vlan_parent": "eth9"}])      # parent unknown to ARGOS
    assert network.module.check(staged(tmp_path, network.module, trunk)) == []


@pytest.mark.parametrize("change, text", [
    ({"monitor": "2001:db8::1"}, "versões de IP"),
    ({"interface": "w0"}, "já existe outro link"),
])
def test_wan_check_refuses(tmp_path, change, text):
    gws = config().dict()["gateways"]
    cfg = config(gateways=[gws[0], {**gws[1], **change}])
    assert text in " ".join(wan.module.check(staged(tmp_path, wan.module, cfg)))


def test_goes_down_at_the_configured_loss():
    assert play(link(), 100, [5] * 8 + [None] * 3) == []
    news = play(link(), 100, [5] * 8 + [None] * 4)
    assert news == [(11, "4 de 10 sondas perdidas")]


def test_goes_down_on_latency():
    assert play(link(latency_down_ms=100), 100, [5] * 6 + [300] * 4) == [(9, "latência acima de 100 ms")]
    assert play(link(latency_down_ms=100), 100, [5] * 6 + [None] + [300] * 3) == [(9, "1 de 10 sondas perdidas e latência acima de 100 ms")]


def test_a_crowded_link_is_down_but_not_dead():
    l = link()
    l.probes.append([99, 99, None])
    l.answered(99, 99.2)
    play(l, 100, [5] * 6 + [None] * 4)
    assert not l.up and not l.dead(108) and l.dead(110)      # ten seconds without a single answer
    l.answered(9, 109.5)
    assert not l.dead(110)
    l.hop = None
    assert l.dead(110)


def test_cable_out_is_immediate():
    l = link()
    l.carrier = False
    assert l.judge(100, False) == "cabo desconectado"


def test_return_waits_for_a_quiet_period_and_longer_when_flapping():
    l = link()
    play(l, 100, [None] * 4)
    back = play(l, 104, [5] * 40)
    assert len(back) == 1 and 18 <= back[0][0] <= 21 and back[0][1] == ""
    play(l, 200, [None] * 4)
    assert 38 <= play(l, 204, [5] * 60)[0][0] <= 41       # second failure within ten minutes


def test_one_lost_probe_restarts_the_wait():
    l = link()
    play(l, 100, [None] * 4)
    assert play(l, 104, [5] * 15 + [None] + [5] * 15) == []


def test_only_link_returns_without_waiting():
    l = link()
    play(l, 100, [None] * 4)
    assert play(l, 104, [5] * 10, alone=True) == [(2, "")]


def test_first_lease_does_not_cost_the_quiet_period():
    l = link()
    l.up, l.fresh, l.hop = False, True, None
    assert play(l, 100, [None] * 5) == []
    l.hop = "10.9.0.1"
    assert play(l, 105, [5] * 5) == [(2, "")]


def test_choose():
    a, b, c = link(1), link(2), link(3, tier=2)
    assert wan.choose([a, b, c]) == [a, b]
    a.up = False
    assert wan.choose([a, b, c]) == [b]
    b.up = False
    assert wan.choose([a, b, c]) == [c]
    c.up, c.active = False, True
    assert wan.choose([a, b, c]) == [c]                   # nothing is up: stay where we are
    c.active = False
    assert wan.choose([a, b, c]) == [a, b]


def test_echo_round_trip():
    p = wan.echo(False, 0x1234, 7)
    total = sum(int.from_bytes(p[i:i + 2], "big") for i in range(0, 8, 2))
    assert (total & 0xffff) + (total >> 16) == 0xffff     # valid checksum
    ip = bytes([0x45]) + bytes(19)
    assert wan.echo_reply(False, ip + b"\0" + p[1:]) == (0x1234, 7)
    assert wan.echo_reply(False, ip + p) is None          # a request is not a reply
    assert wan.echo_reply(False, b"") is None
    assert wan.echo_reply(True, b"\x81" + wan.echo(True, 9, 1)[1:]) == (9, 1)


def test_status_is_json():
    json.dumps(wan.module.status()), json.dumps(network.module.status())


def files(module, cfg):
    return {Path(f.path).name: f for f in module.render(cfg, "a")}


def test_pppoe_files():
    ifs = config().dict()["interfaces"]
    ifs[1].update(mode="pppoe", pppoe_user="cliente@provedor", pppoe_password="s#nha'1")
    cfg = config(interfaces=ifs)
    f = files(network.module, cfg)
    assert f["w0.conf"].mode == 0o600 and 'password "s#nha\'1"' in f["w0.conf"].content
    assert "s#nha" not in "".join(x.content for n, x in f.items() if n != "w0.conf")
    assert "nic-eth0" in f["w0.conf"].content and "ifname ppp_w0" in f["w0.conf"].content
    assert json.loads(files(wan.module, cfg)["wan.json"].content)[0]["device"] == "ppp_w0"


@pytest.mark.parametrize("missing", [0, 1])
def test_pppoe_needs_kernel_support(tmp_path, monkeypatch, missing):
    ifs = config().dict()["interfaces"]
    ifs[1].update(mode="pppoe", pppoe_user="u")
    monkeypatch.setattr(network.subprocess, "run", lambda *a, **k: SimpleNamespace(returncode=missing))
    errors = " ".join(network.module.check(staged(tmp_path, network.module, config(interfaces=ifs))))
    assert ("linux-image-amd64" in errors) == bool(missing)


def test_bridge_and_bond_files(tmp_path):
    ifs = config().dict()["interfaces"] + [
        {"id": "br", "device": "br0", "role": "opt", "mode": "static", "kind": "bridge", "members": ["eth5", "eth6"]},
        {"id": "bo", "device": "bond0", "role": "opt", "mode": "static", "kind": "bond", "members": ["eth7", "eth8"]}]
    cfg = config(interfaces=ifs)
    f = files(network.module, cfg)
    assert "Kind=bridge" in f["05-argos-br0.netdev"].content and "Bridge=br0" in f["05-argos-eth6.network"].content
    assert "Mode=active-backup" in f["05-argos-bond0.netdev"].content and "Bond=bond0" in f["05-argos-eth7.network"].content
    assert network.module.check(staged(tmp_path, network.module, cfg)) == []
    assert {"br0", "eth5", "bond0", "eth8"} <= network.owned(cfg)


def test_router_advertisement():
    ifs = config().dict()["interfaces"]
    ifs[0].update(ipv6_ra=True, addresses={"a": ["10.0.0.2/24", "2001:db8:1::2/64"], "b": ["2001:db8:1::3/48"]})
    cfg = config(interfaces=ifs)
    (nets, dns), = network.announced(cfg, "a").values()
    assert [str(n) for n, _, _ in nets] == ["2001:db8:1::/64"] and str(dns) == "2001:db8:1::2"
    assert network.announced(cfg, "b") == {}              # clients cannot build addresses from a /48
    p = network.ra_packet(nets, dns, 1800)
    assert p[0] == 134 and len(p) == 16 + 32 + 24 and p[16:19] == b"\x03\x04\x40"
    assert len(network.ra_packet([], None, 0)) == 16


def test_announcements_repeat_quickly_then_slow_down(monkeypatch):
    a, sent = network.Announcer(), []
    monkeypatch.setattr(a, "_solicited", lambda dev: False)
    monkeypatch.setattr(a, "_send", lambda dev, what, life: sent.append(now))
    for now in range(100, 300):
        a.step({"lan": ([("prefix", 1, 1)], None)}, now)
    assert sent == [100, 105, 110, 115, 120, 125, 185, 245]


def test_warns_when_a_provider_repeats_the_lan(monkeypatch):
    def fake(*args, **kw):
        return json.dumps([{"addr_info": [{"local": "10.0.0.57", "prefixlen": 24}]}]) if args[-1] == "eth0" else "[]"
    monkeypatch.setattr(network, "cmd", fake)
    warning, = network.module._overlaps(config(), "a")
    assert "10.0.0.0/24" in warning and "w0" in warning and "lan" in warning


class Kernel:
    """Just enough of `ip` to see that a second pass changes nothing and unload leaves nothing."""
    def __init__(self):
        self.rules, self.routes, self.writes = {}, {("-4", "main"): ("static", ["via", "10.9.0.254", "dev", "eth1"])}, 0

    def __call__(self, *a, check=True):
        a = [str(x) for x in a]
        if a[0] != "ip":
            return ""
        fam = a[1] if a[1] in ("-4", "-6") else "-4"
        a = [x for x in a[1:] if x not in ("-4", "-6")]
        if a == ["rule"]:
            return "".join(f"{p}:\t{t.replace('oif eth1 ', 'oif eth1 [detached] ')}\n" for (f, p), t in sorted(self.rules.items()) if f == fam)
        if a[0] == "-j":
            out = []
            for (f, t), (proto, hop) in self.routes.items():
                if f == fam and proto == wan.PROTO:
                    out.append({"gateway": hop[1], "dev": hop[3], **({} if t == "main" else {"table": t})})
            return json.dumps(out)
        if a[:3] == ["route", "show", "default"]:
            return "".join(f"default {' '.join(h)} proto {p}\n" for (f, t), (p, h) in self.routes.items() if (f, t) == (fam, "main"))
        self.writes += 1
        if a[:2] == ["rule", "add"]:
            self.rules[fam, a[3]] = " ".join(a[4:])
        elif a[:2] == ["rule", "del"]:
            del self.rules[fam, a[3]]
        elif a[1] == "replace":
            table = a[a.index("table") + 1] if "table" in a else "main"
            v = a.index("via")
            self.routes[fam, table] = (a[a.index("proto") + 1], a[v:v + 4])
        elif a[1] == "del":
            self.routes.pop((fam, a[a.index("table") + 1]), None)
        return ""


def test_apply_is_idempotent_and_unload_restores(monkeypatch):
    kernel = Kernel()
    before = dict(kernel.routes)
    monkeypatch.setattr(wan, "cmd", kernel)

    def look(self):
        self.hop, self.carrier = "10.9.0.1", True
    monkeypatch.setattr(wan.Link, "look", look)
    m, cfg = wan.Wan(), config()
    m.apply(cfg, "a", [])
    assert kernel.routes["-4", "main"] == (wan.PROTO, ["via", "10.9.0.1", "dev", "eth0"])
    assert len(kernel.rules) == 5
    done = kernel.writes
    m.apply(cfg, "a", [])
    assert kernel.writes == done
    m.links[0].up = False
    m._sync()
    assert ("-4", "1101") not in kernel.rules and ("-4", "1301") in kernel.rules
    assert kernel.routes["-4", "main"][1][3] == "eth1"
    m.unload()
    assert kernel.rules == {} and kernel.routes == before
    m.unload()
    assert kernel.rules == {} and kernel.routes == before


def test_connections_of_a_lost_link_wait_for_another_one(monkeypatch):
    ran = []
    monkeypatch.setattr(wan, "cmd", lambda *a, **k: ran.append(a[5]) or "")
    w = wan.Wan()
    monkeypatch.setattr(w, "_sync", lambda: None)
    a, b = link(1), link(2)
    for l in a, b:
        l.up, l.hop = True, "x"
    w.links = [a, b]
    a.up = False
    w._change([a])
    assert ran == ["0x101/0xfff"]                    # the other link takes them now
    b.up = False
    w._change([b])
    assert len(ran) == 1                             # nobody can: the other firewall may still save them
    a.up = True
    w._change([])
    w._change([])
    assert ran[1:] == ["0x102/0xfff"]
    a.up = False
    w._change([a])
    a.up = True
    w._change([])
    assert len(ran) == 2                             # the same link came back: its connections go on


def test_main_link_takes_its_connections_back(monkeypatch):
    ran = []
    monkeypatch.setattr(wan, "cmd", lambda *a, **k: ran.append(a[5]) or "")
    w, a, b = wan.Wan(), link(1), link(2)
    w.links = [a, b]

    def turn(first, second, up=True):
        def sync():
            a.active, b.active = second == a, second == b
        monkeypatch.setattr(w, "_sync", sync)
        a.active, b.active, a.up, b.up = first == a, first == b, True, up
        w._change([])
    turn(b, a)
    assert not ran                                   # only when asked for
    a.take_back = True
    turn(b, a)
    assert ran == ["0x2000102/0x2000fff"]            # what came by that link, or by a rule, has no such bit
    turn(a, a), turn(a, b)
    assert len(ran) == 1


def test_ipv6_over_pppoe_uses_the_session_as_next_hop(tmp_path, monkeypatch):
    monkeypatch.setattr(wan, "SYS", tmp_path)
    for dev in "ppp_w1", "eth1":
        (tmp_path / dev).mkdir()
        (tmp_path / dev / "carrier").write_text("1\n")
        (tmp_path / dev / "flags").write_text("0x1091\n")
    gw = SimpleNamespace(id="g", address="ra", monitor="2001:4860:4860::8888", description="", interval_s=1,
                         loss_down_pct=20, latency_down_ms=500, tier=1, weight=1, take_back=False)
    ppp, cable = wan.Link(1, gw, "ppp_w1"), wan.Link(2, gw, "eth1")
    ppp.look(), cable.look()
    assert (ppp.hop, ppp.via, cable.hop) == (wan.DIRECT, None, None)     # no router announced on the cable


def test_first_installation_undone_keeps_the_addresses_that_were_there(tmp_path, monkeypatch):
    have = {"lan0": {"10.1.0.2/24"}, "wan0": set()}

    def cmd(*args, check=True):
        if args == ("ip", "-j", "link"):
            return json.dumps([{"ifname": d} for d in have])
        if args == ("ip", "-j", "addr"):
            return json.dumps([{"ifname": d, "addr_info": [
                {"local": a.split("/")[0], "prefixlen": int(a.split("/")[1]), "scope": "global"} for a in l]} for d, l in have.items()])
        if args[:2] == ("ip", "addr"):
            _, _, what, a, _, dev = args
            (have[dev].discard if what == "del" else have[dev].add)(a)
        return ""
    monkeypatch.setattr(network, "cmd", cmd)
    monkeypatch.setattr(network.subprocess, "run", lambda *a, **k: SimpleNamespace(returncode=0))
    monkeypatch.setattr(network.time, "sleep", lambda s: None)
    monkeypatch.setattr(network, "NETWORKD", tmp_path / "network")
    monkeypatch.setattr(network, "DROPIN", tmp_path / "conf.d" / "argos.conf")
    monkeypatch.setattr(network.Network, "_ifupdown", lambda self, devices: set())
    n = network.Network()
    ours = {f"{network.PREFIX}lan0.network": "Address=10.1.0.2/24\nAddress=10.1.0.9/24\n",
            f"{network.PREFIX}wan0.network": "Address=10.2.0.2/24\n"}
    n._load({"lan0", "wan0"}, ours, {})
    have.update(lan0={"10.1.0.2/24", "10.1.0.9/24"}, wan0={"10.2.0.2/24"})
    n._load(set(), {}, ours)
    assert have == {"lan0": {"10.1.0.2/24"}, "wan0": set()}
    n._load({"lan0"}, ours, {})
    have["lan0"] = set()                     # networkd dropped it on the way out
    n._load(set(), {}, ours)
    assert have["lan0"] == {"10.1.0.2/24"}


def test_mac_and_bond_mode_files(tmp_path):
    ifs = config().dict()["interfaces"] + [
        {"id": "bo", "device": "bond0", "role": "opt", "mode": "static", "kind": "bond", "members": ["eth7", "eth8"],
         "bond_mode": "802.3ad", "mac_address": {"a": "02:00:00:00:00:0A", "b": "02:00:00:00:00:0b"}}]
    ifs[1]["mac_address"] = {"a": "02:00:00:00:00:01"}
    wan_file, cfg = f"05-argos-{ifs[1]['device']}.network", config(interfaces=ifs)
    f = files(network.module, cfg)
    bond = f["05-argos-bond0.netdev"].content
    assert "Mode=802.3ad\nTransmitHashPolicy=layer3+4\nLACPTransmitRate=fast\n" in bond and "MACAddress=02:00:00:00:00:0a" in bond
    assert "MACAddress=02:00:00:00:00:01" in f[wan_file].content and "MACAddress" not in f["05-argos-bond0.network"].content
    other = {Path(x.path).name: x.content for x in network.module.render(cfg, "b")}
    assert "MACAddress" not in other[wan_file] and "02:00:00:00:00:0b" in other["05-argos-bond0.netdev"]
    ifs[1].update(mode="unmanaged", addresses={})
    with pytest.raises(ValueError, match="trocar o MAC"):
        network.module.render(config(interfaces=ifs), "a")


def test_card_gets_its_own_mac_back(monkeypatch):
    own, spoof, earlier = "52:00:00:00:00:01", "02:00:00:00:00:01", "02:00:00:00:00:99"
    card, downs = {"now": own, "up": True, "live": True}, []

    def cmd(*args, check=True):
        if args == ("ip", "-j", "link"):
            return json.dumps([{"ifname": "test9", "address": card["now"], **({"permaddr": own} if card["now"] != own else {})}])
        if args[-1] in ("up", "down"):
            card["up"] = args[-1] == "up"
            downs.append(args[-1])
        elif card["up"] and not card["live"]:
            raise RuntimeError("busy")
        else:
            card["now"] = args[-1]
        return ""
    monkeypatch.setattr(network, "cmd", cmd)
    n = network.Network()
    ours = network._macs({"05-argos-test9.network": f"[Link]\nMACAddress={spoof}\n", "05-argos-x.network": "[Link]\n"})
    assert ours == {"test9": spoof}
    n._change_macs({}, {**ours, "gone0": spoof}, undo=False)
    assert card["now"] == spoof
    n._change_macs(ours, {}, undo=False)
    assert card["now"] == own and downs == []
    card["live"] = False                     # a driver that refuses while the card is up
    n._change_macs({}, ours, undo=False)
    assert card["now"] == spoof and downs == ["down", "up"] and card["up"]
    n.macs = {"test9": earlier}              # undo: what was there before ARGOS, not the factory address
    n._change_macs(ours, {}, undo=True)
    assert card["now"] == earlier


def test_warns_about_ports_the_switch_left_out(tmp_path, monkeypatch):
    monkeypatch.setattr(network, "SYS", tmp_path)
    cfg = config(interfaces=config().dict()["interfaces"] + [
        {"id": "bo", "device": "bond0", "role": "opt", "mode": "static", "kind": "bond", "members": ["eth7", "eth8"], "bond_mode": "802.3ad"}])

    def put(path, text):
        (tmp_path / path).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / path).write_text(text + "\n")
    put("bond0/bonding/ad_aggregator", "1"), put("bond0/bonding/ad_partner_mac", "00:11:22:33:44:55")
    for port, group in ("eth7", "1"), ("eth8", "2"):
        put(f"{port}/bonding_slave/mii_status", "up"), put(f"{port}/bonding_slave/ad_aggregator_id", group)
    n = network.Network()
    assert n._outside_bond(cfg) == []        # the first look may be in the middle of the talk
    warning, = n._outside_bond(cfg)
    assert "eth8" in warning
    put("bond0/bonding/ad_partner_mac", "00:00:00:00:00:00")
    n._outside_bond(cfg)
    assert len(n._outside_bond(cfg)) == 2    # nobody on the other side talks LACP
    put("eth8/bonding_slave/mii_status", "down")
    assert len(n._outside_bond(cfg)) == 1    # no cable is another problem


def test_pair_shares_the_router_address(monkeypatch):
    lan = {**config().dict()["interfaces"][0], "ipv6_ra": True}
    ifs = [lan, *config().dict()["interfaces"][1:], {"id": "s", "device": "eth3", "role": "sync", "mode": "static",
                                                     "addresses": {"a": ["172.31.0.1/30"], "b": ["172.31.0.2/30"]}}]
    assert network.router_addresses(config(interfaces=ifs)) == {}        # a single firewall uses its own
    pair = config(interfaces=ifs, ha={"enabled": True, "secret": "s" * 40, "sync_interface": "s", "nodes": {
        "a": {"name": "fw1", "sync_address": "172.31.0.1"}, "b": {"name": "fw2", "sync_address": "172.31.0.2"}}})
    shared = network.router_addresses(pair)
    address = shared["eth2"]
    assert list(shared) == ["eth2"] and address.is_link_local

    log = []
    monkeypatch.setattr(network, "cmd", lambda *a, check=True: log.append(a[3]) or "")
    a = network.Announcer()

    def solicited(dev):
        if dev not in a.socks:               # like the real one: a new socket announces at once
            a.socks[dev] = SimpleNamespace(close=lambda: None)
            a.sent.pop(dev, None)
        return False
    monkeypatch.setattr(a, "_solicited", solicited)
    monkeypatch.setattr(a, "_packet", lambda dev, data, source: log.append((data[0], int.from_bytes(data[6:8], "big"), source)))
    monkeypatch.setattr(a, "_move", lambda dev, addresses: log.append(addresses))
    wanted, inside = {"eth2": ([(network.ipaddress.ip_network("2001:db8:1::/64"), 1, 1)], None)}, ["x"]
    a.step({}, 100, shared, True)
    a.step({}, 101, shared, True)
    assert log == ["del"]                    # a leftover from before the daemon started, looked at once
    log.clear()
    a.step(wanted, 102, shared, False, {"eth2": inside})
    assert log == ["replace", (134, 1800, address), [address, "x"]]
    log.clear()
    a.step({}, 103, shared, True)            # the other one takes over: withdrawing the router would undo its announcement
    assert log == ["del"]
    a.step(wanted, 104, shared)
    log.clear()
    a.step({}, 105, {}, False)               # announcements switched off
    assert log == [(134, 0, address), "del"]


def test_neighbour_packet():
    a = network.ipaddress.IPv6Address("fe80::1")
    p = network.neighbour_packet(a, "02:00:00:00:00:0a")
    assert len(p) == 32 and p[0] == 136 and p[4] == 0xa0 and p[8:24] == a.packed and p[24:] == bytes([2, 1, 2, 0, 0, 0, 0, 10])


def test_a_changed_bond_is_first_forgotten():
    files = {f"05-argos-{n}": t for n, t in {"bond0.netdev": "x", "bond0.network": "x", "br0.netdev": "x", "eth8.network": "[Network]\nBridge=br0\n",
             "eth7.network": "[Network]\nLinkLocalAddressing=no\nBond=bond0\n", "eth2.network": "[Network]\nVLAN=eth2.7\nVLAN=eth2.8\nAddress=10.0.0.2/24\n"}.items()}
    assert network._without(files, ["bond0"]) == {"05-argos-bond0.netdev": None, "05-argos-bond0.network": None,
                                                  "05-argos-eth7.network": "[Network]\nLinkLocalAddressing=no\n"}
    assert network._without(files, ["eth2.7"]) == {"05-argos-eth2.network": "[Network]\nVLAN=eth2.8\nAddress=10.0.0.2/24\n"}


def test_a_card_never_stays_without_an_address(monkeypatch, tmp_path):
    """keepalived hands the command over when the card of the LAN has no address, even for a moment."""
    ran = []
    monkeypatch.setattr(network, "cmd", lambda *a, **k: ran.append(a))
    monkeypatch.setattr(network, "NETWORKD", tmp_path)
    monkeypatch.setattr(network, "DROPIN", tmp_path / "x.conf.d" / "argos.conf")
    monkeypatch.setattr(network.subprocess, "run", lambda *a, **k: SimpleNamespace(returncode=0))
    m = type(network.module)()
    monkeypatch.setattr(m, "_ifupdown", lambda devices: set())
    monkeypatch.setattr(m, "_change_macs", lambda *a, **k: None)
    name = "05-argos-lan0.network"
    m._load(["lan0"], {name: "Address=10.0.0.12/24\nAddress=10.9.0.1/24\n"}, {name: "Address=10.0.0.2/24\nAddress=10.9.0.1/24\n"})
    assert [a for a in ran if a[1] == "addr"] == [("ip", "addr", "add", "10.0.0.12/24", "dev", "lan0"), ("ip", "addr", "del", "10.0.0.2/24", "dev", "lan0")]
