import json
from pathlib import Path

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
    ({"address": "fe80::1%eth0", "monitor": "2001:db8::1"}, "zona"),
])
def test_wan_check_refuses(tmp_path, change, text):
    gws = config().dict()["gateways"]
    try:
        cfg = config(gateways=[gws[0], {**gws[1], **change}])
    except ValueError:
        return                                            # the model may refuse it first
    assert text in " ".join(wan.module.check(staged(tmp_path, wan.module, cfg)))


def test_goes_down_at_the_configured_loss():
    assert play(link(), 100, [5] * 8 + [None] * 3) == []
    news = play(link(), 100, [5] * 8 + [None] * 4)
    assert news == [(11, "4 de 10 sondas perdidas")]


def test_goes_down_on_latency():
    assert play(link(latency_down_ms=100), 100, [5] * 6 + [300] * 4) == [(9, "latência acima de 100 ms")]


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
