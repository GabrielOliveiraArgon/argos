import ipaddress
import json
import random
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))
from argos import ipv6
from argos.model import Config
from argos.modules import network, wan
from provider6 import answer

P1, P2 = "2804:14c:aa00::/56", "2804:14c:bb00::/56"


def config(**over):
    return Config(interfaces=[
        {"id": "w0", "device": "eth0", "role": "wan", "mode": "dhcp", "ipv6": "auto"},
        {"id": "lan", "device": "eth2", "role": "lan", "mode": "static", "addresses": {"a": ["10.0.0.2/24"]}, "ipv6_from": "w0"},
        {"id": "guest", "device": "eth3", "role": "opt", "mode": "static", "addresses": {"a": ["10.0.9.2/24"]},
         "ipv6_from": "w0", "ipv6_subnet": 7}],
        gateways=[{"id": "g0", "interface": "w0", "address": "ra", "monitor": "2001:4860:4860::8888"}], **over)


class Provider:
    """Connects a client to the test server without a network."""
    def __init__(self, monkeypatch, conf):
        self.conf, self.seen, self.box, self.deaf = conf, [], [], False
        monkeypatch.setattr(ipv6.Client, "_send", lambda c, data: self.take(data))
        monkeypatch.setattr(ipv6.Client, "_receive", lambda c: [self.box.pop(0) for _ in list(self.box)])

    def take(self, data):
        self.seen.append(data[0])
        if not self.deaf:
            self.box.append(answer(data, self.conf))


@pytest.fixture
def auto(monkeypatch, tmp_path):
    monkeypatch.setattr(ipv6, "STATE", tmp_path / "shared" / "ipv6.json")
    monkeypatch.setattr(ipv6, "duid", lambda cfg: b"\0\4" + b"x" * 16)
    monkeypatch.setattr(ipv6, "cmd", lambda *a, **k: "")
    return ipv6.Auto()


def test_client_gets_renews_and_rebinds(monkeypatch):
    p = Provider(monkeypatch, {"prefix": P1, "life": 100})
    c = ipv6.Client("eth0", b"id", b"\0\0\0\1")
    changes = [t for t in range(0, 40) if c.step(t)]
    assert p.seen == [ipv6.SOLICIT, ipv6.REQUEST] and changes == [2]
    assert c.lease["prefix"] == P1
    assert [t for t in range(40, 60) if c.step(t)] and p.seen[2:] == [ipv6.RENEW]
    p.deaf = True
    for t in range(60, 190):
        c.step(t)
    assert ipv6.REBIND in p.seen and c.lease               # still valid while the provider is silent
    for t in range(190, 270):
        c.step(t)
    assert c.lease is None and p.seen[-1] == ipv6.SOLICIT


def test_client_ignores_what_is_not_for_it():
    c = ipv6.Client("eth0", b"id", b"\0\0\0\1")
    c.kind = ipv6.REQUEST
    good = answer(bytes([ipv6.REQUEST]) + c.txid + ipv6.option(1, b"id") + ipv6.option(25, b"\0\0\0\1" + bytes(8)), {"prefix": P1})
    assert not c._handle(good[:1] + b"zzz" + good[4:], 0)  # another transaction
    c.duid = b"other"
    assert not c._handle(good, 0)
    c.duid, c.server = b"id", b"another server"
    assert not c._handle(good, 0)
    c.server = b"\0\3\0\1server"
    for cut in range(4, len(good)):
        try:
            c._handle(good[:cut], 0)
        except ValueError:
            pass
        c.kind, c.txid = ipv6.REQUEST, good[1:4]
    assert c._handle(good, 0) and c.lease["prefix"] == P1


def test_hostile_replies_change_nothing(monkeypatch):
    """Damaged, huge and random packets, with the right transaction, never raise out of step() nor give a lease."""
    rnd = random.Random(6)
    c = ipv6.Client("eth0", b"id", b"\0\0\0\1")
    box = []
    monkeypatch.setattr(c, "_send", lambda data: None)
    monkeypatch.setattr(c, "_receive", lambda: [box.pop()] if box else [])
    for n in range(3000):
        c.kind, c.txid, c.server = ipv6.REQUEST, b"abc", b"\0\3\0\1server"
        asked = bytes([ipv6.REQUEST]) + b"abc" + ipv6.option(1, b"id") + ipv6.option(25, b"\0\0\0\1" + bytes(8))
        good = bytearray(answer(asked, {"prefix": P1}))
        kind = n % 3
        if kind == 0:
            good[rnd.randrange(4, len(good))] ^= 1 << rnd.randrange(8)
        elif kind == 1:
            good = good[:4] + rnd.randbytes(rnd.randrange(200))
        else:
            good = good[:rnd.randrange(len(good))] + bytes(rnd.choice([0, 60000]))
        box.append(bytes(good))
        c.step(n)
        if c.lease:                                        # one flipped bit, or zeros at the end, may still be a valid reply
            assert kind != 1 and ipaddress.ip_network(c.lease["prefix"]).subnet_of(ipaddress.ip_network("2000::/3"))
            c.lease = None


@pytest.mark.parametrize("prefix", ["fe80::/56", "::/16", "ff00::/56", "fd00:1::/56", "2800::/12"])
def test_client_refuses_unusable_prefixes(prefix):
    asked = bytes([ipv6.REQUEST]) + b"abc" + ipv6.option(1, b"id") + ipv6.option(25, b"\0\0\0\1" + bytes(8))
    assert ipv6.read_lease(ipv6.options(answer(asked, {"prefix": prefix})[4:]), b"\0\0\0\1") is None


def test_inside_networks_and_prefix_change(monkeypatch, auto):
    p, cfg = Provider(monkeypatch, {"prefix": P1, "life": 100}), config()
    for t in range(5):
        auto.step(cfg, True, t)
    a = auto.announced(cfg)
    assert str(a["eth2"][0][0]) == "2804:14c:aa00::/64" and str(a["eth3"][0][0]) == "2804:14c:aa00:7::/64"
    p.conf["prefix"] = P2
    for t in range(5, 70):
        auto.step(cfg, True, t)
    new, old = auto.announced(cfg)["eth2"]
    assert str(new[0]) == "2804:14c:bb00::/64" and new[1] > 0
    assert str(old[0]) == "2804:14c:aa00::/64" and old[1] == 0 and 7100 < old[2] <= 7200
    assert json.loads(ipv6.STATE.read_text())["w0"]["prefix"] == P2 and ipv6.STATE.stat().st_mode & 0o777 == 0o600


def test_the_other_node_announces_at_once(monkeypatch, auto):
    p, cfg = Provider(monkeypatch, {"prefix": P1}), config()
    for t in range(5):
        auto.step(cfg, True, t)
    other = ipv6.Auto()
    other.step(cfg, False, 0)
    assert not other.clients                                # the standby never asks
    p.deaf = True
    assert other.step(cfg, True, 1)
    assert str(other.announced(cfg)["eth2"][0][0]) == "2804:14c:aa00::/64"
    auto.step(cfg, False, 6)
    assert not auto.clients


def test_switching_off_withdraws(monkeypatch, auto):
    Provider(monkeypatch, {"prefix": P1})
    cfg = config()
    for t in range(5):
        auto.step(cfg, True, t)
    off = cfg.copy(deep=True)
    off.interfaces[0].ipv6 = "none"
    auto.step(off, True, 6)
    assert [x[1] for x in auto.announced(off)["eth2"]] == [0]


def test_small_prefix_is_a_warning(auto):
    cfg = config()
    auto.state, auto.serving = {"w0": {"prefix": "2804:14c:aa00::/62", "preferred": 9e9, "valid": 9e9, "old": {}}}, True
    auto.sync(cfg, {})
    assert len(auto.warnings) == 1 and "guest" in auto.warnings[0]
    assert "eth2" in auto.announced(cfg) and "eth3" not in auto.announced(cfg)


def test_damaged_state_file_is_ignored(auto):
    ipv6.STATE.parent.mkdir()
    for text in ("", "[]", '{"w0": 1}', '{"w0": {"prefix": "x; flush ruleset", "preferred": 1, "valid": 1, "old": {}}}'):
        ipv6.STATE.write_text(text)
        assert auto._load() == {}


def test_files():
    f = {Path(x.path).name: x.content for x in network.module.render(config(), "a")}
    text = f["05-argos-eth0.network"]
    assert "IPv6AcceptRA=yes" in text and "UseDelegatedPrefix=no" in text and "RouteTable=99" in text
    assert "IPv6AcceptRA=no" in f["05-argos-eth2.network"]
    cfg = config()
    cfg.interfaces[0].mode = "unmanaged"
    with pytest.raises(ValueError, match="w0"):
        network.module.render(cfg, "a")


def test_next_hop_from_the_announcement():
    row = "{} 00 {} 00 {} {:08x} 00000001 00000000 00000003 {:>8}\n"
    zero, hop = "0" * 32, "fe80000000000000505400fffe123456"
    table = (row.format(zero, zero, hop, 1024, "eth0")       # ours: must not feed itself
             + row.format(zero, zero, hop.replace("56", "99"), 4000, "eth1") + row.format(zero, zero, hop, 4000, "eth0"))
    assert wan.announced_router(table, "eth0") == "fe80::5054:ff:fe12:3456"
    assert wan.announced_router(table.splitlines()[0], "eth0") is None
