import json
import shutil
import time

import pytest

from argos.model import Config
from argos.modules import dhcp as H


def config(vip=True, **scope):
    ha = {"enabled": True, "secret": "x" * 32, "sync_interface": "lan",
          "nodes": {"a": {"sync_address": "172.31.0.1"}, "b": {"sync_address": "172.31.0.2"}},
          "virtual_ips": [{"id": "v", "interface": "lan", "address": "192.168.50.1/24", "vrid": 5}]} if vip else {}
    return Config(interfaces=[{"id": "lan", "device": "lan0", "role": "lan", "mode": "static",
                               "addresses": {"a": ["192.168.50.2/24"], "b": ["192.168.50.3/24"]}}], ha=ha,
                  dhcp=[{"id": "s", "interface": "lan", "range_start": "192.168.50.100", "range_end": "192.168.50.200",
                         "reservations": [{"id": "r", "mac": "52:54:00:AA:00:01", "address": "192.168.50.20", "hostname": "balcao"}], **scope}])


def test_router_is_the_virtual_address():
    assert "option:router,192.168.50.1\n" in H.module.render(config(), "b")[0].content
    t = H.module.render(config(vip=False), "b")[0].content
    assert "option:router,192.168.50.3\n" in t and "option:dns-server,192.168.50.3\n" in t
    assert "dhcp-host=52:54:00:aa:00:01,192.168.50.20,balcao\n" in t and "port=0\n" in t


@pytest.mark.parametrize("scope,text", [
    ({"range_end": "192.168.51.9"}, "não cabe"), ({"range_start": "192.168.50.201"}, "não cabe"),
    ({"reservations": [{"id": "r", "mac": "52:54:00:00:00:01", "address": "10.0.0.1"}]}, "fora das redes"),
    ({"netmask": "255.0.255.0"}, "máscara")])
def test_check_refuses(tmp_path, scope, text):
    f = tmp_path / "d"
    f.write_text(H.module.render(config(**scope), "a")[0].content)
    assert text in H.module.check({H.CONF: f})[0]


def test_options_and_network_boot(tmp_path):
    boot = {"boot_server": "192.168.50.9", "boot_file": "pxelinux.0"}
    options = [{"code": 66, "value": "10.0.0.5"}, {"code": 42, "kind": "ip", "value": "10.0.0.5, 10.0.0.6"}, {"code": 26, "kind": "number", "value": "1400"}]
    t = H.module.render(config(options=options, boot_file_uefi="uefi/x64.efi", **boot), "a")[0].content
    assert 'dhcp-option=tag:s,66,"10.0.0.5"\ndhcp-option=tag:s,42,10.0.0.5,10.0.0.6\ndhcp-option=tag:s,26,1400\n' in t
    assert "dhcp-match=set:boot-uefi,option:client-arch,7\n" in t
    assert "dhcp-boot=tag:s,tag:!boot-uefi,pxelinux.0,,192.168.50.9\ndhcp-boot=tag:s,tag:boot-uefi,uefi/x64.efi,,192.168.50.9\n" in t
    if shutil.which("dnsmasq"):
        (tmp_path / "d").write_text(t)
        assert H.module.check({H.CONF: tmp_path / "d"}) == []
    one = H.module.render(config(**boot), "a")[0].content
    assert "dhcp-boot=tag:s,pxelinux.0,,192.168.50.9\n" in one and "boot-uefi" not in one


def test_leases(tmp_path, monkeypatch):
    f = tmp_path / "l"
    monkeypatch.setattr(H, "LEASES", f)
    m = H.DhcpModule()
    m.cfg = config()
    end = int(time.time()) + 60
    f.write_text(f"{end} 52:54:00:00:00:09 192.168.50.101 pc *\n1 52:54:00:00:00:08 192.168.50.102 old *\nduid 00:01\n")
    got = m.leases()
    assert [(x["address"], x["static"]) for x in got] == [("192.168.50.20", True), ("192.168.50.101", False)]


def test_only_the_active_node_serves(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(H, "LEASES", tmp_path / "dhcp.leases")
    monkeypatch.setattr(H, "GIVEN", tmp_path / "dhcp.json")

    class R:
        returncode, stderr = 0, ""
    monkeypatch.setattr(H, "run", lambda *a, **k: calls.append(a[1]) or R)
    m = H.DhcpModule()
    m.apply(config(), "a", ["x"])
    assert calls == [] and not m.serving             # role unknown: hands off
    m.state = {"ha_role": "backup"}
    m.apply(config(), "a", [])
    assert calls == ["is-active", "stop"] and not m.serving
    m.state["ha_role"] = "master"
    m.apply(config(), "a", ["x"])
    assert calls[-1] == "restart" and m.serving
    m.apply(config(), "a", [])
    assert calls[-1] == "is-active"                  # nothing changed, nothing restarted


def test_the_other_firewall_knows_what_was_given(tmp_path, monkeypatch):
    """Without it the reserve gives the same address to a second computer, and the first firewall does it when it returns."""
    monkeypatch.setattr(H, "LEASES", tmp_path / "dhcp.leases")
    monkeypatch.setattr(H, "GIVEN", tmp_path / "shared/dhcp.json")
    active = []
    monkeypatch.setattr(H, "run", lambda *a, **k: type("R", (), {"returncode": 0 if a[1] == "restart" or active else 3, "stderr": ""}))
    pc = "2000000000 52:54:00:00:00:0{} 192.168.50.{} pc 01:52".format
    H.LEASES.write_text(pc(1, 101) + "\n" + pc(2, 102) + "\n" + pc(3, 103) + "\nduid 00:01\n")
    H.GIVEN.parent.mkdir()
    H.GIVEN.write_text(json.dumps({"leases": [pc(1, 105), pc(4, 102), "evil\ndhcp-script=/x", 7]}))     # 1 moved, 102 has another owner
    m = H.DhcpModule()
    m.state = {"ha_role": "backup"}
    m.apply(config(), "a", [])
    assert pc(2, 102) in H.LEASES.read_text()        # the reserve only waits
    m.state["ha_role"] = "master"
    m.apply(config(), "a", [])
    now = [pc(1, 105), pc(4, 102), pc(3, 103)]
    assert H.LEASES.read_text().splitlines() == now and json.loads(H.GIVEN.read_text())["leases"] == now
    active.append(1)
    H.LEASES.write_text(pc(5, 106) + "\n")           # dnsmasq goes on: its file is never touched while it runs
    m.apply(config(), "a", ["x"])
    assert H.LEASES.read_text() == pc(5, 106) + "\n" and json.loads(H.GIVEN.read_text())["leases"] == [pc(5, 106)]
    active.clear()
    for damaged in ("{", "[]", '{"leases": 7}'):
        H.GIVEN.write_text(damaged)
        m.apply(config(), "a", [])
        assert H.LEASES.read_text() == pc(5, 106) + "\n" and m.serving
    H.LEASES.unlink()
    H.GIVEN.unlink()
    m.apply(config(vip=False), "a", ["x"])
    assert not H.GIVEN.exists() and not H.LEASES.exists()                                          # alone: nothing to copy


def test_only_known_computers(tmp_path):
    doc = json.loads(config(known_only=True).json())
    doc["devices"] = {"known": [{"id": "a", "name": "A", "macs": ["52:54:00:aa:00:02", "52:54:00:aa:00:01"]}, {"id": "b", "name": "B", "macs": ["52:54:00:aa:00:03"], "blocked": True}]}
    t = H.module.render(Config(**doc), "a")[0].content
    assert "dhcp-ignore=tag:lan0,tag:!known,tag:!known-othernet\n" in t and "dhcp-host=52:54:00:aa:00:02,set:registered\n" in t
    assert t.count("aa:00:01") == 1 and "aa:00:03" not in t           # the reservation is enough; a blocked device is not welcome
    (tmp_path / "d").write_text(t)
    if shutil.which("dnsmasq"):
        assert H.module.check({H.CONF: tmp_path / "d"}) == []
    assert "dhcp-ignore" not in H.module.render(config(), "a")[0].content


def test_relay():
    doc = json.loads(config().json())
    relay = {"id": "r", "interface": "lan", "servers": ["10.0.0.5", "10.0.0.6"]}
    with pytest.raises(ValueError, match="two sources"):
        Config(**{**doc, "dhcp_relays": [relay]})
    doc.update(dhcp=[], dhcp_relays=[relay])
    t = H.module.render(Config(**doc), "a")[0].content
    assert "dhcp-relay=192.168.50.1,10.0.0.5\ndhcp-relay=192.168.50.1,10.0.0.6\n" in t and "interface=lan0\n" in t and "dhcp-range" not in t
    from argos.modules.firewall import module as fw
    assert 'iifname { "lan0" } udp sport 68 udp dport 67 accept' in fw.render(Config(**doc), "a")[0].content
