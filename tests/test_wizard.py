import copy
import pathlib
import re

import pytest

from argos import setup_cli
from argos.wizard import AnswerError, build

FULL = {
    "site_name": "1o Oficio de Exemplo", "node": "a",
    "lan": {"device": "eth2", "address": "192.168.0.2/24"},
    "wans": [{"device": "eth0", "mode": "static", "address": "203.0.113.2/29", "gateway": "203.0.113.1", "name": "Fibra"},
             {"device": "eth1", "mode": "dhcp"}],
    "sync": {"device": "eth3", "address": "172.31.255.1/30"},
    "dhcp": {"enabled": True, "start": "192.168.0.100", "end": "192.168.0.200"},
    "ha": {"enabled": True, "lan_vip": "192.168.0.1/24", "peer_lan": "192.168.0.3/24", "peer_sync": "172.31.255.2/30",
           "wans": [{"vip": "203.0.113.4/29", "peer_address": "203.0.113.3/29"}, None]},
}


def changed(path, value):
    a = copy.deepcopy(FULL)
    *head, last = [int(k) if k.isdigit() else k for k in path.split(".")]
    cur = a
    for k in head:
        cur = cur[k]
    cur[last] = value
    return a


def test_full_ha():
    c = build(FULL)
    assert [(i.id, i.device, i.mode) for i in c.interfaces] == [
        ("lan", "eth2", "static"), ("wan1", "eth0", "static"), ("wan2", "eth1", "dhcp"), ("sync", "eth3", "static")]
    assert c.iface("lan").addresses == {"a": ["192.168.0.2/24"], "b": ["192.168.0.3/24"]}
    assert [(g.address, g.tier) for g in c.gateways] == [("203.0.113.1", 1), ("dhcp", 2)]
    assert c.ha.nodes["b"].sync_address == "172.31.255.2"
    assert len({v.vrid for v in c.ha.virtual_ips}) == 2
    assert [(o.interface, o.to) for o in c.firewall.outbound] == [("wan1", "203.0.113.4"), ("wan2", None)]
    assert build(FULL).ha.secret != c.ha.secret


def test_node_b_mirrors_addresses():
    c = build(changed("node", "b"))
    assert c.iface("lan").addresses == {"b": ["192.168.0.2/24"], "a": ["192.168.0.3/24"]}
    assert c.ha.nodes["b"].sync_address == "172.31.255.1"


def test_single_node_one_wan():
    c = build({"site_name": "X", "lan": {"device": "eth1", "address": "10.0.0.1/24"},
               "wans": [{"device": "eth0", "mode": "keep", "gateway": "10.9.9.1"}]})
    assert not c.ha.enabled and not c.dhcp and c.firewall.outbound_mode == "automatic"
    assert c.iface("wan1").mode == "unmanaged"
    assert [r.id for r in c.firewall.rules] == ["sem_quic", "lan_out"] and c.firewall.rules[1].out_interfaces == ["wan1"]


def test_notary_profile():
    def policy(state):
        return build({**changed("state", state), "filter": {"mode": "allow"}}).dns.policies[0]
    p = policy(None)
    assert {"gov.br", "jus.br", "registrocivil.org.br"} <= set(p.allowed_domains) and p.blocklists == ["anuncios", "phishing"]
    assert not {"org.br", "amazonaws.com", "arpensp.org.br"} & set(p.allowed_domains)
    strict = build(FULL).dns
    assert strict.policies[0].default_action == "deny" and {"gov.br", "org.br"} <= set(strict.policies[0].allowed_domains)
    assert {x.id: (x.enabled, x.beats_allowed) for x in strict.blocklists} == {
        "anuncios": (True, False), "phishing": (True, True), "adulto": (False, False), "ameacas": (False, True)}
    assert strict.policies[0].blocklists == ["anuncios", "phishing"]
    assert "arpensp.org.br" in policy("sp").allowed_domains and "arpensp.org.br" not in policy("MG").allowed_domains


def test_office_class():
    assert build(changed("class", 2)).system.office_class == 2
    assert build(changed("class", 0)).system.office_class is None and build(FULL).system.office_class is None
    with pytest.raises(AnswerError):
        build(changed("class", 4))


def test_pppoe():
    c = build(changed("wans.1", {"device": "eth1", "mode": "pppoe", "pppoe_user": "cliente@operadora", "pppoe_password": "x1#y"}))
    assert c.iface("wan2").l3_device == "ppp_wan2" and c.gateways[1].address == "dhcp"


def test_cloud_kernel_has_no_pppoe(monkeypatch):
    monkeypatch.setattr(setup_cli.os, "uname", lambda: type("U", (), {"release": "6.1.0-59-cloud-amd64"}))
    setup_cli.check_kernel(build(FULL))
    with pytest.raises(RuntimeError, match="PPPoE"):
        setup_cli.check_kernel(build(changed("wans.1", {"device": "eth1", "mode": "pppoe", "pppoe_user": "u", "pppoe_password": "p"})))


@pytest.mark.parametrize("path,value,where", [
    ("site_name", " ", "site_name"),
    ("lan.address", "192.168.0.2", "lan.address"),
    ("lan.address", "192.168.0.0/24", "lan.address"),
    ("lan.address", "192.168.0.2/32", "lan.address"),
    ("lan.device", "eth0", ""),
    ("lan.device", "eth0;reboot", "interfaces.0.device"),
    ("lan", None, "lan"),
    ("wans", [], "wans"),
    ("wans.0.gateway", "198.51.100.1", "wans.0.gateway"),
    ("wans.0.mode", "4g", "wans.0.mode"),
    ("wans.1.mode", "pppoe", "wans.1.pppoe_user"),
    ("sync", None, "sync"),
    ("sync.address", "192.168.0.9/24", "ha.peer_sync"),
    ("dhcp.start", "192.168.1.100", "dhcp.start"),
    ("dhcp.start", "192.168.0.3", "dhcp.start"),
    ("dhcp.end", "192.168.0.50", "dhcp.end"),
    ("filter", {"mode": "x"}, "filter.mode"),
    ("filter", {"exempt": ["10.0.0.1"]}, "filter.exempt"),
    ("ha.peer_lan", "192.168.0.2/24", "ha.peer_lan"),
    ("ha.lan_vip", "192.168.5.1/24", "ha.lan_vip"),
    ("ha.wans.0.vip", "203.0.113.1/29", "ha.wans.0.vip"),
    ("ha.wans.1", {"vip": "203.0.113.4/29"}, "ha.wans.1.vip"),
])
def test_rejects(path, value, where):
    with pytest.raises(AnswerError) as e:
        build(changed(path, value))
    assert e.value.errors[0]["path"] == where


def test_overlapping_networks():
    a = changed("wans.0", {"device": "eth0", "mode": "static", "address": "192.168.0.50/24", "gateway": "192.168.0.254"})
    a["ha"]["wans"] = []
    with pytest.raises(AnswerError, match="se mistura"):
        build(a)


# ---------- the terminal ----------
PORTS = [{"device": f"eth{i}", "mac": f"02:00:00:00:00:0{i}", "driver": "x", "link": True, "addresses": [], "gateway": None}
         for i in range(4)]


def typed(monkeypatch, *lines):
    it = iter(lines)
    monkeypatch.setattr("builtins.input", lambda _="": next(it))
    return it


def test_terminal_ha_mostly_enter(monkeypatch):
    left = typed(monkeypatch, "", "", "", "",                 # ports in order
                 "", "1", "Radio", "2", "203.0.113.2/29", "203.0.113.1",
                 "192.168.0.1/24", "", "", "", "", "", "n",   # LAN, two firewalls, addresses, no WAN virtual address
                 "", "", "",                                  # DHCP
                 "", "192.168.9.9", "192.168.0.10, 192.168.0.11")   # site filter
    a = setup_cli.ask_first(PORTS, "Exemplo", "SP")
    assert next(left, None) is None
    assert a["lan"] == {"device": "eth2", "address": "192.168.0.2/24"}
    assert (a["dhcp"]["start"], a["dhcp"]["end"]) == ("192.168.0.100", "192.168.0.200")
    c = build(a)
    assert c.dns.policies[0].default_action == "deny" and c.dns.policies[1].clients == ["192.168.0.10", "192.168.0.11"]
    assert c.ha.virtual_ips[0].address == "192.168.0.1/24"
    assert c.ha.nodes["b"].sync_address == "172.31.255.2"
    assert [i.device for i in c.interfaces] == ["eth2", "eth0", "eth1", "eth3"]


def test_terminal_two_ports_asks_again_on_error(monkeypatch):
    typed(monkeypatch, "", "eth0", "9", "", "", "4", "", "10.0.0.1", "10.0.0.1/24", "n", "2", "")
    c = build(setup_cli.ask_first(PORTS[:2], "Exemplo", "SP"))
    assert [(i.id, i.device) for i in c.interfaces] == [("lan", "eth1"), ("wan1", "eth0")] and not c.dhcp


def test_terminal_second_firewall(monkeypatch):
    typed(monkeypatch, "eth3", "", "", "abc")
    assert setup_cli.ask_second(PORTS) == {
        "node": "b", "sync": {"device": "eth3", "address": "172.31.255.2/30"},
        "pair": {"address": "172.31.255.1", "token": "abc"}}


def test_monitored_address_that_does_not_answer(monkeypatch):
    asked = []

    def ping(cmd, **_):
        asked.append(cmd[-2:])
        return type("R", (), {"returncode": int(cmd[-1] == "8.8.8.8")})
    monkeypatch.setattr(setup_cli.subprocess, "run", ping)
    assert [g.monitor for g in setup_cli.silent_links(build(FULL), wait_s=0)] == ["8.8.8.8"]
    assert ["eth0", "1.1.1.1"] in asked


def test_installer_asks_for_the_debian_the_lab_runs():
    root = pathlib.Path(__file__).parent.parent
    asked = re.findall(r'"debian (\d+)"', (root / "install.sh").read_text())
    assert asked == re.findall(r"debian-(\d+)-genericcloud", (root / "lab/lab.py").read_text())
    for name in ("install.sh", "README.md"):
        assert set(re.findall(r"Debian (\d+)", (root / name).read_text())) == set(asked), name


def test_ports_are_offered_in_the_order_of_their_numbers(monkeypatch, tmp_path):
    for n in ("enp0s10", "enp0s3", "eth1", "enp0s9", "lo"):
        (tmp_path / n).mkdir()
        if n != "lo":
            (tmp_path / n / "device").mkdir()
    monkeypatch.setattr(setup_cli, "SYS_NET", tmp_path)
    monkeypatch.setattr(setup_cli, "_ip", lambda *a: [])
    monkeypatch.setattr(setup_cli.subprocess, "run", lambda *a, **k: None)
    assert [d["device"] for d in setup_cli.devices()] == ["enp0s3", "enp0s9", "enp0s10", "eth1"]
