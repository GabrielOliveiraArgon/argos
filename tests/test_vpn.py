"""Renderers, checks and the steps that change the system. Two tests use the real `ip` and `openvpn` inside private
network namespaces (`unshare -rn`): nothing outside them is touched. All keys here are made up or generated on the spot."""
import asyncio
import base64
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from argos.contracts import File  # noqa: E402
from argos.model import Config  # noqa: E402
from argos.modules import vpn  # noqa: E402


def key(n):
    return base64.b64encode(bytes([n]) * 32).decode()


def pem(kind="CERTIFICATE", n=1):
    return f"-----BEGIN {kind}-----\n{base64.b64encode(bytes([n]) * 30).decode()}\n-----END {kind}-----\n"


STATIC = "-----BEGIN OpenVPN Static key V1-----\n" + "\n".join(["0123456789abcdef" * 2] * 16) + "\n-----END OpenVPN Static key V1-----\n"
PSK = "psk-de-teste-0123456789abcdef"
SITE = dict(id="filial", public_key=key(3), address="10.99.0.9", networks=["192.168.50.0/24"], endpoint="vpn.example.org:51820")
WG = dict(id="casa", private_key=key(1), address="10.99.0.1/24", public_host="fw.example.org", peers=[
    dict(id="ana", public_key=key(2), private_key=key(8), preshared_key=key(4), address="10.99.0.2"), SITE,
    dict(id="fora", public_key=key(5), address="10.99.0.5", enabled=False)])
OV = dict(id="pessoas", network="10.98.0.0/24", ca_cert=pem(n=9), ca_key=pem("PRIVATE KEY"), cert=pem(), key=pem("PRIVATE KEY"),
          tls_crypt=STATIC, push_networks=["10.0.0.0/24"], clients=[dict(id="ana", certificate=pem(n=2)),
                                                                    dict(id="saiu", certificate=pem(n=3), revoked=True)])
OC = dict(id="monitor", server="vpn.example.org", port=5005, ca_cert=pem(), cert=pem(), key=pem("PRIVATE KEY", 7), networks=["10.9.9.0/24"])
XF = dict(id="matriz", interface="w0", remote="198.51.100.7", psk=PSK, local_networks=["10.0.0.0/24"], remote_networks=["10.7.0.0/16"])


def config(packages=("wireguard", "openvpn", "ipsec"), wg=(WG,), ov=(OV,), oc=(OC,), xf=(XF,), **over):
    base = dict(
        interfaces=[dict(id="lan", device="eth2", role="lan", mode="static", addresses={"a": ["10.0.0.2/24"], "b": ["10.0.0.3/24"]}),
                    dict(id="w0", device="eth0", role="wan", mode="dhcp"),
                    dict(id="w1", device="eth1", role="wan", mode="static", addresses={"a": ["203.0.113.2/29"], "b": ["203.0.113.3/29"]})],
        gateways=[dict(id="g0", interface="w0", address="dhcp", monitor="1.1.1.1"),
                  dict(id="g1", interface="w1", address="203.0.113.1", monitor="1.0.0.1", tier=2)],
        packages=list(packages), vpn=dict(wireguard=list(wg), openvpn=list(ov), openvpn_links=list(oc), ipsec=list(xf)))
    return Config(**{**base, **over})


def alone(**over):
    return config(**{**dict(wg=(), ov=(), oc=(), xf=()), **over})


@pytest.fixture(autouse=True)
def packages_here(monkeypatch):
    monkeypatch.setattr(vpn, "ready", lambda package: True)


def files(cfg, node="a"):
    out = vpn.Vpn().render(cfg, node)
    assert all(f.mode == 0o600 for f in out)                 # every one of them may hold a key
    return {f.path.split("/vpn/", 1)[1]: f.content for f in out}


# ---------- files ----------
def test_nothing_without_the_package_or_when_off(monkeypatch):
    assert files(config(packages=())) == {}
    assert set(files(config(packages=("wireguard",)))) == {"wg_casa.conf"}
    assert files(alone(wg=[dict(WG, enabled=False)])) == {}
    monkeypatch.setattr(vpn, "ready", lambda package: package == "ipsec")
    assert set(files(config())) == {"strongswan.conf", "swanctl.conf"}


def test_wireguard_file():
    text = files(alone(wg=[WG]))["wg_casa.conf"]
    assert f"PrivateKey = {key(1)}\nListenPort = 51820" in text
    assert f"[Peer]\nPublicKey = {key(2)}\nPresharedKey = {key(4)}\nAllowedIPs = 10.99.0.2\n" in text
    assert "AllowedIPs = 10.99.0.9, 192.168.50.0/24\nPersistentKeepalive = 25" in text
    assert "example.org" not in text and key(5) not in text  # the name waits for run(); a disabled device is out
    six = files(alone(wg=[dict(WG, peers=[dict(SITE, endpoint="[2001:db8::5]:51820")])]))["wg_casa.conf"]
    assert "Endpoint = [2001:db8::5]:51820" in six


@pytest.mark.parametrize("over, words", [
    (dict(wg=[dict(WG, peers=[dict(SITE, address="10.50.0.1")])]), "dentro de"),
    (dict(wg=[dict(WG, peers=[dict(SITE, address="10.99.0.1")])]), "livre"),
    (dict(wg=[dict(WG, peers=[SITE, dict(SITE, id="outra")])]), "mesma chave"),
    (dict(wg=[dict(WG, peers=[SITE, dict(SITE, id="outra", public_key=key(6), networks=[])])]), "dois dispositivos"),
    (dict(wg=[dict(WG, peers=[dict(SITE, networks=["0.0.0.0/0"])])]), "internet inteira"),
    (dict(wg=[dict(WG, peers=[dict(SITE, networks=["10.0.0.0/25"])])]), "já é local"),
    (dict(wg=[dict(WG, peers=[dict(SITE, networks=["10.9.9.0/24"])])], oc=[OC]), "já é alcançada"),
    (dict(ov=[dict(OV, push_networks=["fd00::/64"])]), "IPv4"),
    (dict(ov=[dict(OV, network="10.98.0.0/29", clients=[dict(id=f"c{n}", certificate=pem()) for n in range(6)])]), "só tem lugar"),
    (dict(xf=[XF, dict(XF, id="b", remote_networks=["10.8.0.0/16"])]), "já existe um túnel"),
    (dict(xf=[dict(XF, remote_networks=["fd00::/64"])]), "só IPv4 ou só IPv6"),
])
def test_what_would_fail_later_is_refused_now(over, words):
    with pytest.raises(ValueError, match=words):
        files(alone(**over))


def test_a_remote_network_that_contains_the_local_one_is_fine():
    assert files(alone(wg=[dict(WG, peers=[dict(SITE, networks=["10.0.0.0/8"])])]))


def test_openvpn_server_lets_in_only_the_listed_certificates():
    out = files(alone(ov=[OV]))
    text = out["ov_pessoas.conf"]
    inside = text.split("<peer-fingerprint>\n")[1].split("\n</peer-fingerprint>")[0]
    assert inside == vpn.fingerprint(pem(n=2)) and len(inside) == 95
    assert "ccd/ov_pessoas/ana" in out and "ccd/ov_pessoas/saiu" not in out and "ccd-exclusive" in text
    assert pem("PRIVATE KEY").strip() in text and 'push "route 10.0.0.0 255.255.255.0"' in text and "redirect-gateway" not in text
    assert "multihome" in text and "proto udp\n" in text
    empty = files(alone(ov=[dict(OV, clients=[], push_networks=[], protocol="tcp")]))
    assert "<peer-fingerprint>\n00:00:" in empty["ov_pessoas.conf"] and 'push "redirect-gateway def1"' in empty["ov_pessoas.conf"]
    assert "multihome" not in empty["ov_pessoas.conf"] and "ccd/ov_pessoas/.keep" in empty


def test_the_ca_key_never_reaches_a_file():
    secret = pem("PRIVATE KEY", 77)
    assert all(secret.strip() not in text for text in files(alone(ov=[dict(OV, ca_key=secret)])).values())


def test_client_addresses_stay_when_another_leaves():
    server = Config(vpn=dict(openvpn=[dict(OV, clients=[dict(id=f"c{n}", certificate=pem()) for n in range(120)])])).vpn.openvpn[0]
    every = vpn.client_addresses(server)
    assert len(set(every.values())) == 120 and not {"10.98.0.0", "10.98.0.1", "10.98.0.255"} & set(every.values())
    fixed = server.copy(update={"clients": [server.clients[1].copy(update={"address": every["c0"]}), server.clients[0]]})
    assert vpn.client_addresses(fixed)["c1"] == every["c0"] != vpn.client_addresses(fixed)["c0"]
    del server.clients[-1]
    assert vpn.client_addresses(server) == {k: v for k, v in every.items() if k != "c119"}


def test_openvpn_link():
    text = files(alone(oc=[OC]))["oc_monitor.conf"]
    assert "remote vpn.example.org 5005" in text and "route-nopull" in text and "\nmark " not in text and "comp-lzo" not in text
    old = files(alone(oc=[dict(OC, gateway="g1", legacy_lzo=True, protocol="tcp")]))["oc_monitor.conf"]
    assert f"\nmark {0x102}\n" in old and "allow-compression asym\ncomp-lzo\n" in old and "proto tcp-client" in old


def test_openvpn_link_with_extra_key_and_login():
    out = files(alone(oc=[dict(OC, tls_auth=STATIC, username="cartorio", password="se nha#1")]))
    text = out["oc_monitor.conf"]
    assert "key-direction 1\n" in text and f"<tls-auth>\n{STATIC.strip()}\n</tls-auth>" in text and "nha#1" not in text
    assert out["oc_monitor.login"] == "cartorio\nse nha#1\n"
    assert "key-direction" not in files(alone(oc=[dict(OC, tls_auth=STATIC, tls_auth_direction=None)]))["oc_monitor.conf"]
    assert "<tls-crypt>" in files(alone(oc=[dict(OC, tls_crypt=STATIC)]))["oc_monitor.conf"]


def test_ipsec_files():
    text = files(alone(xf=[XF]))["swanctl.conf"]
    assert "local_addrs = %any # w0\n" in text and "remote_ts = 10.7.0.0/16" in text and f'secret = "{PSK}"' in text
    assert "modp2048" not in text and text.count("{") == text.count("}")
    text = files(alone(xf=[dict(XF, interface="w1", legacy_crypto=True, local_id="fw.example.org")]), "b")["swanctl.conf"]
    assert "local_addrs = 203.0.113.3\n" in text and "modp2048" in text and "id = fw.example.org" in text
    ha = dict(enabled=True, secret="s" * 40, sync_interface="lan", nodes={"a": dict(sync_address="10.0.0.2"), "b": dict(sync_address="10.0.0.3")},
              virtual_ips=[dict(id="v", interface="w1", vrid=5, address="203.0.113.4/29")])
    assert "local_addrs = 203.0.113.4\n" in files(alone(xf=[dict(XF, interface="w1")], ha=ha), "b")["swanctl.conf"]


# ---------- live state ----------
def test_parsers():
    dump = f"{key(1)}\t{key(2)}\t51820\toff\n{key(3)}\t(none)\t198.51.100.9:4000\t10.99.0.9/32\t1700000000\t10\t20\t25\n" \
           f"{key(4)}\t(none)\t(none)\t10.99.0.2/32\t0\t0\t0\toff\n"
    got = vpn.parse_wg(dump)
    assert got[key(3)] == {"endpoint": "198.51.100.9:4000", "handshake": 1700000000, "rx": 10, "tx": 20}
    assert got[key(4)]["handshake"] is None and key(1) not in str(got)
    sas = "xf_a: #1, ESTABLISHED, IKEv2, x\n  xf_a: #2, reqid 1, INSTALLED, TUNNEL, ESP:AES_GCM_16-256\nxf_b: #3, CONNECTING, IKEv2\n"
    assert vpn.parse_sas(sas) == {"xf_a"}
    assert vpn.parse_wg("") == vpn.parse_ovpn_clients("") == {} and vpn.parse_sas("") == set()


def test_connected_but_mute(monkeypatch, tmp_path):
    monkeypatch.setattr(vpn, "SYS", tmp_path)
    stats = tmp_path / "oc_x/statistics"
    stats.mkdir(parents=True)

    def mute(tx, rx, state="1000,CONNECTED,SUCCESS,10.9.9.2,", now=1100, dropped=0):
        (stats / "rx_dropped").write_text(f"{dropped}\n")
        (stats / "tx_packets").write_text(f"{tx}\n"); (stats / "rx_packets").write_text(f"{rx}\n")
        return vpn.is_mute("oc_x", state, now)
    assert mute(50, 0) and mute(50, 9, dropped=12) and not mute(5000, 900, dropped=12)
    assert not mute(50, 1) and not mute(3, 0) and not mute(50, 0, now=1030) and not mute(50, 0, "1000,WAIT,,,") and not mute(50, 0, "")
    assert not vpn.is_mute("oc_gone", "1000,CONNECTED,SUCCESS,", 1100)
    m = vpn.Vpn()
    m.live = {"x": {"up": True, "mute": True}}
    assert "compressão" in m.status()["warnings"][0]


class System:
    """Stands in for cmd(): records what changes something, answers what only looks."""
    def __init__(self, monkeypatch, tmp_path):
        self.calls, self.units, self.fail = [], set(), ()
        monkeypatch.setattr(vpn, "cmd", self)
        monkeypatch.setattr(vpn, "LIVE", tmp_path / "run")
        monkeypatch.setattr(vpn, "SWANCTL_LIVE", tmp_path / "run/swanctl/swanctl.conf")
        monkeypatch.setattr(vpn, "SWANCTL", tmp_path / "swanctl.conf")

    def __call__(self, *args, stdin=None, check=True):
        line = " ".join(map(str, args))
        if args[:2] == ("systemctl", "list-units"):
            return "".join(f"{u} loaded active running x\n" for u in self.units)
        if args[:2] == ("systemctl", "is-active"):
            return "active\n" if args[2] in self.units else "inactive\n"
        if args[0] == "ip" and args[1] == "-j":
            return '[{"ifname":"eth0"}]' if "show dev eth0" in line and "addr" not in line else "[]"
        self.calls.append(line)
        if check and any(f in line for f in self.fail):
            raise RuntimeError(line)
        if args[0] == "systemctl" and args[1] in ("restart", "stop"):
            (self.units.add if args[1] == "restart" else self.units.discard)(args[2])
        return ""

    def take(self):
        out, self.calls = self.calls, []
        return out


@pytest.fixture
def system(monkeypatch, tmp_path):
    return System(monkeypatch, tmp_path)


def test_runs_only_on_the_active_node(system):
    m, cfg = vpn.Vpn(), config()
    vpn.SWANCTL.write_text(next(f.content for f in m.render(cfg, "a") if f.path.endswith("swanctl.conf")))
    m.apply(cfg, "a", [])
    assert system.take() == []                               # the role is not known yet: touch nothing
    m.state = {"ha_role": "master"}
    m._settle()
    did = system.take()
    for want in ("ip link add wg_casa type wireguard", "wg syncconf wg_casa /etc/argos/rendered/vpn/wg_casa.conf",
                 "systemctl restart argos-openvpn@ov_pessoas.service", "systemctl restart argos-openvpn@oc_monitor.service",
                 "systemctl restart argos-charon.service", "ip -4 route replace unreachable 192.168.50.0/24 metric 9999 proto 242"):
        assert want in did
    assert m.status()["serving"] and oct(vpn.SWANCTL_LIVE.stat().st_mode)[-3:] == "600"
    m.state["ha_role"] = "backup"
    m._settle()
    assert system.units == set() and not vpn.SWANCTL_LIVE.exists() and not m.status()["serving"]
    system.take()
    m._settle()
    assert system.take() == []                               # nothing left: no work at every round


def test_only_the_changed_tunnel_restarts_and_a_failure_is_not_repeated(system):
    m, cfg = vpn.Vpn(), alone(ov=[OV], oc=[OC])
    m.state = {"ha_role": "standalone"}
    m.apply(cfg, "a", [])
    system.take()
    m._settle()
    assert not [c for c in system.take() if "systemctl" in c]
    system.fail = ("restart argos-openvpn@oc_monitor",)
    with pytest.raises(RuntimeError):
        m.apply(cfg, "a", [f"{vpn.OUT}/oc_monitor.login"])
    assert [c for c in system.take() if "systemctl" in c] == ["systemctl restart argos-openvpn@oc_monitor.service"]
    m._settle()                                              # systemd keeps trying by itself
    assert not [c for c in system.take() if "systemctl" in c]


def test_calls_again_when_the_internet_changes_link_and_tells_once(system, monkeypatch):
    m, events = vpn.Vpn(), []
    ctx = SimpleNamespace(state={"ha_role": "standalone", "gateways": {"g0": {"active": True}, "g1": {"active": False}}},
                          get_config=lambda: alone(oc=[OC]), store=SimpleNamespace(event=lambda *a: events.append(a[2])))
    answers = iter(["1,CONNECTED,SUCCESS,10.9.9.2,", "", "1,CONNECTED,SUCCESS,10.9.9.2,"])
    monkeypatch.setattr(vpn, "ask_openvpn", lambda dev, question: next(answers))
    m.state, m.cfg = ctx.state, ctx.get_config()
    m.role, m.gateways, m.settle_at, m.look_at, m.moving_until = None, set(), 0.0, 0.0, 0.0
    asyncio.run(m._tick(ctx, 1.0))
    assert not [c for c in system.take() if "USR1" in c]
    ctx.state["gateways"] = {"g0": {"active": False}, "g1": {"active": True}}
    asyncio.run(m._tick(ctx, 2.0))
    assert [c for c in system.take() if "USR1" in c] == ["systemctl kill --signal=USR1 argos-openvpn@oc_monitor.service"]
    for _ in range(3):
        m._watch(ctx)
        warnings = m.status()["warnings"]
        assert bool(warnings) == (not m.live["monitor"]["up"])
    assert events == ["VPN monitor perdeu a conexão com o outro lado.", "VPN monitor conectada."]


def test_a_wireguard_site_follows_the_internet_to_the_other_link(system, monkeypatch):
    """WireGuard keeps answering from the address it was last reached at: without help it never leaves the stand-in link."""
    m = vpn.Vpn()
    m.cfg = config()
    t = next(t for t in m.cfg.vpn.wireguard if any(p.endpoint for p in t.peers))
    site, person = next(p for p in t.peers if p.endpoint), next(p for p in t.peers if not p.endpoint)
    line = "\t".join
    dump = "\n".join(["x"] + [line([p.public_key, "(none)", at, "0.0.0.0/0", "5", "1", "1", "25"])
                              for p, at in ((site, "9.9.9.9:51830"), (person, "177.1.1.1:4000"))])
    did = []
    monkeypatch.setattr(vpn, "cmd", lambda *a, **k: dump if "dump" in a else did.append(" ".join(map(str, a))) or "")
    m._hurry(again=True)
    assert did == [f"wg set wg_{t.id} peer {site.public_key} endpoint 9.9.9.9:51830 persistent-keepalive 0",
                   f"wg set wg_{t.id} peer {site.public_key} persistent-keepalive {site.keepalive_s}"]


def test_a_site_that_went_silent_is_looked_up_again_before_its_handshake_expires(monkeypatch):
    m, now, did = vpn.Vpn(), [1000.0], []
    m.cfg = config()
    t = next(t for t in m.cfg.vpn.wireguard if any(p.endpoint for p in t.peers))
    monkeypatch.setattr(vpn.time, "monotonic", lambda: now[0])
    monkeypatch.setattr(vpn.socket, "getaddrinfo", lambda *a, **k: [(0, 0, 0, "", ("5.5.5.5", 1))])
    monkeypatch.setattr(vpn, "cmd", lambda *a, **k: did.append(a) or "")
    rows = {p.id: {"online": True, "rx": 100} for p in t.peers}
    m._resolve(t, rows)
    now[0] += vpn.SILENT_S - 1
    m._resolve(t, rows)
    assert not did                                           # still talking a moment ago
    now[0] += 2
    m._resolve(t, rows)
    assert [a[-1] for a in did] and did[0][-1].startswith("5.5.5.5:")
    did.clear()
    rows = {k: {"online": True, "rx": 200} for k in rows}
    m._resolve(t, rows)
    assert not did


def test_a_dead_ipsec_side_is_noticed_in_under_40_seconds():
    v = {k: float(re.search(rf"retransmit_{k} = (\S+)", vpn.STRONGSWAN)[1]) for k in ("timeout", "base", "tries")}
    assert 10 + sum(v["timeout"] * v["base"] ** n for n in range(int(v["tries"]) + 1)) < 40


def rounds(m, ctx, n, monkeypatch):
    """run() for n rounds of one second each, without waiting for them."""
    clock = [100.0]

    async def sleep(_):
        clock[0] += 1
        if clock[0] >= 100 + n:
            raise asyncio.CancelledError
    monkeypatch.setattr(vpn, "asyncio", SimpleNamespace(sleep=sleep, to_thread=asyncio.to_thread))
    monkeypatch.setattr(vpn, "time", SimpleNamespace(monotonic=lambda: clock[0], time=time.time))
    with pytest.raises(asyncio.CancelledError):
        asyncio.run(m.run(ctx))


def test_quiet_without_any_vpn(monkeypatch):
    """The kernel does not filter by a type whose module is not loaded, and ip then prints {} for every other device."""
    ran, events = [], []

    def cmd(*args, stdin=None, check=True):
        ran.append(" ".join(map(str, args)))
        return "[{},{},{}]" if "link" in args else "[]" if args[0] == "ip" else ""
    monkeypatch.setattr(vpn, "cmd", cmd)
    monkeypatch.setattr(vpn, "ready", lambda package: False)
    ctx = SimpleNamespace(state={"ha_role": "standalone"}, get_config=lambda: alone(packages=()),
                          store=SimpleNamespace(event=lambda *a: events.append(a)))
    m = vpn.Vpn()
    rounds(m, ctx, 2, monkeypatch)
    first = list(ran)
    assert events == [] and all(c.startswith(("ip -j ", "systemctl list-units", "systemctl is-active")) for c in first), (events, first)     # only looks
    rounds(m, ctx, 20, monkeypatch)
    assert ran == first and events == [] and m.status() == {"serving": False, "tunnels": {}, "warnings": []}


def test_the_same_failure_is_told_once(monkeypatch):
    events = []
    ctx = SimpleNamespace(state={"ha_role": "standalone"}, get_config=lambda: alone(oc=[OC]), store=SimpleNamespace(event=lambda *a: events.append(a[2])))
    m = vpn.Vpn()

    def broken():
        raise RuntimeError("x")
    m._settle = broken
    rounds(m, ctx, 20, monkeypatch)
    assert events == ["Falha na VPN: x"]


# ---------- certificates and profiles ----------
@pytest.fixture
def pki():
    pytest.importorskip("cryptography")
    a = vpn.openvpn_authority()
    cert, private = vpn.issue("ana", "client", a["ca_cert"], a["ca_key"])
    return a, dict(id="ana", certificate=cert, private_key=private)


def staged(tmp_path, cfg):
    out = {}
    for f in vpn.Vpn().render(cfg, "a"):
        to = tmp_path / f.path.lstrip("/")
        to.parent.mkdir(parents=True, exist_ok=True)
        to.write_text(f.content)
        out[f.path] = to
    return out


def test_check_catches_a_key_of_another_certificate(tmp_path, pki):
    a, client = pki
    good = dict(OV, **a, clients=[client])
    assert vpn.Vpn().check(staged(tmp_path, alone(ov=[good]))) == []
    errors = vpn.Vpn().check(staged(tmp_path, alone(ov=[dict(good, key=client["private_key"])])))
    assert len(errors) == 1 and "pessoas" in errors[0]
    assert vpn.Vpn().check(staged(tmp_path, alone(oc=[OC])))              # not a certificate at all


def test_profiles(pki):
    a, client = pki
    cfg = alone(wg=[dict(WG, client_networks=["10.0.0.0/24"])], ov=[dict(OV, **a, clients=[client], public_host="fw.example.org")])
    text = vpn.wireguard_profile(cfg, cfg.vpn.wireguard[0], cfg.vpn.wireguard[0].peers[0])
    assert "Address = 10.99.0.2/32" in text and "DNS = 10.99.0.1" in text and "Endpoint = fw.example.org:51820" in text
    assert "AllowedIPs = 10.0.0.0/24, 10.99.0.1" in text and key(1) not in text
    text = vpn.openvpn_profile(cfg.vpn.openvpn[0], cfg.vpn.openvpn[0].clients[0])
    assert "remote fw.example.org 1194" in text and client["private_key"].strip() in text and a["ca_key"].strip() not in text
    k = vpn.wireguard_keys()
    assert vpn.public_key(k["private_key"]) == k["public_key"] != k["private_key"]


def test_qr_code_has_no_gaps_and_no_key_in_the_arguments(monkeypatch):
    seen = []
    monkeypatch.setattr(vpn, "cmd", lambda *args, stdin=None: seen.append((args, stdin)) or "<svg/>")
    assert vpn.qr_code("PrivateKey = x") == "<svg/>"
    (args, stdin), = seen
    assert "--svg-path" in args and stdin == "PrivateKey = x" and "PrivateKey" not in " ".join(args)
    if shutil.which("qrencode"):
        monkeypatch.undo()
        svg = vpn.qr_code("PrivateKey = x")
        assert "<path" in svg and svg.count("<rect") == 1        # only the background


def test_api(monkeypatch, pki):
    from fastapi import FastAPI, HTTPException
    from fastapi.testclient import TestClient
    a, client = pki
    allowed = [True]

    def require_admin():
        if not allowed[0]:
            raise HTTPException(403)
    monkeypatch.setitem(sys.modules, "argos.auth", SimpleNamespace(require_admin=require_admin))
    monkeypatch.setattr(vpn, "qr_code", lambda text: "<svg/>")
    cfg = alone(wg=[WG], ov=[dict(OV, **a, clients=[client, dict(client, id="saiu", revoked=True)], public_host="fw.example.org")])
    app = FastAPI()
    m = vpn.Vpn()
    app.include_router(m.router(SimpleNamespace(running_config=lambda: cfg), None), prefix="/api/vpn")
    http = TestClient(app)
    idle = {"kind": "wireguard", "up": None, "peers": {}, "public_key": vpn.public_key(key(1))}
    r = http.get("/api/vpn/status")
    assert r.json() == {"serving": False, "tunnels": {"casa": idle}, "warnings": []} and key(1) not in r.text
    m.live = {"casa": {"kind": "wireguard", "up": True, "peers": {}}, "pessoas": {"kind": "openvpn", "up": None, "peers": {}}}
    assert http.get("/api/vpn/status").json()["tunnels"] == {"casa": {**idle, "up": True}, "pessoas": m.live["pessoas"]}
    assert "public_key" not in m.live["casa"]                # the general status stays as it was
    r = http.get("/api/vpn/profile/casa/ana")
    assert r.status_code == 200 and r.json()["qr"] == "<svg/>" and r.headers["cache-control"] == "no-store"
    assert r.json()["filename"] == "casa-ana.conf"
    assert http.get("/api/vpn/profile/pessoas/ana").json()["filename"] == "pessoas-ana.ovpn"
    for path, code in (("casa/filial", 409), ("pessoas/saiu", 409), ("casa/ninguem", 404), ("nada/ana", 404)):
        assert http.get(f"/api/vpn/profile/{path}").status_code == code
    made = http.post("/api/vpn/openvpn/client", json={"id": "beto", "server": "pessoas"}).json()
    assert set(made) == {"certificate", "private_key"}
    assert http.post("/api/vpn/openvpn/client", json={"id": "../x", "server": "pessoas"}).status_code == 422
    assert http.post("/api/vpn/openvpn/client", json={"id": "x", "server": "p", "ca_cert": pem(), "ca_key": pem("PRIVATE KEY")}).status_code == 400
    new = http.post("/api/vpn/openvpn/authority").json()
    alone(ov=[dict(OV, **new)])                              # the model accepts what we make
    assert set(http.post("/api/vpn/wireguard/keys").json()) == {"private_key", "public_key", "preshared_key"}
    allowed[0] = False
    assert http.get("/api/vpn/profile/casa/ana").status_code == 403 == http.get("/api/vpn/status").status_code
    assert http.post("/api/vpn/wireguard/keys").status_code == 403


# ---------- a ready .ovpn file ----------
def ovpn(pki, *lines, drop=(), **blocks):
    """As pfSense exports it, for a server with compression."""
    a, client = pki
    parts = {"ca": "exported by a tool\n" + a["ca_cert"], "cert": client["certificate"], "key": client["private_key"], "tls-auth": "#\n# 2048 bit\n" + STATIC,
             **{k.replace("_", "-"): v for k, v in blocks.items()}}
    head = ["dev tun", "persist-tun", "persist-key", "data-ciphers AES-256-GCM:AES-256-CBC", "data-ciphers-fallback AES-256-CBC", "auth SHA1",
            "tls-client", "client", "resolv-retry infinite", "remote vpn.example.org 5005 udp4", "nobind", "remote-cert-tls server",
            "key-direction 1 # comment", "comp-lzo adaptive", *lines]
    return "\r\n".join(head + [x for k, v in parts.items() if k not in drop for x in (f"<{k}>", *v.strip().split("\n"), f"</{k}>")]) + "\r\n"


def test_reads_an_ovpn_file(pki):
    f, about = vpn.read_ovpn(ovpn(pki, "route 10.9.9.0 255.255.255.0", "route 0.0.0.0 0.0.0.0"))
    assert (f["server"], f["port"], f["protocol"], f["legacy_lzo"], f["tls_auth_direction"]) == ("vpn.example.org", "5005", "udp", True, 1)
    assert f["tls_auth"] == STATIC and f["ca_cert"] == pki[0]["ca_cert"] and about["certificate"] == "ana" and not about["needs_login"]
    assert "networks" not in f and about["file_networks"] == ["10.9.9.0/24", "0.0.0.0/0"]
    assert "comp-lzo" in files(alone(oc=[dict(f, id="monitor")]))["oc_monitor.conf"]
    f, about = vpn.read_ovpn(ovpn(pki, "auth-user-pass", "auth SHA256", "compress lz4-v2", tls_crypt=STATIC, drop=["tls-auth"]).replace("comp-lzo adaptive", "proto tcp"))
    assert f["auth"] == "SHA256" and f["fallback_cipher"] == "AES-256-CBC"
    text = files(alone(oc=[dict(f, id="monitor", username="u", password="p")]))["oc_monitor.conf"]
    assert "\nauth SHA256\ndata-ciphers " + vpn.MODERN + ":AES-256-CBC\ndata-ciphers-fallback AES-256-CBC\n" in text
    assert "tls_crypt" in f and not f["legacy_lzo"] and about["needs_login"] and any("LZ4" in n for n in about["notes"])


@pytest.mark.parametrize("lines, words", [
    *((f"{x} /tmp/x", x.split()[0]) for x in ("up", "down", "route-up", "tls-verify", "plugin", "script-security 2", "config", "management", "--up",
                                              "setenv A b", "log", "crl-verify", "pkcs12", "client-connect", "askpass", "iproute")),
    ("whatever 1", "não é uma opção conhecida"), ("<up>\n/bin/sh\n</up>", "não aceita"), ("<ca>\nx\n</ca>", "não aceita"), ("dev tap0", "tap"),
    ("secret x", "compartilhada"), ("tls-crypt-v2 x", "não aceita"), ("auth MD5", "SHA256"), ("auth none", "SHA256"), ("<connection>\nremote a 1\n</connection>", "não aceita"),
    ("tls-crypt chave.key", "Falta a chave TLS")])
def test_refuses_what_is_not_only_a_connection(pki, lines, words):
    with pytest.raises(vpn.Refused) as e:
        vpn.read_ovpn(ovpn(pki, lines))
    assert words.lstrip("-") in str(e.value)


def test_broken_files_are_refused_without_quoting_them(pki):
    whole, secret = ovpn(pki), pki[1]["private_key"].split("\n")
    body = secret[1]
    broken = ["", "\x00" * 50, "<" * 50000, "<key>\n" * 9000, body, *(whole[:n] for n in range(0, len(whole) - 20, 37)),
              whole.replace(body, body[:-9]), whole.replace("<key>\r\n", ""), ovpn(pki, drop=["key"]), ovpn(pki, drop=["ca"]), ovpn(pki, ca="nada"),
              ovpn(pki, key=pki[0]["key"]), ovpn(pki, cert="x" * 30000)]
    for text in broken:
        begun = time.time()
        try:
            f, _ = vpn.read_ovpn(text)
            alone(oc=[dict(f, id="monitor")])
        except ValueError as e:
            assert not any(x in str(e) for x in secret[1:-2] if len(x) > 8)
        else:
            raise AssertionError(f"accepted: {len(text)} characters")
        assert time.time() - begun < 1


def test_import_route(monkeypatch, pki):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    class ApplyError(Exception):
        pass
    monkeypatch.setitem(sys.modules, "argos.auth", SimpleNamespace(require_admin=lambda: None))
    monkeypatch.setitem(sys.modules, "argos.engine", SimpleNamespace(ApplyError=ApplyError, explain=str))
    may = [(True, "")]
    monkeypatch.setitem(sys.modules, "argos.sync", SimpleNamespace(writable=lambda ctx: may[0]))
    state = dict(cfg=alone(oc=[dict(OC, id="outra", networks=[])]), rev=4, seen=None)

    def apply(cfg, user, comment, base=None):
        assert base == state["rev"] and user == "gestor"
        state.update(cfg=cfg, rev=state["rev"] + 1, seen=comment)
        return state["rev"]
    engine = SimpleNamespace(current=lambda: (state["rev"], state["cfg"], ""), validate=lambda c: [], apply=apply, pending=lambda: {"expires_at": 9})
    app = FastAPI()
    app.include_router(vpn.Vpn().router(engine, None), prefix="/api/vpn")

    async def signed_in(scope, receive, send):
        await app({**scope, "argos_user": ("gestor", "admin")}, receive, send)
    http, url = TestClient(signed_in), "/api/vpn/openvpn/import"
    text = ovpn(pki, "route 10.9.9.0 255.255.255.0", "auth-user-pass")
    r = http.post(url, json=dict(id="monitor", content=text))
    assert r.status_code == 200 and state["rev"] == 4 and r.json()["networks"] == [] and r.json()["file_networks"] == ["10.9.9.0/24"]
    assert not r.json()["replaces"] and r.json()["tls_key"] == "tls-auth" and any("rotas que o servidor" in n for n in r.json()["notes"])
    assert http.post(url, json=dict(id="monitor", content=text, check=False)).status_code == 422                      # no login yet
    sent = dict(id="monitor", content=text, check=False, username="u", password="segredo-1", networks=["10.9.9.0/24"], gateway="g1")
    may[0] = (False, "reserva")
    assert http.post(url, json=sent).status_code == 409 and state["rev"] == 4
    may[0] = (True, "")
    r = http.post(url, json=sent)
    assert r.status_code == 200 and r.json()["revision"] == 5 and r.json()["confirm_by"] == 9 and r.headers["cache-control"] == "no-store"
    for private in ("segredo-1", "BEGIN", pki[1]["private_key"].split("\n")[1], STATIC.split("\n")[1]):
        assert private not in r.text + state["seen"]
    assert [x.id for x in state["cfg"].vpn.openvpn_links] == ["outra", "monitor"]
    r = http.post(url, json=dict(id="monitor", content=text, check=False))                                            # renewal
    link = state["cfg"].vpn.openvpn_links[1]
    assert r.json()["replaces"] and link.password == "segredo-1" and link.networks == ["10.9.9.0/24"] and link.gateway == "g1"
    r = http.post(url, json=dict(id="monitor", content=ovpn(pki, "up /bin/sh")))
    assert r.status_code == 422 and "up" in r.json()["detail"]
    r = http.post(url, json=dict(id="monitor", content="k" * 100001))
    assert r.status_code == 422 and state["rev"] == 6


@pytest.mark.parametrize("network, words", [("0.0.0.0/0", "internet inteira"), ("128.0.0.0/1", "internet inteira"), ("10.0.0.0/24", "já é local")])
def test_a_link_never_takes_the_default_route_or_the_lan(network, words):
    with pytest.raises(ValueError, match=words):
        files(alone(oc=[dict(OC, networks=[network])]))


# ---------- the real tools, in private namespaces ----------
def isolated(name, *args):
    if not shutil.which("unshare") or subprocess.run(["unshare", "-rn", "true"], capture_output=True).returncode:
        pytest.skip("no user namespaces here")
    r = subprocess.run(["unshare", "-rnm", sys.executable, __file__, name, *map(str, args)], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stdout[-3000:] + r.stderr[-3000:]


def test_real_kernel():
    if not Path("/sys/module/wireguard").exists() or not Path("/sys/module/xfrm_interface").exists():
        pytest.skip("the kernel modules are not loaded, and a test must not load them")
    isolated("kernel")


def test_real_openvpn(tmp_path, pki):
    if not shutil.which("openvpn") or not os.access("/dev/net/tun", os.W_OK):
        pytest.skip("no openvpn here")
    isolated("openvpn", tmp_path)


def sh(line):
    return subprocess.run(line, shell=True, check=True, capture_output=True, text=True).stdout


def in_kernel():
    """Everything but systemd and wg, which this machine may not have."""
    real, done = vpn.cmd, []

    def cmd(*args, **k):
        if args[0] in ("systemctl", "wg"):
            done.append(args)
            return ""
        return real(*args, **k)
    vpn.cmd, vpn.ready = cmd, lambda p: True
    sh("ip link set lo up; ip link add eth0 type dummy; ip link add eth1 type dummy; ip link add eth2 type dummy;"
       "ip addr add 198.51.100.20/24 dev eth0; ip addr add 203.0.113.2/29 dev eth1; ip addr add 10.0.0.2/24 dev eth2;"
       "for d in eth0 eth1 eth2; do ip link set $d up; done; ip link add eth3 type dummy")      # eth3 stays down: a port without cable
    before = sh("ip rule; ip -6 rule; ip route; ip -br link")
    m, cfg = vpn.Vpn(), config(ov=(), oc=())
    m._ipsec = lambda tunnels: None
    m.state = {"ha_role": "master"}
    vpn.LIVE = Path("/tmp")
    m.apply(cfg, "a", [])
    routes, rules = sh("ip route show proto 242"), sh("ip rule")
    assert "10.7.0.0/16 dev xf_matriz scope link src 10.0.0.2" in routes, routes
    assert "192.168.50.0/24 dev wg_casa scope link" in routes and "unreachable 192.168.50.0/24 metric 9999" in routes, routes
    assert "1401:\tfrom 198.51.100.20 lookup 101" in rules and "1402:\tfrom 203.0.113.2 lookup 102" in rules, rules
    assert "10.99.0.1/24" in sh("ip addr show wg_casa") and "mtu 1400" in sh("ip link show xf_matriz")
    changes = []
    inner, vpn.cmd = vpn.cmd, lambda *a, **k: (changes.append(a) if a[0] == "ip" and a[1] != "-j" else None, inner(*a, **k))[1]
    m._settle()
    assert changes == [], changes                            # a second round finds everything in place
    sh("ip link del wg_casa; ip addr del 198.51.100.20/24 dev eth0; ip addr add 198.51.100.21/24 dev eth0")
    assert "No route to host" in sh("ip route get 192.168.50.1 2>&1 || true")     # down is not out by the WAN
    m._settle()
    assert "wg_casa" in sh("ip route show proto 242") and "from 198.51.100.21 lookup 101" in sh("ip rule")
    assert "198.51.100.20" not in sh("ip rule")
    m.state["ha_role"] = "backup"
    m._settle()
    after = sh("ip rule; ip -6 rule; ip route; ip -br link").replace(".21", ".20")
    assert after == before, after


def in_openvpn(tmp):
    """Our server file against our client file and against our link file: a real handshake each time."""
    vpn.ready = lambda p: True
    root = Path(tmp)
    vpn.LIVE, vpn.OUT, vpn.CCD = root, root, root / "ccd"
    a = vpn.openvpn_authority()
    ana, saiu, eva = (vpn.issue(n, "client", a["ca_cert"], a["ca_key"]) for n in ("ana", "saiu", "ana"))
    clients = [dict(id="ana", certificate=ana[0], private_key=ana[1]), dict(id="saiu", certificate=saiu[0], private_key=saiu[1], revoked=True)]
    other = subprocess.Popen(["unshare", "-n", "sleep", "60"])
    time.sleep(0.3)
    there = f"nsenter -t {other.pid} -n "
    sh(f"ip link set lo up; ip link add v0 type veth peer name v1; ip link set v1 netns {other.pid}; ip addr add 192.0.2.1/24 dev v0;"
       f"ip addr add 192.0.2.9/24 dev v0; ip link set v0 up; {there} ip addr add 192.0.2.2/24 dev v1; {there} ip link set v1 up; {there} ip link set lo up")
    running = []

    def start(prefix, conf):
        running.append(subprocess.Popen([*prefix.split(), "openvpn", "--config", str(conf)], stdout=open(f"{conf}.log", "w"), stderr=subprocess.STDOUT))
        return running[-1]

    def until(what, seconds=12):
        end = time.time() + seconds
        while time.time() < end:
            if what():
                return True
            time.sleep(0.2)
        return False

    def write(cfg):
        for f in vpn.Vpn().render(cfg, "a"):
            Path(f.path).parent.mkdir(parents=True, exist_ok=True)
            Path(f.path).write_text(f.content)
    try:
        server = dict(OV, **a, clients=clients, public_host="192.0.2.9")       # a second address, as a virtual IP is
        cfg = alone(ov=[server])
        write(cfg)
        start("", root / "ov_pessoas.conf")
        t = cfg.vpn.openvpn[0]
        profile = root / "ana.ovpn"
        profile.write_text(vpn.openvpn_profile(t, t.clients[0]))
        assert until(lambda: (root / "ov_pessoas.sock").exists()), Path(root / "ov_pessoas.conf.log").read_text()
        one = start(there, profile)
        seen = lambda: vpn.parse_ovpn_clients(vpn.ask_openvpn("ov_pessoas", "status 3"))      # noqa: E731
        assert until(lambda: "ana" in seen()), Path(f"{profile}.log").read_text()
        address = vpn.client_addresses(t)["ana"]
        assert until(lambda: f"{address}/24" in sh(there + "ip addr"))
        sh(f"ping -c1 -W3 {address}")
        one.terminate(); one.wait()
        assert until(lambda: not seen())
        # Revoked, and a valid certificate that took the name of a listed one: both stay out.
        for name, (cert, private) in (("saiu", saiu), ("eva", eva)):
            bad = root / f"{name}.ovpn"
            c = SimpleNamespace(certificate=cert, private_key=private)
            bad.write_text(vpn.openvpn_profile(t, c))
            p = start(there, bad)
            assert not until(seen, 4), name
            p.terminate(); p.wait()
        # The firewall as a client, of a server that pushes a route.
        running[0].terminate(); running[0].wait()
        start("", root / "ov_pessoas.conf")
        fields, _ = vpn.read_ovpn(profile.read_text().replace("192.0.2.9", "192.0.2.1"))       # as an imported file
        write(alone(oc=[dict(fields, id="monitor", networks=["10.9.9.0/24"], gateway="g0", username="u", password="p")]))
        start(there, root / "oc_monitor.conf")
        assert until(lambda: ",CONNECTED,SUCCESS," in vpn.ask_openvpn("oc_monitor", "state")), Path(root / "oc_monitor.conf.log").read_text()
        assert until(lambda: f"{address}/24" in sh(there + "ip addr show dev oc_monitor"))
        assert "10.0.0.0/24" not in sh(there + "ip route")
    finally:
        for p in running:
            p.poll() is None and p.terminate()
        other.terminate()


if __name__ == "__main__":
    {"kernel": in_kernel, "openvpn": in_openvpn}[sys.argv[1]](*sys.argv[2:])
