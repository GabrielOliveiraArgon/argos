import json
import subprocess
from types import SimpleNamespace

import pytest

from argos.model import Config
from argos.modules import extras

PASSWORD, SECRET = "senha%{do}'usuario", "segredo-do-equipamento"
LAN = dict(id="lan", device="lan0", role="lan", mode="static", addresses={"a": ["192.0.2.2/24"], "b": ["192.0.2.3/24"]})
WANS = [dict(id="w0", device="wan0", role="wan"), dict(id="w1", device="wan1", role="wan", mode="pppoe", pppoe_user="u")]
ALL = ["upnp", "igmp", "frr", "radius"]


class Frr(type(Config().routing.frr)):
    """The model with the field asked for in the contract, whether or not it already has it."""
    ospf_password: str = ""


def make(packages=ALL, ospf_password="chave-ospf", ha={}, system={}, **routing):
    base = dict(upnp=dict(interfaces=["lan"]), igmp=dict(upstream="w0", downstream=["lan"]),
                frr=dict(ospf_interfaces=["lan"], bgp_as=65001, announce=["192.0.2.0/24", "2001:db8:1::/48"],
                         bgp_neighbors=[dict(id="n4", address="198.51.100.9", remote_as=65002, password="chave-bgp"),
                                        dict(id="n6", address="2001:db8:9::1", remote_as=65003, password="chave-bgp6")]),
                radius=dict(clients=[dict(id="ap", network="192.0.2.50", secret=SECRET)],
                            users=[dict(id="ana", username="ana", password=PASSWORD)]))
    cfg = Config(interfaces=[LAN, *WANS], packages=packages, ha=ha, system=system, routing={**base, **routing},
                 gateways=[dict(id="g0", interface="w0", address="198.51.100.1", monitor="198.51.100.1"),
                           dict(id="g1", interface="w1", address="dhcp", monitor="1.1.1.1")])
    object.__setattr__(cfg.routing, "frr", Frr(**{**cfg.routing.frr.dict(), "ospf_password": ospf_password}))
    return cfg


PAIR = dict(enabled=True, secret="x" * 32, nodes=dict(a=dict(sync_address="203.0.113.1"), b=dict(sync_address="203.0.113.2")),
            virtual_ips=[dict(id="v", interface="lan", address="192.0.2.1/24", vrid=5)])


@pytest.fixture(autouse=True)
def installed(monkeypatch, tmp_path):
    monkeypatch.setattr(extras, "ready", lambda p: True)
    monkeypatch.setattr(extras, "SHARED", tmp_path / "radius.json")
    monkeypatch.setattr(extras, "CERT", tmp_path / "server.pem")


def files(cfg):
    return {f.path.split("rendered/")[1]: f for f in extras.Extras().render(cfg, "a")}


def test_off_by_default(monkeypatch):
    assert files(Config()) == {} and files(make(packages=[])) == {}
    assert files(Config(packages=ALL)) == {}                    # installed, but nothing chosen
    monkeypatch.setattr(extras, "ready", lambda p: False)
    assert files(make()) == {}


def test_upnp_limits():
    out = files(make())
    conf = out["upnp/w0.conf"].content.splitlines()
    assert {"ext_ifname=wan0", "secure_mode=yes", "ipv6_disable=yes"} <= set(conf)
    assert [l for l in conf if l.startswith("listening_ip")] == ["listening_ip=lan0"]
    rules = [l for l in conf if l.startswith(("allow", "deny"))]
    assert rules[-2:] == ["allow 1024-65535 0.0.0.0/0 1024-65535", "deny 0-65535 0.0.0.0/0 0-65535"]
    assert "deny 8443 0.0.0.0/0 0-65535" in rules
    assert "ext_ifname=ppp_w1" in out["upnp/w1.conf"].content


def test_upnp_never_takes_a_port_of_argos():
    nft = files(make(system=dict(web_port=9443, ssh_port=2222)))["upnp.nft"].content
    line = next(l for l in nft.splitlines() if "jump opened_nat" in l)
    assert "9443" in line and "2222" in line and "5000" in line


def test_upnp_pair_answers_from_the_virtual_address():
    assert "listening_ip=192.0.2.1/24" in files(make(ha=PAIR))["upnp/w0.conf"].content


@pytest.mark.parametrize("bad", [["w0"], ["lan", "w1"]])
def test_upnp_refuses_the_internet_side(bad):
    with pytest.raises(ValueError, match="redes internas"):
        files(make(upnp=dict(interfaces=bad)))


def test_opening():
    rule = {"expr": [{"match": {"op": "==", "left": {"meta": {"key": "iif"}}, "right": "wan0"}},
                     {"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "protocol"}}, "right": "udp"}},
                     {"match": {"op": "==", "left": {"payload": {"protocol": "th", "field": "dport"}}, "right": 4000}},
                     {"counter": {"packets": 0, "bytes": 0}}, {"dnat": {"family": "ip", "addr": "192.0.2.9", "port": 5001}}]}
    assert extras.opening(rule) == {"port": 4000, "protocol": "udp", "address": "192.0.2.9", "target_port": 5001}
    rule["expr"][1]["match"].update(left={"payload": {"base": "nh", "offset": 72, "len": 8}}, right=6)      # nft 1.1.3
    assert extras.opening(rule)["protocol"] == "tcp"
    assert extras.opening({"expr": [{"accept": None}]}) is None


def test_igmp():
    text = files(make())["igmpproxy.conf"].content
    assert "phyint wan0 upstream" in text and "phyint lan0 downstream" in text and "phyint ppp_w1 disabled" in text
    for bad in dict(upstream="w0"), dict(upstream="lan", downstream=["lan"]):
        with pytest.raises(ValueError, match="IGMP"):
            files(make(igmp=bad))


def test_frr_needs_passwords():
    with pytest.raises(ValueError, match="OSPF: defina a senha"):
        files(make(ospf_password=""))
    with pytest.raises(ValueError, match="vizinho n"):
        files(make(frr=dict(bgp_as=1, bgp_neighbors=[dict(id="n", address="198.51.100.9", remote_as=2)])))
    with pytest.raises(ValueError, match="sistema autônomo"):
        files(make(frr=dict(bgp_neighbors=[dict(id="n", address="198.51.100.9", remote_as=2, password="x")])))


def test_frr_takes_no_default_route_and_nothing_of_ours():
    text = files(make())["frr/frr.conf"].content
    seq = [l for l in text.splitlines() if "argos_in4 seq" in l]
    assert seq[0].endswith("deny 0.0.0.0/0 le 7") and seq[1].endswith("deny 192.0.2.0/24 le 32")
    assert seq[-1].endswith("permit 0.0.0.0/0 le 32")
    for peer, v in ("198.51.100.9", 4), ("2001:db8:9::1", 6):
        assert f"  neighbor {peer} route-map argos_in{v} in" in text and f"  neighbor {peer} route-map argos_out{v} out" in text
    assert "ip protocol ospf route-map argos_in4" in text


def test_frr_without_networks_announces_nothing():
    text = files(make(frr=dict(ospf_interfaces=["lan"])))["frr/frr.conf"].content
    assert "route-map argos_out4 deny 5" in text and "route-map argos_out4 permit" not in text


def test_only_the_active_node_announces():
    alone, pair = files(make())["frr/frr.conf"].content, files(make(ha=PAIR))["frr/frr.conf"].content
    assert "argos_quiet4 seq 5 deny" in alone and "max-metric" not in alone
    assert "argos_quiet4 seq 5 permit" in pair and "max-metric router-lsa administrative" in pair


def test_md4():
    for text, want in ((b"", "31d6cfe0d16ae931b73c59d7e0c089c0"), (b"abc", "a448017aaf21d8525fc10ae87aa6729d"),
                       (b"1234567890" * 8, "e33b4ddc9c38f2199c3e7b164fcc0536")):
        assert extras.md4(text).hex() == want


def test_radius_keeps_passwords_out():
    f = files(make())["radius/radiusd.conf"]
    assert (f.mode, f.owner) == (0o640, "root:freerad")
    assert PASSWORD not in f.content and "%{" not in f.content
    assert extras.md4(PASSWORD.encode("utf-16-le")).hex() in f.content
    assert "auth_badpass = no" in f.content and "auth_goodpass = no" in f.content
    assert f.content.count("{") == f.content.count("}")


def test_radius_refuses_repeated():
    c, u = dict(id="a", network="192.0.2.5", secret=SECRET), dict(id="a", username="ana", password="12345678")
    with pytest.raises(ValueError, match="mesmo endereço"):
        files(make(radius=dict(clients=[c, {**c, "id": "b"}])))
    with pytest.raises(ValueError, match="repetido"):
        files(make(radius=dict(clients=[c], users=[u, {**u, "id": "b"}])))


def test_errors_never_quote_the_file():
    said = extras.refused("RADIUS", subprocess.CompletedProcess([], 1, "", f"radiusd.conf[12]: Unknown secret = {SECRET}"))
    assert SECRET not in said and "linha 12" in said


class System:
    """systemd and vtysh as the module sees them."""
    def __init__(self, monkeypatch):
        self.on, self.calls = {}, []
        self.index = {"lan0": 2, "wan0": 3, "ppp_w1": 4}
        monkeypatch.setattr(extras, "run", self.run)
        monkeypatch.setattr(extras, "index", self.index.get)
        monkeypatch.setattr(extras, "put", lambda path, data, mode, owner=None: path.write_bytes(data))

    def run(self, *args, timeout=40):
        args, out = [str(a) for a in args], ""
        if args[0] == "openssl":
            return subprocess.run(args, capture_output=True, text=True)
        if args[1] == "list-units":
            out = "".join(f"{u} loaded active running x\n" for u in self.on)
        else:
            self.calls.append(args)
            for u in args[2:] if args[0] == "systemctl" else []:
                if args[1] == "stop":
                    self.on.pop(u, None)
                else:
                    self.on[u] = True
        return subprocess.CompletedProcess(args, 0, out, "")

    def vtysh(self):
        return [c for c in self.calls if c[0] == "vtysh"]


def module(role=None):
    m = extras.Extras()
    m.ctx = SimpleNamespace(get_config=lambda: m.cfg, state={"ha_role": role, "gateways": {"g0": {"up": True, "active": True}}},
                            store=SimpleNamespace(event=lambda *a: None))
    return m


BOTH = {"argos-frr.service", "argos-radius.service"}


def test_follows_role_and_link(monkeypatch):
    s, m = System(monkeypatch), module("master")
    m.apply(make(ha=PAIR), "a", [])
    assert set(s.on) == BOTH | {"argos-miniupnpd@w0.service", "argos-igmpproxy.service"}
    m.ctx.state["gateways"] = {"g1": {"up": True, "active": True}}
    m._tick()
    assert set(s.on) == BOTH | {"argos-miniupnpd@w1.service", "argos-igmpproxy.service"}
    m.ctx.state["ha_role"] = "backup"
    m._tick()
    assert set(s.on) == BOTH
    m.ctx.state["ha_role"] = None                # the daemon has just started: leave what runs
    s.on["argos-igmpproxy.service"] = True
    m._tick()
    assert "argos-igmpproxy.service" in s.on
    m.unload()
    assert not s.on


def test_restarts_only_what_changed(monkeypatch):
    s, m = System(monkeypatch), module("standalone")
    m.apply(make(), "a", [])
    s.calls.clear()
    m.apply(make(), "a", [])
    assert not s.calls
    m.apply(make(), "a", [str(extras.IGMP)])
    assert s.calls == [["systemctl", "restart", "argos-igmpproxy.service"]]
    s.calls.clear()
    s.index["wan0"] = 9                          # the device was made again
    m._tick()
    assert ["systemctl", "restart", "argos-miniupnpd@w0.service"] in s.calls


def test_sees_what_the_command_line_applied(monkeypatch, tmp_path):
    s, m = System(monkeypatch), module("standalone")
    monkeypatch.setattr(extras, "IGMP", tmp_path / "igmpproxy.conf")
    m.apply(make(), "a", [])
    s.calls.clear()
    extras.IGMP.write_text("another")
    m._tick()
    assert s.calls == [["systemctl", "restart", "argos-igmpproxy.service"]]
    off = make(packages=[])
    m.ctx.get_config = lambda: off
    m._tick()
    assert not s.on


def test_missing_device_waits(monkeypatch):
    s, m = System(monkeypatch), module("standalone")
    del s.index["wan0"]
    m.apply(make(), "a", [])
    assert set(s.on) == BOTH and any("aguarda a interface wan0" in w for w in m.status()["warnings"])


def test_certificate_is_made_by_the_active_node(monkeypatch):
    s, m = System(monkeypatch), module("backup")
    m.apply(make(ha=PAIR), "b", [])
    assert "argos-radius.service" not in s.on and not extras.SHARED.exists()
    extras.SHARED.write_text(json.dumps({"pem": extras.new_certificate()}))        # it arrives from the other one
    m._tick()
    assert "argos-radius.service" in s.on and extras.CERT.read_text() == extras.certificate()


def test_announces_when_it_takes_over(monkeypatch):
    s, m = System(monkeypatch), module("backup")
    m.apply(make(ha=PAIR), "b", [])
    m._tick()
    m._tick()
    said = s.vtysh()
    assert len(said) == 1 and any("argos_quiet4 seq 5 permit" in x for x in said[0]) and "max-metric router-lsa administrative" in said[0]
    m.ctx.state["ha_role"] = "master"
    m._tick()
    last = s.vtysh()[-1]
    assert any("argos_quiet4 seq 5 deny" in x for x in last) and "no max-metric router-lsa administrative" in last


def test_api_shows_no_secret(monkeypatch):
    fastapi = pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient
    System(monkeypatch)
    m, app = module("standalone"), fastapi.FastAPI()
    app.include_router(m.router(None, m.ctx), prefix="/api/extras")
    web = TestClient(app)
    assert web.get("/api/extras/radius/certificate").status_code == 404
    m.apply(make(), "a", [])
    got = web.get("/api/extras/radius/certificate")
    assert got.status_code == 200 and "BEGIN CERTIFICATE" in got.text and "PRIVATE" not in got.text
    assert web.get("/api/extras/status").json()["units"]["argos-radius.service"]
