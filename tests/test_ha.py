import json
import os
import signal
import socket
import subprocess
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

pytest.importorskip("argos.engine")
import uvicorn                                       # noqa: E402
from fastapi import FastAPI                          # noqa: E402

from argos import sync                               # noqa: E402
from argos.engine import Engine                      # noqa: E402
from argos.model import Config                       # noqa: E402
from argos.modules import ha                         # noqa: E402

SECRET = "s" * 40


def config(port=8443, **ha_fields):
    return Config.parse_obj({
        "interfaces": [
            {"id": "wan1", "device": "wan0", "role": "wan", "mode": "static", "addresses": {"a": ["10.10.1.2/24"], "b": ["10.10.1.3/24"]}},
            {"id": "lan", "device": "lan0", "role": "lan", "mode": "static", "addresses": {"a": ["192.168.50.2/24"], "b": ["192.168.50.3/24"]}},
            {"id": "sync", "device": "sync0", "role": "sync", "mode": "static", "addresses": {"a": ["172.31.0.1/30"], "b": ["172.31.0.2/30"]}}],
        "ha": {"enabled": True, "sync_interface": "sync", "secret": SECRET,
               "nodes": {"a": {"name": "argos-a", "sync_address": "127.0.0.1", "priority": 150},
                         "b": {"name": "argos-b", "sync_address": "127.0.0.1", "priority": 100}},
               "virtual_ips": [{"id": "vlan", "interface": "lan", "address": "192.168.50.1/24", "vrid": 10},
                               {"id": "vwan", "interface": "wan1", "address": "10.10.1.4/24", "vrid": 11}], **ha_fields},
        "system": {"web_port": port}})


def files(cfg, node="a"):
    return {f.path.rsplit("/", 1)[1]: f for f in ha.module.render(cfg, node)}


# ---------- renderers ----------
def test_a_pair_needs_a_local_network_that_is_on():
    doc = json.loads(config().json())
    doc["interfaces"][1]["enabled"] = False
    ha.module.render(Config.parse_obj(doc), "a")     # a virtual IP on another network still lets them hear each other
    doc["ha"]["virtual_ips"] = doc["ha"]["virtual_ips"][:1]
    with pytest.raises(ValueError, match="uma rede local precisa ficar ligada"):
        ha.module.render(Config.parse_obj(doc), "a")


def test_keepalived_moves_everything_together():
    a, b = (files(config(), n)["keepalived.conf"].content for n in "ab")
    assert "priority 150" in a and "priority 100" in b
    assert a.replace("priority 150", "").replace("argos-a", "") == b.replace("priority 100", "").replace("argos-b", "")
    # one instance, on the LAN: never towards the provider, and the sync cable has no say in the roles
    assert a.count("vrrp_instance") == 1 and "    interface lan0" in a and "sync0" not in a
    assert "10.10.1.4/24 dev wan0" in a and "192.168.50.1/24 dev lan0" in a


def test_other_lans_are_tracked():
    c = config()
    d = c.dict()
    d["interfaces"].append({"id": "lan2", "device": "lan9", "role": "lan"})
    d["ha"]["virtual_ips"].append({"id": "v3", "interface": "lan2", "address": "10.9.0.1/24", "vrid": 12})
    assert "track_interface {\n        lan9" in files(Config.parse_obj(d))["keepalived.conf"].content
    assert "track_interface" not in files(c)["keepalived.conf"].content


def test_two_masters_are_reported(monkeypatch):
    events, m = [], ha.Ha()
    monkeypatch.setattr(m, "_role", lambda cfg: "master")
    ctx = SimpleNamespace(state={"peer": {"role": "master", "reachable": True}}, get_config=lambda: Config(),
                          store=SimpleNamespace(event=lambda *a: events.append(a)))
    for _ in range(25):
        m._watch(ctx)
    m._ctx = ctx
    assert [e[0] for e in events] == ["critical"] and m.status()["warnings"]


def test_the_advertised_address_is_constant():
    """keepalived 2.2.7 refuses an instance without an address. Adding a virtual IP must not change the adverts."""
    def adverts(cfg):
        text = files(cfg)["keepalived.conf"].content
        return [b.split("virtual_ipaddress {")[1].split("}")[0].strip() for b in text.split("vrrp_instance ")[1:]]
    c = config()
    c.interfaces[0].mode, c.interfaces[0].addresses = "dhcp", {}
    c.ha.virtual_ips = c.ha.virtual_ips[:1]
    assert adverts(c) == adverts(config()) == ["169.254.97.1/32 dev lo"]


def test_disabled_and_optional_parts():
    assert files(config(enabled=False)) == {}
    assert "conntrackd.conf" not in files(config(sync_states=False))
    assert "nopreempt" in files(config(preempt=False))["keepalived.conf"].content
    assert files(config())["ha-notify.sh"].mode == 0o750


def test_conntrackd_addresses_are_per_node():
    c = config()
    c.ha.nodes["a"].sync_address, c.ha.nodes["b"].sync_address = "172.31.0.1", "172.31.0.2"
    a, b = (files(c, n)["conntrackd.conf"].content for n in "ab")
    assert "IPv4_address 172.31.0.1\n        IPv4_Destination_Address 172.31.0.2" in a
    assert "IPv4_address 172.31.0.2\n        IPv4_Destination_Address 172.31.0.1" in b


def test_yield_only_to_a_peer_that_can_serve():
    c, down, up = config(), {"g": {"up": False, "dead": True}}, {"g": {"up": True, "dead": False}}
    ok = {"reachable": True, "role": "backup", "wan_up": True}
    y = ha.should_yield
    assert y(c, False, down, ok) and y(c, True, up, ok)
    assert not y(c, False, up, ok) and not y(c, False, {}, ok)
    assert not y(c, False, {"g": {"up": False, "dead": False}}, ok)  # crowded, but it still answers: the other node shares it
    assert not y(c, False, down, {**ok, "wan_up": False})          # provider down for both: keep serving the LAN
    for bad in ({}, {**ok, "reachable": False}, {**ok, "role": "fault"}, {**ok, "yielding": True}):
        assert not y(c, True, down, bad)


def test_a_dead_link_card_does_not_stop_the_office(tmp_path, monkeypatch):
    lines = [x for x in files(config(), "a")["keepalived.conf"].content.splitlines() if " dev " in x and " lo" not in x]
    assert lines and all(x.endswith(" no_track") for x in lines)
    d = config().dict()
    d["interfaces"].append({"id": "dmz", "device": "opt9", "role": "opt"})
    d["ha"]["virtual_ips"].append({"id": "v3", "interface": "dmz", "address": "10.9.0.1/24", "vrid": 12})
    c, up, ok = Config.parse_obj(d), {"g": {"up": True}}, {"reachable": True, "role": "backup", "wan_up": True}
    for dev, word in ("opt9", "0"), ("wan0", "0"), ("lan0", "0"):
        (tmp_path / dev).mkdir()
        (tmp_path / dev / "carrier").write_text(word)
    monkeypatch.setattr(ha, "Path", lambda p: tmp_path / p.split("/")[4] / "carrier")
    assert ha.ports_down(c) == 1                                   # the link and the LAN have their own rules
    (tmp_path / "opt9" / "carrier").write_text("1\n")
    assert ha.ports_down(c) == 0
    assert ha.should_yield(c, False, up, {**ok, "ports_down": 0}, 1)
    assert not ha.should_yield(c, False, up, {**ok, "ports_down": 1}, 1)   # the switch is off for both: stay
    assert not ha.should_yield(c, False, up, ok, 1)                        # a peer of an older version says nothing


def test_unload_stops_both_and_clears_the_state(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(ha, "_ctl", lambda *a: calls.append(a))
    for n in ("STATE", "YIELD", "RELEASED"):
        monkeypatch.setattr(ha, n, tmp_path / n)
        (tmp_path / n).touch()
    ha.module.unload()
    ha.module.apply(config(enabled=False), "a", [])
    assert calls == [("stop", "argos-keepalived", "argos-conntrackd")] * 2 and not list(tmp_path.iterdir())


def test_only_the_master_is_edited_while_both_are_in_touch():
    def ask(role, reachable, cfg=config()):
        ctx = SimpleNamespace(get_config=lambda: cfg, state={"ha_role": role, "peer": {"reachable": reachable, "name": "argos-a"}})
        return sync.writable(ctx)
    assert ask("master", True) == (True, "")
    assert ask("backup", True) == (False, "Este firewall é o reserva. Faça a alteração no principal (argos-a).")
    assert ask("backup", False)[0] and ask("standalone", True, Config())[0]


# ---------- two nodes over real TLS ----------
class Recorder:
    name = "ha"
    fail = False

    def render(self, cfg, node): return []
    def check(self, staged): return ["não"] if self.fail else []
    def apply(self, cfg, node, changed): pass


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture
def pair(tmp_path, monkeypatch):
    crt, key = tmp_path / "tls.crt", tmp_path / "tls.key"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "2",
                    "-subj", "/CN=argos", "-keyout", key, "-out", crt], check=True, capture_output=True)
    monkeypatch.setattr(sync, "CERT", crt)
    servers, nodes = [], {}

    def node(name):
        root = tmp_path / name
        events = []
        eng = Engine([Recorder()], root=root)
        eng.set_node(name)
        ctx = SimpleNamespace(node=name, state={}, get_config=eng.running_config,
                              store=SimpleNamespace(event=lambda *a: events.append(a)))
        app = FastAPI()
        app.include_router(sync.router(eng, ctx))
        port = free_port()
        srv = uvicorn.Server(uvicorn.Config(app, port=port, ssl_certfile=str(crt), ssl_keyfile=str(key), log_level="error"))
        threading.Thread(target=srv.run, daemon=True).start()
        servers.append(srv)
        n = SimpleNamespace(eng=eng, ctx=ctx, peer=sync.peer, port=port, events=events, app=app, crt=crt)
        nodes[name] = n
        return n
    a, b = node("a"), node("b")
    end = time.time() + 10
    while not all(s.started for s in servers):
        assert time.time() < end
        time.sleep(0.02)
    a.eng.apply(config(b.port), "t", "1", confirm=False)           # each one reaches the other's port
    yield a, b
    for s in servers:
        s.should_exit = True


def save(n, port, revision=None, **sys):
    c = config(port)
    c.system.site_name = sys.get("site", "")
    return n.eng.apply(c, "t", "", revision=revision, confirm=False)


def code(n):
    n.peer.code = ("A" * 16, time.monotonic() + 60)
    return "aaaa-aaaa-aaaa-aaaa"


def test_pairing_code_is_single_use(pair):
    a, _ = pair
    with pytest.raises(sync.SyncError) as e:
        sync.join("127.0.0.1", "wrong", a.port)
    assert e.value.code == "bad_code"
    rev, cfg, node = sync.join("127.0.0.1", code(a), a.port)
    assert (rev, node, cfg.ha.secret) == (1, "b", SECRET)
    with pytest.raises(sync.SyncError) as e:
        sync.join("127.0.0.1", "aaaa-aaaa-aaaa-aaaa", a.port)
    assert e.value.code == "bad_code"
    with pytest.raises(sync.SyncError) as e:
        sync.join("127.0.0.1", "x", free_port())
    assert e.value.code == "unreachable"


def test_push_conflict_and_edits_made_apart(pair):
    a, b = pair
    save(b, a.port, revision=1)
    b.eng.apply(a.eng.current()[1], "pareamento", "", revision=1, confirm=False)
    a.peer.tick()
    assert a.ctx.state["peer"]["in_sync"] and a.ctx.state["peer"]["name"] == "argos-b"

    save(a, b.port, site="novo")                                   # normal replication
    a.peer.tick()
    assert b.eng.current()[::2] == a.eng.current()[::2] and b.eng.current()[1].system.site_name == "novo"
    assert not [e for e in b.events if "substituída" in e[2]]

    save(a, b.port, site="A")                                      # same revision, different content
    save(b, b.port, site="B")
    a.peer.tick()
    a.peer.tick()
    p = a.ctx.state["peer"]
    assert p["reachable"] and not p["in_sync"] and "mesma revisão" in p["error"]
    assert b.eng.current()[1].system.site_name == "B"              # never merged silently
    assert len([e for e in a.events if e[0] == "error"]) == 1      # said once

    save(a, b.port, site="decidido")                               # a new save on the master settles it, loudly
    a.peer.tick()
    assert b.eng.current()[1].system.site_name == "decidido" and a.ctx.state["peer"]["in_sync"]
    assert [e for e in b.events if "substituída" in e[2]]
    assert b.eng.revision(3).system.site_name == "B"               # and nothing is lost


def test_replication_pauses_between_versions(pair, monkeypatch):
    a, b = pair
    b.eng.apply(a.eng.current()[1], "p", "", revision=1, confirm=False)
    save(a, b.port, site="novo")
    real = b.peer.me
    monkeypatch.setattr(b.peer, "me", lambda: {**real(), "version": "0.0.0-old"})
    a.peer.tick()
    a.peer.tick()
    p = a.ctx.state["peer"]
    assert p["reachable"] and p["updating"] and "Atualização em andamento" in p["error"] and b.eng.current()[0] == 1
    assert [e[0] for e in a.events if "Atualização" in e[2]] == ["info"]
    assert b.peer.receive({"version": "0.0.0-old"}) == (409, {"code": "updating"})
    save(b, a.port, site="outro")                                  # same revision, another digest: still no false conflict
    a.peer.tick()
    assert a.ctx.state["peer"]["updating"]
    monkeypatch.undo()
    monkeypatch.setattr(sync, "CERT", a.crt)
    save(a, b.port, site="final")
    a.peer.tick()                                                  # same version again: resumes by itself
    assert not a.ctx.state["peer"]["updating"] and a.ctx.state["peer"]["in_sync"] and b.eng.current()[0] == 3


def test_live_state_is_copied_by_its_owner(pair):
    a, b = pair
    b.eng.apply(a.eng.current()[1], "p", "", revision=1, confirm=False)
    dirs = [n.eng.var / "shared" for n in pair]
    for d in dirs:
        d.mkdir()
    (dirs[0] / "pauses.json").write_text('{"tv": 1}')
    (dirs[0] / "usage-a.json").write_text("[1]")
    (dirs[0] / "usage-b.json").write_text("[9]")                   # not this node's to send
    (dirs[1] / "usage-b.json").write_text("[2]")
    a.ctx.state["ha_role"] = "backup"
    a.peer.tick()
    assert not (dirs[1] / "pauses.json").exists() and (dirs[1] / "usage-a.json").read_text() == "[1]"
    a.ctx.state["ha_role"] = "master"
    a.peer.tick()
    assert (dirs[1] / "pauses.json").read_text() == '{"tv": 1}' and (dirs[1] / "usage-b.json").read_text() == "[2]"
    assert (dirs[1] / "pauses.json").stat().st_mode & 0o777 == 0o600

    (dirs[1] / "pauses.json").unlink()
    a.peer.tick()
    assert not (dirs[1] / "pauses.json").exists()                  # unchanged: not sent again
    a.peer._sent.clear()                                           # what losing the peer does
    a.peer.tick()
    assert (dirs[1] / "pauses.json").exists()

    b.ctx.state["ha_role"] = "master"                              # two actives for a moment: nobody overwrites
    (dirs[0] / "pauses.json").write_text('{"tv": 22}')
    a.peer.tick()
    assert (dirs[1] / "pauses.json").read_text() == '{"tv": 1}'
    b.ctx.state["ha_role"] = "backup"
    a.peer.tick()
    assert (dirs[1] / "pauses.json").read_text() == '{"tv": 22}'

    (dirs[0] / "pauses.json").write_text("not json")
    a.peer.tick()
    a.peer.tick()
    assert (dirs[1] / "pauses.json").read_text() == '{"tv": 22}' and len([e for e in a.events if "recusou o arquivo" in e[2]]) == 1
    for name in ("../x.json", "x.json\n", "/etc/passwd", "X.json", "a-c.json"):
        assert b.peer.store_shared({"name": name, "text": "1"})[0] == 422


def test_a_node_that_has_not_probed_does_not_claim_a_working_link(pair):
    a, b = pair
    b.eng.apply(a.eng.current()[1], "p", "", revision=1, confirm=False)
    down = {"g": {"up": False, "latency_ms": None, "dead": True}}
    for state, claim in (({}, False), ({"g": {"up": True, "latency_ms": None}}, False), (down, False),
                         ({"g": {"up": True, "latency_ms": 8.0}}, True)):
        b.ctx.state["gateways"] = state
        a.peer.tick()
        assert ha.should_yield(a.eng.current()[1], False, down, a.ctx.state["peer"]) is claim


def test_refusal_backs_off_and_pending_retries(pair):
    a, b = pair
    b.eng.apply(a.eng.current()[1], "p", "", revision=1, confirm=False)
    save(a, b.port, site="x")
    b.eng.modules[0].fail = True
    a.peer.tick()
    assert "recusou" in a.ctx.state["peer"]["error"]
    b.eng.modules[0].fail = False
    a.peer.tick()
    assert b.eng.current()[0] == 1                                 # still inside the back-off
    a.peer._refused = (None, 0.0)
    b.eng.apply(config(a.port), "t", "waiting", confirm=True)
    a.peer.tick()
    assert "andamento" in a.ctx.state["peer"]["error"]
    b.eng.rollback()
    a.peer.tick()
    assert b.eng.current()[0] == 2


def test_hmac_clock_replay_and_unreachable(pair, monkeypatch):
    a, b = pair
    b.eng.apply(a.eng.current()[1], "p", "", revision=1, confirm=False)
    good = ("127.0.0.1", b.port, SECRET)
    with sync.Link("127.0.0.1", b.port, "z" * 40) as l, pytest.raises(sync.SyncError) as e:
        l.call("GET", "/ha/state")
    assert e.value.code == "bad_mac"
    with sync.Link(*good) as l, pytest.raises(sync.SyncError) as e:
        l.fingerprint = "0" * 64                                   # what a machine in the middle would cause
        l.call("GET", "/ha/state")
    assert e.value.code == "bad_mac"
    with monkeypatch.context() as m:
        m.setattr(sync.secrets, "token_hex", lambda n: "same")
        with sync.Link(*good) as l:
            assert l.call("GET", "/ha/state")[0] == 200
            with pytest.raises(sync.SyncError):
                l.call("GET", "/ha/state")
    real = time.time
    with monkeypatch.context() as m, sync.Link(*good) as l:
        calls = iter([real() - 1000])
        m.setattr(sync.time, "time", lambda: next(calls, real()))
        with pytest.raises(sync.SyncError) as e:
            l.call("GET", "/ha/state")
    assert e.value.code == "clock"
    a.peer.tick()
    assert a.ctx.state["peer"]["reachable"]
    monkeypatch.setattr(sync.Link, "__enter__", lambda s: (_ for _ in ()).throw(sync.SyncError("unreachable")))
    a.peer.tick()
    assert not a.ctx.state["peer"]["reachable"] and not a.ctx.state["peer"]["in_sync"]


def test_api_pair_and_planned_switch(pair, tmp_path, monkeypatch):
    from starlette.testclient import TestClient
    monkeypatch.setattr(sync, "RELEASED", tmp_path / "released")
    a, b = pair
    api_a, api_b = TestClient(a.app), TestClient(b.app)
    token = api_a.get("/api/ha/token").json()["token"]
    assert len(token) == 19
    monkeypatch.setattr(b.eng, "current", lambda real=b.eng.current: real() if real()[0] else (0, config(a.port), "x"))
    assert api_b.post("/api/ha/pair", json={"address": "127.0.0.1", "token": "no"}).status_code == 409
    r = api_b.post("/api/ha/pair", json={"address": "127.0.0.1", "token": token.lower()})
    assert r.json() == {"revision": 1, "node": "b"} and b.eng.current()[2] == a.eng.current()[2]

    release = {"action": "release"}
    assert api_a.post("/api/ha/role", json=release).json()["error"]["code"] == "not_master"
    a.ctx.state["ha_role"] = "master"
    assert api_a.post("/api/ha/role", json=release).json()["error"]["code"] == "not_ready"
    a.peer.tick()
    assert api_a.post("/api/ha/role", json=release).json() == {"released": True}
    assert api_a.post("/api/ha/role", json={"action": "resume"}).json() == {"released": False}


def test_the_pair_keeps_its_groups_when_another_configuration_comes_in():
    """Without this both nodes answer for the same address until the change is confirmed and copied."""
    from argos.auth import keep_pairing
    now = config()
    def vip(address, vrid, interface="lan"):
        return {"interface": interface, "address": address, "vrid": vrid}
    doc = {"ha": {"secret": "other", "virtual_ips": [vip("192.168.50.9/24", 10), vip("192.168.50.1/24", 1), vip("10.10.1.4/24", 1, "wan1")]}}
    assert [v["vrid"] for v in keep_pairing(doc, now)["ha"]["virtual_ips"]] == [1, 10, 11] and doc["ha"]["secret"] == now.ha.secret


def test_check_accepts_a_network_made_by_the_same_change(tmp_path, monkeypatch):
    """keepalived refuses unknown devices, and a second firewall joining the pair has none of the VLANs yet."""
    seen = []
    def keepalived(*cmd):
        seen.append(Path(cmd[-1]).read_text())
        return SimpleNamespace(returncode=0, stdout="", stderr="")
    monkeypatch.setattr(ha, "_run", keepalived)
    monkeypatch.setattr(ha, "NET", tmp_path / "net")
    for name in ("lan0", "lo"):
        (tmp_path / "net" / name).mkdir(parents=True)
        (tmp_path / "net" / name / "type").write_text("1\n" if name == "lan0" else "772\n")
    conf, vlan = tmp_path / "keepalived.conf", tmp_path / "network" / "x.netdev"
    vlan.parent.mkdir()
    conf.write_text("  10.30.0.1/24 dev lan0.30 no_track\n  10.31.0.1/24 dev eth9 no_track\n")
    vlan.write_text("[NetDev]\nName=lan0.30\nKind=vlan\n")
    assert ha.module.check({str(ha.KEEPALIVED): conf}) == []
    assert "10.30.0.1/24 dev lan0 no_track" in seen[0] and "dev eth9" in seen[0] and "lan0.30" in conf.read_text()


def test_leaving_the_pair_keeps_the_address_the_computers_use(monkeypatch):
    """keepalived takes the shared address off when it stops, and by then it is this firewall's own."""
    done = []
    monkeypatch.setattr(ha, "_run", lambda *cmd: done.append(cmd) or SimpleNamespace(returncode=0, stdout="", stderr=""))
    cfg = config(enabled=False, virtual_ips=[])
    cfg.iface("lan").addresses["b"] = ["192.168.50.1/24", "192.168.50.3/24"]
    ha.module.apply(cfg, "b", [])
    assert done[0][:2] == ("systemctl", "stop") and ("ip", "addr", "replace", "192.168.50.1/24", "dev", "lan0") in done[1:]


def _notify(tmp_path, conntrackd):
    """The script keepalived calls, with its files in tmp_path."""
    (tmp_path / "bin").mkdir()
    fake = tmp_path / "bin/conntrackd"
    fake.write_text("#!/bin/sh\n" + conntrackd)
    fake.chmod(0o755)
    conf = tmp_path / "conntrackd.conf"
    conf.touch()
    (tmp_path / "ha.state").write_text("FAULT\n")
    script = tmp_path / "notify.sh"
    script.write_text(ha.SCRIPT.replace(str(ha.CONNTRACKD), str(conf)).replace(str(ha.RUN), str(tmp_path)))

    def call(state, first="", **kw):
        return subprocess.Popen(["sh", "-c", f"{first} exec sh {script} INSTANCE argos {state} 100"],
                                env={"PATH": f"{tmp_path}/bin:/usr/bin:/bin"}, **kw)
    return call


def test_a_reload_of_keepalived_does_not_lose_the_state(tmp_path):
    """keepalived sends TERM to the scripts that are running when it reloads."""
    p = _notify(tmp_path, f"touch {tmp_path}/began\nsleep 0.3\n")("BACKUP", start_new_session=True)
    while not (tmp_path / "began").exists():
        time.sleep(0.01)
    os.killpg(p.pid, signal.SIGTERM)
    p.wait(10)
    assert (tmp_path / "ha.state").read_text() == "BACKUP\n"


def test_an_older_call_does_not_overwrite_a_newer_one(tmp_path):
    """On an address change keepalived calls FAULT and BACKUP together, and on a busy machine the first may run last."""
    call = _notify(tmp_path, "")
    older = call("FAULT", first="read go;", stdin=subprocess.PIPE)
    assert call("BACKUP").wait(10) == 0
    older.communicate(b"go\n", timeout=10)
    assert (tmp_path / "ha.state").read_text() == "BACKUP\n"
    assert call("MASTER").wait(10) == 0 and (tmp_path / "ha.state").read_text() == "MASTER\n"
