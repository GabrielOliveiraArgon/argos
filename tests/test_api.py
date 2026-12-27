"""The HTTP interface over a fake system. test_every_route walks the real route table."""
import asyncio
import json
import time
from types import SimpleNamespace

import pytest
from fastapi import APIRouter, Depends
from fastapi.testclient import TestClient

from argos import api, auth, engine as eng
from argos.contracts import Context
from argos.model import Config
from test_core import HASHED, PW, USERS, Fake, FakeStore, config

X = {"X-Argos": "1"}


class Store(FakeStore):
    def events(self, **k): return [k]
    dns = fw = events
    def series(self, *a): return [[1, 2.0]]
    def top(self, *a): return [{"key": a[0], "count": a[2]}]


class Mod(Fake):
    def counters(self): return {"r1": {"packets": 1, "bytes": 2}}
    def services(self): return []
    def lists_status(self): return []
    def update_lists(self): self.updated = True
    def check_domain(self, d, c): return {"status": "blocked", "reason": d, "policy": c}
    def leases(self): return []
    def router(self, engine, ctx):
        r = APIRouter()
        r.get("/novo", dependencies=[Depends(auth.require_user)])(lambda: {"de": self.name})
        r.post("/novo")(lambda: pytest.fail("reached"))
        return r


def sync_router(engine, ctx):
    r = APIRouter()
    r.get("/api/ha/token")(lambda: {"token": "t"})
    r.post("/api/ha/role", dependencies=[Depends(auth.require_admin)])(lambda: {})
    r.post("/ha/sync")(lambda: {"peer": True})
    return r


def writable(ctx):
    return (False, "faça as alterações em fw-b") if ctx.state.get("ha_role") == "backup" else (True, "")


def second(answers, engine):
    second.asked = answers
    if answers["pair"]["token"] != "PAR":
        raise RuntimeError("Código de pareamento incorreto.")
    engine.set_node("b")
    engine.apply(config("par"), "setup", "", revision=7, confirm=False)


def build(answers):
    if answers.get("bad"):
        raise ValueError("resposta ruim")
    return Config.parse_obj({"system": {"site_name": answers["site_name"]}})


@pytest.fixture
def s(tmp_path, monkeypatch):
    monkeypatch.setattr(api, "services", lambda: {"argos-unbound": "failed"})
    engine = eng.Engine([Mod(n, []) for n in ("firewall", "dns", "dhcp")], Store(), tmp_path / "root")
    ctx = Context("a", engine.running_config, engine.store)
    monkeypatch.setattr(api, "PROFILE", tmp_path / "cartorio.json")
    api.PROFILE.write_text('{"grupos": ["é"]}')
    web = tmp_path / "web"
    web.mkdir()
    (web / "index.html").write_text("<p>argos")
    app = api.create_app(engine, ctx, metrics=SimpleNamespace(snapshot=lambda c: {"cpu_pct": 1.0, "dns": {"queries_24h": 3}}),
                         wizard=SimpleNamespace(build=build),
                         setup_cli=SimpleNamespace(check_kernel=lambda c: None, install_second=second), sync=SimpleNamespace(router=sync_router, writable=writable, peer=None), web=web)

    def client(user=None):
        c = TestClient(app, base_url="https://argos", raise_server_exceptions=False)
        if user:
            assert c.post("/api/login", json={"username": user, "password": PW}, headers=X).status_code == 200
        return c
    return SimpleNamespace(engine=engine, ctx=ctx, app=app, client=client)


@pytest.fixture
def ready(s):
    s.engine.apply(config(), "setup", "")
    s.admin, s.viewer, s.anon = s.client("admin"), s.client("ver"), s.client()
    s.admin.headers.update(X)
    s.viewer.headers.update(X)
    return s


def use_modules(ready, *more):
    """The same system with more modules in the API; the engine does not run them."""
    engine = ready.engine
    kept, engine.modules = engine.modules, engine.modules + list(more)
    app = api.create_app(engine, ready.ctx, metrics=None, wizard=None, setup_cli=None,
                         sync=SimpleNamespace(router=sync_router, writable=writable, peer=None))
    engine.modules = kept
    for c, name in ((ready.admin, "admin"), (ready.viewer, "ver")):
        c.app = c._transport.app = app
        c.post("/api/login", json={"username": name, "password": PW})
    return ready.admin


def audit(ready):
    return [message for _, source, message, _ in ready.engine.store.log
            if source == "audit" and not message.startswith("Conta ")]


def routes(app):
    for r in app.routes:
        for m in getattr(r, "methods", None) or ():
            if m != "HEAD":
                yield m, r.path.replace("{n}", "1").replace("{name}", "ping").replace("{kind}", "dns")


def test_every_route(ready):
    s, seen = ready, set()
    for method, path in routes(s.app):
        seen.add((method, path))
        if path.startswith("/ha/"):
            continue
        assert path.startswith("/api/"), path
        public, write = (method, path) in api.PUBLIC, method != "GET"
        anon = s.anon.request(method, path, json={} if write else None, headers=X)
        assert (anon.status_code == 401) == (not public), (method, path, anon.status_code)
        if write:
            r = s.admin.request(method, path, json={}, headers={"X-Argos": "0"})
            assert (r.status_code, r.json()["error"]["code"]) == (403, "csrf"), path
        if path == "/api/stream":
            continue                                 # endless; covered below
        r = s.viewer.request(method, path, json={} if write else None)
        if (write and not public and path != "/api/logout") or path == "/api/ha/token":
            assert r.status_code == 403, (method, path)
        else:
            assert r.status_code not in (401, 403, 500), (method, path, r.text)
            if path == "/api/logout":
                s.viewer.post("/api/login", json={"username": "ver", "password": PW})
    assert seen >= {("GET", "/api/" + p) for p in (
        "session config revisions revisions/1 status stream metrics/ping logs/dns top/dns rules/counters dns/services dns/profile "
        "dns/lists dns/check dhcp/leases feeds/lists system/devices").split()} | {("POST", "/api/" + p) for p in (
        "setup setup/preview login logout config/validate config/apply config/confirm config/rollback revisions/1/restore "
        "backup backup/restore tools/capture tools/port tools/wol dns/lists/update feeds/{alias_id}/update tools/ping system/power").split()}
    assert s.anon.post("/api/nao-existe", headers=X).status_code == 401
    assert s.admin.get("/api/nao-existe").status_code == 404
    assert not s.engine.modules[1].__dict__.get("updated")   # the viewer reached nothing


def test_public_list_is_exactly_this():
    assert api.PUBLIC == {("GET", "/api/session"), ("POST", "/api/login"), ("POST", "/api/setup"),
                          ("POST", "/api/setup/preview")}


def test_headers_cookie_and_limits(ready):
    r = ready.anon.post("/api/login", json={"username": "admin", "password": PW}, headers=X)
    c = r.headers["set-cookie"].lower()
    assert all(w in c for w in ("httponly", "secure", "samesite=strict", "path=/"))
    assert "script-src 'self'" in r.headers["content-security-policy"] and r.headers["cache-control"] == "no-store"
    home = ready.client().get("/")
    assert home.text == "<p>argos" and home.headers["x-frame-options"] == "DENY"
    assert ready.anon.post("/api/login", content=b"x" * 70000, headers=X).status_code == 413
    assert ready.anon.post("/ha/sync", content=iter([b"x"])).status_code == 411
    assert ready.anon.post("/ha/sync").json() == {"peer": True}
    assert ready.anon.get("/api/config", headers={"cookie": 'argos_session="\\'}).status_code != 500


def test_login_errors_are_portuguese_and_logged_without_the_name(ready):
    r = ready.anon.post("/api/login", json={"username": "minha-senha", "password": "errada"}, headers=X)
    assert r.status_code == 401 and r.json()["error"]["message"] == "usuário ou senha incorretos"
    assert "minha-senha" not in str(ready.engine.store.log)
    r = ready.anon.post("/api/login", json={"username": "x" * 5000}, headers=X)
    errors = {e["path"]: e["message"] for e in r.json()["error"]["errors"]}
    assert errors["password"] == "campo obrigatório"


def test_totp_login(ready):
    secret = "GEZDGNBVGY3TQOJQ"
    doc = eng.as_dict(ready.engine.current()[1])
    doc["system"]["users"][0]["totp_secret"] = secret
    ready.engine.apply(Config.parse_obj(doc), "x", "", confirm=False)
    body = {"username": "admin", "password": PW}
    c = ready.client()
    assert c.post("/api/login", json=body, headers=X).json()["error"]["code"] == "totp_required"
    assert c.post("/api/login", json={**body, "totp": "12"}, headers=X).json()["error"]["code"] == "bad_totp"
    body["totp"] = auth.totp(secret, int(time.time()) // 30)
    assert c.post("/api/login", json=body, headers=X).status_code == 200
    assert c.post("/api/login", json=body, headers=X).json()["error"]["code"] == "bad_totp"   # used once


def test_change_confirm_restore(ready):
    c = ready.admin
    got = c.get("/api/config").json()
    assert HASHED not in json.dumps(got) and got["writable"] and got["revision"] == 1
    doc = got["config"]
    doc["system"]["site_name"] = "dois"
    doc["system"]["users"].append({"username": "novo", "password": "uma-senha-boa"})
    assert c.post("/api/config/validate", json={"config": doc}).json() == {"ok": True, "errors": [], "warnings": []}
    r = c.post("/api/config/apply", json={"base_revision": 1, "config": doc, "comment": "c"}).json()
    assert r["revision"] == 2 and 55 < r["confirm_by"] - time.time() <= 60
    r = c.post("/api/config/apply", json={"base_revision": 1, "config": doc})
    assert (r.status_code, r.json()["error"]["code"]) == (409, "pending")
    assert c.get("/api/config").json()["pending"]["revision"] == 2
    assert c.post("/api/config/confirm").json() == {"revision": 2}
    assert c.post("/api/config/confirm").status_code == 409
    r = c.post("/api/config/apply", json={"base_revision": 1, "config": doc})
    assert (r.status_code, r.json()["error"]["code"]) == (409, "stale")
    assert HASHED not in c.get("/api/revisions/1").text

    # revision 1 comes back without removing the user created since
    assert c.post("/api/revisions/1/restore").json()["revision"] == 3
    assert c.post("/api/config/rollback").json() == {"revision": 2}
    c.post("/api/revisions/1/restore"); c.post("/api/config/confirm")
    cfg = ready.engine.current()[1]
    assert cfg.system.site_name == "um" and [u.username for u in cfg.system.users] == ["admin", "ver", "novo"]
    assert c.post("/api/revisions/77/restore").status_code == 404


def test_backup(ready):
    pytest.importorskip("cryptography")
    c, phrase = ready.admin, "frase bem longa"
    assert c.post("/api/backup", json={"passphrase": ""}).status_code == 422
    saved = c.post("/api/backup", json={"passphrase": phrase})
    assert "attachment" in saved.headers["content-disposition"] and HASHED not in saved.text
    before = ready.engine.current()[1]
    ready.engine.apply(config("outro", ha={"secret": "n" * 40}), "x", "", confirm=False)
    r = c.post("/api/backup/restore", json={"file": saved.text, "passphrase": "frase errada"})
    assert r.status_code == 422 and "senha incorreta" in r.json()["error"]["message"]
    assert [m.split(" da ")[0] for m in audit(ready)] == ["admin baixou um backup"]          # refused ones did nothing
    assert c.post("/api/backup/restore", json={"file": saved.text, "passphrase": phrase}).json()["revision"] == 3
    assert audit(ready)[-1] == "admin restaurou um backup, revisão 3"
    got = ready.engine.running_config()
    assert got.ha.secret == "n" * 40                  # the pairing in use stays
    assert got.copy(update={"ha": before.ha}) == before


def test_invalid_config_is_explained(ready):
    c = ready.admin
    doc = c.get("/api/config").json()["config"]
    doc["system"]["web_port"] = 99999
    r = c.post("/api/config/apply", json={"base_revision": 1, "config": doc})
    assert r.status_code == 422 and r.json()["error"]["errors"][0]["path"] == "system.web_port"
    ready.engine.modules[0].fail = {"reject": 1}
    doc["system"]["web_port"] = 9443
    assert c.post("/api/config/validate", json={"config": doc}).json()["errors"] == [
        {"path": "firewall", "message": "sintaxe inválida"}]


def test_backup_node_is_read_only(ready):
    ready.engine.apply(config("ha", ha={"enabled": True, "secret": "s" * 40, "nodes": {
        n: {"name": f"fw-{n}", "sync_address": "172.31.0.1"} for n in "ab"}}), "x", "", confirm=False)
    ready.ctx.state["ha_role"] = "backup"
    got = ready.admin.get("/api/config").json()
    assert not got["writable"] and "fw-b" in got["writable_reason"] and "s" * 40 not in json.dumps(got)
    body = {"base_revision": 2, "config": got["config"]}
    assert ready.admin.post("/api/config/apply", json=body).status_code == 409
    assert ready.admin.post("/api/revisions/1/restore").status_code == 409
    ready.ctx.state["ha_role"] = "master"
    assert ready.admin.post("/api/config/apply", json=body).status_code == 200
    ready.admin.post("/api/config/confirm")
    alone = {"base_revision": 3, "config": {**got["config"], "ha": {**got["config"]["ha"], "enabled": False}}}
    ready.ctx.state["peer"] = {"reachable": True}                              # both would answer for the same addresses
    r = ready.admin.post("/api/config/apply", json=alone)
    assert r.status_code == 422 and "Desligue-o" in r.json()["error"]["message"]
    ready.ctx.state["peer"] = {"reachable": False}
    assert ready.admin.post("/api/config/apply", json=alone).status_code == 200


def test_first_access(s, monkeypatch):
    monkeypatch.setattr(api, "devices", lambda: [])
    c, token = s.client(), s.engine.etc / "setup.token"
    body = {"token": "abc", "username": "chefe", "password": PW, "answers": {"site_name": "x", "node": "b"}}
    assert c.get("/api/session").json()["setup_needed"] is True
    assert c.post("/api/setup", json=body, headers=X).status_code == 403      # no token file, no setup
    token.write_text("abc\n")
    assert c.post("/api/setup", json={**body, "token": ""}, headers=X).status_code == 403
    assert c.get("/api/system/devices", headers={"X-Argos-Token": "no"}).status_code == 403
    assert c.get("/api/system/devices", headers={"X-Argos-Token": "abc"}).status_code == 200
    assert c.get("/api/config", headers={"X-Argos-Token": "abc"}).status_code == 401
    r = c.post("/api/setup/preview", json={"token": "abc", "answers": {"bad": 1}}, headers=X).json()
    assert r["errors"][0]["message"] == "resposta ruim"
    assert c.post("/api/setup/preview", json={"token": "abc", "answers": {}}, headers=X).json()["ok"] is False
    assert c.post("/api/setup", json={**body, "password": ""}, headers=X).status_code == 422
    assert c.post("/api/setup", json={**body, "answers": None}, headers=X).status_code == 422
    r = c.post("/api/setup", json=body, headers=X).json()
    assert (r["setup_needed"], r["user"], r["role"]) == (False, "chefe", "admin") and c.get("/api/config").status_code == 200
    assert s.ctx.node == s.engine.node == "b" and not token.exists()
    token.write_text("abc")
    assert c.post("/api/setup", json=body, headers=X).status_code == 409
    assert s.client().get("/api/system/devices", headers={"X-Argos-Token": "abc"}).status_code == 409
    assert c.post("/api/login", json={"username": "chefe", "password": PW}, headers=X).status_code == 200


def test_second_firewall(s):
    c, token = s.client(), s.engine.etc / "setup.token"
    token.write_text("abc")
    answers = {"node": "b", "lan": {"device": "lan0"}, "sync": {"device": "sync0"}, "pair": {"address": "172.31.255.1", "token": "PAR"}}

    def go(pair, code="abc"):
        return c.post("/api/setup", json={"token": code, "answers": {**answers, "pair": pair}}, headers=X)
    good = answers["pair"]
    assert go(good, code="PAR").status_code == 403    # the pairing code does not replace the installer's
    r = go({**good, "token": "x"})
    assert r.status_code == 422 and "incorreto" in r.json()["error"]["message"] and token.exists()
    for bad in ({"address": "x", "token": "PAR"}, {"token": "PAR"}, 3):
        assert go(bad).status_code == 422
    assert go(good).json()["user"] is None
    assert second.asked == {"sync": {"device": "sync0", "address": "172.31.255.2/30"}, "pair": {"address": "172.31.255.1", "token": "PAR"}}
    assert s.ctx.node == "b" and s.engine.current()[0] == 7 and not token.exists()
    s.client("admin")


def test_first_access_that_fails_half_way_unloads(s):
    (s.engine.etc / "setup.token").write_text("abc")
    s.engine.modules[1].fail = {"apply": 1}
    body = {"token": "abc", "username": "chefe", "password": PW, "answers": {"site_name": "x"}}
    r = s.client().post("/api/setup", json=body, headers=X)
    assert (r.status_code, r.json()["error"]["code"]) == (422, "failed")
    assert {m.loaded for m in s.engine.modules} == {None} and s.engine.current()[0] == 0
    assert s.client().post("/api/setup", json=body, headers=X).status_code == 200      # the code still works


def test_first_access_after_the_terminal_wizard(s):
    s.engine.apply(Config.parse_obj({"system": {"site_name": "terminal"}}), "setup", "")
    (s.engine.etc / "setup.token").write_text("abc")
    s.client().post("/api/setup", json={"token": "abc", "username": "chefe", "password": PW}, headers=X)
    system = s.engine.current()[1].system
    assert system.site_name == "terminal" and system.users[0].role == "admin"


def test_live_data(ready):
    ready.ctx.state["gateways"] = {"wan1": {"up": False}}
    st = ready.viewer.get("/api/status").json()
    assert st["cpu_pct"] == 1.0 and st["dns"] == {"queries_24h": 3, "domains_blocked": 0}
    assert st["warnings"] == ["O serviço argos-unbound falhou", "O link wan1 está fora do ar", "aviso de firewall",
                              "aviso de dns", "aviso de dhcp"]
    assert ready.viewer.get("/api/logs/fw?rule=r1&limit=99999").json() == [{"limit": 1000, "rule": "r1"}]
    assert ready.viewer.get("/api/logs/outro").status_code == 422
    assert ready.viewer.get("/api/dns/check?domain=Exemplo.COM&client=10.0.0.1").json()["reason"] == "exemplo.com"
    assert ready.viewer.get("/api/dns/check?domain=exemplo.com").json()["policy"] == "0.0.0.0"
    assert ready.viewer.get("/api/dns/check?domain=exemplo.com&client=x").status_code == 422
    assert ready.viewer.get("/api/dns/profile").json() == {"grupos": ["é"]}
    assert ready.viewer.get("/api/dns/check?domain=a b").status_code == 422


@pytest.mark.parametrize("tool,target", [("ping", "-f"), ("ping", "a;b"), ("dns", "@8.8.8.8"), ("traceroute", "*.x.com"),
                                         ("connections", "x.com"), ("ping", ""), ("ping", "a\nb"), ("dns", "--help")])
def test_tools_refuse_options(ready, tool, target, monkeypatch):
    monkeypatch.setattr(api, "_run", lambda *a, **k: pytest.fail("ran"))
    assert ready.admin.post(f"/api/tools/{tool}", json={"target": target}).status_code == 422


def test_no_one_blocks_the_computer_in_use(ready):
    """Apply, restore of a revision or backup and undo all ask first; the automatic undo does not."""
    c, asked = ready.admin, []
    phrase = {"passphrase": "uma frase bem longa"}
    saved = c.post("/api/backup", json=phrase).text
    guard = SimpleNamespace(name="devices", locks_out=lambda cfg, ip: asked.append(ip) or (
        "é o seu aparelho" if cfg.system.site_name == "um" else None))
    c = use_modules(ready, guard)
    now = c.get("/api/config").json()

    def change(site, query=""):
        now["config"]["system"]["site_name"] = site
        return c.post("/api/config/apply" + query, json={"config": now["config"], "base_revision": c.get("/api/config").json()["revision"]})
    r = change("um")
    assert (r.status_code, r.json()["error"]["code"], r.json()["error"]["message"]) == (409, "self_lockout", "é o seu aparelho")
    assert ready.engine.pending() is None and asked == ["testclient"]
    assert change("um", "?allow_lockout=1").status_code == 409          # only the exact word
    assert change("dois").status_code == 200                            # over a revision that would lock out
    assert c.post("/api/config/rollback").json()["error"]["code"] == "self_lockout" and ready.engine.pending()
    assert c.post("/api/config/rollback?allow_lockout=true").status_code == 200
    change("dois")
    ready.engine._deadline = 0
    ready.engine.tick()
    assert ready.engine.pending() is None and ready.engine.running_config().system.site_name == "um"
    for path, body in (("/api/revisions/1/restore", None), ("/api/backup/restore", {"file": saved, **phrase})):
        assert c.post(path, json=body).json()["error"]["code"] == "self_lockout" and not ready.engine.pending()
        assert c.post(path + "?allow_lockout=true", json=body).status_code == 200
        c.post("/api/config/rollback?allow_lockout=true")


def test_restart_and_power_off(ready, monkeypatch):
    went = []
    monkeypatch.setattr(api.Power, "go", lambda self, action: went.append(action))
    monkeypatch.setattr(api.Power, "_check_idle", lambda self: None)
    c = ready.admin
    for body in ({"action": "restart"}, {"action": "restart", "confirm": "argos-b"}, {"action": "halt", "confirm": "argos-a"}):
        assert c.post("/api/system/power", json=body).status_code == 422
    assert ready.viewer.post("/api/system/power", json={"action": "restart", "confirm": "argos-a"}).status_code == 403
    assert went == audit(ready) == []
    assert c.post("/api/system/power", json={"action": "poweroff", "confirm": "argos-a"}).json() == {"ok": True}
    assert went == ["poweroff"] and audit(ready) == ["admin mandou desligar o firewall argos-a"]
    assert c.post("/api/system/power", json={"action": "restart", "confirm": "argos-a"}).json()["error"]["code"] == "busy"


def test_feeds(ready):
    assert ready.viewer.get("/api/feeds/lists").json() == []                 # module not installed
    assert ready.admin.post("/api/feeds/ruins/update").status_code == 404
    asked, lists = [], [{"id": "ruins", "entries": 2, "updated": None, "error": None, "updating": False}]

    def update(alias_id):
        if alias_id != "ruins":
            raise ValueError("lista de endereços não encontrada ou desativada")
        asked.append(alias_id)
    feeds = Mod("feeds", [])
    feeds.status, feeds.update = lambda: {"lists": lists, "warnings": []}, update
    use_modules(ready, feeds)
    assert ready.viewer.get("/api/feeds/lists").json() == lists
    assert ready.viewer.post("/api/feeds/ruins/update").status_code == 403 and not asked
    assert ready.admin.post("/api/feeds/ruins/update").json() == {"ok": True} and asked == ["ruins"]
    r = ready.admin.post("/api/feeds/x/update")
    assert r.status_code == 404 and "não encontrada" in r.text


def test_capture_port_and_wol(ready, monkeypatch):
    ready.engine.apply(config("um", interfaces=[{"id": "lan", "device": "eth9", "role": "lan"}]), "x", "", confirm=False)
    ran = []

    class P:
        def __init__(self, args, **k): ran.append(args)
        def communicate(self, timeout=None): return b"pcap", b""
    monkeypatch.setattr(api.subprocess, "Popen", P)
    c = ready.admin
    body = {"interface": "lan", "host": "10.0.0.1", "port": 53, "protocol": "udp"}
    assert c.post("/api/tools/capture", json=body).content == b"pcap"
    assert ran[0][2] == "eth9" and ran[0][-2:] == ["--", "udp and host 10.0.0.1 and port 53"]
    for bad in ({"interface": "eth9"}, {"host": "x or 1"}, {"host": "-r"}, {"port": "1 or 1"}, {"protocol": "x"}, {"seconds": 99}):
        assert c.post("/api/tools/capture", json={**body, **bad}).status_code == 422, bad
    assert len(ran) == 1
    with api._capturing:
        assert c.post("/api/tools/capture", json=body).status_code == 409

    import socket
    with socket.create_server(("127.0.0.1", 0)) as srv:
        port = srv.getsockname()[1]
        assert c.post("/api/tools/port", json={"target": "127.0.0.1", "port": port}).json()["ok"]
    assert "recusou" in c.post("/api/tools/port", json={"target": "127.0.0.1", "port": port}).json()["output"]
    assert c.post("/api/tools/port", json={"target": "-x y", "port": 1}).status_code == 422

    woken = []
    monkeypatch.setattr(api, "wake", lambda d, m: woken.append((d, m)))
    assert c.post("/api/tools/wol", json={"interface": "lan", "mac": "aa:bb:cc:dd:ee:ff"}).json()["ok"]
    assert c.post("/api/tools/wol", json={"interface": "lan", "mac": "aa:bb"}).status_code == 422
    assert woken == [("eth9", "aa:bb:cc:dd:ee:ff")]
    monkeypatch.setitem(api.TOOLS, "connections", lambda x: {"ok": True})
    c.post("/api/tools/connections", json={"target": "10.0.0.7"})
    assert audit(ready)[-3:] == ["admin capturou pacotes em lan", "admin ligou pela rede o computador aa:bb:cc:dd:ee:ff",
                                 "admin consultou as conexões de 10.0.0.7"]


def test_module_router(ready):
    assert ready.viewer.get("/api/dhcp/novo").json() == {"de": "dhcp"}
    assert ready.anon.get("/api/dhcp/novo").status_code == 401


def test_traceroute(ready, monkeypatch):
    def run(*a, **k):
        ttl = int(a[a.index("-t") + 1])
        return ({"ok": False, "output": f"From 10.0.0.{ttl} icmp_seq=1 Time to live exceeded"} if ttl < 3 else
                {"ok": True, "output": "64 bytes from 1.1.1.1: icmp_seq=1 ttl=5 time=9.1 ms"})
    monkeypatch.setattr(api, "_run", run)
    r = ready.admin.post("/api/tools/traceroute", json={"target": "1.1.1.1"}).json()
    assert r == {"ok": True, "output": " 1  10.0.0.1\n 2  10.0.0.2\n 3  1.1.1.1  9.1 ms"}


def test_who_asked_for_a_site(ready):
    """A viewer without site_reports gets no client address: not in the rows, the filters, the search or the ranking."""
    row = {"id": 1, "client": "192.168.0.50", "name": "exemplo.com"}
    store, asked = ready.engine.store, []
    store.dns = lambda **k: asked.append(k) or [dict(row)]
    store.fw = lambda **k: [{"src": "192.168.0.50"}]
    log = "/api/logs/dns"

    def everything(c):
        return [c.get(log).json(), c.get(log + "?client=192.168.0.50").status_code, c.get(log + "?q=168.0.5").status_code,
                c.get("/api/top/clients").status_code]
    assert everything(ready.viewer) == [[{"id": 1, "name": "exemplo.com"}], 403, 422, 403] and len(asked) == 1
    assert ready.viewer.get(log + "?q=exemplo").status_code == ready.viewer.get("/api/top/domains").status_code == 200
    assert ready.viewer.get("/api/logs/fw").json() == [{"src": "192.168.0.50"}]
    assert everything(ready.admin) == [[row], 200, 200, 200]
    doc = eng.as_dict(ready.engine.current()[1])
    doc["system"]["users"][1]["site_reports"] = True
    ready.engine.apply(Config.parse_obj(doc), "x", "", confirm=False)
    assert everything(ready.viewer) == [[row], 200, 200, 200]      # at once, in the same session


@pytest.mark.parametrize("name", ["admin", "viewer"])
def test_stream(ready, name):
    """Driven as raw ASGI: the test client cannot read an endless response."""
    token = getattr(ready, name).cookies["argos_session"]

    async def go():
        out, done = [], asyncio.Event()

        async def receive():
            await done.wait()
            return {"type": "http.disconnect"}

        async def send(m):
            out.append(m.get("body", b"").decode())
            if len(out) == 2:
                ready.engine.store.callback("dns", {"client": "192.168.0.50", "name": "exemplo.com"})
                ready.engine.store.callback("fw", {"rule": "r1"})
            if "event: fw" in out[-1]:
                ready.app.state.auth.logout(token)   # the stream must end with the session

        scope = {"type": "http", "method": "GET", "path": "/api/stream", "raw_path": b"/api/stream", "query_string": b"",
                 "root_path": "", "scheme": "https", "http_version": "1.1", "server": ("argos", 443), "client": ("1.2.3.4", 5),
                 "headers": [(b"cookie", f"argos_session={token}".encode())]}
        await asyncio.wait_for(ready.app(scope, receive, send), 8)
        return "".join(out)
    text = asyncio.run(go())
    assert '"name": "exemplo.com"' in text and ("192.168.0.50" in text) == (name == "admin")
    assert "event: status\ndata: {" in text and 'event: fw\ndata: {"rule": "r1"}' in text


def test_editor_changes_only_their_areas(ready):
    """An editor of sites: every write besides the configuration is refused, and so is any other part of it."""
    s = ready
    doc = json.loads(s.engine.current()[1].json())
    with pytest.raises(ValueError):
        Config.parse_obj({**doc, "system": {**doc["system"], "users": [{**doc["system"]["users"][0], "role": "editor"}]}})
    base = doc["system"]["users"][0]
    doc["system"]["users"] += [{**base, "username": "ana", "role": "editor", "areas": ["dns", "devices"]}]
    s.engine.apply(Config.parse_obj(doc), "admin", "", confirm=False)
    ana = s.client("ana")
    ana.headers.update(X)
    for method, path in routes(s.app):
        if method != "GET" and path.startswith("/api/") and (method, path) not in api.PUBLIC and path not in api.EDITOR_POST | {"/api/logout"}:
            assert ana.request(method, path, json={}).status_code == 403, path
    assert ana.get("/api/ha/token").status_code == 403

    def send(change, who=ana, path="apply"):
        got = who.get("/api/config").json()
        change(got["config"])
        return who.post(f"/api/config/{path}", json={"config": got["config"], "base_revision": got["revision"]} if path == "apply" else {"config": got["config"]})
    def me(c): return next(u for u in c["system"]["users"] if u["username"] == "ana")
    for bad in (lambda c: c["system"].update(site_name="x"), lambda c: me(c).update(role="admin"), lambda c: me(c)["areas"].append("firewall"),
                lambda c: me(c).update(password="outra senha 123"), lambda c: me(c).update(site_reports=True), lambda c: c["system"]["users"].pop(0),
                lambda c: c["firewall"].update(ping_wan=True), lambda c: c.update(packages=["nrpe"]), lambda c: c["devices"].update(sites_days=90),
                lambda c: (c["dns"].update(dnssec=False), c["ha"].update(preempt=False))):
        assert send(bad).status_code == 403 and send(bad, path="validate").status_code == 403
    assert send(lambda c: c["dns"].update(danger_domains=["golpe.com"]), path="validate").json()["ok"]
    r = send(lambda c: c["dns"].update(danger_domains=["golpe.com"]))
    assert r.status_code == 200, r.text
    assert ana.post("/api/config/confirm").status_code == 200 and s.engine.current()[1].dns.danger_domains == ["golpe.com"]
    assert send(lambda c: c["system"].update(site_name="y"), s.admin).status_code == 200      # the administrator's test
    assert ana.post("/api/config/confirm").status_code == 403 and ana.post("/api/config/rollback").status_code == 403
    assert s.admin.post("/api/config/rollback").status_code == 200
    got = ana.get("/api/config").json()
    assert ana.post("/api/config/apply", json={"config": got["config"], "base_revision": got["revision"] - 1}).status_code == 409
