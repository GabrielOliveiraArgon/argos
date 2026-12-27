"""Engine and auth, with fake modules and a temporary directory in place of /."""
import ast
import json
import socket
import sys
import threading
import time
import types
from pathlib import Path

import pytest

from argos import auth, engine as eng
from argos.contracts import File
from argos.model import Config

PW = "senha-de-teste-1"
HASHED = auth.hash_password(PW)
USERS = [{"username": "admin", "password_hash": HASHED, "role": "admin"},
         {"username": "ver", "password_hash": HASHED, "role": "viewer"}]


def config(site="um", **kw):
    return Config.parse_obj({"system": {"site_name": site, "users": USERS}, **kw})


class Fake:
    """Renders the site name; `loaded` is what the kernel would be running."""

    def __init__(self, name, calls):
        self.name, self.calls, self.loaded = name, calls, None
        self.fail = {}                               # step -> number of failures left
        self.extra = []

    def _step(self, step):
        self.calls.append((self.name, step))
        if self.fail.get(step, 0) > 0:
            self.fail[step] -= 1
            raise RuntimeError(f"{self.name}/{step} quebrou")

    def render(self, cfg, node):
        self._step("render")
        return [File(f"/etc/argos/rendered/{self.name}.conf", f"{node} {cfg.system.site_name}")] + self.extra

    def check(self, staged):
        self.staged = {k: Path(v).read_text() for k, v in staged.items()}
        if self.fail.get("reject"):
            return ["sintaxe inválida"]
        self._step("check")
        return []

    def apply(self, cfg, node, changed):
        self.changed = changed
        self._step("apply")
        self.loaded = cfg.system.site_name

    def unload(self):
        self._step("unload")
        self.loaded = None

    def status(self):
        return {"warnings": [f"aviso de {self.name}"]}

    async def run(self, ctx):
        pass


class FakeStore:
    def __init__(self):
        self.log = []
        self.callback = None

    def event(self, level, source, message, data=None):
        self.log.append((level, source, message, data))

    def subscribe(self, cb):
        self.callback = cb


@pytest.fixture
def e(tmp_path):
    calls = []
    x = eng.Engine([Fake(n, calls) for n in ("network", "firewall", "dns", "dhcp")], FakeStore(), tmp_path)
    x.calls = calls
    return x


def rendered(e):
    return {p.name: p.read_text() for p in (e.etc / "rendered").glob("*") if p.is_file()}


def loaded(e):
    return {m.loaded for m in e.modules}


def test_first_apply_needs_no_confirmation(e):
    assert e.current()[0] == 0
    assert e.apply(config(), "admin", "x") == 1
    assert e.pending() is None and e.current()[0] == 1
    assert loaded(e) == {"um"} and rendered(e)["dns.conf"] == "a um"
    assert (e.etc / "config.json").stat().st_mode & 0o777 == 0o600
    assert e.modules[2].staged == {"/etc/argos/rendered/dns.conf": "a um"}   # its own files only
    assert not list(e.run_dir.glob("stage.*"))


def test_confirm_and_rollback(e):
    e.apply(config(), "admin", "x")
    seen = []
    e.on_confirmed(lambda rev, cfg, sha: seen.append((rev, cfg.system.site_name, sha)))
    e.apply(config("dois"), "admin", "y")
    assert e.pending()["revision"] == 2 and e.current()[0] == 1 and not seen
    assert e.running_config().system.site_name == "dois" and loaded(e) == {"dois"}
    with pytest.raises(eng.ApplyError) as err:
        e.apply(config("tres"), "admin", "z")
    assert err.value.code == "pending"
    assert e.confirm() == 2 and e.confirm() is None
    assert seen == [(2, "dois", config("dois").digest())]
    e.apply(config("tres"), "admin", "z")
    assert e.rollback() and not e.rollback()
    assert loaded(e) == {"dois"} and rendered(e)["network.conf"] == "a dois" and e.current()[0] == 2
    assert [r["revision"] for r in e.revisions()] == [2, 1]
    assert e.revision(1).system.site_name == "um" and e.revision(9) is None


def test_the_daemon_follows_the_command_line(e, tmp_path):
    e.apply(config(), "admin", "x")
    cli = eng.Engine([Fake(m.name, []) for m in e.modules], None, tmp_path)
    cli.apply(config("dois"), "terminal", "y", confirm=False)
    assert loaded(e) == {"um"}
    e.modules[2].fail["apply"] = 1                       # one that fails does not stop the others
    e.tick()
    assert [m.loaded for m in e.modules] == ["dois", "dois", "um", "dois"] and "dns: a alteração" in "".join(x[2] for x in e.store.log)
    assert e.modules[3].changed == ["/etc/argos/rendered/dhcp.conf"]
    e.apply(config("tres"), "admin", "z")
    assert cli.rollback()                                # cancels what the daemon left waiting
    e.tick()
    assert loaded(e) == {"dois"}
    e.calls.clear()
    e.tick()
    assert not e.calls


def test_timer(e, monkeypatch):
    e.apply(config(), "admin", "x")
    e.apply(config("dois"), "admin", "y")
    e.tick()
    assert e.pending()
    real = time.monotonic
    monkeypatch.setattr(eng.time, "monotonic", lambda: real() + 61)
    e.tick()
    assert e.pending() is None and loaded(e) == {"um"}
    assert "não foi confirmada a tempo" in e.store.log[-1][2]


def test_a_new_panel_address_gets_more_time(e, monkeypatch):
    def lan(address):
        return config(interfaces=[{"id": "lan", "device": "eth1", "role": "lan", "mode": "static", "addresses": {"a": [address]}}])

    def left():
        return round(e.pending()["expires_at"] - time.time())
    e.apply(lan("192.0.2.1/24"), "admin", "x")
    e.apply(lan("192.0.2.1/25"), "admin", "y")
    assert left() == 60 and e.confirm()
    e.apply(lan("198.51.100.1/24"), "admin", "z")
    assert left() == 300
    real = time.monotonic
    monkeypatch.setattr(eng.time, "monotonic", lambda: real() + 290)
    e.tick()
    assert e.pending()
    monkeypatch.setattr(eng.time, "monotonic", lambda: real() + 301)
    e.tick()
    assert e.pending() is None


@pytest.mark.parametrize("step", ["render", "check", "reject"])
@pytest.mark.parametrize("who", range(4))
def test_failure_before_loading_changes_nothing(e, step, who):
    e.apply(config(), "admin", "x")
    e.calls.clear()
    e.modules[who].fail = {step: 1}
    with pytest.raises(eng.ApplyError) as err:
        e.apply(config("dois"), "admin", "y")
    assert err.value.code == "invalid" and err.value.errors[0]["path"] == e.modules[who].name
    assert not [c for c in e.calls if c[1] == "apply"]
    assert rendered(e)["dns.conf"] == "a um" and e.current()[0] == 1 and not e.pending()


@pytest.mark.parametrize("who", range(4))
def test_failure_while_loading_restores_every_module(e, who):
    e.apply(config(), "admin", "x")
    e.modules[who].fail = {"apply": 1}
    with pytest.raises(eng.ApplyError) as err:
        e.apply(config("dois"), "admin", "y")
    assert err.value.code == "failed" and len(err.value.errors) == 1
    assert loaded(e) == {"um"} and set(rendered(e).values()) == {"a um"}
    assert e.modules[0].changed == ["/etc/argos/rendered/network.conf"]   # told what went back
    assert e.current()[0] == 1 and not e.pending()
    e.apply(config("dois"), "admin", "y")            # and the engine still works


@pytest.mark.parametrize("name", ["dns.conf", "pending.json", "rendered.json"])
def test_failure_while_writing(e, monkeypatch, name):
    e.apply(config(), "admin", "x")
    real, left = eng.write_atomic, [1]

    def full(path, *a):
        if path.name == name and "stage." not in str(path) and left:
            left.pop()
            raise OSError(28, "No space left on device")
        real(path, *a)
    monkeypatch.setattr(eng, "write_atomic", full)
    with pytest.raises(eng.ApplyError):
        e.apply(config("dois"), "admin", "y")
    assert loaded(e) == {"um"} and set(rendered(e).values()) == {"a um"} and not e.pending()


def test_failure_while_restoring_is_reported_and_does_not_stop(e):
    e.apply(config(), "admin", "x")
    e.modules[1].fail = {"apply": 2}
    with pytest.raises(eng.ApplyError) as err:
        e.apply(config("dois"), "admin", "y")
    assert len(err.value.errors) == 2
    assert e.modules[0].loaded == e.modules[3].loaded == "um"
    assert any(l[0] == "critical" for l in e.store.log)


@pytest.mark.parametrize("who", range(4))
def test_failed_first_apply_leaves_nothing_loaded(e, who):
    e.modules[who].fail = {"apply": 1, "unload": who % 2}   # and one that cannot unload does not stop the others
    with pytest.raises(eng.ApplyError) as err:
        e.apply(config(), "admin", "x")
    assert len(err.value.errors) == 1 + who % 2
    assert rendered(e) == {} and e.current()[0] == 0 and loaded(e) == {None}
    names = [m.name for m in e.modules]
    assert [n for n, step in e.calls if step == "unload"] == names[who::-1]   # the ones that began, backwards
    assert e.apply(config(), "admin", "x") == 1


def test_first_apply_cut_short_by_a_crash_is_cleaned_at_start(e, tmp_path):
    e._install(e.render(config())[0])
    e.modules[0].loaded = "um"
    assert eng.Engine(e.modules, None, tmp_path).start() == []
    assert rendered(e) == {} and loaded(e) == {None}


def test_stale_files_are_removed_and_come_back(e):
    e.modules[2].extra = [File("/etc/argos/rendered/sub/extra.conf", "x", 0o600)]
    e.apply(config(), "admin", "x")
    extra, foreign = e.etc / "rendered/sub/extra.conf", e.etc / "rendered/foreign"
    foreign.write_text("not ours")
    assert extra.stat().st_mode & 0o777 == 0o600
    e.modules[2].extra = []
    e.apply(config("dois"), "admin", "y")
    assert not extra.exists() and foreign.exists()
    assert "/etc/argos/rendered/sub/extra.conf" in e.modules[2].changed


@pytest.mark.parametrize("path", ["/etc/passwd", "/etc/argos/rendered/../config.json", "/etc/argos/rendered/network.conf"])
def test_modules_cannot_write_elsewhere_or_over_each_other(e, path):
    e.modules[2].extra = [File(path, "x")]
    with pytest.raises(eng.ApplyError):
        e.apply(config(), "admin", "x")
    assert rendered(e) == {}


def test_restart_drops_the_unconfirmed(e, tmp_path):
    e.apply(config(), "admin", "x")
    e.apply(config("dois"), "admin", "y")
    again = eng.Engine(e.modules, FakeStore(), tmp_path)
    assert again.start() == [] and again.pending() is None and loaded(e) == {"um"}
    assert "reiniciou" in again.store.log[-1][2]


def test_daemon_notices_the_cli(e, tmp_path):
    e.apply(config(), "admin", "x")
    seen = []
    e.on_confirmed(lambda *a: seen.append(a[0]))
    eng.Engine(e.modules, None, tmp_path).apply(config("dois"), "terminal", "y", confirm=False)
    e.tick(); e.tick()
    assert seen == [2] and e.current()[1].system.site_name == "dois"


def test_render_value_error_is_shown_as_is(e):
    def bad(cfg, node):
        raise ValueError("faixa de portas inválida")
    e.modules[1].render = bad
    assert e.validate(config()) == [{"path": "firewall", "message": "faixa de portas inválida"}]


def test_revision_base_and_admin_rules(e, monkeypatch):
    e.apply(config(), "admin", "x")
    with pytest.raises(eng.ApplyError) as err:
        e.apply(config("dois"), "admin", "y", base=0)
    assert err.value.code == "stale"
    assert e.apply(config("dois"), "sync", "y", revision=9, confirm=False) == 9
    with pytest.raises(eng.ApplyError) as err:
        e.apply(Config(), "admin", "y")
    assert err.value.errors[0]["path"] == "system.users"
    monkeypatch.setattr(eng, "KEEP_REVISIONS", 2)
    e.apply(config("tres"), "sync", "y", confirm=False)
    assert [r["revision"] for r in e.revisions()] == [10, 9]


def test_one_apply_at_a_time(e, monkeypatch):
    e.apply(config(), "admin", "x")
    results = []

    def go(site):
        try:
            results.append(e.apply(config(site), "admin", site, confirm=False, base=1))
        except eng.ApplyError as err:
            results.append(err.code)
    ts = [threading.Thread(target=go, args=(f"s{i}",)) for i in range(4)]
    [t.start() for t in ts]; [t.join() for t in ts]
    assert sorted(map(str, results)) == ["2", "stale", "stale", "stale"]
    monkeypatch.setattr(eng, "LOCK_WAIT_S", 0.1)
    with e._lock(), pytest.raises(eng.ApplyError) as err:
        e.confirm()
    assert err.value.code == "busy"


def test_only_parts_of_a_later_version_may_be_missing(monkeypatch):
    def fake(name):
        if name.endswith(missing):
            raise ModuleNotFoundError(name=name)
        if name.endswith("qos"):
            raise ModuleNotFoundError(name="outra_biblioteca")
        return types.SimpleNamespace(module=name)
    monkeypatch.setattr(eng.importlib, "import_module", fake)
    missing = "vpn"
    with pytest.raises(ModuleNotFoundError):         # qos exists but is broken
        eng.load_modules()
    missing = ("vpn", "qos")
    assert len(eng.load_modules()) == len(eng.MODULE_NAMES) + 1 - 2
    missing = ("firewall", "qos")
    with pytest.raises(ModuleNotFoundError):
        eng.load_modules()


def test_every_model_message_is_translated():
    tree = ast.parse(Path(sys.modules["argos.model"].__file__).read_text())
    texts = []
    for n in ast.walk(tree):
        if isinstance(n, ast.Raise) and isinstance(n.exc, ast.Call) and n.exc.func.id == "ValueError":
            a = n.exc.args[0]
            texts.append(a.value if isinstance(a, ast.Constant) else
                         "".join(v.value if isinstance(v, ast.Constant) else "X" for v in a.values))
    assert len(texts) > 30
    assert [t for t in texts if eng._portuguese(t).startswith("valor inválido")] == []
    assert eng._portuguese("rule r1: unknown ['x']") == "regra r1: não existe 'x'"
    assert eng._portuguese("duplicate rule id: ['x']") == "id repetido (regra): 'x'"


def test_explain_is_portuguese():
    with pytest.raises(ValueError) as err:
        Config.parse_obj({"system": {"web_port": 0, "nada": 1, "ssh_port": "x"}})
    got = {x["path"]: x["message"] for x in eng.explain(err.value)}
    assert got == {"system.web_port": "o mínimo é 1", "system.nada": "campo desconhecido",
                   "system.ssh_port": "informe um número inteiro"}


def test_account_changes_are_audited(tmp_path):
    e = eng.Engine([], FakeStore(), tmp_path)

    def said(*users):
        e.store.log.clear()
        e.apply(Config.parse_obj({"system": {"users": list(users)}}), "chefe", "", confirm=False)
        e.tick()
        assert not any(u["password_hash"] in str(e.store.log) for u in users)
        return [m for _, source, m, data in e.store.log if source == "audit" and data["user"] == "chefe"]
    admin, ver = USERS
    assert said(admin) == ["Conta admin criada, perfil administrador"]
    assert said(admin, {**ver, "site_reports": True}) == ["Conta ver criada, perfil consulta, com acesso aos relatórios por pessoa"]
    assert said(admin, {**ver, "role": "admin", "password_hash": auth.hash_password(PW), "totp_secret": "GEZDGNBVGY3TQOJQ"}) == [
        "Conta ver: perfil agora é administrador", "Conta ver: senha trocada", "Conta ver: código do autenticador ligado ou trocado",
        "Conta ver: acesso aos relatórios por pessoa retirado"]
    assert said(admin) == ["Conta ver removida"] and said(admin) == []


@pytest.mark.parametrize("doc,want", [
    ({"services": {"auto_backup_passphrase": ""}}, "use ao menos 1 caractere(s)"),
    ({"services": {"auto_backup_passphrase": "x" * 129}}, "use no máximo 128 caracteres"),
    ({"services": {"auto_backup_passphrase": "uma frase\nem duas linhas"}}, "use uma única linha, sem caracteres de controle"),
    ({"services": {"ups_driver": "outro"}}, "opção inválida"),
    ({"system": {"audit_retention_days": 29}}, "o mínimo é 30"),
    ({"system": {"audit_retention_days": 3651}}, "o máximo é 3650"),
    ({"devices": {"known": [{"id": "a", "name": "a", "macs": ["00:00:00:00:00:01"] * 21}]}}, "a lista aceita no máximo 20 item(ns)"),
    ({"devices": {"quarantine_allow": ["{0.x}"]}}, "endereço inválido: '{0.x}'"),
])
def test_limits_are_explained(doc, want):
    with pytest.raises(ValueError) as err:
        Config.parse_obj(doc)
    assert [x["message"] for x in eng.explain(err.value)] == [want]


# ---------- auth ----------
def test_password():
    assert auth.verify_password(PW, HASHED) and not auth.verify_password("outra-senha-1", HASHED)
    assert not auth.verify_password(PW, "lixo")
    assert auth.HASH.match(HASHED) and auth.HASH.match(auth._DUMMY)
    assert auth.verify_password("1", auth.hash_password("1"))        # no minimum: the owner's choice
    with pytest.raises(ValueError):
        auth.hash_password("")


def test_totp_rfc6238():
    secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
    assert auth.totp(secret, 59 // 30) == "287082" and auth.totp(secret, 1111111109 // 30) == "081804"
    step = auth.totp_step(secret, auth.totp(secret, int(time.time()) // 30))
    assert step and auth.totp_step(secret, auth.totp(secret, step), after=step) is None
    for drift, good in ((-60, False), (-30, True), (30, True), (60, False)):       # the clock of the phone
        assert bool(auth.totp_step(secret, auth.totp(secret, (int(time.time()) + drift) // 30))) is good


@pytest.mark.parametrize("word", ["ação é ótima", "a $HOME `id` $(id)", "aspas \"duplas\" e 'simples'", " espaço nas pontas ", "\\barra\\ %s 😀"])
def test_any_password_from_the_terminal_opens_the_panel_and_keeps_the_rest(e, tmp_path, monkeypatch, word):
    from argos import __main__ as main
    e.apply(config("cartório"), "admin", "x", confirm=False)
    before = eng.as_dict(e.current()[1])
    user = before["system"]["users"][0]["username"]
    monkeypatch.setattr(main.sys, "stdin", __import__("io").StringIO(word + "\n"))
    main.cmd_passwd(e, types.SimpleNamespace(user=user))
    after = eng.as_dict(e.current()[1])
    auth.Auth(lambda: e.current()[1], tmp_path / "t").login("10.0.0.1", user, word)
    for doc in (before, after):
        doc["system"]["users"][0].pop("password_hash")
    assert before == after                            # nothing else changed


def test_throttle(tmp_path, monkeypatch):
    a = auth.Auth(lambda: config(), tmp_path / "t")
    for _ in range(5):
        with pytest.raises(auth.Denied) as err:
            a.login("10.0.0.1", "admin", "errada-errada")
        assert err.value.code == "bad_login"
    with pytest.raises(auth.Denied) as err:
        a.login("10.0.0.1", "admin", PW)
    assert err.value.code == "throttled"
    assert a.user(a.login("10.0.0.2", "admin", PW)) == ("admin", "admin")
    real = time.monotonic
    monkeypatch.setattr(auth.time, "monotonic", lambda: real() + 6)
    assert a.login("10.0.0.1", "admin", PW)
    assert a._source("2001:db8::1") == a._source("2001:db8::2")


def test_session_ends_with_the_user_or_the_password(tmp_path, monkeypatch):
    box = [config()]
    a = auth.Auth(lambda: box[0], tmp_path / "t")
    t = a.login("::1", "ver", PW)
    assert a.user(t) == ("ver", "viewer") and a.user("x") is None
    box[0] = Config.parse_obj({"system": {"users": [USERS[0], {**USERS[1], "role": "admin"}]}})
    assert a.user(t) == ("ver", "admin")
    box[0] = Config.parse_obj({"system": {"users": [USERS[0], {**USERS[1], "password_hash": auth.hash_password(PW)}]}})
    assert a.user(t) is None
    t = a.login("::1", "admin", PW)
    real = time.monotonic
    monkeypatch.setattr(auth.time, "monotonic", lambda: real() + auth.SESSION_S + 1)
    assert a.user(t) is None


def test_secrets_round_trip():
    cur = Config.parse_obj({"ha": {"secret": "s" * 40}, "system": {"users": [
        {**USERS[0], "totp_secret": "A" * 32}, USERS[1]]}})
    doc = auth.mask(cur)
    assert HASHED not in json.dumps(doc) and "s" * 40 not in json.dumps(doc) and "A" * 32 not in json.dumps(doc)
    assert auth.unmask(doc, cur) == [] and Config.parse_obj(doc) == cur

    doc = auth.mask(cur)
    doc["system"]["users"] += [{"username": "novo", "password": "uma-senha-boa", "totp_code": None},
                               {"username": "sem", "password_hash": auth.SECRET}, {"username": "fraca", "password": ""},
                               {"username": "app", "password": "uma-senha-boa", "totp_secret": "B" * 32, "totp_code": "000"}]
    assert [x["path"] for x in auth.unmask(doc, cur)] == [
        "system.users.3.password", "system.users.4.password", "system.users.5.totp_code"]
    assert "uma-senha-boa" not in json.dumps(doc) and "totp_code" not in json.dumps(doc)
    assert auth.verify_password("uma-senha-boa", doc["system"]["users"][2]["password_hash"])


def test_secret_without_a_stored_value_is_noticed():
    assert auth.unresolved(Config.parse_obj({"ha": {"secret": auth.SECRET}})) and not auth.unresolved(config())


@pytest.mark.parametrize("doc", [{}, {"system": None}, {"system": {"users": 3}}, {"system": {"users": ["x", {"username": []}]}},
                                 {"ha": []}])
def test_unmask_survives_garbage(doc):
    auth.unmask(doc, Config())


# ---------- backup ----------
def test_backup_file():
    pytest.importorskip("cryptography")
    text = auth.seal({"config": {"a": "segredo"}}, "frase bem longa")
    assert "segredo" not in text and auth.unseal(text, "frase bem longa") == {"config": {"a": "segredo"}}
    f = json.loads(text)
    flipped = json.dumps({**f, "data": ("B" if f["data"][0] == "A" else "A") + f["data"][1:]})
    for bad, phrase in ((text, "outra frase"), (flipped, "frase bem longa"), ("{}", "x"), ("[]", "x"), ("oi", "x"),
                        (json.dumps({**f, "nonce": ""}), "frase bem longa")):
        with pytest.raises(ValueError):
            auth.unseal(bad, phrase)
    with pytest.raises(ValueError):
        auth.seal({}, "")


# ---------- directory ----------
def test_directory_login(tmp_path, monkeypatch):
    box, asked = [config()], []

    def role(cfg, name, password):
        asked.append(name)
        if password == "fora":
            raise auth.Denied(503, "directory_unavailable", "x")
        return {"maria": "admin", "joao@x": "viewer", "jose": "viewer"}.get(name) if password == "certa" else None
    monkeypatch.setattr(auth, "directory_role", role)
    a = auth.Auth(lambda: box[0], tmp_path / "t")

    def refused(name, password, ip="10.0.0.1"):
        with pytest.raises(auth.Denied) as err:
            a.login(ip, name, password)
        return err.value.code
    assert refused("maria", "certa") == "bad_login" and asked == []          # no directory configured
    box[0] = config("um")
    box[0] = Config.parse_obj({"system": {"users": USERS, "ldap": {"server": "ad.exemplo", "admin_group": "g"}}})
    t = a.login("10.0.0.1", "Maria", "certa")
    assert a.user(t) == ("maria", "admin") and a.user(a.login("10.0.0.1", "joao@x", "certa"))[1] == "viewer"
    # Someone from the directory never inherits site_reports from a local account created later with the same name.
    j = a.login("10.0.0.1", "jose", "certa")
    box[0] = Config.parse_obj({"system": {**eng.as_dict(box[0])["system"], "users": USERS + [
        {**USERS[1], "username": a.user(j)[0], "site_reports": True}]}})
    assert a.user(j)[1] == "viewer" and not a.sees_clients(j) and a.sees_clients(t) and not a.sees_clients("")
    asked.clear()
    assert refused("admin", "certa") == refused("Admin", "certa") == "bad_login"   # a local name is never asked to the directory
    assert refused("maria", "") == "bad_login" and refused("a)(uid=*", "certa") == "bad_login" and asked == []
    assert refused("maria", "fora") == "directory_unavailable"
    assert a.user(a.login("10.0.0.1", "admin", PW))   # local accounts work with the directory down
    for _ in range(5):
        refused("maria", "errada", "10.0.0.9")
    assert refused("maria", "certa", "10.0.0.9") == "throttled"
    box[0] = config()                                 # directory turned off: its sessions end
    assert a.user(t) is None


def test_stop_signal_reaches_the_daemon_and_not_the_web_server(tmp_path):
    import asyncio
    import os
    import signal
    from types import SimpleNamespace

    from argos.__main__ import Web, ensure_tls

    async def go():
        stop, loop = asyncio.Event(), asyncio.get_running_loop()
        loop.add_signal_handler(signal.SIGTERM, stop.set)
        web = Web(None, ensure_tls(tmp_path), SimpleNamespace(event=lambda *a: None))
        await web.follow({0})
        server, task = web.servers[0]
        while not server.started:
            await asyncio.sleep(0.01)
        os.kill(os.getpid(), signal.SIGTERM)
        await asyncio.wait_for(stop.wait(), 3)
        assert not server.should_exit and not task.done()
        await web.close()
        assert task.done()
        loop.remove_signal_handler(signal.SIGTERM)
    asyncio.run(go())


@pytest.mark.parametrize("left", ["empty", "no key", "of another key", "whole"])
def test_certificate_after_a_power_cut(tmp_path, left):
    """Both files came back empty after a cut 40 s after the installation: no panel, and the pair did not talk."""
    from argos.__main__ import ensure_tls, opens
    crt, key = map(Path, ensure_tls(tmp_path))
    before = crt.read_bytes(), key.read_bytes()
    if left == "empty":
        crt.write_bytes(b""), key.write_bytes(b"")
    elif left == "no key":
        key.unlink()
    elif left == "of another key":                   # cut between the two files of a new certificate
        (tmp_path / "other").mkdir()
        key.write_bytes(Path(ensure_tls(tmp_path / "other")[1]).read_bytes())
    ensure_tls(tmp_path)
    assert opens(crt, key) and {f.stat().st_mode & 0o777 for f in (crt, key)} == {0o600}
    assert (left == "whole") == ((crt.read_bytes(), key.read_bytes()) == before)
