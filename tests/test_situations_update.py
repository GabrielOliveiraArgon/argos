"""Updates when GitHub, the disk or the power do not help. GitHub is a local web server, the signatures are real."""
import datetime
import json
import shutil
import time
from types import SimpleNamespace

import pytest
from situations import case, situations, web  # noqa: F401
from test_updater import NEW, OLD, Engine, Store, at, box, launched, node, ready, releases  # noqa: F401

from argos import updater as up
from argos.modules.firewall import FirewallModule

ASSETS = [{"name": f"argos-{NEW}.tar.gz"}, {"name": f"argos-{NEW}.tar.gz.sig"}]
GOOD = json.dumps({"tag_name": "v" + NEW, "body": "novo", "assets": ASSETS}).encode()


@pytest.fixture
def hub(box, web, monkeypatch):  # noqa: F811
    monkeypatch.setattr(up, "API", web.url + "/latest")
    monkeypatch.setattr(up, "DOWNLOAD", web.url)
    web.put("/latest", GOOD)
    web.publish = lambda releases: [web.put(f"/v{NEW}/{p.name}", p.read_bytes()) for p in releases.build(NEW)]
    return web


def soon():
    return str(int(time.time()) + 1800)


@situations(
    "status, headers, words, minutes",
    case("P62: GitHub recusa por limite de acessos", "o painel explica e espera a hora de liberar", 403, dict(X_RateLimit_Remaining="0", X_RateLimit_Reset=soon), "excesso de acessos", 30),
    case("P62: GitHub recusa com código 429 e prazo", "respeita o prazo pedido", 429, dict(Retry_After="1200"), "excesso de acessos", 20),
    case("P62: GitHub recusa sem dizer até quando", "tenta de novo em uma hora", 429, {}, "excesso de acessos", 60),
    case("P62: prazo absurdo de um ano", "tenta de novo em no máximo seis horas", 429, dict(Retry_After="31536000"), "excesso de acessos", 360),
    case("P62: relógio do firewall adiantado, prazo no passado", "espera ao menos dez minutos", 403, dict(X_RateLimit_Remaining="0", X_RateLimit_Reset="1"), "excesso de acessos", 10),
    case("GitHub nega por outro motivo (403 comum)", "mostra o código, sem culpar o limite", 403, dict(X_RateLimit_Remaining="40"), "erro 403", 10),
    case("GitHub fora do ar (503)", "mostra o código e tenta em dez minutos", 503, {}, "erro 503", 10),
)
def test_github_refuses(hub, status, headers, words, minutes):
    hub.put("/latest", b"{}", status, **{k: v() if callable(v) else v for k, v in headers.items()})
    u = node(Engine())
    with pytest.raises(up.UpdateError, match=words):
        u.check()
    assert words in u.status()["error"]
    assert (u.next_check - time.monotonic()) / 60 == pytest.approx(minutes, abs=1)


@situations(
    "body, want",
    case("resposta é uma página de aviso do provedor", "recusada como inesperada", b"<html>Pague sua conta</html>", up.UpdateError),
    case("resposta cortada no meio", "recusada", GOOD[:40], up.UpdateError),
    case("resposta sem os arquivos", "recusada", b'{"tag_name": "v0.2.0"}', up.UpdateError),
    case("versão de teste publicada (0.2.0-rc1)", "ignorada", GOOD.replace(b"v0.2.0", b"v0.2.0-rc1"), None),
    case("nome de versão com comando dentro", "ignorado", GOOD.replace(b"v0.2.0", b"v0.2.0;reboot"), None),
    case("publicação sem o arquivo de assinatura", "ignorada até ficar completa", json.dumps({"tag_name": "v0.2.0", "assets": ASSETS[:1]}).encode(), None),
    case("notas da versão enormes", "cortadas em 4000 letras", json.dumps({"tag_name": "v0.2.0", "body": "x" * 9000, "assets": ASSETS}).encode(), (NEW, "x" * 4000)),
    case("publicação sem notas", "aceita", json.dumps({"tag_name": "v0.2.0", "body": None, "assets": ASSETS}).encode(), (NEW, "")),
    case("resposta com mais de um megabyte", "recusada", b" " * (2 << 20), up.UpdateError),
)
def test_github_answers(hub, body, want):
    hub.put("/latest", body)
    if want is up.UpdateError:
        with pytest.raises(want):
            up.latest()
    else:
        assert up.latest() == want


def test_no_release_yet(hub):
    """nenhuma versão publicada ainda (404): sem erro no painel"""
    hub.put("/latest", b"{}", 404)
    u = node(Engine())
    u.check()
    assert u.status()["error"] is None and u.available() is None


def d_ok(hub, releases):  # noqa: F811
    up.fetch(NEW)
    asked = len(hub.asked)
    up.fetch(NEW)
    assert len(hub.asked) == asked


def d_damaged(hub, releases):  # noqa: F811
    up.fetch(NEW)
    up.files(NEW)[0].write_bytes(b"x")
    up.fetch(NEW)
    up.verify(*up.files(NEW))


def d_limit(hub, releases):  # noqa: F811
    hub.put(f"/v{NEW}/argos-{NEW}.tar.gz", b"", 429, Retry_After="900")
    with pytest.raises(up.UpdateError, match="excesso de acessos"):
        up.fetch(NEW)


def d_cut(hub, releases):  # noqa: F811
    tar = releases.build(NEW)[0]
    hub.put(f"/v{NEW}/{tar.name}", tar.read_bytes()[:100])
    with pytest.raises(up.UpdateError, match="assinatura"):
        up.fetch(NEW)
    assert not list(up.DIR.glob("argos-*"))


def d_cleanup(hub, releases):  # noqa: F811
    (up.DIR / "argos-0.1.5.tar.gz").write_bytes(b"old")
    up.fetch(NEW)
    assert [p.name for p in sorted(up.DIR.glob("argos-*"))] == [f"argos-{NEW}.tar.gz", f"argos-{NEW}.tar.gz.sig"]


def d_big(hub, releases):  # noqa: F811
    hub.put(f"/v{NEW}/argos-{NEW}.tar.gz", b"x" * (up.MAX_TAR + 1))
    with pytest.raises(up.UpdateError, match="grande demais"):
        up.fetch(NEW)


@situations(
    "run",
    case("versão baixada uma vez", "não é baixada de novo", d_ok),
    case("arquivo da versão estragado no disco", "baixado de novo", d_damaged),
    case("P62: limite do GitHub durante o download", "explicado, nada instalado", d_limit),
    case("download cortado no meio", "assinatura não confere, nada fica no disco", d_cut),
    case("arquivo de versão antiga esquecido no disco", "apagado", d_cleanup),
    case("arquivo publicado grande demais", "recusado", d_big),
)
def test_download(hub, releases, run):  # noqa: F811
    hub.publish(releases)
    run(hub, releases)


@situations(
    "free, done",
    case("P57: 100 MB livres no disco", "não começa e diz quanto falta", 100 << 20, False),
    case("P57: disco totalmente cheio", "não começa, a versão atual segue no ar", 0, False),
    case("P57: espaço suficiente", "atualiza", 5 << 30, True),
)
def test_disk(box, monkeypatch, free, done):  # noqa: F811
    monkeypatch.setattr(up.shutil, "disk_usage", lambda p: SimpleNamespace(free=free))
    box.put(NEW)
    up.work("install", NEW)
    job = up.read_job()
    assert (job["result"] == "done") is done and box.link() == f"releases/{NEW if done else OLD}"
    if not done:
        assert "MB livres" in job["error"] and up.rejected() == [] and "MB livres" in job["error"] and not (up.OPT / ".incoming").exists()


CONFIG = {"revision": 7, "config": {"schema_version": 1, "system": {"users": [{"username": "ana", "password_hash": "h", "role": "admin", "totp_secret": "t"}]}}}


@situations(
    "sound, link",
    case("P60: usuários, senhas e segundo fator depois de atualizar", "idênticos", True, NEW),
    case("P56: versão nova não funciona neste equipamento", "a anterior volta sozinha, com a configuração idêntica", False, OLD),
)
def test_accounts(box, sound, link):  # noqa: F811
    (up.ETC / "config.json").write_text(json.dumps(CONFIG))
    box.sound = sound
    box.put(NEW)
    up.work("install", NEW)
    assert json.loads((up.ETC / "config.json").read_text()) == CONFIG and box.link() == f"releases/{link}"


@situations(
    "ticks, want",
    case("P59: versão nova cai segundos depois de iniciar", "não é aceita", [True, True, False, False, False, False], False),
    case("P59: versão nova demora a subir e fica estável", "é aceita", [False, False, True, True, True, True], True),
    case("P59: versão nova liga e desliga sem parar", "não é aceita", [True, False] * 4, False),
)
def test_steady(monkeypatch, ticks, want):
    clock, left = [0.0], list(ticks)
    monkeypatch.setattr(up.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(up.time, "sleep", lambda s: clock.__setitem__(0, clock[0] + 10))
    assert up.wait_for(lambda: left.pop(0) if left else ticks[-1] and want, 60, 20) is want


def firewall():
    from argos.model import Config
    cfg = Config(interfaces=[{"id": "wan", "device": "eth0", "role": "wan"}, {"id": "lan", "device": "eth1", "role": "lan", "mode": "static", "addresses": {"a": ["192.168.50.1/24"]}}],
                 firewall={"aliases": [{"id": "paises", "kind": "country", "values": ["US", "IE", "DE"]}],
                           "rules": [{"id": "in", "action": "drop", "direction": "input", "source": {"address_aliases": ["paises"]}},
                                     {"id": "out", "action": "drop", "destination": {"address_aliases": ["paises"]}}]})
    return FirewallModule().render(cfg, "a")[0].content


def chain(text, name):
    return text[text.index(f"chain {name} {{"):].split("\n\t}", 1)[0] if f"chain {name} {{" in text else ""


def test_country_does_not_stop_the_firewall_itself():
    """P61: país dos servidores do GitHub bloqueado: a atualização, as listas e a hora do próprio firewall não passam pela regra"""
    import re
    t = firewall()
    hooks = re.findall(r"type (\w+) hook output priority \S+; policy (\w+);", t)
    assert hooks == [("route", "accept")]            # nothing filters what the firewall itself opens
    assert not re.search(r"drop|reject", chain(t, "mark_out"))


def test_country_does_not_stop_the_answers():
    """P61: a resposta do GitHub entra antes de a regra de país ser lida"""
    rules = chain(firewall(), "input").splitlines()
    first = next(n for n, r in enumerate(rules) if "ct state established goto recheck_input" in r)
    country = next(n for n, r in enumerate(rules) if "alias_paises" in r)
    assert first < country


def w_ahead(u, launched, monkeypatch):  # noqa: F811
    at(monkeypatch, 5, 3)
    u.engine.cfg.system.update.days = [0, 1, 2, 3, 4]
    u.step()
    assert launched == []


def w_twice(u, launched, monkeypatch):  # noqa: F811
    at(monkeypatch, 2, 3)
    u.step(), u.step(), u.step()
    assert launched == [("install", NEW)]


def w_zone(u, launched, monkeypatch):  # noqa: F811
    u.engine.cfg.system.timezone = "Lugar/Nenhum"
    at(monkeypatch, 2, 3)
    u.step()
    assert launched == [("install", NEW)]


def w_package(u, launched, monkeypatch):  # noqa: F811
    at(monkeypatch, 2, 3)
    monkeypatch.setattr(up.packages, "busy", lambda: True)
    u.step()
    assert launched == [] and "pacote" in u.status()["error"]


def w_same(u, launched, monkeypatch):  # noqa: F811
    u.put(latest=OLD)
    assert u.status()["latest"] == OLD and u.available() is None
    with pytest.raises(up.UpdateError, match="não há versão nova"):
        u.request(u.available())


def w_event(u, launched, monkeypatch):  # noqa: F811
    monkeypatch.setattr(up, "latest", lambda: ("0.3.0", ""))
    u.check(), u.check()
    assert [m for _, m in u.ctx.store.log] == ["A versão 0.3.0 do ARGOS foi publicada"]


def w_state(u, launched, monkeypatch):  # noqa: F811
    (up.DIR / "state.json").write_text('{"want": "0.2')
    again = node(Engine(automatic=False))
    again.next_check = time.monotonic() + 1000
    again.step()
    assert launched == [] and again.status()["state"] == "idle"


def w_first(u, launched, monkeypatch):  # noqa: F811
    u.engine.current = lambda: (0, u.engine.cfg, "")
    with pytest.raises(up.UpdateError, match="configuração inicial"):
        u.request(NEW)


@situations(
    "run",
    case("atualização automática só em dias úteis, hoje é sábado", "espera", w_ahead),
    case("vários ciclos dentro da hora marcada", "começa uma vez só", w_twice),
    case("fuso horário estragado na configuração", "usa a hora da máquina, não trava", w_zone),
    case("pacote sendo instalado na hora de atualizar", "espera e diz por quê", w_package),
    case("clicar em atualizar já na versão mais nova", "recusado com explicação", w_same),
    case("versão nova vista em duas consultas", "um aviso só", w_event),
    case("plano de atualização cortado por queda de luz", "recomeça do zero, não instala às cegas", w_state),
    case("atualizar antes da configuração inicial", "recusado", w_first),
)
def test_when(launched, monkeypatch, run):  # noqa: F811
    run(ready(node(Engine())), launched, monkeypatch)
