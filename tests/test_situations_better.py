"""What another tool did better: exceptions of a list, more periods in a day, groups by MAC, forgetting one domain."""
from pathlib import Path
import json
import random
import re
import subprocess
from datetime import datetime
from types import SimpleNamespace

import pytest
from pydantic.v1 import ValidationError
from situations import case, situations
from test_api import X, ready, s  # noqa: F401
from test_dns import build, config, tmp_lists, unbound  # noqa: F401

from argos import lists
from argos import metrics
from argos.model import Config, Schedule
from argos.modules import devices as V
from argos.modules import dns as D
from argos.modules import firewall as F

PC, MAC = "192.168.50.20", "3c:52:82:10:aa:01"
KINDS = {"always_nxdomain": "blocked", "always_transparent": "allowed", "redirect": "allowed", "resolve": "allowed", "record": "allowed"}


def load(**texts):
    for id_, text in texts.items():
        lists.write(lists.DIR / f"{id_}.txt", (n + "\n" for n in lists.parse(text.split())[0]))


def lab(policy=None, *more, **dns):
    ids = [p.stem for p in lists.DIR.glob("*.txt")]
    cfg = config(blocklists=[{"id": i, "name": i, "url": f"https://x.example/{i}", "beats_allowed": i == "golpe"} for i in ids],
                 policies=[{"id": "default", "name": "Todos", "blocklists": ids, **(policy or {})}, *more], **dns)
    view, conf = build(cfg)
    ask = unbound(conf, view.records)

    def both(name, client=PC):
        said = view.verdict(name, client)[0]
        assert KINDS[ask(name, client)] == said, (name, client, said)       # the program and the log agree
        return said == "allowed"
    return both


# ---------- exceptions ----------
@situations(
    "texts, policy, opens, closed",
    case("lista bloqueia o domínio e libera um endereço dele", "só o liberado e os de baixo abrem", dict(a="||loja.com^ @@||nota.loja.com^"), {}, "nota.loja.com x.nota.loja.com", "loja.com ads.loja.com"),
    case("outra lista bloqueia o que a primeira liberou", "continua bloqueado", dict(a="||loja.com^ @@||nota.loja.com^", b="nota.loja.com"), {}, "", "nota.loja.com loja.com"),
    case("outra lista bloqueia o domínio inteiro", "a exceção de uma não vale para a outra", dict(a="||loja.com^ @@||nota.loja.com^", b="loja.com"), {}, "", "nota.loja.com"),
    case("exceção e bloqueio logo abaixo dela, na mesma lista", "a exceção cobre o que está abaixo", dict(a="||loja.com^ @@||nota.loja.com^ ||ads.nota.loja.com^"), {}, "ads.nota.loja.com", "loja.com"),
    case("exceção, e outra lista bloqueia um nome abaixo dela", "só esse nome fica bloqueado", dict(a="||loja.com^ @@||nota.loja.com^", b="ads.nota.loja.com"), {}, "nota.loja.com", "ads.nota.loja.com"),
    case("exceção de lista e o administrador bloqueou o domínio", "vence o administrador", dict(a="||loja.com^ @@||nota.loja.com^"), dict(blocked_domains=["loja.com"]), "", "nota.loja.com"),
    case("exceção de lista em grupo restrito", "não abre o que não foi liberado", dict(a="||loja.com^ @@||nota.loja.com^"), dict(default_action="deny", allowed_domains=["gov.br"]), "x.gov.br", "nota.loja.com"),
    case("exceção numa lista de golpes", "vale dentro da própria lista", dict(golpe="||mau.com^ @@||bom.mau.com^"), {}, "bom.mau.com", "mau.com"),
    case("exceção sem bloqueio nenhum acima", "nada muda", dict(a="||loja.com^ @@||outro.com^"), {}, "outro.com", "loja.com"),
    case("exceção do próprio domínio bloqueado", "abre inteiro", dict(a="||loja.com^ @@||loja.com^"), {}, "loja.com x.loja.com", ""),
    case("exceção no formato RPZ", "abre", dict(a="||loja.com^ @@||nota.loja.com^$important"), {}, "nota.loja.com", "loja.com"),
    case("exceção para site com busca segura", "busca segura continua valendo", dict(a="||google.com^ @@||www.google.com^"), dict(safe_search=True), "www.google.com", "mail.google.com"),
)
def test_exceptions(texts, policy, opens, closed):
    load(**texts)
    ask = lab(policy)
    assert all(map(ask, opens.split())) and not any(map(ask, closed.split()))


def test_exceptions_at_random():
    """300 combinações sorteadas de listas, exceções e grupos: o programa de DNS e o registro sempre concordam"""
    rnd = random.Random(7)
    pool = [f"{a}{b}{c}.com" for a in ("", "x.", "y.x.") for b in ("", "m.", "n.") for c in ("p", "q")]
    for _ in range(300):
        load(**{i: " ".join([f"||{n}^" for n in rnd.sample(pool, 4)] + [f"@@||{n}^" for n in rnd.sample(pool, 3)]) for i in ("a", "b", "golpe")})
        ask = lab(dict(blocklists=rnd.sample(["a", "b", "golpe"], 2), allowed_domains=rnd.sample(pool, 1)),
                  dict(id="g", name="G", clients=["192.168.50.0/28"], blocklists=["a", "golpe"], blocked_domains=rnd.sample(pool, 1),
                       default_action=rnd.choice(["allow", "deny"]), allowed_domains=rnd.sample(pool, 1)))
        for n in pool:
            ask(n), ask(n, "192.168.50.3")


@situations(
    "text, unused",
    case("P32: lista com linhas que não são sites", "puladas e contadas", "ads.com\n/banner/*\nisto não é site\n!nota\n\nb.com", 2),
    case("P32: lista perfeita", "nenhuma linha contada", "# nota\nads.com\nb.com", 0),
    case("P32: linha de 100 mil letras", "pulada e contada, as outras valem", "a" * 100000 + ".com\nads.com", 1),
    case("P32: mil linhas estragadas", "todas contadas", "ads.com\n" + "<x>\n" * 1000, 1000),
)
def test_lines_not_used(text, unused):
    names, n = lists.parse(text.split("\n"))
    assert "ads.com" in names and n == unused


# ---------- periods ----------
LUNCH = dict(days=[0, 1, 2, 3, 4], start="08:00", end="12:00", also=["13:00-18:00"])


@situations(
    "s, when, on",
    case("P29: expediente com almoço, 10h de quarta", "filtra", LUNCH, (23, 10, 0), True),
    case("P29: expediente com almoço, 12h30", "livre no almoço", LUNCH, (23, 12, 30), False),
    case("P29: expediente com almoço, 13h em ponto", "volta a filtrar", LUNCH, (23, 13, 0), True),
    case("P29: expediente com almoço, 18h01", "livre depois do expediente", LUNCH, (23, 18, 1), False),
    case("P29: expediente com almoço, sábado", "livre", LUNCH, (26, 10, 0), False),
    case("P29: segundo período atravessa a meia-noite", "vale na madrugada seguinte", dict(days=[4], start="08:00", end="12:00", also=["22:00-02:00"]), (26, 1, 30), True),
    case("P29: segundo período atravessa a meia-noite, na véspera", "não vale antes", dict(days=[4], start="08:00", end="12:00", also=["22:00-02:00"]), (25, 1, 30), False),
    case("P29: três períodos no dia", "o terceiro vale", {**LUNCH, "also": ["13:00-15:00", "16:00-18:00"]}, (23, 17, 0), True),
    case("P29: períodos que se sobrepõem", "sem erro, vale a união", {**LUNCH, "also": ["11:00-14:00"]}, (23, 13, 30), True),
)
def test_periods(s, when, on):  # noqa: F811
    now = datetime(2026, 12, *when)
    s = Schedule(**s)
    assert D.in_schedule(s, now) == on == V._open([s], now)
    day, minute = (now.weekday() + 1) % 7, now.hour * 3600 + now.minute * 60             # the kernel's answer, here in UTC
    rules = [re.match(r"meta day (.*) meta hour (\d+)-(\d+)", r).groups() for r in F._schedule(s, "UTC")]
    assert any(str(day) in re.findall(r"\d", d) and int(a) <= minute <= int(b) for d, a, b in rules) == on


@situations(
    "also",
    case("período escrito sem o fim", "recusado", ["13:00"]),
    case("período com hora 25", "recusado", ["13:00-25:00"]),
    case("período com texto de comando", "recusado", ["13:00-18:00; reboot"]),
    case("nove períodos extras", "recusado", ["13:00-14:00"] * 9),
)
def test_period_refused(also):
    with pytest.raises(ValidationError):
        Schedule(also=also)


# ---------- groups by MAC ----------
def group(*clients, **p):
    return dict(id="g", name="G", clients=list(clients), blocked_domains=["g.com"], **p)


def seen_view(seen, *policies):
    cfg = config(policies=[{"id": "default", "name": "T", "blocked_domains": ["t.com"]}, *policies])
    view = D.View(cfg, datetime(2026, 12, 23, 10), seen=seen)
    conf = "".join(D.compile_filters(cfg, view)[0])
    return lambda ip: (view.policy(ip).id, "g" if unbound(conf, view.records)("g.com", ip) == "always_nxdomain" else "default")


@situations(
    "seen, policies, ip, want",
    case("P42: aparelho com IP dado por outro DHCP", "o grupo segue o MAC", {PC: MAC}, [group(MAC)], PC, "g"),
    case("P42: aparelho trocou de IP", "o grupo vai junto", {"192.168.50.77": MAC}, [group(MAC)], "192.168.50.77", "g"),
    case("P42: outro aparelho pegou o IP antigo", "não herda o grupo", {PC: "3c:52:82:10:aa:02"}, [group(MAC)], PC, "default"),
    case("P42: aparelho consulta por IPv6", "mesmo grupo do IPv4", {"fd00::20": MAC}, [group(MAC)], "fd00::20", "g"),
    case("P42: MAC num grupo e a rede em outro", "vence o MAC", {PC: MAC}, [group(MAC), dict(id="r", name="R", clients=["192.168.50.0/24"])], PC, "g"),
    case("P42: MAC num grupo e o IP em outro", "vence o MAC", {PC: MAC}, [group(MAC), dict(id="r", name="R", clients=[PC])], PC, "g"),
    case("P42: grupo do MAC desligado", "vale a política Todos", {PC: MAC}, [group(MAC, enabled=False)], PC, "default"),
    case("P42: aparelho ainda não visto na rede", "vale a política Todos", {}, [group(MAC)], PC, "default"),
)
def test_mac(seen, policies, ip, want):
    assert seen_view(seen, *policies)(ip) == (want, want)


def test_mac_in_the_firewall():
    """P42: o firewall também escolhe o grupo pelo MAC, antes de olhar o IP"""
    cfg = config(policies=[{"id": "default", "name": "T"}, group(MAC.upper(), filtering=False), dict(id="r", name="R", clients=[PC])])
    assert cfg.dns.policies[1].clients == [MAC]
    text = F.ruleset(cfg, "a") if hasattr(F, "ruleset") else "\n".join(f.content for f in F.module.render(cfg, "a"))
    assert text.index(f"ether saddr {MAC}") < text.index(f"ip saddr {PC}")


def test_mac_learned(monkeypatch):
    """P42: aparelho dormindo mantém o grupo; outro que responde no mesmo IP toma o lugar"""
    m, rows = D.DnsModule(), []
    cfg = config(policies=[{"id": "default", "name": "T"}, group(MAC)])
    monkeypatch.setattr(metrics, "neighbours", lambda ctx: rows)
    rows[:] = [dict(address=PC, mac=MAC, active=True)]
    m._look(None)
    assert m._seen(cfg) == {PC: MAC}
    rows[:] = [dict(address=PC, mac=MAC, active=False)]
    m._look(None)
    rows.clear()
    m._look(None)
    assert m._seen(cfg) == {PC: MAC}
    rows[:] = [dict(address=PC, mac="3c:52:82:10:aa:02", active=True)]
    m._look(None)
    assert m._seen(cfg) == {}


def test_mac_reserved():
    """P42: aparelho com reserva no DHCP do ARGOS já entra no grupo antes de aparecer na rede"""
    base = config(policies=[{"id": "default", "name": "T"}, group(MAC)]).dict()
    base["dhcp"] = [dict(id="d", interface="lan", range_start="203.0.113.10", range_end="203.0.113.50", netmask="255.255.255.0",
                         reservations=[dict(id="r", mac=MAC.upper(), address="203.0.113.60")])]
    assert D.DnsModule()._seen(Config.parse_obj(base)) == {"203.0.113.60": MAC}


def test_mac_twice(ready):  # noqa: F811
    """P42: mesmo MAC em dois grupos, um em maiúsculas: recusado com o nome dos dois"""
    c = ready.admin.get("/api/config").json()["config"]
    c["dns"]["policies"] += [group(MAC), {**group(MAC.upper()), "id": "h", "name": "H"}]
    r = ready.admin.post("/api/config/validate", json={"config": c}).json()
    assert not r["ok"] and "G e H" in r["errors"][0]["message"]


# ---------- forgetting ----------
@situations(
    "domain, code, fail",
    case("P20: limpar um site da memória do DNS", "limpo, com os subdomínios", "Banco.com.br", 200, 0),
    case("P20: limpar com texto que não é site", "recusado, nada é executado", "x; reboot", 422, 0),
    case("P20: limpar com opção de programa no lugar do site", "recusado", "-c/etc/passwd", 422, 0),
    case("P20: limpar com o DNS parado", "o motivo aparece", "banco.com.br", 502, 1),
)
def test_forget(monkeypatch, domain, code, fail):
    from fastapi import FastAPI, Request
    from fastapi.testclient import TestClient
    calls, said = [], []
    monkeypatch.setattr(D, "run", lambda *a, **k: calls.append(a) or subprocess.CompletedProcess(a, fail, "", "error: connect: refused"))
    app = FastAPI()

    @app.middleware("http")
    async def user(request: Request, call_next):
        request.scope["argos_user"] = ("maria", "admin")
        return await call_next(request)
    app.include_router(D.DnsModule().router(None, SimpleNamespace(get_config=config, store=SimpleNamespace(event=lambda *a: said.append(a)), state={})))
    r = TestClient(app).post("/forget", json={"domain": domain})
    assert r.status_code == code
    assert [c[-2:] for c in calls] == ([] if code == 422 else [("flush_zone", "banco.com.br")] if fail else [("flush_zone", "banco.com")] if domain == "banco.com" else [("flush_zone", "banco.com.br")])
    assert bool(said) == (code == 200)


# ---------- a DNS that stops, and an exception to a wildcard ----------
@situations(
    "answers, works, restarts",
    case("P02: DNS travado", "reiniciado depois de três perguntas sem resposta", ["", "", ""], False, 1),
    case("P02: DNS lento uma vez", "não é reiniciado", ["", "", "ok", "", ""], False, 0),
    case("P02: DNS continua travado depois de reiniciar", "tenta de novo, sem reiniciar a cada pergunta", [""] * 6, False, 2),
    case("P02: DNS normal", "ninguém mexe", ["ok"] * 5, True, 0),
    case("P11: DNS inundado por um computador, mas trabalhando", "não é reiniciado", [""] * 9, True, 0),
)
def test_hung(monkeypatch, answers, works, restarts):
    calls, said, m = [], [], D.DnsModule()
    m.view, m.deaf = object(), True                  # the warning about the expressions is another matter
    monkeypatch.setattr(D, "run", lambda *a, **k: calls.append(a[1]))
    monkeypatch.setattr(D, "marker", lambda: answers.pop(0))
    monkeypatch.setattr(m, "_works", lambda: works)
    for _ in list(answers):
        m._alive(SimpleNamespace(store=SimpleNamespace(event=lambda *a: said.append(a))))
    assert calls.count("restart") == restarts == len(said) and m.deaf is True


def test_wildcard_with_an_exception():
    """P21: curinga próprio com um nome que continua com o endereço da internet"""
    cfg = config(records=[dict(id="w", name="empresa.com", value="10.0.0.5", wildcard=True), dict(id="e", name="site.empresa.com", type="CNAME", value="site.empresa.com")])
    text = D.DnsModule().render(cfg, "a")[0].content
    assert 'local-zone: "empresa.com." redirect' in text and 'local-zone: "site.empresa.com." always_transparent' in text
    assert "CNAME site.empresa.com" not in text


def test_every_service_comes_back():
    """P02: serviço reiniciado muitas vezes seguidas: o systemd não desiste de nenhum"""
    root = Path(D.__file__).resolve().parents[2] / "packaging"
    units = [p for p in root.rglob("*.service") if "\nRestart=" in p.read_text()]
    assert len(units) > 10
    assert [p.name for p in units if "StartLimitIntervalSec=0" not in p.read_text()] == []


def test_one_computer_cannot_take_the_dns(monkeypatch):
    """P11: um aparelho passa do limite de consultas: um aviso por dia com o endereço, sem repetir a cada segundo"""
    asked = {"asked4": ["192.168.50.20"], "asked6": []}
    monkeypatch.setattr(D, "run", lambda *a, **k: SimpleNamespace(returncode=a[-1] == "asked6", stderr="", stdout=json.dumps(
        {"nftables": [{"set": {"name": a[-1], "elem": [{"elem": {"val": v, "expires": 9}} for v in asked[a[-1]]]}}]})))
    said, m = [], D.DnsModule()
    ctx = SimpleNamespace(store=SimpleNamespace(event=lambda *a: said.append(a[2])))
    m._limited(ctx, 1000)
    m._limited(ctx, 1000)
    assert len(said) == 1 and "192.168.50.20" in said[0] and "Aparelhos sem limite" in said[0]
    asked["asked4"].append("192.168.50.21")
    m._limited(ctx, 1000)
    assert len(said) == 2 and "192.168.50.21" in said[1]
    m.told["192.168.50.20"] -= 86401
    m._limited(ctx, 1000)
    assert len(said) == 3
