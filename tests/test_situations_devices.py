"""Control by MAC and IP: who is cut, when, why, and what the panel answers."""
import json
import time
from datetime import datetime
from zoneinfo import ZoneInfo

import pytest
from pydantic.v1 import ValidationError
from situations import case, situations
from test_devices import HA, PC, PHONE, STRANGER, config, lab, web  # noqa: F401

from argos.model import Schedule
from argos.modules import devices

DAY = 86400


def quota(mb=10, **k):
    return {"quota": {"megabytes": mb, "action": "block", **k}}


def closed():
    """An allowed period that is never now."""
    return {"allowed_times": [{"days": [(datetime.now(ZoneInfo("America/Sao_Paulo")).weekday() + 3) % 7]}]}


GROUPS = {"dns": {"policies": [{"id": "default", "name": "Todos"}, {"id": "desk", "name": "Balcão", "clients": ["192.0.2.0/24"]}]}}


def on_desk(group, **d):
    return config([{"id": "pc", "macs": [PC], **d}], GROUPS, group_limits=[{"policy": "desk", "limits": group}])


@situations(
    "cfg, address, state",
    case("aparelho cadastrado sem limite", "livre", lambda: config([{"id": "pc", "macs": [PC]}]), "192.0.2.8", "ok"),
    case("aparelho bloqueado", "cortado", lambda: config([{"id": "pc", "macs": [PC], "blocked": True}]), "192.0.2.8", "blocked"),
    case("bloqueado e também fora do horário", "o motivo mostrado é o bloqueio", lambda: config([{"id": "pc", "macs": [PC], "blocked": True, "limits": closed()}]), "192.0.2.8", "blocked"),
    case("fora do horário permitido", "só a internet é cortada", lambda: config([{"id": "pc", "macs": [PC], "limits": closed()}]), "192.0.2.8", "time"),
    case("horário do grupo", "vale para o aparelho do grupo", lambda: on_desk(closed()), "192.0.2.8", "time"),
    case("aparelho com limite próprio num grupo com horário", "vale o limite próprio", lambda: on_desk(closed(), limits={"download_kbit": 1000}), "192.0.2.8", "ok"),
    case("aparelho de outra rede", "o horário do grupo não o atinge", lambda: on_desk(closed()), "198.51.100.8", "ok"),
    case("notebook com reserva no DHCP, ainda desligado", "já conta no grupo da reserva", lambda: config([{"id": "pc", "macs": [PC]}], {**GROUPS, "dhcp": [
        {"id": "s", "interface": "lan", "range_start": "192.0.2.50", "range_end": "192.0.2.90", "reservations": [{"id": "r", "mac": PC.upper(), "address": "192.0.2.60"}]}]},
        group_limits=[{"policy": "desk", "limits": closed()}]), None, "time"),
    case("aparelho com horário livre o dia todo", "livre", lambda: config([{"id": "pc", "macs": [PC], "limits": {"allowed_times": [{}]}}]), "192.0.2.8", "ok"),
)
def test_state(lab, cfg, address, state):  # noqa: F811
    cfg = cfg()
    m = lab.start(cfg)
    if address:
        m._bind(address, PC, time.time())
    m._settle(cfg, lab.kernel.table)
    assert m.states == {"pc": state}
    want = {} if state == "ok" else {PC: "blocked" if state == "blocked" else "offline"}
    assert lab.kernel.restricted() == want


def test_disabled_registration(lab):  # noqa: F811
    """cadastro desligado: o aparelho volta a ser desconhecido e não fica preso no bloqueio"""
    m = lab.start(config([{"id": "pc", "macs": [PC], "blocked": True, "enabled": False}]))
    assert lab.kernel.restricted() == {} and m.states == {}


def test_two_cards(lab):  # noqa: F811
    """notebook com cabo e Wi-Fi: bloqueio corta os dois MACs"""
    lab.start(config([{"id": "pc", "macs": [PC, PHONE], "blocked": True}]))
    assert lab.kernel.restricted() == {PC: "blocked", PHONE: "blocked"}


def test_vpn_client(lab):  # noqa: F811
    """funcionário na VPN, sem MAC: bloqueado pelo endereço, IPv4 e IPv6"""
    lab.start(config([{"id": "vpn", "addresses": ["10.9.0.5", "fd00:9::5"], "blocked": True}]))
    assert lab.kernel.restricted() == {"10.9.0.5": "blocked", "fd00:9::5": "blocked"}


def test_new_address(lab):  # noqa: F811
    """aparelho bloqueado troca de IP para tentar escapar: o bloqueio é pelo MAC"""
    m = lab.start(config([{"id": "pc", "macs": [PC], "blocked": True}]))
    m._bind("192.0.2.8", PC, time.time())
    m._bind("192.0.2.77", PC, time.time())
    m._settle(m.cfg, lab.kernel.table)
    assert lab.kernel.restricted() == {PC: "blocked"} and m.name_of("192.0.2.77") == "pc"


LUNCH = [Schedule(days=[0, 1, 2, 3, 4], start="08:00", end="12:00"), Schedule(days=[0, 1, 2, 3, 4], start="13:30", end="18:00")]


@situations(
    "times, when, on",
    case("P29: expediente com almoço, às 11h", "internet aberta", LUNCH, datetime(2026, 12, 21, 11), True),
    case("P29: expediente com almoço, às 12h30", "internet fechada", LUNCH, datetime(2026, 12, 21, 12, 30), False),
    case("P29: expediente com almoço, às 14h", "internet aberta", LUNCH, datetime(2026, 12, 21, 14), True),
    case("P29: expediente com almoço, no domingo", "internet fechada", LUNCH, datetime(2026, 12, 27, 14), False),
    case("P29: turno da noite junto com o da manhã, às 2h", "internet aberta", LUNCH + [Schedule(start="22:00", end="06:00")], datetime(2026, 12, 21, 2), True),
    case("dois períodos que se sobrepõem", "vale a soma dos dois", [Schedule(start="08:00", end="12:00"), Schedule(start="11:00", end="15:00")], datetime(2026, 12, 21, 13), True),
)
def test_hours(times, when, on):
    assert devices._open(times, when) is on


@situations(
    "period, start, moments",
    case("cota do dia", "recomeça à meia-noite do escritório, não de Londres", "day", (2026, 12, 25), [(2026, 12, 25, 0, 0), (2026, 12, 25, 23, 59)]),
    case("cota da semana", "recomeça na segunda-feira", "week", (2026, 12, 21), [(2026, 12, 21, 0, 0), (2026, 12, 27, 23, 59)]),
    case("cota do mês", "recomeça no dia 1", "month", (2026, 12, 1), [(2026, 12, 1, 0, 0), (2026, 12, 31, 23, 59)]),
    case("cota da semana na virada do ano", "conta de segunda a domingo", "week", (2026, 12, 28), [(2027, 1, 1, 12, 0)]),
)
def test_when_quota_starts_again(period, start, moments):
    tz = ZoneInfo("America/Sao_Paulo")
    for t in moments:
        at = datetime(*t, tzinfo=tz).timestamp()
        assert devices.period_starts(config(), at)[period] == datetime(*start, tzinfo=tz).timestamp()


@situations(
    "limits, used, state, events",
    case("79% da cota usada", "nada acontece", quota(), 7_900_000, "ok", []),
    case("80% da cota usada", "um aviso", quota(), 8_000_000, "ok", ["device.quota_80"]),
    case("cota estourada com bloqueio", "corta a internet e avisa", quota(), 10_000_000, "quota", ["device.quota_reached"]),
    case("cota estourada só com aviso", "avisa e não corta", quota(action="notify"), 50_000_000, "ok", ["device.quota_reached"]),
)
def test_quota(lab, limits, used, state, events):  # noqa: F811
    m = lab.start(config([{"id": "pc", "macs": [PC], "limits": limits}]))
    m.tick()
    lab.kernel.count("up4", PC, "192.0.2.8", n=used // 2)
    lab.kernel.count("down4", "192.0.2.8", n=used - used // 2)
    m.tick(), m.tick()
    assert m.states["pc"] == state and lab.events == events


def test_quota_of_two_cards(lab):  # noqa: F811
    """cota de quem usa cabo e Wi-Fi: os dois somam"""
    m = lab.start(config([{"id": "pc", "macs": [PC, PHONE], "limits": quota()}]))
    m.tick()
    lab.kernel.count("up4", PC, "192.0.2.8", n=6_000_000)
    lab.kernel.count("up4", PHONE, "192.0.2.9", n=6_000_000)
    m.tick()
    assert m.states["pc"] == "quota"


def test_quota_raised(lab):  # noqa: F811
    """cota aumentada no painel: a internet volta na hora"""
    m = lab.start(config([{"id": "pc", "macs": [PC], "limits": quota()}]))
    m.tick()
    lab.kernel.count("up4", PC, "192.0.2.8", n=12_000_000)
    m.tick()
    assert m.states["pc"] == "quota"
    lab.kernel.table["restrict_mac"] = [[{"elem": {"val": PC}}, {"goto": {"target": "offline"}}]]
    m.apply(config([{"id": "pc", "macs": [PC], "limits": quota(100)}]), "a", [])
    assert m.states["pc"] == "ok" and lab.kernel.restricted() == {}


@situations(
    "text",
    case("contagem gravada como lista", "recomeça sem travar", "[]"),
    case("contagem gravada pela metade", "recomeça sem travar", '{"up4 '),
    case("contagem com texto no lugar do número", "recomeça sem travar", '{"up4 x": "muito"}'),
)
def test_damaged_count(lab, text):  # noqa: F811
    devices.BASE.parent.mkdir(parents=True)
    devices.BASE.write_text(text)
    m = lab.start(config())
    m.tick()
    lab.kernel.count("up4", PC, "192.0.2.8", n=500)
    m.tick()
    assert m.totals["day"][PC] == [500, 0]


@situations(
    "doc, paused",
    case("pausa de 10 minutos", "vale", lambda now: {"pc": now + 600}, True),
    case("pausa que já terminou", "não vale", lambda now: {"pc": now - 1}, False),
    case("pausa de dez anos no arquivo", "não vale, é erro", lambda now: {"pc": now + 3650 * DAY}, False),
    case("pausa com texto no lugar da hora", "não vale", lambda now: {"pc": "amanhã"}, False),
    case("pausa de aparelho que foi apagado", "ignorada", lambda now: {"outro": now + 600}, False),
    case("arquivo de pausas gravado como lista", "ignorado", lambda now: [1], False),
)
def test_pause_file(lab, doc, paused):  # noqa: F811
    devices._write(devices.SHARED / "pauses.json", doc(time.time()))
    m = lab.start(config([{"id": "pc", "macs": [PC]}]))
    assert (m.states["pc"] == "paused") is paused


def test_strangers_have_a_limit(lab, monkeypatch):  # noqa: F811
    """alguém troca de MAC sem parar: a memória do firewall não acaba, e o cadastrado segue contado"""
    monkeypatch.setattr(devices, "MAX_STRANGERS", 5)
    m = lab.start(config([{"id": "pc", "macs": [PC]}]))
    m.tick()
    for n in range(50):
        lab.kernel.count("up4", f"02:00:00:00:01:{n:02x}", f"192.0.2.{n + 1}", n=10)
    lab.kernel.count("up4", PC, "192.0.2.200", n=10)
    m.tick()
    assert len(m.seen) <= 6 and PC in m.seen


@situations(
    "known, kind, wanted",
    case("P39: repetidor de Wi-Fi com vários aparelhos atrás", "aviso de roteador na rede", [], "routers", ["device.behind_router"]),
    case("P39: roteador cadastrado como equipamento de rede", "sem aviso", [{"id": "ap", "macs": [STRANGER], "kind": "network"}], "routers", []),
    case("servidor com vários endereços", "sem aviso", [{"id": "srv", "macs": [STRANGER], "kind": "server"}], "double", []),
    case("dois aparelhos com o mesmo MAC", "aviso de conflito", [], "double", ["device.mac_conflict"]),
)
def test_suspicious(lab, known, kind, wanted):  # noqa: F811
    m = lab.start(config(known))
    m.tick()
    for n in range(1, 5):
        if kind == "routers":
            lab.kernel.table["routers"] = [{"elem": {"val": STRANGER, "expires": 9}}]
        else:
            lab.kernel.count("up4", STRANGER, "192.0.2.8", n=n)
            lab.kernel.count("up4", STRANGER, "192.0.2.9", n=n)
        m.tick()
    assert lab.events == wanted


def test_names_behind_one_mac(lab):  # noqa: F811
    """P39: aparelhos atrás de um repetidor, com o mesmo MAC: cada IP cadastrado tem o próprio nome"""
    m = lab.start(config([{"id": "ap", "macs": [PC], "kind": "network"}, {"id": "bia", "addresses": ["192.0.2.31"]}, {"id": "leo", "addresses": ["192.0.2.32"]}]))
    for a in ("192.0.2.31", "192.0.2.32", "192.0.2.33"):
        m._bind(a, PC, time.time())
    assert [m.name_of(a) for a in ("192.0.2.31", "192.0.2.32", "192.0.2.33")] == ["bia", "leo", "ap"]


@situations(
    "k",
    case("MAC de grupo (multicast)", "recusado, não é de um aparelho", dict(known=[{"id": "x", "macs": ["01:00:5e:00:00:01"]}])),
    case("MAC de difusão (ff:ff)", "recusado", dict(known=[{"id": "x", "macs": ["ff:ff:ff:ff:ff:ff"]}])),
    case("aparelho sem MAC nem endereço", "recusado", dict(known=[{"id": "x"}])),
    case("mesmo MAC em dois aparelhos", "recusado", dict(known=[{"id": "x", "macs": [PC]}, {"id": "y", "macs": [PC.upper()]}])),
    case("aparelho de pessoa não cadastrada", "recusado", dict(known=[{"id": "x", "macs": [PC], "person": "ninguem"}])),
    case("cota de zero", "recusada", dict(known=[{"id": "x", "macs": [PC], "limits": {"quota": {"megabytes": 0}}}])),
    case("limite para grupo que não existe", "recusado", dict(group_limits=[{"policy": "fantasma", "limits": {}}])),
    case("dois limites para o mesmo grupo", "recusados", dict(group_limits=[{"policy": "default", "limits": {}}] * 2)),
    case("aprovação exigida em rede que não existe", "recusada", dict(approval="enforce", approval_interfaces=["fantasma"])),
    case("aprovação exigida no link de internet", "recusada", dict(approval="enforce", approval_interfaces=["wan1"])),
)
def test_refused(k):
    with pytest.raises(ValidationError):
        config(**k)


def r_self(lab, web):  # noqa: F811
    web.m._bind("192.0.2.50", PC, time.time())
    assert web.http.post("/api/devices/pc/pause", json={"minutes": 5}).json()["code"] == "self_lockout"


def r_backup(lab, web):  # noqa: F811
    web.m.ctx.state["ha_role"] = "backup"
    assert web.http.post("/api/devices/pc/pause", json={"minutes": 5}).status_code == 409


def r_viewer(lab, web):  # noqa: F811
    web.who["user"] = ("ana", "viewer")
    assert web.http.post("/api/devices/pc/pause", json={"minutes": 5}).status_code == 403


def r_month(lab, web):  # noqa: F811
    assert web.http.post("/api/devices/pc/pause", json={"until": time.time() + 40 * DAY}).status_code == 422


def r_resume_twice(lab, web):  # noqa: F811
    assert web.http.delete("/api/devices/pc/pause").status_code == web.http.delete("/api/devices/pc/pause").status_code == 200


def r_step(lab, web):  # noqa: F811
    assert web.http.get("/api/devices/pc/usage", params={"step": "ano"}).status_code == 422


def r_nan(lab, web):  # noqa: F811
    assert web.http.get("/api/devices/pc/usage", params={"since": "nan"}).status_code == 422


def r_stranger(lab, web):  # noqa: F811
    assert web.http.get(f"/api/devices/{STRANGER}/usage").json()["points"] == []


def r_unknown(lab, web):  # noqa: F811
    assert web.http.get("/api/devices/fantasma/usage").status_code == 404


@situations(
    "run",
    case("pausar o próprio computador em uso", "recusado, cortaria o painel", r_self),
    case("pausar pelo firewall reserva", "recusado, com aviso de onde fazer", r_backup),
    case("usuário de consulta tenta pausar", "recusado", r_viewer),
    case("pausar por quarenta dias", "recusado", r_month),
    case("retomar duas vezes", "sem erro", r_resume_twice),
    case("pedir consumo por ano", "recusado com explicação", r_step),
    case("pedir consumo com data inválida", "recusado", r_nan),
    case("consumo de aparelho não cadastrado, pelo MAC", "responde vazio, sem erro", r_stranger),
    case("consumo de aparelho que não existe", "avisado", r_unknown),
)
def test_routes(lab, web, run):  # noqa: F811
    run(lab, web)


def test_shared_file_of_the_other_node(lab):  # noqa: F811
    """cota somada nos dois firewalls: valores estranhos do outro lado não estragam a conta"""
    m = lab.start(config([{"id": "pc", "macs": [PC], "limits": quota()}], {"ha": HA}))
    m.tick()
    for bad in ({"pc": ["x", 1]}, {"pc": None}, {"pc": []}):
        devices.SHARED.mkdir(exist_ok=True)
        (devices.SHARED / "usage-b.json").write_text(json.dumps({"starts": m.starts, "devices": bad}))
        m.tick()
        assert m.states["pc"] == "ok"
