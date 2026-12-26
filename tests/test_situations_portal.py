"""Visitors: what they type, how long it lasts, and what the page answers to browsers and to nonsense."""
import asyncio
import json
import time

import pytest
from pydantic.v1 import ValidationError
from situations import case, situations
from test_portal import G1, G2, config, lab, web  # noqa: F401

from argos import portal_app as app
from argos.modules import portal


def code(web, **k):  # noqa: F811
    return web.post("/api/portal/vouchers", json={"count": 1, **k}).json()["vouchers"][0]


@situations(
    "typed, opens",
    case("código digitado como está no papel", "entra", lambda c: c, True),
    case("código em minúsculas", "entra", str.lower, True),
    case("código sem o traço", "entra", lambda c: c.replace("-", ""), True),
    case("código com espaços no meio e no fim", "entra", lambda c: f" {c.replace('-', ' ')} ", True),
    case("código com um traço a mais", "entra", lambda c: c[:2] + "-" + c[2:], True),
    case("código com uma letra trocada", "recusado", lambda c: ("A" if c[0] != "A" else "B") + c[1:], False),
    case("código com uma letra a mais", "recusado", lambda c: c + "A", False),
    case("código pela metade", "recusado", lambda c: c[:4], False),
    case("campo vazio", "recusado", lambda c: "", False),
    case("código com texto de invasão", "recusado", lambda c: "' OR 1=1 --", False),
    case("código com dez mil letras", "recusado sem travar", lambda c: "A" * 10000, False),
)
def test_voucher_as_typed(lab, web, typed, opens):  # noqa: F811
    lab.use(config(method="voucher"))
    got = lab.enter(1, typed(code(web)["code"]))
    assert bool(got.get("open")) is opens and (opens or got == {"error": "bad_code"})


def w_two_phones(lab, web, clock):  # noqa: F811
    c = code(web)["code"]
    assert lab.enter(1, c)["open"] and lab.enter(2, c) == {"error": "bad_code"}


def w_leaves(lab, web, clock):  # noqa: F811
    c = code(web, minutes=60)["code"]
    lab.enter(1, c)
    clock[0] += 1800
    assert lab.state(1) == {"open": True, "left": 30}


def w_ends(lab, web, clock):  # noqa: F811
    c = code(web, minutes=60)["code"]
    lab.enter(1, c)
    clock[0] += 3601
    assert lab.state(1) == {"open": False} and lab.enter(1, c) == {"error": "bad_code"}


def w_later(lab, web, clock):  # noqa: F811
    c = code(web, minutes=60, days=2)["code"]
    clock[0] += 86400
    assert lab.enter(1, c) == {"open": True, "left": 60}


def w_old(lab, web, clock):  # noqa: F811
    c = code(web, minutes=60, days=2)["code"]
    clock[0] += 3 * 86400
    assert lab.enter(1, c) == {"error": "bad_code"}


def w_revoked(lab, web, clock):  # noqa: F811
    v = code(web)
    lab.enter(1, v["code"])
    assert web.delete(f"/api/portal/vouchers/{v['id']}").status_code == 200
    assert lab.state(1) == {"open": False} and "guests {" not in lab.sent[-1]


def w_kicked(lab, web, clock):  # noqa: F811
    c = code(web)["code"]
    lab.enter(1, c)
    assert web.delete(f"/api/portal/sessions/{G1.upper()}").status_code == 200
    assert lab.enter(1, c) == {"error": "bad_code"}


def w_change(lab, web, clock):  # noqa: F811
    lab.enter(1, code(web)["code"])
    lab.use(config(method="accept", session_minutes=5))
    assert lab.state(1)["left"] > 5


def w_one_kicked(lab, web, clock):  # noqa: F811
    lab.enter(1, code(web)["code"]), lab.enter(2, code(web)["code"])
    web.delete(f"/api/portal/sessions/{G1}")
    assert lab.state(2)["open"] and G2 in lab.sent[-1] and G1 not in lab.sent[-1]


def w_clock_back(lab, web, clock):  # noqa: F811
    lab.enter(1, code(web, minutes=60)["code"])
    clock[0] -= 86400
    assert lab.state(1)["open"]


def w_count(lab, web, clock):  # noqa: F811
    made = web.post("/api/portal/vouchers", json={"count": 200}).json()["vouchers"]
    assert len({v["code"] for v in made}) == 200 and not set("".join(v["code"] for v in made)) & set("0O1IL")


@situations(
    "run",
    case("mesmo código em dois celulares", "vale só no primeiro", w_two_phones),
    case("visitante sai e volta em meia hora", "continua conectado, com o tempo que resta", w_leaves),
    case("tempo do código acabou", "desconecta e o código não serve mais", w_ends),
    case("código entregue hoje e usado amanhã", "o tempo conta só do primeiro uso", w_later),
    case("código guardado além do prazo", "recusado", w_old),
    case("código apagado com o visitante conectado", "desconecta na hora", w_revoked),
    case("visitante desconectado pela recepção", "não volta com o mesmo código", w_kicked),
    case("regra do portal alterada com visitantes conectados", "ninguém cai", w_change),
    case("um visitante desconectado", "os outros continuam", w_one_kicked),
    case("relógio do firewall volta um dia", "visitante continua conectado", w_clock_back),
    case("200 códigos impressos de uma vez", "todos diferentes e sem letras que se confundem", w_count),
)
def test_voucher_life(lab, web, monkeypatch, run):  # noqa: F811
    clock = [time.time()]
    monkeypatch.setattr(portal.time, "time", lambda: clock[0])
    lab.use(config(method="voucher"))
    run(lab, web, clock)


@situations(
    "body, status",
    case("pedir zero códigos", "recusado", {"count": 0}, 422),
    case("pedir mil códigos de uma vez", "recusado", {"count": 1000}, 422),
    case("código de um minuto", "recusado", {"count": 1, "minutes": 1}, 422),
    case("código válido por dois anos", "recusado", {"count": 1, "days": 730}, 422),
    case("quantidade em letras", "recusada", {"count": "dez"}, 422),
    case("apagar código que não existe", "avisado", "vouchers/xyz", 404),
    case("desconectar visitante que não existe", "avisado", "sessions/02:00:00:00:00:99", 404),
)
def test_api_refuses(lab, web, body, status):  # noqa: F811
    lab.use(config(method="voucher"))
    r = web.delete(f"/api/portal/{body}") if isinstance(body, str) else web.post("/api/portal/vouchers", json=body)
    assert r.status_code == status


@situations(
    "doc",
    case("arquivo de visitantes com MAC inválido", "ignorado, não chega ao firewall", {"sessions": {"x } ; drop": {"start": 1, "end": 9e10}}}),
    case("arquivo de visitantes com fim infinito", "ignorado", {"sessions": {G1: {"start": 1, "end": 1e400}}}),
    case("arquivo de visitantes com lista no lugar de objeto", "ignorado", {"sessions": [1, 2]}),
    case("arquivo de visitantes com verdadeiro no lugar da hora", "ignorado", {"sessions": {G1: {"start": 1, "end": True}}}),
    case("arquivo de códigos com código de outro formato", "ignorado", {"vouchers": {"a": {"code": "abc", "minutes": 5, "until": 9e10}}}),
)
def test_damaged_file(doc):
    assert portal._clean(json.loads(json.dumps(doc))) == {"sessions": {}, "vouchers": {}}


@situations(
    "k",
    case("sessão de um minuto", "recusada", dict(session_minutes=1)),
    case("sessão de mais de 30 dias", "recusada", dict(session_minutes=43201)),
    case("aparelho liberado com MAC inválido", "recusado", dict(allowed_macs=["pc-01"])),
    case("portal em rede que não existe", "recusado", dict(interfaces=["fantasma"])),
    case("portal no link de internet", "recusado", dict(interfaces=["wan1"])),
    case("título com mais de 80 letras", "recusado", dict(title="x" * 81)),
)
def test_refused(k):
    with pytest.raises(ValidationError):
        config(**k)


def ask(raw):
    async def go():
        r = asyncio.StreamReader(limit=app.MAX_HEAD)
        r.feed_data(raw)
        r.feed_eof()
        return await app.read_request(r)
    return asyncio.run(go())


POST = b"POST / HTTP/1.1\r\nHost: x\r\n"


@situations(
    "raw, want",
    case("celular abre a página", "atendido", b"GET / HTTP/1.1\r\nHost: 198.51.100.1:8081\r\n\r\n", "GET"),
    case("teste de internet do celular (HEAD)", "atendido", b"HEAD /generate_204 HTTP/1.1\r\nHost: x\r\n\r\n", "HEAD"),
    case("envio do código", "atendido com o conteúdo", POST + b"Content-Length: 6\r\n\r\ncode=A", "POST"),
    case("navegador sem o campo Host", "atendido", b"GET / HTTP/1.0\r\n\r\n", "GET"),
    case("pedido de apagar (DELETE)", "recusado", b"DELETE / HTTP/1.1\r\n\r\n", None),
    case("envio sem tamanho", "recusado", POST + b"\r\n", None),
    case("envio com dois tamanhos", "recusado", POST + b"Content-Length: 1\r\nContent-Length: 2\r\n\r\nab", None),
    case("envio com tamanho negativo", "recusado", POST + b"Content-Length: -1\r\n\r\n", None),
    case("envio de um megabyte", "recusado", POST + b"Content-Length: 9999\r\n\r\n", None),
    case("cabeçalho sem fim", "recusado", b"GET / HTTP/1.1\r\nX: " + b"a" * 20000 + b"\r\n\r\n", None),
    case("texto que não é HTTP", "recusado", b"\x16\x03\x01\x02\x00\r\n\r\n", None),
    case("tentativa de HTTP/2", "recusada", b"PRI * HTTP/2.0\r\n\r\n", None),
)
def test_request(raw, want):
    if want:
        assert ask(raw)[0] == want
    else:
        with pytest.raises(app.Bad):
            ask(raw)


@situations(
    "answer, words",
    case("página com título e termos com <script>", "texto mostrado, nunca executado", {"open": False}, ["&lt;script&gt;", "&lt;b&gt;"]),
    case("visitante conectado", "mostra o tempo que falta", {"open": True, "left": 90}, ["90 minutos"]),
    case("aparelho liberado", "diz que não precisa de cadastro", {"open": True, "left": None}, ["não precisa"]),
    case("rede de visitantes fora do ar", "sem formulário para preencher à toa", {"error": "unavailable"}, ["!<form"]),
)
def test_page(answer, words):
    html = app.page({"title": "<script>x</script>", "terms": "<b>regras</b>", "method": "voucher"}, answer).decode()
    assert "<script>" not in html
    for w in words:
        assert (w[1:] not in html) if w[0] == "!" else (w in html)


@situations(
    "minutes, want",
    case("falta 1 minuto", "singular", 1, "1 minuto"),
    case("faltam 60 minutos", "vira hora", 60, "1 hora"),
    case("faltam 61 minutos", "continua em minutos", 61, "61 minutos"),
    case("falta um dia", "vira dia", 1440, "1 dia"),
    case("faltam trinta dias", "vira dias", 43200, "30 dias"),
)
def test_time_left(minutes, want):
    assert app.duration(minutes) == want
