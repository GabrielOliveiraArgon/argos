"""Countries, public address lists and names used in rules."""
import json
import time

import pytest
from pydantic.v1 import ValidationError
from situations import case, situations
from test_feeds import cfg, country, m, url, web  # noqa: F401

from argos.modules import feeds


def nro(*rows, v4=None, v6=0):
    v4 = len([r for r in rows if "|ipv4|" in r]) if v4 is None else v4
    return [f"nro|*|ipv4|*|{v4}|summary", f"nro|*|ipv6|*|{v6}|summary", *rows]


def span(first, count):
    lo = int(feeds.IP[4](first))
    return f"{lo} {lo + count - 1}"


@situations(
    "rows, want",
    case("faixa brasileira", "entra no Brasil", nro("lacnic|BR|ipv4|200.160.0.0|256|2|allocated|x"), [f"BR 4 {span('200.160.0.0', 256)}\n"]),
    case("faixa com quantidade fora de potência de dois", "tamanho exato", nro("arin|US|ipv4|8.8.8.0|768|2|assigned|x"), [f"US 4 {span('8.8.8.0', 768)}\n"]),
    case("faixa reservada, sem dono", "fora de todos os países", nro("lacnic|BR|ipv4|200.7.0.0|256|2|reserved|x"), []),
    case("faixa disponível", "fora de todos os países", nro("ripencc||ipv4|200.7.0.0|256|2|available|x"), []),
    case("rede privada registrada por engano", "nunca entra, a rede interna não é cortada", nro("arin|US|ipv4|192.168.0.0|65536|2|assigned|x"), []),
    case("faixa que começa pública e invade uma privada", "nunca entra", nro("arin|US|ipv4|9.255.255.0|512|2|assigned|x"), []),
    case("código de país em minúsculas", "ignorado", nro("arin|us|ipv4|8.8.8.0|256|2|assigned|x"), []),
    case("código de país com texto estranho", "ignorado", nro('arin|U" |ipv4|8.8.8.0|256|2|assigned|x'), []),
    case("número de sistema autônomo", "ignorado", nro("arin|US|asn|1|1|2|assigned|x"), []),
)
def test_countries(rows, want):
    assert list(feeds.parse_countries(rows)) == want


@situations(
    "rows, words",
    case("arquivo de países cortado", "recusado, a cópia antiga fica", nro("arin|US|ipv4|8.8.8.0|256|2|assigned|x", v4=2), "incompleto"),
    case("arquivo de países sem cabeçalho", "recusado", ["arin|US|ipv4|8.8.8.0|256|2|assigned|x"], "incompleto"),
    case("arquivo de países com endereço inválido", "recusado", nro("arin|US|ipv4|8.8.8.999|256|2|assigned|x"), "inválidas"),
    case("arquivo de países vazio", "recusado", [], "incompleto"),
)
def test_bad_countries(rows, words):
    with pytest.raises(ValueError, match=words):
        list(feeds.parse_countries(rows))


@situations(
    "line, want",
    case("lista com um endereço por linha", "entra", "203.0.113.5", f"- 4 {span('203.0.113.5', 1)}\n"),
    case("lista com rede", "entra a rede inteira", "203.0.113.0/24", f"- 4 {span('203.0.113.0', 256)}\n"),
    case("lista com rede escrita pelo meio (…5/24)", "entra a rede inteira", "203.0.113.5/24", f"- 4 {span('203.0.113.0', 256)}\n"),
    case("lista com intervalo", "entra do primeiro ao último", "203.0.113.5-203.0.113.9", f"- 4 {span('203.0.113.5', 5)}\n"),
    case("lista em CSV com data depois", "entra só o endereço", "203.0.113.5,2026-12-01,botnet", f"- 4 {span('203.0.113.5', 1)}\n"),
    case("lista com comentário depois de ponto e vírgula", "entra só o endereço", "203.0.113.0/24 ; SBL123", f"- 4 {span('203.0.113.0', 256)}\n"),
    case("lista com fim de linha do Windows", "entra", "203.0.113.5\r\n", f"- 4 {span('203.0.113.5', 1)}\n"),
)
def test_list_line(line, want):
    assert list(feeds.parse_list([line])) == [want]


@situations(
    "line",
    case("lista que inclui a rede 192.168", "ignorada, a rede interna não é cortada", "192.168.0.0/16"),
    case("lista que inclui a rede 10", "ignorada", "10.20.0.0/16"),
    case("lista que inclui a faixa de CGNAT", "ignorada", "100.64.1.0/24"),
    case("lista com 0.0.0.0/0", "ignorada, não corta a internet", "0.0.0.0/0"),
    case("lista com metade da internet (128.0.0.0/1)", "ignorada", "128.0.0.0/1"),
    case("lista com ::/0", "ignorada", "::/0"),
    case("lista com endereço de grupo (multicast)", "ignorada", "224.0.0.1"),
    case("intervalo ao contrário", "ignorado", "203.0.113.9-203.0.113.5"),
    case("intervalo que mistura IPv4 e IPv6", "ignorado", "203.0.113.9-2001:db8::1"),
    case("nome no lugar do endereço", "ignorado", "site.com"),
    case("comando no lugar do endereço", "ignorado", "}; flush ruleset; {"),
)
def test_list_line_refused(line):
    with pytest.raises(ValueError, match="nenhum endereço"):
        list(feeds.parse_list([line]))


@situations(
    "a, want",
    case("duas faixas vizinhas", "viram uma só", ["203.0.113.0/25", "203.0.113.128/25"], "203.0.113.0-203.0.113.255"),
    case("faixa dentro de outra", "vira uma só", ["203.0.113.0/24", "203.0.113.7"], "203.0.113.0-203.0.113.255"),
    case("mesmo endereço duas vezes", "entra uma vez", ["203.0.113.7", "203.0.113.7/32"], "{ 203.0.113.7 }"),
    case("grupo com IPv4 e IPv6", "cada um no seu conjunto", ["203.0.113.7", "2001:db8::7"], "alias6_g { 2001:db8::7 }"),
)
def test_merge(a, want):
    alias = cfg({"id": "g", "kind": "host", "values": a}).firewall.aliases[0]
    assert want in feeds.elements("g", feeds.ranges(alias, {}), True)


@situations(
    "seen, ok",
    case("nome que responde 0.0.0.0", "endereço descartado", "0.0.0.0", False),
    case("nome que responde 127.0.0.1", "endereço descartado", "127.0.0.1", False),
    case("nome que responde endereço do escritório", "aceito", "192.168.50.9", True),
    case("nome que responde 169.254", "endereço descartado", "169.254.1.1", False),
    case("nome que responde texto", "descartado", "x; y", False),
    case("nome que responde IPv6 local (fe80)", "descartado", "fe80::1", False),
)
def test_usable(seen, ok):
    assert feeds.usable(seen) is ok


@situations(
    "a",
    case("país com três letras", "recusado", country("BRA")),
    case("lista com endereço local do firewall (file)", "recusada", url("file:///etc/passwd")),
    case("dois grupos com o mesmo nome", "recusados", None),
)
def test_refused(a):
    with pytest.raises(ValidationError):
        cfg(*([a] if a else [country("BR"), country("US")]))


@situations(
    "text",
    case("registro de listas gravado como lista", "recomeça e baixa", "[]"),
    case("registro de listas com valor sem sentido", "recomeça e baixa", '{"countries": 3}'),
    case("registro de listas cortado", "recomeça e baixa", '{"countries": {"upd'),
    case("registro de versão antiga, sem campos", "completa e baixa", '{"countries": {"updated": 1}}'),
)
def test_damaged_state(m, web, text):  # noqa: F811
    feeds.write(feeds.DIR / "state.json", [text])
    assert m.refresh(cfg(url(web.url))) == [] and len(web.asked) == 1


def test_clock_that_was_ahead(m, web):  # noqa: F811
    """relógio esteve adiantado: a lista de endereços volta a atualizar"""
    c = cfg(url(web.url))
    m.refresh(c)
    s = feeds.load_state()
    next(iter(s.values())).update(tried=time.time() + 90 * 86400)
    feeds.write(feeds.DIR / "state.json", [json.dumps(s)])
    m.refresh(c)
    assert len(web.asked) == 2


def test_same_url_in_two_groups(m, web):  # noqa: F811
    """a mesma lista em dois grupos é baixada uma vez, no intervalo menor"""
    m.refresh(cfg(url(web.url, id="a1", update_hours=24), url(web.url, id="b1", update_hours=1)))
    assert len(web.asked) == 1
