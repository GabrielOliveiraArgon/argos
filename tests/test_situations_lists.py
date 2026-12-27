"""Block lists as they really come from the internet, and a server of lists that misbehaves."""
import gzip
import json
import os
import time
from types import SimpleNamespace

import pytest
from situations import case, situations, web  # noqa: F401

from argos import lists


@pytest.fixture(autouse=True)
def tmp_lists(tmp_path, monkeypatch):
    monkeypatch.setattr(lists, "DIR", tmp_path)


@situations(
    "text, want",
    case("hosts do Windows com fim de linha CRLF", "domínio limpo", "0.0.0.0 ads.com\r\n", ["ads.com"]),
    case("hosts separado por tabulação", "domínio entra", "0.0.0.0\tads.com\n", ["ads.com"]),
    case("hosts com vários nomes na mesma linha", "todos entram", "127.0.0.1 a.com b.com c.com", ["a.com", "b.com", "c.com"]),
    case("hosts com IPv6 ::", "domínio entra", ":: ads.com", ["ads.com"]),
    case("hosts com IPv6 ::1", "domínio entra", "::1 ads.com", ["ads.com"]),
    case("hosts com o endereço curto 0", "domínio entra", "0 ads.com", ["ads.com"]),
    case("hosts apontando para 127.0.1.1", "domínio entra", "127.0.1.1 ads.com", ["ads.com"]),
    case("hosts apontando para um servidor de verdade", "linha ignorada, não é bloqueio", "93.184.216.34 site.com", []),
    case("hosts com comentário no fim da linha", "comentário descartado", "0.0.0.0 ads.com # rastreador", ["ads.com"]),
    case("hosts com comentário de dois jogos da velha", "domínio não se perde", "0.0.0.0 ads.com ## rastreador", ["ads.com"]),
    case("lista com localhost", "localhost nunca é bloqueado", "127.0.0.1 localhost\n0.0.0.0 0.0.0.0", []),
    case("lista com nome de máquina sem ponto", "ignorado", "0.0.0.0 servidor", []),
    case("arquivo salvo no Bloco de Notas com BOM", "a primeira linha não se perde", "\ufeffads.com\nb.com", ["ads.com", "b.com"]),
    case("arquivo com BOM antes de um comentário", "comentário continua comentário", "\ufeff# ads.com\nb.com", ["b.com"]),
    case("domínio em maiúsculas", "igual a minúsculas", "ADS.Com", ["ads.com"]),
    case("mesmo domínio repetido em três formatos", "entra uma vez só", "ads.com\n0.0.0.0 ads.com\n||ads.com^", ["ads.com"]),
    case("domínio com ponto no fim", "ponto removido", "ads.com.", ["ads.com"]),
    case("domínio com ponto na frente", "ponto removido", ".ads.com", ["ads.com"]),
    case("curinga *.", "vira o domínio, que já cobre os subdomínios", "*.ads.com", ["ads.com"]),
    case("curinga no meio do nome", "ignorado", "ads.*.com", []),
    case("domínio com acento", "convertido para a forma da internet", "café.com.br", ["xn--caf-dma.com.br"]),
    case("domínio com sublinhado", "aceito", "_track.ads.com", ["_track.ads.com"]),
    case("P32: rótulo com mais de 63 letras", "ignorado", "a" * 64 + ".com", []),
    case("nome com mais de 253 letras", "ignorado", ".".join(["a" * 60] * 5) + ".com", []),
    case("dois pontos seguidos no nome", "ignorado", "ads..com", []),
    case("linha com endereço IPv4 solto", "ignorado", "1.2.3.4", []),
    case("linha com endereço IPv6 solto", "ignorado", "2001:db8::1", []),
    case("lista com final de domínio inteiro (com)", "não bloqueia a internet", "com\n||com^\n*.com", []),
    case("lista com com.br", "não bloqueia todos os sites brasileiros", "com.br\n||com.br^\n0.0.0.0 com.br", []),
    case("P30: lista com gov.br e jus.br", "não bloqueia o governo nem a Justiça", "gov.br\njus.br\nleg.br\nmp.br", []),
    case("lista com co.uk", "não bloqueia um país", "co.uk", []),
    case("domínio comum abaixo de com.br", "entra normalmente", "ads.com.br", ["ads.com.br"]),
    case("regra ||domínio^", "entra", "||ads.com^", ["ads.com"]),
    case("regra ||domínio sem ^", "entra", "||ads.com", ["ads.com"]),
    case("regra com $important", "entra", "||ads.com^$important", ["ads.com"]),
    case("regra de golpe com $all", "entra", "||golpe.com^$all", ["golpe.com"]),
    case("regra de golpe com $document", "entra", "||golpe.com^$document", ["golpe.com"]),
    case("regra só para terceiros ($third-party)", "ignorada, senão o próprio site cairia", "||loja.com^$third-party", []),
    case("regra só para scripts", "ignorada", "||loja.com^$script", []),
    case("regra para um tipo de registro", "ignorada", "||loja.com^$dnstype=AAAA", []),
    case("regra de uma pasta do site", "ignorada, o site não cai", "||loja.com/ads/", []),
    case("regra com curinga no meio", "ignorada", "||ads*.com^", []),
    case("regra ||*.domínio^", "entra", "||*.ads.com^", ["ads.com"]),
    case("regra com endereço IP", "ignorada", "||1.2.3.4^", []),
    case("regra com porta", "ignorada", "||ads.com:8080^", []),
    case("P32: expressão regular", "ignorada", "/^ads[0-9]+\\./", []),
    case("regra de esconder elemento (##)", "não bloqueia o site inteiro", "jornal.com##.banner", []),
    case("exceção de esconder elemento (#@#)", "não bloqueia o site inteiro", "jornal.com#@#.banner", []),
    case("regra de esconder avançada (#?#)", "não bloqueia o site inteiro", "jornal.com#?#div:has(.ad)", []),
    case("regra de estilo (#$#)", "não bloqueia o site inteiro", "jornal.com#$#body { overflow: auto }", []),
    case("regra de script (#%#)", "não bloqueia o site inteiro", "jornal.com#%#window.x = 1", []),
    case("exceção da própria lista", "o nome sai do bloqueio", "||ads.com^\n@@||ads.com^", []),
    case("exceção escrita antes do bloqueio", "a ordem não importa", "@@||ads.com^\n||ads.com^", []),
    case("exceção de um nome que não está na lista", "nada muda", "||ads.com^\n@@||b.com^", ["ads.com"]),
    case("exceção sem ||", "não vira bloqueio", "@@ads.com", []),
    case("cabeçalho [Adblock Plus]", "ignorado", "[Adblock Plus 2.0]\n! Title: x.com\n||ads.com^", ["ads.com"]),
    case("formato dnsmasq address=/x/0.0.0.0", "entra", "address=/ads.com/0.0.0.0", ["ads.com"]),
    case("formato dnsmasq address=/x/", "entra", "address=/ads.com/", ["ads.com"]),
    case("formato dnsmasq address=/x/#", "entra", "address=/ads.com/#", ["ads.com"]),
    case("formato dnsmasq local=/x/", "entra", "local=/ads.com/", ["ads.com"]),
    case("formato dnsmasq server=/x/", "entra", "server=/ads.com/", ["ads.com"]),
    case("formato dnsmasq com vários domínios", "todos entram", "address=/a.com/b.com/0.0.0.0", ["a.com", "b.com"]),
    case("dnsmasq apontando para um servidor de verdade", "ignorado", "address=/intranet.com/10.0.0.5", []),
    case("dnsmasq encaminhando a outro DNS", "ignorado", "server=/intranet.com/10.0.0.5", []),
    case("formato unbound local-zone", "entra", 'local-zone: "ads.com" always_nxdomain', ["ads.com"]),
    case("formato unbound com refuse e ponto final", "entra", 'local-zone: "ads.com." refuse', ["ads.com"]),
    case("unbound com zona transparente", "ignorado, não é bloqueio", 'local-zone: "ok.com" transparent', []),
    case("cabeçalho server: do unbound", "ignorado", "server:\n", []),
    case("formato RPZ CNAME .", "entra", "ads.com CNAME .", ["ads.com"]),
    case("formato RPZ com curinga", "entra uma vez", "ads.com CNAME .\n*.ads.com CNAME .", ["ads.com"]),
    case("formato RPZ com IN e tempo", "entra", "ads.com 300 IN CNAME .", ["ads.com"]),
    case("RPZ com exceção rpz-passthru", "sai do bloqueio", "ads.com CNAME .\nads.com CNAME rpz-passthru.", []),
    case("cabeçalho SOA e NS do RPZ", "ignorado", "$TTL 30\n@ SOA rpz.x.com. root.x.com. 1 2 3 4 5\n NS localhost.\n; nota", []),
    case("lista em CSV", "ignorada", "ads.com,golpe,2026", []),
    case("lista de endereços completos (URL)", "ignorada, não bloqueia o site por causa de uma página", "https://loja.com/golpe.html", []),
    case("frase em texto comum", "ignorada", "Esta lista bloqueia ads.com e outros", []),
    case("tentativa de injetar configuração", "ignorada", 'ads.com" always_nxdomain\\nserver: x', []),
    case("P32: caractere nulo no meio do nome", "ignorado", "ads\x00.com", []),
    case("página HTML no lugar da lista", "nenhum domínio", "<!DOCTYPE html>\n<html><body>Not found</body></html>", []),
    case("linhas vazias e espaços", "ignorados", "\n   \n\t\n  ads.com  \n", ["ads.com"]),
    case("comentário com ponto e vírgula", "ignorado", "; ads.com\nb.com", ["b.com"]),
)
def test_format(text, want):
    assert lists.parse(text.split("\n"))[0] == want


# ---------- a real web server of lists ----------
def dns(web, *paths, hours=24, **over):
    return SimpleNamespace(list_update_hours=hours, blocklists=[
        SimpleNamespace(id=p.strip("/"), name=p.strip("/").upper(), url=web.url + p, allows=False, enabled=over.get(p.strip("/"), True)) for p in paths])


def have(name="a"):
    return list(lists.read(name))


def age(**change):
    s = lists.state()
    s["a"].update(change)
    (lists.DIR / "state.json").write_text(json.dumps(s))


@situations(
    "status, body, headers, want",
    case("servidor da lista responde 404", "cópia antiga continua e o erro aparece", 404, b"new.com\n", {}, "404"),
    case("P31: servidor da lista responde 500", "cópia antiga continua", 500, b"", {}, "500"),
    case("servidor da lista responde 403", "cópia antiga continua", 403, b"", {}, "403"),
    case("lista chega vazia", "cópia antiga continua", 200, b"", {}, "nenhum"),
    case("lista vira página de login em HTML", "cópia antiga continua", 200, b"<html>\n<h1>Entre</h1>\n</html>", {}, "nenhum"),
    case("lista só com comentários", "cópia antiga continua", 200, b"# nada\n! nada\n", {}, "nenhum"),
    case("conexão cai no meio do download", "metade da lista não substitui a inteira", 200, b"new.com\n", {"Content_Length": "9999"}, "RemoteProtocolError"),
    case("servidor diz gzip e manda lixo", "cópia antiga continua", 200, b"not gzip", {"Content_Encoding": "gzip"}, "DecodingError"),
    case("redirecionamento sem fim", "desiste e guarda a cópia antiga", 302, b"", {"Location": "/a"}, "TooManyRedirects"),
    case("redirecionamento para endereço inexistente", "cópia antiga continua", 302, b"", {"Location": "http://127.0.0.1:1/"}, "ConnectError"),
    case("redirecionamento para um arquivo local", "não lê arquivo do firewall", 302, b"", {"Location": "file:///etc/passwd"}, "UnsupportedProtocol"),
)
def test_bad_download_keeps_the_last_copy(web, status, body, headers, want):
    web.put("/a", b"old.com\n")
    assert lists.update(dns(web, "/a")) == (True, [])
    web.put("/a", body, status, **headers)
    changed, errors = lists.update(dns(web, "/a"), force=True)
    assert (changed, have()) == (False, ["old.com"])
    assert len(errors) == 1 and want in errors[0][1]
    assert want in lists.state()["a"]["error"]


def grows(web, monkeypatch):
    monkeypatch.setattr(lists, "MAX_BYTES", 1000)
    web.put("/a", b"x.com\n" * 1000)


def bomb(web, monkeypatch):
    monkeypatch.setattr(lists, "MAX_BYTES", 1000)
    web.put("/a", gzip.compress(b"x.com\n" * 100000), Content_Encoding="gzip")


def many(web, monkeypatch):
    monkeypatch.setattr(lists, "MAX_ENTRIES", 10)
    web.put("/a", b"".join(b"x%d.com\n" % i for i in range(50)))


@situations(
    "break_it, want",
    case("P07: lista maior que o limite de tamanho", "download para e a antiga fica", grows, "MB"),
    case("P07: arquivo compactado que explode ao abrir", "limite vale para o tamanho aberto", bomb, "MB"),
    case("P08: lista com domínios demais", "recusada, a memória do firewall não acaba", many, "limite"),
)
def test_oversized(web, monkeypatch, break_it, want):
    web.put("/a", b"old.com\n")
    lists.update(dns(web, "/a"))
    break_it(web, monkeypatch)
    changed, errors = lists.update(dns(web, "/a"), force=True)
    assert not changed and want in errors[0][1] and have() == ["old.com"]


def first(web):
    lists.update(dns(web, "/a"))
    web.put("/a", b"new.com\n")


def s_fresh(web):
    first(web)
    assert lists.update(dns(web, "/a")) == (False, []) and have() == ["ads.com"] and len(web.asked) == 1


def s_due(web):
    first(web)
    age(updated=time.time() - 25 * 3600, tried=0)
    assert lists.update(dns(web, "/a"))[0] and have() == ["new.com"]


def s_clock_ahead(web):
    first(web)
    age(updated=time.time() + 90 * 86400, tried=time.time() + 90 * 86400)
    assert lists.update(dns(web, "/a"))[0] and have() == ["new.com"]


def s_file_lost(web):
    first(web)
    (lists.DIR / "a.txt").unlink()
    age(tried=0)
    assert lists.update(dns(web, "/a"))[0] and have() == ["new.com"]


def s_304(web):
    web.put("/a", ETag='"1"')
    lists.update(dns(web, "/a"))
    assert lists.update(dns(web, "/a"), force=True) == (False, []) and web.asked[-1][1] == '"1"' and have() == ["ads.com"]


def s_304_lost(web):
    web.put("/a", ETag='"1"')
    lists.update(dns(web, "/a"))
    (lists.DIR / "a.txt").unlink()
    assert lists.update(dns(web, "/a"), force=True)[0] and web.asked[-1][1] is None and have() == ["ads.com"]


def s_etag_new(web):
    web.put("/a", ETag='"1"')
    lists.update(dns(web, "/a"))
    web.put("/a", b"new.com\n", ETag='"2"')
    assert lists.update(dns(web, "/a"), force=True)[0] and have() == ["new.com"]


def s_url(web):
    first(web)
    d = dns(web, "/b")
    d.blocklists[0].id = "a"
    web.put("/b", b"", 500)
    lists.update(d)
    assert have() == [] and lists.state()["a"]["entries"] == 0


def s_off(web):
    first(web)
    lists.update(dns(web, "/a", a=False))
    assert not (lists.DIR / "a.txt").exists() and lists.state() == {}


def s_removed(web):
    web.put("/a"), web.put("/b", b"b.com\n")
    lists.update(dns(web, "/a", "/b"))
    lists.update(dns(web, "/b"))
    assert not (lists.DIR / "a.txt").exists() and have("b") == ["b.com"]


def s_one_bad(web):
    web.put("/a", b"", 500), web.put("/b", b"b.com\n")
    changed, errors = lists.update(dns(web, "/a", "/b"))
    assert changed and [e[0] for e in errors] == ["A"] and have("b") == ["b.com"]


def s_once(web):
    web.put("/a", b"", 500)
    assert len(lists.update(dns(web, "/a"), force=True)[1]) == 1
    assert lists.update(dns(web, "/a"), force=True)[1] == []


def s_other_error(web):
    web.put("/a", b"", 500)
    lists.update(dns(web, "/a"))
    web.put("/a", b"", 404)
    assert "404" in lists.update(dns(web, "/a"), force=True)[1][0][1]


def s_back(web):
    web.put("/a", b"", 500)
    lists.update(dns(web, "/a"))
    web.put("/a")
    lists.update(dns(web, "/a"), force=True)
    assert lists.state()["a"]["error"] is None and have() == ["ads.com"]


def s_wait(web):
    web.put("/a", b"", 500)
    lists.update(dns(web, "/a"))
    lists.update(dns(web, "/a"))
    assert len(web.asked) == 1


def s_state_list(web):
    (lists.DIR / "state.json").write_text("[]")
    assert lists.update(dns(web, "/a"))[0] and have() == ["ads.com"]


def s_state_half(web):
    (lists.DIR / "state.json").write_text('{"a": {"url": "ht')
    assert lists.update(dns(web, "/a"))[0] and have() == ["ads.com"]


def s_state_keys(web):
    (lists.DIR / "state.json").write_text(json.dumps({"a": {"url": web.url + "/a"}}))
    assert lists.update(dns(web, "/a"))[0] and have() == ["ads.com"]


def s_state_kinds(web):
    (lists.DIR / "state.json").write_text(json.dumps({"a": 7}))
    assert lists.update(dns(web, "/a"))[0] and have() == ["ads.com"]


def s_gzip(web):
    web.put("/a", gzip.compress(b"ads.com\n"), Content_Encoding="gzip")
    assert lists.update(dns(web, "/a"))[0] and have() == ["ads.com"]


def s_latin(web):
    web.put("/a", "# publicação\nads.com\n".encode("latin-1"))
    assert lists.update(dns(web, "/a"))[0] and have() == ["ads.com"]


def s_moved(web):
    web.put("/a", b"", 301, Location="/b"), web.put("/b", b"b.com\n")
    assert lists.update(dns(web, "/a"))[0] and have() == ["b.com"]


def s_disk(web):
    lists.update(dns(web, "/a"))
    web.put("/a", b"new.com\n")
    real = os.replace
    try:
        os.replace = lambda a, b: (_ for _ in ()).throw(OSError(28, "No space left on device")) if str(b).endswith("a.txt") else real(a, b)
        changed, errors = lists.update(dns(web, "/a"), force=True)
    finally:
        os.replace = real
    assert not changed and errors and have() == ["ads.com"] and not list(lists.DIR.glob(".tmp-*"))


def s_jump(web):
    web.put("/a", b"".join(b"a%d.com\n" % i for i in range(3000)))
    lists.update(dns(web, "/a"))
    web.put("/a", b"".join(b"a%d.com\n" % i for i in range(30000)))
    changed, notes = lists.update(dns(web, "/a"), force=True)
    assert changed and "de 3000 para 30000" in notes[0][1] and lists.state()["a"]["error"] is None


def s_shrink(web):
    web.put("/a", b"".join(b"a%d.com\n" % i for i in range(3000)))
    lists.update(dns(web, "/a"))
    web.put("/a")
    assert "de 3000 para 1" in lists.update(dns(web, "/a"), force=True)[1][0][1]


def s_grow_little(web):
    web.put("/a", b"".join(b"a%d.com\n" % i for i in range(3000)))
    lists.update(dns(web, "/a"))
    web.put("/a", b"".join(b"a%d.com\n" % i for i in range(3900)))
    assert lists.update(dns(web, "/a"), force=True) == (True, [])


def s_long(web):
    web.put("/a", b"x" * 3_000_000 + b"\nads.com\n")
    assert lists.update(dns(web, "/a")) == (True, []) and have() == ["ads.com"]


def s_slow(web):
    real, ticks = time.monotonic, iter(range(0, 10**9, 200))
    web.put("/b", b"b.com\n")
    try:
        lists.time.monotonic = lambda: next(ticks) if ticks else real()
        changed, errors = lists.update(dns(web, "/a", "/b"))
    finally:
        lists.time.monotonic = real
    assert all("demorou" in e[1] for e in errors) and len(errors) == 2 and len(web.asked) == 2


def s_v4(web):
    d = dns(web, "/a")
    d.blocklists[0].url = web.url.replace("127.0.0.1", "localhost") + "/a"      # ::1 first, and nobody listens there
    assert lists.update(d) == (True, []) and have() == ["ads.com"]


def s_unknown(web):
    assert have("nunca-baixada") == []


def s_private(web):
    lists.update(dns(web, "/a"))
    assert (lists.DIR / "a.txt").stat().st_mode & 0o777 == 0o644       # unbound's user reads it


@situations(
    "run",
    case("lista baixada há pouco", "não baixa de novo antes da hora", s_fresh),
    case("lista vencida há uma hora", "baixa sozinha", s_due),
    case("relógio esteve meses adiantado e foi corrigido", "a lista volta a atualizar sozinha", s_clock_ahead),
    case("arquivo da lista sumiu do disco", "baixa de novo sem esperar o dia seguinte", s_file_lost),
    case("servidor diz que nada mudou (304)", "não regrava nem recarrega o DNS", s_304),
    case("304 com o arquivo perdido", "pede a lista inteira", s_304_lost),
    case("servidor publica versão nova", "troca o conteúdo", s_etag_new),
    case("endereço da lista trocado e o novo falha", "conteúdo do endereço antigo não fica valendo", s_url),
    case("lista desligada no painel", "arquivo apagado", s_off),
    case("lista removida do painel", "só o arquivo dela é apagado", s_removed),
    case("P31: uma lista fora do ar e outra boa", "a boa atualiza normalmente", s_one_bad),
    case("mesma falha todo dia", "avisa uma vez só", s_once),
    case("falha muda de motivo", "avisa de novo", s_other_error),
    case("lista volta depois da falha", "erro some do painel", s_back),
    case("P31: lista fora do ar", "espera 15 minutos antes de insistir", s_wait),
    case("registro de listas gravado em formato errado", "recomeça e baixa", s_state_list),
    case("registro de listas cortado por queda de luz", "recomeça e baixa", s_state_half),
    case("registro de listas de versão antiga, sem campos", "completa e baixa", s_state_keys),
    case("registro de uma lista com valor sem sentido", "recomeça e baixa", s_state_kinds),
    case("lista compactada pelo servidor", "aberta normalmente", s_gzip),
    case("lista em codificação antiga (latin-1)", "acentos não derrubam a leitura", s_latin),
    case("lista mudou de endereço (301)", "segue para o novo", s_moved),
    case("P12: disco cheio ao gravar a lista", "a cópia antiga fica inteira e não sobra lixo", s_disk),
    case("P30: lista de terceiros cresce dez vezes de um dia para o outro", "aviso com os dois números, para conferir", s_jump),
    case("P30: lista de terceiros quase esvazia", "aviso", s_shrink),
    case("P30: lista cresce um pouco, como todo dia", "nenhum aviso", s_grow_little),
    case("P32: linha com três milhões de letras", "pulada, o resto entra", s_long),
    case("P31: servidor da lista que goteja sem terminar", "desiste no tempo limite e passa para a próxima", s_slow),
    case("P31: servidor da lista só responde por IPv4", "tenta IPv6 e depois IPv4", s_v4),
    case("grupo usa lista que nunca baixou", "não derruba o DNS", s_unknown),
    case("permissão do arquivo da lista", "o serviço de DNS consegue ler", s_private),
)
def test_update(web, run):
    web.put("/a")
    run(web)


NAMES = ["a.com", "ads.com", "ads.com.br", "ads-x.com", "b.ads.com", "z.net"]


@situations(
    "names, ask, want",
    case("procura do primeiro nome do índice", "encontra", NAMES, "a.com", ["x"]),
    case("procura do último nome do índice", "encontra", NAMES, "z.net", ["x"]),
    case("procura no índice com um só nome", "encontra", ["ads.com"], "ads.com", ["x"]),
    case("nome que é começo de outro", "não confunde ads.com com ads.com.br", ["ads.com.br"], "ads.com", []),
    case("nome maior que o listado", "não confunde ads.com.br com ads.com", ["ads.com"], "ads.com.br", []),
    case("nome antes de todos", "não encontra", NAMES, "0.com", []),
    case("nome depois de todos", "não encontra", NAMES, "zz.net", []),
    case("índice vazio", "não encontra e não falha", [], "ads.com", []),
    case("índice com 50 mil nomes", "encontra todos", [f"h{i}.com" for i in range(50000)], "h49999.com", ["x"]),
)
def test_index(tmp_path, names, ask, want):
    (tmp_path / "i").write_text("".join(f"{n}\tx\n" for n in sorted(names)))
    index = lists.Index(tmp_path / "i")
    assert index.get(ask) == want
    assert all(index.get(n) == ["x"] for n in names[::97])
