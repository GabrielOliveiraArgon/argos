"""Logs, figures and sign-in: what is kept through a flood, a power cut, a full disk and a clock that jumps; who is held back."""
import time

import pytest
from situations import case, situations
from test_api import X, ready, s  # noqa: F401
from test_core import PW
from test_store import dns, fw, st  # noqa: F401

from argos import auth, logs
from argos import store as S
from argos.store import Store


# ---------- figures and logs ----------
def l_peak(st, monkeypatch):  # noqa: F811
    monkeypatch.setattr(S, "MAX_QUEUE", 1000)
    for _ in range(5):
        st.add_dns([dns(client="192.0.2.66", name="x.example")] * 400 + [dns(client="192.0.2.7")])
        st.flush()
    assert st.totals()["dns"] == 2005 == len(st.dns(limit=1000)) + len(st.dns(limit=1000, before=st.dns(limit=1000)[-1]["id"])) + 5
    assert st.top("clients")[0] == {"key": "192.0.2.66", "count": 2000}


def l_power(st, monkeypatch):  # noqa: F811
    st.add_dns([dns(), dns(status="blocked", name="b.example")])
    st.flush()
    st._hourly_due = 0
    st.flush()
    again = Store(st.path)                           # the first never closed: the power went
    try:
        assert again.totals() == {"dns": 2, "blocked": 1, "drops": 0} and len(again.dns()) == 2
    finally:
        again.close()


def l_abuser(st, monkeypatch):  # noqa: F811
    st.add_dns([dns(client="192.0.2.66")] * 3000 + [dns(client=f"192.0.2.{n}") for n in range(1, 50)])
    assert st.top("clients", limit=1) == [{"key": "192.0.2.66", "count": 3000}]


def l_huge(st, monkeypatch):  # noqa: F811
    st.add_dns([dns(name="a" * 250 + ".com"), dns(name="ação.example"), dns(name="x'); DROP TABLE dns;--")])
    st.flush()
    assert len(st.dns()) == 3 and st.dns(q="ação") and st.dns(q="DROP TABLE")


def l_search(st, monkeypatch):  # noqa: F811
    st.event("info", "x", "100% pronto")
    st.event("info", "x", "1000 pronto")
    st.flush()
    assert [e["message"] for e in st.events(q="100%")] == ["100% pronto"]


def l_period(st, monkeypatch):  # noqa: F811
    now = time.time()
    st.add_dns([dns(ts=now - age, name=f"n{age}.example") for age in (300, 200, 100)])
    st.flush()
    assert [r["name"] for r in st.dns(since=now - 250, until=now - 150)] == ["n200.example"]


def l_clock_back(st, monkeypatch):  # noqa: F811
    st.event("info", "x", "antes")
    real = time.time
    monkeypatch.setattr(S.time, "time", lambda: real() - 7200)
    st.event("info", "x", "depois")
    st.flush()
    assert [e["message"] for e in st.events()] == ["depois", "antes"]


def l_filter_two(st, monkeypatch):  # noqa: F811
    st.add_dns([dns(status="blocked"), dns(client="192.0.2.9", status="blocked"), dns(client="192.0.2.9")])
    st.flush()
    assert len(st.dns(client="192.0.2.9", status="blocked")) == 1


def l_listener(st, monkeypatch):  # noqa: F811
    st.subscribe(lambda *a: 1 / 0)
    st.event("warn", "x", "continua")
    st.flush()
    assert st.events()[0]["message"] == "continua"


def l_level(st, monkeypatch):  # noqa: F811
    with pytest.raises(ValueError):
        st.event("grave", "x", "y")


def l_limit(st, monkeypatch):  # noqa: F811
    st.add_dns([dns()] * 1500)
    st.flush()
    assert len(st.dns(limit=10 ** 9)) == 1000 and len(st.dns(limit=-5)) == 1


def l_quiet(st, monkeypatch):  # noqa: F811
    assert st.totals() == {"dns": 0, "blocked": 0, "drops": 0} and st.top("blocked") == [] and st.series("cpu") == []


def l_rename(st, monkeypatch):  # noqa: F811
    st.event("info", "x", "y", {"obj": {1, 2}})      # what JSON does not know becomes text instead of stopping the log
    st.flush()
    assert st.events()[0]["data"]


@situations(
    "run",
    case("P43: pico de consultas maior que a fila", "os totais batem com os registros", l_peak),
    case("P43: energia cai com registros já gravados", "totais e registros iguais ao voltar", l_power),
    case("P41: um computador faz três mil consultas", "é o primeiro da lista no painel", l_abuser),
    case("nome de site gigante, com acento ou com comando de banco", "gravado como texto", l_huge),
    case("busca com % no registro", "procura o sinal, não vale como curinga", l_search),
    case("busca por período", "só o que aconteceu nele", l_period),
    case("relógio volta duas horas", "o registro novo continua em primeiro", l_clock_back),
    case("filtro por computador e por bloqueado juntos", "só o que atende aos dois", l_filter_two),
    case("uma tela aberta com defeito", "o registro é gravado assim mesmo", l_listener),
    case("evento com gravidade inventada", "recusado", l_level),
    case("pedido de um bilhão de linhas", "limitado a mil", l_limit),
    case("firewall recém-instalado, sem dados", "zeros, sem erro", l_quiet),
    case("evento com dado que não vira texto simples", "gravado assim mesmo", l_rename),
)
def test_records(st, monkeypatch, run):  # noqa: F811
    run(st, monkeypatch)


@situations(
    "kind, table",
    case("banco de registros virou texto", "guardado à parte, e um novo começa", lambda p: p.write_bytes(b"isto nao e um banco" * 100), None),
    case("banco de registros com o começo apagado", "guardado à parte, e um novo começa", lambda p: p.write_bytes(b"\0" * 4096 + p.read_bytes()[4096:]), None),
    case("banco de registros vazio (0 byte)", "começa do zero", lambda p: p.write_bytes(b""), None),
)
def test_damaged(tmp_path, kind, table):
    a = Store(tmp_path / "argos.db")
    a.event("info", "x", "y")
    a.close()
    kind(a.path)
    b = Store(a.path)
    try:
        b.event("info", "x", "novo")
        b.flush()
        assert [e["message"] for e in b.events()] == ["novo"]
    finally:
        b.close()


@situations(
    "line",
    case("registro do firewall cortado", "ignorado", "oob.prefix=argos:default:drop ,ip.sad"),
    case("registro de outro programa", "ignorado", "oob.prefix=outro: ,ip.saddr.str=192.0.2.1"),
    case("registro com porta que não é número", "não derruba a leitura", "oob.prefix=argos:default:drop ,ip.protocol=6,ip.saddr.str=192.0.2.1,ip.daddr.str=192.0.2.2,tcp.dport=abc"),
    case("registro com protocolo desconhecido", "não derruba a leitura", "oob.prefix=argos:default:drop ,ip.protocol=250,ip.saddr.str=192.0.2.1,ip.daddr.str=192.0.2.2"),
)
def test_firewall_line(line):
    try:
        logs.parse(line, 1.0)
    except ValueError:
        pytest.fail("a line stopped the reader")


# ---------- sign-in ----------
def attempt(c, name="admin", word="errada", **k):
    return c.post("/api/login", json={"username": name, "password": word, **k}, headers=X)


@situations(
    "name",
    case("P46: senha errada com nome.sobrenome", "trava após cinco erros", "ana.souza"),
    case("P46: senha errada com usuário vazio", "trava após cinco erros", ""),
    case("P46: senha errada com usuário enorme", "trava após cinco erros", "a" * 60),
    case("P46: senha errada com quebra de linha no usuário", "trava após cinco erros", "admin\nroot"),
    case("P46: senha errada com acento e emoji", "trava após cinco erros", "joão🙂"),
    case("P46: senha errada com o usuário certo", "trava após cinco erros", "admin"),
    case("P46: usuário com texto de invasão", "trava após cinco erros", "' OR 1=1 --"),
)
def test_lock(ready, name):  # noqa: F811
    codes = [attempt(ready.anon, name).status_code for _ in range(7)]
    assert 429 in codes and set(codes) <= {401, 422, 429}
    assert attempt(ready.anon, "admin", PW).status_code == 429               # not even the right one, from the same place


def a_change_name(ready):  # noqa: F811
    codes = [attempt(ready.anon, f"u{n}").status_code for n in range(7)]
    assert codes[-1] == 429


def a_reset(ready):  # noqa: F811
    for _ in range(4):
        attempt(ready.anon)
    assert attempt(ready.anon, "admin", PW).status_code == 200
    assert [attempt(ready.anon).status_code for _ in range(4)] == [401] * 4


def a_said(ready):  # noqa: F811
    for _ in range(6):
        r = attempt(ready.anon)
    assert "aguarde" in r.json()["error"]["message"]


def a_same_answer(ready):  # noqa: F811
    assert attempt(ready.anon, "admin").json() == attempt(ready.anon, "naoexiste").json()


def a_long_password(ready):  # noqa: F811
    assert attempt(ready.anon, "admin", "x" * 5000).status_code in (401, 422)


def a_logout(ready):  # noqa: F811
    assert ready.viewer.post("/api/logout").status_code == 200 and ready.viewer.get("/api/status").status_code == 401


def a_viewer(ready):  # noqa: F811
    r = ready.viewer.post("/api/config/apply", json={"base_revision": 1, "config": {}})
    assert r.status_code == 403


def a_cookie(ready):  # noqa: F811
    c = ready.client()
    assert c.get("/api/status", headers={"cookie": "argos_session=" + "a" * 43}).status_code == 401


def a_other_site(ready):  # noqa: F811
    assert ready.admin.post("/api/config/confirm", headers={"X-Argos": "0"}).status_code == 403


@situations(
    "run",
    case("P46: um nome diferente a cada tentativa", "a trava vale para o computador, não para o nome", a_change_name),
    case("quatro erros e depois a senha certa", "entra, e a contagem recomeça", a_reset),
    case("trava ativa", "a mensagem diz quanto esperar", a_said),
    case("usuário que existe e que não existe", "mesma resposta, não revela quem existe", a_same_answer),
    case("senha de cinco mil letras", "recusada sem travar o painel", a_long_password),
    case("sair do painel", "a sessão morre na hora", a_logout),
    case("usuário de consulta tenta aplicar", "recusado", a_viewer),
    case("sessão inventada", "recusada", a_cookie),
    case("outro site tenta usar a sessão aberta", "recusado", a_other_site),
)
def test_signing_in(ready, run):  # noqa: F811
    run(ready)


def test_lock_of_one_place_only():
    """P46: atacante de um endereço trava só a si mesmo; o administrador entra de outro"""
    from test_core import config
    a = auth.Auth(lambda: config(), __import__("pathlib").Path("/nonexistent"))
    for _ in range(8):
        with pytest.raises(auth.Denied):
            a.login("203.0.113.9", "admin", "errada")
    assert a.login("192.0.2.7", "admin", PW)


def test_lock_ipv6_neighbours():
    """P46: atacante troca o final do IPv6 a cada tentativa: a trava vale para a rede inteira dele"""
    from test_core import config
    a = auth.Auth(lambda: config(), __import__("pathlib").Path("/nonexistent"))
    codes = []
    for n in range(8):
        with pytest.raises(auth.Denied) as e:
            a.login(f"2001:db8::{n + 1:x}", "admin", "errada")
        codes.append(e.value.status)
    assert codes[-1] == 429
