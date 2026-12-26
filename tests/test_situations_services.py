"""Notices, dynamic names, Nagios, the battery and the optional packages, on the day something around them fails."""
import json
import smtplib
import time

import pytest
from pydantic.v1 import ValidationError
from situations import case, situations
from test_packages import Engine, finished, s as pkgs  # noqa: F401
from test_services import (CHAT, MAIL, TOKEN, WINCO, Smtp, box, cert, clock, config, entry, fresh, notifier, provider)  # noqa: F401

from argos import checks, ddns, notify
from argos.modules import services as sv


# ---------- notices ----------
class World:
    """Both channels, each up or down."""

    def __init__(self, box, clock, notifier, monkeypatch):  # noqa: F811
        self.box, self.clock, self.n, self.down, self.got = box, clock, notifier, set(), []
        monkeypatch.setattr(notify, "send_mail", self.way("mail"))
        monkeypatch.setattr(notify, "send_telegram", self.way("chat"))
        self.use(**MAIL, **CHAT)

    def way(self, name):
        def send(n, subject, text):
            if name in self.down:
                raise OSError(f"{name}: sem conexão")
            assert "\n" not in subject
            self.got.append((name, subject, text))
        return send

    def use(self, **n):
        self.box.cfg = config(services=dict(notifications=n), system=dict(site_name="Ofício"))

    def event(self, text="Link caiu", level="error"):
        self.box.store.event(level, "wan", text)

    def wait(self, seconds=notify.PAUSE_S):
        for _ in range(seconds // 5):
            self.clock.t += 5
            self.n.tick()

    def by(self, name):
        return [text for way, _, text in self.got if way == name]


def n_break(w):
    w.event("Falha no serviço\nlinha 2\r\nBcc: outro@example.org")
    w.wait()
    assert len(w.got) == 2


def n_one_dead(w):
    w.down.add("mail")
    for n in range(5):
        w.event(f"evento {n}")
        w.wait(120)
    assert len(w.by("chat")) == 5 and not w.by("mail")
    w.down.clear()
    w.wait(1800)
    assert len(w.by("mail")) == 5 and len(w.by("chat")) == 5


def n_dead_for_days(w):
    w.down |= {"mail", "chat"}
    for n in range(200):
        w.event(f"evento {n}")
        w.wait(60)
    assert len(w.n.owed) <= 2 * notify.MAX_OWED
    w.down.clear()
    w.wait(1800)
    assert "evento 199" in w.by("chat")[-1]


def n_said_once(w):
    w.down.add("mail")
    for _ in range(4):
        w.event()
        w.wait(300)
    assert len([m for _, source, m in w.box.store.seen if source == notify.SOURCE]) == 1


def n_turned_off(w):
    w.down.add("mail")
    w.event()
    w.wait()
    w.use(**CHAT)
    w.wait(1800)
    assert not w.n.owed and w.n.error is None


def n_burst(w):
    for n in range(50):
        w.event(f"evento {n}")
    w.wait()
    assert len(w.by("mail")) == 1 and all(f"evento {n}" in w.by("mail")[0] for n in range(50))


def n_worst(w):
    w.event("disco cheio", "critical")
    w.event("aviso bobo", "warn")
    w.wait()
    assert "disco cheio" in w.got[0][1]


def n_level(w):
    w.use(**CHAT, min_level="critical")
    w.event("erro comum")
    w.wait()
    assert not w.got


def n_long(w):
    w.event("x" * 5000)
    w.wait()
    assert len(w.got[0][1]) < 200


def n_no_channel(w):
    w.use()
    w.event()
    w.wait()
    assert not w.got and not w.n.waiting


def n_zone(w):
    w.box.cfg = config(services=dict(notifications=CHAT), system=dict(timezone="Marte/Base"))
    w.event()
    w.wait()
    assert w.got


@situations(
    "run",
    case("evento com quebra de linha no texto", "o aviso sai, e o assunto do e-mail não aceita cabeçalho injetado", n_break),
    case("servidor de e-mail fora do ar", "o Telegram continua avisando, e o e-mail recebe tudo ao voltar", n_one_dead),
    case("sem internet por horas, com centenas de eventos", "a fila tem limite, e o mais novo chega", n_dead_for_days),
    case("canal com defeito por muito tempo", "uma linha no registro, não centenas", n_said_once),
    case("canal com defeito desligado no painel", "a fila dele some, e o alerta também", n_turned_off),
    case("cinquenta eventos juntos", "uma mensagem só com todos", n_burst),
    case("evento crítico junto de aviso leve", "o crítico vai no assunto", n_worst),
    case("só eventos críticos escolhidos", "erro comum não gera aviso", n_level),
    case("evento com cinco mil letras", "assunto curto", n_long),
    case("nenhum canal preenchido", "nada fica na fila", n_no_channel),
    case("fuso horário que o sistema não conhece", "o aviso sai em horário universal", n_zone),
)
def test_notices(box, clock, notifier, monkeypatch, run):  # noqa: F811
    run(World(box, clock, notifier, monkeypatch))


@situations(
    "fail, words",
    case("e-mail recusa o destinatário", "motivo sem expor a senha", smtplib.SMTPRecipientsRefused({"x": (550, TOKEN.encode())}), "recusou a mensagem"),
    case("servidor de e-mail desliga no meio", "motivo claro", smtplib.SMTPServerDisconnected(TOKEN), "recusou a mensagem"),
    case("servidor de e-mail não responde", "motivo claro", TimeoutError(TOKEN), "sem conexão"),
    case("senha de e-mail com acento", "motivo claro", UnicodeEncodeError("ascii", TOKEN, 0, 1, "x"), "caracteres não aceitos"),
)
def test_mail_fails(monkeypatch, fail, words):
    monkeypatch.setattr(smtplib, "SMTP", Smtp)
    monkeypatch.setattr(Smtp, "fail", fail)
    with pytest.raises(OSError, match=words) as e:
        notify.send_mail(config(services=dict(notifications=MAIL)).services.notifications, "a", "b")
    assert TOKEN not in str(e.value)


@situations(
    "status, words",
    case("token do Telegram errado", "motivo claro", 401, "token recusado"),
    case("conversa do Telegram que não existe", "motivo claro", 400, "conversa não encontrada"),
    case("robô expulso do grupo", "motivo claro", 403, "não pode escrever"),
    case("Telegram pede para esperar (429)", "tenta de novo depois", 429, "erro 429"),
)
def test_telegram_fails(provider, status, words):  # noqa: F811
    provider.script["reply"] = (status, "{}")
    with pytest.raises(OSError, match=words) as e:
        notify.send_telegram(config(services=dict(notifications=CHAT)).services.notifications, "a", "b")
    assert "123:abc" not in str(e.value)


def test_report_with_many_events(box):  # noqa: F811
    """resumo do dia num dia com milhares de erros: diz "1000 ou mais", não um número errado"""
    asked = []

    def events(status=None, limit=100, since=0):
        asked.append(since)
        return [{"ts": time.time()}] * min(limit, 5000)
    box.store.events = events
    text = notify.report(box.cfg, box.m.ctx)
    assert "1000 ou mais erros" in text and min(asked) > time.time() - 86500


# ---------- dynamic names ----------
@situations(
    "reply, error, words",
    case("DDNS: provedor em manutenção (página HTML)", "tenta de novo", (503, "<html>"), OSError, "erro 503"),
    case("DDNS: resposta vazia", "tenta de novo", (200, ""), OSError, "erro 200"),
    case("DDNS: nome que não é da conta", "para e avisa, insistir bloqueia a conta", (200, "nohost"), ddns.Refused, "não existe nesta conta"),
    case("DDNS: conta bloqueada por excesso", "para e avisa", (200, "abuse"), ddns.Refused, "excesso de pedidos"),
    case("DDNS: resposta em maiúsculas", "entendida", (200, "GOOD 8.8.8.10"), None, ""),
    case("DDNS: provedor pede cadastro pago", "para e avisa", (200, "!donator"), ddns.Refused, "conta paga"),
)
def test_ddns_answers(provider, reply, error, words):  # noqa: F811
    provider.script["reply"] = reply
    if not error:
        return ddns.update(entry(), "8.8.8.10")
    with pytest.raises(error, match=words):
        ddns.update(entry(), "8.8.8.10")


def test_ddns_off(box, provider, clock):  # noqa: F811
    """DDNS desligado, como chega do pfSense: nenhum pedido sai, o nome do cliente não muda"""
    box.cfg = config(services=dict(ddns=[{**WINCO, "enabled": False}]))
    for _ in range(20):
        clock.t += 3600
        box.m._ddns()
    assert not provider.seen


def test_ddns_two_names(box, provider, clock):  # noqa: F811
    """dois nomes, um recusado: o outro é atualizado"""
    provider.script["reply"] = lambda r: (200, "nohost" if "ruim" in r.path else "good")
    box.m.cfg = box.cfg = config(services=dict(ddns=[{**WINCO, "id": "r", "hostname": "ruim.example.org"}, WINCO]))
    for _ in range(5):
        box.m._ddns()
        clock.t += 5
    got = {d["hostname"]: (d["address"], bool(d["error"])) for d in box.m.status()["ddns"]}
    assert got["fw.example.org"] == ("8.8.8.10", False) and got["ruim.example.org"][1]


def test_ddns_no_link(box, provider, clock):  # noqa: F811
    """todos os links fora do ar: nenhum pedido, e atualiza ao voltar"""
    gw = box.m.ctx.state["gateways"]
    gw["g0"].update(up=False, active=False), gw["g1"].update(up=False, active=False)
    box.cfg = config(services=dict(ddns=[WINCO]))
    box.m._ddns()
    assert not provider.seen
    gw["g0"].update(up=True, active=True)
    clock.t += 5
    box.m._ddns()
    assert len(provider.seen) == 1


# ---------- Nagios ----------
NEW = dict(up=True, addresses=[], gateway=None)


@situations(
    "args, state, code, words",
    case("Nagios: placa que não existe", "desconhecido, não verde", ["wan_ip", "eth9"], {}, 3, "KeyError"),
    case("Nagios: verificação sem dizer a placa", "desconhecido", ["wan_ip"], {}, 3, ""),
    case("Nagios: verificação com nome de comando de sistema", "desconhecido, nada é executado", ["; reboot"], {}, 3, "KeyError"),
    case("Nagios: placa sem link de internet", "desconhecido, sem dados", ["wan_connection", "eth9"], dict(devices={"eth9": NEW}), 3, "sem dados do link"),
    case("Nagios: placa ligada sem endereço", "crítico", ["lan_ip", "eth9"], dict(devices={"eth9": NEW}), 2, "sem endereço IP"),
    case("Nagios: placa com IPv4 e IPv6", "os dois na resposta", ["wan_ip", "eth9"], dict(devices={"eth9": {**NEW, "addresses": ["192.0.2.1", "2001:db8::1"]}}), 0, "192.0.2.1 2001:db8::1"),
    case("Nagios: firewall principal", "verde", ["ha_role"], dict(role="master"), 0, "MASTER"),
    case("Nagios: firewall reserva", "verde, é o esperado", ["ha_role"], dict(role="backup"), 0, "BACKUP"),
    case("Nagios: par com configuração diferente", "atenção", ["ha_sync"], dict(peer=dict(reachable=True, in_sync=False)), 1, "diferente"),
    case("Nagios: versão nova disponível", "atenção", ["update"], dict(update="9.9"), 1, "9.9"),
)
def test_nagios(monkeypatch, tmp_path, capsys, args, state, code, words):
    monkeypatch.setattr(checks, "STATE", tmp_path / "checks.json")
    checks.STATE.write_text(json.dumps(fresh(**state)))
    assert checks.main(args) == code and words in capsys.readouterr().out


@situations(
    "text",
    case("Nagios: arquivo de estado vazio", "nunca responde verde", ""),
    case("Nagios: arquivo de estado cortado", "nunca responde verde", '{"at": 1'),
    case("Nagios: arquivo de estado é uma lista", "nunca responde verde", "[]"),
)
def test_nagios_damaged(monkeypatch, tmp_path, capsys, text):
    monkeypatch.setattr(checks, "STATE", tmp_path / "checks.json")
    checks.STATE.write_text(text)
    assert checks.main(["ha_role"]) in (2, 3)


# ---------- battery ----------
def u_flicker(box, read):  # noqa: F811
    for _ in range(10):
        read("OB DISCHRG", 90), read("OL CHRG", 90)
    assert ["poweroff"] not in box.acted()


def u_unknown_charge(box, read):  # noqa: F811
    box.answers["upsc"] = ("ups.status: OB DISCHRG\n", 0)
    for _ in range(5):
        box.m._watch_ups()
    assert ["poweroff"] not in box.acted()


def u_low_flag(box, read):  # noqa: F811
    read("OB LB", 60), read("OB LB", 60)
    assert ["poweroff"] in box.acted()


def u_silent(box, read):  # noqa: F811
    for _ in range(20):
        read(None, 0)
    assert ["poweroff"] not in box.acted() and len([e for e in box.store.seen if e[1] == "nobreak"]) <= 1


def u_replace(box, read):  # noqa: F811
    read("OL RB", 100)
    assert any("trocada" in w for w in box.m.status()["warnings"])


def u_garbage(box, read):  # noqa: F811
    read("OL", "muita")
    assert ["poweroff"] not in box.acted()


@situations(
    "run",
    case("nobreak: energia vai e volta dez vezes", "não desliga", u_flicker),
    case("nobreak: na bateria, sem informar a carga", "não desliga por engano", u_unknown_charge),
    case("nobreak: avisa bateria no fim com carga alta", "desliga, o nobreak sabe mais", u_low_flag),
    case("nobreak: cabo USB solto", "avisa e não desliga", u_silent),
    case("nobreak: bateria velha", "pede a troca no painel", u_replace),
    case("nobreak: carga que não é número", "não desliga nem quebra", u_garbage),
)
def test_battery(box, monkeypatch, run):  # noqa: F811
    monkeypatch.setattr(sv.time, "sleep", lambda s: None)
    box.m.cfg = box.cfg = config(("ups",), dict(ups_shutdown_pct=30))

    def read(status, charge):
        box.answers["upsc"] = (f"battery.charge: {charge}\nups.status: {status}\n", 0) if status else ("", 1)
        box.m._watch_ups()
    run(box, read)


# ---------- optional packages ----------
def p_twice(p):
    c = p.client(Engine("qos"))
    p.have.add("qos")
    assert finished(c, c.post("/api/packages/qos/install"))["state"] == "done" and p.engine.rev == 1


def p_no_net(p):
    p.fail = True
    c = p.client(Engine())
    job = finished(c, c.post("/api/packages/ids/install"))
    assert job["state"] == "failed" and "sem internet" in job["error"] and p.engine.cfg.packages == []


def p_remove_absent(p):
    c = p.client(Engine())
    assert finished(c, c.post("/api/packages/ids/remove"))["state"] == "done" and p.engine.rev == 1


def p_unknown(p):
    c = p.client(Engine())
    assert c.post("/api/packages/minerador/install").status_code == 404 and not p.apt


def p_path(p):
    c = p.client(Engine())
    assert c.post("/api/packages/..%2F..%2Fetc/install").status_code in (404, 405) and not p.apt


def p_reserve(p):
    p.role = (False, "faça no principal")
    assert p.client(Engine()).post("/api/packages/ids/install").status_code == 409 and not p.apt


def p_updating(p):
    from argos import updater
    c = p.client(Engine())
    updater.busy = lambda: True                       # the fixture put it there and takes it away
    assert c.post("/api/packages/ids/install").status_code == 409


def p_job_gone(p):
    assert p.client(Engine()).get("/api/packages/jobs/abc").status_code == 404


@situations(
    "run",
    case("pacote instalado duas vezes", "a segunda não muda nada", p_twice),
    case("pacote sem internet", "falha com motivo, e a configuração não muda", p_no_net),
    case("remover pacote que não está instalado", "sem erro", p_remove_absent),
    case("pacote que não existe no catálogo", "recusado, o Debian nem é chamado", p_unknown),
    case("nome de pacote com caminho de arquivo", "recusado", p_path),
    case("instalar pelo firewall reserva", "recusado, com aviso de onde fazer", p_reserve),
    case("instalar durante uma atualização do ARGOS", "recusado até terminar", p_updating),
    case("acompanhar tarefa que não existe mais", "avisado", p_job_gone),
)
def test_packages(pkgs, run):  # noqa: F811
    run(pkgs)


@situations(
    "k",
    case("nobreak que desliga com 100% de carga", "recusado", dict(ups_shutdown_pct=100)),
    case("servidor do Nagios com nome no lugar do IP", "recusado", dict(nrpe_clients=["nagios.example.org"])),
    case("DDNS com nome com espaços", "recusado", dict(ddns=[{**WINCO, "hostname": "casa da ana.example.org"}])),
    case("DDNS com endereço de servidor com caminho", "recusado", dict(ddns=[{**WINCO, "server": "x.example/;reboot"}])),
    case("e-mail de aviso com quebra de linha", "recusado", dict(notifications={**MAIL, "mail_to": ["a@example.org\nBcc: b@example.org"]})),
    case("cópias diárias guardadas: zero", "recusado", dict(auto_backup_keep=0)),
)
def test_refused(k):
    with pytest.raises(ValidationError):
        config(services=k)
