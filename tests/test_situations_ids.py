"""Intrusion rules as they are published, alerts as Suricata sends them, and what may never be blocked."""
import json
import time

import pytest
from pydantic.v1 import ValidationError
from situations import case, situations
from test_ids import GOOD, URL, actions, archive, config, lab, rule  # noqa: F401

from argos.modules import ids

CLASSES = {"trojan-activity": 1, "policy-violation": 1, "attempted-recon": 2, "misc-activity": 3}


@situations(
    "line, want",
    case("regra comum de vírus", "aceita, gravidade 1, pode bloquear", rule(1), (1, 1, 1)),
    case("regra desligada pelo autor (#)", "ignorada", "#" + rule(1), None),
    case("regra desligada com espaço (# alert)", "ignorada", "# " + rule(1), None),
    case("regra de deixar passar (pass)", "ignorada, não abre furo", rule(1, action="pass"), None),
    case("regra que já vem como drop", "aceita, quem decide é o ARGOS", rule(1, action="drop"), (1, 1, 1)),
    case("regra que já vem como reject", "aceita, quem decide é o ARGOS", rule(1, action="reject"), (1, 1, 1)),
    case("regra sem número", "ignorada", 'alert tcp any any -> any any (msg:"x"; rev:1;)', None),
    case("regra com número zero", "ignorada", rule(0), None),
    case("regra com número maior que o Suricata aceita", "ignorada", rule(1 << 32), None),
    case("regra com número escrito em letras", "ignorada", rule("abc"), None),
    case("regra que roda programa (lua)", "ignorada", rule(1, "lua:x.lua;"), None),
    case("regra que grava arquivo (filestore)", "ignorada", rule(1, "filestore;"), None),
    case("regra que lê lista do disco (dataset)", "ignorada", rule(1, "dataset:isset,x,type string,load /etc/shadow;"), None),
    case("regra que altera o conteúdo (replace)", "ignorada", rule(1, 'replace:"x";'), None),
    case("palavra proibida em maiúsculas (LUA)", "ignorada também", rule(1, "LUA:x.lua;"), None),
    case("palavra proibida só dentro do texto", "aceita, é só texto", rule(1, 'content:"lua:x;"; classtype:trojan-activity;'), (1, 1, 1)),
    case("regra de protocolo industrial desligado", "ignorada", rule(1, proto="modbus"), None),
    case("regra de protocolo ligado (SMB)", "aceita", rule(1, proto="smb"), (1, 1, 1)),
    case("aspas sem fechar", "ignorada", 'alert tcp any any -> any any (msg:"x; sid:1;)', None),
    case("parêntese sem fechar", "ignorada", 'alert tcp any any -> any any (msg:"x"; sid:1;', None),
    case("texto depois do fim da regra", "ignorada", rule(1) + " include /etc/x", None),
    case("caractere invisível no meio", "ignorada", rule(1, msg="a\x07b"), None),
    case("gravidade escrita na regra", "vale a escrita", rule(1, "classtype:trojan-activity; priority:3;"), (1, 3, 1)),
    case("tipo de ataque desconhecido", "gravidade 3, a menor", rule(1, "classtype:novo-tipo;"), (1, 3, 1)),
    case("regra que só marca conexão (noalert)", "nunca bloqueia", rule(1, "noalert; classtype:trojan-activity;"), (1, 1, 0)),
    case("uso de programa proibido por política (acesso remoto)", "avisa e nunca bloqueia", rule(1, "classtype:policy-violation;"), (1, 1, 0)),
    case("P45: regra que é só pista (ET HUNTING)", "avisa e nunca bloqueia", rule(1, msg="ET HUNTING Suspicious"), (1, 1, 0)),
    case("P45: regra informativa (ET INFO) sobre site HTTP", "avisa e nunca bloqueia", rule(1, msg="ET INFO HTTP Request"), (1, 1, 0)),
    case("regra de várias linhas quebrada", "pedaço ignorado", 'alert tcp any any -> any any (msg:"x"; \\', None),
    case("linha vazia", "ignorada", "", None),
)
def test_rule(line, want):
    sid, kept = ids.parse_rule(line, CLASSES)
    assert (tuple(map(int, kept.split(" ", 3)[:3])) if sid else None) == want


@situations(
    "options, want",
    case("modo de aviso", "nenhuma regra bloqueia", {}, {1: "alert", 2: "alert", 3: "alert"}),
    case("modo de bloqueio", "só ataque grave bloqueia", dict(mode="block"), {1: "drop", 2: "alert", 3: "alert"}),
    case("modo de bloqueio até gravidade 2", "bloqueia as duas mais graves", dict(mode="block", block_severity=2), {1: "drop", 2: "drop", 3: "alert"}),
    case("modo de bloqueio até gravidade 3", "bloqueia todas as que podem", dict(mode="block", block_severity=3), {1: "drop", 2: "drop", 3: "drop"}),
    case("P45: alarme falso silenciado pelo painel", "a regra sai do exame", dict(mode="block", disabled_sids=[1]), {2: "alert", 3: "alert"}),
    case("silenciar uma regra que não existe", "nada muda", dict(disabled_sids=[999]), {1: "alert", 2: "alert", 3: "alert"}),
)
def test_what_blocks(tmp_path, monkeypatch, options, want):
    monkeypatch.setattr(ids, "DIR", tmp_path)
    cfg = config(**options)
    lines = [rule(1), rule(2, "classtype:attempted-recon;"), rule(3, "classtype:misc-activity;")]
    ids.write(ids.copy_of(next(iter(ids.sources(cfg)))), ids.parse_rules(lines, CLASSES))
    rules, blocking = ids.build(cfg)
    assert actions(rules) == want and blocking == list(want.values()).count("drop")


def test_two_sources(tmp_path, monkeypatch):
    """a mesma regra em duas fontes entra uma vez, e a fonte ainda não baixada não atrapalha"""
    monkeypatch.setattr(ids, "DIR", tmp_path)
    cfg = config(rule_urls=[URL, URL + "2", URL + "3"])
    for s in list(ids.sources(cfg))[:2]:
        ids.write(ids.copy_of(s), ids.parse_rules([rule(1), rule(2)], CLASSES))
    assert len(ids.build(cfg)[0]) == 2


def test_only_what_crosses_is_examined():
    """P44: o exame olha só o que atravessa o firewall: acesso ao próprio firewall, IP virtual, par, gateways e DNS nunca são cortados"""
    t = ids.nft_text(config(mode="block"))
    assert "hook forward" in t and "hook input" not in t and "hook output" not in t


def test_no_list_of_blocked_addresses():
    """P44: um ataque corta o pacote, não o endereço: ninguém entra em lista de banidos"""
    t = ids.nft_text(config(mode="block"))
    assert "set " not in t and "drop" not in t and "bypass" in t


@situations(
    "cfg, want",
    case("rede interna com faixa pública", "conta como rede de dentro", config(), "203.0.113.0/24"),
    case("faixas privadas", "contam como rede de dentro", config(), "192.168.0.0/16"),
    case("IPv6 local", "conta como rede de dentro", config(), "fc00::/7"),
)
def test_inside(cfg, want):
    assert want in ids.home(cfg)


@situations(
    "interfaces, want",
    case("nenhuma rede escolhida", "examina os links de internet ligados", [], ["eth0"]),
    case("rede interna escolhida", "examina só ela", ["lan"], ["eth2"]),
    case("link desligado escolhido junto", "é deixado de fora", ["w0", "w1"], ["eth0"]),
)
def test_where(interfaces, want):
    assert ids.devices(config(interfaces=interfaces)) == want


@situations(
    "k",
    case("silenciar regra que não é número", "recusado", dict(disabled_sids=["x"])),
    case("gravidade 4", "recusada", dict(block_severity=4)),
    case("buscar regras a cada hora", "recusado, a fonte bloqueia quem insiste", dict(update_hours=1)),
    case("rede que não existe", "recusada", dict(interfaces=["fantasma"])),
    case("endereço de regras sem ser da web", "recusado", dict(rule_urls=["ftp://x/y"])),
)
def test_refused(k):
    with pytest.raises(ValidationError):
        config(**k)


def alert(**k):
    a = {"signature_id": 7, "signature": "ET TROJAN x", "severity": 1, "action": "allowed", **{x: k.pop(x) for x in ("signature", "severity", "action", "signature_id") if x in k}}
    return json.dumps({"event_type": "alert", "src_ip": "203.0.113.5", "dest_ip": "198.51.100.1", "dest_port": 80, "alert": a, **k}).encode()


@situations(
    "raws, rows",
    case("ataque detectado", "aviso com origem e destino", [alert()], [("warn", "Detectado: ET TROJAN x, de 203.0.113.5 para 198.51.100.1 porta 80")]),
    case("ataque bloqueado", "aviso diz bloqueado", [alert(action="blocked")], [("warn", "Bloqueado: ET TROJAN x, de 203.0.113.5 para 198.51.100.1 porta 80")]),
    case("alerta leve", "registrado como informação", [alert(severity=3)], [("info", "Detectado: ET TROJAN x, de 203.0.113.5 para 198.51.100.1 porta 80")]),
    case("ping suspeito, sem porta", "aviso sem porta", [alert(dest_port=None)], [("warn", "Detectado: ET TROJAN x, de 203.0.113.5 para 198.51.100.1")]),
    case("ataque por IPv6", "endereços completos", [alert(src_ip="2001:db8::5")], [("warn", "Detectado: ET TROJAN x, de 2001:db8::5 para 198.51.100.1 porta 80")]),
    case("mesmo ataque vindo de dois lugares", "dois avisos", [alert(), alert(src_ip="203.0.113.6")], 2),
    case("dois ataques diferentes da mesma origem", "dois avisos", [alert(), alert(signature_id=8)], 2),
    case("mesmo ataque mil vezes", "um aviso só, e a contagem certa", [alert()] * 1000, 1),
    case("nome do ataque com quebra de linha", "vira uma linha só", [alert(signature="a\nb")], [("warn", "Detectado: ab, de 203.0.113.5 para 198.51.100.1 porta 80")]),
    case("nome do ataque com três mil letras", "cortado", [alert(signature="x" * 3000)], 1),
    case("mensagem que não é alerta", "ignorada", [json.dumps({"event_type": "flow"}).encode()], 0),
)
def test_alert(lab, raws, rows):  # noqa: F811
    for r in raws:
        lab.module.heard(r, lab.store)
    got = [(level, text) for level, _, text, _ in lab.store.rows]
    assert got == rows if isinstance(rows, list) else len(got) == rows
    assert all(len(t) < 300 for _, t in got) and sum(a["count"] for a in lab.module.alerts.values()) == (len(raws) if rows else 0)


@situations(
    "raw",
    case("alerta com endereço falso no lugar do IP", "recusado", alert(src_ip="1.2.3.4; reboot")),
    case("alerta sem origem", "recusado", json.dumps({"event_type": "alert", "alert": {}}).encode()),
    case("mensagem cortada", "recusada", alert()[:30]),
    case("mensagem que não é objeto", "recusada", b"[1, 2]"),
)
def test_bad_alert(lab, raw):  # noqa: F811
    with pytest.raises((ValueError, KeyError, TypeError)):
        lab.module.heard(raw, lab.store)
    assert lab.store.rows == [] and lab.module.alerts == {}


@situations(
    "body, code, words",
    case("servidor de regras responde 404", "aviso, cópia antiga continua", GOOD, 404, "404"),
    case("pacote de regras cortado", "aviso, cópia antiga continua", GOOD[:len(GOOD) // 2], 200, "danificado"),
    case("pacote sem nenhuma regra", "aviso, cópia antiga continua", archive({"leia.txt": "oi"}), 200, "nenhuma regra"),
    case("página de login no lugar das regras", "aviso, cópia antiga continua", b"<html>login</html>", 200, "nenhuma regra"),
    case("pacote só com regras proibidas", "aviso, cópia antiga continua", archive({"a.rules": rule(1, "lua:x;")}), 200, "nenhuma regra"),
)
def test_bad_download(lab, body, code, words):  # noqa: F811
    cfg = config()
    assert lab.module.refresh(cfg) == []
    good = ids.build(cfg)
    lab.body, lab.code = body, code
    news = lab.module.refresh(cfg, force=True)
    assert len(news) == 1 and words in news[0][1] and ids.build(cfg) == good
    assert lab.module.refresh(cfg, force=True) == []                     # the same reason is told once


@situations(
    "text",
    case("registro das regras gravado como lista", "recomeça e baixa", "[]"),
    case("registro das regras cortado", "recomeça e baixa", '{"a": {'),
    case("registro das regras com valor sem sentido", "recomeça e baixa", '{"a": 5}'),
)
def test_damaged_state(lab, text):  # noqa: F811
    ids.write(ids.DIR / "state.json", [text])
    assert lab.module.refresh(config()) == [] and lab.fetched == 1


def test_clock_that_was_ahead(lab):  # noqa: F811
    """relógio esteve adiantado: a busca de regras não fica parada por meses"""
    cfg = config()
    lab.module.refresh(cfg)
    s = ids.load_state()
    next(iter(s.values())).update(tried=time.time() + 90 * 86400)
    ids.write(ids.DIR / "state.json", [json.dumps(s)])
    lab.module.refresh(cfg)
    assert lab.fetched == 2
