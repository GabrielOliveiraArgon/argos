"""Copies: what comes back, what is refused, and another computer with other cards. Nothing changes until the file is good."""
import base64
import json
import time

import pytest
from situations import case, situations
from test_api import X, audit, ready, s  # noqa: F401
from test_core import HASHED, PW, USERS, config

from argos import api, auth, engine as eng
from argos.migrate import LATEST
from argos.modules import services as sv
from test_services import box  # noqa: F401

pytest.importorskip("cryptography")
PHRASE = "frase bem longa"
NAMES = "Cartório São João & Cia <1º> \"aspas\" 'simples' 🙂 \\ %s ${x}"
WAN = {"id": "wan1", "device": "eth0", "role": "wan", "mode": "dhcp", "description": "Fibra"}
LAN = {"id": "lan", "device": "eth1", "role": "lan", "mode": "static", "addresses": {"a": ["192.0.2.1/24"]}, "description": "Balcão"}
VLAN = {"id": "voz", "device": "eth1.20", "role": "opt", "mode": "static", "addresses": {"a": ["198.51.100.1/24"]}, "vlan_parent": "eth1", "vlan_id": 20}
BOND = {"id": "lan", "device": "bond0", "kind": "bond", "members": ["eth1", "eth2"], "role": "lan", "mode": "static", "addresses": {"a": ["192.0.2.1/24"]}}


def saved(cfg, phrase=PHRASE):
    return auth.seal({"revision": 5, "ts": time.time(), "config": cfg.document() if hasattr(cfg, "document") else cfg}, phrase)


def restore(ready, file, phrase=PHRASE, **k):  # noqa: F811
    return ready.admin.post("/api/backup/restore", json={"file": file, "passphrase": phrase, **k})


def cut(text):
    return text[:len(text) // 2]


def tampered(text):
    f = json.loads(text)
    raw = bytearray(base64.b64decode(f["data"]))
    raw[len(raw) // 2] ^= 1
    return json.dumps({**f, "data": base64.b64encode(raw).decode()})


def newer(text):
    return saved({**config("x").document(), "schema_version": LATEST + 1})


@situations(
    "change, phrase, words",
    case("P51: arquivo vazio", "recusado com motivo", lambda t: "", PHRASE, "não é um backup"),
    case("P51: arquivo cortado no download", "recusado com motivo", cut, PHRASE, "não é um backup"),
    case("P51: uma foto no lugar do backup", "recusada com motivo", lambda t: "\x89PNG\r\n" + "x" * 500, PHRASE, "não é um backup"),
    case("P51: senha errada", "recusada com motivo", lambda t: t, "outra", "senha incorreta"),
    case("P51: senha com espaço a mais", "recusada com motivo", lambda t: t, PHRASE + " ", "senha incorreta"),
    case("P51: um bit trocado no arquivo", "recusado, a alteração é percebida", tampered, PHRASE, "arquivo alterado"),
    case("P51: configuração sem cifra escrita à mão", "recusada", lambda t: json.dumps(config("x").document()), PHRASE, "não é um backup"),
    case("P51: arquivo do pfSense no lugar errado", "diz onde enviar", lambda t: "<?xml version='1.0'?><pfsense></pfsense>", PHRASE, "Trazer do pfSense"),
    case("P50: cópia de um ARGOS mais novo", "recusada, pede para atualizar antes", newer, PHRASE, "mais nova"),
    case("P50: cópia só com uma parte sem sentido", "recusada", lambda t: saved({"interfaces": "x"}), PHRASE, ""),
    case("P50: cópia com campo que não existe", "recusada, nada é ignorado em silêncio", lambda t: saved({**config("x").document(), "squid": {}}), PHRASE, ""),
    case("P50: cópia que é uma lista", "recusada", lambda t: saved([1, 2]), PHRASE, ""),
)
def test_refused(ready, change, phrase, words):  # noqa: F811
    text = change(saved(config("outro")))
    before = ready.engine.current()
    r = restore(ready, text, phrase)
    assert r.status_code == 422 and words in json.dumps(r.json(), ensure_ascii=False)
    assert ready.engine.current() == before and not ready.engine.pending() and not any("restaurou" in a for a in audit(ready))


def full():
    return config(NAMES, interfaces=[WAN, LAN], dns={"records": [{"id": "r", "name": "nas.lan", "value": "192.0.2.9", "description": NAMES}]},
                  devices={"known": [{"id": "d", "name": "Balcão 🙂 & <1>", "macs": ["02:00:00:00:00:01"]}]},
                  firewall={"rules": [{"id": "b", "action": "drop", "description": NAMES}]})


def test_identical(ready, monkeypatch):  # noqa: F811
    """P53: restaurar por cima de outra configuração deixa tudo idêntico à cópia, e o que não estava nela sai"""
    monkeypatch.setattr(api, "devices", lambda: [{"device": d} for d in ("eth0", "eth1")])
    want = full()
    ready.engine.apply(config("depois", firewall={"rules": [{"id": "nova", "action": "allow"}]}), "x", "", confirm=False)
    assert restore(ready, saved(want)).status_code == 200
    assert ready.engine.running_config() == want and ready.engine.running_config().digest() == want.digest()


def test_names_round_trip(ready, monkeypatch):  # noqa: F811
    """P55: acento, &, <, aspas, barra e emoji sobrevivem a salvar, baixar a cópia, restaurar e ler de novo"""
    monkeypatch.setattr(api, "devices", lambda: [{"device": d} for d in ("eth0", "eth1")])
    ready.engine.apply(full(), "x", "", confirm=False)
    file = ready.admin.post("/api/backup", json={"passphrase": "ação & <ç> 🙂"}).text
    ready.engine.apply(config("depois"), "x", "", confirm=False)
    assert restore(ready, file, "ação & <ç> 🙂").status_code == 200
    ready.admin.post("/api/config/confirm")
    got = ready.admin.get("/api/config").json()["config"]
    assert got["system"]["site_name"] == got["firewall"]["rules"][0]["description"] == got["dns"]["records"][0]["description"] == NAMES
    assert "🙂" in eng.Engine(ready.engine.modules, None, ready.engine.root).current()[1].devices.known[0].name


def r_no_confirm(ready):  # noqa: F811
    before = ready.engine.current()[1]
    assert restore(ready, saved(config("outro"))).status_code == 200 and ready.engine.pending()
    assert ready.engine.rollback() and ready.engine.running_config() == before


def r_restart(ready):  # noqa: F811
    before = ready.engine.current()[1]
    restore(ready, saved(config("outro")))
    again = eng.Engine(ready.engine.modules, ready.engine.store, ready.engine.root)
    again.start() if hasattr(again, "start") else again.rollback()
    assert again.current()[1] == before


def r_twice(ready):  # noqa: F811
    file = saved(config("outro"))
    assert restore(ready, file).status_code == 200
    r = restore(ready, file)
    assert r.status_code == 409 and r.json()["error"]["code"] == "pending"


def r_viewer(ready):  # noqa: F811
    assert ready.viewer.post("/api/backup/restore", json={"file": saved(config("x")), "passphrase": PHRASE}).status_code == 403
    assert ready.viewer.post("/api/backup", json={"passphrase": PHRASE}).status_code == 403


def r_reserve(ready):  # noqa: F811
    ready.ctx.state["ha_role"] = "backup"
    assert restore(ready, saved(config("outro"))).status_code == 409


def r_users(ready):  # noqa: F811
    cfg = config("outro").document()
    cfg["system"]["users"] = [{**USERS[0], "username": "antigo"}]
    restore(ready, saved(cfg))
    ready.admin.post("/api/config/confirm")
    c = ready.client()
    assert c.post("/api/login", json={"username": "antigo", "password": PW}, headers=X).status_code == 200
    assert ready.admin.get("/api/config").status_code == 401


def r_secret(ready):  # noqa: F811
    text = ready.admin.post("/api/backup", json={"passphrase": PHRASE}).text
    assert HASHED not in text and "admin" not in text and "um" not in json.loads(text)["format"]


def r_no_log(ready):  # noqa: F811
    restore(ready, saved(config("outro")), "senha-digitada-errada")
    restore(ready, saved(config("outro")))
    assert "senha-digitada-errada" not in str(ready.engine.store.log) and PHRASE not in str(ready.engine.store.log)


def r_bad_tool(ready):  # noqa: F811
    before = ready.engine.current()[1]
    ready.engine.modules[0].fail = {"reject": 1}
    assert restore(ready, saved(config("outro"))).status_code == 422 and ready.engine.current()[1] == before


@situations(
    "run",
    case("P49: restaurou e não confirmou", "tudo volta ao que era", r_no_confirm),
    case("P49: faltou luz antes de confirmar", "volta ao que era ao ligar", r_restart),
    case("P49: restaurar de novo com uma restauração em teste", "recusado até confirmar ou voltar", r_twice),
    case("usuário de consulta tenta baixar ou restaurar", "recusado", r_viewer),
    case("restaurar pelo firewall reserva", "recusado", r_reserve),
    case("cópia com outros usuários", "entram os da cópia, e quem não está nela sai na hora", r_users),
    case("arquivo de cópia aberto num editor", "não mostra senha, usuário nem rede", r_secret),
    case("senha do arquivo digitada errada", "não aparece nos registros", r_no_log),
    case("cópia que o nftables recusa", "recusada antes de mudar algo", r_bad_tool),
)
def test_restoring(ready, run):  # noqa: F811
    run(ready)


NEW = ("enp1s0", "enp2s0", "enp3s0")


@situations(
    "interfaces, devices, asked, got",
    case("P48: outro computador, sem informar as placas", "pergunta todas e nada muda", [WAN, LAN], {}, {"eth0", "eth1"}, None),
    case("P48: só uma das placas informada", "pergunta a que falta", [WAN, LAN], {"eth0": "enp1s0"}, {"eth1"}, None),
    case("P48: placa informada que não existe aqui", "pergunta de novo", [WAN, LAN], {"eth0": "enp1s0", "eth1": "xyz0"}, {"eth1"}, None),
    case("P48: todas as placas informadas", "redes nas placas certas", [WAN, LAN], {"eth0": "enp1s0", "eth1": "enp2s0"}, None, ["enp1s0", "enp2s0"]),
    case("P48: VLAN sobre a placa trocada", "a VLAN acompanha a placa", [WAN, LAN, VLAN], {"eth0": "enp1s0", "eth1": "enp2s0"}, None, ["enp1s0", "enp2s0", "enp2s0.20"]),
    case("P48: grupo de placas (bond)", "pergunta cada placa do grupo, não o grupo", [WAN, BOND], {}, {"eth0", "eth1", "eth2"}, None),
    case("P48: grupo de placas informado", "o grupo usa as placas novas", [WAN, BOND], {"eth0": "enp1s0", "eth1": "enp2s0", "eth2": "enp3s0"}, None, ["enp1s0", "bond0"]),
    case("P48: placa que não será usada", "a rede dela fica desligada, o resto volta", [WAN, LAN, {**VLAN, "device": "eth5", "vlan_parent": None, "vlan_id": None}],
         {"eth0": "enp1s0", "eth1": "enp2s0", "eth5": ""}, None, ["enp1s0", "enp2s0", "eth5"]),
    case("P48: rede desligada na cópia, com placa que não existe", "não pergunta à toa", [WAN, LAN, {**VLAN, "device": "eth5", "vlan_parent": None, "vlan_id": None, "enabled": False}],
         {"eth0": "enp1s0", "eth1": "enp2s0"}, None, ["enp1s0", "enp2s0", "eth5"]),
    case("P48: duas redes na mesma placa nova", "recusado", [WAN, LAN], {"eth0": "enp1s0", "eth1": "enp1s0"}, set(), None),
)
def test_other_computer(ready, monkeypatch, interfaces, devices, asked, got):  # noqa: F811
    monkeypatch.setattr(api, "devices", lambda: [{"device": d} for d in NEW])
    before = ready.engine.current()
    r = restore(ready, saved(config("outro", interfaces=interfaces)), devices=devices)
    if asked is not None:
        paths = {e["path"][8:] for e in r.json()["error"]["errors"] if e["path"].startswith("devices.")}
        assert r.status_code == 422 and paths == asked and ready.engine.current() == before and not ready.engine.pending()
        return
    assert r.status_code == 200, r.text
    ifs = ready.engine.running_config().interfaces
    assert [i.device for i in ifs] == got and [i.enabled for i in ifs] == [i.device != "eth5" for i in ifs]


def test_same_machine_with_a_card_unplugged(ready, monkeypatch):  # noqa: F811
    """a mesma máquina com uma placa USB desconectada: restaura sem perguntar"""
    monkeypatch.setattr(api, "devices", lambda: [{"device": "eth0"}])
    ready.engine.apply(config("um", interfaces=[WAN, LAN]), "x", "", confirm=False)
    assert restore(ready, saved(config("outro", interfaces=[WAN, LAN]))).status_code == 200


# ---------- the daily copy ----------
def daily(box, **k):  # noqa: F811
    from test_services import config as services
    box.m.cfg = box.cfg = services(services=dict(auto_backup_passphrase=PHRASE, **k))
    (sv.ETC / "config.json").write_text(json.dumps({"revision": 12, "config": full().document()}))


def d_opens(box, monkeypatch):  # noqa: F811
    daily(box)
    box.m._daily()
    name = box.m.backups()[0]["name"]
    assert auth.unseal((sv.BACKUPS / name).read_text(), PHRASE)["config"] == full().document()


def d_corrupt(box, monkeypatch):  # noqa: F811
    daily(box, auto_backup_keep=1)
    sv.BACKUPS.mkdir()
    old = sv.BACKUPS / "argos-r9-2025-01-01.argos"
    old.write_text("boa")
    put = sv.put
    monkeypatch.setattr(sv, "put", lambda path, data, mode: put(path, data[:len(data) // 2], mode))
    box.m._daily()
    assert [b["name"] for b in box.m.backups()] == [old.name] and "conferência" in box.m.backup_error


def d_full(box, monkeypatch):  # noqa: F811
    daily(box)

    def full_disk(*a):
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(sv, "put", full_disk)
    box.m._daily()
    box.m._daily()
    assert box.m.backup_error and box.m.backups() == []


def d_again(box, monkeypatch):  # noqa: F811
    daily(box)
    box.m._daily()
    first = (sv.BACKUPS / box.m.backups()[0]["name"]).read_text()
    box.m._daily()
    assert len(box.m.backups()) == 1 and (sv.BACKUPS / box.m.backups()[0]["name"]).read_text() == first


def d_pending(box, monkeypatch):  # noqa: F811
    daily(box)
    sv.PENDING.parent.mkdir(parents=True, exist_ok=True)
    sv.PENDING.write_text("{}")
    box.m._daily()
    assert box.m.backups() == []


@situations(
    "run",
    case("P52: cópia diária", "é aberta e conferida depois de gravada", d_opens),
    case("P52: cópia diária gravada pela metade", "descartada com aviso, e a cópia antiga não é apagada", d_corrupt),
    case("P52: disco cheio na hora da cópia", "aviso, sem parar o firewall", d_full),
    case("P52: firewall reiniciado várias vezes no dia", "uma cópia por dia", d_again),
    case("P52: alteração ainda em teste na hora da cópia", "espera a confirmação", d_pending),
)
def test_daily(box, monkeypatch, run):  # noqa: F811
    run(box, monkeypatch)
