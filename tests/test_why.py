"""Why does it not work? Each cause planted on the way, and the answer must name it and nothing else."""
import json
import random
from types import SimpleNamespace

import pytest

import planted
from argos import api, diagnosis, metrics, why
from argos.contracts import Context
from argos.model import Config
from argos.modules import portal

PC, MAC = "192.168.0.50", "02:00:00:00:00:50"


@pytest.fixture
def way(monkeypatch):
    """A healthy path: device present, name resolved, rule open, link up, site answering. Each test breaks one thing."""
    w = SimpleNamespace(names={"www.gov.br": ["198.51.100.80"]}, blocked={}, servfail=False, open=True, arp=True, near=[{"address": PC, "mac": MAC, "interface": "lan", "active": True}],
                        up=True, loss=0, states={}, members=set(), fw=[], applied=0, asked=[{}], sessions={}, doc={
        "interfaces": [{"id": "wan1", "device": "w0", "role": "wan", "mode": "dhcp"}, {"id": "lan", "description": "Escritório", "device": "l0", "role": "lan", "mode": "static", "addresses": {"a": ["192.168.0.1/24"]}},
                       {"id": "cam", "device": "c0", "role": "opt", "mode": "static", "addresses": {"a": ["10.50.0.1/24"]}}],
        "gateways": [{"id": "g1", "description": "Fibra", "interface": "wan1", "address": "dhcp", "monitor": "1.1.1.1"}],
        "firewall": {"rules": [planted.rule("sai", "allow", out_interfaces=["wan1"], protocol="any")]},
        "devices": {"known": [{"id": "balcao", "name": "Balcão 1", "macs": [MAC]}]}})

    def run(*a, **k):
        if a[0] == "dig":
            found = w.names.get(a[-2])
            status = "SERVFAIL" if w.servfail and "+cd" not in a else "NXDOMAIN" if found is None else "NOERROR"
            return {"ok": True, "output": f";; ->>HEADER<<- opcode: QUERY, status: {status}, id: 1\n" + "".join(f"{a[-2]}.\t60\tIN\tA\t{x}\n" for x in found or [] if status == "NOERROR")}
        return {"ok": w.arp, "output": f"reply [{MAC}]" if w.arp else ""}
    monkeypatch.setattr(api, "_run", run)
    monkeypatch.setattr(api, "check_port", lambda x: {"ok": w.open, "output": "porta aberta" if w.open else "não respondeu"})
    monkeypatch.setattr(metrics, "neighbours", lambda ctx: w.near)
    monkeypatch.setattr(why.Path, "member", staticmethod(lambda set_, ip: (set_, ip) in w.members))
    monkeypatch.setattr(portal, "_read", lambda: {"sessions": w.sessions})

    def ask(device=PC, target="www.gov.br", **k):
        cfg = Config.parse_obj(w.doc)
        ctx = Context("a", lambda: cfg, SimpleNamespace(fw=lambda **k: [r for r in w.fw if r["ts"] >= k["since"]], dns=lambda **k: w.asked))
        ctx.state["gateways"] = {g.id: {"up": w.up, "active": w.up and n == 0, "loss_pct": w.loss} for n, g in enumerate(cfg.gateways)}
        dns = SimpleNamespace(name="dns", check_domain=lambda d, c: w.blocked.get(d, {"status": "allowed", "reason": "default", "policy": "default"}))
        mods = {"dns": dns, "dhcp": SimpleNamespace(leases=lambda: []), "devices": SimpleNamespace(states=w.states), "firewall": SimpleNamespace(status=lambda: {"warnings": []})}
        path = why.Path(SimpleNamespace(engine=SimpleNamespace(running_config=lambda: cfg, revisions=lambda: [{"ts": w.applied}]), ctx=ctx, modules=mods))
        return path.inward(k["redirect"]) if "redirect" in k else path.walk(why.Ask(device=device, target=target, **k))
    w.ask = ask
    return w


def stopped(r):
    bad = [s for s in r["steps"] if s["ok"] is False]
    assert r["ok"] is False and len(bad) == 1 and r["steps"][-1] == bad[0] and r["title"] == bad[0]["text"] and r["how"], r
    return bad[0]["title"], r["title"]


@pytest.mark.parametrize("target, site, port", [
    ("www.gov.br", "www.gov.br", None), ("https://www.gov.br/pagina?x=1", "www.gov.br", 443), ("http://www.gov.br", "www.gov.br", 80), ("https://a:b@www.gov.br:8443/x", "www.gov.br", 8443),
    ("www.gov.br/pagina", "www.gov.br", None), ("www.gov.br:8080", "www.gov.br", 8080), ("  WWW.GOV.BR ", "www.gov.br", None), ("8.8.8.8", "8.8.8.8", None), ("8.8.8.8:53", "8.8.8.8", 53), ("https://[2001:db8::1]:444/", "2001:db8::1", 444), ("2001:db8::1", "2001:db8::1", None)])
def test_what_people_paste(target, site, port):
    got = why.target_of(target)
    assert (got[0].lower(), got[1]) == (site, port)


@pytest.mark.parametrize("target", ["", " ", "não sei", "a b", "http://", "-x", "$(reboot)", "x;y", "https://"])
def test_nonsense_is_refused(way, target):
    with pytest.raises(ValueError):
        way.ask(target=target)


def test_all_is_well(way):
    for device in (PC, MAC, MAC.upper().replace(":", "-"), "balcao", "Balcão 1", "balcão 1"):
        r = way.ask(device=device)
        assert r["ok"] is True and all(s["ok"] is True for s in r["steps"]) and "aparelho" in r["title"], r


def test_each_cause(way):
    assert stopped(way.ask(device="fantasma"))[0] == "Aparelho"
    assert "nenhuma rede" in stopped(way.ask(device="172.20.0.9"))[1]
    for state, word in (("blocked", "bloqueado"), ("paused", "pausada"), ("quota", "cota"), ("time", "horário")):
        way.states = {"balcao": state}
        assert word in stopped(way.ask())[1]
    way.states = {}
    way.blocked["www.gov.br"] = {"status": "blocked", "reason": "rule", "policy": "default"}
    assert stopped(way.ask())[0] == "Nome do site"
    way.blocked = {}
    assert "não existe" in stopped(way.ask(target="www.errado.example"))[1]
    way.servfail = True
    assert "DNSSEC" in stopped(way.ask())[1]
    way.servfail = False
    way.up = False
    assert stopped(way.ask())[0] == "Link de internet"
    way.up, way.open = True, False
    assert stopped(way.ask())[0] == "Destino"


@pytest.mark.parametrize("reason", ["list:x", "service:x", "danger", "encrypted_dns", "not_allowed", "rule", "pattern", "novidade"])
def test_every_reason_of_the_filter_has_words(way, reason):
    way.blocked["www.gov.br"] = {"status": "blocked", "reason": reason, "policy": "default"}
    assert len(stopped(way.ask())[1]) > 30


def test_rules(way):
    rules = way.doc["firewall"]["rules"]
    rules.insert(0, planted.rule("web", "drop", destination={"ports": ["443"]}))
    assert "Regra web" in stopped(way.ask())[1]
    assert way.ask(port=80)["ok"] is True
    rules[:] = []
    assert "Nenhuma regra" in stopped(way.ask())[1]
    rules[:] = [planted.rule("fora", "allow", protocol="any", schedule={"days": [0], "start": "00:00", "end": "00:01"})]
    assert way.ask()["ok"] in (False, True)          # by the hour of the clock; decide() has its own tests


def test_waiting_for_approval_and_guests(way):
    way.near = [{"address": "192.168.0.77", "mac": "02:00:00:00:00:77", "interface": "lan", "active": True}]
    way.doc["devices"].update(approval="enforce", approval_interfaces=["lan"])
    assert "não foi aprovado" in stopped(way.ask(device="192.168.0.77"))[1]
    way.doc["devices"].update(approval="learn")
    way.doc.update(packages=["portal"], portal={"interfaces": ["cam"]})
    way.near = [{"address": "10.50.0.9", "mac": "02:00:00:00:00:77", "interface": "cam", "active": True}]
    assert "visitantes" in stopped(way.ask(device="10.50.0.9"))[1]
    way.sessions = {"02:00:00:00:00:77": {"end": 9e12}}
    way.doc["firewall"]["rules"][0]["interfaces"] = []
    assert way.ask(device="10.50.0.9")["ok"] is True


def test_same_network_and_between_networks(way):
    r = way.ask(target="192.168.0.60", port=445)
    assert r["ok"] is True and any("mesma rede" in s["text"] for s in r["steps"]) and not any(s["title"] == "Regras" for s in r["steps"])
    assert stopped(way.ask(target="10.50.0.20", port=80))[0] == "Regras"
    way.doc["firewall"]["rules"].append(planted.rule("cameras", "allow", out_interfaces=["cam"]))
    r = way.ask(target="10.50.0.20", port=80)
    assert r["ok"] is True and not any(s["title"] == "Link de internet" for s in r["steps"])
    assert "próprio firewall" in way.ask(target="192.168.0.1")["title"]


def test_strict_group(way):
    way.doc["dns"] = {"policies": [{"id": "default", "name": "Todos", "default_action": "deny", "allowed_domains": ["gov.br"]}]}
    assert way.ask()["ok"] is True                   # by name it is open
    assert "direto pelo IP" in stopped(way.ask(target="198.51.100.9"))[1]
    way.doc["dns"]["policies"][0]["allowed_addresses"] = ["198.51.100.9"]
    assert way.ask(target="198.51.100.9")["ok"] is True
    assert "DNS criptografado" in stopped(way.ask(target="8.8.8.8", port=853))[1]
    way.doc["dns"]["policies"][0]["filtering"] = False
    assert way.ask(target="198.51.100.10")["ok"] is True


def test_what_could_not_be_proved_is_not_a_cause(way):
    way.near, way.arp = [], False
    r = way.ask()
    assert r["ok"] is None and "não responde" in r["title"]
    way.near, way.loss = [{"address": PC, "mac": MAC, "interface": "lan", "active": True}], 20
    r = way.ask()
    assert r["ok"] is None and "perdendo" in r["title"]


def test_redirects(way):
    way.doc["firewall"]["port_forwards"] = [{"id": "cam", "description": "Câmeras", "interface": "wan1", "external_port": "8000", "target": "192.168.0.30"}]
    assert way.ask(redirect="cam")["ok"] is True
    way.open = False
    assert stopped(way.ask(redirect="cam"))[0] == "Aparelho de destino"
    way.open = True
    way.doc["firewall"]["port_forwards"][0]["enabled"] = False
    assert "desligado" in stopped(way.ask(redirect="cam"))[1]
    way.doc["firewall"]["port_forwards"][0].update(enabled=True, target="192.168.99.1")
    r = way.ask(redirect="cam")
    assert r["ok"] is False and "não existe nas suas redes" in r["title"]
    with pytest.raises(Exception, match="404|em vigor"):
        way.ask(redirect="outro")


def test_no_combination_breaks_it(way):
    """Any mix of faults gives one answer, and the first fault on the way is the one it names."""
    rng, order = random.Random(8), ["Aparelho", "Nome do site", "Regras", "Link de internet", "Destino"]
    for n in range(1500):
        broken = [t for t in order if rng.random() < .35]
        way.states = {"balcao": "blocked"} if "Aparelho" in broken else {}
        way.blocked = {"www.gov.br": {"status": "blocked", "reason": "rule", "policy": "default"}} if "Nome do site" in broken else {}
        way.doc["firewall"]["rules"][0]["enabled"] = "Regras" not in broken
        way.up, way.open = "Link de internet" not in broken, "Destino" not in broken
        r = way.ask()
        assert (stopped(r)[0] if broken else r["ok"]) == (broken[0] if broken else True), (n, broken, r)


def test_records_only_count_when_they_are_about_the_question(way):
    import time
    blocked = lambda ago, port: [{"ts": time.time() - ago, "dst": "198.51.100.80", "dport": port, "action": "drop", "rule": "default"}]
    way.fw = blocked(30, 8080)
    assert way.ask()["ok"] is None and way.ask(port=443)["ok"] is True
    way.fw = blocked(30, 443)
    assert way.ask(port=443)["ok"] is None
    way.applied = time.time() - 20                   # blocked by the rules of before
    assert way.ask(port=443)["ok"] is True


def test_a_group_without_records_is_not_said_to_have_asked_nothing(way):
    way.asked = []
    assert "não perguntou" in str(way.ask())
    way.doc["devices"]["unrecorded_policies"] = ["default"]
    assert "não perguntou" not in str(way.ask()) and way.ask()["ok"] is True
