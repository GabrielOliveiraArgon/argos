"""The self-diagnosis at work: what it finds on the machine, what it repairs alone and when it stops, on a clock of the test."""
import ast
import contextlib
import copy
import ipaddress
import json
import random
import re
import subprocess
import threading
import time
from collections import deque
from pathlib import Path
from types import SimpleNamespace

import pytest

import planted
from argos import analysis, api, diagnosis as D, engine as eng, metrics, why
from argos.contracts import Context
from argos.model import Config
from argos.store import Store
from test_core import Fake, FakeStore, config, rendered
from test_api import ready, s                       # noqa: F401  (fixtures)

ARGOS = Path(D.__file__).parent


class Quiet(Fake):
    warnings, gone = (), False

    def status(self):
        return {"warnings": list(self.warnings)}


class Log(FakeStore):
    def events(self, **k):
        return [{"ts": 0, "level": l, "source": s, "message": m, "data": d} for l, s, m, d in self.log]
    dns = fw = lambda self, **k: []

    def said(self, text):
        return [m for _, s, m, _ in self.log if s == D.SOURCE and text in m]


@pytest.fixture(autouse=True)
def tried(tmp_path, monkeypatch):
    monkeypatch.setattr(D, "TRIED", tmp_path / "tried.json")


@pytest.fixture
def me(tmp_path, monkeypatch):
    """An engine with fake modules, no look at the system, and a clock that only the test moves."""
    clock = SimpleNamespace(t=1e6)
    monkeypatch.setattr(D.time, "monotonic", lambda: clock.t)
    monkeypatch.setattr(D, "SETTINGS", tmp_path / "shared.json")
    monkeypatch.setattr(D, "CHECKS", [])
    monkeypatch.setattr(api, "services", lambda: units)
    units, calls = {u: "active" for u in api.UNITS}, []
    engine = eng.Engine([Quiet(n, calls) for n in ("network", "firewall", "dns", "dhcp")], Log(), tmp_path / "root")
    engine.apply(config(), "admin", "x")
    x = D.Diagnosis(engine, Context("a", engine.running_config, engine.store))
    x.busy = lambda: False
    x.clock, x.now_units, x.calls = clock, units, calls
    x.applied = lambda: sum(c == ("dns", "apply") for c in calls)
    calls.clear()

    def rounds(n=1, s=60):
        for _ in range(n):
            x.look(full=True)
            clock.t += s
    x.rounds = rounds
    return x


# ---------- the sentences of the other parts ----------
def sentences():
    """Every sentence that a status() of ARGOS puts in its warnings, with x1 in the place of what varies."""
    def text(n):
        if isinstance(n, ast.Constant):
            return n.value if isinstance(n.value, str) else ""
        if isinstance(n, ast.JoinedStr):
            return "".join(v.value if isinstance(v, ast.Constant) else "x1" for v in n.values)
        if isinstance(n, ast.BinOp) and isinstance(n.op, ast.Add):
            return text(n.left) + text(n.right)
        if isinstance(n, ast.IfExp):
            return text(n.body)
        return ""
    for path in [*ARGOS.glob("modules/*.py"), ARGOS / "logs.py", ARGOS / "sync.py", ARGOS / "api.py"]:
        for f in ast.walk(ast.parse(path.read_text())):
            if isinstance(f, ast.FunctionDef) and f.name in ("status", "_overlaps", "_outside_bond", "health"):
                f.body = f.body[1:] if ast.get_docstring(f) else f.body
                for n in ast.walk(f):
                    s = text(n)
                    if len(s) > 18 and s[0].isupper() and " " in s and "\n" not in s:
                        yield path.name, s


KNOWN = """O outro firewall não reconhece a chave deste. Refaça o pareamento.|Os relógios dos dois firewalls estão diferentes. Acerte a data e a hora.
O outro firewall não respondeu. Confira o endereço e o cabo.|A resposta recebida não veio do firewall esperado.|Os dois firewalls estão configurados como o mesmo nó. Refaça o pareamento.
Os dois firewalls têm a mesma revisão com conteúdo diferente. Salve no principal a configuração correta para resolver.|O outro firewall recusou a configuração.
Os dois firewalls estão no comando ao mesmo tempo. Confira o switch e os cabos da rede local.|VPN matriz: aguardando a interface wan1.|O UPnP aguarda um link de internet no ar
O RADIUS aguarda o certificado do outro firewall|IGMP aguarda a interface eth1|O OSPF/BGP não respondeu à troca de papel deste firewall|DNS: o unbound não carregou a nova configuração. x
O Let's Encrypt não emitiu o certificado de fw.example: porta 80 fechada|O registro do firewall não iniciou (argos-ulogd). As regras continuam valendo.
Atualização em andamento: os dois firewalls estão em versões diferentes. A réplica da configuração volta sozinha quando as versões forem iguais.
O link Fibra recebeu o prefixo IPv6 2001:db8::/64, que só dá para uma rede""".replace("\n", "|").split("|")


def test_every_warning_is_explained():
    texts = [t.replace("em x1 dia", "em 5 dia") for _, t in sentences() if not t.endswith("está fora do ar")]      # check_links says why
    assert len(texts) > 40
    for t in texts + KNOWN:
        f = D.explain(t)
        whole = any(t != u and u.startswith(t) for u in texts)      # a piece of a longer sentence
        assert whole or f["kind"] != "other", t
        assert f["title"] and "x1x1" not in f["title"] and f["level"] in ("error", "warn", "info")
        if f["kind"] != "other":
            assert f["effect"] and f["how"] and f["link"], t


def test_an_unknown_sentence_is_shown_as_it_is():
    f = D.explain("Algo novo\naconteceu (x) $%.")
    assert f["kind"] == "other" and f["title"] == "Algo novo\naconteceu (x) $%"


def test_screens_named_by_the_findings_exist():
    routes = set(re.findall(r'"([a-z/0-9]+)"', (ARGOS.parent / "tests/ui/routes.mjs").read_text()))
    source = "".join((ARGOS / f).read_text() for f in ("analysis.py", "diagnosis.py", "why.py"))
    links = {r[5] for r in D.EXPLAIN} | set(re.findall(r'"((?:regras|rede|sites|aparelhos|registros|servicos)(?:/[a-z]+)?)"[,)\]]', source))
    assert links - {"rede", "registros/fw"} <= routes, links - routes


def test_kinds_have_an_area_and_causes_exist():
    source = "".join((ARGOS / f).read_text() for f in ("analysis.py", "diagnosis.py"))
    kinds = {r[1] for r in D.EXPLAIN} | set(re.findall(r'finding\("([a-z]+\.[a-z0-9_]+)"', source)) | {"disk.full", D.ALL_DOWN}
    assert {c for c, _ in D.ROOTS} <= kinds
    assert {D.area(k) for k in kinds} == {a for a, *_ in D.AREAS}
    assert [D.area(k) for k in ("link.down", "dhcp.full", "rule.empty", "unit.dns", "peer.silent", "vpn.down", "disk.full")] == ["internet", "rede", "regras", "sites", "par", "vpn", "maquina"]


def test_symptoms_join_their_cause():
    f = lambda kind: D.finding(kind, "", "warn", kind, "", "", "")
    out = D.group([f("dns.list"), f("clock.loose"), f("internet.down"), f("vpn.down"), f("link.down"), f("rule.empty")])
    assert [(x["kind"], sorted(x["symptoms"])) for x in out] == [("internet.down", ["clock.loose", "dns.list", "link.down", "vpn.down"]), ("rule.empty", [])]
    rng = random.Random(5)                           # nothing gets lost, whatever comes together
    kinds = sorted({r[1] for r in D.EXPLAIN} | {c for c, _ in D.ROOTS})
    for _ in range(2000):
        some = rng.sample(kinds, rng.randrange(1, 14))
        out = D.group([f(k) for k in some])
        assert sorted(t for x in out for t in (x["title"], *x["symptoms"])) == sorted(some)


# ---------- repairs ----------
def test_a_stopped_service_is_started_once_it_is_certain(me):
    me.now_units["argos-unbound"] = "failed"
    me.rounds()
    assert me.applied() == 0 and me.found[0]["auto"] == "soon"
    me.rounds()                                      # 60 s later it is still there
    assert me.applied() == 1
    me.now_units["argos-unbound"] = "active"
    me.rounds(3)
    assert me.applied() == 1 and me.engine.store.said("Corrigido sozinho: O serviço de nomes (DNS) parou") and not [f for f in me.found if f["kind"] == "unit.dns"]


def test_a_blink_repairs_nothing(me):
    for n in range(40):                              # it fails and comes back by itself in every round
        me.now_units["argos-unbound"] = "failed" if n % 2 else "active"
        me.rounds()
    assert me.applied() == 0 and not me.engine.store.said("")


def test_a_service_that_keeps_falling_is_left_alone(me):
    me.now_units["argos-unbound"] = "failed"
    me.rounds(50)                                    # 50 minutes
    assert me.applied() == D.TRIES and me.found[0]["auto"] == "failed"
    assert len(me.engine.store.said("Não consegui corrigir sozinho")) == 1 and not me.engine.store.said("Corrigido sozinho")
    me.rounds(60 * 23)                               # never more than three in one hour, for a whole day
    assert me.applied() <= D.TRIES * 25


def test_one_that_falls_again_after_each_repair_also_counts(me):
    done = 0
    for _ in range(55):
        me.now_units["argos-unbound"] = "failed" if me.applied() == done else "active"
        done = me.applied()
        me.rounds()
    assert me.applied() == D.TRIES                   # each repair "worked" for a minute


@pytest.mark.parametrize("why_not", ["off", "busy", "pending"])
def test_when_it_must_not_touch(me, why_not):
    me.now_units["argos-unbound"] = "failed"
    if why_not == "off":
        me.save(auto=False)
    elif why_not == "busy":
        me.busy = lambda: True
    else:
        me.engine.apply(config("dois"), "admin", "y")
        me.calls.clear()
    me.rounds(20)
    assert me.applied() == 0
    if why_not == "pending":                         # it did not use up its attempts either
        me.engine.confirm()
        me.rounds(2)
        assert me.applied() == 1


def test_busy_while_starting_or_changing(me, monkeypatch):
    from argos import packages, updater
    monkeypatch.setattr(packages, "busy", lambda: False)
    monkeypatch.setattr(updater, "busy", lambda: False)
    busy = lambda: D.Diagnosis.busy(me)
    assert busy()
    me.clock.t += D.START_S
    assert not busy()
    monkeypatch.setattr(updater, "busy", lambda: True)
    assert busy()


def test_a_file_changed_by_hand_is_rebuilt_and_kept(me, monkeypatch):
    monkeypatch.setattr(D, "CHECKS", [("files", "Arquivos", True, D.check_files)])
    monkeypatch.setattr(D, "RENDERED", Path("/etc/argos/rendered"))
    path = me.engine.etc / "rendered/dns.conf"
    for wrong in (b"mexido", None):
        path.write_bytes(wrong) if wrong else path.unlink()
        me.rounds()
        assert "dns.conf" in me.found[0]["title"]
        me.rounds(6)                                 # the second time it waits five minutes
        assert path.read_text() == "a um" and not [f for f in me.found if f["kind"].startswith("files")]
    assert (me.engine.var / "altered/dns.conf").read_bytes() == b"mexido"
    before = me.applied()
    me.rounds(5)
    assert me.applied() == before


def test_repairing_twice_changes_nothing(me):
    before = rendered(me.engine), me.engine.current()
    for _ in range(3):
        me.engine.repair(("dns", "firewall"))
    assert (rendered(me.engine), me.engine.current()) == before and len(me.engine.revisions()) == 1


def test_a_repair_that_breaks_leaves_the_configuration(me):
    before = rendered(me.engine), me.engine.current()
    me.engine.modules[2].fail["apply"] = 99
    me.now_units["argos-unbound"] = "failed"
    me.rounds(6)
    assert (rendered(me.engine), me.engine.current()) == before and me.engine.pending() is None
    assert me.engine.apply(config("dois"), "admin", "z", confirm=False) == 2 if not me.engine.modules[2].fail.update(apply=0) else True


def test_repair_waits_for_a_person(me):
    """Somebody applies while a repair wants to run, many times over: never both, never a lost revision."""
    errors, stop = [], threading.Event()

    def repairs():
        while not stop.is_set():
            try:
                me.engine.repair(("dns",))
                time.sleep(.002)                     # or the other one never gets the lock
            except eng.ApplyError as e:
                if e.code not in ("pending", "busy"):
                    errors.append(e)
    t = threading.Thread(target=repairs)
    t.start()
    for n in range(30):
        while True:
            try:
                me.engine.apply(config(f"s{n}"), "admin", "")
                break
            except eng.ApplyError as e:
                assert e.code == "busy", e
        me.engine.confirm()
    stop.set()
    t.join()
    assert not errors and me.engine.current()[1].system.site_name == "s29" and rendered(me.engine)["dns.conf"] == "a s29"


# ---------- rounds ----------
def test_a_check_that_breaks_is_not_a_problem(me, monkeypatch):
    monkeypatch.setattr(D, "CHECKS", [("links", "Links", False, lambda *_: 1 / 0), ("dns", "DNS", False, lambda *_: [D.finding("dns.silent", "", "error", "t", "", "", "")])])
    me.look()
    assert me.skipped == ["Links"] and [f["kind"] for f in me.found if f["kind"] != "notify.nobody"] == ["dns.silent"] and "Links" not in me.report()["checked"]


def test_ignored_items_say_nothing_and_come_back(me, monkeypatch):
    f = {**D.finding("ip.repeated", "192.168.0.9", "error", "Dois aparelhos", "e", "h", "aparelhos"), "news": True}
    monkeypatch.setattr(D, "CHECKS", [("addresses", "IPs", False, lambda *_: [dict(f)])])
    me.save(ignored=[f["id"]])
    me.rounds(3)
    assert not me.engine.store.said("Dois") and next(x for x in me.report()["items"] if x["id"] == f["id"])["ignored"]
    me.save(ignored=[])
    me.rounds(30)
    assert len(me.engine.store.said("Dois")) == 1    # once a day


def test_the_copy_to_the_other_firewall_takes_a_moment(me):
    me.engine.modules[0].warnings = ["A configuração dos dois firewalls está diferente"]
    me.rounds()
    assert not [f for f in me.found if f["kind"] == "peer.different"]
    me.rounds()
    assert [f for f in me.found if f["kind"] == "peer.different"]


def test_damaged_settings_are_those_of_a_new_machine(me):
    for text in ("", "{", "[]", '{"auto": 1}', '{"auto": true, "ignored": 3}', "null"):
        D.SETTINGS.write_text(text)
        assert me.settings() == {"auto": True, "ignored": []}, text
    D.SETTINGS.write_text('{"auto": false, "ignored": [1, "x"]}')
    assert me.settings() == {"auto": False, "ignored": ["x"]}


# ---------- each look ----------
@pytest.fixture
def machine(tmp_path, monkeypatch):
    """Cards, commands and neighbours invented by the test. An answer is a function of the arguments."""
    m = SimpleNamespace(cards={}, answer=lambda *a: {"ok": False, "output": ""}, near=[], asked=[])
    monkeypatch.setattr(D, "SYS", tmp_path / "net")

    def card(name, carrier="1", duplex="full", crc=0, address="02:aa:00:00:00:01"):
        d = tmp_path / "net" / name
        (d / "statistics").mkdir(parents=True, exist_ok=True)
        for k, v in (("carrier", carrier), ("duplex", duplex), ("address", address), ("statistics/rx_crc_errors", crc)):
            (d / k).write_text(str(v))
    m.card = card
    monkeypatch.setattr(api, "_run", lambda *a, **k: m.asked.append(a) or m.answer(*a))
    monkeypatch.setattr(metrics, "neighbours", lambda ctx: m.near)
    return m


def office(**k):
    doc = planted.office(random.Random(3))
    doc.update(k)
    return doc


def look(check, doc, state=None, full=True, modules=(), **k):
    ctx = Context("a", lambda: None, Log())
    ctx.state.update({"ha_role": "standalone", **(state or {})})
    x = D.Diagnosis(SimpleNamespace(modules=list(modules), still=contextlib.nullcontext), ctx)
    x.full = full
    x.__dict__.update(k)
    x.again = lambda: check(x, Config.parse_obj(doc), True)
    return x


LINK = {"interfaces": [{"id": "wan1", "device": "w0", "role": "wan", "mode": "dhcp"}, {"id": "lan", "device": "l0", "role": "lan", "mode": "static", "addresses": {"a": ["192.168.0.1/24"]}}],
        "gateways": [{"id": "g1", "description": "Fibra", "interface": "wan1", "address": "dhcp", "monitor": "1.1.1.1"}]}


@pytest.mark.parametrize("cause, carrier, hop, modem, other", [
    ("cable", "0", None, False, False), ("lease", "1", None, False, False), ("modem", "1", "192.0.2.1", False, False), ("provider", "1", "192.0.2.1", True, False), ("monitor", "1", "192.0.2.1", True, True)])
def test_why_the_link_is_down(machine, cause, carrier, hop, modem, other):
    machine.card("w0", carrier)
    machine.answer = lambda *a: {"arping": {"ok": modem, "output": "reply from 192.0.2.1 [02:00:00:00:00:99] 1ms" if modem else ""}, "ping": {"ok": other and a[-1] != "1.1.1.1", "output": ""}}[a[0]]
    x = look(D.check_links, LINK, {"gateways": {"g1": {"up": False}}}, modules=[SimpleNamespace(name="wan", links=[SimpleNamespace(id="g1", hop=hop)])])
    out = x.again()
    assert [f["kind"] for f in out] == (["link.down"] if other else ["internet.down", "link.down"])
    assert out[-1]["cause"] == ("provider" if other else cause)
    assert bool(out[-1]["change"]) == other
    x.ctx.state["gateways"] = {"g1": {"up": True, "loss_pct": 3}}
    assert x.again() == []
    x.ctx.state["gateways"] = {"g1": {"up": True, "loss_pct": 30}}
    assert [f["kind"] for f in x.again()] == ["link.lossy"]


def test_a_link_that_is_coming_back_is_not_accused(machine):
    machine.card("w0")
    machine.answer = lambda *a: {"ok": True, "output": "reply from 192.0.2.1 [02:00:00:00:00:99] 1ms"}
    x = look(D.check_links, LINK, {"gateways": {"g1": {"up": False}}}, modules=[SimpleNamespace(name="wan", links=[SimpleNamespace(id="g1", hop="192.0.2.1")])])
    assert x.again() == []


def test_cards(machine):
    x = look(D.check_cards, LINK)
    machine.card("w0"), machine.card("l0")
    assert x.again() == []
    machine.card("w0", "0")                          # the link says it already
    assert x.again() == []
    machine.card("l0", "0")
    assert [f["kind"] for f in x.again()] == ["card.cable"]
    machine.card("l0", duplex="half")
    assert [f["kind"] for f in x.again()] == ["card.half"]
    import shutil
    shutil.rmtree(D.SYS / "l0")
    assert [f["kind"] for f in x.again()] == ["card.missing"]


def test_corrupted_frames_need_time(machine, monkeypatch):
    clock = SimpleNamespace(t=1000.0)
    monkeypatch.setattr(D.time, "monotonic", lambda: clock.t)
    machine.card("w0"), machine.card("l0", crc=5000)
    x = look(D.check_cards, LINK)
    assert x.again() == []                           # old errors: nobody knows when
    clock.t += 400
    machine.card("l0", crc=5050)
    assert x.again() == []
    clock.t += 400
    machine.card("l0", crc=9000)
    assert [f["kind"] for f in x.again()] == ["card.errors"]
    clock.t += 60
    assert [f["kind"] for f in x.again()] == ["card.errors"]
    clock.t += 400
    assert x.again() == []                           # the cable was changed


@pytest.mark.parametrize("status, answers, silent", [("NXDOMAIN", True, False), ("NOERROR", True, False), ("SERVFAIL", True, True), ("SERVFAIL", False, True), ("", False, True)])
def test_dns_silent(machine, status, answers, silent):
    """Only a new name proves it: the servers of some providers refuse the question about the root and resolve everything else."""
    machine.answer = lambda *a: {"ok": bool(status), "output": f"status: {status},"} if "@127.0.0.1" in a else {"ok": answers, "output": "status: REFUSED"}
    doc = {**LINK, "dns": {"upstream_mode": "forward", "upstreams": ["192.0.2.53"], "policies": [{"id": "default", "name": "Todos"}]}}
    out = look(D.check_dns, doc).again()
    assert bool(out) == silent and (not silent or ("192.0.2.53" in out[0]["effect"]) == (not answers))
    names = {a[-2] for a in machine.asked if "@127.0.0.1" in a}
    assert len(names) == (2 if silent else 1)


def near(ip, mac, active=True):
    return {"address": ip, "mac": mac, "active": active, "interface": "lan"}


A, B, C = "02:00:00:00:00:0a", "02:00:00:00:00:0b", "02:00:00:00:00:0c"


@pytest.mark.parametrize("seen, repeated", [([A] * 9, False), ([A, B], False), ([A, B, B, B], False), ([A, B, C], False), ([A, B, A], True), ([A, A, B, B, A], True), ([A, B, C, A], True)])
def test_repeated_address(machine, monkeypatch, seen, repeated):
    clock = SimpleNamespace(t=1000.0)
    monkeypatch.setattr(D.time, "monotonic", lambda: clock.t)
    x = look(D.check_addresses, LINK, full=False)
    for mac in seen:
        machine.near = [near("192.168.0.50", mac)]
        clock.t += 60
        out = x.again()
    assert bool(out) == repeated
    clock.t += D.FLIP_S
    machine.near = []
    assert x.again() == []


def test_repeated_address_solved(machine, monkeypatch):
    """Whoever solved it and presses the button does not have to wait a quarter of an hour."""
    clock = SimpleNamespace(t=1000.0)
    monkeypatch.setattr(D.time, "monotonic", lambda: clock.t)
    x, both = look(D.check_addresses, LINK, full=False), {"ok": True, "output": f"reply [{A}] reply [{B}]"}
    for mac in (A, B, A):
        machine.near = [near("192.168.0.50", mac)]
        clock.t += 60
        x.again()
    x.full, machine.answer = True, lambda *a: both if a[-1] == "192.168.0.50" else {"ok": False, "output": ""}
    assert [f["kind"] for f in x.again()] == ["ip.repeated"]
    both["output"] = f"reply [{A}]"
    assert x.again() == [] == x.again()


def test_somebody_has_our_address(machine):
    machine.card("l0")
    x = look(D.check_addresses, LINK)
    assert x.again() == []
    machine.answer = lambda *a: {"ok": True, "output": f"Unicast reply from {a[-1]} [{B.upper()}]"}
    assert [f["id"] for f in x.again()] == ["ip.ours:192.168.0.1"]
    machine.answer = lambda *a: {"ok": True, "output": "reply [00:00:5e:00:01:07] reply [02:aa:00:00:00:01]"}      # the shared MAC of the pair and our own card
    assert x.again() == []


def test_redirect_whose_target_is_silent(machine):
    machine.card("l0")
    doc = {**copy.deepcopy(LINK), "firewall": {"port_forwards": [{"id": "cam", "interface": "wan1", "external_port": "81", "target": "192.168.0.30"}]},
           "devices": {"known": [{"id": "dvr", "name": "DVR", "macs": [C]}]},
           "dhcp": [{"id": "d", "interface": "lan", "range_start": "192.168.0.100", "range_end": "192.168.0.120", "reservations": [{"id": "r", "mac": C, "address": "192.168.0.30"}]}]}
    x = look(D.check_targets, doc)
    assert [f["kind"] for f in x.again()] == ["nat.silent"]
    machine.near = [near("192.168.0.110", C)]
    assert "192.168.0.110" in x.again()[0]["effect"]
    machine.answer = lambda *a: {"ok": True, "output": f"reply [{C}]"}
    assert x.again() == []
    machine.answer = lambda *a: {"ok": False, "output": ""}
    x.ctx.state["ha_role"] = "backup"                # the reserve does not look: it would answer for the other
    assert x.again() == []


@pytest.mark.parametrize("used, level", [(3, None), (18, None), (19, "warn"), (21, "error")])
def test_addresses_running_out(used, level):
    doc = {**LINK, "dhcp": [{"id": "d", "interface": "lan", "range_start": "192.168.0.100", "range_end": "192.168.0.120"}]}
    x = look(D.check_pool, doc, modules=[SimpleNamespace(name="dhcp", leases=lambda: [{"address": f"192.168.0.{100 + n}"} for n in range(used)] + [{"address": "192.168.0.7"}])])
    assert [f["level"] for f in x.again()] == ([level] if level else [])


@pytest.mark.parametrize("live, kinds", [
    ({}, []), ({"disk_pct": 84, "mem_pct": 89, "temp_c": 74, "conntrack": {"count": 84, "max": 100}}, []), ({"disk_pct": 85}, ["disk.high"]), ({"disk_pct": 95}, ["disk.full"]),
    ({"mem_pct": 90}, ["memory.high"]), ({"temp_c": 75}, ["heat.high"]), ({"conntrack": {"count": 85, "max": 100}}, ["table.full"]), ({"temp_c": None, "conntrack": None}, [])])
def test_machine(monkeypatch, live, kinds):
    monkeypatch.setattr(metrics, "snapshot", lambda ctx: live)
    assert [f["kind"] for f in look(D.check_machine, LINK).again()] == kinds


def test_wrong_date(monkeypatch):
    monkeypatch.setattr(metrics, "snapshot", lambda ctx: {})
    monkeypatch.setattr(D.time, "time", lambda: 1e9)
    assert [f["kind"] for f in look(D.check_machine, LINK).again()] == ["clock.wrong"]


def test_rules_changed_by_hand(monkeypatch, tmp_path):
    monkeypatch.setattr(D, "PROC", tmp_path)
    monkeypatch.setattr(D, "RULES", tmp_path / "rules")
    (tmp_path / "rules").write_text("v1")
    (tmp_path / "sys/net/ipv4").mkdir(parents=True)
    (tmp_path / "sys/net/ipv4/ip_forward").write_text("1")
    chains = {"forward": 5, "input": 3}
    dump = lambda: json.dumps({"nftables": [{"chain": {"name": c}} for c in chains] + [{"rule": {"chain": c}} for c, n in chains.items() for _ in range(n)]}).encode()
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: SimpleNamespace(returncode=0, stdout=dump()))
    x = look(D.check_rules, LINK)
    assert x.again() == [] == x.again()
    chains["forward"] = 4
    assert [f["kind"] for f in x.again()] == ["rules.changed"]
    chains["forward"] = 5
    assert x.again() == []
    (tmp_path / "rules").write_text("v2")            # ARGOS loaded others
    chains["forward"] = 9
    assert x.again() == []
    (tmp_path / "sys/net/ipv4/ip_forward").write_text("0")
    assert [f["kind"] for f in x.again()] == ["rules.forward"]


def test_stopped_units(monkeypatch):
    doc = {**LINK, "dhcp": [{"id": "d", "interface": "lan", "range_start": "192.168.0.100", "range_end": "192.168.0.120"}]}
    units = lambda **k: {**{u: "active" for u in api.UNITS}, **{f"argos-{a}": b for a, b in k.items()}}
    said = lambda state=None, **k: [f["kind"] for f in look(D.check_units, doc, state, units=units(**k)).again()]
    assert said() == [] and said(unbound="inactive") == ["unit.dns"] and said(dnsmasq="inactive") == ["unit.dhcp"]
    assert said(keepalived="inactive", conntrackd="inactive") == []                 # one firewall only
    assert said({"ha_role": "backup"}, dnsmasq="inactive") == []                     # the reserve keeps it stopped
    assert said(unbound="failed", dnsmasq="activating") == []                        # the first has its own sentence


# ---------- the report for support ----------
def test_report_has_nothing_of_anybody(monkeypatch):
    """A mark in every text of a full configuration, public addresses and names included: none of them may come out."""
    monkeypatch.syspath_prepend(str(ARGOS.parent / "tests/ui"))
    import mock
    doc = json.loads(mock.demo().json())
    marks = []

    def mark(x, key=""):
        if isinstance(x, dict):
            return {k: mark(v, k) for k, v in x.items()}
        if isinstance(x, list):
            return [mark(v, key) for v in x]
        if isinstance(x, str) and key in ("description", "name", "site_name", "comment", "hostname", "department", "title", "terms", "mail_to", "username") and not re.fullmatch(r"[ab]|argos-[ab]", x):
            marks.append(f"marca{len(marks)}")
            return marks[-1]
        return x
    named = mark(doc)
    veil = why.Veil()
    out = json.dumps(veil(named), ensure_ascii=False)
    assert len(marks) > 60 and not re.findall(r"marca\d+", out)
    for v in re.findall(r'"([^"]*)"', out):          # nothing public, no address of a card, no domain
        assert not re.search(r"@|[0-9a-f]{2}:[0-9a-f]{2}:[0-9a-f]{2}|\.(com|br|gov|org|net|example)\b", v), v
        if re.fullmatch(r"[\d.]+(/\d+)?", v) and v.count(".") == 3:
            assert not ipaddress.ip_interface(v).ip.is_global, v
    assert veil("mesmo") == veil("mesmo") != veil("outro")


def test_report_over_the_real_interface(me, monkeypatch):
    """The whole answer, from a store with names in it: no free text from anywhere."""
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    monkeypatch.setattr(metrics, "snapshot", lambda ctx: {"cpu_pct": 1.0, "interfaces": [{"device": "marca9"}]})
    monkeypatch.setattr(me.engine.modules[0], "warnings", ["Avisos não estão sendo entregues: marca1@office.example", "marca2 qualquer"], raising=False)
    me.engine.store.log += [("error", "marca3 x", "marca4", {"a": "marca5"}), ("warn", "wan", "marca6", None)]
    me.ctx.state.update(gateways={"marca7": {"up": True, "error": "marca8"}}, peer={"name": "marca10", "error": "marca11", "reachable": True})
    out = json.dumps(why.support(me), ensure_ascii=False)
    assert "marca" not in out and "um" not in json.loads(out)["configuracao"]["system"]["site_name"] and "scrypt" not in out
    assert json.loads(out)["problemas"]["warn notify.failed"] == 1


# ---------- through the API ----------
def test_who_may_do_what(ready, monkeypatch, tmp_path):
    looks = []
    monkeypatch.setattr(type(ready.engine.store), "events", lambda self, **k: [])
    monkeypatch.setattr(D, "SETTINGS", tmp_path / "x.json")
    monkeypatch.setattr(D, "CHECKS", [("links", "Links", False, lambda *_: looks.append(1) or time.sleep(.3) or [])])
    monkeypatch.setattr(metrics, "snapshot", lambda ctx: {})
    app = api.create_app(ready.engine, ready.ctx, metrics=None, wizard=None, setup_cli=None, routers=[D],
                         sync=SimpleNamespace(router=lambda *a: __import__("fastapi").APIRouter(), writable=lambda c: (True, ""), peer=None))
    for c, name in ((ready.admin, "admin"), (ready.viewer, "ver"), (ready.anon, None)):
        c.app = c._transport.app = app
        if name:
            assert c.post("/api/login", json={"username": name, "password": "senha-de-teste-1"}).status_code == 200
    posts = [("run", {}), ("ignore", {"id": "x"}), ("auto", {"on": False}), ("why", {"device": "10.0.0.9", "target": "a.example"})]
    for path, body in posts:
        assert ready.viewer.post("/api/diagnosis/" + path, json=body).status_code == 403
        assert ready.anon.post("/api/diagnosis/" + path, json=body, headers={"X-Argos": "1"}).status_code == 401
    assert ready.viewer.get("/api/diagnosis/report").status_code == 403 and ready.viewer.get("/api/diagnosis").status_code == 200
    assert not looks and not D.SETTINGS.exists()
    wrong = [("ignore", {}), ("ignore", {"id": "x" * 501}), ("auto", {"on": "talvez"}), ("why", {"device": "10.0.0.9", "target": "a b"}), ("why", {"device": "10.0.0.9", "target": "a.example", "port": 70000}), ("why", {"redirect": "nada"})]
    for path, body in wrong:
        assert 400 <= ready.admin.post("/api/diagnosis/" + path, json=body).status_code < 500, (path, body)
    threads = [threading.Thread(target=lambda: ready.admin.post("/api/diagnosis/run", json={})) for _ in range(12)]
    [t.start() for t in threads], [t.join() for t in threads]
    assert 1 <= len(looks) <= 3                      # twelve people pressing at once do not make a queue of twelve rounds
    ready.admin.post("/api/diagnosis/auto", json={"on": False})
    assert ready.viewer.get("/api/diagnosis").json()["auto"] is False and ready.admin.get("/api/diagnosis/report").status_code == 200


def test_the_round_after_a_repair_looks_at_everything(monkeypatch):
    """Files are looked at every ten minutes: without this, what was repaired would stay on the screen and be repaired again."""
    import asyncio
    seen, waits = [], []
    fake = SimpleNamespace(soon=False, full_at=time.monotonic())

    def looked(full):
        seen.append(full)
        fake.soon = len(seen) == 2
    fake.look = looked

    async def sleep(s):
        waits.append(s)
        if len(waits) == 5:
            raise asyncio.CancelledError
    monkeypatch.setattr(D, "service", fake)
    monkeypatch.setattr(D.asyncio, "sleep", sleep)
    with pytest.raises(asyncio.CancelledError):
        asyncio.run(D.run(None))
    assert seen == [False, False, True, False] and waits == [20, 60, 10, 60, 60]


# ---------- a look in the middle of something else ----------
class Slow(Quiet):
    """Loads its file into the "kernel" some time after the engine wrote it, as the real modules do."""
    loaded = ""

    def apply(self, cfg, node, changed):
        time.sleep(.004)
        super().apply(cfg, node, changed)
        self.loaded = cfg.system.site_name


def test_a_look_never_sees_half_of_a_change(monkeypatch, tmp_path):
    """Rules and files are looked at without a pause while somebody applies, confirms, undoes, repairs and fails."""
    monkeypatch.setattr(D, "RENDERED", Path("/etc/argos/rendered"))
    monkeypatch.setattr(D, "PROC", tmp_path)
    engine = eng.Engine([Slow(n, []) for n in ("network", "firewall", "dns")], Log(), tmp_path / "root")
    monkeypatch.setattr(D, "RULES", engine.etc / "rendered/firewall.conf")
    engine.apply(config("s0"), "admin", "x")
    wall = engine.modules[1]
    dump = lambda *a, **k: SimpleNamespace(returncode=0, stdout=json.dumps({"nftables": [{"rule": {"chain": "f"}}] * int(wall.loaded[1:] or 0)}).encode())
    monkeypatch.setattr(subprocess, "run", dump)
    x, wrong, stop, looks = D.Diagnosis(engine, Context("a", engine.running_config, engine.store)), [], threading.Event(), [0]

    def watch():
        while not stop.is_set():
            for check in (D.check_rules, D.check_files):
                try:
                    wrong.extend(check(x, engine.running_config(), False))
                except eng.ApplyError:
                    pass
                looks[0] += 1
            time.sleep(.001)
    t = threading.Thread(target=watch)
    t.start()
    try:
        for n in range(1, 21):
            time.sleep(.11)                          # nobody applies without a breath, and the lock is asked for every tenth of a second
            wall.fail["apply"] = int(n % 7 == 0)
            try:
                engine.apply(config(f"s{n % 9}"), "admin", "")
                engine.rollback() if n % 3 == 0 else engine.confirm()
            except eng.ApplyError as e:
                assert e.code == "failed", e
            wall.fail["apply"] = 0
            if n % 5 == 0:
                engine.repair(("firewall",), (str(D.RULES),))
    finally:
        stop.set()
        t.join()
    assert not wrong and looks[0] > 15, (wrong[:2], looks)


def test_the_reference_is_taken_again_after_a_repair(me, monkeypatch, tmp_path):
    """Even a wrong reference costs one repair at most, never the three, the notice and a warning that stays."""
    rules = me.engine.etc / "rendered/firewall.conf"
    monkeypatch.setattr(D, "RULES", str(rules))
    monkeypatch.setattr(D, "PROC", tmp_path)
    monkeypatch.setattr(D, "CHECKS", [("rules", "Regras", False, D.check_rules)])
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: SimpleNamespace(returncode=0, stdout=b'{"nftables": [{"rule": {"chain": "f"}}]}'))
    me.rules = rules.read_text(), {"f": 7}
    me.rounds(20)
    assert not [f for f in me.found if f["kind"] == "rules.changed"] and me.calls.count(("firewall", "apply")) == 1
    assert not me.engine.store.said("Não consegui")


def test_after_a_change_everything_has_to_last_again(me):
    me.now_units["argos-unbound"] = "failed"
    me.rounds()
    me.clock.t -= 10
    me.engine.apply(config("dois"), "admin", "y", confirm=False)
    me.calls.clear()
    me.clock.t += 10
    me.rounds()                                      # 60 s old, but only 10 s since the change
    assert me.applied() == 0
    me.rounds()
    assert me.applied() == 1


def test_a_look_that_crosses_a_change_starts_over(me, monkeypatch):
    seen = []

    def check(x, cfg, probe):
        seen.append(cfg.system.site_name)
        if len(seen) == 1:
            me.clock.t += 1
            me.engine.apply(config("dois"), "admin", "y", confirm=False)
            return [D.finding("dns.silent", "", "error", "t", "", "", "")]
        return []
    monkeypatch.setattr(D, "CHECKS", [("dns", "DNS", False, check)])
    me.look()
    assert seen == ["um", "dois"] and not [f for f in me.found if f["kind"] == "dns.silent"]


def test_nothing_is_told_in_the_middle_of_an_update(me, monkeypatch):
    monkeypatch.setattr(D, "CHECKS", [("dns", "DNS", False, lambda *_: [{**D.finding("dns.silent", "", "error", "DNS mudo", "", "", ""), "news": True}])])
    me.busy = lambda: True
    me.rounds(5)
    assert not me.engine.store.said("DNS mudo")
    me.busy = lambda: False
    me.rounds(5)
    assert len(me.engine.store.said("DNS mudo")) == 1


def test_what_could_not_be_looked_at_was_not_solved(me, monkeypatch):
    broken = [False]
    check = lambda *_: 1 / 0 if broken[0] else [{**D.finding("unit.dns", "", "error", "DNS parou", "", "", ""), "heal": ("dns",)}]
    monkeypatch.setattr(D, "CHECKS", [("units", "Serviços", False, check)])
    me.rounds(2)
    assert me.applied() == 1
    broken[0] = True
    me.rounds(3)
    assert not me.engine.store.said("Corrigido sozinho")


# ---------- a restart does not give new attempts ----------
def reborn(me, down=0):
    """The same firewall after ARGOS started again."""
    me.clock.t += down
    x = D.Diagnosis(me.engine, me.ctx)
    x.busy = lambda: False
    return x


def test_restarting_does_not_start_the_count_again(me, monkeypatch):
    date = SimpleNamespace(add=5e8)
    monkeypatch.setattr(D.time, "time", lambda: me.clock.t + date.add)
    me.now_units["argos-unbound"] = "failed"
    x = me
    for _ in range(55):                              # each repair brings the daemon down
        before = me.applied()
        x.look(full=True)
        me.clock.t += 60
        if me.applied() > before:
            x = reborn(me)
    assert me.applied() == D.TRIES and len(me.engine.store.said("Não consegui")) == 1
    for add in (5e8 - 1e7, 5e8 + 1e7):               # the clock was wrong before, or is wrong now: at most what one hour allows
        date.add, before = add, me.applied()
        x = reborn(me)
        for _ in range(55):
            x.look(full=True)
            me.clock.t += 60
        assert me.applied() - before <= D.TRIES


def test_damaged_memory_of_attempts(me):
    for text in ("", "{", "[]", "null", '{"tries": 1}', '{"tries": {"a": ["x"]}, "recent": [], "told": {}, "gave_up": [], "titles": {}}', '{"tries": {}, "recent": [1], "told": {}, "gave_up": [], "titles": {}}'):
        D.TRIED.write_text(text)
        x = reborn(me)
        assert (x.tries, x.recent, x.told, x.gave_up) == ({}, [], {}, set()), text
        x.look()
    D.TRIED.unlink()
    D.TRIED.mkdir()                                  # it cannot be written: the round goes on
    me.now_units["argos-unbound"] = "failed"
    me.rounds(10)
    assert me.applied() == D.TRIES or me.applied() == 2


# ---------- the diagnosis breaks, ARGOS does not ----------
def boom(*a, **k):
    raise RuntimeError("quebrado de propósito")


PARTS_OF_A_ROUND = [(analysis, "findings"), (api, "services"), (api, "health"), (D, "explain"), (D, "group"), (D, "write_atomic"),
                    *((D.Diagnosis, n) for n in ("settings", "_tell", "_close", "_heal", "busy")), *((D, c[3].__name__) for c in D.CHECKS)]


@pytest.mark.parametrize("where, what", PARTS_OF_A_ROUND, ids=lambda x: x if isinstance(x, str) else "")
def test_each_part_broken_on_purpose(ready, monkeypatch, tmp_path, where, what):
    """Whatever breaks inside the diagnosis, the round ends, the other checks run, and the panel still edits, applies and confirms."""
    monkeypatch.setattr(D, "SETTINGS", tmp_path / "x.json")
    monkeypatch.setattr(metrics, "snapshot", lambda ctx: {})
    monkeypatch.setattr(type(ready.engine.store), "events", lambda self, **k: [])
    ran = []
    fake = lambda key: lambda *_: ran.append(key) or []
    sick = {**D.finding("unit.dns", "", "error", "DNS parou", "", "", ""), "heal": ("dns",), "news": True}
    checks = [(k, l, o, boom if f.__name__ == what else fake(k)) for k, l, o, f in D.CHECKS]
    monkeypatch.setattr(D, "CHECKS", [*checks, ("sick", "Doente", False, lambda *_: [dict(sick)])])
    app = api.create_app(ready.engine, ready.ctx, metrics=metrics, wizard=None, setup_cli=None, routers=[D],
                         sync=SimpleNamespace(router=lambda *a: __import__("fastapi").APIRouter(), writable=lambda c: (True, ""), peer=None))
    ready.admin.app = ready.admin._transport.app = app
    assert ready.admin.post("/api/login", json={"username": "admin", "password": "senha-de-teste-1"}).status_code == 200
    if not what.startswith("check_"):
        monkeypatch.setattr(where, what, boom)
    if what != "settings":
        assert ready.admin.post("/api/diagnosis/run", json={}).status_code == 200
        assert "unit.dns" in [f["kind"] for f in ready.admin.get("/api/diagnosis").json()["items"]]
    else:
        D.service.look(full=True)
    assert len(ran) == len(checks) - what.startswith("check_")
    if what.startswith("check_") or what in ("findings", "health", "services"):
        assert D.service.skipped
    doc = ready.admin.get("/api/config").json()
    doc["config"]["system"]["site_name"] = "Depois da quebra"
    r = ready.admin.post("/api/config/validate", json={"config": doc["config"]})
    assert r.status_code == 200 and r.json()["ok"] and r.json()["warnings"] == [], r.text
    r = ready.admin.post("/api/config/apply", json={"config": doc["config"], "base_revision": doc["revision"], "comment": ""})
    assert r.status_code == 200, r.text
    assert ready.admin.post("/api/config/confirm", json={}).status_code == 200
    assert ready.engine.current()[1].system.site_name == "Depois da quebra"


def test_people_waiting_for_the_answer_do_not_hold_the_panel(ready, monkeypatch, tmp_path):
    """Two hundred presses during a slow round, more than the panel has threads: another screen still opens at once."""
    import asyncio
    import httpx
    monkeypatch.setattr(D, "SETTINGS", tmp_path / "x.json")
    looks = []
    monkeypatch.setattr(D, "CHECKS", [("links", "Links", False, lambda *_: looks.append(1) or time.sleep(1) or [])])
    app = api.create_app(ready.engine, ready.ctx, metrics=None, wizard=None, setup_cli=None, routers=[D],
                         sync=SimpleNamespace(router=lambda *a: __import__("fastapi").APIRouter(), writable=lambda c: (True, ""), peer=None))

    async def go():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url="https://argos", headers={"X-Argos": "1"}, timeout=60) as c:
            assert (await c.post("/api/login", json={"username": "admin", "password": "senha-de-teste-1"})).status_code == 200
            presses = [asyncio.create_task(c.post("/api/diagnosis/run", json={})) for _ in range(200)]
            await asyncio.sleep(.5)
            t = time.monotonic()
            assert (await c.get("/api/config")).status_code == 200
            took = time.monotonic() - t
            assert {r.status_code for r in await asyncio.gather(*presses)} == {200}
            return took
    assert asyncio.run(go()) < .5 and len(looks) <= 3


# ---------- without the diagnosis ----------
def test_argos_opens_without_the_diagnosis(ready, monkeypatch):
    """The part does not even start: the panel opens, edits, applies, and says what is missing."""
    monkeypatch.setattr(metrics, "snapshot", lambda ctx: {})
    monkeypatch.setattr(D, "router", boom)
    monkeypatch.setitem(__import__("sys").modules, "argos.analysis", None)       # and the analysis cannot be imported either
    monkeypatch.delattr(__import__("argos"), "analysis")
    parts = dict(metrics=metrics, wizard=None, setup_cli=None, sync=SimpleNamespace(router=lambda *a: __import__("fastapi").APIRouter(), writable=lambda c: (True, ""), peer=None))
    app = api.create_app(ready.engine, ready.ctx, routers=[D], **parts)
    ready.admin.app = ready.admin._transport.app = app
    assert ready.admin.post("/api/login", json={"username": "admin", "password": "senha-de-teste-1"}).status_code == 200
    assert any("Autodiagnóstico não carregou" in w for w in api.health(ready.engine, ready.ctx, {})[0])
    assert any(s == "diagnostico" and level == "error" for level, s, *_ in ready.engine.store.log)
    assert ready.admin.get("/api/diagnosis").status_code == 404
    doc = ready.admin.get("/api/config").json()
    doc["config"]["system"]["site_name"] = "Sem ele"
    r = ready.admin.post("/api/config/validate", json={"config": doc["config"]})
    assert r.json() == {"ok": True, "errors": [], "warnings": []}
    assert ready.admin.post("/api/config/apply", json={"config": doc["config"], "base_revision": doc["revision"], "comment": ""}).status_code == 200
    assert ready.admin.post("/api/config/confirm", json={}).status_code == 200
    with pytest.raises(RuntimeError):                # any other part is not an extra
        api.create_app(ready.engine, ready.ctx, routers=[SimpleNamespace(__name__="argos.updater", router=boom)], **parts)


@pytest.mark.parametrize("what", ["argos.diagnosis", "argos.analysis"])
def test_the_daemon_starts_without_the_diagnosis(monkeypatch, tmp_path, what):
    """The real daemon(), with the file of the part damaged as a bad disk or a cut update leaves it."""
    import asyncio
    import sys
    from argos import __main__ as main, contracts, sync
    seen = {}
    monkeypatch.setitem(sys.modules, "argos.diagnosis", None) if what == "argos.diagnosis" else monkeypatch.delitem(sys.modules, "argos.diagnosis")
    monkeypatch.setitem(sys.modules, what, None)
    monkeypatch.delattr(__import__("argos"), what.partition(".")[2])

    class Stop(Exception):
        pass

    def app(engine, ctx, *, routers, **k):
        seen.update(ctx=ctx, names=[p.__name__ for p in routers])
        raise Stop
    monkeypatch.setattr(contracts, "VAR", tmp_path)
    monkeypatch.setattr(main, "Engine", lambda modules, store: SimpleNamespace(node="a", running_config=lambda: None, store=store, modules=modules, etc=tmp_path))
    monkeypatch.setattr(main, "load_modules", lambda: [])
    monkeypatch.setattr(api, "create_app", app)
    with pytest.raises(Stop):
        asyncio.run(main.daemon())
    assert seen["ctx"].state["diagnosis_off"] and seen["names"] == ["argos.packages", "argos.updater", "argos.pfsense"]


def test_the_configuration_in_force_is_read_once(ready, monkeypatch):
    read = []
    real = analysis.findings
    monkeypatch.setattr(analysis, "findings", lambda cfg, node: read.append(cfg.system.site_name) or real(cfg, node))
    doc = ready.admin.get("/api/config").json()["config"]
    here = doc["system"]["site_name"]
    for n in range(5):
        doc["system"]["site_name"] = f"edição {n}"
        assert ready.admin.post("/api/config/validate", json={"config": doc}).json()["ok"]
    assert read.count(here) == 1 and len(read) == 6
