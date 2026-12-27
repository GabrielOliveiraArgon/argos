"""Generated files, the treatment of downloaded rules and the steps that change the system. Suricata itself is not here:
nothing below proves that it accepts the configuration. The nft test runs in a private network namespace (`unshare -rn`)."""
import asyncio
import io
import json
import socket
import subprocess
import sys
import tarfile
import time
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from argos.model import Config  # noqa: E402
from argos.modules import ids  # noqa: E402

URL = "https://rules.example.org/emerging.rules.tar.gz"
CLASSES = """# comment
config classification: trojan-activity,A Network Trojan was detected, 1
config classification: policy-violation,Potential Corporate Privacy Violation,1
config classification: misc-activity,Misc activity,3
"""


def rule(sid, more="classtype:trojan-activity;", action="alert", proto="tcp", msg="ET TEST"):
    return f'{action} {proto} $HOME_NET any -> $EXTERNAL_NET any (msg:"{msg}"; content:"a|3b|; lua:x\\"y"; {more} sid:{sid}; rev:1;)'


def config(packages=("ids",), **x):
    return Config.parse_obj({
        "interfaces": [dict(id="w0", device="eth0", role="wan", mode="dhcp"),
                       dict(id="w1", device="eth1", role="wan", mode="dhcp", enabled=False),
                       dict(id="lan", device="eth2", role="lan", addresses={"a": ["203.0.113.1/24"], "b": ["203.0.113.2/24"]})],
        "dns": {"policies": [dict(id="default", name="Todos")]}, "packages": list(packages), "ids": {"rule_urls": [URL], **x}})


def archive(files):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w:gz") as t:
        for name, text in files.items():
            m = tarfile.TarInfo(name)
            m.size = len(text.encode())
            t.addfile(m, io.BytesIO(text.encode()))
    return out.getvalue()


GOOD = archive({"rules/a.rules": "\n".join([
    rule(1), rule(2, "classtype:misc-activity;"), rule(3, "classtype:policy-violation;"),
    rule(4, "flowbits:set,x; flowbits:noalert; classtype:trojan-activity;"), "#" + rule(5), rule(6, action="pass"),
    rule(7, "lua:evil.lua;"), rule(8, proto="modbus"), rule(9, "priority:2;"), rule(1, msg="again")]),
    "rules/classification.config": CLASSES, "../../etc/passwd": "x"})


class Store:
    def __init__(self):
        self.rows = []

    def event(self, level, source, message, data=None):
        self.rows.append((level, source, message, data))


@pytest.fixture
def lab(tmp_path, monkeypatch):
    """The module with a fake system: .calls lists the commands, .active and .table are its state."""
    s = SimpleNamespace(calls=[], active=False, table=False, body=GOOD, code=200, fetched=0, final=URL, store=Store())

    def run(*args, timeout=60):
        s.calls.append(args)
        code = 0
        if args[:2] == ("systemctl", "is-active"):
            code = 0 if s.active else 3
        elif args[0] == "systemctl":
            s.active = args[1] != "stop"
        elif args[:2] == ("nft", "list"):
            code = 0 if s.table else 1
        elif args[:2] == ("nft", "-f"):
            s.table = True
        elif args[:2] == ("nft", "delete"):
            s.table = False
        return subprocess.CompletedProcess(args, code, "", "")

    class Stream:
        def __init__(self, method, url, **_):
            s.fetched += 1

        def __enter__(self):
            if isinstance(s.body, Exception):
                raise s.body
            return SimpleNamespace(url=httpx.URL(s.final), status_code=s.code, iter_raw=lambda: iter([s.body]))

        def __exit__(self, *_):
            return False
    monkeypatch.setattr(ids, "run", run)
    monkeypatch.setattr(ids, "ready", lambda: True)
    monkeypatch.setattr(ids, "DIR", tmp_path / "ids")
    monkeypatch.setattr(ids, "CLASSES", tmp_path / "none")
    monkeypatch.setattr(ids, "QUEUES", tmp_path / "queues")
    monkeypatch.setattr(ids, "SOCKET", tmp_path / "ids.sock")
    monkeypatch.setattr(ids.httpx, "stream", Stream)
    s.module, s.ctx = ids.IdsModule(), SimpleNamespace(store=s.store)
    s.verbs = lambda: [c[1] for c in s.calls if c[0] == "systemctl" and c[1] != "is-active"]
    s.rules = lambda: (tmp_path / "ids" / ids.RULES).read_text().splitlines()
    s.queues = lambda *waiting: (tmp_path / "queues").write_text("".join(f"{40 + n:5} 99 {w:5} 2 65535 0 0 7  1\n" for n, w in enumerate(waiting)))
    return s


def actions(lines):
    return {int(l.rpartition("sid:")[2].split(";")[0]): l.split()[0] for l in lines}


# ---------- generated files ----------
def test_nothing_without_package_program_or_interface(monkeypatch):
    monkeypatch.setattr(ids, "ready", lambda: True)
    assert ids.IdsModule().render(config(packages=()), "a") == []
    assert ids.IdsModule().render(config(interfaces=["w1"]), "a") == []
    monkeypatch.setattr(ids, "ready", lambda: False)
    assert ids.IdsModule().render(config(), "a") == []


def test_off_in_a_small_machine_and_the_panel_says_why(monkeypatch):
    monkeypatch.setattr(ids, "ready", lambda: True)
    m = ids.IdsModule()
    m.cfg = config()
    monkeypatch.setattr(ids, "memory_mb", lambda: 967)
    assert m.render(config(), "a") == [] and "2 GB" in m.status()["warnings"][0] and len(m.status()["warnings"]) == 1
    monkeypatch.setattr(ids, "memory_mb", lambda: 1973)
    assert m.render(config(), "a")


def test_files(monkeypatch):
    monkeypatch.setattr(ids, "ready", lambda: True)
    m = ids.IdsModule()
    out = {f.path: f.content for f in m.render(config(), "a")}
    assert out == {f.path: f.content for f in m.render(config(mode="block"), "b")}       # same on both nodes and in both modes
    nft, yaml = out[ids.NFT], out[ids.YAML]
    assert '"eth0"' in nft and "eth1" not in nft and nft.count("queue flags bypass") == 2
    assert '"eth2"' in ids.nft_text(config(interfaces=["lan"]))
    assert "203.0.113.0/24" in yaml and "\t" not in yaml
    for line in yaml.splitlines():                   # whatever goes wrong inside Suricata, traffic goes on
        if "policy:" in line:
            assert line.endswith(": ignore")
    assert 'fail-open: "yes"' in yaml
    assert yaml.count("memcap:") == yaml.count("memcap-policy:") == 4


def test_queue_numbers_are_the_same_in_the_unit():
    unit = (Path(__file__).parent.parent / "packaging/units" / ids.UNIT).read_text()
    assert " ".join(f"-q {q}" for q in ids.QUEUE) in unit


def test_nft_accepts_the_queue():
    r = subprocess.run(["unshare", "-rn", "nft", "-c", "-f", "-"], input=ids.nft_text(config()), capture_output=True, text=True)
    if "unshare" in r.stderr:
        pytest.skip("no private network namespace here")
    assert r.returncode == 0, r.stderr


@pytest.mark.parametrize("urls", [[], ["http://rules.example.org/x.rules"]])
def test_rules_only_by_https(monkeypatch, urls):
    monkeypatch.setattr(ids, "ready", lambda: True)
    with pytest.raises(ValueError):
        ids.IdsModule().render(config(rule_urls=urls), "a")


# ---------- rules ----------
def test_rules_taken_and_refused():
    kept = [l.split(" ", 3) for l in ids.unpack(io.BytesIO(GOOD), {})]
    assert [(int(s), int(p), d) for s, p, d, _ in kept] == [(1, 1, "1"), (2, 3, "1"), (3, 1, "0"), (4, 1, "0"), (9, 2, "1"), (1, 1, "1")]


@pytest.mark.parametrize("bad", [
    rule(10, 'dataset:set,x,type string,save /etc/x;'), rule(10, "filestore;"), rule(10, "LUA:x;"), rule(10, 'replace:"x";'), rule(0),
    rule("1x"), rule(1 << 32), rule(10).replace("ET TEST", "a\x07b"), rule(10, 'content:"open'), "alert tcp", "", "include /etc/passwd",
    "config " + rule(10)])
def test_rule_refused(bad):
    assert ids.parse_rule(bad, {}) == (0, "")


def test_archive_limits(monkeypatch):
    with pytest.raises(ValueError):
        list(ids.unpack(io.BytesIO(GOOD[:200]), {}))
    with pytest.raises(ValueError):
        list(ids.unpack(io.BytesIO(b"<html>login</html>"), {}))
    monkeypatch.setattr(ids, "MAX_UNPACKED", 100)
    with pytest.raises(ValueError):
        list(ids.unpack(io.BytesIO(GOOD), {}))


def test_detect_never_drops_and_block_drops_only_attacks(lab):
    lab.module.refresh(config())
    assert set(actions(ids.build(config())[0]).values()) == {"alert"}
    rules, n = ids.build(config(mode="block"))
    assert actions(rules) == {1: "drop", 2: "alert", 3: "alert", 4: "alert", 9: "alert"} and n == 1 and len(rules) == 5
    assert actions(ids.build(config(mode="block", block_severity=3))[0]) == {1: "drop", 2: "drop", 3: "alert", 4: "alert", 9: "drop"}
    assert 1 not in actions(ids.build(config(mode="block", disabled_sids=[1]))[0])


def test_hints_never_block():
    assert ids.parse_rule(rule(1, "priority:1;", msg="ET HUNTING odd name"), {})[1].startswith("1 1 0 ")
    assert ids.parse_rule(rule(1, "priority:1;", msg="ET MALWARE ET INFO x"), {})[1].startswith("1 1 1 ")


# ---------- steps ----------
def test_life(lab):
    m, cfg = lab.module, config()
    m.apply(cfg, "a", [ids.YAML, ids.NFT])
    assert lab.table and not lab.active                          # no rules yet: nothing to start
    m._pass()
    assert lab.verbs() == ["start"] and m.state == "starting" and m.status()["rules"] == 5
    m._pass()
    m.apply(cfg, "a", [])
    assert lab.verbs() == ["start"] and lab.fetched == 1          # nothing to do, nothing done
    m.apply(config(mode="block"), "a", [])
    assert lab.verbs() == ["start", "reload"] and actions(lab.rules())[1] == "drop"
    m.apply(config(mode="block", disabled_sids=[1]), "a", [])
    assert lab.verbs()[2:] == ["reload"] and 1 not in actions(lab.rules())
    m.apply(config(mode="block", disabled_sids=[1]), "a", [ids.YAML])
    assert lab.verbs()[3:] == ["restart"]
    lab.table = False                                             # someone took the table away
    m._pass()
    assert lab.table
    m.apply(config(packages=()), "a", [ids.YAML, ids.NFT])
    assert not lab.active and not lab.table and m.status()["state"] == "off" and not m.status()["warnings"]
    m.unload()


def test_daemon_restart_leaves_suricata_alone(lab):
    lab.module.apply(config(), "a", [])
    lab.module._pass()
    lab.calls.clear()
    again = ids.IdsModule()
    again.apply(config(), "a", [])
    assert lab.verbs() == [] and again.rules == 5


def test_says_when_protection_falls_and_returns(lab):
    m = lab.module
    m.apply(config(), "a", [])
    m._pass()
    lab.queues(0, 0, 0, 0)
    assert m._pass() == [] and m.state == "on" and m.status()["warnings"] == []
    lab.queues()
    lab.active = False                                            # it died, and is started again
    assert [l for l, _ in m._pass()] == ["error"] and m.state == "down" and m.status()["warnings"]
    assert m._pass() == []                                        # said once
    lab.queues(0, 0, 0)                                           # one queue without a listener is not protection
    assert m._pass() == [] and m.state == "down"
    lab.queues(0, 0, 0, 0)
    assert [l for l, _ in m._pass()] == ["info"]
    lab.queues(0, 4000, 0, 0)
    assert [l for l, _ in m._pass()] == ["warn"] and m.state == "overloaded"
    m.apply(config(), "a", [ids.YAML])                            # a restart we asked for is not a fall
    lab.queues()
    assert m._pass() == [] and m.state == "starting"


def test_a_frozen_one_is_killed_and_a_slow_one_is_not(lab):
    m = lab.module
    m.apply(config(), "a", [])

    def seconds(*rows):                                           # (waiting, number of the last packet)
        out = []
        for waiting, last in rows:
            ids.QUEUES.write_text(f"   40 99 {waiting} 2 65535 0 0 {last}  1\n")
            out.append(m._unfreeze())
        return out
    assert not any(seconds(*[(0, 7)] * 9))                        # nothing to do
    assert not any(seconds(*[(900, 1000 + n) for n in range(9)]))  # busy, one packet at a time
    assert seconds((1, 2000), (5, 2004), (9, 2008), (9, 2008), (9, 2008)) == [False, False, False, True, False]
    assert ("systemctl", "kill", "--signal=KILL", ids.UNIT) in lab.calls


def test_changing_the_source_is_not_a_fall(lab):
    m = lab.module
    m.apply(config(), "a", [])
    m._pass()
    lab.queues(0, 0, 0, 0)
    m._pass()
    new = config(rule_urls=["https://other.example.org/x"])
    m.apply(new, "a", [])                                         # stopped until the new rules arrive
    assert not lab.active and m.state == "waiting"
    lab.queues()
    assert m._pass() == [] and lab.active and m.state == "starting"


def test_never_started(lab):
    m = lab.module
    m.apply(config(), "a", [])
    m._pass()
    m.started -= ids.START_S
    assert [l for l, _ in m._pass()] == ["error"] and m.state == "down"


def test_failed_download_keeps_the_copy(lab):
    m, cfg = lab.module, config()
    assert m.refresh(cfg) == [] and m.refresh(cfg) == [] and lab.fetched == 1
    before = list(ids.build(cfg)[0])
    for lab.body, lab.code, lab.final in ((b"", 200, URL), (GOOD, 429, URL), (httpx.ConnectError("x"), 200, URL),
                                          (GOOD, 200, "http://rules.example.org/x")):
        assert [l for l, _ in m.refresh(cfg, force=True)] == ["warn"]
        assert ids.build(cfg)[0] == before
    fetched = lab.fetched
    assert m.refresh(cfg) == [] and lab.fetched == fetched         # waits before trying again
    m.apply(cfg, "a", [])
    assert any("não foram atualizadas" in w for w in m.status()["warnings"])
    m.refresh(config(rule_urls=["https://other.example.org/x"]))
    assert not list(ids.DIR.glob("[0-9a-f]*.txt"))                 # the copy of a source no longer used goes away


# ---------- alerts ----------
def alert(sid=1, src="198.51.100.9", action="allowed", **x):
    return json.dumps({"event_type": "alert", "src_ip": src, "dest_ip": "192.0.2.1", "dest_port": 443, "proto": "TCP",
                       "alert": {"action": action, "signature_id": sid, "signature": "ET \nTEST", "severity": 1}, **x}).encode()


def test_alerts_are_counted_and_not_repeated(lab):
    m = lab.module
    for raw in (alert(), alert(), alert(action="blocked", src="198.51.100.10"), alert(2), alert(event_type="stats")):
        m.heard(raw, lab.store)
    assert m.alerts[1]["count"] == 3 and m.alerts[1]["blocked"] == 1
    assert [r[2].split(":")[0] for r in lab.store.rows] == ["Detectado", "Bloqueado", "Detectado"]
    assert all("\n" not in r[2] for r in lab.store.rows)


def test_the_first_block_is_logged_even_after_a_detection(lab):
    for action in ("allowed", "allowed", "blocked", "blocked"):    # the mode changed in between
        lab.module.heard(alert(action=action), lab.store)
    assert [r[2].split(":")[0] for r in lab.store.rows] == ["Detectado", "Bloqueado"]


def test_flood_is_bounded(lab, monkeypatch):
    monkeypatch.setattr(ids, "MAX_SEEN", 5)
    for n in range(20):
        lab.module.heard(alert(n + 1, f"198.51.100.{n}"), lab.store)
    assert len(lab.module.alerts) == 5 == len(lab.store.rows)


def test_run_listens_and_survives_rubbish(lab):
    async def scene():
        task = asyncio.create_task(lab.module.run(lab.ctx))
        while not ids.SOCKET.exists():
            await asyncio.sleep(0.01)
        await asyncio.sleep(0.05)
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as s:
            for raw in (b"\xff", b"[]", b'{"event_type":"alert"}', alert(src="1.2.3.4%x"), alert(7)):
                s.sendto(raw, str(ids.SOCKET))
        end = time.monotonic() + 3
        while not lab.store.rows and time.monotonic() < end:
            await asyncio.sleep(0.01)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
    asyncio.run(scene())
    assert [r[3]["sid"] for r in lab.store.rows] == [7] and not ids.SOCKET.exists()


def test_routes(lab):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    app = FastAPI()

    @app.middleware("http")
    async def who(request, call_next):
        request.scope["argos_user"] = ("ana", "admin")
        return await call_next(request)
    app.include_router(lab.module.router(None, lab.ctx), prefix="/api/ids")
    c = TestClient(app)
    off = c.get("/api/ids/status").json()
    assert off["state"] == "off" and c.post("/api/ids/update").status_code == 409
    lab.module.apply(config(), "a", [])
    assert c.post("/api/ids/update").status_code == 200 and lab.store.rows[-1][1] == "audit"
    lab.module._pass()
    assert lab.fetched == 1 and c.post("/api/ids/update").status_code == 409     # just fetched
    lab.module.heard(alert(3), lab.store)
    assert [a["sid"] for a in c.get("/api/ids/alerts").json()] == [3]
    now = c.get("/api/ids/status").json()
    assert now == lab.module.status() and now.keys() == off.keys() and now["mode"] == "detect"
