import json
import time
from types import SimpleNamespace
from typing import get_args

import pytest
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient

from argos import packages as pk, sync, updater
from argos.contracts import Context
from argos.engine import ApplyError
from argos.model import Config, PackageId


REAL_INSTALL, REAL_READY = pk.apt_install, pk.ready


class Engine:
    def __init__(self, *wanted):
        self.cfg, self.rev, self.started, self.waiting, self.refuse = Config(packages=wanted), 1, 0, None, []

    def current(self):
        return self.rev, self.cfg, "sha"

    def pending(self):
        return self.waiting

    def start(self):
        self.started += 1

    def apply(self, cfg, user, comment, confirm, base):
        assert (confirm, base) == (False, self.rev)
        if self.refuse:
            raise ApplyError([{"path": "", "message": "não"}], self.refuse.pop(0))
        self.cfg, self.rev = cfg, self.rev + 1


@pytest.fixture
def s(monkeypatch, tmp_path):
    monkeypatch.setattr(pk, "SOURCE", tmp_path / "argos-backports.list")
    s = SimpleNamespace(have=set(), log=[], apt=[], fail=False, role=(True, ""))

    def install(id_):
        s.apt.append(id_)
        if s.fail:
            raise RuntimeError("sem internet")
        s.have.add(id_)
    monkeypatch.setattr(pk, "ready", lambda i: i in s.have or not pk.CATALOG[i]["debs"])
    monkeypatch.setattr(pk, "apt_install", install)
    monkeypatch.setattr(pk, "busy", lambda: False)
    monkeypatch.setattr(updater, "busy", lambda: False)
    monkeypatch.setattr(sync, "writable", lambda ctx: s.role)
    monkeypatch.setattr(pk.time, "sleep", lambda _: None)
    s.store = SimpleNamespace(event=lambda *a: s.log.append(a))

    def client(engine):
        s.engine = engine
        app = FastAPI()

        @app.middleware("http")
        async def user(request: Request, call_next):
            request.scope["argos_user"] = ("maria", "admin")
            return await call_next(request)
        app.include_router(pk.router(engine, Context("a", lambda: engine.cfg, s.store)))
        return TestClient(app)
    s.client = client
    return s


def finished(c, r):
    assert r.status_code == 200, r.text
    end = time.monotonic() + 5
    while (job := c.get(f"/api/packages/jobs/{r.json()['id']}").json())["state"] == "running":
        assert time.monotonic() < end
    return job


def test_catalog_matches_the_model():
    assert list(pk.CATALOG) == list(get_args(PackageId))
    for p in pk.CATALOG.values():
        assert set(p) - {"backports", "at_least", "unavailable"} == {"id", "name", "description", "debs", "units", "memory_mb"}
        assert not any(u.startswith("argos") for u in p["units"])


def test_install_and_remove_keep_the_settings(s):
    c = s.client(Engine())
    s.engine.cfg = Config(services={"snmp_clients": ["10.0.0.9"]})
    assert finished(c, c.post("/api/packages/snmp/install"))["state"] == "done"
    assert s.apt == ["snmp"] and s.engine.cfg.packages == ["snmp"]
    row = next(p for p in c.get("/api/packages").json() if p["id"] == "snmp")
    assert row["installed"] and row["ready"] and row["job"] is None
    assert finished(c, c.post("/api/packages/snmp/remove"))["state"] == "done"
    assert s.engine.cfg.packages == [] and s.engine.cfg.services.snmp_clients == ["10.0.0.9"]
    assert [(e[1], e[2].split()[-1]) for e in s.log] == [("audit", "maria")] * 2


def test_failed_apt_changes_nothing(s):
    c = s.client(Engine())
    s.fail = True
    job = finished(c, c.post("/api/packages/frr/install"))
    assert (job["state"], job["error"]) == ("failed", "sem internet") and s.engine.rev == 1
    assert s.log[0][:2] == ("error", "audit") and "maria" in s.log[0][2]
    s.fail = False                                   # and the next try is not locked out
    assert finished(c, c.post("/api/packages/frr/install"))["state"] == "done"


def test_waits_for_another_change_but_not_for_an_invalid_one(s):
    c = s.client(Engine())
    s.engine.refuse = ["pending", "stale"]
    assert finished(c, c.post("/api/packages/lldp/install"))["state"] == "done"
    s.engine.refuse = ["invalid"]
    assert finished(c, c.post("/api/packages/qos/install"))["state"] == "failed"


def test_refusals(s, monkeypatch):
    c = s.client(Engine())
    assert c.post("/api/packages/nmap/install").status_code == 404
    assert c.get("/api/packages/jobs/x").status_code == 404
    s.role = (False, "este é o reserva")
    assert c.post("/api/packages/qos/install").status_code == 409
    s.role = (True, "")
    monkeypatch.setattr(updater, "busy", lambda: True)
    assert c.post("/api/packages/qos/install").status_code == 409


def test_peer_catches_up_and_loads_again(s):
    s.client(Engine("snmp", "qos"))
    pk.service.reconcile()
    assert s.apt == ["snmp"] and s.engine.started == 1
    pk.service.reconcile()
    assert s.apt == ["snmp"] and s.engine.started == 1


def test_peer_without_internet_reports_once_and_retries_later(s):
    s.client(Engine("snmp"))
    s.fail = True
    for _ in range(3):
        pk.service.reconcile()
    assert s.apt == ["snmp"] and len(s.log) == 1 and s.log[0][1] == "packages" and s.engine.started == 0
    pk.service._retry.clear()
    s.fail = False
    pk.service.reconcile()
    assert s.engine.started == 1 and not pk.service.failed


def test_nothing_happens_while_a_change_waits(s):
    s.client(Engine("snmp"))
    s.engine.waiting = {"revision": 2}
    pk.service.reconcile()
    assert s.apt == []


def test_ready_reads_dpkg(monkeypatch, tmp_path):
    out = "installed snmpd 5.9.4-2\nconfig-files haproxy 3.0.1-1\nnot-installed lldpd \n"
    monkeypatch.setattr(pk, "DPKG", tmp_path / "status")
    assert not pk.ready("snmp") and pk.ready("portal")                   # no dpkg here at all
    pk.DPKG.write_text("1")
    monkeypatch.setattr(pk.subprocess, "run", lambda *a, **k: SimpleNamespace(stdout=out))
    pk._installed.cache_clear()
    assert pk.ready("snmp") and not pk.ready("haproxy") and not pk.ready("lldp")
    pk._installed.cache_clear()


@pytest.mark.parametrize("version, ok", [("1:7.0.10-1+deb13u4", False), ("1:8.0.8-1~bpo13+2", True), ("1:10.0.0-1", True), ("8.0.1", True)])
def test_an_old_suricata_counts_as_missing(monkeypatch, tmp_path, version, ok):
    monkeypatch.setattr(pk, "DPKG", tmp_path / "status")
    pk.DPKG.write_text("1")
    monkeypatch.setattr(pk.subprocess, "run", lambda *a, **k: SimpleNamespace(stdout=f"installed suricata {version}\n"))
    pk._installed.cache_clear()
    assert pk.ready("ids") == ok
    pk._installed.cache_clear()


def test_debian_units_are_masked_before_apt(monkeypatch):
    calls = []
    monkeypatch.setattr(pk.subprocess, "run", lambda cmd, **k: calls.append(cmd))
    pk._inside_unit("mdns")
    assert calls[0] == ["systemctl", "mask", "--now", "avahi-daemon.service", "avahi-daemon.socket"]
    assert calls[-1][-3:] == ["install", "--", "avahi-daemon"] and "--no-remove" in calls[-1]


def test_intrusion_detection_is_refused_in_a_small_machine(s, monkeypatch):
    monkeypatch.setattr(pk, "memory_mb", lambda: 967)
    c = s.client(Engine())
    r = c.post("/api/packages/ids/install")
    assert r.status_code == 409 and "2 GB" in r.json()["detail"] and not s.apt
    assert finished(c, c.post("/api/packages/snmp/install"))["state"] == "done"


@pytest.fixture
def unavailable(monkeypatch):
    monkeypatch.setitem(pk.CATALOG, "ids", {**pk.CATALOG["ids"], "unavailable": "sem correções de segurança"})


def test_unavailable_package_is_never_installed(s, unavailable, monkeypatch):
    calls = []
    monkeypatch.setattr(pk, "apt_install", REAL_INSTALL)
    monkeypatch.setattr(pk, "ready", REAL_READY)
    monkeypatch.setattr(pk, "missing", lambda i: [])                     # even with its Debian packages already here
    monkeypatch.setattr(pk.subprocess, "run", lambda cmd, **k: calls.append(cmd))
    c = s.client(Engine("ids"))                                          # from a restored backup
    r = c.post("/api/packages/ids/install")
    assert r.status_code == 409 and "correções de segurança" in r.json()["detail"]
    assert not pk.ready("ids") and not pk.needs_backports(["ids"])
    with pytest.raises(RuntimeError, match="correções de segurança"):
        pk.apt_install("ids")
    assert calls == []
    row = next(p for p in c.get("/api/packages").json() if p["id"] == "ids")
    assert row["unavailable"] and row["installed"] and not row["ready"]


def test_unavailable_package_in_the_document_reports_once_and_can_be_removed(s, unavailable, monkeypatch):
    c = s.client(Engine("ids"))
    monkeypatch.setattr(pk, "apt_install", REAL_INSTALL)
    pk.service.reconcile()
    pk.service.reconcile()
    assert len(s.log) == 1 and "correções de segurança" in pk.service.failed["ids"] and not pk.SOURCE.exists()
    assert finished(c, c.post("/api/packages/ids/remove"))["state"] == "done" and s.engine.cfg.packages == []


def test_only_the_marked_packages_come_from_backports(monkeypatch, tmp_path):
    calls = []
    monkeypatch.setattr(pk, "SOURCE", tmp_path / "x.list")
    monkeypatch.setattr(pk.subprocess, "run", lambda cmd, **k: calls.append((cmd, pk.SOURCE.exists())))
    pk._inside_unit("ids")
    cmd, enabled = calls[-1]
    assert enabled and "-t" not in cmd
    assert cmd[cmd.index("--") + 1:] == ["suricata/trixie-backports"]
    assert pk.SOURCE.read_text() == "deb http://deb.debian.org/debian trixie-backports main\n"
    assert [i for i in pk.CATALOG if pk.needs_backports([i])] == ["ids"]


def test_backports_stay_only_while_a_package_needs_them(s, monkeypatch):
    c = s.client(Engine("snmp"))
    pk.service.reconcile()
    assert not pk.SOURCE.exists()
    assert finished(c, c.post("/api/packages/ids/install"))["state"] == "done"
    pk.service.reconcile()                           # also when suricata was already here and apt had nothing to do
    assert pk.SOURCE.exists()
    c.post("/api/packages/ids/remove")
    while pk.service._one.locked():
        time.sleep(.01)
    s.engine.waiting = {"revision": 2}
    pk.service.reconcile()
    assert pk.SOURCE.exists()                        # that change may still be undone
    s.engine.waiting = None
    monkeypatch.setattr(pk, "busy", lambda: True)
    pk.service.reconcile()
    assert pk.SOURCE.exists()                        # apt is using it
    monkeypatch.setattr(pk, "busy", lambda: False)
    pk.service.reconcile()
    assert not pk.SOURCE.exists()
