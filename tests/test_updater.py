"""Real signatures and a real release.sh with throwaway keys; systemd and GitHub are fakes."""
import base64
import datetime
import json
import os
import re
import shutil
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from argos import updater as up
from argos.contracts import Context
from argos.model import Config

REPO = Path(__file__).parent.parent
OLD, NEW = "0.1.0", "0.2.0"
INSTALLER = """#!/bin/bash
# stands in for the real one: puts itself in releases/ and moves the link
set -e
[ ! -e "$OPT/fail_before" ] || { echo "Erro: sem internet"; exit 1; }
mkdir -p "$OPT/releases/VERSION"; cp -r "$2/argos" "$OPT/releases/VERSION/"
ln -sfn releases/VERSION "$OPT/current"
echo new >"$OPT/../argos-x.service"
[ ! -e "$OPT/fail_after" ] || { echo 2 >"$OPT/pid"; echo "Erro: o painel nao respondeu"; exit 1; }
"""


def sh(*cmd, cwd=None, **env):
    r = subprocess.run([str(c) for c in cmd], cwd=cwd, env={**os.environ, **env}, capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr
    return r.stdout


@pytest.fixture(scope="session")
def releases(tmp_path_factory):
    """build(version) -> (tar, sig), made by packaging/release.sh from a small repository."""
    top = tmp_path_factory.mktemp("releases")
    repo, key = top / "repo", top / "keys" / "release_key"
    for d in ("argos", "packaging/update"):
        (repo / d).mkdir(parents=True)
    shutil.copy(REPO / "packaging/release.sh", repo / "packaging/")
    shutil.copy(REPO / "packaging/update/allowed_signers", repo / "packaging/update/")
    (repo / "argos/__main__.py").write_text("")
    key.parent.mkdir()
    sh("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key)
    signers = repo / "packaging/update/allowed_signers"
    signers.write_text(signers.read_text() + f'argos namespaces="argos-release" {key.with_suffix(".pub").read_text()}')
    sh("git", "init", "-qb", "main", cwd=repo)

    def build(version):
        out = top / version
        if not out.exists():
            out.mkdir()
            (repo / "argos/__init__.py").write_text(f'"""x"""\n__version__ = "{version}"\n')
            (repo / "install.sh").write_text(INSTALLER.replace("VERSION", version))
            sh("git", "add", "-A", cwd=repo)
            sh("git", "-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-qm", version, cwd=repo)
            sh("bash", repo / "packaging/release.sh", "build", version, out, ARGOS_RELEASE_KEY=str(key))
        return out / f"argos-{version}.tar.gz", out / f"argos-{version}.tar.gz.sig"
    return SimpleNamespace(build=build, signers=signers, key=key, repo=repo)


REAL_PLACED = up.PLACED


class Store:
    def __init__(self):
        self.log, self.audit = [], []

    def event(self, level, source, message, data=None):
        self.log.append((level, message))
        if source == "audit":
            self.audit.append(message)


@pytest.fixture
def box(tmp_path, monkeypatch, releases):
    """One machine on version 0.1.0."""
    fs = tmp_path
    for name, path in dict(FS=fs, OPT=fs / "opt", DIR=fs / "var/update", VAR=fs / "var", ETC=fs / "etc", SYSTEM=fs / "systemd",
                           ALIVE=fs / "alive", REQUEST=fs / "request", RELEASED=fs / "released").items():
        monkeypatch.setattr(up, name, path)
    for d in ("opt/releases/0.1.0/argos", "var/update", "etc", "systemd"):
        (fs / d).mkdir(parents=True)
    (fs / "opt/releases/0.1.0/argos/__main__.py").write_text("")
    (fs / "opt/current").symlink_to("releases/0.1.0")
    (fs / "argos-x.service").write_text("old\n")
    (fs / "etc/config.json").write_text(json.dumps({"revision": 7, "config": {"schema_version": 1}}))
    monkeypatch.setattr(up, "PLACED", ("argos*.service",))
    monkeypatch.setattr(up, "__version__", OLD)
    monkeypatch.setattr(up.newer, "__defaults__", (OLD,))     # whatever version this tree is
    monkeypatch.setattr(up, "SIGNERS", releases.signers)
    monkeypatch.setattr(up, "TRIAL_S", .2)
    monkeypatch.setattr(up, "STEADY_S", 0)
    monkeypatch.setattr(up.time, "sleep", lambda s: None)
    monkeypatch.setattr(up.packages, "busy", lambda: False)
    monkeypatch.setenv("OPT", str(fs / "opt"))
    b = SimpleNamespace(fs=fs, calls=[], sound=True, sound_calls=0)

    def ctl(*args):
        b.calls.append(args)
        pid = (fs / "opt/pid").read_text() if (fs / "opt/pid").exists() else "1"
        return SimpleNamespace(returncode=0, stderr="", stdout=pid if args[0] == "show" else "active")

    def sound(version, before):
        b.sound_calls += 1
        return b.sound
    monkeypatch.setattr(up, "ctl", ctl)
    monkeypatch.setattr(up, "sound", sound)
    b.put = lambda v: [shutil.copy(p, up.DIR) for p in releases.build(v)]
    b.link = lambda: os.readlink(fs / "opt/current")
    return b


# ---------- versions and signatures ----------
def test_order_of_versions():
    assert up.newer("0.10.0", "0.9.9") and up.newer("1.0.0", "0.99.99") and up.newer("0.2.0", "0.2.0-dev")
    assert not up.newer("0.2.0", "0.2.0") and not up.newer("0.1.9", "0.2.0")
    for bad in ("1.2", "1.2.3-x", "1.2.3\n", "../1.2.3", "١.2.3"):
        assert not up.RELEASE.fullmatch(bad)


def test_signed_release_opens(box, releases, tmp_path):
    tar, sig = releases.build(NEW)
    up.verify(tar, sig)
    assert (up.unpack(tar, tmp_path / "out", NEW) / "install.sh").exists()


def test_refuses_tampered_unsigned_and_foreign(box, releases, tmp_path):
    tar, sig = releases.build(NEW)
    data = bytearray(tar.read_bytes())
    data[len(data) // 2] ^= 1
    with pytest.raises(up.UpdateError, match="assinatura"):
        up.store_files(NEW, bytes(data), sig.read_bytes())
    assert not any(p.exists() for p in up.files(NEW))
    with pytest.raises(up.UpdateError, match="assinatura"):
        up.store_files(NEW, tar.read_bytes(), b"")
    other = tmp_path / "other"
    sh("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", other)
    for key, namespace in ((other, "argos-release"), (releases.key, "file")):   # wrong key, right key for another use
        copy = tmp_path / "x.tar.gz"
        shutil.copy(tar, copy)
        copy.with_name("x.tar.gz.sig").unlink(missing_ok=True)
        sh("ssh-keygen", "-Y", "sign", "-f", key, "-n", namespace, copy)
        with pytest.raises(up.UpdateError, match="assinatura"):
            up.verify(copy, copy.with_name("x.tar.gz.sig"))


def test_no_key_yet_means_no_update(box, releases, monkeypatch):
    monkeypatch.setattr(up, "SIGNERS", REPO / "packaging/update/allowed_signers")
    if "ssh-" in up.SIGNERS.read_text():
        pytest.skip("the real key exists now")
    with pytest.raises(up.UpdateError, match="assinatura"):
        up.verify(*releases.build(NEW))


def test_old_release_under_a_new_name_is_refused(box, releases, tmp_path):
    tar, sig = releases.build("0.0.9")
    up.store_files("9.9.9", tar.read_bytes(), sig.read_bytes())        # the signature itself is good
    with pytest.raises(up.UpdateError, match="inesperado"):
        up.unpack(up.files("9.9.9")[0], tmp_path / "out", "9.9.9")


def test_release_script_refuses_a_key_the_firewalls_do_not_know(releases, tmp_path):
    releases.build(NEW)
    sh("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", tmp_path / "k")
    version = releases.repo.joinpath("argos/__init__.py").read_text().split('"')[-2]
    r = subprocess.run(["bash", str(releases.repo / "packaging/release.sh"), "build", version, str(tmp_path)],
                       env={**os.environ, "ARGOS_RELEASE_KEY": str(tmp_path / "k")}, capture_output=True, text=True)
    assert r.returncode == 1 and "não é a que está" in r.stderr


def test_release_script_creates_a_key_once(tmp_path):
    (tmp_path / "packaging/update").mkdir(parents=True)
    shutil.copy(REPO / "packaging/release.sh", tmp_path / "packaging/")
    shim = tmp_path / "bin"
    shim.mkdir()
    (shim / "ssh-keygen").write_text(f'#!/bin/sh\nexec {shutil.which("ssh-keygen")} -N "" "$@"\n')    # answers the passphrase
    (shim / "ssh-keygen").chmod(0o755)
    env = {**os.environ, "ARGOS_RELEASE_KEY": str(tmp_path / "home/key"), "PATH": f"{shim}:{os.environ['PATH']}"}
    cmd = ["bash", str(tmp_path / "packaging/release.sh"), "key"]
    assert subprocess.run(cmd, env=env, capture_output=True).returncode == 0
    line = (tmp_path / "packaging/update/allowed_signers").read_text()
    assert line.startswith('argos namespaces="argos-release" ssh-ed25519 ') and (tmp_path / "home/key").stat().st_mode & 0o77 == 0
    assert subprocess.run(cmd, env=env, capture_output=True).returncode == 1
    assert (tmp_path / "packaging/update/allowed_signers").read_text() == line


def test_latest(box, monkeypatch):
    doc = {"tag_name": "v0.2.0", "body": "novo", "assets": [{"name": "argos-0.2.0.tar.gz"}, {"name": "argos-0.2.0.tar.gz.sig"}]}
    monkeypatch.setattr(up, "get", lambda *a: json.dumps(doc).encode())
    assert up.latest() == (NEW, "novo")
    doc["assets"].pop()                              # signature not uploaded yet
    assert up.latest() is None
    doc["tag_name"] = "../../etc"
    assert up.latest() is None
    monkeypatch.setattr(up, "get", lambda *a: b"[]")
    with pytest.raises(up.UpdateError):
        up.latest()


# ---------- the helper ----------
def test_good_update(box):
    before = (up.ETC / "config.json").read_bytes()
    box.put(NEW)
    up.work("install", NEW)
    assert up.read_job()["result"] == "done" and box.link() == "releases/0.2.0"
    assert (up.ETC / "config.json").read_bytes() == before
    assert not (up.SYSTEM / up.UNIT).exists() and not (up.OPT / ".incoming").exists()


def test_unhealthy_version_goes_back_and_is_not_tried_again(box):
    box.put(NEW)
    box.sound = False
    up.work("install", NEW)
    job = up.read_job()
    assert job["result"] == "failed" and "anterior voltou" in job["error"] and up.rejected() == [NEW]
    assert box.link() == "releases/0.1.0" and (box.fs / "argos-x.service").read_text() == "old\n"
    assert ("restart", "argos") in box.calls


def test_installer_that_never_reached_the_switch_may_be_tried_again(box):
    box.put(NEW)
    (up.OPT / "fail_before").touch()
    up.work("install", NEW)
    assert "sem internet" in up.read_job()["error"] and up.rejected() == [] and box.link() == "releases/0.1.0"


def test_installer_that_failed_after_the_switch(box):
    box.put(NEW)
    (up.OPT / "fail_after").touch()
    up.work("install", NEW)
    assert up.rejected() == [NEW] and box.link() == "releases/0.1.0" and box.sound_calls == 0


def test_older_equal_or_damaged_is_not_installed(box):
    box.put("0.0.9")
    up.work("install", "0.0.9")
    assert "não é mais nova" in up.read_job()["error"]
    box.put(NEW)
    up.files(NEW)[0].write_bytes(b"x")
    up.work("install", NEW)
    assert "assinatura" in up.read_job()["error"] and box.link() == "releases/0.1.0"


def test_newer_schema_returns_the_saved_configuration(box, monkeypatch):
    before = (up.ETC / "config.json").read_bytes()
    box.put(NEW)

    def sound(version, _):                           # someone saved with the new version during the trial
        (up.ETC / "config.json").write_text(json.dumps({"revision": 8, "config": {"schema_version": 2}}))
        return False
    monkeypatch.setattr(up, "sound", sound)
    up.work("install", NEW)
    assert (up.ETC / "config.json").read_bytes() == before


def test_same_schema_keeps_what_was_saved_during_the_trial(box, monkeypatch):
    box.put(NEW)

    def sound(version, _):
        (up.ETC / "config.json").write_text(json.dumps({"revision": 8, "config": {"schema_version": 1}}))
        return False
    monkeypatch.setattr(up, "sound", sound)
    up.work("install", NEW)
    assert up.read(up.ETC / "config.json")["revision"] == 8


@pytest.mark.parametrize("phase, sound, link, result", [
    ("trial", True, "releases/0.2.0", "done"), ("trial", False, "releases/0.1.0", "failed"), ("switch", True, "releases/0.1.0", "failed")])
def test_power_cut(box, phase, sound, link, result):
    box.put(NEW)
    up.work("install", NEW)
    up.note_job(phase=phase, result="running")
    box.sound = sound
    up.work("install", NEW)
    assert box.link() == link and up.read_job()["result"] == result
    assert up.rejected() == ([NEW] if phase == "trial" and not sound else [])


def test_way_back_is_on_the_disk_before_the_switch(box, monkeypatch):
    """The power went 4 s after the start: the copy of argos.service was still in memory, came back empty and undo
    put it over the good one. systemd calls an empty unit masked, and ARGOS did not start again."""
    box.put(NEW)
    synced, fsync, run = set(), os.fsync, up.subprocess.run
    monkeypatch.setattr(up.os, "fsync", lambda fd: (synced.add(os.fstat(fd).st_ino), fsync(fd))[1])

    def cut(cmd, *a, **k):
        if cmd[0] != "bash":
            return run(cmd, *a, **k)
        for path in (up.DIR / "before").rglob("*"):
            if path.is_file() and path.stat().st_ino not in synced:
                path.write_bytes(b"")                    # what ext4 leaves behind
        raise KeyboardInterrupt
    monkeypatch.setattr(up.subprocess, "run", cut)
    with pytest.raises(KeyboardInterrupt):
        up.install(NEW)
    monkeypatch.setattr(up.subprocess, "run", run)
    up.work("install", NEW)
    assert (box.fs / "argos-x.service").read_text() == "old\n" and box.link() == "releases/0.1.0"


@pytest.mark.parametrize("name", ["fetch", "place_files"])
def test_installer_leaves_nothing_in_memory(name):
    body = (Path(__file__).parents[1] / "install.sh").read_text().partition(f"\n{name}() {{")[2].partition("\n}\n")[0]
    assert body.splitlines()[-1].split()[0] == "sync"


def test_first_installation_leaves_nothing_in_memory():
    """The certificate and resolv.conf are made after the files are placed."""
    body = (Path(__file__).parents[1] / "install.sh").read_text().partition("\nmain() {")[2]
    assert re.search(r"make_tls\n.*\n    take_dns\n    sync ", body, re.S)


def test_sound(box, monkeypatch):
    monkeypatch.undo()
    monkeypatch.setattr(up, "ALIVE", box.fs / "alive")
    monkeypatch.setattr(up, "session", lambda: {"version": NEW})
    monkeypatch.setattr(up, "active_units", lambda: ["argos-firewall", "argos-unbound"])
    table = SimpleNamespace(returncode=0)
    monkeypatch.setattr(up.subprocess, "run", lambda *a, **k: table)
    before = {"units": ["argos-firewall"], "revision": 7, "errors": False}
    good = {"version": NEW, "revision": 7, "errors": 0}

    def check(alive=good, **kw):
        up.ALIVE.write_text(json.dumps(alive))
        return up.sound(NEW, {**before, **kw})
    assert check()
    assert not check({**good, "version": OLD}) and not check({**good, "revision": 6}) and not check({**good, "errors": 1})
    assert check({**good, "errors": 1}, errors=True)                     # it was already so before the update
    assert not check(units=["argos-keepalived"])
    table.returncode = 1
    assert not check()


# ---------- the daemon's side ----------
class Engine:
    def __init__(self, node="a", ha=False, **update):
        nodes = {n: {"sync_address": f"172.31.0.{i}"} for i, n in enumerate("ab", 1)}
        self.cfg = Config.parse_obj({"system": {"update": update}, **({"ha": {"enabled": True, "secret": "s" * 32, "nodes": nodes}} if ha else {})})
        self.node, self.waiting = node, None

    def current(self):
        return 7, self.cfg, "sha"

    def pending(self):
        return self.waiting


def node(engine, **state):
    return up.Updater(engine, Context(engine.node, lambda: engine.cfg, Store(), state))


def ready(u, version=NEW):
    u.put(latest=version, checked_at=up.time.time())
    u.next_check = up.time.monotonic() + 1000
    return u


@pytest.fixture
def launched(box, monkeypatch):
    got = []
    monkeypatch.setattr(up, "launch", lambda action, version: got.append((action, version)))
    monkeypatch.setattr(up, "busy", lambda: False)
    monkeypatch.setattr(up, "fetch", lambda v: None)
    return got


def at(monkeypatch, weekday, hour):
    real = datetime.datetime

    class Clock(real):
        @classmethod
        def now(cls, tz=None):
            return real(2026, 12, 21 + weekday, hour, 5)          # the 21st is a Monday
    monkeypatch.setattr(up.datetime, "datetime", Clock)


@pytest.mark.parametrize("update, weekday, hour, starts", [
    ({}, 2, 3, True), ({}, 2, 4, False), ({"automatic": False}, 2, 3, False), ({"days": [0]}, 2, 3, False), ({"days": [2], "hour": 22}, 2, 22, True)])
def test_automatic_window(launched, monkeypatch, update, weekday, hour, starts):
    at(monkeypatch, weekday, hour)
    ready(node(Engine(**update))).step()
    assert launched == ([("install", NEW)] if starts else [])


def test_automatic_skips_what_was_rejected_and_waits_for_a_confirmation(launched, monkeypatch):
    at(monkeypatch, 0, 3)
    e = Engine()
    e.waiting = {"revision": 8}
    u = ready(node(e))
    u.step()
    assert not launched and "confirmação" in u.status()["error"]
    e.waiting, u.next_try = None, 0
    up.note_job(rejected=[NEW])
    u.step()
    assert not launched and u.status()["rejected"]


def test_button_and_result(launched):
    u = ready(node(Engine(automatic=False)))
    u.request(NEW)
    u.step()
    assert launched == [("install", NEW)] and u.status()["state"] == "installing"
    with pytest.raises(up.UpdateError, match="andamento"):
        u.request(NEW)
    up.note_job(version=NEW, result="failed", error="motivo")
    u = node(Engine(automatic=False))                # a restarted daemon picks up from the file
    u.next_check = up.time.monotonic() + 1000
    u.step()
    assert (u.status()["state"], u.status()["error"]) == ("idle", "motivo")


def test_a_later_check_keeps_the_reason_of_the_failure(launched, monkeypatch):
    e = Engine(automatic=False)
    u = up.Updater(e, Context("a", lambda: e.cfg, Store()))

    def offline():
        raise up.UpdateError("sem internet")
    monkeypatch.setattr(up, "latest", lambda: (NEW, ""))
    u.check()
    u.give_up("não subiu")
    u.check()
    assert u.status()["error"] == "não subiu"
    monkeypatch.setattr(up, "latest", offline)
    with pytest.raises(up.UpdateError):
        u.check()
    monkeypatch.setattr(up, "latest", lambda: (NEW, ""))
    u.check()
    assert u.status()["error"] is None                                   # being offline is over
    u.give_up("não subiu")
    monkeypatch.setattr(up, "latest", lambda: ("9.0.0", ""))
    u.check()
    assert u.status()["error"] is None                                   # another version on offer


def test_failed_download_ends_the_attempt(launched, monkeypatch):
    def fetch(v):
        raise up.UpdateError("sem internet")
    monkeypatch.setattr(up, "fetch", fetch)
    u = ready(node(Engine(automatic=False)))
    u.request(NEW)
    u.step()
    assert not launched and u.status()["state"] == "idle" and u.status()["error"] == "sem internet"


class Pair:
    """Two daemons, each with its own files and version. `works`: which node takes the new version well."""

    def __init__(self, box, monkeypatch, releases, a=True, b=True):
        self.mp, self.works, self.version, self.log, self.offline = monkeypatch, {"a": a, "b": b}, {"a": OLD, "b": OLD}, [], False
        self.master, self.box, self.running = "a", box, {}
        self.dirs = {n: box.fs / n for n in "ab"}
        for d in self.dirs.values():
            (d / "update").mkdir(parents=True)
            for p in releases.build(NEW):
                shutil.copy(p, d / "update")
        monkeypatch.setattr(up, "in_use", lambda: "x")
        monkeypatch.setattr(up, "fetch", lambda v: None)
        monkeypatch.setattr(up, "busy", lambda: self.at in self.running)
        monkeypatch.setattr(up, "launch", self.launch)
        self.at = "a"
        self.u = {}
        for n in "ab":
            self.enter(n)
            self.u[n] = self.boot(n)

    def enter(self, n):
        self.at = n
        self.mp.setattr(up, "DIR", self.dirs[n] / "update")
        self.mp.setattr(up, "RELEASED", self.dirs[n] / "released")
        self.mp.setattr(up, "__version__", self.version[n])

    def boot(self, n):
        u = node(Engine(n, ha=True, automatic=False), ha_role="master" if self.master == n else "backup",
                 peer={"reachable": True, "in_sync": True})
        u.next_check = up.time.monotonic() + 1000

        def ask(action, version, **more):
            assert n == self.at
            if self.offline:
                return None
            other = "b" if n == "a" else "a"
            self.enter(other)
            try:
                return self.u[other].answer({"action": action, "version": version, **more})
            finally:
                self.enter(n)
        u.ask = ask
        return u

    def launch(self, action, version):
        assert not self.running, "both at once"
        assert self.at != self.master or action == "back", "the master must hand the role over first"
        self.running[self.at] = action, version
        self.log.append((self.at, action, version))

    def finish(self, n):
        action, version = self.running.pop(n)
        self.enter(n)
        ok = action == "back" or self.works[n]
        if ok:
            up.note_job(version=version, result="done", error=None, **({"from": self.version[n]} if action == "install" else {}))
            self.version[n] = version
        else:
            up.note_job(version=version, result="failed", error="não subiu", rejected=[version])
        self.enter(n)
        self.u[n] = self.boot(n)

    def play(self, rounds=30, handover=True):
        for _ in range(rounds):
            for n in "ab":
                self.enter(n)
                self.u[n].step()
            for n in list(self.running):
                self.finish(n)
            released = [n for n in "ab" if (self.dirs[n] / "released").exists()]
            self.master = "b" if handover and released == ["a"] else "a"
            for n in "ab":
                self.u[n].ctx.state["ha_role"] = "master" if n == self.master else "backup"
        assert not self.running and not any((d / "released").exists() for d in self.dirs.values())
        self.enter("a")
        return self.u["a"].status()

    def go(self, **kw):
        self.enter("a")
        self.u["a"].put(latest=NEW, checked_at=up.time.time())
        self.u["a"].request(NEW)
        return self.play(**kw)


def test_pair_backup_first_then_the_other(box, monkeypatch, releases):
    p = Pair(box, monkeypatch, releases)
    st = p.go()
    assert p.log == [("b", "install", NEW), ("a", "install", NEW)] and p.version == {"a": NEW, "b": NEW}
    assert (st["state"], st["error"], p.master) == ("idle", None, "a")


def test_pair_stops_when_the_backup_fails(box, monkeypatch, releases):
    p = Pair(box, monkeypatch, releases, b=False)
    st = p.go()
    assert p.log == [("b", "install", NEW)] and p.version == {"a": OLD, "b": OLD} and "não subiu" in st["error"]


def test_pair_goes_back_together(box, monkeypatch, releases):
    p = Pair(box, monkeypatch, releases, a=False)
    st = p.go()
    assert p.log == [("b", "install", NEW), ("a", "install", NEW), ("b", "back", OLD)]
    assert p.version == {"a": OLD, "b": OLD} and st["state"] == "idle" and p.master == "a"


def test_pair_role_not_taken(box, monkeypatch, releases):
    p = Pair(box, monkeypatch, releases)
    monkeypatch.setattr(up, "HANDOVER_S", -1)
    st = p.go(handover=False)
    assert "não assumiu" in st["error"] and p.version == {"a": OLD, "b": OLD}


def test_pair_only_starts_from_a_healthy_master(box, monkeypatch, releases):
    p = Pair(box, monkeypatch, releases)
    for n, state, words in (("b", {}, "reserva"), ("a", {"peer": {"reachable": False}}, "não responde"),
                            ("a", {"peer": {"reachable": True, "in_sync": False}}, "diferente")):
        p.enter(n)
        monkeypatch.setitem(p.u[n].ctx.state, "peer", p.u[n].ctx.state["peer"])
        p.u[n].ctx.state.update(state)
        with pytest.raises(up.UpdateError, match=words):
            p.u[n].request(NEW)


def test_waits_for_the_other_firewall_and_says_so(launched, monkeypatch):
    at(monkeypatch, 0, 3)
    u = ready(node(Engine(ha=True), ha_role="master", peer={"reachable": False}))
    u.step()
    st = u.status()
    assert (st["state"], st["error"]) == ("waiting_peer", None) and not u.s.get("want")
    with pytest.raises(up.UpdateError, match="não responde"):
        u.request(NEW)
    u.ctx.state["peer"] = {"reachable": True, "in_sync": True}
    monkeypatch.setattr(u, "ask", lambda *a, **k: None)
    u.step()
    assert u.s["want"] == NEW and u.status()["state"] == "preparing"
    up.note_job(rejected=[NEW])
    u.put(want=None)
    u.ctx.state["peer"] = {"reachable": False}
    assert u.status()["state"] == "idle"


def test_peer_cannot_push_an_unsigned_older_or_unasked_version(launched, releases):
    u = node(Engine("b", ha=True), ha_role="backup")
    tar, sig = (base64.b64encode(p.read_bytes()).decode() for p in releases.build(NEW))
    assert "assinatura" in u.answer({"action": "install", "version": NEW, "tar": "AAAA", "sig": sig})["refused"]
    assert u.answer({"action": "install", "version": NEW, "tar": "!", "sig": sig})["refused"]
    assert u.answer({"action": "install", "version": "0.0.9", "tar": tar, "sig": sig})["refused"]
    assert u.answer({"action": "install", "version": "../x", "tar": tar, "sig": sig})["refused"]
    assert u.answer({"action": "back", "version": "0.0.9"})["refused"]
    assert not launched
    assert u.answer({"action": "install", "version": NEW, "tar": tar, "sig": sig}) == {
        "version": OLD, "busy": True, "error": None, "refused": None}
    assert launched == [("install", NEW)]
    u.put(launched=None)
    u.ctx.state["ha_role"] = "master"
    assert "reserva" in u.answer({"action": "install", "version": NEW, "tar": tar, "sig": sig})["refused"]


# ---------- routes ----------
def test_routes(launched, monkeypatch):
    app, e, store = FastAPI(), Engine(automatic=False), Store()

    @app.middleware("http")
    async def user(request, call_next):
        request.scope["argos_user"] = ("maria", "admin")
        return await call_next(request)
    app.include_router(up.router(e, Context("a", lambda: e.cfg, store)))
    c = TestClient(app)
    monkeypatch.setattr(up, "latest", lambda: (NEW, "novidades"))
    assert set(c.get("/api/update").json()) >= {"current", "latest", "checked_at", "notes", "state", "error"}
    assert c.post("/api/update/install", json={}).status_code == 409
    assert c.post("/api/update/check", json={}).json()["latest"] == NEW
    assert c.post("/api/update/install", json={}).json()["state"] == "preparing"
    assert store.audit == [f"Atualização para a versão {NEW} pedida por maria"]           # the refused one is not there


def test_only_what_a_person_asked_is_audited(launched, monkeypatch):
    monkeypatch.setattr(up, "latest", lambda: (NEW, ""))
    for by_hand in (False, True):
        e, store = Engine(automatic=not by_hand), Store()
        u = up.Updater(e, Context("a", lambda: e.cfg, store))
        u.put(want=None, launched=None)
        if by_hand:
            up.REQUEST.touch()
        else:
            u.request(NEW)
        monkeypatch.setattr(u, "launch", lambda *a: None)
        monkeypatch.setattr(up, "fetch", lambda v: None)
        u.step()
        assert u.s["want"] == NEW
        assert store.audit == ([f"Atualização para a versão {NEW} pedida pelo terminal"] if by_hand else [])


def test_peer_route_needs_the_pair_key(launched, monkeypatch):
    from argos import sync
    monkeypatch.setattr(sync, "_own_fingerprint", lambda: "fp")
    e = Engine("b", ha=True)
    e.var, e.on_confirmed = Path("/nonexistent"), lambda cb: None
    ctx = Context("b", lambda: e.cfg, Store(), {"ha_role": "backup"})
    app = FastAPI()
    app.include_router(sync.router(e, ctx))
    app.include_router(up.router(e, ctx))
    c, body = TestClient(app), json.dumps({"action": "state", "version": NEW}).encode()

    def call(key, nonce):
        now = str(int(up.time.time()))
        mac = sync._mac(key, "request", "POST", "/ha/update", now, nonce, "fp", sync._sha(body))
        return c.post("/ha/update", content=body, headers={"X-Argos-Time": now, "X-Argos-Nonce": nonce, "X-Argos-Mac": mac})
    assert call("x" * 32, "1").status_code == 401 and c.post("/ha/update", content=body).status_code == 401
    r = call("s" * 32, "2")
    assert r.json() == {"version": OLD, "busy": False, "error": None, "refused": None}
    assert r.headers["X-Argos-Mac"] == sync._mac("s" * 32, "response", "2", 200, sync._sha(r.content))
    assert call("s" * 32, "2").status_code == 401    # replay


@pytest.mark.parametrize("enabled, failure", [("Y", None), ("Y", 1), ("Y", FileNotFoundError("apparmor_parser")),
                                              ("Y", subprocess.TimeoutExpired("apparmor_parser", 60)), ("N", None)])
def test_undo_restores_and_reloads_only_the_apparmor_additions_of_argos(box, monkeypatch, enabled, failure):
    monkeypatch.setattr(up, "PLACED", REAL_PLACED)
    local = box.fs / "etc/apparmor.d/local"
    local.mkdir(parents=True)
    old = "/srv/x r,\n# BEGIN ARGOS\nold r,\n# END ARGOS\n"
    for name in ("usr.sbin.unbound", "usr.sbin.chronyd"):
        (local / name).write_text(old)
    (local / "usr.sbin.cupsd").write_text("before\n")
    for name in ("usr.sbin.unbound", "usr.sbin.chronyd", "usr.sbin.cupsd"):
        (local.parent / name).write_text("profile")
    flag = box.fs / "sys/module/apparmor/parameters/enabled"
    flag.parent.mkdir(parents=True)
    flag.write_text(enabled + "\n")
    reloaded = []

    def run(cmd, **kw):
        assert cmd[:2] == ["apparmor_parser", "-r"]
        assert (local / Path(cmd[2]).name).read_text() == old             # the file is back before its profile is read
        reloaded.append(cmd[2])
        if isinstance(failure, Exception):
            raise failure
        return SimpleNamespace(returncode=failure or 0, stderr="refused")
    up.snapshot()
    monkeypatch.setattr(up.subprocess, "run", run)
    for path in local.iterdir():
        path.write_text("after\n")
    up.undo(OLD)
    assert {p.name: p.read_text() for p in local.iterdir()} == {
        "usr.sbin.unbound": old, "usr.sbin.chronyd": old, "usr.sbin.cupsd": "after\n"}
    assert sorted(reloaded) == ([str(local.parent / n) for n in ("usr.sbin.chronyd", "usr.sbin.unbound")] if enabled == "Y" else [])
    assert box.link() == f"releases/{OLD}" and ("restart", "argos") in box.calls
