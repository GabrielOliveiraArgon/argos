"""Restart and power off: alone, and in a pair that talks over the real signed channel."""
import subprocess
import threading
import time
from types import SimpleNamespace

import pytest

from argos import power, sync
from argos.auth import Denied
from test_ha import config, pair, save               # noqa: F401  (pair is a fixture)


@pytest.fixture(autouse=True)
def machine(tmp_path, monkeypatch):
    """No systemctl, no waiting. ran: what would have been executed."""
    m = SimpleNamespace(ran=[], code=0)
    monkeypatch.setattr(power, "subprocess", SimpleNamespace(     # not subprocess.run itself: the pair calls openssl
        TimeoutExpired=subprocess.TimeoutExpired,
        run=lambda cmd, **k: m.ran.append(cmd) or subprocess.CompletedProcess(cmd, m.code, "", "não deu")))
    monkeypatch.setattr(power, "ANSWER_S", 0)
    monkeypatch.setattr(power, "HANDOVER_S", 1)
    for mod in (power.packages, power.updater):
        monkeypatch.setattr(mod, "busy", lambda: False)
        monkeypatch.setattr(mod, "service", None)
    monkeypatch.setattr(sync, "RELEASED", tmp_path / "released")
    return m


def refused(p):
    with pytest.raises(Denied) as e:
        p.prepare()
    assert not p._one.locked()
    return e.value.code, e.value.message


@pytest.fixture
def both(pair):                                      # noqa: F811
    """a is master, b is backup, same configuration."""
    a, b = pair
    b.eng.apply(config(a.port), "t", "", confirm=False)
    a.eng.apply(config(a.port), "t", "", revision=2, confirm=False)
    b.eng.apply(config(a.port), "t", "", revision=2, confirm=False)
    b.peer._targets = lambda cfg: [("127.0.0.1", a.port, cfg.ha.secret)]     # one document, so one port in it
    a.peer._targets = lambda cfg: [("127.0.0.1", b.port, cfg.ha.secret)]
    a.ctx.state["ha_role"], b.ctx.state["ha_role"] = "master", "backup"
    for n in (a, b):
        n.power = power.Power(n.eng, n.ctx, lambda n=n: n.peer)
    return a, b


def test_alone_and_when_the_system_refuses(machine):
    events, waiting = [], []
    engine = SimpleNamespace(pending=lambda: waiting, current=lambda: (1, config(enabled=False), "x"))
    ctx = SimpleNamespace(state={}, store=SimpleNamespace(event=lambda *a: events.append(a)))
    p = power.Power(engine, ctx, lambda: None)
    p.prepare()
    with pytest.raises(Denied):                      # a second request while the first one goes
        p.prepare()
    p.go("restart")
    assert machine.ran == [["systemctl", "reboot"]] and p._one.locked() and not events
    p = power.Power(engine, ctx, lambda: None)
    p.prepare()
    machine.code = 1
    p.go("poweroff")
    assert machine.ran[-1] == ["systemctl", "poweroff"] and events[0][:2] == ("error", "audit") and not p._one.locked()
    waiting.append(1)
    assert refused(p)[0] == "busy"


@pytest.mark.parametrize("what", ["package", "job", "update", "phase"])
def test_not_during_an_update_or_a_package(what, monkeypatch):
    p = power.Power(SimpleNamespace(pending=lambda: None), None, lambda: None)
    if what in ("package", "update"):
        monkeypatch.setattr(power.packages if what == "package" else power.updater, "busy", lambda: True)
    elif what == "job":
        one = threading.Lock()
        one.acquire()
        monkeypatch.setattr(power.packages, "service", SimpleNamespace(_one=one))
    else:
        monkeypatch.setattr(power.updater, "service", SimpleNamespace(status=lambda: {"state": "handover"}))
    assert refused(p)[0] == "busy"


def test_the_backup_goes_while_the_master_serves(both):
    a, b = both
    b.power.prepare()
    assert b.peer.me()["leaving"] and not sync.RELEASED.exists()
    assert "também está sendo" in refused(a.power)[1]           # and now the master stays
    assert not a.peer.leaving and not sync.RELEASED.exists()


def test_the_master_hands_over_first(both, machine):
    a, b = both

    def keepalived():
        while not sync.RELEASED.exists():
            time.sleep(0.01)
        a.ctx.state["ha_role"] = "backup"
        time.sleep(0.2)                              # nobody serves yet: the machine must not stop here
        b.ctx.state["ha_role"] = "master"
    t = threading.Thread(target=keepalived)
    t.start()
    a.power.prepare()
    assert not t.is_alive() and b.ctx.state["ha_role"] == "master" and sync.RELEASED.exists()
    machine.code = 1
    a.power.go("restart")                            # it did not stop: takes the addresses back
    assert not sync.RELEASED.exists() and not a.peer.leaving


def test_the_last_one_never_goes(both, monkeypatch):
    a, b = both
    code, text = refused(a.power)                    # the other one does not take over
    assert code == "peer_not_ready" and "não assumiu" in text and "console" in text
    assert not sync.RELEASED.exists() and not a.peer.leaving
    b.ctx.state["ha_role"] = "fault"
    assert "falha na rede local" in refused(a.power)[1]
    b.ctx.state["ha_role"] = "backup"
    save(b, a.port, revision=3, site="outro")
    assert "diferente" in refused(a.power)[1]
    monkeypatch.setattr(a.peer, "_targets", lambda cfg: [("127.0.0.1", 1, cfg.ha.secret)])
    assert refused(a.power)[0] == "peer_not_ready" and not sync.RELEASED.exists()


def test_two_requests_at_the_same_moment(both):
    """Whatever the order, never both."""
    a, b = both
    b.ctx.state["ha_role"] = "master"                # the hardest case: each one sees the other serving
    a.ctx.state["ha_role"] = "backup"
    for _ in range(5):
        gone, start = [], threading.Barrier(2)

        def press(n):
            n.ctx.state["ha_role"] = "backup"
            start.wait()
            try:
                n.power.prepare()
                gone.append(n)
            except Denied:
                pass
        for n in both:                               # what each one tells the other
            n.peer.me = lambda n=n, real=type(n.peer).me: {**real(n.peer), "role": "master"}
        threads = [threading.Thread(target=press, args=(n,)) for n in both]
        [t.start() for t in threads]
        [t.join() for t in threads]
        assert len(gone) < 2
        for n in gone:
            n.power._stay()
