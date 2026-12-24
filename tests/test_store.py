import os
import sqlite3
import stat
import threading
import time

import pytest

from argos import store as S
from argos.store import Store


@pytest.fixture
def st(tmp_path):
    s = Store(tmp_path / "argos.db")
    yield s
    if not s._closed:
        s.close()


def fw(**k):
    return {"rule": "default", "action": "drop", "iface_in": "wan0", "iface_out": "", "proto": "tcp", "src": "203.0.113.9",
            "sport": 40000, "dst": "10.10.1.2", "dport": 445, "length": 60, **k}


def dns(**k):
    return {"client": "192.168.50.100", "name": "exemplo.com.br", "qtype": "A", "status": "allowed", "reason": "", "policy":
            "default", "ms": 1.5, **k}


def test_filters_and_paging(st):
    st.event("info", "wan", "Link 1 voltou", {"gw": "wan1"})
    st.event("error", "ha", "Par inacessível")
    st.add_fw([fw(dport=p) for p in range(1, 251)] + [fw(action="allow", rule="web", src="192.168.50.7", dport=443)])
    st.add_dns([dns(), dns(status="blocked", name="jogo_x.example"), dns(name="jogoAx.example")])
    st.flush()
    assert [e["message"] for e in st.events()] == ["Par inacessível", "Link 1 voltou"]
    assert st.events(q="link")[0]["data"] == {"gw": "wan1"}
    assert len(st.events(status="error")) == 1
    assert st.events(client="192.168.50.7") == []
    seen, before = [], None
    while page := st.fw(status="drop", before=before, limit=100):
        seen += [r["dport"] for r in page]
        before = page[-1]["id"]
    assert seen == list(range(250, 0, -1))
    assert st.fw(rule="web")[0]["src"] == "192.168.50.7" == st.fw(client="192.168.50.7")[0]["src"]
    assert [r["name"] for r in st.dns(q="jogo_")] == ["jogo_x.example"]          # _ is not a wildcard
    assert st.dns(q="' OR 1=1 --") == []


def test_top_and_totals_survive_restart(st):
    st.add_fw([fw(), fw(), fw(src="198.51.100.1", dport=22), fw(action="allow", dport=443)])
    st.add_dns([dns(), dns(status="blocked", name="ads.example"), dns(client="192.168.50.101")])

    def check(s):
        assert s.totals() == {"dns": 3, "blocked": 1, "drops": 3}
        assert s.top("fw_sources") == [{"key": "203.0.113.9", "count": 2}, {"key": "198.51.100.1", "count": 1}]
        assert s.top("fw_ports", limit=1) == [{"key": "tcp/445", "count": 2}]
        assert s.top("blocked") == [{"key": "ads.example", "count": 1}]
        assert s.top("clients")[0] == {"key": "192.168.50.100", "count": 2}
    check(st)
    st.close()
    again = Store(st.path)
    check(again)
    assert len(again.fw()) == 4
    again.add_fw([fw()])
    again.flush()
    assert again.fw(limit=1)[0]["id"] == 5
    again.close()


def test_hour_change_counts_once(st, monkeypatch):
    now = time.time() // 3600 * 3600 + 3599
    monkeypatch.setattr(S.time, "time", lambda: now)
    st._hour = int(now // 3600)
    st.add_fw([fw()])
    st._hourly_due = 0
    st.flush()
    now += 2
    st.add_fw([fw()])
    assert st.totals()["drops"] == 2
    st.flush()
    assert st.totals()["drops"] == 2
    assert st.totals(1)["drops"] == 1


def test_forged_sources_do_not_grow_memory(st):
    st.add_fw([fw(src="203.0.113.9")] * 500)
    for i in range(30):
        st.add_fw([fw(src=f"10.{i}.{j >> 8}.{j & 255}") for j in range(2000)])
    assert len(st._hourly["fw_sources"]) <= 20 * S.HOUR_KEYS
    assert st.top("fw_sources", limit=1) == [{"key": "203.0.113.9", "count": 500}]
    assert st.totals()["drops"] == 60500


def test_retention_by_age_and_by_count(st):
    old = time.time() - 40 * 86400
    st.add_fw([fw(ts=old)] * 6000 + [fw()] * 100)
    for _ in range(3):
        st._prune_due = 0
        st.flush()
    assert st._read("SELECT count(*) FROM fw") == [(100,)]
    st._max_rows = 30
    st._prune_due = 0
    st.flush()
    assert st._read("SELECT count(*) FROM fw") == [(30,)]


def test_flood_stays_within_the_row_limit(st, monkeypatch):
    monkeypatch.setattr(S, "PRUNE_S", 0)                                         # the slowest disk there is
    st._max_rows = 20_000
    st.flush()                                                                   # the next cleaning is a minute away
    for _ in range(8):
        st.add_fw([fw()] * 30_000)
        st.flush()
        assert st._read("SELECT count(*) FROM fw")[0][0] <= 20_000 + S.CHUNK
    size = os.path.getsize(st.path)
    for _ in range(4):
        st.add_fw([fw()] * 30_000)
        st.flush()
    assert os.path.getsize(st.path) <= size * 1.1                                # freed pages are reused


def test_metric_rollup_and_series(st):
    now = time.time()
    base = (now - 2 * 86400) // 300 * 300
    for i in range(30):
        st.metric("cpu_pct", i, ts=base + i * 10)
        st.metric("cpu_pct", 50, ts=now - 300 + i * 10)
    st.metric("if_rx_bps", 7, "lan")
    st._roll_due = st._prune_due = 0
    st.flush()
    assert st._read("SELECT ts, value FROM metric_5m") == [(base, 14.5)]
    assert st.series("cpu_pct", since=base - 1, until=base + 301) == [[base, 14.5]]
    recent = st.series("cpu_pct", since=now - 400, until=now, points=10)
    assert 5 <= len(recent) <= 11 and {v for _, v in recent} == {50}
    assert st.series("if_rx_bps", "lan")[0][1] == 7


def test_disk_failure_keeps_rows_and_recovers(st):
    blocker = sqlite3.connect(st.path, isolation_level=None)
    st._db.execute("PRAGMA busy_timeout=50")
    blocker.execute("BEGIN IMMEDIATE")
    st.event("critical", "ha", "nó caiu")
    st.add_fw([fw(dport=i) for i in range(10)])
    with pytest.raises(sqlite3.Error):
        st.flush()
    blocker.execute("ROLLBACK")
    st.flush()
    assert len(st.events()) == 1 and [r["dport"] for r in st.fw()] == list(range(9, -1, -1))


def test_queue_is_bounded_and_says_so(st, monkeypatch):
    monkeypatch.setattr(S, "MAX_QUEUE", 100)
    with st._wlock:                                                              # the disk does not answer
        st.add_fw([fw()] * 250)
    st.flush()
    st.flush()
    assert len(st.fw(limit=1000)) == 100
    assert st.events()[0]["message"].startswith("150 registros descartados")


def test_subscribers(st):
    got = []
    st.subscribe(lambda *a: 1 / 0)
    stop = st.subscribe(lambda kind, item: got.append((kind, item)))
    st.event("info", "wan", "oi")
    st.add_fw([fw()] * 500)
    assert got[0][0] == "event" and got[0][1]["id"] == 1
    assert len(got) == 1 + S.LIVE_PER_S
    stop()
    st.event("info", "wan", "tchau")
    assert len(got) == 1 + S.LIVE_PER_S
    st.flush()
    assert len(st.fw(limit=1000)) == 500


def test_parallel_writers(st):
    def work(n):
        for _ in range(100):
            st.add_dns([dns(client=str(n))] * 10)
    ts = [threading.Thread(target=work, args=(n,)) for n in range(8)]
    [t.start() for t in ts]; [t.join() for t in ts]
    st.flush()
    assert st._read("SELECT count(*), count(DISTINCT id) FROM dns") == [(8000, 8000)]


def test_private_file_and_damaged_database(tmp_path):
    p = tmp_path / "argos.db"
    p.write_bytes(b"not a database" * 100)
    s = Store(p)
    s.event("info", "x", "ok")
    s.close()
    assert stat.S_IMODE(os.stat(p).st_mode) == 0o600
    assert (tmp_path / "argos.db.corrupt").exists()


def test_dns_rankings(st):
    st.add_dns([dns(), dns(status="cached"), dns(status="blocked", name="ads.example", qtype="AAAA"), dns(status="error", name="x.example")])
    assert st.top("allowed") == [{"key": "exemplo.com.br", "count": 2}]
    assert st.top("clients_blocked") == [{"key": "192.168.50.100", "count": 1}]
    assert st.top("qtypes") == [{"key": "A", "count": 3}, {"key": "AAAA", "count": 1}]
    assert {r["key"]: r["count"] for r in st.top("statuses")} == {"allowed": 1, "cached": 1, "blocked": 1, "error": 1}


def test_devices(st, monkeypatch):
    now = 1_800_000_000.0
    monkeypatch.setattr(S.time, "time", lambda: now)

    def n(i, active=True):
        return {"mac": f"aa:00:00:00:00:{i:02x}", "address": f"192.168.50.{i}", "interface": "lan", "active": active}
    assert st.saw([n(1), n(2)]) == []                                            # learning
    now += S.LEARN_S + 1
    assert st.saw([n(1), n(2, False)]) == []
    st.flush()
    assert st.saw([n(3)]) == [n(3)] and st.saw([n(3)]) == []
    st.flush()
    assert st._read("SELECT count(*) FROM devices") == [(3,)]                    # without waiting for the minute
    assert [(d["mac"][-1], d["last_seen"]) for d in st.devices()] == [("1", now), ("3", now), ("2", now - S.LEARN_S - 1)]
    st.close()
    again = Store(st.path)
    assert len(again.devices()) == 3 and again.saw([n(3)]) == []
    now += 89 * 86400
    again.saw([n(1)])
    now += 2 * 86400
    again._roll_due = again._prune_due = 0
    again.flush()
    assert [d["mac"][-1] for d in again.devices()] == ["1"] and again._read("SELECT count(*) FROM devices") == [(1,)]
    monkeypatch.setattr(S, "MAX_DEVICES", 1)
    assert again.saw([n(9)]) == []
    again.close()


def clean(st):
    st._prune_due = st._roll_due = 0
    st.flush()


def test_old_dns_rows_lose_the_client(st):
    old, day = time.time() - 31 * 86400, 86400
    st.set_retention(60, 90, 30, 1825)
    st.add_dns([dns(ts=old), dns(ts=old + 2 * day), dns()])
    st.flush()
    hour = int(old // 3600)
    st._db.executemany("INSERT INTO hourly VALUES(?,?,?,?)", [(hour, k, "192.168.50.100", 5) for k in S.CLIENT_TOPS] +
                       [(hour, "domains", "exemplo.com.br", 5), (hour + 48, "clients", "192.168.50.100", 7)])
    clean(st)
    assert [(r["name"], r["client"]) for r in st.dns()] == [("exemplo.com.br", c) for c in ("192.168.50.100", "192.168.50.100", None)]
    assert st.top("clients", hours=1500) == [{"key": "192.168.50.100", "count": 10}]
    assert st.top("clients_blocked", hours=1500) == [] and st.top("domains", hours=1500)[0]["count"] == 8


def test_audit_outlives_floods_and_log_retention(st, monkeypatch):
    now = time.time()
    monkeypatch.setattr(S.time, "time", lambda: now)
    st.event("info", "config", "Revisão 2 em vigor", {"user": "ana"})
    st.event("info", "auth", "ana entrou, vindo de 192.168.50.100")
    st.event("info", "audit", "ana abriu o relatório")
    st.event("info", "wan", "Link 1 voltou")
    st.flush()
    st._max_rows = 50
    for i in range(200):
        st.event("warn", "auth", "Tentativa de acesso recusada, vinda de 203.0.113.9")
    st.event("info", "config", "Revisão 3 em vigor")
    clean(st)
    rows = st.events(limit=1000)
    assert [r["id"] for r in rows] == sorted((r["id"] for r in rows), reverse=True)    # one list, in order
    assert [r["message"] for r in rows if r["source"] == "config"] == ["Revisão 3 em vigor", "Revisão 2 em vigor"]
    assert st.events(status="info", before=rows[-1]["id"] + 3)[1]["data"] is None
    assert rows[-1]["data"] == {"user": "ana"} and len(rows) == 4 + 49 and not st.events(q="Link 1")
    now += 1800 * 86400
    clean(st)
    assert len(st.events()) == 4                                                       # the ordinary ones are gone
    st.close()
    again = Store(st.path)
    again.set_retention(30, 90, 30, 1825)
    again.event("info", "wan", "x")
    again.flush()
    assert again.events()[0]["id"] == 206
    now += 26 * 86400
    clean(again)
    assert [r["message"] for r in again.events()] == ["x"]
    again.close()
