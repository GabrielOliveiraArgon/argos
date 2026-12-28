import asyncio
import csv
import io
import json
import os
import re
import socket
import stat
import time
from pathlib import Path
from zoneinfo import ZoneInfo

from argos import logs, metrics
from argos.contracts import Context
from argos.model import Config
from argos.store import Store
from test_api import ready, s, use_modules                                       # noqa: F401

V4 = ("raw.pktlen=60,oob.family=2,oob.prefix=argos:default:drop ,oob.seq.local={seq},oob.in=wan0,oob.out=,ip.protocol=6,"
      "ip.totlen=60,ip.saddr.str=203.0.113.9,ip.daddr.str=10.10.1.2,tcp.sport=40000,tcp.dport=445\n")
V6 = ("oob.prefix=argos:web_1:allow ,oob.in=lan0,oob.out=wan0,ip6.payloadlen=40,ip6.nexthdr=17,"
      "ip.saddr.str=2001:db8::1,ip.daddr.str=2001:db8::2,udp.sport=5353,udp.dport=53")


def test_parse():
    seq, row = logs.parse(V4.format(seq=7).strip(), 1.0)
    assert seq == 7 and row == {"ts": 1.0, "rule": "default", "action": "drop", "iface_in": "wan0", "iface_out": "",
                                "proto": "tcp", "src": "203.0.113.9", "sport": 40000, "dst": "10.10.1.2", "dport": 445, "length": 60}
    _, row = logs.parse(V6, 1.0)
    assert (row["rule"], row["proto"], row["src"], row["dport"], row["length"]) == ("web_1", "udp", "2001:db8::1", 53, 40)
    for bad in ("", "x", "oob.prefix=other:,ip.saddr.str=1.2.3.4", "oob.prefix=argos:default:drop ", "=,=,,="):
        assert logs.parse(bad, 1.0) is None


def test_pipe_to_store_and_syslog(tmp_path, monkeypatch):
    monkeypatch.setattr(logs, "PIPE", tmp_path / "run" / "fw.pipe")
    server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server.bind(("127.0.0.1", 0))
    server.settimeout(2)
    cfg = Config(system={"syslog_remote": f"127.0.0.1:{server.getsockname()[1]}"})
    store = Store(tmp_path / "argos.db")
    ctx = Context(node="a", get_config=lambda: cfg, store=store)

    async def go():
        task = asyncio.create_task(logs.run(ctx))
        while not logs.PIPE.exists():
            await asyncio.sleep(0.01)
        fd = os.open(logs.PIPE, os.O_WRONLY)
        text = "".join(V4.format(seq=i) for i in (0, 1, 2, 5)).encode()       # 3 and 4 never arrive
        os.write(fd, text[:300]); await asyncio.sleep(0.05)                      # a line cut in half
        os.write(fd, text[300:]); await asyncio.sleep(0.05)
        os.close(fd)
        store.event("error", "ha", "linha 1\nlinha 2")
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
        assert task.cancelled()
    asyncio.run(go())
    store.flush()
    assert stat.S_ISFIFO(logs.PIPE.stat().st_mode)
    assert len(store.fw()) == 4
    assert logs.module.status() == {"fw_lines": 4, "fw_lost": 2, "warnings": []}
    assert store.events()[-1]["message"].startswith("2 registros do firewall perdidos")
    got = [server.recv(4096).decode() for _ in range(6)]
    assert sum(" argos - fw - rule=default action=drop" in g and g.startswith("<132>1 ") for g in got) == 4
    assert got[-1].startswith("<131>1 ") and got[-1].endswith("ha: linha 1 linha 2")
    store.close()
    server.close()


def test_plain_file_is_replaced_by_a_pipe(tmp_path, monkeypatch):
    monkeypatch.setattr(logs, "PIPE", tmp_path / "fw.pipe")
    logs.PIPE.write_text("x")
    assert logs.make_pipe() is True
    assert logs.make_pipe() is False


def test_ulogd_trouble_is_a_warning_not_an_error(tmp_path, monkeypatch):
    monkeypatch.setattr(logs, "PIPE", tmp_path / "fw.pipe")
    monkeypatch.setattr(logs, "UNIT", "argos-does-not-exist.service")
    m = logs.Logs()
    calls = []
    done, up = logs.subprocess.CompletedProcess, []

    def run(a, **k):
        calls.append(a)
        if a[1] == "is-active":
            return done(a, 0 if up else 3)
        raise logs.subprocess.CalledProcessError(5, a)
    monkeypatch.setattr(logs.subprocess, "run", run)
    m.apply(Config(), "a", [])
    assert calls[0][:2] == ["systemctl", "start"] and "argos-ulogd" in m.status()["warnings"][0]
    up.append(True)                                  # somebody repairs it by hand: nothing is applied, and the notice goes
    assert m.status()["warnings"] == []
    calls.clear()
    m.apply(Config(), "a", [])
    calls[1:] = []
    monkeypatch.setattr(logs.subprocess, "run", lambda a, **k: calls.append(a))
    m.apply(Config(), "a", [str(logs.CONF)])
    assert calls[1][1] == "restart" and m.status()["warnings"] == []
    m.unload()
    assert calls[2] == ["systemctl", "stop", logs.UNIT]


def test_metrics(tmp_path):
    cfg = Config(interfaces=[{"id": "lan", "device": "lo", "role": "lan"}, {"id": "gone", "device": "nope0", "role": "wan"}])
    store = Store(tmp_path / "argos.db")
    ctx = Context(node="a", get_config=lambda: cfg, store=store,
                  state={"gateways": {"wan1": {"up": True, "latency_ms": 12.5, "loss_pct": 0.0}, "wan2": {"latency_ms": None, "loss_pct": 100}}})
    old = metrics.sample(ctx)
    store.add_dns([{"name": "a.example", "status": "blocked"}] + [{"name": "b.example", "status": "allowed"}] * 3)
    new = metrics.sample(ctx)
    new["at"] = old["at"] + 2
    new["interfaces"][0]["rx"] = old["interfaces"][0]["rx"] + 1000
    new["interfaces"][0]["tx"] = 0 if old["interfaces"][0]["tx"] else old["interfaces"][0]["tx"]   # counter reset
    f = metrics.figures(old, new)
    lan, gone = f["interfaces"]
    assert lan["rx_bps"] == 4000 and lan["tx_bps"] == 0 and lan["up"] and gone["up"] is False and gone["rx_bps"] == 0
    assert f["dns_qps"] == 2 and f["dns_blocked_pct"] == 25 and 0 < f["mem_pct"] < 100
    metrics.save(ctx, f)
    store.flush()
    assert store.series("gw_latency_ms", "wan1")[0][1] == 12.5 and store.series("gw_latency_ms", "wan2") == []
    assert store.series("if_rx_bps", "lan")[0][1] == 4000
    s = metrics.snapshot(ctx)
    assert s["dns"] == {"queries_24h": 4, "blocked_24h": 1} and s["fw"] == {"drops_24h": 0}
    store.close()


def test_new_devices(tmp_path, monkeypatch):
    cfg = Config(interfaces=[{"id": "lan", "device": "eth2", "role": "lan"}, {"id": "wan1", "device": "eth0", "role": "wan"}])
    store = Store(tmp_path / "argos.db")
    ctx = Context(node="a", get_config=lambda: cfg, store=store)
    table = []

    def neigh(dst, mac, dev="eth2", state="REACHABLE"):
        table.append({"dst": dst, "dev": dev, "lladdr": mac, "state": [state]})
    monkeypatch.setattr(metrics.subprocess, "run", lambda *a, **k: type("R", (), {"stdout": json.dumps(table).encode()}))
    neigh("192.168.50.10", "00:11:22:33:44:01")
    table.append({"dst": "192.168.50.11", "dev": "eth2", "state": ["FAILED"]})
    metrics.watch_devices(ctx)
    for d in store._devices.values():
        d[3] -= 7200                                                             # the learning hour is over
    neigh("fe80::1", "00:11:22:33:44:02"); neigh("2001:db8::2", "00:11:22:33:44:02"); neigh("192.168.50.12", "00:11:22:33:44:02")
    neigh("192.168.50.13", "02:11:22:33:44:03", state="STALE")
    neigh("192.168.50.1", "00:00:5e:00:01:0a"); neigh("203.0.113.1", "00:11:22:33:44:99", "eth0")
    metrics.watch_devices(ctx); metrics.watch_devices(ctx)
    store.flush()
    assert [e["message"] for e in reversed(store.events())] == [
        "Dispositivo novo na rede lan: 192.168.50.12, MAC 00:11:22:33:44:02",
        "Dispositivo novo na rede lan: 192.168.50.13, MAC 02:11:22:33:44:03 (endereço MAC aleatório)"]
    assert [r["address"] for r in metrics.neighbours(ctx) if r["interface"] == "wan1"] == ["203.0.113.1"]
    for i in range(20, 40):
        neigh(f"192.168.50.{i}", f"00:11:22:33:55:{i}")
    metrics.watch_devices(ctx)
    store.flush()
    assert store.events()[0]["message"] == "20 dispositivos novos na rede" and len(store.events()) == 3
    assert store.events()[1]["data"] == {"notice": "device.new", "mac": "02:11:22:33:44:03", "address": "192.168.50.13", "interface": "lan"}
    assert {e["data"]["notice"] for e in store.events()} == {"device.new"}
    store.close()


def read_csv(content: bytes):
    assert content.startswith(b"\xef\xbb\xbf")
    return list(csv.reader(io.StringIO(content.decode("utf-8-sig"), newline=""), delimiter=";"))


def test_export_cells(tmp_path):
    store = Store(tmp_path / "argos.db")
    ts = 1_790_000_000.0
    store._log_days = store._client_days = 36500                                 # that date never expires here
    store.add_dns([{"ts": ts, "client": "192.168.50.7", "name": n, "qtype": "A", "status": "blocked", "reason": "lista; \"x\"\nção",
                    "policy": "default", "ms": 1.5} for n in ("=cmd|'/c calc'!A1", "+1", "-1", "@SUM(1)", "\tx", "\rx", "a=b.example")])
    store.event("info", "config", "@todos", {"é": "=1"})
    store.flush()
    head, *rows = read_csv(b"".join(logs.export_csv(store, "dns", {}, ZoneInfo("America/Sao_Paulo"), False)))
    assert head == ["Data e hora", "Resultado", "Site", "Computador", "Tipo", "Motivo", "Política", "Tempo (ms)"]
    assert [r[2] for r in rows] == ["a=b.example", "'\rx", "'\tx", "'@SUM(1)", "'-1", "'+1", "'=cmd|'/c calc'!A1"]
    assert rows[0][:2] == ["21/09/2026 11:13:20", "Bloqueado"] and rows[0][5:] == ["lista; \"x\"\nção", "default", "1,5"]
    _, row = read_csv(b"".join(logs.export_csv(store, "events", {}, ZoneInfo("America/Sao_Paulo"), False)))
    assert row[1:] == ["Informação", "config", "'@todos", '{"é": "=1"}']
    store.close()


def test_export_is_paged_and_cut(tmp_path, monkeypatch):
    monkeypatch.setattr(logs, "EXPORT_PAGE", 10)
    store = Store(tmp_path / "argos.db")
    t0 = time.time() - 5000
    store.add_fw([{"ts": t0 + i, "rule": "default", "action": "drop", "dport": i} for i in range(35)])
    store.flush()

    def ports(**filters):
        parts = list(logs.export_csv(store, "fw", filters, ZoneInfo("UTC"), False))
        rows = read_csv(b"".join(parts))[1:]
        return len(parts), [int(r[7]) if len(r) > 1 else r[0][:29] for r in rows]
    cut = "Arquivo cortado em 20 linhas."
    assert ports() == (4, list(range(34, -1, -1)))
    assert ports(since=t0 + 5, until=t0 + 8) == (1, [8, 7, 6, 5]) and ports(rule="outra") == (1, [])
    monkeypatch.setattr(logs, "EXPORT_ROWS", 20)
    assert ports() == (3, list(range(34, 14, -1)) + [cut])
    assert ports(until=t0 + 19) == (3, list(range(19, -1, -1)))                      # exactly the limit: nothing was cut
    monkeypatch.setattr(logs, "EXPORT_ROWS", 15)
    assert ports()[1][-2:] == [20, "Arquivo cortado em 15 linhas."]
    store.close()


def test_export_route(ready, tmp_path):                                           # noqa: F811
    store = ready.ctx.store = Store(tmp_path / "argos.db")
    store.add_dns([{"client": "192.168.50.7", "name": "exemplo.com.br", "status": "allowed", "policy": "default"},
                   {"client": "192.168.50.8", "name": "outro.example", "status": "blocked", "policy": "default"}])
    store.add_fw([{"src": "192.168.50.7", "action": "drop", "rule": "default"}])
    store.flush()
    use_modules(ready, logs.module)
    url = "/api/logs/dns/export"
    r = ready.admin.get(url + "?client=192.168.50.7&status=allowed&since=1")
    assert r.status_code == 200 and r.headers["content-type"] == "text/csv; charset=utf-8" and r.headers["cache-control"] == "no-store"
    assert r.headers["content-disposition"].startswith('attachment; filename="argos-dns-20')
    assert [x[2:4] for x in read_csv(r.content)] == [["Site", "Computador"], ["exemplo.com.br", "192.168.50.7"]]
    v = ready.viewer.get(url)
    assert "192.168" not in v.text and "Computador" not in v.text and "exemplo.com.br" in v.text
    assert [ready.viewer.get(url + x).status_code for x in ("?client=192.168.50.7", "?q=168.50.7", "?q=exemplo")] == [403, 422, 200]
    assert "192.168.50.7" in ready.viewer.get("/api/logs/fw/export").text           # as in the list
    ready.anon.app = ready.anon._transport.app = ready.admin.app
    assert ready.anon.get(url).status_code == 401
    assert [ready.admin.get(x).status_code for x in ("/api/logs/metric/export", url + "?since=nan", url + "?q=" + "a" * 254)] == [422] * 3
    store.flush()
    said = [(e["message"], e["data"]) for e in reversed(store.events()) if e["source"] == "audit"]
    assert said[0] == ("admin exportou os registros: sites consultados",
                       {"user": "admin", "kind": "dns", "status": "allowed", "client": "192.168.50.7", "since": 1.0})
    assert [d["user"] for _, d in said] == ["admin", "ver", "ver", "ver"]           # what was refused is not an export
    store.close()


def test_the_dns_journal_leaves_room_in_run():
    """systemd 257 refuses daemon-reload with less than 16 MB free in /run, which has 10% of the memory: 47 MB with 512 MB."""
    conf = (Path(__file__).parents[1] / "packaging/journald@argos-dns.conf").read_text()
    assert 47 - int(re.search(r"^RuntimeMaxUse=(\d+)M$", conf, re.M)[1]) >= 16 + 20
