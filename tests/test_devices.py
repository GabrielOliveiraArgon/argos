"""Devices: decisions and counting with an invented kernel, then real packets in network namespaces of their own.

`unshare -rnm python tests/test_devices.py` runs the second part alone: no root, and the machine's network is not touched.
"""
import json
import socket
import sqlite3
import subprocess
import sys
import threading
import time
from datetime import datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from zoneinfo import ZoneInfo

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent))
from argos.contracts import Context                     # noqa: E402
from argos.model import Config, Schedule                # noqa: E402
from argos.modules import devices                       # noqa: E402

PC, PHONE, STRANGER = "02:00:00:00:00:01", "02:00:00:00:00:02", "02:00:00:00:00:03"
NETWORK = {
    "interfaces": [{"id": "lan", "device": "lan0", "role": "lan", "mode": "static",
                    "addresses": {"a": ["192.0.2.1/24", "fd00:1::1/64"], "b": ["192.0.2.3/24"]}},
                   {"id": "wan1", "device": "wan0", "role": "wan"}, {"id": "sync", "device": "sync0", "role": "sync"}],
}
HA = {"enabled": True, "secret": "x" * 32, "nodes": {"a": {"sync_address": "198.51.100.1"}, "b": {"sync_address": "198.51.100.2"}}}


def config(known=(), top=None, **dev):
    known = [{"name": x["id"], **x} for x in known]
    return Config.parse_obj({**NETWORK, **(top or {}), "devices": {"known": known, **dev}})


def nft_check(text):
    return subprocess.run(["unshare", "-rn", "nft", "-c", "-f", "-"], input=text, capture_output=True, text=True)


try:
    NFT = nft_check("table inet t { }").returncode == 0
except FileNotFoundError:
    NFT = False
needs_nft = pytest.mark.skipif(not NFT, reason="needs nft and unprivileged namespaces: the rules were not checked by nftables")


class Kernel:
    """Keeps the text that was loaded and answers with the table a test describes."""

    def __init__(self):
        self.table, self.loaded, self.dropped = {}, [], []

    def nft(self, *args, text=None):
        if text is not None:
            self.loaded.append(text)
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    def count(self, name, *key, n):
        val = {"concat": list(key)} if len(key) > 1 else key[0]
        self.table[name] = [e for e in self.table.get(name, []) if e["elem"]["val"] != val]
        self.table[name].append({"elem": {"val": val, "counter": {"packets": 1, "bytes": n}}})

    def restricted(self):
        """{key: chain} in the last text loaded"""
        out, last = {}, self.loaded[-1]
        for line in last[last.rindex("flush map inet argos_devices restrict_6"):].splitlines()[1:]:
            if "add element inet argos_devices restrict_" not in line:
                continue
            for item in line[line.index("{") + 1:line.rindex("}")].split(", "):
                key, _, verdict = item.strip().rpartition(" : ")
                out[key.split()[0]] = verdict.split()[1]
        return out


@pytest.fixture
def lab(tmp_path, monkeypatch):
    k = Kernel()

    def write(path, doc):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(doc))
    monkeypatch.setattr(devices, "_nft", k.nft)
    monkeypatch.setattr(devices, "_write", write)
    monkeypatch.setattr(devices, "_conntrack", lambda action, a, side: k.dropped.append((a, side)) or "")
    monkeypatch.setattr(devices, "SHARED", tmp_path / "shared")
    monkeypatch.setattr(devices, "BASE", tmp_path / "run" / "devices.json")
    monkeypatch.setattr(devices, "ACCT", tmp_path / "none")
    monkeypatch.setattr(devices.DevicesModule, "_table", lambda self: k.table)
    monkeypatch.setattr(devices.DevicesModule, "_neighbours", lambda self, now: None)
    events, seen = [], []
    store = SimpleNamespace(path=tmp_path / "argos.db", devices=lambda: seen, seen=seen,
                            event=lambda level, source, message, data=None: events.append((data or {}).get("notice", message)))

    def start(cfg):
        m = devices.DevicesModule()
        m.ctx = Context(node="a", get_config=lambda: m.cfg, store=store)
        m.apply(cfg, "a", [devices.PATH])
        return m
    return SimpleNamespace(kernel=k, start=start, store=store, events=events, tmp=tmp_path)


# ---------- rules ----------
def test_no_free_text_and_no_lost_counters():
    text = devices.ruleset(config([{"id": "pc", "name": "Balcão; drop", "macs": [PC]}]), "a")
    assert "Balc" not in text
    assert "delete table" not in text                               # would zero the counters


@needs_nft
@pytest.mark.parametrize("cfg", [
    Config(), config(),
    config([{"id": "pc", "macs": [PC, PHONE], "blocked": True}, {"id": "vpn", "addresses": ["10.9.0.5", "fd00::5"], "blocked": True}],
           {"ha": HA, "packages": ["portal", "qos"]}, approval="enforce", approval_interfaces=["lan"],
           quarantine_allow=["203.0.113.0/24", "203.0.113.5", "2001:db8::/32"]),
])
def test_nftables_accepts(cfg):
    text = devices.ruleset(cfg, "a")
    r = nft_check(text + text)                                      # the second time, over the first
    assert r.returncode == 0, r.stderr


def test_the_other_node_is_never_silenced():
    text = devices.ruleset(config(top={"ha": HA}, approval="enforce", approval_interfaces=["lan"]), "a")
    arrive = [line for line in text.splitlines() if " arrive " in line]
    before = arrive[:next(n for n, line in enumerate(arrive) if "jump gate" in line)]
    assert any("l4proto 112 accept" in line for line in before)
    assert any("192.0.2.3" in line and "198.51.100.2" in line for line in before)


# ---------- decisions ----------
def test_block_and_group_limits(lab):
    now = datetime.now(ZoneInfo("America/Sao_Paulo"))
    other_day = [{"days": [(now.weekday() + 3) % 7]}]
    cfg = config([{"id": "pc", "macs": [PC], "blocked": True}, {"id": "phone", "macs": [PHONE]}, {"id": "free", "macs": [STRANGER]}],
                 {"dns": {"policies": [{"id": "default", "name": "Todos"}, {"id": "desk", "name": "Balcão", "clients": ["192.0.2.0/25"]},
                                       {"id": "one", "name": "Um", "clients": ["192.0.2.9"]}]}},
                 group_limits=[{"policy": "desk", "limits": {"allowed_times": other_day}}])
    m = lab.start(cfg)
    assert lab.kernel.restricted() == {PC: "blocked"}               # the phone's address is not known yet
    m._bind("192.0.2.8", PHONE, time.time())
    m._bind("192.0.2.9", STRANGER, time.time())                     # the most specific group has no limits
    m._settle(cfg, lab.kernel.table)
    assert lab.kernel.restricted() == {PC: "blocked", PHONE: "offline"}
    assert m.states == {"pc": "blocked", "phone": "time", "free": "ok"}
    assert {("192.0.2.8", "-s"), ("192.0.2.8", "-r")} <= set(lab.kernel.dropped)


def test_hours_across_midnight():
    night = [Schedule(days=[4], start="22:00", end="06:00")]        # Friday
    friday = datetime(2026, 12, 25)

    def at(hour, days=0):
        return devices._open(night, friday + timedelta(days=days, hours=hour))
    assert at(23) and at(5, 1) and not at(5) and not at(7, 1) and not at(23, 1)
    assert devices._open([], friday)


def test_pause_is_kept_and_comes_from_the_other_node(lab):
    m = lab.start(config([{"id": "pc", "macs": [PC]}]))
    m.set_pause("pc", time.time() + 90)
    assert f"{PC} timeout 90s : goto blocked" in lab.kernel.loaded[-1]
    lab.kernel.table["restrict_mac"] = [[{"elem": {"val": PC, "timeout": 90, "expires": 89}}, {"goto": {"target": "blocked"}}]]
    n = len(lab.kernel.loaded)
    m.tick()
    assert len(lab.kernel.loaded) == n                              # nothing differs: the kernel is left alone
    devices._write(devices.SHARED / "pauses.json", {"pc": time.time() + 600, "gone": time.time() - 5, "bad": "x"})
    m.tick()
    assert "timeout 600s" in lab.kernel.loaded[-1]
    m.set_pause("pc", None)
    assert lab.kernel.restricted() == {} and json.loads((devices.SHARED / "pauses.json").read_text()) == {}


def test_a_damaged_shared_file_is_ignored(lab):
    (lab.tmp / "shared").mkdir()
    (lab.tmp / "shared" / "pauses.json").write_text("[oops")
    (lab.tmp / "shared" / "usage-b.json").write_text('{"starts": 3, "devices": []}')
    m = lab.start(config([{"id": "pc", "macs": [PC], "limits": {"quota": {"megabytes": 1}}}], {"ha": HA}))
    m.tick()
    assert m.states == {"pc": "ok"}


# ---------- counting ----------
def test_differences_restarts_and_a_later_registration(lab):
    k = lab.kernel
    m = lab.start(config())
    m.tick()                                                        # empty table: the starting point
    k.count("up4", PC, "192.0.2.8", n=1000)
    k.count("down4", "192.0.2.8", n=5000)
    m.tick()
    k.count("up4", PC, "192.0.2.8", n=1500)
    k.count("down4", "192.0.2.8", n=200)                            # expired and began again
    m.tick()
    assert m.totals["day"][PC] == [1500, 5200]
    m.flush()

    k.count("up4", PC, "192.0.2.8", n=1700)                         # while the daemon was stopped
    m = lab.start(config([{"id": "pc", "macs": [PC, PHONE]}]))
    m.tick()
    assert m.totals["month"][PC] == [1700, 5200]
    k.count("up6", PHONE, "fd00:1::8", n=300)
    m.tick()
    figures = m.overview()["devices"][0]
    assert figures["day"] == {"up": 2000, "down": 5200} and figures["addresses"] == ["192.0.2.8", "fd00:1::8"]
    for step in ("hour", "day", "month"):
        assert [(p["up"], p["down"]) for p in m.usage([PC, PHONE], step, 0)] == [(2000, 5200)]
    assert m.name_of("192.0.2.8") == "pc" and m.name_of("192.0.2.99") is None


def test_a_failed_write_loses_nothing(lab):
    m = lab.start(config())
    m.tick()
    lab.kernel.count("up4", PC, "192.0.2.8", n=1000)
    m.tick()
    good, lab.store.path = lab.store.path, lab.tmp / "missing" / "argos.db"
    with pytest.raises(sqlite3.Error):
        m.flush()
    lab.store.path = good
    m.flush()
    m.flush()
    assert m.usage([PC], "day", 0)[0]["up"] == 1000


def test_quota_adds_both_nodes_and_starts_again(lab):
    cfg = config([{"id": "pc", "macs": [PC], "limits": {"quota": {"megabytes": 10, "period": "day", "action": "block"}}}], {"ha": HA})
    m = lab.start(cfg)

    def peer(up):
        devices._write(devices.SHARED / "usage-b.json", {"starts": m.starts, "devices": {"pc": [up, 1_500_000, 0, 0, 0, 0]}})
    m.tick()
    lab.kernel.count("up4", PC, "192.0.2.8", n=6_000_000)
    m.tick()
    assert m.states["pc"] == "ok"
    peer(1_000_000)
    m.tick()
    assert m.states["pc"] == "ok" and lab.events == ["device.quota_80"]
    peer(3_000_000)
    m.tick()
    m.tick()
    assert lab.kernel.restricted() == {PC: "offline"} and lab.events == ["device.quota_80", "device.quota_reached"]
    m.flush()
    assert json.loads((devices.SHARED / "usage-a.json").read_text())["devices"] == {"pc": [6_000_000, 0] * 3}

    again = lab.start(cfg)                                          # a restart must not give the quota back
    assert again.states["pc"] == "quota"
    again._load_totals({p: s + 86400 for p, s in again.starts.items()})
    again._settle(cfg, lab.kernel.table)
    assert again.states["pc"] == "ok"


def test_suspicions(lab):
    m = lab.start(config([{"id": "ap", "macs": [PHONE], "kind": "network"}]))
    lab.kernel.table["routers"] = [{"elem": {"val": STRANGER, "expires": 9}}, {"elem": {"val": PHONE, "expires": 9}}]
    m.tick()
    for n in (10, 20, 30):
        lab.kernel.count("up4", PC, "192.0.2.8", n=n)
        lab.kernel.count("up4", PC, "192.0.2.9", n=n)
        assert "device.mac_conflict" not in lab.events
        m.tick()
    assert sorted(lab.events) == ["device.behind_router", "device.mac_conflict"]


def test_upload_far_above_normal(lab):
    m = lab.start(config([{"id": "pc", "macs": [PC]}]))
    m.tick()
    hour = int(time.time() // 3600 * 3600)
    m.pending = {("hour", hour - 3600 * n, PC): [100_000_000, 0] for n in range(1, 30)}
    lab.kernel.count("up4", PC, "192.0.2.8", n=600_000_000)
    m.flushed = -1e9
    m.tick()
    assert lab.events == ["device.upload_anomaly"]


def test_who_would_be_locked_out(lab):
    m = lab.start(config())
    m._bind("192.0.2.8", PC, time.time(), "lan")
    enforce = {"approval": "enforce", "approval_interfaces": ["lan"]}
    assert m.locks_out(config([{"id": "pc", "macs": [PC], "blocked": True}]), "192.0.2.8")
    assert m.locks_out(config(**enforce), "192.0.2.8")
    assert not m.locks_out(config([{"id": "pc", "macs": [PC]}], **enforce), "192.0.2.8")
    assert not m.locks_out(config([{"id": "x", "macs": [PHONE], "blocked": True}]), "192.0.2.8")


def test_connections():
    out = ("tcp      6 431999 ESTABLISHED src=192.0.2.8 dst=203.0.113.9 sport=50000 dport=443 packets=5 bytes=700 "
           "src=203.0.113.9 dst=198.51.100.7 sport=443 dport=50000 packets=9 bytes=9000 [ASSURED] mark=257 use=1\n")
    assert devices.parse_connections(out, "192.0.2.8", True) == [
        {"address": "192.0.2.8", "direction": "out", "protocol": "tcp", "remote": "203.0.113.9", "port": 443,
         "state": "established", "up": 700, "down": 9000}]
    back = ("udp      17 29 src=203.0.113.9 dst=198.51.100.7 sport=4000 dport=53 packets=1 bytes=60 [UNREPLIED] "
            "src=192.0.2.8 dst=203.0.113.9 sport=53 dport=4000 packets=0 bytes=0 mark=0 use=1\n")
    got = devices.parse_connections(back + "garbage\n", "192.0.2.8", False)
    assert [(c["direction"], c["remote"], c["port"], c["state"], c["down"]) for c in got] == [("in", "203.0.113.9", 53, None, 60)]


# ---------- API ----------
@pytest.fixture
def web(lab):
    auth = pytest.importorskip("argos.auth", reason="the core module is not merged here")
    from fastapi import FastAPI
    from fastapi.responses import JSONResponse
    from fastapi.testclient import TestClient
    users = [{"username": u, "password_hash": "x", "role": r, "site_reports": s}
             for u, r, s in (("root", "admin", False), ("dpo", "viewer", True), ("ana", "viewer", False))]
    m = lab.start(config([{"id": "pc", "macs": [PC], "person": "bia"}], {"system": {"users": users}},
                         site_reports=True, people=[{"id": "bia", "name": "Bia"}]))
    app, who = FastAPI(), {"user": ("root", "admin"), "address": "192.0.2.50"}

    @app.middleware("http")
    async def user(request, call_next):
        request.scope.update(argos_user=who["user"], client=(who["address"], 1))
        return await call_next(request)

    @app.exception_handler(auth.Denied)
    async def denied(_, e):
        return JSONResponse({"code": e.code}, e.status)
    app.include_router(m.router(None, m.ctx), prefix="/api/devices")
    return SimpleNamespace(m=m, who=who, http=TestClient(app))


def test_connections_that_cannot_be_read_say_so(lab, web, monkeypatch):
    def fail(*_):
        raise RuntimeError("conntrack: Operation not permitted")
    monkeypatch.setattr(web.m, "connections", fail)
    r = web.http.get("/api/devices/pc/connections")
    assert r.status_code == 503 and "Tente de novo" in r.json()["detail"]


def test_pause_routes(lab, web):
    url = "/api/devices/pc/pause"
    web.m._bind("192.0.2.8", PC, time.time())
    assert web.http.post(url, json={"minutes": 15}).json()["paused_until"] == pytest.approx(time.time() + 900, abs=5)
    assert web.http.get("/api/devices").json()["devices"][0]["state"] == "paused"
    assert web.http.delete(url).status_code == 200 and web.m.states["pc"] == "ok"
    for body in ({}, {"minutes": 0}, {"minutes": 99999}, {"until": 5}, {"minutes": 5, "until": 5}):
        assert web.http.post(url, json=body).status_code == 422
    assert web.http.post("/api/devices/nobody/pause", json={"minutes": 5}).status_code == 404
    web.who["address"] = "192.0.2.8"
    r = web.http.post(url, json={"minutes": 5})
    assert (r.status_code, r.json()["code"]) == (409, "self_lockout")
    web.who["address"] = "192.0.2.50"
    web.m.ctx.state["ha_role"] = "backup"
    assert web.http.post(url, json={"minutes": 5}).status_code == 409
    web.who["user"] = ("ana", "viewer")
    assert web.http.post(url, json={"minutes": 5}).status_code == 403


def test_strangers_and_usage_by_mac(lab, web):
    lab.store.seen.append({"mac": STRANGER, "address": "192.0.2.77", "interface": "lan", "first_seen": 1.0, "last_seen": time.time()})
    web.m.tick()
    lab.kernel.count("up4", STRANGER, "192.0.2.77", n=500)
    web.m.tick()
    s = web.http.get("/api/devices").json()["strangers"]
    assert [(x["mac"], x["online"], x["waiting"], x["day"]["up"]) for x in s] == [(STRANGER, True, False, 500)]
    assert web.http.get(f"/api/devices/{STRANGER}/usage?step=day").json()["points"][0]["up"] == 500
    assert web.http.get("/api/devices/pc/usage?step=year").status_code == 422
    assert web.http.get("/api/devices/pc/usage?since=nan").status_code == 422


def test_site_reports_need_permission_and_a_reason(lab, web):
    now, m = time.time(), web.m
    m._bind("192.0.2.8", PC, now - 600)
    m._bind("192.0.2.8", PC, now)
    with sqlite3.connect(lab.store.path) as db:
        db.execute("CREATE TABLE dns(id INTEGER PRIMARY KEY, ts REAL, client TEXT, name TEXT, qtype TEXT, status TEXT, reason TEXT, policy TEXT, ms REAL)")
        db.executemany("INSERT INTO dns(ts, client, name, status) VALUES(?,?,?,?)", [
            (now - 300, "192.0.2.8", "a.example", "allowed"), (now - 300, "192.0.2.8", "a.example", "blocked"),
            (now - 5000, "192.0.2.8", "previous-owner.example", "allowed"), (now - 300, "192.0.2.9", "other.example", "allowed")])
    url, reason = "/api/devices/pc/sites", {"X-Argos-Reason": "apura%C3%A7%C3%A3o interna"}
    assert web.http.get(url, headers=reason).status_code == 403     # being admin is not enough
    web.who["user"] = ("dpo", "viewer")
    assert web.http.get(url).status_code == 422
    assert web.http.get(url, headers={"X-Argos-Reason": "linha%0Aoutra linha"}).status_code == 422
    for u in (url, "/api/devices/people/bia/sites"):
        sites = web.http.get(u, headers=reason).json()["sites"]
        assert [(s["name"], s["queries"], s["blocked"], s["periods"]) for s in sites] == [("a.example", 2, 1, 1)]
    assert sum("abriu o relatório" in e for e in lab.events) == 2
    r = web.http.get(f"{url}?since={now - 500}&until={now - 400}", headers=reason).json()
    assert (r["since"], r["until"], r["sites"]) == (now - 500, now - 400, [])       # each limit is its own
    m.cfg.devices.site_reports = False
    assert web.http.get(url, headers=reason).status_code == 409
    m.pruned = -1e9
    m.flush()
    with sqlite3.connect(lab.store.path) as db:
        assert db.execute("SELECT count(*) FROM device_address").fetchone() == (0,)


# ---------- speed classes ----------
def test_speed_class_follows_the_index_and_the_address(lab):
    off = {"id": "off", "macs": [STRANGER], "enabled": False}
    qos = {"packages": ["qos"]}
    m = lab.start(config([off, {"id": "pc", "macs": [PC]}, {"id": "vpn", "addresses": ["10.9.0.5"]}], qos))
    assert "10.9.0.5 : 1:1003" in lab.kernel.loaded[-1]             # disabled ones count
    assert devices._classes(config([{"id": f"d{n}", "addresses": [f"10.9.0.{n}"]} for n in range(1, 11)], qos), {})["10.9.0.10"] == "1:100a"
    lab.kernel.table = {"class_4": [["10.9.0.5", "1:1003"]]}
    n = len(lab.kernel.loaded)
    m.tick()
    assert len(lab.kernel.loaded) == n                              # nothing changed, nothing loaded
    m._bind("192.0.2.8", PC, time.time())
    m.tick()
    assert "192.0.2.8 : 1:1002" in lab.kernel.loaded[-1]            # downloads show only the address
    m.apply(config([{"id": "pc", "macs": [PC]}], qos), "a", [devices.PATH])
    text = lab.kernel.loaded[-1]                                    # one transaction: rules and new numbers
    assert "flush table" in text and "192.0.2.8 : 1:1001" in text and "1:1002" not in text
    assert "meta priority" not in devices.ruleset(config([{"id": "pc", "macs": [PC]}]), "a")


# ---------- real packets ----------
@needs_nft
def test_with_real_packets():
    r = subprocess.run(["unshare", "-rnm", sys.executable, __file__], capture_output=True, text=True, timeout=180)
    if r.returncode == 77:
        pytest.skip(r.stdout)
    assert r.returncode == 0, r.stdout + r.stderr


def packets():
    def sh(cmd, ok=True):
        r = subprocess.run(cmd.split(), capture_output=True, text=True)
        if ok and r.returncode:
            raise RuntimeError(f"{cmd}: {r.stderr}")
        return r

    failed = []

    def expect(what, got, want=True):
        print("PASS" if got == want else "FAIL", what, "" if got == want else f"(got {got!r}, want {want!r})", flush=True)
        if got != want:
            failed.append(what)

    try:
        for c in ("mount --make-rprivate /", "mount -t tmpfs none /run", "ip netns add c1", "ip netns add c2", "ip netns add srv",
                  "ip link set lo up", "ip link add lan0 type bridge", "ip link set lan0 up"):
            sh(c)
    except RuntimeError as e:
        print(f"namespaces are not available: {e}")
        sys.exit(77)
    for n, mac in ((1, PC), (2, PHONE)):
        for c in (f"ip link add p{n} type veth peer name eth0 address {mac} netns c{n}", f"ip link set p{n} master lan0 up",
                  f"ip -n c{n} link set eth0 up", f"ip -n c{n} addr add 192.0.2.1{n}/24 dev eth0",
                  f"ip -n c{n} addr add fd00:1::1{n}/64 dev eth0 nodad", f"ip -n c{n} route add default via 192.0.2.1",
                  f"ip -n c{n} -6 route add default via fd00:1::1"):
            sh(c)
    for c in ("ip addr add 192.0.2.1/24 dev lan0", "ip addr add fd00:1::1/64 dev lan0 nodad", "ip link add wan0 type veth peer name eth0 netns srv",
              "ip link set wan0 up", "ip -n srv link set eth0 up", "ip addr add 203.0.113.1/24 dev wan0", "ip addr add fd00:2::1/64 dev wan0 nodad",
              "ip -n srv addr add 203.0.113.9/24 dev eth0", "ip -n srv addr add fd00:2::9/64 dev eth0 nodad",
              "ip -n srv route add default via 203.0.113.1", "ip -n srv -6 route add default via fd00:2::1"):
        sh(c)
    Path("/proc/sys/net/ipv4/ip_forward").write_text("1")
    Path("/proc/sys/net/ipv6/conf/all/forwarding").write_text("1")

    def serve(s):
        while True:
            s.accept()
    for port in (53, 8443):
        s = socket.create_server(("::", port), family=socket.AF_INET6, dualstack_ipv6=True)
        threading.Thread(target=serve, args=(s,), daemon=True).start()
    time.sleep(2)                                       # bridge ports and IPv6 settle

    def ping(client, to, *more):
        return sh(f"ip netns exec {client} ping -n -c1 -W1 {' '.join(more)} {to}", ok=False).returncode == 0

    def tcp(client, to, port):
        code = f"import socket; socket.create_connection(('{to}', {port}), 1)"
        return subprocess.run(["ip", "netns", "exec", client, sys.executable, "-c", code], capture_output=True).returncode == 0

    tmp = Path("/run/argos-test")
    devices.SHARED, devices.BASE = tmp / "shared", tmp / "base.json"
    devices.SHARED.mkdir(parents=True)
    devices._write = lambda path, doc: path.write_text(json.dumps(doc))
    devices._conntrack = lambda *a: ""                  # the tool is not on every machine
    m = devices.DevicesModule()
    m._neighbours = lambda now: None
    notices = []
    m.ctx = Context(node="a", get_config=lambda: m.cfg, store=SimpleNamespace(
        path=tmp / "argos.db", event=lambda level, source, text, data=None: notices.append((data or {}).get("notice"))))

    def use(cfg):
        path = tmp / "devices.nft"
        path.write_text(m.render(cfg, "a")[0].content)
        expect("nft -c accepts the file", m.check({devices.PATH: path}), [])
        m.apply(cfg, "a", [devices.PATH])

    pc, phone = {"id": "pc", "macs": [PC]}, {"id": "phone", "macs": [PHONE]}
    v4, v6 = "203.0.113.9", "fd00:2::9"
    ping("c1", v4), ping("c1", v6)                      # neighbour discovery
    use(config([pc]))
    m.tick()
    for to in (v4, v6):
        expect(f"learn: a registered device and a stranger reach {to}", (ping("c1", to), ping("c2", to)), (True, True))
    m.tick()
    # one packet of 56 bytes: 84 in IPv4 and 104 in IPv6, each way
    expect("bytes counted, IPv4 plus IPv6, both ways", m.totals["day"].get(PC), [188, 188])
    expect("the stranger is counted by MAC", m.totals["day"].get(PHONE), [188, 188])
    for _ in range(5):
        use(config([pc, phone]))
        ping("c1", v4)
    m.tick()
    expect("reloading the rules keeps the counters", m.totals["day"].get(PC), [188 + 5 * 84] * 2)

    use(config([{**pc, "blocked": True}, phone]))
    expect("blocked: no internet, IPv4 and IPv6", (ping("c1", v4), ping("c1", v6)), (False, False))
    expect("blocked: the other device is not affected", (ping("c2", v4), ping("c2", v6)), (True, True))
    expect("blocked: no panel, but DNS answers", [tcp("c1", a, p) for a in ("192.0.2.1", "fd00:1::1") for p in (8443, 53)], [False, True] * 2)
    sh("ip -n c1 addr add 192.0.2.99/24 dev eth0")
    sh("ip -n c1 addr add fd00:1::99/64 dev eth0 nodad")
    expect("blocked: another address does not help", (ping("c1", v4, "-I", "192.0.2.99"), ping("c1", v6, "-I", "fd00:1::99")), (False, False))
    before = m.totals["day"][PC][:]
    m.tick()
    expect("blocked traffic is not usage", m.totals["day"][PC], before)

    use(config([pc, phone]))
    m.set_pause("pc", time.time() + 6)
    expect("paused", (ping("c1", v4), ping("c1", v6)), (False, False))
    time.sleep(6)
    expect("the pause ends with nobody running", (ping("c1", v4), ping("c1", v6)), (True, True))
    m.set_pause("pc", time.time() + 900)
    m.set_pause("pc", None)
    expect("resumed", ping("c1", v4))

    day = (datetime.now(ZoneInfo("America/Sao_Paulo")).weekday() + 3) % 7
    use(config([{**pc, "limits": {"allowed_times": [{"days": [day]}]}}, phone]))
    expect("out of hours: no internet, the panel opens", (ping("c1", v4), ping("c1", v6), tcp("c1", "192.0.2.1", 8443)), (False, False, True))
    use(config([{"id": "by_ip", "addresses": ["192.0.2.11", "fd00:1::11"], "blocked": True}]))
    expect("blocked by address", (ping("c1", v4, "-I", "192.0.2.11"), ping("c1", v6, "-I", "fd00:1::11"), ping("c1", v4, "-I", "192.0.2.99")),
           (False, False, True))

    use(config([pc], approval="enforce", approval_interfaces=["lan"]))
    expect("enforce: the approved one passes, the stranger waits", (ping("c1", v4), ping("c1", v6), ping("c2", v4), ping("c2", v6)), (True, True, False, False))
    expect("enforce: the stranger gets DNS and nothing else", (tcp("c2", "192.0.2.1", 53), tcp("c2", "192.0.2.1", 8443)), (True, False))
    use(config([pc], approval="enforce", approval_interfaces=["lan"], quarantine_allow=[v4]))
    expect("enforce: the stranger reaches what is allowed", (ping("c2", v4), ping("c2", v6)), (True, False))
    use(config([pc, phone], approval="enforce", approval_interfaces=["lan"]))
    expect("approved", (ping("c2", v4), ping("c2", v6)), (True, True))

    # What qos will see, right after our own chain.
    subprocess.run(["nft", "-f", "-"], text=True, check=True, input="""table inet seen {
        counter up { }
        counter down { }
        counter other { }
        chain f {
            type filter hook forward priority filter + 20
            meta priority != 0 iifname "lan0" counter name up
            meta priority 1:1002 iifname "wan0" counter name down
            meta priority 1:1001 counter name other
        }
    }
""")
    use(config([phone, pc], {"packages": ["qos"]}))
    m.tick()
    m._bind("192.0.2.11", PC, time.time()), m._bind("fd00:1::11", PC, time.time())
    m.tick()
    ping("c1", v4), ping("c1", v6)
    seen = {x["counter"]["name"]: x["counter"]["packets"] for x in json.loads(sh("nft -j list counters table inet seen").stdout)["nftables"] if "counter" in x}
    expect("speed class on the way down, IPv4 and IPv6", seen, {"up": 0, "down": 2, "other": 0})
    use(config([pc, phone], approval="enforce", approval_interfaces=["lan"]))

    m.tick()
    expect("no router suspected so far", m.routers, set())
    ping("c2", v4, "-t", "63")
    m.tick()
    expect("one hop less: there is a router", (m.routers, notices[-1:]), ({PHONE}, ["device.behind_router"]))
    expect("connections are counted by the kernel", devices.ACCT.read_text().strip(), "1")
    m.unload()
    expect("unload leaves nothing", m._table(), None)
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    packets()


def test_addresses_are_in_number_order():
    got = sorted(["fd00::10", "10.0.0.10", "10.0.0.6", "9.9.9.9", "fd00::9", "10.0.0.100"], key=devices.in_order)
    assert got == ["9.9.9.9", "10.0.0.6", "10.0.0.10", "10.0.0.100", "fd00::9", "fd00::10"]
