"""Guest portal: decisions with an invented kernel, then real packets and the real page in network namespaces of their own.

`unshare -rnm python tests/test_portal.py` runs the second part alone: no root, and the machine's network is not touched.
"""
import asyncio
import importlib.util
import ipaddress
import json
import os
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path
from types import ModuleType, SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent))
from argos import portal_app                            # noqa: E402
from argos.contracts import Context                     # noqa: E402
from argos.model import Config                          # noqa: E402
from argos.modules import portal                        # noqa: E402

if importlib.util.find_spec("argos.engine") is None:    # this module alone, without the core
    engine, auth = ModuleType("argos.engine"), ModuleType("argos.auth")
    engine.write_atomic = lambda path, data, mode, owner=None: path.write_bytes(data)
    auth.require_admin = lambda: "admin"
    sys.modules.update({"argos.engine": engine, "argos.auth": auth})

G1, G2, FREE = "02:00:00:00:00:01", "02:00:00:00:00:02", "02:00:00:00:00:03"
NETWORK = {
    "packages": ["portal"],
    "interfaces": [{"id": "lan", "device": "lan0", "role": "lan", "mode": "static", "addresses": {"a": ["192.0.2.1/24"]}},
                   {"id": "guest", "device": "opt0", "role": "opt", "mode": "static",
                    "addresses": {"a": ["198.51.100.1/24", "fd00:3::1/64"]}},
                   {"id": "wan1", "device": "wan0", "role": "wan"}, {"id": "sync", "device": "sync0", "role": "sync"}],
    "firewall": {"rules": [{"id": "all", "action": "allow"}, {"id": "all_in", "action": "allow", "direction": "input"}]},
}
HA = {"enabled": True, "secret": "x" * 32, "nodes": {"a": {"sync_address": "203.0.113.101"}, "b": {"sync_address": "203.0.113.102"}},
      "virtual_ips": [{"id": "v4", "interface": "guest", "vrid": 7, "address": "198.51.100.9/24"},
                      {"id": "v6", "interface": "guest", "vrid": 8, "address": "fd00:3::9/64"}]}


def config(top=None, **p):
    return Config.parse_obj({**NETWORK, **(top or {}), "portal": {"interfaces": ["guest"], **p}})


def nft_check(text):
    return subprocess.run(["unshare", "-rn", "nft", "-c", "-f", "-"], input=text, capture_output=True, text=True)


try:
    NFT = nft_check("table inet t { }").returncode == 0
except FileNotFoundError:
    NFT = False
needs_nft = pytest.mark.skipif(not NFT, reason="needs nft and unprivileged namespaces: the rules were not checked by nftables")


@pytest.fixture
def lab(tmp_path, monkeypatch):
    """A portal that is on, with its nft commands in `sent` and the neighbours in `near`."""
    x = SimpleNamespace(sent=[], events=[], units=[], near={"198.51.100.11": G1, "198.51.100.12": G2, "198.51.100.13": FREE})

    def nft(*args, text=None):
        x.sent.append(text or " ".join(args))
        return SimpleNamespace(returncode=0, stdout="", stderr="")
    monkeypatch.setattr(portal, "_nft", nft)
    monkeypatch.setattr(portal, "_systemctl", lambda *a: x.units.append(a) or SimpleNamespace(returncode=0, stderr=""))
    monkeypatch.setattr(portal, "STATE", tmp_path / "portal.json")
    m = x.m = portal.PortalModule()
    monkeypatch.setattr(m, "_mac", lambda address: x.near.get(str(address)))
    m.ctx = Context(node="a", get_config=lambda: m.cfg, state={"ha_role": "standalone"},
                    store=SimpleNamespace(event=lambda *a: x.events.append(a)))
    x.enter = lambda n, code="": m.answer({"op": "enter", "address": f"198.51.100.1{n}", "code": code})
    x.state = lambda n: m.answer({"op": "state", "address": f"198.51.100.1{n}"})
    x.use = lambda cfg: m.apply(cfg, "a", [portal.PATH])
    return x


@pytest.fixture
def web(lab):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from argos.auth import require_admin
    app = FastAPI()
    app.include_router(lab.m.router(None, lab.m.ctx), prefix="/api/portal")
    app.dependency_overrides[require_admin] = lambda: "ana"
    return TestClient(app)


# ---------- configuration ----------
def test_off_without_package_or_network(lab):
    for cfg in (config({"packages": []}), config(interfaces=[])):
        assert lab.m.render(cfg, "a") == []
        lab.use(cfg)
        assert ("stop", portal.UNIT) in lab.units and lab.sent[-1] == "delete table inet argos_portal"
        assert lab.m.status() == {"active": False, "warnings": []}


def test_refuses_a_network_that_opens_the_panel():
    render = portal.PortalModule().render
    with pytest.raises(ValueError, match="painel"):
        render(config(interfaces=["lan"]), "a")
    with pytest.raises(ValueError, match="painel"):
        render(config({"system": {"web_interfaces": ["guest"]}}), "a")
    assert render(config({"system": {"web_interfaces": ["sync"]}}, interfaces=["lan"]), "a")


def test_free_text_stays_out_of_the_rules():
    rules, page = portal.PortalModule().render(config(title='x"; } evil', terms="evil\n<b>"), "a")
    assert "evil" not in rules.content and json.loads(page.content)["terms"] == "evil\n<b>" and page.mode == 0o644


@needs_nft
@pytest.mark.parametrize("cfg", [
    config(), config(allowed_macs=[FREE, FREE.upper(), G1]), config({"ha": HA}),
    config({"interfaces": NETWORK["interfaces"][:2]}),
    config({"dns": {"policies": [{"id": "default", "name": "x", "default_action": "deny", "only_resolved": True}]}})])
def test_nftables_accepts(cfg):
    text = portal.ruleset(cfg)
    r = nft_check(text + text + portal._sessions({G1: {"end": time.time() + 60}}, time.time()))
    assert r.returncode == 0, r.stderr


def test_the_page_answers_on_the_virtual_address():
    text = portal.ruleset(config({"ha": HA}))
    assert "dnat ip to 198.51.100.9:8081" in text and "dnat ip6 to [fd00:3::9]:8081" in text and "redirect" not in text


# ---------- who gets in ----------
def test_accept(lab):
    lab.use(config(session_minutes=60, allowed_macs=[FREE]))
    assert lab.state(1) == {"open": False} and lab.state(3) == {"open": True, "left": None}
    assert lab.enter(1) == {"open": True, "left": 60} == lab.state(1)
    assert f"{G1} timeout 3600s" in lab.sent[-1] and lab.state(2) == {"open": False}
    assert lab.m.answer({"op": "enter", "address": "192.0.2.50"}) == {"error": "unavailable"}   # not a neighbour there
    assert lab.events[0][:2] == ("info", "portal")


@pytest.mark.parametrize("ask", [None, [], {}, 5, {"address": "x", "op": "enter"}, {"address": None}, {"address": "1.1.1.1"},
                                 {"address": ["198.51.100.11"], "op": "enter"}])
def test_nonsense_from_the_page(lab, ask):
    lab.use(config())
    assert lab.m.answer(ask) == {"error": "invalid"}


def test_only_the_active_node_lets_in(lab):
    lab.use(config())
    for role in ("backup", "fault", None):
        lab.m.ctx.state["ha_role"] = role
        assert lab.enter(1) == {"error": "unavailable"}


def test_voucher_is_for_one_device_and_ends(lab, web, monkeypatch):
    lab.use(config(method="voucher", session_minutes=60))
    codes = web.post("/api/portal/vouchers", json={"count": 2, "minutes": 30}).json()["vouchers"]
    code = codes[0]["code"]
    assert len({c["code"] for c in codes}) == 2 and lab.enter(1, "") == {"error": "bad_code"}
    assert lab.enter(1, f" {code.lower()} ") == {"open": True, "left": 30}
    assert lab.enter(2, code) == {"error": "bad_code"}
    assert web.get("/api/portal").json()["vouchers"] == {"free": 1, "used": 1}
    assert not any(code in str(e) or code.replace("-", "") in str(e) for e in lab.events)
    later = time.time() + 31 * 60
    monkeypatch.setattr(portal.time, "time", lambda: later)
    assert lab.state(1) == {"open": False} and lab.enter(1, code) == {"error": "bad_code"}
    lab.m.tick()
    assert portal._read()["sessions"] == {} and list(portal._read()["vouchers"]) == [codes[1]["id"]]


def test_unused_voucher_expires(lab, web, monkeypatch):
    lab.use(config(method="voucher"))
    code = web.post("/api/portal/vouchers", json={"count": 1, "days": 1}).json()["vouchers"][0]["code"]
    later = time.time() + 86401
    monkeypatch.setattr(portal.time, "time", lambda: later)
    assert lab.enter(1, code) == {"error": "bad_code"}


def test_attempts_are_limited(lab, web, monkeypatch):
    lab.use(config(method="voucher"))
    code = web.post("/api/portal/vouchers", json={"count": 1}).json()["vouchers"][0]["code"]
    for _ in range(portal.TRIES):
        assert lab.enter(1, "AAAAAAAA") == {"error": "bad_code"}
    assert lab.enter(1, code) == {"error": "slow_down"}             # even the right one
    assert "open" in lab.enter(2, code)                             # nobody else pays for it
    later = time.time() + portal.TRY_S + 1
    monkeypatch.setattr(portal.time, "time", lambda: later)
    lab.m.tick()
    assert not lab.m.tries and lab.enter(1, "AAAAAAAA") == {"error": "bad_code"}
    lab.m.all_tries.extend([later] * portal.TRIES_ALL)              # someone who changes MAC at each attempt
    lab.near["198.51.100.14"] = "02:00:00:00:00:04"
    assert lab.enter(4, "AAAAAAAA") == {"error": "slow_down"}


def test_full(lab, monkeypatch):
    monkeypatch.setattr(portal, "MAX_SESSIONS", 1)
    lab.use(config())
    assert "open" in lab.enter(1) and lab.enter(2) == {"error": "full"}


def test_the_largest_state_fits_in_what_ha_copies():
    v = {"code": "A" * 8, "minutes": 43200, "until": time.time(), "mac": G1}
    s = {"start": time.time(), "end": time.time(), "address": "fd00:1111:2222:3333:4444:5555:6666:7777", "voucher": "a" * 12}
    doc = {"sessions": {f"{n:017}": s for n in range(portal.MAX_SESSIONS)}, "vouchers": {f"{n:012}": v for n in range(portal.MAX_VOUCHERS)}}
    assert len(json.dumps(doc, separators=(",", ":"))) < 1 << 20


# ---------- node switch, damage ----------
def test_backup_loads_what_the_active_node_wrote(lab):
    lab.m.ctx.state["ha_role"] = "backup"
    lab.use(config())
    portal.STATE.write_text(json.dumps({"sessions": {G2: {"start": 1, "end": time.time() + 600}}, "vouchers": {}}))
    lab.m.tick()
    assert G2 in lab.sent[-1] and lab.m.serving is False and ("restart", portal.UNIT) not in lab.units
    n = len(lab.sent)
    lab.m.tick()
    assert len(lab.sent) == n                                       # nothing new, nothing done


def test_damaged_state_never_reaches_nft(lab):
    good = {"start": 1, "end": time.time() + 600}
    for text in ("", "[]", "{\"sessions\": 5}", json.dumps({"sessions": {"x } ; flush ruleset": good, G1: {"start": 1, "end": "1s } evil"}, G2: good}})):
        portal.STATE.write_text(text)
        lab.use(config())
        assert "ruleset" not in lab.sent[-1] and "evil" not in lab.sent[-1]
    assert G2 in lab.sent[-1]


def test_a_page_that_does_not_start_is_told(lab, monkeypatch):
    lab.use(config())
    monkeypatch.setattr(portal, "_systemctl", lambda *a: SimpleNamespace(returncode=1, stderr="no"))
    with pytest.raises(RuntimeError):
        lab.m.tick()
    assert lab.m.status()["warnings"]


# ---------- API ----------
def test_api(lab, web):
    lab.use(config())
    lab.enter(1)
    got = web.get("/api/portal").json()
    assert got["active"] and [s["mac"] for s in got["sessions"]] == [G1]
    assert web.delete(f"/api/portal/sessions/{G2}").status_code == 404
    assert web.delete(f"/api/portal/sessions/{G1.upper()}").json() == {"ok": True}
    assert lab.state(1) == {"open": False} and G1 not in lab.sent[-1]
    for bad in ({}, {"count": 0}, {"count": 201}, {"count": 1, "minutes": 1}, {"count": 1, "days": 0}):
        assert web.post("/api/portal/vouchers", json=bad).status_code == 422
    lab.use(config(method="voucher"))
    v = web.post("/api/portal/vouchers", json={"count": 1}).json()["vouchers"][0]
    assert "open" in lab.enter(1, v["code"])
    assert web.delete(f"/api/portal/vouchers/{v['id']}").json() == {"ok": True} and lab.state(1) == {"open": False}
    assert web.get("/api/portal/vouchers").json() == {"vouchers": []}
    assert [e[1] for e in lab.events].count("audit") == 3
    lab.m.ctx.state["ha_role"] = "backup"
    assert web.post("/api/portal/vouchers", json={"count": 1}).status_code == 409


def test_vouchers_before_the_portal_is_on(lab, web):
    lab.use(config({"packages": []}))
    assert web.post("/api/portal/vouchers", json={"count": 200}).status_code == 200


# ---------- the page ----------
SETTINGS = {"title": "<script>x</script>", "terms": "<img src=x>\n$left ${x}", "method": "accept"}


def test_page_escapes_everything():
    out = portal_app.page(SETTINGS, {"open": False}, "a <b>").decode()
    assert "<script" not in out and "<img" not in out and "&lt;img src=x&gt;\n$left ${x}" in out and "a &lt;b&gt;" in out
    assert "Aceitar e conectar" in out and 'name="code"' not in out
    assert 'name="code"' in portal_app.page({**SETTINGS, "method": "voucher"}, {"open": False}).decode()
    assert "<form" not in portal_app.page(SETTINGS, {"error": "unavailable"}, "x").decode()
    assert "mais 8 horas" in portal_app.page(SETTINGS, {"open": True, "left": 480}).decode()


def test_duration():
    assert [portal_app.duration(n) for n in (1, 30, 60, 90, 480, 1440, 43200)] == \
        ["1 minuto", "30 minutos", "1 hora", "90 minutos", "8 horas", "1 dia", "30 dias"]


def test_home():
    assert portal_app.home(("::ffff:198.51.100.1", 8081, 0, 0)) == "http://198.51.100.1:8081/"
    assert portal_app.home(("fd00:3::1", 8081, 0, 0)) == "http://[fd00:3::1]:8081/"
    assert portal_app.home(("fe80::1%opt0", 8081, 0, 2)) is None


def test_http(tmp_path, monkeypatch):
    """The real server on loopback, with a daemon that lets in whoever says OPENOPEN."""
    asked = []
    (tmp_path / "portal.json").write_text(json.dumps(SETTINGS))
    monkeypatch.setattr(portal_app, "PAGE", tmp_path / "portal.json")
    monkeypatch.setattr(portal_app, "SOCKET", str(tmp_path / "s"))
    monkeypatch.setattr(portal_app, "REQUEST_S", 1)

    async def daemon(reader, writer):
        q = json.loads(await reader.readline())
        asked.append(q)
        writer.write(json.dumps({"open": True, "left": 5} if q.get("code") == "OPENOPEN" else
                                {"error": "bad_code"} if q["op"] == "enter" else {"open": False}).encode() + b"\n")
        writer.close()

    async def scene():
        server = portal_app.Server()
        web = await asyncio.start_server(server.client, "127.0.0.1", 0, limit=portal_app.MAX_HEAD)
        port = web.sockets[0].getsockname()[1]

        async def say(data):
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
            writer.write(data)
            try:
                return (await reader.read()).decode()
            except ConnectionError:
                return ""
            finally:
                writer.close()

        def form(body, extra=b""):
            return b"POST / HTTP/1.1\r\nHost: 127.0.0.1:8081\r\nContent-Length: " + str(len(body)).encode() + b"\r\n" + extra + b"\r\n" + body
        HOME = b"GET / HTTP/1.1\r\nHost: 127.0.0.1:8081\r\n\r\n"
        down = await say(HOME)
        assert down.startswith("HTTP/1.1 503") and "indispon" in down
        unix = await asyncio.start_unix_server(daemon, str(tmp_path / "s"))
        for path in (b"/generate_204", b"/"):
            got = await say(b"GET " + path + b" HTTP/1.1\r\nHost: evil.example\r\n\r\n")
            assert got.startswith("HTTP/1.1 302") and "Location: http://127.0.0.1:8081/\r\n" in got and "evil" not in got
        got = await say(HOME)
        assert got.startswith("HTTP/1.1 200") and "<form" in got and "default-src 'none'" in got
        got = await say(HOME.replace(b"GET", b"HEAD"))
        assert got.startswith("HTTP/1.1 200") and got.endswith("\r\n\r\n")
        assert "text/css" in await say(b"GET /portal.css HTTP/1.1\r\n\r\n")
        assert (await say(b"GET /../portal.css HTTP/1.1\r\n\r\n")).startswith("HTTP/1.1 302")
        assert (await say(form(b"code=OPENOPEN"))).startswith("HTTP/1.1 303")
        assert (await say(form(b"code=%3Cb%3E"))).startswith("HTTP/1.1 403")
        assert asked[-1] == {"op": "enter", "address": "127.0.0.1", "code": "<b>"}
        for bad in (b"\r\n\r\n", b"PUT / HTTP/1.1\r\n\r\n", b"GET /\r\n\r\n", b"POST / HTTP/1.1\r\n\r\n", form(b"x" * 1025), form(b"\xff"),
                    b"POST / HTTP/1.1\r\nContent-Length: -1\r\n\r\n", b"POST / HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nab",
                    form(b"a=1&b=2&c=3&d=4&e=5&f=6"), b"GET / HTTP/1.1\r\nX: " + b"a" * 20000 + b"\r\n\r\n"):
            assert (await say(bad))[:12] in ("HTTP/1.1 400", ""), bad[:60]
        start = time.monotonic()
        many = await asyncio.gather(*(say(b"GET / HTTP/1.1\r\n") for _ in range(portal_app.MAX_OPEN_EACH + 5)))
        assert not any(many) and time.monotonic() - start < 3       # those who never finish are cut
        assert not server.open and (await say(HOME)).startswith("HTTP/1.1 200")
        web.close(), unix.close()
    asyncio.run(scene())


# ---------- real packets ----------
@needs_nft
def test_with_real_packets():
    r = subprocess.run(["unshare", "-rnm", sys.executable, __file__], capture_output=True, text=True, timeout=180)
    if r.returncode == 77:
        pytest.skip(r.stdout)
    assert r.returncode == 0, r.stdout + r.stderr


def packets():
    """g1, g2 and tv are guests, office is the inside, srv the internet. The firewall, when it is in this tree, is told to
    let everything through: all that is refused is ours."""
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
        for c in ("mount --make-rprivate /", "mount -t tmpfs none /run", "ip netns add srv", "ip link set lo up", "ip link add opt0 type bridge"):
            sh(c)
    except RuntimeError as e:
        print(f"namespaces are not available: {e}")
        sys.exit(77)

    def host(ns, port, v4, v6, mac=None):
        """A host on a cable to `port`: the bridge of the guests, or an interface of its own."""
        near = f"p{ns}" if port == "opt0" else port
        gw4, gw6 = (str(ipaddress.ip_interface(a).network[1]) for a in (v4, v6))
        if ns != "srv":
            sh(f"ip netns add {ns}")
        for c in (f"ip link add {near} type veth peer name eth0 {f'address {mac} ' if mac else ''}netns {ns}", f"ip link set {near} up",
                  *([f"ip link set {near} master opt0"] if port == "opt0" else []), f"ip -n {ns} link set lo up", f"ip -n {ns} link set eth0 up",
                  f"ip -n {ns} addr add {v4} dev eth0", f"ip -n {ns} addr add {v6} dev eth0 nodad",
                  f"ip -n {ns} route add default via {gw4}", f"ip -n {ns} -6 route add default via {gw6}"):
            sh(c)
    host("g1", "opt0", "198.51.100.11/24", "fd00:3::11/64", G1)
    host("g2", "opt0", "198.51.100.12/24", "fd00:3::12/64", G2)
    host("tv", "opt0", "198.51.100.13/24", "fd00:3::13/64", FREE)
    host("office", "lan0", "192.0.2.10/24", "fd00:1::10/64")
    host("srv", "wan0", "203.0.113.9/24", "fd00:2::9/64")
    for a, dev in (("198.51.100.1/24", "opt0"), ("192.0.2.1/24", "lan0"), ("203.0.113.1/24", "wan0"),
                   ("fd00:3::1/64", "opt0"), ("fd00:1::1/64", "lan0"), ("fd00:2::1/64", "wan0")):
        sh(f"ip addr add {a} dev {dev}{' nodad' if ':' in a else ''}")
    sh("ip link set opt0 up")
    Path("/proc/sys/net/ipv4/ip_forward").write_text("1")
    Path("/proc/sys/net/ipv6/conf/all/forwarding").write_text("1")

    serve = ("import socket, threading, sys\n"
             "def loop(s):\n"
             "    while True:\n"
             "        c = s.accept()[0]\n"
             "        threading.Thread(target=talk, args=(c,), daemon=True).start()\n"
             "def talk(c):\n"
             "    with c:\n"
             "        while d := c.recv(4096):\n"
             "            if b'GET' in d: return c.sendall(b'HTTP/1.0 200 OK\\r\\n\\r\\nREAL')\n"
             "            c.sendall(d)\n"
             "for p in map(int, sys.argv[1:]): threading.Thread(target=loop, args=(socket.create_server(('::', p), family=socket.AF_INET6, dualstack_ipv6=True),)).start()\n")
    children = [subprocess.Popen(["ip", "netns", "exec", ns, sys.executable, "-c", serve, "80", "443"], stderr=subprocess.DEVNULL)
                for ns in ("srv", "office", "g2")]
    children.append(subprocess.Popen([sys.executable, "-c", serve, "8443", "22"], stderr=subprocess.DEVNULL))

    tmp = Path("/run/argos")
    tmp.mkdir()
    portal.STATE, portal.PATH = tmp / "state.json", str(tmp / "portal.nft")
    portal.shutil = SimpleNamespace(chown=lambda *a: None)              # www-data does not exist in here
    up = {"page": None}

    def systemctl(action, *_):
        if action == "restart":
            up["page"] = subprocess.Popen([sys.executable, "-c", "import sys, asyncio, pathlib; sys.path.insert(0, sys.argv[1]); "
                                           "from argos import portal_app as p; p.PAGE = pathlib.Path('/run/argos/page.json'); asyncio.run(p.main())",
                                           str(Path(__file__).parent.parent)])
        elif action == "stop" and up["page"]:
            up["page"].terminate()
            up["page"] = None
        return SimpleNamespace(returncode=0 if action != "is-active" or up["page"] else 3, stderr="")
    portal._systemctl = systemctl
    m = portal.PortalModule()
    ctx = Context(node="a", get_config=lambda: m.cfg, state={"ha_role": "standalone"}, store=SimpleNamespace(event=lambda *a: None))

    def use(cfg):
        if importlib.util.find_spec("argos.modules.firewall"):
            from argos.modules import firewall
            (tmp / "argos.nft").write_text(firewall.module.render(cfg, "a")[0].content)
            sh(f"nft -f {tmp}/argos.nft")
        rules, page = m.render(cfg, "a")
        (tmp / "portal.nft").write_text(rules.content)
        (tmp / "page.json").write_text(page.content)
        expect("nft -c accepts the file", m.check({portal.PATH: Path(portal.PATH)}), [])
        m.apply(cfg, "a", [portal.PATH])

    def http(ns, url, *more):
        r = sh(f"ip netns exec {ns} curl -gs -m 4 -w |%{{http_code}}|%{{redirect_url}} {' '.join(more)} {url}", ok=False)
        body, code, to = r.stdout.rsplit("|", 2)
        return SimpleNamespace(body=body, code=int(code), to=to)

    def tcp(ns, to, port):
        code = f"import socket; socket.create_connection(('{to}', {port}), 1)"
        return subprocess.run(["ip", "netns", "exec", ns, sys.executable, "-c", code], capture_output=True).returncode == 0

    def ping(ns, to, *more):
        return sh(f"ip netns exec {ns} ping -n -c1 -W1 {' '.join(more)} {to}", ok=False).returncode == 0
    v4, v6 = "203.0.113.9", "fd00:2::9"
    page4, page6 = "http://198.51.100.1:8081/", "http://[fd00:3::1]:8081/"
    try:
        use(config(session_minutes=60, allowed_macs=[FREE], terms="Uso livre."))
        threading.Thread(target=lambda: asyncio.run(m.run(ctx)), daemon=True).start()
        time.sleep(3)
        expect("before: the web leads to the page, IPv4 and IPv6", [http("g1", f"http://{a}/x").to for a in (v4, f"[{v6}]")], [page4, page6])
        expect("before: nothing else passes", [tcp("g1", v4, 443), tcp("g1", v6, 443), ping("g1", v4), ping("g1", v6)], [False] * 4)
        expect("before: the page opens with its terms", "Uso livre." in http("g1", page4).body)
        expect("the device that skips the portal goes straight", [http("tv", f"http://{v4}/").body, ping("tv", v6)], ["REAL", True])
        sent = http("g1", page4, "-d", "ok=1")
        expect("accepting sends back to the page", (sent.code, sent.to), (303, page4))
        expect("the page tells how long", "mais 1 hora" in http("g1", page4).body)
        expect("after: the internet, IPv4 and IPv6", [http("g1", f"http://{v4}/").body, http("g1", f"http://[{v6}]/").body, tcp("g1", v4, 443), ping("g1", v6)],
               ["REAL", "REAL", True, True])
        expect("after: a new IPv6 address of the same device passes", sh("ip -n g1 addr add fd00:3::99/64 dev eth0 nodad").returncode == 0 and ping("g1", v6, "-I", "fd00:3::99"))
        expect("the other guest is still outside", [http("g2", f"http://{v4}/").code, ping("g2", v4)], [302, False])
        for who in ("g1", "tv"):
            expect(f"{who} never reaches the office", [tcp(who, a, p) for a in ("192.0.2.10", "fd00:1::10") for p in (80, 443)] + [ping(who, "192.0.2.10")], [False] * 5)
            expect(f"{who} never reaches the panel or SSH, at any address of ARGOS",
                   [tcp(who, a, p) for a in ("198.51.100.1", "192.0.2.1", "203.0.113.1", "fd00:3::1", "fd00:1::1") for p in (8443, 22)], [False] * 10)
        expect("the office reaches a guest and the panel", [tcp("office", "198.51.100.12", 443), tcp("office", "192.0.2.1", 8443)], [True, True])
        for _ in range(3):
            use(config(session_minutes=60, allowed_macs=[FREE]))
        expect("reloading the rules keeps the session", http("g1", f"http://{v4}/").body, "REAL")
        sh("nft delete table inet argos_portal")
        m.apply(m.cfg, "a", [])
        expect("a table that vanished comes back with the session", [ping("g1", v4), ping("g2", v4)], [True, False])

        hold = subprocess.Popen(["ip", "netns", "exec", "g1", sys.executable, "-uc", f"""
import socket, time
s = socket.create_connection(('{v4}', 443), 2); s.settimeout(1)
while True:
    try: s.sendall(b'x'); s.recv(9); print('ok')
    except OSError: print('cut'); break
    time.sleep(.2)"""], stdout=subprocess.PIPE, text=True)
        expect("an open connection works", hold.stdout.readline(), "ok\n")
        doc = portal._read()
        doc["sessions"][G1]["end"] = time.time() + 3
        portal.STATE.write_text(json.dumps(doc))                        # as if the other node had sent it
        end = time.monotonic() + 12
        while (line := hold.stdout.readline()) == "ok\n" and time.monotonic() < end:
            pass
        expect("the end of the session cuts even an open connection", line, "cut\n")
        expect("and leads to the page again", http("g1", f"http://{v4}/").to, page4)

        use(config(method="voucher"))
        portal.STATE.write_text(json.dumps({"sessions": {}, "vouchers": {"v1": {"code": "ABCDEFGH", "minutes": 30, "until": time.time() + 900}}}))
        expect("a wrong code", (http("g2", page6, "-d", "code=AAAAAAAA").code, ping("g2", v4)), (403, False))
        expect("the right code, typed by hand, over IPv6", (http("g2", page6, "-d", "code=abcd-efgh").code, ping("g2", v4), ping("g2", v6)), (303, True, True))
        expect("the same code in another device", http("g1", page4, "-d", "code=ABCDEFGH").code, 403)
        got = [http("g1", page4, "-d", "code=AAAAAAAA").code for _ in range(10)][-1]
        expect("too many attempts", got, 429)

        sh("ip addr add 198.51.100.9/24 dev opt0")
        use(config({"ha": HA}))
        expect("in a pair, the page is on the virtual address", http("g1", f"http://{v4}/").to, "http://198.51.100.9:8081/")
        ctx.state["ha_role"] = "backup"
        time.sleep(4)
        expect("the backup stops the page and keeps the sessions", (up["page"], tcp("g1", "198.51.100.1", 8081), ping("g2", v4), ping("g1", v4)), (None, False, True, False))
        flood = """
import socket
for _ in range(300):
    s = socket.socket(); s.setblocking(False); s.connect_ex(('198.51.100.1', 8081)); s.close()"""
        subprocess.run(["ip", "netns", "exec", "g1", sys.executable, "-c", flood])
        rules = sh("nft -a list set inet argos_portal knocks").stdout
        expect("who knocks too fast is counted by MAC", G1 in rules)
        m.unload()
        expect("unload leaves nothing", (m._table(), http("g1", f"http://{v4}/").body), (False, "REAL"))
    finally:
        for c in children + ([up["page"]] if up["page"] else []):
            c.terminate()
    sys.stdout.flush()
    os._exit(1 if failed else 0)                        # the loop of run() has no end


if __name__ == "__main__":
    packets()
