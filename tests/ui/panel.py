"""The real panel for the clumsy-user robot: API, engine, model, sign-in and screens are ARGOS's own. Only the last step,
loading files into the system, is simulated, and nothing here can start a program or reach the network.

    python tests/ui/panel.py PORT DIR        DIR holds the "disk" of this firewall and survives a kill -9

Controls for the robot, outside /api:  POST /robo/reset {"start", "confirm_s"}   POST /robo/mode {...}   GET /robo/state
"""
import asyncio
import base64
import json
import logging
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "tests/ui")]
PORT, DIR = int(sys.argv[1]), Path(sys.argv[2]).resolve()

from argos import contracts                          # before every other part: they copy these names

for name in ("etc", "var", "run"):
    (DIR / name).mkdir(parents=True, exist_ok=True)
contracts.ETC, contracts.VAR, contracts.RUN, contracts.RENDERED = DIR / "etc", DIR / "var", DIR / "run", DIR / "etc/rendered"

import uvicorn

import mock                                          # its invented office and its live figures
from argos import api, diagnosis, engine as eng, packages, pfsense, power, setup_cli, sync, updater, wizard
from argos.auth import hash_password, verify_password
from argos.contracts import Context
from argos.model import Config
from argos.store import Store

PASSWORD, TOKEN = "argos-demo-1", "ARGOS-DEMO-TOKEN"
MODE = {"confirm_s": 4, "apply_s": 0.05, "fail": "", "role": "master", "peer": True, "mute": 0, "found": []}
HTTP = {"applies": 0, "errors": [], "power": []}
now = {}                                             # the running engine and its application


def guard(event, args):
    """The last line of defence: this runs on somebody's work computer."""
    if event in ("subprocess.Popen", "os.system", "os.exec", "os.posix_spawn", "os.fork", "os.forkpty"):
        raise FileNotFoundError(2, "programas não rodam no painel de teste")
    if event in ("socket.connect", "socket.sendto", "socket.sendmsg") and not (isinstance(args[1], tuple) and args[1][0] in ("127.0.0.1", "::1")):
        raise ConnectionRefusedError(111, "sem rede no painel de teste")


class Simulated:
    """A real module whose files go nowhere."""

    def __init__(self, real):
        self.real, self.name = real, real.name
        if self.name == "dns":
            real._load = real._run_locked = real._open_locked = lambda *_: None      # unbound is not here to be told

        if self.name == "devices":
            real._settle = lambda *_: None           # nor nftables

    def __getattr__(self, name):
        if name == "unload":                         # the engine asks with hasattr
            raise AttributeError(name)
        return getattr(self.real, name)

    def check(self, staged):
        if self.name != "dhcp":
            return []
        return [e for e in self.real.check(staged) if "simulado" not in e]      # its own checks; dnsmasq is not here

    def apply(self, cfg, node, changed):
        time.sleep(MODE["apply_s"] / 14)
        if MODE["fail"] == self.name:
            MODE["fail"] = ""                        # the way back works, as after a passing fault
            raise RuntimeError("falha simulada")
        if hasattr(self.real, "cfg"):
            self.real.cfg = cfg

    async def run(self, ctx):
        return None


def start_config(kind):
    if kind == "novo":                               # what the installer writes on the first day
        return wizard.build({"site_name": "Cartório de Teste", "node": "a", "state": "SP", "class": 1, "filter": {"mode": "deny", "exempt": []},
                             "lan": {"device": "eth2", "address": "192.168.0.1/24"}, "wans": [{"device": "eth0", "mode": "dhcp", "name": "Fibra"}],
                             "sync": None, "dhcp": {"enabled": True, "start": "192.168.0.100", "end": "192.168.0.200"}, "ha": None})
    doc = json.loads(mock.demo().json())
    doc["vpn"]["wireguard"][0]["peers"][1]["public_key"] = base64.b64encode(b"bruno" * 6 + b"!!").decode()
    if kind == "grande":                             # years of use by a big office
        net = lambda n: f"10.{n >> 8}.{n & 255}.10"
        doc["firewall"]["aliases"] += [{"id": f"g{n}", "kind": "address", "description": f"Grupo {n}", "values": [net(n * 9 + k) for k in range(9)]} for n in range(200)]
        doc["firewall"]["rules"] += [{"id": f"r{n}", "description": f"Regra antiga {n}", "action": "drop", "interfaces": ["lan"], "protocol": "tcp",
                                      "source": {"address_aliases": [f"g{n % 200}"]}, "destination": {"ports": [str(2000 + n)]}} for n in range(500)]
        doc["dns"]["policies"] += [{"id": f"p{n}", "name": f"Setor {n}", "clients": [net(5000 + n)], "blocked_domains": [f"site{k}.setor{n}.example" for k in range(500)]} for n in range(20)]
        doc["devices"]["known"] += [{"id": f"dv{n}", "name": f"Computador {n}", "macs": [f"02:00:00:00:{n >> 8:02x}:{n & 255:02x}"]} for n in range(400)]
    if kind == "sozinho":
        doc["ha"].update(enabled=False, virtual_ips=[])
    return Config.parse_obj(doc)


HAVE = set(mock.demo().packages)                     # what Debian has installed
HASHED = hash_password(PASSWORD)


def boot(after_cut=False):
    """What `argos daemon` does, minus the tasks that touch the system."""
    if now:
        now["store"].close()
    store = Store(contracts.VAR / "argos.db")
    engine = eng.Engine([Simulated(m) for m in eng.load_modules()], store)
    ctx = Context(node=engine.node, get_config=engine.running_config, store=store)
    app = api.create_app(engine, ctx, metrics=mock_metrics, wizard=wizard, setup_cli=setup_cli, sync=sync, routers=[packages, updater, pfsense, diagnosis], web=ROOT / "web")
    engine.start()
    now.update(store=store, engine=engine, ctx=ctx, app=app)
    # After the power comes back the screens answer before the background work begins.
    threading.Timer(1.5 if after_cut else 0, lambda: [setattr(m.real, "ctx", ctx) for m in engine.modules if hasattr(m.real, "ctx")]).start()
    live()


def live():
    if "app" not in now:                             # between two visits
        return
    e, ctx = now["engine"], now["ctx"]
    cfg = e.running_config()
    ctx.state["ha_role"] = MODE["role"] if cfg.ha.enabled else "standalone"
    ctx.state["peer"] = {"reachable": MODE["peer"], "revision": e.current()[0], "in_sync": not e.pending(), "name": "argos-b", "role": "backup"} if cfg.ha.enabled else None
    ctx.state["gateways"] = {g.id: {"up": True, "latency_ms": 12.0, "loss_pct": 0, "since": 1.7e9, "active": n == 0, "dead": False} for n, g in enumerate(cfg.gateways)}


class mock_metrics:
    @staticmethod
    def snapshot(ctx):
        live()
        return {"cpu_pct": 12.0, "mem_pct": 31.4, "disk_pct": 12.8, "conntrack": {"count": 900, "max": 262144}, "dns": {"queries_24h": 100, "blocked_24h": 10}, "fw": {"drops_24h": 5},
                "interfaces": [{"id": i.id, "device": i.device, "role": i.role, "up": True, "addresses": (i.addresses or {}).get("a", []), "rx_bps": 1e6, "tx_bps": 1e5} for i in ctx.get_config().interfaces]}


def reset(kind="par"):
    if now:
        now["store"].close()
        now.clear()
    for name in ("etc", "var", "run"):
        shutil.rmtree(DIR / name, ignore_errors=True)
        (DIR / name).mkdir()
    (DIR / "run/ha.state").write_text("MASTER")
    if kind == "primeiro":
        (DIR / "etc/setup.token").write_text(TOKEN)
    else:
        doc = json.loads(start_config(kind).json())
        doc["system"]["users"] = [{"username": "admin", "password_hash": HASHED, "role": "admin"}, {"username": "consulta", "password_hash": HASHED, "role": "viewer"}]
        eng.Engine([Simulated(m) for m in eng.load_modules()]).apply(Config.parse_obj(doc), "instalador", "Configuração inicial", confirm=False)
    HTTP.update(applies=0, errors=[], power=[])
    boot()


def state():
    e = now["engine"]
    with e._lock():                                  # not in the middle of a change
        return _state(e)


def _state(e):
    rev, cfg, sha = e.current()
    disk = json.loads((DIR / "etc/config.json").read_text()) if (DIR / "etc/config.json").exists() else {"revision": 0}
    files = {} if not rev and not e.pending() else {p: f.content for fs in e.render(e.running_config())[0].values() for p, f in fs.items()}
    whole = files == {str(p): p.read_text() for p in (DIR / "etc/rendered").rglob("*") if p.is_file()}      # the files in use are those of the configuration in force
    return {"revision": rev, "sha": sha, "pending": e.pending(), "disk": disk["revision"], "users": [u.username for u in cfg.system.users if u.role == "admin"],
            "config": json.loads(cfg.json()), "revisions": len(e.revisions()), "whole": whole, **HTTP}


def fill(rows, days):
    """Old log lines, straight into the file: the store's own path would take an hour."""
    store = now["store"]
    store.flush()
    span, since = days * 86400, time.time() - days * 86400
    with store._wlock:
        db = store._db
        db.execute("BEGIN")
        seq = f"WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < {int(rows)}) "
        db.execute(f"INSERT INTO dns {seq} SELECT i, {since} + i * {span / rows}, '192.168.0.' || (i % 200 + 20), 'site' || (i % 5000) || '.example', 'A', CASE i % 7 WHEN 0 THEN 'blocked' ELSE 'allowed' END, '', 'default', 4 FROM n")
        db.execute(f"INSERT INTO fw {seq} SELECT i, {since} + i * {span / rows}, 'default', 'drop', 'w0', NULL, 'tcp', '203.0.113.' || (i % 250), 40000, '198.51.100.2', i % 9000, 60 FROM n")
        db.execute(f"INSERT INTO events {seq.replace(str(int(rows)), str(min(int(rows), 100000)))} SELECT i, {since} + i * {span / min(rows, 100000)}, 'info', 'wan', 'Acontecimento ' || i, NULL FROM n")
        db.execute("COMMIT")
        store._ids.update(dns=rows, fw=rows, events=min(rows, 100000))


async def asgi(scope, receive, send):
    path = scope.get("path", "")
    if not path.startswith("/robo/"):
        if scope["type"] == "http" and path == "/api/config/apply":
            HTTP["applies"] += 1

        began = time.monotonic()

        async def watch(message):
            if path == "/api/stream" and began < MODE["mute"]:
                return                               # the cable is up and nobody answers, as after a restart
            if message["type"] == "http.response.start" and message["status"] >= 500 and message["status"] not in (502, 503):      # those two are answers, in words
                HTTP["errors"].append(f"{scope['method']} {path}: {message['status']}")
            await send(message)
        app = now.get("app")
        if not app:                                  # between two visits
            await send({"type": "http.response.start", "status": 503, "headers": [(b"content-length", b"0")]})
            return await send({"type": "http.response.body"})
        return await app(scope, receive, watch)
    body = b""
    while True:
        m = await receive()
        body += m.get("body", b"")
        if not m.get("more_body"):
            break
    data, loop, out = json.loads(body or b"{}"), asyncio.get_running_loop(), {}
    try:
        if path == "/robo/reset":
            MODE.update(confirm_s=4, apply_s=0.05, fail="", role="master", peer=True, mute=0, found=[])
            MODE.update({k: v for k, v in data.items() if k in MODE})
            eng.CONFIRM_S = eng.MOVED_S = MODE["confirm_s"]
            await loop.run_in_executor(None, reset, data.get("start", "par"))
        elif path == "/robo/mode":
            MODE.update(data)
            if data.get("mute"):
                MODE["mute"] = time.monotonic()
            eng.CONFIRM_S = eng.MOVED_S = MODE["confirm_s"]
            live()
        elif path == "/robo/fill":
            await loop.run_in_executor(None, fill, data["rows"], data["days"])
            return await answer(send, 200, {})
        elif path == "/robo/log":                    # what the network does while somebody looks: {"dns": [...], "fw": [...], "seen": [...]}
            for kind, add in (("dns", now["store"].add_dns), ("fw", now["store"].add_fw), ("seen", now["store"].saw)):
                if data.get(kind):
                    add(data[kind])
            for e in data.get("events", []):
                now["store"].event(*e)
            await loop.run_in_executor(None, now["store"].flush)
        elif path == "/robo/logout":                 # the session ends by itself: twelve hours later, or another boot
            now["app"].state.auth._sessions.clear()
        elif path == "/robo/keys":                   # which of these passwords still opens the door, and no more waiting after wrong ones
            now["app"].state.auth._fails.clear()
            users = [u for u in now["engine"].current()[1].system.users if u.role == "admin"]
            out = {"open": next(([u.username, w] for u in users if not u.totp_secret for w in data["words"] if verify_password(w, u.password_hash)), None)}
        out, code = {**await loop.run_in_executor(None, state), **out}, 200
    except Exception as e:
        logging.exception("robo")
        out, code = {"error": repr(e)}, 500
    await answer(send, code, out)


async def answer(send, code, out):
    data = json.dumps(out).encode()
    await send({"type": "http.response.start", "status": code, "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(data)).encode())]})
    await send({"type": "http.response.body", "body": data})


def ticks():
    while True:
        time.sleep(0.25)
        try:
            if "app" in now:
                now["engine"].tick()
        except Exception:
            if "app" in now:
                logging.exception("tick")


subprocess.run = lambda args, *a, text=False, **k: subprocess.CompletedProcess(args, 1, *(["", "simulado"] if text else [b"", b"simulado"]))
api.devices = lambda: mock.devices()
api.services = lambda: {u: "active" for u in api.UNITS}
api._run = lambda *a, **k: {"ok": True, "output": f"{a[0]}: resposta simulada\n4 packets transmitted, 4 received, 0% packet loss"}
api.check_port = lambda x: {"ok": True, "output": f"porta {x.port} aberta em {api._host(x.target)}"}
api.wake = lambda device, mac: None
api.capture = lambda device, x: b"pcap"
# The looks at the cards, the kernel and the wire are not for somebody's work computer. {"mode": {"found": [...]}} plants what they would find.
diagnosis.CHECKS[:] = [(k, label, full, check if k in ("units", "files") else lambda *_, k=k: [dict(f) for f in MODE["found"] if f["check"] == k]) for k, label, full, check in diagnosis.CHECKS]
packages.missing = lambda id_: [] if id_ in HAVE else ["simulado"]
packages.busy = updater.busy = lambda: False
packages.apt_install = lambda id_: (time.sleep(0.5), HAVE.add(id_))
power.Power.go = lambda self, action: (HTTP["power"].append(action), self._stay())
setup_cli.check_kernel = lambda cfg: None

if __name__ == "__main__":
    logging.basicConfig(level=logging.WARNING)
    sys.addaudithook(guard)
    eng.CONFIRM_S = eng.MOVED_S = MODE["confirm_s"]
    if (DIR / "etc/config.json").exists() or (DIR / "etc/setup.token").exists():
        boot(True)                                   # power is back: only what is on the disk remains
    else:
        reset()
    threading.Thread(target=ticks, daemon=True).start()
    uvicorn.run(asgi, host="127.0.0.1", port=PORT, log_level="error", timeout_graceful_shutdown=1, lifespan="off")
