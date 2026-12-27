"""One firewall of the network lab: the real engine and modules inside a network namespace.

Started by mundo.py as `ip netns exec fwa python3 no.py a STATE_DIR`. Reads one JSON order per line, answers one line.
Two things are replaced, because there is no systemd in here: units are run by `Units`, with the command lines of
packaging/, and addresses are set by `Addresses` instead of systemd-networkd.
"""
import asyncio
import json
import os
import re
import shlex
import signal
import subprocess
import sys
import threading
import time
import traceback
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
NODE, STATE = sys.argv[1], Path(sys.argv[2])


def sh(command, check=True):
    r = subprocess.run(command, shell=True, capture_output=True, text=True)
    if check and r.returncode:
        raise RuntimeError(f"{command}: {r.stderr.strip()}")
    return r.stdout


def own_files():
    """/etc and /var/lib of this node survive its power loss, /run does not."""
    for d in ("etc", "etc.w", "var"):
        (STATE / d).mkdir(parents=True, exist_ok=True)
    sh(f"mount -t overlay o -o lowerdir=/etc,upperdir={STATE}/etc,workdir={STATE}/etc.w /etc")
    sh(f"mount --bind {STATE}/var /var/lib && mount -t tmpfs t /run && mkdir -p /run/argos /run/lock /run/systemd/netif/leases")
    Path("/etc/argos").mkdir(exist_ok=True)


class Units:
    """systemctl for the units of ARGOS: ExecStart, ExecStartPost and Restart of the real files."""

    def __init__(self):
        self.want, self.running, self.lock = set(), {}, threading.RLock()
        self.starts = {}
        threading.Thread(target=self._watch, daemon=True).start()

    @staticmethod
    def _unit(name):
        base, _, arg = name.removesuffix(".service").partition("@")
        file = next(p for p in (ROOT / "packaging" / f"{base}{'@' if arg else ''}.service",
                                ROOT / "packaging/units" / f"{base}{'@' if arg else ''}.service") if p.exists())
        text = file.read_text().replace("%i", arg)
        return text, re.findall(r"^ExecStart=(.+)$", text, re.M)[0], re.findall(r"^ExecStartPost=(.+)$", text, re.M)

    def start(self, name):
        with self.lock:
            name = name.removesuffix(".service")
            self.want.add(name)
            if name in self.running and self.running[name].poll() is None:
                return
            text, run, post = self._unit(name)
            m = re.search(r"^ConditionPathExists=(.+)$", text, re.M)
            if m and not Path(m[1]).exists():
                return
            for src, dst in re.findall(r"^BindReadOnlyPaths=(\S+?):(\S+)$", text, re.M):
                if subprocess.run(["mountpoint", "-q", dst]).returncode:
                    Path(dst).mkdir(parents=True, exist_ok=True) if Path(src).is_dir() else Path(dst).touch()
                    sh(f"mount --bind {src} {dst}")
            log = open(f"/run/{name}.log", "a")
            self.running[name] = subprocess.Popen(shlex.split(run), stdout=log, stderr=log, stdin=subprocess.DEVNULL)
            self.starts[name] = self.starts.get(name, 0) + 1
        for line in post:
            for _ in range(20):
                time.sleep(0.2)
                if not subprocess.run(shlex.split(line), capture_output=True).returncode:
                    break

    def stop(self, name):
        with self.lock:
            name = name.removesuffix(".service")
            self.want.discard(name)
            p = self.running.pop(name, None)
        if p and p.poll() is None:
            p.terminate()
            try:
                p.wait(10)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait()

    def alive(self, name):
        p = self.running.get(name.removesuffix(".service"))
        return bool(p) and p.poll() is None

    def ctl(self, *args):
        verb, names = args[0], [a for a in args[1:] if not a.startswith("-")]
        if verb == "list-units":
            return "".join(f"{n}.service loaded active running x\n" for n in list(self.running) if "openvpn@" in n and n in self.want)
        if verb == "is-active":
            return "active\n" if self.alive(names[0]) else "inactive\n"
        for n in names:
            if verb == "stop":
                self.stop(n)
            elif verb in ("start", "restart"):
                if verb == "restart":
                    self.stop(n)
                self.start(n)
            elif verb in ("reload", "reload-or-restart"):
                if not self.alive(n):
                    self.start(n)
                elif "charon" in n:
                    sh("swanctl --load-all --noprompt")
                else:
                    self.running[n].send_signal(signal.SIGHUP)
            elif verb == "kill":
                if self.alive(n):
                    self.running[n.removesuffix(".service")].send_signal(getattr(signal, "SIG" + args[1].split("=SIG")[1]))
            else:
                raise RuntimeError(f"systemctl {args}: not in this lab")
        return ""

    def _watch(self):
        while True:
            time.sleep(1)
            with self.lock:
                dead = [n for n in self.want if n in self.running and self.running[n].poll() is not None]
            for n in dead:
                time.sleep(1)
                if n in self.want:
                    self.start(n)

    def kill_all(self):
        self.want.clear()
        for p in self.running.values():
            if p.poll() is None:
                p.kill()


REAL = bool(os.environ.get("REDE_REAL"))             # the VM itself is the firewall: its own systemd-networkd, for DHCP links
if not REAL:
    own_files()
from argos import sync                               # noqa: E402
from argos.contracts import Context                  # noqa: E402
from argos.engine import ApplyError, Engine, explain  # noqa: E402
from argos.model import Config                       # noqa: E402
from argos.modules import firewall, ha, network, qos, vpn, wan  # noqa: E402

units = Units()
ha._ctl = lambda *a: units.ctl(*a)
_real_cmd = vpn.cmd
vpn.cmd = lambda *a, **k: units.ctl(*map(str, a[1:])) if a[0] == "systemctl" else _real_cmd(*a, **k)
vpn.ready = lambda package: True


class Addresses:
    """What systemd-networkd does with static addresses, plus the module's own static routes."""
    name = "network"
    had = set()

    def render(self, cfg, node):
        return []

    def check(self, staged):
        return []

    def apply(self, cfg, node, changed):
        want = {(i.device, a) for i in cfg.interfaces if i.enabled and i.mode == "static" for a in i.addresses.get(node, [])}
        for dev, a in self.had - want:
            sh(f"ip addr del {a} dev {dev}", check=False)
        for dev, a in sorted(want - self.had):
            sh(f"ip addr replace {a} dev {dev} {'nodad' if ':' in a else ''}")
        for i in cfg.interfaces:
            if Path(f"/sys/class/net/{i.device}").exists():
                sh(f"ip link set {i.device} up")
        self.had = want
        Path("/proc/sys/net/ipv4/conf/all/rp_filter").write_text("2")
        network.module._routes(cfg)


class Store:
    def __init__(self):
        self.events = []

    def event(self, level, source, message, data=None):
        self.events.append([time.time(), level, source, message])

    def __getattr__(self, name):
        return lambda *a, **k: None


store = Store()
MODULES = [Addresses(), firewall.module, wan.module, qos.module, vpn.module, ha.module]
if os.environ.get("REDE_DNS"):                       # only the cases that need names: unbound takes seconds to load
    from argos.modules import dns, feeds
    _real_run = dns.run

    def _run(*a, **k):
        if a[0] != "systemctl":
            return _real_run(*a, **k)
        out = units.ctl(*a[1:])
        return subprocess.CompletedProcess(a, int(a[1] == "is-active" and out != "active\n"), out, "")
    dns.run = _run
    MODULES[3:3] = [dns.module, feeds.module]
if REAL:
    MODULES = [network.module, firewall.module, wan.module]
eng = Engine(MODULES, store)
eng.set_node(NODE)
ctx = Context(NODE, eng.running_config, store)
loop = None
if REAL:
    ctx.state["ha_role"] = "standalone"


def background():
    """The loops of the daemon, and its door for the other firewall."""
    global loop
    import uvicorn
    from fastapi import FastAPI
    app = FastAPI()
    app.include_router(sync.router(eng, ctx))
    if not Path("/etc/argos/tls.key").exists():
        sh("openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 30 -subj /CN=argos "
           "-keyout /etc/argos/tls.key -out /etc/argos/tls.crt")

    async def ticks():
        while True:
            await asyncio.to_thread(eng.tick)
            await asyncio.sleep(0.5)

    async def main():
        server = uvicorn.Server(uvicorn.Config(app, host="0.0.0.0", port=8443, ssl_certfile="/etc/argos/tls.crt",
                                               ssl_keyfile="/etc/argos/tls.key", log_level="warning", access_log=False))
        server.install_signal_handlers = lambda: None
        await asyncio.gather(ticks(), server.serve(), *(m.run(ctx) for m in MODULES if hasattr(m, "run")))
    loop = threading.Thread(target=lambda: asyncio.run(main()), daemon=True)
    loop.start()


def order(o):
    op = o["op"]
    if op == "apply":
        try:
            cfg = Config.parse_obj(o["doc"])
        except ValueError as e:
            return {"errors": [x["message"] for x in explain(e)], "where": "model"}
        try:
            return {"revision": eng.apply(cfg, "lab", "lab", confirm=o.get("confirm", False)), "errors": []}
        except ApplyError as e:
            return {"errors": [x["message"] for x in e.errors], "where": e.code}
    if op == "start":
        errors = eng.start()
        background()
        return {"errors": errors}
    if op == "confirm":
        return {"revision": eng.confirm()}
    if op == "rollback":
        return {"done": eng.rollback()}
    if op == "state":
        role = ctx.state.get("ha_role")
        return {"role": role, "gateways": ctx.state.get("gateways") or wan.module.status(), "peer": ctx.state.get("peer"),
                "revision": eng.current()[0], "digest": eng.current()[2], "pending": eng.pending(),
                "events": store.events[o.get("since", 0):], "starts": units.starts, "node": eng.node}
    if op == "status":
        return {m.name: m.status() for m in MODULES if hasattr(m, "status")}
    if op == "pause":
        return {"until": dns.module.pause(ctx, o["minutes"])}
    if op == "counters":
        return firewall.module.counters()
    if op == "unload":
        for m in reversed(MODULES[1:]):
            m.unload() if hasattr(m, "unload") else None
        return {}
    if op == "sh":
        r = subprocess.run(o["command"], shell=True, capture_output=True, text=True)
        return {"code": r.returncode, "out": r.stdout, "err": r.stderr}
    if op == "token":
        code = next(r for r in sync_routes() if r.path == "/api/ha/token").endpoint()
        return code if isinstance(code, dict) else {"error": json.loads(code.body)}
    if op == "pair":
        r = next(r for r in sync_routes() if r.path == "/api/ha/pair").endpoint(sync.PairBody(address=o["address"], token=o["token"]))
        return r if isinstance(r, dict) else {"error": json.loads(r.body)["error"]}
    if op == "role":
        r = next(r for r in sync_routes() if r.path == "/api/ha/role").endpoint(sync.RoleBody(action=o["action"]))
        return r if isinstance(r, dict) else {"error": json.loads(r.body)["error"]}
    raise RuntimeError(f"unknown order {op}")


_routes = None


def sync_routes():
    """The handlers of the running router, called as the API does after its own checks."""
    global _routes
    if _routes is None:
        import gc
        from fastapi import APIRouter
        _routes = [r for x in gc.get_objects() if isinstance(x, APIRouter) for r in x.routes
                   if getattr(r, "path", "").startswith("/api/ha/")]
    return _routes


if __name__ == "__main__":
    out = os.fdopen(os.dup(1), "w")                      # nothing else may write to the answers
    os.dup2(os.open(str(STATE / "no.log"), os.O_WRONLY | os.O_CREAT | os.O_APPEND), 1)
    os.dup2(1, 2)
    print(json.dumps({"ready": True}), file=out, flush=True)
    for line in sys.stdin:
        try:
            answer = order(json.loads(line))
        except Exception as e:
            traceback.print_exc()
            answer = {"crash": f"{type(e).__name__}: {e}"}
        print(json.dumps(answer), file=out, flush=True)
    units.kill_all()
    os._exit(0)
