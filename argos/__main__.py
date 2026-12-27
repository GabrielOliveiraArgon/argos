"""argos daemon | setup | status | apply FILE | rollback | render --out DIR | passwd USER"""
import argparse
import asyncio
import contextlib
import getpass
import importlib
import json
import logging
import os
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
from pathlib import Path

from .auth import hash_password, keep_identity
from .contracts import RENDERED, Context
from .engine import ApplyError, Engine, as_dict, explain, load_document, load_modules, load_part, write_atomic
from .model import Config

log = logging.getLogger("argos")


# ---------- daemon ----------
def opens(crt: Path, key: Path) -> bool:
    try:
        ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(crt, key, lambda: "")      # never asks at the terminal
        return True
    except (OSError, ValueError):                    # ssl.SSLError is an OSError
        return False


def ensure_tls(etc: Path) -> tuple:
    """A pair that does not open, as a power cut leaves, is made again: without it there is no panel and no pair."""
    crt, key = etc / "tls.crt", etc / "tls.key"
    if not opens(crt, key):
        if crt.exists() or key.exists():
            log.warning("o certificado do painel não abre, vou fazer outro")
        name = socket.gethostname()
        with tempfile.TemporaryDirectory() as d:     # 0700
            subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
                            "-days", "3650", "-subj", f"/CN={name[:64]}", "-addext", f"subjectAltName=DNS:{name}",
                            "-keyout", f"{d}/key", "-out", f"{d}/crt"], check=True, capture_output=True, timeout=60)
            write_atomic(key, Path(d, "key").read_bytes(), 0o600)
            write_atomic(crt, Path(d, "crt").read_bytes(), 0o600)
    return str(crt), str(key)


def listen(port: int) -> socket.socket:
    v6 = socket.has_ipv6 and Path("/proc/net/if_inet6").exists()
    return socket.create_server(("::" if v6 else "0.0.0.0", port), family=socket.AF_INET6 if v6 else socket.AF_INET,
                                dualstack_ipv6=v6, backlog=128)


class Web:
    """Serves on the port in force and, while a change of port waits for confirmation, on the new one too."""

    def __init__(self, app, tls: tuple, store):
        self.app, self.tls, self.store = app, tls, store
        self.servers: dict = {}                      # port -> (server, task)
        self.failed: set = set()

    async def follow(self, ports: set) -> None:
        import uvicorn

        class Server(uvicorn.Server):
            def capture_signals(self):               # the daemon handles signals
                return contextlib.nullcontext()

        for port, (server, task) in list(self.servers.items()):
            if port not in ports or task.done():
                del self.servers[port]
                await self._stop(server, task)
        for port in ports - set(self.servers):
            try:
                sock = listen(port)
            except OSError as e:
                if port not in self.failed:
                    self.failed.add(port)
                    self.store.event("error", "web", f"Não foi possível abrir a porta {port}: {e.strerror}")
                continue
            self.failed.discard(port)
            server = Server(uvicorn.Config(self.app, ssl_certfile=self.tls[0], ssl_keyfile=self.tls[1], lifespan="off",
                                           log_level="warning", access_log=False, server_header=False,
                                           proxy_headers=False, timeout_keep_alive=30))
            self.servers[port] = server, asyncio.create_task(server.serve(sockets=[sock]))

    @staticmethod
    async def _stop(server, task) -> None:
        server.should_exit = True
        done, _ = await asyncio.wait({task}, timeout=2)
        if not done:                                 # open event streams never finish by themselves
            server.force_exit = True
            done, _ = await asyncio.wait({task}, timeout=2)
        if not done:
            task.cancel()

    async def close(self) -> None:
        await asyncio.gather(*(self._stop(*x) for x in self.servers.values()))


async def supervise(name: str, run, ctx: Context) -> None:
    """A part that crashes comes back; one that returns had nothing to do."""
    while True:
        try:
            return await run(ctx)
        except Exception as e:
            log.exception("%s stopped", name)
            ctx.store.event("error", name, f"A tarefa {name} parou e será reiniciada: {e}")
        await asyncio.sleep(5)


async def daemon() -> None:
    from . import metrics, setup_cli, sync, wizard
    from .api import create_app, without_diagnosis
    from .contracts import VAR
    from .store import Store

    stop, loop = asyncio.Event(), asyncio.get_running_loop()
    for s in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(s, stop.set)
    VAR.mkdir(parents=True, exist_ok=True)
    store = Store(VAR / "argos.db")
    engine = Engine(load_modules(), store)
    ctx = Context(node=engine.node, get_config=engine.running_config, store=store)
    optional = [p for p in map(load_part, ("argos.packages", "argos.updater", "argos.pfsense")) if p]
    try:
        optional.append(importlib.import_module("argos.diagnosis"))
    except Exception:
        without_diagnosis(ctx)
    app = create_app(engine, ctx, metrics=metrics, wizard=wizard, setup_cli=setup_cli, sync=sync, routers=optional,
                     web=Path(__file__).parent.parent / "web")
    web = Web(app, ensure_tls(engine.etc), store)
    await loop.run_in_executor(None, engine.start)   # before the web: an apply must not race with it
    tasks = [asyncio.create_task(supervise(n, run, ctx)) for n, run in
             [(m.name, m.run) for m in engine.modules] + [("metrics", metrics.run)] +
             [(p.__name__.split(".")[-1], p.run) for p in optional if hasattr(p, "run")]]
    while not stop.is_set():
        try:
            await web.follow({engine.current()[1].system.web_port, engine.running_config().system.web_port})
            await loop.run_in_executor(None, engine.tick)
        except Exception:                            # a bad tick must not take the interface down
            log.exception("tick")
        with contextlib.suppress(asyncio.TimeoutError):
            await asyncio.wait_for(stop.wait(), 1)
    for t in tasks:
        t.cancel()
    await asyncio.gather(*tasks, return_exceptions=True)
    await web.close()
    await loop.run_in_executor(None, store.close)


# ---------- commands ----------
def cmd_status(engine: Engine, _args) -> None:
    from .api import services
    rev, cfg, sha = engine.current()
    p = engine.pending()
    print(f"Nó {engine.node}, revisão {rev} ({sha[:12]}), porta {cfg.system.web_port}")
    if p:
        print(f"Revisão {p['revision']} aguardando confirmação")
    for unit, state in services().items():
        print(f"{unit}: {state}")


def cmd_apply(engine: Engine, args) -> None:
    doc = json.loads(Path(args.file).read_text())
    n = engine.apply(load_document(doc.get("config", doc)), "terminal", args.comment, confirm=False)
    print(f"Revisão {n} em vigor")


def cmd_rollback(engine: Engine, _args) -> None:
    if engine.rollback():
        return print(f"Alteração cancelada, revisão {engine.current()[0]} em vigor")
    rev, cur, _ = engine.current()
    older = [r["revision"] for r in engine.revisions() if r["revision"] < rev]
    if not older:
        sys.exit("não há revisão anterior")
    cfg = Config.parse_obj(keep_identity(as_dict(engine.revision(older[0])), cur))
    n = engine.apply(cfg, "terminal", f"Restaura a revisão {older[0]}", confirm=False)
    print(f"Revisão {older[0]} restaurada como revisão {n}")


def cmd_render(engine: Engine, args) -> None:
    files, errors = engine.render(engine.current()[1])
    if errors:
        raise ApplyError(errors)
    for f in (f for fs in files.values() for f in fs.values()):
        write_atomic(args.out / Path(f.path).relative_to(RENDERED), f.content.encode(), f.mode)
        print(f.path)


def cmd_passwd(engine: Engine, args) -> None:
    """The way back in for whoever lost the password or the phone: also turns the one-time code off."""
    if sys.stdin.isatty():
        password = getpass.getpass("Nova senha: ")
        if getpass.getpass("Repita: ") != password:
            sys.exit("as senhas não conferem")
    else:
        password = sys.stdin.readline().rstrip("\n")
    doc = as_dict(engine.current()[1])
    users = doc["system"]["users"]
    user = next((u for u in users if u["username"] == args.user), None)
    if not user:
        if users:
            sys.exit(f"usuário não encontrado, existem: {', '.join(u['username'] for u in users)}")
        user = {"username": args.user, "role": "admin"}
        users.append(user)
    user.update(password_hash=hash_password(password), totp_secret=None)
    engine.apply(Config.parse_obj(doc), "terminal", f"Troca a senha de {args.user}", confirm=False)
    print("Senha trocada, o código do autenticador foi desligado")


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    if sys.argv[1:2] == ["setup"]:                   # has its own options
        from . import setup_cli
        sys.exit(setup_cli.main(sys.argv[2:]))
    p = argparse.ArgumentParser(prog="argos")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("daemon")
    sub.add_parser("setup")
    sub.add_parser("status").set_defaults(run=cmd_status)
    s = sub.add_parser("apply")
    s.add_argument("file")
    s.add_argument("--comment", default="Aplicado pelo terminal")
    s.set_defaults(run=cmd_apply)
    sub.add_parser("rollback").set_defaults(run=cmd_rollback)
    s = sub.add_parser("render")
    s.add_argument("--out", type=Path, required=True)
    s.set_defaults(run=cmd_render)
    s = sub.add_parser("passwd")
    s.add_argument("user")
    s.set_defaults(run=cmd_passwd)
    args = p.parse_args()
    if os.geteuid() != 0:
        sys.exit("execute como root")
    if args.cmd == "daemon":
        return asyncio.run(daemon())
    try:
        args.run(Engine(load_modules()), args)
    except (ApplyError, ValueError, OSError) as e:
        for x in e.errors if isinstance(e, ApplyError) else explain(e):
            print(f"erro: {x['path']}: {x['message']}" if x["path"] else f"erro: {x['message']}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
