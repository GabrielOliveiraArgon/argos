"""The HTTP interface. Guard is the one place that decides who may call what: a new route is closed by default."""
import asyncio
import ipaddress
import json
import logging
import re
import socket
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from http.cookies import CookieError, SimpleCookie
from pathlib import Path
from typing import Any, Dict, List, Literal, Optional, Tuple

from fastapi import BackgroundTasks, FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Extra, Field
from starlette.exceptions import HTTPException as StarletteHTTPException

from . import __version__
from .auth import SESSION_S, Auth, Denied, hash_password, keep_identity, keep_pairing, mask, seal, unmask, unresolved, unseal
from .contracts import Context
from .engine import ApplyError, Engine, as_dict, explain, load_document
from .model import Config, norm_domain
from .power import Power

log = logging.getLogger("argos.api")
COOKIE = "argos_session"
PUBLIC = {("GET", "/api/session"), ("POST", "/api/login"), ("POST", "/api/setup"), ("POST", "/api/setup/preview")}
SETUP_DEVICES = "/api/system/devices"                # also open to the first-access page, with the installer's code
# What an editor may send, and the sections of the document that each area opens.
EDITOR_POST = {"/api/config/" + x for x in ("validate", "apply", "confirm", "rollback")}
AREAS = {"dns": ("dns",), "dhcp": ("dhcp", "dhcp_relays"), "firewall": ("firewall",), "devices": ("devices",), "vpn": ("vpn",), "qos": ("qos",),
         "portal": ("portal",)}
PRIVACY = ("site_reports", "unrecorded_policies", "sites_days")        # inside "devices", for administrators only
ADMIN_GET = {"/api/ha/token"}                        # reads that give power away
MAX_BODY, MAX_PUBLIC_BODY = 16 << 20, 64 << 10
STATUS_S = 2
PROFILE = Path(__file__).parent / "data" / "cartorio.json"
UNITS = ("argos-unbound", "argos-dnsmasq", "argos-keepalived", "argos-conntrackd", "argos-ulogd")
# No HSTS: with a self-signed certificate it would turn the browser warning into a dead end.
HEADERS = [(k.encode(), v.encode()) for k, v in {
    "content-security-policy": "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; "
                               "img-src 'self' data:; connect-src 'self'; form-action 'self'; base-uri 'none'; "
                               "frame-ancestors 'none'",
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
    "referrer-policy": "no-referrer",
}.items()]
CODES = {400: "bad_request", 401: "unauthorized", 403: "forbidden", 404: "not_found", 405: "method_not_allowed",
         409: "conflict", 411: "length_required", 413: "too_large", 422: "invalid", 429: "throttled", 503: "unavailable"}
NO_CLIENTS = "seu usuário não tem permissão para ver qual computador acessou cada site"
PT = {"Not Found": "não encontrado", "Method Not Allowed": "método não permitido"}


def failure(status: int, message: str, code: str = "", **extra) -> JSONResponse:
    return JSONResponse({"error": {"code": code or CODES.get(status, "error"), "message": message, **extra}}, status)


class Guard:
    """Plain ASGI, so that the event stream is not buffered."""

    def __init__(self, app, auth: Auth):
        self.app, self.auth = app, auth

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        api = scope["path"] == "/api" or scope["path"].startswith("/api/")

        async def with_headers(message):
            if message["type"] == "http.response.start":
                cache = b"no-store" if api else b"no-cache"
                message = {**message, "headers": [*message["headers"], *HEADERS, (b"cache-control", cache)]}
            await send(message)

        if scope.get("client"):                      # the dual-stack socket shows IPv4 as ::ffff:a.b.c.d
            scope = {**scope, "client": (scope["client"][0].replace("::ffff:", ""), scope["client"][1])}
        refused = self._decide(scope, api)
        await (refused or self.app)(scope, receive, with_headers)

    def _decide(self, scope, api: bool) -> Optional[Response]:
        method, path = scope["method"], scope["path"]
        head = {k.decode("latin1").lower(): v.decode("latin1") for k, v in scope["headers"]}
        public = (method, path) in PUBLIC
        length = head.get("content-length", "0")
        if "transfer-encoding" in head or not length.isdigit():
            return failure(411, "envie o tamanho do conteúdo")
        if int(length) > (MAX_PUBLIC_BODY if public else MAX_BODY):
            return failure(413, "conteúdo grande demais")
        if not api:
            return None                              # static files, and /ha/* which carries its own HMAC
        write = method not in ("GET", "HEAD")
        if write and head.get("x-argos") != "1":     # another site cannot set this header
            return failure(403, "requisição recusada por segurança", "csrf")
        scope["argos_token"] = token = _cookie(head.get("cookie", ""))
        scope["argos_user"] = user = self.auth.user(token)
        if public:
            return None
        if not user:
            if (method, path) == ("GET", SETUP_DEVICES) and "x-argos-token" in head:
                try:
                    self.auth.check_setup(scope["client"][0], head["x-argos-token"])
                    return None
                except Denied as e:
                    return failure(e.status, e.message, e.code)
            return failure(401, "entre para continuar")
        if (write and path != "/api/logout" or path in ADMIN_GET) and user[1] != "admin" and not (user[1] == "editor" and path in EDITOR_POST):
            return failure(403, "apenas administradores podem fazer isso")
        return None


def _cookie(header: str) -> str:
    try:
        c = SimpleCookie(header).get(COOKIE)
    except CookieError:
        return ""
    return c.value if c else ""


def nameless(row: Dict[str, Any]) -> Dict[str, Any]:
    return {k: v for k, v in row.items() if k != "client"}


class Hub:
    """Fans store items out to the open event streams. A slow browser loses items, never memory."""

    def __init__(self):
        self.queues: Dict[asyncio.Queue, asyncio.AbstractEventLoop] = {}

    def publish(self, kind: str, item: Any) -> None:  # any thread
        for q, loop in list(self.queues.items()):
            try:
                loop.call_soon_threadsafe(self._put, q, (kind, item))
            except RuntimeError:                     # that loop has just closed
                self.queues.pop(q, None)

    @staticmethod
    def _put(q: asyncio.Queue, x) -> None:
        if not q.full():
            q.put_nowait(x)


class B(BaseModel):
    class Config:
        extra = Extra.forbid


class LoginIn(B):
    username: str = Field(..., max_length=64)
    password: str = Field(..., max_length=200)
    totp: str = Field("", max_length=10)


class PreviewIn(B):
    token: str = Field(..., max_length=200)
    answers: Dict[str, Any]


class SetupIn(B):
    token: str = Field(..., max_length=200)
    username: str = Field("", max_length=64)         # not asked on the second firewall: users come from the first
    password: str = Field("", max_length=200)
    answers: Optional[Dict[str, Any]] = None         # None: the terminal wizard already made the configuration


class ConfigIn(B):
    config: Dict[str, Any]


class ApplyIn(ConfigIn):
    base_revision: int
    comment: str = Field("", max_length=200)


class BackupIn(B):
    passphrase: str = Field(..., max_length=200)


class RestoreIn(BackupIn):
    file: str
    devices: Dict[str, str] = {}                     # card in the file -> card of this machine, "" for one that will not be used


class CaptureIn(B):
    interface: str
    host: str = ""
    port: Optional[int] = Field(None, ge=1, le=65535)
    protocol: Literal["any", "tcp", "udp", "icmp", "icmp6", "arp"] = "any"
    seconds: int = Field(10, ge=1, le=60)
    packets: int = Field(1000, ge=1, le=10000)


class PowerIn(B):
    action: Literal["restart", "poweroff"]
    confirm: str = Field(..., max_length=100)        # the name of this firewall


class PortIn(B):
    target: str = Field(..., max_length=253)
    port: int = Field(..., ge=1, le=65535)


class WolIn(B):
    interface: str
    mac: str = Field(..., pattern=r"^([0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}$")


class ToolIn(B):
    target: str = Field(..., max_length=253)
    type: Literal["A", "AAAA", "CNAME", "MX", "NS", "PTR", "SOA", "SRV", "TXT"] = "A"   # dns only


# ---------- diagnostics ----------
def _run(*args: str, timeout: int = 20) -> Dict[str, Any]:
    try:
        r = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                           timeout=timeout, env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"})
    except FileNotFoundError:
        return {"ok": False, "output": f"{args[0]} não está instalado"}
    except subprocess.TimeoutExpired:
        return {"ok": False, "output": "tempo esgotado"}
    return {"ok": r.returncode == 0, "output": r.stdout.decode(errors="replace")}


def _host(target: str) -> str:
    """An address or a name; never something a command could take for an option."""
    try:
        return str(ipaddress.ip_address(target.strip()))
    except ValueError:
        name = norm_domain(target)
        if "*" in name:
            raise ValueError("curinga não é permitido aqui")
        return name


def tool_ping(x: ToolIn):
    return _run("ping", "-n", "-c", "4", "-W", "2", "-w", "10", "--", _host(x.target))


def tool_traceroute(x: ToolIn):
    """One ping per TTL, all at once: no extra package."""
    host = _host(x.target)
    with ThreadPoolExecutor(20) as pool:
        hops = list(pool.map(lambda ttl: _run("ping", "-n", "-c", "1", "-W", "2", "-t", str(ttl), "--", host), range(1, 21)))
    lines = []
    for ttl, hop in enumerate(hops, 1):
        who = re.search(r"\b[Ff]rom ([0-9a-fA-F.:]+?):? ", hop["output"])
        ms = re.search(r"time=([\d.]+)", hop["output"])
        lines.append(f"{ttl:2}  {who.group(1) if who else '*'}" + (f"  {ms.group(1)} ms" if ms else ""))
        if hop["ok"]:
            return {"ok": True, "output": "\n".join(lines)}
    return {"ok": False, "output": "\n".join(lines) + "\ndestino não alcançado"}


def tool_dns(x: ToolIn):
    return _run("dig", "+time=3", "+tries=1", "@127.0.0.1", "-t", x.type, "-q", _host(x.target))


def tool_speed(x: ToolIn):
    """TCP for 5 seconds each way, against a computer where somebody left `iperf3 -s` running."""
    host, lines = _host(x.target), []
    for label, way in ("Do ARGOS para lá", ()), ("De lá para o ARGOS", ("-R",)):
        r = _run("iperf3", "-c", host, "-t", "5", "-J", "--connect-timeout", "3000", *way)
        try:
            bps = json.loads(r["output"])["end"]["sum_received"]["bits_per_second"]
        except (ValueError, KeyError, TypeError):
            said = re.search(r'"error":\s*"([^"]+)"', r["output"])
            return {"ok": False, "output": f"Não foi possível medir. O outro computador precisa estar com o iperf3 -s aberto. {said.group(1) if said else r['output'][:200]}"}
        lines.append(f"{label}: {bps / 1e6:.0f} Mbit/s")
    return {"ok": True, "output": "\n".join(lines)}


def tool_connections(x: ToolIn):
    ip = ipaddress.ip_address(x.target.strip())
    family = "ipv6" if ip.version == 6 else "ipv4"
    got = [_run("conntrack", "-L", "-f", family, side, str(ip)) for side in ("-s", "-d")]
    lines = [l for g in got for l in g["output"].splitlines() if not l.startswith("conntrack v")]
    return {"ok": all(g["ok"] for g in got), "output": "\n".join(dict.fromkeys(lines[:1000]))}


_capturing = threading.Lock()


def capture(device: str, x: CaptureIn) -> bytes:
    """A pcap file: at most 2000 bytes of each of 10000 packets, so it always fits in memory."""
    want = [[] if x.protocol == "any" else [x.protocol], ["host", str(ipaddress.ip_address(x.host.strip()))] if x.host else [],
            ["port", str(x.port)] if x.port else []]
    query = " and ".join(" ".join(w) for w in want if w)
    if not _capturing.acquire(blocking=False):
        raise HTTPException(409, "já existe uma captura em andamento")
    try:
        p = subprocess.Popen(["tcpdump", "-i", device, "-n", "-U", "-s", "2000", "-c", str(x.packets), "-w", "-", "--", query],
                             stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            out, err = p.communicate(timeout=x.seconds)
        except subprocess.TimeoutExpired:            # the usual end: time is up
            p.terminate()
            try:
                out, err = p.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                p.kill()
                out, err = p.communicate()
        if not out:
            log.warning("tcpdump: %s", err.decode(errors="replace"))
            raise HTTPException(422, "não foi possível capturar nessa interface com esse filtro")
        return out
    except FileNotFoundError:
        raise HTTPException(503, "tcpdump não está instalado")
    finally:
        _capturing.release()


def check_port(x: PortIn) -> Dict[str, Any]:
    host, start = _host(x.target), time.monotonic()
    try:
        socket.create_connection((host, x.port), timeout=4).close()
    except ConnectionRefusedError:
        return {"ok": False, "output": f"porta {x.port} fechada: {host} recusou a conexão"}
    except socket.gaierror:
        return {"ok": False, "output": f"nome não encontrado: {host}"}
    except socket.timeout:
        return {"ok": False, "output": f"porta {x.port} sem resposta: bloqueada no caminho ou {host} desligado"}
    except OSError as e:
        return {"ok": False, "output": f"sem conexão com {host}: {e.strerror}"}
    return {"ok": True, "output": f"porta {x.port} aberta em {host}, {(time.monotonic() - start) * 1000:.0f} ms"}


def wake(device: str, mac: str) -> None:
    packet = b"\xff" * 6 + bytes.fromhex(re.sub("[:-]", "", mac)) * 16
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, device.encode())
        s.sendto(packet, ("255.255.255.255", 9))


TOOLS = {"ping": tool_ping, "traceroute": tool_traceroute, "dns": tool_dns, "speed": tool_speed, "connections": tool_connections}


def devices() -> List[Dict[str, Any]]:
    links = json.loads(_run("ip", "-j", "addr")["output"])
    return [{"device": l["ifname"], "mac": l.get("address"), "up": "LOWER_UP" in l["flags"],
             "addresses": [f"{a['local']}/{a['prefixlen']}" for a in l["addr_info"] if a.get("scope") == "global"]}
            for l in links if l.get("link_type") == "ether"]


def cards(doc: Dict[str, Any]) -> Dict[str, List[str]]:
    """The physical cards that a document needs -> the names of the interfaces on them."""
    on = [i for i in doc.get("interfaces") or [] if i.get("enabled", True)]
    made, out = {i["device"] for i in on if i.get("members") or i.get("vlan_parent")}, {}
    for i in on:
        for c in i.get("members") or [i.get("vlan_parent") or i["device"]]:
            if c not in made:
                out.setdefault(c, []).append(i.get("description") or i["id"].upper())
    return out


def move_cards(doc: Dict[str, Any], to: Dict[str, str]) -> None:
    """In place. An interface whose card will not be used stays, turned off."""
    for i in doc.get("interfaces") or []:
        parent = i.get("vlan_parent")
        if i.get("members"):
            i["members"] = [n for n in (to.get(c, c) for c in i["members"]) if n] or i["members"]
        elif to.get(parent or i["device"]) == "":
            i["enabled"] = False
        elif parent in to:
            i["vlan_parent"] = to[parent]
            if i["device"].startswith(f"{parent}."):
                i["device"] = to[parent] + i["device"][len(parent):]
        elif not parent:
            i["device"] = to.get(i["device"], i["device"])


def services() -> Dict[str, str]:
    out = _run("systemctl", "is-active", *UNITS)["output"].split()
    return dict(zip(UNITS, out)) if len(out) == len(UNITS) else {}


def without_diagnosis(ctx: Context) -> None:
    """Called while handling the error. The self-diagnosis is an extra: the firewall protects without it, and says that it is off."""
    log.exception("diagnosis")
    ctx.state["diagnosis_off"] = True
    ctx.store.event("error", "diagnostico", "O Autodiagnóstico não carregou neste firewall. A proteção continua funcionando.")


def health(engine: Engine, ctx: Context, units: Dict[str, str]) -> Tuple[List[str], Dict[str, Dict[str, Any]]]:
    """Everything the parts of ARGOS complain about, one sentence each, and the status() they came from. argos/diagnosis.py
    explains each sentence: a new one here or in a module needs a line there."""
    state, status = ctx.state, {}
    peer, pair = state.get("peer"), engine.running_config().ha.enabled
    warnings = [f"O serviço {u} falhou" for u, s in units.items() if s == "failed"]
    warnings += [f"O link {g} está fora do ar" for g, x in (state.get("gateways") or {}).items() if not x["up"]]
    if pair and not (peer or {}).get("reachable"):
        warnings.append("O outro firewall não responde")
    elif pair and not peer.get("in_sync", True):
        warnings.append("A configuração dos dois firewalls está diferente")
    if state.get("diagnosis_off"):
        warnings.append("O Autodiagnóstico não carregou: a proteção continua. Atualize ou instale de novo a mesma versão do ARGOS.")
    for m in engine.modules:
        try:
            status[m.name] = m.status()
            warnings += status[m.name].get("warnings", [])
        except Exception:
            log.exception("status %s", m.name)
            warnings.append(f"Sem informações do módulo {m.name}")
    return warnings, status


# ---------- application ----------
def create_app(engine: Engine, ctx: Context, *, metrics, wizard, setup_cli, sync, routers=(), web: Optional[Path] = None) -> FastAPI:
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    auth = Auth(lambda: engine.current()[1], engine.etc / "setup.token")
    hub, store = Hub(), ctx.store
    store.subscribe(hub.publish)
    mods = {m.name: m for m in engine.modules}
    app.add_middleware(Guard, auth=auth)
    app.state.auth = auth

    @app.exception_handler(Denied)
    async def _denied(_, e: Denied):
        return failure(e.status, e.message, e.code)

    @app.exception_handler(ApplyError)
    async def _apply_error(_, e: ApplyError):
        status = {"stale": 409, "pending": 409, "busy": 503}.get(e.code, 422)
        return failure(status, str(e)[:500], e.code, errors=e.errors)

    @app.exception_handler(StarletteHTTPException)
    async def _http(_, e: StarletteHTTPException):
        return failure(e.status_code, PT.get(e.detail, e.detail))

    @app.exception_handler(RequestValidationError)
    async def _request(_, e: RequestValidationError):
        errors = [{**x, "path": re.sub(r"^(body|query|path)\.?", "", x["path"])} for x in explain(e)]
        return failure(422, "dados inválidos", errors=errors)

    @app.exception_handler(Exception)
    async def _crash(_, e: Exception):               # starlette logs the traceback
        return failure(500, "Algo deu errado no ARGOS. Confira como ficou antes de repetir. Se continuar, reinicie este firewall ou peça ajuda.", "internal")

    def who(request: Request) -> str:
        return request.scope["argos_user"][0]

    def own_name() -> str:
        nodes = engine.running_config().ha.nodes
        return nodes[ctx.node].name if ctx.node in nodes else "argos"

    def need_writable() -> None:
        ok, reason = sync.writable(ctx)
        if not ok:
            raise HTTPException(409, reason)

    def parse(doc: Dict[str, Any]) -> Config:
        errors = unmask(doc, engine.current()[1])
        try:
            cfg = Config.parse_obj(doc)
        except ValueError as e:
            errors += explain(e)
        else:
            if not errors and unresolved(cfg):
                errors = [{"path": "", "message": "há um segredo sem valor guardado, informe-o de novo"}]
        if errors:
            raise ApplyError(errors)
        return cfg

    def within_areas(request: Request, cfg: Config, base: Optional[int]) -> Optional[int]:
        """Refuses an editor's change outside their areas. Returns the revision it was compared with, for the engine to insist on."""
        name, role = request.scope["argos_user"]
        if role == "admin":
            return base
        rev, cur, _ = engine.current()
        if base is not None and base != rev:
            return base                              # stale: the engine says so
        mine = {s for u in cur.system.users if u.username == name for a in u.areas for s in AREAS[a]}
        old, new = as_dict(cur), as_dict(cfg)
        if any(new[k] != old[k] and k not in mine for k in new) or any(new["devices"][k] != old["devices"][k] for k in PRIVACY):
            raise HTTPException(403, "seu usuário não pode alterar esta parte da configuração")
        return rev

    def own_test(request: Request) -> None:
        """An editor decides only about the change they sent."""
        name, role = request.scope["argos_user"]
        if role != "admin" and (engine.pending() or {}).get("user") != name:
            raise HTTPException(403, "só quem aplicou esta alteração, ou um administrador, pode decidir sobre ela")

    def keep_access(request: Request, cfg: Config) -> None:
        """Refuses what would cut off the computer in use, unless the request says ?allow_lockout=true."""
        why = "devices" in mods and mods["devices"].locks_out(cfg, request.client.host)
        if why and request.query_params.get("allow_lockout") != "true":
            raise Denied(409, "self_lockout", why)

    def apply(request: Request, cfg: Config, comment: str, base: Optional[int]) -> Dict[str, Any]:
        if engine.current()[1].ha.enabled and not cfg.ha.enabled and (ctx.state.get("peer") or {}).get("reachable"):
            # Both would answer for the same addresses: the other one keeps the pair's configuration.
            raise HTTPException(422, "o segundo firewall ainda responde. Desligue-o antes de usar só este")
        need_writable()
        keep_access(request, cfg)
        n = engine.apply(cfg, who(request), comment, base=base)
        return {"revision": n, "confirm_by": (engine.pending() or {}).get("expires_at")}

    # ----- session -----
    def describe(user) -> Dict[str, Any]:
        return {"setup_needed": auth.setup_needed(), "user": user and user[0], "role": user and user[1],
                "version": __version__}

    def signed_in(token: str) -> JSONResponse:
        r = JSONResponse(describe(auth.user(token)))
        r.set_cookie(COOKIE, token, max_age=SESSION_S, secure=True, httponly=True, samesite="strict")
        return r

    @app.get("/api/session")
    def session(request: Request):
        return describe(request.scope["argos_user"])

    @app.post("/api/login")
    def login(x: LoginIn, request: Request):
        ip = request.client.host
        try:
            token = auth.login(ip, x.username, x.password, x.totp)
        except Denied as e:
            if e.code in ("bad_login", "bad_totp"):  # no name in the log: people type passwords in that field
                store.event("warn", "auth", f"Tentativa de acesso recusada, vinda de {ip}")
            raise
        store.event("info", "auth", f"{x.username} entrou, vindo de {ip}")
        return signed_in(token)

    @app.post("/api/logout")
    def logout(request: Request):
        auth.logout(request.scope["argos_token"])
        r = JSONResponse({"ok": True})
        r.delete_cookie(COOKIE, secure=True, httponly=True, samesite="strict")
        return r

    # ----- first access -----
    def build(answers: Dict[str, Any]) -> Config:
        try:
            return wizard.build(answers)
        except ValueError as e:
            raise ApplyError(explain(e))
        except (KeyError, TypeError, AttributeError) as e:
            raise ApplyError([{"path": "answers", "message": f"resposta ausente ou inválida: {e}"}])

    @app.post("/api/setup/preview")
    def preview(x: PreviewIn, request: Request):
        auth.check_setup(request.client.host, x.token)
        try:
            return {"ok": True, "errors": [], "config": mask(build(x.answers))}
        except ApplyError as e:
            return {"ok": False, "errors": e.errors, "config": None}

    def join(answers: Dict[str, Any]) -> None:
        """Second firewall: the same code the terminal wizard runs, with this end of the SYNC cable worked out."""
        try:
            pair, link = answers["pair"], answers["sync"]
            peer = ipaddress.ip_interface(f"{ipaddress.IPv4Address(pair['address'])}/30")
            mine = next(h for h in peer.network.hosts() if h != peer.ip)
            setup_cli.install_second({"sync": {"device": str(link["device"]), "address": link.get("address") or f"{mine}/30"},
                                      "pair": {"address": str(peer.ip), "token": str(pair["token"])}}, engine)
        except (KeyError, TypeError, AttributeError):
            raise ApplyError([{"path": "answers.pair", "message": "informe a porta SYNC, o IP do primeiro firewall e o código"}])
        except (ValueError, RuntimeError) as e:
            raise ApplyError(explain(e))
        except (OSError, subprocess.SubprocessError) as e:
            log.warning("join: %s", e)
            raise ApplyError([{"path": "answers.sync", "message": "não foi possível preparar a porta SYNC"}])
        ctx.node = engine.node

    @app.post("/api/setup")
    def setup(x: SetupIn, request: Request):
        auth.check_setup(request.client.host, x.token)
        if x.answers and x.answers.get("pair"):
            join(x.answers)
            auth.finish_setup()
            return describe(None)
        rev, cfg, _ = engine.current()
        if x.answers is not None:
            cfg = build(x.answers)
        elif rev == 0:
            raise ApplyError([{"path": "answers", "message": "responda às perguntas da instalação"}])
        doc = as_dict(cfg)
        try:
            doc["system"]["users"] = [{"username": x.username, "password_hash": hash_password(x.password), "role": "admin"}]
            cfg = Config.parse_obj(doc)
            setup_cli.check_kernel(cfg)
            if x.answers and "node" in x.answers:
                engine.set_node(x.answers["node"])
                ctx.node = engine.node
        except (ValueError, RuntimeError) as e:
            raise ApplyError(explain(e))
        # Not a timed change: the address of this very page may move with it.
        engine.apply(cfg, x.username, "Primeiro acesso", confirm=False, base=rev)
        auth.finish_setup()
        return signed_in(auth.login(request.client.host, x.username, x.password))

    # ----- configuration -----
    @app.get("/api/config")
    def get_config():
        rev, cfg, _ = engine.current()
        ok, reason = sync.writable(ctx)
        return {"revision": rev, "config": mask(cfg), "pending": engine.pending(),
                "writable": ok, "writable_reason": None if ok else reason}

    known: Dict[str, Any] = {"of": None, "ids": set()}       # the findings of the configuration in force, looked for once

    @app.post("/api/config/validate")
    def validate(x: ConfigIn, request: Request):
        try:
            cfg = parse(x.config)
            within_areas(request, cfg, None)
            errors = engine.validate(cfg)
        except ApplyError as e:
            errors = e.errors
        news = []
        if not errors:
            try:                                     # what this change brings, not what was already there: that is in the self-diagnosis
                from . import analysis
                now = engine.current()[1]
                if known["of"] is not now:
                    known.update(ids={f["id"] for f in analysis.findings(now, engine.node)}, of=now)
                news = [f for f in analysis.findings(cfg, engine.node) if f["id"] not in known["ids"]]
            except Exception:                        # advice only: it must never stop the editing
                log.exception("analysis")
        return {"ok": not errors, "errors": errors, "warnings": news}

    @app.post("/api/config/apply")
    def apply_config(x: ApplyIn, request: Request):
        cfg = parse(x.config)
        return apply(request, cfg, x.comment, within_areas(request, cfg, x.base_revision))

    @app.post("/api/config/confirm")
    def confirm(request: Request):
        own_test(request)
        n = engine.confirm()
        if n is None:
            raise HTTPException(409, "não há alteração aguardando confirmação, ela pode ter sido desfeita")
        return {"revision": n}

    @app.post("/api/config/rollback")
    def rollback(request: Request):                  # the one at the end of the 60 s never asks: it is the way back in
        own_test(request)
        if engine.pending():
            keep_access(request, engine.current()[1])
        if not engine.rollback():
            raise HTTPException(409, "não há alteração aguardando confirmação")
        return {"revision": engine.current()[0]}

    @app.get("/api/revisions")
    def revisions():
        return engine.revisions()

    def old(n: int) -> Config:
        cfg = engine.revision(n)
        if not cfg:
            raise HTTPException(404, "revisão não encontrada")
        return cfg

    @app.get("/api/revisions/{n}")
    def revision(n: int):
        return {"config": mask(old(n))}

    @app.post("/api/revisions/{n}/restore")
    def restore(n: int, request: Request):
        rev, cur, _ = engine.current()
        return apply(request, parse(keep_identity(as_dict(old(n)), cur)), f"Restaura a revisão {n}", rev)

    @app.post("/api/backup")
    def backup(x: BackupIn, request: Request):
        rev, cfg, _ = engine.current()
        try:
            data = seal({"revision": rev, "ts": time.time(), "config": cfg.document()}, x.passphrase)
        except ValueError as e:
            raise ApplyError([{"path": "passphrase", "message": str(e)}])
        store.event("info", "audit", f"{who(request)} baixou um backup da revisão {rev}")
        name = time.strftime(f"argos-r{rev}-%Y-%m-%d.argos")
        return Response(data, media_type="application/octet-stream",
                        headers={"Content-Disposition": f'attachment; filename="{name}"'})

    @app.post("/api/backup/restore")
    def restore_backup(x: RestoreIn, request: Request):
        """Everything comes back, users included. Only a pairing in use stays, or the peer would be cut off."""
        rev, cur, _ = engine.current()
        try:
            doc = as_dict(load_document(unseal(x.file, x.passphrase)["config"]))
            if cur.ha.secret:
                keep_pairing(doc, cur)
            # A card this ARGOS already uses may just be unplugged: that is not another machine.
            here = {d["device"] for d in devices()} | set(cards(as_dict(cur)))
            lacks = [{"path": f"devices.{c}", "message": f"escolha a placa deste computador para {', '.join(who_)} (era {c})"}
                     for c, who_ in cards(doc).items() if x.devices.get(c, c) not in here | {""}]
            if lacks:
                raise ApplyError(lacks)
            move_cards(doc, x.devices)
            cfg = load_document(doc)
        except ValueError as e:
            raise ApplyError(explain(e))
        done = apply(request, cfg, "Restaura um backup", rev)
        store.event("info", "audit", f"{who(request)} restaurou um backup, revisão {done['revision']}")
        return done

    # ----- live state -----
    cache = {"at": -1e9, "value": {}}
    cache_lock = threading.Lock()

    def status() -> Dict[str, Any]:
        """Shared by every open page, so its cost does not grow with them."""
        with cache_lock:
            if time.monotonic() - cache["at"] < STATUS_S * 0.9:
                return {**cache["value"], "dns_paused_until": ctx.state.get("dns_paused_until")}      # the button that ends it must see it end
            state, units = ctx.state, services()
            warnings, parts = health(engine, ctx, units)
            live = metrics.snapshot(ctx)
            if "dns" in parts:
                live["dns"] = {**live.get("dns", {}), "domains_blocked": parts["dns"].get("domains_blocked", 0)}
            value = {"node": ctx.node, "name": own_name(),
                     "uptime_s": int(float(Path("/proc/uptime").read_text().split()[0])), "time": time.time(),
                     "version": __version__, "ha_role": state.get("ha_role", "standalone"), "peer": state.get("peer"),
                     "gateways": state.get("gateways") or {}, "dns_paused_until": state.get("dns_paused_until"), "services": units, "warnings": warnings, **live}
            cache.update(at=time.monotonic(), value=value)
            return value

    app.get("/api/status")(status)

    @app.get("/api/stream")
    async def stream(request: Request):
        token, loop = request.scope["argos_token"], asyncio.get_running_loop()

        async def items():
            q: asyncio.Queue = asyncio.Queue(500)
            hub.queues[q] = loop
            try:
                while auth.user(token):              # ends with the session
                    value = await loop.run_in_executor(None, status)
                    yield f"event: status\ndata: {json.dumps(value)}\n\n"
                    end, named = loop.time() + STATUS_S, auth.sees_clients(token)
                    while (left := end - loop.time()) > 0:
                        try:
                            kind, item = await asyncio.wait_for(q.get(), left)
                        except asyncio.TimeoutError:
                            break
                        if kind == "dns" and not named:
                            item = nameless(item)
                        yield f"event: {kind}\ndata: {json.dumps(item)}\n\n"
            finally:
                hub.queues.pop(q, None)

        return StreamingResponse(items(), media_type="text/event-stream")

    @app.get("/api/metrics/{name}")
    def series(name: str, label: str = "", since: Optional[float] = None, until: Optional[float] = None,
               points: int = 300):
        until = until or time.time()
        since = until - 3600 if since is None else since
        return {"points": store.series(name, label, since, until, max(1, min(points, 2000)))}

    @app.get("/api/logs/{kind}")
    def logs(request: Request, kind: Literal["events", "dns", "fw"], q: Optional[str] = None, status: Optional[str] = None,
             client: Optional[str] = None, rule: Optional[str] = None, before: Optional[int] = None, limit: int = 100):
        given = {"q": q, "status": status, "client": client, "rule": rule, "before": before}
        # Decided: the firewall log keeps its addresses for every user, since it names no site.
        hide = kind == "dns" and not auth.sees_clients(request.scope["argos_token"])
        if hide and client:                          # the filters would answer what the rows leave out
            raise HTTPException(403, NO_CLIENTS)
        if hide and q and re.fullmatch(r"[0-9a-fA-F.:]+", q):    # the search also looks at the address
            raise HTTPException(422, "digite um pedaço maior do nome do site: esta busca também serviria para um endereço")
        rows = getattr(store, kind)(limit=max(1, min(limit, 1000)), **{k: v for k, v in given.items() if v is not None})
        return [nameless(r) for r in rows] if hide else rows

    @app.get("/api/top/{kind}")
    def top(request: Request, kind: Literal["domains", "blocked", "clients", "fw_sources", "fw_ports"],
            hours: int = 24, limit: int = 10):
        # Its counts go up at the same instant a query shows in the live log, which would tell who made it.
        if kind == "clients" and not auth.sees_clients(request.scope["argos_token"]):
            raise HTTPException(403, NO_CLIENTS)
        return store.top(kind, max(1, min(hours, 24 * 365)), max(1, min(limit, 100)))

    @app.get("/api/rules/counters")
    def counters():
        return mods["firewall"].counters()

    @app.get("/api/dns/services")
    def dns_services():
        return mods["dns"].services()

    @app.get("/api/dns/profile")
    def dns_profile():
        return Response(PROFILE.read_bytes(), media_type="application/json")

    @app.get("/api/dns/lists")
    def dns_lists():
        return mods["dns"].lists_status()

    @app.post("/api/dns/lists/update")
    def dns_update():
        mods["dns"].update_lists()
        return {"ok": True}

    @app.get("/api/dns/check")
    def dns_check(domain: str, client: str = ""):
        try:                                         # 0.0.0.0 is nobody's address: the default policy answers
            return mods["dns"].check_domain(_host(domain), str(ipaddress.ip_address(client or "0.0.0.0")))
        except ValueError:
            raise HTTPException(422, "domínio ou endereço inválido")

    @app.get("/api/feeds/lists")
    def feeds_lists():
        return mods["feeds"].status()["lists"] if "feeds" in mods else []

    @app.post("/api/feeds/{alias_id}/update")
    def feeds_update(alias_id: str):                 # only this node downloads: nothing in the configuration changes
        try:
            if "feeds" not in mods:
                raise ValueError("as listas de endereços não estão instaladas")
            mods["feeds"].update(alias_id)
        except ValueError as e:
            raise HTTPException(404, str(e))
        return {"ok": True}

    @app.get("/api/dhcp/leases")
    def leases():
        return mods["dhcp"].leases()

    app.get(SETUP_DEVICES)(devices)

    def device_of(interface: str) -> str:
        i = engine.running_config().iface(interface)
        if not i or not i.enabled:
            raise HTTPException(422, "interface não encontrada")
        return i.l3_device

    power = Power(engine, ctx, lambda: sync.peer)

    @app.post("/api/system/power")
    def system_power(x: PowerIn, request: Request, tasks: BackgroundTasks):
        if x.confirm.strip() != own_name():
            raise HTTPException(422, f"para confirmar, digite o nome deste firewall: {own_name()}")
        power.prepare()
        store.event("warn", "audit", f"{who(request)} mandou {'reiniciar' if x.action == 'restart' else 'desligar'} o firewall {own_name()}")
        tasks.add_task(power.go, x.action)
        return {"ok": True}

    @app.post("/api/tools/capture")
    def tool_capture(x: CaptureIn, request: Request):
        device = device_of(x.interface)
        store.event("info", "audit", f"{who(request)} capturou pacotes em {x.interface}")   # it can show private data
        try:
            data = capture(device, x)
        except ValueError:
            raise HTTPException(422, "endereço inválido")
        return Response(data, media_type="application/vnd.tcpdump.pcap",
                        headers={"Content-Disposition": f'attachment; filename="{x.interface}.pcap"'})

    @app.post("/api/tools/port")
    def tool_port(x: PortIn):
        try:
            return check_port(x)
        except ValueError:
            raise HTTPException(422, "endereço ou nome inválido")

    @app.post("/api/tools/wol")
    def tool_wol(x: WolIn, request: Request):
        try:
            wake(device_of(x.interface), x.mac)
        except OSError as e:
            return {"ok": False, "output": f"não foi possível enviar: {e.strerror}"}
        store.event("info", "audit", f"{who(request)} ligou pela rede o computador {x.mac}")
        return {"ok": True, "output": f"sinal enviado para {x.mac}"}

    @app.post("/api/tools/{name}")
    def tool(name: Literal["ping", "traceroute", "dns", "speed", "connections"], x: ToolIn, request: Request):
        try:
            out = TOOLS[name](x)
        except ValueError:
            raise HTTPException(422, "endereço inválido" if name == "connections" else "endereço ou nome inválido")
        if name == "connections":                    # it shows what somebody is accessing
            store.event("info", "audit", f"{who(request)} consultou as conexões de {x.target}")
        return out

    for part in (sync, *routers):                    # these bring their full paths
        try:
            app.include_router(part.router(engine, ctx))
        except Exception:
            if part.__name__ != "argos.diagnosis":
                raise
            without_diagnosis(ctx)
    for m in engine.modules:
        if hasattr(m, "router"):
            app.include_router(m.router(engine, ctx), prefix=f"/api/{m.name}")
    if web and web.is_dir():
        app.mount("/", StaticFiles(directory=web, html=True))
    return app
