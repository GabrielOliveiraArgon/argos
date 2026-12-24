"""Node to node: pairing by code, state exchange and configuration replication.

Every request and answer carries an HMAC-SHA256. It covers the server's TLS certificate as the
client saw it, so the certificates can be self-signed and a machine in the middle still cannot
relay a request. The configuration is sent only after the peer has proved it knows the key.
"""
import base64
import contextlib
import hashlib
import hmac
import http.client
import json
import re
import secrets
import ssl
import threading
import time
from typing import Any, Dict, Optional, Tuple

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel
from pydantic.v1 import ValidationError
from starlette.concurrency import run_in_threadpool

from . import __version__
from .contracts import ETC, RUN
from .model import Config

CERT = ETC / "tls.crt"
RELEASED = RUN / "ha.released"      # exists: an administrator asked for the switchover
CLOCK_SKEW_S = 120
CODE_TTL_S = 600
MAX_BODY = 32 * 1024 * 1024
RETRY_REFUSED_S = 30
SHARED_NAME = re.compile(r"[a-z0-9_]{1,40}(-([ab]))?\.json")     # live state, see "Shared live state" in INTERFACES.md
MAX_SHARED = 1024 * 1024

TEXT = {
    "bad_code": "Código de pareamento errado, vencido ou já usado. Gere outro no firewall principal.",
    "bad_mac": "O outro firewall não reconhece a chave deste. Refaça o pareamento.",
    "clock": "Os relógios dos dois firewalls estão diferentes. Acerte a data e a hora.",
    "unreachable": "O outro firewall não respondeu. Confira o endereço e o cabo.",
    "bad_reply": "A resposta recebida não veio do firewall esperado.",
    "ha_disabled": "Ative a alta disponibilidade no firewall principal antes de parear.",
    "same_node": "Os dois firewalls estão configurados como o mesmo nó. Refaça o pareamento.",
    "conflict": "Os dois firewalls têm a mesma revisão com conteúdo diferente. Salve no principal a "
                "configuração correta para resolver.",
    "updating": "Atualização em andamento: os dois firewalls estão em versões diferentes. A réplica da configuração "
                "volta sozinha quando as versões forem iguais.",
    "version": "Os dois firewalls precisam estar na mesma versão do ARGOS para parear.",
    "stale": "O outro firewall já tem uma revisão mais nova.",
    "pending": "O outro firewall está com uma alteração em andamento.",
    "refused": "O outro firewall recusou a configuração.",
    "not_ready": "O outro firewall não está pronto para assumir: confira se ele responde e está sincronizado.",
    "not_master": "Só o firewall que está no comando pode passar o comando.",
}


class SyncError(Exception):
    """str() is ready to show, in Portuguese; .code is a key of TEXT."""

    def __init__(self, code: str, detail: str = ""):
        super().__init__(TEXT[code] + (f" {detail}" if detail else ""))
        self.code = code


def other(node: str) -> str:
    return "b" if node == "a" else "a"


def _mac(key: str, *parts: Any) -> str:
    return hmac.new(key.encode(), "\n".join(map(str, parts)).encode(), "sha256").hexdigest()


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _own_fingerprint() -> str:
    pem = CERT.read_text()
    end = "-----END CERTIFICATE-----"
    return _sha(ssl.PEM_cert_to_DER_cert(pem[pem.index("-----BEGIN"):pem.index(end) + len(end)]))


def writable(ctx: Any) -> Tuple[bool, str]:
    """Edits happen on the master only while the nodes see each other. Used by the API."""
    there = ctx.state.get("peer") or {}
    if ctx.get_config().ha.enabled and there.get("reachable") and ctx.state.get("ha_role") != "master":
        return False, f"Este firewall é o reserva. Faça a alteração no principal ({there.get('name')})."
    return True, ""


# ---------- client ----------
class Link:
    """One authenticated TLS connection to the other node."""

    def __init__(self, address: str, port: int, key: str, timeout: float = 3):
        tls = ssl.create_default_context()
        tls.check_hostname, tls.verify_mode = False, ssl.CERT_NONE      # the HMAC covers the certificate
        self.key, self.conn = key, http.client.HTTPSConnection(address, port, timeout=timeout, context=tls)

    def __enter__(self) -> "Link":
        try:
            self.conn.connect()
        except OSError:
            self.conn.close()
            raise SyncError("unreachable")
        self.fingerprint = _sha(self.conn.sock.getpeercert(True))
        return self

    def __exit__(self, *_: Any) -> None:
        self.conn.close()

    def call(self, method: str, path: str, doc: Any = None, timeout: float = 3) -> Tuple[int, Dict[str, Any]]:
        body = b"" if doc is None else json.dumps(doc).encode()
        now, nonce = str(int(time.time())), secrets.token_hex(16)
        mac = _mac(self.key, "request", method, path, now, nonce, self.fingerprint, _sha(body))
        try:
            self.conn.sock.settimeout(timeout)
            self.conn.request(method, path, body, {"Content-Type": "application/json", "X-Argos-Time": now,
                                                   "X-Argos-Nonce": nonce, "X-Argos-Mac": mac})
            r = self.conn.getresponse()
            data = r.read(MAX_BODY)
        except (OSError, AttributeError, http.client.HTTPException):
            raise SyncError("unreachable")
        if not hmac.compare_digest(r.headers.get("X-Argos-Mac", "").encode(),
                                   _mac(self.key, "response", nonce, r.status, _sha(data)).encode()):
            # An unsigned refusal is only good for choosing the message.
            code = None
            with contextlib.suppress(ValueError, TypeError, KeyError):
                code = json.loads(data)["error"]["code"]
            raise SyncError(code if r.status == 401 and code in ("bad_code", "bad_mac", "clock") else "bad_reply")
        return r.status, json.loads(data)


def _clean(code: str) -> str:
    return "".join(c for c in code.upper() if c.isalnum())


def join(address: str, code: str, port: int = 8443) -> Tuple[int, Config, str]:
    """Fetch the document from a running node with its pairing code. Works without the daemon.

    Returns (revision, config, node), node being the id this machine must take. The caller then
    runs engine.set_node(node) and engine.apply(config, ..., revision=revision, confirm=False).
    """
    with Link(address, port, _clean(code), timeout=5) as link:
        status, doc = link.call("GET", "/ha/pair", timeout=10)
    if status != 200:
        raise SyncError("ha_disabled")
    if doc.get("version") != __version__:
        raise SyncError("version")
    try:
        return int(doc["revision"]), Config.parse_obj(doc["config"]), other(doc["node"])
    except (KeyError, ValidationError):
        raise SyncError("bad_reply")


# ---------- the running node ----------
class Peer:
    def __init__(self, engine: Any, ctx: Any):
        self.engine, self.ctx = engine, ctx
        self.wake = threading.Event()                # set on a confirmed change: replicate now
        self.code: Optional[Tuple[str, float]] = None
        self._nonces: Dict[str, float] = {}
        self._lock = threading.Lock()
        self._good: Optional[Tuple[str, int, str]] = None
        self._refused: Tuple[Any, float] = (None, 0.0)
        self._said: Optional[str] = None
        self.leaving = False                         # about to restart or power off: the other one must stay
        self._marker = engine.var / "ha-synced.json"
        self._shared = engine.var / "shared"
        self._sent: Dict[str, Tuple[int, int]] = {}  # name -> stamp of what the peer has; empty: send everything
        engine.on_confirmed(lambda *_: self.wake.set())

    # ---------- shared by both directions ----------
    def me(self) -> Dict[str, Any]:
        rev, cfg, sha = self.engine.current()
        st = self.ctx.state
        # A gateway starts as "up" before its first probe. Only an answered probe is proof: the peer hands the
        # addresses over because of it, and a node that has just joined knows nothing yet.
        proven = any(g["up"] and g.get("latency_ms") is not None for g in (st.get("gateways") or {}).values())
        return {"node": self.engine.node, "name": cfg.ha.nodes[self.engine.node].name, "version": __version__,
                "revision": rev, "sha256": sha, "role": st.get("ha_role", "backup"), "wan_up": proven, "ports_down": st.get("ports_down"),
                "yielding": st.get("ha_yielding", False), "released": RELEASED.exists(),
                "leaving": self.leaving}

    def _mark(self, rev: int, sha: str) -> None:
        """Remember the last document both nodes had, to notice edits made apart."""
        from .engine import write_atomic             # engine imports the modules, which import this file
        data = json.dumps([rev, sha]).encode()
        if not self._marker.exists() or self._marker.read_bytes() != data:
            write_atomic(self._marker, data, 0o600)

    def _targets(self, cfg: Config) -> list:
        """After a change of port, address or key the peer still answers on the previous ones."""
        now = (cfg.ha.nodes[other(self.engine.node)].sync_address, cfg.system.web_port, cfg.ha.secret)
        return list(dict.fromkeys(t for t in (now, self._good) if t))

    def ask(self) -> Dict[str, Any]:
        """The peer's me() at this moment. state["peer"] may be seconds old."""
        err = None
        for target in self._targets(self.engine.current()[1]):
            try:
                with Link(*target) as link:
                    status, there = link.call("GET", "/ha/state")
                if status == 200 and there["node"] != self.engine.node:
                    return there
                err = err or SyncError("bad_reply")
            except SyncError as e:
                err = err or e
        raise err

    # ---------- outgoing, every two seconds ----------
    def tick(self) -> None:
        rev, cfg, sha = self.engine.current()
        if not cfg.ha.enabled:
            self.ctx.state.pop("peer", None)
            return
        there = cfg.ha.nodes[other(self.engine.node)]
        err: Optional[SyncError] = None
        for target in self._targets(cfg):
            try:
                with Link(*target) as link:
                    self._talk(link, rev, cfg, sha)
                    self._share(link)
                self._good = target
                return
            except SyncError as e:
                err = err or e
        self._sent.clear()
        old = self.ctx.state.get("peer") or {}
        self._publish({"name": there.name, "revision": old.get("revision", 0)}, False, False, err)

    def _talk(self, link: Link, rev: int, cfg: Config, sha: str) -> None:
        status, peer = link.call("GET", "/ha/state")
        if status != 200:
            raise SyncError("bad_reply")
        err, same = None, (peer["revision"], peer["sha256"]) == (rev, sha)
        if peer["node"] == self.engine.node:
            err = SyncError("same_node")
        elif same:
            self._mark(rev, sha)
        elif peer.get("version") != __version__:     # the other version may digest or refuse the document differently
            err = SyncError("updating")
        elif peer["revision"] == rev:
            err = SyncError("conflict")
        elif peer["revision"] < rev:                 # the node that is ahead sends; the other one waits for it
            self._publish(peer, True, False, None)
            err = self._push(link, rev, cfg, sha)
            if not err:
                peer, same = {**peer, "revision": rev, "sha256": sha}, True
        self._publish(peer, True, same, err)

    def _push(self, link: Link, rev: int, cfg: Config, sha: str) -> Optional[SyncError]:
        what, until = self._refused
        if what == (rev, sha) and time.monotonic() < until:
            return SyncError("refused")
        doc = {"revision": rev, "sha256": sha, "version": __version__, "config": cfg.document()}
        status, answer = link.call("POST", "/ha/sync", doc, timeout=90)
        if status == 200 and answer.get("sha256") == sha:
            self._mark(rev, sha)
            self.ctx.store.event("info", "ha", f"Revisão {rev} replicada para o outro firewall.")
            return None
        code = answer.get("code", "refused")
        if code == "refused":
            self._refused = ((rev, sha), time.monotonic() + RETRY_REFUSED_S)
        return SyncError(code if code in TEXT else "refused", str(answer.get("detail", ""))[:300])

    def _may_write(self, name: str, node: str, active: bool) -> bool:
        """<name>-<node>.json belongs to that node, any other file to the active one."""
        m = SHARED_NAME.fullmatch(name)
        return bool(m) and (m[2] == node if m[2] else active)

    def _share(self, link: Link) -> None:
        """Copy to the peer the live state this node owns, when it changed."""
        active = self.ctx.state.get("ha_role") == "master"
        for path in sorted(self._shared.glob("*.json")):
            info = path.stat()
            stamp = (info.st_mtime_ns, info.st_size)
            if self._sent.get(path.name) == stamp or not self._may_write(path.name, self.engine.node, active):
                continue
            status = 422
            if info.st_size <= MAX_SHARED:
                status, _ = link.call("POST", "/ha/shared", {"name": path.name, "text": path.read_text()}, timeout=5)
            if status == 409:                        # roles are changing hands: next time
                continue
            self._sent[path.name] = stamp
            if status != 200:
                self.ctx.store.event("error", "ha", f"O outro firewall recusou o arquivo {path.name}.")

    def store_shared(self, doc: Dict[str, Any]) -> Tuple[int, Dict[str, Any]]:
        from .engine import write_atomic
        name, text = str(doc.get("name")), doc.get("text")
        if not SHARED_NAME.fullmatch(name) or not isinstance(text, str) or len(text) > MAX_SHARED:
            return 422, {"code": "refused"}
        if not self._may_write(name, other(self.engine.node), self.ctx.state.get("ha_role") != "master"):
            return 409, {"code": "pending"}
        try:
            json.loads(text)
        except ValueError:
            return 422, {"code": "refused"}
        to, data = self._shared / name, text.encode()
        if not to.exists() or to.read_bytes() != data:
            write_atomic(to, data, 0o600)
        return 200, {}

    def _publish(self, peer: Dict[str, Any], reachable: bool, in_sync: bool, err: Optional[SyncError]) -> None:
        old = self.ctx.state.get("peer") or {}
        self.ctx.state["peer"] = {**{k: peer.get(k) for k in ("name", "version", "revision", "role", "wan_up", "ports_down", "yielding", "released")},
                                  "reachable": reachable, "in_sync": in_sync,
                                  "updating": bool(err and err.code == "updating"), "error": str(err) if err else None}
        if reachable and old.get("reachable") is False:
            self.ctx.store.event("info", "ha", "O outro firewall voltou a responder.")
        said = err.code if err and err.code != "pending" else None
        if said and said != self._said:
            self.ctx.store.event("info" if said == "updating" else "error", "ha", str(err))
        if said or reachable:
            self._said = said

    # ---------- incoming ----------
    def verify(self, key: str, bad: str, request: Request, body: bytes) -> str:
        """Returns the nonce to sign the answer with, or raises SyncError."""
        h = request.headers
        when, nonce = h.get("x-argos-time", ""), h.get("x-argos-nonce", "")
        want = _mac(key, "request", request.method, request.url.path, when, nonce, _own_fingerprint(), _sha(body))
        if not key or not hmac.compare_digest(h.get("x-argos-mac", "").encode(), want.encode()):
            raise SyncError(bad)
        now = time.time()
        if abs(now - int(when)) > CLOCK_SKEW_S:      # the MAC matched, so `when` is a number we wrote
            raise SyncError("clock")
        with self._lock:
            self._nonces = {n: t for n, t in self._nonces.items() if t > now}
            if nonce in self._nonces:
                raise SyncError(bad)
            self._nonces[nonce] = now + 2 * CLOCK_SKEW_S
        return nonce

    def receive(self, doc: Dict[str, Any]) -> Tuple[int, Dict[str, Any]]:
        from .engine import ApplyError
        if doc.get("version") != __version__:
            return 409, {"code": "updating"}
        try:
            rev, sha, cfg = int(doc["revision"]), str(doc["sha256"]), Config.parse_obj(doc["config"])
        except (KeyError, TypeError, ValueError):    # ValidationError is a ValueError
            return 422, {"code": "refused"}
        mine, _, my_sha = self.engine.current()
        if (rev, sha) == (mine, my_sha):
            return 200, {"revision": mine, "sha256": my_sha}
        if rev <= mine:
            return 409, {"code": "conflict" if rev == mine else "stale"}
        apart = mine and self._marker.exists() and json.loads(self._marker.read_bytes()) != [mine, my_sha]
        try:
            self.engine.apply(cfg, "sincronização", "Recebida do outro firewall", revision=rev, confirm=False)
        except ApplyError as e:
            busy = e.code in ("pending", "busy")
            return (409 if busy else 422), {"code": "pending" if busy else "refused", "detail": str(e)}
        if apart:
            self.ctx.store.event("warn", "ha", f"A revisão {mine}, salva neste firewall sem contato com o outro, foi "
                                 f"substituída pela {rev}. Ela continua em Revisões.")
        rev, _, sha = self.engine.current()
        self._mark(rev, sha)
        return 200, {"revision": rev, "sha256": sha}


peer: Optional[Peer] = None                          # set by router(); driven by modules/ha.py


class PairBody(BaseModel):
    address: str
    token: str


class RoleBody(BaseModel):
    action: str


def _error(status: int, e: SyncError) -> JSONResponse:
    return JSONResponse({"error": {"code": e.code, "message": str(e)}}, status)


def router(engine: Any, ctx: Any) -> APIRouter:
    """/api/ha/* sits behind the API's session, admin and CSRF middleware; /ha/* relies on the HMAC."""
    global peer
    me = peer = Peer(engine, ctx)
    r = APIRouter()

    async def signed(request: Request, key: str, bad: str, answer) -> Response:
        size = request.headers.get("content-length", "0")
        if "transfer-encoding" in request.headers or not size.isdecimal() or int(size) > MAX_BODY:
            return JSONResponse({"error": {"code": "too_large", "message": "Pedido grande demais."}}, 413)
        body = await request.body()
        try:
            nonce = me.verify(key, bad, request, body)
        except SyncError as e:
            return _error(401, e)
        status, doc = await run_in_threadpool(answer, body)
        data = json.dumps(doc).encode()
        return Response(data, status, {"X-Argos-Mac": _mac(key, "response", nonce, status, _sha(data))}, "application/json")

    def secret() -> str:
        cfg = engine.current()[1]
        return cfg.ha.secret if cfg.ha.enabled else ""

    @r.get("/ha/state")
    async def state(request: Request):
        return await signed(request, secret(), "bad_mac", lambda _: (200, me.me()))

    @r.post("/ha/sync")
    async def receive(request: Request):
        return await signed(request, secret(), "bad_mac", lambda body: me.receive(json.loads(body)))

    @r.post("/ha/shared")
    async def shared(request: Request):
        return await signed(request, secret(), "bad_mac", lambda body: me.store_shared(json.loads(body)))

    @r.get("/ha/pair")
    async def pair_server(request: Request):
        code, until = me.code or ("", 0.0)

        def answer(_: bytes) -> Tuple[int, Dict[str, Any]]:
            me.code = None                           # one use
            rev, cfg, _sha256 = engine.current()
            if not cfg.ha.enabled:
                return 409, {"code": "ha_disabled"}
            ctx.store.event("warn", "ha", "Outro firewall foi pareado com o código gerado aqui.")
            return 200, {"revision": rev, "node": engine.node, "version": __version__, "config": cfg.document()}
        return await signed(request, code if time.monotonic() < until else "", "bad_code", answer)

    @r.get("/api/ha/token")
    def token():
        if not engine.current()[1].ha.enabled:
            return _error(409, SyncError("ha_disabled"))
        code = base64.b32encode(secrets.token_bytes(10)).decode()
        me.code = (code, time.monotonic() + CODE_TTL_S)
        return {"token": "-".join(code[i:i + 4] for i in range(0, 16, 4)), "expires_at": int(time.time()) + CODE_TTL_S}

    @r.post("/api/ha/pair")
    def pair(body: PairBody):
        from .engine import ApplyError
        old = engine.node
        try:
            rev, cfg, node = join(body.address.strip(), body.token, engine.current()[1].system.web_port)
            engine.set_node(node)
            ctx.node = node
            engine.apply(cfg, "pareamento", "Copiada do outro firewall", revision=rev, confirm=False)
        except SyncError as e:
            return _error(409, e)
        except ApplyError as e:
            engine.set_node(old)
            ctx.node = old
            return _error(422, SyncError("refused", str(e)))
        me.wake.set()
        return {"revision": rev, "node": node}

    @r.post("/api/ha/role")
    def role(body: RoleBody):
        if body.action == "resume":
            RELEASED.unlink(missing_ok=True)
        elif body.action == "release":
            there = ctx.state.get("peer") or {}
            if ctx.state.get("ha_role") != "master":
                return _error(409, SyncError("not_master"))
            ready = there.get("in_sync") or there.get("updating")   # an update restarts one node at a time
            if not (there.get("reachable") and ready) or there.get("role") == "fault":
                return _error(409, SyncError("not_ready"))
            RELEASED.touch()
        else:
            return JSONResponse({"error": {"code": "invalid", "message": "Ação desconhecida."}}, 422)
        return {"released": RELEASED.exists()}

    return r
