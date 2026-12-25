"""Passwords, one-time codes, sessions and the handling of secrets in the configuration."""
import base64
import hashlib
import hmac
import ipaddress
import json
import logging
import re
import secrets
import ssl
import struct
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, NamedTuple, Optional, Tuple

from fastapi import HTTPException, Request
from pydantic.v1 import BaseModel

from .engine import as_dict
from .model import Config, Ldap, User

log = logging.getLogger("argos.auth")

SECRET = "__secret__"
SESSION_S = 12 * 3600
DIRECTORY_SESSION_S = 4 * 3600                       # the directory is asked again only at sign in
DIRECTORY_NAME = re.compile(r"^[a-z0-9][a-z0-9._@-]{0,63}\Z")
BACKUP = b"argos-backup-1"                           # scrypt n=2^16 r=8 p=1, AES-256-GCM
HASH = re.compile(r"^scrypt\$16384\$8\$1\$[A-Za-z0-9+/=]{24}\$[A-Za-z0-9+/=]{44}\Z")


def hash_password(password: str) -> str:
    if not password:
        raise ValueError("a senha não pode ficar vazia")
    if len(password) > 200:
        raise ValueError("a senha é longa demais")
    salt = secrets.token_bytes(16)
    return f"scrypt$16384$8$1${base64.b64encode(salt).decode()}${base64.b64encode(_scrypt(password, salt)).decode()}"


def _scrypt(password: str, salt: bytes) -> bytes:
    return hashlib.scrypt(password.encode(), salt=salt, n=16384, r=8, p=1, dklen=32)


def verify_password(password: str, stored: str) -> bool:
    if not HASH.match(stored) or len(password) > 200:
        return False
    salt, want = (base64.b64decode(x) for x in stored.split("$")[4:])
    return hmac.compare_digest(_scrypt(password, salt), want)


def totp(secret: str, step: int) -> str:
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    d = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    o = d[-1] & 15
    return f"{(struct.unpack('>I', d[o:o + 4])[0] & 0x7FFFFFFF) % 10**6:06d}"


def totp_step(secret: str, code: str, after: int = 0) -> Optional[int]:
    """The 30 s step the code belongs to, one step of clock drift allowed; `after` refuses a reused code."""
    now = int(time.time()) // 30
    try:
        for step in (now, now - 1, now + 1):
            if step > after and hmac.compare_digest(totp(secret, step).encode(), code.strip().encode()):
                return step
    except ValueError:                               # not base32
        pass
    return None


# Verified when the user does not exist, so both cases take the same time.
_DUMMY = "scrypt$16384$8$1$" + base64.b64encode(bytes(16)).decode() + "$" + base64.b64encode(bytes(32)).decode()


class Denied(Exception):
    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status, self.code, self.message = status, code, message


class Session(NamedTuple):
    username: str
    password_hash: str                               # a new password ends the sessions of the old one
    expires: float
    role: str = ""                                   # directory accounts only, with the settings that let them in
    ldap: Optional[Ldap] = None


# ---------- directory accounts ----------
def directory_role(cfg: Ldap, username: str, password: str) -> Optional[str]:
    """The role of a directory account, None if the password is wrong or no group matches.
    Only over TLS with a certificate the system trusts."""
    try:
        import ldap3
        from ldap3.core.exceptions import LDAPException, LDAPInvalidCredentialsResult
        from ldap3.utils.conv import escape_filter_chars as esc
    except ImportError:
        raise Denied(503, "directory_unavailable", "o suporte a diretório (python3-ldap3) não está instalado")
    ldaps = cfg.port in (636, 3269)
    server = ldap3.Server(cfg.server, cfg.port, use_ssl=ldaps, get_info=ldap3.NONE, connect_timeout=5,
                          tls=ldap3.Tls(validate=ssl.CERT_REQUIRED))

    def connect(user, secret):
        return ldap3.Connection(server, user or None, secret or None, receive_timeout=5, read_only=True,
                                auto_referrals=False, raise_exceptions=True,
                                auto_bind=ldap3.AUTO_BIND_NO_TLS if ldaps else ldap3.AUTO_BIND_TLS_BEFORE_BIND)

    def found(c, base, query, scope):
        try:
            c.search(base, query, scope, attributes=ldap3.NO_ATTRIBUTES)
        except ldap3.core.exceptions.LDAPNoSuchObjectResult:
            return []
        return [r["dn"] for r in c.response if r["type"] == "searchResEntry"]

    u = esc(username)
    try:
        with connect(cfg.bind_dn, cfg.bind_password) as c:
            dns = found(c, cfg.base_dn, f"(|(uid={u})(sAMAccountName={u})(userPrincipalName={u}))", ldap3.SUBTREE)
            if len(dns) != 1:
                return None
            try:
                connect(dns[0], password).unbind()   # callers never pass an empty password: it would "work"
            except LDAPInvalidCredentialsResult:
                return None
            d = esc(dns[0])
            for group, role in ((cfg.admin_group, "admin"), (cfg.viewer_group, "viewer")):
                if group and found(c, group, f"(|(member={d})(uniqueMember={d})(memberUid={u}))", ldap3.BASE):
                    return role
            return None
    except (LDAPException, OSError) as e:
        log.warning("directory: %s", e)
        raise Denied(503, "directory_unavailable", "o diretório não respondeu, use uma conta local")


class Auth:
    """Sessions and throttling live in memory: a daemon restart asks for a new login."""

    def __init__(self, get_config, setup_token: Path):
        self._config, self._token_file = get_config, setup_token
        self._sessions: Dict[str, Session] = {}
        self._fails: Dict[str, Tuple[int, float]] = {}   # source -> (count, time of the last one)
        self._used: Dict[str, int] = {}                  # username -> last one-time code step
        self._lock = threading.Lock()                    # also keeps scrypt (16 MB each) to one at a time
        self._ldap_lock = threading.Lock()               # apart: a slow directory must not hold local accounts

    @staticmethod
    def _source(ip: str) -> str:
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return ip
        return str(ipaddress.ip_network((a, 64), strict=False)) if a.version == 6 else ip

    def _throttle(self, src: str) -> None:
        n, last = self._fails.get(src, (0, 0.0))
        wait = last + min(900, 5 * 2 ** min(n - 5, 10)) - time.monotonic() if n >= 5 else 0
        if wait > 0:
            raise Denied(429, "throttled", f"muitas tentativas, aguarde {int(wait) + 1} s")

    def _fail(self, src: str) -> None:
        now = time.monotonic()
        n, last = self._fails.get(src, (0, 0.0))
        if len(self._fails) > 10000:
            self._fails = {k: v for k, v in self._fails.items() if now - v[1] < 900}
        self._fails[src] = (n + 1 if now - last < 3600 else 1, now)

    def login(self, ip: str, username: str, password: str, code: str = "") -> str:
        src = self._source(ip)
        with self._lock:
            self._throttle(src)
            system = self._config().system
            user = next((u for u in system.users if u.username == username), None)
            right = verify_password(password, user.password_hash if user else _DUMMY)
            if user and right:
                return self._local(src, user, code)
            if user or not system.ldap.server:       # a local name never falls through to the directory
                self._fail(src)
                raise Denied(401, "bad_login", "usuário ou senha incorretos")
        with self._ldap_lock:
            with self._lock:
                self._throttle(src)
            name = username.strip().lower()
            ask = password and DIRECTORY_NAME.match(name) and name not in {u.username for u in system.users}
            role = directory_role(system.ldap, name, password) if ask else None
            with self._lock:
                if not role:
                    self._fail(src)
                    raise Denied(401, "bad_login", "usuário ou senha incorretos")
                return self._open(src, Session(name, "", time.monotonic() + DIRECTORY_SESSION_S, role, system.ldap))

    def _local(self, src: str, user: User, code: str) -> str:
        if user.totp_secret:
            if not code:
                raise Denied(401, "totp_required", "informe o código do aplicativo autenticador")
            step = totp_step(user.totp_secret, code, self._used.get(user.username, 0))
            if step is None:
                self._fail(src)
                raise Denied(401, "bad_totp", "código incorreto ou já usado")
            self._used[user.username] = step
        return self._open(src, Session(user.username, user.password_hash, time.monotonic() + SESSION_S))

    def _open(self, src: str, session: Session) -> str:
        self._fails.pop(src, None)
        now = time.monotonic()
        self._sessions = {k: s for k, s in self._sessions.items() if s.expires > now}
        token = secrets.token_urlsafe(32)
        self._sessions[token] = session
        return token

    def logout(self, token: str) -> None:
        self._sessions.pop(token, None)

    def user(self, token: str) -> Optional[Tuple[str, str]]:
        """(username, role) from the current configuration: removing or demoting a user acts at once."""
        s = self._sessions.get(token)
        if not s or s.expires <= time.monotonic():
            return None
        if s.ldap:
            return (s.username, s.role) if self._config().system.ldap == s.ldap else None
        return next(((u.username, u.role) for u in self._config().system.users
                     if u.username == s.username and u.password_hash == s.password_hash), None)

    def sees_clients(self, token: str) -> bool:
        """May tie a site to who asked for it: administrators, and local viewers with site_reports.
        Decided: an administrator needs the client in the DNS log to solve problems; only the report per person
        asks site_reports of everyone."""
        s, user = self._sessions.get(token), self.user(token)
        return bool(user) and (user[1] == "admin" or not s.ldap and any(
            u.username == user[0] and u.site_reports for u in self._config().system.users))

    # ---------- first access ----------
    def setup_needed(self) -> bool:
        return not self._config().system.users

    def check_setup(self, ip: str, token: str) -> None:
        src = self._source(ip)
        with self._lock:
            self._throttle(src)
            if not self.setup_needed():
                raise Denied(409, "already_set_up", "o primeiro acesso já foi feito")
            want = self._token_file.read_text().strip() if self._token_file.exists() else ""
            if not want or not hmac.compare_digest(want.encode(), token.strip().encode()):
                self._fail(src)
                raise Denied(403, "bad_token", "código de instalação incorreto")

    def finish_setup(self) -> None:
        self._token_file.unlink(missing_ok=True)


def require_user(request: Request) -> str:
    """FastAPI dependency. The middleware in api.py identified the user."""
    user = request.scope.get("argos_user")
    if not user:
        raise HTTPException(401, "entre para continuar")
    return user[0]


def require_admin(request: Request) -> str:
    name = require_user(request)
    if request.scope["argos_user"][1] != "admin":
        raise HTTPException(403, "apenas administradores podem fazer isso")
    return name


# ---------- secrets inside the document: the fields the model declares with secret=True ----------
def _secrets(model: BaseModel, doc: Dict[str, Any], visit) -> None:
    """Call visit(doc, field, value) for each secret of `model`, `doc` being the same place in a plain,
    possibly hostile, document. List items are matched by id."""
    for name, field in model.__fields__.items():
        value, d = getattr(model, name), doc.get(name)
        if field.field_info.extra.get("secret"):
            visit(doc, name, value)
        elif isinstance(value, BaseModel):
            if isinstance(d, dict):
                _secrets(value, d, visit)
        elif isinstance(value, dict) and isinstance(d, dict):
            for k, v in value.items():
                if isinstance(v, BaseModel) and isinstance(d.get(k), dict):
                    _secrets(v, d[k], visit)
        elif isinstance(value, list) and isinstance(d, list):
            known = {_key(v.dict()): v for v in value if isinstance(v, BaseModel)}
            for x in d:
                if isinstance(x, dict) and _key(x) in known:
                    _secrets(known[_key(x)], x, visit)


def _key(item: Dict[str, Any]) -> str:
    return str(item.get("id", item.get("username")))


def mask(cfg: Config) -> Dict[str, Any]:
    def hide(doc, name, value):
        if value:
            doc[name] = SECRET
    doc = as_dict(cfg)
    _secrets(cfg, doc, hide)
    return doc


def unresolved(cfg: Config) -> bool:
    """A "__secret__" with nothing stored behind it must never be saved as if it were the secret."""
    found = []
    _secrets(cfg, as_dict(cfg), lambda doc, name, value: found.append(value == SECRET))
    return any(found)


def unmask(doc: Dict[str, Any], current: Config) -> List[Dict[str, str]]:
    """Resolve, in place, what the interface sends: "__secret__" keeps the stored value, `password` sets
    a new one and `totp_code` proves the authenticator works before it becomes mandatory."""
    def keep(d, name, value):
        if d.get(name) == SECRET:
            d[name] = value
    _secrets(current, doc, keep)
    errors: List[Dict[str, str]] = []
    system = doc.get("system")
    stored = {u.username: u for u in current.system.users}
    users = system.get("users") if isinstance(system, dict) else None
    for i, u in enumerate(users if isinstance(users, list) else []):
        if not isinstance(u, dict):
            continue                                 # the model rejects it
        where = f"system.users.{i}"
        old = stored.get(u["username"]) if isinstance(u.get("username"), str) else None
        password, code = u.pop("password", None), u.pop("totp_code", None)
        if password:
            try:
                u["password_hash"] = hash_password(str(password))
            except ValueError as e:
                errors.append({"path": f"{where}.password", "message": str(e)})
                u["password_hash"] = SECRET          # already reported
        elif old and u.get("password_hash") is None:
            u["password_hash"] = old.password_hash
        elif not HASH.match(str(u.get("password_hash"))):
            errors.append({"path": f"{where}.password", "message": "defina uma senha"})
            u["password_hash"] = SECRET
        if u.get("totp_secret") and code is not None and totp_step(str(u["totp_secret"]), str(code)) is None:
            errors.append({"path": f"{where}.totp_code", "message": "código do autenticador incorreto"})
    return errors


def keep_identity(doc: Dict[str, Any], current: Config) -> Dict[str, Any]:
    """An old revision must not bring back removed users, old passwords or an old pairing."""
    doc.setdefault("system", {})["users"] = [u.dict() for u in current.system.users]
    return keep_pairing(doc, current)


def keep_pairing(doc: Dict[str, Any], current: Config) -> Dict[str, Any]:
    """The pair goes on hearing each other: its secret, and the group of the addresses that stay. With another group
    both would answer for the same address until the change is confirmed and copied."""
    ha = doc.setdefault("ha", {})
    ha["secret"] = current.ha.secret
    now, vips = {v.address: v.vrid for v in current.ha.virtual_ips}, ha.get("virtual_ips") or []
    for v in vips if current.ha.enabled else []:
        new, old = now.get(v["address"], v["vrid"]), v["vrid"]
        for x in vips:                               # two addresses of one network cannot share a group
            if x["interface"] == v["interface"] and x["vrid"] == new:
                x["vrid"] = old
        v["vrid"] = new
    return doc


# ---------- backup file ----------
def _backup_key(passphrase: str, salt: bytes) -> bytes:
    return hashlib.scrypt(passphrase.encode(), salt=salt, n=1 << 16, r=8, p=1, dklen=32, maxmem=128 << 20)


def seal(doc: Dict[str, Any], passphrase: str) -> str:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    if not passphrase:
        raise ValueError("a senha do backup não pode ficar vazia")
    salt, nonce = secrets.token_bytes(16), secrets.token_bytes(12)
    data = AESGCM(_backup_key(passphrase, salt)).encrypt(nonce, json.dumps(doc).encode(), BACKUP)
    return json.dumps({"format": BACKUP.decode(), "salt": salt.hex(), "nonce": nonce.hex(),
                       "data": base64.b64encode(data).decode()})


def unseal(text: str, passphrase: str) -> Dict[str, Any]:
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    if "<pfsense>" in text[:1000] or text.lstrip().startswith("---- BEGIN config.xml"):
        raise ValueError("Este é um arquivo do pfSense. Envie em Sistema, Trazer do pfSense")
    try:
        f = json.loads(text)
        if f["format"] != BACKUP.decode():
            raise ValueError
        salt, nonce, data = bytes.fromhex(f["salt"]), bytes.fromhex(f["nonce"]), base64.b64decode(f["data"], validate=True)
        if len(salt) != 16 or len(nonce) != 12:
            raise ValueError
    except (ValueError, KeyError, TypeError):
        raise ValueError("este arquivo não é um backup do ARGOS")
    try:
        return json.loads(AESGCM(_backup_key(passphrase, salt)).decrypt(nonce, data, BACKUP))
    except InvalidTag:
        raise ValueError("senha incorreta ou arquivo alterado")
