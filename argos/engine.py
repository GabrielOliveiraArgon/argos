"""Turns a Config into a running system, and back again when something goes wrong.

On disk:
  /etc/argos/config.json            the confirmed document: {revision, ts, user, comment, config}
  /etc/argos/node.json              {"node": "a"}
  /var/lib/argos/revisions/N.json   every confirmed document, same envelope
  /var/lib/argos/pending.json       applied but not confirmed yet, same envelope + expires_at
  /var/lib/argos/rendered.json      generated files we own, {path: module}

State lives in these files, guarded by one flock, so the CLI and the daemon can both use an Engine.
"""
import contextlib
import fcntl
import functools
import importlib
import json
import logging
import os
import re
import shutil
import tempfile
import threading
import time
from pathlib import Path, PurePosixPath
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

from pydantic.v1 import ValidationError

from .contracts import ETC, RENDERED, RUN, VAR, File
from .migrate import migrate
from .model import Config

log = logging.getLogger("argos.engine")
MODULE_NAMES = ("network", "feeds", "firewall", "devices", "wan", "qos", "dns", "dhcp", "vpn", "ids", "portal", "services", "extras",
                "ha")                                # apply order
ESSENTIAL = {"network", "firewall", "wan", "dns", "dhcp", "ha", "logs"}
CONFIRM_S = 60
MOVED_S = 300        # the panel changes address: the person needs a new IP, the new page, its certificate and the login
LOCK_WAIT_S = 30
KEEP_REVISIONS = 200


class ApplyError(Exception):
    """errors: [{"path", "message"}]. code: invalid | failed | stale | pending | busy."""

    def __init__(self, errors: List[Dict[str, str]], code: str = "invalid"):
        super().__init__("; ".join(e["message"] for e in errors))
        self.errors, self.code = errors, code


def _err(path: str, message: str) -> Dict[str, str]:
    return {"path": path, "message": message}


def load_modules() -> list:
    names = [f"argos.modules.{n}" for n in MODULE_NAMES] + ["argos.logs"]    # logs owns ulogd.conf
    return [m.module for m in map(load_part, names) if m]


def load_part(name: str):
    """None if the part is not in this version yet. The essential ones must exist, and any other import error is an error."""
    try:
        return importlib.import_module(name)
    except ModuleNotFoundError as e:
        if e.name != name or name.rpartition(".")[2] in ESSENTIAL:
            raise
        log.warning("%s is not part of this version", name)
        return None


def as_dict(cfg: Config) -> Dict[str, Any]:
    return json.loads(cfg.json())


def load_document(doc: Dict[str, Any]) -> Config:
    """Any document that was ever saved, whatever the version that wrote it."""
    return Config.parse_obj(migrate(doc))


# The model speaks English; the interface does not. First pydantic's own types, then our messages.
_PT = {
    "value_error.missing": "campo obrigatório",
    "value_error.extra": "campo desconhecido",
    "type_error.none.not_allowed": "campo obrigatório",
    "type_error.integer": "informe um número inteiro",
    "type_error.float": "informe um número",
    "type_error.bool": "informe verdadeiro ou falso",
    "type_error.str": "informe um texto",
    "type_error.list": "informe uma lista",
    "type_error.dict": "informe um objeto",
    "value_error.str.regex": "formato inválido",
    "value_error.const": "opção inválida",
    "value_error.jsondecode": "JSON inválido",
    "value_error.any_str.min_length": "use ao menos {} caractere(s)",
    "value_error.any_str.max_length": "use no máximo {} caracteres",
    "value_error.list.min_items": "a lista precisa de ao menos {} item(ns)",
    "value_error.list.max_items": "a lista aceita no máximo {} item(ns)",
    "value_error.number.not_ge": "o mínimo é {}",
    "value_error.number.not_le": "o máximo é {}",
    # the same from pydantic 2, which reads the bodies of the API
    "missing": "campo obrigatório",
    "extra_forbidden": "campo desconhecido",
    "int_type": "informe um número inteiro",
    "int_parsing": "informe um número inteiro",
    "int_from_float": "informe um número inteiro",
    "float_type": "informe um número",
    "float_parsing": "informe um número",
    "bool_type": "informe verdadeiro ou falso",
    "bool_parsing": "informe verdadeiro ou falso",
    "string_type": "informe um texto",
    "list_type": "informe uma lista",
    "dict_type": "informe um objeto",
    "model_attributes_type": "informe um objeto",
    "string_pattern_mismatch": "formato inválido",
    "literal_error": "opção inválida",
    "json_invalid": "JSON inválido",
    "string_too_short": "use ao menos {} caractere(s)",
    "string_too_long": "use no máximo {} caracteres",
    "too_short": "a lista precisa de ao menos {} item(ns)",
    "too_long": "a lista aceita no máximo {} item(ns)",
    "greater_than_equal": "o mínimo é {}",
    "less_than_equal": "o máximo é {}",
}
_LIMITS = ("limit_value", "ge", "le", "min_length", "max_length")
_NOUNS = {"rule": "regra", "gateway": "link", "route": "rota", "load balancer": "balanceador", "blocklist": "lista de bloqueio",
          "DNS policy": "política de DNS", "DNS record": "registro de DNS", "port forward": "redirecionamento de porta",
          "outbound NAT": "NAT de saída", "virtual IP": "IP virtual", "DHCP scope": "faixa de DHCP",
          "device": "dispositivo", "person": "pessoa"}
_NOUN = re.compile(rf"(^|\(|por |a )({'|'.join(_NOUNS)})(?=[ )])")
_MODEL = [(re.compile(a), b) for a, b in (
    (r"invalid domain(?:: (.*))?", r"domínio inválido: \1"),
    (r"invalid address: (.*)", r"endereço inválido: \1"),
    (r"invalid host: (.*)", r"nome ou endereço inválido: \1"),
    (r"invalid port: (.*)", r"porta inválida: \1"),
    (r"invalid country code: (.*)", r"código de país inválido: \1"),
    (r"invalid URL", "endereço da web inválido"),
    (r"invalid MAC", "endereço MAC inválido"),
    (r"invalid e-mail", "e-mail inválido"),
    (r"invalid device", "nome de porta de rede inválido"),
    (r"control characters are not allowed", "use uma única linha, sem caracteres de controle"),
    (r"vlan_parent and vlan_id go together", "a VLAN precisa da porta e do número"),
    (r"pppoe needs a user and an id of up to 11 characters", "o PPPoE precisa de usuário e de um id de até 11 caracteres"),
    (r"members are for bridge and bond, which need at least one", "portas-membro servem só para bridge e bond, que precisam de ao menos uma"),
    (r"day must be 0\.\.6", "o dia deve ser de 0 (segunda) a 6 (domingo)"),
    (r"ports need protocol tcp, udp, tcp_udp or sctp", "portas exigem o protocolo TCP, UDP, ambos ou SCTP"),
    (r"invalid protocol: (.*)", r"protocolo inválido: \1. Use um nome da lista ou um número de 0 a 255"),
    (r"gre and esp have no ports", "GRE e ESP não têm portas: deixe a porta vazia"),
    (r"a tcp or udp redirect needs external_port", "informe a porta na internet"),
    (r"out_interfaces and gateway are for forward rules", "interface de saída e link só valem em regras de passagem"),
    (r"wildcards are not allowed here", "curinga não é permitido aqui"),
    (r"use ip, ip@port or ip@port#tls-name", "use ip, ip@porta ou ip@porta#nome-tls"),
    (r"network too small", "rede pequena demais"),
    (r"min_pct is above max_pct", "o mínimo está acima do máximo"),
    (r"use networks of up to 1024 addresses", "use redes de até 1024 endereços"),
    (r"the guaranteed shares add up to more than 100%", "as garantias somam mais de 100%"),
    (r"the panel or SSH port is already used by another ARGOS service", "a porta do painel ou do SSH já é usada por outro serviço do ARGOS"),
    (r"(.+): port (\S+) is already used by (.+)", r"\1: a porta \2 já é usada por \3"),
    (r"(.+): network (\S+) overlaps (.+)", r"\1: a rede \2 se sobrepõe a \3"),
    (r"duplicate (.+) id: \[?(.+?)\]?", r"id repetido (\1): \2"),
    (r"(.+): unknown \[?(.+?)\]?", r"\1: não existe \2"),
    (r"VPN interfaces are created by the VPN section", "interfaces de VPN são criadas na seção VPN"),
    (r"a device is used twice .*", "uma porta de rede é usada duas vezes (interfaces, membros de bridge ou bond, VPNs)"),
    (r'a DNS policy with id "default" is required', 'é preciso manter a política de DNS "default"'),
    (r"HA needs both nodes with a sync_address", "a alta disponibilidade precisa do endereço de sincronização dos dois firewalls"),
    (r"HA needs a secret of at least 32 characters", "a alta disponibilidade precisa de um segredo de ao menos 32 caracteres"),
    (r"two virtual IPs on one interface share a vrid", "dois IPs virtuais da mesma interface usam o mesmo VRID"),
    (r"not the MAC of a device", "este endereço MAC não é de um dispositivo"),
    (r"a device needs a MAC or an address", "o dispositivo precisa de um MAC ou de um endereço"),
    (r"a MAC or address belongs to two devices", "o mesmo MAC ou endereço está em dois dispositivos"),
    (r"a group has two sets of limits", "o mesmo grupo tem limites repetidos"),
    (r"two VPN clients have the same address", "dois clientes da VPN usam o mesmo endereço"),
    (r"a VPN client's address must be a free one inside the server's network", "o endereço do cliente da VPN precisa estar livre e dentro da rede do servidor"),
    (r"choose tls_auth or tls_crypt, not both", "escolha tls_auth ou tls_crypt, não os dois"),
    (r"a VPN login needs both user and password", "o login da VPN precisa de usuário e senha"),
    (r"an IPv6 gateway needs an IPv6 address to monitor", "um link IPv6 precisa de um endereço IPv6 para monitorar"),
    (r"two networks take the same part of the IPv6 prefix", "duas redes usam a mesma parte do prefixo IPv6"),
    (r"automatic IPv6 is for WAN links, and its prefix for LAN and OPT networks", "o IPv6 automático é para links de internet, e o prefixo dele para as redes LAN e OPT"),
    (r"duplicate username", "nome de usuário repetido"),
    (r"the two firewalls cannot use the same MAC address", "os dois firewalls não podem usar o mesmo endereço MAC"),
    (r"bond_mode is for bonds", "o modo de agregação só vale para uma agregação de placas (bond)"),
    (r"a VLAN uses the MAC address of its card", "a VLAN usa o endereço MAC da placa dela"),
    (r"up to 500 names, and no wildcards", "use até 500 nomes, sem curinga"),
    (r"an SRV record needs a port, and only it has one", "o registro SRV precisa de uma porta, e só ele tem porta"),
    (r"invalid expression", "expressão inválida: confira parênteses, colchetes e barras"),
    (r"this expression matches every name", "esta expressão pega sites demais, inclusive gov.br"),
    (r"a list either allows or blocks", "uma lista libera ou bloqueia, não os dois"),
    (r"not a PEM file", "cole o texto do arquivo inteiro, com as linhas BEGIN e END"),
    (r"the panel's certificate needs its key", "o certificado do painel precisa do certificado e da chave"),
    (r"unreadable panel certificate", "não foi possível ler o certificado ou a chave. A chave não pode ter senha"),
    (r"the panel's certificate and key do not match", "a chave não é a deste certificado. O certificado do painel vem primeiro, e os da autoridade depois"),
    (r"one network has two sources of DHCP", "a mesma rede tem duas origens de DHCP: escolha entre a faixa e o repasse"),
    (r"DNS over HTTPS needs the package doh", "o DNS por HTTPS usa o pacote DNS por HTTPS: instale-o em Pacotes, ou escolha outro modo em Sites e DNS"),
    (r"an editor needs an area", "escolha pelo menos uma área que o usuário pode alterar"),
    (r"invalid text record", "texto do registro inválido: use até 255 caracteres, sem acento, aspas ou barra invertida"),
    (r"DHCP option (\S+) is set by ARGOS", r"a opção \1 do DHCP já é preenchida pelo ARGOS"),
    (r"invalid DHCP option", "opção de DHCP inválida: texto sem acento, vírgula, aspas ou barra invertida; ou só números"),
    (r"the number does not fit the size of the DHCP option", "o número não cabe no tamanho escolhido para a opção de DHCP"),
    (r"two interfaces of a firewall cannot use the same MAC address", "duas interfaces do mesmo firewall não podem usar o mesmo endereço MAC"),
    (r"a DHCP option is repeated", "há uma opção de DHCP repetida"),
    (r"network boot needs the server and the file", "o boot pela rede precisa do servidor e do arquivo"),
)]


def _portuguese(text: str) -> str:
    for pattern, pt in _MODEL:
        m = pattern.fullmatch(text)
        if m:
            return _NOUN.sub(lambda n: n[1] + _NOUNS[n[2]], m.expand(pt))
    return f"valor inválido: {text}"


def explain(e: Exception) -> List[Dict[str, str]]:
    own = getattr(e, "errors", None)
    if not callable(own):                            # wizard.AnswerError carries its own list
        return own if isinstance(own, list) else [_err("", str(e))]
    out = []
    for x in own():
        known = _PT.get(x["type"])                   # only these are templates: the others may quote what was typed
        msg = known.format(next((x["ctx"][k] for k in _LIMITS if k in x.get("ctx", {})), "")) if known else _portuguese(x["msg"])
        out.append(_err(".".join(str(p) for p in x["loc"] if p != "__root__"), msg))
    return out


def contradictions(cfg: Config) -> List[Dict[str, str]]:
    """What would be accepted and then not work. Asked only of a change: a stored configuration must always load."""
    out, groups = [], {}
    for p in cfg.dns.policies:
        for c in p.clients if p.enabled else []:
            if groups.setdefault(c, p.name) != p.name:
                out.append(_err("dns.policies", f"{c} está em dois grupos: {groups[c]} e {p.name}"))
    records = [r for r in cfg.dns.records if r.enabled]
    alias = {r.name: r.value for r in records if r.type == "CNAME"}
    for r in records:
        if r.name in alias and (r.type != "CNAME" or r.value != alias[r.name]):
            out.append(_err("dns.records", f"{r.name} é um apelido e não pode ter outro registro"))
    for name in alias:
        if alias[name] == name:                      # to itself: the name keeps its outside answer, inside a wildcard
            continue
        seen, target = set(), name
        while target in alias and target not in seen:
            seen.add(target)
            target = alias[target]
        if target == name:
            out.append(_err("dns.records", f"o apelido {name} aponta para ele mesmo"))
    own = {a.partition("/")[0] for i in cfg.interfaces for l in i.addresses.values() for a in l} | {
        v.address.partition("/")[0] for v in cfg.ha.virtual_ips}
    out += [_err("dhcp", f"a reserva {r.address} usa o endereço do próprio firewall")
            for s in cfg.dhcp if s.enabled for r in s.reservations if r.enabled and r.address in own]
    return out


def write_atomic(path: Path, data: bytes, mode: int, owner: Optional[str] = None) -> None:
    """Old content or new content after a power cut, never a mix."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            if owner and os.geteuid() == 0:
                user, _, group = owner.partition(":")
                shutil.chown(tmp, user, group or None)
            os.fchmod(f.fileno(), mode)
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp)
        raise
    d = os.open(path.parent, os.O_RDONLY)
    try:
        os.fsync(d)
    finally:
        os.close(d)


def _dump(doc: Any) -> bytes:
    return json.dumps(doc, ensure_ascii=False).encode()


@functools.lru_cache(maxsize=8)
def _read_cached(path: str, _stamp: Tuple[int, int, int]) -> Tuple[Dict[str, Any], Config, str]:
    doc = json.loads(Path(path).read_bytes())
    cfg = load_document(doc["config"])
    return doc, cfg, cfg.digest()


@functools.lru_cache(maxsize=2 * KEEP_REVISIONS)
def _meta_cached(path: str, _stamp: Tuple[int, int, int]) -> Dict[str, Any]:
    doc = json.loads(Path(path).read_bytes())
    return {k: doc[k] for k in ("revision", "ts", "user", "comment")}


def _stamp(path: Path) -> Optional[Tuple[int, int, int]]:
    try:
        s = path.stat()
    except FileNotFoundError:
        return None
    return s.st_ino, s.st_mtime_ns, s.st_size


def account_changes(old: list, new: list) -> List[str]:
    """What happened to the accounts, for the audit log. Never a secret, only that it changed."""
    before, after = {u.username: u for u in old}, {u.username: u for u in new}
    role = {"admin": "administrador", "editor": "alteração por área", "viewer": "consulta"}
    out = [f"Conta {n} removida" for n in before if n not in after]
    for n, u in after.items():
        b = before.get(n)
        if not b:
            out.append(f"Conta {n} criada, perfil {role[u.role]}" + (", com acesso aos relatórios por pessoa" if u.site_reports else ""))
            continue
        out += [f"Conta {n}: {text}" for changed, text in (
            (b.role != u.role, f"perfil agora é {role[u.role]}"),
            (b.areas != u.areas, f"pode alterar: {', '.join(u.areas) or 'nenhuma área em especial'}"),
            (b.password_hash != u.password_hash, "senha trocada"),
            (b.totp_secret != u.totp_secret, "código do autenticador " + ("ligado ou trocado" if u.totp_secret else "desligado")),
            (b.site_reports != u.site_reports, "acesso aos relatórios por pessoa " + ("liberado" if u.site_reports else "retirado")),
        ) if changed]
    return out


class Engine:
    def __init__(self, modules: list, store: Any = None, root: Path = Path("/")):
        self.modules, self.store, self.root = modules, store, Path(root)
        self.etc, self.var, self.run_dir = self._at(ETC), self._at(VAR), self._at(RUN)
        self._config, self._pending = self.etc / "config.json", self.var / "pending.json"
        self._revisions, self._manifest = self.var / "revisions", self.var / "rendered.json"
        self._callbacks: List[Callable[[int, Config, str], None]] = []
        self._deadline = 0.0                         # monotonic: a clock step must not stretch the timer
        self._notify_lock = threading.Lock()
        self._working, self._worked = 0, float("-inf")
        self._live: Optional[Config] = None          # what the modules of this process hold; None until they are given one
        for d, mode in ((self.etc, 0o755), (self.var, 0o755), (self.run_dir, 0o755), (self._revisions, 0o700)):
            d.mkdir(mode=mode, parents=True, exist_ok=True)
        node = self.etc / "node.json"
        self.node: str = json.loads(node.read_text())["node"] if node.exists() else "a"
        self._seen = self.current()[::2]
        self._users = self.current()[1].system.users

    def _at(self, path) -> Path:
        return self.root / str(path).lstrip("/")

    def set_node(self, node: str) -> None:
        if node not in ("a", "b"):
            raise ValueError("o nó deve ser a ou b")
        write_atomic(self.etc / "node.json", _dump({"node": node}), 0o644)
        self.node = node

    # ---------- reading. Returned Config objects are shared: treat them as read-only ----------
    def _read(self, path: Path):
        s = _stamp(path)
        try:
            return s and _read_cached(str(path), s)
        except FileNotFoundError:                    # removed between the two calls
            return None

    def current(self) -> Tuple[int, Config, str]:
        got = self._read(self._config)
        if not got:
            return 0, Config(), Config().digest()
        return got[0]["revision"], got[1], got[2]

    def running_config(self) -> Config:
        """What is loaded right now, confirmed or not."""
        got = self._read(self._pending)
        return got[1] if got else self.current()[1]

    def pending(self) -> Optional[Dict[str, Any]]:
        got = self._read(self._pending)
        return {"revision": got[0]["revision"], "expires_at": got[0]["expires_at"], "user": got[0].get("user", "")} if got else None

    def revisions(self) -> List[Dict[str, Any]]:
        out = [_meta_cached(str(p), _stamp(p)) for p in self._revisions.glob("[0-9]*.json")]
        return sorted(out, key=lambda m: -m["revision"])

    def revision(self, n: int) -> Optional[Config]:
        got = self._read(self._revisions / f"{int(n)}.json")
        return got[1] if got else None

    def on_confirmed(self, callback: Callable[[int, Config, str], None]) -> None:
        self._callbacks.append(callback)

    # ---------- the pieces of an apply ----------
    @contextlib.contextmanager
    def _lock(self, work: bool = True):
        with open(self.run_dir / "engine.lock", "w") as f:
            end = time.monotonic() + LOCK_WAIT_S
            while True:
                try:
                    fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic() > end:
                        raise ApplyError([_err("", "outra alteração está em andamento, tente de novo")], "busy")
                    time.sleep(0.1)
            self._working += work
            try:
                yield
            finally:
                self._working -= work
                if work:
                    self._worked = time.monotonic()

    def still(self):
        """Nothing is applied, undone or copied while this is held, in any process: files and kernel belong together. Keep it short."""
        return self._lock(work=False)

    def worked(self) -> float:
        """When the last change of the running system ended: now, if one is under way."""
        return time.monotonic() if self._working else self._worked

    def render(self, cfg: Config) -> Tuple[Dict[str, Dict[str, File]], List[Dict[str, str]]]:
        """{module: {path: File}} and the errors found."""
        files: Dict[str, Dict[str, File]] = {}
        errors, seen = [], set()
        for m in self.modules:
            files[m.name] = {}
            try:
                for f in m.render(cfg, self.node):
                    p = PurePosixPath(f.path)
                    if PurePosixPath(RENDERED) not in p.parents or ".." in p.parts or f.path in seen:
                        raise ValueError(f"caminho não permitido: {f.path}")
                    seen.add(f.path)
                    files[m.name][f.path] = f
            except ValueError as e:                  # the module explains it, in Portuguese
                errors.append(_err(m.name, str(e)))
            except Exception as e:
                log.exception("render %s", m.name)
                errors.append(_err(m.name, f"falha ao gerar os arquivos: {e}"))
        return files, errors

    def _check(self, files: Dict[str, Dict[str, File]]) -> List[Dict[str, str]]:
        errors = []
        with tempfile.TemporaryDirectory(dir=self.run_dir, prefix="stage.") as tmp:   # tmpfs: may hold secrets
            staged: Dict[str, Dict[str, Path]] = {}
            for name, fs in files.items():
                staged[name] = {}
                for path, f in fs.items():
                    to = Path(tmp) / PurePosixPath(path).relative_to(RENDERED)
                    try:
                        write_atomic(to, f.content.encode(), f.mode, f.owner)
                    except (OSError, LookupError) as e:
                        return [_err(name, f"falha ao preparar {path}: {e}")]
                    staged[name][path] = to
            for m in self.modules:
                try:
                    errors += [_err(m.name, msg) for msg in m.check(staged[m.name])]
                except Exception as e:
                    log.exception("check %s", m.name)
                    errors.append(_err(m.name, f"falha na verificação: {e}"))
        return errors

    def _install(self, files: Dict[str, Dict[str, File]], prune: bool = True) -> Dict[str, List[str]]:
        """Write what differs and remove what we wrote before and no longer need. Returns changes per module."""
        old = json.loads(self._manifest.read_bytes()) if self._manifest.exists() else {}
        new = {path: name for name, fs in files.items() for path in fs}
        changed: Dict[str, List[str]] = {m.name: [] for m in self.modules}
        write_atomic(self._manifest, _dump({**old, **new}), 0o600)
        for name, fs in files.items():
            for path, f in fs.items():
                to, data = self._at(path), f.content.encode()
                if not to.exists() or to.read_bytes() != data or to.stat().st_mode & 0o7777 != f.mode:
                    write_atomic(to, data, f.mode, f.owner)
                    changed[name].append(path)
        if prune:
            for path in sorted(set(old) - set(new)):
                self._at(path).unlink(missing_ok=True)
                changed.setdefault(old[path], []).append(path)
            write_atomic(self._manifest, _dump(new), 0o600)
        return changed

    def _unload(self, begun: list) -> List[Dict[str, str]]:
        """There is no earlier configuration: take away what the first apply had loaded, last in, first out.
        Loading an empty configuration instead would shut the door on a remote installer."""
        errors = []
        try:
            self._install({})
        except OSError as e:
            errors.append(_err("", f"falha ao remover arquivos: {e}"))
        for m in reversed(begun):
            try:
                if hasattr(m, "unload"):
                    m.unload()
            except Exception as e:
                log.exception("unload %s", m.name)
                errors.append(_err(m.name, f"falha ao descarregar: {e}"))
        if errors:
            self.event("critical", "A instalação não foi desfeita por completo", {"errors": errors})
        return errors

    def _restore(self, begun: list) -> List[Dict[str, str]]:
        """Bring back the confirmed configuration. Never stops half way: collects what failed.
        begun: the modules whose apply() had started."""
        rev, cfg, _ = self.current()
        if rev == 0:
            return self._unload(begun)
        files, errors = self.render(cfg)
        changed: Dict[str, List[str]] = {}
        try:
            changed = self._install(files, prune=not errors)
        except Exception as e:
            log.exception("restore files")
            errors.append(_err("", f"falha ao gravar os arquivos: {e}"))
        for m in self.modules:
            try:
                m.apply(cfg, self.node, changed.get(m.name, []))
            except Exception as e:
                log.exception("restore %s", m.name)
                errors.append(_err(m.name, f"falha ao restaurar: {e}"))
        self._live = cfg
        if errors:
            self.event("critical", f"A revisão {rev} não foi restaurada por completo", {"errors": errors})
        return errors

    def _commit(self, doc: Dict[str, Any]) -> None:
        data = _dump({k: v for k, v in doc.items() if k != "expires_at"})
        write_atomic(self._revisions / f"{doc['revision']}.json", data, 0o600)
        write_atomic(self._config, data, 0o600)      # the commit point: nothing after it may fail the apply
        with contextlib.suppress(OSError):
            for p in sorted(self._revisions.glob("[0-9]*.json"), key=lambda p: int(p.stem))[:-KEEP_REVISIONS]:
                p.unlink()

    # ---------- public operations ----------
    def validate(self, cfg: Config) -> List[Dict[str, str]]:
        """Everything apply() verifies, without loading anything."""
        try:
            cfg = Config.parse_obj(as_dict(cfg))
        except ValidationError as e:
            return explain(e)
        had_admin, has_admin = (any(u.role == "admin" for u in c.system.users) for c in (self.current()[1], cfg))
        if had_admin and not has_admin:              # would lock everyone out and reopen the first-access page
            return [_err("system.users", "é preciso manter ao menos um administrador")]
        errors = contradictions(cfg)
        if errors:
            return errors
        files, errors = self.render(cfg)
        return errors or self._check(files)

    def apply(self, config: Config, user: str, comment: str, revision: Optional[int] = None,
              confirm: bool = True, base: Optional[int] = None) -> int:
        """base: the revision the caller edited; refused if it is no longer the current one."""
        with self._lock():
            if self.pending():
                raise ApplyError([_err("", "há uma alteração aguardando confirmação")], "pending")
            rev, before, _ = self.current()
            if base is not None and base != rev:
                raise ApplyError([_err("", "a configuração mudou desde que você a abriu, recarregue a página")], "stale")
            errors = self.validate(config)
            if errors:
                raise ApplyError(errors)
            config = Config.parse_obj(as_dict(config))
            doc = {"revision": revision or rev + 1, "ts": time.time(), "user": user, "comment": comment,
                   "config": config.document()}
            step, begun = "", []
            try:
                changed = self._install(self.render(config)[0])
                for m in self.modules:
                    step = m.name
                    begun.append(m)
                    m.apply(config, self.node, changed[m.name])
                step, self._live = "", config
                if confirm and rev:                  # the first revision has nothing to roll back to
                    wait = MOVED_S if self._own(before) - self._own(config) else CONFIRM_S
                    self._deadline = time.monotonic() + wait
                    write_atomic(self._pending, _dump({**doc, "expires_at": time.time() + wait}), 0o600)
                else:
                    self._commit(doc)
            except BaseException as e:
                log.exception("apply failed at %s", step or "files")
                errors = [_err(step, f"falha ao aplicar: {e}")] + self._restore(begun)
                self.event("error", "Alteração desfeita: falha ao aplicar", {"user": user, "errors": errors})
                if not isinstance(e, Exception):
                    raise
                raise ApplyError(errors, "failed")
        self._notify()
        return doc["revision"]

    def _own(self, config: Config) -> set:
        """Inside addresses where this machine's panel answers."""
        return {a.partition("/")[0] for i in config.interfaces if i.role != "wan" for a in (i.addresses or {}).get(self.node, [])} | {
            v.address.partition("/")[0] for v in config.ha.virtual_ips if config.ha.enabled}

    def confirm(self) -> Optional[int]:
        """The confirmed revision, or None if nothing was waiting (it may have expired)."""
        with self._lock():
            got = self._read(self._pending)
            if not got:
                return None
            self._commit(got[0])
            self._pending.unlink()
        self._notify()
        return got[0]["revision"]

    def rollback(self, only_expired: bool = False) -> bool:
        with self._lock():
            p = self.pending()
            if not p or (only_expired and time.monotonic() < self._deadline):
                return False
            try:
                self._restore(self.modules)
            finally:
                self._pending.unlink(missing_ok=True)
        self.event("warn", f"Revisão {p['revision']} desfeita: " +
                   ("não foi confirmada a tempo" if only_expired else "cancelada"))
        return True

    def start(self) -> List[Dict[str, str]]:
        """At daemon start: load the confirmed configuration, dropping one left unconfirmed by a crash or reboot."""
        with self._lock():
            left = self.pending()
            # No revision but files of ours: the first apply was cut short.
            errors = self._restore(self.modules) if self.current()[0] or self._manifest.exists() else []
            self._pending.unlink(missing_ok=True)
        if left:
            self.event("warn", f"Revisão {left['revision']} desfeita: o sistema reiniciou antes da confirmação")
        return errors

    # ---------- self-repair, used by argos/diagnosis.py ----------
    def altered(self) -> List[Tuple[str, str]]:
        """(module, path) of each generated file that is missing or is not what the running configuration asks for."""
        out = []
        for name, fs in self.render(self.running_config())[0].items():
            for path, f in fs.items():
                to = self._at(path)
                if not to.exists() or to.read_bytes() != f.content.encode() or to.stat().st_mode & 0o7777 != f.mode:
                    out.append((name, path))
        return out

    def repair(self, names: Iterable[str], reload: Iterable[str] = ()) -> None:
        """Load the confirmed configuration again in these modules, as a start of the daemon does, rewriting the files somebody
        changed. reload: paths to load even if the file is right, because what the system holds is not."""
        with self._lock():
            rev, cfg, _ = self.current()
            if self.pending() or not rev:
                raise ApplyError([_err("", "há uma alteração aguardando confirmação")], "pending")
            files, errors = self.render(cfg)
            if errors:
                raise ApplyError(errors)
            for _, path in self.altered():           # somebody's work: kept, in case it was wanted
                if self._at(path).exists():
                    write_atomic(self.var / "altered" / PurePosixPath(path).name, self._at(path).read_bytes(), 0o600)
            changed = self._install(files)
            for m in self.modules:
                if m.name in names or changed[m.name]:
                    m.apply(cfg, self.node, sorted({*changed[m.name], *(p for p in reload if p in files[m.name])}))

    def tick(self) -> None:
        """Called every second by the daemon: expires the timer and notices what the CLI did."""
        if self.pending() and time.monotonic() >= self._deadline:
            self.rollback(only_expired=True)
        self._follow()
        self._notify()

    def _follow(self) -> None:
        """The command line applies in a process of its own. The modules of this one still hold the configuration from
        before, and would keep the services on it."""
        now = self.running_config()
        if self._live is None or now is self._live or now == self._live:
            return
        with self._lock():
            now = self.running_config()
            if now == self._live:                    # it was this process, in the middle of an apply
                return
            old, new = ({name: {p: f.content for p, f in fs.items()} for name, fs in self.render(c)[0].items()} for c in (self._live, now))
            self._live = now
            for m in self.modules:
                a, b = old[m.name], new[m.name]
                try:
                    m.apply(now, self.node, sorted(p for p in a.keys() | b.keys() if a.get(p) != b.get(p)))
                except Exception as e:
                    log.exception("follow %s", m.name)
                    self.event("error", f"{m.name}: a alteração feita no terminal não entrou em vigor por completo: {e}")

    def _notify(self) -> None:
        with self._notify_lock:
            rev, cfg, sha = self.current()
            if (rev, sha) == self._seen:
                return
            self._seen = (rev, sha)
            old, self._users = self._users, cfg.system.users
        got = self._read(self._config)
        by = got and {k: got[0][k] for k in ("user", "comment")}
        self.event("info", f"Revisão {rev} em vigor", by)
        for text in account_changes(old, cfg.system.users):
            self.event("info", text, by, "audit")
        for cb in self._callbacks:
            try:
                cb(rev, cfg, sha)
            except Exception:
                log.exception("on_confirmed callback")

    def event(self, level: str, message: str, data: Any = None, source: str = "config") -> None:
        log.log({"info": 20, "warn": 30, "error": 40, "critical": 50}[level], "%s", message)
        if self.store:
            try:
                self.store.event(level, source, message, data)
            except Exception:                        # logging must never decide the fate of an apply
                log.exception("store.event")
