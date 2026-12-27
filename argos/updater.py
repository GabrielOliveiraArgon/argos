"""Updates: published, signed releases only.

Two halves. The daemon (Updater) looks for a release, downloads it, checks the signature and decides when to
install and, in a pair, in which order. The helper (work) is this same file, run outside the daemon by
argos-update.service from the release being replaced: it switches, watches the new one and goes back if needed.
The packet filter stays loaded all along: only the daemon restarts.

Nothing here writes to the configuration, the logs or the users. The one exception is a way back over a newer
schema, which returns the copy of config.json taken before the switch.

  /opt/argos/releases/<version>, /opt/argos/current     made by install.sh, which does the switch
  /var/lib/argos/update/state.json                      the daemon's plans
  /var/lib/argos/update/job.json                        the helper's progress, result and rejected versions
  /var/lib/argos/update/before/                         copies taken before the switch
  /etc/systemd/system/argos-update.service              exists while the helper has work, so a power cut resumes it
"""
import asyncio
import base64
import datetime
import json
import logging
import os
import random
import re
import shutil
import ssl
import subprocess
import sys
import tarfile
import threading
import time
import urllib.error
import urllib.request
import zoneinfo
from pathlib import Path, PurePosixPath
from typing import Any, Dict, List, Optional, Tuple

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse, Response
from starlette.concurrency import run_in_threadpool

from . import __version__, packages
from .contracts import ETC, RUN, VAR
from .engine import write_atomic

log = logging.getLogger("argos.updater")
REPO = "GabrielOliveiraArgon/argos"
API = f"https://api.github.com/repos/{REPO}/releases/latest"
DOWNLOAD = f"https://github.com/{REPO}/releases/download"
ROOT = Path(__file__).resolve().parent.parent        # the release this code belongs to, not the "current" link
SIGNERS = ROOT / "packaging" / "update" / "allowed_signers"
IDENTITY, NAMESPACE = "argos", "argos-release"
FS = Path("/")
OPT = Path("/opt/argos")
DIR = VAR / "update"
SYSTEM = Path("/etc/systemd/system")
UNIT = "argos-update.service"
ALIVE = RUN / "update.alive"                         # written by a daemon that finished loading
REQUEST = RUN / "update.request"                     # the terminal asks the daemon
RELEASED = RUN / "ha.released"                       # the same switch the panel uses to hand the role over
RELEASE = re.compile(r"[0-9]{1,5}\.[0-9]{1,5}\.[0-9]{1,5}")
MAX_TAR = 10 << 20                                   # it also travels to the peer inside one request
MAX_UNPACKED = 100 << 20
MIN_FREE = 500 << 20                                 # the release, Debian packages and the copies for the way back
TRIAL_S, STEADY_S = 90, 20                           # healthy for 20 s in a row, within 90 s
CHECK_S, RETRY_S = 6 * 3600, 600
HANDOVER_S, PEER_WAIT_S = 60, 900
STARTED = time.time()
BOTH_NODES = ("argos-firewall", "argos-unbound", "argos-keepalived", "argos-conntrackd", "argos-ulogd")
# What install.sh places outside /opt/argos. AppArmor's directory also holds other programs' additions,
# so only the files with an ARGOS block count.
PLACED = ("etc/systemd/system/argos*.service", "etc/systemd/journald@argos-dns.conf", "etc/tmpfiles.d/argos.conf",
          "usr/local/bin/argos", "etc/apparmor.d/local/usr.sbin.*")
BLOCK = b"# BEGIN ARGOS"


class UpdateError(Exception):
    """The message is for the panel, in Portuguese. wait: how long until it is worth trying again."""
    wait = 0.0


# ---------- versions, download, signature ----------
def number(version: str) -> Tuple[int, int, int, bool]:
    m = re.match(r"(\d+)\.(\d+)\.(\d+)(.*)", version)
    if not m:
        raise UpdateError(f"número de versão inesperado: {version[:40]}")
    return int(m[1]), int(m[2]), int(m[3]), not m[4]  # 0.2.0-dev comes before 0.2.0


def newer(version: str, than: str = __version__) -> bool:
    return number(version) > number(than)


def files(version: str) -> Tuple[Path, Path]:
    tar = DIR / f"argos-{version}.tar.gz"
    return tar, tar.with_name(tar.name + ".sig")


def get(url: str, limit: int) -> bytes:
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "argos-updater"}), timeout=30) as r:
            data = r.read(limit + 1)
    except urllib.error.HTTPError:
        raise
    except (OSError, ValueError):                    # URLError is an OSError
        raise UpdateError("não consegui falar com o GitHub, confira a internet deste firewall")
    if len(data) > limit:
        raise UpdateError("o arquivo publicado é grande demais")
    return data


def refusal(e: urllib.error.HTTPError, what: str = "") -> UpdateError:
    """GitHub counts the requests of one internet address, so a whole building may share the limit."""
    left, reset, after = (e.headers.get(h, "") if e.headers else "" for h in ("X-RateLimit-Remaining", "X-RateLimit-Reset", "Retry-After"))
    if e.code != 429 and not (e.code == 403 and (left == "0" or after)):
        return UpdateError(f"o GitHub respondeu com erro {e.code}{what}")
    wait = int(after) if after.isdigit() else int(reset) - time.time() if reset.isdigit() else 3600
    wait = min(max(wait, RETRY_S), CHECK_S)
    out = UpdateError(f"o GitHub recusou por excesso de acessos deste endereço de internet, nova tentativa em {round(wait / 60)} min")
    out.wait = wait
    return out


def latest() -> Optional[Tuple[str, str]]:
    """(version, notes) of the newest release, or None. Only a hint: what counts is the signed file."""
    try:
        doc = json.loads(get(API, 1 << 20))
        version, assets = doc["tag_name"].removeprefix("v"), {a["name"] for a in doc["assets"]}
        notes = str(doc.get("body") or "")[:4000]
    except urllib.error.HTTPError as e:
        if e.code == 404:                            # nothing published yet
            return None
        raise refusal(e)
    except (ValueError, KeyError, TypeError, AttributeError):
        raise UpdateError("resposta inesperada do GitHub")
    if not RELEASE.fullmatch(version) or not {p.name for p in files(version)} <= assets:
        return None                                  # not one of ours, or still being uploaded
    return version, notes


def verify(tar: Path, sig: Path) -> None:
    """Against the keys that came with the installed version, never with the downloaded one."""
    try:
        with tar.open("rb") as f:
            r = subprocess.run(["ssh-keygen", "-Y", "verify", "-f", str(SIGNERS), "-I", IDENTITY, "-n", NAMESPACE, "-s", str(sig)],
                               stdin=f, capture_output=True, text=True, timeout=60)
    except FileNotFoundError as e:
        raise UpdateError("falta o programa ssh-keygen (pacote openssh-client)" if e.filename == "ssh-keygen"
                          else "faltam os arquivos da versão nova")
    if r.returncode:
        log.error("signature: %s", (r.stderr or r.stdout).strip())
        raise UpdateError("a assinatura da versão não confere, nada foi instalado")


def store_files(version: str, tar: bytes, sig: bytes) -> None:
    for old in DIR.glob("argos-*.tar.gz*"):
        old.unlink()
    for path, data in zip(files(version), (tar, sig)):
        write_atomic(path, data, 0o600)
    try:
        verify(*files(version))
    except UpdateError:
        for path in files(version):
            path.unlink(missing_ok=True)
        raise


def fetch(version: str) -> None:
    if all(p.exists() for p in files(version)):
        try:
            return verify(*files(version))
        except UpdateError:
            pass                                     # damaged on disk: download again
    try:
        got = [get(f"{DOWNLOAD}/v{version}/{p.name}", n) for p, n in zip(files(version), (MAX_TAR, 64 << 10))]
    except urllib.error.HTTPError as e:
        raise refusal(e, f" ao baixar a versão {version}")
    store_files(version, *got)


def unpack(tar: Path, to: Path, version: str) -> Path:
    """The version that counts is the one inside the signed file: an old release under a new name is refused."""
    root = f"argos-{version}"
    try:
        with tarfile.open(tar, "r:gz") as t:
            members = t.getmembers()
            for m in members:
                parts = PurePosixPath(m.name).parts
                if not parts or parts[0] != root or ".." in parts or not (m.isfile() or m.isdir()):
                    raise UpdateError("o pacote da versão nova tem conteúdo inesperado")
            if sum(m.size for m in members) > MAX_UNPACKED:
                raise UpdateError("o pacote da versão nova é grande demais")
            t.extractall(to, members, filter="data")
        inside = re.search(r'^__version__ = "([^"]+)"$', (to / root / "argos" / "__init__.py").read_text(), re.M)
    except (tarfile.TarError, OSError, EOFError, UnicodeError) as e:
        raise UpdateError(f"o pacote da versão nova não abre: {e}")
    if not inside or inside[1] != version:
        raise UpdateError("o pacote não contém a versão anunciada")
    return to / root


# ---------- this machine ----------
def ctl(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["systemctl", *args], capture_output=True, text=True, timeout=120)


def busy() -> bool:
    """The helper removes its unit last. "failed": it could not even start."""
    return (SYSTEM / UNIT).exists() and ctl("is-active", UNIT).stdout.strip() != "failed"


def in_use() -> str:
    """Name of the release directory behind the link, or "" when this was not put here by install.sh."""
    try:
        return os.path.basename(os.readlink(OPT / "current"))
    except OSError:
        return ""


def read(path: Path) -> Dict[str, Any]:
    try:
        doc = json.loads(path.read_bytes())
    except (OSError, ValueError):
        return {}
    return doc if isinstance(doc, dict) else {}


def read_job() -> Dict[str, Any]:
    return read(DIR / "job.json")


def note_job(**kw: Any) -> Dict[str, Any]:
    job = {**read_job(), **kw, "ts": time.time()}
    write_atomic(DIR / "job.json", json.dumps(job, ensure_ascii=False).encode(), 0o600)
    return job


def rejected() -> List[str]:
    return read_job().get("rejected", [])


def launch(action: str, version: str) -> None:
    """A real unit, not a transient one: it is outside the daemon's sandbox and comes back after a power cut."""
    note_job(action=action, version=version, phase="", result="running", error=None)
    write_atomic(SYSTEM / UNIT, f"""[Unit]
Description=ARGOS: atualização
After=argos.service network.target

[Service]
Type=oneshot
Environment=PYTHONPATH={ROOT} LC_ALL=C.UTF-8
ExecStart=/usr/bin/python3 -P -m argos.updater work {action} {version}

[Install]
WantedBy=multi-user.target
""".encode(), 0o644)
    for args in (["daemon-reload"], ["reset-failed", UNIT], ["enable", UNIT], ["start", "--no-block", UNIT]):
        r = ctl(*args)
        if r.returncode and args[0] != "reset-failed":
            drop_unit()
            raise UpdateError(f"não consegui iniciar a atualização: {r.stderr.strip()[-200:]}")


def drop_unit() -> None:
    ctl("disable", UNIT)
    (SYSTEM / UNIT).unlink(missing_ok=True)
    ctl("daemon-reload")


# ---------- the helper: runs as root, outside the daemon ----------
def work(action: str, version: str) -> None:
    try:
        (install if action == "install" else back)(version)
        note_job(result="done", error=None)
    except Exception as e:
        log.exception("update")
        note_job(result="failed", error=str(e) if isinstance(e, UpdateError) else f"falha inesperada: {e}")
    finally:
        shutil.rmtree(OPT / ".incoming", ignore_errors=True)
        drop_unit()


def install(version: str) -> None:
    job = read_job()
    if job.get("phase") == "switch":                 # power cut half way through install.sh
        undo(job["from"])
        raise UpdateError("a atualização foi interrompida e desfeita. Atualize de novo quando quiser")
    if job.get("phase") == "trial":
        before = job["before"]
    else:
        previous = in_use()
        if not previous:
            raise UpdateError("esta instalação não foi feita pelo instalador do ARGOS")
        if not newer(version):
            raise UpdateError(f"a versão {version} não é mais nova que a instalada")
        verify(*files(version))
        for path in (OPT, DIR):          # a full disk half way would also spoil the way back
            free = shutil.disk_usage(path).free
            if free < MIN_FREE:
                raise UpdateError(f"há só {free >> 20} MB livres no disco e a atualização precisa de {MIN_FREE >> 20} MB")
        shutil.rmtree(OPT / ".incoming", ignore_errors=True)
        (OPT / ".incoming").mkdir(mode=0o700)
        src = unpack(files(version)[0], OPT / ".incoming", version)
        before = snapshot()
        job = note_job(phase="switch", **{"from": previous}, before=before)
        # The new version's own installer knows the Debian packages and the files it needs.
        r = subprocess.run(["bash", str(src / "install.sh"), "--source", str(src)], stdin=subprocess.DEVNULL,
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace", timeout=1800)
        if r.returncode or in_use() != version:
            log.error("install.sh: %s", r.stdout)
            tried = main_pid() != before["pid"]      # it got as far as running the new version
            if tried:
                reject(version)
            undo(previous)
            last = (re.sub(r"\x1b\[[0-9;]*m", "", r.stdout).strip().splitlines() or [""])[-1][-300:]
            raise UpdateError(f"a versão {version} não foi instalada e a anterior continua no ar: {last}")
        job = note_job(phase="trial")
    if not healthy(version, before):
        reject(version)
        undo(job["from"])
        raise UpdateError(f"a versão {version} não funcionou bem neste firewall e a anterior voltou")


def back(version: str) -> None:
    """Asked by the peer: it could not take this version, and a pair must run the same one."""
    undo(version)
    if not wait_for(lambda: session().get("version") == version, TRIAL_S):
        raise UpdateError(f"a versão {version} voltou, mas o painel não respondeu")


def reject(version: str) -> None:
    note_job(rejected=sorted({*rejected(), version}))


def main_pid() -> str:
    return ctl("show", "-P", "MainPID", "argos").stdout.strip()


def active_units() -> List[str]:
    return [u for u in BOTH_NODES if ctl("is-active", u).stdout.strip() == "active"]


def snapshot() -> Dict[str, Any]:
    shutil.rmtree(DIR / "before", ignore_errors=True)
    for path in [p for pattern in PLACED for p in FS.glob(pattern)] + [ETC / "config.json"]:
        if path.name != UNIT and path.is_file() and (path.parent.name != "local" or BLOCK in path.read_bytes()):
            to = DIR / "before" / path.relative_to(FS)
            to.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            write_atomic(to, path.read_bytes(), path.stat().st_mode & 0o777)      # on the disk before the switch: undo trusts it
    alive = read(ALIVE)
    return {"pid": main_pid(), "units": active_units(), "errors": bool(alive.get("errors")),
            "revision": read(ETC / "config.json").get("revision", 0)}


def schema(path: Path) -> int:
    return (read(path).get("config") or {}).get("schema_version", 1)


def reload_profile(path: Path) -> None:
    """A refusal must not stop the undo: the next boot reads the file again."""
    try:
        if (FS / "sys/module/apparmor/parameters/enabled").read_text().strip() == "Y" and path.is_file():
            r = subprocess.run(["apparmor_parser", "-r", str(path)], capture_output=True, text=True, timeout=60)
            if r.returncode:
                log.warning("apparmor_parser %s: %s", path.name, r.stderr.strip()[-300:])
    except (OSError, subprocess.SubprocessError) as e:
        log.warning("apparmor_parser %s: %s", path.name, e)


def undo(previous: str) -> None:
    """Uses nothing of the version that failed, not even its installer."""
    target = OPT / "releases" / previous
    if not (target / "argos" / "__main__.py").is_file():
        raise UpdateError(f"a versão {previous} não está mais neste firewall")
    ctl("stop", "argos")
    saved = DIR / "before"
    config = saved / (ETC / "config.json").relative_to(FS)
    if config.exists() and schema(ETC / "config.json") > schema(config):    # the older version could not read it
        write_atomic(ETC / "config.json", config.read_bytes(), 0o600)
        (VAR / "pending.json").unlink(missing_ok=True)
    for path in saved.rglob("*"):
        if path.is_file() and path != config:
            to = FS / path.relative_to(saved)
            write_atomic(to, path.read_bytes(), path.stat().st_mode & 0o777)
            if to.parent.name == "local":
                reload_profile(to.parent.parent / to.name)
    link = OPT / "current.new"
    link.unlink(missing_ok=True)
    link.symlink_to(f"releases/{previous}")
    os.replace(link, OPT / "current")
    ctl("daemon-reload")
    r = ctl("restart", "argos")
    if r.returncode:
        raise UpdateError(f"a versão {previous} voltou, mas o serviço não subiu: {r.stderr.strip()[-200:]}")


def session() -> Dict[str, Any]:
    port = ((read(ETC / "config.json").get("config") or {}).get("system") or {}).get("web_port", 8443)
    tls = ssl._create_unverified_context()           # this machine's own self-signed certificate
    try:
        with urllib.request.urlopen(f"https://127.0.0.1:{port}/api/session", timeout=5, context=tls) as r:
            return json.loads(r.read(1 << 16))
    except (OSError, ValueError):
        return {}


def sound(version: str, before: Dict[str, Any]) -> bool:
    alive = read(ALIVE)
    return (session().get("version") == version
            and alive.get("version") == version
            and alive.get("revision", -1) >= before["revision"]
            and (not alive.get("errors") or before["errors"])
            and set(before["units"]) <= set(active_units())
            and subprocess.run(["nft", "-t", "list", "table", "inet", "argos"], capture_output=True, timeout=60).returncode == 0)


def wait_for(test: Any, limit: float, steady: float = 0) -> bool:
    end, since = time.monotonic() + limit, None
    while time.monotonic() < end:
        if test():
            since = since or time.monotonic()
            if time.monotonic() - since >= steady:
                return True
        else:
            since = None
        time.sleep(2)
    return False


def healthy(version: str, before: Dict[str, Any]) -> bool:
    return wait_for(lambda: sound(version, before), TRIAL_S, STEADY_S)


# ---------- the daemon's side ----------
class Updater:
    """state.json: latest, notes, checked_at, error; unchecked: that error came from looking for versions;
    want: the version being pursued; launched: the version the helper was started for; asked: the peer was told to install; handed: when this node gave the role away;
    undo: the peer has to come back to this node's version."""

    def __init__(self, engine: Any, ctx: Any):
        self.engine, self.ctx = engine, ctx
        self.lock = threading.RLock()
        self.s = read(DIR / "state.json")
        self.next_check = time.monotonic() + random.uniform(30, 300)     # not every office at once after a power cut
        self.next_try = 0.0

    def put(self, **kw: Any) -> None:
        with self.lock:
            new = {k: v for k, v in {**self.s, **kw}.items() if v is not None}
            if new != self.s:
                self.s = new
                write_atomic(DIR / "state.json", json.dumps(new, ensure_ascii=False).encode(), 0o600)

    def event(self, level: str, message: str) -> None:
        self.ctx.store.event(level, "update", message)

    def paired(self) -> bool:
        return self.engine.current()[1].ha.enabled

    def peer_down(self) -> bool:
        return self.paired() and not (self.ctx.state.get("peer") or {}).get("reachable")

    def check(self) -> None:
        try:
            got = latest()
        except UpdateError as e:
            self.next_check = time.monotonic() + (e.wait or RETRY_S)
            self.put(error=str(e), unchecked=True)
            raise
        self.next_check = time.monotonic() + CHECK_S
        old = self.s.get("latest")
        # why the last attempt at this same version failed stays on the screen; the daemon checks minutes after it
        same = got and got[0] == old and newer(old) and not self.s.get("unchecked")
        self.put(latest=got and got[0], notes=got and got[1], checked_at=time.time(), unchecked=None, error=self.s.get("error") if same else None)
        if got and got[0] != old and newer(got[0]):
            self.event("info", f"A versão {got[0]} do ARGOS foi publicada")

    def available(self) -> Optional[str]:
        v = self.s.get("latest")
        return v if v and newer(v) else None

    def status(self) -> Dict[str, Any]:
        s = self.s
        state = ("installing" if s.get("launched") else "undoing" if s.get("undo") else "idle" if not s.get("want") else
                 "handover" if s.get("handed") else "peer" if s.get("asked") else "preparing")
        v = self.available()
        if state == "idle" and v and v not in rejected() and self.peer_down():
            state = "waiting_peer"                   # not an error: it goes on by itself when the other one is back
        return {"current": __version__, "latest": v or __version__, "checked_at": s.get("checked_at"), "notes": s.get("notes") if v else None,
                "state": state, "error": s.get("error"), "rejected": bool(v and v in rejected())}

    def blocked(self) -> Optional[str]:
        """Why an update cannot start now."""
        rev, cfg, _ = self.engine.current()
        if not in_use():
            return "esta instalação não foi feita pelo instalador do ARGOS"
        if not rev:
            return "conclua a configuração inicial antes de atualizar"
        if self.engine.pending():
            return "há uma alteração aguardando confirmação"
        if packages.busy():
            return "um pacote está sendo instalado, aguarde"
        if cfg.ha.enabled:
            peer = self.ctx.state.get("peer") or {}
            if self.peer_down():
                return "o outro firewall não responde, e a dupla só atualiza com os dois no ar"
            if not (peer.get("in_sync") or peer.get("updating")):
                return "a configuração dos dois firewalls está diferente"
            if self.ctx.state.get("ha_role") != "master":
                return "este firewall é o reserva, atualize pelo principal"
        return None

    def request(self, version: Optional[str], by: Optional[str] = None) -> None:
        """`by` is who pressed the button, None for an automatic update."""
        with self.lock:
            if self.s.get("want") or self.s.get("launched") or self.s.get("undo"):
                raise UpdateError("uma atualização já está em andamento")
            if not version:
                raise UpdateError("não há versão nova, procure de novo")
            if version in rejected():
                raise UpdateError(f"a versão {version} já falhou neste firewall e não será tentada de novo, publique outra")
            reason = self.blocked()
            if reason:
                raise UpdateError(reason)
            self.put(want=version, error=None, unchecked=None, waiting=None)
        if by:
            self.ctx.store.event("info", "audit", f"Atualização para a versão {version} pedida {by}")

    def give_up(self, why: str) -> None:
        """Ends the attempt. In a pair the other node may already be ahead: undo looks into it."""
        if self.s.get("handed"):
            RELEASED.unlink(missing_ok=True)
        self.put(want=None, asked=None, handed=None, waiting=None, launched=None, error=why, undo=self.paired() or None)
        self.next_try = time.monotonic() + RETRY_S
        self.event("error", f"Atualização não concluída: {why}")

    # ---------- one step every few seconds ----------
    def step(self) -> None:
        if REQUEST.exists():
            try:
                self.check()
                self.request(self.available(), "pelo terminal")
            except UpdateError as e:
                self.put(error=str(e))
            finally:
                REQUEST.unlink(missing_ok=True)      # last: the terminal watches it
        with self.lock:
            if self.s.get("launched"):
                if busy():
                    return
                self.conclude()
        if self.s.get("undo"):
            return self.step_undo()
        if not self.s.get("want"):
            self.schedule()
        want = self.s.get("want")
        if not want:
            return
        try:
            if not newer(want):                      # installed by other means
                return self.put(want=None, asked=None)
            fetch(want)
            if self.paired():
                self.step_pair(want)
            else:
                self.launch("install", want)
        except UpdateError as e:
            self.give_up(str(e))

    def launch(self, action: str, version: str) -> None:
        with self.lock:
            self.put(launched=version, error=None)
            try:
                launch(action, version)
            except BaseException:
                self.put(launched=None)
                raise

    def conclude(self) -> None:
        """The helper is gone. This may already be the new daemon."""
        version, mine, job = self.s["launched"], self.s.get("want"), read_job()
        if job.get("version") == version and job.get("result") == "done":
            if self.s.get("handed"):
                RELEASED.unlink(missing_ok=True)
            self.put(launched=None, want=None, asked=None, handed=None, waiting=None, error=None)
            return self.event("info", f"ARGOS na versão {version}")
        drop_unit()                                  # a helper that could not start leaves it behind
        why = (job.get("error") if job.get("version") == version else None) or "a atualização foi interrompida"
        if mine:
            return self.give_up(why)
        self.put(launched=None, error=why)           # it was the peer that asked, and it decides
        self.event("error", f"Atualização não concluída: {why}")

    def schedule(self) -> None:
        now = time.monotonic()
        try:
            if now >= self.next_check:
                self.check()
            cfg = self.engine.current()[1]
            u = cfg.system.update
            try:
                t = datetime.datetime.now(zoneinfo.ZoneInfo(cfg.system.timezone))
            except (zoneinfo.ZoneInfoNotFoundError, ValueError, OSError):
                t = datetime.datetime.now()
            if not u.automatic or t.weekday() not in u.days or t.hour != u.hour or now < self.next_try:
                return
            if self.paired() and self.ctx.state.get("ha_role") != "master":
                return                               # the master leads, this node is told
            if time.time() - self.s.get("checked_at", 0) > 3600:
                self.check()
            version = self.available()
            if version and version not in rejected() and not self.peer_down():
                self.request(version)
        except UpdateError as e:
            self.next_try = now + (e.wait or RETRY_S)
            self.put(error=str(e))

    # ---------- pair: the backup first, then this node, never both ----------
    def ask(self, action: str, version: str, **more: Any) -> Optional[Dict[str, Any]]:
        """None while the peer cannot answer: its daemon restarts during an update."""
        from . import sync
        cfg = self.engine.current()[1]
        there = cfg.ha.nodes[sync.other(self.engine.node)]
        try:
            with sync.Link(there.sync_address, cfg.system.web_port, cfg.ha.secret) as link:
                status, doc = link.call("POST", "/ha/update", {"action": action, "version": version, **more}, timeout=60)
        except sync.SyncError as e:
            log.info("peer: %s", e)
            status, doc = 0, {}
        if status == 200:
            self.put(waiting=None)
            return doc
        if not self.s.get("waiting"):
            self.put(waiting=time.time())
        elif time.time() - self.s["waiting"] > PEER_WAIT_S:
            raise UpdateError("o outro firewall parou de responder durante a atualização")
        return None

    def step_pair(self, want: str) -> None:
        peer = self.ask("state", want)
        if not peer or peer["busy"]:
            return
        if peer["version"] != want:
            if self.s.get("asked"):
                raise UpdateError(f"o outro firewall não atualizou: {peer.get('error') or 'motivo desconhecido'}")
            tar, sig = (base64.b64encode(p.read_bytes()).decode() for p in files(want))
            answer = self.ask("install", want, tar=tar, sig=sig)
            if answer and answer["refused"]:
                raise UpdateError(f"o outro firewall recusou: {answer['refused']}")
            if answer:
                self.put(asked=True)
            return
        if self.ctx.state.get("ha_role") == "master":
            if not self.s.get("handed"):
                self.put(handed=time.time())
                RELEASED.touch()
            elif time.time() - self.s["handed"] > HANDOVER_S:
                raise UpdateError("o outro firewall não assumiu o comando")
            return
        self.launch("install", want)

    def step_undo(self) -> None:
        """This node stayed on its version: the pair must not stay split, since no edit is accepted meanwhile."""
        if not self.paired():
            return self.put(undo=None)
        try:
            peer = self.ask("state", __version__)
            if not peer or peer["busy"]:
                return
            if not newer(peer["version"]):
                return self.put(undo=None, asked=None)
            if not self.s.get("asked"):
                answer = self.ask("back", __version__)
                if answer and not answer["refused"]:
                    self.put(asked=True)
                if not answer or not answer["refused"]:
                    return
            raise UpdateError(f"os dois firewalls ficaram em versões diferentes ({__version__} e {peer['version']})")
        except UpdateError as e:
            self.put(undo=None, asked=None, waiting=None, error=str(e))
            self.event("critical", f"Atualização não concluída: {e}")

    def answer(self, doc: Dict[str, Any]) -> Dict[str, Any]:
        """A request the peer signed. The key of the pair does not replace the release's signature."""
        refused = None
        with self.lock:
            try:
                action, version = doc.get("action"), str(doc.get("version", ""))
                if action != "state":
                    if not RELEASE.fullmatch(version):
                        raise UpdateError("versão inválida")
                    if self.s.get("launched") or self.s.get("want"):
                        raise UpdateError("já há uma atualização em andamento")
                    if packages.busy():
                        raise UpdateError("um pacote está sendo instalado")
                if action == "install":
                    if self.ctx.state.get("ha_role") != "backup":
                        raise UpdateError("este firewall não está como reserva")
                    if version in rejected() or not newer(version):
                        raise UpdateError(f"a versão {version} já falhou aqui ou não é mais nova")
                    store_files(version, *(base64.b64decode(str(doc.get(k, "")), validate=True) for k in ("tar", "sig")))
                    self.launch("install", version)
                elif action == "back":
                    if read_job().get("from") != version or newer(version):
                        raise UpdateError(f"a versão {version} não é a anterior deste firewall")
                    self.launch("back", version)
            except (UpdateError, ValueError) as e:
                refused = str(e)
            return {"version": __version__, "busy": bool(self.s.get("launched")), "error": self.s.get("error"), "refused": refused}


service: Optional[Updater] = None                    # set by router(); driven by run()


def router(engine: Any, ctx: Any) -> APIRouter:
    """/api/* sits behind the API's session, administrator and CSRF checks; /ha/update relies on the pair's HMAC."""
    global service
    me = service = Updater(engine, ctx)
    r = APIRouter()

    @r.get("/api/update")
    def status():
        return me.status()

    @r.post("/api/update/check")
    def check():
        try:
            me.check()
        except UpdateError:
            pass                                     # it is in the status
        return me.status()

    @r.post("/api/update/install")
    def install(request: Request):
        try:
            me.request(me.available(), f"por {request.scope['argos_user'][0]}")
        except UpdateError as e:
            raise HTTPException(409, str(e))
        return me.status()

    @r.post("/ha/update")
    async def from_peer(request: Request):
        from . import sync
        cfg, body = engine.current()[1], await request.body()
        key = cfg.ha.secret if cfg.ha.enabled else ""
        try:
            nonce = sync.peer.verify(key, "bad_mac", request, body)
        except sync.SyncError as e:
            return JSONResponse({"error": {"code": e.code, "message": str(e)}}, 401)
        data = json.dumps(await run_in_threadpool(me.answer, json.loads(body))).encode()
        return Response(data, 200, {"X-Argos-Mac": sync._mac(key, "response", nonce, 200, sync._sha(data))}, "application/json")

    return r


async def run(ctx: Any) -> None:
    """The daemon calls this after loading the configuration, so the helper can trust ALIVE."""
    if not service:
        return
    DIR.mkdir(mode=0o700, parents=True, exist_ok=True)

    def alive():
        ctx.store.flush()
        bad = [e for e in ctx.store.events(status="critical", limit=20) if e["ts"] >= STARTED and e["source"] == "config"]
        write_atomic(ALIVE, json.dumps({"version": __version__, "revision": service.engine.current()[0], "errors": len(bad)}).encode(), 0o600)
    await asyncio.to_thread(alive)
    while True:
        await asyncio.to_thread(service.step)
        await asyncio.sleep(5)


# ---------- terminal ----------
def now() -> str:
    """`python3 -m argos.updater now`: update this machine, or the pair, and wait. Works with a broken daemon too."""
    found = latest()
    if not found or not newer(found[0]):
        return f"O ARGOS já está na versão mais nova ({__version__})."
    version = found[0]
    DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    print(f"Atualizando para a versão {version}, aguarde", flush=True)
    if session():
        REQUEST.touch(mode=0o600)

        def finished():
            s = read(DIR / "state.json")
            return not REQUEST.exists() and not any(s.get(k) for k in ("want", "launched", "undo"))
    else:                                            # nobody to ask, so nobody to be careful with
        if busy():
            raise UpdateError("uma atualização já está em andamento")
        if version in rejected():
            raise UpdateError(f"a versão {version} já falhou neste firewall")
        fetch(version)
        launch("install", version)

        def finished():
            return not busy()
    if not wait_for(finished, 3600, 10):
        raise UpdateError("a atualização não terminou em uma hora, veja: journalctl -u argos-update")
    if in_use() != version:
        raise UpdateError(read(DIR / "state.json").get("error") or read_job().get("error") or "a atualização não foi concluída")
    return f"ARGOS atualizado para a versão {version}."


def main(args: List[str]) -> None:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    if os.geteuid() != 0:
        sys.exit("execute como root")
    if len(args) == 3 and args[0] == "work" and args[1] in ("install", "back") and RELEASE.fullmatch(args[2]):
        return work(args[1], args[2])
    if args != ["now"]:
        sys.exit("uso: python3 -m argos.updater now")
    try:
        print(now())
    except UpdateError as e:
        sys.exit(f"Erro: {e}")


if __name__ == "__main__":
    main(sys.argv[1:])
