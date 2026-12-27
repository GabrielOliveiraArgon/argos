"""Optional parts: a closed catalog (data/packages.json), each one a few Debian packages by fixed name.

The document says which ones are wanted (cfg.packages); this file makes this machine have them, so the
second firewall, a restored backup or a new version with other needs all catch up the same way.
`units` in the catalog are Debian's own: masked before apt runs, because ARGOS starts those programs itself.
`backports` names what has to come from there, its dependencies included when stable is too old for them. Each one is asked for by name and
release: `apt-get -t` would also move other libraries of the system to that origin.
`at_least` is the lowest major version that serves: an older one, put there by hand, counts as missing.
`unavailable` says why a package may not be installed on this Debian. One that is already here counts as missing.
"""
import asyncio
import functools
import json
import logging
import os
import re
import secrets
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from fastapi import APIRouter, HTTPException, Request

from .contracts import memory_mb
from .modules.ids import MACHINE_MB
from .engine import ApplyError, as_dict, write_atomic
from .model import Config

log = logging.getLogger("argos.packages")
CATALOG: Dict[str, Dict[str, Any]] = {p["id"]: p for p in
                                      json.loads((Path(__file__).parent / "data" / "packages.json").read_bytes())}
DPKG = Path("/var/lib/dpkg/status")
SOURCE = Path("/etc/apt/sources.list.d/argos-backports.list")            # install.sh --uninstall removes it too
BACKPORTS = "trixie-backports"
UNIT = "argos-apt"
APT = ["apt-get", "-yq", "-o", "DPkg::Lock::Timeout=300", "-o", "Dpkg::Options::=--force-confdef",
       "-o", "Dpkg::Options::=--force-confold"]
RETRY_S = 900
APPLY_WAIT_S = 90                                    # another change may be waiting for its confirmation
KEEP_JOBS = 20


# ---------- this machine ----------
@functools.lru_cache(maxsize=1)
def _installed(_stamp: Tuple[int, int]) -> Dict[str, str]:
    r = subprocess.run(["dpkg-query", "-W", "-f=${db:Status-Status} ${Package} ${Version}\n"], capture_output=True, text=True, timeout=30)
    return dict(l.split()[1:] for l in r.stdout.splitlines() if l.startswith("installed "))


def missing(id_: str) -> List[str]:
    debs = CATALOG[id_]["debs"]
    if not debs:
        return []
    try:
        s = DPKG.stat()
    except FileNotFoundError:                        # not Debian: a test machine
        return list(debs)
    have = _installed((s.st_mtime_ns, s.st_size))
    least = CATALOG[id_].get("at_least", {})
    return [d for d in debs if d not in have or d in least and int(re.match(r"(?:\d+:)?(\d+)", have[d])[1]) < least[d]]


def ready(id_: str) -> bool:
    """Are its Debian packages here? Cheap: modules ask on every render."""
    return not CATALOG[id_].get("unavailable") and not missing(id_)


def busy() -> bool:
    """apt outlives the daemon, so ask systemd."""
    r = subprocess.run(["systemctl", "is-active", UNIT], capture_output=True, text=True, timeout=10)
    return r.stdout.strip() in ("active", "activating", "deactivating")


def apt_install(id_: str) -> None:
    """In its own unit: outside the daemon's sandbox, and a restart of the daemon does not cut dpkg short."""
    if CATALOG[id_].get("unavailable"):              # a restored backup may ask for it
        raise RuntimeError(CATALOG[id_]["unavailable"])
    root = Path(__file__).resolve().parent.parent
    r = subprocess.run(["systemd-run", "--quiet", "--wait", "--pipe", "--collect", f"--unit={UNIT}", "-E", f"PYTHONPATH={root}",
                        "-E", "DEBIAN_FRONTEND=noninteractive", "-E", "LC_ALL=C.UTF-8",
                        "/usr/bin/python3", "-P", "-m", "argos.packages", id_],
                       stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace")
    if r.returncode or not ready(id_):
        log.error("apt %s: %s", id_, r.stdout)
        tail = " ".join(l.strip() for l in r.stdout.splitlines() if re.match(r"\s*(E:|Error:|dpkg: error|Err:)", l))[-400:]
        raise RuntimeError("não foi possível instalar pelo Debian, confira a internet deste firewall" + (f": {tail}" if tail else ""))


def needs_backports(ids: Iterable[str]) -> bool:
    return any(CATALOG[i].get("backports") and not CATALOG[i].get("unavailable") for i in ids)


def use_backports(on: bool) -> None:
    """No Signed-By: apt refuses every source when the owner already lists this one without it."""
    if on:
        write_atomic(SOURCE, f"deb http://deb.debian.org/debian {BACKPORTS} main\n".encode(), 0o644)
    else:
        SOURCE.unlink(missing_ok=True)


def _inside_unit(id_: str) -> None:
    p = CATALOG[id_]
    late = p.get("backports", [])
    if late:
        use_backports(True)
    if p["units"]:                                   # masked first, or Debian starts them during apt
        subprocess.run(["systemctl", "mask", "--now", *p["units"]], check=True)
    subprocess.run(["dpkg", "--configure", "-a"])    # finishes what a power cut interrupted
    subprocess.run([*APT, "update"])                 # apt-get install decides if an old index is good enough
    subprocess.run([*APT, "--no-install-recommends", "--no-remove", "install", "--",
                    *(f"{d}/{BACKPORTS}" for d in late), *(d for d in p["debs"] if d not in late)], check=True)


# ---------- the daemon's side ----------
class Packages:
    def __init__(self, engine: Any, ctx: Any):
        self.engine, self.ctx = engine, ctx
        self.jobs: Dict[str, Dict[str, Any]] = {}
        self._one = threading.Lock()                 # one job at a time
        self._retry: Dict[str, float] = {}
        self.failed: Dict[str, str] = {}             # id -> why it is not on this machine

    def list(self) -> List[Dict[str, Any]]:
        cfg = self.engine.current()[1]
        running = {j["package"]: j["id"] for j in self.jobs.values() if j["state"] == "running"}
        return [{"id": id_, "name": p["name"], "description": p["description"], "memory_mb": p["memory_mb"],
                 "installed": id_ in cfg.packages, "ready": ready(id_), "job": running.get(id_), "error": self.failed.get(id_),
                 "unavailable": p.get("unavailable")}
                for id_, p in CATALOG.items()]

    def start(self, id_: str, action: str, user: str) -> Dict[str, Any]:
        from .updater import busy as updating
        if updating():
            raise HTTPException(409, "o ARGOS está sendo atualizado, tente de novo em alguns minutos")
        if action == "install" and id_ == "ids" and memory_mb() < MACHINE_MB:
            raise HTTPException(409, f"este pacote precisa de um firewall com 2 GB de memória, e este tem {memory_mb()} MB")
        if not self._one.acquire(blocking=False):
            raise HTTPException(409, "já há um pacote sendo instalado ou removido, aguarde")
        job = {"id": secrets.token_hex(8), "package": id_, "action": action, "state": "running", "started": time.time(), "error": None}
        self.jobs[job["id"]] = job
        for old in list(self.jobs)[:-KEEP_JOBS]:
            del self.jobs[old]
        threading.Thread(target=self._work, args=(job, user), daemon=True).start()
        return job

    def _work(self, job: Dict[str, Any], user: str) -> None:
        id_, name, install = job["package"], CATALOG[job["package"]]["name"], job["action"] == "install"
        try:
            if install and not ready(id_):
                apt_install(id_)
            self._want(id_, install, user)
            self.failed.pop(id_, None)
            job["state"] = "done"
            self.ctx.store.event("info", "audit", f"Pacote {name} {'instalado' if install else 'removido'} por {user}")
        except Exception as e:
            job.update(state="failed", error=str(e))
            self.ctx.store.event("error", "audit", f"Pacote {name} não foi {'instalado' if install else 'removido'}, a pedido de {user}: {e}")
        finally:
            self._one.release()

    def _want(self, id_: str, install: bool, user: str) -> None:
        """Not a timed change: minutes may have passed since the click, with nobody there to confirm it."""
        from . import sync
        end = time.monotonic() + APPLY_WAIT_S
        while True:
            ok, reason = sync.writable(self.ctx)     # the role may have moved during apt
            if not ok:
                raise RuntimeError(reason)
            rev, cfg, _ = self.engine.current()
            if (id_ in cfg.packages) == install:
                return
            doc = as_dict(cfg)
            doc["packages"] = [p for p in doc["packages"] if p != id_] + ([id_] if install else [])
            try:
                self.engine.apply(Config.parse_obj(doc), user, f"{'Instala' if install else 'Remove'} o pacote {CATALOG[id_]['name']}",
                                  confirm=False, base=rev)
                return
            except ApplyError as e:
                if e.code not in ("pending", "busy", "stale") or time.monotonic() > end:
                    raise
            time.sleep(2)

    def reconcile(self) -> None:
        """Install what the document asks for and this machine lacks, then load the configuration again with it.
        Debian's backports stay enabled only while a wanted package comes from there."""
        from .updater import busy as updating
        now = time.monotonic()
        wanted = self.engine.current()[1].packages
        lack = [p for p in wanted if not ready(p)]
        late = needs_backports(wanted)
        for id_ in set(self.failed) - set(lack):
            self.failed.pop(id_, None)
        lack = [p for p in lack if now >= self._retry.get(p, 0)]
        if not lack and late == SOURCE.exists() or self.engine.pending() or not self._one.acquire(blocking=False):
            return
        try:
            if busy() or updating():
                return
            if late != SOURCE.exists():
                use_backports(late)
            got = False
            for id_ in lack:
                name = CATALOG[id_]["name"]
                try:
                    apt_install(id_)
                    got = True
                    self.failed.pop(id_, None)
                    self.ctx.store.event("info", "packages", f"Pacote {name} instalado neste firewall")
                except Exception as e:
                    self._retry[id_] = time.monotonic() + RETRY_S
                    if self.failed.get(id_) != str(e):
                        self.failed[id_] = str(e)
                        self.ctx.store.event("error", "packages", f"Pacote {name} falta neste firewall: {e}")
            if got and not self.engine.pending():
                self.engine.start()                  # same revision: the modules now find their programs
        finally:
            self._one.release()


service: Optional[Packages] = None                   # set by router(); driven by run()


def router(engine: Any, ctx: Any) -> APIRouter:
    """The API's guard already asks for a session, and for an administrator on every POST."""
    global service
    me = service = Packages(engine, ctx)
    r = APIRouter()

    @r.get("/api/packages")
    def catalog():
        return me.list()

    @r.get("/api/packages/jobs/{id}")
    def job(id: str):
        if id not in me.jobs:
            raise HTTPException(404, "tarefa não encontrada, o painel pode ter reiniciado")
        return me.jobs[id]

    def start(id_: str, action: str, request: Request):
        from . import sync
        if id_ not in CATALOG:
            raise HTTPException(404, "pacote não encontrado")
        if action == "install" and CATALOG[id_].get("unavailable"):
            raise HTTPException(409, CATALOG[id_]["unavailable"])
        ok, reason = sync.writable(ctx)
        if not ok:
            raise HTTPException(409, reason)
        return me.start(id_, action, request.scope["argos_user"][0])

    @r.post("/api/packages/{id}/install")
    def install(id: str, request: Request):
        return start(id, "install", request)

    @r.post("/api/packages/{id}/remove")
    def remove(id: str, request: Request):
        return start(id, "remove", request)

    return r


async def run(ctx: Any) -> None:
    while True:
        if service:
            await asyncio.to_thread(service.reconcile)
        await asyncio.sleep(10)


if __name__ == "__main__":
    if os.geteuid() != 0 or len(sys.argv) != 2 or sys.argv[1] not in CATALOG:
        sys.exit("uso interno do ARGOS")
    _inside_unit(sys.argv[1])
