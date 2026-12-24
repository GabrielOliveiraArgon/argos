"""Restart and power off from the panel. In a pair, never the last firewall that serves."""
import logging
import subprocess
import threading
import time
from typing import Any, Callable, Optional

from . import packages, sync, updater
from .auth import Denied

log = logging.getLogger("argos.power")
HANDOVER_S = 15
ANSWER_S = 1                                         # the panel gets its answer before the network goes


class Power:
    def __init__(self, engine: Any, ctx: Any, peer: Callable[[], Any]):
        self.engine, self.ctx, self.peer = engine, ctx, peer
        self._one = threading.Lock()                 # kept until the machine stops, or until it did not
        self._gave = False

    def _check_idle(self) -> None:
        why = None
        if self.engine.pending():
            why = "há uma alteração aguardando confirmação"
        elif packages.busy() or packages.service and packages.service._one.locked():
            why = "um pacote está sendo instalado ou removido"
        elif updater.busy() or updater.service and updater.service.status()["state"] not in ("idle", "waiting_peer"):
            why = "o ARGOS está sendo atualizado"
        if why:
            raise Denied(409, "busy", f"{why}, aguarde terminar")

    def _refusal(self, there: dict) -> Optional[str]:
        rev, _, sha = self.engine.current()
        if there.get("leaving"):
            return "o outro também está sendo reiniciado ou desligado"
        if there.get("role") == "fault":
            return "o outro está fora de serviço por falha na rede local"
        if (there.get("revision"), there.get("sha256")) != (rev, sha):
            return "a configuração dos dois está diferente"
        return None

    def _hand_over(self) -> None:
        """Returns when the other node holds the addresses. `leaving` is set before asking: of two requests at the
        same moment, at least one sees the other's."""
        peer, end = self.peer(), time.monotonic() + HANDOVER_S
        peer.leaving = True
        while True:
            try:
                there = peer.ask()
                why = self._refusal(there)
            except sync.SyncError as e:
                why = str(e).rstrip(".")
            if not why:
                mine = self.ctx.state.get("ha_role")
                if there["role"] == "master" and mine != "master":
                    return
                if time.monotonic() > end:
                    why = f"o outro não assumiu os IPs virtuais em {HANDOVER_S} segundos"
            if why:
                raise Denied(409, "peer_not_ready", f"Este é o único firewall em condições de atender: {why}. "
                                                    "Para parar os dois, use o console deste computador.")
            if mine == "master" and not sync.RELEASED.exists():
                self._gave = True
                sync.RELEASED.touch()
            time.sleep(0.5)

    def prepare(self) -> None:
        """Returns when this machine may stop. Otherwise raises Denied and leaves everything as it was."""
        if not self._one.acquire(blocking=False):
            raise Denied(409, "busy", "este firewall já está sendo reiniciado ou desligado")
        try:
            self._check_idle()
            if self.engine.current()[1].ha.enabled:
                self._hand_over()
                self._check_idle()                   # the handover takes seconds, something may have started
        except BaseException:
            self._stay()
            raise

    def _stay(self) -> None:
        if self._gave:
            sync.RELEASED.unlink(missing_ok=True)    # takes the addresses back
            self._gave = False
        peer = self.peer()
        if peer:
            peer.leaving = False
        self._one.release()

    def go(self, action: str) -> None:
        """Runs after the answer went out."""
        time.sleep(ANSWER_S)
        try:
            r = subprocess.run(["systemctl", {"restart": "reboot", "poweroff": "poweroff"}[action]],
                               capture_output=True, text=True, timeout=60)
            error = r.stderr.strip()[-300:] if r.returncode else None
        except (OSError, subprocess.TimeoutExpired) as e:
            error = str(e)
        if error is not None:
            log.error("%s: %s", action, error)
            self.ctx.store.event("error", "audit", f"O firewall não foi {'reiniciado' if action == 'restart' else 'desligado'}: {error}")
            self._stay()
