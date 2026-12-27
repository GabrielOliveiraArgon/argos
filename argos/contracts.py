"""How the parts plug together. Change this file only through the integrator."""
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Protocol

from .model import Config

ETC = Path("/etc/argos")            # config.json, node.json, TLS files, rendered/
VAR = Path("/var/lib/argos")        # argos.db, revisions/, lists/
RUN = Path("/run/argos")            # sockets and volatile state (tmpfs)
RENDERED = ETC / "rendered"         # every generated file lives under here


def memory_mb() -> int:
    """All the memory of this machine. What is too big for it is left out, because a firewall that swaps pages stops the office."""
    return int(next(l for l in open("/proc/meminfo") if l.startswith("MemTotal")).split()[1]) // 1024


@dataclass(frozen=True)
class File:
    path: str                       # absolute path on the target
    content: str
    mode: int = 0o640
    owner: str = "root:root"


@dataclass
class Context:
    """Handed to every module at start."""
    node: str                                       # "a" or "b"
    get_config: Callable[[], Config]                # the applied configuration
    store: Any                                      # argos.store.Store
    state: Dict[str, Any] = field(default_factory=dict)  # shared live state, keys below
    # state["ha_role"]        "standalone" | "master" | "backup" | "fault"     written by ha
    # state["gateways"]       {gateway_id: {"up": bool, "latency_ms": float|None, "loss_pct": float,
    #                          "since": unix, "active": bool, "dead": bool}}   written by wan; dead: nothing comes back at all
    # state["peer"]           {"reachable": bool, "revision": int, "in_sync": bool, "name": str}  by ha


class Module(Protocol):
    name: str

    def render(self, cfg: Config, node: str) -> List[File]:
        """Pure: same input, same output, no I/O. Unit-testable on any machine."""

    def check(self, staged: Dict[str, Path]) -> List[str]:
        """Validate staged copies (real path -> staged path) with the real tool (nft -c,
        unbound-checkconf, keepalived -t...). Return human-readable errors, in Portuguese."""

    def apply(self, cfg: Config, node: str, changed: List[str]) -> None:
        """Files are already in place. Load them, idempotently and without dropping
        established connections. Raise on failure: the engine rolls back."""

    async def run(self, ctx: Context) -> None:
        """Long-running background work (probes, log tailing). Return at once if none.
        Must survive its own errors and end cleanly on cancellation."""

    def status(self) -> Dict[str, Any]:
        """Cheap, JSON-ready live state."""


# argos.engine.MODULES, applied in this order:
# network, firewall, wan, dns, dhcp, ha
