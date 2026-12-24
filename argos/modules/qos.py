"""Bandwidth: a ceiling per device or address, then the speed of each internet link shared by class.

Two stages, because one packet has both an owner and a class:

             1. ceilings (HTB 1:, one class per device or address)      2. link (HTB 2:, one class per kind of traffic)
  upload     argosup, one for all the links, on entering the firewall   the WAN device
  download   the inside device the packet leaves by                     argosd<n>, on entering the firewall

Stage 1 has class 1:<minor>. Minor 0x1000 + n is device n; from 0x3000 on, the addresses of cfg.qos.limits. A packet
without a class there passes freely. Download goes by the packet priority, which the devices module sets for its
devices and `inet argos_qos` for the addresses. Upload goes by the source MAC or address, and only for connections
that use a link: the gateway bits of the connection mark tell. It cannot wait for the WAN device, because a detour
there makes the packet forget its connection, and CAKE could no longer tell the clients apart behind NAT.
Stage 2 goes by the 0xf00000 bits of the mark, set by the firewall. In each class CAKE splits the speed evenly
between the inside addresses, looking behind NAT.

All of it lives in the kernel and goes on when this daemon stops.
"""
import asyncio
import ipaddress
import json
import logging
import socket
import subprocess
import threading
from pathlib import Path
from typing import Any, Dict, List, NamedTuple, Optional

from ..contracts import Context, File
from ..model import Config, Device, Limits

log = logging.getLogger("argos.qos")
RECHECK_S = 5                       # a PPPoE or VPN device comes back new, without our classes
UP = "argosup"
DOWN = "argosd"                     # argosd<n>, n: 1-based index in cfg.qos.links
DEVICES, ADDRESSES = 0x1000, 0x3000                 # first minors of stage 1
MAX_ADDRESSES = 4096                # each one costs a class on every inside device
MARK = 0xf00000
GATEWAY = 0x100                     # in the mark of every connection that uses a link


class Tree(NamedTuple):
    head: str                       # changes: load it all again
    leaves: Dict[int, int] = {}     # minor -> kbit, changed one by one
    filters: str = ""               # what goes to each leaf, when the priority does not say it


class Plan(NamedTuple):
    trees: Dict[str, Tree]          # device -> its root qdisc
    hooks: Dict[str, str]           # device -> filters that send what enters by it through an ifb device
    table: str                      # nft; empty: none


# ---------- the plan: pure ----------
def _burst(kbit: int) -> int:
    return max(1600, kbit // 8)     # bytes in 1 ms: fast links need it, slow ones at least one packet


def link_tree(cfg: Config, device: str, kbit: int, host: str) -> Tree:
    classes = [(0x10 + n, c) for n, c in enumerate(cfg.qos.classes, 1) if c.enabled]
    rows = [(minor, c.min_pct, c.max_pct, c.priority) for minor, c in classes]
    default = next((minor for minor, c in classes if c.id == cfg.qos.default_class), None)
    if default is None:             # what no rule classified gets what is left, in the middle of the order
        default = 0x10
        rows.insert(0, (default, max(1, 100 - sum(c.min_pct for _, c in classes)), 100, 4))
    out = [f"qdisc replace dev {device} root handle 2: htb default {default:x}",
           f"class add dev {device} parent 2: classid 2:1 htb rate {kbit}kbit ceil {kbit}kbit "
           f"burst {_burst(kbit)} cburst {_burst(kbit)}"]
    for minor, low, high, priority in rows:
        rate, ceil = max(8, kbit * low // 100), max(8, kbit * high // 100)
        # quantum: classes of the same priority share what is left in proportion to their guarantee.
        out += [f"class add dev {device} parent 2:1 classid 2:{minor:x} htb rate {rate}kbit ceil {ceil}kbit "
                f"burst {_burst(rate)} cburst {_burst(ceil)} prio {priority} quantum {1514 * low}",
                f"qdisc add dev {device} parent 2:{minor:x} cake besteffort {host} nat"]
    out += [f"filter add dev {device} parent 2: protocol all prio 1 handle {(minor - 0x10) << 20:#x}/{MARK:#x} fw classid 2:{minor:x}"
            for minor, _ in classes]
    return Tree("\n".join(out))


def address_ceilings(cfg: Config) -> Dict[str, Any]:
    """address -> its limit; when limits overlap, the smallest network wins."""
    nets = [(ipaddress.ip_network(c), limit) for limit in cfg.qos.limits if limit.enabled for c in limit.clients]
    nets.sort(key=lambda x: x[0].num_addresses)
    if sum(n.num_addresses for n, _ in nets) > MAX_ADDRESSES:
        raise ValueError(f"os limites de banda por endereço passam de {MAX_ADDRESSES} endereços: use redes menores")
    out: Dict[str, Any] = {}
    for net, limit in nets:
        for address in net:
            out.setdefault(str(address), limit)
    return out


def _names(devices: List[str]) -> str:
    return "{ " + ", ".join(f'"{d}"' for d in devices) + " }"


def _table(wans: List[str], own: List[int], minors: Dict[str, int]) -> str:
    """Priority for the addresses of cfg.qos.limits. After the devices table: a device with its own ceiling keeps it."""
    maps, rules = [], []
    if own:
        rules.append(f"iifname {_names(wans)} meta priority {{ {', '.join(f'1:{m:x}' for m in own)} }} accept")
    for family, version in (("ip", 4), ("ip6", 6)):
        items = [f"{a} : 1:{m:x}" for a, m in minors.items() if (":" in a) == (version == 6)]
        if items:
            maps.append(f"\tmap ceiling{version} {{ type ipv{version}_addr : classid; elements = {{ {', '.join(items)} }} }}")
            rules.append(f"iifname {_names(wans)} meta priority set {family} daddr map @ceiling{version}")
    return "\n".join(["table inet argos_qos {", *maps, "\tchain forward {",
                      "\t\ttype filter hook forward priority filter + 20; policy accept;",
                      *(f"\t\t{r}" for r in rules), "\t}", "}", ""])


def _sources(cfg: Config, own: List[int], minors: Dict[str, int]) -> str:
    """Upload filters. The order of the table: a device with its own ceiling keeps it."""
    out = []

    def add(prio: int, key: str, minor: int) -> None:
        v6 = ":" in key and prio > 1
        what = f"protocol all prio 1 flower src_mac {key}" if prio == 1 else \
            f"protocol {'ipv6' if v6 else 'ip'} prio {prio + v6} flower src_ip {key}"
        out.append(f"filter add dev {UP} parent 1: {what} classid 1:{minor:x}")
    for n, d in enumerate(cfg.devices.known, 1):
        if DEVICES + n in own:
            for key in d.macs:
                add(1, key, DEVICES + n)
            for key in d.addresses:
                add(2, key, DEVICES + n)
    for address, minor in minors.items():
        add(4, address, minor)
    return "\n".join(out)


def _enter(device: str, to: str, mark: int, only: str = "") -> str:
    """Send what enters by a device through `to`, carrying the bits of its connection's mark.
    IP only, not "all": a trunk port would send the packets of its VLANs too, and they pass here again."""
    out = []
    for n, protocol in enumerate(("ip", "ipv6")):
        rule = f"filter add dev {device} ingress protocol {protocol} prio"
        ctinfo, redirect = f"action ctinfo cpmark {mark:#x}", f"action mirred egress redirect dev {to}"
        out += [f"{rule} {n + 1} matchall {ctinfo} continue", f"{rule} {n + 3} {only} {redirect}"] if only else \
            [f"{rule} {n + 1} matchall {ctinfo} {redirect}"]
    return "\n".join(out) + "\n"


def plan(cfg: Config, limits: Dict[int, Limits]) -> Plan:
    """limits: device number (1-based index in cfg.devices.known) -> what holds for it now."""
    trees: Dict[str, Tree] = {}
    hooks: Dict[str, str] = {}
    wans = {i.id: i.l3_device for i in cfg.by_role("wan")}
    if not cfg.has("qos") or not wans:
        return Plan(trees, hooks, "")
    inside = [i.l3_device for i in cfg.by_role("lan", "opt", "vpn")]
    ceilings = address_ceilings(cfg)
    minors = {a: ADDRESSES + n for n, a in enumerate(ceilings)}
    up = {DEVICES + n: x.upload_kbit for n, x in limits.items() if x.upload_kbit}
    down = {DEVICES + n: x.download_kbit for n, x in limits.items() if x.download_kbit}
    filters = _sources(cfg, list(up), minors)
    table = _table(list(wans.values()), list(down), minors) if ceilings else ""
    up.update({minors[a]: x.upload_kbit for a, x in ceilings.items()})
    down.update({minors[a]: x.download_kbit for a, x in ceilings.items()})

    if up:
        trees[UP] = Tree(f"qdisc replace dev {UP} root handle 1: htb direct_qlen 1000", up, filters)
        for device in inside:
            hooks[device] = _enter(device, UP, 0xfff, f"handle {GATEWAY:#x}/{GATEWAY:#x} fw")
    if down:
        for device in inside:
            trees[device] = Tree(f"qdisc replace dev {device} root handle 1: htb direct_qlen 1000", down)
    for n, link in enumerate(cfg.qos.links, 1):
        if link.interface not in wans:                      # disabled
            continue
        device, before = wans[link.interface], f"{DOWN}{n}"
        if device in trees:
            raise ValueError(f"o link {link.interface} aparece duas vezes no controle de banda")
        trees[device] = link_tree(cfg, device, link.upload_kbit, "dual-srchost")
        trees[before] = link_tree(cfg, before, link.download_kbit, "dual-dsthost")
        hooks[device] = _enter(device, before, MARK)        # the class: the firewall has not seen the packet yet
    return Plan(trees, hooks, table)


def _limits(cfg: Config, d: Device) -> Optional[Limits]:
    try:
        from .devices import module as devices
    except ModuleNotFoundError as e:
        if e.name != "argos.modules.devices":
            raise
        return d.limits             # not part of this version
    return devices.effective_limits(cfg, d)


def _limits_now(cfg: Config) -> Dict[int, Limits]:
    found = ((n, _limits(cfg, d)) for n, d in enumerate(cfg.devices.known, 1) if d.enabled)
    return {n: x for n, x in found if x}


# ---------- the kernel ----------
def _run(*args: str, text: Optional[str] = None, check: bool = True) -> str:
    r = subprocess.run(args, input=text, capture_output=True, text=True, timeout=60)
    if check and r.returncode:
        raise RuntimeError(f"controle de banda recusado ({' '.join(args)}): {r.stderr.strip()[:500]}")
    return r.stdout


def _present() -> Dict[str, int]:
    return {name: index for index, name in socket.if_nameindex()}


def _ours(device: str) -> bool:
    return device == UP or device.startswith(DOWN) and device[len(DOWN):].isdigit()


def _leaf(device: str, minor: int, kbit: int, verb: str) -> List[str]:
    out = [f"class {verb} dev {device} parent 1: classid 1:{minor:x} htb rate {kbit}kbit ceil {kbit}kbit "
           f"burst {_burst(kbit)} cburst {_burst(kbit)} quantum 1514"]
    if verb == "add":               # not CAKE: it takes over 1 MB per queue, and here each queue has a single owner
        out.append(f"qdisc add dev {device} parent 1:{minor:x} fq_codel flows 64 limit 1000")
    return out


class Qos:
    name = "qos"
    package = "qos"

    def __init__(self) -> None:
        self.lock = threading.Lock()                        # apply and run come from different threads
        self.cfg: Optional[Config] = None
        self.trees: Optional[Dict[str, tuple]] = None       # device -> (ifindex, Tree) in the kernel; None: unknown
        self.hooks: Dict[str, tuple] = {}                   # device -> (ifindex, text)
        self.table: Optional[str] = None
        self.failure = ""

    # ----- contract -----
    def render(self, cfg: Config, node: str) -> List[File]:
        plan(cfg, {})                                       # only for the errors it finds: nothing here is a file
        return []

    def check(self, staged: Dict[str, Path]) -> List[str]:
        return []

    def apply(self, cfg: Config, node: str, changed: List[str]) -> None:
        with self.lock:
            self.cfg = cfg
            self._settle(plan(cfg, _limits_now(cfg)))
            self.failure = ""

    def unload(self) -> None:
        with self.lock:
            self.cfg = None
            self._settle(Plan({}, {}, ""))

    async def run(self, ctx: Context) -> None:
        while True:
            await asyncio.sleep(RECHECK_S)
            before = self.failure
            try:
                await asyncio.to_thread(self.tick)
                self.failure = ""
            except Exception as e:
                log.exception("qos")
                self.failure = str(e) or type(e).__name__
                if not before:
                    ctx.store.event("error", "qos", f"Falha no controle de banda: {self.failure}")

    def tick(self) -> None:
        """Devices change group with their address, and links come and go."""
        with self.lock:
            if self.cfg:
                self._settle(plan(self.cfg, _limits_now(self.cfg)))

    def status(self) -> Dict[str, Any]:
        cfg, trees, links = self.cfg, self.trees or {}, []
        if not cfg:
            return {"links": [], "warnings": []}
        for n, link in enumerate(cfg.qos.links, 1) if cfg.has("qos") else ():
            i = cfg.iface(link.interface)
            if i and i.enabled:
                links.append({"interface": i.id, "loaded": i.l3_device in trees and f"{DOWN}{n}" in trees})
        warnings = [f"O link {x['interface']} está sem controle de banda: a conexão dele ainda não subiu."
                    for x in links if not x["loaded"]]
        if self.failure:
            warnings.append(f"Falha no controle de banda: {self.failure}")
        speeds = [d.limits for d in cfg.devices.known if d.enabled] + [g.limits for g in cfg.devices.group_limits]
        if not cfg.has("qos") and any(x and (x.download_kbit or x.upload_kbit) for x in speeds):
            warnings.append("Há limites de velocidade por aparelho, mas eles só valem com o pacote Controle de banda instalado.")
        return {"links": links, "warnings": warnings}

    # ----- making the kernel match -----
    def _settle(self, want: Plan) -> None:
        if self.trees is None:
            self._adopt()
        here = _present()
        missing = [d for d in want.trees if _ours(d) and d not in here]
        for device in missing:
            _run("ip", "link", "add", device, "type", "ifb")
        here = _present() if missing else here

        # A filter that points to a device that is gone or down loses every packet: filters come last and go first.
        for device, (index, text) in list(self.hooks.items()):
            if missing or here.get(device) != index or want.hooks.get(device) != text:
                self._unhook(device)
        for device, tree in want.trees.items():
            if device in here:
                self._load(device, here[device], tree)
        for device, text in want.hooks.items():
            if device in here and device not in self.hooks:
                self.hooks[device] = (here[device], text)
                try:
                    _run("tc", "-batch", "-", text=f"qdisc replace dev {device} clsact\n{text}")
                except Exception:
                    self._unhook(device)
                    raise

        if want.table != self.table:
            _run("nft", "-f", "-", text="add table inet argos_qos\ndelete table inet argos_qos\n" + want.table)
            self.table = want.table

        for device in [d for d in self.trees if d not in want.trees or d not in here]:
            if device in here and _ours(device):
                _run("ip", "link", "del", device)
            elif device in here:
                _run("tc", "qdisc", "del", "dev", device, "root", check=False)
            del self.trees[device]

    def _unhook(self, device: str) -> None:
        _run("tc", "qdisc", "del", "dev", device, "clsact", check=False)        # the device may be gone
        self.hooks.pop(device, None)

    def _load(self, device: str, index: int, tree: Tree) -> None:
        had = self.trees.get(device)
        if had and had[0] == index and had[1].head == tree.head:
            old, refilter = had[1].leaves, had[1].filters != tree.filters
            lines = [f"filter del dev {device} parent 1:"] if refilter and had[1].filters else []      # they hold the classes
            lines += [f"class del dev {device} classid 1:{minor:x}" for minor in old.keys() - tree.leaves.keys()]
            for minor, kbit in tree.leaves.items():
                if old.get(minor) != kbit:
                    lines += _leaf(device, minor, kbit, "change" if minor in old else "add")
            lines += [tree.filters] if refilter and tree.filters else []
        else:
            lines = [tree.head] + [x for minor, kbit in tree.leaves.items() for x in _leaf(device, minor, kbit, "add")]
            lines += [tree.filters] if tree.filters else []
            _run("tc", "qdisc", "del", "dev", device, "root", check=False)      # "replace" would keep the old classes
            if _ours(device):
                _run("ip", "link", "set", device, "up")
        if lines:
            self.trees[device] = (0, Tree(""))          # half loaded, if tc stops: the next time starts over
            _run("tc", "-batch", "-", text="\n".join(lines) + "\n")
        self.trees[device] = (index, tree)

    def _adopt(self) -> None:
        """What an earlier run of the daemon left. Nothing equals index 0, so it is replaced or removed."""
        qdiscs = json.loads(_run("tc", "-j", "qdisc", "show") or "[]")
        trees = {d: (0, Tree("")) for d in _present() if _ours(d)}
        for q in qdiscs:
            if q["kind"] == "htb" and q.get("root") and q["handle"] in ("1:", "2:"):
                trees[q["dev"]] = (0, Tree(""))
        self.hooks = {q["dev"]: (0, "") for q in qdiscs if q["kind"] == "clsact"}
        self.trees = trees


module = Qos()
