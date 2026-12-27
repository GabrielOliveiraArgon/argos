"""Devices: see, count, block and pause the traffic of each device, by MAC or by address.

The kernel decides and counts in a table of its own, `inet argos_devices`: it goes on when this daemon stops.
The daemon works out who is restricted now (block, pause, quota, time) and adds up the counters.

Usage is stored under what the packets show, the MAC or the address, and joined into devices only when read:
registering a device, or adding a second MAC to it, keeps its history.
"""
import asyncio
import ipaddress
import json
import logging
import math
import sqlite3
import statistics
import subprocess
import threading
import time
from contextlib import closing
from datetime import datetime, timedelta
from pathlib import Path
from typing import Annotated, Any, Dict, Iterable, List, Optional, Tuple
from urllib.parse import unquote
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from ..contracts import RENDERED, RUN, VAR, Context, File
from ..model import Config, Device, Limits, Schedule, one_line

log = logging.getLogger("argos.devices")
PATH = str(RENDERED / "devices.nft")
TABLE = ("inet", "argos_devices")
SHARED = VAR / "shared"                 # copied to the other node by ha
BASE = RUN / "devices.json"             # last counters added up; lost in a reboot, like the counters
ACCT = Path("/proc/sys/net/netfilter/nf_conntrack_acct")
LIVE_S, SAMPLE_S, FLUSH_S = 2, 10, 60   # with the panel open, always, to the disk
ONLINE_S = 300
BOUND_S = 3600                          # an address not seen for this long belongs to nobody
APPLY_S = 30                            # longest time between our apply() and the engine recording the new configuration
MAX_PAUSE_S = 30 * 86400
MAX_STRANGERS = 10_000                  # forged MAC addresses must not fill the memory
HOURS_KEPT_S = 90 * 86400
ANOMALY_BYTES, ANOMALY_TIMES = 500_000_000, 5
PORTAL_PORT = 8081
PERIODS = ("day", "week", "month")
SCHEMA = """
CREATE TABLE IF NOT EXISTS device_usage(step TEXT, start INTEGER, key TEXT, node TEXT, up INTEGER, down INTEGER,
    PRIMARY KEY(step, start, key, node)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS device_address(address TEXT, key TEXT, first REAL, last REAL,
    PRIMARY KEY(address, key, first)) WITHOUT ROWID;
"""
# The file never deletes the table, so a reload keeps counters. The price: a set whose type, size or flags change
# in a later version needs a new name, or the file is refused while the old table is loaded.
SETS = """
	map restrict_mac { type ether_addr : verdict; flags timeout; }
	map restrict_4 { type ipv4_addr : verdict; flags timeout; }
	map restrict_6 { type ipv6_addr : verdict; flags timeout; }
	map class_4 { type ipv4_addr : classid; }
	map class_6 { type ipv6_addr : classid; }
	set known_mac { type ether_addr; }
	set known_4 { type ipv4_addr; }
	set known_6 { type ipv6_addr; }
	set up4 { type ether_addr . ipv4_addr; flags dynamic,timeout; timeout 15m; size 8192; counter; }
	set up6 { type ether_addr . ipv6_addr; flags dynamic,timeout; timeout 15m; size 16384; counter; }
	set tun4 { type ipv4_addr; flags dynamic,timeout; timeout 15m; size 8192; counter; }
	set tun6 { type ipv6_addr; flags dynamic,timeout; timeout 15m; size 8192; counter; }
	set down4 { type ipv4_addr; flags dynamic,timeout; timeout 15m; size 8192; counter; }
	set down6 { type ipv6_addr; flags dynamic,timeout; timeout 15m; size 16384; counter; }
	set routers { type ether_addr; flags dynamic,timeout; timeout 1h; size 1024; }"""
COUNTED = ("up4", "up6", "tun4", "tun6", "down4", "down6")      # up first: it tells whose address each one is
HOOKS = {"observe": "prerouting priority mangle", "control": "forward priority filter - 10",
         "arrive": "input priority filter - 10", "account": "forward priority filter + 10"}

Restrictions = Dict[str, Tuple[str, Optional[float]]]           # MAC or address -> (chain, end of the pause)


# ---------- nftables ----------
def _nft(*args: str, text: Optional[str] = None) -> subprocess.CompletedProcess:
    return subprocess.run(["nft", *args], input=text, capture_output=True, text=True, timeout=60)


def _suffix(key: str) -> str:
    """Which of the three sets of a kind holds this key."""
    if len(key) == 17 and key.count(":") == 5:
        return "mac"
    return str(ipaddress.ip_address(key).version)


def in_order(address: str) -> Tuple[bool, int]:
    """10.0.0.6 before 10.0.0.10, and IPv4 before IPv6."""
    ip = ipaddress.ip_address(address.split("%")[0])
    return ip.version == 6, int(ip)


def _set(items: Iterable[Any]) -> str:
    return "{ " + ", ".join(map(str, items)) + " }"


def _names(devices: List[str]) -> str:
    return _set(f'"{d}"' for d in devices)


def _restrict(want: Restrictions, now: float) -> List[str]:
    """Commands that replace the three maps by `want`."""
    items: Dict[str, List[str]] = {"mac": [], "4": [], "6": []}
    for key, (chain, until) in sorted(want.items()):
        timeout = f" timeout {max(1, math.ceil(until - now))}s" if until else ""
        # offline only refuses the internet, so the search goes on after it.
        items[_suffix(key)].append(f"{key}{timeout} : {'goto' if chain == 'blocked' else 'jump'} {chain}")
    return [f"flush map inet argos_devices restrict_{s}" for s in items] + [
        f"add element inet argos_devices restrict_{s} {_set(v)}" for s, v in items.items() if v]


def _elements(table: Dict[str, list], name: str):
    """(key parts, bytes) of each element, however nft chose to write it."""
    for e in table.get(name, []):
        e = e["elem"] if isinstance(e, dict) and "elem" in e else {"val": e}
        v = e["val"]
        yield (v["concat"] if isinstance(v, dict) else [v]), e.get("counter", {}).get("bytes", 0)


def _loaded(table: Dict[str, list], now: float) -> Restrictions:
    out: Restrictions = {}
    for s in ("mac", "4", "6"):
        for key, verdict in table.get(f"restrict_{s}", []):
            e = key["elem"] if isinstance(key, dict) else {"val": key}
            chain = next(iter(verdict.values()))["target"]
            out[e["val"]] = (chain, now + e["expires"] if "expires" in e else None)
    return out


def _classify(want: Dict[str, str]) -> List[str]:
    """Commands that replace the two maps of speed classes by `want`."""
    items: Dict[str, List[str]] = {"4": [], "6": []}
    for key, class_ in sorted(want.items()):
        items[_suffix(key)].append(f"{key} : {class_}")
    return [f"flush map inet argos_devices class_{s}" for s in items] + [
        f"add element inet argos_devices class_{s} {_set(v)}" for s, v in items.items() if v]


def _same(a: Restrictions, b: Restrictions) -> bool:
    return a.keys() == b.keys() and all(
        a[k][0] == b[k][0] and (a[k][1] is None) == (b[k][1] is None) and abs((a[k][1] or 0) - (b[k][1] or 0)) < 5 for k in a)


def ruleset(cfg: Config, node: str) -> str:
    dev = cfg.devices
    # Not the links where ARGOS is the client: whoever comes from them is not a device of this office.
    links = {f"vpn_{t.id}" for t in cfg.vpn.openvpn_links}
    inside = [i.l3_device for i in cfg.by_role("lan", "opt")]
    tunnels = [i.l3_device for i in cfg.by_role("vpn") if i.id not in links]
    near, wan = inside + tunnels, [i.l3_device for i in cfg.by_role("wan")]
    holds = [i.l3_device for i in cfg.by_role("lan", "opt") if i.id in dev.approval_interfaces] if dev.approval == "enforce" else []

    def nets(values, version):
        return list(ipaddress.collapse_addresses(n for n in map(ipaddress.ip_network, values) if n.version == version))

    families = (("ip", 4), ("ip6", 6))
    rules: Dict[str, List[str]] = {c: [] for c in ("blocked", "offline", "waiting", "gate", *HOOKS)}
    rules["blocked"] = ["counter drop"]
    if wan:
        rules["offline"] = [f"oifname {_names(wan)} counter drop"]
    rules["waiting"] = ["ether saddr @known_mac return", "ip saddr @known_4 return", "ip6 saddr @known_6 return"]
    rules["waiting"] += [f"{f} daddr {_set(nets(dev.quarantine_allow, v))} return" for f, v in families if nets(dev.quarantine_allow, v)]
    rules["waiting"] += ["counter drop"]
    rules["gate"] = ["ether saddr vmap @restrict_mac", "ip saddr vmap @restrict_4", "ip6 saddr vmap @restrict_6"]
    if holds:
        rules["gate"].append(f"iifname {_names(holds)} goto waiting")
    if near:
        rules["control"] = [f"iifname {_names(near)} jump gate"]
        rules["arrive"] = [f"iifname != {_names(near)} accept", "udp dport 67 accept",
                           "meta l4proto { tcp, udp } th dport 53 accept",
                           "icmpv6 type { nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert, "
                           "mld-listener-report, mld2-listener-report } accept"]
        if cfg.has("portal"):
            rules["arrive"].append(f"tcp dport {PORTAL_PORT} accept")
        if cfg.ha.enabled:
            # The other node is a stranger on this network too. Silencing it would make both of them active.
            peer = "b" if node == "a" else "a"
            mates = [str(ipaddress.ip_interface(a).ip) for i in cfg.by_role("lan", "opt") for a in i.addresses.get(peer, [])]
            mates.append(cfg.ha.nodes[peer].sync_address)
            rules["arrive"] += ["meta l4proto 112 accept"]
            rules["arrive"] += [f"{f} saddr {_set(nets(mates, v))} accept" for f, v in families if nets(mates, v)]
        rules["arrive"].append("jump gate")
    if inside:
        # A packet that already crossed a router lost one from the usual 64 or 128. Only here: forward sees it after our own.
        rules["observe"] = [f"iifname {_names(inside)} ct state new ip ttl {{ 63, 127 }} update @routers {{ ether saddr }}"]
    if near and wan and cfg.has("qos"):
        # Only the way down: qos knows an upload by its registered MAC. Forward, because routing overwrites the priority.
        rules["account"] = [f"iifname {_names(wan)} oifname {_names(near)} meta priority set {f} daddr map @class_{v}" for f, v in families]
    # shortcut: someone who forges thousands of addresses fills these sets, and new ones go uncounted for 15 minutes;
    # upgrade to one set per interface if it is ever seen.
    for f, v in families if wan else ():
        if inside:
            rules["account"].append(f"iifname {_names(inside)} oifname {_names(wan)} update @up{v} {{ ether saddr . {f} saddr }}")
        if tunnels:
            rules["account"].append(f"iifname {_names(tunnels)} oifname {_names(wan)} update @tun{v} {{ {f} saddr }}")
        if near:
            rules["account"].append(f"iifname {_names(wan)} oifname {_names(near)} update @down{v} {{ {f} daddr }}")

    known: Dict[str, List[str]] = {"mac": [], "4": [], "6": []}
    for key in _index(cfg):
        known[_suffix(key)].append(key)
    blocked: Restrictions = {key: ("blocked", None) for key, d in _index(cfg).items() if d.blocked}
    out = ["#!/usr/sbin/nft -f", "# Generated by ARGOS. Changes here are lost.", "table inet argos_devices {" + SETS]
    out += [f"\tchain {c} {{ " + (f"type filter hook {HOOKS[c]}; policy accept; " if c in HOOKS else "") + "}" for c in rules]
    out += ["}", "flush table inet argos_devices"]          # the rules only: sets keep what they hold
    out += [f"add rule inet argos_devices {c} {r}" for c, rs in rules.items() for r in rs]
    out += [f"flush set inet argos_devices known_{s}" for s in known]
    out += [f"add element inet argos_devices known_{s} {_set(sorted(v))}" for s, v in known.items() if v]
    return "\n".join(out + _restrict(blocked, 0) + _classify(_classes(cfg, {})) + [""])


# ---------- what the configuration means ----------
def _index(cfg: Config) -> Dict[str, Device]:
    """MAC or address -> device"""
    return {key: d for d in cfg.devices.known if d.enabled for key in d.macs + d.addresses}


def _classes(cfg: Config, bound: Dict[str, List[Any]]) -> Dict[str, str]:
    """Address -> speed class of its device. bound: who has each address now."""
    if not cfg.has("qos"):
        return {}
    own = {key: f"1:{0x1000 + n:x}" for n, d in enumerate(cfg.devices.known, 1) if d.enabled for key in d.macs + d.addresses}
    return {**{a: own[b[0]] for a, b in bound.items() if b[0] in own}, **{k: c for k, c in own.items() if _suffix(k) != "mac"}}


def group_of(cfg: Config, address: str) -> str:
    """The DNS policy that covers an address, chosen like the dns module does."""
    ip, best, size = ipaddress.ip_address(address), "default", -1
    for p in cfg.dns.policies:
        for c in p.clients if p.enabled else []:
            net = ipaddress.ip_network(c)
            if net.version == ip.version and net.prefixlen > size and ip in net:
                best, size = p.id, net.prefixlen
    return best


def _open(times: List[Schedule], now: datetime) -> bool:
    t, day = now.strftime("%H:%M"), now.weekday()

    def inside(s: Schedule) -> bool:
        if s.start <= s.end:
            return day in s.days and s.start <= t <= s.end
        return (day in s.days and t >= s.start) or ((day - 1) % 7 in s.days and t <= s.end)     # crosses midnight
    return not times or any(map(inside, times))


def _local(cfg: Config, ts: float) -> datetime:
    return datetime.fromtimestamp(ts, ZoneInfo(cfg.system.timezone))


def period_starts(cfg: Config, now: float) -> Dict[str, int]:
    day = _local(cfg, now).replace(hour=0, minute=0, second=0, microsecond=0)
    return {"day": int(day.timestamp()), "week": int((day - timedelta(days=day.weekday())).timestamp()),
            "month": int(day.replace(day=1).timestamp())}


# ---------- connections ----------
def parse_connections(text: str, address: str, outgoing: bool) -> List[Dict[str, Any]]:
    """Lines of `conntrack -L`: each has the way there and the way back, with the same field names."""
    out = []
    for line in text.splitlines():
        words = line.split()
        there: Dict[str, str] = {}
        back: Dict[str, str] = {}
        for k, v in (w.split("=", 1) for w in words if "=" in w):
            (back if k in there else there)[k] = v
        if len(words) < 4 or "src" not in back:
            continue
        up, down = (there, back) if outgoing else (back, there)
        port = there.get("dport")
        out.append({"address": address, "direction": "out" if outgoing else "in", "protocol": words[0],
                    "remote": there["dst"] if outgoing else there["src"], "port": int(port) if port else None,
                    "state": words[3].lower() if "=" not in words[3] else None,
                    "up": int(up.get("bytes", 0)), "down": int(down.get("bytes", 0))})
    return out


def _conntrack(action: str, address: str, side: str) -> str:
    """side: -s, connections it opened; -r, connections opened towards it, redirected or not."""
    family = "ipv6" if ":" in address else "ipv4"
    r = subprocess.run(["conntrack", action, "-f", family, side, address], capture_output=True, text=True, timeout=20)
    if r.returncode and "0 flow entries" not in r.stderr:
        raise RuntimeError(f"conntrack: {r.stderr.strip()[:300]}")
    return r.stdout


def _read_shared(name: str) -> Dict[str, Any]:
    """Written by us or by the other node. A damaged file counts as absent."""
    try:
        doc = json.loads((SHARED / name).read_text())
        return doc if isinstance(doc, dict) else {}
    except (OSError, ValueError):
        return {}


def _write(path: Path, doc: Any) -> None:
    from ..engine import write_atomic
    write_atomic(path, json.dumps(doc, separators=(",", ":")).encode(), 0o600)


# ---------- module ----------
class DevicesModule:
    name = "devices"

    def __init__(self) -> None:
        self.lock = threading.RLock()                       # apply, the sampler and the API come from different threads
        self.ctx: Optional[Context] = None
        self.cfg: Optional[Config] = None
        self.node = "a"
        self.applied = -math.inf
        self.acct_before: Optional[str] = None
        self.table_ok: Optional[bool] = None
        self.watched = self.sampled = self.flushed = self.pruned = -math.inf
        self.base: Optional[Dict[str, int]] = None          # counters already added up
        self.bound: Dict[str, List[Any]] = {}               # address -> [MAC, interface id or None, first, last]
        self.seen: Dict[str, float] = {}                    # key -> last traffic
        self.rates: Dict[str, List[int]] = {}               # key -> [up, down] in bits per second
        self.pending: Dict[Tuple[str, int, str], List[int]] = {}    # (step, start, key) -> [up, down] not on disk yet
        self.starts: Dict[str, int] = {}
        self.totals: Dict[str, Dict[str, List[int]]] = {}   # period -> key -> [up, down] on this node
        self.states: Dict[str, str] = {}                    # device id -> ok | blocked | paused | quota | time
        self.routers: set = set()
        self.doubles: Dict[str, int] = {}
        self.told: set = set()

    # ----- contract -----
    def render(self, cfg: Config, node: str) -> List[File]:
        try:
            ZoneInfo(cfg.system.timezone)
        except (ZoneInfoNotFoundError, OSError):
            raise ValueError(f"fuso horário desconhecido: {cfg.system.timezone}")
        return [File(PATH, ruleset(cfg, node))]

    def check(self, staged: Dict[str, Path]) -> List[str]:
        if PATH not in staged:
            return []
        r = _nft("-c", "-f", str(staged[PATH]))
        return [f"Regras de aparelhos recusadas pelo nftables: {r.stderr.strip()[:500]}"] if r.returncode else []

    def apply(self, cfg: Config, node: str, changed: List[str]) -> None:
        with self.lock:
            self.cfg, self.node, self.applied = cfg, node, time.monotonic()
            if self.ctx and not self.starts:                # daemon start: quotas already spent must hold from now on
                try:
                    self._load_totals(period_starts(cfg, time.time()))
                except (OSError, sqlite3.Error):
                    log.exception("usage so far")           # tick() tries again; the rules matter more
            table = self._table()
            self._settle(cfg, table, ruleset(cfg, node) if PATH in changed or table is None else "")
            self.table_ok = True
            # The kernel only has this switch after a rule used connection tracking.
            if ACCT.exists() and ACCT.read_text().strip() != "1":
                self.acct_before = self.acct_before or ACCT.read_text()
                ACCT.write_text("1")

    def unload(self) -> None:
        with self.lock:
            if self._table() is not None:
                r = _nft("delete", "table", *TABLE)
                if r.returncode:
                    raise RuntimeError(f"nftables não removeu as regras de aparelhos: {r.stderr.strip()[:500]}")
            if self.acct_before:
                ACCT.write_text(self.acct_before)
            self.cfg, self.acct_before, self.table_ok = None, None, None

    def status(self) -> Dict[str, Any]:
        warnings = ["O controle por aparelho não está carregado: bloqueios e pausas não valem."] if self.table_ok is False else []
        return {"loaded": bool(self.table_ok), "restricted": sum(s != "ok" for s in self.states.values()), "warnings": warnings}

    async def run(self, ctx: Context) -> None:
        self.ctx, self.node = ctx, ctx.node
        failed = False
        try:
            while True:
                try:
                    now = time.monotonic()
                    if now - self.sampled >= SAMPLE_S or now - self.watched < SAMPLE_S:
                        await asyncio.to_thread(self.tick)
                    failed = False
                except Exception as e:
                    log.exception("devices")
                    if not failed:
                        ctx.store.event("error", "devices", f"Falha no controle de aparelhos: {e}")
                    failed = True
                await asyncio.sleep(LIVE_S)
        finally:
            try:
                self.flush()
            except (OSError, sqlite3.Error):
                log.exception("last write")                 # the counters stay in the kernel and are added at the next start

    # ----- the loop -----
    def _config(self) -> Config:
        """During an apply the engine still answers with the old configuration."""
        if self.cfg and time.monotonic() - self.applied < APPLY_S:
            return self.cfg
        return self.ctx.get_config() if self.ctx else self.cfg or Config()

    def tick(self) -> None:
        with self.lock:
            cfg, now, mono = self._config(), time.time(), time.monotonic()
            table = self._table()
            self.table_ok = table is not None
            if table is None:                               # nothing applied yet, or someone removed it: apply() loads it
                self.sampled = mono
                return
            starts = period_starts(cfg, now)
            if starts != self.starts:
                self._load_totals(starts)
            self._neighbours(now)
            self._account(cfg, table, now, mono - self.sampled)
            self.sampled = mono
            self._settle(cfg, table)
            if mono - self.flushed >= FLUSH_S:
                self.flush()
                if self._active():
                    self._anomalies(cfg, now)

    @staticmethod
    def _table() -> Optional[Dict[str, list]]:
        r = _nft("-j", "list", "table", *TABLE)
        if r.returncode:
            return None
        return {v["name"]: v.get("elem", []) for x in json.loads(r.stdout)["nftables"] for k, v in x.items() if k in ("set", "map")}

    def _active(self) -> bool:
        return not self.ctx or self.ctx.state.get("ha_role", "standalone") in ("standalone", "master")

    def _tell(self, once: Any, level: str, notice: str, message: str, **data) -> None:
        # shortcut: a restart may repeat a notice; keep `told` on disk if that annoys.
        if (notice, once) not in self.told and self.ctx and self._active():
            self.told.add((notice, once))
            self.ctx.store.event(level, "devices", message, {"notice": notice, **data})

    # ----- who is who -----
    def _neighbours(self, now: float) -> None:
        from ..metrics import neighbours
        for n in neighbours(self.ctx):
            if n["active"] or n["address"] not in self.bound:
                self._bind(n["address"], n["mac"], now, n["interface"])
        self.bound = {a: b for a, b in self.bound.items() if now - b[3] < BOUND_S}

    def _bind(self, address: str, mac: str, now: float, interface: Optional[str] = None) -> None:
        b = self.bound.get(address)
        if b and b[0] == mac:
            b[1], b[3] = interface or b[1], now
        else:
            self.bound[address] = [mac, interface, now, now]

    def _key(self, index: Dict[str, Device], address: str, mac: Optional[str] = None) -> str:
        """What usage is stored under: a registered address, else the MAC, else the address."""
        if address in index:
            return address
        return mac or (self.bound[address][0] if address in self.bound else address)

    def _addresses(self, cfg: Config, d: Device) -> List[str]:
        """Known addresses, the ones that decide the group first."""
        out = list(d.addresses)
        out += [r.address for s in cfg.dhcp for r in s.reservations if r.enabled and r.mac.lower() in d.macs]
        out += sorted((a for a, b in list(self.bound.items()) if b[0] in d.macs), key=in_order)
        return list(dict.fromkeys(out))

    def group(self, cfg: Config, d: Device) -> str:
        return next((g for g in (group_of(cfg, a) for a in self._addresses(cfg, d)) if g != "default"), "default")

    def effective_limits(self, cfg: Config, d: Device) -> Optional[Limits]:
        """For qos too: the device's own limits, else its group's."""
        if d.limits or not cfg.devices.group_limits:
            return d.limits
        group = self.group(cfg, d)
        return next((g.limits for g in cfg.devices.group_limits if g.policy == group), None)

    def name_of(self, address: str) -> Optional[str]:
        """Device id behind an address right now."""
        address = address.partition("%")[0]
        index, b = _index(self._config()), self.bound.get(address)
        d = index.get(address) or (index.get(b[0]) if b else None)
        return d.id if d else None

    def locks_out(self, cfg: Config, address: str) -> Optional[str]:
        """Why `cfg` would cut off whoever is at this address. The API asks before applying a change."""
        address = address.partition("%")[0]
        index, b = _index(cfg), self.bound.get(address)
        found = [d for d in (index.get(address), index.get(b[0]) if b else None) if d]
        if any(d.blocked for d in found):
            return "este é o aparelho que você está usando: bloqueá-lo cortaria o seu acesso ao painel"
        if not found and b and cfg.devices.approval == "enforce" and b[1] in cfg.devices.approval_interfaces:
            return "o aparelho que você está usando ainda não foi aprovado: cadastre-o antes de exigir aprovação"
        return None

    # ----- counting -----
    def _account(self, cfg: Config, table: Dict[str, list], now: float, elapsed: float) -> None:
        index = _index(cfg)
        found = [(name, parts, count) for name in COUNTED for parts, count in _elements(table, name)]
        counters = {f"{name} {' '.join(parts)}": count for name, parts, count in found}
        if self.base is None:
            try:
                self.base = {str(k): int(n) for k, n in json.loads(BASE.read_text()).items()}
            except (OSError, ValueError, TypeError, AttributeError):
                self.base = counters                        # unknown past: start from here instead of counting twice
        grown: Dict[str, List[int]] = {}
        talking: Dict[str, set] = {}
        for name, parts, count in found:
            old = self.base.get(f"{name} {' '.join(parts)}", 0)
            more = count - old if count >= old else count   # lower: the element expired and began again
            if not more:
                continue
            address, mac = parts[-1], parts[0] if name in ("up4", "up6") else None
            if mac:
                self._bind(address, mac, now)
            if name == "up4":
                talking.setdefault(mac, set()).add(address)
            key = self._key(index, address, mac)
            if key not in index and key not in self.seen and len(self.seen) >= MAX_STRANGERS:
                continue
            self.seen[key] = now
            grown.setdefault(key, [0, 0])[name.startswith("down")] += more
        self.base = counters
        hour = int(now // 3600 * 3600)
        for key, more in grown.items():
            for step, start in (("hour", hour), ("day", self.starts["day"])):
                self._add(self.pending.setdefault((step, start, key), [0, 0]), more)
            for period in PERIODS:
                self._add(self.totals[period].setdefault(key, [0, 0]), more)
        self.seen = {k: t for k, t in self.seen.items() if now - t < 86400}
        self.rates = {k: [round(n * 8 / max(elapsed, 1)) for n in v] for k, v in grown.items()} if math.isfinite(elapsed) else {}
        self._suspicions(index, table, talking)

    @staticmethod
    def _add(to: List[int], more: List[int]) -> None:
        to[0] += more[0]
        to[1] += more[1]

    def _suspicions(self, index: Dict[str, Device], table: Dict[str, list], talking: Dict[str, set]) -> None:
        self.routers = {parts[0] for parts, _ in _elements(table, "routers")}

        def normal(mac):                                    # these do have several addresses, or others behind them
            return mac in index and index[mac].kind in ("network", "server")

        for mac in self.routers:
            if not normal(mac):
                self._tell(mac, "warn", "device.behind_router", f"Parece haver um roteador na rede, no MAC {mac}: "
                           "os aparelhos atrás dele aparecem como um só", mac=mac, device=index[mac].id if mac in index else None)
        # One sample may just be a change of address: three in a row are not.
        self.doubles = {m: self.doubles.get(m, 0) + 1 for m, a in talking.items()
                        if len({x for x in a if x not in index}) > 1 and m not in self.routers and not normal(m)}
        for mac, times in self.doubles.items():
            if times >= 3:
                self._tell(mac, "warn", "device.mac_conflict", f"O MAC {mac} está em uso com mais de um IP ao mesmo tempo",
                           mac=mac, addresses=sorted(talking[mac], key=in_order), device=index[mac].id if mac in index else None)

    def _used(self, d: Device, period: str, peer: Dict[str, Any]) -> int:
        """Both ways, on both nodes."""
        used = sum(sum(self.totals.get(period, {}).get(key, (0, 0))) for key in d.macs + d.addresses)
        try:
            if peer["starts"][period] == self.starts.get(period):
                used += sum(int(n) for n in peer["devices"][d.id][2 * PERIODS.index(period):][:2])
        except (KeyError, TypeError, ValueError):
            pass
        return used

    def _peer_usage(self, cfg: Config) -> Dict[str, Any]:
        return _read_shared(f"usage-{'b' if self.node == 'a' else 'a'}.json") if cfg.ha.enabled else {}

    # ----- deciding -----
    def pauses(self, now: float) -> Dict[str, float]:
        return {i: float(t) for i, t in _read_shared("pauses.json").items()
                if isinstance(t, (int, float)) and now < t <= now + MAX_PAUSE_S + 60}

    def _wanted(self, cfg: Config, now: float) -> Restrictions:
        """The first that applies: blocked, paused, out of quota, out of hours."""
        want: Restrictions = {}
        states: Dict[str, str] = {}
        pauses, peer, local = self.pauses(now), self._peer_usage(cfg), _local(cfg, now)
        for d in cfg.devices.known:
            if not d.enabled:
                continue
            limits = self.effective_limits(cfg, d)
            verdict: Optional[Tuple[str, Optional[float]]] = None
            state = "ok"
            if d.blocked:
                verdict, state = ("blocked", None), "blocked"
            elif d.id in pauses:
                verdict, state = ("blocked", pauses[d.id]), "paused"
            elif limits and limits.quota and self._over_quota(d, limits, peer):
                verdict, state = ("offline", None), "quota"
            elif limits and not _open(limits.allowed_times, local):
                verdict, state = ("offline", None), "time"
            states[d.id] = state
            if verdict:
                want.update({key: verdict for key in d.macs + d.addresses})
        self.states = states
        return want

    def _over_quota(self, d: Device, limits: Limits, peer: Dict[str, Any]) -> bool:
        q = limits.quota
        share = self._used(d, q.period, peer) / (q.megabytes * 1_000_000)
        once = (d.id, q.period, self.starts.get(q.period))
        if share >= 1:
            self._tell(once, "warn", "device.quota_reached", f"O aparelho {d.id} atingiu a cota", device=d.id)
        elif share >= 0.8:
            self._tell(once, "warn", "device.quota_80", f"O aparelho {d.id} passou de 80% da cota", device=d.id)
        return share >= 1 and q.action == "block"

    def _settle(self, cfg: Config, table: Optional[Dict[str, list]], text: str = "") -> None:
        """Make the kernel hold what should be restricted now. text: the ruleset, when it has to be loaded too."""
        now = time.time()
        want, have = self._wanted(cfg, now), _loaded(table or {}, now)
        classes = _classes(cfg, self.bound)
        lines = _restrict(want, now) if text or not _same(want, have) else []
        # In the same transaction as the rules: removing a device changes the number of those after it.
        if text or classes != {k: c for s in ("4", "6") for k, c in (table or {}).get(f"class_{s}", [])}:
            lines += _classify(classes)
        if not lines:
            return
        r = _nft("-f", "-", text=text + "\n".join(lines) + "\n")
        if r.returncode:
            raise RuntimeError(f"nftables não carregou as regras de aparelhos: {r.stderr.strip()[:500]}")
        for key in want:
            if key not in have or have[key][0] != want[key][0]:
                self._drop_connections(key)

    def _drop_connections(self, key: str) -> None:
        """Without this, what the other side keeps sending would still come in."""
        for address in [key] if _suffix(key) != "mac" else [a for a, b in self.bound.items() if b[0] == key]:
            for side in ("-s", "-r"):
                try:
                    _conntrack("-D", address, side)
                except (OSError, RuntimeError, subprocess.SubprocessError):
                    log.exception("drop connections")       # the rule is loaded: the device sends nothing more

    # ----- disk -----
    def _db(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.ctx.store.path, timeout=10, isolation_level=None)
        db.executescript(SCHEMA)
        return db

    def _load_totals(self, starts: Dict[str, int]) -> None:
        self._save_usage()
        with closing(self._db()) as db:
            self.totals = {p: {k: [up, down] for k, up, down in db.execute(
                "SELECT key, sum(up), sum(down) FROM device_usage WHERE step='day' AND start>=? GROUP BY key", (starts[p],))}
                for p in PERIODS}
        self.starts = starts

    def _save_usage(self) -> None:
        cfg, now = self._config(), time.time()
        with closing(self._db()) as db:
            db.execute("BEGIN IMMEDIATE")                   # closing without COMMIT undoes it, and `pending` is still here
            db.executemany("INSERT INTO device_usage VALUES(?,?,?,?,?,?) ON CONFLICT DO UPDATE SET "
                           "up=up+excluded.up, down=down+excluded.down",
                           [(*where, self.node, *more) for where, more in self.pending.items()])
            if cfg.devices.site_reports:
                index = _index(cfg)
                db.executemany("INSERT INTO device_address VALUES(?,?,?,?) ON CONFLICT DO UPDATE SET last=excluded.last",
                               [(a, key, b[2], b[3]) for a, b in self.bound.items() if (key := self._key(index, a)) in index])
            if now - self.pruned > 3600:
                db.execute("DELETE FROM device_usage WHERE step='hour' AND start<?", (now - HOURS_KEPT_S,))
                db.execute("DELETE FROM device_usage WHERE step='day' AND start<?", (now - cfg.devices.usage_months * 31 * 86400,))
                db.execute("DELETE FROM device_address WHERE last<?",
                           (now - cfg.devices.sites_days * 86400 if cfg.devices.site_reports else now + 1,))
                self.pruned = now
            db.execute("COMMIT")
        self.pending = {}
        if self.base is not None:
            _write(BASE, self.base)

    def flush(self) -> None:
        with self.lock:
            if not self.ctx:
                return
            self._save_usage()
            self.flushed = time.monotonic()
            cfg = self._config()
            if cfg.ha.enabled and self.starts:
                shared = {}
                for d in cfg.devices.known:
                    sums = [sum(self.totals[p].get(k, (0, 0))[n] for k in d.macs + d.addresses) for p in PERIODS for n in (0, 1)]
                    if any(sums):
                        shared[d.id] = sums
                _write(SHARED / f"usage-{self.node}.json", {"starts": self.starts, "devices": shared})

    def _anomalies(self, cfg: Config, now: float) -> None:
        hour, index = int(now // 3600 * 3600), _index(cfg)
        with closing(self._db()) as db:
            for key, up in db.execute("SELECT key, up FROM device_usage WHERE step='hour' AND start=? AND up>?",
                                      (hour, ANOMALY_BYTES)).fetchall():
                usual = [r[0] for r in db.execute("SELECT up FROM device_usage WHERE step='hour' AND key=? AND start>=? AND start<?",
                                                  (key, now - 14 * 86400, hour))]
                if key in index and len(usual) >= 24 and up > ANOMALY_TIMES * statistics.median(usual):
                    d = index[key].id
                    self._tell((d, self.starts["day"]), "warn", "device.upload_anomaly",
                               f"O aparelho {d} enviou {up // 1_000_000} MB em uma hora, muito acima do normal", device=d, bytes=up)

    # ----- for the API -----
    def overview(self) -> Dict[str, Any]:
        """Known devices and strangers. Asking keeps the figures refreshed every 2 s."""
        self.watched = time.monotonic()
        with self.lock:
            cfg, now = self._config(), time.time()
            index, pauses, peer = _index(cfg), self.pauses(now), self._peer_usage(cfg)
            seen = {n["mac"]: n for n in self.ctx.store.devices()}
            known = []
            for d in cfg.devices.known:
                keys, limits = d.macs + d.addresses, self.effective_limits(cfg, d)
                macs = [seen[m] for m in d.macs if m in seen]
                last = max([m["last_seen"] for m in macs] + [self.seen.get(k, 0) for k in keys])
                quota = limits.quota if limits else None
                known.append({
                    "id": d.id, "state": self.states.get(d.id, "ok") if d.enabled else "disabled",
                    "paused_until": pauses.get(d.id), "group": self.group(cfg, d), "addresses": self._addresses(cfg, d),
                    "interface": max(macs, key=lambda m: m["last_seen"])["interface"] if macs else None,
                    "first_seen": min((m["first_seen"] for m in macs), default=None), "last_seen": last or None,
                    "online": now - last < ONLINE_S, "behind_router": any(m in self.routers for m in d.macs),
                    "limits": json.loads(limits.json()) if limits else None,
                    "quota": {"used": self._used(d, quota.period, peer), "limit": quota.megabytes * 1_000_000,
                              "period": quota.period, "since": self.starts.get(quota.period)} if quota else None,
                    **self._figures(keys)})
            holds = cfg.devices.approval_interfaces if cfg.devices.approval == "enforce" else []
            strangers = [{"mac": m, "address": n["address"], "interface": n["interface"], "first_seen": n["first_seen"],
                          "last_seen": max(n["last_seen"], self.seen.get(m, 0)), "waiting": n["interface"] in holds,
                          "private_mac": bool(int(m[:2], 16) & 2), "behind_router": m in self.routers, **self._figures([m])}
                         for m, n in seen.items() if m not in index and not m.startswith("00:00:5e:00:01:")]
            strangers += [{"mac": None, "address": k, "interface": None, "first_seen": None, "last_seen": t, "waiting": False,
                           "private_mac": False, "behind_router": False, **self._figures([k])}
                          for k, t in self.seen.items() if k not in index and _suffix(k) != "mac"]
            strangers.sort(key=lambda s: in_order(s["address"]))
            for s in strangers:
                s["online"] = now - s["last_seen"] < ONLINE_S
            return {"devices": known, "strangers": strangers, "starts": self.starts, "node": self.node}

    def _figures(self, keys: List[str]) -> Dict[str, Any]:
        def total(table):
            return [sum(table.get(k, (0, 0))[n] for k in keys) for n in (0, 1)]
        up, down = total(self.rates)
        return {"up_bps": up, "down_bps": down,
                **{p: dict(zip(("up", "down"), total(self.totals.get(p, {})))) for p in PERIODS}}

    def usage(self, keys: List[str], step: str, since: float) -> List[Dict[str, int]]:
        with self.lock:
            self._save_usage()
            cfg = self._config()
        with closing(self._db()) as db:
            rows = db.execute("SELECT start, sum(up), sum(down) FROM device_usage WHERE step=? AND start>=? "
                              f"AND key IN ({','.join('?' * len(keys))}) GROUP BY start ORDER BY start",
                              ("hour" if step == "hour" else "day", int(since), *keys)).fetchall()
        out: Dict[int, List[int]] = {}
        for start, up, down in rows:
            at = period_starts(cfg, start)["month"] if step == "month" else start
            self._add(out.setdefault(at, [0, 0]), [up, down])
        return [{"start": at, "up": up, "down": down} for at, (up, down) in out.items()]

    def connections(self, addresses: List[str]) -> List[Dict[str, Any]]:
        found = [c for a in addresses for side in ("-s", "-r") for c in parse_connections(_conntrack("-L", a, side), a, side == "-s")]
        return sorted(found, key=lambda c: -c["up"] - c["down"])[:500]

    def sites(self, keys: List[str], since: float, until: float) -> List[Dict[str, Any]]:
        """Names asked to the DNS while each address belonged to these devices. The margins cover the time between samples."""
        with closing(self._db()) as db:
            rows = db.execute("SELECT d.name, count(*), sum(d.status='blocked'), count(DISTINCT CAST(d.ts/300 AS INT)), min(d.ts), max(d.ts) "
                              "FROM dns d WHERE d.ts BETWEEN ? AND ? AND EXISTS (SELECT 1 FROM device_address a WHERE a.address=d.client "
                              f"AND a.key IN ({','.join('?' * len(keys))}) AND d.ts BETWEEN a.first-15 AND a.last+60) "
                              "GROUP BY d.name ORDER BY 2 DESC LIMIT 1000", (since, until, *keys)).fetchall()
        return [dict(zip(("name", "queries", "blocked", "periods", "first", "last"), r)) for r in rows]

    def set_pause(self, device_id: str, until: Optional[float]) -> None:
        with self.lock:
            pauses = {**self.pauses(time.time()), device_id: until}
            _write(SHARED / "pauses.json", {i: t for i, t in pauses.items() if t})
            self._settle(self._config(), self._table())

    def router(self, engine, ctx: Context):
        from fastapi import APIRouter, Body, Depends, HTTPException, Query, Request
        from ..auth import Denied, require_admin, require_user
        self.ctx = ctx
        r = APIRouter()
        Moment = Annotated[Optional[float], Query(ge=0, le=1e11)]     # also refuses NaN

        def device(id_: str) -> Device:
            d = next((d for d in self._config().devices.known if d.id == id_ and d.enabled), None)
            if not d:
                raise HTTPException(404, "aparelho não encontrado")
            return d

        def keys_of(key: str) -> List[str]:
            """A device id, or the MAC or address of a stranger."""
            try:
                _suffix(key)
                return [key.lower()]
            except ValueError:
                d = device(key)
                return d.macs + d.addresses

        def change(id_: str, until: Optional[float], user: str) -> Dict[str, Any]:
            if not self._active():
                raise HTTPException(409, "faça isso no firewall principal")
            self.set_pause(id_, until)
            ctx.store.event("info", "audit", f"{user} {'pausou' if until else 'retomou'} o aparelho {id_}",
                            {"device": id_, "user": user, "until": until})
            return {"id": id_, "paused_until": until}

        def report(keys: List[str], what: str, request: Request, since: Optional[float], until: Optional[float]) -> Dict[str, Any]:
            user, cfg = require_user(request), self._config()
            if not any(u.username == user and u.site_reports for u in cfg.system.users):
                raise HTTPException(403, "seu usuário não tem permissão para abrir relatórios de sites")
            if not cfg.devices.site_reports:
                raise HTTPException(409, "os relatórios de sites estão desligados")
            if cfg.dns.anonymize_clients or not cfg.dns.log_queries:
                raise HTTPException(409, "o registro de DNS não guarda qual aparelho fez a consulta")
            try:
                reason = one_line(unquote(request.headers.get("x-argos-reason", ""), errors="strict").strip())
            except ValueError:
                reason = ""
            if not 5 <= len(reason) <= 200:
                raise HTTPException(422, "informe o motivo da consulta, com 5 a 200 caracteres")
            now = time.time()
            until = min(until or now, now)
            since = max(since if since is not None else until - 86400, now - cfg.devices.sites_days * 86400)
            # Written first: if it cannot be recorded, it is not shown.
            ctx.store.event("info", "audit", f"{user} abriu o relatório de sites de {what}",
                            {"user": user, "subject": what, "reason": reason, "since": since, "until": until})
            with self.lock:
                self._save_usage()
            return {"since": since, "until": until, "sites": self.sites(keys, since, until) if keys else []}

        @r.get("")
        def overview():
            return self.overview()

        @r.post("/{id_}/pause")
        def pause(id_: str, request: Request, minutes: Optional[int] = Body(None), until: Optional[float] = Body(None),
                  user: str = Depends(require_admin)):
            device(id_)
            now = time.time()
            if (minutes is None) == (until is None):
                raise HTTPException(422, "informe os minutos ou o horário de término")
            end = now + minutes * 60 if until is None else until
            if not now < end <= now + MAX_PAUSE_S:           # also refuses NaN
                raise HTTPException(422, "a pausa deve terminar no futuro, em até 30 dias")
            if self.name_of(request.client.host) == id_:
                raise Denied(409, "self_lockout", "este é o aparelho que você está usando: pausá-lo cortaria o seu acesso ao painel")
            return change(id_, end, user)

        @r.delete("/{id_}/pause")
        def resume(id_: str, user: str = Depends(require_admin)):
            device(id_)
            return change(id_, None, user)

        @r.get("/{key}/usage")
        def usage(key: str, step: str = "hour", since: Moment = None):
            spans = {"hour": 2 * 86400, "day": 31 * 86400, "month": 366 * 86400}
            if step not in spans:
                raise HTTPException(422, "use hour, day ou month")
            return {"step": step, "points": self.usage(keys_of(key), step, since if since is not None else time.time() - spans[step])}

        @r.get("/{key}/connections", dependencies=[Depends(require_admin)])
        def connections(key: str):
            keys = keys_of(key)
            addresses = [k for k in keys if _suffix(k) != "mac"] + [a for a, b in list(self.bound.items()) if b[0] in keys]
            try:
                return {"connections": self.connections(list(dict.fromkeys(addresses)))}
            except (RuntimeError, OSError, subprocess.SubprocessError) as e:
                log.exception("connections")
                raise HTTPException(503, "Não foi possível ler as conexões deste aparelho agora. Tente de novo em alguns segundos.") from e

        @r.get("/{id_}/sites")
        def device_sites(id_: str, request: Request, since: Moment = None, until: Moment = None):
            d = device(id_)
            return report(d.macs + d.addresses, id_, request, since, until)

        @r.get("/people/{person}/sites")
        def person_sites(person: str, request: Request, since: Moment = None, until: Moment = None):
            dev = self._config().devices
            if person not in {p.id for p in dev.people}:
                raise HTTPException(404, "pessoa não encontrada")
            return report([k for d in dev.known if d.person == person for k in d.macs + d.addresses], person, request, since, until)

        return r


module = DevicesModule()
