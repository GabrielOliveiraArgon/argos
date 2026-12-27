"""DNS: unbound with blocklists, policies per client group, safe search, own records and the query log.

How filtering works: every filtered name is one unbound local-zone carrying tags, and every client
network carries the tags of its policy, so a name that ten policies block is still stored once.
Tags: b_<policy> blocks, s_<engine> answers with the safe-search alias, a_<policy> resolves normally
(needed only when an allowed name sits under a blocked one). unbound picks the closest zone that
shares a tag with the client; within one zone tags count in the order they were defined: b, s, a.

unbound.conf is rendered from the configuration. The filters depend on downloaded lists as well, so
they are compiled into /var/lib/argos/lists/filters.conf, which unbound.conf includes. That file ends
in a private TXT record with a hash of everything loaded, which proves a reload really took effect.

A restricted group with only_resolved ("locked") asks a small dnsmasq of its own, which writes every address it
answers into the group's nftables sets before it replies, and passes the question on to unbound from an address
that carries the group's tags. The firewall lets the group reach only what is in those sets."""
import base64
import asyncio
import hashlib
import ipaddress
import json
import logging
import os
import re
import shutil
import socket
import struct
import subprocess
import tempfile
import threading
import time
from datetime import datetime
from functools import lru_cache
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, List, Optional, Set, Tuple
from zoneinfo import ZoneInfo

from .. import lists, unbound_filter
from ..contracts import ETC, RENDERED, VAR, Context, File, memory_mb
from ..model import Config, Dns, DnsRecord, LockedPolicy, Schedule, ip, locked_policies, norm_domain

log = logging.getLogger("argos.dns")
UNIT = "argos-unbound"
DOH, DOH_UNIT, DOH_AT = str(RENDERED / "doh.toml"), "argos-doh", "127.0.0.1@5053"      # unbound cannot ask over HTTPS itself
CONF = str(RENDERED / "unbound.conf")
CONTROL = "/run/unbound.ctl"                         # the path Debian's AppArmor profile allows
FILTERS = lists.DIR / "filters.conf"
INDEX = lists.DIR / "index"
MARKER = "argos-check.invalid"                       # in the filters
PROBE = "argos-{}.google.com"                          # asked every minute by argos/diagnosis.py: nobody's visit
PROBED = re.compile(r"argos-[0-9a-f]{12}\.google\.com")
CONF_MARKER = "argos-conf.invalid"                   # in unbound.conf: a power cut can leave one file new and the other old
SCRIPT, PATTERNS = lists.DIR / "patterns.py", lists.DIR / "patterns.json"      # see unbound_filter
# Names unbound answers by itself unless told otherwise.
BUILTIN = {"10.in-addr.arpa", "168.192.in-addr.arpa", "254.169.in-addr.arpa", "d.f.ip6.arpa", "home.arpa", "test",
           *(f"{n}.172.in-addr.arpa" for n in range(16, 32))}
PRIVATE = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7", "fe80::/10"]
# What an outside server may not answer. Not 127.0.0.0/8: mail block lists answer there.
INSIDE = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "fc00::/7", "fe80::/10", "::ffff:10.0.0.0/104",
          "::ffff:172.16.0.0/108", "::ffff:192.168.0.0/112", "::ffff:169.254.0.0/112"]
GIVEN = VAR / "shared" / "resolved.json"             # copied to the other node by ha
MAX_GIVEN = 20000
PAUSE = VAR / "shared" / "dns_pause.json"            # the same
MAX_PAUSE_S = 86400
MAC = re.compile(r"([0-9a-f]{2}:){5}[0-9a-f]{2}\Z")
SEEN_S = 5                                           # how often the addresses of those computers are looked up
DAY_S = 86400
ASK_S, DEAF = 5, 3                                   # seconds between looks at unbound; looks without an answer before a restart
QUERY = re.compile(r"query\[(\S+)\] (\S+) from (\S+)\s*$")
REPLY = re.compile(r"reply: (\S+) (\S+) (\S+) IN (\S+) ([\d.]+) ([01]) (\d+)\s*$")


def run(*args: str, timeout: float = 60) -> subprocess.CompletedProcess:
    return subprocess.run(args, capture_output=True, text=True, timeout=timeout)


def tool_errors(r: subprocess.CompletedProcess, what: str) -> List[str]:
    if r.returncode == 0:
        return []
    text = (r.stderr + r.stdout).strip().splitlines()
    return [f"{what}: {line.strip()[:300]}" for line in text[:5]] or [f"{what}: código {r.returncode}"]


def doh_stamp(upstream: str) -> str:
    """"ip@port#name/path" in the form dnscrypt-proxy reads (dnscrypt.info/stamps-specifications)."""
    address, _, host = upstream.partition("#")
    address, _, port = address.partition("@")
    host, _, path = host.partition("/")
    if not host:
        raise ValueError(f"DNS: o servidor {upstream} precisa do nome (ip#nome), sem ele a identidade não é conferida")
    address = f"[{address}]" if ":" in address else address
    if port not in ("", "853", "443"):               # 853: one written for TLS still works here
        address += f":{port}"
    parts = [address.encode(), b"", host.encode(), ("/" + (path or "dns-query")).encode()]
    return "sdns://" + base64.urlsafe_b64encode(b"\2" + bytes(8) + b"".join(bytes([len(x)]) + x for x in parts)).decode().rstrip("=")


def doh_conf(dns: Dns) -> str:
    if not dns.upstreams:
        raise ValueError("DNS: informe ao menos um servidor DNS externo ou use o modo recursivo")
    names = [f"s{n}" for n in range(len(dns.upstreams))]
    out = ["# Written by ARGOS. Changes here are lost.", f"listen_addresses = ['{DOH_AT.replace('@', ':')}']", f"server_names = {names}",
           "cache = false", "netprobe_timeout = 0", "ignore_system_dns = true", "bootstrap_resolvers = []", "[static]"]
    return "\n".join(out + [x for n, u in zip(names, dns.upstreams) for x in (f"[static.{n}]", f"stamp = '{doh_stamp(u)}'")]) + "\n"


def locked_unit(l: LockedPolicy) -> str:
    return f"argos-locked@{l.policy.id}.service"


def locked_conf(l: LockedPolicy) -> str:
    return str(RENDERED / f"locked-{l.policy.id}.conf")


def suffixes(name: str) -> Iterator[str]:
    """a.b.c -> a.b.c, b.c, c and "", the root"""
    while name:
        yield name
        name = name.partition(".")[2]
    yield ""


def parents(name: str) -> Iterator[str]:
    return suffixes(name.partition(".")[2]) if name else iter(())


def local_now(cfg: Config) -> datetime:
    return datetime.now(ZoneInfo(cfg.system.timezone))


def in_schedule(s: Optional[Schedule], now: datetime) -> bool:
    return s is None or s.covers(now)


def active(cfg: Config, now: datetime) -> Tuple[str, ...]:
    """Policies that filter at this moment."""
    return tuple(p.id for p in cfg.dns.policies if p.enabled and p.filtering and in_schedule(p.schedule, now))


def paused_until() -> Optional[float]:
    """End of the pause of the filter. A damaged file is no pause."""
    try:
        until, now = json.loads(PAUSE.read_text())["until"], time.time()
        return float(until) if now < until <= now + MAX_PAUSE_S + 60 else None
    except (OSError, ValueError, KeyError, TypeError):
        return None


def moment(cfg: Config, seen: Dict[str, str]) -> Tuple[Tuple[str, ...], bool, Dict[str, str]]:
    """What changes by itself with time: a View made at another moment is out of date."""
    return active(cfg, local_now(cfg)), paused_until() is not None, seen


def macs(cfg: Config) -> Set[str]:
    """Computers that a policy names by MAC."""
    return {c for p in cfg.dns.policies if p.enabled for c in p.clients if MAC.match(c)}


def trusted(dns: Dns) -> Set[str]:
    """Domains that may answer with inside addresses. An own alias counts: somebody wrote its target by hand."""
    return {*dns.may_be_inside(), *(r.value for r in dns.records if r.enabled and r.type == "CNAME")}


def own_records(cfg: Config) -> List[DnsRecord]:
    """What was written by hand, plus the name of every DHCP reservation, which a record of the same name replaces.
    Inside a domain that has servers of its own, those servers name the machines."""
    out = [r for r in cfg.dns.records if r.enabled]
    taken, zones = {r.name for r in out}, {z.domain for z in cfg.dns.forward_zones if z.enabled}
    for s in cfg.dhcp:
        if s.enabled and not zones & set(suffixes(s.domain)):
            out += [DnsRecord(id="dhcp", name=n, value=r.address) for r in s.reservations
                    if r.enabled and r.hostname and (n := f"{r.hostname}.{s.domain}") not in taken]
    return out


# ---------- what the configuration means ----------
class Policy:
    """A DnsPolicy ready to be asked about names. The compiler and the log reader both use it.
    Order: danger lists, then allowed names, then blocks, then the group's default.
    A pause leaves the danger lists, and the block of encrypted DNS: a browser that got out would stay out after it."""

    def __init__(self, p, dns: Dns, on: bool, paused: bool = False):
        self.id = p.id
        self.nets = [ipaddress.ip_network(c) for c in p.clients if not MAC.match(c)] if p.enabled else []
        self.macs = {c for c in p.clients if MAC.match(c)} if p.enabled else set()
        chosen = [b for b in dns.blocklists if on and b.enabled and b.id in p.blocklists]
        used = [b for b in chosen if not b.allows]
        self.danger: Set[str] = {b.id for b in used if b.beats_allowed}
        self.lists: Set[str] = set() if paused else {b.id for b in used} - self.danger
        self.danger_names: Set[str] = set(dns.danger_domains) if on else set()
        filters = on and not paused
        self.deny = filters and p.default_action == "deny"
        # A domain with servers of its own is always meant to resolve.
        self.allowed: Set[str] = set(p.allowed_domains) | {z.domain for z in dns.forward_zones if z.enabled} if on else set()
        self.safe = filters and p.safe_search
        self.own: Dict[str, str] = {}                # name -> reason
        if on and dns.block_encrypted_dns:
            self.own.update({d: "encrypted_dns" for d in lists.data("encrypted_dns")["domains"]})
        for s in lists.data("services") if filters else []:
            if s["id"] in p.blocked_services:
                self.own.update({d: f"service:{s['id']}" for d in s["domains"]})
        if filters:
            self.own.update({d: "rule" for d in p.blocked_domains})
        # What the office itself blocks, or a part of it, is not opened by a list from outside.
        over = {s for d in self.own for s in suffixes(d)}
        self.allowed |= {d for b in chosen if b.allows for d in lists.read(b.id) if d not in over and not any(s in self.own for s in suffixes(d))}
        self.patterns: List[str] = p.blocked_patterns if filters else []
        try:
            self.pattern = unbound_filter.expression(self.patterns)
        except Exception:                            # the package is missing: unbound would not block either
            self.pattern = None


class View:
    """The policies at one moment plus the list index: what happens to a name for a client, and why."""

    def __init__(self, cfg: Config, now: datetime, index: Optional[lists.Index] = None, paused: bool = False,
                 seen: Optional[Dict[str, str]] = None):
        """seen: address -> MAC, of the computers that a policy names by MAC."""
        self.active = active(cfg, now)
        self.seen = seen or {}
        self.moment = (self.active, paused, self.seen)
        self.trusted = trusted(cfg.dns) if cfg.dns.rebind_protection else None
        self.records = {r.name for r in own_records(cfg)}
        self.policies = [Policy(p, cfg.dns, p.id in self.active, paused) for p in cfg.dns.policies]
        self.default = next(p for p in self.policies if p.id == "default")
        self.index = index
        self.policy = lru_cache(4096)(self._policy)

    def _policy(self, net: str) -> Policy:
        """Policy of an address or network: the one that has its MAC, else the most specific client entry that contains it."""
        n, best, size = ipaddress.ip_network(net), self.default, -1
        mac = self.seen.get(str(n.network_address)) if n.prefixlen == n.max_prefixlen else None
        if by_mac := next((p for p in self.policies if mac in p.macs), None):
            return by_mac
        for p in self.policies:
            for c in p.nets:
                if c.version == n.version and c.prefixlen > size and n.subnet_of(c):
                    best, size = p, c.prefixlen
        return best

    def verdict(self, name: str, client: str) -> Tuple[str, str, str]:
        """(allowed|blocked, reason, policy id). Reasons: "", record, allowed, safe_search, rule,
        danger, encrypted_dns, service:<id>, list:<id>, not_allowed, pattern."""
        p, names = self.policy(client), list(suffixes(name.lower().rstrip(".")))
        allow = any(n in p.allowed for n in names)
        find = self.index.get if self.index and (p.lists or p.danger) else lambda n: []
        spared = {x for n in names if n for x in find("@" + n)}      # lists with an exception of their own for this name
        status, why = self._walk(p, names, allow, find, spared)
        if not why and p.pattern and p.pattern.search(names[0]) and not (p.safe and names[0] in safe_targets()):
            status, why = "blocked", "pattern"
        return status, why, p.id

    def _walk(self, p: Policy, names: List[str], allow: bool, find: Callable[[str], List[str]], spared: Set[str]) -> Tuple[str, str]:
        for i, n in enumerate(names):
            if n in self.records:
                return "allowed", "record"
            if n in p.danger_names:
                return "blocked", "danger"
            hit = next((x for x in (find(n) if n else []) if x not in spared and (x in p.danger or not allow and x in p.lists)), None)
            if not allow and n in p.own:
                return "blocked", p.own[n]
            if hit:
                return "blocked", f"list:{hit}"
            if not n and p.deny and not allow:
                return "blocked", "not_allowed"
            if p.safe and n in safe_hosts():         # its alias answers, unless a parent is blocked
                above = self._walk(p, names[i + 1:], allow, find, spared)
                return above if above[0] == "blocked" else ("allowed", "safe_search")
        return "allowed", "allowed" if allow else ""


@lru_cache(maxsize=1)
def safe_hosts() -> Dict[str, dict]:
    return {h: e for e in lists.data("safe_search") for h in e["hosts"]}


@lru_cache(maxsize=1)
def safe_targets() -> Set[str]:
    return {e["target"] for e in lists.data("safe_search")}


def networks(cfg: Config) -> List[str]:
    """Who may ask: private ranges and whatever is configured on the inside interfaces."""
    nets = {ipaddress.ip_network(n) for n in PRIVATE + cfg.dns.extra_clients}
    for i in cfg.by_role("lan", "opt", "vpn"):
        for a in [a for lst in i.addresses.values() for a in lst] + [v.address for v in cfg.vips_on(i.id)]:
            nets.add(ipaddress.ip_interface(a).network)
    return [str(n) for n in sorted(nets, key=lambda n: (n.version, n))]


# ---------- filters ----------
def fitting(cfg: Config, view: View) -> Tuple[List[str], List[str], int]:
    return lists.fitting({i for p in view.policies for i in p.lists | p.danger}, {i for p in view.policies for i in p.danger}, cfg.has("ids"))


def compile_filters(cfg: Config, view: View) -> Tuple[List[str], Dict[str, List[str]]]:
    """(lines of filters.conf, list index). Pure except for reading the downloaded lists."""
    pols = [p for p in view.policies if p.lists or p.danger or p.danger_names or p.deny or p.own or p.safe]
    used, _, _ = fitting(cfg, view)
    owners: Dict[str, int] = {}                      # name -> bit per list
    spared: Dict[str, int] = {}                      # the same, for the exceptions a list makes to itself
    for n, lid in enumerate(used):
        for d in lists.read(lid):
            table, d = (spared, d[1:]) if d[0] == "@" else (owners, d)
            table[d] = table.get(d, 0) | 1 << n

    @lru_cache(maxsize=None)                         # few combinations of lists, many names
    def masks(m: int) -> Tuple[int, int]:
        ids = {lid for n, lid in enumerate(used) if m >> n & 1}
        return (sum(1 << i for i, p in enumerate(pols) if ids & p.danger), sum(1 << i for i, p in enumerate(pols) if ids & p.lists))

    # name -> bit per policy
    danger: Dict[str, int] = {}
    blocks: Dict[str, int] = {}
    rules: Dict[str, int] = {}                       # the blocks that come from no list
    allows: Dict[str, int] = {}
    for d, m in owners.items():
        bad, block = masks(m)
        if bad:
            danger[d] = bad
        blocks[d] = block
    for i, p in enumerate(pols):
        for d in p.danger_names:
            danger[d] = danger.get(d, 0) | 1 << i
        for d in list(p.own) + ([""] if p.deny else []):
            blocks[d] = blocks.get(d, 0) | 1 << i
            rules[d] = rules.get(d, 0) | 1 << i
        for d in p.allowed:
            allows[d] = allows.get(d, 0) | 1 << i

    def over(table: Dict[str, int], names) -> int:
        m = 0
        for s in names if table else ():
            m |= table.get(s, 0)
        return m

    def blocked(name: str) -> int:
        m = blocks.get(name, 0)
        return danger.get(name, 0) | (m & ~over(allows, suffixes(name)) if m else 0)

    def above(name: str, stop: bool = False) -> int:
        m = 0
        for s in parents(name):
            if stop and s in view.records:           # an own record starts a zone of its own
                break
            m |= blocked(s)
        return m

    def stays(name: str) -> int:
        """Blocked although some list makes an exception for the name."""
        names = list(suffixes(name))
        bad, block = masks(over(owners, names) & ~over(spared, names))
        m = sum(1 << i for i, p in enumerate(pols) if p.danger_names.intersection(names))
        return m | bad | (block | over(rules, names)) & ~over(allows, names)

    opens = {d: (blocked(d) | above(d)) & ~stays(d) for d in spared if d not in view.records}

    zones: Dict[str, List[int]] = {}                 # name -> [block bits, allow bits]
    for d in blocks.keys() | danger.keys():
        m = blocked(d)
        # Already covered by a parent, unless an allowed name in between opens it again.
        if m and d not in view.records and m & ~(above(d, True) & ~over(allows, suffixes(d)) & ~over(opens, suffixes(d))):
            zones[d] = [m, 0]
    for d, m in allows.items():
        m &= above(d) & ~stays(d)
        if m and d not in view.records:
            zones.setdefault(d, [blocked(d), 0])[1] = m
    for d, m in opens.items():
        if m:
            zones.setdefault(d, [blocked(d), 0])[1] |= m
    safe = any(p.safe for p in pols)
    engine = {h: e["engine"] for h, e in safe_hosts().items() if safe and h not in view.records}
    for h in engine:
        zones.setdefault(h, [0, 0])[0] |= stays(h)

    engines = [e for e in lists.data("safe_search") if safe]
    tags = [f"b_{p.id}" for p in pols] + [f"s_{e['engine']}" for e in engines] + [f"a_{p.id}" for p in pols]
    block = "always_null" if cfg.dns.block_mode == "zero" else "always_nxdomain"
    out = ["server:\n"]
    if tags:
        out.append(f'define-tag: "{" ".join(tags)}"\n')

    for net, p in asking(cfg, view):
        out.append(f"access-control: {net} allow\n")
        if p not in pols:
            continue
        mine = [f"b_{p.id}"] + [f"s_{e['engine']}" for e in engines if p.safe] + [f"a_{p.id}"]
        out.append(f'access-control-tag: {net} "{" ".join(mine)}"\n')
        out.append(f"access-control-tag-action: {net} b_{p.id} {block}\n")
        out.append(f"access-control-tag-action: {net} a_{p.id} always_transparent\n")
        for e in engines if p.safe else []:
            out.append(f"access-control-tag-action: {net} s_{e['engine']} redirect\n")
            out.append(f'access-control-tag-data: {net} s_{e["engine"]} "CNAME {e["target"]}."\n')

    names: Dict[Tuple[int, int, str], str] = {}      # few combinations, many zones
    for d in sorted(zones):
        b, a = zones[d]
        key = (b, a, engine.get(d, ""))
        if key not in names:
            names[key] = " ".join([f"b_{p.id}" for i, p in enumerate(pols) if b >> i & 1] + ([f"s_{key[2]}"] if key[2] else [])
                                  + [f"a_{p.id}" for i, p in enumerate(pols) if a >> i & 1])
        out.append(f'local-zone: "{d}." {block}\nlocal-zone-tag: "{d}." "{names[key]}"\n')
    return out, {d: [lid for n, lid in enumerate(used) if m >> n & 1]
                 for d, m in [*owners.items(), *(("@" + d, m) for d, m in spared.items())]}


def asking(cfg: Config, view: View) -> List[Tuple[Any, Policy]]:
    """Every network that may ask, or a part of it with a group of its own, and its policy."""
    base = [ipaddress.ip_network(n) for n in networks(cfg)]
    nets = set(base) | {c for p in view.policies for c in p.nets
                        if any(c.version == b.version and c.subnet_of(b) for b in base)}
    nets |= {c for c in map(ipaddress.ip_network, view.seen) if any(c.version == b.version and c.subnet_of(b) for b in base)}
    out = [(n, view.policy(str(n))) for n in sorted(nets, key=lambda n: (n.version, n))]
    return out + [(l.source, next(p for p in view.policies if p.id == l.policy.id)) for l in locked_policies(cfg.dns)]


def compile_patterns(cfg: Config, view: View) -> str:
    """patterns.json, or "" when no group blocks by expression now."""
    groups = {p.id: {"patterns": p.patterns, "allowed": sorted(p.allowed | (safe_targets() if p.safe else set()))} for p in view.policies if p.pattern}
    nets = [[str(n), p.id] for n, p in asking(cfg, view)]       # the others too: a part of a network may be exempt
    return json.dumps({"groups": groups, "nets": nets, "zero": cfg.dns.block_mode == "zero"}) if groups else ""


def _ask(name: str) -> bytes:
    """unbound's answer about a TXT of this name, or b"" if there is none."""
    q = struct.pack(">6H", os.getpid() & 0xffff, 0x100, 1, 0, 0, 0)
    q += b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0" + struct.pack(">2H", 16, 1)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(1)
        try:
            s.connect(("127.0.0.1", 53))
            s.send(q)
            return s.recv(1500)
        except OSError:
            return b""


def marker(name: str = MARKER) -> str:
    """The hash unbound has loaded, or "" if it does not answer."""
    m = re.search(rb"[0-9a-f]{32}", _ask(name))
    return m.group().decode() if m else ""


def marked(name: str, value: str) -> List[str]:
    return [f'local-zone: "{name}." static', f'local-data: "{name}. 0 IN TXT {value}"']


def conf_hash(text: str) -> str:
    return text.partition(f'"{CONF_MARKER}. 0 IN TXT ')[2][:32]


# ---------- module ----------
class DnsModule:
    name = "dns"

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.cfg: Optional[Config] = None
        self.node = "a"
        self.view: Optional[View] = None
        self.blocked_names = 0
        self.force = False
        self.updating = False
        self.error = ""
        self.deaf = False                            # unbound runs without the expressions
        self.listening: Optional[Tuple[bool, ...]] = None
        self.until: Optional[float] = None           # end of the pause in force
        self.seen: Dict[str, str] = {}               # address -> MAC, of the computers that a policy names by MAC
        self.looked = 0.0
        self.told: Dict[str, float] = {}             # who passed the limit of questions, and when it was said
        self.asked, self.silent = 0.0, 0             # last look at unbound, and how many in a row had no answer

    def render(self, cfg: Config, node: str) -> List[File]:
        dns = cfg.dns
        scripted = any(p.blocked_patterns for p in dns.policies if p.enabled and p.filtering)
        ports = ["53"] + ["853"] * dns.serve_dot + ["8053"] * dns.serve_doh
        out = ["# Written by ARGOS. Changes here are lost.", "server:",
               'username: "unbound"', 'chroot: ""', 'directory: "/etc/unbound"', 'pidfile: ""', "use-syslog: no", 'logfile: ""',
               # Replies leave from the address that was asked, so virtual IPs work as they move.
               "interface-automatic: yes", f'interface-automatic-ports: "{" ".join(ports)}"', "ip-freebind: yes", "prefer-ip4: yes",
               "num-threads: 2", "msg-cache-size: 16m", "rrset-cache-size: 32m", "key-cache-size: 8m", "neg-cache-size: 2m",
               "hide-identity: yes", "hide-version: yes", "harden-glue: yes", "harden-dnssec-stripped: yes",
               "harden-below-nxdomain: yes", "aggressive-nsec: yes", "deny-any: yes", "prefetch: yes",
               # A link that fails over must not take name resolution with it.
               "serve-expired: yes", "serve-expired-ttl: 86400", "serve-expired-client-timeout: 1800", "infra-keep-probing: yes",
               f"module-config: \"{'python ' if scripted else ''}{'validator ' if dns.dnssec else ''}iterator\"",
               'root-hints: "/usr/share/dns/root.hints"', 'tls-cert-bundle: "/etc/ssl/certs/ca-certificates.crt"']
        if dns.dnssec:
            out.append('trust-anchor-file: "/usr/share/dns/root.key"')
        if dns.log_queries:
            out += ["log-replies: yes", "log-tag-queryreply: yes"]
        if dns.serve_dot or dns.serve_doh:           # the panel's certificate
            out += [f'tls-service-key: "{ETC}/tls.key"', f'tls-service-pem: "{ETC}/tls.crt"', "tls-port: 853", "https-port: 8053",
                    'http-endpoint: "/dns-query"']
        forwards = [z for z in dns.forward_zones if z.enabled]
        for z in forwards:                           # internal domains are rarely signed
            out.append(f'domain-insecure: "{z.domain}."')
        for d in sorted({s for z in forwards for s in suffixes(z.domain) if s in BUILTIN}):
            out.append(f'local-zone: "{d}." nodefault')
        if dns.rebind_protection:
            out += [f"private-address: {n}" for n in INSIDE] + [f'private-domain: "{d}."' for d in sorted(trusted(dns))]
        # Everyone outside the networks that filters.conf allows is refused, which is unbound's default.
        out += self._records(own_records(cfg))
        # Only root and unbound reach this socket. "server:" again, for what comes after.
        out += ["remote-control:", "control-enable: yes", f"control-interface: {CONTROL}", "control-use-cert: no", "server:"]
        out += [f'include: "{FILTERS}*"']            # with a wildcard, a missing file is not an error
        if scripted:
            out += ["python:", f'python-script: "{SCRIPT}"']
        https = dns.upstream_mode == "forward_https"
        if https:
            out += ["forward-zone:", 'name: "."', f"forward-addr: {DOH_AT}"]
            out.insert(2, "do-not-query-localhost: no")
        elif dns.upstream_mode != "recursive":
            tls = dns.upstream_mode == "forward_tls"
            out += ["forward-zone:", 'name: "."', f"forward-tls-upstream: {'yes' if tls else 'no'}"]
            for u in dns.upstreams:
                address, _, host = u.partition("#")
                address, _, port = address.partition("@")
                if tls:
                    out.append(f"forward-addr: {address}@{port or 853}" + (f"#{host}" if host else ""))
                else:                                # an upstream written for TLS still works without it
                    out.append(f"forward-addr: {address}@{port if port and port != '853' else 53}")
        for z in forwards:
            out += ["forward-zone:", f'name: "{z.domain}."'] + [f"forward-addr: {a}" for a in z.servers]
        out[2:2] = marked(CONF_MARKER, hashlib.sha256("\n".join(out).encode()).hexdigest()[:32])
        # Group unbound: a reload reads the file again without root.
        return [File(CONF, "\n".join(out) + "\n", 0o640, "root:unbound")] + [self._locked_file(l, dns) for l in locked_policies(dns)] + (
            [File(DOH, doh_conf(dns), 0o644)] if https else [])

    @staticmethod
    def _locked_file(l: LockedPolicy, dns: Dns) -> File:
        out = ["# Written by ARGOS. Changes here are lost.", f"port={l.port}", "no-resolv", "no-hosts", "log-facility=-",
               f"server=127.0.0.1#53@{l.source}", "dns-forward-max=1000",
               # A cached answer would leave the address out of the sets; a short life brings the client back here.
               "cache-size=0", "max-ttl=60", f"nftset=/#/4#inet#argos#{l.set4},6#inet#argos#{l.set6}"]
        return File(locked_conf(l), "\n".join(out + ["log-queries", "log-async=50"] * dns.log_queries) + "\n")

    @staticmethod
    def _records(recs: List[DnsRecord]) -> List[str]:
        alias = {r.name: r.value for r in recs if r.type == "CNAME"}
        hosts = {r.name for r in recs if r.type in ("A", "AAAA")}
        out = []
        for name in sorted({r.name for r in recs}):
            if alias.get(name) == name:              # an exception to an own wildcard: the outside answers
                out.append(f'local-zone: "{name}." always_transparent')
                continue
            target, seen = name, set()
            while target in alias and target not in seen:
                seen.add(target)
                target = alias[target]
            # unbound follows an alias to the outside only in a redirect zone, and never into its own
            # local data, so an alias of an own record is written with that record's addresses.
            outside = name in alias and target not in hosts
            wild = outside or any(r.wildcard for r in recs if r.name == name)
            # A name with only TXT, MX or SRV of its own keeps the addresses it has outside.
            out.append(f'local-zone: "{name}." {"redirect" if wild else "transparent" if target in hosts else "typetransparent"}')
            if outside:
                out.append(f'local-data: "{name}. 300 IN CNAME {target}."')
            else:
                out += [f"local-data: '{name}. 300 IN {r.type} {DnsModule._rdata(r)}'" for r in recs if r.name == target and r.type != "CNAME"]
        return out

    @staticmethod
    def _rdata(r: DnsRecord) -> str:
        if r.type == "TXT":                          # the whole line sits between single quotes
            return '"' + r.value.replace("'", "\\039") + '"'
        return {"MX": f"{r.priority} {r.value}.", "SRV": f"{r.priority} {r.weight} {r.port} {r.value}."}.get(r.type, r.value)

    def check(self, staged: Dict[str, Path]) -> List[str]:
        for path, copy in staged.items():
            if path == DOH:
                errors = tool_errors(run("dnscrypt-proxy", "-check", "-config", str(copy)), "DNS por HTTPS")
                if errors:
                    return errors
            elif path != CONF:
                errors = tool_errors(run("dnsmasq", "--test", "-C", str(copy)), "DNS")
                if errors:
                    return errors
        if CONF not in staged:
            return []
        text = Path(staged[CONF]).read_text()
        errors = []
        main = text.partition('name: "."\n')[2].partition("forward-zone:")[0]
        if main and "forward-addr:" not in main:
            errors.append("DNS: informe ao menos um servidor DNS externo ou use o modo recursivo")
        if "forward-tls-upstream: yes" in main:
            errors += [f"DNS: o servidor {a} precisa do nome TLS (ip@853#nome), sem ele a identidade não é conferida"
                       for a in re.findall(r"^forward-addr: ([^#\n]+)$", main, re.M)]
        if "python-script:" in text:
            self._script()
        # The filters on disk belong to the previous configuration; apply checks the new ones.
        return errors or self._checkconf(text, "/dev/null")

    @staticmethod
    def _script() -> None:
        lists.DIR.mkdir(parents=True, exist_ok=True)
        lists.write(SCRIPT, [Path(unbound_filter.__file__).read_text()])

    @staticmethod
    def _checkconf(text: str, filters: str) -> List[str]:
        with tempfile.NamedTemporaryFile("w", suffix=".conf") as f:
            f.write(text.replace(f'include: "{FILTERS}*"', f'include: "{filters}"'))
            f.flush()
            return tool_errors(run("unbound-checkconf", f.name), "DNS")

    def apply(self, cfg: Config, node: str, changed: List[str]) -> None:
        with self.lock:
            same = (self.view and self.cfg and cfg.dns == self.cfg.dns and networks(cfg) == networks(self.cfg)
                    and moment(cfg, self._seen(cfg)) == self.view.moment)
            self.cfg, self.node = cfg, node
            if changed or not same or not marker():
                self.view = None                     # until it loads, a retry must not take the short way
                self._load()
            self._run_doh(changed)
            self._run_locked(changed)
            self._open_locked()

    def _open_locked(self) -> None:
        """Tell the firewall about the pause. The kernel ends it by itself, even if this daemon is dead."""
        self.until = paused_until()
        if not locked_policies(self.cfg.dns):
            return
        left = int((self.until or 0) - time.time())
        script = "flush set inet argos dns_paused\n"
        if left > 0:
            script += f"add element inet argos dns_paused {{ ipv4 timeout {min(left, MAX_PAUSE_S)}s, ipv6 timeout {min(left, MAX_PAUSE_S)}s }}\n"
        r = subprocess.run(["nft", "-f", "-"], input=script, capture_output=True, text=True, timeout=60)
        if r.returncode:
            raise RuntimeError(f"DNS: a pausa não chegou ao firewall: {r.stderr.strip()[:300]}")

    def _run_doh(self, changed: List[str]) -> None:
        if not (self.cfg.dns.enabled and self.cfg.dns.upstream_mode == "forward_https"):
            run("systemctl", "stop", DOH_UNIT)
        elif DOH in changed or run("systemctl", "is-active", "--quiet", DOH_UNIT).returncode:
            r = run("systemctl", "restart", DOH_UNIT)
            if r.returncode:
                raise RuntimeError(f"DNS: o serviço de DNS por HTTPS não iniciou: {r.stderr.strip()[:300]}")

    def _run_locked(self, changed: List[str]) -> None:
        locked = {locked_unit(l): locked_conf(l) for l in locked_policies(self.cfg.dns)}
        r = run("systemctl", "list-units", "--all", "--plain", "--no-legend", "argos-locked@*")
        for unit in {line.split()[0] for line in r.stdout.splitlines() if line.strip()} - set(locked):
            run("systemctl", "stop", unit)
        for unit, path in locked.items():
            if path in changed or run("systemctl", "is-active", "--quiet", unit).returncode:
                r = run("systemctl", "restart", unit)
                if r.returncode:
                    raise RuntimeError(f"DNS: o serviço do grupo restrito não iniciou: {r.stderr.strip()[:300]}")

    def unload(self) -> None:
        with self.lock:
            run("systemctl", "stop", UNIT, DOH_UNIT, "argos-locked@*")
            FILTERS.unlink(missing_ok=True)
            INDEX.unlink(missing_ok=True)
            self.cfg = self.view = self.listening = None

    def _load(self) -> None:
        """Compile, check and load the filters for self.cfg. Does nothing if unbound already runs them."""
        cfg = self.cfg
        if not cfg.dns.enabled:
            self.view, self.blocked_names = None, 0
            run("systemctl", "stop", UNIT)
            return
        view = View(cfg, local_now(cfg), paused=paused_until() is not None, seen=self._seen(cfg))
        lines, index = compile_filters(cfg, view)
        text = self.render(cfg, self.node)[0].content
        h = hashlib.sha256(text.encode())
        for line in lines:
            h.update(line.encode())
        patterns = compile_patterns(cfg, view)
        h.update(patterns.encode())
        if (cfg.dns.serve_dot or cfg.dns.serve_doh) and (ETC / "tls.crt").exists():
            h.update((ETC / "tls.crt").read_bytes())             # a renewed certificate
        want = h.hexdigest()[:32]
        lines += [f"{line}\n" for line in marked(MARKER, want)]
        scripted = "python-script:" in text
        listen = (cfg.dns.serve_dot, cfg.dns.serve_doh, scripted)
        if marker() != want or marker(CONF_MARKER) != conf_hash(text):
            if scripted:
                self._script()
                lists.write(PATTERNS, [patterns or '{"groups": {}, "nets": [], "zero": false}'])
            new = FILTERS.with_name("new-filters")
            lists.write(new, lines)
            errors = self._checkconf(text, str(new))
            if errors:
                new.unlink()
                raise RuntimeError("; ".join(errors))
            previous = FILTERS.with_name("previous-filters")
            if FILTERS.exists():
                os.replace(shutil.copyfile(FILTERS, previous.with_suffix(".tmp")), previous)
            os.replace(new, FILTERS)
            del lines
            if not self._reload(want, conf_hash(text), listen == self.listening and not scripted):
                why = [x for x in run("journalctl", "--namespace=*", "-u", UNIT, "-n30", "-o", "cat").stdout.splitlines() if "error:" in x]
                if previous.exists():                # a bad list must not leave the network without DNS
                    os.replace(previous, FILTERS)
                    os.chmod(FILTERS, 0o644)
                    run("systemctl", "restart", UNIT)
                raise RuntimeError("DNS: o unbound não carregou a nova configuração. " + (why[-1][-300:] if why else ""))
        self.listening = listen
        self.deaf = bool(patterns) and _ask(unbound_filter.PROBE)[3:4] not in (b"\x80", b"\xa0")      # any other code is an error
        lists.write(INDEX, (f"{d}\t{','.join(index[d])}\n" for d in sorted(index)))
        self.blocked_names = sum(d[0] != "@" for d in index)
        view.index = lists.Index(INDEX)
        self.view = view

    @staticmethod
    def _reload(want: str, conf: str, same_ports: bool) -> bool:
        # Python does not start twice in one process, so expressions need a restart too.
        # New ports and the TLS key need root, which unbound gives up after it starts. A restart also
        # covers a process that died on the way.
        for verb in ("reload", "restart") if same_ports else ("restart",):
            if run("systemctl", verb, UNIT).returncode:
                continue
            end = time.monotonic() + 25
            while time.monotonic() < end:
                if marker() == want and marker(CONF_MARKER) == conf:
                    return True
                if run("systemctl", "is-active", "--quiet", UNIT).returncode:
                    break
                time.sleep(0.2)
        return False

    async def run(self, ctx: Context) -> None:
        await asyncio.gather(self._updates(ctx), self._tail(ctx), self._share(ctx), self._follow(ctx))

    async def _updates(self, ctx: Context) -> None:
        """Keep the lists fresh and unbound loaded with them."""
        dirty = True
        while True:
            try:
                force, self.force = self.force, False
                self.updating = True
                cfg = ctx.get_config()
                dns = cfg.dns
                if dns.enabled:
                    changed, errors = await asyncio.to_thread(lists.update, dns, force)
                    dirty = dirty or changed
                    for name, msg in errors:
                        ctx.store.event("warn", "dns", f"Lista de bloqueio {name}: {msg}")
                if dirty:
                    await asyncio.to_thread(self._sync, ctx)
                    dirty = False
                self.error = ""
            except Exception as e:                   # keep serving with what is loaded, try again
                log.exception("list update")
                if str(e) != self.error:
                    self.error = str(e)
                    ctx.store.event("error", "dns", f"Falha ao atualizar o filtro de DNS: {e}")
            finally:
                self.updating = False
            for _ in range(60):
                await asyncio.sleep(1)
                if self.force:
                    break

    def _alive(self, ctx: Context) -> None:
        """systemd brings back an unbound that dies, not one that hangs."""
        if not self.lock.acquire(blocking=False):    # being loaded right now
            return
        try:
            self.asked = time.monotonic()
            self.silent = 0 if self.view is None or marker() else self.silent + 1
            if self.silent == DEAF:
                self.silent = 0
                if self._works():                    # flooded, not hung: a restart would only empty its memory
                    return
                ctx.store.event("error", "dns", "O DNS parou de responder e foi reiniciado")
                run("systemctl", "kill", "-s", "KILL", UNIT)     # a hung process ignores a polite stop
                run("systemctl", "restart", UNIT)
        finally:
            self.lock.release()

    @staticmethod
    def _works() -> bool:
        """Asked by the socket that no computer of the network can fill."""
        try:
            return run("unbound-control", "-c", CONF, "status", timeout=10).returncode == 0
        except subprocess.TimeoutExpired:
            return False

    def _look(self, ctx: Context) -> None:
        """An address stays with its computer until another one answers there: a computer that sleeps keeps its group."""
        from ..metrics import neighbours
        self.looked = time.monotonic()
        rows = neighbours(ctx)
        self.seen = {**self.seen, **{n["address"]: n["mac"].lower() for n in rows if n["active"] or n["address"] not in self.seen}}
        if len(self.seen) > MAX_GIVEN:               # an IPv6 network can invent addresses forever
            self.seen = {n["address"]: n["mac"].lower() for n in rows}

    def _seen(self, cfg: Config) -> Dict[str, str]:
        wanted = macs(cfg)
        reserved = {r.address: r.mac.lower() for s in cfg.dhcp if s.enabled for r in s.reservations if r.enabled}
        return {a: m for a, m in {**reserved, **self.seen}.items() if m in wanted}

    def _sync(self, ctx: Context) -> None:
        with self.lock:
            if self.cfg is None:                     # daemon start: nothing applied yet
                self.cfg, self.node = ctx.get_config(), ctx.node
            self._load()
            self._run_locked([])
            self._open_locked()

    async def _follow(self, ctx: Context) -> None:
        """Schedules and pauses start and end on time, whoever wrote the pause. Not in _updates: a slow download would hold it."""
        said = ""
        while True:
            try:
                cfg, until = ctx.get_config(), paused_until()
                if macs(cfg) and time.monotonic() - self.looked >= SEEN_S:
                    await asyncio.to_thread(self._look, ctx)
                ctx.state["dns_paused_until"] = until
                # A daemon that was off when the pause ended must not wait for the downloads either.
                stale = self.view.moment != moment(cfg, self._seen(cfg)) if self.view else self.cfg is None
                if cfg.dns.enabled and (stale or until != self.until):
                    await asyncio.to_thread(self._sync, ctx)
                elif cfg.dns.enabled and time.monotonic() - self.asked >= ASK_S:
                    await asyncio.to_thread(self._alive, ctx)
                said, wait = "", 1
            except Exception as e:
                log.exception("schedule or pause")
                if str(e) != said:
                    ctx.store.event("error", "dns", f"Falha ao mudar o filtro de DNS: {e}")
                said, wait = str(e), 30
            await asyncio.sleep(wait)

    def pause(self, ctx: Context, minutes: int) -> Optional[float]:
        """0 resumes. Returns the end of the pause once it is in force here; the other node follows the file."""
        lists.write(PAUSE, [json.dumps({"until": time.time() + minutes * 60 if minutes else 0})], 0o600)
        try:
            self._sync(ctx)
        except Exception:
            if minutes:
                lists.write(PAUSE, [json.dumps({"until": 0})], 0o600)
            raise
        ctx.state["dns_paused_until"] = paused_until()
        return ctx.state["dns_paused_until"]

    def forget(self, domain: str) -> None:
        """Drop what unbound remembers of a domain and all under it, errors included."""
        r = run("unbound-control", "-c", CONF, "flush_zone", domain)
        if r.returncode:
            raise RuntimeError((r.stderr or r.stdout).strip()[:300] or "o DNS não respondeu")

    def router(self, engine: Any, ctx: Context) -> Any:
        from fastapi import APIRouter, Body, HTTPException, Request
        from ..auth import require_admin
        r = APIRouter()

        def change(request: Request, minutes: int) -> Dict[str, Any]:
            user, cfg = require_admin(request), ctx.get_config()
            if not cfg.dns.enabled:
                raise HTTPException(409, "o filtro de sites está desligado")
            if cfg.ha.enabled and ctx.state.get("ha_role") != "master":
                raise HTTPException(409, "faça isso no firewall principal")
            try:
                until = self.pause(ctx, minutes)
            except Exception as e:
                log.exception("pause")
                raise HTTPException(503, "Não foi possível " + ("pausar o filtro. Ele continua funcionando como antes." if minutes else
                                    "religar o filtro agora. O ARGOS vai tentar de novo sozinho.") + " Se repetir, veja Registros, Acontecimentos.") from e
            ctx.store.event("info", "audit", f"{user} pausou o filtro de sites por {minutes} min" if minutes else f"{user} retomou o filtro de sites",
                            {"user": user, "until": until})
            return {"dns_paused_until": until}

        @r.post("/pause")
        def pause(request: Request, minutes: int = Body(..., embed=True, ge=1, le=MAX_PAUSE_S // 60)):
            return change(request, minutes)

        @r.delete("/pause")
        def resume(request: Request):
            return change(request, 0)

        @r.post("/forget")
        def forget(request: Request, domain: str = Body(..., embed=True, max_length=253)):
            try:
                domain = norm_domain(domain)
            except ValueError:
                raise HTTPException(422, "domínio inválido") from None
            if not ctx.get_config().dns.enabled:
                raise HTTPException(409, "o servidor DNS está desligado")
            try:
                self.forget(domain)
            except (RuntimeError, OSError, subprocess.TimeoutExpired) as e:
                raise HTTPException(502, f"o domínio não foi limpo: {e}") from None
            ctx.store.event("info", "audit", f"{request.scope['argos_user'][0]} limpou {domain} da memória do DNS")
            return {"ok": True}

        return r

    async def _share(self, ctx: Context) -> None:
        """Keep the addresses given to locked groups on both nodes, so open sites survive a failover."""
        role, last, at = None, None, 0.0
        while True:
            try:
                cfg = ctx.get_config()
                if cfg.dns.enabled and cfg.dns.rate_limit:
                    await asyncio.to_thread(self._limited, ctx, cfg.dns.rate_limit)
                locked = locked_policies(cfg.dns) if cfg.ha.enabled else []
                before, role = role, ctx.state.get("ha_role")
                if locked and role == "master":
                    if before != "master":           # add what the other node gave out before writing over it
                        await asyncio.to_thread(self._load_given, locked, False)
                        last = None
                    given = await asyncio.to_thread(self._given, locked)
                    if given != last:
                        await asyncio.to_thread(lists.write, GIVEN, [json.dumps(given)], 0o600)
                        last = given
                elif locked and role and GIVEN.exists():
                    # The copies expire in an hour like the originals, so load them again now and then.
                    stamp = GIVEN.stat().st_mtime
                    if stamp != last or time.monotonic() - at > 600:
                        await asyncio.to_thread(self._load_given, locked, True)
                        last, at = stamp, time.monotonic()
            except Exception:
                log.exception("addresses given out")
            await asyncio.sleep(5)

    def _limited(self, ctx: Context, limit: int) -> None:
        """A server or a router that asks for many people looks like a flood: say who it is, once a day."""
        now = time.monotonic()
        for address in sorted({a for v in "46" for _, a in self._elements(f"asked{v}", missing=True)}):
            if now - self.told.get(address, -DAY_S) >= DAY_S:
                self.told[address] = now
                ctx.store.event("warn", "dns", f"{address} passou de {limit} consultas de DNS por segundo e o excesso foi ignorado. Se for um servidor ou "
                                "roteador que consulta por muita gente, inclua em Aparelhos sem limite. Se for um computador, procure vírus")
        if len(self.told) > MAX_GIVEN:
            self.told = {a: t for a, t in self.told.items() if now - t < DAY_S}

    @staticmethod
    def _elements(name: str, missing: bool = False) -> List[Tuple[int, str]]:
        """(seconds left, address) of a set of the firewall. missing: a set that is not there is empty."""
        r = run("nft", "-j", "list", "set", "inet", "argos", name)
        if r.returncode:
            if missing:
                return []
            raise RuntimeError(r.stderr.strip()[:300])
        return [(e["elem"].get("expires", 0), e["elem"]["val"]) for part in json.loads(r.stdout)["nftables"] for e in part.get("set", {}).get("elem", [])]

    @staticmethod
    def _given(locked: List[LockedPolicy]) -> Dict[str, List[str]]:
        found = [(left, n, address) for l in locked for n in (l.set4, l.set6) for left, address in DnsModule._elements(n)]
        out: Dict[str, List[str]] = {}
        for _, name, address in sorted(found, reverse=True)[:MAX_GIVEN]:
            out.setdefault(name, []).append(address)
        return {n: sorted(a) for n, a in out.items()}

    @staticmethod
    def _load_given(locked: List[LockedPolicy], replace: bool) -> None:
        if not GIVEN.exists():
            return
        given, script = json.loads(GIVEN.read_text()), []
        for name, version in [x for l in locked for x in ((l.set4, 4), (l.set6, 6))]:
            good = [a for a in map(ip, given.get(name, [])[:MAX_GIVEN]) if ipaddress.ip_address(a).version == version]
            script += [f"flush set inet argos {name}"] * replace
            script += [f"add element inet argos {name} {{ {', '.join(good)} }}"] * bool(good)
        r = subprocess.run(["nft", "-f", "-"], input="\n".join(script) + "\n", capture_output=True, text=True, timeout=60)
        if r.returncode:
            raise RuntimeError(r.stderr.strip()[:300])

    async def _tail(self, ctx: Context) -> None:
        """Query log: unbound writes to the journal, which bounds its size even if this daemon is dead."""
        while True:
            proc = await asyncio.create_subprocess_exec(
                "journalctl", "--namespace=argos-dns", "-f", "-n0", "-o", "cat",
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)
            try:
                rest = b""
                while chunk := await proc.stdout.read(65536):
                    *done, rest = (rest + chunk).split(b"\n")
                    rows = [r for r in (self.row(x.decode("utf-8", "replace")) for x in done) if r]
                    if rows:
                        ctx.store.add_dns(rows)
            except Exception:
                log.exception("query log")
            finally:
                if proc.returncode is None:
                    proc.kill()
            await asyncio.sleep(5)

    def row(self, line: str) -> Optional[Dict[str, Any]]:
        if not self.view:
            return None
        if m := REPLY.search(line):
            client, name, qtype, rcode, took, cached, size = m.groups()
            if client.startswith("127.0.1."):        # a locked group: its dnsmasq logs the real client
                return None
            ms = round(float(took) * 1000, 1)
        elif m := QUERY.search(line):
            # shortcut: a locked group's rows have no time or error, add them from the reply lines if anyone misses them.
            qtype, name, client = m.groups()
            rcode, cached, ms, size = "NOERROR", "0", None, 0
        else:
            return None
        name = name.lower().rstrip(".")
        if name in (MARKER, CONF_MARKER) or client == "127.0.0.1" and PROBED.fullmatch(name):
            return None
        status, reason, policy = self.check_domain(name, client).values()
        if self.cfg and policy in self.cfg.devices.unrecorded_policies:
            return None
        if status == "allowed":
            # unbound logs the alias it followed, not the search site that was asked.
            if name in safe_targets() and next(p for p in self.view.policies if p.id == policy).safe:
                reason = "safe_search"
            if rcode not in ("NOERROR", "NXDOMAIN"):
                status, reason = "error", rcode.lower()
            elif self._rebind(name, qtype, rcode, int(size), reason):
                status, reason = "blocked", "rebind"
            elif cached == "1":
                status = "cached"
        if self.cfg and self.cfg.dns.anonymize_clients:
            client = ""
        return {"ts": time.time(), "client": client, "name": name, "qtype": qtype, "status": status,
                "reason": reason, "policy": policy, "ms": ms}

    def _rebind(self, name: str, qtype: str, rcode: str, size: int, reason: str) -> bool:
        """unbound does not log that it dropped an inside address, but the answer is then only the question, with or without
        EDNS (11 bytes): a real "no such address" also carries the zone's SOA.
        shortcut: not seen behind an alias, or over DoT and DoH, whose answers are padded; read unbound's own word if it ever logs one."""
        return (self.view.trusted is not None and rcode == "NOERROR" and qtype in ("A", "AAAA") and reason != "record"
                and size in (len(name) + 18, len(name) + 29) and not any(s in self.view.trusted for s in suffixes(name)))

    # ---------- for the API ----------
    def check_domain(self, domain: str, client: str) -> Dict[str, str]:
        """The firewall itself (loopback) is never filtered."""
        if not self.view or ipaddress.ip_address(client).is_loopback:
            return {"status": "allowed", "reason": "", "policy": ""}
        return dict(zip(("status", "reason", "policy"), self.view.verdict(domain, client)))

    def services(self) -> List[Dict[str, str]]:
        return [{k: s[k] for k in ("id", "name", "category")} for s in lists.data("services")]

    def lists_status(self) -> List[Dict[str, Any]]:
        return [{"id": i, "entries": s["entries"], "unused": s["unused"], "updated": s["updated"], "error": s["error"]} for i, s in lists.state().items()]

    def update_lists(self) -> None:
        self.force = True

    def status(self) -> Dict[str, Any]:
        kept = {b.id for b in self.cfg.dns.blocklists} if self.cfg else set()       # one that was removed stays in the state until the next download
        warnings = [f"Lista de bloqueio com falha: {s['error']}" for i, s in lists.state().items() if s["error"] and i in kept]
        if self.view:
            _, left, room = fitting(self.cfg, self.view)
            names = {b.id: b.name for b in self.cfg.dns.blocklists}
            if left:
                warnings.append(f"Listas que não cabem na memória deste firewall e não estão valendo: {', '.join(names.get(i, i) for i in left)}. "
                                f"Com {memory_mb()} MB cabem {room} sites. Escolha listas menores ou aumente a memória.")
        return {"domains_blocked": self.blocked_names, "updating": self.updating, "paused_until": paused_until(),
                "warnings": warnings + ["As expressões de bloqueio não estão valendo: falta o pacote python3-re2 ou o unbound não as carregou."] * bool(
                    self.deaf or self.view and any(p.patterns and not p.pattern for p in self.view.policies)) + ([self.error] if self.error else [])}


module = DnsModule()
