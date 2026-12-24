"""Firewall: one nftables table, `inet argos`, rendered from the configuration.

Order inside the table: anti-lockout and system accepts, encrypted DNS block, the user's
rules (first match wins), port forwards, default drop.
"""
import ipaddress
import json
import subprocess
from datetime import datetime
from itertools import product
from pathlib import Path
from typing import Any, Dict, List
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from ..contracts import RENDERED, Context, File
from ..model import Config, Endpoint, PortForward, Rule, Schedule

PATH = str(RENDERED / "argos.nft")
LOG_GROUP = 5
FAMILIES = {4: ("ipv4", "ip"), 6: ("ipv6", "ip6")}
ACTIONS = {"allow": "accept", "drop": "drop"}
WEEK = 7 * 1440
FORWARDING = [Path("/proc/sys/net/ipv4/ip_forward"), Path("/proc/sys/net/ipv6/conf/all/forwarding")]

# Used only if the maintained list (argos/data/encrypted_dns.json) cannot be read.
DOH = ["1.1.1.1", "1.0.0.1", "1.1.1.2", "1.0.0.2", "1.1.1.3", "1.0.0.3", "8.8.8.8", "8.8.4.4",
       "9.9.9.9", "149.112.112.112", "9.9.9.10", "149.112.112.10", "9.9.9.11", "149.112.112.11",
       "94.140.14.14", "94.140.15.15", "208.67.222.222", "208.67.220.220",
       "2606:4700:4700::1111", "2606:4700:4700::1001", "2001:4860:4860::8888", "2001:4860:4860::8844",
       "2620:fe::fe", "2620:fe::9"]


def _doh() -> List[str]:
    try:
        from ..lists import data
        return data("encrypted_dns")["addresses"]
    except (ImportError, OSError, KeyError, ValueError):
        return DOH


# ---------- values ----------
def _net(text: str):
    # Python accepts any text after "%" in an IPv6 address, so it must never reach the ruleset.
    if "%" in text:
        raise ValueError("endereço com zona (%) não é aceito em regras de firewall")
    return ipaddress.ip_network(text, strict=False)


def _nets(values: List[str], version: int) -> List[str]:
    """Merged networks of one family: nft refuses overlapping intervals."""
    return [str(n) for n in ipaddress.collapse_addresses(n for n in map(_net, values) if n.version == version)]


def _ports(values: List[str]) -> List[str]:
    merged: List[List[int]] = []
    for lo, hi in sorted((int(a), int(b or a)) for a, _, b in (v.partition("-") for v in values)):
        if merged and lo <= merged[-1][1] + 1:
            merged[-1][1] = max(merged[-1][1], hi)
        else:
            merged.append([lo, hi])
    return [str(lo) if lo == hi else f"{lo}-{hi}" for lo, hi in merged]


def _set(items) -> str:
    return "{ " + ", ".join(items) + " }"


def _names(devices) -> str:
    return _set(f'"{d}"' for d in devices)


def _log(id_: str, action: str) -> str:
    return f'log prefix "argos:{id_}:{action} " group {LOG_GROUP} snaplen 128'


def _schedule(s: Schedule, tz: str) -> List[str]:
    """The kernel compares weekday and hour in UTC, so local windows are converted here.

    shortcut: uses the offset of the moment it renders, re-render when a zone with DST changes offset.
    """
    try:
        offset = int(datetime.now(ZoneInfo(tz)).utcoffset().total_seconds()) // 60
    except (ZoneInfoNotFoundError, OSError):
        raise ValueError(f"fuso horário desconhecido: {tz}")
    start, end = (int(t[:2]) * 60 + int(t[3:]) for t in (s.start, s.end))
    length = (end - start) % 1440 + 1                       # the end minute is included
    days: Dict[tuple, List[int]] = {}
    for day in sorted(set(s.days)):
        at, left = (day * 1440 + start - offset) % WEEK, length
        while left:
            part = min(left, 1440 - at % 1440)
            lo = at % 1440
            # nft counts weekdays from Sunday = 0
            days.setdefault((lo * 60, (lo + part) * 60 - 1), []).append((at // 1440 + 1) % 7)
            at, left = (at + part) % WEEK, left - part
    return [f"meta day {_set(map(str, sorted(d)))} meta hour {lo}-{hi}" for (lo, hi), d in sorted(days.items())]


# ---------- renderer ----------
class _Ruleset:
    def __init__(self, cfg: Config, node: str):
        self.cfg, self.node, self.fw = cfg, node, cfg.firewall
        self.device = {i.id: i.device for i in cfg.interfaces}
        self.wan = [i.device for i in cfg.by_role("wan")]
        self.inside = [i.device for i in cfg.by_role("lan", "opt")]
        self.aliases = {a.id: a for a in self.fw.aliases if a.enabled}
        self.marks = {g.id: 0x100 + n for n, g in enumerate(cfg.gateways, 1) if g.enabled}
        self.rules = [r for r in self.fw.rules if r.enabled]
        self.forwards = [p for p in self.fw.port_forwards if p.enabled]
        self.counters = {"r_default"}
        self.sets: List[str] = []

    # ----- matching -----
    def _addresses(self, ep: Endpoint, side: str, version: int) -> List[str]:
        """Alternatives for one family. [] cannot match, [""] matches everything."""
        if not ep.addresses and not ep.address_aliases:
            return [""]
        inline = _nets(ep.addresses, version)
        terms = [_set(inline)] if inline else []
        prefix = "alias_" if version == 4 else "alias6_"
        terms += [f"@{prefix}{a}" for a in ep.address_aliases
                  if a in self.aliases and _nets(self.aliases[a].values, version)]
        key = f"{FAMILIES[version][1]} {side}addr"
        if ep.invert:
            return [" ".join(f"{key} != {t}" for t in terms)]
        return [f"{key} {t}" for t in terms]

    def _portmatch(self, ep: Endpoint, side: str) -> List[str]:
        if not ep.ports and not ep.port_aliases:
            return [""]
        terms = [_set(_ports(ep.ports))] if ep.ports else []
        terms += [f"@alias_{a}" for a in ep.port_aliases if a in self.aliases and self.aliases[a].values]
        return [f"th {side}port {t}" for t in terms]

    def match(self, r: Rule, out: str = "oifname") -> List[tuple]:
        """Every (family version or None, expression) that together are this rule."""
        head = []
        if r.interfaces:
            head.append(f"iifname {_names(self.device[i] for i in r.interfaces)}")
        if r.out_interfaces and out:
            head.append(f"{out} {_names(self.device[i] for i in r.out_interfaces)}")
        head.append({"any": "", "tcp": "meta l4proto tcp", "udp": "meta l4proto udp",
                     "tcp_udp": "meta l4proto { tcp, udp }", "icmp": "meta l4proto { icmp, ipv6-icmp }"}[r.protocol])
        addressed = any(e.addresses or e.address_aliases for e in (r.source, r.destination))
        split = r.family != "any" or addressed or r.max_conn_per_source
        times = _schedule(r.schedule, self.cfg.system.timezone) if r.schedule else [""]
        found = []
        for version in (4, 6) if split else (None,):
            if version and r.family not in ("any", FAMILIES[version][0]):
                continue
            family = f"meta nfproto {FAMILIES[version][0]}" if version else ""
            sides = [self._addresses(e, s, version) if version else [""]
                     for e, s in ((r.source, "s"), (r.destination, "d"))]
            for parts in product(*sides, self._portmatch(r.source, "s"), self._portmatch(r.destination, "d"), times):
                found.append((version, " ".join(x for x in (*head, family, *parts) if x)))
        return found

    # ----- filter chains -----
    def _declare(self, line: str) -> None:
        if line not in self.sets:
            self.sets.append(line)

    def user_rules(self, direction: str) -> List[str]:
        out = []
        for r in self.rules:
            if r.direction != direction:
                continue
            self.counters.add(f"r_{r.id}")
            count = f"counter name r_{r.id}"
            reject = "reject with tcp reset" if r.protocol == "tcp" else "reject with icmpx admin-prohibited"
            verdict = ACTIONS.get(r.action, reject)
            log = f" {_log(r.id, r.action)}" if r.log else ""
            for version, expr in self.match(r):
                if r.max_conn_per_source:
                    # Above the limit an allow rule drops; a drop or reject rule only acts above it.
                    name = f"limit{version}_{r.id}"
                    self._declare(f"set {name} {{ type {FAMILIES[version][0]}_addr; size 65535; flags dynamic; }}")
                    over = "drop" if r.action == "allow" else verdict
                    over_log = f" {_log(r.id, 'drop' if r.action == 'allow' else r.action)}" if r.log else ""
                    out.append(f"{expr} ct state new add @{name} {{ {FAMILIES[version][1]} saddr ct count over "
                               f"{r.max_conn_per_source} }} {count}{over_log} {over}")
                    if r.action != "allow":
                        continue
                out.append(f"{expr} {count}{log} {verdict}".strip())
        return out

    def web_devices(self) -> List[str]:
        ids = self.cfg.system.web_interfaces
        return [self.device[i] for i in ids] if ids else [i.device for i in self.cfg.by_role("lan", "sync")]

    def web_ports(self) -> str:
        return _set(_ports([str(self.cfg.system.web_port), str(self.cfg.system.ssh_port)]))

    def input(self) -> List[str]:
        cfg, web = self.cfg, self.web_devices()
        out = ['iifname "lo" accept', "ct state established,related accept",
               "icmpv6 type { nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit, "
               "mld-listener-query, mld-listener-report, mld2-listener-report } accept",
               "ct state invalid drop"]
        if web:
            out.append(f"iifname {_names(web)} tcp dport {self.web_ports()} accept")
        out += self.syn_guard()
        ping = [i.device for i in cfg.by_role("lan", "opt", "sync")] + (self.wan if self.fw.ping_wan else [])
        if ping:
            out += [f"iifname {_names(ping)} {p} type echo-request accept" for p in ("icmp", "icmpv6")]
        scopes = sorted({self.device[s.interface] for s in cfg.dhcp if s.enabled})
        if scopes:
            out.append(f"iifname {_names(scopes)} udp sport 68 udp dport 67 accept")
        leased = [i.device for i in cfg.by_role("wan") if i.mode == "dhcp"]
        if leased:
            out.append(f"iifname {_names(leased)} udp sport 67 udp dport 68 accept")
        if cfg.dns.enabled and self.inside:
            out.append(f"iifname {_names(self.inside)} meta l4proto {{ tcp, udp }} th dport 53 accept")
        if cfg.ha.enabled:
            out += self.ha_input()
        return out + self.user_rules("input") + self.default_drop()

    def ha_input(self) -> List[str]:
        cfg, peer = self.cfg, "b" if self.node == "a" else "a"
        sync, out = cfg.ha.sync_interface, []
        # keepalived announces on LAN and SYNC only, never on a WAN.
        for id_ in sorted({i.id for i in cfg.by_role("lan", "opt", "sync")} | ({sync} - {None})):
            known = [a.split("/")[0] for a in cfg.iface(id_).addresses.get(peer, [])]
            if id_ == sync:
                known.append(cfg.ha.nodes[peer].sync_address)
            # VRRP never crosses a router: TTL 255 proves the sender is on this segment.
            for version, near in ((4, "ip ttl 255"), (6, "ip6 hoplimit 255")):
                nets = _nets(known, version)
                if nets or not known:
                    source = f"{FAMILIES[version][1]} saddr {_set(nets)} " if nets else ""
                    out.append(f'iifname "{self.device[id_]}" {source}{near} meta l4proto 112 accept')
        address = _net(cfg.ha.nodes[peer].sync_address)
        where = f'iifname "{self.device[sync]}" ' if sync else ""
        source = f"{where}{FAMILIES[address.version][1]} saddr {address.network_address}"
        return out + [f"{source} udp dport 3780 accept", f"{source} tcp dport {cfg.system.web_port} accept"]

    def syn_guard(self) -> List[str]:
        if not (self.fw.syn_protection and self.wan):
            return []
        new = f"iifname {_names(self.wan)} ct state new"
        out = [f"{new} tcp flags & (fin | syn | rst | ack) != syn counter name r_default drop"]
        for version, (name, key) in FAMILIES.items():
            self._declare(f"set syn{version} {{ type {name}_addr; size 65535; flags dynamic,timeout; timeout 1m; }}")
            out.append(f"{new} meta l4proto tcp add @syn{version} {{ {key} saddr limit rate over 100/second "
                       "burst 200 packets } counter name r_default drop")
        return out

    def default_drop(self) -> List[str]:
        # The limit keeps a flood from filling the disk; the counter still sees every packet.
        log = [f"limit rate 1000/second burst 2000 packets {_log('default', 'drop')}"] if self.fw.log_default_drop else []
        return log + ["counter name r_default drop"]

    def forward(self) -> List[str]:
        dns = self.cfg.dns
        out = ["ct state established,related accept", "ct state invalid drop"] + self.syn_guard()
        if dns.enabled and dns.block_encrypted_dns and self.inside:
            self.counters.add("r_encrypted_dns")
            end = f"counter name r_encrypted_dns {_log('encrypted_dns', 'reject')} reject with icmpx admin-prohibited"
            source = f"iifname {_names(self.inside)} meta l4proto {{ tcp, udp }}"
            out.append(f"{source} th dport 853 {end}")
            out += [f"{source} th dport 443 {key} daddr {_set(_nets(_doh(), version))} {end}"
                    for version, (_, key) in FAMILIES.items() if _nets(_doh(), version)]
        out += self.user_rules("forward")
        for p in self.forwards:
            self.counters.add(f"pf_{p.id}")
            key = FAMILIES[_net(p.target).version][1]
            log = f" {_log('pf_' + p.id, 'allow')}" if p.log else ""
            out.append(f"ct status dnat {key} daddr {p.target} {self._proto(p)} "
                       f"th dport {_set(self._target_ports(p))} counter name pf_{p.id}{log} accept")
        return out + self.default_drop()

    # ----- NAT -----
    @staticmethod
    def _proto(p: PortForward) -> str:
        return "meta l4proto { tcp, udp }" if p.protocol == "tcp_udp" else f"meta l4proto {p.protocol}"

    @staticmethod
    def _range(p: PortForward):
        lo, _, hi = p.external_port.partition("-")
        return int(lo), int(hi or lo)

    def _target_ports(self, p: PortForward) -> List[str]:
        lo, hi = self._range(p)
        first = p.target_port or lo
        if first + hi - lo > 65535:
            raise ValueError(f"redirecionamento {p.id}: a faixa de portas de destino passa de 65535")
        return _ports([f"{first}-{first + hi - lo}"])

    def _dnat(self, p: PortForward) -> str:
        lo, hi = self._range(p)
        key = FAMILIES[_net(p.target).version][1]
        if p.target_port in (None, lo):
            return f"dnat {key} to {p.target}"
        if lo == hi:
            host = p.target if key == "ip" else f"[{p.target}]"
            return f"dnat {key} to {host}:{p.target_port}"
        # A plain range does not keep the offset between ports, a map does.
        pairs = (f"{lo + n} : {p.target} . {p.target_port + n}" for n in range(hi - lo + 1))
        return f"dnat {key} addr . port to th dport map {_set(pairs)}"

    def prerouting_nat(self) -> List[str]:
        cfg, out = self.cfg, []
        web = self.web_devices()
        if web and self.forwards:
            # A port forward must not capture the panel or SSH of the interface that serves them.
            out.append(f"iifname {_names(web)} fib daddr . iif type local tcp dport {self.web_ports()} accept")
        for p in self.forwards:
            version = _net(p.target).version
            family, key = FAMILIES[version]
            sources = _nets(p.source, version)
            if (p.external_address and _net(p.external_address).version != version) or (p.source and not sources):
                raise ValueError(f"redirecionamento {p.id}: origem, endereço externo e destino precisam ser da mesma família IP")
            tail = " ".join(x for x in (f"{key} saddr {_set(sources)}" if sources else "", self._proto(p),
                                        f"th dport {p.external_port}", self._dnat(p)) if x)
            iface = cfg.iface(p.interface)
            known = [p.external_address] if p.external_address else [
                a.split("/")[0] for a in iface.addresses.get(self.node, []) + [v.address for v in cfg.vips_on(iface.id)]]
            exact = f"{key} daddr {p.external_address}" if p.external_address else "fib daddr type local"
            out.append(f'iifname "{iface.device}" meta nfproto {family} {exact} {tail}')
            inside = [d for d in self.inside if d != iface.device]
            if p.reflection and inside:
                own = _nets(known, version)
                # Address unknown (DHCP or set by Debian): local, but not on the interface it came in by.
                where = f"{key} daddr {_set(own)}" if own else "fib daddr type local fib daddr . iif type != local"
                out.append(f"iifname {_names(inside)} meta nfproto {family} {where} {tail}")
        if cfg.dns.enabled and cfg.dns.force_dns and self.inside:
            out.append(f"iifname {_names(self.inside)} meta l4proto {{ tcp, udp }} th dport 53 fib daddr type != local redirect to :53")
        return out

    def postrouting_nat(self) -> List[str]:
        out = []
        if any(p.reflection for p in self.forwards):
            # Same segment: without this the server would answer the client directly.
            out += [f'iifname "{d}" oifname "{d}" ct status dnat masquerade' for d in self.inside]
        # The node's own traffic keeps its address: a backup does not hold the virtual one.
        routed = "fib saddr type != local"
        if self.fw.outbound_mode == "automatic":
            for i in self.cfg.by_role("wan"):
                # The virtual address, when there is one, so connections survive a node switch.
                vip = next((v.address.split("/")[0] for v in self.cfg.vips_on(i.id) if _net(v.address).version == 4), None)
                out.append(f'oifname "{i.device}" meta nfproto ipv4 {routed} ' + (f"snat ip to {vip}" if vip else "masquerade"))
            return out
        for n in self.fw.outbound:
            if not n.enabled:
                continue
            versions = {_net(s).version for s in n.source} or {4}
            if n.to:
                to = _net(n.to).version
                if n.source and to not in versions:
                    raise ValueError(f"NAT de saída {n.id}: origem e endereço de saída precisam ser da mesma família IP")
                versions = {to}
            for version in sorted(versions):
                family, key = FAMILIES[version]
                source = f"{key} saddr {_set(_nets(n.source, version))} " if n.source else ""
                out.append(f'oifname "{self.device[n.interface]}" meta nfproto {family} {routed} {source}'
                           + (f"snat {key} to {n.to}" if n.to else "masquerade"))
        return out

    # ----- gateway marks -----
    def _link_marks(self) -> List[tuple]:
        """(device, mark of the first enabled gateway on it)"""
        found = [(i.device, next((self.marks[g.id] for g in self.cfg.gateways if g.enabled and g.interface == i.id), None))
                 for i in self.cfg.by_role("wan")]
        return [(d, m) for d, m in found if m]

    def mark_in(self) -> List[str]:
        out = [f'iifname "{d}" ct state new ct mark set {m:#x}' for d, m in self._link_marks()]
        if self.wan:
            # Packets coming in from a WAN go to the inside: the gateway tables have no route for that.
            out.append(f"iifname != {_names(self.wan)} ct mark & 0xfff != 0 meta mark set ct mark & 0xfff")
        return out

    def mark_pin(self) -> List[str]:
        """A routed connection stays on the link it left by, even after the default route changes."""
        return [f'oifname "{d}" ct state new ct mark & 0xfff == 0 fib saddr type != local ct mark set {m:#x}'
                for d, m in self._link_marks()]

    def route_by_rule(self) -> List[str]:
        """Repeats the forward rules before routing, up to the last one that picks a gateway."""
        rules = [r for r in self.rules if r.direction == "forward"]
        last = max((n for n, r in enumerate(rules) if r.gateway in self.marks), default=None)
        if last is None or not self.wan:
            return []
        out = ["ct state != new accept", f"iifname {_names(self.wan)} accept",
               f"fib daddr oifname != {_names(self.wan)} accept"]
        for r in rules[:last + 1]:
            if r.max_conn_per_source and r.action != "allow":
                continue                                    # matches only above its limit
            mark = self.marks.get(r.gateway) if r.gateway else None
            verdict = f"ct mark set {mark:#x} meta mark set {mark:#x} accept" if mark else "accept"
            out += [f"{expr} {verdict}".strip() for _, expr in self.match(r, "" if mark else "fib daddr oifname")]
        return out

    # ----- document -----
    def alias_sets(self) -> List[str]:
        """alias_<id> holds ports or IPv4, alias6_<id> the IPv6 values of the same alias."""
        out = []
        for a in self.aliases.values():
            variants = [(f"alias_{a.id}", "inet_service", _ports(a.values))] if a.kind == "port" else [
                (f"alias_{a.id}", "ipv4_addr", _nets(a.values, 4)), (f"alias6_{a.id}", "ipv6_addr", _nets(a.values, 6))]
            out += [f"set {name} {{ type {type_}; flags interval; elements = {_set(items)}; }}"
                    for name, type_, items in variants if items]
        return out

    def text(self) -> str:
        chains = [
            ("mark_in", "type filter hook prerouting priority mangle; policy accept;", self.mark_in()),
            ("nat_in", "type nat hook prerouting priority dstnat; policy accept;", self.prerouting_nat()),
            ("route_by_rule", "type filter hook prerouting priority dstnat + 10; policy accept;", self.route_by_rule()),
            ("input", "type filter hook input priority filter; policy drop;", self.input()),
            ("forward", "type filter hook forward priority filter; policy drop;", self.forward()),
            # Answers of ARGOS itself to a connection that came in by a WAN.
            ("mark_out", "type route hook output priority mangle; policy accept;",
             ["ct direction reply ct mark & 0xfff != 0 meta mark set ct mark & 0xfff"]),
            ("mark_pin", "type filter hook postrouting priority mangle; policy accept;", self.mark_pin()),
            ("nat_out", "type nat hook postrouting priority srcnat; policy accept;", self.postrouting_nat()),
        ]
        body = [f"counter {c} {{ }}" for c in sorted(self.counters)] + self.alias_sets() + self.sets
        for name, hook, rules in chains:
            body += [f"chain {name} {{", f"\t{hook}", *(f"\t{r}" for r in rules), "}"]
        # Declare, delete, define: one transaction, whether or not the table existed.
        return "\n".join(["#!/usr/sbin/nft -f", "# Generated by ARGOS. Changes here are lost.",
                          "table inet argos { }", "delete table inet argos", "table inet argos {",
                          *(f"\t{line}" for line in body), "}", ""])


# ---------- module ----------
def _nft(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["nft", *args], capture_output=True, text=True, timeout=60)


class FirewallModule:
    name = "firewall"

    def render(self, cfg: Config, node: str) -> List[File]:
        return [File(PATH, _Ruleset(cfg, node).text())]

    def check(self, staged: Dict[str, Path]) -> List[str]:
        if PATH not in staged:
            return []
        r = _nft("-c", "-f", str(staged[PATH]))
        return [f"Regras de firewall recusadas pelo nftables: {r.stderr.strip()[:500]}"] if r.returncode else []

    def apply(self, cfg: Config, node: str, changed: List[str]) -> None:
        # Loading again would zero the counters, so skip it when nothing changed.
        if PATH in changed or _nft("list", "table", "inet", "argos").returncode:
            r = _nft("-f", PATH)
            if r.returncode:
                raise RuntimeError(f"nftables não carregou as regras: {r.stderr.strip()[:500]}")
        # Only after the rules are in place: nothing is routed unfiltered.
        for path in FORWARDING:
            if path.exists():
                path.write_text("1")

    async def run(self, ctx: Context) -> None:
        return

    def counters(self) -> Dict[str, Dict[str, int]]:
        """By rule id; port forwards appear as pf_<id>, every default drop as "default"."""
        r = _nft("-j", "list", "counters", "table", "inet", "argos")
        if r.returncode:
            return {}
        items = (x["counter"] for x in json.loads(r.stdout)["nftables"] if "counter" in x)
        return {c["name"][2:] if c["name"].startswith("r_") else c["name"]: {"packets": c["packets"], "bytes": c["bytes"]}
                for c in items}

    def status(self) -> Dict[str, Any]:
        loaded = _nft("list", "chain", "inet", "argos", "input").returncode == 0
        return {"loaded": loaded, "warnings": [] if loaded else ["As regras de firewall não estão carregadas."]}


module = FirewallModule()
