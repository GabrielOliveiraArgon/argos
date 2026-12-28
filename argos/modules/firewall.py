"""Firewall: one nftables table, `inet argos`, rendered from the configuration.

Order inside the table: anti-lockout and system accepts, encrypted DNS block, the user's
rules (first match wins), port forwards, default drop.
"""
import asyncio
import ipaddress
import json
import logging
import os
import random
import re
import subprocess
from datetime import datetime
from itertools import product
from pathlib import Path
from typing import Any, Dict, List
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from ..contracts import RENDERED, Context, File
from .ha import ADVERTISED
from ..model import MAC, PROTOCOLS, Alias, Config, Endpoint, OneToOneNat, PortForward, Rule, Schedule, locked_policies

log = logging.getLogger("argos.firewall")
PATH = str(RENDERED / "argos.nft")
FEEDS = RENDERED / "feeds"
FED = ("country", "url", "host")                                 # aliases filled by the feeds module
LOG_GROUP = 5
FAMILIES = {4: ("ipv4", "ip"), 6: ("ipv6", "ip6")}
# In IPv6 these are extension headers: "meta l4proto" steps over them to what they carry.
EXTENSIONS = {"0", "43", "44", "51", "60"}
ACTIONS = {"allow": "accept", "drop": "drop"}
WEEK = 7 * 1440
# Bits of the connection mark: the edition of the rules that last let the connection pass. An open connection with an older
# one goes through the blocking rules again. CUT stands for a connection that a rule ended.
EDITION = CUT = 0xff000
FORWARDING = [Path("/proc/sys/net/ipv4/ip_forward"), Path("/proc/sys/net/ipv6/conf/all/forwarding")]
# How many connections the kernel follows. Its own default is 8192 with 1 GB of memory, few for an office.
TRACKED = [Path("/proc/sys/net/netfilter/nf_conntrack_buckets"), Path("/proc/sys/net/netfilter/nf_conntrack_max")]


def _doh() -> List[str]:
    """Known resolvers of DNS over HTTPS; empty when the dns module's list is missing (status() warns)."""
    try:
        from ..lists import data
        return data("encrypted_dns")["addresses"]
    except (ImportError, OSError, KeyError, ValueError):
        return []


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
    days: Dict[tuple, List[int]] = {}
    for span in s.spans():
        start, end = (int(t[:2]) * 60 + int(t[3:]) for t in span)
        for day in sorted(set(s.days)):
            at, left = (day * 1440 + start - offset) % WEEK, (end - start) % 1440 + 1      # the end minute is included
            while left:
                part = min(left, 1440 - at % 1440)
                lo = at % 1440
                # nft counts weekdays from Sunday = 0
                days.setdefault((lo * 60, (lo + part) * 60 - 1), []).append((at // 1440 + 1) % 7)
                at, left = (at + part) % WEEK, left - part
    return [f"meta day {_set(map(str, sorted(d)))} meta hour {lo}-{hi}" for (lo, hi), d in sorted(days.items())]


def _edition(n: int) -> Dict[str, str]:
    """The two chains that carry the number: known lets a checked connection pass, stamp marks one that passed."""
    return {"known": f"ct mark & {EDITION:#x} == {n << 12:#x} accept",
            "stamp": f"ct direction original ct mark & {EDITION:#x} != {n << 12:#x} ct mark set ct mark & {~EDITION & 0xffffffff:#x} | {n << 12:#x}"}


# ---------- renderer ----------

NOT_PUBLIC4 = ["0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24",
               "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/3"]
NOT_PUBLIC6 = ["::/128", "::1/128", "2001:db8::/32", "fc00::/7"]


class _Ruleset:
    def __init__(self, cfg: Config, node: str):
        self.cfg, self.node, self.fw = cfg, node, cfg.firewall
        # An id missing here belongs to a VPN whose package is not installed.
        self.device = {i.id: i.l3_device for i in cfg.all_interfaces()}
        self.wan = self.by_role("wan")
        self.auto6 = {i.id: i.l3_device for i in cfg.by_role("wan") if i.ipv6 == "auto"}
        self.inside = self.by_role("lan", "opt")
        # Not the links where ARGOS is the client: nothing enters from them without a rule.
        links = {f"vpn_{t.id}" for t in cfg.vpn.openvpn_links}
        self.near = self.inside + [i.l3_device for i in cfg.by_role("vpn") if i.id not in links]
        self.locked = {x.policy.id: x for x in locked_policies(cfg.dns)} if self.near else {}
        self.aliases = {a.id: a for a in self.fw.aliases if a.enabled}
        self.marks = {g.id: 0x100 + n for n, g in enumerate(cfg.gateways, 1) if g.enabled}
        self.classes = {c.id: n << 20 for n, c in enumerate(cfg.qos.classes, 1) if c.enabled}
        # A rule left without any of its interfaces must vanish, not match every interface.
        self.rules = [r for r in self.fw.rules if r.enabled and all(
            not ids or self.devices(ids) for ids in (r.interfaces, r.out_interfaces))]
        self.forwards = [p for p in self.fw.port_forwards if p.enabled and p.interface in self.device]
        self.pairs = [n for n in self.fw.one_to_one if n.enabled and n.interface in self.device]
        self.counters = {"r_default"}
        self.sets: List[str] = []

    def by_role(self, *roles: str) -> List[str]:
        return [i.l3_device for i in self.cfg.by_role(*roles)]

    def devices(self, ids) -> List[str]:
        return [self.device[i] for i in ids if i in self.device]

    # ----- matching -----
    @staticmethod
    def _filled(a: Alias, version: int) -> bool:
        """Fed aliases always have their sets: the values arrive later, without reloading the rules."""
        return a.kind in FED or bool(_nets(a.values, version))

    def _addresses(self, ep: Endpoint, side: str, version: int) -> List[str]:
        """Alternatives for one family. [] cannot match, [""] matches everything."""
        if not ep.addresses and not ep.address_aliases:
            return [""]
        inline = _nets(ep.addresses, version)
        terms = [_set(inline)] if inline else []
        prefix = "alias_" if version == 4 else "alias6_"
        terms += [f"@{prefix}{a}" for a in ep.address_aliases
                  if a in self.aliases and self._filled(self.aliases[a], version)]
        key = f"{FAMILIES[version][1]} {side}addr"
        if ep.invert:
            # "Everything but this list" is everything while the list is missing. The feeds module fills ready_<id>
            # together with the list, so the rule starts to count in that moment, without a reload.
            if any(a not in self.aliases for a in ep.address_aliases):
                return []
            ready = [f"meta nfproto @ready_{a}" for a in ep.address_aliases if self.aliases[a].kind in FED]
            return [" ".join(ready + [f"{key} != {t}" for t in terms])]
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
            head.append(f"iifname {_names(self.devices(r.interfaces))}")
        if r.out_interfaces and out:
            head.append(f"{out} {_names(self.devices(r.out_interfaces))}")
        # A number, because names depend on /etc/protocols.
        number = PROTOCOLS.get(r.protocol, r.protocol)
        proto = {"any": "", "tcp": "meta l4proto tcp", "udp": "meta l4proto udp", "tcp_udp": "meta l4proto { tcp, udp }",
                 "icmp": "meta l4proto { icmp, ipv6-icmp }"}.get(r.protocol, f"meta l4proto {number}")
        header = str(number) in EXTENSIONS
        addressed = any(e.addresses or e.address_aliases for e in (r.source, r.destination))
        split = r.family != "any" or addressed or r.max_conn_per_source or header
        times = _schedule(r.schedule, self.cfg.system.timezone) if r.schedule else [""]
        found = []
        for version in (4, 6) if split else (None,):
            if version and r.family not in ("any", FAMILIES[version][0]):
                continue
            family = f"meta nfproto {FAMILIES[version][0]}" if version else ""
            sides = [self._addresses(e, s, version) if version else [""]
                     for e, s in ((r.source, "s"), (r.destination, "d"))]
            for parts in product(*sides, self._portmatch(r.source, "s"), self._portmatch(r.destination, "d"), times):
                how = f"ip6 nexthdr {number}" if header and version == 6 else proto
                found.append((version, " ".join(x for x in (*head, how, family, *parts) if x)))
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
            if r.action == "allow" and r.qos_class in self.classes:
                c = self.classes[r.qos_class]
                log += "".join(f" {m} mark set {m} mark & 0xff0fffff | {c:#x}" for m in ("ct", "meta"))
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

    def recheck(self, direction: str, opened=()) -> List[str]:
        """Open connections meet the rules that block again, once for each edition of the rules. Only a rule that blocks, or a
        permission whose hours are over, ends one: taking a permission away does not.

        shortcut: only the side that opened the connection is checked, so a one-way stream towards it goes on until that side sends something.
        """
        rules = [r for r in self.rules if r.direction == direction]
        timed = [r for r in rules if r.action == "allow" and r.schedule]
        last = len(rules) if timed else max((n for n, r in enumerate(rules, 1) if r.action != "allow"), default=0)
        if not last:
            return ["accept"]
        out = ["jump known", "ct status expected accept", f"ct direction reply ct mark & {EDITION:#x} == {CUT:#x} drop",
               "ct direction reply accept", *opened]
        for r in rules[:last]:
            if r.action == "allow":
                out += [f"{expr} accept".strip() for _, expr in self.match(r)]
            elif not r.max_conn_per_source:                 # that one matches only above its limit
                log = f" {_log(r.id, r.action)}" if r.log else ""
                out += [f"{expr} counter name r_{r.id}{log} goto cut_{r.action}".strip() for _, expr in self.match(r)]
        if timed:
            out.append("ct status dnat accept")
        for r in timed:
            out += [f"{expr} goto cut_drop".strip() for _, expr in self.match(r.copy(update={"schedule": None}))]
        return out + ["accept"]

    def services(self) -> List[str]:
        out = []
        for s in self.cfg.service_inputs():
            devices = None if s.interfaces is None else self.devices(s.interfaces)
            if devices == []:
                raise ValueError("serviço sem interface definida: a porta não será aberta em todas as placas")
            where = f"iifname {_names(devices)} " if devices else ""
            # Numbers, because names such as "ospf" depend on /etc/protocols.
            what = f"{s.protocol} dport {s.port}" if s.port else f"meta l4proto {({'esp': 50, 'ospf': 89, 'igmp': 2})[s.protocol]}"
            sources = [f"{key} saddr {_set(_nets(s.sources, v))} " for v, (_, key) in FAMILIES.items()
                       if _nets(s.sources, v)] if s.sources else [""]
            out += [f"{where}{source}{what} accept" for source in sources]
        return out

    def web_devices(self) -> List[str]:
        ids = self.cfg.system.web_interfaces
        return self.devices(ids) if ids else self.by_role("lan", "sync")

    def web_ports(self) -> str:
        return _set(_ports([str(self.cfg.system.web_port), str(self.cfg.system.ssh_port)]))

    def not_public(self) -> List[str]:
        """Sources that cannot come from the internet, on the links that ask for it. The answers to what left from here pass."""
        links = [i.l3_device for i in self.cfg.by_role("wan") if i.block_private]
        return [f"iifname {_names(links)} ct state new {key} saddr {_set(nets)} counter name r_default drop"
                for key, nets in (("ip", NOT_PUBLIC4), ("ip6", NOT_PUBLIC6))] if links else []

    def input(self) -> List[str]:
        out = ['iifname "lo" accept', *self.dns_limit(), "ct state established goto recheck_input", "ct state related accept"]
        return out + self.opened() + self.user_rules("input") + self.default_drop()

    def opened(self) -> List[str]:
        """What ARGOS itself lets in, before the user's rules."""
        cfg, web = self.cfg, self.web_devices()
        out = ["icmpv6 type { nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit, "
               "mld-listener-query, mld-listener-report, mld2-listener-report } accept",
               "ct state invalid drop"]
        if web:
            out.append(f"iifname {_names(web)} tcp dport {self.web_ports()} accept")
        out += self.syn_guard()
        ping = self.near + self.by_role("sync") + (self.wan if self.fw.ping_wan else [])
        if ping:
            out += [f"iifname {_names(ping)} {p} type echo-request accept" for p in ("icmp", "icmpv6")]
        scopes = sorted(set(self.devices(s.interface for s in cfg.dhcp + cfg.dhcp_relays if s.enabled)))
        if scopes:
            out.append(f"iifname {_names(scopes)} udp sport 68 udp dport 67 accept")
        leased = [i.l3_device for i in cfg.by_role("wan") if i.mode == "dhcp"]
        if leased:
            out.append(f"iifname {_names(leased)} udp sport 67 udp dport 68 accept")
        if self.auto6:
            # The request goes to a multicast address, so the answer is not "established".
            out.append(f"iifname {_names(list(self.auto6.values()))} ip6 saddr fe80::/10 udp dport 546 accept")
        out += self.not_public()                     # after DHCP: the operator's server may have a private address
        if self.locked:
            # A question on this port opens addresses for the group, so nobody else may ask there.
            ports = "meta l4proto { tcp, udp } th dport " + _set([str(x.port) for x in self.locked.values()])
            out += [f"iifname {_names(self.near)} {ports} jump dns_ports", f"{ports} counter name r_default drop"]
        if cfg.dns.enabled and self.near:
            out.append(f"iifname {_names(self.near)} meta l4proto {{ tcp, udp }} th dport 53 accept")
        out += self.services()
        if cfg.ha.enabled:
            out += self.ha_input()
        return out

    def dns_limit(self) -> List[str]:
        """Before "established": a flood from one port is a single connection to the kernel."""
        dns = self.cfg.dns
        if not (dns.enabled and dns.rate_limit and self.near):
            return []
        self.counters.add("r_dns_limit")
        ports = ["53"] + ["853"] * dns.serve_dot + [str(x.port) for x in self.locked.values()]
        out = []
        for version, (name, key) in FAMILIES.items():
            self._declare(f"set asks{version} {{ type {name}_addr; size 65535; flags dynamic,timeout; timeout 1m; }}")
            self._declare(f"set asked{version} {{ type {name}_addr; size 1024; flags dynamic,timeout; timeout 10m; }}")   # dns tells the administrator
            free = _nets(dns.rate_limit_exempt, version)
            out.append(f"iifname {_names(self.near)} meta l4proto {{ tcp, udp }} th dport {_set(ports)} "
                       + (f"{key} saddr != {_set(free)} " if free else "")
                       + f"add @asks{version} {{ {key} saddr limit rate over {dns.rate_limit}/second burst {dns.rate_limit * 5} packets }} "
                       f"update @asked{version} {{ {key} saddr }} "
                       "counter name r_dns_limit drop")
        return out

    def ha_input(self) -> List[str]:
        cfg, peer = self.cfg, "b" if self.node == "a" else "a"
        sync = cfg.ha.sync_interface
        # keepalived announces on LAN and SYNC only, never on a WAN. Told by what it carries, the constant address of ha.py, not
        # by who sent it: a new address of the other node, still waiting for confirmation, is unknown here, and refusing it
        # makes both serve. VRRP never crosses a router: TTL 255 proves the sender is on this segment.
        near = _names(sorted(self.devices({i.id for i in cfg.by_role("lan", "opt", "sync")} | ({sync} - {None}))))
        out = [f"iifname {near} ip ttl 255 meta l4proto 112 @th,64,32 {int(ipaddress.ip_address(ADVERTISED)):#x} accept"]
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
        # These links carry less than 1500 bytes and many sites drop the ICMP that would say so.
        thin = self.by_role("vpn") + [i.l3_device for i in self.cfg.by_role("wan") if i.mode == "pppoe"]
        out = [f"{way} {_names(thin)} tcp flags & (syn | rst) == syn tcp option maxseg size set rt mtu"
               for way in ("iifname", "oifname")] if thin else []
        out += ["ct state established goto recheck_forward", "ct state related accept"]
        # Another router on the same network answers the client directly, so ARGOS sees one side and takes the rest for
        # invalid. The two could talk without it, a connection starts by a packet that meets every rule, and the blocking
        # rules still count here.
        out += [f'iifname "{d}" oifname "{d}" ct state invalid goto recheck_forward' for d in self.inside]
        out += ["ct state invalid drop"] + self.not_public() + self.syn_guard()
        if self.dns_guard():
            self.counters.add("r_encrypted_dns")
            out.append(f"iifname {_names(self.inside)} meta l4proto {{ tcp, udp }} th dport {{ 443, 853 }} jump dns_guard")
        if self.locked and self.wan:
            self.counters.add("r_not_resolved")
            out.append(f"iifname {_names(self.near)} oifname {_names(self.wan)} jump dns_lock")
        out += self.user_rules("forward")
        for p in self.forwards:
            self.counters.add(f"pf_{p.id}")
            key = FAMILIES[_net(p.target).version][1]
            log = f" {_log('pf_' + p.id, 'allow')}" if p.log else ""
            ports = f"th dport {_set(self._target_ports(p))} " if p.external_port else ""
            out.append(f"ct status dnat {key} daddr {p.target} {self._proto(p)} {ports}"
                       f"counter name pf_{p.id}{log} accept")
        return out + self.extras() + self.default_drop()

    def extras(self) -> List[str]:
        """What the extras module opens: ports asked for through UPnP and television by multicast."""
        cfg, r = self.cfg, self.cfg.routing
        asked = self.devices(r.upnp.interfaces) if cfg.has("upnp") else []
        up, down = ((self.devices([r.igmp.upstream]), self.devices(r.igmp.downstream))
                    if cfg.has("igmp") and r.igmp.upstream else ([], []))
        return ([f"iifname {_names(self.wan)} oifname {_names(asked)} ct status dnat ct mark & 0x1000000 != 0 accept"]
                if asked and self.wan else []) + (
                # Not the ranges that never leave a network: local control and device discovery.
                [f"iifname {_names(up)} oifname {_names(down)} ip daddr 224.0.0.0/4 "
                 "ip daddr != { 224.0.0.0/24, 239.255.255.250 } meta l4proto udp accept"] if up and down else [])

    # ----- DNS by client group -----
    def dns_groups(self, verdict_of) -> List[str]:
        """One verdict per client, chosen like the dns module does: the most specific entry wins, "default" is the rest.
        A group that does not filter, or is outside its schedule, is left alone."""
        dns = self.cfg.dns
        if not dns.enabled:
            return []
        policies = [p for p in dns.policies if p.enabled]
        mac = re.compile(MAC)
        entries = sorted(((_net(c), p) for p in policies for c in p.clients if not mac.match(c)), key=lambda e: -e[0].prefixlen)
        found = [(f"ether saddr {c} ", p) for p in policies for c in p.clients if mac.match(c)]
        found += [(f"{FAMILIES[n.version][1]} saddr {n} ", p) for n, p in entries]
        found += [("", p) for p in policies if p.id == "default"]
        out = []
        for who, p in found:
            verdict = verdict_of(p) if p.filtering else "return"
            if p.schedule and verdict != "return":
                out += [f"{who}{t} {verdict}" for t in _schedule(p.schedule, self.cfg.system.timezone)]
                verdict = "return"
            out.append(who + verdict)
        return out if any(not line.endswith("return") for line in out) else []

    # Every chain needs its own protocol match before a port redirect.
    REDIRECT = "meta l4proto { tcp, udp } redirect to :53"

    def dns_force(self) -> List[str]:
        return self.dns_groups(lambda p: self.REDIRECT if self.cfg.dns.force_dns or p.default_action == "deny" else "return") if self.inside else []

    def dns_guard(self) -> List[str]:
        """Sees only ports 443 and 853."""
        return self.dns_groups(lambda p: "goto dns_strict" if p.default_action == "deny" else
                               "goto dns_open" if self.cfg.dns.block_encrypted_dns else "return") if self.inside else []

    def lock_chains(self) -> List[tuple]:
        """Groups that only reach addresses the DNS gave out: [(chain, rules)]"""
        if not self.locked:
            return []

        def per_group(verdict: str) -> List[str]:
            return self.dns_groups(lambda p: verdict.format(self.locked[p.id]) if p.id in self.locked else "return")
        out = [("dns_own", per_group("meta l4proto {{ tcp, udp }} redirect to :{0.port}")),
               ("dns_ports", per_group("th dport {0.port} accept"))]
        if self.wan:
            for id_, x in self.locked.items():
                rules = []
                for v, name in ((4, x.set4), (6, x.set6)):
                    key = FAMILIES[v][1] + " daddr"
                    allowed = _nets(x.policy.allowed_addresses, v)
                    rules += [f"{key} {_set(allowed)} return"] if allowed else []
                    # Use keeps an address open; "return" leaves the user's rules in charge.
                    rules.append(f"{key} @{name} update @{name} {{ {key} }} return")
                rules.append(f"counter name r_not_resolved {_log('not_resolved', 'reject')} reject with icmpx admin-prohibited")
                out.append((f"lock_{id_}", rules))
            # The dns module puts both families here, with a timeout, while the filter is paused.
            out.append(("dns_lock", ["meta nfproto @dns_paused return"] + per_group("goto lock_{0.policy.id}")))
        return out

    @staticmethod
    def encrypted_dns(strict: bool) -> List[str]:
        end = f"counter name r_encrypted_dns {_log('encrypted_dns', 'reject')} reject with icmpx admin-prohibited"
        # QUIC would hide the site's name from every other check.
        return [f"th dport 853 {end}"] + ([f"udp dport 443 {end}"] if strict else []) + [
            f"{key} daddr {_set(_nets(_doh(), v))} {end}" for v, (_, key) in FAMILIES.items() if _nets(_doh(), v)]

    # ----- NAT -----
    @staticmethod
    def _proto(p: PortForward) -> str:
        return "meta l4proto { tcp, udp }" if p.protocol == "tcp_udp" else f"meta l4proto {PROTOCOLS.get(p.protocol, p.protocol)}"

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
        key = FAMILIES[_net(p.target).version][1]
        if not p.external_port:
            return f"dnat {key} to {p.target}"
        lo, hi = self._range(p)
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
        if web and (self.forwards or self.pairs):
            # A port forward must not capture the panel or SSH of the interface that serves them.
            out.append(f"iifname {_names(web)} fib daddr . iif type local tcp dport {self.web_ports()} accept")
        for p in self.forwards:
            version = _net(p.target).version
            family, key = FAMILIES[version]
            sources = _nets(p.source, version)
            if (p.external_address and _net(p.external_address).version != version) or (p.source and not sources):
                raise ValueError(f"redirecionamento {p.id}: origem, endereço externo e destino precisam ser da mesma família IP")
            tail = " ".join(x for x in (f"{key} saddr {_set(sources)}" if sources else "", self._proto(p),
                                        f"th dport {p.external_port}" if p.external_port else "", self._dnat(p)) if x)
            iface = cfg.iface(p.interface)
            known = [p.external_address] if p.external_address else [
                a.split("/")[0] for a in iface.addresses.get(self.node, []) + [v.address for v in cfg.vips_on(iface.id)]]
            exact = f"{key} daddr {p.external_address}" if p.external_address else "fib daddr type local"
            out.append(f'iifname "{iface.l3_device}" meta nfproto {family} {exact} {tail}')
            inside = [d for d in self.near if d != iface.l3_device]
            if p.reflection and inside:
                own = _nets(known, version)
                # Address unknown (DHCP or set by Debian): local, but not on the interface it came in by.
                where = f"{key} daddr {_set(own)}" if own else "fib daddr type local fib daddr . iif type != local"
                out.append(f"iifname {_names(inside)} meta nfproto {family} {where} {tail}")
        for n in self.pairs:
            version = self._pair(n)
            key = FAMILIES[version][1]
            devices = sorted({self.device[n.interface], *self.near})
            out.append(f"iifname {_names(devices)} {key} daddr {n.external} dnat {key} to {n.internal}")
        if self.locked:
            # Also when the question is for ARGOS itself: only the answers given on this port open addresses.
            out.append(f"iifname {_names(self.near)} meta l4proto {{ tcp, udp }} th dport 53 jump dns_own")
        if self.dns_force():
            out.append(f"iifname {_names(self.inside)} meta l4proto {{ tcp, udp }} th dport 53 fib daddr type != local jump dns_force")
        return out

    @staticmethod
    def _pair(n: OneToOneNat) -> int:
        version = _net(n.external).version
        if _net(n.internal).version != version:
            raise ValueError(f"NAT 1:1 {n.id}: os dois endereços precisam ser da mesma família IP")
        return version

    def postrouting_nat(self) -> List[str]:
        out = []
        if self.pairs or any(p.reflection for p in self.forwards):
            # Same segment: without this the server would answer the client directly.
            out += [f'iifname "{d}" oifname "{d}" ct status dnat masquerade' for d in self.inside]
        for n in self.pairs:
            key = FAMILIES[self._pair(n)][1]
            out.append(f'oifname "{self.device[n.interface]}" {key} saddr {n.internal} snat {key} to {n.external}')
        # The node's own traffic keeps its address: a backup does not hold the virtual one.
        routed = "fib saddr type != local"
        automatic = self.fw.outbound_mode == "automatic"
        if automatic:
            for i in self.cfg.by_role("wan"):
                # The virtual address, when there is one, so connections survive a node switch.
                vip = next((v.address.split("/")[0] for v in self.cfg.vips_on(i.id) if _net(v.address).version == 4), None)
                out.append(f'oifname "{i.l3_device}" meta nfproto ipv4 {routed} ' + (f"snat ip to {vip}" if vip else "masquerade"))
        for n in self.fw.outbound:
            if not n.enabled or n.interface not in self.device:
                continue
            versions = {_net(s).version for s in n.source} or {4}
            if n.to:
                to = _net(n.to).version
                if n.source and to not in versions:
                    raise ValueError(f"NAT de saída {n.id}: origem e endereço de saída precisam ser da mesma família IP")
                versions = {to}
            # Automatic mode speaks for the IPv4 of the WANs only: a VPN whose far side does not know the LAN needs its own rule.
            if automatic and self.device[n.interface] in self.wan:
                versions -= {4}
            for version in sorted(versions):
                family, key = FAMILIES[version]
                source = f"{key} saddr {_set(_nets(n.source, version))} " if n.source else ""
                out.append(f'oifname "{self.device[n.interface]}" meta nfproto {family} {routed} {source}'
                           + (f"snat {key} to {n.to}" if n.to else "masquerade"))
        # After the user's own rules. An address of another link's prefix would get no answer here. With fixed addresses
        # nobody says whose prefix the computers have: it is taken to be the one of the first link.
        six = [g for g in self.cfg.gateways if g.enabled and ":" in g.address and g.interface in self.device]
        first = min((g.tier for g in six), default=0)
        if automatic:
            out += [f'oifname "{self.device[g.interface]}" meta nfproto ipv6 {routed} masquerade'
                    for g in six if g.tier > first and g.interface not in self.auto6]
        return out + [f'oifname "{d}" ip6 saddr != fe80::/10 ip6 saddr != @pd6_{i} masquerade' for i, d in self.auto6.items()]

    # ----- gateway marks -----
    def _link_marks(self) -> List[tuple]:
        """(match for the device, mark of its first enabled gateway); by family when it has gateways of both."""
        out = []
        for i in self.cfg.by_role("wan"):
            first: Dict[int, int] = {}
            for g in self.cfg.gateways:
                if g.enabled and g.interface == i.id:
                    first.setdefault(6 if g.address == "ra" or ":" in g.address else 4, self.marks[g.id])
            out += [(f'"{i.l3_device}"' + (f" meta nfproto {FAMILIES[v][0]}" if len(first) > 1 else ""), m) for v, m in first.items()]
        return out

    # Bits of the connection mark: 0xfff the gateway, 0xf00000 the bandwidth class, 0x2000000 the link came from the default route.
    def mark_in(self) -> List[str]:
        out = [f'iifname {d} ct state new ct mark set ct mark & 0xfffff000 | {m:#x}' for d, m in self._link_marks()]
        if self.wan:
            # Packets coming in from a WAN go to the inside: the gateway tables have no route for that.
            out += [f"iifname {_names(self.wan)} ct mark & 0xf00000 != 0 meta mark set ct mark & 0xf00000",
                    f"iifname != {_names(self.wan)} ct mark & 0xf00fff != 0 meta mark set ct mark & 0xf00fff"]
        shared = self.wireguard_shared()
        if shared:
            self._declare("set wg_called { type ipv4_addr . inet_service; size 65535; flags dynamic,timeout; timeout 3s; }")
        return out + [f"iifname {d} ip daddr {vip} udp dport {_set(ports)} update @wg_called {{ ip saddr . udp sport }}"
                      for d, vip, ports in shared]

    def wireguard_shared(self) -> List[Any]:
        """(device, virtual IP, ports) of each link where a phone calls WireGuard at the virtual IP."""
        ports = [str(t.port) for t in self.cfg.vpn.wireguard if t.enabled] if self.cfg.has("wireguard") else []
        return [(f'"{i.l3_device}"', v.address.split("/")[0], ports) for i in self.cfg.by_role("wan") for v in self.cfg.vips_on(i.id)
                if ports and _net(v.address).version == 4]

    def mark_pin(self) -> List[str]:
        """A routed connection stays on the link it left by, even after the default route changes. Also when a rule had asked
        for another link that is down: the mark of that one would take the connection there, with this one's address."""
        out = [f'oifname {d} ct state new ct mark & 0xfff != {m:#x} fib saddr type != local '
               f'ct mark set ct mark & 0xfffff000 | {0x2000000 | m:#x}'
               for d, m in self._link_marks()]
        shared = self.wireguard_shared()
        if shared:
            # In a planned switch the virtual IP leaves before the tunnel does. Whoever got an answer from this firewall's own
            # address in between would keep calling it, and never reach the one that took over. Such an answer leaves by the
            # default route, whichever link was called. Three seconds, so that a site can still move to another link.
            out.append(f"oifname {_names(self.wan)} ip saddr != {_set(vip for _, vip, _ in shared)} fib saddr type local "
                       f"udp sport {_set(shared[0][2])} ip daddr . udp dport @wg_called drop")
        return out + ["jump stamp"]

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
            verdict = f"ct mark set ct mark & 0xfffff000 | {mark:#x} meta mark set {mark:#x} accept" if mark else "accept"
            out += [f"{expr} {verdict}".strip() for _, expr in self.match(r, "" if mark else "fib daddr oifname")]
        return out

    # ----- document -----
    def alias_sets(self) -> List[str]:
        """alias_<id> holds ports or IPv4, alias6_<id> the IPv6 values of the same alias."""
        out = []
        for a in self.aliases.values():
            if a.kind == "port":
                variants = [(f"alias_{a.id}", "inet_service", _ports(a.values))]
            else:
                variants = [(f"{name}_{a.id}", f"{FAMILIES[v][0]}_addr", [] if a.kind in FED else _nets(a.values, v))
                            for v, name in ((4, "alias"), (6, "alias6"))]
            for name, type_, items in variants:
                if items:
                    out.append(f"set {name} {{ type {type_}; flags interval; elements = {_set(items)}; }}")
                elif a.kind in FED:
                    out.append(f"set {name} {{ type {type_}; flags interval; auto-merge; }}")
            if a.kind in FED:
                out.append(f"set ready_{a.id} {{ type nf_proto; }}")
        # Filled live by the dns and network modules; apply() carries the content over a reload.
        for x in self.locked.values():
            out += [f"set {name} {{ type {FAMILIES[v][0]}_addr; flags dynamic,timeout; timeout 1h; size 65535; }}"
                    for v, name in ((4, x.set4), (6, x.set6))]
        if self.locked:
            out.append("set dns_paused { type nf_proto; flags timeout; timeout 1d; }")
        return out + [f"set pd6_{i} {{ type ipv6_addr; flags interval; }}" for i in self.auto6]

    @staticmethod
    def _wait_for_lists(chains: Dict[str, List[str]]) -> Dict[str, List[str]]:
        """nftables 1.1 refuses "meta nfproto @set" next to an address in one rule: each such test gets a rule of its
        own, which jumps to the rest."""
        out, extra = {}, {}
        for name, rules in chains.items():
            out[name] = []
            for rule in rules:
                ready = list(dict.fromkeys(re.findall(r"meta nfproto @ready_\w+", rule)))
                rest = re.sub(r"meta nfproto @ready_\w+ ", "", rule)
                for test in reversed(ready):
                    extra[f"wait_{len(extra)}"] = [rest]
                    rest = f"{test} jump wait_{len(extra) - 1}"
                out[name].append(rest)
        return {**extra, **out}

    def text(self) -> str:
        chains = [
            ("mark_in", "type filter hook prerouting priority mangle; policy accept;", self.mark_in()),
            ("nat_in", "type nat hook prerouting priority dstnat; policy accept;", self.prerouting_nat()),
            ("route_by_rule", "type filter hook prerouting priority dstnat + 10; policy accept;", self.route_by_rule()),
            ("input", "type filter hook input priority filter; policy drop;", self.input()),
            ("passed_input", "type filter hook input priority filter + 10; policy accept;", ["jump stamp"]),
            ("forward", "type filter hook forward priority filter; policy drop;", self.forward()),
            # Answers of ARGOS itself to a connection that came in by a WAN.
            ("mark_out", "type route hook output priority mangle; policy accept;",
             ["ct direction reply ct mark & 0xf00fff != 0 meta mark set ct mark & 0xf00fff"]),
            ("mark_pin", "type filter hook postrouting priority mangle; policy accept;", self.mark_pin()),
            ("nat_out", "type nat hook postrouting priority srcnat; policy accept;", self.postrouting_nat()),
        ]
        body = [f"counter {c} {{ }}" for c in sorted(self.counters)] + self.alias_sets() + self.sets
        inner = {name: [rule] for name, rule in _edition(1).items()}
        # A rule of its own for the mark: a packet without a connection stops there, and must still be dropped.
        cut = f"ct mark set ct mark | {CUT:#x}"
        inner.update(cut_drop=[cut, "drop"], cut_reject=[cut, "meta l4proto tcp reject with tcp reset", "reject with icmpx admin-prohibited"])
        inner.update(recheck_input=self.recheck("input", self.opened()), recheck_forward=self.recheck("forward"))
        for name, rules in self._wait_for_lists({**inner, **{name: [hook, *rules] for name, hook, rules in chains}}).items():
            body += [f"chain {name} {{", *(f"\t{r}" for r in rules), "}"]
        for name, rules in [("dns_force", self.dns_force()), ("dns_guard", self.dns_guard())] + self.lock_chains():
            if rules:
                body += [f"chain {name} {{", *(f"\t{r}" for r in rules), "}"]
        if self.dns_guard():
            for name, strict in (("dns_open", False), ("dns_strict", True)):
                body += [f"chain {name} {{", *(f"\t{r}" for r in self.encrypted_dns(strict)), "}"]
        # Declare, delete, define: one transaction, whether or not the table existed.
        return "\n".join(["#!/usr/sbin/nft -f", "# Generated by ARGOS. Changes here are lost.",
                          "table inet argos { }", "delete table inet argos", "table inet argos {",
                          *(f"\t{line}" for line in body), "}",
                          # A pattern, because a missing file is then not an error: no feed may keep the
                          # whole firewall from loading.
                          *(f'include "{FEEDS}/{a.id}.nf[t]"' for a in self.aliases.values() if a.kind in FED), ""])


# ---------- module ----------
def _nft(*args: str, text: str = "") -> subprocess.CompletedProcess:
    return subprocess.run(["nft", *args], input=text, capture_output=True, text=True, timeout=60)


def _live(name: str) -> str:
    """Command that puts the present content of a set back, "" when there is none."""
    r = _nft("-j", "list", "set", "inet", "argos", name)
    if r.returncode:
        return ""
    items = []
    for e in next((x["set"].get("elem", []) for x in json.loads(r.stdout)["nftables"] if "set" in x), []):
        left = ""
        if isinstance(e, dict) and "elem" in e:
            left, e = f" expires {max(1, e['elem'].get('expires', 0))}s", e["elem"]["val"]
        items.append((f"{e['prefix']['addr']}/{e['prefix']['len']}" if isinstance(e, dict) else e) + left)
    return f"add element inet argos {name} {_set(items)}\n" if items else ""


def _counters() -> List[Dict[str, Any]]:
    r = _nft("-j", "list", "counters", "table", "inet", "argos")
    return [] if r.returncode else [x["counter"] for x in json.loads(r.stdout)["nftables"] if "counter" in x]


def again() -> str:
    """Commands that start the next edition: every open connection is checked once more. "" without rules loaded."""
    r = _nft("list", "chain", "inet", "argos", "known")
    now = re.search(r"0x([0-9a-f]+) accept", r.stdout)
    if r.returncode or not now:
        return ""
    return _start((int(now[1], 16) >> 12) % 254 + 1)


def _start(n: int) -> str:
    return "".join(f"flush chain inet argos {name}\nadd rule inet argos {name} {rule}\n" for name, rule in _edition(n).items())


BEHIND = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10")]


def _addresses(dev: str) -> List[str]:
    """What the card has now: it may come from DHCP or PPPoE."""
    r = subprocess.run(["ip", "-j", "-4", "addr", "show", "dev", dev, "scope", "global"], capture_output=True, text=True, timeout=5)
    return [a["local"] for x in json.loads(r.stdout or "[]") for a in x.get("addr_info", []) if "local" in a]


class FirewallModule:
    name = "firewall"

    def __init__(self):
        self.before: Dict[Path, str] = {}               # forwarding switches as found, for unload()
        self.inverted: Dict[str, str] = {}              # fed aliases that rules use inverted: id -> name shown
        self.rejects: List[str] = []                    # rules that may cut connections when the nodes switch
        self.open6: List[str] = []                      # rules that open the inside to the internet over IPv6
        self.own_address: List[str] = []                # outbound NAT that leaves a virtual address unused
        self.published: List[tuple] = []                # WANs the internet is meant to reach: (name, device, virtual addresses)

    def render(self, cfg: Config, node: str) -> List[File]:
        return [File(PATH, _Ruleset(cfg, node).text())]

    def check(self, staged: Dict[str, Path]) -> List[str]:
        if PATH not in staged:
            return []
        r = _nft("-c", "-f", str(staged[PATH]))
        return [f"Regras de firewall recusadas pelo nftables: {r.stderr.strip()[:500]}"] if r.returncode else []

    def apply(self, cfg: Config, node: str, changed: List[str]) -> None:
        used = {a for r in cfg.firewall.rules if r.enabled for e in (r.source, r.destination) if e.invert for a in e.address_aliases}
        self.inverted = {a.id: a.description or a.id for a in cfg.firewall.aliases if a.enabled and a.kind in FED and a.id in used}
        # After a node switch, packets of open connections arrive before the other node's state is in use. A drop is
        # sent again by the far side; a reject ends the connection.
        wan = {i.id for i in cfg.by_role("wan")}
        self.rejects = [r.description or r.id for r in cfg.firewall.rules if cfg.ha.enabled and r.enabled
                        and r.action == "reject" and (not r.interfaces or wan & set(r.interfaces))]
        self.own_address = [n.description or n.id for n in cfg.firewall.outbound if cfg.firewall.outbound_mode == "manual"
                            and n.enabled and not n.to and n.interface in wan
                            and {_net(v.address).version for v in cfg.vips_on(n.interface)}
                            & ({_net(s).version for s in n.source} or {4})]
        asked = {n.interface for n in cfg.firewall.port_forwards + cfg.firewall.one_to_one if n.enabled}
        if any(t.enabled for k in ("wireguard", "openvpn") if cfg.has(k) for t in getattr(cfg.vpn, k)):
            asked |= wan
        self.published = [(i.description or i.id, i.l3_device, [v.address.split("/")[0] for v in cfg.vips_on(i.id)])
                          for i in cfg.by_role("wan") if i.enabled and i.id in asked]
        # Without NAT, "from anywhere" includes the internet.
        self.open6 = [r.description or r.id for r in cfg.firewall.rules if any(i.ipv6 == "auto" for i in cfg.by_role("wan"))
                      and r.enabled and r.action == "allow" and r.direction == "forward" and r.family != "ipv4"
                      and not any((r.interfaces, r.source.addresses, r.source.address_aliases,
                                   r.destination.addresses, r.destination.address_aliases))
                      and (not r.out_interfaces or set(r.out_interfaces) - wan)]
        if PATH in changed or _nft("list", "table", "inet", "argos").returncode:
            sets = [f"pd6_{i.id}" for i in cfg.by_role("wan") if i.ipv6 == "auto"]
            sets += [s for x in locked_policies(cfg.dns) for s in (x.set4, x.set6)] + ["dns_paused"]
            # Without an edition to follow, any number: open connections may carry one from before.
            kept = "".join(map(_live, sets)) + (again() or _start(random.randint(1, 254)))
            # One transaction, so the sets are never seen empty. Their content must not stop the rules from loading.
            # The counters go on from where they are.
            had = {c["name"]: c for c in _counters()}
            rules = re.sub(r"(?m)^\tcounter (\w+) \{ \}$", lambda m: f"\tcounter {m[1]} {{ packets {had[m[1]]['packets']} "
                           f"bytes {had[m[1]]['bytes']} }}" if m[1] in had else m[0], Path(PATH).read_text())
            r = _nft("-f", "-", text=rules + kept)
            if r.returncode:
                r = _nft("-f", PATH)
            if r.returncode:
                raise RuntimeError(f"nftables não carregou as regras: {r.stderr.strip()[:500]}")
        # Only after the rules are in place: nothing is routed unfiltered.
        for path in FORWARDING:
            if path.exists() and path.read_text().strip() != "1":
                self.before.setdefault(path, path.read_text())
                path.write_text("1")
        most = min(262144, os.sysconf("SC_PHYS_PAGES") * os.sysconf("SC_PAGE_SIZE") // 8192)     # at most 5% of the memory
        for path, want in zip(TRACKED, (most // 4, most)):
            try:
                if path.exists() and int(path.read_text()) < want:
                    self.before.setdefault(path, path.read_text())
                    path.write_text(str(want))
            except OSError as e:                     # the rules are in place: the office works with fewer
                log.warning("%s: %s", path.name, e)

    def unload(self) -> None:
        """Back to how the machine was found. Routing stops first, so nothing is routed unfiltered."""
        for path in list(self.before):
            path.write_text(self.before.pop(path))
        if _nft("list", "table", "inet", "argos").returncode == 0:
            r = _nft("delete", "table", "inet", "argos")
            if r.returncode:
                raise RuntimeError(f"nftables não removeu as regras: {r.stderr.strip()[:500]}")

    async def run(self, ctx: Context) -> None:
        """When a rule's hours begin or end, the open connections meet the rules again."""
        before = None
        while True:
            try:
                cfg = ctx.get_config()
                now = datetime.now(ZoneInfo(cfg.system.timezone))
                hours = {r.id: r.schedule.covers(now) for r in cfg.firewall.rules if r.enabled and r.schedule}
                if before is not None and hours != before and (text := await asyncio.to_thread(again)):
                    r = await asyncio.to_thread(_nft, "-f", "-", text=text)
                    if r.returncode:
                        raise RuntimeError(r.stderr.strip()[:300])
                before = hours
            except Exception as e:                       # before stays as it was, so the next turn tries again
                log.warning("schedules: %s", e)
            await asyncio.sleep(5)

    def counters(self) -> Dict[str, Dict[str, int]]:
        """By rule id; port forwards appear as pf_<id>, every default drop as "default"."""
        return {c["name"][2:] if c["name"].startswith("r_") else c["name"]: {"packets": c["packets"], "bytes": c["bytes"]}
                for c in _counters()}

    def status(self) -> Dict[str, Any]:
        loaded = _nft("list", "chain", "inet", "argos", "input").returncode == 0
        warnings = [] if loaded else ["As regras de firewall não estão carregadas."]
        if not _doh():
            warnings.append("A lista de servidores de DNS criptografado não foi encontrada: o DNS por HTTPS não está sendo bloqueado.")
        for i, name in list(self.inverted.items()) if loaded else []:
            if "elements" not in _nft("list", "set", "inet", "argos", f"ready_{i}").stdout:
                warnings.append(f"As regras do tipo \"todos menos {name}\" ainda não valem: a lista não foi baixada.")
        warnings += [f"A regra {name} rejeita o que chega pela internet e pode derrubar conexões na troca de firewall: "
                     "use bloquear, ou escolha só as interfaces internas." for name in self.rejects]
        warnings += [f"O NAT de saída {name} usa o IP próprio de cada firewall: as conexões caem na troca. "
                     "Informe o IP virtual do link como endereço de saída." for name in self.own_address]
        warnings += [f"A regra {name} libera também o que vem da internet por IPv6 até os computadores: escolha a interface "
                     "de entrada na regra." for name in self.open6]
        for name, dev, virtual in self.published:
            have = [a for a in map(ipaddress.ip_address, virtual + _addresses(dev)) if a.version == 4]
            if have and all(any(a in n for n in BEHIND) for a in have):
                warnings.append(f"O link {name} não tem IP público ({have[0]}): há outro roteador na frente dele, ou a operadora divide um IP "
                                "entre clientes. Para redirecionamentos e VPN receberem conexões, abra as mesmas portas no aparelho da frente "
                                "ou peça um IP público à operadora.")
        return {"loaded": loaded, "warnings": warnings}


module = FirewallModule()
