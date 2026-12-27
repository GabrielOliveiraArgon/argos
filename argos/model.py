"""The one ARGOS configuration document. Everything the system does derives from it.

The same document is on both HA nodes. What differs per node (addresses, VRRP
priority) is keyed by node id, "a" or "b"; the local id is in node.json.

Every string that reaches a generated file is constrained here. Renderers may
trust the shape of these values and must never accept free text except `description`,
which they must not emit (or must emit only through a quoting helper).
"""
import hashlib
import ipaddress
import json
import re
from datetime import datetime
from typing import Dict, List, Literal, NamedTuple, Optional, Tuple

# shortcut: pydantic 2 carries version 1 inside it, in Debian 13 too. Move to 2 when a base drops pydantic.v1.
from pydantic.v1 import BaseModel, Extra, Field, constr, root_validator, validator

from .unbound_filter import expression

NodeId = Literal["a", "b"]
# Optional parts, installed from the panel (argos/data/packages.json). Everything else is always there.
PackageId = Literal["wireguard", "openvpn", "ipsec", "ids", "qos", "portal", "haproxy", "mdns", "snmp", "acme",
                    "lldp", "ups", "upnp", "igmp", "frr", "radius", "nrpe", "node_exporter", "zabbix", "netflow", "doh"]
VPN_ID = r"^[a-z0-9]{1,10}\Z"                     # becomes a device name
KEY32 = r"^[A-Za-z0-9+/]{43}=\Z"                  # WireGuard keys
PEM = r"^(-----BEGIN [A-Z0-9 ]+-----\n[A-Za-z0-9+/=\n]+-----END [A-Z0-9 ]+-----\n?)+\Z"
OVPN_KEY = r"^-----BEGIN OpenVPN Static key V1-----\n[0-9a-f\n]+-----END OpenVPN Static key V1-----\n?\Z"
MAC = r"^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}\Z"
HOST = re.compile(r"^([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\Z")
ID = r"^[a-z0-9][a-z0-9_]{0,30}\Z"
IFNAME = r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,14}\Z"
URL = r"^https?://[^\s'\"\\]+\Z"
DOMAIN = re.compile(r"^(\*\.)?([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)*[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\Z")
PORTS = re.compile(r"^[0-9]{1,5}(-[0-9]{1,5})?\Z")
ADDRESS = re.compile(r"^([0-9.]+|(?=[^:]*:)[0-9A-Fa-f.:]+)(/[0-9.]+)?\Z")     # "abc.de" is a name


def norm_domain(v: str) -> str:
    v = v.strip().lower().rstrip(".")
    try:
        v = v.encode("idna").decode() if not v.isascii() else v
    except UnicodeError:
        raise ValueError("invalid domain")
    if len(v) > 253 or not DOMAIN.match(v):
        raise ValueError(f"invalid domain: {v[:80]!r}")
    return v


def _plain(v) -> str:
    """ipaddress accepts ANY text after "%" (IPv6 scope), newlines included: refuse it here.
    Every address in this file must pass through ip(), ip4(), ip_if() or norm_net()."""
    v = str(v).strip()
    if not ADDRESS.match(v):
        raise ValueError(f"invalid address: {v[:60]!r}")
    return v


def ip(v) -> str:
    return str(ipaddress.ip_address(_plain(v)))


def ip4(v) -> str:
    return str(ipaddress.IPv4Address(_plain(v)))


def ip6(v) -> str:
    return str(ipaddress.IPv6Address(_plain(v)))


def ip_if(v) -> str:
    return str(ipaddress.ip_interface(_plain(v)))


def norm_net(v: str) -> str:
    """Address or network, v4 or v6, in canonical form."""
    net = ipaddress.ip_network(_plain(v), strict=False)
    return str(net.network_address) if net.prefixlen == net.max_prefixlen else str(net)


def norm_host(v: str) -> str:
    """Address or host name."""
    v = str(v).strip()
    if ADDRESS.match(v):
        return ip(v)
    if len(v) > 253 or not HOST.match(v):
        raise ValueError(f"invalid host: {v[:60]!r}")
    return v.lower()


def norm_port(v: str) -> str:
    v = str(v).strip()
    if not PORTS.match(v):
        raise ValueError(f"invalid port: {v[:20]!r}")
    lo, _, hi = v.partition("-")
    lo, hi = int(lo), int(hi or lo)
    if not 1 <= lo <= hi <= 65535:
        raise ValueError(f"invalid port: {v}")
    return str(lo) if lo == hi else f"{lo}-{hi}"


# IP protocols a rule can name besides tcp, udp and icmp. Any other goes by its number.
PROTOCOLS = {"igmp": 2, "gre": 47, "esp": 50, "ah": 51, "ospf": 89, "vrrp": 112, "sctp": 132}


def norm_protocol(v: str) -> str:
    """A name, or a number from 0 to 255. "icmp" is both versions; the numbers 1 and 58 are one each."""
    v = str(v).strip().lower()
    if v in ("any", "tcp", "udp", "tcp_udp", "icmp", *PROTOCOLS):
        return v
    if not re.match(r"^[0-9]{1,3}\Z", v) or int(v) > 255:
        raise ValueError(f"invalid protocol: {v[:20]!r}")
    return {"6": "tcp", "17": "udp", **{str(n): name for name, n in PROTOCOLS.items()}}.get(str(int(v)), str(int(v)))


def norm_country(v: str) -> str:
    if not re.match(r"^[A-Za-z]{2}\Z", v):
        raise ValueError(f"invalid country code: {v[:10]!r}")
    return v.upper()


def norm_url(v: str) -> str:
    if len(v) > 500 or not re.match(URL, v):
        raise ValueError("invalid URL")
    return v


class M(BaseModel):
    class Config:
        extra = Extra.forbid
        validate_assignment = True


def one_line(v: str) -> str:
    if any(not c.isprintable() for c in v):
        raise ValueError("control characters are not allowed")
    return v


class Item(M):
    id: str = Field(..., regex=ID)
    enabled: bool = True
    description: str = Field("", max_length=200)

    _desc = validator("description", allow_reuse=True)(one_line)


# ---------- network ----------
class Interface(Item):
    device: str = Field(..., regex=IFNAME)           # eth0, or eth0.20 for a VLAN
    role: Literal["lan", "wan", "sync", "opt", "vpn"]   # vpn: only made by Config.all_interfaces()
    kind: Literal["port", "bridge", "bond"] = "port"
    members: List[str] = []                          # devices, for a bridge or bond
    # unmanaged: keep whatever Debian configured. static: ARGOS owns the addresses.
    # dhcp: ARGOS runs the DHCP client on it (WAN links).
    mode: Literal["unmanaged", "static", "dhcp", "pppoe"] = "unmanaged"
    pppoe_user: str = Field("", max_length=128, regex=r"^[A-Za-z0-9@._+-]*\Z")
    pppoe_password: str = Field("", max_length=128, regex=r"^[!#-\[\]-~]*\Z", secret=True)   # printable, no space " or backslash
    ipv6_ra: bool = False                            # announce its IPv6 prefix and the DNS to clients
    ipv6: Literal["none", "auto"] = "none"           # WAN. auto: address by RA or DHCPv6, and ask for a prefix for the inside
    ipv6_from: Optional[str] = None                  # LAN or OPT: take a /64 of the prefix this WAN receives
    ipv6_subnet: int = Field(0, ge=0, le=255)        # which /64 of it
    addresses: Dict[NodeId, List[str]] = {}          # node -> ["192.168.0.2/24"], static only
    vlan_parent: Optional[str] = Field(None, regex=IFNAME)
    vlan_id: Optional[int] = Field(None, ge=1, le=4094)
    mtu: Optional[int] = Field(None, ge=1280, le=9216)
    block_private: bool = False                      # WAN: refuse new connections that claim a private or reserved source
    mac_address: Dict[NodeId, str] = {}              # node -> MAC to use instead of the card's own; never the same on both
    bond_mode: Literal["active-backup", "802.3ad", "balance-xor"] = "active-backup"   # the last two need the switch set up for it

    @validator("mac_address")
    def _mac(cls, v):
        for x in v.values():
            if not re.match(MAC, x) or int(x[:2], 16) & 1 or not int(x.replace(":", ""), 16):
                raise ValueError("invalid MAC")
        v = {n: x.lower() for n, x in v.items()}
        if len(set(v.values())) != len(v):
            raise ValueError("the two firewalls cannot use the same MAC address")
        return v

    @validator("addresses")
    def _addr(cls, v):
        return {n: [ip_if(a) for a in lst] for n, lst in v.items()}

    @root_validator(skip_on_failure=True)
    def _vlan(cls, v):
        if (v.get("vlan_parent") is None) != (v.get("vlan_id") is None):
            raise ValueError("vlan_parent and vlan_id go together")
        if v["mode"] == "pppoe" and (not v["pppoe_user"] or len(v["id"]) > 11):
            raise ValueError("pppoe needs a user and an id of up to 11 characters")
        if (v["kind"] == "port") != (not v["members"]):
            raise ValueError("members are for bridge and bond, which need at least one")
        if v["bond_mode"] != "active-backup" and v["kind"] != "bond":
            raise ValueError("bond_mode is for bonds")
        if v["mac_address"] and v["vlan_parent"]:
            raise ValueError("a VLAN uses the MAC address of its card")
        return v

    @validator("members", each_item=True)
    def _m(cls, v):
        if not re.match(IFNAME, v):
            raise ValueError("invalid device")
        return v

    @property
    def l3_device(self) -> str:
        """The device that carries IP: use this in rules, routes and probes, never `device`."""
        return f"ppp_{self.id}" if self.mode == "pppoe" else self.device


class Gateway(Item):
    interface: str = Field(..., regex=ID)
    address: str                                     # next hop, or "dhcp": from the lease or the PPPoE session, or "ra": IPv6, from the router's announcement
    monitor: str                                     # address to ping through this link
    interval_s: float = Field(1.0, ge=0.5, le=60)
    loss_down_pct: int = Field(40, ge=5, le=100)     # over the last 10 probes
    latency_down_ms: int = Field(800, ge=10, le=10000)
    tier: int = Field(1, ge=1, le=5)                 # lowest tier that is up carries traffic
    weight: int = Field(1, ge=1, le=100)             # share between gateways of the same tier
    take_back: bool = False                          # when traffic returns to it, end what is still open on the link that stood in

    @validator("address", "monitor")
    def _ip(cls, v, field):
        return v if v in ("dhcp", "ra") and field.name == "address" else ip(v)

    @root_validator(skip_on_failure=True)
    def _family(cls, v):
        if v["address"] == "ra" and ":" not in v["monitor"]:
            raise ValueError("an IPv6 gateway needs an IPv6 address to monitor")
        return v


class StaticRoute(Item):
    network: str
    via: str
    _n = validator("network", allow_reuse=True)(norm_net)

    @validator("via")
    def _via(cls, v):
        return ip(v)


# ---------- firewall ----------
class Alias(Item):
    # country: ISO codes. url: address lists fetched by the feeds module. host: names it keeps resolving, addresses
    # may be mixed in. The three match as addresses.
    kind: Literal["address", "port", "country", "url", "host"]
    values: List[str] = Field([], max_items=20000)
    update_hours: int = Field(24, ge=1, le=720)      # url and country

    @root_validator(skip_on_failure=True)
    def _values(cls, v):
        f = {"address": norm_net, "port": norm_port, "country": norm_country, "url": norm_url,
             "host": lambda x: norm_net(x) if ADDRESS.match(str(x).strip()) else norm_domain(x)}[v["kind"]]
        v["values"] = sorted({f(x) for x in v["values"]})
        if v["kind"] == "host" and (len(v["values"]) > 500 or any(x.startswith("*.") for x in v["values"])):
            raise ValueError("up to 500 names, and no wildcards")
        return v


class Endpoint(M):
    """Match on addresses and ports. Empty means any. Aliases are referenced by id."""
    addresses: List[str] = []
    address_aliases: List[str] = []
    ports: List[str] = []
    port_aliases: List[str] = []
    invert: bool = False                             # applies to the addresses only

    @validator("addresses", each_item=True)
    def _a(cls, v):
        return norm_net(v)

    @validator("ports", each_item=True, pre=True)
    def _p(cls, v):
        return norm_port(v)


class Schedule(M):
    days: List[int] = Field([0, 1, 2, 3, 4, 5, 6], min_items=1)   # 0 = Monday
    start: str = Field("00:00", regex=r"^([01]\d|2[0-3]):[0-5]\d\Z")
    end: str = Field("23:59", regex=r"^([01]\d|2[0-3]):[0-5]\d\Z")  # end < start crosses midnight
    also: List[constr(regex=r"^([01]\d|2[0-3]):[0-5]\d-([01]\d|2[0-3]):[0-5]\d\Z")] = Field([], max_items=8)   # more periods, same days

    def spans(self) -> List[Tuple[str, str]]:
        return [(self.start, self.end), *(tuple(s.split("-")) for s in self.also)]

    def covers(self, now: datetime) -> bool:
        t, day = now.strftime("%H:%M"), now.weekday()
        return any(day in self.days and a <= t <= b if a <= b else
                   (day in self.days and t >= a) or ((day - 1) % 7 in self.days and t <= b) for a, b in self.spans())

    @validator("days", each_item=True)
    def _d(cls, v):
        if not 0 <= v <= 6:
            raise ValueError("day must be 0..6")
        return v


class Rule(Item):
    """First match wins, in list order. No match on forward/input: drop."""
    action: Literal["allow", "drop", "reject"]
    direction: Literal["forward", "input"] = "forward"   # input: traffic to ARGOS itself
    interfaces: List[str] = []                       # ingress interface ids, empty = any
    out_interfaces: List[str] = []                   # forward only
    family: Literal["any", "ipv4", "ipv6"] = "any"
    protocol: str = "any"                            # any, tcp, udp, tcp_udp, icmp, a name in PROTOCOLS or a number
    source: Endpoint = Endpoint()
    destination: Endpoint = Endpoint()
    gateway: Optional[str] = None                    # policy routing: pin to a gateway id
    schedule: Optional[Schedule] = None
    log: bool = False
    qos_class: Optional[str] = None                  # id in cfg.qos.classes
    max_conn_per_source: Optional[int] = Field(None, ge=1, le=1000000)
    _pr = validator("protocol", allow_reuse=True, pre=True)(norm_protocol)

    @root_validator(skip_on_failure=True)
    def _ports(cls, v):
        has = any(v[e].ports or v[e].port_aliases for e in ("source", "destination"))
        if has and v["protocol"] not in ("tcp", "udp", "tcp_udp", "sctp"):
            raise ValueError("ports need protocol tcp, udp, tcp_udp or sctp")
        if v["direction"] == "input" and (v["out_interfaces"] or v["gateway"]):
            raise ValueError("out_interfaces and gateway are for forward rules")
        return v


class PortForward(Item):
    interface: str = Field(..., regex=ID)
    # gre and esp: a VPN server inside. ah signs the addresses, so it does not survive a redirect.
    protocol: Literal["tcp", "udp", "tcp_udp", "gre", "esp"] = "tcp"
    external_address: Optional[str] = None           # None: any address of the interface
    external_port: Optional[str] = None              # required for tcp and udp; gre and esp have no ports
    target: str
    target_port: Optional[int] = Field(None, ge=1, le=65535)  # None: keep. Range start if a range.
    source: List[str] = []
    reflection: bool = True                          # reachable from inside by the external address
    log: bool = False

    @validator("external_port", pre=True)
    def _p(cls, v):
        return v if v is None else norm_port(v)

    @root_validator(skip_on_failure=True)
    def _ports(cls, v):
        if v["protocol"] in ("gre", "esp"):
            if v["external_port"] or v["target_port"]:
                raise ValueError("gre and esp have no ports")
        elif not v["external_port"]:
            raise ValueError("a tcp or udp redirect needs external_port")
        return v

    @validator("external_address", "target")
    def _ip(cls, v):
        return v if v is None else ip(v)

    @validator("source", each_item=True)
    def _s(cls, v):
        return norm_net(v)


class OutboundNat(Item):
    interface: str = Field(..., regex=ID)
    source: List[str] = []
    to: Optional[str] = None                         # None: masquerade; or a fixed (virtual) address

    @validator("source", each_item=True)
    def _s(cls, v):
        return norm_net(v)

    @validator("to")
    def _t(cls, v):
        return v if v is None else ip(v)


class OneToOneNat(Item):
    interface: str = Field(..., regex=ID)
    external: str
    internal: str

    @validator("external", "internal")
    def _ip(cls, v):
        return ip(v)


class Firewall(M):
    one_to_one: List[OneToOneNat] = []
    aliases: List[Alias] = []
    rules: List[Rule] = []
    port_forwards: List[PortForward] = []
    outbound_mode: Literal["automatic", "manual"] = "automatic"   # automatic: ARGOS does the WANs; `outbound` still counts elsewhere (VPN links)
    outbound: List[OutboundNat] = []
    log_default_drop: bool = True
    ping_wan: bool = False
    syn_protection: bool = True


# ---------- DNS ----------
def name_pattern(v: str) -> str:
    """An expression to look for in site names. One that every name has would close the whole internet."""
    if not re.match(r"^[!-~]{1,200}\Z", v):
        raise ValueError("invalid expression")
    try:
        found = expression([v])
    except ImportError:                              # not installed yet: only the outline is checked
        found = re.compile(v)
    except Exception:
        raise ValueError("invalid expression")
    if any(found.search(x) for x in ("", "gov.br")):
        raise ValueError("this expression matches every name")
    return v


class Blocklist(Item):
    url: str = Field(..., max_length=500, regex=URL)
    name: str = Field(..., max_length=80)           # free text: never emit
    beats_allowed: bool = False                      # scam and malware lists: block even what a group allows
    allows: bool = False                             # a list of sites to let through, unless a group blocks one by hand
    _name = validator("name", allow_reuse=True)(one_line)

    @root_validator(skip_on_failure=True)
    def _k(cls, v):
        if v["allows"] and v["beats_allowed"]:
            raise ValueError("a list either allows or blocks")
        return v


class DnsRecord(Item):
    name: str
    type: Literal["A", "AAAA", "CNAME", "TXT", "MX", "SRV"] = "A"
    value: str                                       # MX and SRV: the server's name. TXT: printable ASCII without " or backslash
    wildcard: bool = False                           # also every subdomain
    priority: int = Field(10, ge=0, le=65535)        # MX and SRV
    weight: int = Field(0, ge=0, le=65535)           # SRV
    port: Optional[int] = Field(None, ge=1, le=65535)    # SRV

    @root_validator(skip_on_failure=True)
    def _v(cls, v):
        v["name"] = norm_domain(v["name"])
        if v["name"].startswith("*."):
            raise ValueError("wildcards are not allowed here")
        if (v["type"] == "SRV") != (v["port"] is not None):
            raise ValueError("an SRV record needs a port, and only it has one")
        if v["type"] in ("CNAME", "MX", "SRV"):
            v["value"] = norm_domain(v["value"])
            if v["value"].startswith("*."):
                raise ValueError("wildcards are not allowed here")
        elif v["type"] == "TXT":
            if not re.match(r"^[ !#-\[\]-~]{1,255}\Z", v["value"]):
                raise ValueError("invalid text record")
        else:
            v["value"] = (ip4 if v["type"] == "A" else ip6)(v["value"])
        return v


class DnsPolicy(Item):
    """Filtering for a group of clients. The policy with id "default" covers everyone else."""
    name: str = Field(..., max_length=60)           # free text: never emit
    _name = validator("name", allow_reuse=True)(one_line)
    clients: List[str] = []                          # MACs, addresses or networks; a MAC wins, then the most specific
    filtering: bool = True
    blocklists: List[str] = []                       # Blocklist ids
    blocked_domains: List[str] = Field([], max_items=50000)   # a domain covers its subdomains
    allowed_domains: List[str] = Field([], max_items=50000)   # beats every block but the danger ones
    blocked_patterns: List[str] = Field([], max_items=200)    # RE2 expressions, looked for in the whole name; allowed_domains beats them
    default_action: Literal["allow", "deny"] = "allow"        # deny: only allowed_domains open (restricted mode)
    only_resolved: bool = True                       # with deny: refuse internet addresses the DNS did not give out
    allowed_addresses: List[str] = Field([], max_items=5000)  # with only_resolved: services reached without a name
    blocked_services: List[str] = []                 # ids from argos/data/services.json
    safe_search: bool = False
    schedule: Optional[Schedule] = None              # filter only in this period; None: always

    @validator("clients", each_item=True)
    def _m(cls, v):
        return v.lower() if re.match(MAC, v) else norm_net(v)

    @validator("allowed_addresses", each_item=True)
    def _c(cls, v):
        return norm_net(v)

    _p = validator("blocked_patterns", each_item=True, allow_reuse=True)(name_pattern)

    @validator("blocked_domains", "allowed_domains", each_item=True)
    def _d(cls, v):
        return norm_domain(v[2:] if v.startswith("*.") else v)


class ForwardZone(Item):
    """Ask specific servers for one domain (an internal domain, or reverse names)."""
    domain: str
    servers: List[str] = Field(..., min_items=1)
    _dom = validator("domain", allow_reuse=True)(norm_domain)

    @validator("servers", each_item=True)
    def _s(cls, v):
        return ip(v)


class Dns(M):
    forward_zones: List[ForwardZone] = []
    extra_clients: List[str] = []                    # networks allowed to ask besides lan, opt and vpn
    serve_dot: bool = False                          # encrypted DNS for clients: 853 and https://<name>/dns-query on 8053
    serve_doh: bool = False
    anonymize_clients: bool = False                  # the query log keeps no client address
    enabled: bool = True
    upstream_mode: Literal["recursive", "forward", "forward_tls", "forward_https"] = "forward_tls"    # https: package doh
    upstreams: List[str] = ["1.1.1.1@853#cloudflare-dns.com", "9.9.9.9@853#dns.quad9.net"]
    dnssec: bool = True
    block_mode: Literal["nxdomain", "zero"] = "nxdomain"
    force_dns: bool = True                           # redirect LAN port 53 to ARGOS
    block_encrypted_dns: bool = True                 # drop DoT and known DoH resolvers from the LAN
    blocklists: List[Blocklist] = []
    danger_domains: List[str] = Field([], max_items=50000)    # beats allowed_domains in every group that filters
    policies: List[DnsPolicy] = [DnsPolicy(id="default", name="Todos")]
    records: List[DnsRecord] = []
    log_queries: bool = True
    rebind_protection: bool = True                   # drop inside addresses from the answers of outside servers
    rebind_exceptions: List[str] = Field([], max_items=1000)  # domains that may give them, besides the ones Dns.may_be_inside() adds
    list_update_hours: int = Field(24, ge=1, le=720)
    # Questions per second from one address, the rest is dropped; 0: no limit. High enough for a server that asks for a whole office,
    # which would look like a slow internet if it were cut; low enough to hold a machine that floods.
    rate_limit: int = Field(1000, ge=0, le=100000)
    rate_limit_exempt: List[str] = Field([], max_items=200)   # servers that ask for many people

    @validator("rate_limit_exempt", each_item=True)
    def _re(cls, v):
        return norm_net(v)

    def may_be_inside(self) -> List[str]:
        """Domains whose answers may be inside addresses: the exceptions, and names the office itself trusted."""
        return sorted({*self.rebind_exceptions, *(z.domain for z in self.forward_zones if z.enabled),
                       *(d for p in self.policies if p.enabled for d in p.allowed_domains)})

    @validator("danger_domains", "rebind_exceptions", each_item=True)
    def _dd(cls, v):
        return norm_domain(v[2:] if v.startswith("*.") else v)

    @validator("extra_clients", each_item=True)
    def _x(cls, v):
        return norm_net(v)

    @validator("upstreams", each_item=True)
    def _u(cls, v):
        m = re.match(r"^([0-9a-fA-F.:]+)(?:@(\d{1,5}))?(?:#([A-Za-z0-9.-]{1,253})(/[A-Za-z0-9._~/-]{0,200})?)?\Z", v.strip())
        if not m:
            raise ValueError("use ip, ip@port or ip@port#tls-name")
        ip(m.group(1))
        if m.group(2):
            norm_port(m.group(2))
        return v.strip()


# ---------- DHCP ----------
class DhcpReservation(Item):
    mac: str = Field(..., regex=MAC)
    address: str
    hostname: str = Field("", regex=r"^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)?\Z")

    @validator("address")
    def _a(cls, v):
        return ip4(v)


class DhcpOption(M):
    code: int = Field(..., ge=2, le=254)
    kind: Literal["text", "ip", "number"] = "text"   # ip: one or more, separated by commas
    value: str = Field(..., max_length=255)
    size: Optional[Literal[8, 16, 32]] = None        # bits of a number; None: dnsmasq chooses by the value

    @root_validator(skip_on_failure=True)
    def _v(cls, v):
        if v["code"] in (3, 6, 12, 15, 28, *range(50, 60), 61, 81, 82):
            raise ValueError(f"DHCP option {v['code']} is set by ARGOS")
        if v["kind"] == "ip":
            v["value"] = ",".join(ip4(x) for x in v["value"].split(","))
        elif not re.match(r"^\d{1,10}\Z" if v["kind"] == "number" else r"^[ !#-+\--\[\]-~]+\Z", v["value"]):
            raise ValueError("invalid DHCP option")      # text: printable, no comma, quote or backslash
        if v["kind"] == "number" and int(v["value"]) >> (v["size"] or 32) or v["size"] and v["kind"] != "number":
            raise ValueError("the number does not fit the size of the DHCP option")
        return v


class DhcpScope(Item):
    interface: str = Field(..., regex=ID)
    range_start: str
    range_end: str
    netmask: str = "255.255.255.0"
    router: Optional[str] = None                     # None: the interface's virtual address, else its own
    dns: List[str] = []                              # empty: same as router
    domain: str = "lan"
    lease_minutes: int = Field(720, ge=2, le=43200)
    reservations: List[DhcpReservation] = []
    options: List[DhcpOption] = Field([], max_items=50)  # IP phones and such
    known_only: bool = False                         # serve only reservations and registered devices, on the whole interface
    boot_server: Optional[str] = None                # network boot: the TFTP server
    boot_file: str = Field("", max_length=128, regex=r"^[A-Za-z0-9._/-]*\Z")
    boot_file_uefi: str = Field("", max_length=128, regex=r"^[A-Za-z0-9._/-]*\Z")   # empty: the same file

    @root_validator(skip_on_failure=True)
    def _o(cls, v):
        codes = [o.code for o in v["options"]]
        if len(codes) != len(set(codes)):
            raise ValueError("a DHCP option is repeated")
        if (v["boot_server"] is None) != (not v["boot_file"]) or v["boot_file_uefi"] and not v["boot_file"]:
            raise ValueError("network boot needs the server and the file")
        return v

    @validator("range_start", "range_end", "netmask", "router", "boot_server")
    def _a(cls, v):
        return v if v is None else ip4(v)

    @validator("dns", each_item=True)
    def _d(cls, v):
        return ip4(v)

    _dom = validator("domain", allow_reuse=True)(norm_domain)


class DhcpRelay(Item):
    """Hand the questions of a network to a DHCP server somewhere else."""
    interface: str = Field(..., regex=ID)
    servers: List[str] = Field(..., min_items=1, max_items=8)

    @validator("servers", each_item=True)
    def _s(cls, v):
        return ip4(v)


# ---------- VPN ----------
class WgPeer(Item):
    """A person's device, or another site when `networks` is set."""
    public_key: str = Field(..., regex=KEY32)
    private_key: Optional[str] = Field(None, regex=KEY32, secret=True)   # kept only so the QR code can be shown again
    preshared_key: Optional[str] = Field(None, regex=KEY32, secret=True)
    address: str                                     # inside the tunnel
    networks: List[str] = []                         # networks behind the peer
    endpoint: Optional[str] = None                   # "host:port", for a site we call
    keepalive_s: int = Field(25, ge=0, le=600)

    @validator("address")
    def _a(cls, v):
        return ip(v)

    @validator("networks", each_item=True)
    def _n(cls, v):
        return norm_net(v)

    @validator("endpoint")
    def _e(cls, v):
        if not v:
            return None
        host, _, port = v.rpartition(":")
        return f"{norm_host(host.strip('[]'))}:{norm_port(port)}"


class WgTunnel(Item):                                # device wg_<id>
    id: str = Field(..., regex=VPN_ID)
    port: int = Field(51820, ge=1, le=65535)
    private_key: str = Field(..., regex=KEY32, secret=True)
    address: str                                     # "10.99.0.1/24"
    mtu: int = Field(1420, ge=1280, le=9000)
    public_host: Optional[str] = None                # what clients dial; written in their files
    client_networks: List[str] = ["0.0.0.0/0"]       # what clients send through the tunnel
    peers: List[WgPeer] = []

    @validator("address")
    def _a(cls, v):
        return ip_if(v)

    @validator("public_host")
    def _h(cls, v):
        return norm_host(v) if v else None

    @validator("client_networks", each_item=True)
    def _n(cls, v):
        return norm_net(v)


class OvpnClient(Item):
    address: Optional[str] = None                    # inside the server's network. None: chosen by ARGOS, may change
    certificate: str = Field(..., max_length=20000, regex=PEM)
    private_key: Optional[str] = Field(None, max_length=20000, regex=PEM, secret=True)
    revoked: bool = False

    @validator("address")
    def _a(cls, v):
        return ip4(v) if v else None


class OvpnServer(Item):                              # device ov_<id>
    id: str = Field(..., regex=VPN_ID)
    port: int = Field(1194, ge=1, le=65535)
    protocol: Literal["udp", "tcp"] = "udp"
    network: str                                     # "10.98.0.0/24"
    push_networks: List[str] = []                    # empty: everything goes through the tunnel
    public_host: Optional[str] = None
    ca_cert: str = Field(..., max_length=20000, regex=PEM)
    ca_key: str = Field(..., max_length=20000, regex=PEM, secret=True)
    cert: str = Field(..., max_length=20000, regex=PEM)
    key: str = Field(..., max_length=20000, regex=PEM, secret=True)
    tls_crypt: str = Field(..., max_length=2000, regex=OVPN_KEY, secret=True)
    clients: List[OvpnClient] = []

    @validator("network")
    def _n(cls, v):
        if ipaddress.ip_network(norm_net(v)).prefixlen > 29:
            raise ValueError("network too small")
        return norm_net(v)

    @validator("push_networks", each_item=True)
    def _p(cls, v):
        return norm_net(v)

    @validator("public_host")
    def _h(cls, v):
        return norm_host(v) if v else None

    @root_validator(skip_on_failure=True)
    def _addresses(cls, v):
        net = ipaddress.ip_network(v["network"])
        fixed = [c.address for c in v["clients"] if c.address]
        if len(fixed) != len(set(fixed)):
            raise ValueError("two VPN clients have the same address")
        if any(ipaddress.ip_address(a) not in net or a in (str(net[0]), str(net[1]), str(net[-1])) for a in fixed):
            raise ValueError("a VPN client's address must be a free one inside the server's network")
        return v


class OvpnLink(Item):                                # device oc_<id>: this firewall calls a server, such as a monitoring one
    id: str = Field(..., regex=VPN_ID)
    server: str
    port: int = Field(1194, ge=1, le=65535)
    protocol: Literal["udp", "tcp"] = "udp"
    gateway: Optional[str] = None                    # None: whichever is active
    ca_cert: str = Field(..., max_length=20000, regex=PEM)
    cert: str = Field(..., max_length=20000, regex=PEM)
    key: str = Field(..., max_length=20000, regex=PEM, secret=True)
    tls_auth: Optional[str] = Field(None, max_length=2000, regex=OVPN_KEY, secret=True)   # at most one of the two
    tls_auth_direction: Optional[Literal[0, 1]] = 1  # None: no direction set on the server either
    tls_crypt: Optional[str] = Field(None, max_length=2000, regex=OVPN_KEY, secret=True)
    username: str = Field("", max_length=128)        # goes to a 0600 file, never to the configuration text
    password: str = Field("", max_length=128, secret=True)
    networks: List[str] = []                         # reached through it. Routes the server pushes are ignored
    auth: Literal["SHA1", "SHA256", "SHA384", "SHA512"] = "SHA1"     # must match the server: tls-auth and CBC use it
    fallback_cipher: Optional[Literal["AES-256-CBC", "AES-192-CBC", "AES-128-CBC"]] = None   # for a server that negotiates none
    legacy_lzo: bool = False                         # the server still compresses with LZO

    _login = validator("username", "password", allow_reuse=True)(one_line)

    @validator("server")
    def _h(cls, v):
        return norm_host(v)

    @validator("networks", each_item=True)
    def _n(cls, v):
        return norm_net(v)

    @root_validator(skip_on_failure=True)
    def _one_key(cls, v):
        if v["tls_auth"] and v["tls_crypt"]:
            raise ValueError("choose tls_auth or tls_crypt, not both")
        if bool(v["username"]) != bool(v["password"]):
            raise ValueError("a VPN login needs both user and password")
        return v


class IpsecTunnel(Item):                             # device xf_<id>, IKEv2 route-based
    id: str = Field(..., regex=VPN_ID)
    interface: str = Field(..., regex=ID)            # the WAN it leaves by
    remote: str
    local_id: str = ""                               # empty: the local address
    remote_id: str = ""
    psk: str = Field(..., min_length=20, max_length=128, regex=r"^[A-Za-z0-9+/=_-]+\Z", secret=True)
    local_networks: List[str] = Field(..., min_items=1)
    remote_networks: List[str] = Field(..., min_items=1)
    legacy_crypto: bool = False                      # aes256-sha256-modp2048 for old equipment

    @validator("remote", "local_id", "remote_id")
    def _h(cls, v, field):
        return norm_host(v) if v or field.name == "remote" else ""

    @validator("local_networks", "remote_networks", each_item=True)
    def _n(cls, v):
        return norm_net(v)


class Vpn(M):
    wireguard: List[WgTunnel] = []
    openvpn: List[OvpnServer] = []
    openvpn_links: List[OvpnLink] = []
    ipsec: List[IpsecTunnel] = []


# ---------- bandwidth ----------
class QosLink(M):
    interface: str = Field(..., regex=ID)            # a WAN
    download_kbit: int = Field(..., ge=64, le=100_000_000)   # a little under the contracted speed
    upload_kbit: int = Field(..., ge=64, le=100_000_000)


class QosClass(Item):
    priority: int = Field(4, ge=1, le=7)             # 1 goes first
    min_pct: int = Field(1, ge=1, le=100)            # guaranteed share of each link
    max_pct: int = Field(100, ge=1, le=100)

    @root_validator(skip_on_failure=True)
    def _order(cls, v):
        if v["min_pct"] > v["max_pct"]:
            raise ValueError("min_pct is above max_pct")
        return v


class QosLimit(Item):
    """Ceiling for each address in `clients`."""
    clients: List[str] = Field(..., min_items=1)
    download_kbit: int = Field(..., ge=64, le=100_000_000)
    upload_kbit: int = Field(..., ge=64, le=100_000_000)

    @validator("clients", each_item=True)
    def _c(cls, v):
        n = ipaddress.ip_network(norm_net(v))
        if n.num_addresses > 1024:
            raise ValueError("use networks of up to 1024 addresses")
        return norm_net(v)


class Qos(M):
    links: List[QosLink] = []
    classes: List[QosClass] = Field([], max_items=15)
    default_class: Optional[str] = None
    limits: List[QosLimit] = []

    @root_validator(skip_on_failure=True)
    def _sum(cls, v):
        if sum(c.min_pct for c in v["classes"] if c.enabled) > 100:
            raise ValueError("the guaranteed shares add up to more than 100%")
        return v


# ---------- devices on the network ----------
class Quota(M):
    megabytes: int = Field(..., ge=1, le=100_000_000)            # both directions, internet only
    period: Literal["day", "week", "month"] = "day"
    action: Literal["notify", "block"] = "notify"


class Limits(M):
    download_kbit: Optional[int] = Field(None, ge=64, le=100_000_000)
    upload_kbit: Optional[int] = Field(None, ge=64, le=100_000_000)
    allowed_times: List[Schedule] = Field([], max_items=10)      # internet only in these periods; empty: always
    quota: Optional[Quota] = None


class Person(Item):
    name: str = Field(..., max_length=80)            # free text: never emit
    department: str = Field("", max_length=60)       # free text: never emit
    _names = validator("name", "department", allow_reuse=True)(one_line)


class Device(Item):
    """A known device. Its filter group is the DNS policy whose clients cover its address."""
    name: str = Field(..., max_length=64)            # free text: never emit
    kind: Literal["computer", "phone", "printer", "server", "camera", "network", "other"] = "other"
    macs: List[str] = Field([], max_items=20)
    addresses: List[str] = Field([], max_items=20)   # only for what has no MAC here: VPN clients, networks behind a router
    person: Optional[str] = None
    blocked: bool = False
    limits: Optional[Limits] = None                  # replaces the group's as a whole
    _name = validator("name", allow_reuse=True)(one_line)

    @validator("macs", each_item=True)
    def _m(cls, v):
        if not re.match(MAC, v) or int(v[:2], 16) & 1:
            raise ValueError("not the MAC of a device")
        return v.lower()

    @validator("addresses", each_item=True)
    def _a(cls, v):
        return ip(v)

    @root_validator(skip_on_failure=True)
    def _identity(cls, v):
        if not v["macs"] and not v["addresses"]:
            raise ValueError("a device needs a MAC or an address")
        return v


class GroupLimits(M):
    policy: str                                      # DnsPolicy id
    limits: Limits


class Devices(M):
    known: List[Device] = Field([], max_items=5000)
    people: List[Person] = Field([], max_items=2000)
    group_limits: List[GroupLimits] = []
    approval: Literal["off", "learn", "enforce"] = "learn"       # learn: only report new ones. enforce: unknown ones wait
    approval_interfaces: List[str] = []              # where "enforce" holds; empty: nowhere
    quarantine_allow: List[str] = []                 # networks an unapproved device may reach
    site_reports: bool = False                       # sites per device and person: only after the office confirms it told its staff
    unrecorded_policies: List[str] = []              # groups whose sites are never recorded, such as visitors
    sites_days: int = Field(30, ge=1, le=90)         # after it, the DNS log keeps the names without the client
    usage_months: int = Field(12, ge=1, le=60)

    @validator("quarantine_allow", each_item=True)
    def _q(cls, v):
        return norm_net(v)


# ---------- intrusion detection ----------
class Ids(M):
    mode: Literal["detect", "block"] = "detect"
    interfaces: List[str] = []                       # empty: every WAN
    rule_urls: List[str] = ["https://rules.emergingthreats.net/open/suricata-8.0.0/emerging.rules.tar.gz"]
    disabled_sids: List[int] = Field([], max_items=5000)
    block_severity: int = Field(1, ge=1, le=3)       # block mode: drop alerts up to this severity
    update_hours: int = Field(24, ge=6, le=720)      # the source asks for once a day

    @validator("rule_urls", each_item=True)
    def _u(cls, v):
        return norm_url(v)


# ---------- guest portal ----------
class Portal(M):
    interfaces: List[str] = []
    method: Literal["accept", "voucher"] = "accept"
    title: str = Field("Wi-Fi para visitantes", max_length=80)       # free text: HTML-escape
    terms: str = Field("", max_length=20000)                         # free text: HTML-escape
    session_minutes: int = Field(480, ge=5, le=43200)
    allowed_macs: List[str] = []

    @validator("allowed_macs", each_item=True)
    def _m(cls, v):
        if not re.match(MAC, v):
            raise ValueError("invalid MAC")
        return v.lower()


# ---------- inbound load balancer ----------
class LbServer(M):
    address: str
    port: int = Field(..., ge=1, le=65535)

    @validator("address")
    def _a(cls, v):
        return ip(v)


class LoadBalancer(Item):
    interface: str = Field(..., regex=ID)
    port: int = Field(..., ge=1, le=65535)
    mode: Literal["tcp", "https"] = "tcp"            # https: chosen by host name, TLS not opened
    hosts: List[str] = []                            # https only
    servers: List[LbServer] = Field(..., min_items=1)

    @validator("hosts", each_item=True)
    def _h(cls, v):
        return norm_domain(v)


# ---------- smaller services ----------
class Ddns(Item):
    provider: Literal["cloudflare", "duckdns", "noip", "dyndns2"]
    hostname: str
    gateway: Optional[str] = None                    # None: whichever is active
    username: str = Field("", max_length=128, regex=r"^[\x21-\x7e]*\Z")
    token: str = Field("", max_length=300, regex=r"^[\x21-\x7e]*\Z", secret=True)
    server: Optional[str] = None                     # dyndns2 only
    _h = validator("hostname", allow_reuse=True)(norm_domain)

    @validator("server")
    def _s(cls, v):
        return norm_host(v) if v else None


class Notifications(M):
    min_level: Literal["info", "warn", "error", "critical"] = "warn"
    smtp_host: Optional[str] = None
    smtp_port: int = Field(587, ge=1, le=65535)
    smtp_user: str = Field("", max_length=200, regex=r"^[\x21-\x7e]*\Z")
    smtp_password: str = Field("", max_length=200, secret=True)
    mail_from: str = Field("", max_length=200, regex=r"^([^\s@<>,;]+@[^\s@<>,;]+)?\Z")
    mail_to: List[str] = []
    telegram_token: str = Field("", max_length=100, regex=r"^[A-Za-z0-9:_-]*\Z", secret=True)
    telegram_chat: str = Field("", max_length=40, regex=r"^-?[A-Za-z0-9@_]*\Z")
    daily_report: bool = False

    @validator("smtp_host")
    def _s(cls, v):
        return norm_host(v) if v else None

    @validator("mail_to", each_item=True)
    def _m(cls, v):
        if not re.match(r"^[^\s@<>,;]+@[^\s@<>,;]+\Z", v):
            raise ValueError("invalid e-mail")
        return v


class Services(M):
    ntp_server: bool = True                          # answer NTP to lan, opt and vpn
    ntp_upstreams: List[str] = ["a.st1.ntp.br", "b.st1.ntp.br"]
    ddns: List[Ddns] = []
    notifications: Notifications = Notifications()
    mdns_interfaces: List[str] = []                  # package mdns: repeat discovery between these
    snmp_community: str = Field("", max_length=64, regex=r"^[A-Za-z0-9_.-]*\Z", secret=True)   # package snmp, read only
    snmp_clients: List[str] = []
    nrpe_clients: List[str] = []                     # package nrpe: Nagios servers. Fixed checks, no remote arguments
    exporter_clients: List[str] = []                 # package node_exporter: Prometheus servers
    zabbix_clients: List[str] = []                   # package zabbix: Zabbix servers and proxies. They ask, the agent never calls them
    netflow_collector: Optional[str] = None          # package netflow: "10.0.0.9:2055"
    netflow_interface: Optional[str] = Field(None, regex=ID)
    lldp_interfaces: List[str] = []                  # package lldp
    ups_host: Optional[str] = None                   # package ups: None = USB, else a remote NUT server
    ups_driver: Literal["usbhid-ups", "nutdrv_qx"] = "usbhid-ups"   # nutdrv_qx: Megatec/Q1, common in Brazil
    ups_shutdown_pct: int = Field(20, ge=5, le=90)
    acme_domain: Optional[str] = None                # package acme: certificate for the panel
    acme_email: str = Field("", max_length=200, regex=r"^([^\s@<>,;]+@[^\s@<>,;]+)?\Z")
    panel_certificate: Optional[str] = Field(None, max_length=60000)      # the office's own, with its chain; wins over acme_domain
    panel_key: Optional[str] = Field(None, max_length=20000, secret=True)
    load_balancers: List[LoadBalancer] = []          # package haproxy
    auto_backup: bool = True                         # one encrypted copy a day in /var/lib/argos/backups, once there is a passphrase
    auto_backup_passphrase: Optional[str] = Field(None, min_length=1, max_length=128, secret=True)   # opens the copy on any machine
    auto_backup_keep: int = Field(14, ge=1, le=365)

    @validator("ntp_upstreams", each_item=True)
    def _n(cls, v):
        return norm_host(v)

    @validator("snmp_clients", "nrpe_clients", "exporter_clients", "zabbix_clients", each_item=True)
    def _c(cls, v):
        return norm_net(v)

    @validator("netflow_collector")
    def _nf(cls, v):
        if not v:
            return None
        host, _, port = v.rpartition(":")
        if not port.isdigit():
            raise ValueError(f"invalid port: {port[:20]!r}")
        return f"{ip4(host)}:{norm_port(port)}"

    @validator("auto_backup_passphrase")
    def _phrase(cls, v):
        return one_line(v) if v is not None else v

    @validator("ups_host")
    def _uh(cls, v):
        return norm_host(v) if v else None

    @validator("acme_domain")
    def _d(cls, v):
        return norm_domain(v) if v else None

    @validator("panel_certificate", "panel_key")
    def _pem(cls, v):
        """The PEM blocks only: exported files also carry comments between them."""
        if not (v or "").strip():
            return None
        blocks = re.findall(r"-----BEGIN ([A-Z0-9 ]+)-----\n([A-Za-z0-9+/=\n]+)-----END \1-----", v.replace("\r", ""))
        if not blocks:
            raise ValueError("not a PEM file")
        return "".join(f"-----BEGIN {name}-----\n{body}-----END {name}-----\n" for name, body in blocks)

    @root_validator(skip_on_failure=True)
    def _pair(cls, v):
        crt, key = v["panel_certificate"], v["panel_key"]
        if bool(crt) != bool(key):
            raise ValueError("the panel's certificate needs its key")
        if crt:
            from cryptography import x509
            from cryptography.hazmat.primitives.serialization import load_pem_private_key
            try:
                same = x509.load_pem_x509_certificates(crt.encode())[0].public_key() == load_pem_private_key(key.encode(), None).public_key()
            except (ValueError, TypeError):          # TypeError: the key has a password
                raise ValueError("unreadable panel certificate")
            if not same:
                raise ValueError("the panel's certificate and key do not match")
        return v


# ---------- routing extras, one package each ----------
class Upnp(M):
    interfaces: List[str] = []                       # who may ask for ports; only for itself, only above 1024


class Igmp(M):
    upstream: Optional[str] = Field(None, regex=ID)
    downstream: List[str] = []


class BgpNeighbor(Item):
    address: str
    remote_as: int = Field(..., ge=1, le=4294967295)
    password: str = Field("", max_length=80, regex=r"^[A-Za-z0-9_.-]*\Z", secret=True)

    @validator("address")
    def _a(cls, v):
        return ip(v)


class Frr(M):
    router_id: Optional[str] = None
    ospf_interfaces: List[str] = []
    ospf_area: str = "0.0.0.0"
    ospf_password: str = Field("", max_length=16, regex=r"^[A-Za-z0-9_.-]*\Z", secret=True)   # MD5 key; extras refuses OSPF without it
    bgp_as: Optional[int] = Field(None, ge=1, le=4294967295)
    bgp_neighbors: List[BgpNeighbor] = []
    announce: List[str] = []                         # networks; nothing else is ever announced

    @validator("router_id", "ospf_area")
    def _i(cls, v):
        return ip4(v) if v else None

    @validator("announce", each_item=True)
    def _n(cls, v):
        return norm_net(v)


class RadiusClient(Item):
    network: str
    secret: str = Field(..., min_length=12, max_length=64, regex=r"^[A-Za-z0-9_.-]+\Z", secret=True)
    _n = validator("network", allow_reuse=True)(norm_net)


class RadiusUser(Item):
    username: str = Field(..., regex=r"^[a-z0-9][a-z0-9._@-]{0,63}\Z")
    password: str = Field(..., min_length=1, max_length=64, regex=r"^[!#-\[\]-~]+\Z", secret=True)


class Radius(M):
    interfaces: List[str] = []                       # where it answers; empty: every lan, opt and vpn
    clients: List[RadiusClient] = []
    users: List[RadiusUser] = []


class Routing(M):
    upnp: Upnp = Upnp()
    igmp: Igmp = Igmp()
    frr: Frr = Frr()
    radius: Radius = Radius()


# ---------- high availability ----------
class VirtualIP(Item):
    interface: str = Field(..., regex=ID)
    address: str                                     # "192.168.0.1/24"
    vrid: int = Field(..., ge=1, le=255)

    @validator("address")
    def _a(cls, v):
        return ip_if(v)


class HaNode(M):
    name: str = Field("argos", regex=r"^[A-Za-z0-9][A-Za-z0-9-]{0,40}\Z")
    sync_address: Optional[str] = None               # address the peer uses to reach this node
    priority: int = Field(100, ge=1, le=254)

    @validator("sync_address")
    def _s(cls, v):
        return v if v is None else ip(v)


class Ha(M):
    enabled: bool = False
    nodes: Dict[NodeId, HaNode] = {"a": HaNode(name="argos-a", priority=150), "b": HaNode(name="argos-b", priority=100)}
    sync_interface: Optional[str] = Field(None, regex=ID)
    preempt: bool = True
    advert_int_s: float = Field(1.0, ge=0.1, le=10)
    secret: str = Field("", max_length=128, regex=r"^[A-Za-z0-9_-]*\Z", secret=True)       # HMAC key for config sync
    virtual_ips: List[VirtualIP] = []
    sync_states: bool = True
    failover_on_wan_loss: bool = True                # a node with every gateway down gives up MASTER


# ---------- system ----------
class User(M):
    username: str = Field(..., regex=r"^[a-z][a-z0-9._-]{0,31}\Z")
    password_hash: str = Field(..., max_length=300, regex=r"^[A-Za-z0-9$./+=,:_-]+\Z", secret=True)  # argos.auth format
    role: Literal["admin", "editor", "viewer"] = "viewer"
    areas: List[Literal["dns", "dhcp", "firewall", "devices", "vpn", "qos", "portal"]] = []     # what an editor may change, see api.AREAS
    site_reports: bool = False                       # may open the reports of sites per person; being admin is not enough
    totp_secret: Optional[str] = Field(None, regex=r"^[A-Z2-7]{16,64}\Z", secret=True)

    @root_validator(skip_on_failure=True)
    def _ar(cls, v):
        v["areas"] = sorted(set(v["areas"])) if v["role"] == "editor" else []
        if v["role"] == "editor" and not v["areas"]:
            raise ValueError("an editor needs an area")
        return v


class Update(M):
    automatic: bool = True                           # signed releases only, never plain commits
    days: List[int] = Field([0, 1, 2, 3, 4, 5, 6], min_items=1)
    hour: int = Field(3, ge=0, le=23)

    @validator("days", each_item=True)
    def _d(cls, v):
        if not 0 <= v <= 6:
            raise ValueError("day must be 0..6")
        return v


class Ldap(M):
    """Sign in with a directory account. Local users keep working."""
    server: Optional[str] = None                     # always LDAPS or StartTLS
    port: int = Field(636, ge=1, le=65535)
    base_dn: str = Field("", max_length=300)         # used only through the LDAP library, escaped
    bind_dn: str = Field("", max_length=300)
    bind_password: str = Field("", max_length=200, secret=True)
    admin_group: str = Field("", max_length=300)
    viewer_group: str = Field("", max_length=300)

    @validator("server")
    def _s(cls, v):
        return norm_host(v) if v else None


class System(M):
    update: Update = Update()
    ldap: Ldap = Ldap()
    site_name: str = Field("", max_length=80)        # the notary office, shown in the UI; never emitted to files
    _site = validator("site_name", allow_reuse=True)(one_line)
    office_class: Optional[Literal[1, 2, 3]] = None  # class of the notary office in the CNJ rules; only changes advice
    timezone: str = Field("America/Sao_Paulo", regex=r"^[A-Za-z0-9_+-]+(/[A-Za-z0-9_+-]+)*\Z")
    web_port: int = Field(8443, ge=1, le=65535)
    web_interfaces: List[str] = []                   # interface ids allowed to open the UI; empty = lan and sync
    ssh_port: int = Field(22, ge=1, le=65535)
    log_retention_days: int = Field(30, ge=1, le=3650)
    audit_retention_days: int = Field(1825, ge=30, le=3650)   # who changed what, and who opened reports
    metrics_retention_days: int = Field(90, ge=1, le=3650)
    syslog_remote: Optional[str] = None              # "ip:port", UDP
    users: List[User] = []

    @validator("syslog_remote")
    def _sys(cls, v):
        if not v:
            return None
        host, _, port = v.rpartition(":")
        if not port.isdigit():
            raise ValueError(f"invalid port: {port[:20]!r}")
        return f"{ip4(host)}:{norm_port(port)}"


class ServiceInput(NamedTuple):
    interfaces: Optional[List[str]]                  # None: any. Never empty
    protocol: str                                    # tcp | udp | esp | ospf | igmp
    port: Optional[int]
    sources: List[str] = []                          # empty: any


class LockedPolicy(NamedTuple):
    policy: DnsPolicy
    port: int                                        # its dnsmasq
    source: str                                      # the address that dnsmasq asks unbound from
    set4: str                                        # nftables sets of the addresses given out
    set6: str


def locked_policies(dns: Dns) -> List[LockedPolicy]:
    """Restricted groups that only reach addresses the DNS gave out. Numbered by position, disabled ones included."""
    return [LockedPolicy(p, 5400 + n, f"127.0.1.{n + 1}", f"ok4_{p.id}", f"ok6_{p.id}") for n, p in enumerate(dns.policies)
            if dns.enabled and p.enabled and p.filtering and p.default_action == "deny" and p.only_resolved]


def _no_clashes(v) -> None:
    """Two listeners on one port, or two tunnels on one network, would only fail at apply time."""
    sysm, vpn, svc = v["system"], v["vpn"], v["services"]
    own = [53, 853, 8053, 8081, sysm.web_port, sysm.ssh_port]
    if "upnp" in v["packages"]:
        own.append(5000)
    if svc.acme_domain:
        own.append(80)
    own += [p.port for p in locked_policies(v["dns"])]
    own += [port for id_, port in (("nrpe", 5666), ("node_exporter", 9100), ("zabbix", 10050)) if id_ in v["packages"]]
    if len(set(own)) != len(own):
        raise ValueError("the panel or SSH port is already used by another ARGOS service")
    taken = {("tcp", p): "ARGOS" for p in own}
    taken.update({("udp", p): "ARGOS" for p in (53, 67, 123, 161, 500, 1812, 1813, 1900, 3780, 4500, 5351, 5353)})
    for t in vpn.wireguard + vpn.openvpn:
        key = (getattr(t, "protocol", "udp"), t.port)
        if t.enabled and key in taken:
            raise ValueError(f"VPN {t.id}: port {t.port} is already used by {taken[key]}")
        if t.enabled:
            taken[key] = f"VPN {t.id}"
    seen = {}
    for b in svc.load_balancers:
        if b.enabled:
            other = taken.get(("tcp", b.port)) or seen.get((b.interface, b.port))
            if other:
                raise ValueError(f"load balancer {b.id}: port {b.port} is already used by {other}")
            seen[b.interface, b.port] = f"load balancer {b.id}"
    nets = []
    for i in v["interfaces"]:
        mine = {ipaddress.ip_interface(a).network for l in i.addresses.values() for a in l} if i.enabled else set()
        for net in mine:
            for who, n in nets:
                if n.version == net.version and n.overlaps(net):
                    raise ValueError(f"interface {i.id}: network {net} overlaps {who}")
        nets += [(f"interface {i.id}", n) for n in mine]
    for t in vpn.wireguard + vpn.openvpn:
        if t.enabled:
            net = ipaddress.ip_network(getattr(t, "network", None) or t.address, strict=False)
            for who, n in nets:
                if n.version == net.version and n.overlaps(net):
                    raise ValueError(f"VPN {t.id}: network {net} overlaps {who}")
            nets.append((f"VPN {t.id}", net))


class Config(M):
    schema_version: Literal[1] = 1
    interfaces: List[Interface] = []
    gateways: List[Gateway] = []
    static_routes: List[StaticRoute] = []
    firewall: Firewall = Firewall()
    dns: Dns = Dns()
    dhcp: List[DhcpScope] = []
    dhcp_relays: List[DhcpRelay] = []
    ha: Ha = Ha()
    system: System = System()
    packages: List[PackageId] = []                   # a section without its package is kept but does nothing
    vpn: Vpn = Vpn()
    qos: Qos = Qos()
    devices: Devices = Devices()
    ids: Ids = Ids()
    portal: Portal = Portal()
    services: Services = Services()
    routing: Routing = Routing()

    @validator("packages")
    def _pk(cls, v):
        return sorted(set(v))

    @root_validator(skip_on_failure=True)
    def _references(cls, v):
        def ids(items, what):
            seen = [i.id for i in items]
            dup = {x for x in seen if seen.count(x) > 1} if len(seen) != len(set(seen)) else set()
            if dup:
                raise ValueError(f"duplicate {what} id: {sorted(dup)}")
            return set(seen)

        def need(ref, pool, where):
            missing = set(ref) - pool
            if missing:
                raise ValueError(f"{where}: unknown {sorted(missing)}")

        fw, dns, ha = v["firewall"], v["dns"], v["ha"]
        real = ids(v["interfaces"], "interface")
        vpn, qos, svc = v["vpn"], v["qos"], v["services"]
        if any(i.role == "vpn" or i.id.startswith("vpn_") for i in v["interfaces"]):
            raise ValueError("VPN interfaces are created by the VPN section")
        tunnels = vpn.wireguard + vpn.openvpn + vpn.openvpn_links + vpn.ipsec
        ifs = real | {f"vpn_{t}" for t in ids(tunnels, "VPN")}   # one id space for every kind
        gws = ids(v["gateways"], "gateway")
        ids(v["static_routes"], "route")
        addr = ids([a for a in fw.aliases if a.kind != "port"], "alias")
        port = ids([a for a in fw.aliases if a.kind == "port"], "alias")
        ids(fw.aliases, "alias"); ids(fw.rules, "rule"); ids(fw.port_forwards, "port forward")
        ids(fw.outbound, "outbound NAT"); ids(dns.records, "DNS record"); ids(v["dhcp"], "DHCP scope"); ids(v["dhcp_relays"], "DHCP relay")
        relayed = [r.interface for r in v["dhcp_relays"] if r.enabled]
        need(relayed, {i.id for i in v["interfaces"] if i.role in ("lan", "opt")}, "dhcp_relays")
        if len(relayed) != len(set(relayed)) or set(relayed) & {s.interface for s in v["dhcp"] if s.enabled}:
            raise ValueError("one network has two sources of DHCP")
        ids(ha.virtual_ips, "virtual IP")
        lists, pols = ids(dns.blocklists, "blocklist"), ids(dns.policies, "DNS policy")
        devices = [d for i in v["interfaces"] for d in (i.device, *i.members)]
        devices += [f"{k}_{t.id}" for k, ts in (("wg", vpn.wireguard), ("ov", vpn.openvpn), ("oc", vpn.openvpn_links), ("xf", vpn.ipsec)) for t in ts]
        if len(set(devices)) != len(devices):
            raise ValueError("a device is used twice (interfaces, bridge or bond members, VPNs)")
        for node in ("a", "b"):
            macs = [i.mac_address[node] for i in v["interfaces"] if node in i.mac_address]
            if len(set(macs)) != len(macs):
                raise ValueError("two interfaces of a firewall cannot use the same MAC address")
        _no_clashes(v)
        auto6 = {i.id for i in v["interfaces"] if i.role == "wan" and i.ipv6 == "auto"}
        for g in v["gateways"]:
            need([g.interface], ifs, f"gateway {g.id}")
            need([g.interface] if g.address == "ra" else [], auto6, f"gateway {g.id}")
        parts = [(i.ipv6_from, i.ipv6_subnet) for i in v["interfaces"] if i.ipv6_from]
        need([p[0] for p in parts], auto6, "ipv6_from")
        if len(parts) != len(set(parts)):
            raise ValueError("two networks take the same part of the IPv6 prefix")
        if any(i.ipv6_from and i.role not in ("lan", "opt") or i.ipv6 == "auto" and i.role != "wan" for i in v["interfaces"]):
            raise ValueError("automatic IPv6 is for WAN links, and its prefix for LAN and OPT networks")
        for r in fw.rules:
            w = f"rule {r.id}"
            need(r.interfaces + r.out_interfaces, ifs, w)
            for e in (r.source, r.destination):
                need(e.address_aliases, addr, w); need(e.port_aliases, port, w)
            if r.qos_class:
                need([r.qos_class], {c.id for c in qos.classes}, w)
            if r.gateway:
                need([r.gateway], gws, w)
        ids(fw.one_to_one, "1:1 NAT"); ids(dns.forward_zones, "forward zone"); ids(svc.ddns, "DDNS")
        ids(qos.classes, "QoS class"); ids(qos.limits, "QoS limit"); ids(svc.load_balancers, "load balancer")
        for t in vpn.wireguard:
            ids(t.peers, "VPN peer")
        for t in vpn.openvpn:
            ids(t.clients, "VPN client")
        wans = {i.id for i in v["interfaces"] if i.role == "wan"}
        need([q.interface for q in qos.links], wans, "qos.links")
        need([qos.default_class] if qos.default_class else [], {c.id for c in qos.classes}, "qos.default_class")
        need(v["ids"].interfaces, real, "ids.interfaces")
        need(v["portal"].interfaces, {i.id for i in v["interfaces"] if i.role in ("lan", "opt")}, "portal.interfaces")
        need(svc.mdns_interfaces, ifs, "services.mdns_interfaces")
        if v["dns"].upstream_mode == "forward_https" and "doh" not in v["packages"]:
            raise ValueError("DNS over HTTPS needs the package doh")
        need([svc.netflow_interface] if svc.netflow_interface else [], ifs, "services.netflow_interface")
        rt = v["routing"]
        ids(rt.frr.bgp_neighbors, "BGP neighbor"); ids(rt.radius.clients, "RADIUS client"); ids(rt.radius.users, "RADIUS user")
        need(svc.lldp_interfaces + rt.upnp.interfaces + rt.frr.ospf_interfaces + rt.igmp.downstream
             + ([rt.igmp.upstream] if rt.igmp.upstream else []), ifs, "services/routing interfaces")
        need(rt.radius.interfaces, ifs - wans, "routing.radius.interfaces")
        for d in svc.ddns + vpn.openvpn_links:
            need([d.gateway] if d.gateway else [], gws, d.id)
        for x in fw.port_forwards + fw.outbound + fw.one_to_one + v["dhcp"] + ha.virtual_ips + vpn.ipsec + svc.load_balancers:
            need([x.interface], ifs, x.id)
        for p in dns.policies:
            need(p.blocklists, lists, f"DNS policy {p.id}")
        dev = v["devices"]
        people = ids(dev.people, "person"); ids(dev.known, "device")
        for d in dev.known:
            need([d.person] if d.person else [], people, f"device {d.id}")
        owned = [x for d in dev.known for x in d.macs + d.addresses]
        if len(owned) != len(set(owned)):
            raise ValueError("a MAC or address belongs to two devices")
        groups = [g.policy for g in dev.group_limits]
        if len(groups) != len(set(groups)):
            raise ValueError("a group has two sets of limits")
        need(groups + dev.unrecorded_policies, pols, "devices")
        need(dev.approval_interfaces, {i.id for i in v["interfaces"] if i.role in ("lan", "opt")}, "devices.approval_interfaces")
        if "default" not in pols:
            raise ValueError('a DNS policy with id "default" is required')
        if ha.enabled:
            if ha.sync_interface:
                need([ha.sync_interface], ifs, "ha.sync_interface")
            if set(ha.nodes) != {"a", "b"} or not all(n.sync_address for n in ha.nodes.values()):
                raise ValueError("HA needs both nodes with a sync_address")
            if len(ha.secret) < 32:
                raise ValueError("HA needs a secret of at least 32 characters")
            keys = [(i.interface, i.vrid) for i in ha.virtual_ips]
            if len(keys) != len(set(keys)):
                raise ValueError("two virtual IPs on one interface share a vrid")
        need(v["system"].web_interfaces, ifs, "system.web_interfaces")
        names = [u.username for u in v["system"].users]
        if len(names) != len(set(names)):
            raise ValueError("duplicate username")
        return v

    def document(self) -> dict:
        """What is stored and sent to the peer: only what differs from the defaults, so a node on an
        older version still understands it while the new fields are unused. Never change a default
        without a step in migrate.py."""
        return {**json.loads(self.json(exclude_defaults=True)), "schema_version": self.schema_version}

    def digest(self) -> str:
        """Same settings, same digest, whatever the ARGOS version. The only hash used to compare nodes."""
        return hashlib.sha256(json.dumps(self.document(), sort_keys=True, separators=(",", ":")).encode()).hexdigest()

    # helpers shared by the renderers
    def has(self, package: str) -> bool:
        return package in self.packages

    def all_interfaces(self) -> List[Interface]:
        """The declared ones plus one per VPN: id vpn_<id>, role "vpn", ready to use in rules."""
        out = list(self.interfaces)

        def add(t, prefix, addr):
            out.append(Interface(id=f"vpn_{t.id}", device=f"{prefix}_{t.id}", role="vpn", enabled=t.enabled,
                                 addresses={"a": addr, "b": addr}))
        for t in self.vpn.wireguard if self.has("wireguard") else []:
            add(t, "wg", [t.address])
        for t in self.vpn.openvpn if self.has("openvpn") else []:
            n = ipaddress.ip_network(t.network)
            add(t, "ov", [f"{n[1]}/{n.prefixlen}"])
        for t in self.vpn.openvpn_links if self.has("openvpn") else []:
            add(t, "oc", [])
        for t in self.vpn.ipsec if self.has("ipsec") else []:
            add(t, "xf", [])
        return out

    def iface(self, id_: str) -> Optional[Interface]:
        """None when the id belongs to a VPN whose package is not installed: skip what refers to it."""
        return next((i for i in self.interfaces if i.id == id_), None) or \
            next((i for i in self.all_interfaces() if i.id == id_), None)

    def by_role(self, *roles: str) -> List[Interface]:
        return [i for i in self.all_interfaces() if i.enabled and i.role in roles]

    def vips_on(self, iface_id: str) -> List[VirtualIP]:
        return [x for x in self.ha.virtual_ips if self.ha.enabled and x.enabled and x.interface == iface_id]

    def service_inputs(self) -> List[ServiceInput]:
        """Ports that enabled services need open on ARGOS itself. The firewall accepts exactly these,
        besides its fixed list, before the user's rules."""
        wan = [i.id for i in self.by_role("wan")]
        inside = [i.id for i in self.by_role("lan", "opt", "vpn")]
        usable = {i.id for i in self.all_interfaces() if i.enabled}
        out = []

        def add(interfaces, protocol, port, sources=()):
            """An empty list means the service has nowhere to listen: open nothing."""
            if interfaces is not None:
                interfaces = [i for i in interfaces if i in usable]
            if interfaces is None or interfaces:
                out.append(ServiceInput(interfaces, protocol, port, list(sources)))
        for t in self.vpn.wireguard if self.has("wireguard") else []:
            if t.enabled:
                add(wan, "udp", t.port)
        for t in self.vpn.openvpn if self.has("openvpn") else []:
            if t.enabled:
                add(wan, t.protocol, t.port)
        for t in self.vpn.ipsec if self.has("ipsec") else []:
            if t.enabled:
                add([t.interface], "udp", 500)
                add([t.interface], "udp", 4500)
                add([t.interface], "esp", None)
        svc, r = self.services, self.routing
        if svc.ntp_server:
            add(inside, "udp", 123)
        if self.dns.enabled and self.dns.serve_dot:
            add(inside, "tcp", 853)
        if self.dns.enabled and self.dns.serve_doh:
            add(inside, "tcp", 8053)
        if self.has("portal"):
            add(self.portal.interfaces, "tcp", 8081)
        for b in svc.load_balancers if self.has("haproxy") else []:
            if b.enabled:
                add([b.interface], "tcp", b.port)
        if self.has("mdns"):
            add(svc.mdns_interfaces, "udp", 5353)
        if self.has("snmp") and svc.snmp_community and svc.snmp_clients:
            add(inside, "udp", 161, svc.snmp_clients)
        for id_, port, clients in (("nrpe", 5666, svc.nrpe_clients), ("node_exporter", 9100, svc.exporter_clients),
                                   ("zabbix", 10050, svc.zabbix_clients)):
            if self.has(id_) and clients:            # often through a VPN: any interface, only these sources
                add(None, "tcp", port, clients)
        if self.has("frr"):
            add(r.frr.ospf_interfaces, "ospf", None)
            for n in r.frr.bgp_neighbors:
                if n.enabled:
                    add(None, "tcp", 179, [n.address])
        nets = [c.network for c in r.radius.clients if c.enabled]
        if self.has("radius") and nets:
            add(r.radius.interfaces or inside, "udp", 1812, nets)
            add(r.radius.interfaces or inside, "udp", 1813, nets)
        if self.has("upnp"):
            add(r.upnp.interfaces, "udp", 1900)
            add(r.upnp.interfaces, "udp", 5351)
            add(r.upnp.interfaces, "tcp", 5000)
        if self.has("igmp") and r.igmp.upstream:
            add([r.igmp.upstream, *r.igmp.downstream], "igmp", None)
        if self.has("acme") and svc.acme_domain:
            add(wan, "tcp", 80)
        return out
