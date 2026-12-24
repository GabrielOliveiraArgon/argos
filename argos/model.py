"""The one ARGOS configuration document. Everything the system does derives from it.

The same document is on both HA nodes. What differs per node (addresses, VRRP
priority) is keyed by node id, "a" or "b"; the local id is in node.json.

Every string that reaches a generated file is constrained here. Renderers may
trust the shape of these values and must never accept free text except `description`,
which they must not emit (or must emit only through a quoting helper).
"""
import ipaddress
import re
from typing import Dict, List, Literal, Optional

from pydantic import BaseModel, Extra, Field, root_validator, validator

NodeId = Literal["a", "b"]
ID = r"^[a-z0-9][a-z0-9_]{0,30}\Z"
IFNAME = r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,14}\Z"
DOMAIN = re.compile(r"^(\*\.)?([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)*[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\Z")
PORTS = re.compile(r"^[0-9]{1,5}(-[0-9]{1,5})?\Z")
ADDRESS = re.compile(r"^[0-9A-Fa-f.:]+(/[0-9.]+)?\Z")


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


def norm_port(v: str) -> str:
    v = str(v).strip()
    if not PORTS.match(v):
        raise ValueError(f"invalid port: {v[:20]!r}")
    lo, _, hi = v.partition("-")
    lo, hi = int(lo), int(hi or lo)
    if not 1 <= lo <= hi <= 65535:
        raise ValueError(f"invalid port: {v}")
    return str(lo) if lo == hi else f"{lo}-{hi}"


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
    role: Literal["lan", "wan", "sync", "opt"]
    # unmanaged: keep whatever Debian configured. static: ARGOS owns the addresses.
    # dhcp: ARGOS runs the DHCP client on it (WAN links).
    mode: Literal["unmanaged", "static", "dhcp"] = "unmanaged"
    addresses: Dict[NodeId, List[str]] = {}          # node -> ["192.168.0.2/24"], static only
    vlan_parent: Optional[str] = Field(None, regex=IFNAME)
    vlan_id: Optional[int] = Field(None, ge=1, le=4094)
    mtu: Optional[int] = Field(None, ge=1280, le=9216)

    @validator("addresses")
    def _addr(cls, v):
        return {n: [ip_if(a) for a in lst] for n, lst in v.items()}

    @root_validator(skip_on_failure=True)
    def _vlan(cls, v):
        if (v.get("vlan_parent") is None) != (v.get("vlan_id") is None):
            raise ValueError("vlan_parent and vlan_id go together")
        return v


class Gateway(Item):
    interface: str = Field(..., regex=ID)
    address: str                                     # next hop, or "dhcp": taken from the interface's lease
    monitor: str                                     # address to ping through this link
    interval_s: float = Field(1.0, ge=0.5, le=60)
    loss_down_pct: int = Field(40, ge=5, le=100)     # over the last 10 probes
    latency_down_ms: int = Field(800, ge=10, le=10000)
    tier: int = Field(1, ge=1, le=5)                 # lowest tier that is up carries traffic
    weight: int = Field(1, ge=1, le=100)             # share between gateways of the same tier

    @validator("address", "monitor")
    def _ip(cls, v, field):
        return v if v == "dhcp" and field.name == "address" else ip(v)


class StaticRoute(Item):
    network: str
    via: str
    _n = validator("network", allow_reuse=True)(norm_net)

    @validator("via")
    def _via(cls, v):
        return ip(v)


# ---------- firewall ----------
class Alias(Item):
    kind: Literal["address", "port"]
    values: List[str] = Field([], max_items=20000)

    @root_validator(skip_on_failure=True)
    def _values(cls, v):
        f = norm_net if v["kind"] == "address" else norm_port
        v["values"] = sorted({f(x) for x in v["values"]})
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
    protocol: Literal["any", "tcp", "udp", "tcp_udp", "icmp"] = "any"
    source: Endpoint = Endpoint()
    destination: Endpoint = Endpoint()
    gateway: Optional[str] = None                    # policy routing: pin to a gateway id
    schedule: Optional[Schedule] = None
    log: bool = False
    max_conn_per_source: Optional[int] = Field(None, ge=1, le=1000000)

    @root_validator(skip_on_failure=True)
    def _ports(cls, v):
        has = any(v[e].ports or v[e].port_aliases for e in ("source", "destination"))
        if has and v["protocol"] not in ("tcp", "udp", "tcp_udp"):
            raise ValueError("ports need protocol tcp, udp or tcp_udp")
        if v["direction"] == "input" and (v["out_interfaces"] or v["gateway"]):
            raise ValueError("out_interfaces and gateway are for forward rules")
        return v


class PortForward(Item):
    interface: str = Field(..., regex=ID)
    protocol: Literal["tcp", "udp", "tcp_udp"] = "tcp"
    external_address: Optional[str] = None           # None: any address of the interface
    external_port: str
    target: str
    target_port: Optional[int] = Field(None, ge=1, le=65535)  # None: keep. Range start if a range.
    source: List[str] = []
    reflection: bool = True                          # reachable from inside by the external address
    log: bool = False
    _p = validator("external_port", allow_reuse=True, pre=True)(norm_port)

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


class Firewall(M):
    aliases: List[Alias] = []
    rules: List[Rule] = []
    port_forwards: List[PortForward] = []
    outbound_mode: Literal["automatic", "manual"] = "automatic"  # automatic: masquerade LAN on every WAN
    outbound: List[OutboundNat] = []
    log_default_drop: bool = True
    ping_wan: bool = False
    syn_protection: bool = True


# ---------- DNS ----------
class Blocklist(Item):
    url: str = Field(..., max_length=500, regex=r"^https?://[^\s'\"\\]+\Z")
    name: str = Field(..., max_length=80)           # free text: never emit
    _name = validator("name", allow_reuse=True)(one_line)


class DnsRecord(Item):
    name: str
    type: Literal["A", "AAAA", "CNAME"] = "A"
    value: str

    @root_validator(skip_on_failure=True)
    def _v(cls, v):
        v["name"] = norm_domain(v["name"])
        if v["name"].startswith("*."):
            raise ValueError("wildcards are not allowed here")
        if v["type"] == "CNAME":
            v["value"] = norm_domain(v["value"])
        else:
            v["value"] = (ip4 if v["type"] == "A" else ip6)(v["value"])
        return v


class DnsPolicy(Item):
    """Filtering for a group of clients. The policy with id "default" covers everyone else."""
    name: str = Field(..., max_length=60)           # free text: never emit
    _name = validator("name", allow_reuse=True)(one_line)
    clients: List[str] = []                          # addresses or networks; most specific wins
    filtering: bool = True
    blocklists: List[str] = []                       # Blocklist ids
    blocked_domains: List[str] = Field([], max_items=50000)   # a domain covers its subdomains
    allowed_domains: List[str] = Field([], max_items=50000)   # beats every block
    blocked_services: List[str] = []                 # ids from argos/data/services.json
    safe_search: bool = False

    @validator("clients", each_item=True)
    def _c(cls, v):
        return norm_net(v)

    @validator("blocked_domains", "allowed_domains", each_item=True)
    def _d(cls, v):
        return norm_domain(v[2:] if v.startswith("*.") else v)


class Dns(M):
    enabled: bool = True
    upstream_mode: Literal["recursive", "forward", "forward_tls"] = "forward_tls"
    upstreams: List[str] = ["1.1.1.1@853#cloudflare-dns.com", "9.9.9.9@853#dns.quad9.net"]
    dnssec: bool = True
    block_mode: Literal["nxdomain", "zero"] = "nxdomain"
    force_dns: bool = True                           # redirect LAN port 53 to ARGOS
    block_encrypted_dns: bool = True                 # drop DoT and known DoH resolvers from the LAN
    blocklists: List[Blocklist] = []
    policies: List[DnsPolicy] = [DnsPolicy(id="default", name="Todos")]
    records: List[DnsRecord] = []
    log_queries: bool = True
    list_update_hours: int = Field(24, ge=1, le=720)

    @validator("upstreams", each_item=True)
    def _u(cls, v):
        m = re.match(r"^([0-9a-fA-F.:]+)(?:@(\d{1,5}))?(?:#([A-Za-z0-9.-]{1,253}))?\Z", v.strip())
        if not m:
            raise ValueError("use ip, ip@port or ip@port#tls-name")
        ip(m.group(1))
        if m.group(2):
            norm_port(m.group(2))
        return v.strip()


# ---------- DHCP ----------
class DhcpReservation(Item):
    mac: str = Field(..., regex=r"^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}\Z")
    address: str
    hostname: str = Field("", regex=r"^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)?\Z")

    @validator("address")
    def _a(cls, v):
        return ip4(v)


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

    @validator("range_start", "range_end", "netmask", "router")
    def _a(cls, v):
        return v if v is None else ip4(v)

    @validator("dns", each_item=True)
    def _d(cls, v):
        return ip4(v)

    _dom = validator("domain", allow_reuse=True)(norm_domain)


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
    role: Literal["admin", "viewer"] = "viewer"
    totp_secret: Optional[str] = Field(None, regex=r"^[A-Z2-7]{16,64}\Z", secret=True)


class System(M):
    site_name: str = Field("", max_length=80)        # the notary office, shown in the UI; never emitted to files
    _site = validator("site_name", allow_reuse=True)(one_line)
    timezone: str = Field("America/Sao_Paulo", regex=r"^[A-Za-z0-9_+-]+(/[A-Za-z0-9_+-]+)*\Z")
    web_port: int = Field(8443, ge=1, le=65535)
    web_interfaces: List[str] = []                   # interface ids allowed to open the UI; empty = lan and sync
    ssh_port: int = Field(22, ge=1, le=65535)
    log_retention_days: int = Field(30, ge=1, le=3650)
    metrics_retention_days: int = Field(90, ge=1, le=3650)
    syslog_remote: Optional[str] = None              # "ip:port", UDP
    users: List[User] = []

    @validator("syslog_remote")
    def _sys(cls, v):
        if not v:
            return None
        host, _, port = v.rpartition(":")
        return f"{ip4(host)}:{norm_port(port)}"


class Config(M):
    schema_version: Literal[1] = 1
    interfaces: List[Interface] = []
    gateways: List[Gateway] = []
    static_routes: List[StaticRoute] = []
    firewall: Firewall = Firewall()
    dns: Dns = Dns()
    dhcp: List[DhcpScope] = []
    ha: Ha = Ha()
    system: System = System()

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
        ifs = ids(v["interfaces"], "interface")
        gws = ids(v["gateways"], "gateway")
        ids(v["static_routes"], "route")
        addr = ids([a for a in fw.aliases if a.kind == "address"], "alias")
        port = ids([a for a in fw.aliases if a.kind == "port"], "alias")
        ids(fw.aliases, "alias"); ids(fw.rules, "rule"); ids(fw.port_forwards, "port forward")
        ids(fw.outbound, "outbound NAT"); ids(dns.records, "DNS record"); ids(v["dhcp"], "DHCP scope")
        ids(ha.virtual_ips, "virtual IP")
        lists, pols = ids(dns.blocklists, "blocklist"), ids(dns.policies, "DNS policy")
        if len({i.device for i in v["interfaces"]}) != len(v["interfaces"]):
            raise ValueError("two interfaces use the same device")
        for g in v["gateways"]:
            need([g.interface], ifs, f"gateway {g.id}")
        for r in fw.rules:
            w = f"rule {r.id}"
            need(r.interfaces + r.out_interfaces, ifs, w)
            for e in (r.source, r.destination):
                need(e.address_aliases, addr, w); need(e.port_aliases, port, w)
            if r.gateway:
                need([r.gateway], gws, w)
        for x in fw.port_forwards + fw.outbound + v["dhcp"] + ha.virtual_ips:
            need([x.interface], ifs, x.id)
        for p in dns.policies:
            need(p.blocklists, lists, f"DNS policy {p.id}")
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

    # helpers shared by the renderers
    def iface(self, id_: str) -> Interface:
        return next(i for i in self.interfaces if i.id == id_)

    def by_role(self, *roles: str) -> List[Interface]:
        return [i for i in self.interfaces if i.enabled and i.role in roles]

    def vips_on(self, iface_id: str) -> List[VirtualIP]:
        return [x for x in self.ha.virtual_ips if self.ha.enabled and x.enabled and x.interface == iface_id]
