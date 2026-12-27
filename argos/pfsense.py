"""A pfSense backup -> a proposed ARGOS document, and a report of what came, what changed and what stayed out.

`convert` touches nothing: a person reviews the result, which then goes through the normal apply with its 60 s to confirm.
The file is hostile input and holds secrets: no DTD is accepted, nothing from it is logged, and a note never quotes a secret.
When something has no exact equivalent the import closes instead of opening, and says so. Its only random output is ha.secret.
"""
import base64
import html
import ipaddress
import json
import re
import secrets
import unicodedata
import xml.etree.ElementTree as ET
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, urlsplit
from zoneinfo import ZoneInfo
from xml.parsers import expat

from pydantic.v1 import ValidationError

from . import model as m
from .auth import keep_pairing
from .engine import explain
from .modules.services import _nrpe
from .modules.vpn import Refused, read_ovpn
from .wizard import MONITORS

MAX_BYTES, MAX_ELEMENTS, MAX_DEPTH, MAX_VALUES = 10 << 20, 400_000, 40, 20_000
TESTED = "23.3"                                      # config revision: docs.netgate.com, "Versions of pfSense software"
IMPORTED, ADAPTED, SKIPPED, COVERED = "imported", "adapted", "skipped", "covered"      # covered: nothing to do, ARGOS does it or it was off
LZO = ("lzo", "yes", "no", "adaptive", "noadapt")             # every form of comp-lzo changes the packets
# Only the names that the model does not know by the same word.
PROTOCOLS = {"": "any", "tcp/udp": "tcp_udp", "carp": "vrrp", "ipv6": "41", "etherip": "97", "pim": "103", "pfsync": "240"}
BONDS = {"lacp": "802.3ad", "loadbalance": "balance-xor"}
FAMILIES = {"": "ipv4", "inet": "ipv4", "inet6": "ipv6", "inet46": "any"}

SPARE = {"mtu": "o MTU", "ipv6_subnet": "o número da sub-rede IPv6", "loss_down_pct": "o limite de perda", "latency_down_ms": "o limite de atraso",
         "weight": "o peso", "lease_minutes": "o tempo de empréstimo"}

# Sections that are only reported, when they have something inside.
LEFT_OUT = {
    "ipsec": "Túneis IPsec: crie de novo em VPN.", "wireguard": "Túneis WireGuard: crie de novo em VPN.",
    "l2tp": "Servidor L2TP: não existe no ARGOS. Use WireGuard ou OpenVPN.", "pppoes": "Servidor PPPoE: não existe no ARGOS.",
    "captiveportal": "Portal de visitantes: configure de novo em Portal de visitantes.",
    "shaper": "Controle de banda: configure de novo em Controle de banda.", "dnshaper": "Limitadores de banda: configure de novo em Controle de banda.",
    "notifications": "Avisos por e-mail ou Telegram: configure de novo em Serviços.", "wol": "Lista de computadores para ligar pela rede.",
    "bridges": "Bridges: monte de novo em Rede e DHCP.", "qinqs": "VLAN dentro de VLAN (QinQ): não existe no ARGOS.",
    "gifs": "Túneis GIF: não existem no ARGOS.", "gres": "Túneis GRE: não existem no ARGOS.",
    "igmpproxy": "Proxy IGMP: configure de novo em Serviços.",
}
KNOWN = {"version", "lastchange", "revision", "system", "interfaces", "staticroutes", "dhcpd", "dhcrelay", "dhcpdv6", "snmpd", "diag", "syslog", "nat",
         "filter", "aliases", "proxyarp", "cron", "rrd", "widgets", "openvpn", "unbound", "dnsmasq", "vlans", "laggs", "ppps", "gateways",
         "ntpd", "ca", "cert", "crl", "virtualip", "hasync", "dhcpbackend", "installedpackages", "dyndnses", "sshdata", "schedules",
         "ifgroups", "theme", *LEFT_OUT}
PACKAGES = {"squid": "", "squidguard": "", "nrpe": "", "openvpn client export utility": "",
            "pfblockerng": "escolha as listas de bloqueio em Sites e DNS e os países em Grupos de IPs e portas",
            "suricata": "configure de novo em Detecção de invasões", "snort": "configure de novo em Detecção de invasões", "haproxy": "configure de novo em Serviços",
            "wireguard": "crie de novo os túneis em VPN", "acme": "configure de novo em Serviços",
            "softflowd": "instale o pacote NetFlow e informe o coletor em Serviços"}
BUILT_IN = {"lightsquid": "os acessos por computador já ficam em Registros e Aparelhos", "ntopng": "o tráfego por computador já fica em Métricas e Aparelhos",
            "traffic totals": "o consumo de cada link já fica em Métricas", "backup": "o ARGOS já faz uma cópia por dia, depois que você define a senha dela em Serviços",
            "service watchdog": "o ARGOS já religa sozinho um serviço que parar", "system patches": "eram correções do próprio pfSense",
            "cron": "as tarefas internas do pfSense não são precisas aqui", "nmap": "era uma ferramenta de teste, não uma configuração"}
OWN_JOBS = re.compile(r"(/usr/bin/nice -n ?20 )?(/usr/sbin/newsyslog|/etc/rc\.|(/sbin/)?adjkerntz|/usr/local/sbin/expiretable|/usr/local/share/pfSense-pkg|"
                      r"/usr/local/(bin/php|pkg|www)\S*.*(pfblockerng|squid|lightsquid|suricata|snort|acme)|/usr/local/pkg/)")     # what pfSense schedules by itself


class Cannot(ValueError):
    """This item has no safe equivalent. Says why, in pt-BR."""


class Needless(Cannot):
    """Nothing is lost by leaving this item out."""


class Unused(Cannot):
    """The person said that this computer has no card for it."""


# ---------- reading the file ----------
def parse(xml: bytes) -> ET.Element:
    if len(xml) > MAX_BYTES:
        raise Refused(f"O arquivo passa de {MAX_BYTES >> 20} MB. Gere o backup sem os dados de gráficos (RRD).")
    if xml.lstrip().startswith(b"----"):
        raise Refused("O backup do pfSense está protegido por senha. No pfSense, abra Diagnostics, Backup & Restore, desmarque "
                      "\"Encrypt this configuration file\", baixe outro e envie aqui.")
    if xml.lstrip().startswith(b"{") and b'"argos-backup-' in xml[:200]:
        raise Refused("Este é um backup do próprio ARGOS. Envie em Sistema, Backup, no quadro Restaurar, com a senha dele.")
    tree, seen = ET.TreeBuilder(), [0, 0]            # elements, depth
    quoted, in_quotes = [], [False]
    parser = expat.ParserCreate("utf-8")             # fixed: the file does not get to choose another encoding

    def start(tag, attrs):
        seen[0] += 1
        seen[1] += 1
        if seen[0] > MAX_ELEMENTS or seen[1] > MAX_DEPTH:
            raise Refused("O arquivo tem itens demais para ser um backup do pfSense.")
        tree.start(tag, attrs)

    def end(tag):
        seen[1] -= 1
        tree.end(tag)

    def data(chunk):
        if in_quotes[0]:
            quoted.append(chunk)
        else:
            tree.data(chunk)

    def quotes_end():                                # pfSense escapes the text and then quotes it as well: "Jos&eacute;"
        in_quotes[0] = False
        tree.data(html.unescape("".join(quoted)))
        quoted.clear()

    def doctype(*_):                                 # every entity, internal or external, is declared in a DTD
        raise Refused("O arquivo tem uma declaração DOCTYPE, que um backup do pfSense não tem. Ele não é aceito.")
    parser.StartElementHandler, parser.EndElementHandler, parser.CharacterDataHandler = start, end, data
    parser.StartCdataSectionHandler, parser.EndCdataSectionHandler = lambda: in_quotes.__setitem__(0, True), quotes_end
    parser.StartDoctypeDeclHandler = doctype
    try:
        parser.Parse(xml, True)
    except expat.ExpatError as e:
        raise Refused(f"O arquivo não é um XML válido ou está cortado (linha {e.lineno}).") from None
    root = tree.close()
    if root.tag != "pfsense":
        raise Refused("O arquivo não é um backup completo do pfSense.")
    return root


def text(e: Optional[ET.Element], path: str) -> str:
    return (e.findtext(path) or "").strip() if e is not None else ""


def has(e: Optional[ET.Element], path: str) -> bool:
    """pfSense writes most switches as an empty element: being there means on."""
    return e is not None and e.find(path) is not None


def filled(e: Optional[ET.Element]) -> bool:
    return e is not None and any((x.text or "").strip() for x in e.iter())


def clean(value: str, limit: int = 200) -> str:
    return " ".join("".join(c if c.isprintable() else " " for c in value).split())[:limit]


def words(value: str) -> List[str]:
    return [w for w in re.split(r"[;,\s]+", value) if w]


def unique(values: List[str]) -> List[str]:
    return list(dict.fromkeys(values))


def decoded(value: str) -> str:
    try:
        return base64.b64decode(value).decode()
    except ValueError:
        return ""


def networks(value: str) -> List[str]:
    """An address, a network or a range "a-b". ValueError for anything else."""
    first, dash, last = value.partition("-")
    if dash and m.ADDRESS.match(first) and m.ADDRESS.match(last):
        a, b = ipaddress.ip_address(m.ip(first)), ipaddress.ip_address(m.ip(last))
        if a.version != b.version:
            raise ValueError("mixed range")
        return [m.norm_net(str(n)) for n in ipaddress.summarize_address_range(a, b)]
    return [m.norm_net(value)]


def port(value: str) -> str:
    return m.norm_port(value.replace(":", "-"))


def protocol_of(e: ET.Element) -> str:
    name = text(e, "protocol").lower()
    try:
        return m.norm_protocol(PROTOCOLS.get(name, name))
    except ValueError:
        raise Cannot(f"o protocolo {clean(name, 20)} não é aceito") from None


# ---------- the conversion ----------
class Import:
    """Holds the result: doc, notes and ports (pfSense card -> names of the interfaces that use it)."""

    def __init__(self, xml: bytes, devices: Optional[Dict[str, str]] = None, peer: Optional[Dict[str, str]] = None, node: str = "a"):
        self.root = parse(xml)
        self.devices, self.peer, self.node, self.other = devices or {}, peer or {}, node, "b" if node == "a" else "a"
        self.notes: List[Dict[str, str]] = []
        self.ports: Dict[str, List[str]] = {}
        self.done: Dict[str, List[str]] = {}         # section -> what came as it was
        self.used: Dict[str, set] = {}
        self.doc: Dict[str, Any] = {"schema_version": 1, "interfaces": [], "gateways": [], "static_routes": [], "dhcp": [], "dhcp_relays": [], "packages": [],
                                    "firewall": {k: [] for k in ("aliases", "rules", "port_forwards", "outbound", "one_to_one")},
                                    "dns": {}, "ha": {}, "vpn": {}, "services": {}, "system": {}}
        self.fw = self.doc["firewall"]
        self.names = {e.tag: clean(text(e, "descr"), 60) or e.tag.upper() for e in self.all("interfaces/*")}
        for step in (self.interfaces, self.virtual_ips, self.gateways, self.vpn, self.routes, self.aliases, self.schedules, self.rules,
                     self.forwards, self.outbound, self.one_to_one, self.filter, self.dhcp, self.relay, self.dns, self.ddns, self.nrpe, self.system,
                     self.rest):
            step()
        self.notes[:0] = [{"status": IMPORTED, "section": s, "text": f"{len(x)}: {', '.join(x[:30])}" + (" e outros." if len(x) > 30 else ".")}
                          for s, x in self.done.items()]

    # ----- helpers -----
    def all(self, path: str) -> List[ET.Element]:
        return self.root.findall(path)

    def note(self, status: str, section: str, what: str) -> None:
        self.notes.append({"status": status, "section": section, "text": what})

    def ident(self, pool: str, name: str, limit: int = 31, plain: bool = False) -> str:
        """A unique id made from a free name."""
        used = self.used.setdefault(pool, set())
        base = unicodedata.normalize("NFKD", name).encode("ascii", "ignore").decode().lower()
        base = re.sub(r"[^a-z0-9]+", "" if plain else "_", base).strip("_")[:limit].rstrip("_") or "item"
        id_, n = base, 2
        while id_ in used:
            tail = f"{'' if plain else '_'}{n}"
            id_, n = base[:limit - len(tail)] + tail, n + 1
        used.add(id_)
        return id_

    def add(self, into: list, section: str, label: str, kind, /, **fields) -> Optional[dict]:
        """Item by item: one that the model refuses is reported and does not spoil the others."""
        try:
            item = kind(**fields)
        except ValidationError as e:
            odd = {x["path"] for x in explain(e)}
            if odd <= set(SPARE):                    # not worth a link, a network or its DHCP: only the value stays out
                self.note(ADAPTED, section, f"{label}: valor fora do que o ARGOS aceita ({', '.join(SPARE[k] for k in sorted(odd))}). Ficou o padrão.")
                return self.add(into, section, label, kind, **{k: v for k, v in fields.items() if k not in odd})
            why = "; ".join(f"{x['path']}: {x['message']}" if x["path"] else x["message"] for x in explain(e))
            self.note(SKIPPED, section, f"{label}: {clean(why, 300)}.")
            return None
        into.append(json.loads(item.json(exclude_defaults=True)))
        self.done.setdefault(section, []).append(label)
        return into[-1]

    # ----- network -----
    def card(self, name: str, who: str, inside: int = 0) -> Dict[str, Any]:
        """Model fields for a pfSense device: a card, a VLAN or a group of cards."""
        if inside > 3:
            raise Cannot("tem placas dentro de placas demais")
        vlan = next((v for v in self.all("vlans/vlan") if text(v, "vlanif") == name), None)
        if vlan is not None:
            parent = self.card(text(vlan, "if"), who, inside + 1)["device"]
            return {"device": f"{parent}.{text(vlan, 'tag')}", "vlan_parent": parent, "vlan_id": text(vlan, "tag")}
        lagg = next((x for x in self.all("laggs/lagg") if text(x, "laggif") == name), None)
        if lagg is not None:
            proto, new, members = text(lagg, "proto"), name not in self.bonds, []
            for x in words(text(lagg, "members")):
                try:
                    members.append(self.card(x, who, inside + 1)["device"])
                except Unused:
                    if new:
                        self.note(ADAPTED, "Interfaces", f"{who}: o grupo de placas ficou sem {clean(x, 20)}, que não será usada.")
            if not members:
                raise Unused("nenhuma placa dela será usada neste computador")
            if new and proto in BONDS:
                self.note(ADAPTED, "Interfaces", f"{who}: o grupo de placas {clean(name, 20)} divide o tráfego entre as placas. O switch precisa estar "
                                                 "configurado para isso, como já estava no pfSense.")
            elif new and proto != "failover":
                self.note(ADAPTED, "Interfaces", f"{who}: o grupo de placas {clean(name, 20)} passa a ter uma placa ativa e as outras de reserva.")
            self.bonds[name] = {"device": name, "kind": "bond", "members": members, "bond_mode": BONDS.get(proto, "active-backup")}
            return dict(self.bonds[name])
        if not name or re.match(r"(bridge|gif|gre|ipsec|enc|tun|wg|l2tp|pptp|ppp|qinq|ovpn)", name):
            raise Cannot("é de um tipo que o importador não converte")
        users = self.ports.setdefault(name, [])
        if who not in users:
            users.append(who)
        if self.devices.get(name) == "":
            raise Unused(f"a placa {clean(name, 20)} não será usada neste computador")
        return {"device": self.devices.get(name, name)}

    def suggest(self) -> Dict[str, str]:
        """A likely address of the other firewall on each network of the pair that lacks one: the neighbour of this one's."""
        out: Dict[str, str] = {}
        for i in self.doc["interfaces"]:
            e = self.root.find(f"interfaces/{i['id']}")
            if e is None or i["id"] == self.sync or not any(text(v, "mode") == "carp" and text(v, "interface") == i["id"] for v in self.all("virtualip/vip")):
                continue
            try:
                mine = ipaddress.ip_interface(f"{text(e, 'ipaddr')}/{text(e, 'subnet')}")
                near = [mine.ip + 1, mine.ip - 1, mine.ip + 2, mine.ip - 2]
            except ValueError:
                continue
            d = self.root.find(f"dhcpd/{i['id']}")
            busy = {text(x, "ipaddr") for x in (d.findall("staticmap") if d is not None else [])} | {(x.text or "").strip() for x in (d.findall("dnsserver") if d is not None else [])}
            pools = [(ipaddress.ip_address(text(x, "from")), ipaddress.ip_address(text(x, "to"))) for x in (d.iter("range") if d is not None else [])
                     if m.ADDRESS.match(text(x, "from")) and m.ADDRESS.match(text(x, "to"))]
            free = next((a for a in near if a in mine.network and a not in (mine.network.network_address, mine.network.broadcast_address)
                         and str(a) not in busy | self.own and not any(p[0].version == a.version and p[0] <= a <= p[1] for p in pools)), None)
            if free:
                out[i["id"]] = f"{free}/{mine.network.prefixlen}"
        return out

    def peer_address(self, key: str, e: ET.Element) -> List[str]:
        """The other firewall on this network: from the backup on SYNC, from the person elsewhere."""
        given = text(self.root, "hasync/pfsyncpeerip") if key == self.sync else ""
        given = f"{given}/{text(e, 'subnet')}" if given else self.peer.get(key, "").strip()
        if not given or not m.ADDRESS.match(text(e, "ipaddr")):
            return []
        try:
            mine, theirs = ipaddress.ip_interface(f"{text(e, 'ipaddr')}/{text(e, 'subnet')}"), ipaddress.ip_interface(m.ip_if(given))
        except ValueError:
            theirs = None
        if theirs is None or theirs.network != mine.network or theirs == mine:
            raise Refused(f"O endereço do outro firewall em {self.names[key]} precisa ser outro da mesma rede, como 192.168.0.3/24.")
        return [str(theirs)]

    def interfaces(self) -> None:
        self.nets: Dict[str, List[str]] = {}         # interface -> its networks, for rules that say "LAN net"
        self.own: set = set()                        # every address of the firewall itself
        self.vpn_on: Dict[str, str] = {}             # interface -> ovpnc1
        self.bonds: Dict[str, Dict[str, Any]] = {}   # lagg0 -> its fields
        self.unused: Dict[str, List[Any]] = {}       # interface without a card here -> its networks
        self.sync = text(self.root, "hasync/pfsyncinterface")
        self.tracked = set()                         # networks whose computers really got IPv6 from a link
        for e in self.all("interfaces/*"):
            v6 = self.root.find(f"dhcpdv6/{e.tag}")
            if text(e, "ipaddrv6") == "track6" and (has(v6, "enable") or text(v6, "ramode") not in ("", "disabled")):
                self.tracked.add(e.tag)
        lends = {text(e, "track6-interface") for e in self.all("interfaces/*") if e.tag in self.tracked}
        for e in self.all("interfaces/*"):
            key, dev, addr, name = e.tag, text(e, "if"), text(e, "ipaddr"), self.names[e.tag]
            if dev.startswith("ovpn"):
                self.vpn_on[key] = dev
                continue
            wan = key == "wan" or key != "lan" and (addr in ("dhcp", "pppoe") or bool(text(e, "gateway")))
            f: Dict[str, Any] = {"mode": "static"}
            mine = [f"{text(e, a)}/{text(e, b)}" for a, b in (("ipaddr", "subnet"), ("ipaddrv6", "subnetv6")) if m.ADDRESS.match(text(e, a))]
            try:
                if addr == "pppoe":
                    ppp = next((p for p in self.all("ppps/ppp") if text(p, "if") == dev), None)
                    if ppp is None:
                        raise Cannot("os dados do PPPoE não estão no arquivo")
                    dev = text(ppp, "ports")
                    f = {"mode": "pppoe", "pppoe_user": text(ppp, "username"), "pppoe_password": decoded(text(ppp, "password"))}
                elif addr == "dhcp":
                    f = {"mode": "dhcp"}
                elif addr and not m.ADDRESS.match(addr):
                    raise Cannot(f"o modo {clean(addr, 20)} não existe no ARGOS")
                f.update(self.card(dev, name))
            except Cannot as why:
                self.note(SKIPPED, "Interfaces", f"{name}: {why}. O que dependia dela também ficou de fora.")
                if isinstance(why, Unused):
                    self.unused[key] = []
                    for a in mine:
                        try:
                            self.unused[key].append(ipaddress.ip_interface(a).network)
                        except ValueError:
                            pass                     # a broken mask: nothing can depend on it
                    self.own |= {a.split("/")[0] for a in mine}
                continue
            theirs = self.peer_address(key, e)
            if mine:
                f["addresses"] = {self.node: mine, **({self.other: theirs} if theirs else {})}
            v6 = text(e, "ipaddrv6")
            if v6 in ("dhcp6", "slaac") and key in lends:
                f["ipv6"] = "auto"
            elif key in self.tracked:
                sub = text(e, "track6-prefix-id") or "0"
                f.update(ipv6_from=text(e, "track6-interface"), ipv6_subnet=int(sub, 16) if re.fullmatch(r"[0-9a-fA-F]{1,4}", sub) else 0)
            elif v6 and not m.ADDRESS.match(v6):
                self.note(COVERED, "Interfaces", f"{name}: o IPv6 automático ficou desligado, porque o pfSense não o entregava aos computadores. "
                                                 "Dá para ligar em Rede e DHCP.")
            if text(e, "mtu"):
                f["mtu"] = text(e, "mtu")
            mac = text(e, "spoofmac")
            if mac and "vlan_parent" not in f and self.valid(m.Interface, id="x", device="x", role="opt", mac_address={self.node: mac}):
                f["mac_address"] = {self.node: mac}
                self.note(ADAPTED, "Interfaces", f"{name}: o MAC trocado veio só para este firewall. Desligue o pfSense antes de aplicar, porque dois "
                                                 "aparelhos com o mesmo MAC não funcionam. Se a operadora aceita um só MAC, o segundo firewall não navega por ela.")
            elif mac:
                self.note(SKIPPED, "Interfaces", f"{name}: o MAC trocado, " + ("porque uma VLAN usa o MAC da placa dela." if "vlan_parent" in f else "que não é válido."))
            if wan and (has(e, "blockpriv") or has(e, "blockbogons")):
                f["block_private"] = True
            if text(e, "mss"):
                self.note(SKIPPED, "Interfaces", f"{name}: o MSS fixo.")
            role = "lan" if key == "lan" else "wan" if wan else "sync" if key == self.sync else "opt"
            if self.add(self.doc["interfaces"], "Interfaces", f"{name} ({key})", m.Interface, id=key, role=role, enabled=has(e, "enable"),
                        description=name, **f):
                self.nets[key] = [m.norm_net(a) for a in mine]
                self.own |= {a.split("/")[0] for a in mine}
        taken = {i["device"] for i in self.doc["interfaces"]}
        for name in sorted({i.get("vlan_parent") for i in self.doc["interfaces"]} & set(self.bonds) - taken):
            self.add(self.doc["interfaces"], "Interfaces", f"{clean(name, 20)} (grupo de placas)", m.Interface, id=self.ident("carrier", f"grupo_{name}"),
                     role="opt", mode="static", description=f"Grupo de placas {clean(name, 20)}", **self.bonds[name])      # without it the VLANs have no parent
        self.role = {i["id"]: i["role"] for i in self.doc["interfaces"]}
        if "lan" in self.unused:
            raise Refused(f"Escolha uma placa para {self.names['lan']}: sem a rede interna o firewall não funciona.")
        if self.unused and not any(i["role"] == "wan" and i.get("enabled", True) for i in self.doc["interfaces"]):
            raise Refused("Escolha uma placa para pelo menos um link de internet.")
        for i in self.doc["interfaces"]:
            if i.get("ipv6_from") and i["ipv6_from"] not in self.role:
                del i["ipv6_from"]
                i.pop("ipv6_subnet", None)
                self.note(SKIPPED, "Interfaces", f"{self.names[i['id']]}: o IPv6 automático, que vinha de um link que não foi importado.")
        guarded = [i["description"] for i in self.doc["interfaces"] if i.get("block_private")]
        if guarded:
            self.note(ADAPTED, "Interfaces", f"{', '.join(guarded)}: o bloqueio de redes privadas e bogons virou \"Recusar origem privada ou reservada\". Em um teste "
                                             "atrás de outro roteador, os redirecionamentos não abrem a partir da rede dele.")

    def virtual_ips(self) -> None:
        """The office's gateway is usually a virtual address: it must keep answering even with a single firewall."""
        vips = self.all("virtualip/vip")
        self.vip_on = {f"_vip{text(v, 'uniqid')}": text(v, "interface") for v in vips}
        carp = [v for v in vips if text(v, "mode") == "carp" and text(v, "interface") in self.role]
        where = {i["id"]: i for i in self.doc["interfaces"]}
        sync = where.get(self.sync, {}).get("addresses", {})
        lacks = sorted({text(v, "interface") for v in carp} - {i for i, x in where.items() if self.other in x.get("addresses", {})})
        pair = bool(carp) and set(sync) == {"a", "b"} and not lacks
        items: List[dict] = []
        for v in vips:
            mode, key, address = text(v, "mode"), text(v, "interface"), f"{text(v, 'subnet')}/{text(v, 'subnet_bits')}"
            key = self.vip_on.get(key, key)
            if key in self.unused:
                self.own.add(text(v, "subnet"))
            label = f"{clean(address, 50)} em {self.names.get(key, clean(key, 20))}"
            if mode not in ("carp", "ipalias") or key not in self.role or where[key].get("mode") != "static":
                self.note(SKIPPED, "IP virtual", f"{label}: precisa de uma interface importada, com IP fixo, e do tipo CARP ou IP Alias.")
                continue
            try:
                address = m.ip_if(address)
            except ValueError:
                self.note(SKIPPED, "IP virtual", f"{label}: endereço inválido.")
                continue
            if mode == "carp" and pair:
                if not self.add(items, "IP virtual", label, m.VirtualIP, id=self.ident("vip", f"vip_{key}"), interface=key,
                                address=address, vrid=text(v, "vhid")):
                    continue
            else:
                where[key].setdefault("addresses", {}).setdefault(self.node, []).append(address)
                self.note(ADAPTED, "IP virtual", f"{label}: ficou neste firewall, como endereço fixo." + (
                    " Os computadores continuam saindo por ele, mas o outro firewall não assume se este parar." if mode == "carp" else ""))
            self.own.add(address.split("/")[0])
        reserve = any(text(v, "advskew").isdigit() and int(text(v, "advskew")) >= 100 for v in carp)
        if pair and reserve != (self.node == "b"):   # the file is the other firewall's: each one keeps the addresses it had
            self.node, self.other = self.other, self.node
            for i in self.doc["interfaces"]:
                for k in ("addresses", "mac_address"):
                    if i.get(k):
                        i[k] = {("b" if n == "a" else "a"): x for n, x in i[k].items()}
            sync = where[self.sync]["addresses"]
            self.note(ADAPTED, "Alta disponibilidade", f"O backup é do firewall {'reserva' if reserve else 'principal'}. Os endereços dele foram para o "
                                                       f"firewall {2 if reserve else 1}, e os do outro para o firewall {1 if reserve else 2}.")
        host = text(self.root, "system/hostname")
        nodes = {"a": {"name": "argos-a", "priority": 150}, "b": {"name": "argos-b", "priority": 100}}
        if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]{0,40}", host):
            nodes[self.node]["name"] = host
            self.done.setdefault("Sistema", []).append(f"nome do firewall ({host})")
            twin = re.sub(r"[12](?=\D*$)", lambda x: "21"[int(x[0]) - 1], host)          # frw01-office and frw02-office
            if carp and twin != host:
                nodes[self.other]["name"] = twin
                self.note(ADAPTED, "Sistema", f"O outro firewall recebeu o nome {twin}, porque o arquivo só traz o deste. Dá para trocar em Alta disponibilidade.")
        if pair:
            for n in nodes:
                nodes[n]["sync_address"] = sync[n][0].split("/")[0]
            self.doc["ha"] = {"enabled": True, "sync_interface": self.sync, "secret": secrets.token_hex(32), "virtual_ips": items}
            self.note(ADAPTED, "Alta disponibilidade", "Ligada. A senha do CARP e o login de sincronização não vêm. Se os dois ARGOS já formam um par, "
                                                       "ele continua; se não, pareie o segundo pela tela Alta disponibilidade.")
        elif carp:
            why = (f"informe o endereço do outro firewall em {', '.join(self.names[k] for k in lacks)}" if lacks and set(sync) == {"a", "b"}
                   else f"a placa de {self.names[self.sync]} não será usada" if self.sync in self.unused
                   else "o arquivo não tem uma interface de sincronização com IP fixo e o endereço do par")
            self.note(ADAPTED, "Alta disponibilidade", f"Ficou desligada: {why}.")
        self.doc["ha"]["nodes"] = nodes
        if reserve and not pair:
            self.note(ADAPTED, "Alta disponibilidade", "O backup parece ser do firewall reserva. Confira os endereços de cada um.")

    def gateways(self) -> None:
        self.gw: Dict[str, str] = {}                 # pfSense name -> id
        self.gw_on: Dict[str, str] = {}              # interface -> id
        self.hop: Dict[str, str] = {}                # pfSense name -> address, for static routes
        items = list(self.all("gateways/gateway_item"))
        listed = {(text(g, "interface"), text(g, "ipprotocol") or "inet") for g in items}
        for i in self.doc["interfaces"]:             # pfSense creates these by itself and only saves them when edited
            if i["role"] == "wan" and (i["id"], "inet") not in listed and i.get("mode") in ("dhcp", "pppoe"):
                g = ET.Element("gateway_item")
                for k, v in (("interface", i["id"]), ("gateway", "dynamic"),
                             ("name", re.sub(r"\W", "", self.names[i["id"]]).upper() + f"_{i['mode'].upper()}")):
                    ET.SubElement(g, k).text = v
                items.append(g)
        self.groups: Dict[str, List[Tuple[int, str]]] = {}
        for g in self.all("gateways/gateway_group"):
            parts = [(x.text or "").split("|") for x in g.findall("item")]
            self.groups[text(g, "name")] = sorted((int(p[1]), p[0]) for p in parts if len(p) > 1 and p[1].isdigit())
        self.default = text(self.root, "gateways/defaultgw4").strip("-")
        tiers = {name: tier for tier, name in self.groups.get(self.default) or [(1, self.default)] * bool(self.default)}
        spare, extra = iter(MONITORS), []
        for g in items:
            name, key, address = text(g, "name"), text(g, "interface"), text(g, "gateway")
            label, six = clean(name, 40), text(g, "ipprotocol") == "inet6"
            if key in self.unused:
                self.note(SKIPPED, "Links", f"{label}: a placa de {self.names[key]} não será usada.")
                continue
            if m.ADDRESS.match(address):
                self.hop[name] = address
            if self.role.get(key) != "wan" or six and address == "dynamic":
                if key not in self.vpn_on and address != "dynamic":
                    self.note(SKIPPED, "Links", f"{label}: não é de um link de internet. Serve só às rotas estáticas dele.")
                continue
            monitor = text(g, "monitor")
            if not monitor or has(g, "monitor_disable"):
                monitor = next(spare, MONITORS[0]) if address == "dynamic" else address
                self.note(ADAPTED, "Links", f"{label}: não tinha um endereço de teste. O ARGOS vai testar o link com {clean(monitor, 45)}.")
            f = {k: v for k, v in (("loss_down_pct", text(g, "losshigh")), ("latency_down_ms", text(g, "latencyhigh")),
                                   ("weight", text(g, "weight"))) if v}
            tier = tiers.get(name) or max(tiers.values(), default=0) + 1 + len(extra)
            made = self.add(self.doc["gateways"], "Links", label, m.Gateway, id=self.ident("gw", name), interface=key, monitor=monitor,
                            address="dhcp" if address == "dynamic" else address, tier=min(tier, 5), enabled=not has(g, "disabled"),
                            description=clean(text(g, "descr")), **f)
            if made:
                self.gw[name] = made["id"]
                self.gw_on.setdefault(key, made["id"])
                if name not in tiers:
                    extra.append(label)
        late = extra if tiers else extra[1:]
        if late:
            self.note(ADAPTED, "Links", f"{', '.join(late)}: no pfSense não assumia sozinho. No ARGOS assume quando os outros caem.")
        for name in self.groups:
            if name != self.default:
                self.note(ADAPTED, "Links", f"Grupo {clean(name, 40)}: as regras que o usam passam a preferir o primeiro link dele. "
                                            "Se ele cair, vale a ordem geral dos links.")

    def gateway(self, name: str) -> Optional[str]:
        """The id for a rule, a DDNS name or a VPN. None: whichever link is active."""
        if not name or name in ("default", self.default):
            return None
        for n in [x for _, x in self.groups.get(name, [])] or [name]:
            if n in self.gw:
                return self.gw[n]
        raise Cannot(f"o link {clean(name, 40)} não foi importado")

    def link_of(self, name: str) -> Optional[str]:
        """The same, from the interface field of a VPN or a DDNS name: an interface, a virtual address or a group."""
        name = self.vip_on.get(name, name)
        self.usable(name)
        return self.gw_on.get(name) or self.gateway(name if name in self.groups else "")

    def usable(self, key: str) -> None:
        if key in self.unused:
            raise Cannot(f"a placa de {self.names[key]} não será usada")

    def reachable(self, address: str) -> None:
        """A port opened to a network that this computer does not have would send the visitor to the internet."""
        ip = ipaddress.ip_network(address, strict=False)
        for key, nets in self.unused.items():
            if any(ip.version == n.version and ip.overlaps(n) for n in nets):
                self.usable(key)

    def routes(self) -> None:
        for e in self.all("staticroutes/route"):
            label, via = clean(text(e, "network"), 60), self.hop.get(text(e, "gateway"))
            if not via:
                self.note(SKIPPED, "Rotas", f"{label}: o próximo salto não foi importado ou não tem endereço fixo.")
                continue
            self.add(self.doc["static_routes"], "Rotas", label, m.StaticRoute, id=self.ident("route", f"rota_{label}"), network=text(e, "network"),
                     via=via, enabled=not has(e, "disabled"), description=clean(text(e, "descr")))

    # ----- VPN -----
    def vpn(self) -> None:
        self.link: Dict[str, str] = {}               # ovpnc1 -> interface id
        links: List[dict] = []
        for e in self.all("openvpn/openvpn-client"):
            name = clean(text(e, "description"), 60) or f"cliente {clean(text(e, 'vpnid'), 10)}"
            try:
                fields = self.ovpn(e, name)
                fields["gateway"] = self.link_of(text(e, "interface"))
                fields["networks"] = [n for v in words(text(e, "remote_network")) for n in networks(v)]
            except (Cannot, Refused) as why:
                self.note(SKIPPED, "VPN", f"{name}: {str(why).rstrip('.')}.")
                continue
            except ValueError:
                self.note(SKIPPED, "VPN", f"{name}: uma das redes remotas não foi entendida.")
                continue
            made = self.add(links, "VPN", name, m.OvpnLink, id=self.ident("vpn", name, 10, plain=True), description=name,
                            enabled=False, **fields)
            if made:
                self.link[f"ovpnc{text(e, 'vpnid')}"] = f"vpn_{made['id']}"
                self.note(ADAPTED, "VPN", f"{name}: veio desligada. Desligue no pfSense e só então ligue em VPN, ou os dois derrubam a conexão um do outro.")
        if links:
            self.doc["packages"].append("openvpn")
            self.doc["vpn"]["openvpn_links"] = links
        for e in self.all("openvpn/openvpn-server"):
            self.note(SKIPPED, "VPN", f"Servidor OpenVPN {clean(text(e, 'description'), 60)}: crie de novo em VPN e entregue arquivos novos às pessoas.")

    def ovpn(self, e: ET.Element, name: str) -> Dict[str, Any]:
        """Writes the client as an .ovpn text and hands it to the VPN module, so both ways in obey the same checks."""
        if text(e, "mode") != "p2p_tls" or text(e, "dev_mode") == "tap":
            raise Cannot("só VPN com certificados e em modo tun é aceita")
        if text(e, "proxy_addr"):
            raise Cannot("ela sai por um proxy, o que o ARGOS não faz")
        ca, cert = (next((x for x in self.all(tag) if text(x, "refid") == text(e, f"{tag}ref")), None) for tag in ("ca", "cert"))
        if ca is None or cert is None:
            raise Cannot("os certificados dela não estão no arquivo")
        try:
            server, number = m.norm_host(text(e, "server_addr")), m.norm_port(text(e, "server_port") or "1194")
        except ValueError:
            raise Cannot("o endereço do servidor não é válido") from None
        lines = ["client", f"remote {server} {number} {'tcp' if text(e, 'protocol').upper().startswith('TCP') else 'udp'}"]
        lines += [f"{o} {v}" for o, v in (("auth", text(e, "digest")), ("data-ciphers-fallback", text(e, "data_ciphers_fallback")))
                  if re.fullmatch(r"[A-Za-z0-9-]+", v)]
        packing = text(e, "compression").lower()     # allow_compression alone says nothing about what is in use
        if packing in LZO:
            lines.append("comp-lzo")
        elif packing not in ("", "none"):
            self.note(ADAPTED, "VPN", f"{name}: a compressão {clean(packing, 20)} ficou desligada. Se conectar e não passar nada, desligue no servidor.")
        blocks = {"ca": decoded(text(ca, "crt")), "cert": decoded(text(cert, "crt")), "key": decoded(text(cert, "prv"))}
        if text(e, "tls"):
            kind = {"": "tls-auth", "auth": "tls-auth", "crypt": "tls-crypt"}.get(text(e, "tls_type"))
            if not kind:
                raise Cannot("o tipo da chave TLS dela não é aceito")
            blocks[kind] = decoded(text(e, "tls"))
            way = {"": "1", "default": "1", "0": "0", "1": "1"}.get(text(e, "tlsauth_keydir"))
            lines += [f"key-direction {way}"] if way else []
        lines += [f"<{k}>\n{v.strip()}\n</{k}>" for k, v in blocks.items()]
        fields, about = read_ovpn("\n".join(lines) + "\n")
        for n in about["notes"]:
            self.note(ADAPTED, "VPN", f"{name}: {n}")
        if filled(e.find("custom_options")):
            self.note(SKIPPED, "VPN", f"{name}: as opções personalizadas. Confira se alguma faz falta.")
        return {**fields, "username": text(e, "auth_user"), "password": text(e, "auth_pass")}

    # ----- aliases and schedules -----
    def aliases(self) -> None:
        self.raw = {text(a, "name"): a for a in self.all("aliases/alias")}
        self.values: Dict[str, Tuple[List[str], List[str]]] = {}
        self.alias: Dict[str, Tuple[str, str]] = {}  # name -> (kind, id)
        self.partial = set()
        for name, a in self.raw.items():
            kind, label = text(a, "type"), clean(name, 60)
            base = dict(id=self.ident("alias", name), description=clean(f"{name}: {text(a, 'descr')}".rstrip(": ")))
            if kind in ("url", "urltable"):
                urls = [text(a, "url")] if text(a, "url") else [(x.text or "").strip() for x in a.findall("aliasurl")]
                days = text(a, "updatefreq")
                hours = min(int(days[:4]) * 24, 720) if days.isdigit() and int(days[:4]) else 24
                made = self.add(self.fw["aliases"], "Grupos de IPs e portas", label, m.Alias, kind="url", values=urls, update_hours=hours, **base)
            elif kind in ("host", "network", "port"):
                found, lost = self.expand(name, ())
                names = [v for v in unique(lost) if "." in v and v not in self.raw and self.valid(m.Alias, id="x", kind="host", values=[v])]
                if names and kind != "port" and len(found) + len(names) <= 500:
                    lost = [v for v in lost if v not in names]
                    made = self.add(self.fw["aliases"], "Grupos de IPs e portas", label, m.Alias, kind="host", values=found + names, **base)
                else:
                    made = self.add(self.fw["aliases"], "Grupos de IPs e portas", label, m.Alias, kind="port" if kind == "port" else "address",
                                    values=found, **base)
                if lost and made:
                    self.partial.add(name)
                    self.note(ADAPTED, "Grupos de IPs e portas", f"{label}: veio sem {len(lost)} item(ns) que o ARGOS não aceita ali: "
                                                   f"{clean(', '.join(lost[:10]), 300)}.")
            else:
                self.note(SKIPPED, "Grupos de IPs e portas", f"{label}: o tipo {clean(kind, 20)} não é convertido.")
                continue
            if made:
                self.alias[name] = made["kind"], made["id"]

    def expand(self, name: str, above: tuple) -> Tuple[List[str], List[str]]:
        """(values, what could not be read) of an alias, the ones inside it included."""
        if name in self.values:
            return self.values[name]
        if len(above) > MAX_DEPTH or name in above:
            return [], [name]
        a, found, lost = self.raw[name], [], []
        if text(a, "type").startswith("url"):        # its addresses are only known after a download
            return [], [name]
        for v in text(a, "address").split():
            try:
                more, missing = (self.expand(v, (*above, name)) if v in self.raw
                                 else ([port(v)] if text(a, "type") == "port" else networks(v), []))
            except ValueError:
                more, missing = [], [v]
            found += more
            lost += missing
            if len(found) > MAX_VALUES:              # the model refuses it
                break
        self.values[name] = unique(found), lost
        return self.values[name]

    def addresses(self, names: List[str]) -> Tuple[List[str], List[str]]:
        """(networks, what could not be read) of a mix of addresses and aliases."""
        found, lost = [], []
        for w in names:
            try:
                more, missing = self.expand(w, ()) if w in self.raw else (networks(w), [])
            except ValueError:
                more, missing = [], [w]
            found += more
            lost += missing
        return unique(found), lost

    def schedules(self) -> None:
        self.when: Dict[str, List[Dict[str, Any]]] = {}   # absent: it could not be converted
        for s in self.all("schedules/schedule"):
            name, spans = text(s, "name"), []
            for t in s.findall("timerange"):
                days, hours = text(t, "position"), re.fullmatch(r"(\d{1,2}):([0-5]\d)-(\d{1,2}):([0-5]\d)", text(t, "hour"))
                if text(t, "month") or not hours or not re.fullmatch(r"[1-7](,[1-7])*", days):
                    spans = []
                    break
                a, b, c, d = map(int, hours.groups())
                spans.append({"days": [int(x) - 1 for x in days.split(",")], "start": f"{a % 24:02}:{b:02}", "end": "23:59" if c == 24 else f"{c:02}:{d:02}"})
            if spans:
                self.when[name] = spans
            else:
                self.note(SKIPPED, "Horários", f"{clean(name, 60)}: só horários por dia da semana são convertidos.")

    # ----- firewall -----
    def where(self, key: str) -> List[str]:
        """Interface ids for one name used in a rule."""
        self.usable(key)
        if key in self.role:
            return [key]
        if self.vpn_on.get(key) in self.link:
            return [self.link[self.vpn_on[key]]]
        if key == "openvpn" and self.link:
            return sorted(self.link.values())
        group = next((g for g in self.all("ifgroups/ifgroupentry") if text(g, "ifname") == key), None)
        if group is not None and key not in self.names:
            return [i for x in words(text(group, "members")) if x in self.names and x not in self.unused for i in self.where(x)]
        raise Cannot(f"a interface {self.names.get(key, clean(key, 30))} não foi importada")

    def one(self, key: str) -> str:
        """The same, where the model takes a single interface."""
        ids = self.where(key)
        if not ids:
            raise Cannot("nenhuma interface dela foi importada")
        return ids[0]

    def endpoint(self, e: Optional[ET.Element]) -> Tuple[Dict[str, Any], bool]:
        """(fields of an Endpoint, is it the firewall itself)."""
        out: Dict[str, Any] = {}
        net, address, number, me = text(e, "network"), text(e, "address"), text(e, "port"), False
        if net == "(self)" or net.endswith("ip") and net[:-2] in self.names:
            me = True
        elif net in self.names:
            self.usable(net)
            if not self.nets.get(net):
                raise Cannot(f"a rede de {self.names[net]} não é fixa")
            out["addresses"] = self.nets[net]
        else:
            address = net or address
        if address in self.alias:
            kind, id_ = self.alias[address]
            if kind == "port":
                raise Cannot("usa um grupo de portas como endereço")
            out["address_aliases"] = [id_]
        elif address in self.own:
            me = True
        elif address:
            try:
                out["addresses"] = networks(address)
            except ValueError:
                raise Cannot(f"o endereço {clean(address, 60)} não foi entendido") from None
        if has(e, "not"):
            if me:                                   # "all but the firewall" is all that goes through it
                me = False
            elif out:
                out["invert"] = True
            else:
                raise Cannot("usa \"não\" sem um endereço")
        if number and number != "any":
            if self.alias.get(number, ("",))[0] == "port":
                out["port_aliases"] = [self.alias[number][1]]
            else:
                try:
                    out["ports"] = [port(number)]
                except ValueError:
                    raise Cannot(f"a porta {clean(number, 30)} não foi entendida") from None
        return out, me

    def only(self, e: Optional[ET.Element]) -> List[str]:
        """The networks of a source, for the parts of the model that take no alias. [] is any, so it needs the word any."""
        if has(e, "any") or text(e, "network") == "any":
            return []
        fields, me = self.endpoint(e)
        if me or fields.get("invert") or text(e, "port"):
            raise Cannot("a origem usa \"não\", porta ou o próprio firewall")
        found, lost = (fields["addresses"], []) if fields.get("addresses") else self.addresses([text(e, "address") or text(e, "network")])
        if found and lost:
            raise Cannot("a origem mistura endereços e nomes, e aqui o ARGOS só aceita endereços")
        if not found:
            raise Cannot("a origem permitida não foi entendida")
        return found

    def rules(self) -> None:
        rules = self.all("filter/rule")
        groups = {text(g, "ifname") for g in self.all("ifgroups/ifgroupentry")} | {"openvpn"}
        rules.sort(key=lambda r: 0 if has(r, "floating") else 1 if text(r, "interface") in groups else 2)   # the order pfSense applies
        self.linked = {text(r, "associated-rule-id"): r for r in rules if text(r, "associated-rule-id")}
        automatic = 0
        for n, r in enumerate(rules):
            kind = text(r, "type") or "pass"
            on = ", ".join(self.names.get(k, clean(k, 20)) for k in words(text(r, "interface"))) or "todas"
            label = f"{clean(text(r, 'descr'), 80) or 'Sem descrição'} [{on}]"
            # The port forward opens the way by itself, but after every rule: a later block would win over it.
            if text(r, "associated-rule-id") and not any(
                    text(x, "interface") == text(r, "interface") and text(x, "type") in ("block", "reject") and not has(x, "disabled")
                    for x in rules[n + 1:]):
                automatic += 1
                continue
            try:
                self.rule(r, kind, label)
            except Needless as why:
                self.note(COVERED, "Regras", f"{label}: {why}.")
            except Cannot as why:
                self.note(SKIPPED, "Regras", f"{label}: {why}." + ("" if kind == "pass" else " Era um bloqueio: refaça à mão."))
        if automatic:
            self.note(ADAPTED, "Regras", f"{automatic} regra(s) criada(s) pelos redirecionamentos não foram copiadas: o redirecionamento já abre a passagem.")
        if rules:
            self.note(ADAPTED, "Regras", "As regras valem para o que atravessa o firewall. O acesso ao próprio firewall segue o padrão do ARGOS: "
                                         "painel e SSH pela LAN e pela SYNC.")

    def rule(self, r: ET.Element, kind: str, label: str) -> None:
        action = {"pass": "allow", "block": "drop", "reject": "reject"}.get(kind)
        if not action:
            raise Cannot("é uma regra de controle de banda")
        if has(r, "floating") and not has(r, "quick"):
            raise Cannot("é flutuante sem \"quick\", e no ARGOS vale sempre a primeira regra que combina")
        if any(text(r, k) for k in ("tagged", "os", "dscp", "vlanprio", "tcpflags1", "tcpflags2")):
            raise Cannot("depende de marca, sistema operacional ou outro critério que o ARGOS não tem")
        protocol, family = protocol_of(r), FAMILIES.get(text(r, "ipprotocol"))
        if not family:
            raise Cannot("não é de IPv4 nem de IPv6")
        keys = [k for k in words(text(r, "interface")) if k != "any"]
        if keys == [self.sync] and action == "allow":
            raise Needless("o ARGOS abre sozinho o que os dois firewalls usam entre si")
        if len(keys) == 1:
            self.usable(keys[0])
        ids = [i for k in keys if k not in self.unused for i in self.where(k)]      # a block goes on protecting the other networks
        if keys and not ids:                         # an empty list would mean every interface
            raise Cannot("nenhuma interface dela foi importada")
        (source, from_me), (target, to_me) = self.endpoint(r.find("source")), self.endpoint(r.find("destination"))
        if from_me:
            raise Cannot("trata do tráfego que sai do próprio firewall")
        if to_me:
            if action == "allow" and protocol == "icmp" and any(self.role.get(i) == "wan" for i in ids) and not has(r, "disabled"):
                self.fw["ping_wan"] = True
                return self.note(ADAPTED, "Regras", f"{label}: virou a opção de responder ping pela internet.")
            raise Cannot("trata do acesso ao próprio firewall, que o ARGOS controla em Sistema")
        if keys == [text(r, "source/network")] and keys[0] in self.tracked and not source.get("invert"):
            source.pop("addresses", None)            # its IPv6 network changes with the link; the interface already says who it is
        for side in (source, target):
            versions = {"ipv6" if ":" in a else "ipv4" for a in side.get("addresses", [])}
            if versions == {"ipv4"} and family == "ipv6" and action == "allow":
                raise Needless("a rede dela não usa IPv6")
            if versions and family != "any" and family not in versions:
                raise Cannot(f"a rede dela não tem um endereço {family.replace('ip', 'IP')} fixo")
        used = [i for side in (source, target) for i in side.get("address_aliases", []) + side.get("port_aliases", [])]
        broken = [a for a in self.partial if self.alias[a][1] in used]
        if broken and action == "allow" and (source.get("invert") or target.get("invert")):
            raise Cannot(f"libera tudo menos o grupo de IPs e portas {clean(broken[0], 40)}, que veio incompleto")
        if broken and action != "allow":
            self.note(ADAPTED, "Regras", f"{label}: bloqueia menos do que antes, porque o grupo de IPs e portas {clean(broken[0], 40)} veio incompleto.")
        if text(r, "sched") and text(r, "sched") not in self.when:
            raise Cannot("o horário dela não foi convertido")
        f: Dict[str, Any] = dict(action=action, protocol=protocol, family=family, source=source, destination=target,
                                 enabled=not has(r, "disabled"), log=has(r, "log"), description=clean(text(r, "descr")))
        if action == "allow" and text(r, "gateway"):
            f["gateway"] = self.gateway(text(r, "gateway"))
        if text(r, "max-src-conn") and action == "allow":
            f["max_conn_per_source"] = text(r, "max-src-conn")
        if text(r, "icmptype") not in ("", "any"):
            self.note(ADAPTED, "Regras", f"{label}: passa a valer para todo tipo de ICMP.")
        if any(text(r, k) for k in ("max", "max-src-nodes", "max-src-states", "max-src-conn-rate", "statetimeout", "dnpipe", "defaultqueue")):
            self.note(ADAPTED, "Regras", f"{label}: veio sem os limites de conexões ou de banda.")
        way = (text(r, "direction") or "any") if has(r, "floating") and ids else "in"
        for when in self.when[text(r, "sched")] if text(r, "sched") else [None]:
            for side in {"in": ["interfaces"], "out": ["out_interfaces"]}.get(way, ["interfaces", "out_interfaces"]):
                self.add(self.fw["rules"], "Regras", label, m.Rule, id=self.ident("rule", text(r, "descr") or "regra"), schedule=when,
                         **{side: ids}, **f)

    def forwards(self) -> None:
        forced = False
        for e in self.all("nat/rule"):
            name, target = clean(text(e, "descr"), 80) or "Sem descrição", text(e, "target")
            what = f"porta {clean(text(e, 'destination/port'), 30)}" if text(e, "destination/port") else clean(text(e, "protocol"), 10).upper() or "qualquer porta"
            label = f"{name} [{self.names.get(text(e, 'interface'), '?')}, {what}]"
            if target in ("127.0.0.1", "::1", *self.own) and text(e, "local-port") == "53":
                if not has(e, "disabled"):
                    forced = True
                    self.note(ADAPTED, "Redirecionamentos", f"{label}: virou a opção de forçar o DNS do ARGOS, que vale para todos os grupos com filtro.")
                continue
            try:
                self.forward(e, target, label)
            except Needless as why:
                self.note(COVERED, "Redirecionamentos", f"{label}: {why}.")
            except Cannot as why:
                self.note(SKIPPED, "Redirecionamentos", f"{label}: {why}.")
        if not forced:
            self.note(ADAPTED, "Sites e DNS", "O ARGOS obriga a rede a usar o DNS dele e bloqueia DNS criptografado. O pfSense não fazia isso; "
                                              "dá para desligar em Sites e DNS.")

    def forward(self, e: ET.Element, target: str, label: str) -> None:
        if has(e, "nordr") or has(e, "destination/not"):
            raise Cannot("é uma exceção de redirecionamento")
        if target in self.own or target.startswith("127."):
            if has(e, "disabled"):
                raise Needless("já estava desligado e abria um serviço do próprio pfSense")
            raise Cannot("aponta para um serviço do próprio firewall")
        protocol = protocol_of(e)
        if protocol not in ("tcp", "udp", "tcp_udp", "gre", "esp"):
            raise Cannot("só TCP, UDP, GRE e ESP são redirecionados")
        interface = self.one(text(e, "interface"))
        if target in self.raw:
            found, lost = self.expand(target, ())
            if len(found) != 1 or lost:
                raise Cannot("o destino não é um endereço único")
            target = found[0]
        try:
            self.reachable(target)
        except ValueError as why:
            raise why if isinstance(why, Cannot) else Cannot("o destino não é um endereço") from None
        source = self.only(e.find("source"))
        net, address, external = text(e, "destination/network"), text(e, "destination/address"), None
        if net.endswith("ip") and net[:-2] in self.names:
            if net[:-2] != text(e, "interface"):
                fixed = next((i.get("addresses", {}).get(self.node) for i in self.doc["interfaces"] if i["id"] == net[:-2]), None)
                if not fixed:
                    raise Cannot("o endereço externo é de outra interface e não é fixo")
                external = fixed[0].split("/")[0]
        elif address or net:
            try:
                external = m.ip(address or net)
            except ValueError:
                raise Cannot("o endereço externo não é um IP") from None
        outside, inside = text(e, "destination/port"), text(e, "local-port")
        if protocol in ("gre", "esp"):               # they have no ports
            outside, inside, opened = "", "", []
        elif outside in self.raw:
            opened, lost = self.expand(outside, ())
            if lost or text(self.raw[outside], "type") != "port":
                raise Cannot("o grupo de portas veio incompleto")
            if inside != outside and len(opened) > 1:
                raise Cannot("a porta interna não acompanha o grupo de portas")
            inside = "" if inside == outside else inside
        else:
            opened = [outside]
        try:
            opened, first = [port(p) for p in opened], port(inside).partition("-")[0] if inside else None
        except ValueError:
            raise Cannot("a porta não foi entendida") from None
        link = text(e, "associated-rule-id")
        rule = self.linked.get(link)
        enabled = not has(e, "disabled") and (link == "pass" or rule is not None and not has(rule, "disabled"))
        if not enabled and not has(e, "disabled"):
            self.note(ADAPTED, "Redirecionamentos", f"{label}: veio desligado, porque não tinha uma regra própria ligada. "
                                                    "No ARGOS, ligar o redirecionamento já abre a porta.")
        mirror = text(e, "natreflection")
        reflection = mirror in ("enable", "purenat") or not mirror and not has(self.root, "system/disablenatreflection")
        for p in opened or [None]:
            self.add(self.fw["port_forwards"], "Redirecionamentos", label, m.PortForward, id=self.ident("pf", text(e, "descr") or f"porta_{p or protocol}"),
                     interface=interface, protocol=protocol, external_address=external, external_port=p, target=target, target_port=first, source=source,
                     reflection=reflection, enabled=enabled, description=clean(text(e, "descr")))

    def outbound(self) -> None:
        mode = text(self.root, "nat/outbound/mode") or "automatic"
        if mode == "automatic":
            return
        self.fw["outbound_mode"] = "manual"
        for e in self.all("nat/outbound/rule") if mode != "disabled" else []:
            label = f"{clean(text(e, 'descr'), 80) or 'Sem descrição'} [{self.names.get(text(e, 'interface'), '?')}]"
            narrow = any(text(e, k) for k in ("protocol", "dstport", "sourceport", "destination/address", "destination/network"))
            try:
                if has(e, "nonat") or narrow:
                    raise Cannot("só NAT de saída por interface e origem é convertido")
                to = text(e, "targetip") if text(e, "target") == "other-subnet" else text(e, "target")
                self.add(self.fw["outbound"], "NAT de saída", label, m.OutboundNat, id=self.ident("nat", text(e, "descr") or "saida"),
                         interface=self.one(text(e, "interface")), source=self.only(e.find("source")), to=to or None,
                         enabled=not has(e, "disabled"), description=clean(text(e, "descr")))
            except Cannot as why:
                self.note(SKIPPED, "NAT de saída", f"{label}: {why}.")
        if mode == "hybrid":                         # the person's rules, then what pfSense does by itself
            for i, role in self.role.items():
                if role == "wan":
                    self.fw["outbound"].append({"id": self.ident("nat", f"auto_{i}"), "interface": i, "description": "Saída automática"})
        elif not any(n.get("enabled", True) for n in self.fw["outbound"]):
            self.note(ADAPTED, "NAT de saída", "Nenhuma regra de NAT ficou ligada: a rede interna só navega se a operadora conhecer os endereços dela.")

    def one_to_one(self) -> None:
        for e in self.all("nat/onetoone"):
            label = f"{clean(text(e, 'external'), 45)} [{self.names.get(text(e, 'interface'), '?')}]"
            try:
                inside = self.only(e.find("source"))
                if len(inside) != 1 or "/" in inside[0] or not has(e, "destination/any"):
                    raise Cannot("só de um endereço para um endereço, com qualquer destino")
                self.reachable(inside[0])
                self.add(self.fw["one_to_one"], "NAT 1:1", label, m.OneToOneNat, id=self.ident("one", f"um_{text(e, 'external')}"),
                         interface=self.one(text(e, "interface")), external=text(e, "external"), internal=inside[0],
                         enabled=not has(e, "disabled"), description=clean(text(e, "descr")))
            except Cannot as why:
                self.note(SKIPPED, "NAT 1:1", f"{label}: {why}.")
        if self.all("nat/npt"):
            self.note(SKIPPED, "NAT 1:1", "Tradução de prefixo IPv6 (NPt): não existe no ARGOS.")

    # ----- site filter: Squid + squidGuard -----
    def sites(self, items: List[str], who: str) -> Tuple[List[str], List[str]]:
        """(domains, addresses) of a list that mixes both."""
        domains, ips, lost = [], [], []
        for w in items:
            try:
                ips.append(m.norm_net(w))
            except ValueError:
                try:
                    domains.append(m.norm_domain(w.lstrip(".")))
                except ValueError:
                    lost.append(w)
        if lost:
            self.note(SKIPPED, "Sites e DNS", f"{who}: {len(lost)} item(ns) que não são domínios: {clean(', '.join(lost[:10]), 300)}.")
        return unique(domains), unique(ips)

    def category(self, name: str) -> Tuple[List[str], List[str]]:
        """(domains, addresses) of a squidGuard category; what does not fit is reported once."""
        if name in self.categories:
            return self.categories[name]
        c = next((x for x in self.all("installedpackages/squidguarddest/config") if text(x, "name") == name), None)
        label = f"Categoria {clean(name, 60)}"
        if c is None:
            self.note(SKIPPED, "Sites e DNS", f"{label}: não está no arquivo. Se era de uma lista pronta, escolha uma lista do ARGOS.")
            return self.categories.setdefault(name, ([], []))
        self.categories[name] = domains, ips = self.sites(text(c, "domains").split(), label)
        urls = len(text(c, "urls").split())
        self.expressions[name] = text(c, "expressions")
        if urls:
            self.note(SKIPPED, "Sites e DNS", f"{label}: {urls} endereço(s) com caminho. O filtro por DNS vê só o nome do site: libere ou bloqueie o domínio inteiro.")
        self.done.setdefault("Sites e DNS", []).append(f"categoria {clean(name, 60)} ({len(domains) + len(ips)})")
        return domains, ips

    def access(self, dest: str) -> Tuple[List[str], List[str], List[str], List[str], bool]:
        """(allowed domains, allowed addresses, blocked domains, blocked expressions, is everything else open) of an access list."""
        allowed, ips, blocked, patterns = [], [], [], []
        for w in dest.split():
            name = w.lstrip("!^")
            if name in ("all", "none", "in-addr"):
                continue
            domains, addresses = self.category(name)
            if said := self.expressions.get(name):
                try:
                    if not w.startswith("!") or "/" in said:       # squidGuard looks at the whole address, the DNS only at the name
                        raise ValueError
                    patterns.append(m.name_pattern(said))
                except ValueError:
                    self.note(SKIPPED, "Sites e DNS", f"Categoria {clean(name, 60)}: a expressão {clean(said, 100)}. O filtro por DNS vê só o nome "
                                                      "do site, e uma expressão só bloqueia: libere ou bloqueie o domínio inteiro.")
            if not w.startswith("!"):
                allowed += domains
                ips += addresses
                continue
            blocked += domains
            if addresses:
                self.note(SKIPPED, "Sites e DNS", f"Categoria {clean(name, 60)}: {len(addresses)} endereço(s) IP bloqueado(s). "
                                                  "Bloqueie em Regras, se ainda precisar.")
        return unique(allowed), unique(ips), unique(blocked), unique(patterns), "all" in dest.split()

    def filter(self) -> None:
        self.categories: Dict[str, Tuple[List[str], List[str]]] = {}
        self.expressions: Dict[str, str] = {}
        self.strict = False
        squid, extra, guard, default = (self.root.find(f"installedpackages/{x}/config")
                                        for x in ("squid", "squidnac", "squidguardgeneral", "squidguarddefault"))
        if squid is None or guard is None or default is None:
            return
        if text(squid, "enable_squid") != "on" or text(guard, "squidguard_enable") != "on":
            return self.note(SKIPPED, "Sites e DNS", "O filtro do Squid estava desligado.")
        allowed, ips, danger, patterns, open_ = self.access(text(default, "dest"))
        self.strict = not open_
        white, white_ips = self.sites(decoded(text(extra, "whitelist")).split(), "Lista branca do Squid")
        black, _ = self.sites(decoded(text(extra, "blacklist")).split(), "Lista negra do Squid")
        passed, unread = self.addresses(words(text(squid, "defined_ip_proxy_off_dest")))
        named, _ = self.sites(unread, "Destinos fora do proxy")
        policies: List[dict] = []
        if not self.add(policies, "Sites e DNS", "grupo Todos", m.DnsPolicy, id="default", name="Todos", default_action="allow" if open_ else "deny", blocked_patterns=patterns,
                        allowed_domains=unique(allowed + white + named), allowed_addresses=unique(ips + white_ips + passed)):
            policies.append({"id": "default", "name": "Todos", "default_action": "deny"})      # refused by the model: closed, never open
        free, lost = self.addresses(words(text(squid, "defined_ip_proxy_off") + " " + decoded(text(extra, "unrestricted_hosts"))))
        if free:
            self.add(policies, "Sites e DNS", "grupo Sem filtro", m.DnsPolicy, id="isentos", name="Sem filtro", clients=free, filtering=False)
        if lost:
            self.note(SKIPPED, "Sites e DNS", f"Computadores sem filtro que não são endereços: {clean(', '.join(lost[:10]), 300)}.")
        self.used["policy"] = {"default", "isentos"}
        for a in self.all("installedpackages/squidguardacl/config"):
            label = f"Grupo {clean(text(a, 'name'), 50)}"
            clients, lost = self.addresses(text(a, "source").split())
            if lost or not clients:
                self.note(SKIPPED, "Sites e DNS", f"{label}: a origem tem usuários, nomes ou nada. Só endereços são convertidos.")
                continue
            before = {c for p in policies if p.get("enabled", True) for c in p.get("clients", [])}
            if text(a, "disabled") != "on" and before & set(clients):      # squidGuard stops at the first group that matches
                self.note(ADAPTED, "Sites e DNS", f"{label}: {clean(', '.join(sorted(before & set(clients))), 200)} já está em um grupo anterior, que é o que valia.")
                clients = [c for c in clients if c not in before]
                if not clients:
                    continue
            ok, addresses, no, patterns, all_ = self.access(text(a, "dest"))
            self.add(policies, "Sites e DNS", label, m.DnsPolicy, id=self.ident("policy", text(a, "name")), name=clean(text(a, "name"), 60) or "Grupo",
                     clients=clients, default_action="allow" if all_ else "deny", allowed_domains=ok, allowed_addresses=addresses, blocked_domains=no, blocked_patterns=patterns,
                     enabled=text(a, "disabled") != "on")
            if text(a, "time") not in ("", "none"):
                self.note(ADAPTED, "Sites e DNS", f"{label}: vale o tempo todo, sem o horário do pfSense.")
        self.doc["dns"].update(policies=policies, danger_domains=unique(danger + black))
        self.note(ADAPTED, "Sites e DNS", "O filtro passa do Squid para o DNS. Nada é instalado nos computadores e não há cache, antivírus nem relatório do Squid.")
        if self.strict:
            self.note(ADAPTED, "Sites e DNS", "Só o que está liberado abre, em qualquer porta. No pfSense o filtro valia só para sites (80 e 443): programas "
                                              "que conectam direto em um IP precisam dele em \"endereços liberados\" do grupo.")
        if text(extra, "banned_hosts"):
            self.note(SKIPPED, "Sites e DNS", "Computadores proibidos no Squid: bloqueie em Aparelhos.")

    # ----- DHCP and DNS -----
    def dhcp(self) -> None:
        for e in self.all("dhcpd/*"):
            if e.tag not in self.names or not has(e, "enable"):
                continue
            name = self.names[e.tag]
            net = next((ipaddress.ip_network(n) for n in self.nets.get(e.tag, []) if ":" not in n), None)
            if net is None:
                self.note(SKIPPED, "DHCP", f"{name}: " + ("a placa dela não será usada." if e.tag in self.unused else "a interface não tem um IPv4 fixo."))
                continue
            servers = [(d.text or "").strip() for d in e.findall("dnsserver") if (d.text or "").strip()]
            router = text(e, "gateway").replace("none", "")
            f: Dict[str, Any] = {"dns": servers}
            if self.strict:                          # empty: the same as the router, which may be another machine
                f["dns"] = [] if not router or router in self.own else [a for a in sorted(self.own) if ":" not in a and ipaddress.ip_address(a) in net][:1]
            if self.strict and set(servers) - self.own:
                self.note(ADAPTED, "DHCP", f"{name}: os computadores passam a receber só o DNS do ARGOS, em vez de {clean(', '.join(servers), 200)}. "
                                           "Sem isso o filtro não funciona. Se um deles resolve nomes internos, cadastre o domínio em Sites e DNS, "
                                           "e troque também onde o DNS foi digitado à mão.")
            f.update({k: v for k, v in (("router", router), ("domain", text(e, "domain") or text(self.root, "system/domain"))) if v})
            seconds = text(e, "defaultleasetime")
            if seconds.isdigit() and int(seconds[:9]) >= 120:
                f["lease_minutes"] = int(seconds[:9]) // 60
            f.update(options=self.dhcp_options(e, name), known_only=has(e, "denyunknown") and text(e, "denyunknown") != "disabled", **self.boot(e, name))
            reservations: List[dict] = []
            for s in e.findall("staticmap"):
                label = f"reserva {clean(text(s, 'hostname') or text(s, 'mac'), 60)}"
                try:
                    inside = ipaddress.ip_address(m.ip4(text(s, "ipaddr"))) in net
                except ValueError:
                    inside = False
                if not inside:
                    self.note(SKIPPED, "DHCP", f"{name}, {label}: sem um endereço desta rede.")
                    continue
                twice = next((x for x in reservations if x["address"] == text(s, "ipaddr") or x["mac"].lower() == text(s, "mac").lower()), None)
                if twice or text(s, "ipaddr") in self.own:
                    self.note(SKIPPED, "DHCP", f"{name}, {label}: " + (f"o MAC ou o IP já está na reserva de {twice['address']}." if twice
                                                                         else f"{text(s, 'ipaddr')} é do próprio firewall."))
                    continue
                host = re.sub(r"[^a-z0-9-]+", "-", text(s, "hostname").lower())[:63].strip("-")
                self.add(reservations, "DHCP", label, m.DhcpReservation, id=self.ident(f"dhcp_{e.tag}", text(s, "hostname") or f"r_{text(s, 'ipaddr')}"),
                         mac=text(s, "mac"), address=text(s, "ipaddr"), hostname=host, description=clean(text(s, "descr")))
            self.add(self.doc["dhcp"], "DHCP", f"faixa de {name}", m.DhcpScope, id=e.tag, interface=e.tag, range_start=text(e, "range/from"),
                     range_end=text(e, "range/to"), netmask=str(net.netmask), reservations=reservations, **f)
            if router:
                self.done.setdefault("DHCP", []).append(f"gateway dos computadores de {name} ({clean(router, 45)})")
            odd = ["faixas adicionais"] * has(e, "pool")
            odd += [k for k in ("mac_allow", "mac_deny", "tftp", "ldap", "winsserver", "ntpserver", "ddnsdomain")
                    if filled(e.find(k))]
            if odd:
                self.note(SKIPPED, "DHCP", f"{name}: opções sem equivalente ({', '.join(odd)}).")

    def relay(self) -> None:
        e = self.root.find("dhcrelay")
        if e is None or not has(e, "enable"):
            return
        for tag in words(text(e, "interface")):
            if tag in self.names:
                self.add(self.doc["dhcp_relays"], "DHCP", f"repasse de {self.names[tag]}", m.DhcpRelay, id=tag, interface=tag, servers=words(text(e, "server")))

    def dhcp_options(self, e: ET.Element, name: str) -> List[dict]:
        made: List[dict] = []
        for o in e.findall("numberoptions/item"):
            code, kind, value = text(o, "number"), text(o, "type").lower(), text(o, "value")
            plain = decoded(value)                   # the file has it in base64 or not; only real base64 gives readable text back
            if plain and plain.isascii() and plain.isprintable() and base64.b64encode(plain.encode()).decode() == value:
                value = plain.strip()
            label = f"opção {clean(code, 5)} de {name}"
            size = re.search(r"integer (8|16|32)$", kind)
            if kind == "boolean":
                kind, value = "number", {"true": "1", "on": "1", "1": "1", "false": "0", "off": "0", "0": "0"}.get(value.lower(), value)
            elif size:
                kind = "number"
            elif kind == "ip-address":
                kind, value = "ip", ",".join(words(value))
            elif kind == "string" and re.fullmatch(r"[0-9a-fA-F]{1,2}(:[0-9a-fA-F]{1,2})+", value):
                self.note(SKIPPED, "DHCP", f"{label}: o valor é binário. Só texto, número e endereço são convertidos.")
                continue
            else:
                kind, value = "text", value.strip('"')
            if code in {str(x["code"]) for x in made}:
                self.note(SKIPPED, "DHCP", f"{label}: repetida.")
            elif self.add(made, "DHCP", label, m.DhcpOption, code=code, kind=kind, value=value) and size and int(size[1]) != (
                    8 if int(value) < 1 << 8 else 16 if int(value) < 1 << 16 else 32):
                self.note(ADAPTED, "DHCP", f"{label}: o pfSense enviava um número de {size[1]} bits. O ARGOS escolhe o tamanho sozinho: teste o aparelho que a usa.")
        if len(made) > 50:
            self.note(SKIPPED, "DHCP", f"{name}: só as 50 primeiras opções vieram.")
        return made[:50]

    def boot(self, e: ET.Element, name: str) -> Dict[str, str]:
        """Network boot. pfSense has one file for each kind of computer; ARGOS has one for BIOS and one for UEFI."""
        files = {k: text(e, k) for k in ("filename", "filename32", "filename64", "filename32arm", "filename64arm") if text(e, k)}
        if not files and not text(e, "nextserver"):
            return {}
        f = {"boot_server": text(e, "nextserver"), "boot_file": files.get("filename") or files.get("filename64", ""), "boot_file_uefi": files.get("filename64", "")}
        if not has(e, "netboot"):
            self.note(SKIPPED, "DHCP", f"{name}: o início pela rede, que estava desligado no pfSense.")
            return {}
        if not f["boot_file"] or not self.valid(m.DhcpScope, id="x", interface="x", range_start="192.0.2.1", range_end="192.0.2.2", **f):
            self.note(SKIPPED, "DHCP", f"{name}: o início pela rede precisa do IP do servidor e de um arquivo com nome simples.")
            return {}
        self.done.setdefault("DHCP", []).append(f"início pela rede de {name}")
        other = [k for k in files if k not in ("filename", "filename64")]
        if other:
            self.note(SKIPPED, "DHCP", f"{name}: o arquivo de início para computadores UEFI de 32 bits ou ARM.")
        return f

    def dns(self) -> None:
        dns, resolver = self.doc["dns"], self.root.find("unbound")
        on = [x for x in (resolver, self.root.find("dnsmasq")) if has(x, "enable")]
        if not on:
            return self.note(ADAPTED, "Sites e DNS", "O pfSense não respondia DNS. No ARGOS o DNS fica ligado, com os servidores padrão.")
        servers = [(s.text or "").strip() for s in self.all("system/dnsserver")]
        if on[0] is resolver:
            dns["dnssec"] = has(resolver, "dnssec")
        if on[0] is resolver and not has(resolver, "forwarding"):
            dns["upstream_mode"] = "recursive"
        elif servers:
            tls = on[0] is resolver and has(resolver, "forward_tls_upstream")
            names = [text(self.root, f"system/dns{n}host") for n in range(1, len(servers) + 1)]
            ups = [f"{s}@853" + (f"#{n}" if n else "") for s, n in zip(servers, names)] if tls else servers
            if self.simple(dns, m.Dns, "upstreams", ups, "Sites e DNS", "servidores de DNS"):
                dns["upstream_mode"] = "forward_tls" if tls else "forward"
        records, made = [], []
        zones: Dict[str, List[str]] = {}
        for h in (h for x in on for h in x.findall("hosts")):
            for full in (".".join(p for p in (text(x, "host"), text(x, "domain")) if p) for x in (h, *h.findall("aliases/item"))):
                for ip in words(text(h, "ip")):
                    self.add(records, "Sites e DNS", f"nome {clean(full, 80)}", m.DnsRecord, id=self.ident("record", full), name=full, value=ip,
                             type="AAAA" if ":" in ip else "A", description=clean(text(h, "descr")))
            if text(h, "mx"):
                full = ".".join(p for p in (text(h, "host"), text(h, "domain")) if p)
                self.add(records, "Sites e DNS", f"e-mail de {clean(full, 80)}", m.DnsRecord, id=self.ident("record", f"mx_{full}"), name=full, type="MX",
                         value=text(h, "mx"), priority=text(h, "mxprio") or 10, description=clean(text(h, "descr")))
        for d in (d for x in on for d in x.findall("domainoverrides")):
            server, _, number = text(d, "ip").partition("@")
            if number not in ("", "53"):
                self.note(SKIPPED, "Sites e DNS", f"Domínio {clean(text(d, 'domain'), 80)}: o servidor usa outra porta.")
            else:
                zones.setdefault(text(d, "domain"), []).append(server)
        for domain, asked in zones.items():
            self.add(made, "Sites e DNS", f"domínio {clean(domain, 80)}", m.ForwardZone, id=self.ident("zone", domain), domain=domain, servers=asked)
        domain = text(self.root, "system/domain")
        for n, x in self.doc["ha"]["nodes"].items():             # as in pfSense, each firewall answers by its own name
            own = next((a.partition("/")[0] for i in self.doc["interfaces"] if i["id"] == "lan" for a in i.get("addresses", {}).get(n, []) if ":" not in a), None)
            full = f"{x['name']}.{domain}".lower()
            if domain and own and not x["name"].startswith("argos-") and all(r["name"] != full for r in records):
                self.add(records, "Sites e DNS", f"nome {clean(full, 80)}", m.DnsRecord, id=self.ident("record", full), name=full, value=own)
        dns.update(records=records, forward_zones=made)
        custom = ""
        if on[0] is resolver:
            custom = text(resolver, "custom_options")
            custom = re.sub(r"(?m)#.*$", "", decoded(custom) or custom)
            inside, _ = self.sites(re.findall(r"private-domain:\s*\"?([^\"\s]+)", custom), "Domínios que respondem com IP interno")
            if inside and self.simple(dns, m.Dns, "rebind_exceptions", inside[:1000], "Sites e DNS", "domínios que respondem com IP interno"):
                custom = re.sub(r"private-domain:\s*\"?[^\"\s]+\"?|server:", "", custom)
        if has(self.root, "system/webgui/nodnsrebindcheck"):
            self.note(ADAPTED, "Sites e DNS", "O pfSense aceitava sites de fora respondendo com IP interno. O ARGOS recusa, por segurança. Se um sistema parar, "
                                              "libere só o domínio dele em Sites e DNS.")
        if custom.strip() or any(filled(x.find("custom_options")) for x in on if x is not resolver) or any(filled(x.find("acls")) for x in on):
            self.note(SKIPPED, "Sites e DNS", "Opções personalizadas ou listas de acesso do DNS.")

    # ----- services and system -----
    def ddns(self) -> None:
        made: List[dict] = []
        for e in self.all("dyndnses/dyndns"):
            kind, host, server = text(e, "type"), text(e, "host"), None
            if text(e, "domainname") and not host.endswith(text(e, "domainname")):
                host = f"{host}.{text(e, 'domainname')}".lstrip("@.")
            provider = {"cloudflare": "cloudflare", "duckdns": "duckdns", "noip": "noip", "noip-free": "noip"}.get(kind)
            if kind == "custom":
                try:
                    url = urlsplit(text(e, "updateurl"))
                    if url.path == "/nic/update":
                        provider, server = "dyndns2", url.hostname
                        host = parse_qs(url.query).get("hostname", [host])[0]
                except ValueError:
                    pass
            label = clean(host, 80) or clean(kind, 30)
            try:
                if not provider:
                    raise Cannot("este provedor não é convertido. Cadastre de novo em Serviços")
                gateway = self.link_of(text(e, "interface"))
            except Cannot as why:
                self.note(SKIPPED, "DDNS", f"{label}: {why}.")
                continue
            if self.add(made, "DDNS", label, m.Ddns, id=self.ident("ddns", host), provider=provider, hostname=host, server=server, gateway=gateway,
                        username=text(e, "username"), token=text(e, "password"), enabled=False, description=clean(text(e, "descr"))):
                self.note(ADAPTED, "DDNS", f"{label}: veio desligado. Desligue no pfSense e só então ligue em Serviços, ou os dois vão disputar o nome." + (
                    " O Cloudflare precisa de um token com permissão de editar o DNS; a chave global não serve." if provider == "cloudflare" else ""))
        self.doc["services"]["ddns"] = made

    def nrpe(self) -> None:
        e = self.root.find("installedpackages/nrpe/config")
        if e is None or text(e, "enabled") != "on":
            return
        clients, lost = self.addresses([h for h in words(text(e, "allowed_hosts")) if h not in ("127.0.0.1", "::1", "localhost")])
        if lost or not clients:
            self.note(SKIPPED, "Nagios", "Servidores informados por nome, ou nenhum. Cadastre os endereços em Serviços.")
        if not clients:
            return
        self.doc["packages"].append("nrpe")
        self.doc["services"]["nrpe_clients"] = clients
        self.done.setdefault("Nagios", []).extend(f"servidor {c}" for c in clients)
        # The names ARGOS answers to come from the module that writes them.
        cards = m.Config.construct(interfaces=[m.Interface(**i) for i in self.doc["interfaces"]], services=m.Services(nrpe_clients=clients[:1]))
        ours = set(re.findall(r"^command\[([^\]]+)\]", _nrpe(cards), re.M))
        gone, renamed = [], []
        inside = {i["device"] for i in self.doc["interfaces"] if i["role"] != "wan"}
        for name in (text(r, "name") for r in e.findall("row")):
            new = next((name[:-len(d)] + self.devices[d] for d in self.devices if name.endswith(f"_{d}")), name)
            if new.startswith("check_wan_ip_") and new[13:] in inside:       # not an internet link: the same check has another name
                new = f"check_lan_ip_{new[13:]}"
            if new not in ours:
                gone.append(clean(name, 60))
            elif new != name:
                renamed.append(f"{clean(name, 60)} para {new}")
        if gone:
            self.note(SKIPPED, "Nagios", f"Verificações que o ARGOS não tem: {', '.join(gone[:40])}. Tire do Nagios. Teste de internet só existe nos links.")
        if renamed:
            self.note(ADAPTED, "Nagios", f"O nome da placa mudou. Troque no Nagios: {', '.join(renamed[:40])}.")
        self.note(ADAPTED, "Nagios", "Os limites de alerta são os do ARGOS e o servidor não pode mandar argumentos.")
        # The routes the VPN server pushes are ignored: without this, the answers to Nagios would leave by the internet.
        links = self.doc["vpn"].get("openvpn_links", [])
        local = [ipaddress.ip_network(n) for x in self.nets.values() for n in x]
        far = [c for c in clients for n in [ipaddress.ip_network(c)] if n.is_private and not any(n.version == k.version and n.overlaps(k) for k in local)]
        if len(links) == 1 and far:
            links[0]["networks"] = unique(links[0].get("networks", []) + far)
            self.note(ADAPTED, "VPN", f"{links[0]['description']}: pela VPN vai só {', '.join(links[0]['networks'])}, o que inclui o servidor do "
                                      "Nagios. Se ela alcança outras redes, acrescente em VPN.")

    def system(self) -> None:
        out, services = self.doc["system"], self.doc["services"]
        remote = text(self.root, "syslog/remoteserver") if has(self.root, "syslog/enable") else ""
        zone = text(self.root, "system/timezone")
        try:
            ZoneInfo(zone or "UTC")
        except (ValueError, OSError, KeyError):
            zone = " "                               # refused below, with its note
        for into, kind, field, value, label in (
                (out, m.System, "timezone", zone, "fuso horário"),
                (out, m.System, "syslog_remote", remote if ":" in remote or not remote else f"{remote}:514", "servidor de registros"),
                (services, m.Services, "ntp_upstreams", text(self.root, "system/timeservers").split(), "servidores de hora")):
            if value:
                self.simple(into, kind, field, value, "Sistema", label)
        self.note(SKIPPED, "Sistema", "Usuários, senhas, chaves de SSH e certificados do painel do pfSense nunca são importados. As portas do painel e "
                                      "do SSH continuam as do ARGOS.")
        if has(self.root, "snmpd/enable"):
            self.note(SKIPPED, "Sistema", "SNMP: configure de novo em Serviços, com os servidores que podem consultar.")

    @staticmethod
    def valid(kind, /, **fields) -> bool:
        try:
            kind(**fields)
            return True
        except ValidationError:
            return False

    def simple(self, into: dict, kind, field: str, value: Any, section: str, label: str) -> bool:
        """One field alone. False when the model refuses it, and the default stays."""
        try:
            kind(**{field: value})
        except ValidationError:
            self.note(SKIPPED, section, f"{label}: o valor do pfSense não foi entendido. Ficou o do ARGOS.")
            return False
        into[field] = value
        self.done.setdefault(section, []).append(label)
        return True

    def rest(self) -> None:
        version = text(self.root, "version")
        if version != TESTED:
            self.note(ADAPTED, "Arquivo", f"O formato dele é o {clean(version, 10) or 'sem número'}. O importador foi testado com o {TESTED}, do pfSense 2.7.1 "
                                          "e 2.7.2. Confira tudo com mais atenção.")
        for e in self.root:
            if e.tag in LEFT_OUT and filled(e):
                self.note(SKIPPED, "Outros", LEFT_OUT[e.tag])
            elif e.tag not in KNOWN and filled(e):
                self.note(SKIPPED, "Outros", f"Seção {clean(e.tag, 40)}: o importador não a conhece.")
        for e in self.all("cron/item"):
            if text(e, "command") and not OWN_JOBS.match(text(e, "command")):
                when = " ".join(text(e, k) for k in ("minute", "hour", "mday", "month", "wday"))
                self.note(SKIPPED, "Tarefas", f"{clean(text(e, 'command').split()[0], 80)} ({clean(when, 40)}): tarefa criada à mão. O programa dela é do pfSense.")
        for e in self.all("installedpackages/package"):
            name = clean(text(e, "name"), 60)
            key = re.sub(r"(-devel|\d)$", "", name.lower())
            hint = PACKAGES.get(key, "sem equivalente importado")
            if key == "node_exporter" or key.startswith("zabbix-agent"):
                ours, server = ("zabbix", "o servidor Zabbix") if key.startswith("zabbix") else (key, "os servidores Prometheus")
                if ours not in self.doc["packages"]:
                    self.doc["packages"].append(ours)
                self.note(ADAPTED, "Pacotes", f"{name}: o pacote é instalado sozinho depois de aplicar. Informe {server} em Serviços: só ele poderá consultar.")
            elif key == "pfblockerng" and not any(filled(e) for e in self.root.find("installedpackages") if e.tag.startswith("pfblockerng")):
                self.note(COVERED, "Pacotes", f"{name}: estava instalado sem nenhuma lista. As do ARGOS ficam em Sites e DNS.")
            elif key in BUILT_IN:
                self.note(COVERED, "Pacotes", f"{name}: {BUILT_IN[key]}.")
            elif hint:
                self.note(SKIPPED, "Pacotes", f"{name}: {hint}.")


def convert(xml: bytes, devices: Optional[Dict[str, str]] = None, peer: Optional[Dict[str, str]] = None,
            node: str = "a") -> Tuple[Dict[str, Any], List[Dict[str, str]]]:
    """(document, notes). devices: pfSense card -> card of this machine, "" for one that will not be used. peer: interface -> "address/mask" of the other firewall
    there. notes: [{status: imported | adapted | skipped | covered, section, text}]. Raises Refused, whose text is in pt-BR."""
    done = Import(xml, devices, peer, node)
    return done.doc, done.notes


# ---------- API ----------
OURS = {"vpn": "VPN", "devices": "Aparelhos", "qos": "Controle de banda", "portal": "Portal de visitantes", "ids": "Detecção de invasões",
        "routing": "Serviços (Extras de rede, OSPF e BGP)"}


def merge(doc: Dict[str, Any], current: m.Config) -> List[str]:
    """Keeps, in place, what belongs to this ARGOS and not to the network. Returns the sections that the import would erase."""
    now = current.document()
    system = {k: v for k, v in now.get("system", {}).items() if k != "web_interfaces"}       # its ids may no longer exist
    doc["system"] = {**system, **doc["system"]}
    kept = ("notifications", "auto_backup", "auto_backup_passphrase", "auto_backup_keep")
    doc["services"] = {**{k: v for k, v in now.get("services", {}).items() if k in kept}, **doc["services"]}
    doc["packages"] = sorted({*current.packages, *doc["packages"]})
    if doc["ha"].get("enabled") and current.ha.secret:
        keep_pairing(doc, current)
        old = next((i for i in now["interfaces"] if i["id"] == current.ha.sync_interface), None) if current.ha.enabled else None
        new = next(i for i in doc["interfaces"] if i["id"] == doc["ha"]["sync_interface"])
        if old and old.get("addresses"):             # with other addresses the second firewall would never hear of this change
            new["addresses"] = old["addresses"]
            for n, x in doc["ha"]["nodes"].items():
                x["sync_address"] = current.ha.nodes[n].sync_address
    return [OURS[k] for k in OURS if now.get(k)]


def router(engine: Any, ctx: Any):
    from fastapi import APIRouter, Body, Depends, HTTPException, Request
    from .auth import mask, require_admin
    from .engine import ApplyError
    from .sync import writable
    api = APIRouter(dependencies=[Depends(require_admin)])

    @api.post("/api/import/pfsense")
    def _import(request: Request, file: str = Body(..., max_length=MAX_BYTES), devices: Dict[str, str] = Body({}),
                peer: Dict[str, str] = Body({}), check: bool = Body(True), base_revision: Optional[int] = Body(None)):
        """check=true answers the proposal with every secret hidden. check=false converts the same file again and applies it, so the
        secrets never travel back to the browser and the file is never stored."""
        rev, current, _ = engine.current()
        try:
            done = Import(file.encode(), devices, peer, engine.node)
        except Refused as e:
            raise HTTPException(422, str(e)) from None
        except UnicodeEncodeError:
            raise HTTPException(422, "O arquivo não é um texto válido.") from None
        for section in merge(done.doc, current):
            done.note(ADAPTED, "ARGOS", f"O que já estava em {section} neste ARGOS será substituído.")
        ports = [{"name": p, "interfaces": who, "device": devices.get(p)} for p, who in done.ports.items()]
        errors = [{"path": f"devices.{p['name']}", "message": f"escolha a placa deste computador para {', '.join(p['interfaces'])}"}
                  for p in ports if p["device"] is None]
        cfg = None
        try:
            cfg = m.Config.parse_obj(done.doc)
        except ValidationError as e:
            errors += explain(e)
        if cfg and not errors:
            errors = engine.validate(cfg)
            if current.ha.enabled and not cfg.ha.enabled and (ctx.state.get("peer") or {}).get("reachable"):
                errors += [{"path": "ha", "message": "informe os endereços do outro firewall: ele está ligado e os dois responderiam pelos mesmos IPs"}]
        if check:
            return {"config": cfg and mask(cfg), "notes": done.notes, "ports": ports, "errors": errors, "revision": rev, "node": engine.node,
                    "peers": done.suggest()}
        if errors:
            raise ApplyError(errors)
        ok, reason = writable(ctx)
        if not ok:
            raise HTTPException(409, reason)
        n = engine.apply(cfg, request.scope["argos_user"][0], "Importa um backup do pfSense", base=rev if base_revision is None else base_revision)
        return {"notes": done.notes, "revision": n, "confirm_by": (engine.pending() or {}).get("expires_at")}

    return api
