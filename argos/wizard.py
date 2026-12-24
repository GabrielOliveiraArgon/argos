"""First-run answers -> Config. One source for the terminal and the web wizard.

`build` changes nothing on the machine. Its only variable output is ha.secret, which is random.
The answers format is in docs/ARCHITECTURE.md. A link in mode "pppoe" also has pppoe_user and pppoe_password.
"state" ("SP") is optional and opens the sites of that state's notary bodies.
"class" (1, 2 or 3) is the size class given by the CNJ, optional.
"filter" is optional: {"mode": "deny" | "allow", "exempt": ["192.168.0.10"]}. deny, the default, opens only what is allowed.
"""
import ipaddress
import json
import pathlib
import secrets
from typing import Any, Dict, List, Optional

from pydantic.v1 import ValidationError

from .model import Config

MONITORS = ["1.1.1.1", "8.8.8.8", "9.9.9.9", "208.67.222.222"]
VRID_BASE = 51
DATA = pathlib.Path(__file__).parent / "data"


class AnswerError(ValueError):
    """errors: [{path, message}], message in pt-BR."""

    def __init__(self, errors: List[Dict[str, str]]):
        self.errors = errors
        super().__init__("; ".join(e["message"] for e in errors))


def _fail(path: str, message: str):
    raise AnswerError([{"path": path, "message": message}])


def _section(value: Any, path: str) -> Dict[str, Any]:
    if not isinstance(value, dict):
        _fail(path, "Preencha esta parte.")
    return value


def host(value: Any, path: str) -> ipaddress.IPv4Interface:
    """A usable host address with its mask, such as 192.168.0.2/24."""
    text = str(value or "").strip()
    try:
        if "/" not in text:
            raise ValueError
        ip = ipaddress.IPv4Interface(text)
    except ValueError:
        _fail(path, f"Endereço inválido: {text[:40]!r}. Use o formato 192.168.0.1/24.")
    net = ip.network
    if net.prefixlen < 8 or net.prefixlen > 31:
        _fail(path, f"A máscara de {text} não serve para uma rede. Use entre /8 e /31.")
    if net.prefixlen < 31 and ip.ip in (net.network_address, net.broadcast_address):
        _fail(path, f"{ip.ip} é o endereço da rede ou de broadcast. Escolha outro.")
    if ip.ip.is_loopback or ip.ip.is_multicast or ip.ip.is_unspecified:
        _fail(path, f"{ip.ip} não pode ser usado em uma placa de rede.")
    return ip


def address(value: Any, path: str) -> ipaddress.IPv4Address:
    try:
        return ipaddress.IPv4Address(str(value or "").strip())
    except ValueError:
        _fail(path, f"IP inválido: {str(value or '')[:40]!r}. Use o formato 192.168.0.1.")


def _peer(value: Any, path: str, mine: ipaddress.IPv4Interface, used: list) -> ipaddress.IPv4Interface:
    """An address in the same network as `mine` that nobody in `used` has."""
    ip = host(value, path)
    if ip.network != mine.network:
        _fail(path, f"{ip} precisa estar na mesma rede de {mine}.")
    if ip.ip in used:
        _fail(path, f"{ip.ip} foi informado duas vezes. Cada endereço precisa ser diferente.")
    used.append(ip.ip)
    return ip


def build(answers: Dict[str, Any]) -> Config:
    a = _section(answers, "")
    node = a.get("node", "a")
    if node not in ("a", "b"):
        _fail("node", "Escolha firewall 1 (a) ou firewall 2 (b).")
    peer = "b" if node == "a" else "a"
    if not str(a.get("site_name") or "").strip():
        _fail("site_name", "Informe o nome do cartório.")

    ha = _section(a.get("ha") or {}, "ha")
    ha_on = bool(ha.get("enabled"))
    sync = a.get("sync")
    if ha_on and not sync:
        _fail("sync", "A alta disponibilidade precisa de uma placa SYNC.")

    interfaces, gateways, vips, networks = [], [], [], []

    def add_vip(iface: str, ip: ipaddress.IPv4Interface):
        vips.append({"id": f"vip_{iface}", "interface": iface, "address": str(ip), "vrid": VRID_BASE + len(vips)})

    # LAN
    lan = _section(a.get("lan"), "lan")
    lan_ip = host(lan.get("address"), "lan.address")
    lan_used = [lan_ip.ip]
    lan_addr = {node: [str(lan_ip)]}
    if ha_on:
        lan_addr[peer] = [str(_peer(ha.get("peer_lan"), "ha.peer_lan", lan_ip, lan_used))]
        add_vip("lan", _peer(ha.get("lan_vip"), "ha.lan_vip", lan_ip, lan_used))
    interfaces.append({"id": "lan", "role": "lan", "device": lan.get("device"), "mode": "static",
                       "addresses": lan_addr, "description": "Rede interna"})
    networks.append(("lan.address", lan_ip.network))

    # WAN links
    wans = a.get("wans") or []
    if not isinstance(wans, list) or not wans:
        _fail("wans", "Informe pelo menos um link de internet.")
    ha_wans = ha.get("wans") or []
    nat = []
    for i, w in enumerate(wans):
        path, id_ = f"wans.{i}", f"wan{i + 1}"
        w = _section(w, path)
        extra = _section((ha_wans[i] if ha_on and i < len(ha_wans) else None) or {}, f"ha.wans.{i}")
        name = str(w.get("name") or f"Link {i + 1}").strip()
        mode = w.get("mode", "dhcp")
        iface = {"id": id_, "role": "wan", "device": w.get("device"), "description": name}
        vip: Optional[ipaddress.IPv4Interface] = None
        if mode not in ("dhcp", "static", "pppoe", "keep"):
            _fail(f"{path}.mode", f"{name}: escolha dhcp, static, pppoe ou keep.")
        if mode != "static" and (extra.get("vip") or extra.get("peer_address")):
            _fail(f"ha.wans.{i}.vip", f"{name}: o IP virtual exige IP fixo no link.")
        if mode == "dhcp":
            iface["mode"], gateway = "dhcp", "dhcp"
        elif mode == "pppoe":
            if not w.get("pppoe_user") or not w.get("pppoe_password"):
                _fail(f"{path}.pppoe_user", f"{name}: informe o usuário e a senha da operadora.")
            iface.update(mode="pppoe", pppoe_user=w["pppoe_user"], pppoe_password=w["pppoe_password"])
            gateway = "dhcp"
        elif mode == "static":
            ip = host(w.get("address"), f"{path}.address")
            gw = address(w.get("gateway"), f"{path}.gateway")
            if gw not in ip.network or gw == ip.ip:
                _fail(f"{path}.gateway", f"{name}: o gateway {gw} precisa ser outro endereço da rede {ip.network}.")
            gateway, used = str(gw), [ip.ip, gw]
            iface["mode"], iface["addresses"] = "static", {node: [str(ip)]}
            if extra.get("peer_address"):
                iface["addresses"][peer] = [str(_peer(extra["peer_address"], f"ha.wans.{i}.peer_address", ip, used))]
            if extra.get("vip"):
                vip = _peer(extra["vip"], f"ha.wans.{i}.vip", ip, used)
                add_vip(id_, vip)
            networks.append((f"{path}.address", ip.network))
        else:
            iface["mode"], gateway = "unmanaged", str(address(w.get("gateway"), f"{path}.gateway"))
        interfaces.append(iface)
        gateways.append({"id": id_, "interface": id_, "address": gateway, "tier": min(i + 1, 5), "description": name,
                         "monitor": str(address(w.get("monitor") or MONITORS[i % len(MONITORS)], f"{path}.monitor"))})
        nat.append({"id": id_, "interface": id_, "source": [str(lan_ip.network)], "to": str(vip.ip) if vip else None})

    # SYNC
    nodes = {"a": {"name": "argos-a", "priority": 150}, "b": {"name": "argos-b", "priority": 100}}
    if sync:
        sync = _section(sync, "sync")
        sync_ip = host(sync.get("address"), "sync.address")
        addresses = {node: [str(sync_ip)]}
        if ha_on:
            other = _peer(ha.get("peer_sync"), "ha.peer_sync", sync_ip, [sync_ip.ip])
            addresses[peer] = [str(other)]
            nodes[node]["sync_address"], nodes[peer]["sync_address"] = str(sync_ip.ip), str(other.ip)
        interfaces.append({"id": "sync", "role": "sync", "device": sync.get("device"), "mode": "static",
                           "addresses": addresses, "description": "Ligação entre os firewalls"})
        networks.append(("sync.address", sync_ip.network))

    for i, (path, net) in enumerate(networks):
        for _, other_net in networks[:i]:
            if net.overlaps(other_net):
                _fail(path, f"A rede {net} se mistura com {other_net}. Cada placa precisa de uma rede própria.")
    devices = [x["device"] for x in interfaces]
    if not all(devices):
        _fail("", "Escolha a placa de rede de cada função.")
    for dev in devices:
        if devices.count(dev) > 1:
            _fail("", f"A placa {dev} foi escolhida para duas funções.")

    # DHCP
    dhcp = []
    d = _section(a.get("dhcp") or {}, "dhcp")
    if d.get("enabled"):
        start, end = address(d.get("start"), "dhcp.start"), address(d.get("end"), "dhcp.end")
        for path, ip in (("dhcp.start", start), ("dhcp.end", end)):
            host(f"{ip}/{lan_ip.network.prefixlen}", path)
            if ip not in lan_ip.network:
                _fail(path, f"{ip} está fora da rede interna {lan_ip.network}.")
        if start > end:
            _fail("dhcp.end", "O fim da faixa do DHCP precisa vir depois do início.")
        for ip in lan_used:
            if start <= ip <= end:
                _fail("dhcp.start", f"A faixa do DHCP inclui {ip}, que é do firewall. Ajuste a faixa.")
        dhcp.append({"id": "lan", "interface": "lan", "range_start": str(start), "range_end": str(end),
                     "netmask": str(lan_ip.network.netmask)})

    # The notary profile: what every office needs open, whatever a blocklist says. Its meaning is in docs/CARTORIO.md.
    profile = json.loads((DATA / "cartorio.json").read_text())
    filter_ = _section(a.get("filter") or {}, "filter")
    mode = filter_.get("mode", "deny")
    if mode not in ("deny", "allow"):
        _fail("filter.mode", "Escolha deny (só o liberado) ou allow (tudo, menos o bloqueado).")
    exempt = [str(address(x, "filter.exempt")) for x in filter_.get("exempt") or []]
    for x in exempt:
        if ipaddress.IPv4Address(x) not in lan_ip.network:
            _fail("filter.exempt", f"{x} está fora da rede interna {lan_ip.network}.")
    on = profile["block"]["blocklists"]       # the suggested ones are created switched off
    lists = [{**{k: x[k] for k in ("id", "name", "url")}, "beats_allowed": x["id"] in ("phishing", "ameacas"),
              "enabled": x["id"] in on} for x in json.loads((DATA / "blocklists.json").read_text())
             if x["id"] in on + profile["block"]["suggested"]["blocklists"]]
    state = str(a.get("state") or "").strip().upper()
    # strict_only groups are broad, such as amazonaws.com: open to all only where everything else is closed
    allowed = [d for g in profile["allow"] if (mode == "deny" or not g["strict_only"]) and (g["default"] or state in g.get("states", []))
               for d in g["domains"]]
    doc = {
        "interfaces": interfaces,
        "gateways": gateways,
        "firewall": {
            "rules": [*({**x, "interfaces": ["lan"]} for x in profile["block"]["rules"]),
                      {"id": "lan_out", "action": "allow", "interfaces": ["lan"],
                       "out_interfaces": [g["interface"] for g in gateways], "description": "Rede interna acessa a internet"}],
            # Leaving by the virtual address keeps sessions alive when the other node takes over.
            **({"outbound_mode": "manual", "outbound": nat} if any(n["to"] for n in nat) else {}),
        },
        "dns": {
            **profile["block"]["dns"],
            "blocklists": lists,
            "policies": [{"id": "default", "name": "Todos", "blocklists": on,
                          "default_action": mode, "allowed_domains": allowed},
                         *([{"id": "isentos", "name": "Sem filtro", "clients": exempt, "filtering": False}] if exempt else [])],
        },
        "dhcp": dhcp,
        "ha": {"enabled": ha_on, "nodes": nodes, "virtual_ips": vips,
               **({"sync_interface": "sync", "secret": secrets.token_hex(32)} if ha_on else {})},
        "system": {"site_name": str(a["site_name"]).strip(), "office_class": a.get("class") or None},
    }
    try:
        return Config.parse_obj(doc)
    except ValidationError as e:
        raise AnswerError([{"path": ".".join(map(str, x["loc"])), "message": f"Valor não aceito: {x['msg']}"}
                           for x in e.errors()])
