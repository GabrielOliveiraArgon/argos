"""DHCP: dnsmasq, with its DNS switched off. Only the node that holds the network serves leases."""
import asyncio
import ipaddress
import json
import logging
import re
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from ..contracts import RENDERED, VAR, Context, File
from ..model import Config, DhcpRelay, DhcpScope
from .dns import run, tool_errors

log = logging.getLogger("argos.dhcp")
UNIT = "argos-dnsmasq"
CONF = str(RENDERED / "dnsmasq.conf")
LEASES = VAR / "dhcp.leases"
GIVEN = VAR / "shared" / "dhcp.json"                 # {"leases": [line, ...]}, what the active node gave; copied to the other node by ha
SIZES = {None: "", 8: "b", 16: "s", 32: "i"}          # of a number; without one dnsmasq picks the smallest that fits
UEFI = (6, 7, 8, 9, 10, 11)                          # option 93: machines that boot by UEFI


def scopes(cfg: Config) -> List[DhcpScope]:
    return [s for s in cfg.dhcp if s.enabled and (i := cfg.iface(s.interface)) and i.enabled]


def relays(cfg: Config) -> List[DhcpRelay]:
    return [r for r in cfg.dhcp_relays if r.enabled and (i := cfg.iface(r.interface)) and i.enabled]


def _own4(cfg: Config, interface: str, node: str) -> List[ipaddress.IPv4Interface]:
    """This machine's addresses there, the virtual ones first."""
    own = [v.address for v in cfg.vips_on(interface)] + cfg.iface(interface).addresses.get(node, [])
    return [i for i in map(ipaddress.ip_interface, own) if i.version == 4]


def router(cfg: Config, s: DhcpScope, node: str) -> str:
    """The virtual address when there is one, so clients survive a failover. 0.0.0.0 is dnsmasq for "this machine"."""
    return next((str(i.ip) for i in _own4(cfg, s.interface, node) if ipaddress.ip_address(s.range_start) in i.network), "0.0.0.0")


def _lines(lines: Any) -> List[str]:
    """Those that dnsmasq wrote as an IPv4 lease: end, MAC, address, name, client id."""
    return [x for x in lines if isinstance(x, str) and re.fullmatch(r"\d+ [0-9a-fA-F:-]+ [0-9.]+ \S+ \S+", x)]


def _read(path: Path) -> str:
    try:
        return path.read_text()
    except OSError:
        return ""


def _take_over() -> None:
    """Before serving: add what the other firewall gave, or two computers could get the same address. Its word wins over an
    older one of this node, whose own lines without a conflict stay."""
    from ..engine import write_atomic                # engine imports the modules
    try:
        given = _lines(json.loads(_read(GIVEN) or "{}").get("leases", []))
    except (ValueError, AttributeError, TypeError):  # a damaged list must not leave the network without DHCP
        given = []
    taken = {x for line in given for x in line.split()[1:3]}
    own = _lines(_read(LEASES).splitlines())
    if given:
        write_atomic(LEASES, "".join(x + "\n" for x in given + [o for o in own if not taken & set(o.split()[1:3])]).encode(), 0o644)


class DhcpModule:
    name = "dhcp"

    def __init__(self) -> None:
        self.cfg: Optional[Config] = None
        self.state: Dict[str, Any] = {}              # the shared one, from the moment run() starts
        self.dirty = False
        self.serving = False

    def render(self, cfg: Config, node: str) -> List[File]:
        out = ["# Written by ARGOS. Changes here are lost.", "port=0", "no-resolv", "no-hosts", "bind-dynamic",
               "dhcp-authoritative", f"dhcp-leasefile={LEASES}", "log-facility=-"]
        for dev in sorted({cfg.iface(s.interface).l3_device for s in scopes(cfg) + relays(cfg)}):
            out.append(f"interface={dev}")
        for r in relays(cfg):
            own = _own4(cfg, r.interface, node)
            if not own:
                raise ValueError("O repasse de DHCP precisa de um IP fixo do ARGOS nessa rede.")
            out += [f"dhcp-relay={own[0].ip},{server}" for server in r.servers]
        if any(s.known_only for s in scopes(cfg)):
            # A tag of the range comes too late for dhcp-ignore; the interface's own is there from the start.
            out += [f"dhcp-ignore=tag:{dev},tag:!known,tag:!known-othernet"
                    for dev in sorted({cfg.iface(s.interface).l3_device for s in scopes(cfg) if s.known_only})]
            reserved = {r.mac.lower() for s in scopes(cfg) for r in s.reservations if r.enabled}
            out += [f"dhcp-host={mac},set:registered" for d in cfg.devices.known if d.enabled and not d.blocked for mac in d.macs if mac not in reserved]
        if any(s.boot_file_uefi for s in scopes(cfg)):
            out += [f"dhcp-match=set:boot-uefi,option:client-arch,{n}" for n in UEFI]
        for s in scopes(cfg):
            gw = s.router or router(cfg, s, node)
            out += [f"dhcp-range=set:{s.id},{s.range_start},{s.range_end},{s.netmask},{s.lease_minutes}m",
                    f"dhcp-option=tag:{s.id},option:router,{gw}",
                    f"dhcp-option=tag:{s.id},option:dns-server,{','.join(s.dns) or gw}",
                    f"dhcp-option=tag:{s.id},option:domain-name,{s.domain}"]
            # Text goes between quotes, or dnsmasq would read "10.0.0.5" as an address and "5" as a number.
            out += [f"dhcp-option=tag:{s.id},{o.code}," + (f'"{o.value}"' if o.kind == "text" else o.value + SIZES[o.size])
                    for o in s.options]
            if s.boot_server:                        # the hyphen: no scope can have this name
                split = s.boot_file_uefi and s.boot_file_uefi != s.boot_file
                out.append(f"dhcp-boot=tag:{s.id},{'tag:!boot-uefi,' if split else ''}{s.boot_file},,{s.boot_server}")
                if split:
                    out.append(f"dhcp-boot=tag:{s.id},tag:boot-uefi,{s.boot_file_uefi},,{s.boot_server}")
            out += [f"dhcp-host={r.mac.lower()},{r.address}" + (f",{r.hostname}" if r.hostname else "")
                    for r in s.reservations if r.enabled]
        return [File(CONF, "\n".join(out) + "\n")]

    def check(self, staged: Dict[str, Path]) -> List[str]:
        if CONF not in staged:
            return []
        text = Path(staged[CONF]).read_text()
        errors, nets, seen = [], [], set()
        for start, end, mask in re.findall(r"^dhcp-range=set:[^,]+,([^,]+),([^,]+),([^,]+),", text, re.M):
            try:
                net = ipaddress.ip_network(f"{start}/{mask}", strict=False)
            except ValueError:
                errors.append(f"DHCP: máscara inválida: {mask}")
                continue
            nets.append(net)
            if ipaddress.ip_address(end) not in net or ipaddress.ip_address(end) < ipaddress.ip_address(start):
                errors.append(f"DHCP: a faixa {start} a {end} não cabe na rede {net}")
        for mac, address in re.findall(r"^dhcp-host=([^,\n]+),([\d.]+)", text, re.M):
            net = next((n for n in nets if ipaddress.ip_address(address) in n), None)
            if not net:
                errors.append(f"DHCP: a reserva {address} está fora das redes atendidas")
            if (mac, net) in seen or address in seen:            # the same machine may have one address in each network
                errors.append(f"DHCP: reserva repetida: {mac} {address}")
            seen |= {(mac, net), address}
        return errors or tool_errors(run("dnsmasq", "--test", "-C", str(staged[CONF])), "DHCP")

    def apply(self, cfg: Config, node: str, changed: List[str]) -> None:
        self.cfg = cfg
        self.dirty = self.dirty or bool(changed)
        self._settle()

    def unload(self) -> None:
        run("systemctl", "stop", UNIT)
        self.cfg, self.dirty, self.serving = None, False, False

    def _settle(self) -> None:
        """Serve only while this node holds the network. Leases are on disk, so a restart keeps them."""
        role = self.state.get("ha_role")
        if role is None or self.cfg is None:                             # just started: leave things as they are until ha speaks
            return
        want = bool(scopes(self.cfg) or relays(self.cfg)) and role in ("standalone", "master")
        active = run("systemctl", "is-active", "--quiet", UNIT).returncode == 0
        if want and not active and self.cfg.ha.enabled:
            _take_over()
        if want and (self.dirty or not active):
            r = run("systemctl", "restart", UNIT)
            if r.returncode:
                self.serving = False
                raise RuntimeError(f"DHCP: o serviço não iniciou: {r.stderr.strip()[:300]}")
        elif active and not want:
            run("systemctl", "stop", UNIT)
        self.dirty, self.serving = False, want
        if want and self.cfg.ha.enabled:
            self._tell()

    def _tell(self) -> None:
        """Write the current leases for ha to copy. shortcut: ha refuses over 1 MB, about 12 000 computers; split it if anyone gets there.
        An address given in the last seconds before a power cut may not have been copied."""
        from ..engine import write_atomic            # engine imports the modules
        text = json.dumps({"leases": _lines(_read(LEASES).splitlines())})
        if text != _read(GIVEN):
            GIVEN.parent.mkdir(parents=True, exist_ok=True)
            write_atomic(GIVEN, text.encode(), 0o600)

    async def run(self, ctx: Context) -> None:
        """Follow the HA role."""
        self.state = ctx.state
        failed = False
        while True:
            try:
                if self.cfg is None:
                    self.cfg = ctx.get_config()
                await asyncio.to_thread(self._settle)
                failed = False
            except Exception as e:
                log.exception("dhcp")
                if not failed:
                    ctx.store.event("error", "dhcp", f"Falha no DHCP: {e}")
                failed = True
            await asyncio.sleep(2)

    def leases(self) -> List[Dict[str, Any]]:
        """Current leases plus the reservations that are not in use."""
        fixed = {(r.mac.lower(), ipaddress.ip_network(f"{s.range_start}/{s.netmask}", strict=False)): r
                 for s in (scopes(self.cfg) if self.cfg else []) for r in s.reservations if r.enabled}
        out, now = [], time.time()
        try:
            lines = LEASES.read_text().splitlines()
        except OSError:
            lines = []
        for f in (line.split() for line in lines):
            try:
                expires, mac, address, name = int(f[0]), f[1], ipaddress.IPv4Address(f[2]), f[3]
            except (IndexError, ValueError):         # an IPv6 lease, or a line cut short by a power loss
                continue
            if 0 < expires < now:
                continue
            r = next((fixed.pop(k) for k in list(fixed) if k[0] == mac and address in k[1]), None)
            out.append({"mac": mac, "address": str(address), "hostname": "" if name == "*" else name,
                        "expires": expires or None, "static": bool(r and r.address == str(address))})
        out += [{"mac": m, "address": r.address, "hostname": r.hostname, "expires": None, "static": True} for (m, _), r in fixed.items()]
        return sorted(out, key=lambda x: ipaddress.ip_address(x["address"]))

    def status(self) -> Dict[str, Any]:
        return {"serving": self.serving}


module = DhcpModule()
