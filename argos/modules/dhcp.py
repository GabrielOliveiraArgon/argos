"""DHCP: dnsmasq, with its DNS switched off. Only the node that holds the network serves leases."""
import asyncio
import ipaddress
import logging
import re
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from ..contracts import RENDERED, VAR, Context, File
from ..model import Config, DhcpScope
from .dns import run, tool_errors

log = logging.getLogger("argos.dhcp")
UNIT = "argos-dnsmasq"
CONF = str(RENDERED / "dnsmasq.conf")
LEASES = VAR / "dhcp.leases"
SIZES = {None: "", 8: "b", 16: "s", 32: "i"}          # of a number; without one dnsmasq picks the smallest that fits
UEFI = (6, 7, 8, 9, 10, 11)                          # option 93: machines that boot by UEFI


def scopes(cfg: Config) -> List[DhcpScope]:
    return [s for s in cfg.dhcp if s.enabled and (i := cfg.iface(s.interface)) and i.enabled]


def router(cfg: Config, s: DhcpScope, node: str) -> str:
    """The virtual address when there is one, so clients survive a failover. 0.0.0.0 is dnsmasq for "this machine"."""
    own = cfg.iface(s.interface).addresses.get(node, [])
    for a in [v.address for v in cfg.vips_on(s.interface)] + own:
        i = ipaddress.ip_interface(a)
        if i.version == 4 and ipaddress.ip_address(s.range_start) in i.network:
            return str(i.ip)
    return "0.0.0.0"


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
        for dev in sorted({cfg.iface(s.interface).l3_device for s in scopes(cfg)}):
            out.append(f"interface={dev}")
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
        for mac, address in re.findall(r"^dhcp-host=([^,\n]+),([^,\n]+)", text, re.M):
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
        want = bool(scopes(self.cfg)) and role in ("standalone", "master")
        active = run("systemctl", "is-active", "--quiet", UNIT).returncode == 0
        if want and (self.dirty or not active):
            r = run("systemctl", "restart", UNIT)
            if r.returncode:
                self.serving = False
                raise RuntimeError(f"DHCP: o serviço não iniciou: {r.stderr.strip()[:300]}")
        elif active and not want:
            run("systemctl", "stop", UNIT)
        self.dirty, self.serving = False, want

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
