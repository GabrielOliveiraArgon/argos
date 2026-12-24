"""Addresses, VLANs, DHCP on the WAN links and static routes.

systemd-networkd does the work, so the addresses come up at boot without the daemon.
Only interfaces in mode "static" or "dhcp" are touched; the rest stay with Debian.
"""
import asyncio
import json
import re
import subprocess
import time
from pathlib import Path

from ..contracts import RENDERED, File

OUT = RENDERED / "network"
ROUTES = RENDERED / "static-routes.json"
NETWORKD = Path("/etc/systemd/network")
DROPIN = Path("/etc/systemd/networkd.conf.d/argos.conf")
IFUPDOWN = Path("/etc/default/networking")
PREFIX = "05-argos-"                # sorts before netplan's 10-*, so ours wins
PROTO = "240"                       # marks our static routes in the kernel
# The gateway module owns rules and default routes: networkd must not clean them up.
DROPIN_TEXT = "[Network]\nManageForeignRoutes=no\nManageForeignRoutingPolicyRules=no\n"


def cmd(*args, check=True):
    """Run a tool; a failure carries the tool's own message."""
    r = subprocess.run([str(a) for a in args], capture_output=True, text=True, timeout=30)
    if check and r.returncode:
        raise RuntimeError(f"{' '.join(map(str, args))}: {(r.stderr or r.stdout).strip()}")
    return r.stdout


def managed(cfg):
    return [i for i in cfg.interfaces if i.enabled and i.mode != "unmanaged"]


def _network(iface, node, vlans):
    out = ["[Match]", f"Name={iface.device}", "", "[Link]", "RequiredForOnline=no"]
    if iface.mtu:
        out.append(f"MTUBytes={iface.mtu}")
    # KeepConfiguration=static: do not remove the virtual IPs keepalived put here.
    out += ["", "[Network]", "IPv6AcceptRA=no", "KeepConfiguration=static"]
    out += [f"VLAN={v}" for v in vlans]
    if iface.mode == "static":
        # Services bind to these addresses, so they stay when the cable is out.
        out.append("ConfigureWithoutCarrier=yes")
        out += [f"Address={a}" for a in iface.addresses.get(node, [])]
    else:
        out += ["DHCP=ipv4", "", "[DHCPv4]", "ClientIdentifier=mac", "UseRoutes=no", "UseDNS=no",
                "UseNTP=no", "UseHostname=no", "UseDomains=no", "UseMTU=no"]
    return "\n".join(out) + "\n"


def _addresses(text):
    return {l[8:] for l in text.splitlines() if l.startswith("Address=")}


class Network:
    name = "network"

    def __init__(self):
        self.cfg = None

    def render(self, cfg, node):
        files, vlans = {}, {}
        for i in managed(cfg):
            if i.vlan_parent:
                vlans.setdefault(i.vlan_parent, []).append(i.device)
                files[f"{i.device}.netdev"] = (f"[NetDev]\nName={i.device}\nKind=vlan\n\n"
                                               f"[VLAN]\nId={i.vlan_id}\n")
        for i in managed(cfg):
            files[f"{i.device}.network"] = _network(i, node, vlans.get(i.device, []))
        for parent in set(vlans) - {i.device for i in cfg.interfaces}:   # a trunk with no address of its own
            files[f"{parent}.network"] = (f"[Match]\nName={parent}\n\n[Link]\nRequiredForOnline=no\n\n[Network]\n"
                                          "KeepConfiguration=yes\nLinkLocalAddressing=no\nIPv6AcceptRA=no\n"
                                          + "".join(f"VLAN={v}\n" for v in vlans[parent]))
        routes = [[r.network, r.via] for r in cfg.static_routes if r.enabled]
        return ([File(str(OUT / (PREFIX + n)), t) for n, t in sorted(files.items())]
                + [File(str(ROUTES), json.dumps(routes, indent=1) + "\n")])

    def check(self, staged):
        if any("%" in Path(p).read_text() for p in staged.values()):   # an IPv6 zone may carry any text
            return ["Endereços com zona (%) não são aceitos."]
        errors, carried, netdevs = [], set(), []
        for real, path in staged.items():
            name = Path(real).name
            if name.endswith(".netdev"):
                netdevs.append(name[len(PREFIX):-len(".netdev")])
            elif name.endswith(".network"):
                carried |= set(re.findall(r"^VLAN=(.+)$", Path(path).read_text(), re.M))
        for v in netdevs:
            if v not in carried:
                errors.append(f"VLAN {v}: a interface pai precisa ter endereço definido no ARGOS (modo estático ou DHCP).")
        for real, path in staged.items():
            if real == str(ROUTES):
                for net, via in json.loads(Path(path).read_text()):
                    if (":" in net) != (":" in via):
                        errors.append(f"Rota {net}: o próximo salto {via} é de outra versão de IP.")
        return errors

    def apply(self, cfg, node, changed):
        self.cfg = cfg
        want = {Path(f.path).name: f.content for f in self.render(cfg, node) if f.path != str(ROUTES)}
        old = {p.name: p.read_text() for p in NETWORKD.glob(PREFIX + "*")}
        if want != old:
            self._load(cfg, want, old)
        # Reverse path filter in loose mode: with two links, replies may use another route.
        Path("/proc/sys/net/ipv4/conf/all/rp_filter").write_text("2")
        self._wait(cfg, node)
        self._routes(cfg)

    def _load(self, cfg, want, old):
        for name, text in old.items():       # networkd neither changes nor removes a VLAN that exists
            if name.endswith(".netdev") and want.get(name) != text:
                cmd("ip", "link", "del", name[len(PREFIX):-len(".netdev")], check=False)
        released = self._ifupdown({i.device for i in managed(cfg)})
        NETWORKD.mkdir(parents=True, exist_ok=True)
        for name in set(old) - set(want):
            (NETWORKD / name).unlink()
        for name, text in want.items():
            (NETWORKD / name).write_text(text)
            (NETWORKD / name).chmod(0o644)   # networkd does not run as root
        fresh = not DROPIN.exists() or DROPIN.read_text() != DROPIN_TEXT
        if fresh:
            DROPIN.parent.mkdir(parents=True, exist_ok=True)
            DROPIN.write_text(DROPIN_TEXT)
        if subprocess.run(["systemctl", "is-enabled", "-q", "systemd-networkd"]).returncode:
            cmd("systemctl", "enable", "systemd-networkd")
            # It would hold the boot for two minutes when a WAN cable is out.
            cmd("systemctl", "disable", "systemd-networkd-wait-online.service", check=False)
        if fresh or subprocess.run(["systemctl", "is-active", "-q", "systemd-networkd"]).returncode:
            cmd("systemctl", "restart", "systemd-networkd")
        else:
            cmd("networkctl", "reload")
        for name, text in old.items():       # KeepConfiguration also keeps our own previous addresses
            for a in _addresses(text) - _addresses(want.get(name, "")):
                cmd("ip", "addr", "del", a, "dev", name[len(PREFIX):-len(".network")], check=False)
        for dev in released:
            cmd("ip", "addr", "flush", "dev", dev, "scope", "global", check=False)
            cmd("ifup", dev, check=False)

    def _ifupdown(self, devices):
        """Take the devices from Debian's ifupdown; return the ones it gets back."""
        if not Path("/sbin/ifup").exists():
            return set()
        text = IFUPDOWN.read_text() if IFUPDOWN.exists() else ""
        block = re.compile(r'^# ARGOS\nEXCLUDE_INTERFACES="(.*)"\n', re.M)
        m = block.search(text)
        before = set(m.group(1).split()) if m else set()
        text = block.sub("", text)
        if devices:
            text += ("" if not text or text.endswith("\n") else "\n") + f'# ARGOS\nEXCLUDE_INTERFACES="{" ".join(sorted(devices))}"\n'
        IFUPDOWN.write_text(text)
        state = Path("/run/network/ifstate")
        up = {l.split("=")[0] for l in state.read_text().splitlines()} if state.exists() else set()
        for dev in (devices - before) & up:
            cmd("ifdown", dev, check=False)  # stops its dhclient too
        return before - devices

    def _wait(self, cfg, node):
        """networkd works in the background; later modules need the addresses in place."""
        want = {(i.device, a) for i in managed(cfg) if i.mode == "static" for a in i.addresses.get(node, [])}
        end = time.monotonic() + 10
        while True:
            links = json.loads(cmd("ip", "-j", "addr"))
            have = {(l["ifname"], f"{a['local']}/{a['prefixlen']}") for l in links if "ifname" in l
                    for a in l.get("addr_info", []) if "local" in a}
            present = {l.get("ifname") for l in links} | {i.device for i in managed(cfg) if i.vlan_parent}
            missing = {x for x in want - have if x[0] in present}   # an absent card must not block the rest
            if not missing:
                return
            if time.monotonic() > end:
                raise RuntimeError("Endereço não entrou em " + ", ".join(f"{d} ({a})" for d, a in sorted(missing)))
            time.sleep(0.1)

    def _routes(self, cfg, strict=True):
        want = {(r.network, r.via) for r in cfg.static_routes if r.enabled}
        for fam in "4", "6":
            here = {w for w in want if (":" in w[0]) == (fam == "6")}
            out = cmd("ip", "-j", f"-{fam}", "route", "show", "proto", PROTO, check=False)
            have = {(r["dst"], r.get("gateway")) for r in json.loads(out or "[]")}
            for net, via in have - here:
                if net not in {n for n, _ in here}:
                    cmd("ip", f"-{fam}", "route", "del", net, "proto", PROTO, check=False)
            for net, via in here - have:
                try:
                    cmd("ip", f"-{fam}", "route", "replace", net, "via", via, "proto", PROTO)
                except RuntimeError:
                    if strict:
                        raise RuntimeError(f"Rota {net}: o próximo salto {via} não está em nenhuma rede deste firewall.")

    async def run(self, ctx):
        """Put static routes back after an interface went down and up."""
        while True:
            try:
                await asyncio.to_thread(self._routes, self.cfg or ctx.get_config(), False)
            except Exception as e:
                ctx.store.event("error", "network", f"Falha ao conferir as rotas estáticas: {e}")
            await asyncio.sleep(5)

    def status(self):
        def up(dev):
            try:
                return Path(f"/sys/class/net/{dev}/carrier").read_text().strip() == "1"
            except OSError:
                return False
        return {i.id: {"device": i.device, "up": up(i.device)} for i in (self.cfg.interfaces if self.cfg else [])}


module = Network()
