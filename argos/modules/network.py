"""Addresses, VLANs, bridges, bonds, DHCP and PPPoE on the WAN links, static routes, IPv6 announcements.

systemd-networkd and pppd do the work, so the links come up at boot without the daemon.
Interfaces in mode "unmanaged" stay with Debian.
"""
import asyncio
import contextlib
import hashlib
import ipaddress
import json
import re
import socket
import struct
import subprocess
import time
from pathlib import Path

from ..contracts import RENDERED, File
from ..ipv6 import RA_METRIC, RA_TABLE, Auto
from ..model import Config
from ..tool import cmd

OUT = RENDERED / "network"
ROUTES = RENDERED / "static-routes.json"
PPP = RENDERED / "ppp"
PPP_UNIT = "argos-pppoe@{}.service"
WANTS = Path("/etc/systemd/system/multi-user.target.wants")
NETWORKD = Path("/etc/systemd/network")
DROPIN = Path("/etc/systemd/networkd.conf.d/argos.conf")
IFUPDOWN = Path("/etc/default/networking")
WAIT_ONLINE = "systemd-networkd-wait-online.service"
PREFIX = "05-argos-"                # sorts before netplan's 10-*, so ours wins
SYS = Path("/sys/class/net")
MIN_TTL = Path("/sys/kernel/mm/lru_gen/min_ttl_ms")
PROTO = "240"                       # marks our static routes in the kernel
# The gateway module owns rules and default routes: networkd must not clean them up.
DROPIN_TEXT = "[Network]\nManageForeignRoutes=no\nManageForeignRoutingPolicyRules=no\n"


def put(path, text):
    """On the disk before it counts: after a power cut, a card with an empty file has no address."""
    from ..engine import write_atomic        # engine imports the modules
    write_atomic(path, text.encode(), 0o644)


def managed(cfg):
    return [i for i in cfg.interfaces if i.enabled and i.mode != "unmanaged"]


def owned(cfg):
    """Every card ARGOS configures, ports of bridges and bonds included."""
    return {d for i in managed(cfg) for d in (i.device, *i.members)}


def _netdev(iface, node):
    """Virtual devices to create; None for a physical card."""
    mac = f"MACAddress={iface.mac_address[node]}\n" if iface.mac_address.get(node) else ""
    if iface.vlan_parent:
        return f"[NetDev]\nName={iface.device}\nKind=vlan\n\n[VLAN]\nId={iface.vlan_id}\n"
    if iface.kind == "bridge":               # spanning tree: a wrong cable must not take the office down
        return f"[NetDev]\nName={iface.device}\nKind=bridge\n{mac}\n[Bridge]\nSTP=yes\nForwardDelaySec=2\n"
    if iface.kind == "bond":                 # active-backup is the mode that works with any switch
        more = "" if iface.bond_mode == "active-backup" else "TransmitHashPolicy=layer3+4\n"
        if iface.bond_mode == "802.3ad":     # fast: a port that went silent leaves in 3 s, not 90
            more += "LACPTransmitRate=fast\n"
        return (f"[NetDev]\nName={iface.device}\nKind=bond\n{mac}\n[Bond]\nMode={iface.bond_mode}\n{more}"
                "MIIMonitorSec=100ms\n")
    return None


def _pppoe(iface):
    mtu = min(iface.mtu or 1492, 1492)
    return "\n".join([
        "plugin rp-pppoe.so", f"nic-{iface.device}", f"ifname {iface.l3_device}",
        f'user "{iface.pppoe_user}"', f'password "{iface.pppoe_password}"', "hide-password",
        "noauth", "noipdefault", "nodefaultroute", "+ipv6" if iface.ipv6 == "auto" else "noipv6", "persist", "maxfail 0", "holdoff 5",
        "lcp-echo-interval 5", "lcp-echo-failure 3", f"mtu {mtu}", f"mru {mtu}"]) + "\n"


# Address and router from the provider's announcements. The routes stay out of the main table, which
# belongs to the wan module, and argos.ipv6 asks for the prefix.
RA = ["[DHCPv6]", "UseDelegatedPrefix=no", "UseDNS=no", "UseNTP=no", "UseDomains=no", "UseHostname=no", "",
      "[IPv6AcceptRA]", "UseDNS=no", "UseDomains=no", f"RouteTable={RA_TABLE}", f"RouteMetric={RA_METRIC}"]


def _network(iface, node, vlans):
    out = ["[Match]", f"Name={iface.device}", "", "[Link]", "RequiredForOnline=no"]
    if iface.mtu:
        out.append(f"MTUBytes={iface.mtu}")
    if iface.kind == "port" and iface.mac_address.get(node):     # a bridge or bond has it in its .netdev
        out.append(f"MACAddress={iface.mac_address[node]}")
    # KeepConfiguration=static: do not remove the virtual IPs keepalived put here.
    auto6 = iface.ipv6 == "auto" and iface.mode != "pppoe"
    out += ["", "[Network]", f"IPv6AcceptRA={'yes' if auto6 else 'no'}", "KeepConfiguration=static"]
    out += [f"VLAN={v}" for v in vlans]
    if iface.mode == "static":
        # Services bind to these addresses, so they stay when the cable is out.
        out.append("ConfigureWithoutCarrier=yes")
        out += [f"Address={a}" for a in iface.addresses.get(node, [])]
    elif iface.mode == "pppoe":              # the address lives on the PPP device
        out.append("LinkLocalAddressing=no")
    else:
        out += ["DHCP=ipv4", "", "[DHCPv4]", "ClientIdentifier=mac", "UseRoutes=no", "UseDNS=no",
                "UseNTP=no", "UseHostname=no", "UseDomains=no", "UseMTU=no"]
    if auto6:
        out += ["", *RA]
    return "\n".join(out) + "\n"


def _ifup_unit(dev):
    return cmd("systemd-escape", "--template=ifup@.service", dev).strip()


def ra_packet(networks, dns, lifetime):
    """Router Advertisement: we are a router for `lifetime` seconds, the prefixes, the DNS server.
    networks: [(network, preferred seconds, valid seconds)]"""
    out = struct.pack("!BBHBBHII", 134, 0, 0, 64, 0, lifetime, 0, 0)   # the kernel fills in the checksum
    for n, preferred, valid in networks:
        out += struct.pack("!BBBBIII", 3, 4, n.prefixlen, 0xc0, valid, preferred, 0) + n.network_address.packed
    if dns:
        out += struct.pack("!BBHI", 25, 3, 0, max(lifetime, 0)) + dns.packed
    return out


def neighbour_packet(address, mac):
    """Neighbour Advertisement: `address` is at `mac` from now on (router, override)."""
    return struct.pack("!BBHI", 136, 0, 0, 0xa0000000) + address.packed + b"\2\1" + bytes.fromhex(mac.replace(":", ""))


def router_addresses(cfg):
    """device -> the address both firewalls of a pair use as router, one at a time. With each announcing its own,
    clients keep using a firewall that lost power until they notice by themselves, which takes up to a minute."""
    if not cfg.ha.enabled:
        return {}
    return {i.device: ipaddress.IPv6Address(b"\xfe\x80" + bytes(6) + hashlib.sha256(
                f"argos-router:{cfg.ha.secret}:{i.id}".encode()).digest()[:8])
            for i in managed(cfg) if i.ipv6_ra or i.ipv6_from}


def announced(cfg, node):
    """device -> (networks, dns) for the interfaces that announce IPv6. Clients only use /64 networks."""
    out = {}
    for i in managed(cfg):
        own = [ipaddress.ip_interface(a) for a in i.addresses.get(node, [])]
        vips = [ipaddress.ip_interface(v.address) for v in cfg.vips_on(i.id)]
        usable = [a for a in vips + own if a.version == 6 and a.network.prefixlen == 64 and not a.is_link_local]
        if i.ipv6_ra and usable:
            out[i.device] = ([(n, 14400, 86400) for n in sorted({a.network for a in usable})], usable[0].ip)
    return out


class Announcer:
    """Sends Router Advertisements from the node in charge, so clients never pick the standby."""
    EVERY_S, LIFETIME_S = 60, 1800
    FIRST, FIRST_EVERY_S = 6, 5              # a new bridge drops what is sent in its first seconds

    def __init__(self):
        self.socks = {}
        self.sent = {}
        self.source = {}                             # device -> address shared by the pair
        self.dropped = set()                         # devices where we made sure not to hold it

    def step(self, wanted, now, shared={}, standby=False, inside={}):
        """shared: router_addresses(). standby: the other firewall is, or will be, the router.
        inside: device -> our other addresses there that also changed firewall."""
        for dev in set(self.socks) - set(wanted):    # role lost or setting removed: stop being a router
            if not (standby and dev in self.source):         # the other one goes on with the same address
                self._send(dev, ([], None), 0)
            self.socks.pop(dev).close()
        for dev in (set(shared) if standby else set(self.source) - set(wanted)) - self.dropped:
            cmd("ip", "-6", "addr", "del", f"{shared.get(dev) or self.source[dev]}/64", "dev", dev, check=False)
            self.source.pop(dev, None)
            self.dropped.add(dev)
        for dev, what in wanted.items():
            try:
                asked = self._solicited(dev)
            except OSError:
                if dev in self.socks:
                    self.socks.pop(dev).close()
                continue                             # the card may appear later
            networks, dns = what
            key = ([(n, bool(p)) for n, p, _ in networks], dns)      # lifetimes count down by themselves
            known, last, count = self.sent.get(dev, (None, 0.0, 0))
            count = count if known == key else 0
            every = self.FIRST_EVERY_S if count < self.FIRST else self.EVERY_S
            if known != key or now - last >= every or (asked and now - last >= 3):
                if dev in shared:                    # every time, in case something took it away
                    cmd("ip", "-6", "addr", "replace", f"{shared[dev]}/64", "dev", dev, "nodad", check=False)
                    self.source[dev] = shared[dev]
                    self.dropped.discard(dev)
                self._send(dev, what, self.LIFETIME_S if any(p for _, p, _ in networks) else 0)
                if dev in shared:
                    self._move(dev, [shared[dev], *inside.get(dev, [])])
                self.sent[dev] = (key, now, count + 1)

    def _solicited(self, dev):
        """Open the socket if needed; true when a client asked for a router."""
        if dev not in self.socks:
            s = socket.socket(socket.AF_INET6, socket.SOCK_RAW | socket.SOCK_NONBLOCK, socket.IPPROTO_ICMPV6)
            try:
                index = socket.if_nametoindex(dev)
                s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, dev.encode())
                s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, index)
                s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 255)
                s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_LOOP, 0)
                s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_JOIN_GROUP,
                             socket.inet_pton(socket.AF_INET6, "ff02::2") + struct.pack("@I", index))
            except OSError:
                s.close()
                raise
            self.socks[dev] = s
            self.sent.pop(dev, None)
        asked = False
        try:
            while True:
                asked |= self.socks[dev].recv(2048)[:1] == b"\x85"
        except BlockingIOError:
            return asked

    def _packet(self, dev, data, source):
        try:
            if source:
                info = source.packed + struct.pack("@I", socket.if_nametoindex(dev))
                self.socks[dev].sendmsg([data], [(socket.IPPROTO_IPV6, socket.IPV6_PKTINFO, info)], 0, ("ff02::1", 0))
            else:
                self.socks[dev].sendto(data, ("ff02::1", 0))
        except OSError:                              # no carrier or no link-local address yet: next round
            pass

    def _send(self, dev, what, lifetime):
        self._packet(dev, ra_packet(*what, lifetime), self.source.get(dev))

    def _move(self, dev, addresses):
        """Clients still have the other firewall's MAC for these addresses."""
        try:
            mac = (SYS / dev / "address").read_text().strip()
        except OSError:
            return
        for a in addresses:
            self._packet(dev, neighbour_packet(a, mac), a)

    def close(self):
        for s in self.socks.values():                # a daemon restart is not a reason to drop the router
            s.close()


def _addresses(text):
    return {l[8:] for l in text.splitlines() if l.startswith("Address=")}


def _macs(files):
    """device -> MAC address our files give to a card"""
    return {n[len(PREFIX):-len(".network")]: m.group(1) for n, t in files.items()
            if n.endswith(".network") and (m := re.search(r"^MACAddress=(.+)$", t, re.M))}


def _without(files, devices):
    """What changes in our files when these virtual devices do not exist: name -> new text, None to remove it."""
    out = {f"{PREFIX}{d}.{kind}": None for d in devices for kind in ("netdev", "network") if f"{PREFIX}{d}.{kind}" in files}
    for name, text in files.items():
        lines = text.splitlines(True)
        kept = [l for l in lines if not (l.startswith(("Bond=", "Bridge=", "VLAN=")) and l.split("=", 1)[1].strip() in devices)]
        if kept != lines and name not in out:
            out[name] = "".join(kept)
    return out


def _links():
    return {l["ifname"]: l for l in json.loads(cmd("ip", "-j", "link")) if "ifname" in l}


def _fixed_now():
    """device -> addresses that did not come from a lease or an announcement"""
    return {l["ifname"]: {f"{a['local']}/{a['prefixlen']}" for a in l.get("addr_info", [])
                          if a.get("scope") == "global" and "local" in a and not a.get("dynamic")}
            for l in json.loads(cmd("ip", "-j", "addr")) if "ifname" in l}


class Network:
    name = "network"

    def __init__(self):
        self.cfg = None
        self.warnings = []
        self.auto = Auto()
        self.before = {}                     # device -> fixed addresses it had when ARGOS first took it
        self.macs = {}                       # device -> MAC address, likewise
        self.refused = set()                 # bond ports outside the group at the last look

    def render(self, cfg, node):
        for i in cfg.interfaces:
            if i.enabled and i.mode == "unmanaged" and (i.ipv6 == "auto" or i.ipv6_from):
                raise ValueError(f"Interface {i.id}: o IPv6 automático precisa que o ARGOS cuide da placa (modo estático, DHCP ou PPPoE).")
            if i.enabled and i.mode == "unmanaged" and i.mac_address:
                raise ValueError(f"Interface {i.id}: trocar o MAC precisa que o ARGOS cuide da placa (modo estático, DHCP ou PPPoE).")
        files, vlans = {}, {}
        for i in managed(cfg):
            if i.vlan_parent:
                vlans.setdefault(i.vlan_parent, []).append(i.device)
            if _netdev(i, node):
                files[f"{i.device}.netdev"] = _netdev(i, node)
            for m in i.members:
                files[f"{m}.network"] = (f"[Match]\nName={m}\n\n[Link]\nRequiredForOnline=no\n\n[Network]\n"
                                         f"LinkLocalAddressing=no\n{i.kind.capitalize()}={i.device}\n")
        for i in managed(cfg):
            files[f"{i.device}.network"] = _network(i, node, vlans.get(i.device, []))
        for parent in set(vlans) - {i.device for i in cfg.interfaces}:   # a trunk with no address of its own
            files[f"{parent}.network"] = (f"[Match]\nName={parent}\n\n[Link]\nRequiredForOnline=no\n\n[Network]\n"
                                          "KeepConfiguration=yes\nLinkLocalAddressing=no\nIPv6AcceptRA=no\n"
                                          + "".join(f"VLAN={v}\n" for v in vlans[parent]))
        routes = [[r.network, r.via] for r in cfg.static_routes if r.enabled]
        return ([File(str(OUT / (PREFIX + n)), t) for n, t in sorted(files.items())]
                + [File(str(PPP / f"{i.id}.conf"), _pppoe(i), 0o600) for i in managed(cfg) if i.mode == "pppoe"]
                + [File(str(ROUTES), json.dumps(routes, indent=1) + "\n")])

    def check(self, staged):
        errors, carried, netdevs = [], set(), []
        for real, path in staged.items():
            name = Path(real).name
            if name.endswith(".netdev") and "Kind=vlan" in Path(path).read_text():
                netdevs.append(name[len(PREFIX):-len(".netdev")])
            elif name.endswith(".network"):
                carried |= set(re.findall(r"^VLAN=(.+)$", Path(path).read_text(), re.M))
        for v in netdevs:
            if v not in carried:
                errors.append(f"VLAN {v}: a interface pai precisa ter modo definido no ARGOS (estático, DHCP ou PPPoE).")
        if any(Path(real).parent == PPP for real in staged):
            if subprocess.run(["modprobe", "-n", "-q", "pppoe"]).returncode:
                errors.append("PPPoE: o kernel deste servidor não tem suporte. Instale o pacote linux-image-amd64, "
                              "remova o linux-image-cloud-amd64 e reinicie.")
            if not Path("/usr/sbin/pppd").exists():
                errors.append("PPPoE: instale o pacote ppp.")
        for real, path in staged.items():
            if real == str(ROUTES):
                for net, via in json.loads(Path(path).read_text()):
                    if (":" in net) != (":" in via):
                        errors.append(f"Rota {net}: o próximo salto {via} é de outra versão de IP.")
        return errors

    def apply(self, cfg, node, changed):
        self.cfg = cfg
        want = {Path(f.path).name: f.content for f in self.render(cfg, node) if Path(f.path).parent == OUT}
        old = {p.name: p.read_text() for p in NETWORKD.glob(PREFIX + "*")}
        # Taking the first address of a range off a card must not take the others with it, the virtual IPs included.
        Path("/proc/sys/net/ipv4/conf/all/promote_secondaries").write_text("1")
        if want != old:
            self._load(owned(cfg), want, old)
        # Reverse path filter in loose mode: with two links, replies may use another route.
        Path("/proc/sys/net/ipv4/conf/all/rp_filter").write_text("2")
        # A card answers only for its own addresses. Linux answers for all of them on any card: with a cable in the wrong
        # one, this firewall would take the virtual IP from the one that is working. Also in argos-firewall-load, for the boot.
        Path("/proc/sys/net/ipv4/conf/all/arp_ignore").write_text("1")
        # With the memory full, Linux reads the same files from the disk over and over before it ends the program that took
        # it: up to 53 s with no internet. Now it ends one as soon as what was used in the last second does not fit.
        with contextlib.suppress(OSError):           # a kernel without it, or /sys closed in a container
            MIN_TTL.write_text("1000")
        self._sessions({i.id for i in managed(cfg) if i.mode == "pppoe"}, changed)
        self._wait(cfg, node)
        self._routes(cfg)

    def unload(self):
        """Undo apply(): the cards go back to whoever configured them before."""
        if self.cfg:
            self.auto.serving = False
            self.auto.sync(self.cfg, self._fixed(self.cfg, None))
        self._sessions(set(), [])
        self._routes(Config(), strict=False)
        old = {p.name: p.read_text() for p in NETWORKD.glob(PREFIX + "*")}
        if old:
            self._load(set(), {}, old)
        DROPIN.unlink(missing_ok=True)
        self.cfg, self.before, self.macs = None, {}, {}

    def _load(self, devices, want, old):
        if not old:
            self.before, self.macs = _fixed_now(), {d: l.get("address") for d, l in _links().items()}
        made = [n[len(PREFIX):-len(".netdev")] for n, t in old.items() if n.endswith(".netdev") and want.get(n) != t]
        for dev in made:                     # networkd neither changes nor removes a device it created
            cmd("ip", "link", "del", dev, check=False)
        released = self._ifupdown(devices)
        NETWORKD.mkdir(parents=True, exist_ok=True)
        again = [d for d in made if f"{PREFIX}{d}.netdev" in want]
        if again:                            # networkd must forget the old device, and its ports let go of it, before the new one
            for name, text in _without(old, again).items():
                if text is None:
                    (NETWORKD / name).unlink(missing_ok=True)
                else:
                    put(NETWORKD / name, text)
            cmd("networkctl", "reload")
        for name in set(old) - set(want):
            (NETWORKD / name).unlink(missing_ok=True)
        for name, text in want.items():
            put(NETWORKD / name, text)      # networkd does not run as root
        # KeepConfiguration also keeps our own previous addresses. They go before networkd reloads,
        # because the next owner of the card may put the same address there.
        for name, text in old.items():
            dev, new = name[len(PREFIX):-len(".network")], _addresses(want.get(name, ""))
            gone = _addresses(text) - new - (set() if want else self.before.get(dev, set()))
            # The new ones first: a card left without an address, for a moment, makes keepalived hand over the command.
            for a in new - _addresses(text) if gone else ():
                cmd("ip", "addr", "add", a, "dev", dev, check=False)
            for a in gone:
                cmd("ip", "addr", "del", a, "dev", dev, check=False)
        self._change_macs(_macs(old), _macs(want), undo=not want)
        fresh = not DROPIN.exists() or DROPIN.read_text() != DROPIN_TEXT
        if fresh:
            put(DROPIN, DROPIN_TEXT)
        if subprocess.run(["systemctl", "is-enabled", "-q", "systemd-networkd"]).returncode:
            cmd("systemctl", "enable", "systemd-networkd")
            cmd("systemctl", "disable", WAIT_ONLINE, check=False)
        # None of our cards counts as required, so it would hold the boot, SSH included, for two minutes.
        # Masked, because netplan starts it even when it is disabled.
        cmd("systemctl", "mask" if want else "unmask", WAIT_ONLINE, check=False)
        if fresh or subprocess.run(["systemctl", "is-active", "-q", "systemd-networkd"]).returncode:
            cmd("systemctl", "restart", "systemd-networkd")
        else:
            cmd("networkctl", "reload")
        for dev in released:
            cmd("ip", "addr", "flush", "dev", dev, "scope", "global", check=False)
            cmd("ifup", dev, check=False)
        if not want:
            self._give_back({n[len(PREFIX):-len(".network")] for n in old if n.endswith(".network")} - released)

    def _change_macs(self, old, want, undo):
        """Done here, before networkd reloads, because it never gives a card its own address back, and so that
        the next DHCP request already carries the new one. The files keep it for the next boot."""
        links = _links()
        for dev in sorted(set(old) | set(want)):
            if old.get(dev) == want.get(dev) or dev not in links:
                continue
            # "permaddr" is there only while the card uses another address
            mac = want.get(dev) or (undo and self.macs.get(dev)) or links[dev].get("permaddr")
            if not mac or mac == links[dev].get("address"):
                continue
            notify = Path(f"/proc/sys/net/ipv4/conf/{dev}/arp_notify")
            if notify.exists():
                notify.write_text("1")       # tell the neighbours, who still have the old one
            try:
                cmd("ip", "link", "set", "dev", dev, "address", mac)
            except RuntimeError:             # some drivers only take it with the card down
                cmd("ip", "link", "set", "dev", dev, "down")
                try:
                    cmd("ip", "link", "set", "dev", dev, "address", mac)
                finally:
                    cmd("ip", "link", "set", "dev", dev, "up", check=False)

    def _give_back(self, devices):
        """The previous addresses return even when no file describes them. networkd may still be letting go
        of the card, so look for a moment."""
        want = {(d, a) for d in devices for a in self.before.get(d, ())}
        for _ in range(6 if want else 0):
            now = _fixed_now()
            for dev, a in sorted(want):
                if a not in now.get(dev, ()):
                    cmd("ip", "addr", "replace", a, "dev", dev, check=False)
            time.sleep(0.5)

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
        put(IFUPDOWN, text)
        state = Path("/run/network/ifstate")
        up = {l.split("=")[0] for l in state.read_text().splitlines()} if state.exists() else set()
        for dev in devices - before:
            # The setting above covers "auto"; "allow-hotplug" cards come up through a unit that ignores it.
            cmd("systemctl", "mask", _ifup_unit(dev))
            if dev in up:
                cmd("ifdown", dev, check=False)      # stops its dhclient too
        for dev in before - devices:
            cmd("systemctl", "unmask", _ifup_unit(dev))
        # Only the cards described there: the others belong to networkd, and clearing them would lose their addresses.
        return {d for d in before - devices if not subprocess.run(["/sbin/ifquery", d], capture_output=True).returncode}

    def _sessions(self, want, changed):
        """One pppd per PPPoE link. It keeps redialing by itself, so do not wait for the session."""
        have = {p.name[len("argos-pppoe@"):-len(".service")] for p in WANTS.glob(PPP_UNIT.format("*"))}
        for id_ in have - want:
            cmd("systemctl", "disable", "--now", PPP_UNIT.format(id_))
        for id_ in want - have:
            cmd("systemctl", "enable", PPP_UNIT.format(id_))
        for id_ in want:
            restart = id_ in have and str(PPP / f"{id_}.conf") in changed
            cmd("systemctl", "restart" if restart else "start", PPP_UNIT.format(id_))

    def _wait(self, cfg, node):
        """networkd works in the background; later modules need the addresses in place."""
        want = {(i.device, a) for i in managed(cfg) if i.mode == "static" for a in i.addresses.get(node, [])}
        end = time.monotonic() + 10
        while True:
            links = json.loads(cmd("ip", "-j", "addr"))
            have = {(l["ifname"], f"{a['local']}/{a['prefixlen']}") for l in links if "ifname" in l
                    for a in l.get("addr_info", []) if "local" in a}
            present = {l.get("ifname") for l in links} | {i.device for i in managed(cfg) if _netdev(i, node)}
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

    @staticmethod
    def _fixed(cfg, node):
        """device -> addresses the configuration puts there, so nothing else removes them."""
        return {i.device: {*i.addresses.get(node, []), *(v.address for v in cfg.vips_on(i.id))} for i in cfg.interfaces}

    def _overlaps(self, cfg, node):
        """A provider's modem often hands out the same private network the LAN uses."""
        inside = [(ipaddress.ip_interface(a).network, i) for i in managed(cfg) if i.role != "wan"
                  for a in i.addresses.get(node, [])]
        out = []
        for i in managed(cfg):
            if i.role != "wan" or i.mode not in ("dhcp", "pppoe"):
                continue
            for l in json.loads(cmd("ip", "-j", "addr", "show", "dev", i.l3_device, check=False) or "[]"):
                for a in l.get("addr_info", []):
                    got = ipaddress.ip_interface(f"{a['local']}/{a['prefixlen']}").network
                    out += [f"O link {i.id} recebeu da operadora um endereço na rede {got}, que se repete na interface "
                            f"{lan.id} ({net}). Mude a rede da {lan.id}, senão a internet por esse link não funciona."
                            for net, lan in inside if net.version == got.version and net.overlaps(got)]
        return out

    def _outside_bond(self, cfg):
        """LACP ports with a cable that the switch did not take into the group. Two looks in a row: the talk takes seconds."""
        def read(p):
            try:
                return p.read_text().strip()
            except OSError:
                return ""
        found = {}
        for i in managed(cfg):
            if i.kind != "bond" or i.bond_mode != "802.3ad":
                continue
            bond = SYS / i.device / "bonding"
            group, alone = read(bond / "ad_aggregator"), not read(bond / "ad_partner_mac").strip("0:")
            for m in i.members:
                port = SYS / m / "bonding_slave"
                if read(port / "mii_status") == "up" and (alone or read(port / "ad_aggregator_id") != group):
                    found[m] = i.id
        out = [f"Agregação {id_}: o switch não aceitou no grupo a porta {m}. Ligue LACP (802.3ad) nessa porta do switch."
               for m, id_ in found.items() if m in self.refused]
        self.refused = set(found)
        return out

    async def run(self, ctx):
        """Repair static routes after an interface went down and up, look for clashes, announce IPv6."""
        announcer, repair_at, failing = Announcer(), 0.0, None
        try:
            while True:
                now = time.monotonic()
                try:
                    cfg = self.cfg = self.cfg or ctx.get_config()
                    role = ctx.state.get("ha_role", "standalone" if not cfg.ha.enabled else "")
                    serving = role in ("standalone", "master")
                    if self.auto.step(cfg, serving, now):
                        await asyncio.to_thread(self.auto.sync, cfg, self._fixed(cfg, ctx.node))
                    wanted = announced(cfg, ctx.node)
                    inside = {}
                    for dev, networks in self.auto.announced(cfg).items():
                        inside[dev] = [n[1] for n, preferred, _ in networks if preferred]
                        fixed, dns = wanted.get(dev, ([], None))
                        wanted[dev] = (fixed + networks, dns)
                    announcer.step(wanted if serving else {}, now, router_addresses(cfg), bool(role) and not serving, inside)
                    if now >= repair_at:
                        repair_at = now + 5
                        await asyncio.to_thread(self._routes, cfg, False)
                        self.warnings = await asyncio.to_thread(self._overlaps, cfg, ctx.node) + self._outside_bond(cfg) + self.auto.warnings
                    failing = None
                except Exception as e:
                    if str(e) != failing:
                        failing = str(e)
                        ctx.store.event("error", "network", f"Falha ao manter a rede: {e}")
                await asyncio.sleep(1)
        finally:
            announcer.close()
            self.auto.close()

    def status(self):
        def up(dev):
            try:
                return Path(f"/sys/class/net/{dev}/carrier").read_text().strip() == "1"
            except OSError:
                return False
        return {"interfaces": {i.id: {"device": i.l3_device, "up": up(i.l3_device)}
                               for i in (self.cfg.interfaces if self.cfg else [])},
                "warnings": self.warnings}


module = Network()
