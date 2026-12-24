"""Automatic IPv6: a DHCPv6 client per WAN and the inside networks made from the prefix it gets.

The client is ours, not networkd's: only the node in charge may ask, and telling networkd to start or
stop asking reconfigures the whole WAN in the middle of a failover. It also says which WAN a prefix is from.
Router announcements on the WAN stay with networkd, in table RA_TABLE, where the wan module finds the next hop.
"""
import hashlib
import ipaddress
import json
import os
import secrets
import socket
import struct
import time
from pathlib import Path

from .contracts import VAR
from .tool import cmd

RA_TABLE, RA_METRIC = 99, 4000
STATE = VAR / "shared" / "ipv6.json"
PROTO = "242"                       # marks our unreachable routes
OLD_S = 7200                        # RFC 9096: longest time a withdrawn prefix is still announced
SOLICIT, ADVERTISE, REQUEST, RENEW, REBIND, REPLY = 1, 2, 3, 5, 6, 7
CLIENT_ID, SERVER_ID, IA_NA, IAADDR, ORO, ELAPSED, STATUS, IA_PD, IAPREFIX, SOL_MAX_RT = 1, 2, 3, 5, 6, 8, 13, 25, 26, 82


def duid(cfg):
    """Same on both nodes of a pair, so the provider gives the same prefix to whichever asks."""
    seed = cfg.ha.secret if cfg.ha.enabled else Path("/etc/machine-id").read_text().strip()
    return struct.pack("!H", 4) + hashlib.sha256(b"argos-duid:" + seed.encode()).digest()[:16]   # type 4: UUID


def option(code, data):
    return struct.pack("!HH", code, len(data)) + data


def options(data):
    """[(code, data)]; raises ValueError when lengths do not add up."""
    out = []
    while data:
        if len(data) < 4:
            raise ValueError("truncated option")
        code, size = struct.unpack("!HH", data[:4])
        if len(data) < 4 + size:
            raise ValueError("truncated option")
        out.append((code, data[4:4 + size]))
        data = data[4 + size:]
    return out


def _refused(opts):
    return any(c == STATUS and d[:2] != b"\0\0" for c, d in opts)


def read_lease(opts, iaid):
    """What a server offers: {prefix, address, t1, t2, preferred, valid} or None. Unusable values are refused."""
    out = {"prefix": None, "address": None}
    if _refused(opts):
        return None
    for code, data in opts:
        if code not in (IA_NA, IA_PD) or len(data) < 12 or data[:4] != iaid:
            continue
        inner = options(data[12:])
        if _refused(inner):
            continue
        t1, t2 = struct.unpack("!II", data[4:12])
        for c, d in inner:
            if code == IA_PD and c == IAPREFIX and len(d) >= 25:
                preferred, valid, size = struct.unpack("!IIB", d[:9])
                if _refused(options(d[25:])) or not 0 < preferred <= valid or not 16 <= size <= 64:
                    continue
                net = ipaddress.ip_network((d[9:25], size), strict=False)
                if net.subnet_of(ipaddress.ip_network("2000::/3")):     # public unicast only
                    out.update(prefix=str(net), preferred=preferred, valid=valid, t1=t1, t2=t2)
            elif code == IA_NA and c == IAADDR and len(d) >= 24:
                preferred, valid = struct.unpack("!II", d[16:24])
                if 0 < preferred <= valid:
                    out["address"] = str(ipaddress.IPv6Address(d[:16]))
                    for k, v in (("preferred", preferred), ("valid", valid), ("t1", t1), ("t2", t2)):
                        out.setdefault(k, v)
    if not (out["prefix"] or out["address"]):
        return None
    out["t1"] = max(out["t1"] or out["preferred"] // 2, 10)
    out["t2"] = max(out["t2"] or out["preferred"] * 4 // 5, out["t1"])
    return out


class Client:
    """RFC 8415 state machine for one link. step() is called about once a second."""

    def __init__(self, dev, duid_, iaid, hint=None):
        self.dev, self.duid, self.iaid, self.hint = dev, duid_, iaid, hint
        self.sock = None
        self.lease, self.got_at, self.server, self.offer = None, 0.0, None, None
        self._begin(SOLICIT, 0.0)

    def _begin(self, kind, now):
        self.kind, self.txid = kind, secrets.token_bytes(3)
        self.first, self.next_at, self.tries = now, now, 0
        self.wait = 10.0 if kind in (RENEW, REBIND) else 1.0

    def _message(self, now):
        have = self.offer if self.kind == REQUEST else self.lease
        prefix, address = (have or {}).get("prefix") or self.hint, (have or {}).get("address")
        out = bytes([self.kind]) + self.txid + option(CLIENT_ID, self.duid)
        if self.kind in (REQUEST, RENEW):
            out += option(SERVER_ID, self.server)
        out += option(ELAPSED, struct.pack("!H", min(int((now - self.first) * 100), 0xffff)))
        out += option(ORO, struct.pack("!H", SOL_MAX_RT))
        inner = option(IAADDR, ipaddress.IPv6Address(address).packed + bytes(8)) if address else b""
        out += option(IA_NA, self.iaid + bytes(8) + inner)
        inner = b""
        if prefix:
            net = ipaddress.ip_network(prefix)
            inner = option(IAPREFIX, struct.pack("!IIB", 0, 0, net.prefixlen) + net.network_address.packed)
        return out + option(IA_PD, self.iaid + bytes(8) + inner)

    def step(self, now):
        """Returns True when the lease changed (new values, or gone)."""
        changed = False
        if self.kind is None:
            age = now - self.got_at
            if age >= self.lease["t1"]:
                self._begin(RENEW, now)
        for packet in self._receive():
            try:
                changed |= self._handle(packet, now)
            except ValueError:               # malformed: as if it had not arrived
                pass
        if self.lease:
            age = now - self.got_at
            if age >= self.lease["valid"]:
                self.lease, changed = None, True
                self._begin(SOLICIT, now)
            elif self.kind == RENEW and age >= self.lease["t2"]:
                self._begin(REBIND, now)
        if self.kind is not None and now >= self.next_at:
            if self.kind == REQUEST and self.tries >= 10:
                self._begin(SOLICIT, now)
            self.first = self.first if self.tries else now
            self._send(self._message(now))
            self.tries += 1
            self.next_at = now + self.wait * (0.9 + secrets.randbelow(200) / 1000)
            self.wait = min(self.wait * 2, {SOLICIT: 120, REQUEST: 30}.get(self.kind, 600))
        return changed

    def _handle(self, packet, now):
        if len(packet) < 4 or packet[1:4] != self.txid or self.kind is None:
            return False
        opts = options(packet[4:])
        ids = dict(opts)
        if ids.get(CLIENT_ID) != self.duid or not ids.get(SERVER_ID):
            return False
        lease = read_lease(opts, self.iaid)
        if self.kind == SOLICIT:
            if packet[0] == ADVERTISE and lease:
                self.offer, self.server = lease, ids[SERVER_ID]
                self._begin(REQUEST, now)
        elif packet[0] == REPLY:
            if lease:
                self.lease, self.got_at, self.server, self.kind = lease, now, ids[SERVER_ID], None
                self.hint = lease["prefix"] or self.hint
                return True
            had, self.lease = self.lease, None           # the server no longer knows us: start over
            self._begin(SOLICIT, now)
            return bool(had)
        return False

    def _receive(self):
        out = []
        try:
            if self.sock is None:
                s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM | socket.SOCK_NONBLOCK)
                try:
                    s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, self.dev.encode())
                    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    s.bind(("::", 546))
                except OSError:
                    s.close()
                    raise
                self.sock = s
            while True:
                data, peer = self.sock.recvfrom(4096)
                if peer[0].startswith("fe80:"):
                    out.append(data)
        except BlockingIOError:
            pass
        except OSError:                      # no such device now
            self.close()
        return out

    def _send(self, data):
        try:
            if self.sock:
                self.sock.sendto(data, ("ff02::1:2", 547, 0, socket.if_nametoindex(self.dev)))
        except OSError:                      # link down or no link-local address: the next try will do
            self.close()

    def close(self):
        if self.sock:
            self.sock.close()
        self.sock = None


def parts(cfg, wan_id, prefix):
    """[(interface, /64 or None when the prefix has no room for it)]"""
    net, out = ipaddress.ip_network(prefix), []
    for i in cfg.interfaces:
        if i.enabled and i.ipv6_from == wan_id:
            fits = i.ipv6_subnet < 1 << (64 - net.prefixlen)
            out.append((i, ipaddress.ip_network((int(net.network_address) + (i.ipv6_subnet << 64), 64)) if fits else None))
    return out


class Auto:
    """Leases on the WANs, addresses inside, and what to announce there."""

    def __init__(self):
        self.clients, self.warnings = {}, []
        self.state, self.serving = {}, False     # wan id -> {prefix, preferred, valid (unix times), old: {prefix: until}}
        self.check_at = 0.0
        self.outside = {}                        # wan device -> our DHCPv6 address there

    def _wans(self, cfg):
        return {i.id: i for i in cfg.interfaces if i.enabled and i.role == "wan" and i.ipv6 == "auto"}

    def step(self, cfg, serving, now):
        wans = self._wans(cfg)
        if not serving or not self.serving or not self.state:
            self.state = self._load()            # what the other node (or we, before a restart) last had
        fresh = serving != self.serving
        self.serving, clock, save = serving, time.time(), False
        for id_ in list(self.clients):
            if not serving or id_ not in wans or self.clients[id_].dev != wans[id_].l3_device:
                self.clients.pop(id_).close()
        if serving:
            for id_, i in wans.items():
                s = self.state.setdefault(id_, {"prefix": None, "preferred": 0, "valid": 0, "old": {}})
                if id_ not in self.clients:
                    self.clients[id_] = Client(i.l3_device, duid(cfg), hashlib.sha256(id_.encode()).digest()[:4], s["prefix"])
                c = self.clients[id_]
                if c.step(now):
                    save, fresh = True, True
                    self._outside(c)
                    self._take(s, c.lease, clock)
                if s["prefix"] and clock >= s["valid"]:
                    save, fresh = True, True
                    self._take(s, None, clock)
                gone = [p for p, until in s["old"].items() if clock >= until]
                for p in gone:
                    del s["old"][p]
                    save = True
            for id_ in set(self.state) - set(wans):  # switched off: tell the clients, then forget
                s = self.state[id_]
                if s["prefix"]:
                    self._take(s, None, clock)
                    save, fresh = True, True
                if not {p for p, until in s["old"].items() if clock < until}:
                    del self.state[id_]
                    save = True
            if save:
                self._save()
        if fresh or now >= self.check_at:
            self.check_at = now + 5
            return True
        return False

    @staticmethod
    def _take(s, lease, clock):
        prefix = lease and lease["prefix"]
        if s["prefix"] and s["prefix"] != prefix:
            s["old"][s["prefix"]] = clock + OLD_S
        s["old"].pop(prefix, None)
        s.update(prefix=prefix, preferred=clock + lease["preferred"] if prefix else 0,
                 valid=clock + lease["valid"] if prefix else 0)

    def _outside(self, c):
        """The WAN's own address, when the provider gives one by DHCPv6."""
        new, old = c.lease and c.lease["address"], self.outside.get(c.dev)
        if old and old != new:
            cmd("ip", "-6", "addr", "del", f"{old}/128", "dev", c.dev, check=False)
        if new:
            cmd("ip", "-6", "addr", "replace", f"{new}/128", "dev", c.dev,
                "valid_lft", c.lease["valid"], "preferred_lft", c.lease["preferred"], check=False)
        self.outside[c.dev] = new

    def sync(self, cfg, fixed):
        """Bring inside addresses, unreachable routes and the firewall's sets to the wanted state.
        fixed: device -> addresses that belong to the configuration."""
        want, routes, warnings = {}, set(), []
        wans = self._wans(cfg)
        if self.serving:
            for id_ in wans:
                prefix = self.state.get(id_, {}).get("prefix")
                if not prefix:
                    continue
                routes.add(prefix)               # an unused part of the prefix must not bounce back to the provider
                for i, net in parts(cfg, id_, prefix):
                    if net:
                        want.setdefault(i.device, set()).add(f"{net[1]}/64")
                    else:
                        warnings.append(f"O link {id_} recebeu o prefixo IPv6 {prefix}, pequeno demais para a rede {i.id} "
                                        f"(parte {i.ipv6_subnet}). Ela ficou sem IPv6.")
        else:
            for dev, address in self.outside.items():
                if address:
                    cmd("ip", "-6", "addr", "del", f"{address}/128", "dev", dev, check=False)
            self.outside = {}
        self.warnings = warnings
        for i in cfg.interfaces:
            if not i.enabled or i.mode == "unmanaged" or i.role not in ("lan", "opt"):
                continue
            have = set()
            for l in json.loads(cmd("ip", "-6", "-j", "addr", "show", "dev", i.device, "scope", "global", check=False) or "[]"):
                have |= {f"{a['local']}/{a['prefixlen']}" for a in l.get("addr_info", []) if "local" in a}
            wanted = want.get(i.device, set())
            for a in wanted - have:              # nodad: the other node may have held it a second ago
                cmd("ip", "-6", "addr", "add", a, "dev", i.device, "nodad", check=False)
            for a in have - wanted - fixed.get(i.device, set()):
                if a.endswith("::1/64"):         # only we make these; the rest is not ours to remove
                    cmd("ip", "-6", "addr", "del", a, "dev", i.device, check=False)
        out = cmd("ip", "-6", "-j", "route", "show", "type", "unreachable", "proto", PROTO, check=False)
        have = {r["dst"] for r in json.loads(out or "[]")}
        for p in routes - have:
            cmd("ip", "-6", "route", "replace", "unreachable", p, "dev", "lo", "proto", PROTO, check=False)
        for p in have - routes:
            cmd("ip", "-6", "route", "del", "unreachable", p, "dev", "lo", "proto", PROTO, check=False)
        for id_ in wans:
            prefix = self.state.get(id_, {}).get("prefix")
            out = cmd("nft", "-j", "list", "set", "inet", "argos", f"pd6_{id_}", check=False)
            if not out:                          # the firewall is not loaded yet
                continue
            have = set()
            for x in json.loads(out)["nftables"]:
                for e in x.get("set", {}).get("elem", []):
                    have.add(f"{e['prefix']['addr']}/{e['prefix']['len']}" if isinstance(e, dict) and "prefix" in e else str(e))
            if have != ({prefix} if prefix else set()):
                cmd("nft", f"flush set inet argos pd6_{id_};"
                           + (f" add element inet argos pd6_{id_} {{ {prefix} }}" if prefix else ""))

    def announced(self, cfg):
        """device -> [(network, preferred seconds, valid seconds)], current first."""
        out, clock = {}, time.time()
        for id_, s in self.state.items():
            if s["prefix"]:
                valid = min(5400, int(s["valid"] - clock))
                for i, net in parts(cfg, id_, s["prefix"]):
                    if net and valid > 0:
                        out.setdefault(i.device, []).insert(0, (net, max(0, min(2700, int(s["preferred"] - clock))), valid))
            for p, until in s["old"].items():
                for i, net in parts(cfg, id_, p):
                    if net and until > clock:
                        out.setdefault(i.device, []).append((net, 0, int(until - clock)))
        return out

    def _load(self):
        """The file may come from the other node: keep only what makes sense."""
        try:
            doc = json.loads(STATE.read_text())
            out = {}
            for id_, s in doc.items():
                prefix = s["prefix"] and str(ipaddress.IPv6Network(s["prefix"]))
                out[id_] = {"prefix": prefix, "preferred": float(s["preferred"]), "valid": float(s["valid"]),
                            "old": {str(ipaddress.IPv6Network(p)): float(u) for p, u in s["old"].items()}}
            return out
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            return {}

    def _save(self):
        STATE.parent.mkdir(parents=True, exist_ok=True)
        tmp = STATE.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(self.state, f)
        os.replace(tmp, STATE)

    def close(self):
        for c in self.clients.values():
            c.close()
