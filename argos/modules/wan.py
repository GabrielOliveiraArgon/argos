"""Internet links: one probe per gateway, failover by tier, balancing inside a tier.

Kernel layout (gateway n is its 1-based index in cfg.gateways):
  rule 1000      main table without its default route: local networks always win
  rule 1100+n    mark 0x100+n -> table 100+n, only while the gateway is up
  rule 1300+n    sockets bound to the link's device -> table 100+n, used by the probe
  table 100+n    default route through gateway n
  main table     default route through the gateways in use
"""
import asyncio
import ipaddress
import json
import secrets
import socket
import struct
import threading
import time
from collections import deque
from pathlib import Path

from ..contracts import RENDERED, File
from ..ipv6 import RA_METRIC
from ..tool import cmd

OUT = RENDERED / "wan.json"
SYS = Path("/sys/class/net")
ROUTES6 = Path("/proc/net/ipv6_route")
LEASES = Path("/run/systemd/netif/leases")
PROTO = "241"                       # marks our routes in the kernel
WINDOW = 10                         # probes behind loss and latency, fixed by the model
TICK_S = 0.25
RECHECK_S = 5                       # repair routes something else removed
HOLD_S, HOLD_MAX_S, FLAP_MEMORY_S = 20, 300, 600


DIRECT = "ppp"                      # stands for the next hop on PPPoE, which needs none


def echo(v6, ident, seq):
    head = struct.pack("!BBHHH", 128 if v6 else 8, 0, 0, ident, seq)
    if v6:
        return head                 # the kernel fills in the ICMPv6 checksum
    s = sum(struct.unpack("!4H", head))
    s = (s & 0xffff) + (s >> 16)
    return head[:2] + struct.pack("!H", ~s & 0xffff) + head[4:]


def echo_reply(v6, packet):
    """(ident, seq) of an echo reply, else None. IPv4 raw sockets include the IP header."""
    if not v6:
        packet = packet[(packet[0] & 15) * 4:] if packet else b""
    if len(packet) < 8 or packet[0] != (129 if v6 else 0):
        return None
    return struct.unpack("!HH", packet[4:8])


def announced_router(table, dev):
    """Next hop of the default route networkd learned on this device (/proc/net/ipv6_route)."""
    for line in table.splitlines():
        f = line.split()
        if f[0] == "0" * 32 and f[1] == "00" and f[9] == dev and int(f[5], 16) == RA_METRIC and int(f[4], 16):
            return str(ipaddress.IPv6Address(bytes.fromhex(f[4])))
    return None


class Link:
    def __init__(self, n, gw, dev):
        self.n, self.id, self.dev, self.address, self.monitor = n, gw.id, dev, gw.address, gw.monitor
        self.v6, self.ppp = ":" in gw.monitor, dev.startswith("ppp_")
        self.tune(gw)
        self.up, self.since, self.active = True, time.time(), False
        self.hop, self.carrier = None, False
        self.probes = deque(maxlen=40)       # [seq, sent, rtt_ms | None], long enough for late answers
        self.ident, self.seq, self.next_at = secrets.randbelow(65536), 0, 0.0
        self.last_bad, self.last_answer, self.downs = float("-inf"), float("-inf"), []
        self.fresh = False                   # never up yet: waiting for the first lease is not a failure

    def tune(self, gw):
        self.name = gw.description or gw.id
        if not self.name.lower().startswith("link"):
            self.name = "Link " + self.name
        self.interval, self.loss_down, self.limit = gw.interval_s, gw.loss_down_pct, gw.latency_down_ms
        self.tier, self.weight, self.take_back = gw.tier, gw.weight, gw.take_back

    def look(self):
        """Refresh carrier and next hop from the system."""
        def read(p):
            try:
                return p.read_text()
            except OSError:                  # no such device, or it is administratively down
                return ""
        self.carrier = read(SYS / self.dev / "carrier").strip() == "1"
        if not int(read(SYS / self.dev / "flags") or "0", 16) & 1:
            self.hop = None
        elif self.address == "ra" and not self.ppp:
            self.hop = announced_router(read(ROUTES6), self.dev)
        elif self.address not in ("dhcp", "ra"):
            self.hop = self.address
        elif self.ppp:                       # pppd brings the device up only with a session
            self.hop = DIRECT
        else:
            lease = read(LEASES / (read(SYS / self.dev / "ifindex").strip() or "none"))
            routers = [l[7:].split() for l in lease.splitlines() if l.startswith("ROUTER=")]
            self.hop = routers[0][0] if routers and routers[0] else None

    @property
    def via(self):
        return None if self.hop == DIRECT else self.hop

    def answered(self, seq, now):
        for p in self.probes:
            if p[0] == seq and p[2] is None:
                p[2], self.last_answer = (now - p[1]) * 1000, now

    def _bad(self, p):
        return p[2] is None or p[2] > self.limit

    def decided(self, now):
        return [p for p in self.probes if p[2] is not None or (now - p[1]) * 1000 > self.limit][-WINDOW:]

    def figures(self, now):
        d = self.decided(now)
        rtts = [p[2] for p in d if p[2] is not None]
        return (round(sum(rtts) / len(rtts), 1) if rtts else None,
                round(100 * (len(d) - len(rtts)) / len(d), 1) if d else 0.0)

    def dead(self, now):
        """Nothing comes back at all. A crowded or slow link is down too, but it is not this node's fault: the other one
        shares it, and passing the addresses to and fro would cut everybody's connections."""
        return not self.up and (not self.carrier or not self.hop or now - self.last_answer > WINDOW * self.interval)

    def hold(self, now):
        """Seconds without a failure before traffic returns; doubles for a link that keeps flapping."""
        self.downs = [t for t in self.downs if now - t < FLAP_MEMORY_S]
        return min(HOLD_S * 2 ** max(len(self.downs) - 1, 0), HOLD_MAX_S)

    def judge(self, now, alone):
        """Return the reason when the link goes down, "" when it comes back, None when nothing changed.
        alone: no gateway is up, so do not wait for this one to prove itself."""
        d = self.decided(now)
        bad = [p for p in d if self._bad(p)]
        problem = ("sessão PPPoE desconectada" if self.ppp and not self.carrier else
                   "cabo desconectado" if not self.carrier else
                   "o provedor não anunciou roteador IPv6" if self.address == "ra" and not self.hop else
                   "sem próximo salto (concessão DHCP)" if not self.hop else None)
        if self.fresh:
            pass
        elif problem:
            self.last_bad = now
        elif bad:
            self.last_bad = max(self.last_bad, bad[-1][1])
        if self.up:
            if not problem and 100 * len(bad) >= self.loss_down * WINDOW:
                lost = sum(p[2] is None for p in bad)
                why = [f"{lost} de {WINDOW} sondas perdidas"] * (lost > 0) + [f"latência acima de {self.limit} ms"] * (len(bad) > lost)
                problem = " e ".join(why)
            if problem:
                self.up, self.since = False, time.time()
                self.downs.append(now)
            return problem
        good = len(d) >= 3 and not any(self._bad(p) for p in d[-3:])
        if problem or not good or not (alone or now - self.last_bad >= self.hold(now)):
            return None
        self.up, self.since, self.fresh = True, time.time(), False
        self.probes.clear()                  # judge it by what happens from here on
        return ""


def choose(links):
    """Gateways that should carry the default route: every one up in the lowest tier.
    With none up keep the current choice; the monitored address may be the only thing broken."""
    pool = [l for l in links if l.up and l.hop] or [l for l in links if l.active and l.hop] or [l for l in links if l.hop]
    return [l for l in pool if l.tier == min(x.tier for x in pool)]


class Wan:
    name = "wan"

    def __init__(self):
        self.links, self.socks = [], {}
        self.loaded = False
        self.stale = set()                   # links that went down and still have their connections
        self.before = {}                     # default routes found on the first apply, for unload()
        self.lock = threading.Lock()         # apply runs in the engine's thread

    def render(self, cfg, node):
        gws = [dict(json.loads(g.json(exclude={"description"})), device=cfg.iface(g.interface).l3_device)
               for g in cfg.gateways if cfg.iface(g.interface)]
        return [File(str(OUT), json.dumps(gws, indent=1) + "\n")]

    def check(self, staged):
        errors, seen = [], set()
        for real, path in staged.items():
            if real != str(OUT):
                continue
            gws = json.loads(Path(path).read_text())
            if len(gws) > 99:                # tables 100+n must stay below the kernel's own (253-255)
                errors.append("São aceitos no máximo 99 links.")
            for g in gws:
                v6 = ":" in g["monitor"]
                if (":" in g["address"] or g["address"] == "ra") != v6:
                    errors.append(f"Link {g['id']}: o gateway e o endereço monitorado são de versões de IP diferentes.")
                if g["enabled"]:
                    if (g["device"], v6) in seen:
                        errors.append(f"Link {g['id']}: já existe outro link na interface {g['device']}.")
                    seen.add((g["device"], v6))
        return errors

    def _load(self, cfg):
        old = {(l.n, l.id, l.dev, l.address, l.monitor): l for l in self.links}
        links = []
        rules = cmd("ip", "rule") + cmd("ip", "-6", "rule", check=False)
        for n, g in enumerate(cfg.gateways, 1):
            i = cfg.iface(g.interface)
            if not (g.enabled and i and i.enabled):
                continue
            l = old.get((n, g.id, i.l3_device, g.address, g.monitor))
            if l:
                l.tune(g)
            else:
                l = Link(n, g, i.l3_device)
                # After a restart of the daemon, do not send traffic back to a link known to be down.
                if f"\n{1300 + n}:" in rules and f"\n{1100 + n}:" not in rules and not self.loaded:
                    l.up = False
            l.look()
            if not l.hop and l not in self.links:
                l.up, l.fresh = False, True
            links.append(l)
        self.links, self.loaded = links, True

    def apply(self, cfg, node, changed):
        with self.lock:
            self._load(cfg)
            self._sync()

    def unload(self):
        """Undo apply(): drop our rules and routes, put back the default routes that were there."""
        with self.lock:
            self.links = []
            self._sync()
            for ip, routes in self.before.items():
                for route in routes:
                    cmd("ip", ip, "route", "replace", *route, check=False)
            self.before, self.loaded = {}, False

    def _sync(self):
        """Bring rules and routes to the wanted state, changing only what differs."""
        for v6 in False, True:
            links = [l for l in self.links if l.v6 == v6]
            ip = ("ip", "-6" if v6 else "-4")
            use = choose(links)
            tables = {str(100 + l.n): {(l.via, l.dev, 1)} for l in links if l.hop}
            if use:
                tables["main"] = {(l.via, l.dev, l.weight if len(use) > 1 else 1) for l in use}
            rules = {1300 + l.n: f"from all oif {l.dev} lookup {100 + l.n}" for l in links}
            rules.update({1100 + l.n: f"from all fwmark {0x100 + l.n:#x}/0xfff lookup {100 + l.n}"
                          for l in links if l.up and l.hop})
            if links:
                rules[1000] = "from all lookup main suppress_prefixlength 0"

            have = {}
            out = cmd(*ip, "-j", "route", "show", "table", "all", "proto", PROTO, check=False)
            for r in json.loads(out or "[]"):
                hops = r.get("nexthops") or [r]
                have[r.get("table", "main")] = {(h.get("gateway"), h.get("dev"), h.get("weight", 1)) for h in hops}
            if "main" in tables and "main" not in have and ip[1] not in self.before:
                found = cmd(*ip, "route", "show", "default", check=False).splitlines()
                self.before[ip[1]] = [[w for w in l.split() if w not in ("linkdown", "dead")] for l in found]
            for t, hops in tables.items():
                if have.get(t) != hops:
                    args = []
                    for hop, dev, weight in sorted(hops, key=str):
                        args += ["nexthop"] * (len(hops) > 1) + (["via", hop] if hop else []) + ["dev", dev]
                        args += ["weight", weight] * (len(hops) > 1) + ["onlink"] * bool(hop)
                    # IPv6 merges routes of equal metric into one: ours must not share the usual 1024.
                    metric = ("metric", 512) if v6 else ()
                    cmd(*ip, "route", "replace", "default", "table", t, "proto", PROTO, *metric, *args)
            existing = {}
            for line in cmd(*ip, "rule", check=False).splitlines():
                pref, _, text = line.partition(":")
                if pref.isdigit() and 1000 <= int(pref) < 1400:
                    existing.setdefault(int(pref), []).append(" ".join(text.replace("[detached]", "").split()))
            for pref, text in rules.items():
                if text not in existing.get(pref, []):
                    cmd(*ip, "rule", "add", "pref", pref, *text.split())
            for pref, texts in existing.items():
                for text in texts:
                    if text != rules.get(pref):
                        cmd(*ip, "rule", "del", "pref", pref, *text.split())
            # The last main route stays while links exist without a next hop; without links it goes too.
            for t in set(have) - set(tables) - ({"main"} if links else set()):
                cmd(*ip, "route", "del", "default", "table", t, "proto", PROTO, check=False)
            for l in links:
                l.active = l in use

    def _change(self, down):
        with self.lock:
            was = {l for l in self.links if l.active}
            self._sync()
            now = {l for l in self.links if l.active}
        # Only what followed the default route: a connection that came in by that link, or that a rule sent there, stays.
        for l in was - now:
            if l.up and any(x.take_back and x.v6 == l.v6 for x in now - was):
                self._drop(l, 0x2000100 + l.n, 0x2000fff)
        # Packets of a lost link need a fresh route and a fresh NAT, once there is another link to take them. Until then
        # its connections stay: dropping them here also drops the other firewall's copy, right before it takes over.
        self.stale = {l for l in self.stale.union(down) if not l.up}
        for l in [l for l in self.stale if any(x.up and x.hop and x.v6 == l.v6 for x in self.links)]:
            self.stale.remove(l)
            self._drop(l, 0x100 + l.n, 0xfff)

    @staticmethod
    def _drop(l, mark, mask):
        cmd("conntrack", "-D", "-f", "ipv6" if l.v6 else "ipv4", "--mark", f"{mark:#x}/{mask:#x}", check=False)

    # ---------- probes ----------
    def _read(self, link, sock):
        try:
            while True:
                packet, peer = sock.recvfrom(2048)
                r = echo_reply(link.v6, packet)
                if r and r[0] == link.ident and peer[0] == link.monitor:
                    link.answered(r[1], time.monotonic())
        except BlockingIOError:
            pass
        except OSError:
            self._close(link)

    def _close(self, link):
        sock = self.socks.pop(link, None)
        if sock:
            asyncio.get_running_loop().remove_reader(sock)
            sock.close()

    def _send(self, link, now):
        link.seq = (link.seq + 1) & 0xffff
        link.probes.append([link.seq, now, None])
        try:
            if link not in self.socks:
                fam, proto = (socket.AF_INET6, socket.IPPROTO_ICMPV6) if link.v6 else (socket.AF_INET, socket.IPPROTO_ICMP)
                sock = socket.socket(fam, socket.SOCK_RAW | socket.SOCK_NONBLOCK, proto)
                try:
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, link.dev.encode())
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, 0x10000 + link.n)   # the firewall leaves it alone
                except OSError:
                    sock.close()
                    raise
                self.socks[link] = sock
                asyncio.get_running_loop().add_reader(sock, self._read, link, sock)
            self.socks[link].sendto(echo(link.v6, link.ident, link.seq), (link.monitor, 0))
        except OSError:                      # counts as lost; a recreated device needs a new socket
            self._close(link)

    def _publish(self, ctx):
        ctx.state["gateways"] = self.status()

    async def _tick(self, ctx, now):
        """One look at every link; true when the kernel was brought up to date."""
        links = self.links
        for l in set(self.socks) - set(links):
            self._close(l)
        before = [(l.up, l.hop) for l in links]
        was_active = {l.id for l in links if l.active}
        down, news = [], []
        for l in links:
            l.look()
            if now >= l.next_at:
                l.next_at = now + l.interval
                self._send(l, now)
        for l in links:
            r = l.judge(now, alone=not any(x.up for x in links))
            if r:
                down.append(l)
            if r is not None:
                news.append((l, r))
        due = before != [(l.up, l.hop) for l in links] or now >= self.recheck_at
        if due:
            self.recheck_at = now + RECHECK_S
            await asyncio.to_thread(self._change, down)
        self._publish(ctx)
        for l, why in news:
            if why:
                left = any(x.up for x in links)
                ctx.store.event("warn" if left else "critical", "wan",
                                f"{l.name} caiu: {why}." + ("" if left else " Nenhum link de internet disponível."),
                                {"gateway": l.id})
            else:
                ctx.store.event("info", "wan", f"{l.name} voltou.", {"gateway": l.id})
        active = [l for l in links if l.active]
        if was_active and {l.id for l in active} != was_active and active:
            ctx.store.event("info", "wan", "Internet saindo por " + ", ".join(l.name for l in active) + ".")
        return due

    async def run(self, ctx):
        self.recheck_at, failing = 0.0, None
        try:
            while True:
                try:
                    if not self.loaded:
                        with self.lock:
                            self._load(ctx.get_config())
                    if await self._tick(ctx, time.monotonic()):
                        failing = None
                except Exception as e:
                    if str(e) != failing:    # once, not four times a second
                        failing = str(e)
                        ctx.store.event("error", "wan", f"Falha ao controlar os links: {e}")
                await asyncio.sleep(TICK_S)
        finally:
            for l in list(self.socks):
                self._close(l)

    def status(self):
        now = time.monotonic()
        out = {}
        for l in self.links:
            latency, loss = l.figures(now)
            out[l.id] = {"up": l.up, "latency_ms": latency, "loss_pct": loss, "since": l.since, "active": l.active, "dead": l.dead(now)}
        return out


module = Wan()
