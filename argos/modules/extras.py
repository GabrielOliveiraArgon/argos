"""Routing extras, each one off until its package is installed and its section filled in: UPnP, IGMP, OSPF and BGP, RADIUS.

Each program runs in its own argos-*.service with files rendered here. UPnP and IGMP belong to the active node; FRR and
RADIUS run on both, but only the active node announces routes, so traffic never comes in by the one that is waiting.

UPnP: miniupnpd writes the openings into `inet argos_upnp`. The unit loads that table before the program and deletes it
after, so no opening outlives the program that answers for it. The table only translates: a connection it opened carries
CANDIDATE in its mark, and it is the firewall, after the user's rules, that accepts those.
"""
import asyncio
import ipaddress
import json
import logging
import re
import struct
import subprocess
import threading
import time
import uuid
from pathlib import Path

from ..contracts import RENDERED, VAR, File

log = logging.getLogger("argos.extras")
UPNP_NFT, UPNP, IGMP = RENDERED / "upnp.nft", RENDERED / "upnp", RENDERED / "igmpproxy.conf"
FRR, RADIUS = RENDERED / "frr", RENDERED / "radius" / "radiusd.conf"
SHARED = VAR / "shared" / "radius.json"          # {"pem"}: one certificate for both nodes, or every phone would ask again after a failover
CERT = VAR / "radius" / "server.pem"             # the same, where freeradius can read it
SYS = Path("/sys/class/net")
UPNP_UNIT, IGMP_UNIT = "argos-miniupnpd@{}.service", "argos-igmpproxy.service"
FRR_UNIT, RADIUS_UNIT = "argos-frr.service", "argos-radius.service"
UNITS = (UPNP_UNIT.format("*"), IGMP_UNIT, FRR_UNIT, RADIUS_UNIT)
RUNNING = ("active", "activating", "reloading")
TABLE = ("inet", "argos_upnp")
CANDIDATE = 0x1000000                            # bit of the connection mark: new, from a WAN, not taken by a port forward of the user
TICK_S, REPEAT_S = 2, 30


def ready(package):
    from .. import packages
    return packages.ready(package)


def put(path, data, mode, owner=None):
    from ..engine import write_atomic
    write_atomic(path, data, mode, owner)


def run(*args, timeout=40):
    return subprocess.run([str(a) for a in args], capture_output=True, text=True, timeout=timeout)


def systemctl(*args):
    r = run("systemctl", *args)
    if "canceled" in r.stderr:                       # the daemon, still on the old revision, asked for the opposite
        time.sleep(1)
        r = run("systemctl", *args)
    if r.returncode:
        raise RuntimeError(f"systemctl {' '.join(args)}: {r.stderr.strip()[-300:]}")


def index(device):
    """Changes when the device is made again, as in every PPPoE session. None: it is not there."""
    try:
        return int((SYS / device / "ifindex").read_text())
    except (OSError, ValueError):
        return None


def usable(cfg, ids):
    return [i for i in map(cfg.iface, dict.fromkeys(ids)) if i and i.enabled]


def names(interfaces):
    return "{ " + ", ".join(f'"{i.l3_device}"' for i in interfaces) + " }"


# ---------- UPnP ----------
def upnp(cfg):
    """(networks that may ask, links). Empty networks: off."""
    if not (cfg.has("upnp") and ready("upnp")):
        return [], []
    near, wans = usable(cfg, cfg.routing.upnp.interfaces), cfg.by_role("wan")
    if any(i.role not in ("lan", "opt") for i in near):
        raise ValueError("UPnP: escolha só redes internas (LAN ou OPT).")
    return (near, wans) if wans else ([], [])


def reserved(cfg):
    """Ports from 1024 up that ARGOS itself uses: an opening there would take the VPN or the panel away."""
    ports = {cfg.system.web_port, cfg.system.ssh_port, *(s.port for s in cfg.service_inputs() if s.port)}
    return sorted(p for p in ports if p >= 1024)


def upnp_rules(cfg, near, wans):
    mine = f"iifname {names(wans)} ct status dnat ct mark & {CANDIDATE:#x} != 0"
    chains = {
        "opened_nat": [], "opened": [], "opened_snat": [],          # miniupnpd writes here; only the first one is used
        # The kernel runs every nat chain at one moment, in order of priority, and stops at the first that translates: what
        # gets here was not taken by a port forward of the user.
        "nat_in": ["type nat hook prerouting priority dstnat + 5; policy accept;",
                   f"iifname {names(wans)} meta nfproto ipv4 fib daddr type local meta l4proto {{ tcp, udp }} th dport 1024-65535 "
                   f"th dport != {{ {', '.join(map(str, reserved(cfg)))} }} ct mark set ct mark | {CANDIDATE:#x} jump opened_nat"],
        # miniupnpd checks all this too. It is a program that listens to the whole network, so it does not have the last word.
        "guard": ["type filter hook forward priority filter - 5; policy accept;",
                  f"{mine} oifname != {names(near)} drop",
                  f"{mine} meta l4proto {{ tcp, udp }} th dport < 1024 drop"],
        "arrive": ["type filter hook input priority filter - 5; policy accept;",
                   'iifname "lo" accept', f"iifname {names(near)} accept", "udp dport { 1900, 5351 } drop", "tcp dport 5000 drop"]}
    body = [line for name, rules in chains.items() for line in (f"\tchain {name} {{", *(f"\t\t{r}" for r in rules), "\t}")]
    return "\n".join(["#!/usr/sbin/nft -f", "# Generated by ARGOS. Changes here are lost.", "table inet argos_upnp { }",
                      "delete table inet argos_upnp", "table inet argos_upnp {", *body, "}", ""])


def upnp_conf(cfg, near, wan):
    def address(cfg, i):
        return next((v.address for v in cfg.vips_on(i.id) if ":" not in v.address), None)
    vip = address(cfg, wan)
    return "\n".join([
        f"ext_ifname={wan.l3_device}", *([f"ext_ip={vip.split('/')[0]}"] if vip else []),
        "ext_allow_private_ipv4=yes",            # behind the provider's modem, which may pass the ports on
        # With two nodes the devices talk to the virtual address, and the answer has to come from it.
        *(f"listening_ip={address(cfg, i) or i.l3_device}" for i in near),
        "http_port=5000", "enable_upnp=yes", "enable_pcp_pmp=yes", "ipv6_disable=yes", "secure_mode=yes", "pcp_allow_thirdparty=no",
        "min_lifetime=120", "max_lifetime=86400", "system_uptime=yes", "notify_interval=900", "clean_ruleset_interval=600",
        f"uuid={uuid.uuid5(uuid.NAMESPACE_OID, near[0].id + wan.id)}",
        "upnp_table_name=argos_upnp", "upnp_nat_table_name=argos_upnp", "upnp_forward_chain=opened",
        "upnp_nat_chain=opened_nat", "upnp_nat_postrouting_chain=opened_snat", "upnp_nftables_family_split=no",
        *(f"deny {p} 0.0.0.0/0 0-65535" for p in reserved(cfg)),
        "allow 1024-65535 0.0.0.0/0 1024-65535", "deny 0-65535 0.0.0.0/0 0-65535", ""])


def opening(rule):
    """One rule of opened_nat, from nft's JSON. None if it is not an opening."""
    out = {}
    for e in rule.get("expr", []):
        m, d = e.get("match"), e.get("dnat")
        if m:
            left = m["left"].get("payload") or m["left"].get("meta") or {}
            if left.get("field") == "dport":
                out["port"] = m["right"]
                if left.get("protocol") != "th":     # "transport header": the protocol is in a match of its own
                    out["protocol"] = left.get("protocol")
            # nft 1.1.3 shows miniupnpd's protocol match in raw form: 8 bits, 72 into the network header.
            elif (left.get("field") == "protocol" or left.get("key") == "l4proto"
                  or (left.get("base"), left.get("offset"), left.get("len")) == ("nh", 72, 8)):
                out["protocol"] = {6: "tcp", 17: "udp"}.get(m["right"], m["right"])
        elif d:
            out.update(address=d.get("addr"), target_port=d.get("port"))
    return out if {"port", "address"} <= set(out) else None


def openings():
    r = run("nft", "-j", "list", "chain", *TABLE, "opened_nat")
    found = [opening(x["rule"]) for x in json.loads(r.stdout)["nftables"] if "rule" in x] if not r.returncode else []
    return [o for o in found if o]


# ---------- IGMP ----------
def igmp(cfg):
    """(upstream, downstream), or None when it is off."""
    s = cfg.routing.igmp
    if not (cfg.has("igmp") and ready("igmp") and s.upstream):
        return None
    if not s.downstream or s.upstream in s.downstream:
        raise ValueError("IGMP: escolha ao menos uma rede de destino, diferente da origem.")
    up, down = usable(cfg, [s.upstream]), usable(cfg, s.downstream)
    return (up[0], down) if up and down else None


def igmp_conf(cfg, up, down):
    used = {i.l3_device for i in [up, *down]}
    return "\n".join([
        "quickleave", f"phyint {up.l3_device} upstream ratelimit 0 threshold 1",
        "\taltnet 0.0.0.0/0",                    # television comes from the provider's servers, never from the link's own network
        *(f"phyint {i.l3_device} downstream ratelimit 0 threshold 1" for i in down),
        *(f"phyint {i.l3_device} disabled" for i in cfg.all_interfaces() if i.enabled and i.l3_device not in used), ""])


# ---------- OSPF and BGP ----------
def frr(cfg):
    """(OSPF interfaces, BGP neighbors). Both empty: off."""
    if not (cfg.has("frr") and ready("frr")):
        return [], []
    s = cfg.routing.frr
    ospf, bgp = usable(cfg, s.ospf_interfaces), [n for n in s.bgp_neighbors if n.enabled]
    if ospf and not getattr(s, "ospf_password", ""):
        raise ValueError("OSPF: defina a senha. Sem ela, qualquer aparelho da rede poderia desviar o tráfego.")
    if bgp and not s.bgp_as:
        raise ValueError("BGP: informe o número do seu sistema autônomo (AS).")
    for n in bgp:
        if not n.password:
            raise ValueError(f"BGP: defina a senha do vizinho {n.id}.")
    if len({n.address for n in bgp}) != len(bgp):
        raise ValueError("BGP: dois vizinhos têm o mesmo endereço.")
    return ospf, bgp


def announcing(active):
    """The lines that make this node announce, or keep quiet. Each one replaces the other, so they can be repeated."""
    word = "deny" if active else "permit"        # what this list permits, argos_out refuses
    return [f"ip prefix-list argos_quiet4 seq 5 {word} 0.0.0.0/0 le 32", f"ipv6 prefix-list argos_quiet6 seq 5 {word} ::/0 le 128"]


def frr_conf(cfg, ospf, bgp):
    s = cfg.routing.frr
    networks = [ipaddress.ip_network(n) for n in s.announce]
    own = sorted({ipaddress.ip_interface(a).network for i in cfg.all_interfaces() if i.enabled for l in i.addresses.values() for a in l},
                 key=lambda n: (n.version, n))
    alone = not cfg.ha.enabled                   # in a pair both start quiet, and run() lets the active one speak
    out = ["frr defaults traditional", "log syslog warnings", *announcing(alone)]
    for v, ip, widest, bits in ((4, "ip", "0.0.0.0/0 le 7", 32), (6, "ipv6", "::/0 le 15", 128)):
        # The default route belongs to wan, and nobody outside may claim a piece of our own networks.
        refuse = [widest] + [f"{n} le {bits}" if n.prefixlen < bits else str(n) for n in own if n.version == v]
        out += [f"{ip} prefix-list argos_in{v} seq {5 * k} deny {n}" for k, n in enumerate(refuse, 1)]
        out += [f"{ip} prefix-list argos_in{v} seq {5 * len(refuse) + 5} permit {'0.0.0.0/0' if v == 4 else '::/0'} le {bits}"]
        out += [f"{ip} prefix-list argos_nets{v} seq {5 * k} permit {n}" for k, n in enumerate((n for n in networks if n.version == v), 1)]
        out += [f"route-map argos_in{v} permit 10", f" match {ip} address prefix-list argos_in{v}", "exit",
                f"route-map argos_out{v} deny 5", f" match {ip} address prefix-list argos_quiet{v}", "exit"]
        if any(n.version == v for n in networks):        # a list that does not exist would match everything
            out += [f"route-map argos_out{v} permit 10", f" match {ip} address prefix-list argos_nets{v}", "exit"]
    out += [f"ip protocol {p} route-map argos_in4" for p in ("ospf", "bgp")] + ["ipv6 protocol bgp route-map argos_in6"]
    if ospf:
        for i in ospf:
            out += [f"interface {i.l3_device}", f" ip ospf area {s.ospf_area}", " ip ospf authentication message-digest",
                    f" ip ospf message-digest-key 1 md5 {s.ospf_password}", "exit"]
        out += ["router ospf", *([f" ospf router-id {s.router_id}"] if s.router_id else []),
                *([] if alone else [" max-metric router-lsa administrative"]),
                " redistribute connected route-map argos_out4", " redistribute kernel route-map argos_out4", "exit"]
    if bgp:
        out += [f"router bgp {s.bgp_as}", *([f" bgp router-id {s.router_id}"] if s.router_id else []),
                " no bgp default ipv4-unicast", " no bgp network import-check"]
        for n in bgp:
            out += [f" neighbor {n.address} remote-as {n.remote_as}", f" neighbor {n.address} password {n.password}"]
        for v in 4, 6:
            peers = [n.address for n in bgp if ipaddress.ip_address(n.address).version == v]
            if peers:
                out += [f" address-family ipv{v} unicast", *(f"  network {n}" for n in networks if n.version == v)]
                for a in peers:
                    out += [f"  neighbor {a} activate", f"  neighbor {a} route-map argos_in{v} in",
                            f"  neighbor {a} route-map argos_out{v} out", f"  neighbor {a} maximum-prefix 10000"]
                out.append(" exit-address-family")
        out.append("exit")
    return "\n".join([*out, ""])


def frr_daemons(ospf, bgp):
    return "\n".join([f"ospfd={'yes' if ospf else 'no'}", f"bgpd={'yes' if bgp else 'no'}", "vtysh_enable=yes",
                      # -P 0: no telnet console
                      *(f'{d}_options="-A 127.0.0.1 -P 0"' for d in ("zebra", "mgmtd", "staticd", "ospfd", "bgpd")), ""])


def vtysh(*commands):
    return run("vtysh", *(x for c in commands for x in ("-c", c)))


def neighbors():
    """What FRR says about who it talks to. Empty while it is off."""
    def ask(command):
        try:
            return json.loads(vtysh(command).stdout or "{}")
        except (ValueError, FileNotFoundError):
            return {}
    ospf = [{"router_id": id_, "address": n.get("ifaceAddress"), "interface": n.get("ifaceName"), "state": n.get("nbrState")}
            for id_, seen in (ask("show ip ospf neighbor json").get("neighbors") or {}).items() for n in seen]
    bgp = [{"address": a, "remote_as": p.get("remoteAs"), "state": p.get("state"), "received": p.get("pfxRcd")}
           for part in ask("show bgp summary json").values() if isinstance(part, dict) for a, p in (part.get("peers") or {}).items()]
    return {"ospf": ospf, "bgp": bgp}


# ---------- RADIUS ----------
def md4(data):
    """RFC 1320. OpenSSL 3 no longer offers it, and MS-CHAP, which every phone and Windows speak on Wi-Fi, is built on it."""
    def turn(x, n):
        x &= 0xffffffff
        return (x << n | x >> 32 - n) & 0xffffffff
    state = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476]
    data += b"\x80" + bytes(-(len(data) + 9) % 64) + struct.pack("<Q", 8 * len(data))
    rounds = ((lambda x, y, z: x & y | ~x & z, 0, (3, 7, 11, 19), range(16)),
              (lambda x, y, z: x & y | x & z | y & z, 0x5a827999, (3, 5, 9, 13), [4 * k % 16 + k // 4 for k in range(16)]),
              (lambda x, y, z: x ^ y ^ z, 0x6ed9eba1, (3, 9, 11, 15), [0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15]))
    for at in range(0, len(data), 64):
        words, (a, b, c, d) = struct.unpack_from("<16I", data, at), state
        for f, add, shifts, order in rounds:
            for step, k in enumerate(order):
                a, b, c, d = d, turn(a + f(b, c, d) + words[k] + add, shifts[step % 4]), b, c
        state = [(x + y) & 0xffffffff for x, y in zip(state, (a, b, c, d))]
    return struct.pack("<4I", *state)


def radius(cfg):
    """The equipment that may ask. Empty: off."""
    if not (cfg.has("radius") and ready("radius")):
        return []
    clients, users = [c for c in cfg.routing.radius.clients if c.enabled], [u.username for u in cfg.routing.radius.users if u.enabled]
    if len({c.network for c in clients}) != len(clients):
        raise ValueError("RADIUS: dois equipamentos têm o mesmo endereço.")
    if len(set(users)) != len(users):
        raise ValueError("RADIUS: há um nome de usuário repetido.")
    return clients


def radius_conf(cfg, clients):
    """One file. Passwords go in as hashes in hexadecimal, so nothing typed by a person has to be quoted."""
    users = "\n".join(f'\t\t\tcase "{u.username}" {{\n\t\t\t\tupdate control {{\n'
                      f'\t\t\t\t\t&NT-Password := 0x{md4(u.password.encode("utf-16-le")).hex()}\n\t\t\t\t}}\n\t\t\t}}'
                      for u in cfg.routing.radius.users if u.enabled)
    who = "\n".join(f'client {c.id} {{\n\tipaddr = {c.network}\n\tsecret = "{c.secret}"\n\trequire_message_authenticator = auto\n'
                    '\tlimit_proxy_state = auto\n}' for c in clients)
    where = [("ipaddr", "*")] + ([("ipv6addr", "::")] if any(":" in c.network for c in clients) else [])
    listen = "\n".join(f"\tlisten {{\n\t\ttype = {kind}\n\t\t{key} = {a}\n\t\tport = {port}\n\t}}"
                       for key, a in where for kind, port in (("auth", 1812), ("acct", 1813)))
    return f"""# Generated by ARGOS. Changes here are lost.
name = freeradius
libdir = /usr/lib/freeradius
logdir = /run/argos-radius
run_dir = /run/argos-radius
correct_escapes = true
max_request_time = 30
cleanup_delay = 5
max_requests = 4096
hostname_lookups = no
proxy_requests = no
log {{
	destination = stdout
	colourise = no
	auth = yes
	auth_badpass = no
	auth_goodpass = no
}}
security {{
	allow_core_dumps = no
	max_attributes = 200
	reject_delay = 1
	status_server = no
}}
thread pool {{
	start_servers = 2
	max_servers = 8
	min_spare_servers = 1
	max_spare_servers = 4
	max_requests_per_server = 0
}}
{who}
modules {{
	always ok {{
		rcode = ok
	}}
	always reject {{
		rcode = reject
	}}
	pap {{
	}}
	mschap {{
		use_mppe = yes
		require_encryption = yes
		require_strong = yes
	}}
	eap {{
		default_eap_type = peap
		timer_expire = 60
		max_sessions = 4096
		tls-config tls-common {{
			private_key_file = {CERT}
			certificate_file = {CERT}
			cipher_list = "HIGH"
			tls_min_version = "1.2"
			tls_max_version = "1.2"
		}}
		ttls {{
			tls = tls-common
			default_eap_type = mschapv2
			virtual_server = "inner-tunnel"
		}}
		peap {{
			tls = tls-common
			default_eap_type = mschapv2
			virtual_server = "inner-tunnel"
		}}
		mschapv2 {{
		}}
	}}
}}
policy {{
	argos_users {{
		switch &User-Name {{
{users}
			case {{
				reject
			}}
		}}
	}}
}}
server default {{
{listen}
	authorize {{
		eap {{
			ok = return
		}}
		argos_users
		mschap
		pap
	}}
	authenticate {{
		Auth-Type PAP {{
			pap
		}}
		Auth-Type MS-CHAP {{
			mschap
		}}
		eap
	}}
	accounting {{
		ok
	}}
}}
server inner-tunnel {{
	authorize {{
		argos_users
		mschap
		eap {{
			ok = return
		}}
		pap
	}}
	authenticate {{
		Auth-Type PAP {{
			pap
		}}
		Auth-Type MS-CHAP {{
			mschap
		}}
		eap
	}}
}}
"""


def certificate():
    try:
        return json.loads(SHARED.read_text())["pem"]
    except (OSError, ValueError, KeyError, TypeError):
        return None


def new_certificate():
    # shortcut: ten years and no renewal, because renewing makes every phone ask again. Renew when a system refuses the term.
    r = run("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "3650",
            "-subj", "/CN=radius.argos.internal", "-addext", "subjectAltName=DNS:radius.argos.internal",
            "-addext", "extendedKeyUsage=serverAuth", "-keyout", "-", "-out", "-")
    if r.returncode or "PRIVATE KEY" not in r.stdout or "BEGIN CERTIFICATE" not in r.stdout:
        raise RuntimeError("o openssl não gerou o certificado do RADIUS")
    return r.stdout


# ---------- module ----------
def refused(what, r):
    """The programs quote the line they refuse, which may hold a password: only its number is shown."""
    line = re.search(r"(?:line |\[)(\d+)", r.stdout + r.stderr)
    return f"{what}: configuração recusada pelo programa" + (f", linha {line[1]}" if line else "")


class Extras:
    name = "extras"

    def __init__(self):
        self.cfg, self.ctx = None, None
        self.lock = threading.Lock()             # apply runs in the engine's thread
        self.seen, self.bound = None, {}         # bound: {unit: its files and the ifindex of its devices} when it was started
        self.units, self.waiting = {}, []
        self.said, self.quiet_error = (None, 0.0), None

    def render(self, cfg, node):
        out = []
        near, wans = upnp(cfg)
        if near:
            out.append(File(str(UPNP_NFT), upnp_rules(cfg, near, wans), 0o600))
            out += [File(f"{UPNP}/{w.id}.conf", upnp_conf(cfg, near, w), 0o600) for w in wans]
        found = igmp(cfg)
        if found:
            out.append(File(str(IGMP), igmp_conf(cfg, *found), 0o600))
        ospf, bgp = frr(cfg)
        if ospf or bgp:
            out += [File(f"{FRR}/frr.conf", frr_conf(cfg, ospf, bgp), 0o640, "root:frr"),
                    File(f"{FRR}/daemons", frr_daemons(ospf, bgp), 0o640, "root:frr"),
                    File(f"{FRR}/vtysh.conf", "service integrated-vtysh-config\n", 0o640, "root:frrvty")]
        clients = radius(cfg)
        if clients:
            out.append(File(str(RADIUS), radius_conf(cfg, clients), 0o640, "root:freerad"))
        return out

    def check(self, staged):
        errors = []
        if str(UPNP_NFT) in staged:
            r = run("nft", "-c", "-f", staged[str(UPNP_NFT)])
            errors += [f"Regras do UPnP recusadas pelo nftables: {r.stderr.strip()[:500]}"] if r.returncode else []
        if f"{FRR}/frr.conf" in staged:
            r = run("vtysh", "-C", "-f", staged[f"{FRR}/frr.conf"])
            errors += [refused("OSPF e BGP", r)] if r.returncode else []
        if str(RADIUS) in staged and CERT.exists():      # it reads the certificate too; the first time only starting it tells
            r = run("freeradius", "-C", "-l", "stdout", "-d", Path(staged[str(RADIUS)]).parent)
            errors += [refused("RADIUS", r)] if r.returncode else []
        return errors

    def apply(self, cfg, node, changed):
        with self.lock:
            self.cfg = cfg
            self._settle(set(changed))

    def unload(self):
        with self.lock:
            self.cfg = None
            self._stop(self._states())
            self.bound = {}

    # ---------- bringing the system to the wanted state ----------
    @staticmethod
    def _states():
        r = run("systemctl", "list-units", "--all", "--plain", "--no-legend", *UNITS)
        if r.returncode:
            raise RuntimeError("o systemd não informou o estado dos serviços")
        return {f[0]: f[2] for f in (line.split() for line in r.stdout.splitlines()) if len(f) > 3}

    @staticmethod
    def _stop(states, keep=()):
        extra = [u for u, st in states.items() if u not in keep and st in RUNNING]
        if extra:
            systemctl("stop", *extra)

    def _role(self):
        return self.ctx.state.get("ha_role") if self.ctx else None

    def _link(self, wans):
        """The WAN in use: devices ask one address for their ports, so only one link can have openings."""
        live = self.ctx.state.get("gateways") or {}
        carrying = [g.interface for g in self.cfg.gateways if g.enabled and (live.get(g.id) or {}).get("active")]
        return next((w for id_ in carrying for w in wans if w.id == id_), None)

    def _plan(self):
        """{unit: (its files, its devices)}"""
        cfg, want, self.waiting = self.cfg, {}, []
        if self._role() in ("standalone", "master"):
            near, wans = upnp(cfg)
            link = self._link(wans) if near else None
            if link:
                want[UPNP_UNIT.format(link.id)] = ([UPNP_NFT, UPNP / f"{link.id}.conf"], [link, *near])
            elif near:
                self.waiting.append("O UPnP aguarda um link de internet no ar")
            found = igmp(cfg)
            if found:
                want[IGMP_UNIT] = ([IGMP], [found[0], *found[1]])
        if any(frr(cfg)):
            want[FRR_UNIT] = ([FRR / "frr.conf", FRR / "daemons", FRR / "vtysh.conf"], [])
        if radius(cfg):
            if self._certified():
                want[RADIUS_UNIT] = ([RADIUS, CERT], [])
            else:
                self.waiting.append("O RADIUS aguarda o certificado do outro firewall")
        for unit, (_, devices) in list(want.items()):
            missing = [i.l3_device for i in devices if index(i.l3_device) is None]
            if missing:
                self.waiting.append(f"{'IGMP' if unit == IGMP_UNIT else 'UPnP'} aguarda a interface {missing[0]}")
                del want[unit]
        return want

    def _certified(self):
        """Only the active node makes the certificate; the other one receives it with the rest of shared/."""
        pem = certificate()
        if not pem and (self._role() in ("standalone", "master") or not self.cfg.ha.enabled):
            pem = new_certificate()
            put(SHARED, json.dumps({"pem": pem}).encode(), 0o600)
        if pem and (not CERT.exists() or CERT.read_text() != pem):
            put(CERT, pem.encode(), 0o640, "root:freerad")
        return bool(pem)

    def _settle(self, changed=frozenset()):
        want, states = self._plan(), self._states()
        # Before the first word from ha nobody knows who is active: what was running goes on.
        keep = set(want) if self._role() else set(want) | {u for u in states if u not in (FRR_UNIT, RADIUS_UNIT)}
        self._stop(states, keep)
        bound = {u: [p.read_bytes() if p.exists() else None for p in paths] + [index(i.l3_device) for i in devices]
                 for u, (paths, devices) in want.items()}
        for unit, (paths, _) in want.items():
            if states.get(unit) not in RUNNING:
                systemctl("start", unit)
            elif {str(p) for p in paths} & changed or bound[unit] != self.bound.get(unit, bound[unit]):
                systemctl("restart", unit)
            else:
                continue
            if unit == FRR_UNIT:
                self.said = (None, 0.0)
        self.bound = bound
        self.units = {u: states.get(u, "activating") for u in want}

    def _announce(self):
        """In a pair: the active node announces, the other keeps its sessions ready and quiet. Repeated, because a
        daemon that FRR restarts reads its file again and goes back to being quiet."""
        cfg, role = self.cfg, self._role()
        if not cfg or not cfg.ha.enabled or role is None or FRR_UNIT not in self.units:
            self.quiet_error = None
            return
        active, (told, when) = role == "master", self.said
        if told == active and time.monotonic() - when < REPEAT_S:
            return
        metric = [f"{'no ' if active else ''}max-metric router-lsa administrative"]
        r = vtysh("configure terminal", *announcing(active), *(["router ospf", *metric] if frr(cfg)[0] else []))
        self.quiet_error = "O OSPF/BGP não respondeu à troca de papel deste firewall" if r.returncode else None
        if not r.returncode:
            self.said = (active, time.monotonic())

    def _tick(self):
        with self.lock:
            now = self.ctx.get_config()
            if now is not self.seen:             # the command line applies in a process of its own. Only when it changes: in the
                self.seen = self.cfg = now       # middle of an apply this is still the old one
            self._settle()
            self._announce()

    # ---------- life ----------
    async def _forever(self, step, pause):
        failing = None
        while True:
            try:
                await step()
                failing = None
            except Exception as e:
                if str(e) != failing:            # once, not every round
                    failing = str(e)
                    log.exception("extras")
                    self.ctx.store.event("error", "extras", f"Falha nas funções extras: {e}")
            await asyncio.sleep(pause)

    async def _record(self):
        """Every opening, as the kernel tells it: one that lasts a second is recorded too."""
        if self.cfg is None or not upnp(self.cfg)[0]:
            return
        p = await asyncio.create_subprocess_exec("nft", "-j", "monitor", "new", "rules", stdout=asyncio.subprocess.PIPE,
                                                 stderr=asyncio.subprocess.DEVNULL, limit=1 << 24)
        try:
            async for line in p.stdout:
                said = json.loads(line)          # "insert" when it goes in front of the others
                rule = (said.get("add") or said.get("insert") or {}).get("rule") or {}
                o = opening(rule) if (rule.get("family"), rule.get("table"), rule.get("chain")) == (*TABLE, "opened_nat") else None
                if o:
                    self.ctx.store.event("info", "upnp", f"UPnP: {o['address']} abriu a porta {o['port']}/{o.get('protocol')} da internet para si", o)
        finally:
            if p.returncode is None:
                p.kill()
                await p.wait()

    async def run(self, ctx):
        self.ctx = ctx
        await asyncio.gather(self._forever(lambda: asyncio.to_thread(self._tick), TICK_S), self._forever(self._record, 1))

    def status(self):
        warn = [f"O serviço {u.removesuffix('.service')} falhou" for u, st in self.units.items() if st == "failed"]
        return {"units": self.units, "warnings": warn + self.waiting + ([self.quiet_error] if self.quiet_error else [])}

    # ---------- API, under /api/extras ----------
    def router(self, engine, ctx):
        from fastapi import APIRouter, HTTPException
        from fastapi.responses import Response
        api = APIRouter()

        @api.get("/status")
        def _status():
            return self.status()

        @api.get("/upnp")
        def _upnp():
            """The ports that are open now."""
            return openings()

        @api.get("/neighbors")
        def _neighbors():
            return neighbors()

        @api.get("/radius/certificate")
        def _certificate():
            """What phones and computers need to recognize this server. Never the key."""
            m = re.search(r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----\n?", certificate() or "", re.S)
            if not m:
                raise HTTPException(404, "o certificado do RADIUS ainda não foi criado")
            return Response(m[0], media_type="application/x-pem-file",
                            headers={"Content-Disposition": 'attachment; filename="argos-radius.pem"'})

        return api


module = Extras()
