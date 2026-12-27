"""Smaller services: time, dynamic DNS, notices, load balancer, discovery between networks, SNMP, NRPE,
Prometheus, LLDP, UPS, the panel's certificate and the daily backup.

Each program runs in its own argos-*.service with a file rendered here. Nothing here opens a port: the
firewall does, from cfg.service_inputs(). Dynamic DNS, the certificate and the daily report belong to
the active node; everything else runs on both.
"""
import asyncio
import csv
import ipaddress
import json
import logging
import re
import socket
import ssl
import subprocess
import tempfile
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

from cryptography import x509

from .. import __version__, ddns, notify
from ..contracts import ETC, RENDERED, RUN, VAR, File

log = logging.getLogger("argos.services")
CHRONY, HAPROXY, AVAHI = RENDERED / "chrony.conf", RENDERED / "haproxy.cfg", RENDERED / "avahi.conf"
ZABBIX, NETFLOW = RENDERED / "zabbix.conf", RENDERED / "netflow.env"
SNMPD, NRPE, LLDPD = RENDERED / "snmpd.conf", RENDERED / "nrpe.cfg", RENDERED / "lldpd" / "argos.conf"
NUT = RENDERED / "nut"
STATS = "/run/argos-haproxy/stats.sock"
CHECKS = RUN / "checks.json"                     # read by checks.py
SHARED = VAR / "shared" / "services.json"        # {"ddns": {id: {...}}, "report": "2026-01-31"}, copied to the peer by ha
BACKUPS = VAR / "backups"
ACME = VAR / "acme"
OWN = VAR / "own-certificate"                         # there while tls.crt is the one sent in the panel
PENDING = VAR / "pending.json"
SYS = Path("/sys/class/net")
UPS_DRIVER = "argos-ups-driver@{}.service"
UNITS = ("argos-chrony.service", "argos-haproxy.service", "argos-avahi.service", "argos-snmpd.service", "argos-nrpe.service",
         "argos-node-exporter.service", "argos-zabbix.service", "argos-softflowd.service", "argos-lldpd.service", "argos-upsd.service",
         UPS_DRIVER.format("usbhid-ups"), UPS_DRIVER.format("nutdrv_qx"))
RUNNING = ("active", "activating", "reloading")  # systemd is on it
PLUGINS = "/usr/lib/nagios/plugins"
CHECK = "/usr/bin/python3 -I /opt/argos/current/argos/checks.py"
FIXED = ("ram", "uptime", "version", "temperature", "ip_externo", "ha_role", "ha_sync", "dns", "update")
NRPE_LINE = 2000                                 # NRPE reads lines of up to 2048

DDNS_FIRST_RETRY_S, DDNS_RETRY_MAX_S = 60, 3600
DDNS_REFUSED_S = 86400                           # once a day: a provider's own mistake must not end the updates for good
DDNS_REFRESH_S = 25 * 86400                      # free names expire after a month without an update
DDNS_AGAIN_S = 600                               # a failover repeats the update, but not at every flap
EXTERNAL_S = 300
ACME_RETRY_S, ACME_CHECK_S = 6 * 3600, 86400
CLOCK_GRACE_S = 900


def ready(package):
    from .. import packages
    return packages.ready(package)


def put(path, data, mode):
    from ..engine import write_atomic
    write_atomic(path, data, mode)


def run(*args, timeout=40):
    return subprocess.run([str(a) for a in args], capture_output=True, text=True, timeout=timeout)


def systemctl(*args):
    r = run("systemctl", *args)
    if r.returncode:
        raise RuntimeError(f"systemctl {' '.join(args)}: {r.stderr.strip()[-300:]}")


def read(path):
    try:
        doc = json.loads(path.read_text())
        return doc if isinstance(doc, dict) else {}
    except (OSError, ValueError):
        return {}


def on(cfg, package):
    return cfg.has(package) and ready(package)


def usable(cfg, ids):
    """The enabled interfaces among these ids."""
    return [i for i in map(cfg.iface, ids) if i and i.enabled]


def index(device):
    """Changes when the device is made again, as in every PPPoE session. None: it is not there."""
    try:
        return int((SYS / device / "ifindex").read_text())
    except (OSError, ValueError):
        return None


def addresses(device):
    out = run("ip", "-j", "-4", "addr", "show", "dev", device, "scope", "global").stdout
    return [a["local"] for l in json.loads(out or "[]") for a in l.get("addr_info", []) if "local" in a]


# ---------- renderers ----------
def _chrony(cfg):
    """Always running: VPN, certificates and DNSSEC need the right time even when nobody is served."""
    s = cfg.services
    if not s.ntp_upstreams:
        raise ValueError("Informe ao menos um servidor de hora: VPN, certificados e DNSSEC dependem do relógio certo.")
    out = [f"server {h} iburst" for h in s.ntp_upstreams]
    out += ["driftfile /var/lib/chrony/chrony.drift", "makestep 1 3", "rtcsync", "cmdport 0"]
    # "allow" is everybody: networks behind the LAN may ask too. The firewall lets only the inside in.
    return "\n".join(out + (["allow"] if s.ntp_server else ["port 0"])) + "\n"


def balancers(cfg):
    return [(b, i) for b in cfg.services.load_balancers if b.enabled for i in usable(cfg, [b.interface])] if on(cfg, "haproxy") else []


def _haproxy(cfg):
    out = ["global", "    log stdout format raw local0 notice", "    user haproxy", "    group haproxy", "    chroot /var/lib/haproxy",
           f"    stats socket {STATS} mode 600 level user", "defaults", "    mode tcp", "    log global", "    balance leastconn",
           "    timeout connect 5s", "    timeout client 1h", "    timeout server 1h",
           "    default-server check inter 3s fall 3 rise 2 on-marked-down shutdown-sessions"]
    for b, i in balancers(cfg):
        out += [f"listen {b.id}", f"    bind 0.0.0.0:{b.port} interface {i.l3_device}",
                f"    bind [::]:{b.port} v6only interface {i.l3_device}"]
        if b.mode == "https":
            if not b.hosts:
                raise ValueError(f"Balanceador {b.id}: informe os nomes atendidos.")
            out.append("    tcp-request inspect-delay 5s")
            for h in b.hosts:
                how = f"-m end -i {h[1:]}" if h.startswith("*.") else f"-i {h}"
                out.append(f"    tcp-request content accept if {{ req.ssl_sni {how} }}")
            out.append("    tcp-request content reject")
        for n, s in enumerate(b.servers, 1):
            out.append(f"    server s{n} {f'[{s.address}]' if ':' in s.address else s.address}:{s.port}")
    return "\n".join(out) + "\n"


def mdns(cfg):
    found = usable(cfg, cfg.services.mdns_interfaces) if on(cfg, "mdns") else []
    return found if len(found) > 1 else []       # with one there is nobody to repeat to


def _avahi(found):
    return "\n".join(["[server]", f"allow-interfaces={','.join(i.l3_device for i in found)}", "enable-dbus=no",
                      f"allow-point-to-point={'yes' if any(i.role == 'vpn' for i in found) else 'no'}",
                      "ratelimit-interval-usec=1000000", "ratelimit-burst=1000", "[wide-area]", "enable-wide-area=no",
                      "[publish]", "disable-publishing=yes", "[reflector]", "enable-reflector=yes"]) + "\n"


def _snmpd(s):
    v6 = any(":" in c for c in s.snmp_clients)
    out = [f"agentaddress udp:161{',udp6:161' if v6 else ''}", "view argos included .1",
           "view argos excluded .1.3.6.1.2.1.25.4", "view argos excluded .1.3.6.1.2.1.25.5"]     # programs and their arguments
    out += [f"rocommunity{'6' if ':' in c else ''} {s.snmp_community} {c} -V argos" for c in s.snmp_clients]
    return "\n".join(out) + "\n"


def _zabbix(cfg, node):
    """Passive only: the server asks. The items argos.* are the fixed checks of NRPE."""
    return "\n".join(["LogType=console", "PidFile=/run/argos-zabbix/agentd.pid", "ListenPort=10050", "StartAgents=3", "Timeout=20",
                      f"Hostname={cfg.ha.nodes[node].name}", f"Server={','.join(cfg.services.zabbix_clients)}", "DenyKey=system.run[*]",
                      *(f"UserParameter=argos.{name},{CHECK} {name}" for name in FIXED)]) + "\n"


def _nrpe(cfg):
    checks = {"load": f"{PLUGINS}/check_load -r -w 2,1.5,1 -c 4,3,2",
              "root": f"{PLUGINS}/check_disk -w 20% -c 10% -p /", "var": f"{PLUGINS}/check_disk -w 20% -c 10% -p /var",
              "swap": f"{PLUGINS}/check_swap -n ok -w 20% -c 10%", "zombie_procs": f"{PLUGINS}/check_procs -w 5 -c 10 -s Z",
              "total_procs": f"{PLUGINS}/check_procs -w 400 -c 600", "users": f"{PLUGINS}/check_users -w 5 -c 10"}
    for name in FIXED:
        checks[name] = f"{CHECK} {name}"
    for i in cfg.all_interfaces():
        if i.enabled:
            wan = i.role == "wan"
            for name in ("interface_status", *(("wan_connection", "wan_ip") if wan else ("lan_ip",))):
                checks[f"{name}_{i.device}"] = f"{CHECK} {name} {i.device}"
    allowed = "allowed_hosts=" + ",".join(cfg.services.nrpe_clients)
    if len(allowed) > NRPE_LINE:
        raise ValueError("Servidores Nagios demais: use redes em vez de endereços.")
    return "\n".join(["server_port=5666", allowed, "dont_blame_nrpe=0", "allow_bash_command_substitution=0", "command_timeout=30",
                      *(f"command[check_{k}]={v}" for k, v in checks.items())]) + "\n"


def lldp_devices(cfg):
    out = []
    for i in usable(cfg, cfg.services.lldp_interfaces) if on(cfg, "lldp") else []:
        out += i.members or [i.vlan_parent or i.device]      # LLDP lives on the cable, below bridges and VLANs
    return sorted(set(out))


def plan(cfg):
    """{unit: the files it reads} of everything that should be running."""
    s = cfg.services
    out = {"argos-chrony.service": [CHRONY]}
    if balancers(cfg):
        out["argos-haproxy.service"] = [HAPROXY]
    if mdns(cfg):
        out["argos-avahi.service"] = [AVAHI]
    if on(cfg, "snmp") and s.snmp_community and s.snmp_clients:
        out["argos-snmpd.service"] = [SNMPD]
    if on(cfg, "nrpe") and s.nrpe_clients:
        out["argos-nrpe.service"] = [NRPE]
    if on(cfg, "node_exporter") and s.exporter_clients:
        out["argos-node-exporter.service"] = []
    if on(cfg, "zabbix") and s.zabbix_clients:
        out["argos-zabbix.service"] = [ZABBIX]
    if on(cfg, "netflow") and s.netflow_collector and usable(cfg, [s.netflow_interface]):
        out["argos-softflowd.service"] = [NETFLOW]
    if lldp_devices(cfg):
        out["argos-lldpd.service"] = [LLDPD]
    if on(cfg, "ups") and not s.ups_host:
        out[UPS_DRIVER.format(s.ups_driver)] = [NUT / "ups.conf"]
        out["argos-upsd.service"] = [NUT / "ups.conf", NUT / "upsd.conf", NUT / "upsd.users"]
    return out


class Services:
    name = "services"

    def __init__(self):
        self.cfg, self.ctx, self.notifier = None, None, None
        self.lock = threading.Lock()             # apply runs in the engine's thread
        self.shared_lock = threading.Lock()
        self.dirty, self.bound = set(), {}       # bound: {device: ifindex} the load balancer listens on
        self.units, self.clock, self.pools = {}, {}, {}
        self.stuck = []                          # units that do not come up
        self.missing = []                        # devices the load balancer waits for
        self._forget()

    def _forget(self):
        self.tries = {}                          # DDNS id -> {"for": Ddns, "address", "next", "wait", "error", "refused"}
        self.again, self.active = set(), False
        self.external = {}                       # gateway id -> (address or None, when)
        self.ups, self.ups_low = None, 0
        self.acme_for, self.acme_at, self.acme_error = None, 0.0, None
        self.backup_error = None

    # ---------- files ----------
    def render(self, cfg, node):
        s, out = cfg.services, [File(str(CHRONY), _chrony(cfg), 0o644)]
        want = plan(cfg)
        if "argos-haproxy.service" in want:
            out.append(File(str(HAPROXY), _haproxy(cfg), 0o600))
        if "argos-avahi.service" in want:
            out.append(File(str(AVAHI), _avahi(mdns(cfg)), 0o644))
        if "argos-snmpd.service" in want:
            out.append(File(str(SNMPD), _snmpd(s), 0o600))
        if "argos-nrpe.service" in want:
            out.append(File(str(NRPE), _nrpe(cfg), 0o640, "root:nagios"))
        if "argos-zabbix.service" in want:
            out.append(File(str(ZABBIX), _zabbix(cfg, node), 0o644))
        if "argos-softflowd.service" in want:
            out.append(File(str(NETFLOW), f"DEVICE={usable(cfg, [s.netflow_interface])[0].l3_device}\nCOLLECTOR={s.netflow_collector}\n", 0o644))
        if "argos-lldpd.service" in want:        # listens only: it does not tell the network what this machine is
            out.append(File(str(LLDPD), f"configure system interface pattern {','.join(lldp_devices(cfg))}\n"
                                        "configure lldp status rx-only\n", 0o644))
        if "argos-upsd.service" in want:
            out += [File(f"{NUT}/ups.conf", f"[ups]\n  driver = {s.ups_driver}\n  port = auto\n", 0o640, "root:nut"),
                    File(f"{NUT}/upsd.conf", "LISTEN 127.0.0.1 3493\n", 0o640, "root:nut"),
                    File(f"{NUT}/upsd.users", "# nobody: reading needs no account\n", 0o640, "root:nut")]
        for d in s.ddns:
            if d.enabled and (d.hostname.startswith("*.") or "." not in d.hostname):
                raise ValueError(f"DDNS {d.id}: informe o nome completo, sem curinga.")
            if d.enabled and d.provider == "dyndns2" and not d.server:
                raise ValueError(f"DDNS {d.id}: informe o servidor do provedor (no ddns.com.br, members.ddns.com.br).")
        if s.acme_domain and s.acme_domain.startswith("*."):
            raise ValueError("O certificado do painel precisa de um nome completo, sem curinga.")
        return out

    def check(self, staged):
        path = staged.get(str(HAPROXY))
        if not path:
            return []
        r = run("haproxy", "-c", "-f", path)
        if not r.returncode:
            return []
        said = [l.split(" : ", 1)[-1] for l in r.stderr.splitlines() if "[ALERT]" in l]
        return [f"Balanceador: {' '.join(said)[-300:] or 'configuração recusada'}"]

    # ---------- bringing the system to the wanted state ----------
    def apply(self, cfg, node, changed):
        with self.lock:
            self.cfg = cfg
            self.dirty |= set(changed)
            self._settle()

    def unload(self):
        with self.lock:
            self.cfg = None
            self._stop(self._states())
            self.dirty.clear()

    def _states(self):
        out = run("systemctl", "is-active", *UNITS).stdout.split()
        if len(out) != len(UNITS):
            raise RuntimeError("o systemd não informou o estado dos serviços")
        return dict(zip(UNITS, out))

    @staticmethod
    def _stop(states, keep=()):
        extra = [u for u, st in states.items() if u not in keep and st in RUNNING]
        if extra:
            systemctl("stop", *extra)

    def _settle(self):
        want, states = plan(self.cfg), self._states()
        bound = {i.l3_device: index(i.l3_device) for _, i in balancers(self.cfg)}
        self.missing = sorted(d for d, n in bound.items() if n is None)
        if self.missing:                         # HAProxy refuses to start without the device: wait for it
            want.pop("argos-haproxy.service", None)
        self._stop(states, want)
        for unit, paths in want.items():
            mine = {str(p) for p in paths} & self.dirty
            moved = unit == "argos-haproxy.service" and bound != self.bound
            if states[unit] not in RUNNING:
                # The driver of a UPS that is not plugged in keeps trying: that is no reason to refuse the configuration.
                systemctl("start", *(["--no-block"] if "ups" in unit else []), unit)
            elif mine or moved:                  # HAProxy lets the open connections finish in the old process
                systemctl("reload-or-restart" if unit == "argos-haproxy.service" else "restart", unit)
        self.bound = {} if self.missing else bound
        self.dirty.clear()

    # ---------- watching ----------
    def _watch(self):
        with self.lock:
            if self.cfg is None:
                return
            if {i.l3_device: index(i.l3_device) for _, i in balancers(self.cfg)} != self.bound:
                self._settle()
            cfg, states = self.cfg, self._states()
        # Restart=always never ends in "failed": what is wrong is a service still not up in the next round.
        old, self.units = self.units, {u: states[u] for u in plan(cfg)}
        self.stuck = [u for u, st in self.units.items() if st not in ("active", "inactive") and old.get(u, "active") != "active"
                      and not u.startswith("argos-ups-driver")]              # a UPS that is not there has its own warning
        self.clock = self._clock()
        self.pools = self._pools() if self.units.get("argos-haproxy.service") == "active" else {}
        if "argos-nrpe.service" in self.units:
            put(CHECKS, json.dumps(self._for_checks(cfg)).encode(), 0o644)

    @staticmethod
    def _clock():
        """https://chrony-project.org/doc/4.3/chronyc.html : the last field of tracking is the leap status."""
        try:
            f = next(csv.reader([run("chronyc", "-c", "tracking").stdout.strip()]), [])
        except FileNotFoundError:
            f = []
        ok = len(f) == 14
        return {"synced": ok and f[13] == "Normal", "source": f[1] if ok else None}

    @staticmethod
    def _pools():
        with socket.socket(socket.AF_UNIX) as s:
            s.settimeout(3)
            try:
                s.connect(STATS)
                s.sendall(b"show stat\n")
                text = b"".join(iter(lambda: s.recv(65536), b"")).decode()
            except OSError:
                return {}
        out = {}
        for r in csv.DictReader(text.removeprefix("# ").splitlines()):
            if r["svname"] not in ("FRONTEND", "BACKEND"):
                out.setdefault(r["pxname"], {})[r["svname"]] = r["status"].startswith("UP")
        return out

    def _for_checks(self, cfg):
        st, devices = self.ctx.state, {}
        for i in cfg.all_interfaces():
            if i.enabled:
                try:
                    up = (SYS / i.l3_device / "carrier").read_text().strip() == "1"
                except OSError:                  # reading it fails while the device is off
                    up = False
                g = next((g for g in cfg.gateways if g.enabled and g.interface == i.id), None)
                live = (st.get("gateways") or {}).get(g.id) if g else None
                devices[i.device] = {"up": up, "addresses": addresses(i.l3_device) if up else [],
                                     "gateway": live and {k: live[k] for k in ("up", "latency_ms", "loss_pct")}}
        peer = st.get("peer")
        return {"at": time.monotonic(), "version": __version__, "update": self._newer(), "role": st.get("ha_role"),
                "peer": peer and {k: bool(peer.get(k)) for k in ("reachable", "in_sync")}, "devices": devices,
                "external": self._outside(cfg)}

    @staticmethod
    def _newer():
        from .. import updater
        latest = read(updater.DIR / "state.json").get("latest")
        return latest if latest and updater.newer(latest) else None

    def _outside(self, cfg):
        g = self._gateway(cfg)
        try:
            return self._address(cfg, g) if g else None
        except OSError:
            return None

    # ---------- dynamic DNS ----------
    def _gateway(self, cfg, id_=None):
        """The link a name belongs to: the chosen one, or the first in use. None while it is down."""
        live = self.ctx.state.get("gateways") or {}
        for g in cfg.gateways:
            now = live.get(g.id) or {}
            if g.enabled and now.get("up") and (g.id == id_ if id_ else now.get("active")):
                return g
        return None

    def _address(self, cfg, g):
        """The public address of a link: the virtual one if there is one, so both firewalls publish the same."""
        i = cfg.iface(g.interface)
        if not i:
            raise OSError("a interface do link não existe")
        for a in [v.address.split("/")[0] for v in cfg.vips_on(i.id)] + addresses(i.l3_device):
            if ipaddress.ip_address(a).version == 4 and ipaddress.ip_address(a).is_global:
                return a
        known, at = self.external.get(g.id, (None, -1e9))
        if time.monotonic() - at > (EXTERNAL_S if known else 30):
            self.external[g.id] = known, time.monotonic()      # first: a failure waits too
            known = ddns.seen_address(i.l3_device)
            self.external[g.id] = known, time.monotonic()
        if not known:
            raise OSError("o IP externo ainda não é conhecido")
        return known

    def _share(self, change):
        """change(doc) edits the state both nodes know."""
        with self.shared_lock:
            doc = read(SHARED)
            change(doc)
            put(SHARED, json.dumps(doc).encode(), 0o600)

    def _is_active(self):
        return self.ctx.state.get("ha_role") in ("standalone", "master")

    def _ddns(self):
        cfg, active = self.ctx.get_config(), self._is_active()
        entries = [d for d in cfg.services.ddns if d.enabled]
        if active and not self.active:
            self.again = {d.id for d in entries}
        self.active = active
        self.tries = {d.id: self.tries[d.id] for d in entries if active and d.id in self.tries}
        for d in entries if active else []:
            self._ddns_one(cfg, d)

    def _ddns_one(self, cfg, d, now=False):
        """now: a person asked. Returns the error, if any."""
        wall, mono = time.time(), time.monotonic()
        t = self.tries.get(d.id)
        if not t or t["for"] != d:
            t = self.tries[d.id] = {"for": d, "address": None, "next": 0.0, "wait": 0, "error": None, "refused": False}
        g = self._gateway(cfg, d.gateway)
        if not g:
            return "o link deste nome está fora do ar"
        who = [d.provider, d.hostname, d.server]
        try:
            address = self._address(cfg, g)
            if address != t["address"] and not t["refused"]:
                t.update(address=address, next=0.0, wait=0)
            done = (read(SHARED).get("ddns") or {}).get(d.id) or {}
            same = done.get("who") == who and done.get("address") == address
            fresh = same and 0 <= wall - done["at"] < (DDNS_AGAIN_S if d.id in self.again else DDNS_REFRESH_S)
            if fresh and not now:
                self.again.discard(d.id)
                t["error"] = None
                return None
            if mono < t["next"] and not now:
                return t["error"]
            t["next"] = mono + DDNS_FIRST_RETRY_S    # first: if saving the result fails, the provider is not flooded
            ddns.update(d, address, cfg.iface(g.interface).l3_device)
        except (OSError, ddns.Refused) as e:
            t["refused"] = isinstance(e, ddns.Refused)
            t["wait"] = DDNS_REFUSED_S if t["refused"] else min(DDNS_RETRY_MAX_S, 2 * t["wait"] or DDNS_FIRST_RETRY_S)
            t["next"] = mono + t["wait"]
            text = self._plain(e)
            if text != t["error"]:
                self.ctx.store.event("error" if t["refused"] else "warn", "ddns", f"DDNS {d.hostname} não atualizado: {text}")
            t["error"] = text
            return text
        self._share(lambda doc: doc.setdefault("ddns", {}).update({d.id: {"who": who, "address": address, "at": wall}}))
        self.again.discard(d.id)
        t.update(next=0.0, wait=0, error=None, refused=False)
        if not same:
            self.ctx.store.event("info", "ddns", f"DDNS {d.hostname} agora aponta para {address}")
        return None

    @staticmethod
    def _plain(e):
        """The system's own errors are in English and carry numbers."""
        if isinstance(e, ssl.SSLError):
            return "não foi possível abrir uma conexão segura com o provedor"
        return str(e) if getattr(e, "errno", None) is None and not isinstance(e, TimeoutError) else "sem conexão com o servidor"

    # ---------- UPS ----------
    def _watch_ups(self):
        cfg = self.ctx.get_config()
        if not on(cfg, "ups"):
            self.ups, self.ups_low = None, 0
            return
        host, event = cfg.services.ups_host, self.ctx.store.event
        name = "ups" if not host else (run("upsc", "-l", host, timeout=20).stdout.split() or [None])[0]
        r = run("upsc", f"{name}@{host or 'localhost'}", timeout=20) if name else None
        seen = dict(l.split(": ", 1) for l in r.stdout.splitlines() if ": " in l) if r and not r.returncode else {}
        old, words = self.ups or {}, seen.get("ups.status", "").split()
        if not words or words == ["WAIT"]:
            self.ups = {**old, "connected": False}
            self.ups_low = 0
            if old.get("connected"):
                event("critical" if old["on_battery"] else "error", "nobreak", "O nobreak parou de responder"
                      + (" enquanto usava a bateria: o ARGOS não sabe mais quando desligar." if old["on_battery"] else "."))
            return

        def number(key):
            try:
                return float(seen[key])
            except (KeyError, ValueError):
                return None
        charge, battery = number("battery.charge"), "OB" in words
        self.ups = {"connected": True, "on_battery": battery, "charge": charge, "runtime_s": number("battery.runtime"),
                    "load": number("ups.load"), "replace": "RB" in words}
        if battery and not old.get("on_battery"):
            event("error", "nobreak", "Faltou energia: o firewall está na bateria do nobreak"
                  + (f", com {charge:.0f}% de carga." if charge is not None else "."))
        elif not battery and old.get("on_battery"):
            event("info", "nobreak", "A energia voltou.")
        low = battery and ("LB" in words or charge is not None and charge <= cfg.services.ups_shutdown_pct)
        self.ups_low = self.ups_low + 1 if low else 0
        if self.ups_low == 2:                    # twice, so one bad reading does not turn the office off
            event("critical", "nobreak", "Bateria do nobreak no fim: o firewall vai desligar.")
            if self.notifier:
                self.notifier.again.clear()
                self.notifier.next_at = 0.0      # the pause between two notices would outlive the machine
            time.sleep(notify.GATHER_S + 5)      # lets the notice leave
            systemctl("poweroff")

    # ---------- certificate of the panel ----------
    def _certificate(self):
        cfg, now = self.ctx.get_config(), time.monotonic()
        s = cfg.services
        if s.panel_certificate:
            self.acme_for = self.acme_error = None
            return self._use_certificate(s.panel_certificate.encode(), s.panel_key.encode(), "o certificado enviado", own=True)
        if OWN.exists() and not PENDING.exists():    # taken out of the panel: back to one made here, or by Let's Encrypt
            for f in ETC / "tls.crt", ETC / "tls.key", OWN:
                f.unlink(missing_ok=True)
            systemctl("restart", "--no-block", "argos.service")
            return
        if not (on(cfg, "acme") and s.acme_domain):
            self.acme_for = self.acme_error = None
            return
        if not self._is_active():                # the challenge arrives at the active one; the other asks when it takes over
            return
        if self.acme_for != (s.acme_domain, s.acme_email):
            self.acme_for, self.acme_at = (s.acme_domain, s.acme_email), 0.0
        if now < self.acme_at:
            return
        self.acme_at = now + ACME_RETRY_S
        r = run("certbot", "certonly", "--standalone", "--non-interactive", "--agree-tos", "--preferred-challenges", "http",
                "--cert-name", "argos", "--renew-with-new-domains", "--keep-until-expiring", "--config-dir", ACME, "--work-dir", ACME / "work",
                "--logs-dir", ACME / "logs", "-d", s.acme_domain,
                *(["-m", s.acme_email] if s.acme_email else ["--register-unsafely-without-email"]), timeout=300)
        if r.returncode:
            detail = re.findall(r"^\s*Detail: (.+)", r.stdout + r.stderr, re.M)
            self.acme_error = f"O Let's Encrypt não emitiu o certificado de {s.acme_domain}" + (f": {detail[0][:200]}" if detail else "")
            self.ctx.store.event("error", "certificado", self.acme_error)
            return
        self.acme_error = None
        self.acme_at = now + ACME_CHECK_S
        self._install_certificate(s.acme_domain)

    def _install_certificate(self, domain):
        live = ACME / "live" / "argos"
        self._use_certificate((live / "fullchain.pem").read_bytes(), (live / "privkey.pem").read_bytes(), f"o certificado de {domain}")

    def _use_certificate(self, crt, key, what, own=False):
        if crt == (ETC / "tls.crt").read_bytes() and key == (ETC / "tls.key").read_bytes():
            return
        if PENDING.exists():                     # restarting now would get in the way of who is confirming a change
            self.acme_at = time.monotonic() + 120
            return
        with tempfile.TemporaryDirectory() as d:     # the panel would not start with a pair that OpenSSL refuses
            for name, data in ("crt", crt), ("key", key):
                put(Path(d) / name, data, 0o600)
            ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(Path(d) / "crt", Path(d) / "key")
        OWN.touch() if own else OWN.unlink(missing_ok=True)
        put(ETC / "tls.key", key, 0o600)
        put(ETC / "tls.crt", crt, 0o600)
        self.ctx.store.event("info", "certificado", f"O painel passa a usar {what}")
        systemctl("restart", "--no-block", "argos.service")      # the web server reads it only when it starts

    # ---------- once a day ----------
    def _daily(self):
        cfg = self.ctx.get_config()
        s, now = cfg.services, datetime.now(notify.zone(cfg))
        today = f"{now:%Y-%m-%d}"
        error = None
        if s.auto_backup and s.auto_backup_passphrase:
            try:
                self._backup(s, today)
            except (OSError, ValueError) as e:
                error = str(e)
                if error != self.backup_error:
                    self.ctx.store.event("error", "backup", f"A cópia diária falhou: {e}")
        self.backup_error = error
        if (s.notifications.daily_report and self._is_active() and now.hour >= notify.REPORT_HOUR
                and read(SHARED).get("report") != today and notify.channels(s.notifications)):
            self._share(lambda doc: doc.update(report=today))
            self.notifier.say(f"{notify.who(cfg, self.ctx.node)}: resumo do dia", notify.report(cfg, self.ctx))

    def _backup(self, s, today):
        """The same file as a manual backup, so it opens on any machine that has the passphrase."""
        from ..auth import seal, unseal
        if PENDING.exists() or list(BACKUPS.glob(f"argos-r*-{today}.argos")):
            return
        doc = read(ETC / "config.json")
        if not doc.get("revision"):
            return
        data = seal({"revision": doc["revision"], "ts": time.time(), "config": doc["config"]}, s.auto_backup_passphrase)
        BACKUPS.mkdir(mode=0o700, parents=True, exist_ok=True)
        path = BACKUPS / f"argos-r{doc['revision']}-{today}.argos"
        put(path, data.encode(), 0o600)
        try:                                         # a copy is only good if it opens, and the old ones go only after that
            good = unseal(path.read_text(), s.auto_backup_passphrase)["config"] == doc["config"]
        except (OSError, ValueError):
            good = False
        if not good:
            path.unlink(missing_ok=True)
            raise ValueError("o arquivo gravado não abriu na conferência")
        for old in self.backups()[s.auto_backup_keep:]:
            (BACKUPS / old["name"]).unlink(missing_ok=True)

    @staticmethod
    def backups():
        """Newest first."""
        found = [(m[1], p) for p in BACKUPS.glob("argos-r*.argos") if (m := re.fullmatch(r"argos-r\d+-([\d-]{10})\.argos", p.name))]
        return [{"name": p.name, "date": day, "bytes": p.stat().st_size} for day, p in sorted(found, reverse=True)]

    # ---------- life ----------
    async def _forever(self, step, pause):
        failing = None
        while True:
            try:
                await asyncio.to_thread(step)
                failing = None
            except Exception as e:
                if str(e) != failing:            # once, not every round
                    failing = str(e)
                    log.exception("%s", step.__name__)
                    self.ctx.store.event("error", "services", f"Falha nos serviços: {e}")
            await asyncio.sleep(pause)

    async def run(self, ctx):
        self.ctx = ctx
        self._forget()
        self.notifier = notify.Notifier(ctx)
        try:
            await asyncio.gather(*(self._forever(step, pause) for step, pause in (
                (self._watch, 10), (self._ddns, 5), (self._watch_ups, 10), (self._certificate, 30), (self._daily, 60),
                (self.notifier.tick, 2))))
        finally:
            self.notifier.stop()

    def status(self):
        cfg = self.cfg
        if cfg is None or self.ctx is None:
            return {"units": {}, "clock": None, "ddns": [], "balancers": {}, "ups": None, "warnings": []}
        s, ups = cfg.services, self.ups
        shared = read(SHARED).get("ddns") or {}
        names = [{"id": d.id, "hostname": d.hostname, "address": (shared.get(d.id) or {}).get("address"),
                  "updated": (shared.get(d.id) or {}).get("at"), "error": (self.tries.get(d.id) or {}).get("error")}
                 for d in s.ddns if d.enabled]
        warn = [f"O serviço {u.removesuffix('.service')} falhou" for u in self.stuck]
        warn += [f"DDNS {n['hostname']}: {n['error']}" for n in names if n["error"]]
        warn += [f"O balanceador aguarda a interface {d}" for d in self.missing]
        warn += [f"Balanceador {b}: nenhum servidor responde" for b, up in self.pools.items() if not any(up.values())]
        if self.clock and not self.clock["synced"] and time.clock_gettime(time.CLOCK_BOOTTIME) > CLOCK_GRACE_S:
            warn.append("O relógio não está sincronizado: confira a internet e os servidores de hora")
        if ups and not ups["connected"]:
            warn.append("O nobreak não responde")
        elif ups and ups["on_battery"]:
            warn.append("O firewall está na bateria do nobreak")
        elif ups and ups["replace"]:
            warn.append("A bateria do nobreak precisa ser trocada")
        if self.acme_error:
            warn.append(self.acme_error)
        if s.panel_certificate:
            days = (x509.load_pem_x509_certificates(s.panel_certificate.encode())[0].not_valid_after_utc - datetime.now(timezone.utc)).days
            if days < 30:
                warn.append("O certificado do painel venceu" if days < 0 else f"O certificado do painel vence em {days} dia(s): envie o novo em Serviços")
        if s.auto_backup and not s.auto_backup_passphrase:
            warn.append("A cópia diária da configuração está parada: defina a senha dela em Serviços")
        if self.backup_error:
            warn.append(f"A cópia diária falhou: {self.backup_error}")
        if self.notifier and self.notifier.error:
            warn.append(f"Avisos não estão sendo entregues: {self.notifier.error}")
        return {"units": self.units, "clock": self.clock, "ddns": names, "balancers": self.pools, "ups": ups, "warnings": warn}

    # ---------- API, under /api/services ----------
    def router(self, engine, ctx):
        from fastapi import APIRouter, Depends, HTTPException, Request
        from fastapi.responses import FileResponse
        from ..auth import require_admin
        api = APIRouter()

        def audit(request, text):
            ctx.store.event("info", "audit", f"{request.scope['argos_user'][0]} {text}")

        @api.get("/status")
        def _status():
            return self.status()

        @api.post("/notifications/test")
        def _test(request: Request):
            if not self.notifier:
                raise HTTPException(503, "o ARGOS ainda está iniciando")
            audit(request, "pediu um aviso de teste")
            try:
                self.notifier.test()
            except OSError as e:
                raise HTTPException(502, str(e)) from None
            return {"ok": True}

        @api.post("/ddns/{id}/update")
        def _update(id: str, request: Request):
            cfg = ctx.get_config()
            d = next((d for d in cfg.services.ddns if d.id == id and d.enabled), None)
            if not d:
                raise HTTPException(404, "este nome não existe na configuração em vigor")
            if not self.ctx or not self._is_active():
                raise HTTPException(409, "só o firewall principal atualiza o DDNS")
            audit(request, f"pediu a atualização do DDNS {d.hostname}")
            error = self._ddns_one(cfg, d, now=True)
            if error:
                raise HTTPException(502, error)
            return {"ok": True}

        @api.get("/neighbors")
        def _neighbors():
            """What lldpd heard on each cable, in its own JSON."""
            if self.units.get("argos-lldpd.service") != "active":
                return {}
            try:
                return json.loads(run("lldpcli", "-f", "json0", "show", "neighbors").stdout or "{}")
            except ValueError:
                raise HTTPException(502, "o serviço de vizinhos não respondeu") from None

        @api.get("/backups")
        def _backups():
            return self.backups()

        @api.get("/backups/{name}", dependencies=[Depends(require_admin)])
        def _download(name: str, request: Request):
            if name not in {b["name"] for b in self.backups()}:
                raise HTTPException(404, "cópia não encontrada")
            audit(request, f"baixou a cópia {name}")
            return FileResponse(BACKUPS / name, media_type="application/octet-stream", filename=name)

        return api


module = Services()
