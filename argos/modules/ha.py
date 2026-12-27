"""High availability: virtual IPs (keepalived), mirrored connections (conntrackd), roles.

One VRRP instance, spoken on the first LAN, carries every virtual IP, WAN ones included: they
move together, no VRRP goes to the providers, and cutting the sync cable changes no role.
A second instance on the sync link would not help: in a keepalived sync group the first
silent member takes the whole group to MASTER.
"""
import asyncio
import os
import re
import subprocess
import time
from pathlib import Path
from typing import Any, Dict, List

from .. import sync
from ..contracts import RENDERED, RUN, Context, File
from ..model import Config, Interface
from ..sync import RELEASED

KEEPALIVED, CONNTRACKD = RENDERED / "keepalived.conf", RENDERED / "conntrackd.conf"
NOTIFY = RENDERED / "ha-notify.sh"
STATE = RUN / "ha.state"            # written by NOTIFY: MASTER, BACKUP or FAULT
NET = Path("/sys/class/net")
YIELD = RUN / "ha.yield"            # 1: keepalived gives the addresses up; watched by keepalived
BOTH = "Os dois firewalls estão no comando ao mesmo tempo. Confira o switch e os cabos da rede local."
# Where each node announces from. Not its address on the network: that one changes, and until the change is confirmed the
# other node would not know the new one, refuse the announcements and take the addresses too.
VOICE = {"a": "169.254.97.2", "b": "169.254.97.3"}
PREEMPT_DELAY = 30                  # a returning node first copies connections and configuration

# Runs without the daemon, so a takeover never depends on it.
SCRIPT = f"""#!/bin/sh
# keepalived calls: INSTANCE <name> <state> <priority>
# A reload of keepalived ends the scripts still running and may not call them again: the state would stay the old one.
trap '' TERM
exec 9>{RUN}/ha.lock
flock 9
# Two calls in a row may get the lock in the wrong order: one that began before the last to run has nothing to say.
me=$(($(cut -d' ' -f22 /proc/$$/stat) * 4194304 + $$))    # when it began, then the process number
[ "$me" -gt "$(cat {RUN}/ha.last 2>/dev/null || echo 0)" ] || exit 0
echo "$me" >{RUN}/ha.last
ct() {{ # at boot conntrackd may still be opening its socket
    [ -e {CONNTRACKD} ] || return 0
    for try in 1 2 3 4 5; do conntrackd -C {CONNTRACKD} "$1" && return 0; sleep 0.2; done
}}
case "$3" in
MASTER) ct -c; state=MASTER ;;
FAULT) ct -t; state=FAULT ;;
*) ct -t; ct -n; state=BACKUP ;;
esac
echo "$state" >{STATE}.new && mv {STATE}.new {STATE}
# After the commit: start clean caches from the kernel table and send them to the peer.
if [ "$state" = MASTER ]; then ct -f; ct -R; ct -B; fi
"""


def _beats(cfg: Config) -> List[Interface]:
    """LANs a serving node must have: losing one is a fault. The nodes hear each other on the first."""
    lans = cfg.by_role("lan")
    return ([i for i in lans if cfg.vips_on(i.id)] or lans
            or [i for i in cfg.interfaces if i.enabled and cfg.vips_on(i.id)])


def _keepalived(cfg: Config, node: str) -> str:
    ha, me = cfg.ha, cfg.ha.nodes[node]
    beats = _beats(cfg)
    vrid = next((v.vrid for v in cfg.vips_on(beats[0].id)), 51)
    # no_track: on its own keepalived stops serving when any card with a virtual address loses its cable. With the modem
    # off, both nodes would stop and the other link would be of no use. Only the LANs below decide.
    vips = [f"        {v.address} dev {i.device} no_track" for i in cfg.interfaces if i.enabled for v in cfg.vips_on(i.id)]
    out = [
        "global_defs {", f"    router_id {me.name}", "    enable_script_security", "    script_user root",
        "    vrrp_version 3", "    vrrp_garp_master_refresh 60", "}",
        # The kernel drops a source it has no route to, and with every link down there is no default route.
        "static_routes {", "    169.254.97.2/31 dev lo", "}",
        "track_file argos_yield {", f'    file "{YIELD}"', "    weight 0", "    init_file 0", "}",
        "vrrp_instance argos {", "    state BACKUP", f"    interface {beats[0].device}", f"    mcast_src_ip {VOICE[node]}",
        f"    virtual_router_id {vrid}", f"    priority {me.priority}", f"    advert_int {ha.advert_int_s:g}",
        f"    preempt_delay {PREEMPT_DELAY}" if ha.preempt else "    nopreempt",
        # keepalived requires an address here and drops adverts whose list differs from its own.
        # A constant one on loopback, with the real ones "excluded", keeps nodes one revision apart in agreement.
        "    virtual_ipaddress {", "        169.254.97.1/32 dev lo", "    }",
    ]
    if vips:
        out += ["    virtual_ipaddress_excluded {", *vips, "    }"]
    if beats[1:]:
        out += ["    track_interface {", *[f"        {i.device}" for i in beats[1:]], "    }"]
    out += ["    track_file {", "        argos_yield", "    }", f'    notify "{NOTIFY}"', "}"]
    return "\n".join(out) + "\n"


def _type(device: Path) -> str:
    try:
        return (device / "type").read_text().strip()
    except OSError:                                  # it went away meanwhile
        return ""


def ports_down(cfg: Config) -> int:
    """Extra networks served here whose card has no cable. LANs are keepalived's, and links have their own failover."""
    def dead(dev: str) -> bool:
        try:
            return Path(f"/sys/class/net/{dev}/carrier").read_text().strip() != "1"
        except OSError:                              # no such card, or it is down
            return True
    lans = {i.id for i in _beats(cfg)}
    return sum(dead(i.device) for i in cfg.interfaces
               if i.enabled and i.role != "wan" and i.id not in lans and cfg.vips_on(i.id))


def _conntrackd(cfg: Config, node: str) -> str:
    ha = cfg.ha
    mine, peer = ha.nodes[node].sync_address, ha.nodes[sync.other(node)].sync_address
    dev = cfg.iface(ha.sync_interface).device if ha.sync_interface else _beats(cfg)[0].device
    fam = "IPv6" if ":" in mine else "IPv4"
    # Connections of the firewalls themselves die with the node; only forwarded ones are mirrored.
    own = {"127.0.0.1", "::1", mine, peer, *(v.address.split("/")[0] for v in ha.virtual_ips)}
    own |= {a.split("/")[0] for i in cfg.interfaces for lst in i.addresses.values() for a in lst}
    ignore = [f"            IPv{6 if ':' in a else 4}_address {a}" for a in sorted(own)]
    return "\n".join([
        "Sync {", "    Mode FTFW {", "        StartupResync yes", "    }", "    UDP {",
        f"        {fam}_address {mine}", f"        {fam}_Destination_Address {peer}",
        "        Port 3780", f"        Interface {dev}",
        "        SndSocketBuffer 4194304", "        RcvSocketBuffer 4194304", "        Checksum on", "    }", "}",
        "General {", "    HashSize 32768", "    HashLimit 524288", "    Syslog on",
        f"    LockFile {RUN}/conntrackd.lock", "    UNIX {", f"        Path {RUN}/conntrackd.ctl", "    }",
        "    NetlinkBufferSize 2097152", "    NetlinkBufferSizeMaxGrowth 16777216",
        "    Filter From Userspace {", "        Protocol Accept {", "            TCP", "            UDP", "        }",
        "        Address Ignore {", *ignore, "        }", "    }", "}",
    ]) + "\n"


def _put(path: Path, text: str) -> None:
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(text)
    os.replace(tmp, path)


def _run(*cmd: str) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, timeout=40)


def _ctl(*args: str) -> None:
    r = _run("systemctl", *args)
    if r.returncode:
        raise RuntimeError(f"systemctl {' '.join(args)}: {r.stderr.strip()[-400:]}")


def should_yield(cfg: Config, released: bool, gateways: dict, peer: dict, dead_ports: int = 0) -> bool:
    """Give the addresses up only to a peer that can really take them, or nobody would serve."""
    if not peer.get("reachable") or peer.get("role") == "fault":
        return False
    if peer.get("yielding"):
        return False
    lost = bool(gateways) and all(g.get("dead") for g in gateways.values())
    if peer.get("ports_down") is not None and dead_ports > peer["ports_down"]:
        return True
    return released or (cfg.ha.failover_on_wan_loss and lost and bool(peer.get("wan_up")))


class Ha:
    name = "ha"

    def __init__(self) -> None:
        self._ctx: Any = None
        self._both = 0                               # half seconds with two masters
        self._cable = 0                              # half seconds with an extra network without cable

    def render(self, cfg: Config, node: str) -> List[File]:
        if not cfg.ha.enabled:
            return []
        files = [File(str(KEEPALIVED), _keepalived(cfg, node)), File(str(NOTIFY), SCRIPT, 0o750)]
        if cfg.ha.sync_states:
            files.append(File(str(CONNTRACKD), _conntrackd(cfg, node)))
        return files

    def check(self, staged: Dict[str, Path]) -> List[str]:
        conf = staged.get(str(KEEPALIVED))
        if not conf:
            return []
        # keepalived refuses a device that is not there, and a VLAN, bridge or bond of this very change is made only
        # after the check: a card that exists (type 1, Ethernet) stands in. One that is really missing is still refused.
        text, card = Path(conf).read_text(), next((p.name for p in sorted(NET.iterdir()) if _type(p) == "1"), "lo")
        for f in Path(conf).parent.rglob("*.netdev"):        # network's files, staged beside this one
            name = re.search(r"^Name=(\S+)$", f.read_text(), re.M)
            if name and not (NET / name[1]).exists():
                text = re.sub(rf"^ *{re.escape(name[1])}\n", "", text, flags=re.M)       # in the list of tracked cards
                text = re.sub(rf"(?<=\s){re.escape(name[1])}(?=\s)", card, text)
        trial = Path(conf).with_name("keepalived-check.conf")
        trial.write_text(text)
        r = _run("keepalived", "-t", "-l", "-f", str(trial))
        return [f"keepalived: {(r.stderr or r.stdout).strip()[-800:]}"] if r.returncode else []

    def unload(self) -> None:
        """Leave nothing running. keepalived takes the virtual IPs off when it stops."""
        _ctl("stop", "argos-keepalived", "argos-conntrackd")
        for f in (STATE, YIELD, RELEASED):
            f.unlink(missing_ok=True)

    def apply(self, cfg: Config, node: str, changed: List[str]) -> None:
        if not cfg.ha.enabled:
            self.unload()
            # A shared address that became this firewall's own was put there by network and taken off by keepalived just now.
            for i in cfg.interfaces:
                for a in i.addresses.get(node, []) if i.enabled and i.mode == "static" else []:
                    _run("ip", "addr", "replace", a, "dev", i.device)
            return
        RUN.mkdir(parents=True, exist_ok=True)
        if not cfg.ha.sync_states:
            _ctl("stop", "argos-conntrackd")
        if not YIELD.exists():
            _put(YIELD, "0\n")
        if cfg.ha.sync_states:
            if str(CONNTRACKD) in changed:
                _ctl("restart", "argos-conntrackd")
                for _ in range(10):                  # ask the peer for its connections again, once it listens
                    if not _run("conntrackd", "-C", str(CONNTRACKD), "-n").returncode:
                        break
                    time.sleep(0.2)
            else:
                _ctl("start", "argos-conntrackd")
        # a reload keeps the role; it also starts a stopped unit
        _ctl("reload-or-restart" if str(KEEPALIVED) in changed else "start", "argos-keepalived")

    # ---------- live state ----------
    def _role(self, cfg: Config) -> str:
        if not cfg.ha.enabled:
            return "standalone"
        try:
            word = STATE.read_text().strip().lower()
        except OSError:
            return "backup"
        if word == "fault" and self._yielding():
            return "backup"                          # stepped aside on purpose, not broken
        return word if word in ("master", "backup", "fault") else "backup"

    @staticmethod
    def _yielding() -> bool:
        try:
            return YIELD.read_text().strip() == "1"
        except OSError:
            return False

    def _watch(self, ctx: Context) -> None:
        cfg, st = ctx.get_config(), ctx.state
        role, old = self._role(cfg), st.get("ha_role")
        if role != old:
            st["ha_role"] = role
            if old is not None or role == "fault":
                text = {"master": "Este firewall assumiu os IPs virtuais.", "backup": "Este firewall passou para reserva.",
                        "fault": "Este firewall saiu de serviço por falha na rede local.",
                        "standalone": "Alta disponibilidade desativada."}[role]
                ctx.store.event("error" if role == "fault" else "warn", "ha", text, {"from": old, "to": role})
        if cfg.ha.enabled and RUN.is_dir():
            peer = st.get("peer") or {}
            if peer.get("released") and role != "master":
                RELEASED.unlink(missing_ok=True)     # the newest switchover wins
            st["ports_down"] = ports_down(cfg)
            # Five seconds: when a switch goes off for both nodes, each has to hear it from the other first.
            self._cable = self._cable + 1 if st["ports_down"] else 0
            want = should_yield(cfg, RELEASED.exists(), st.get("gateways") or {}, peer, st["ports_down"] if self._cable > 10 else 0)
            if want != self._yielding():
                _put(YIELD, f"{int(want)}\n")
                ctx.store.event("warn", "ha", "Cedendo os IPs virtuais ao outro firewall." if want
                                else "Este firewall voltou a disputar os IPs virtuais.")
        st["ha_yielding"] = self._yielding()
        # shortcut: a LAN split with both cables up is only reported; deciding which half is right needs a third witness.
        # Ten seconds, so the moment of a normal switchover does not count.
        both = role == "master" and (st.get("peer") or {}).get("role") == "master"
        self._both = self._both + 1 if both else 0
        if self._both == 20:
            ctx.store.event("critical", "ha", BOTH)

    async def _forever(self, ctx: Context, step, pause: float) -> None:
        last = None
        while True:
            try:
                await step()
                last = None
            except Exception as e:                   # the loop must outlive any single failure
                if str(e) != last:
                    last = str(e)
                    ctx.store.event("error", "ha", f"Falha na alta disponibilidade: {last}")
            await asyncio.sleep(pause)

    async def run(self, ctx: Context) -> None:
        self._ctx = ctx

        async def watch():
            self._watch(ctx)

        async def peer():
            p = sync.peer
            if not p:                                # not mounted yet
                return await asyncio.sleep(1)
            await asyncio.to_thread(p.wake.wait, 2)
            p.wake.clear()
            await asyncio.to_thread(p.tick)
        await asyncio.gather(self._forever(ctx, watch, 0.5), self._forever(ctx, peer, 0))

    def status(self) -> Dict[str, Any]:
        st = self._ctx.state if self._ctx else {}
        peer = st.get("peer") or {}
        return {"role": st.get("ha_role", "standalone"), "peer": st.get("peer"),
                "warnings": ([peer["error"]] if peer.get("error") else []) + ([BOTH] if self._both >= 20 else []),
                "released": RELEASED.exists(), "yielding": st.get("ha_yielding", False)}


module = Ha()
