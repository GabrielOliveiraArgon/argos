"""Firewall log: nftables -> NFLOG group 5 -> ulogd2 -> a pipe in /run/argos -> Store and remote syslog.

A pipe, not a file: if this daemon stops, the log lines are lost but /run never fills up.
ulogd numbers every packet, so lines lost on the way are noticed and reported.
"""
import asyncio
import fcntl
import os
import re
import socket
import stat
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

from .contracts import RENDERED, RUN, Config, Context, File

GROUP = 5
PIPE = RUN / "fw.pipe"
CONF = RENDERED / "ulogd.conf"
UNIT = "argos-ulogd.service"
# Without "plugin=" lines ulogd loads everything from its own directory, whatever the architecture.
ULOGD_CONF = f"""[global]
logfile="syslog"
loglevel=5
stack=fw:NFLOG,base:BASE,ifi:IFINDEX,ip:IP2STR,out:GPRINT

[fw]
group={GROUP}
seq_local=1
netlink_socket_buffer_size=4194304
netlink_socket_buffer_maxsize=16777216
netlink_qthreshold=50
netlink_qtimeout=20

[out]
file="{PIPE}"
sync=1
"""
PREFIX = re.compile(r"argos:([a-z0-9_]{1,40}):(allow|drop|reject)\s*\Z")
# Picks the fields we keep; splitting all 35 of each line costs twice as much.
FIELDS = re.compile(r"(?:^|,)(oob\.(?:prefix|seq\.local|in|out)|ip\.(?:protocol|totlen|[sd]addr\.str)|ip6\.(?:nexthdr|payloadlen)"
                    r"|(?:tcp|udp)\.[sd]port)=([^,]*)")
PROTO = {"1": "icmp", "2": "igmp", "6": "tcp", "17": "udp", "47": "gre", "50": "esp", "58": "icmpv6", "112": "vrrp"}
SEVERITY = {"critical": 2, "error": 3, "warn": 4, "info": 6}
GAP_EVENT_S = 60


def _int(v):
    return int(v) if v and v.isdigit() else None


def parse(line: str, ts: float):
    """One GPRINT line ("key=value,key=value...") -> (sequence number, row), or None if it is not ours."""
    f = dict(FIELDS.findall(line))
    m = PREFIX.match(f.get("oob.prefix", ""))
    if not m or "ip.saddr.str" not in f:
        return None
    proto = f.get("ip.protocol") or f.get("ip6.nexthdr", "")
    l4 = {"6": "tcp", "17": "udp"}.get(proto, "")
    return _int(f.get("oob.seq.local")), {
        "ts": ts, "rule": m[1], "action": m[2], "iface_in": f.get("oob.in", ""), "iface_out": f.get("oob.out", ""),
        "proto": PROTO.get(proto, proto), "src": f["ip.saddr.str"], "sport": _int(f.get(f"{l4}.sport")),
        "dst": f.get("ip.daddr.str", ""), "dport": _int(f.get(f"{l4}.dport")),
        "length": _int(f.get("ip.totlen") or f.get("ip6.payloadlen"))}


def make_pipe() -> bool:
    """True if something else was there: ulogd started first and created a plain file."""
    PIPE.parent.mkdir(parents=True, exist_ok=True)
    replaced = False
    if PIPE.exists():
        if stat.S_ISFIFO(PIPE.stat().st_mode):
            return False
        PIPE.unlink()
        replaced = True
    os.mkfifo(PIPE, 0o600)
    return replaced


class Syslog:
    """RFC 5424 over UDP. Never blocks: what the network does not take is lost, as usual with syslog."""

    def __init__(self, get_config):
        self._get_config = get_config
        self._host = socket.gethostname()
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._sock.setblocking(False)

    def send(self, severity: int, tag: str, ts: float, text: str) -> None:
        target = self._get_config().system.syslog_remote
        if not target:
            return
        host, _, port = target.rpartition(":")
        when = datetime.fromtimestamp(ts, timezone.utc).isoformat(timespec="milliseconds")
        text = " ".join(text.split())                 # one record, one line
        try:                                          # 16 = facility local0
            self._sock.sendto(f"<{16 * 8 + severity}>1 {when} {self._host} argos - {tag} - {text}".encode()[:2000],
                              (host, int(port)))
        except OSError:
            pass

    def on_item(self, kind: str, item: Dict[str, Any]) -> None:
        if kind == "event":
            self.send(SEVERITY[item["level"]], "event", item["ts"], f"{item['source']}: {item['message']}")

    def fw(self, r: Dict[str, Any]) -> None:
        self.send(6 if r["action"] == "allow" else 4, "fw", r["ts"], " ".join(
            f"{k}={r[k]}" for k in r if k != "ts" and r[k] not in (None, "")))

    def close(self):
        self._sock.close()


class Reader:
    """Turns pipe chunks into rows and keeps track of lines that never arrived."""

    def __init__(self, store, syslog):
        self.store, self.syslog = store, syslog
        self.rest = b""
        self.seq = None
        self.lines = self.lost = self._told = 0
        self._told_at = 0.0

    def feed(self, chunk: bytes) -> None:
        *lines, self.rest = (self.rest + chunk).split(b"\n")
        self.rest = self.rest[-65536:]
        now, rows = time.time(), []
        for raw in lines:
            got = parse(raw.decode("ascii", "replace"), now)
            if got is None:
                continue
            seq, row = got
            rows.append(row)
            if seq is not None:
                if self.seq is not None and seq > self.seq + 1:   # lower: ulogd restarted
                    self.lost += seq - self.seq - 1
                self.seq = seq
        if rows:
            self.lines += len(rows)
            self.store.add_fw(rows)
            for r in rows:
                self.syslog.fw(r)
        if self.lost > self._told and now - self._told_at >= GAP_EVENT_S:
            self.store.event("warn", "logs", f"{self.lost - self._told} registros do firewall perdidos por excesso de volume")
            self._told, self._told_at = self.lost, now


class Logs:
    """Also a contracts.Module: it owns ulogd.conf and argos-ulogd."""
    name = "logs"

    def __init__(self):
        self._reader = None
        self._warnings: List[str] = []

    def render(self, cfg: Config, node: str) -> List[File]:
        return [File(str(CONF), ULOGD_CONF)]

    def check(self, staged: Dict[str, Path]) -> List[str]:
        return []                                     # constant content, and ulogd has no check mode

    def apply(self, cfg: Config, node: str, changed: List[str]) -> None:
        # Trouble with the log must not undo a good firewall change: it becomes a warning.
        self._warnings = []
        try:
            stale = make_pipe() or str(CONF) in changed
            subprocess.run(["systemctl", "restart" if stale else "start", UNIT], check=True, timeout=30)
        except (OSError, subprocess.SubprocessError) as e:
            print(f"argos logs: {e!r}", file=sys.stderr)
            self._warnings = ["O registro do firewall não iniciou (argos-ulogd). As regras continuam valendo."]

    def status(self) -> Dict[str, Any]:
        r = self._reader
        return {"fw_lines": r.lines if r else 0, "fw_lost": r.lost if r else 0, "warnings": self._warnings}

    async def run(self, ctx: Context) -> None:
        syslog = Syslog(ctx.get_config)
        stop = ctx.store.subscribe(syslog.on_item)
        self._reader = Reader(ctx.store, syslog)
        try:
            while True:
                try:
                    await self._read(self._reader)
                except Exception as e:
                    print(f"argos logs: {e!r}", file=sys.stderr)
                    await asyncio.sleep(5)
        finally:
            stop()
            syslog.close()

    async def _read(self, reader: Reader) -> None:
        if make_pipe():
            await asyncio.to_thread(subprocess.run, ["systemctl", "try-restart", UNIT], timeout=30)
        # Read-write, so that the pipe never reports end of file when ulogd restarts.
        fd = os.open(PIPE, os.O_RDWR | os.O_NONBLOCK)
        loop = asyncio.get_running_loop()
        failed = loop.create_future()

        def ready():
            try:
                reader.feed(os.read(fd, 65536))
            except BlockingIOError:
                pass
            except Exception as e:
                if not failed.done():
                    failed.set_exception(e)

        try:
            fcntl.fcntl(fd, fcntl.F_SETPIPE_SZ, 1 << 20)
            loop.add_reader(fd, ready)
            await failed
        finally:
            loop.remove_reader(fd)
            os.close(fd)


module = Logs()
run = module.run
