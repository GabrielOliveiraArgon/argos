"""Firewall log: nftables -> NFLOG group 5 -> ulogd2 -> a pipe in /run/argos -> Store and remote syslog.

A pipe, not a file: if this daemon stops, the log lines are lost but /run never fills up.
ulogd numbers every packet, so lines lost on the way are noticed and reported.
"""
import asyncio
import csv
import fcntl
import io
import json
import os
import re
import socket
import stat
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Annotated, Any, Dict, Iterator, List, Literal, Optional
from zoneinfo import ZoneInfo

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
PROTO = {"1": "icmp", "2": "igmp", "6": "tcp", "17": "udp", "47": "gre", "50": "esp", "51": "ah", "58": "icmpv6", "89": "ospf", "112": "vrrp", "132": "sctp"}
SEVERITY = {"critical": 2, "error": 3, "warn": 4, "info": 6}
GAP_EVENT_S = 60
EXPORT_ROWS, EXPORT_PAGE = 200_000, 1000
EXPORT = {                                            # column -> heading, in the order of the file
    "events": {"ts": "Data e hora", "level": "Nível", "source": "Parte", "message": "Acontecimento", "data": "Detalhes"},
    "dns": {"ts": "Data e hora", "status": "Resultado", "name": "Site", "client": "Computador", "qtype": "Tipo",
            "reason": "Motivo", "policy": "Política", "ms": "Tempo (ms)"},
    "fw": {"ts": "Data e hora", "action": "Resultado", "rule": "Regra", "proto": "Protocolo", "src": "Origem", "sport": "Porta de origem",
           "dst": "Destino", "dport": "Porta de destino", "iface_in": "Entrou por", "iface_out": "Saiu por", "length": "Tamanho"}}
WORDS = {"level": {"info": "Informação", "warn": "Atenção", "error": "Erro", "critical": "Crítico"},
         "status": {"allowed": "Liberado", "cached": "Da memória", "blocked": "Bloqueado", "error": "Erro"},
         "action": {"allow": "Permitido", "drop": "Bloqueado", "reject": "Recusado"}}
KIND_NAMES = {"events": "acontecimentos", "dns": "sites consultados", "fw": "firewall"}


def _int(v):
    return int(v) if v and v.isdigit() else None


def parse(line: str, ts: float):
    """One GPRINT line ("key=value,key=value...") -> (sequence number, row), or None if it is not ours."""
    f = dict(kv.split("=", 1) for kv in line.split(",") if "=" in kv)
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


def export_csv(store, kind: str, filters: Dict[str, Any], tz: ZoneInfo, hide_client: bool) -> Iterator[bytes]:
    """The log as a spreadsheet, a page at a time: no long read holds the database while a slow browser downloads."""
    cols = {c: title for c, title in EXPORT[kind].items() if not (hide_client and c == "client")}

    def cell(col, v):
        if v is None:
            return ""
        if col == "ts":
            return datetime.fromtimestamp(v, tz).strftime("%d/%m/%Y %H:%M:%S")
        if col == "data":
            v = json.dumps(v, ensure_ascii=False)
        elif isinstance(v, float):
            return str(round(v, 1)).replace(".", ",")   # Brazilian Excel reads 1.5 as a date
        v = str(WORDS.get(col, {}).get(v, v))
        return "'" + v if v[:1] in ("=", "+", "-", "@", "\t", "\r") else v   # spreadsheets run these as formulas

    out = io.StringIO()
    write = csv.writer(out, delimiter=";").writerow
    out.write("\ufeff")                               # without it Excel breaks the accents
    write(cols.values())
    left, before = EXPORT_ROWS, None
    while True:
        rows = getattr(store, kind)(**filters, before=before, limit=EXPORT_PAGE)
        for r in rows[:left]:
            write([cell(c, r[c]) for c in cols])
        if len(rows) > left:
            write([f"Arquivo cortado em {EXPORT_ROWS} linhas. Escolha um período menor para ver o restante."])
        yield out.getvalue().encode()
        out.seek(0)
        out.truncate()
        if len(rows) < EXPORT_PAGE or len(rows) > left:
            return
        left -= len(rows)
        before = rows[-1]["id"]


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

    def unload(self) -> None:
        """Undo apply() when a first installation fails half way."""
        subprocess.run(["systemctl", "stop", UNIT], timeout=30)

    def status(self) -> Dict[str, Any]:
        r = self._reader
        if self._warnings and subprocess.run(["systemctl", "is-active", "-q", UNIT], timeout=10).returncode == 0:
            self._warnings = []                       # somebody started it by hand
        return {"fw_lines": r.lines if r else 0, "fw_lost": r.lost if r else 0, "warnings": self._warnings}

    def router(self, engine, ctx: Context):
        from fastapi import APIRouter, HTTPException, Query, Request
        from fastapi.responses import StreamingResponse
        from .api import NO_CLIENTS
        from .auth import require_user
        r = APIRouter()
        # Annotated, because FastAPI gives a Query object shared as a default the name of the first parameter only.
        Text = Annotated[Optional[str], Query(max_length=253)]
        Moment = Annotated[Optional[float], Query(ge=0, le=1e11)]                 # also refuses NaN

        @r.get("/{kind}/export")
        def export(request: Request, kind: Literal["events", "dns", "fw"], q: Text = None, status: Text = None,
                   client: Text = None, rule: Text = None, since: Moment = None, until: Moment = None):
            user = require_user(request)
            # The same refusals as GET /api/logs/{kind}, in api.py.
            hide = kind == "dns" and not request.app.state.auth.sees_clients(request.scope["argos_token"])
            if hide and client:
                raise HTTPException(403, NO_CLIENTS)
            if hide and q and re.fullmatch(r"[0-9a-fA-F.:]+", q):
                raise HTTPException(422, "digite um pedaço maior do nome do site: esta busca também serviria para um endereço")
            given = {"q": q, "status": status, "client": client, "rule": rule, "since": since, "until": until}
            filters = {k: v for k, v in given.items() if v is not None}
            tz = ZoneInfo(ctx.get_config().system.timezone)
            ctx.store.event("info", "audit", f"{user} exportou os registros: {KIND_NAMES[kind]}", {"user": user, "kind": kind, **filters})
            name = f"argos-{kind}-{datetime.now(tz):%Y-%m-%d}.csv"
            return StreamingResponse(export_csv(ctx.store, kind, filters, tz, hide), media_type="text/csv; charset=utf-8",
                                     headers={"content-disposition": f'attachment; filename="{name}"'})
        return r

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
