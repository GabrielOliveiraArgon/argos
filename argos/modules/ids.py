"""Intrusion detection and blocking with Suricata 8 (Debian 13).

The kernel hands Suricata the routed packets of the chosen interfaces, after the firewall accepted them and before they
are counted. Both modes use this one path: detecting only alerts, blocking turns the serious rules into "drop". So the
period of detection also shows whether the machine keeps up, and changing the mode needs no restart.

Traffic comes first. No Suricata, or one still loading: the queue is bypassed. Too slow: the kernel lets packets
through (fail-open), but only once the queue is full, which takes minutes in a quiet office. So one that holds packets and
takes none is killed here after a few seconds. Out of memory: Suricata is the first to go
(OOMScoreAdjust in the unit). status() says so each time.

  /etc/argos/rendered/ids/      suricata.yaml and ids.nft, from render()
  /var/lib/argos/ids/<x>.txt    last good copy of each source: "sid severity may_drop rest of the rule"
  /var/lib/argos/ids/argos.rules   what Suricata loads, built from those copies

The rules come from the internet, so they are hostile input: only "alert" and "drop" ever come out of here, and
never a keyword that runs code, touches files or rewrites packets.
"""
import asyncio
import hashlib
import ipaddress
import json
import logging
import os
import re
import socket
import subprocess
import tarfile
import tempfile
import threading
import time
import zlib
from pathlib import Path
from typing import Any, Dict, Iterable, Iterator, List, Tuple

import httpx

from ..contracts import RENDERED, RUN, VAR, Context, File, memory_mb
from ..model import Config, ip

log = logging.getLogger("argos.ids")
YAML = str(RENDERED / "ids" / "suricata.yaml")
NFT = str(RENDERED / "ids" / "ids.nft")
DIR = VAR / "ids"
RULES = "argos.rules"
SOCKET = RUN / "ids.sock"
CLASSES = Path("/etc/suricata/classification.config")    # Debian's
QUEUES = Path("/proc/net/netfilter/nfnetlink_queue")
UNIT = "argos-ids.service"
QUEUE = range(40, 44)                            # one thread each. The same numbers are in the unit
PACKETS = 1024                                   # Suricata asks the kernel for queues of four times this
MB = 1024 * 1024
MAX_DOWNLOAD, MAX_UNPACKED, MAX_RULES = 64 * MB, 400 * MB, 200_000
RETRY_S, FIRST_RETRY_S = 1800, 300               # after a failure, with and without a copy. The source blocks for 30 min who insists
OLD_S = 7 * 86400
MACHINE_MB = 1800                                # 2 GB. With 1 GB the real rules, 550 MB and twice that when they change, froze the firewall
FROZEN_S = 3                                     # holding packets this long without taking any is not slowness
START_S = 300                                    # loading tens of thousands of rules takes a while
REPEAT_S = 600                                   # the same rule, source and outcome go to the log once in this time
MAX_SEEN = 10_000
LOCAL = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7", "fe80::/10"]

OFF = ("bittorrent-dht", "dhcp", "dnp3", "doh2", "enip", "ike", "imap", "krb5", "ldap", "mdns", "modbus", "mqtt", "nfs", "ntp",
       "pgsql", "pop3", "rfb", "sip", "snmp", "telnet", "tftp", "websocket")   # each parser reads hostile input: only what is needed
ON = ("dcerpc", "ftp", "http2", "quic", "rdp", "smb", "smtp", "ssh")
NEVER = {"dataset", "datarep", "filemd5", "filesha1", "filesha256", "filestore", "lua", "luajit", "luaxform", "replace"}
# Use of remote support, file sharing and the like: worth an alert, but it is not an attack and offices depend on it.
ALERT_ONLY = {"policy-violation"}
CLUES = re.compile(r'msg:\s*"ET (?:HUNTING|INFO) ')        # the source files under these names what is only a hint
RULE = re.compile(r"(?:alert|drop|reject|rejectsrc|rejectdst|rejectboth)\s+((\S+)\s.*?\((.*)\))\s*\Z")
CLASS = re.compile(r"config classification:\s*([^,\s]+)\s*,[^,]*,\s*(\d+)\s*\Z")


def ready() -> bool:
    from .. import packages
    return packages.ready("ids")


def run(*args: str, timeout: int = 60) -> subprocess.CompletedProcess:
    return subprocess.run(args, capture_output=True, text=True, timeout=timeout)


def systemctl(verb: str) -> None:
    r = run("systemctl", verb, UNIT)
    if r.returncode:
        raise RuntimeError(f"não foi possível executar {verb} na detecção de invasões: {r.stderr.strip()[-300:]}")


def unit_active() -> bool:
    return run("systemctl", "is-active", "--quiet", UNIT).returncode == 0


def write(path: Path, chunks: Iterable[str]) -> None:
    """Atomic. Readable by all: Suricata has no user of its own to give the file to, and nothing here is secret."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".tmp-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.writelines(chunks)
            f.flush()
            os.fchmod(f.fileno(), 0o644)
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        os.unlink(tmp)
        raise


# ---------- generated files ----------
def devices(cfg: Config) -> List[str]:
    chosen = [cfg.iface(i) for i in cfg.ids.interfaces] if cfg.ids.interfaces else cfg.by_role("wan")
    return sorted({i.l3_device for i in chosen if i and i.enabled})


def in_use(cfg: Config) -> bool:
    return cfg.has("ids") and memory_mb() >= MACHINE_MB and ready() and bool(devices(cfg))


def home(cfg: Config) -> List[str]:
    """What the rules call the inside.
    shortcut: a public IPv6 prefix received from the provider is not included, add it when network shares the prefix."""
    nets = [ipaddress.ip_network(n) for n in LOCAL]
    nets += [ipaddress.ip_interface(a).network for i in cfg.by_role("lan", "opt", "vpn") for l in i.addresses.values() for a in l]
    return [str(n) for v in (4, 6) for n in ipaddress.collapse_addresses(n for n in nets if n.version == v)]


def nft_text(cfg: Config) -> str:
    names = "{ " + ", ".join(f'"{d}"' for d in devices(cfg)) + " }"
    queue = f"queue flags bypass to {QUEUE[0]}-{QUEUE[-1]}"
    # After an accept by Suricata the packet goes on to the next chains (devices, qos). It is never queued twice.
    return f"""# Generated by ARGOS. Changes here are lost.
table inet argos_ids {{ }}
delete table inet argos_ids
table inet argos_ids {{
	chain inspect {{
		type filter hook forward priority filter + 5; policy accept;
		iifname {names} {queue}
		oifname {names} {queue}
	}}
}}
"""


def yaml_text(cfg: Config) -> str:
    servers = "".join(f'    {n}: "$HOME_NET"\n' for n in (
        "HTTP_SERVERS", "SMTP_SERVERS", "SQL_SERVERS", "DNS_SERVERS", "TELNET_SERVERS", "DC_SERVERS", "DNP3_SERVER", "DNP3_CLIENT",
        "MODBUS_CLIENT", "MODBUS_SERVER", "ENIP_CLIENT", "ENIP_SERVER"))
    parsers = "".join(f"    {p}:\n      enabled: {v}\n" for ps, v in ((OFF, '"no"'), (ON, '"yes"')) for p in ps)
    return f"""%YAML 1.1
---
# Generated by ARGOS. Changes here are lost.
vars:
  address-groups:
    HOME_NET: "[{','.join(home(cfg))}]"
    EXTERNAL_NET: "!$HOME_NET"
{servers}    AIM_SERVERS: "$EXTERNAL_NET"
  port-groups:
    HTTP_PORTS: "80"
    SHELLCODE_PORTS: "!80"
    ORACLE_PORTS: "1521"
    SSH_PORTS: "22"
    DNP3_PORTS: "20000"
    MODBUS_PORTS: "502"
    FILE_DATA_PORTS: "[$HTTP_PORTS,110,143]"
    FTP_PORTS: "21"
    GENEVE_PORTS: "6081"
    VXLAN_PORTS: "4789"
    TEREDO_PORTS: "3544"
    SIP_PORTS: "[5060,5061]"

default-rule-path: {DIR}
rule-files:
  - {RULES}
classification-file: {CLASSES}
reference-config-file: /etc/suricata/reference.config
default-log-dir: /run/argos-ids

stats:
  enabled: "no"
outputs:
  - eve-log:
      enabled: "yes"
      filetype: unix_dgram
      filename: {SOCKET}
      types:
        - alert:
            tagged-packets: "no"
logging:
  default-log-level: notice
  outputs:
    - console:
        enabled: "yes"

nfq:
  mode: accept
  fail-open: "yes"
runmode: workers
max-pending-packets: {PACKETS}

# Only a rule may drop. Whatever Suricata cannot follow goes on: lack of memory, a broken stream, or a connection
# that was already open when it started or when this firewall took over from the other one.
exception-policy: ignore
flow:
  memcap: 64mb
  memcap-policy: ignore
defrag:
  memcap: 16mb
  memcap-policy: ignore
stream:
  memcap: 64mb
  memcap-policy: ignore
  inline: auto
  midstream: "yes"
  midstream-policy: ignore
  drop-invalid: "no"
  checksum-validation: "no"
  reassembly:
    memcap: 128mb
    memcap-policy: ignore
    max-regions: 4                 # 16 MB: no single connection may hold more than 1/8 of the memory above
    depth: 1mb

detect:
  profile: medium
  sgh-mpm-caching: "no"
security:
  limit-noproc: "true"
  lua:
    allow-rules: "false"
unix-command:
  enabled: "no"

app-layer:
  error-policy: ignore
  protocols:
{parsers}    tls:
      enabled: "yes"
      detection-ports:
        dp: 443
    http:
      enabled: "yes"
    dns:
      tcp:
        enabled: "yes"
      udp:
        enabled: "yes"
"""


# ---------- rules: untrusted lines in, our own lines out ----------
def parse_classes(lines: Iterable[str]) -> Dict[str, int]:
    return {m[1]: int(m[2]) for m in map(CLASS.match, map(str.strip, lines)) if m}


def parse_rule(line: str, classes: Dict[str, int]) -> Tuple[int, str]:
    """(sid, the line kept on disk), or (0, "") for what is not a rule we take."""
    line = line.strip()
    m = RULE.match(line)
    if not m or not line.isprintable() or m[2].lower() in OFF:
        return 0, ""
    bare = re.sub(r'"(?:\\.|[^"\\])*"', '""', m[3])       # quoted text may hold anything, ";" included
    options: Dict[str, str] = {}
    for part in bare.split(";"):
        name, _, value = part.partition(":")
        options.setdefault(name.strip().lower(), value.strip())
    sid, kind = options.get("sid", ""), options.get("classtype", "")
    if '"' in bare.replace('""', "") or NEVER & set(options) or not re.match(r"[0-9]{1,10}\Z", sid) or not 0 < int(sid) < 1 << 32:
        return 0, ""
    severity = options.get("priority", "")
    severity = int(severity) if re.match(r"[0-9]{1,3}\Z", severity) else classes.get(kind, 3)
    # A rule that only marks a connection for another one says "noalert": as a drop it would cut good traffic in silence.
    may_drop = "noalert" not in bare.lower() and kind not in ALERT_ONLY and not CLUES.search(m[3])
    return int(sid), f"{int(sid)} {severity} {int(may_drop)} {m[1]}\n"


def parse_rules(lines: Iterable[str], classes: Dict[str, int]) -> Iterator[str]:
    n = 0
    for line in lines:
        sid, kept = parse_rule(line, classes)
        if sid:
            n += 1
            if n > MAX_RULES:
                raise ValueError(f"passa do limite de {MAX_RULES} regras")
            yield kept
    if not n:
        raise ValueError("nenhuma regra válida encontrada")


def unpack(f, classes: Dict[str, int]) -> Iterator[str]:
    """Rules of a .tar.gz, or of a plain text file. Nothing is extracted to disk."""
    def text(lines):
        return (b.decode("utf-8", "replace") for b in lines)
    head = f.read(2)
    f.seek(0)
    if head != b"\x1f\x8b":
        yield from parse_rules(text(f), classes)
        return
    try:
        with tarfile.open(fileobj=f, mode="r:gz") as tar:
            members, total = [], 0
            for m in tar:                            # sizes first: a small file can unpack to a huge one
                total += m.size
                if total > MAX_UNPACKED or len(members) > 5000:
                    raise ValueError("o pacote de regras é grande demais")
                if m.isfile():
                    members.append(m)
            for m in members:
                if m.name.rpartition("/")[2] == "classification.config":
                    classes = {**classes, **parse_classes(text(tar.extractfile(m)))}
            yield from parse_rules((l for m in members if m.name.endswith(".rules") for l in text(tar.extractfile(m))), classes)
    except (tarfile.TarError, EOFError, OSError, zlib.error) as e:
        raise ValueError(f"o pacote de regras está danificado ({type(e).__name__})")


def sources(cfg: Config) -> Dict[str, str]:
    """File name -> URL. The URL may hold a token, so it is never shown."""
    return {hashlib.sha256(u.encode()).hexdigest()[:24]: u for u in cfg.ids.rule_urls}


def copy_of(source: str) -> Path:
    return DIR / f"{source}.txt"


BLANK = {"updated": 0, "tried": 0, "error": None}


def load_state() -> Dict[str, Dict[str, Any]]:
    """A damaged file, or a damaged entry in it, counts as absent."""
    try:
        return {k: {**BLANK, **s} for k, s in json.loads((DIR / "state.json").read_text()).items() if isinstance(s, dict)}
    except (OSError, ValueError, AttributeError):
        return {}


def build(cfg: Config) -> Tuple[List[str], int]:
    """The rules for this configuration, and how many of them block."""
    off, seen, out, blocking = set(cfg.ids.disabled_sids), set(), [], 0
    limit = cfg.ids.block_severity if cfg.ids.mode == "block" else 0
    for source in sources(cfg):
        if not copy_of(source).exists():
            continue
        with open(copy_of(source), encoding="utf-8") as f:
            for line in f:
                sid, severity, may_drop, rest = line.split(" ", 3)
                if int(sid) in off or sid in seen:
                    continue
                seen.add(sid)
                drop = may_drop == "1" and int(severity) <= limit
                blocking += drop
                out.append(("drop " if drop else "alert ") + rest)
    return out, blocking


def queues() -> Dict[int, Tuple[int, int]]:
    """Our queues that have a program listening -> (packets waiting, packets taken so far). The only proof that traffic is
    being examined. Columns: queue, listener, waiting, copy mode, copy size, dropped, dropped, last packet's number, 1."""
    try:
        rows = [l.split() for l in QUEUES.read_text().splitlines()]
    except OSError:                                  # not there while the kernel part is not loaded
        return {}
    return {int(r[0]): (int(r[2]), int(r[7]) - int(r[2])) for r in rows if int(r[0]) in QUEUE}


class IdsModule:
    name = "ids"

    def __init__(self) -> None:
        self.lock = threading.Lock()                 # apply() and the background work both load things
        self.stop = threading.Event()
        self.cfg = Config()
        self.on = False
        self.built_from: Any = None
        self.rules = self.blocking = 0
        self.started = float("-inf")                 # monotonic: when Suricata was told to start, until it is seen working
        self.state = "off"                           # off | waiting | starting | on | overloaded | down
        self.asked = False
        self.taken: Dict[int, Tuple[int, int]] = {}  # queue -> (packets taken, seconds without taking any)
        self.alerts: Dict[int, Dict[str, Any]] = {}  # sid -> last alert and count, since the daemon started
        self.seen: Dict[Tuple[int, str, bool], float] = {}

    def render(self, cfg: Config, node: str) -> List[File]:
        if not in_use(cfg):
            return []
        if not cfg.ids.rule_urls or any(not u.lower().startswith("https://") for u in cfg.ids.rule_urls):
            raise ValueError("informe ao menos um endereço de regras, sempre com https://")
        return [File(YAML, yaml_text(cfg), 0o644), File(NFT, nft_text(cfg))]

    def check(self, staged: Dict[str, Path]) -> List[str]:
        errors = []
        if NFT in staged:
            r = run("nft", "-c", "-f", str(staged[NFT]))
            if r.returncode:
                errors.append(f"Regras da detecção de invasões recusadas pelo nftables: {r.stderr.strip()[:300]}")
        if YAML in staged:
            with tempfile.TemporaryDirectory() as tmp:           # one rule: loading them all takes too long and too much memory
                one = Path(tmp) / "one.rules"
                one.write_text('alert ip any any -> any any (msg:"ARGOS"; sid:1; rev:1;)\n')
                r = run("suricata", "-T", "-c", str(staged[YAML]), "-S", str(one), "-l", tmp)
            if r.returncode:
                errors.append(f"Configuração recusada pelo Suricata: {(r.stderr or r.stdout).strip()[-300:]}")
        return errors

    def apply(self, cfg: Config, node: str, changed: List[str]) -> None:
        with self.lock:
            self.cfg, self.on = cfg, in_use(cfg)
            if not self.on:
                self._down()
                return
            self._sync(changed)

    def unload(self) -> None:
        with self.lock:
            self.on = False
            self._down()

    def _down(self) -> None:
        if unit_active():
            systemctl("stop")
        if run("nft", "list", "table", "inet", "argos_ids").returncode == 0:
            r = run("nft", "delete", "table", "inet", "argos_ids")
            if r.returncode:
                raise RuntimeError(f"nftables não removeu as regras da detecção de invasões: {r.stderr.strip()[:300]}")
        self.state, self.built_from, self.rules, self.blocking = "off", None, 0, 0

    def _sync(self, changed: List[str] = ()) -> None:
        """Rules, queue and program follow the configuration and the copies on disk. Cheap when nothing changed."""
        new_rules, c = False, self.cfg.ids
        made_from = (c.mode, c.block_severity, sorted(c.disabled_sids),
                     [(s, copy_of(s).stat().st_mtime_ns if copy_of(s).exists() else 0) for s in sources(self.cfg)])
        if made_from != self.built_from:
            rules, blocking = build(self.cfg)
            if rules:
                text, path = "".join(rules), DIR / RULES
                new_rules = not path.exists() or path.read_text(encoding="utf-8") != text
                if new_rules:
                    write(path, [text])
            self.rules, self.blocking, self.built_from = len(rules), blocking, made_from
        if NFT in changed or run("nft", "list", "table", "inet", "argos_ids").returncode:
            r = run("nft", "-f", NFT)
            if r.returncode:
                raise RuntimeError(f"nftables não carregou as regras da detecção de invasões: {r.stderr.strip()[:300]}")
        if not self.rules:                           # nothing downloaded yet: the queue is bypassed meanwhile
            self.state = "waiting"                   # stopped on purpose, so the next start is not a fall
            if unit_active():
                systemctl("stop")
            return
        if not unit_active():
            verb = "start"
        elif YAML in changed:
            verb = "restart"
        elif new_rules:
            verb = "reload"                          # Suricata builds the new set beside the old one and then swaps
        else:
            return
        if verb != "reload":
            self.started = time.monotonic()
        systemctl(verb)

    # ----- downloads -----
    def _download(self, source: str, url: str) -> None:
        end = time.monotonic() + 300
        headers = {"User-Agent": "argos", "Accept-Encoding": "identity"}
        with tempfile.TemporaryFile() as tmp:
            with httpx.stream("GET", url, headers=headers, timeout=20, follow_redirects=True) as r:
                if r.url.scheme != "https":
                    raise ValueError("o endereço levou a uma página sem https")
                if r.status_code != 200:
                    raise ValueError(f"o servidor respondeu {r.status_code}")
                for chunk in r.iter_raw():
                    tmp.write(chunk)
                    if tmp.tell() > MAX_DOWNLOAD:
                        raise ValueError("o arquivo é grande demais")
                    if time.monotonic() > end or self.stop.is_set():
                        raise ValueError("demorou demais para baixar")
            tmp.seek(0)
            classes = parse_classes(CLASSES.read_text(errors="replace").splitlines()) if CLASSES.exists() else {}
            write(copy_of(source), unpack(tmp, classes))

    def refresh(self, cfg: Config, force: bool = False) -> List[Tuple[str, str]]:
        """Fetch what is due. A failure keeps the last good copy. Returns events to record: [(level, text)]."""
        state, news, used = load_state(), [], sources(cfg)
        before = json.dumps(state)
        for source, url in used.items():
            s = state.setdefault(source, dict(BLANK))
            have, now = copy_of(source).exists(), time.time()
            wait = (RETRY_S if have else FIRST_RETRY_S) if s["error"] else cfg.ids.update_hours * 3600 if have else 0
            # "0 <=": a clock that was ahead must not put off the next download for months.
            if not force and 0 <= now - s["tried"] < wait:
                continue
            s["tried"] = now
            try:
                self._download(source, url)
                s["updated"], s["error"] = now, None
            except (httpx.HTTPError, httpx.InvalidURL, ValueError, OSError) as e:
                why = str(e) if type(e) is ValueError else f"falha ao baixar ({type(e).__name__})"
                if why != s["error"]:
                    news.append(("warn", f"As regras de detecção não foram atualizadas: {why}"))
                s["error"] = why
        for source in set(state) - set(used):
            copy_of(source).unlink(missing_ok=True)
            del state[source]
        if json.dumps(state) != before:
            write(DIR / "state.json", [json.dumps(state)])
        return news

    # ----- background -----
    def _look(self) -> str:
        if not self.on:
            return "off"
        if not self.rules:
            return "waiting"
        now = queues()
        if set(now) == set(QUEUE):
            self.started = float("-inf")             # from now on, an empty queue is a fall and not a start
            return "overloaded" if max(w for w, _ in now.values()) >= 2 * PACKETS else "on"
        return "starting" if time.monotonic() - self.started < START_S else "down"

    def _unfreeze(self) -> bool:
        """Once a second. Killing it lets the traffic pass at once, and systemd starts it again."""
        if not self.on:
            return False
        self.taken = {q: (n, self.taken[q][1] + 1 if waiting and self.taken.get(q, (None,))[0] == n else 0)
                      for q, (waiting, n) in queues().items()}
        if max((s for _, s in self.taken.values()), default=0) < FROZEN_S:
            return False
        self.taken = {}
        run("systemctl", "kill", "--signal=KILL", UNIT)
        return True

    def _pass(self) -> List[Tuple[str, str]]:
        news = []
        if self.on:
            force, self.asked = self.asked, False
            news += self.refresh(self.cfg, force)
            with self.lock:
                if self.on:                          # it may have been turned off during a long download
                    was_up = self.state in ("on", "overloaded")
                    started = self.started
                    self._sync()
                    if was_up:                       # it fell and we started it again: that is still a fall
                        self.started = started
        with self.lock:
            was, self.state = self.state, self._look()
        if self.state != was:
            if self.state == "down":
                news.append(("error", "A detecção de invasões parou. A internet continua funcionando, mas sem esse exame."))
            elif self.state == "overloaded":
                news.append(("warn", "A detecção de invasões não acompanha o tráfego: parte dele passa sem exame."))
            elif self.state == "on" and was in ("down", "overloaded"):
                news.append(("info", "A detecção de invasões voltou a funcionar."))
        return news

    async def run(self, ctx: Context) -> None:
        self.stop.clear()
        loop, said = asyncio.get_running_loop(), ""
        SOCKET.parent.mkdir(parents=True, exist_ok=True)
        SOCKET.unlink(missing_ok=True)
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as s:
            s.setblocking(False)
            s.bind(str(SOCKET))
            SOCKET.chmod(0o666)                      # Suricata's user only exists while it runs. The worst use is a false alert
            loop.add_reader(s, self._receive, s, ctx)
            try:
                while True:
                    try:
                        for level, text in await asyncio.to_thread(self._pass):
                            ctx.store.event(level, "ids", text)
                        said = ""
                    except Exception as e:
                        log.exception("ids")
                        if said != str(e):
                            said = str(e)
                            ctx.store.event("error", "ids", f"Falha na detecção de invasões: {e}")
                    for _ in range(5):
                        await asyncio.sleep(1)
                        if await asyncio.to_thread(self._unfreeze):
                            ctx.store.event("error", "ids", "A detecção de invasões travou e foi reiniciada.")
            finally:
                self.stop.set()                      # ends a download still running in its thread
                loop.remove_reader(s)
                SOCKET.unlink(missing_ok=True)

    def _receive(self, s: socket.socket, ctx: Context) -> None:
        for _ in range(200):                         # then let the rest of the daemon work
            try:
                raw = s.recv(65536)
            except OSError:
                return
            try:
                self.heard(raw, ctx.store)
            except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
                log.debug("alert not understood")

    def heard(self, raw: bytes, store: Any) -> None:
        """One alert. All of them are counted; the log gets each rule and source once in a while."""
        e = json.loads(raw)
        if e["event_type"] != "alert":
            return
        a, now = e["alert"], time.time()
        sid, src, dst, port = int(a["signature_id"]), ip(e["src_ip"]), ip(e["dest_ip"]), int(e.get("dest_port") or 0)
        blocked, severity = a["action"] == "blocked", int(a["severity"])
        text = "".join(c for c in str(a["signature"]) if c.isprintable())[:200]
        if sid not in self.alerts and len(self.alerts) >= MAX_SEEN:
            return
        old = self.alerts.get(sid, {"count": 0, "blocked": 0})
        self.alerts[sid] = {"sid": sid, "signature": text, "severity": severity, "count": old["count"] + 1,
                            "blocked": old["blocked"] + blocked, "last": now, "src": src, "dst": dst, "dport": port}
        if len(self.seen) >= MAX_SEEN:
            self.seen = {k: t for k, t in self.seen.items() if 0 <= now - t < REPEAT_S}
        if 0 <= now - self.seen.get((sid, src, blocked), 0) < REPEAT_S or len(self.seen) >= MAX_SEEN:
            return
        self.seen[sid, src, blocked] = now
        store.event("warn" if blocked or severity == 1 else "info", "ids",
                    f"{'Bloqueado' if blocked else 'Detectado'}: {text}, de {src} para {dst}" + (f" porta {port}" if port else ""),
                    {"sid": sid, "severity": severity, "blocked": blocked, "src": src, "dst": dst, "dport": port})

    def router(self, engine: Any, ctx: Context):
        from fastapi import APIRouter, HTTPException, Request
        r = APIRouter()

        r.get("/status")(self.status)

        @r.get("/alerts")
        def alerts():
            """Per rule, latest first. To stop a false alarm the panel adds the sid to ids.disabled_sids and applies."""
            return sorted(list(self.alerts.values()), key=lambda a: -a["last"])[:500]

        @r.post("/update")
        def update(request: Request):
            if not self.on:
                raise HTTPException(409, "a detecção de invasões está desligada neste firewall")
            tried = max((s["tried"] for s in load_state().values()), default=0)
            if 0 <= time.time() - tried < 3600:      # the source asks for no more than one an hour
                raise HTTPException(409, "as regras foram buscadas há menos de uma hora, tente mais tarde")
            self.asked = True
            ctx.store.event("info", "audit", f"{request.scope['argos_user'][0]} pediu a atualização das regras de detecção de invasões")
            return {}
        return r

    def status(self) -> Dict[str, Any]:
        """state: off, waiting (first download), starting, on, overloaded or down. Only "on" examines everything."""
        cfg, warnings = self.cfg, []
        if not cfg.has("ids"):
            return {"state": "off", "mode": cfg.ids.mode, "rules": 0, "blocking_rules": 0, "updated": None, "error": None, "warnings": []}
        state = load_state()
        used = [state.get(s, {}) for s in sources(cfg)]
        updated = min((s.get("updated") or 0 for s in used), default=0) or None
        error = next((s["error"] for s in used if s.get("error")), None)
        if not self.on:
            warnings.append("A detecção de invasões não está funcionando neste firewall: falta o programa ou uma interface ligada.")
        text = {"waiting": "A detecção de invasões ainda espera o primeiro download das regras: o tráfego passa sem exame.",
                "starting": "A detecção de invasões está iniciando: por alguns minutos o tráfego passa sem exame.",
                "overloaded": "A detecção de invasões não acompanha o tráfego: parte dele passa sem exame.",
                "down": "A detecção de invasões parou: a internet funciona, mas sem esse exame."}.get(self.state)
        if text:
            warnings.append(text)
        if self.on and error:
            warnings.append(f"As regras de detecção de invasões não foram atualizadas: {error}.")
        elif self.on and updated and time.time() - updated > max(OLD_S, 3 * cfg.ids.update_hours * 3600):
            warnings.append("As regras de detecção de invasões estão desatualizadas.")
        if memory_mb() < MACHINE_MB:
            warnings = [f"A detecção de invasões está desligada neste firewall: ela precisa de 2 GB de memória, e ele tem {memory_mb()} MB."]
        return {"state": self.state, "mode": cfg.ids.mode, "rules": self.rules, "blocking_rules": self.blocking,
                "updated": updated, "error": error, "warnings": warnings}


module = IdsModule()
