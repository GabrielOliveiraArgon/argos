"""Address lists the firewall matches on: whole countries and lists fetched from a URL.

Country data: the NRO extended allocation and assignment report, the official joint statistics of the five
regional registries (AFRINIC, APNIC, ARIN, LACNIC, RIPE NCC), published daily by the RIPE NCC. It is public but
states no licence, so every installation fetches it from the source and no copy lives in this repository.
It tells the country an address is REGISTERED in, which is not always where the machine is.

Two layers on disk:
  /var/lib/argos/feeds/<source>.txt    last good copy of each source, one "tag version first last" per line
  /etc/argos/rendered/feeds/<id>.nft   the elements of one alias, included by the firewall's ruleset
Downloads only touch the first. The second is built from it, so changing countries or rolling back needs no internet.

Names (aliases of kind host) are resolved every few minutes. Each node writes what it saw to shared/hosts-<node>.json, which
ha copies to the other one, and both use the two files: they match the same addresses, whatever answer each one got.
"""
import asyncio
import hashlib
import ipaddress
import json
import os
import re
import signal
import subprocess
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Collection, Dict, Iterable, Iterator, List, Set, Tuple

import httpx

from ..contracts import RENDERED, VAR, Context, File
from ..model import Alias, Config
from .firewall import again

DIR = VAR / "feeds"
OUT = RENDERED / "feeds"
SHARED = VAR / "shared"                         # ha copies it to the other node
COUNTRIES = "countries"
COUNTRY_URL = "https://ftp.ripe.net/pub/stats/ripencc/nro-stats/latest/nro-delegated-stats"
MB = 1024 * 1024
MAX_ENTRIES = 300_000                            # per URL and per alias: the kernel keeps them in memory
RETRY_S, FIRST_RETRY_S = 900, 60                 # after a failure: with and without a good copy
UNUSED_S = 7 * 86400                             # a source nobody uses is kept this long, for a rollback
NAME_S, NAME_RETRY_S = 300, 60                   # between lookups of a name: after a good one and after a failed one
NAME_KEEP_S = 3600                               # big sites rotate their addresses: each stays this long after it was last seen
IP = {4: ipaddress.IPv4Address, 6: ipaddress.IPv6Address}
Range = Tuple[int, int]


def _span(net: str) -> Range:
    n = ipaddress.ip_network(net)
    return int(n[0]), int(n[-1])


# Never taken from outside: public lists often carry these, and blocking them would cut the office's own networks.
LOCAL4 = [_span(n) for n in ("0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
                             "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/3")]
GLOBAL6 = _span("2000::/3")


def public(version: int, lo: int, hi: int) -> bool:
    if version == 6:
        return GLOBAL6[0] <= lo <= hi <= GLOBAL6[1]
    return lo <= hi and not any(lo <= b and hi >= a for a, b in LOCAL4)


# ---------- parsers: untrusted lines in, "tag version first last" out ----------
def parse_countries(lines: Iterable[str]) -> Iterator[str]:
    """registry|country|type|start|count, or prefix length for ipv6|date|status|..."""
    want, seen = {}, {"ipv4": 0, "ipv6": 0}
    for line in lines:
        f = line.rstrip("\n").split("|")
        if len(f) < 6 or f[2] not in seen:
            continue
        v = int(f[2][3])
        try:
            if f[5] == "summary":
                want[f[2]] = int(f[4])
                continue
            seen[f[2]] += 1
            if len(f) < 7 or f[6] not in ("allocated", "assigned") or not re.match(r"[A-Z]{2}\Z", f[1]):
                continue
            lo = int(IP[v](f[3]))
            hi = lo + (int(f[4]) if v == 4 else 1 << (128 - int(f[4]))) - 1
        except ValueError:
            raise ValueError("o arquivo de países veio com linhas inválidas")
        if public(v, lo, hi):
            yield f"{f[1]} {v} {lo} {hi}\n"
    if want != seen:                                 # the header announces how many records there are
        raise ValueError("o arquivo de países veio incompleto")


def parse_list(lines: Iterable[str]) -> Iterator[str]:
    """One address, network or first-last range per line; comments and further columns are ignored."""
    n = 0
    for line in lines:
        word = re.split(r"[\s,;#]", line.strip(), maxsplit=1)[0]
        first, _, last = word.partition("-")
        try:
            if last:
                a, b = ipaddress.ip_address(first), ipaddress.ip_address(last)
            else:
                net = ipaddress.ip_network(word, strict=False)
                a, b = net[0], net[-1]
        except ValueError:
            continue
        v, lo, hi = a.version, int(a), int(b)
        # Wider than /8 or /16 is a mistake or an attack, not a list entry.
        if b.version != v or not public(v, lo, hi) or hi - lo >= 1 << (24 if v == 4 else 112):
            continue
        n += 1
        if n > MAX_ENTRIES:
            raise ValueError(f"a lista passa do limite de {MAX_ENTRIES} endereços")
        yield f"- {v} {lo} {hi}\n"
    if not n:
        raise ValueError("nenhum endereço público válido encontrado na lista")


# ---------- sources and their copies ----------
def sources(a: Alias) -> Dict[str, str]:
    """Source name -> URL. The name is a file name; a URL may hold a token, so it is never shown."""
    if a.kind == "country":
        return {COUNTRIES: COUNTRY_URL} if a.values else {}
    if a.kind == "host":
        return {}
    return {hashlib.sha256(u.encode()).hexdigest()[:24]: u for u in a.values}


def fed(cfg: Config) -> List[Alias]:
    return [a for a in cfg.firewall.aliases if a.enabled and a.kind in ("country", "url", "host")]


def is_name(value: str) -> bool:
    try:
        ipaddress.ip_network(value)
        return False
    except ValueError:
        return True


def hostnames(a: Alias) -> List[str]:
    """What has to be resolved. Addresses and networks may be mixed in, and are used as they are."""
    return [v for v in a.values if is_name(v)] if a.kind == "host" else []


def cache(source: str) -> Path:
    return DIR / f"{source}.txt"


def write(path: Path, chunks: Iterable[str], mode: int = 0o640) -> None:
    """Atomic: a power cut or a refused download leaves the previous file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".tmp-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.writelines(chunks)
            f.flush()
            os.fchmod(f.fileno(), mode)
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        os.unlink(tmp)
        raise


BLANK = {"updated": 0, "tried": 0, "used": 0, "error": None, "etag": ""}


def load_state() -> Dict[str, Dict[str, Any]]:
    """A damaged file, or a damaged entry in it, counts as absent."""
    try:
        return {k: {**BLANK, **s} for k, s in json.loads((DIR / "state.json").read_text()).items() if isinstance(s, dict)}
    except (OSError, ValueError, AttributeError):
        return {}


# ---------- names ----------
def usable(address: str) -> bool:
    """A blocked name may answer 0.0.0.0. Private addresses are fine: a name may be of a server in the office."""
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    return not (ip.is_unspecified or ip.is_loopback or ip.is_multicast or ip.is_link_local or ip.is_reserved)


def lookup(name: str, own: bool) -> List[str]:
    """Its A and AAAA, from ARGOS's own resolver or from the system's. Empty if it does not resolve."""
    ask = ["dig", "-r", *(["@127.0.0.1"] if own else []), "+time=3", "+tries=1", "+noall", "+answer"]
    try:
        r = subprocess.run(ask + ["-q", name, "-t", "A", "-q", name, "-t", "AAAA"], capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return []
    rows = [line.split() for line in r.stdout.splitlines()]
    return [w[4] for w in rows if len(w) == 5 and w[3] in ("A", "AAAA") and usable(w[4])]


def recent(seen: Dict[str, float]) -> Dict[str, float]:
    """Counted from the last good answer and not from now: a name that stops resolving keeps its last addresses."""
    newest = max(seen.values(), default=0)
    return {a: t for a, t in seen.items() if t >= newest - NAME_KEEP_S}


def names_file(node: str) -> Path:
    return SHARED / f"hosts-{node}.json"


def saved(node: str) -> Dict[str, Dict[str, Any]]:
    """{name: {"seen": {address: when}, "tried", "error"}} as that node wrote it. A damaged file counts as absent."""
    try:
        return {n: {"seen": {a: float(t) for a, t in h["seen"].items() if usable(a)}, "tried": float(h["tried"]), "error": h["error"]}
                for n, h in json.loads(names_file(node).read_text()).items()}
    except (OSError, ValueError, TypeError, KeyError, AttributeError):
        return {}


def resolved() -> Dict[str, Dict[str, float]]:
    """{name: {address: when last seen}}, from what the two nodes saw."""
    now, seen = time.time(), {}
    for node in "ab":
        for n, h in saved(node).items():
            for a, t in h["seen"].items():           # min: the other clock may be ahead
                seen.setdefault(n, {})[a] = max(seen.get(n, {}).get(a, 0), min(t, now))
    return {n: recent(s) for n, s in seen.items()}


# ---------- from the copies to the sets ----------
def ranges(a: Alias, known: Dict[str, Dict[str, float]]) -> Dict[int, List[Range]]:
    """Everything the alias stands for, sorted and merged, from the copies on disk. known: from resolved()."""
    tags = set(a.values) if a.kind == "country" else {"-"}
    found: Dict[int, List[Range]] = {4: [], 6: []}
    for source in sources(a):
        if not cache(source).exists():               # not downloaded yet
            continue
        with open(cache(source), encoding="ascii") as f:
            for line in f:
                tag, v, lo, hi = line.split()
                if tag in tags:
                    found[int(v)].append((int(lo), int(hi)))
    if a.kind == "host":
        for x in [x for x in a.values if not is_name(x)] + [x for n in hostnames(a) for x in known.get(n, ())]:
            found[ipaddress.ip_network(x).version].append(_span(x))
    out: Dict[int, List[Range]] = {4: [], 6: []}
    for v, items in found.items():
        for lo, hi in sorted(items):
            if out[v] and lo <= out[v][-1][1] + 1:
                out[v][-1] = (out[v][-1][0], max(hi, out[v][-1][1]))
            else:
                out[v].append((lo, hi))
    if sum(map(len, out.values())) > MAX_ENTRIES:
        raise ValueError(f"passa do limite de {MAX_ENTRIES} endereços")
    return out


def elements(alias_id: str, found: Dict[int, List[Range]], complete: bool) -> str:
    """Only numbers formatted by ipaddress reach the ruleset, never text from a list.
    complete: every source has a copy. Until then "all but this list" would hit what is only not known yet."""
    out = ""
    for v, name in ((4, "alias"), (6, "alias6")):
        if found[v]:
            items = ", ".join(str(IP[v](lo)) if lo == hi else f"{IP[v](lo)}-{IP[v](hi)}" for lo, hi in found[v])
            out += f"add element inet argos {name}_{alias_id} {{ {items} }}\n"
    if out and complete:
        # Both families even if only one has entries: no IPv6 address is on an IPv4 list, so "all but" includes them all.
        out += f"add element inet argos ready_{alias_id} {{ ipv4, ipv6 }}\n"
    return out


# ---------- nftables ----------
def nft(*args: str, text: str = "") -> subprocess.CompletedProcess:
    # nft needs about 1.5 MB per 1000 ranges. If memory runs out it must be the one to go, not the DNS or the daemon.
    try:
        return subprocess.run(["choom", "-n", "1000", "--", "nft", *args], input=text, capture_output=True, text=True, timeout=120)
    except subprocess.TimeoutExpired:
        raise RuntimeError("o nftables demorou demais, talvez por falta de memória no servidor")


def set_types(alias_id: str) -> Dict[str, str]:
    """The sets of one alias, declared by the firewall module."""
    return {f"alias_{alias_id}": "ipv4_addr; flags interval; auto-merge", f"alias6_{alias_id}": "ipv6_addr; flags interval; auto-merge",
            f"ready_{alias_id}": "nf_proto"}


def refused(r: subprocess.CompletedProcess) -> None:
    if r.returncode == -signal.SIGKILL:
        raise RuntimeError("faltou memória no servidor para carregar uma lista deste tamanho")
    if r.returncode:
        raise RuntimeError(f"o nftables recusou os endereços: {r.stderr.strip()[:300]}")


def validate(alias_id: str, text: str) -> None:
    """In a table of its own that is never loaded, so what is live does not matter."""
    declare = "".join(f"set {s} {{ type {t}; }}\n" for s, t in set_types(alias_id).items())
    refused(nft("-c", "-f", "-", text=f"table inet argos_check {{\n{declare}}}\n" + text.replace("inet argos ", "inet argos_check ")))


def swap(alias_id: str, text: str) -> None:
    """Live sets change in one transaction: a packet sees the old content or the new, and no connection is touched.
    Without them there is nothing to do: the firewall loads the file together with its rules."""
    sets = set_types(alias_id)
    if all(nft("-t", "list", "set", "inet", "argos", s).returncode == 0 for s in sets):
        refused(nft("-f", "-", text="".join(f"flush set inet argos {s}\n" for s in sets) + text + again()))


class FeedsModule:
    name = "feeds"

    def __init__(self) -> None:
        self.lock = threading.Lock()                 # apply() and the background work both write the sets
        self.stop = threading.Event()
        self.aliases: List[Alias] = []
        self.asked: Set[str] = set()                 # alias ids to fetch now, until it is done
        self.done: Dict[str, Any] = {}               # alias id -> what its loaded content was built from
        self.count: Dict[str, int] = {}              # alias id -> ranges loaded
        self.failed: Dict[str, Tuple[float, str]] = {}   # alias id -> (when, why) its content was not loaded
        self.unresolved: Set[str] = set()            # names without a good answer for some time, on either node

    def render(self, cfg: Config, node: str) -> List[File]:
        return []                                    # the content is downloaded, not a function of cfg

    def check(self, staged: Dict[str, Path]) -> List[str]:
        return []

    def apply(self, cfg: Config, node: str, changed: List[str]) -> None:
        with self.lock:
            self.failed.clear()
            self._sync(cfg)
            if self.failed:
                raise RuntimeError("; ".join(f"lista {i}: {why}" for i, (_, why) in self.failed.items()))

    def unload(self) -> None:
        with self.lock:
            for p in OUT.glob("*.nft"):
                p.unlink()
            self.aliases, self.done, self.count, self.failed = [], {}, {}, {}

    def _sync(self, cfg: Config) -> None:
        """Files and live sets follow the configuration and the copies on disk. Cheap when nothing changed."""
        self.aliases = fed(cfg)
        want = {a.id for a in self.aliases}
        for p in OUT.glob("*.nft"):
            if p.stem not in want:
                p.unlink()
        for d in self.done, self.count, self.failed:
            for gone in set(d) - want:
                del d[gone]
        known = resolved() if any(a.kind == "host" for a in self.aliases) else {}
        for a in self.aliases:
            stamps = [(s, cache(s).stat().st_mtime_ns if cache(s).exists() else 0) for s in sources(a)]
            stamps += [(n, sorted(known.get(n, ()))) for n in hostnames(a)]
            made_from = (a.kind, a.values, stamps)
            tried = self.failed.get(a.id, (0, ""))[0]
            if self.done.get(a.id) == made_from or 0 <= time.time() - tried < RETRY_S:
                continue
            try:
                found = ranges(a, known)
                text = elements(a.id, found, all(t for _, t in stamps))
                validate(a.id, text)
                # The file first: if the firewall reloads right now, it loads this same content.
                write(OUT / f"{a.id}.nft", [text])
                swap(a.id, text)
            except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as e:
                self.failed[a.id] = (time.time(), str(e))
                continue
            self.failed.pop(a.id, None)
            self.done[a.id], self.count[a.id] = made_from, sum(map(len, found.values()))

    # ----- downloads -----
    def _download(self, source: str, url: str, etag: str) -> str:
        """Replace the copy of one source, unless the server says it did not change. Returns the new etag."""
        countries = source == COUNTRIES
        max_mb, seconds = (200, 900) if countries else (32, 180)
        end = time.monotonic() + seconds
        headers = {"User-Agent": "argos", **({"If-None-Match": etag} if etag else {})}
        with httpx.stream("GET", url, headers=headers, timeout=20, follow_redirects=True) as r:
            if r.status_code == 304 and etag:
                return etag
            if r.status_code != 200:
                raise ValueError(f"o servidor respondeu {r.status_code}")
            with tempfile.TemporaryFile() as tmp:
                for chunk in r.iter_bytes():
                    tmp.write(chunk)
                    if tmp.tell() > max_mb * MB:
                        raise ValueError(f"o arquivo passa de {max_mb} MB")
                    if time.monotonic() > end or self.stop.is_set():
                        raise ValueError("demorou demais para baixar")
                tmp.seek(0)
                lines = (b.decode("utf-8", "replace") for b in tmp)
                write(cache(source), (parse_countries if countries else parse_list)(lines))
            return r.headers.get("etag", "")

    def update(self, alias_id: str) -> None:
        """Fetch the sources of one alias now. Returns at once: status() says "updating" until it is over."""
        if alias_id not in {a.id for a in self.aliases}:
            raise ValueError("lista de endereços não encontrada ou desativada")
        self.asked.add(alias_id)

    def refresh(self, cfg: Config, now_ids: Collection[str] = ()) -> List[Tuple[str, str]]:
        """Fetch what is due, and all of now_ids. A failure keeps the last good copy. Returns [(alias name, new error)]."""
        old, news = load_state(), []
        state = {k: dict(s) for k, s in old.items()}
        due: Dict[str, Tuple[str, int, List[str]]] = {}
        forced = {s for a in fed(cfg) if a.id in now_ids for s in sources(a)}
        for a in fed(cfg):
            for source, url in sources(a).items():
                _, hours, names = due.get(source, (url, a.update_hours, []))
                due[source] = (url, min(hours, a.update_hours), names + [a.description or a.id])
        for source, (url, hours, names) in due.items():
            if self.stop.is_set():
                break
            now = time.time()
            s = state.setdefault(source, dict(BLANK))
            if abs(now - s["used"]) > 3600:          # not on every pass: each change rewrites the file
                s["used"] = now
            have = cache(source).exists()
            wait = (RETRY_S if have else FIRST_RETRY_S) if s["error"] else hours * 3600 if have else 0
            # "0 <=": a clock that was ahead must not put off the next download for months.
            if source not in forced and 0 <= now - s["tried"] < wait:
                continue
            s["tried"] = now
            try:
                s["etag"] = self._download(source, url, s["etag"] if have else "")
                s["updated"], s["error"] = now, None
            except (httpx.HTTPError, httpx.InvalidURL, ValueError, OSError) as e:
                why = str(e) if type(e) is ValueError else f"falha ao baixar ({type(e).__name__})"
                if why != s["error"]:
                    news += [(n, why) for n in names]
                s["error"] = why
        for source in [k for k, s in state.items() if k not in due and time.time() - s["used"] > UNUSED_S]:
            cache(source).unlink(missing_ok=True)
            del state[source]
        if state != old and not self.stop.is_set():
            write(DIR / "state.json", [json.dumps(state)])
        return news

    # ----- names -----
    def resolve(self, cfg: Config, node: str, now_ids: Collection[str] = ()) -> List[Tuple[str, str]]:
        """Look up the names that are due, and all of now_ids. Returns [(alias name, new error)]."""
        want: Dict[str, List[str]] = {}
        for a in fed(cfg):
            for n in hostnames(a):
                want.setdefault(n, []).append(a.description or a.id)
        forced = {n for a in fed(cfg) if a.id in now_ids for n in hostnames(a)}
        mine, now = saved(node), time.time()
        due = [n for n in want if n in forced or n not in mine
               or not 0 <= now - mine[n]["tried"] < (NAME_RETRY_S if mine[n]["error"] else NAME_S)]
        gone = [n for n in mine if n not in want and now - mine[n]["tried"] > UNUSED_S]
        if due:
            with ThreadPoolExecutor(16) as pool:
                answers = list(pool.map(lambda n: [] if self.stop.is_set() else lookup(n, cfg.dns.enabled), due))
            if self.stop.is_set():
                return []
            now = time.time()
            for n, answer in zip(due, answers):
                seen = {a: min(t, now) for a, t in mine.get(n, {"seen": {}})["seen"].items()}
                mine[n] = {"seen": recent({**seen, **dict.fromkeys(answer, now)}), "tried": now,
                           "error": None if answer else f"o nome {n} não resolve"}
        for n in gone:
            del mine[n]
        if due or gone:
            # shortcut: ha refuses a shared file over 1 MB, about 25 000 addresses; split the file if anyone gets there.
            write(names_file(node), [json.dumps(mine)], 0o600)
        known, before = resolved() if want else {}, self.unresolved
        # One lost answer is not news, and neither is a failure here while the other node still resolves it.
        self.unresolved = {n for n in want if mine[n]["error"] and now - max(known.get(n, {}).values(), default=0) > 2 * NAME_S}
        return [(label, mine[n]["error"]) for n in sorted(self.unresolved - before) for label in want[n]]

    # ----- background work -----
    def _follow(self, ctx: Context, hosts: bool = False) -> List[Tuple[str, str]]:
        cfg = ctx.get_config()
        asked = self.asked & {a.id for a in fed(cfg) if (a.kind == "host") == hosts}
        try:
            news = self.resolve(cfg, ctx.node, asked) if hosts else self.refresh(cfg, asked)
            with self.lock:
                before = dict(self.failed)
                for i in asked:                      # asked by hand: do not wait to load it again either
                    self.failed.pop(i, None)
                # Read again: the configuration may have changed during a long download.
                self._sync(ctx.get_config())
                return news + [(i, why) for i, (_, why) in self.failed.items() if before.get(i, (0, ""))[1] != why]
        finally:
            self.asked -= asked

    async def _loop(self, ctx: Context, hosts: bool) -> None:
        said = ""
        while True:
            try:
                for name, why in await asyncio.to_thread(self._follow, ctx, hosts):
                    ctx.store.event("warn", "feeds", f"Lista de endereços {name}: {why}")
                said = ""
            except Exception as e:
                if said != str(e):
                    said = str(e)
                    ctx.store.event("error", "feeds", f"Falha ao atualizar as listas de endereços: {e}")
            await asyncio.sleep(5)

    async def run(self, ctx: Context) -> None:
        self.stop.clear()
        try:                                         # apart, so that a long download does not hold the names back
            await asyncio.gather(self._loop(ctx, False), self._loop(ctx, True))
        finally:
            self.stop.set()                          # ends a download still running in its thread

    def status(self) -> Dict[str, Any]:
        """{"lists": [{id, entries, updated, error, updating}], "warnings"}. updated: the oldest of its sources or names, None if one is missing."""
        known = resolved() if any(a.kind == "host" for a in self.aliases) else {}
        state, lists, warnings = load_state(), [], []
        for a in list(self.aliases):
            used = [state.get(s, {}) for s in sources(a)]
            used += [{"updated": max(known.get(n, {}).values(), default=0),
                      "error": f"o nome {n} não resolve" if n in self.unresolved else None} for n in hostnames(a)]
            # Only typed addresses: nothing to wait for, always up to date.
            updated = min((s.get("updated") or 0 for s in used), default=time.time() if a.kind == "host" else 0) or None
            error = self.failed.get(a.id, (0, None))[1] or next((s["error"] for s in used if s.get("error")), None)
            entries, name = self.count.get(a.id, 0), a.description or a.id
            lists.append({"id": a.id, "entries": entries, "updated": updated, "error": error, "updating": a.id in self.asked})
            if error:
                warnings.append(f"Lista de endereços {name} com falha: {error}." + (" Vale a última cópia boa." if entries else ""))
            if not entries:
                warnings.append(f"Lista de endereços {name} ainda está vazia: as regras que a usam não reconhecem nenhum endereço.")
        return {"lists": lists, "warnings": warnings}


module = FeedsModule()
