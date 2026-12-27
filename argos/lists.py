"""Blocklists: download, clean, store and search. The content is untrusted data: only valid domain names survive."""
import json
import mmap
import os
import re
import socket
import tempfile
import time
from contextlib import contextmanager
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, Iterable, Iterator, List, Optional, Tuple

import httpx

from .contracts import VAR, memory_mb
from .model import Dns, norm_domain

DIR = VAR / "lists"
MAX_BYTES = 64 * 1024 * 1024
WINDOW = 32 << 10               # bytes on their way in a download
MAX_ENTRIES = 1_000_000
MAX_ALLOWED = 50_000                                 # held in memory by the daemon
RETRY_S = 900
JUMP = 1000                                          # smaller changes of a list are not worth a notice
SINKHOLE = re.compile(r"(0|0\.0\.0\.0|127\.\d+\.\d+\.\d+|::1?)\Z")
WHOLE = r"(?:important|all|doc|document)"            # options that still mean the whole site
ADBLOCK = re.compile(rf"\|\|((?:\*\.)?[^\^/$*|]+)\^?(?:\${WHOLE}(?:,{WHOLE})*)?\Z")
COSMETIC = re.compile(r"\S#[@?$%]*#")                # a rule about the inside of a page: site.com##.banner
DNSMASQ = re.compile(r"(?:address|local|server)=/(.+)/([^/]*)\Z")
UNBOUND = re.compile(r'local-zone:\s*"([^"]+)"\s+(?:always_nxdomain|always_null|always_refuse|refuse|static|deny|redirect)\s*(?:#.*)?\Z')
RPZ = re.compile(r"(\S+)\s+(?:\d+\s+)?(?:IN\s+)?CNAME\s+(\S+)\Z", re.I)
# com.br, gov.br, co.uk: a broken list must not close a whole country.
PUBLIC = re.compile(r"(?:com|gov|org|net|edu|mil|co|ac|jus|leg|mp|not)\.[a-z]{2}\Z")


@lru_cache(maxsize=None)
def data(name: str) -> Any:
    """Built-in data: services, blocklists (catalog), safe_search, encrypted_dns."""
    return json.loads((Path(__file__).parent / "data" / f"{name}.json").read_text("utf-8"))


def write(path: Path, chunks: Iterable[str], mode: int = 0o644) -> None:
    """Atomic replacement, so a power cut never leaves half a file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".tmp-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.writelines(chunks)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        os.unlink(tmp)
        raise


def _names(line: str) -> Tuple[bool, List[str]]:
    """(is it an exception, names) of one line, in any of the formats lists are published in."""
    allow = line.startswith("@@")
    if allow or line.startswith("||"):
        m = ADBLOCK.match(line[2:] if allow else line)
        return allow, [m.group(1)] if m else []
    if m := DNSMASQ.match(line):
        return False, m.group(1).split("/") if m.group(2) in ("", "#") or SINKHOLE.match(m.group(2)) else []
    if m := UNBOUND.match(line):
        return False, [m.group(1)]
    if m := RPZ.match(line):
        return m.group(2) == "rpz-passthru.", [m.group(1)] if m.group(2) in (".", "*.", "rpz-drop.", "rpz-passthru.") else []
    names = line.split("#", 1)[0].split()
    if len(names) > 1:
        names = names[1:] if SINKHOLE.match(names[0]) else []
    return False, names


def parse(lines: Iterable[str], allows: bool = False) -> Tuple[List[str], int]:
    """(names, lines that gave none). Hosts files, plain or wildcard domains, the ||domain^ form, and dnsmasq, unbound and RPZ files.
    "@name" is an exception of the list itself: the name and all under it stay open although a parent is in the list.
    allows: a list of sites to let through, where a plain name and an exception mean the same."""
    block, allow, unused = set(), set(), 0
    for line in lines:
        line = line.strip().lstrip("\ufeff")
        if not line or line[0] in "#![;" or COSMETIC.search(line):
            continue
        exception, names = _names(line)
        used = False
        for n in names:
            n = n[2:] if n.startswith("*.") else n.lstrip(".")
            try:
                n = norm_domain(n)
            except ValueError:
                continue
            # A bare "com" or an address is never a legitimate entry.
            if "." in n and not n.rsplit(".", 1)[1].isdigit() and "*" not in n and not PUBLIC.match(n):
                used = True
                (allow if exception else block).add(n)
                if len(block) > MAX_ENTRIES:
                    raise ValueError(f"a lista passa do limite de {MAX_ENTRIES} domínios")
        unused += not used
    if allows:
        if len(block | allow) > MAX_ALLOWED:
            raise ValueError(f"uma lista de liberados pode ter até {MAX_ALLOWED} domínios")
        return sorted(block | allow), unused
    under = [a for a in allow if any(s in block for s in _above(a))]
    if allow:
        block = {n for n in block if n not in allow and not any(s in allow for s in _above(n))}
    return sorted(block) + sorted(f"@{a}" for a in under), unused


def _above(name: str) -> Iterable[str]:
    while name := name.partition(".")[2]:
        yield name


@contextmanager
def fetch(url: str, headers: Dict[str, str]) -> Iterator[httpx.Response]:
    """A download that leaves room on a slow link: a full one drops packets, and the names people ask for stop resolving."""
    small = httpx.HTTPTransport(socket_options=[(socket.SOL_SOCKET, socket.SO_RCVBUF, WINDOW)])
    with httpx.Client(transport=small, timeout=20, follow_redirects=True) as web, web.stream("GET", url, headers=headers) as r:
        yield r


def _download(url: str, etag: str, allows: bool = False) -> Tuple[Optional[List[str]], str, int]:
    """(domains, etag, unused lines), or (None, etag, 0) when the server says nothing changed."""
    end = time.monotonic() + 180
    headers = {"User-Agent": "argos", **({"If-None-Match": etag} if etag else {})}
    with fetch(url, headers) as r:
        if r.status_code == 304:
            return None, etag, 0
        if r.status_code != 200:
            raise ValueError(f"o servidor da lista respondeu {r.status_code}")
        with tempfile.TemporaryFile() as tmp:
            size = 0
            for chunk in r.iter_bytes():
                size += len(chunk)
                if size > MAX_BYTES:
                    raise ValueError(f"a lista passa de {MAX_BYTES >> 20} MB")
                if time.monotonic() > end:
                    raise ValueError("a lista demorou demais para baixar")
                tmp.write(chunk)
            tmp.seek(0)
            domains, unused = parse((b.decode("utf-8", "replace") for b in tmp), allows)
    if not domains:
        raise ValueError("nenhum domínio válido encontrado neste endereço")
    return domains, r.headers.get("etag", ""), unused


BLANK = {"url": "", "entries": 0, "unused": 0, "updated": None, "error": None, "etag": "", "tried": 0}


def state() -> Dict[str, dict]:
    """{list id: what the last download gave}. A damaged entry is left out."""
    try:
        found = json.loads((DIR / "state.json").read_text())
        return {k: {**BLANK, **v} for k, v in found.items() if isinstance(v, dict)}
    except (OSError, ValueError, AttributeError):
        return {}


def update(dns: Dns, force: bool = False) -> Tuple[bool, List[Tuple[str, str]]]:
    """Refresh the lists that are due. A failed download keeps the previous copy.
    Returns (content changed, [(list name, new error or odd change)])."""
    old, new, now, changed, errors = state(), {}, time.time(), False, []
    for bl in (b for b in dns.blocklists if b.enabled):
        s = dict(old.get(bl.id, {}))
        if (s.get("url"), s.get("allows", False)) != (bl.url, bl.allows):
            s = {**BLANK, "url": bl.url, "allows": bl.allows}
            (DIR / f"{bl.id}.txt").unlink(missing_ok=True)
        new[bl.id] = s
        have = (DIR / f"{bl.id}.txt").exists()
        fresh = have and 0 <= now - (s["updated"] or 0) < dns.list_update_hours * 3600
        if not force and (fresh or 0 <= now - s["tried"] < RETRY_S):     # 0 <=: the clock was ahead when it was written
            continue
        s["tried"] = now
        try:
            domains, s["etag"], unused = _download(bl.url, s["etag"] if have else "", bl.allows)
            if domains is not None:
                write(DIR / f"{bl.id}.txt", (d + "\n" for d in domains))
                was, n = s["entries"], sum(d[0] != "@" for d in domains)
                if was and abs(n - was) > JUMP and not was / 2 <= n <= was * 2:      # its owner may have changed what it blocks
                    errors.append((bl.name, f"mudou muito de tamanho, de {was} para {n} domínios. Confira se sites de trabalho continuam abrindo"))
                s["entries"], s["unused"], changed = n, unused, True
            s["updated"], s["error"] = now, None
        except (httpx.HTTPError, httpx.InvalidURL, ValueError, OSError) as e:
            msg = str(e) if isinstance(e, ValueError) else f"falha ao baixar ({type(e).__name__})"
            if msg != s["error"]:
                errors.append((bl.name, msg))
            s["error"] = msg
    for gone in set(old) - set(new):
        (DIR / f"{gone}.txt").unlink(missing_ok=True)
    if new != old:
        write(DIR / "state.json", [json.dumps(new)])
    return changed, errors


def fitting(ids: Iterable[str], first: Iterable[str], detecting: bool) -> Tuple[List[str], List[str], int]:
    """(lists that this machine's memory holds, the others, how many names it holds). Measured in lab/test_all.sh, PART=small:
    the system takes 500 MB, intrusion detection 700, and each name 2 kB while the filter is being changed."""
    room = max(20_000, (memory_mb() - 500 - 700 * detecting) * 1024 // 2)
    held, first, kept, left = state(), set(first), [], []
    for lid in sorted(ids, key=lambda i: (i not in first, held.get(i, BLANK)["entries"], i)):     # what protects first, then the small ones
        total = sum(held.get(i, BLANK)["entries"] for i in kept) + held.get(lid, BLANK)["entries"]
        (kept if total <= room else left).append(lid)
    return sorted(kept), left, room


def read(list_id: str) -> Iterable[str]:
    try:
        with open(DIR / f"{list_id}.txt", encoding="ascii") as f:
            for line in f:
                yield line.rstrip("\n")
    except FileNotFoundError:                        # not downloaded yet
        return


class Index:
    """domain -> ids of the lists that hold it. A sorted file searched in place, so it costs no process memory."""

    def __init__(self, path: Path):
        self.map = None
        if path.exists() and path.stat().st_size:
            with open(path, "rb") as f:
                self.map = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)

    def get(self, name: str) -> List[str]:
        if self.map is None:
            return []
        key, m, lo, hi = name.encode(), self.map, 0, len(self.map)
        while lo < hi:                               # lo and hi always sit at the start of a line
            start = m.rfind(b"\n", lo, (lo + hi) // 2) + 1 or lo
            end = m.find(b"\n", start)
            k, _, ids = m[start:end].partition(b"\t")
            if k == key:
                return ids.decode().split(",")
            if k < key:
                lo = end + 1
            else:
                hi = start
        return []
