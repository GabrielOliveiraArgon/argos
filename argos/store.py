"""Logs and metrics in one SQLite file.

Callers only append to memory and never wait for the disk; one thread writes everything
in batches. Reads use their own connection, so a slow search does not hold up writing.
"""
import json
import os
import shutil
import sqlite3
import sys
import threading
import time
from collections import Counter
from contextlib import closing
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

from .contracts import VAR

LEVELS = ("info", "warn", "error", "critical")
TOPS = ("domains", "allowed", "blocked", "clients", "clients_blocked", "qtypes", "statuses", "fw_sources", "fw_ports")
FLUSH_S = 1.0            # at most this much is lost in a power cut
MAX_QUEUE = 200_000      # rows kept in memory, per table, while the disk does not answer
MAX_ROWS = 5_000_000     # per log table, whatever the retention in days says
ROW_BYTES = 150          # used to shrink MAX_ROWS on small disks
CHUNK = 5000             # rows removed at a time, so that cleaning never blocks writing for long
PRUNE_S = 0.5            # an old backlog is worked off for this long per batch
LIVE_PER_S = 100         # items per second and kind handed to subscribers; the database gets them all
HOUR_KEYS = 1000         # keys kept per hour and ranking
MAX_DEVICES = 10_000     # forged MAC addresses must not fill the disk
LEARN_S = 3600           # after the first device ever seen, nothing is reported as new for this long
RAW_S = 86400            # age at which metrics are rolled up
ROLL_S = 300

COLS = {
    "events": ("ts", "level", "source", "message", "data"),
    "dns": ("ts", "client", "name", "qtype", "status", "reason", "policy", "ms"),
    "fw": ("ts", "rule", "action", "iface_in", "iface_out", "proto", "src", "sport", "dst", "dport", "length"),
    "metric": ("name", "label", "ts", "value"),
}
SEARCH = {"events": ("source", "message"), "dns": ("name", "client"), "fw": ("src", "dst", "dport", "proto")}
FILTER = {"events": {"status": "level"},
          "dns": {"status": "status", "client": "client", "rule": "policy"},
          "fw": {"status": "action", "client": "src", "rule": "rule"}}
CLIENT_TOPS = ("clients", "clients_blocked")
SCHEMA = """
CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY, ts REAL, level TEXT, source TEXT, message TEXT, data TEXT);
CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, ts REAL, level TEXT, source TEXT, message TEXT, data TEXT);
CREATE TABLE IF NOT EXISTS dns(id INTEGER PRIMARY KEY, ts REAL, client TEXT, name TEXT, qtype TEXT, status TEXT,
    reason TEXT, policy TEXT, ms REAL);
CREATE TABLE IF NOT EXISTS fw(id INTEGER PRIMARY KEY, ts REAL, rule TEXT, action TEXT, iface_in TEXT, iface_out TEXT,
    proto TEXT, src TEXT, sport INTEGER, dst TEXT, dport INTEGER, length INTEGER);
CREATE TABLE IF NOT EXISTS metric(name TEXT, label TEXT, ts REAL, value REAL, PRIMARY KEY(name, label, ts)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS metric_5m(name TEXT, label TEXT, ts REAL, value REAL, PRIMARY KEY(name, label, ts)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS hourly(hour INTEGER, kind TEXT, key TEXT, n INTEGER, PRIMARY KEY(hour, kind, key)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS devices(mac TEXT PRIMARY KEY, address TEXT, interface TEXT, first_seen REAL, last_seen REAL) WITHOUT ROWID;
"""


def is_audit(row: tuple) -> bool:
    """Who changed what, who signed in, who opened a report. Refused sign-ins are not: anyone can cause a flood of them."""
    level, source = row[2], row[3]
    return source in ("config", "audit") or source == "auth" and level == "info"


class Store:
    def __init__(self, path: Path = VAR / "argos.db"):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        os.close(os.open(self.path, os.O_CREAT | os.O_RDWR, 0o600))   # browsing history: root only
        try:
            self._db = self._open()
        except sqlite3.DatabaseError as e:
            if isinstance(e, sqlite3.OperationalError):
                raise                                 # locked, read-only or full: not damage
            # Damaged logs must not keep the firewall from starting.
            for suffix in ("", "-wal", "-shm"):
                f = Path(f"{self.path}{suffix}")
                if f.exists():
                    f.rename(f"{self.path}.corrupt{suffix}")
            os.close(os.open(self.path, os.O_CREAT | os.O_RDWR, 0o600))
            self._db = self._open()
        disk = shutil.disk_usage(self.path.parent).total
        self._max_rows = min(MAX_ROWS, disk // 10 // ROW_BYTES)
        self.set_retention(30, 90, 30, 1825)

        self._lock = threading.Lock()                 # everything in memory
        self._wlock = threading.Lock()                # the writing connection
        self._wake = threading.Event()
        self._closed = False
        self._buf: Dict[str, List[tuple]] = {t: [] for t in COLS}
        self._ids = {t: self._db.execute(f"SELECT coalesce(max(id), 0) FROM {t}").fetchone()[0] for t in FILTER}
        # Audit events live in their own table, without a row limit, and share the numbering of events.
        self._ids["events"] = max(self._ids["events"], self._db.execute("SELECT coalesce(max(id), 0) FROM audit").fetchone()[0])
        self._lost = 0
        self._subs: List[Callable[[str, dict], None]] = []
        self._live: Dict[str, Tuple[int, int]] = {}
        self.counts = Counter()                       # dns, blocked, drops since start; metrics.py reads it
        self._hour = int(time.time() // 3600)
        self._hourly: Dict[str, Counter] = {}
        for kind, key, n in self._db.execute("SELECT kind, key, n FROM hourly WHERE hour=?", (self._hour,)):
            self._hourly.setdefault(kind, Counter())[key] = n
        self._ended: List[Tuple[int, Dict[str, Counter]]] = []
        self._devices = {r[0]: list(r) for r in self._db.execute("SELECT * FROM devices")}
        self._dirty = set()                           # MAC addresses to write
        self._unpruned = 0                            # log rows written since the last cleaning
        self._hourly_due = self._prune_due = self._roll_due = 0.0
        self._thread = threading.Thread(target=self._writer, name="store", daemon=True)
        self._thread.start()

    def _open(self):
        db = sqlite3.connect(self.path, timeout=10, isolation_level=None, check_same_thread=False)
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("PRAGMA synchronous=FULL")         # NORMAL could lose minutes in a power cut
        db.execute("PRAGMA secure_delete=FAST")       # an erased client address must not linger in the file
        db.executescript(SCHEMA)
        return db

    # ---------- writing ----------
    def event(self, level: str, source: str, message: str, data: Any = None) -> None:
        if level not in LEVELS:
            raise ValueError(f"unknown level: {level!r}")
        self._add("events", [{"ts": time.time(), "level": level, "source": source, "message": message, "data": data}])
        self._wake.set()

    def add_dns(self, rows: Iterable[dict]) -> None:
        self._add("dns", rows)

    def add_fw(self, rows: Iterable[dict]) -> None:
        self._add("fw", rows)

    def metric(self, name: str, value: float, label: str = "", ts: Optional[float] = None) -> None:
        with self._lock:
            self._push("metric", [(name, label, ts or time.time(), float(value))])

    def saw(self, neighbours: Iterable[dict]) -> List[dict]:
        """Record devices on the network: mac, address, interface, active (it answered just now).
        Returns the ones never seen before, or nothing during the first hour of learning."""
        now, new = time.time(), []
        with self._lock:
            learning = now - min((d[3] for d in self._devices.values()), default=now) < LEARN_S
            for n in neighbours:
                d = self._devices.get(n["mac"])
                if d is None:
                    if len(self._devices) >= MAX_DEVICES:
                        continue
                    self._devices[n["mac"]] = [n["mac"], n["address"], n["interface"], now, now]
                    new.append(n)
                    self._hourly_due = 0.0            # on disk with the next batch, or a restart would forget it
                elif n["active"]:
                    d[1], d[2], d[4] = n["address"], n["interface"], now
                else:
                    continue
                self._dirty.add(n["mac"])
        return [] if learning else new

    def devices(self) -> List[dict]:
        """Every device seen within the metrics retention, most recent first."""
        with self._lock:
            rows = sorted(self._devices.values(), key=lambda d: -d[4])
            return [dict(zip(("mac", "address", "interface", "first_seen", "last_seen"), d)) for d in rows]

    def subscribe(self, callback: Callable[[str, dict], None]) -> Callable[[], None]:
        """callback(kind, item) runs in the thread that added the item and must return at once.
        Returns the function that ends the subscription."""
        with self._lock:
            self._subs.append(callback)

        def stop():
            with self._lock:
                if callback in self._subs:
                    self._subs.remove(callback)
        return stop

    def set_retention(self, log_days: int, metric_days: int, client_days: int, audit_days: int) -> None:
        """client_days: after it, DNS rows and rankings no longer say which client asked."""
        self._log_days, self._metric_days, self._client_days, self._audit_days = log_days, metric_days, client_days, audit_days

    def _push(self, table, rows):
        room = MAX_QUEUE - len(self._buf[table])
        self._buf[table] += rows[:room]
        self._lost += max(0, len(rows) - room)

    def _add(self, table, rows):
        cols, now = COLS[table], time.time()
        live, out = [], []
        with self._lock:
            subs = list(self._subs)
            sec, sent = self._live.get(table, (0, 0))
            if sec != int(now):
                sec, sent = int(now), 0
            for r in rows:
                self._ids[table] += 1
                item = {"id": self._ids[table], **{c: r.get(c) for c in cols}}
                item["ts"] = item["ts"] or now
                values = tuple(item.values())
                if table == "events":
                    values = values[:-1] + (json.dumps(item["data"], ensure_ascii=False, default=str)
                                            if item["data"] is not None else None,)
                out.append(values)
                if subs and (table == "events" or sent < LIVE_PER_S):
                    sent += 1
                    live.append(item)
            self._live[table] = (sec, sent)
            self._push(table, out)
            if table != "events":
                self._count(table, out, int(now // 3600))
        kind = "event" if table == "events" else table
        for item in live:
            for cb in subs:
                try:
                    cb(kind, item)
                except Exception as e:                # a broken listener must not cost the log line
                    print(f"argos store: subscriber failed: {e!r}", file=sys.stderr)

    def _count(self, table, rows, hour):
        if hour != self._hour:
            self._ended.append((self._hour, self._hourly))
            self._hour, self._hourly = hour, {}
        new: Dict[str, list] = {"total": []}
        if table == "dns":
            new["total"] = ["dns"] * len(rows)
            new["domains"] = [r[3] for r in rows]
            new["allowed"] = [r[3] for r in rows if r[5] in ("allowed", "cached")]
            new["clients_blocked"] = [r[2] for r in rows if r[5] == "blocked"]
            new["qtypes"] = [r[4] for r in rows]
            new["statuses"] = [r[5] for r in rows]
            new["clients"] = [r[2] for r in rows]
            new["blocked"] = [r[3] for r in rows if r[5] == "blocked"]
            new["total"] += ["blocked"] * len(new["blocked"])
        else:
            drops = [r for r in rows if r[3] in ("drop", "reject")]
            new["total"] = ["drops"] * len(drops)
            new["fw_sources"] = [r[7] for r in drops]
            new["fw_ports"] = [f"{r[6]}/{r[10]}" for r in drops if r[10] is not None]
        self.counts.update(new["total"])
        for kind, keys in new.items():
            c = self._hourly.setdefault(kind, Counter())
            c.update(k for k in keys if k)
            # shortcut: a flood of forged sources makes the tail of the ranking approximate, not the memory grow
            if len(c) > 20 * HOUR_KEYS:
                self._hourly[kind] = Counter(dict(c.most_common(10 * HOUR_KEYS)))

    def _writer(self):
        while not self._closed:
            self._wake.wait(FLUSH_S)
            self._wake.clear()
            try:
                self.flush()
            except sqlite3.Error as e:                # disk full or failing: the rows are still queued
                print(f"argos store: write failed: {e}", file=sys.stderr)
                time.sleep(FLUSH_S)

    def flush(self) -> None:
        """Write what is queued. On failure everything goes back to the queue."""
        with self._wlock:
            now = time.time()
            with self._lock:
                buf, self._buf = self._buf, {t: [] for t in COLS}
                ended, self._ended = self._ended, []
                hourly, devices = list(ended), []
                if now >= self._hourly_due or self._closed:
                    hourly.append((self._hour, {k: Counter(c) for k, c in self._hourly.items()}))
                    devices = [tuple(self._devices[m]) for m in self._dirty if m in self._devices]
                    self._dirty = set()
                lost, self._lost = self._lost, 0
                if lost:
                    self._ids["events"] += 1
                    buf["events"].append((self._ids["events"], now, "error", "logs",
                                          f"{lost} registros descartados: o disco não acompanhou", None))
            try:
                self._db.execute("BEGIN IMMEDIATE")
                for table, rows in (*buf.items(), ("audit", [r for r in buf["events"] if is_audit(r)])):
                    if table == "events":
                        rows = [r for r in rows if not is_audit(r)]
                    n = len(COLS.get(table, COLS["events"])) + (table != "metric")
                    self._db.executemany(f"INSERT OR REPLACE INTO {table} VALUES({','.join('?' * n)})", rows)
                for hour, kinds in hourly:
                    self._db.executemany("INSERT OR REPLACE INTO hourly VALUES(?,?,?,?)",
                                         [(hour, kind, key, n) for kind, c in kinds.items()
                                          for key, n in c.most_common(HOUR_KEYS)])
                self._db.executemany("INSERT OR REPLACE INTO devices VALUES(?,?,?,?,?)", devices)
                self._db.execute("COMMIT")
                self._unpruned += sum(len(buf[t]) for t in FILTER)
            except sqlite3.Error:
                if self._db.in_transaction:
                    self._db.execute("ROLLBACK")
                with self._lock:
                    self._dirty.update(d[0] for d in devices)
                    self._lost += lost
                    self._ended = ended + self._ended
                    for table, rows in buf.items():
                        newer, self._buf[table] = self._buf[table], []
                        self._push(table, rows + newer)
                self._prune(now)                      # a full disk recovers only by deleting
                raise
            if hourly:
                self._hourly_due = now + 60
            self._prune(now)

    def _prune(self, now):
        if now < self._prune_due and self._unpruned < CHUNK:
            return
        logs = now - self._log_days * 86400
        stop, more = time.monotonic() + PRUNE_S, set(FILTER)
        rounds = self._unpruned // CHUNK + 1          # remove at least what came in, however slow the disk is
        while more and (rounds > 0 or time.monotonic() < stop):
            rounds -= 1
            for t in sorted(more):
                # Lowest ids are the oldest rows, so no index on ts is needed.
                c = self._db.execute(f"DELETE FROM {t} WHERE id IN (SELECT id FROM {t} ORDER BY id LIMIT {CHUNK}) "
                                     "AND (ts < ? OR id <= ?)", (logs, self._ids[t] - self._max_rows))
                if c.rowcount < CHUNK:
                    more.discard(t)
        self._prune_due = 0.0 if more else now + 60
        self._unpruned = 0
        if now < self._roll_due:
            return
        gone = now - self._metric_days * 86400
        with self._lock:
            self._devices = {m: d for m, d in self._devices.items() if d[4] >= gone}
        clients = now - self._client_days * 86400
        first, last = self._db.execute("SELECT coalesce(min(id), 0), coalesce(max(id), 0) FROM dns").fetchone()
        for lo in range(first, last + 1, 20 * CHUNK):  # small transactions: the first run may touch millions of rows
            self._db.execute("UPDATE dns SET client = NULL WHERE id BETWEEN ? AND ? AND ts < ? AND client IS NOT NULL",
                             (lo, lo + 20 * CHUNK - 1, clients))
        cut = (now - RAW_S) // ROLL_S * ROLL_S
        self._db.execute("BEGIN IMMEDIATE")
        try:
            self._db.execute(f"INSERT OR REPLACE INTO metric_5m SELECT name, label, CAST(ts/{ROLL_S} AS INT)*{ROLL_S} AS b, "
                             "avg(value) FROM metric WHERE ts < ? GROUP BY name, label, b", (cut,))
            self._db.execute("DELETE FROM metric WHERE ts < ?", (cut,))
            self._db.execute("DELETE FROM metric_5m WHERE ts < ?", (gone,))
            self._db.execute("DELETE FROM devices WHERE last_seen < ?", (gone,))
            self._db.execute("DELETE FROM audit WHERE ts < ?", (now - self._audit_days * 86400,))
            self._db.execute("DELETE FROM hourly WHERE hour < ? OR hour < ? AND kind IN (?, ?)",
                             (logs // 3600, clients // 3600, *CLIENT_TOPS))
            self._db.execute("COMMIT")
        except sqlite3.Error:
            if self._db.in_transaction:
                self._db.execute("ROLLBACK")
            raise
        self._roll_due = now + 3600

    def close(self) -> None:
        self._closed = True
        self._wake.set()
        self._thread.join()
        self.flush()
        with self._wlock:
            self._db.close()

    # ---------- reading ----------
    def _read(self, sql, args=()):
        with closing(sqlite3.connect(f"file:{self.path}?mode=ro", uri=True, timeout=10)) as db:
            return db.execute(sql, args).fetchall()

    def _page(self, table, q, before, limit, since=None, until=None, **filters):
        where, args = [], []
        for op, ts in ((">=", since), ("<=", until)):
            if ts is not None:
                where.append(f"ts {op} ?")
                args.append(ts)
        for name, value in filters.items():
            if value:
                where.append(f"{FILTER[table][name]} = ?")
                args.append(value)
        if q:
            pat = "%" + "".join("\\" + ch if ch in "\\%_" else ch for ch in q) + "%"
            where.append("(" + " OR ".join(f"{c} LIKE ? ESCAPE '\\'" for c in SEARCH[table]) + ")")
            args += [pat] * len(SEARCH[table])
        if before:
            where.append("id < ?")
            args.append(int(before))
        source = "(SELECT * FROM events UNION ALL SELECT * FROM audit)" if table == "events" else table
        rows = self._read(f"SELECT id, {', '.join(COLS[table])} FROM {source} "
                          f"{'WHERE ' + ' AND '.join(where) if where else ''} ORDER BY id DESC LIMIT ?",
                          (*args, max(1, min(int(limit), 1000))))
        return [dict(zip(("id",) + COLS[table], r)) for r in rows]

    def events(self, q=None, status=None, client=None, rule=None, before=None, limit=100, since=None, until=None) -> List[dict]:
        """status is the level. Events have no client and no rule, so those filters match nothing."""
        if client or rule:
            return []
        rows = self._page("events", q, before, limit, since, until, status=status)
        for r in rows:
            r["data"] = json.loads(r["data"]) if r["data"] else None
        return rows

    def dns(self, q=None, status=None, client=None, rule=None, before=None, limit=100, since=None, until=None) -> List[dict]:
        """rule is the policy id."""
        return self._page("dns", q, before, limit, since, until, status=status, client=client, rule=rule)

    def fw(self, q=None, status=None, client=None, rule=None, before=None, limit=100, since=None, until=None) -> List[dict]:
        """status is the action, client the source address."""
        return self._page("fw", q, before, limit, since, until, status=status, client=client, rule=rule)

    def series(self, name: str, label: str = "", since: Optional[float] = None, until: Optional[float] = None,
               points: int = 300) -> List[List[float]]:
        """[[ts, average], ...], oldest first, at most about `points` of them. Default: the last hour."""
        until = until or time.time()
        since = since if since is not None else until - 3600
        step = max(1.0, (until - since) / max(1, min(int(points), 2000)))
        part = "SELECT ts, value FROM {} WHERE name=? AND label=? AND ts BETWEEN ? AND ?"
        rows = self._read(f"SELECT min(ts), avg(value) FROM ({part.format('metric')} UNION ALL {part.format('metric_5m')}) "
                          "GROUP BY CAST((ts - ?) / ? AS INT) ORDER BY 1",
                          (name, label, since, until) * 2 + (since, step))
        return [list(r) for r in rows]

    def _hours(self, kind, hours) -> Counter:
        with self._lock:
            total, in_memory = Counter(), [(self._hour, self._hourly), *self._ended]
            for _, kinds in in_memory:
                total.update(kinds.get(kind, ()))
        first = int(time.time() // 3600) - int(hours)
        skip = ",".join(str(hour) for hour, _ in in_memory)
        for key, n in self._read(f"SELECT key, sum(n) FROM hourly WHERE hour > ? AND kind = ? AND hour NOT IN ({skip}) "
                                 "GROUP BY key", (first, kind)):
            total[key] += n
        return total

    def top(self, kind: str, hours: int = 24, limit: int = 10) -> List[dict]:
        """All but the fw_ ones come from the DNS log; fw_sources and fw_ports ("tcp/445")
        count dropped and rejected packets only. Whole hours, the current one included."""
        if kind not in TOPS:
            raise ValueError(f"unknown ranking: {kind!r}")
        return [{"key": k, "count": n} for k, n in self._hours(kind, hours).most_common(max(1, min(int(limit), HOUR_KEYS)))]

    def totals(self, hours: int = 24) -> Dict[str, int]:
        t = self._hours("total", hours)
        return {k: t[k] for k in ("dns", "blocked", "drops")}
