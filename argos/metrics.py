"""Samples the machine every 2 s for the panel and stores one reading every 10 s for the charts."""
import asyncio
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, Optional

from .contracts import VAR, Context

LIVE_S = 2
STORE_EVERY = 5              # live samples per stored one
PROC, SYS = Path("/proc"), Path("/sys")


def _number(path: Path, scale: float = 1) -> Optional[float]:
    try:
        return float(path.read_text().split()[0]) / scale
    except (OSError, ValueError, IndexError):
        return None


def _addresses() -> Dict[str, list]:
    out = subprocess.run(["ip", "-j", "addr"], capture_output=True, timeout=5, check=True).stdout
    return {i["ifname"]: [f"{a['local']}/{a['prefixlen']}" for a in i.get("addr_info", [])
                          if a.get("scope") == "global" and "local" in a] for i in json.loads(out)}


def sample(ctx: Context) -> Dict[str, Any]:
    """Raw counters and gauges at one instant."""
    cpu = [int(x) for x in (PROC / "stat").read_text().split("\n", 1)[0].split()[1:9]]
    mem = {k: int(v.split()[0]) for k, v in (l.split(":") for l in (PROC / "meminfo").read_text().splitlines())}
    disk = os.statvfs(VAR if VAR.exists() else "/")
    used = disk.f_blocks - disk.f_bfree
    temps = [t for z in (SYS / "class/thermal").glob("thermal_zone*") if (t := _number(z / "temp", 1000)) is not None]
    try:
        addresses = _addresses()
    except (OSError, ValueError, subprocess.SubprocessError):
        addresses = {}
    interfaces = []
    for i in ctx.get_config().all_interfaces():
        if i.enabled:
            d = SYS / "class/net" / i.l3_device
            interfaces.append({"id": i.id, "device": i.device, "role": i.role, "up": _number(d / "carrier") == 1,
                               "addresses": addresses.get(i.l3_device, []),
                               "rx": _number(d / "statistics/rx_bytes"), "tx": _number(d / "statistics/tx_bytes")})
    return {"at": time.monotonic(), "cpu_total": sum(cpu), "cpu_idle": cpu[3] + cpu[4],
            "mem_pct": round(100 * (1 - mem["MemAvailable"] / mem["MemTotal"]), 1),
            "disk_pct": round(100 * used / max(1, used + disk.f_bavail), 1),
            "load1": _number(PROC / "loadavg"), "temp_c": max(temps, default=None),
            "conntrack": {"count": int(_number(PROC / "sys/net/netfilter/nf_conntrack_count") or 0),
                          "max": int(_number(PROC / "sys/net/netfilter/nf_conntrack_max") or 0)},
            "interfaces": interfaces, "counts": dict(ctx.store.counts)}


def figures(old: Dict[str, Any], new: Dict[str, Any]) -> Dict[str, Any]:
    """What happened between two samples. Interface rates are in bits per second."""
    dt = max(new["at"] - old["at"], 0.001)
    before = {i["device"]: i for i in old["interfaces"]}

    def bps(i, key):
        a, b = before.get(i["device"], {}).get(key), i[key]
        return round((b - a) * 8 / dt) if a is not None and b is not None and b >= a else 0

    def delta(key):
        return new["counts"].get(key, 0) - old["counts"].get(key, 0)

    total = new["cpu_total"] - old["cpu_total"]
    idle = new["cpu_idle"] - old["cpu_idle"]
    return {"cpu_pct": round(min(100.0, max(0.0, 100 * (1 - idle / total))), 1) if total > 0 else 0.0,
            **{k: new[k] for k in ("mem_pct", "disk_pct", "load1", "temp_c", "conntrack")},
            "interfaces": [{**{k: i[k] for k in ("id", "device", "role", "up", "addresses")},
                            "rx_bps": bps(i, "rx"), "tx_bps": bps(i, "tx")} for i in new["interfaces"]],
            "dns_qps": round(delta("dns") / dt, 2),
            "dns_blocked_pct": round(100 * delta("blocked") / delta("dns"), 1) if delta("dns") else 0.0,
            "fw_drops_ps": round(delta("drops") / dt, 2)}


def save(ctx: Context, f: Dict[str, Any]) -> None:
    metric = ctx.store.metric
    for name in ("cpu_pct", "mem_pct", "disk_pct", "load1", "temp_c", "dns_qps", "dns_blocked_pct", "fw_drops_ps"):
        if f[name] is not None:
            metric(name, f[name])
    metric("conntrack", f["conntrack"]["count"])
    for i in f["interfaces"]:
        metric("if_rx_bps", i["rx_bps"], i["id"])
        metric("if_tx_bps", i["tx_bps"], i["id"])
    for gw, s in dict(ctx.state.get("gateways", {})).items():
        for name, key in (("gw_latency_ms", "latency_ms"), ("gw_loss_pct", "loss_pct")):
            if s.get(key) is not None:
                metric(name, s[key], gw)


async def run(ctx: Context) -> None:
    last = saved = None
    n = 0
    while True:
        try:
            now = await asyncio.to_thread(sample, ctx)
            if last:
                ctx.state["metrics"] = figures(last, now)
            last = now
            if n % STORE_EVERY == 0:
                system = ctx.get_config().system
                ctx.store.set_retention(system.log_retention_days, system.metrics_retention_days)
                if saved:
                    save(ctx, figures(saved, now))
                saved = now
            n += 1
        except Exception as e:                        # one bad reading must not end the charts
            print(f"argos metrics: {e!r}", file=sys.stderr)
        await asyncio.sleep(LIVE_S)


def snapshot(ctx: Context) -> Dict[str, Any]:
    """The live part of /api/status. The api adds dns.domains_blocked, which only the dns module knows."""
    live = ctx.state.get("metrics")
    if live is None:                                  # before the second sample: gauges are right, rates are 0
        now = sample(ctx)
        live = figures(now, now)
    t = ctx.store.totals(24)
    return {**live, "dns": {"queries_24h": t["dns"], "blocked_24h": t["blocked"]}, "fw": {"drops_24h": t["drops"]}}
