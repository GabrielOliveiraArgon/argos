"""Nagios checks run by NRPE, as the user nagios: python3 -P checks.py NAME [DEVICE]

A program of its own, standard library only, because it starts from zero at every check. What only the
daemon knows comes from /run/argos/checks.json, which modules/services.py writes; an old file means the
daemon stopped, and that is a problem worth an alarm. Exit codes: 0 ok, 1 warning, 2 critical, 3 unknown.
"""
import json
import socket
import struct
import sys
import time
from pathlib import Path

STATE = Path("/run/argos/checks.json")
PROC, SYS = Path("/proc"), Path("/sys")
STALE_S = 90
DNS = "127.0.0.1", 53
WORDS = "OK", "ATENÇÃO", "CRÍTICO", "DESCONHECIDO"


def level(value, warn, crit):
    return 2 if value >= crit else 1 if value >= warn else 0


def state():
    doc = json.loads(STATE.read_text())
    if time.monotonic() - doc["at"] > STALE_S:
        raise TimeoutError
    return doc


def check_ram(_):
    mem = {k: int(v.split()[0]) for k, v in (l.split(":") for l in (PROC / "meminfo").read_text().splitlines())}
    used = 100 * (1 - mem["MemAvailable"] / mem["MemTotal"])
    return level(used, 85, 95), f"memória {used:.0f}% em uso | ram={used:.0f}%;85;95;0;100"


def check_uptime(_):
    s = int(float((PROC / "uptime").read_text().split()[0]))
    # A warning for the first minutes: a restart nobody asked for should be noticed.
    return int(s < 600), f"ligado há {s // 86400} dias, {s % 86400 // 3600} h e {s % 3600 // 60} min | uptime={s}s"


def check_temperature(_):
    found = []
    for zone in (SYS / "class/thermal").glob("thermal_zone*"):
        try:
            found.append(int((zone / "temp").read_text()) / 1000)
        except (OSError, ValueError):                # some sensors exist and do not answer
            pass
    if not found:
        return 0, "este equipamento não tem sensor de temperatura"
    t = max(found)
    return level(t, 75, 85), f"{t:.0f} °C | temp={t:.0f};75;85"


def check_dns(_):
    """The SOA of the root: any resolver that reaches the internet knows it, and no filter blocks it."""
    ask = struct.pack(">HHHHHH", 0x4152, 0x0100, 1, 0, 0, 0) + b"\0" + struct.pack(">HH", 6, 1)
    start = time.monotonic()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(5)
        try:
            s.connect(DNS)
            s.send(ask)
            reply = s.recv(4096)
        except OSError:
            return 2, "o DNS não respondeu"
    ms = 1000 * (time.monotonic() - start)
    if len(reply) < 12 or reply[:2] != ask[:2] or reply[3] & 15 or not struct.unpack(">H", reply[6:8])[0]:
        return 2, "o DNS respondeu com erro"
    return 0, f"DNS respondeu em {ms:.0f} ms | tempo={ms:.0f}ms"


def check_version(_):
    return 0, f"ARGOS {state()['version']}"


def check_update(_):
    new = state()["update"]
    return (1, f"a versão {new} está disponível") if new else (0, "ARGOS atualizado")


def check_ip_externo(_):
    found = state()["external"]
    return (0, found) if found else (3, "IP externo ainda não conhecido")


def check_ha_role(_):
    role = state()["role"]
    names = {"master": "principal (MASTER)", "backup": "reserva (BACKUP)", "standalone": "sem alta disponibilidade"}
    return (0, names[role]) if role in names else (2, "fora de serviço por falha (FAULT)" if role == "fault" else "papel desconhecido")


def check_ha_sync(_):
    s = state()
    peer = s["peer"]
    if s["role"] == "standalone":
        return 0, "sem alta disponibilidade"
    if not peer or not peer["reachable"]:
        return 2, "o outro firewall não responde"
    return (0, "configuração igual nos dois firewalls") if peer["in_sync"] else (1, "configuração diferente nos dois firewalls")


def device(name):
    return state()["devices"][name]


def check_interface_status(name):
    up = device(name)["up"]
    return (0, f"{name} conectada") if up else (2, f"{name} sem conexão")


def check_wan_connection(name):
    g = device(name)["gateway"]
    if not g:
        return 3, f"{name} sem dados do link"
    ms = g["latency_ms"]
    figures = f"perda {g['loss_pct']:.0f}%" + (f", latência {ms:.0f} ms" if ms is not None else "")
    perf = f"perda={g['loss_pct']:.0f}%" + (f" latencia={ms:.0f}ms" if ms is not None else "")
    return (0 if g["up"] else 2), f"link {'no ar' if g['up'] else 'fora do ar'}, {figures} | {perf}"


def check_address(name):
    found = device(name)["addresses"]
    return (0, " ".join(found)) if found else (2, f"{name} sem endereço IP")


check_wan_ip = check_lan_ip = check_address


def main(args):
    try:
        code, text = globals()["check_" + args[0]](args[1] if len(args) > 1 else None)
    except (FileNotFoundError, TimeoutError):
        code, text = 2, "o serviço do ARGOS está parado"
    except Exception as e:
        code, text = 3, f"falha na verificação: {type(e).__name__}"
    print(f"{WORDS[code]}: {text}")
    return code


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")         # NRPE gives no locale
    sys.exit(main(sys.argv[1:]))
