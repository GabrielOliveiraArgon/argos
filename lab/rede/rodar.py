"""rodar.py AREA [ID-REGEX] [OUT.json]: builds the office and runs the cases of one area."""
import importlib
import os
import re
import socket
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import mundo  # noqa: E402

if __name__ == "__main__":
    # Tunnel modules put a device of their own in every new namespace.
    if [n for _, n in socket.if_nameindex() if not re.match(r"(lo|gre0|gretap0|erspan0|sit0|tunl0|ip6tnl0|ip6gre0|ip_vti0|ip6_vti0)$", n)]:
        sys.exit("only inside a namespace of its own: unshare -nm python3 lab/rede/rodar.py AREA")
    area, only, out = (sys.argv[1:] + ["", ""])[:3]
    mundo.predio()
    part = importlib.import_module(area)
    part.prepara()
    rows = mundo.rodar(only, out)
    bad = [r for r in rows if not r["passou"]]
    print(f"== {area}: {len(rows) - len(bad)} de {len(rows)} passaram")
    sys.stdout.flush()
    os._exit(bool(bad))
