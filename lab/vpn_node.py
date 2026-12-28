"""Runs inside the VMs of test_vpn.sh.  make: invents keys, writes /root/lab.  run NODE: the vpn module, without the daemon.
/run/role and /run/gw stand in for ha and wan."""
import asyncio
import json
import os
import secrets
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, "/opt/argos-test")
from argos.contracts import Context  # noqa: E402
from argos.model import Config  # noqa: E402
from argos.modules import firewall, vpn  # noqa: E402

vpn.ready = lambda package: True
LAB = Path(os.environ.get("VPN_LAB", "/root/lab"))
ISP = "9.9.9.9"                                      # beyond both links, as the internet is
# id: (port, lines of the server, legacy_lzo). The networks behind them are 10.71.0.0/24, 10.72.0.0/24...
SERVERS = {"livre": (5001, "", False),
           "lzo": (5002, "allow-compression yes\ncomp-lzo adaptive\n", True),
           "lz4": (5003, 'allow-compression yes\ncompress lz4-v2\npush "compress lz4-v2"\n', False)}


def both(net, a, b):
    return {"a": [f"{net}.{a}/24"], "b": [f"{net}.{b}/24"]}


def put(name, text):
    (LAB / name).write_text(text)


def make():
    LAB.mkdir(mode=0o700, exist_ok=True)
    casa, ana, filial = (vpn.wireguard_keys() for _ in range(3))
    here, far = vpn.openvpn_authority(), vpn.openvpn_authority()
    people = []
    for name in "ana", "saiu":
        cert, key = vpn.issue(name, "client", here["ca_cert"], here["ca_key"])
        people.append(dict(id=name, certificate=cert, private_key=key))
    cert, key = vpn.issue("cartorio", "client", far["ca_cert"], far["ca_key"])
    psk = "lab-" + secrets.token_hex(16)
    cfg = Config(
        interfaces=[dict(id=i, device=i, role=i[:3], mode="static", addresses=both(net, 2, 3))
                    for i, net in (("lan0", "192.168.50"), ("wan0", "10.10.1"), ("wan1", "10.10.2"))],
        gateways=[dict(id="g0", interface="wan0", address="10.10.1.1", monitor="1.1.1.1"),
                  dict(id="g1", interface="wan1", address="10.10.2.1", monitor="1.0.0.1", tier=2)],
        ha=dict(enabled=True, secret="lab-only-" + "0" * 32,
                nodes={"a": dict(sync_address="172.31.0.1"), "b": dict(sync_address="172.31.0.2")},
                virtual_ips=[dict(id="v0", interface="lan0", address="192.168.50.1/24", vrid=10),
                             dict(id="v1", interface="wan0", address="10.10.1.4/24", vrid=11),
                             dict(id="v2", interface="wan1", address="10.10.2.4/24", vrid=12)]),
        packages=["wireguard", "openvpn", "ipsec"],
        # People call the second link, which is not the default route: the answer must leave by it.
        vpn=dict(
            wireguard=[dict(id="casa", private_key=casa["private_key"], address="10.99.0.1/24", public_host="10.10.2.4", peers=[
                dict(id="ana", address="10.99.0.2", **ana),
                dict(id="filial", public_key=filial["public_key"], address="10.99.0.9", networks=["10.50.0.0/24"],
                     endpoint="filial.example.org:51830")])],
            openvpn=[dict(id="pessoas", network="10.98.0.0/24", public_host="10.10.2.4", push_networks=["192.168.50.0/24"], **here,
                          clients=[dict(people[0], address="10.98.0.20"), dict(people[1], revoked=True)])],
            openvpn_links=[dict(id=i, server=ISP, port=port, ca_cert=far["ca_cert"], cert=cert, key=key, legacy_lzo=lzo,
                                tls_crypt=far["tls_crypt"], networks=[f"10.{70 + port % 10}.0.0/24"])
                           for i, (port, _, lzo) in SERVERS.items()],
            ipsec=[dict(id="matriz", interface="wan1", remote=ISP, psk=psk, local_networks=["192.168.50.0/24"],
                        remote_networks=["10.7.0.0/16"])]))
    put("conf.json", json.dumps(cfg.document()))
    wg, ov = cfg.vpn.wireguard[0], cfg.vpn.openvpn[0]
    profile = vpn.wireguard_profile(cfg, wg, wg.peers[0])
    put("ana.conf", profile)
    put("ana.svg", vpn.qr_code(profile) or "")
    put("filial.conf", f"[Interface]\nPrivateKey = {filial['private_key']}\nListenPort = 51830\n"
                       f"[Peer]\nPublicKey = {casa['public_key']}\nAllowedIPs = 10.99.0.0/24, 192.168.50.0/24\n")
    for n, c in enumerate(ov.clients):
        put(f"{c.id}.ovpn", vpn.openvpn_profile(ov, c).replace("dev tun\n", f"dev tunp{n}\ndev-type tun\nroute-nopull\n"))
    for i, (port, lines, _) in SERVERS.items():
        put(f"{i}.srv", "\n".join([
            f"local {ISP}", f"port {port}", "proto udp", f"dev srv{port}", "dev-type tun", "topology subnet", "dh none", "keepalive 5 15",
            f"server 10.{60 + port % 10}.0.0 255.255.255.0", "persist-tun", "persist-key", "duplicate-cn", lines,
            *vpn._inline(ca=far["ca_cert"], cert=far["cert"], key=far["key"], tls_crypt=far["tls_crypt"])]) + "\n")
    put("matriz.swanctl", f"""connections {{
  argos {{
    version = 2
    local_addrs = {ISP}
    dpd_delay = 5s
    unique = replace
    proposals = aes256gcm16-prfsha384-ecp384
    local {{
      auth = psk
      id = {ISP}
    }}
    remote {{
      auth = psk
      id = 10.10.2.4
    }}
    children {{
      argos {{
        local_ts = 10.7.0.0/16
        remote_ts = 192.168.50.0/24
        esp_proposals = aes256gcm16-ecp384
      }}
    }}
  }}
}}
secrets {{
  ike-argos {{
    id = 10.10.2.4
    secret = "{psk}"
  }}
}}
""")
    # What must never show up in a log.
    keys = [k.splitlines()[1] for k in (here["ca_key"], here["key"], key)]
    put("secrets.txt", "\n".join([casa["private_key"], ana["private_key"], psk, *keys]) + "\n")


class Store:
    def event(self, level, source, message, data=None):
        with open("/run/events.log", "a") as f:
            print(f"{time.time():.1f} {level} {message}", file=f)


async def run(node):
    cfg = Config.parse_raw((LAB / "conf.json").read_text())
    m, ctx = vpn.module, Context(node, lambda: cfg, Store())
    files = m.render(cfg, node)
    for f in files:
        to = Path(f.path)
        to.parent.mkdir(parents=True, exist_ok=True)
        to.touch(f.mode)
        to.write_text(f.content)
    errors = m.check({f.path: Path(f.path) for f in files})
    if errors:
        sys.exit(str(errors))
    m.apply(cfg, node, [f.path for f in files])
    called = [r.strip() for f in firewall.module.render(cfg, node) for r in f.content.splitlines() if "wg_called" in r]     # of the firewall, only this
    of = lambda word: "\n".join(r for r in called if word in r)
    subprocess.run(["nft", "-f", "-"], check=True, text=True, input=f"""table inet called {{
        {of("set wg_called")}
        chain in {{ type filter hook prerouting priority mangle; {of("update")}
        }}
        chain out {{ type filter hook postrouting priority mangle; {of("drop")}
        }}
        }}
""")
    task = asyncio.create_task(m.run(ctx))
    while not task.done():
        gw = Path("/run/gw").read_text().strip() if Path("/run/gw").exists() else "g0"
        ctx.state["gateways"] = {g: {"active": g == gw} for g in ("g0", "g1")}
        ctx.state["ha_role"] = Path("/run/role").read_text().strip() or None      # empty while the shell rewrites it
        Path("/run/status.json").write_text(json.dumps(m.status()))
        await asyncio.sleep(0.2)
    task.result()


if sys.argv[1] == "make":
    make()
elif sys.argv[1] == "unload":
    vpn.module.unload()
else:
    asyncio.run(run(sys.argv[2]))
