"""Runs network and wan in a test VM without the daemon. Used by test_wan.sh and test_ipv6.sh.
conf VARIANT writes /root/conf.json; run applies it whenever it changes and runs the links."""
import asyncio, json, subprocess, sys, time
from pathlib import Path
sys.path.insert(0, "/opt/argos-test")
from argos.contracts import Context
from argos.model import Config
from argos.modules import network, wan
MODS = [network.module, wan.module]
NODE = "b" if Path("/etc/hostname").read_text().strip() == "fw2" else "a"
CONF, DONE, STATE, EVENTS = Path("/root/conf.json"), Path("/run/done"), Path("/run/state.json"), Path("/run/events.log")

def save(document):
    new = CONF.with_suffix(".new")
    new.write_text(json.dumps(document))
    new.replace(CONF)                                # the driver reads it at any moment: never half a file


def conf6(ppp):
    """Two nodes, automatic IPv6 on both WANs; the LAN takes its network from the first."""
    def port(n, role, net, **more):
        return {"id": n, "device": n, "role": role, "mode": "static", "addresses": {"a": [f"{net}.2/24"], "b": [f"{net}.3/24"]}, **more}
    first = port("wan0", "wan", "10.10.1", ipv6="auto")
    if ppp:
        first.update(mode="pppoe", addresses={}, pppoe_user="cartorio@lab", pppoe_password="se#nha'1")
    return {"interfaces": [port("lan0", "lan", "192.168.50", ipv6_from="wan0"), first,
                           port("wan1", "wan", "10.10.2", ipv6="auto"),
                           {"id": "sync0", "device": "sync0", "role": "sync", "mode": "static",
                            "addresses": {"a": ["172.31.0.1/30"], "b": ["172.31.0.2/30"]}}],
            "gateways": [{"id": "g0", "description": "Link 1", "interface": "wan0", "address": "ra", "monitor": "2606:4700:4700::1111"},
                         {"id": "g1", "description": "Link 2", "interface": "wan1", "address": "ra", "monitor": "2606:4700:4700::1001", "tier": 2}],
            "ha": {"enabled": True, "secret": "s" * 40, "sync_interface": "sync0",
                   "nodes": {"a": {"name": "fw1", "sync_address": "172.31.0.1"}, "b": {"name": "fw2", "sync_address": "172.31.0.2"}}}}

def conf(kind):
    if kind in ("ipv6", "ipv6ppp"):
        return save(conf6(kind == "ipv6ppp"))
    st = lambda i, *a: {"id": i, "device": i, "role": i[:3] if i[:3] in ("lan", "wan") else "sync", "mode": "static", "addresses": {"a": list(a)}}
    ifs = [st("lan0", "192.168.50.2/24", "192.168.50.1/24"), st("wan0", "10.10.1.2/24"), st("wan1", "10.10.2.2/24")]
    if kind == "second":                             # bridge, bond, PPPoE, IPv6 announcements
        ifs[0].update(device="br0", kind="bridge", members=["lan0"], ipv6_ra=True)
        ifs[0]["addresses"]["a"].append("2001:db8:50::1/64")
        ifs[2] = {"id": "wan1", "device": "wan1", "role": "wan", "mode": "pppoe", "pppoe_user": "cartorio@lab", "pppoe_password": "se#nha'1"}
        ifs.append({**st("sync0", "172.31.0.1/30"), "device": "bond0", "kind": "bond", "members": ["sync0"]})
    if kind == "ifupdown":
        ifs = ifs[:2] + [st("sync0", "172.31.0.1/30", "172.31.0.9/30")]
        ifs[0]["mac_address"] = {"a": "02:aa:00:00:00:03"}
    if kind in ("lacp", "xor"):                      # la0 and la1 go to a switch made of a network namespace
        ifs[1]["mac_address"] = {"a": "02:aa:00:00:00:01", "b": "02:aa:00:00:00:11"}
        ifs.append({"id": "agg", "device": "bond1", "role": "opt", "mode": "static", "kind": "bond", "members": ["la0", "la1"],
                    "bond_mode": "802.3ad" if kind == "lacp" else "balance-xor", "mac_address": {"a": "02:aa:00:00:00:02"},
                    "addresses": {"a": ["172.30.0.1/24"]}})
    if kind == "dhcp":
        ifs[2] = {"id": "wan1", "device": "wan1", "role": "wan", "mode": "dhcp"}
    if kind in ("failover", "balance"):
        ifs.append({"id": "vlan20", "device": "lan0.20", "role": "opt", "mode": "static", "vlan_parent": "lan0", "vlan_id": 20,
                    "addresses": {"a": ["192.168.20.1/24"]}})
    gws = [{"id": "g0", "description": "Link 1", "interface": "wan0", "address": "10.10.1.1", "monitor": "1.1.1.1", "tier": 1},
           {"id": "g1", "description": "Link 2", "interface": "wan1", "address": "dhcp" if kind in ("dhcp", "second") else "10.10.2.1",
            "monitor": "1.0.0.1", "tier": 1 if kind == "balance" else 2}]
    if kind == "ifupdown":
        gws = gws[:1]
    routes = [{"id": "r1", "network": "10.99.0.0/16", "via": "192.168.50.100"}]
    save({"system": {"site_name": str(time.time())}, "interfaces": ifs, "gateways": gws, "static_routes": routes})

class Store:
    def event(self, level, source, message, data=None):
        with EVENTS.open("a") as f:
            print(f"{time.time():.2f} {level} {message}", file=f)

def apply(cfg):
    for m in MODS:
        files = m.render(cfg, NODE)
        for f in files:
            Path(f.path).parent.mkdir(parents=True, exist_ok=True)
            Path(f.path).write_text(f.content)
        errors = m.check({f.path: Path(f.path) for f in files})
        if errors:
            raise RuntimeError(errors)
        m.apply(cfg, NODE, [f.path for f in files])

async def run():
    cfg, seen = None, None
    ctx = Context(NODE, lambda: cfg, Store())
    tasks = []
    while True:
        text = CONF.read_text()
        if text != seen:
            seen, cfg = text, Config.parse_raw(text)
            try:
                await asyncio.to_thread(apply, cfg)
                DONE.write_text("ok")
            except Exception as e:
                DONE.write_text(f"erro: {e}")
            tasks = tasks or [asyncio.create_task(m.run(ctx)) for m in MODS]
        ctx.state["ha_role"] = Path("/run/role").read_text().strip() if Path("/run/role").exists() else "standalone"
        STATE.write_text(json.dumps(ctx.state.get("gateways", {})))
        Path("/run/net.json").write_text(json.dumps(network.module.status(), ensure_ascii=False))
        await asyncio.sleep(0.1)

if sys.argv[1] == "conf":
    conf(sys.argv[2])
elif sys.argv[1] == "unload":                        # a first installation that fails: apply, then undo
    def look():
        out = subprocess.run("ip -br -4 a | sed 's/ metric [0-9]*//g' | awk '{$1=$1;print}'; ip -br link | awk '{print $1, $3}'; ip rule; ip route show default; ls /etc/systemd/network", shell=True, capture_output=True, text=True)
        return out.stdout
    before = look()
    apply(Config.parse_raw(CONF.read_text()))
    during = look()
    for m in MODS[::-1] * 2:
        m.unload()
    time.sleep(3)
    print("ok" if look() == before != during else f"BEFORE\n{before}\nDURING\n{during}\nAFTER\n{look()}")
else:
    asyncio.run(run())
