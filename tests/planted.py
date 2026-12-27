"""Generated offices for test_analysis.py: healthy ones, and the same with mistakes planted on purpose.

office(rng) builds a configuration that is right by construction, as JSON. Each function of DEFECTS breaks one thing in it, the
way a person would, and returns the ids of the findings that must appear; None when that office has nothing to break.
The seed is the whole recipe: case 1234 is always the same office, on any computer.
"""
import copy
import random
from argos import wizard

KEY = "A" * 42 + "A="
pick = lambda rng, xs: xs[rng.randrange(len(xs))] if xs else None
at = lambda doc, path: [doc := doc[k] for k in path.split(".")][-1]
by = lambda xs, id_: next((x for x in xs if x["id"] == id_), None)


def endpoint(**k):
    return {"addresses": [], "address_aliases": [], "ports": [], "port_aliases": [], "invert": False, **k}


def rule(id_, action, **k):
    k["source"], k["destination"] = endpoint(**k.get("source", {})), endpoint(**k.get("destination", {}))
    return {"id": id_, "enabled": True, "description": f"Regra {id_}", "action": action, "direction": "forward", "interfaces": ["lan"], "out_interfaces": [],
            "family": "any", "protocol": "tcp", "gateway": None, "schedule": None, "max_conn_per_source": None, "qos_class": None, **k}


def office(rng):
    pair, net = rng.random() < .5, pick(rng, ["192.168.0", "192.168.15", "10.0.3", "172.16.8"])
    wans, statics = [], 0
    for n in range(rng.choice((1, 1, 2, 3))):
        if rng.random() < .5:
            wans.append({"device": f"wan{n}x", "mode": "dhcp", "name": f"Link {n}"})
        else:
            base, statics = f"203.0.113.{statics * 8}", statics + 1
            head = base.rsplit(".", 1)[0] + "."
            low = int(base.rsplit(".", 1)[1])
            wans.append({"device": f"wan{n}x", "mode": "static", "address": f"{head}{low + 2}/29", "gateway": f"{head}{low + 1}", "name": f"Link {n}"})
    first, last = rng.randrange(20, 60), rng.randrange(150, 200)
    answers = {"site_name": "Escritório", "node": "a", "lan": {"device": "lan0x", "address": f"{net}.{2 if pair else 1}/24"}, "wans": wans,
               "filter": {"mode": rng.choice(("deny", "allow")), "exempt": []}, "sync": {"device": "sync0x", "address": "172.31.255.1/30"} if pair else None,
               "dhcp": {"enabled": True, "start": f"{net}.{first}", "end": f"{net}.{last}"}, "ha": None}
    if pair:
        answers["ha"] = {"enabled": True, "lan_vip": f"{net}.1/24", "peer_lan": f"{net}.3/24", "peer_sync": "172.31.255.2/30",
                         "wans": [{"vip": w["address"].replace(".2/", ".4/").replace(".10/", ".12/").replace(".18/", ".20/"),
                                   "peer_address": w["address"].replace(".2/", ".3/").replace(".10/", ".11/").replace(".18/", ".19/")} if w["mode"] == "static" else None for w in wans]}
    doc = __import__("json").loads(wizard.build(answers).json())
    doc["services"]["notifications"].update(smtp_host="mail.example", mail_to=["ti@example.com"])
    fw, scope = doc["firewall"], doc["dhcp"][0]
    # reservations outside the automatic range or inside it: both are right
    for n in range(rng.randrange(1, 6)):
        scope["reservations"].append({"id": f"res{n}", "enabled": True, "description": "", "mac": f"02:00:00:00:00:{n:02x}", "address": f"{net}.{rng.choice((201, first + 5)) + n}", "hostname": f"pc{n}"})
    if rng.random() < .5:                            # a second network, for cameras
        doc["interfaces"].append({"id": "cam", "description": "Câmeras", "device": "cam0x", "role": "opt", "mode": "static",
                                  "addresses": {"a": ["10.50.0.2/24"], "b": ["10.50.0.3/24"]} if pair else {"a": ["10.50.0.1/24"]}})
        if pair:
            doc["ha"]["virtual_ips"].append({"id": "vipcam", "interface": "cam", "address": "10.50.0.1/24", "vrid": 77})
        doc["dhcp"].append({"id": "dcam", "enabled": True, "interface": "cam", "range_start": "10.50.0.100", "range_end": "10.50.0.150", "netmask": "255.255.255.0", "router": None, "dns": [], "reservations": []})
    fw["aliases"] += [{"id": "servidores", "enabled": True, "description": "Servidores", "kind": "address", "values": [f"{net}.{201 + n}" for n in range(rng.randrange(1, 4))]},
                      {"id": "portas", "enabled": True, "description": "Portas", "kind": "port", "values": ["7070", "6568", "5938-5939"]}]
    mine = [rule("anydesk", "drop", protocol="tcp_udp", destination={"port_aliases": ["portas"]})]
    for n in range(rng.randrange(0, 8)):             # each on a port of its own: none hides another
        port = str(20000 + n * 10)
        mine.append(rule(f"r{n}", rng.choice(("allow", "drop", "reject")), protocol=rng.choice(("tcp", "udp", "tcp_udp")),
                         source=rng.choice(({}, {"addresses": [f"{net}.{30 + n}"]}, {"address_aliases": ["servidores"]})),
                         destination={"ports": [port if rng.random() < .5 else f"{port}-{int(port) + 5}"]},
                         schedule=rng.choice((None, None, {"days": [0, 1, 2, 3, 4], "start": "08:00", "end": "18:00", "also": []}))))
    rng.shuffle(mine)
    fw["rules"] = mine + fw["rules"]
    for n in range(rng.randrange(0, 4)):
        r = pick(rng, scope["reservations"])
        fw["port_forwards"].append({"id": f"pf{n}", "enabled": True, "description": f"Acesso {n}", "interface": "wan1", "protocol": rng.choice(("tcp", "udp")), "external_port": str(3000 + n * 7), "target": r["address"], "target_port": None, "source": []})
    if rng.random() < .3:
        doc["static_routes"].append({"id": "filial", "enabled": True, "description": "Filial", "network": "10.77.0.0/16", "via": f"{net}.250"})
    if rng.random() < .3:
        doc["packages"].append("wireguard")
        doc["vpn"]["wireguard"].append({"id": "casa", "enabled": True, "description": "VPN de casa", "port": 51820, "private_key": KEY, "address": "10.99.0.1/24",
                                        "peers": [{"id": "p1", "public_key": "B" * 42 + "A=", "address": "10.99.0.2"}]})
        fw["rules"].append(rule("vpnin", "allow", interfaces=["vpn_casa"], protocol="any"))
    p = doc["dns"]["policies"][0]
    p["blocked_domains"] = [d for d in p["blocked_domains"]] + [f"ruim{n}.example" for n in range(rng.randrange(0, 5))]
    p["allowed_domains"] = p["allowed_domains"] + [f"bom{n}.example" for n in range(1, 4)]
    doc["dns"]["danger_domains"] = ["golpe.example"]
    if rng.random() < .4:
        doc["dns"]["policies"].append({**copy.deepcopy(p), "id": "chefia", "name": "Chefia", "clients": [scope["reservations"][0]["mac"]]})
    if len(wans) > 1 and rng.random() < .5:
        fw["rules"].insert(0, rule("porlink", "allow", destination={"ports": ["26000"]}, gateway=doc["gateways"][1]["id"]))
    return doc


# ---------- what people get wrong ----------
DEFECTS = {}


def defect(*kinds):
    def add(f):
        DEFECTS[f.__name__] = f
        f.kinds = kinds
        return f
    return add


lan = lambda d: by(d["interfaces"], "lan")
net_of = lambda d: lan(d)["addresses"]["a"][0].rsplit(".", 1)[0]
wide = lambda d: next((r for r in d["firewall"]["rules"] if r["id"] == "lan_out"), None)


def twin(rng, r, id_, **k):
    return {**copy.deepcopy(r), "id": id_, "description": f"Regra {id_}", **k}


@defect("rule.repeated")
def copied_rule(d, rng):
    rs = d["firewall"]["rules"]
    n = rng.randrange(len(rs))
    rs.insert(rng.randrange(n + 1, len(rs) + 1), twin(rng, rs[n], "copia"))
    return {"rule.repeated:copia"}


@defect("rule.unreachable")
def exception_after_the_block(d, rng):
    d["firewall"]["rules"][:0] = [rule("tudo", "drop", destination={"ports": ["27000-27100"]}), rule("excecao", "allow", source={"addresses": [net_of(d) + ".77"]}, destination={"ports": ["27050"]})]
    return {"rule.unreachable:excecao"}


@defect("rule.unreachable")
def block_after_the_permission(d, rng):
    w = wide(d)
    if not w:
        return None
    d["firewall"]["rules"].append(rule("tarde", rng.choice(("drop", "reject")), out_interfaces=w["out_interfaces"], destination={"ports": ["28000"]}))
    return {"rule.unreachable:tarde"}


@defect("rule.unreachable")
def opposite_twins(d, rng):
    d["firewall"]["rules"][:0] = [rule("sim", "allow", destination={"ports": ["29000"]}), rule("nao", "drop", destination={"ports": ["29000"]})]
    return {"rule.unreachable:nao"}


@defect("rule.empty")
def group_turned_off(d, rng):
    d["firewall"]["aliases"].append({"id": "velho", "enabled": rng.random() < .5, "description": "Grupo velho", "kind": "address", "values": []})
    d["firewall"]["rules"].insert(0, rule("vazia", "allow", source={"address_aliases": ["velho"]}))
    return {"rule.empty:vazia"}


@defect("rule.no_exit")
def nobody_leaves(d, rng):
    if any(r["action"] == "allow" and r["id"] not in ("lan_out", "vpnin") for r in d["firewall"]["rules"]):
        return None
    wide(d)["enabled"] = False
    return {"rule.no_exit"}


@defect("rule.panel_open")
def panel_open_by_rule(d, rng):
    d["firewall"]["rules"].append(rule("abre", "allow", direction="input", interfaces=rng.choice(([], ["wan1"], ["lan", "wan1"])), destination={"ports": [str(d["system"][rng.choice(("web_port", "ssh_port"))])]}))
    return {"rule.panel_open:abre"}


@defect("rule.link_off")
def rule_on_a_link_turned_off(d, rng):
    if len(d["gateways"]) < 2:
        return None
    g = d["gateways"][-1]
    g["enabled"] = False
    d["firewall"]["rules"].insert(0, rule("presa", "allow", destination={"ports": ["26500"]}, gateway=g["id"]))
    return {"rule.link_off:presa", f"link.no_gateway:{g['interface']}"} | ({"rule.link_off:porlink"} if by(d["firewall"]["rules"], "porlink") and by(d["firewall"]["rules"], "porlink")["gateway"] == g["id"] else set())


def forward(d, id_, **k):
    d["firewall"]["port_forwards"].append({"id": id_, "enabled": True, "description": f"Acesso {id_}", "interface": "wan1", "protocol": "tcp", "external_port": "4000", "target": net_of(d) + ".240", "target_port": None, "source": [], **k})


@defect("nat.to_itself")
def redirect_to_argos(d, rng):
    forward(d, "eu", external_port="4001", target=lan(d)["addresses"]["a"][0].partition("/")[0])
    return {"nat.to_itself:eu"}


@defect("nat.lost")
def redirect_to_nowhere(d, rng):
    forward(d, "longe", external_port="4002", target="192.168.99.10")
    return {"nat.lost:longe"}


@defect("nat.repeated")
def same_port_twice(d, rng):
    forward(d, "um", external_port="4003-4010")
    forward(d, "dois", external_port="4005", target=net_of(d) + ".241")
    return {"nat.repeated:dois"}


@defect("nat.blocked")
def block_before_the_redirect(d, rng):
    d["firewall"]["rules"].insert(0, rule("fecha", "drop", interfaces=rng.choice((["wan1"], [])), destination={"addresses": [net_of(d) + ".242"]}))
    forward(d, "barrado", external_port="4020", target=net_of(d) + ".242")
    return {"nat.blocked:barrado"}


@defect("nat.moving_target")
def redirect_into_the_range(d, rng):
    s = d["dhcp"][0]
    forward(d, "solto", external_port="4030", target=s["range_end"])
    return {"nat.moving_target:solto"}


@defect("nat.takes_service")
def redirect_over_the_vpn(d, rng):
    if not d["vpn"]["wireguard"]:
        return None
    forward(d, "portavpn", external_port="51820", protocol="udp")
    return {"nat.takes_service:portavpn"}


@defect("nat.panel_port", "panel.on_wan")
def panel_on_the_link(d, rng):
    d["system"]["web_interfaces"] = ["lan", "wan1"]
    forward(d, "painel", external_port=str(d["system"]["web_port"]))
    return {"nat.panel_port:painel", "panel.on_wan"}


@defect("nat.interface_off")
def redirect_on_a_port_turned_off(d, rng):
    d["interfaces"].append({"id": "velha", "enabled": False, "description": "Link antigo", "device": "old0x", "role": "wan", "mode": "dhcp", "addresses": {}})
    forward(d, "antigo", interface="velha")
    return {"nat.interface_off:antigo"}


@defect("nat.whole_address")
def one_to_one_with_our_address(d, rng):
    i = next((i for i in d["interfaces"] if i["role"] == "wan" and i["addresses"]), None)
    if not i:
        return None
    d["firewall"]["one_to_one"].append({"id": "um1", "enabled": True, "description": "Servidor", "interface": i["id"], "external": i["addresses"]["a"][0].partition("/")[0], "internal": net_of(d) + ".243"})
    return {"nat.whole_address:um1"}


@defect("link.no_gateway")
def link_without_gateway(d, rng):
    used = {r["gateway"] for r in d["firewall"]["rules"]}
    g = next((g for g in d["gateways"] if g["id"] not in used), None)
    d["gateways"].remove(g)
    return {f"link.no_gateway:{g['interface']}"}


@defect("link.interface_off")
def link_on_a_port_turned_off(d, rng):
    d["interfaces"].append({"id": "desl", "enabled": False, "description": "Link desligado", "device": "off0x", "role": "wan", "mode": "dhcp", "addresses": {}})
    d["gateways"].append({"id": "gwdesl", "interface": "desl", "address": "dhcp", "monitor": "8.8.4.4", "tier": 3})
    return {"link.interface_off:gwdesl"}


static_link = lambda d: next((g for g in d["gateways"] if g["address"] != "dhcp"), None)


@defect("link.outside")
def gateway_of_another_network(d, rng):
    g = static_link(d)
    if not g:
        return None
    g["address"] = "198.51.100.1"
    return {f"link.outside:{g['id']}"}


@defect("link.own_gateway")
def gateway_is_argos(d, rng):
    g = static_link(d)
    if not g:
        return None
    g["address"] = by(d["interfaces"], g["interface"])["addresses"]["a"][0].partition("/")[0]
    return {f"link.own_gateway:{g['id']}"}


@defect("link.no_lease")
def automatic_gateway_on_a_fixed_link(d, rng):
    g = static_link(d)
    if not g:
        return None
    g["address"] = "dhcp"
    return {f"link.no_lease:{g['id']}"}


@defect("link.monitor_inside")
def link_tested_inside(d, rng):
    g = pick(rng, d["gateways"])
    g["monitor"] = net_of(d) + ".9"
    return {f"link.monitor_inside:{g['id']}"}


def route(d, id_, network, via):
    d["static_routes"].append({"id": id_, "enabled": True, "description": "", "network": network, "via": via})


@defect("route.itself")
def route_to_argos(d, rng):
    route(d, "volta", "10.61.0.0/16", lan(d)["addresses"]["a"][0].partition("/")[0])
    return {"route.itself:volta"}


@defect("route.lost")
def route_through_nowhere(d, rng):
    if any(i.get("enabled", True) and not any(i["addresses"].values()) for i in d["interfaces"]):
        return None                                  # the operator's network is only known when the lease arrives
    route(d, "perdida", "10.62.0.0/16", "192.168.98.1")
    return {"route.lost:perdida"}


@defect("route.local")
def route_over_our_network(d, rng):
    route(d, "desvio", net_of(d) + ".0/25", net_of(d) + ".251")
    return {"route.local:desvio"}


@defect("route.repeated")
def two_ways_to_the_same_place(d, rng):
    route(d, "ida1", "10.63.0.0/16", net_of(d) + ".252")
    route(d, "ida2", "10.63.0.0/16", net_of(d) + ".253")
    return {"route.repeated:ida2"}


@defect("panel.closed")
def panel_on_a_port_turned_off(d, rng):
    d["interfaces"].append({"id": "apagada", "enabled": False, "description": "Sala antiga", "device": "dark0x", "role": "opt", "mode": "static", "addresses": {"a": ["10.51.0.1/24"]}})
    d["system"]["web_interfaces"] = ["apagada"]
    return {"panel.closed"}


@defect("dhcp.outside")
def range_of_the_old_network(d, rng):
    s = d["dhcp"][0]
    s.update(range_start="192.168.77.10", range_end="192.168.77.90", reservations=[])
    return {f"dhcp.outside:{s['id']}"}


@defect("dhcp.mask")
def wrong_mask(d, rng):
    s = d["dhcp"][0]
    s["netmask"] = "255.255.0.0"
    return {f"dhcp.mask:{s['id']}"}


@defect("dhcp.router_outside")
def gateway_outside_the_range(d, rng):
    s = d["dhcp"][0]
    s["router"] = "192.168.76.1"
    return {f"dhcp.router_outside:{s['id']}"}


@defect("dhcp.single_router")
def gateway_of_one_firewall(d, rng):
    if not d["ha"]["enabled"]:
        return None
    s = d["dhcp"][0]
    s["router"] = lan(d)["addresses"][rng.choice("ab")][0].partition("/")[0]
    return {f"dhcp.single_router:{s['id']}"}


@defect("dhcp.single_dns")
def dns_of_one_firewall(d, rng):
    if not d["ha"]["enabled"]:
        return None
    s = d["dhcp"][0]
    s["dns"] = [lan(d)["addresses"][rng.choice("ab")][0].partition("/")[0]]
    return {f"dhcp.single_dns:{s['id']}"}


@defect("dhcp.dns_off")
def dns_turned_off(d, rng):
    d["dns"]["enabled"] = False
    return {f"dhcp.dns_off:{s['id']}" for s in d["dhcp"]}


@defect("dhcp.skips_filter")
def computers_with_an_outside_dns(d, rng):
    d["dns"]["force_dns"] = False
    s = d["dhcp"][0]
    s["dns"] = ["8.8.8.8"]
    return {f"dhcp.skips_filter:{s['id']}"}


@defect("dhcp.own_address")
def range_over_argos(d, rng):
    s = d["dhcp"][0]
    s["range_start"] = net_of(d) + ".1"
    return {f"dhcp.own_address:{s['id']}"}


@defect("dhcp.overlap")
def two_ranges_on_top(d, rng):
    s = d["dhcp"][0]
    d["dhcp"].append({**s, "id": "outra", "range_start": s["range_end"], "range_end": net_of(d) + ".220", "reservations": []})
    return {"dhcp.overlap:outra"}


@defect("dhcp.interface_off")
def range_on_a_port_turned_off(d, rng):
    d["interfaces"].append({"id": "semuso", "enabled": False, "description": "Sem uso", "device": "idle0x", "role": "opt", "mode": "static", "addresses": {"a": ["10.52.0.1/24"]}})
    d["dhcp"].append({"id": "dsem", "enabled": True, "interface": "semuso", "range_start": "10.52.0.10", "range_end": "10.52.0.20", "netmask": "255.255.255.0"})
    return {"dhcp.interface_off:dsem"}


def pair_only(f):
    def g(d, rng):
        return f(d, rng) if d["ha"]["enabled"] else None
    g.__name__ = f.__name__
    return g


@defect("pair.same_address")
@pair_only
def pair_with_one_address(d, rng):
    lan(d)["addresses"]["b"] = list(lan(d)["addresses"]["a"])
    return {"pair.same_address:lan"}


@defect("pair.one_side")
@pair_only
def second_without_address(d, rng):
    lan(d)["addresses"]["b"] = []
    return {"pair.one_side:lan"}


@defect("pair.other_network")
@pair_only
def second_on_another_network(d, rng):
    lan(d)["addresses"]["b"] = ["192.168.55.3/24"]
    return {"pair.other_network:lan"}


@defect("pair.no_vip")
@pair_only
def pair_without_shared_address(d, rng):
    d["ha"]["virtual_ips"] = [v for v in d["ha"]["virtual_ips"] if v["interface"] != "lan"]
    return {"pair.no_vip:lan"}


vip = lambda d: next(v for v in d["ha"]["virtual_ips"] if v["interface"] == "lan")


@defect("pair.vip_outside")
@pair_only
def shared_address_outside(d, rng):
    vip(d)["address"] = "192.168.54.1/24"
    return {f"pair.vip_outside:{vip(d)['id']}"}


@defect("pair.vip_taken")
@pair_only
def shared_address_is_one_of_them(d, rng):
    vip(d)["address"] = lan(d)["addresses"][rng.choice("ab")][0]
    return {f"pair.vip_taken:{vip(d)['id']}"}


@defect("pair.same_sync")
@pair_only
def same_sync_address(d, rng):
    d["ha"]["nodes"]["b"]["sync_address"] = d["ha"]["nodes"]["a"]["sync_address"]
    return {"pair.same_sync"}


@defect("pair.sync_address")
@pair_only
def sync_address_that_nobody_has(d, rng):
    d["ha"]["nodes"]["b"]["sync_address"] = "172.31.255.9"
    return {"pair.sync_address:b"}


group = lambda d, rng: pick(rng, d["dns"]["policies"])


@defect("dns.both")
def allowed_and_blocked(d, rng):
    p = group(d, rng)
    p["allowed_domains"].append("duvida.example")
    p["blocked_domains"].append("duvida.example")
    return {f"dns.both:{p['id']}"}


@defect("dns.void_block")
def block_inside_an_open_name(d, rng):
    p = group(d, rng)
    p["blocked_domains"].append("chat.bom1.example")
    return {f"dns.void_block:{p['id']}"}


@defect("dns.void_allow")
def permission_of_a_dangerous_site(d, rng):
    p = group(d, rng)
    p["allowed_domains"].append("www.golpe.example")
    return {f"dns.void_allow:{p['id']}"}


@defect("dns.nothing_open")
def strict_group_without_sites(d, rng):
    d["dns"]["policies"].append({**copy.deepcopy(d["dns"]["policies"][0]), "id": "nada", "name": "Nada", "clients": [net_of(d) + ".244"], "default_action": "deny", "allowed_domains": [], "blocked_domains": [], "blocklists": []})
    return {"dns.nothing_open:nada"}


@defect("dns.two_groups")
def one_computer_in_two_groups(d, rng):
    r = d["dhcp"][0]["reservations"]
    if not r:
        return None
    p = d["dns"]["policies"][0]
    for q in d["dns"]["policies"]:
        q["clients"] = [c for c in q["clients"] if c not in (r[0]["mac"], r[0]["address"])]
    d["dns"]["policies"] += [{**copy.deepcopy(p), "id": "g1", "name": "Grupo um", "clients": [r[0]["mac"]]}, {**copy.deepcopy(p), "id": "g2", "name": "Grupo dois", "clients": [r[0]["address"]]}]
    return {f"dns.two_groups:{r[0]['id']}"}


@defect("dns.loop")
def dns_asks_itself(d, rng):
    d["dns"].update(upstream_mode="forward", upstreams=[lan(d)["addresses"]["a"][0].partition("/")[0]])
    return {"dns.loop"}


@defect("dns.zone_loop")
def zone_to_itself(d, rng):
    d["dns"]["forward_zones"].append({"id": "ad", "enabled": True, "domain": "empresa.local", "servers": [lan(d)["addresses"]["a"][0].partition("/")[0]]})
    return {"dns.zone_loop:ad"}


@defect("package.missing")
def vpn_without_package(d, rng):
    if not d["vpn"]["wireguard"]:
        return None
    d["packages"].remove("wireguard")
    return {"package.missing:wireguard.casa"}


@defect("vpn.no_rule")
def vpn_without_a_rule(d, rng):
    r = by(d["firewall"]["rules"], "vpnin")
    if not r:
        return None
    d["firewall"]["rules"].remove(r)
    return {"vpn.no_rule:casa"}


@defect("devices.approval")
def approval_nowhere(d, rng):
    d["devices"].update(approval="enforce", approval_interfaces=[])
    return {"devices.approval"}


@defect("notify.nobody")
def nobody_is_told(d, rng):
    d["services"]["notifications"].update(smtp_host=None, mail_to=[])
    return {"notify.nobody"}


# Mistakes made on the same thing hide or change each other: only those of different groups are combined.
SAME = [set(x.split()) for x in (
    "range_of_the_old_network wrong_mask gateway_outside_the_range gateway_of_one_firewall dns_of_one_firewall computers_with_an_outside_dns range_over_argos two_ranges_on_top redirect_into_the_range"
    " one_computer_in_two_groups redirect_to_argos",
    "pair_with_one_address second_without_address second_on_another_network pair_without_shared_address shared_address_outside shared_address_is_one_of_them gateway_of_one_firewall dns_of_one_firewall",
    "same_sync_address sync_address_that_nobody_has",
    "dns_turned_off allowed_and_blocked block_inside_an_open_name permission_of_a_dangerous_site strict_group_without_sites one_computer_in_two_groups",
    "range_of_the_old_network dns_turned_off dns_asks_itself zone_to_itself computers_with_an_outside_dns two_ranges_on_top range_on_a_port_turned_off",
    "vpn_without_package copied_rule group_turned_off nobody_leaves opposite_twins block_after_the_permission exception_after_the_block panel_open_by_rule rule_on_a_link_turned_off block_before_the_redirect vpn_without_a_rule",
    "rule_on_a_link_turned_off link_on_a_port_turned_off gateway_of_another_network gateway_is_argos automatic_gateway_on_a_fixed_link link_tested_inside link_without_gateway",
    "panel_on_the_link panel_on_a_port_turned_off", "vpn_without_package vpn_without_a_rule redirect_over_the_vpn")]


def combined(rng, most=5):
    """(office, names of the mistakes, ids of the findings they must give)"""
    d, names, want = office(rng), [], set()
    for n in rng.sample(list(DEFECTS), len(DEFECTS)):
        if len(names) >= most:
            break
        if not any(n in g and m in g for g in SAME for m in names):
            ids = DEFECTS[n](d, rng)
            if ids:
                names, want = names + [n], want | ids
    return d, names, want
