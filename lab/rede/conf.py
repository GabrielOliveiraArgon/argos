"""The configuration the cases start from. All addresses are of the documentation ranges or invented."""
import copy
import json

IF = {
    "lan": {"id": "lan", "device": "lan0", "role": "lan", "mode": "static",
            "addresses": {"a": ["192.168.50.1/24", "2001:db8:50::1/64"]}},
    "dmz": {"id": "dmz", "device": "dmz0", "role": "opt", "mode": "static",
            "addresses": {"a": ["192.168.60.1/24", "2001:db8:60::1/64"]}},
    "wan1": {"id": "wan1", "device": "wan0", "role": "wan", "mode": "static",
             "addresses": {"a": ["198.51.100.2/24", "2001:db8:1::2/64"]}},
    "wan2": {"id": "wan2", "device": "wan1", "role": "wan", "mode": "static",
             "addresses": {"a": ["203.0.113.2/24", "2001:db8:2::2/64"]}},
    "sync": {"id": "sync", "device": "sync0", "role": "sync", "mode": "static", "addresses": {"a": ["172.31.0.1/30"]}},
}
G1 = {"id": "g1", "interface": "wan1", "address": "198.51.100.1", "monitor": "1.1.1.1", "tier": 1}
G2 = {"id": "g2", "interface": "wan2", "address": "203.0.113.1", "monitor": "1.0.0.1", "tier": 2}
G6 = {"id": "g6", "interface": "wan1", "address": "2001:db8:1::1", "monitor": "2600:1::1", "tier": 1}
SAIDA = {"id": "saida", "action": "allow", "interfaces": ["lan"]}
W1, W2 = "198.51.100.2", "203.0.113.2"


def junta(a, b):
    """b over a: dictionaries merge, anything else is replaced."""
    for k, v in b.items():
        a[k] = junta(a[k], v) if isinstance(v, dict) and isinstance(a.get(k), dict) else v
    return a


def conf(rules=(SAIDA,), fw=None, ifs=None, gateways=(G1, G2, G6), **top):
    """ifs: changes per interface id; None takes the interface out."""
    found = copy.deepcopy(IF)
    for k, v in (ifs or {}).items():
        if v is None:
            found.pop(k)
        else:
            found[k] = junta(found.get(k, {"id": k}), copy.deepcopy(v))
    doc = {"interfaces": list(found.values()), "gateways": list(gateways),
           "firewall": {"rules": numera(rules), **(fw or {})},
           "dns": {"force_dns": False, "block_encrypted_dns": False}}
    return json.loads(json.dumps(junta(doc, top)))


def numera(rules):
    return [{"id": f"r{n}", "action": "allow", **r} for n, r in enumerate(rules, 1)]


def par(**k):
    """The same office with two firewalls."""
    two = {"lan": ("192.168.50.2/24", "192.168.50.3/24"), "dmz": ("192.168.60.2/24", "192.168.60.3/24"),
           "wan1": ("198.51.100.2/24", "198.51.100.3/24"), "wan2": ("203.0.113.2/24", "203.0.113.3/24"),
           "sync": ("172.31.0.1/30", "172.31.0.2/30")}
    ifs = {i: {"addresses": {"a": [a], "b": [b]}} for i, (a, b) in two.items()}
    ha = {"enabled": True, "sync_interface": "sync", "secret": "lab-only-" + "0" * 32,
          "nodes": {"a": {"name": "fw1", "sync_address": "172.31.0.1", "priority": 150},
                    "b": {"name": "fw2", "sync_address": "172.31.0.2", "priority": 100}},
          "virtual_ips": [{"id": "vlan", "interface": "lan", "address": "192.168.50.1/24", "vrid": 10},
                          {"id": "vdmz", "interface": "dmz", "address": "192.168.60.1/24", "vrid": 11},
                          {"id": "vwan1", "interface": "wan1", "address": "198.51.100.4/24", "vrid": 12},
                          {"id": "vwan2", "interface": "wan2", "address": "203.0.113.4/24", "vrid": 13}]}
    return conf(ifs=junta(ifs, k.pop("ifs", {})), gateways=k.pop("gateways", (G1, G2)), ha=junta(ha, k.pop("ha", {})), **k)
