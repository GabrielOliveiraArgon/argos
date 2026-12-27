"""What the self-diagnosis says of a configuration, on thousands of generated offices (tests/planted.py) and rule sets.

    python tests/test_analysis.py 1000 5000      seeds 1000 to 5999 of every family, and how many cases ran

The tests run the first seeds of each family; every failure prints its seed.
"""
import copy
import ipaddress
import json
import random
import sys
import time
from datetime import datetime
from pathlib import Path

sys.path[:0] = [str(Path(__file__).resolve().parents[1]), str(Path(__file__).parent), str(Path(__file__).parent / "ui")]

import pytest

import planted
from argos import analysis, wizard
from argos.model import Config

parse = Config.parse_obj
ids = lambda doc, node="a": {f["id"] for f in analysis.findings(parse(doc), node)}


def propose(doc, change):
    """What web/js/state.js does with a correction; tests/ui/propose.mjs compares the two."""
    doc = copy.deepcopy(doc)
    for op in change["ops"]:
        if "path" in op:
            head, _, last = op["path"].rpartition(".")
            planted.at(doc, head)[last] = op["value"]
            continue
        items = planted.at(doc, op["list"])
        if "put" in op:
            if not planted.by(items, op["put"]["id"]):
                items.append(op["put"])
            continue
        x = planted.by(items, op["id"])
        x.update(op.get("set", {}))
        for k, gone in op.get("drop", {}).items():
            x[k] = [v for v in x[k] if v not in gone]
        if "before" in op:
            to = items.index(planted.by(items, op["before"]))
            if to < items.index(x):
                items.remove(x)
                items.insert(to, x)
    return doc


# ---------- an independent reading of the rules, written from the documentation of the panel, not from argos/analysis.py ----------
class Plain:
    """The rules of a document over a finite set of connections. The points are the ends of every range named in it and their
    neighbours: no rule tells two connections between the same points apart, so what holds for the points holds for all."""

    def __init__(self, doc):
        c = parse(doc)
        self.rules = [r for r in c.firewall.rules if r.enabled and r.direction == "forward"]
        self.aliases = {a.id: a for a in c.firewall.aliases}
        nets, ports = set(), set()
        for r in self.rules:
            for e in (r.source, r.destination):
                nets |= {ipaddress.ip_network(x) for x in self.values(e)}
                ports |= {int(x) for p in self.ports(e) or [] for x in p.split("-")}
        self.addresses = sorted({ipaddress.ip_address("9.9.9.9"), ipaddress.ip_address("2001:db8::9")} | {n[k] for n in nets for k in (0, -1)}
                                | {x for n in nets for x in (n[0] - 1, n[-1] + 1)}, key=lambda a: (a.version, a))
        self.spots = sorted({q for p in ports for q in (p - 1, p, p + 1) if 0 < q < 65536} | {1, 40000, 40001})
        self.ways = [i.id for i in c.all_interfaces() if i.enabled] + ["other"]
        self.times = [datetime(2026, 1, 5 + d, h, m) for d in (0, 5, 6) for h, m in ((3, 0), (12, 0), (20, 30))]
        self.protocols = ["tcp", "udp", "icmp", "esp"]

    def values(self, e):
        return e.addresses + [v for a in e.address_aliases if self.aliases[a].enabled for v in self.aliases[a].values]

    def ports(self, e):
        return e.ports + [v for a in e.port_aliases if self.aliases[a].enabled for v in self.aliases[a].values] if e.ports or e.port_aliases else None

    def box(self, r):
        """The points a rule takes in each dimension. Any of them empty: it takes nothing."""
        def end(e):
            if not e.addresses and not e.address_aliases:
                return set(self.addresses)
            nets = [ipaddress.ip_network(v) for v in self.values(e)]
            if e.invert and any(not self.aliases[a].enabled for a in e.address_aliases):
                return set()                         # "all but a group" is not "all" while the group is off
            return {a for a in self.addresses if any(a in n for n in nets if a.version == n.version) != e.invert}

        def port(e):
            names = self.ports(e)
            return {None, *self.spots} if names is None else {q for q in self.spots for p in names if int(p.split("-")[0]) <= q <= int(p.split("-")[-1])}
        family = {"any": (4, 6), "ipv4": (4,), "ipv6": (6,)}[r.family]
        s, d = ({a for a in end(e) if a.version in family} for e in (r.source, r.destination))
        both = {a.version for a in s} & {a.version for a in d}
        return (set(r.interfaces) & set(self.ways) if r.interfaces else set(self.ways), set(r.out_interfaces) & set(self.ways) if r.out_interfaces else set(self.ways),
                set(self.protocols) if r.protocol == "any" else {"tcp", "udp"} if r.protocol == "tcp_udp" else {r.protocol},
                {a for a in s if a.version in both}, {a for a in d if a.version in both}, port(r.source), port(r.destination),
                {t for t in self.times if not r.schedule or r.schedule.covers(t)})

    def first(self, packet, boxes):
        return next((r for r, b in zip(self.rules, boxes) if all(x in y for x, y in zip(packet, b))), None)

    def packet(self, rng, box=None):
        full = (set(self.ways), set(self.ways), set(self.protocols), set(self.addresses), set(self.addresses), {None, *self.spots}, {None, *self.spots}, set(self.times))
        p = [rng.choice(sorted(x, key=str)) for x in box or full]
        if p[3].version != p[4].version:
            p[4] = rng.choice([a for a in self.addresses if a.version == p[3].version])
        if p[2] not in ("tcp", "udp"):
            p[5] = p[6] = None
        else:
            p[5], p[6] = p[5] or 40000, p[6] or 40001
        return tuple(p)


def crowded(rng):
    """A few rules over very few addresses and ports, so that they hide each other in every way."""
    doc = {"interfaces": [{"id": i, "device": f"{i}0", "role": r, "mode": "static", "addresses": {"a": [a]}} for i, r, a in
                          (("lan", "lan", "10.0.0.1/24"), ("cam", "opt", "10.0.1.1/24"), ("wan1", "wan", "198.51.100.2/24"))],
           "gateways": [{"id": "g1", "interface": "wan1", "address": "198.51.100.1", "monitor": "1.1.1.1"}],
           "firewall": {"aliases": [{"id": "ips", "kind": "address", "values": ["10.0.0.8/30", "10.0.0.40"]}, {"id": "seis", "kind": "address", "values": ["2001:db8::/64"]},
                                    {"id": "vazio", "kind": "address", "values": []}, {"id": "web", "kind": "port", "values": ["80", "443"]}], "rules": []}}
    end = lambda: {"addresses": rng.choice(([], [], ["10.0.0.0/24"], ["10.0.0.8/29"], ["10.0.0.9"], ["10.0.0.0/25", "10.0.0.128/25"], ["2001:db8::1"], ["10.0.0.9", "2001:db8::/64"])),
                   "address_aliases": rng.choice(([], [], [], ["ips"], ["seis"], ["ips", "seis"], ["vazio"])), "invert": rng.random() < .15}
    for n in range(rng.randrange(2, 9)):
        proto = rng.choice(("any", "any", "tcp", "udp", "tcp_udp", "icmp", "esp"))
        dest = end()
        if proto in ("tcp", "udp", "tcp_udp"):
            dest.update(ports=rng.choice(([], ["80"], ["80-90"], ["443", "80-85"], ["79"], ["80-84", "85-90"])), port_aliases=rng.choice(([], [], ["web"])))
        doc["firewall"]["rules"].append({"id": f"r{n}", "enabled": rng.random() < .93, "action": rng.choice(("allow", "drop", "reject")), "interfaces": rng.choice(([], ["lan"], ["lan", "cam"], ["cam"])),
                                         "out_interfaces": rng.choice(([], [], ["wan1"])), "family": rng.choice(("any", "any", "ipv4", "ipv6")), "protocol": proto, "source": end(), "destination": dest,
                                         "schedule": rng.choice((None, None, None, {"days": [0, 1, 2, 3, 4], "start": "08:00", "end": "18:00"}, {"start": "20:00", "end": "06:00"}))})
    return doc


# ---------- the families: each takes a seed and returns how many things it checked ----------
def healthy(seed):
    """An office with nothing wrong: nothing at all may be said, on either firewall."""
    doc = planted.office(random.Random(seed))
    for node in "ab" if doc["ha"]["enabled"] else "a":
        assert ids(doc, node) == set(), f"seed {seed}: false alarm"
    return 1


def corrected(seed, doc, found):
    """Each button "Corrigir": solves its own item, brings nothing new, touches one thing only and may be pressed twice."""
    n, before = 0, {f["id"] for f in found}
    doc = json.loads(parse(doc).json())
    for f in found:
        if not f["change"]:
            continue
        after = propose(doc, f["change"])
        left = ids(after)
        assert f["id"] not in left, f"seed {seed}: {f['id']} is still there after its correction"
        assert not {i for i in left - before if i.partition(":")[0] != "rule.unreachable"}, f"seed {seed}: {f['id']} brought {left - before}"
        assert propose(after, f["change"]) == after, f"seed {seed}: {f['id']} twice"
        touched = {(op.get("list") or op["path"]) for op in f["change"]["ops"]}
        here, there = copy.deepcopy(doc), copy.deepcopy(after)
        for path in touched:                         # everything outside of the one item named by the button is the same
            head, _, last = path.rpartition(".")
            a, b = ((planted.at(d, head) if head else d) for d in (here, there))
            one = {op["id"] if "id" in op else op["put"]["id"] for op in f["change"]["ops"] if "list" in op}
            if one:
                a[last], b[last] = ([x for x in d[last] if x["id"] not in one] for d in (a, b))
            else:
                a.pop(last), b.pop(last)
        assert here == there, f"seed {seed}: {f['id']} touched something else"
        n += 1
    return n


def single(seed):
    """Every mistake alone, in the same office: found, and nothing else said."""
    n = 0
    for name, plant in planted.DEFECTS.items():
        rng = random.Random(seed)
        doc = planted.office(rng)
        want = plant(doc, rng)
        if want:
            found = analysis.findings(parse(doc), "a")
            assert {f["id"] for f in found} == want, f"seed {seed}: {name}"
            corrected(f"{seed} {name}", doc, found)
            n += 1
    return n


def together(seed):
    doc, names, want = planted.combined(random.Random(seed))
    found = analysis.findings(parse(doc), "a")
    assert {f["id"] for f in found} == want, f"seed {seed}: {names}"
    corrected(f"{seed} {names}", doc, found)
    return 1


def rules(seed):
    """What is said of each rule against the plain reading, and where each of 60 connections ends."""
    rng = random.Random(seed)
    doc = crowded(rng)
    cfg, plain = parse(doc), Plain(doc)
    boxes = [plain.box(r) for r in plain.rules]
    said = {f["id"].partition(":")[2]: f for f in analysis.rule_findings(cfg, "a") if f["kind"] in ("rule.empty", "rule.repeated", "rule.unreachable")}
    for n, (r, b) in enumerate(zip(plain.rules, boxes)):
        void = not all(b)
        hidden = not void and any(all(x >= y for x, y in zip(c, b)) for c in boxes[:n] if all(c))
        kind = said.get(r.id, {}).get("kind")
        if kind == "rule.empty":
            assert void, f"seed {seed}: {r.id} is not empty"
        elif kind:
            assert hidden, f"seed {seed}: {r.id} is used"
        else:
            assert not void, f"seed {seed}: {r.id} takes nothing and nobody said"
            assert not hidden or not careful(plain, n, boxes), f"seed {seed}: {r.id} is never used and nobody said"
    for k in range(60):
        full = [b for b in boxes if all(b)]
        p = plain.packet(rng, rng.choice(full) if full and k % 3 else None)
        r = plain.first(p, boxes)
        got = analysis.decide(cfg, "a", p[0], p[1], str(p[3]), str(p[4]), p[2], p[6], p[7], lambda *_: False)
        assert (got[0], got[1] and got[1].id) == (r.action if r else "drop", r and r.id), f"seed {seed}: {p}"
    # a correction of the order changes only what the rule named by it takes
    whole = json.loads(cfg.json())
    for f in said.values():
        if f["change"]:
            other = Plain(propose(whole, f["change"]))
            other.addresses, other.spots = plain.addresses, plain.spots
            after, mine = [other.box(r) for r in other.rules], next(b for r, b in zip(plain.rules, boxes) if r.id == f["id"].partition(":")[2])
            for _ in range(30):
                p = plain.packet(rng, rng.choice([b for b in boxes if all(b)]))
                x, y = plain.first(p, boxes), other.first(p, after)
                if f["kind"] == "rule.repeated" or not all(a in b for a, b in zip(p, mine)):
                    assert (x and (x.action, x.gateway)) == (y and (y.action, y.gateway)), f"seed {seed}: {f['id']} changed {p}"
    return 1


def careful(plain, n, boxes):
    """Is rule n hidden by one that lists the same things? The panel does not say it when the reason is only that the list
    happens to name every network, interface or hour that exists today."""
    b, r = boxes[n], plain.rules[n]
    for a, c in zip(plain.rules[:n], boxes[:n]):
        if all(c) and all(x >= y for x, y in zip(c, b)):
            if (not a.interfaces or r.interfaces) and (not a.out_interfaces or r.out_interfaces) and (a.schedule in (None, r.schedule)) \
                    and all(not (e.addresses or e.address_aliases) or (f.addresses or f.address_aliases) and not e.invert and not f.invert for e, f in ((a.source, r.source), (a.destination, r.destination))):
                return True
    return False


FAMILIES = {"healthy": (healthy, 400), "single": (single, 12), "together": (together, 300), "rules": (rules, 400)}


@pytest.mark.parametrize("family", FAMILIES)
@pytest.mark.parametrize("part", range(4))
def test_generated(family, part):
    check, many = FAMILIES[family]
    assert sum(check(s) for s in range(part * 100000, part * 100000 + many // 4)) >= many // 4


def test_every_kind_is_planted():
    source = Path(analysis.__file__).read_text()
    import re
    kinds = set(re.findall(r'finding\("([a-z.]+[a-z0-9_]*)"', source)) | {"dhcp.single_router", "dhcp.single_dns"}
    assert kinds == {k for f in planted.DEFECTS.values() for k in f.kinds}


def test_offices_of_the_panel():
    import mock
    assert {i for n in "ab" for i in ids(json.loads(mock.demo().json()), n)} == {"vpn.no_rule:casa", "notify.nobody"}      # the first is true: see the demo
    assert ids(json.loads(Config().json())) == {"notify.nobody"}
    from test_wizard import FULL
    assert ids(json.loads(wizard.build(FULL).json())) == {"notify.nobody"}


def test_the_index_finds_the_same_rule_as_comparing_all():
    """Before.cover() against the plain comparison of each rule with every one above it."""
    hidden = 0
    for seed in range(600):
        rng = random.Random(70_000 + seed)
        doc = crowded(rng)
        for part in "abc":                           # deeper than the other tests need
            doc["firewall"]["rules"] += [{**r, "id": part + r["id"]} for r in crowded(rng)["firewall"]["rules"]]
        cfg = Config.parse_obj(doc)
        rs = analysis._Ruleset(cfg, "a")
        above, flats = analysis.Before(), []
        for r in cfg.firewall.rules:
            if r.enabled and rs.match(r):
                b = analysis.Flat(r, rs)
                want = next((x for x in flats if x.covers(b)), None)
                assert above.cover(b) is want, f"seed {seed}: {r.id}"
                hidden += want is not None
                above.add(b)
                flats.append(b)
    assert hidden > 200


def test_a_big_office_is_read_quickly():
    doc = planted.office(random.Random(1))
    doc["firewall"]["rules"][:0] = [planted.rule(f"x{n}", "drop", source={"addresses": [f"10.{n >> 8}.{n & 255}.10"]}, destination={"ports": [str(2000 + n)]}) for n in range(600)]
    began = time.monotonic()
    assert ids(doc) == set()
    assert time.monotonic() - began < 8             # about 2 s on a laptop; the panel reads it again only when the configuration changes


if __name__ == "__main__":
    start, many = int(sys.argv[1]), int(sys.argv[2])
    for name, (check, _) in FAMILIES.items():
        began, n = time.monotonic(), 0
        for s in range(start, start + (max(1, many // 50) if name == "single" else many)):
            n += check(s)
        print(f"{name}: {n} cases, {time.monotonic() - began:.0f} s", flush=True)
