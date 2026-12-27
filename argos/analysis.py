"""What is wrong or contradictory in a configuration, and what the rules do to one connection.

Pure: a Config in, findings out, no look at the system (argos/diagnosis.py does that). A finding must be true whatever
the network looks like: when something cannot be known from the document alone, nothing is said.

A finding: {id, kind, level: error | warn | info, title, effect, how, link, change}. `link` is a screen of the panel.
`change` is what the button "Corrigir" puts in the draft, for the person to review and apply like any other edit:
{label, ops: [{list, id, set | before | drop} | {list, put} | {path, value}]}.
"""
import ipaddress
from datetime import datetime
from itertools import combinations
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from .model import Alias, Config, Endpoint, Interface, PortForward, Rule
from .modules.dns import suffixes
from .modules.firewall import FED, _doh, _nets, _Ruleset

Finding = Dict[str, Any]
VPNS = (("wireguard", "wireguard", "WireGuard"), ("openvpn", "openvpn", "OpenVPN"),
        ("openvpn_links", "openvpn", "OpenVPN"), ("ipsec", "ipsec", "IPsec"))


def finding(kind: str, key: str, level: str, title: str, effect: str, how: str, link: str, change: Optional[dict] = None) -> Finding:
    return {"id": f"{kind}:{key}" if key else kind, "kind": kind, "level": level, "title": title, "effect": effect, "how": how,
            "link": link, "change": change}


def fix(label: str, list_: str, id_: str, **op: Any) -> dict:
    return {"label": label, "ops": [{"list": list_, "id": id_, **op}]}


def name(x: Any) -> str:
    return getattr(x, "description", "") or getattr(x, "name", "") or x.id


def host(address: str) -> str:
    return address.partition("/")[0]


def networks_of(i: Interface) -> list:
    """The networks configured on an interface, whichever firewall has them, without repeating."""
    return list(dict.fromkeys(ipaddress.ip_interface(a).network for l in i.addresses.values() for a in l))


def shared_ips(cfg: Config) -> Dict[str, str]:
    return {host(v.address): v.interface for v in cfg.ha.virtual_ips if v.enabled} if cfg.ha.enabled else {}


def own(cfg: Config) -> Dict[str, str]:
    """Addresses of the firewalls themselves -> interface id."""
    return {**{host(a): i.id for i in cfg.all_interfaces() if i.enabled for l in i.addresses.values() for a in l}, **shared_ips(cfg)}


def reachable(cfg: Config) -> Optional[list]:
    """Every network an address may be in. None when one of them is not in the document: then nobody can say that an address is lost."""
    if cfg.has("frr") or any(not i.addresses for i in cfg.by_role("lan", "opt", "sync")):
        return None                                  # with frr a neighbour may announce any network
    more = [r.network for r in cfg.static_routes if r.enabled]
    more += [n for t in cfg.vpn.wireguard for p in t.peers for n in p.networks]
    more += [n for t in cfg.vpn.openvpn_links for n in t.networks] + [n for t in cfg.vpn.ipsec for n in t.remote_networks]
    return [n for i in cfg.all_interfaces() if i.enabled for n in networks_of(i)] + [ipaddress.ip_network(n) for n in more]


def inside(address: str, nets: list) -> bool:
    a = ipaddress.ip_address(address)
    return any(a in n for n in nets)


# ---------- rules ----------
def _spans(ports: List[str]) -> List[Tuple[int, int]]:
    out: List[Tuple[int, int]] = []
    for lo, hi in sorted((int(a), int(b or a)) for a, _, b in (p.partition("-") for p in ports)):
        if out and lo <= out[-1][1] + 1:
            out[-1] = out[-1][0], max(hi, out[-1][1])
        else:
            out.append((lo, hi))
    return out


class Side:
    """One end of a rule: the addresses and ports it takes."""

    def __init__(self, e: Endpoint, aliases: Dict[str, Alias]):
        used = [aliases[a] for a in e.address_aliases if a in aliases]
        self.any = not e.addresses and not e.address_aliases
        self.fed = {a.id for a in used if a.kind in FED}
        values = e.addresses + [x for a in used if a.kind not in FED for x in a.values]
        self.nets = [ipaddress.ip_network(n) for v in (4, 6) for n in _nets(values, v)]
        self.invert = e.invert and not self.any
        ports = e.ports + [x for a in e.port_aliases if a in aliases for x in aliases[a].values]
        self.ports = _spans(ports) if e.ports or e.port_aliases else None

    def holds(self, b: "Side") -> bool:
        """Does every address and port of b fit here?"""
        if self.ports is not None and (b.ports is None or not all(any(lo <= x and y <= hi for lo, hi in self.ports) for x, y in b.ports)):
            return False
        if self.any:
            return True
        if b.any:
            return False
        if b.invert:
            return self.invert and self.nets == b.nets and self.fed == b.fed
        if self.invert:
            return not self.fed and not b.fed and not any(x.version == y.version and x.overlaps(y) for x in self.nets for y in b.nets)
        return b.fed <= self.fed and all(any(x.version == n.version and x.subnet_of(n) for n in self.nets) for x in b.nets)


class Flat:
    """A rule ready to be compared with others."""

    def __init__(self, r: Rule, rs: _Ruleset):
        self.rule = r
        self.into, self.out = (set(rs.devices(x)) for x in (r.interfaces, r.out_interfaces))
        self.source, self.destination = Side(r.source, rs.aliases), Side(r.destination, rs.aliases)
        self.protocol = {"tcp_udp": {"tcp", "udp"}, "any": None}.get(r.protocol, {r.protocol})
        self.families = {"any": {4, 6}, "ipv4": {4}, "ipv6": {6}}[r.family]
        for s in (self.source, self.destination):
            if not s.any and not s.invert and not s.fed:
                self.families = self.families & {n.version for n in s.nets}
        for s in (self.source, self.destination):
            s.nets = [n for n in s.nets if n.version in self.families]
        ports = self.destination.ports
        self.low, self.high = (0, 65536) if ports is None else (ports[0][0], ports[-1][1]) if ports else (1, 0)

    def covers(self, b: "Flat") -> bool:
        a = self
        return (not (a.rule.max_conn_per_source and a.rule.action != "allow")      # such a block only acts above the limit
                and a.rule.direction == b.rule.direction and a.families >= b.families
                and (not a.into or bool(b.into) and a.into >= b.into) and (not a.out or bool(b.out) and a.out >= b.out)
                and (a.protocol is None or b.protocol is not None and a.protocol >= b.protocol)
                and (a.rule.schedule is None or a.rule.schedule == b.rule.schedule)
                and a.source.holds(b.source) and a.destination.holds(b.destination))


class Before:
    """The rules above, found by address. A rule can only hide another if it takes the first network of each side of it, so
    each rule is compared with the few that do and not with all of them: a thousand rules are half a million pairs."""

    def __init__(self) -> None:
        self.rules: List[Flat] = []
        self.sides: Tuple[dict, dict] = ({}, {})     # source, destination: (version, prefix, network) -> positions
        self.wide: Tuple[List[int], List[int]] = ([], [])

    def add(self, f: Flat) -> None:
        for s, table, wide in zip((f.source, f.destination), self.sides, self.wide):
            if s.any or s.invert or s.fed:
                wide.append(len(self.rules))
            else:
                for net in {(n.version, n.prefixlen, int(n.network_address)) for n in s.nets}:
                    table.setdefault(net, []).append(len(self.rules))
        self.rules.append(f)

    def cover(self, b: Flat) -> Optional[Flat]:
        """The first rule above that takes everything b takes."""
        near = []
        for s, table, wide in zip((b.source, b.destination), self.sides, self.wide):
            if s.any or s.invert or not s.nets:
                near.append(wide)
            else:
                n, size, at = s.nets[0], s.nets[0].max_prefixlen, int(s.nets[0].network_address)
                near.append(wide + [k for p in range(n.prefixlen + 1) for k in table.get((n.version, p, at >> size - p << size - p), ())])
        rules, low, high = self.rules, b.low, b.high
        return next((a for a in map(rules.__getitem__, sorted(min(near, key=len))) if a.low <= low and high <= a.high and a.covers(b)), None)


def _same_effect(a: Rule, b: Rule) -> bool:
    return (a.action, a.gateway, a.qos_class, a.max_conn_per_source) == (b.action, b.gateway, b.qos_class, b.max_conn_per_source)


def rule_findings(cfg: Config, node: str) -> List[Finding]:
    """shortcut: a rule hidden by several others together is not noticed, only by a single one; compare unions if it ever matters."""
    out, rs = [], _Ruleset(cfg, node)
    link = lambda r: "regras/firewall" if r.direction == "input" else "regras"
    here, live = {r.id for r in rs.rules}, []
    for r in cfg.firewall.rules:
        if not r.enabled or r.id not in here:        # not here: of a VPN without its package, which has a finding of its own
            continue
        if rs.match(r):
            live.append(Flat(r, rs))
            continue
        used = {x for e in (r.source, r.destination) for x in e.address_aliases + e.port_aliases}
        off = next((name(a) for a in cfg.firewall.aliases if a.id in used and (not a.enabled or not a.values)), None)
        out.append(finding("rule.empty", r.id, "warn", f"A regra \"{name(r)}\" não vale para nada",
                           f"O grupo \"{off}\", usado por ela, está desligado ou vazio." if off else
                           "A origem e o destino dela não combinam, como IPv4 de um lado e IPv6 do outro.",
                           "Ligue ou preencha o grupo usado pela regra, ou desligue a regra." if off else "Corrija a origem ou o destino da regra.",
                           "grupos" if off else link(r)))
    first: Dict[str, Flat] = {}
    above = Before()
    for b in live:
        a = above.cover(b)
        above.add(b)
        if not a:
            continue
        first[b.rule.id] = a
        x, y = name(a.rule), name(b.rule)
        if _same_effect(a.rule, b.rule):
            out.append(finding("rule.repeated", b.rule.id, "info", f"A regra \"{y}\" repete a regra \"{x}\"",
                               "As duas fazem o mesmo, e só a primeira é usada. Não atrapalha, mas confunde quem for alterar.",
                               "Desligue a repetida: nada muda na rede.", link(b.rule),
                               fix("Desligar a regra repetida", "firewall.rules", b.rule.id, set={"enabled": False})))
            continue
        opposite = (a.rule.action == "allow") != (b.rule.action == "allow")
        lost = "o que ela deveria liberar está bloqueado" if b.rule.action == "allow" else "o que ela deveria bloquear está passando"
        change = None if b.covers(a) else fix(f"Mover para antes de \"{x}\"", "firewall.rules", b.rule.id, before=a.rule.id)
        out.append(finding("rule.unreachable", b.rule.id, "error" if opposite else "warn", f"A regra \"{y}\" nunca é usada",
                           f"A regra \"{x}\" vem antes e já decide tudo o que ela pega" + (f": {lost}." if opposite else ", com outro link, limite ou prioridade."),
                           "Mova a regra para antes da outra, se é ela que deve valer." if change else
                           "As duas pegam exatamente o mesmo e pedem coisas diferentes. Fique só com uma.", link(b.rule), change))
    # Nobody gets out: every permission from the inside to a link is missing or hidden.
    lan, wan = ({i.l3_device for i in cfg.by_role(*r)} for r in (("lan", "opt"), ("wan",)))
    exits = [f for f in live if f.rule.action == "allow" and f.rule.direction == "forward" and (not f.into or f.into & lan) and (not f.out or f.out & wan)]
    if lan and wan and not any(f.rule.id not in first or first[f.rule.id].rule.action == "allow" for f in exits):
        by = next((name(first[f.rule.id].rule) for f in exits), None)
        out.append(finding("rule.no_exit", "", "error", "Nenhuma regra deixa os computadores saírem para a internet",
                           "O que nenhuma regra libera é bloqueado. Os computadores ficam sem internet, mesmo com o link funcionando.",
                           f"A regra \"{by}\" vem antes e bloqueia tudo. Mude a ordem ou desligue essa regra." if by else
                           "Crie ou ligue uma regra que libere a rede interna para a internet.", "regras"))
    ports = {cfg.system.web_port, cfg.system.ssh_port}
    for f in live:
        r = f.rule
        if (r.action == "allow" and r.direction == "input" and wan and (not f.into or f.into & wan) and f.source.any and r.id not in first
                and (f.protocol is None or "tcp" in f.protocol)
                and (f.destination.ports is None or any(lo <= p <= hi for p in ports for lo, hi in f.destination.ports))):
            keep = [i.id for i in cfg.by_role("lan", "opt", "vpn") if not r.interfaces or i.id in r.interfaces]
            out.append(finding("rule.panel_open", r.id, "error", f"A regra \"{name(r)}\" abre o painel ou o SSH para a internet inteira",
                               "Qualquer pessoa no mundo pode tentar a senha do firewall.",
                               "Limite a regra às redes internas, ou informe de quais endereços o acesso pode vir. Para entrar de fora, prefira a VPN.",
                               "regras/firewall", fix("Deixar só as redes internas", "firewall.rules", r.id, set={"interfaces": keep}) if keep else None))
    off = {g.id: name(g) for g in cfg.gateways if not g.enabled}
    out += [finding("rule.link_off", f.rule.id, "warn", f"A regra \"{name(f.rule)}\" escolhe um link que está desligado",
                    f"O link {off[f.rule.gateway]} está desligado, e o tráfego dessa regra sai por qualquer outro.",
                    "Escolha outro link na regra, ou ligue esse.", "regras") for f in live if f.rule.gateway in off]
    return out


# ---------- port forwards ----------
def _wanted_ports(p: PortForward) -> Tuple[int, int]:
    lo, _, hi = (p.external_port or "0").partition("-")
    return int(lo), int(hi or lo)


def _protocols(p: PortForward) -> Set[str]:
    return {"tcp", "udp"} if p.protocol == "tcp_udp" else {p.protocol}


def pf_name(p: PortForward) -> str:
    return p.description or (f"porta {p.external_port}" if p.external_port else p.id)


def nat_findings(cfg: Config, node: str) -> List[Finding]:
    out, mine, nets, rs = [], own(cfg), reachable(cfg), _Ruleset(cfg, node)
    forwards = [p for p in cfg.firewall.port_forwards if p.enabled and cfg.iface(p.interface)]
    live = [Flat(r, rs) for r in rs.rules if r.direction == "forward" and rs.match(r)]
    web_devices = set(rs.web_devices())
    turn_off = lambda p, label: fix(label, "firewall.port_forwards", p.id, set={"enabled": False})
    for p in forwards:
        i, title = cfg.iface(p.interface), f"O redirecionamento \"{pf_name(p)}\""
        if not i.enabled:
            out.append(finding("nat.interface_off", p.id, "warn", f"{title} está em uma interface desligada",
                               f"A interface {name(i)} está desligada, e nada chega por ela.", "Escolha outra interface ou desligue o redirecionamento.",
                               "nat", turn_off(p, "Desligar o redirecionamento")))
            continue
        if p.target in mine:
            out.append(finding("nat.to_itself", p.id, "error", f"{title} aponta para o próprio firewall",
                               f"{p.target} é o endereço do ARGOS, não de um servidor.", "Troque o destino pelo IP do aparelho que deve receber a conexão.", "nat"))
        elif nets is not None and not inside(p.target, nets):
            out.append(finding("nat.lost", p.id, "error", f"{title} aponta para um IP que não existe nas suas redes",
                               f"{p.target} não faz parte de nenhuma rede do ARGOS. Quem acessa de fora não chega a lugar nenhum.",
                               "Corrija o IP de destino. Se ele fica atrás de outro roteador, cadastre a rota até lá.", "nat"))
        if not p.external_port:
            continue
        lo, hi = _wanted_ports(p)
        taken = next((s for s in cfg.service_inputs() if s.port and lo <= s.port <= hi and s.protocol in _protocols(p) and not s.sources
                      and (s.interfaces is None or p.interface in s.interfaces)), None) if not p.source and not p.external_address else None
        if taken:
            vpn = next((name(t) for k, _, _ in VPNS[:2] for t in getattr(cfg.vpn, k) if t.enabled and t.port == taken.port), None)
            out.append(finding("nat.takes_service", p.id, "error", f"{title} tira a porta {taken.port} de um serviço do ARGOS",
                               (f"A VPN \"{vpn}\"" if vpn else "Um serviço do próprio ARGOS") + " usa essa mesma porta, e as conexões dela vão para o aparelho interno.",
                               "Use outra porta na internet para o redirecionamento.", "nat"))
        panel = next((x for x in (cfg.system.web_port, cfg.system.ssh_port) if lo <= x <= hi), None)
        if panel and "tcp" in _protocols(p) and i.l3_device in web_devices:
            out.append(finding("nat.panel_port", p.id, "warn", f"{title} usa a porta do próprio ARGOS",
                               f"A porta {panel} nessa interface abre o painel ou o SSH, e o redirecionamento não funciona.",
                               "Use outra porta na internet para o redirecionamento.", "nat"))
        # The user's rules come before the redirects: one of them may block everything this one would let in.
        first = p.target_port or lo
        want = Flat(Rule(id="x", action="allow", interfaces=[p.interface], protocol=p.protocol, source=Endpoint(addresses=p.source),
                         destination=Endpoint(addresses=[p.target], ports=[f"{first}-{first + hi - lo}" if hi > lo else str(first)])), rs)
        at = next((n for n, f in enumerate(live) if f.covers(want)), None)
        if at is not None and live[at].rule.action != "allow" and not any(f.rule.action == "allow" and f.destination.holds(want.destination) for f in live[:at]):
            out.append(finding("nat.blocked", p.id, "error", f"{title} é barrado pela regra \"{name(live[at].rule)}\"",
                               "A regra bloqueia o que vem da internet antes de o redirecionamento valer.",
                               "Mude a regra, ou crie antes dela uma que libere esse destino e essa porta.", "regras"))
    for a, b in combinations(forwards, 2):
        (a0, a1), (b0, b1) = _wanted_ports(a), _wanted_ports(b)
        if (a.interface == b.interface and a.external_address in (None, b.external_address) and _protocols(a) >= _protocols(b) and a0 <= b0 and b1 <= a1
                and Side(Endpoint(addresses=a.source), {}).holds(Side(Endpoint(addresses=b.source), {}))
                and ipaddress.ip_address(a.target).version == ipaddress.ip_address(b.target).version):
            out.append(finding("nat.repeated", b.id, "warn", f"O redirecionamento \"{pf_name(b)}\" nunca é usado",
                               f"\"{pf_name(a)}\" vem antes, na mesma porta, e leva tudo para {a.target}.",
                               "Use outra porta na internet em um deles, ou desligue o que sobra.", "nat", turn_off(b, "Desligar o que não é usado")))
    for n in cfg.firewall.one_to_one:
        i = cfg.iface(n.interface)
        if not n.enabled or not i or not i.enabled:
            continue
        if nets is not None and not inside(host(n.internal), nets):
            out.append(finding("nat.lost", f"1a1.{n.id}", "error", f"O NAT um para um \"{name(n)}\" aponta para um IP que não existe nas suas redes",
                               f"{n.internal} não faz parte de nenhuma rede do ARGOS.", "Corrija o endereço interno.", "nat"))
        if host(n.external) in mine:
            out.append(finding("nat.whole_address", n.id, "warn", f"O NAT um para um \"{name(n)}\" usa o IP do próprio firewall",
                               f"O que chega em {n.external} vai para {n.internal}. VPN, redirecionamentos e serviços do ARGOS nesse IP podem parar de responder.",
                               "Use um IP público só para esse servidor, ou troque por um redirecionamento das portas necessárias.", "nat"))
    return out


# ---------- networks and links ----------
def network_findings(cfg: Config) -> List[Finding]:
    out, mine = [], own(cfg)
    gateways = [g for g in cfg.gateways if g.enabled]
    for i in cfg.by_role("wan"):
        if i.mode == "unmanaged" or any(g.interface == i.id for g in gateways):
            continue                                 # unmanaged: Debian may have a route of its own
        change = None
        if i.mode in ("dhcp", "pppoe") and not any(g.interface == i.id for g in cfg.gateways):
            used = {g.monitor for g in cfg.gateways}
            change = {"label": "Criar o gateway deste link", "ops": [{"list": "gateways", "put": {
                "id": f"gw_{i.id}"[:31], "interface": i.id, "address": "dhcp", "tier": min(5, max((g.tier for g in gateways), default=0) + 1),
                "description": name(i)[:200], "monitor": next((m for m in ("1.1.1.1", "8.8.8.8", "9.9.9.9") if m not in used), "1.0.0.1")}}]}
        out.append(finding("link.no_gateway", i.id, "warn" if gateways else "error", f"O link {name(i)} está sem gateway",
                           "O ARGOS não sabe para onde mandar o tráfego por ele." + ("" if gateways else " Nenhum computador sai para a internet."),
                           "Cadastre ou ligue o gateway do link: o IP do modem ou roteador da operadora.", "links", change))
    for g in gateways:
        i = cfg.iface(g.interface)
        if not i:
            continue
        if not i.enabled:
            out.append(finding("link.interface_off", g.id, "warn", f"O link {name(g)} usa uma interface desligada",
                               f"A interface {name(i)} está desligada: este link nunca vai subir.", "Ligue a interface em Rede, ou desligue o link.", "links",
                               fix("Desligar o link", "gateways", g.id, set={"enabled": False})))
            continue
        nets = networks_of(i)
        if g.address in ("dhcp", "ra"):
            if g.address == "dhcp" and i.mode == "static":
                out.append(finding("link.no_lease", g.id, "error", f"O link {name(g)} espera um gateway automático, mas o IP dele é fixo",
                                   "Com IP fixo a operadora não informa o gateway, e o link nunca funciona.",
                                   "Informe no link o IP do modem ou roteador da operadora.", "links"))
        elif g.address in mine:
            out.append(finding("link.own_gateway", g.id, "error", f"O gateway do link {name(g)} é o próprio firewall",
                               f"{g.address} é um endereço do ARGOS. O tráfego não tem para onde ir.", "Informe o IP do modem ou roteador da operadora.", "links"))
        elif i.mode == "static" and nets and not ipaddress.ip_address(g.address).is_link_local and not inside(g.address, nets):
            out.append(finding("link.outside", g.id, "error", f"O gateway do link {name(g)} está fora da rede dele",
                               f"{g.address} não faz parte de {', '.join(map(str, nets))}. O ARGOS não consegue falar com ele.",
                               "Confira o IP e a máscara da interface e o IP do gateway com os dados da operadora.", "links"))
        local = next((x for x in cfg.by_role("lan", "opt") if inside(g.monitor, networks_of(x))), None)
        if local:
            out.append(finding("link.monitor_inside", g.id, "error", f"O link {name(g)} é testado com um IP da rede interna",
                               f"{g.monitor} fica em {name(local)}. O teste não diz nada sobre a internet.",
                               "Use um endereço da internet para o teste, como 1.1.1.1.", "links"))
    near = [n for i in cfg.all_interfaces() if i.enabled for n in networks_of(i)]
    unknown = any(i.enabled and not i.addresses for i in cfg.interfaces)
    routes = [r for r in cfg.static_routes if r.enabled]
    for r in routes:
        net = ipaddress.ip_network(r.network)
        if r.via in mine:
            out.append(finding("route.itself", r.id, "error", f"A rota para {r.network} aponta para o próprio firewall",
                               f"{r.via} é um endereço do ARGOS.", "Informe o IP do outro roteador.", "rede/rotas"))
        elif not unknown and not inside(r.via, near) and not ipaddress.ip_address(r.via).is_link_local:
            out.append(finding("route.lost", r.id, "error", f"A rota para {r.network} passa por um IP que o ARGOS não alcança",
                               f"{r.via} não está em nenhuma rede deste firewall.", "Corrija o próximo salto da rota.", "rede/rotas"))
        clash = next((i for i in cfg.by_role("lan", "opt") for n in networks_of(i) if n.version == net.version and net.subnet_of(n)), None)
        if clash:
            out.append(finding("route.local", r.id, "error", f"A rota para {r.network} desvia a sua própria rede",
                               f"Essa rede já está ligada direto em {name(clash)}. Parte dos computadores pode deixar de responder.",
                               "Remova a rota, ou corrija a rede de destino.", "rede/rotas", fix("Desligar a rota", "static_routes", r.id, set={"enabled": False})))
    for a, b in combinations(routes, 2):
        if a.network == b.network and a.via != b.via:
            out.append(finding("route.repeated", b.id, "warn", f"Há duas rotas para {a.network}",
                               f"Uma passa por {a.via} e a outra por {b.via}. Só uma vale.", "Desligue a que não é usada.", "rede/rotas"))
    if cfg.system.web_interfaces and not any(i.id in cfg.system.web_interfaces for i in cfg.all_interfaces() if i.enabled):
        out.append(finding("panel.closed", "", "error", "O painel não abre em nenhuma interface ligada",
                           "As interfaces escolhidas para o painel estão desligadas, e ninguém consegue entrar.",
                           "Escolha em Sistema uma interface ligada, ou deixe a lista vazia para valer a rede interna.", "sistema"))
    wan_panel = [i for i in cfg.by_role("wan") if i.id in cfg.system.web_interfaces]
    if wan_panel:
        rest = [x for x in cfg.system.web_interfaces if x not in {w.id for w in wan_panel}]
        out.append(finding("panel.on_wan", "", "error", "O painel do ARGOS está aberto para a internet",
                           f"Ele responde em {', '.join(map(name, wan_panel))}. Qualquer pessoa no mundo pode tentar a senha.",
                           "Retire o link de internet das interfaces do painel e use a VPN para entrar de fora.", "sistema",
                           {"label": "Fechar o painel para a internet", "ops": [{"path": "system.web_interfaces", "value": rest}]}))
    return out


# ---------- DHCP ----------
def dhcp_findings(cfg: Config) -> List[Finding]:
    out, mine, vips = [], own(cfg), shared_ips(cfg)
    scopes = [s for s in cfg.dhcp if s.enabled and cfg.iface(s.interface)]
    v4 = lambda a: int(ipaddress.IPv4Address(a))
    screen = "rede/dhcp"
    for s in scopes:
        i, where = cfg.iface(s.interface), f"{s.range_start} a {s.range_end}"
        if not i.enabled:
            out.append(finding("dhcp.interface_off", s.id, "info", f"O DHCP de {name(i)} está em uma interface desligada",
                               "Ninguém recebe IP por ela.", "Ligue a interface ou desligue essa faixa.", screen))
            continue
        nets = [n for n in networks_of(i) if n.version == 4]
        home = next((n for n in nets if inside(s.range_start, [n])), None)
        if nets and not (home and inside(s.range_end, [home])):
            out.append(finding("dhcp.outside", s.id, "error", f"O DHCP de {name(i)} entrega IPs de outra rede",
                               f"A faixa {where} não cabe em {', '.join(map(str, nets))}. Os computadores ficam sem rede ou com um IP que não funciona.",
                               "Ajuste a faixa para dentro da rede da interface.", screen))
            continue
        net = ipaddress.ip_network(f"{s.range_start}/{s.netmask}", strict=False)
        if home and home != net:
            out.append(finding("dhcp.mask", s.id, "error", f"A máscara do DHCP de {name(i)} é diferente da máscara da interface",
                               f"O DHCP informa {net} e a interface usa {home}. Parte da rede não se enxerga.", "Use a mesma máscara nos dois lugares.", screen,
                               fix(f"Usar {home.netmask}", "dhcp", s.id, set={"netmask": str(home.netmask)})))
        gate = s.router
        if gate and not inside(gate, [home or net]):
            out.append(finding("dhcp.router_outside", s.id, "error", f"O DHCP de {name(i)} informa um gateway de outra rede",
                               f"{gate} está fora de {home or net}. Os computadores recebem IP, mas ficam sem internet.",
                               "Deixe o gateway vazio, para o ARGOS informar o dele.", screen,
                               fix("Usar o endereço do ARGOS", "dhcp", s.id, set={"router": None})))
        # In a pair, what the computers are told to use has to survive the loss of either firewall.
        shared = next((v for v in vips if home and inside(v, [home])), None)
        for field, used, what in (("router", [gate] if gate else [], "gateway"), ("dns", s.dns, "DNS")):
            holders = [{n for n, l in x.addresses.items() if a in map(host, l)} for a in used for x in cfg.interfaces]
            nodes = set().union(*holders)
            if shared and used and all(a in mine and a not in vips for a in used) and len(nodes) == 1:
                out.append(finding(f"dhcp.single_{field}", s.id, "error", f"O DHCP de {name(i)} informa como {what} o IP de um só firewall",
                                   f"{', '.join(used)} é de um dos firewalls, e não o IP compartilhado {shared}. Quando o outro assumir, os computadores ficam sem internet.",
                                   f"Deixe o {what} vazio, para o ARGOS informar o IP compartilhado.", screen,
                                   fix(f"Usar {shared}", "dhcp", s.id, set={field: None if field == "router" else []})))
        if not cfg.dns.enabled and (not s.dns or set(s.dns) <= set(mine)):
            out.append(finding("dhcp.dns_off", s.id, "error", f"Os computadores de {name(i)} usam um DNS que está desligado",
                               "O DHCP informa o ARGOS como DNS, mas o DNS do ARGOS está desligado. Nenhum site abre pelo nome.",
                               "Ligue o DNS do ARGOS, ou informe outro servidor no DHCP.", "sites/servidor"))
        elif cfg.dns.enabled and s.dns and not cfg.dns.force_dns and all(ipaddress.ip_address(a).is_global for a in s.dns):
            out.append(finding("dhcp.skips_filter", s.id, "warn", f"Os computadores de {name(i)} não passam pelo filtro de sites",
                               f"O DHCP informa {', '.join(s.dns)} como DNS, e o ARGOS não está obrigando o uso do filtro.",
                               "Deixe o DNS da faixa vazio, para valer o do ARGOS.", screen, fix("Usar o DNS do ARGOS", "dhcp", s.id, set={"dns": []})))
        taken = sorted(a for a in mine if ":" not in a and v4(s.range_start) <= v4(a) <= v4(s.range_end))
        if taken:
            out.append(finding("dhcp.own_address", s.id, "warn", f"A faixa do DHCP de {name(i)} inclui o IP do próprio firewall",
                               f"{', '.join(taken)} está entre {where}. Um computador pode receber o mesmo IP e derrubar a rede.",
                               "Comece a faixa depois dos endereços do firewall.", screen))
    for a, b in combinations(scopes, 2):
        if a.interface == b.interface and v4(a.range_start) <= v4(b.range_end) and v4(b.range_start) <= v4(a.range_end):
            out.append(finding("dhcp.overlap", b.id, "error", "Duas faixas do DHCP se sobrepõem",
                               f"{a.range_start} a {a.range_end} e {b.range_start} a {b.range_end} têm endereços em comum.",
                               "Separe as faixas, ou fique só com uma.", screen))
    # A redirect to an address that DHCP may give to somebody else tomorrow.
    kept = {r.address for s in scopes for r in s.reservations if r.enabled}
    for p in cfg.firewall.port_forwards:
        if p.enabled and ":" not in p.target and p.target not in kept and any(v4(s.range_start) <= v4(p.target) <= v4(s.range_end) for s in scopes):
            out.append(finding("nat.moving_target", p.id, "warn", f"O destino do redirecionamento \"{pf_name(p)}\" pode mudar de IP",
                               f"{p.target} está na faixa automática do DHCP e não tem reserva. Se o aparelho receber outro IP, o acesso de fora para, ou cai em outro computador.",
                               "Reserve esse IP para o aparelho.", screen))
    return out


# ---------- two firewalls ----------
def pair_findings(cfg: Config) -> List[Finding]:
    ha, out = cfg.ha, []
    if not ha.enabled:
        return out
    for i in cfg.interfaces:
        a, b = (i.addresses.get(n) or [] for n in ("a", "b"))
        if not i.enabled:
            continue
        nets, title = networks_of(i), name(i)
        if i.mode == "static":
            same = {host(x) for x in a} & {host(x) for x in b}
            if same:
                out.append(finding("pair.same_address", i.id, "error", f"Os dois firewalls usam o mesmo IP em {title}",
                                   f"{', '.join(sorted(same))} está nos dois. Os dois respondem ao mesmo tempo, e a rede fica intermitente.",
                                   "Dê um IP próprio a cada firewall. O que é compartilhado é o IP virtual.", "rede"))
            elif bool(a) != bool(b):
                out.append(finding("pair.one_side", i.id, "error", f"Só um dos firewalls tem IP em {title}",
                                   f"Falta o endereço do firewall {ha.nodes['b' if a else 'a'].name}. Se ele assumir, essa rede para.",
                                   "Preencha o IP dos dois firewalls.", "rede"))
            elif {ipaddress.ip_interface(x).network for x in a} != {ipaddress.ip_interface(x).network for x in b}:
                out.append(finding("pair.other_network", i.id, "error", f"Os dois firewalls estão em redes diferentes em {title}",
                                   f"{', '.join(a)} e {', '.join(b)} não são da mesma rede. A troca de firewall não funciona ali.",
                                   "Use IPs da mesma rede e a mesma máscara.", "rede"))
            if i.role in ("lan", "opt") and a and not cfg.vips_on(i.id):
                out.append(finding("pair.no_vip", i.id, "error", f"{title} não tem IP virtual",
                                   "Os computadores usam o IP de um só firewall. Se ele cair, o outro assume e mesmo assim eles ficam sem internet.",
                                   "Crie um IP virtual nessa rede e use-o como gateway.", "ha"))
        for v in cfg.vips_on(i.id):
            address = host(v.address)
            if nets and not inside(address, nets):
                out.append(finding("pair.vip_outside", v.id, "error" if i.role != "wan" else "info", f"O IP virtual {address} está fora da rede de {title}",
                                   f"A rede ali é {', '.join(map(str, nets))}. " + ("Os computadores usam o IP virtual como gateway e não encontram a saída."
                                   if i.role != "wan" else "Está certo só se a operadora entregou esse IP à parte."), "Troque o IP virtual por um da mesma rede.", "ha"))
            if address in map(host, a + b):
                out.append(finding("pair.vip_taken", v.id, "error", f"O IP virtual {address} já é o IP de um dos firewalls",
                                   "O IP virtual precisa ser um terceiro endereço, que passa de um firewall para o outro.", "Use um IP livre da mesma rede.", "ha"))
    ends, sync = {n: x.sync_address for n, x in ha.nodes.items()}, cfg.iface(ha.sync_interface) if ha.sync_interface else None
    if ends.get("a") and ends.get("a") == ends.get("b"):
        out.append(finding("pair.same_sync", "", "error", "Os dois firewalls têm o mesmo endereço de sincronização",
                           "Cada um fala sozinho, e a configuração não é copiada.", "Informe um endereço para cada firewall.", "ha"))
    elif sync and sync.mode == "static":
        for n, x in ends.items():
            if x and x not in {host(a) for i in cfg.interfaces if i.enabled for a in i.addresses.get(n) or []}:
                out.append(finding("pair.sync_address", n, "error", f"O endereço de sincronização do firewall {ha.nodes[n].name} não existe nele",
                                   f"{x} não está em nenhuma interface dele. Os dois firewalls não se falam.", "Use o IP que ele tem na porta de sincronização.", "ha"))
    return out


# ---------- sites ----------
def dns_findings(cfg: Config) -> List[Finding]:
    out, dns, mine = [], cfg.dns, set(own(cfg)) | {"127.0.0.1", "::1"}
    if not dns.enabled:
        return out
    danger, screen = set(dns.danger_domains), "sites/politicas"
    for p in dns.policies:
        if not p.enabled or not p.filtering:
            continue
        allowed, both, under = set(p.allowed_domains), [], []
        for d in p.blocked_domains:
            by = next((x for x in suffixes(d) if x in allowed), None)
            if by:
                (both if by == d else under).append((d, by))
        if both:
            names = ", ".join(d for d, _ in both[:3]) + (f" e mais {len(both) - 3}" if len(both) > 3 else "")
            out.append(finding("dns.both", p.id, "error", f"{names}: liberado e bloqueado ao mesmo tempo no grupo {p.name}",
                               "A liberação vence: o site está aberto.", "Decida qual vale e apague o outro.", screen,
                               fix("Deixar bloqueado", "dns.policies", p.id, drop={"allowed_domains": [d for d, _ in both]})))
        if under:
            d, by = under[0]
            out.append(finding("dns.void_block", p.id, "warn", f"O bloqueio de {d}{f' e de mais {len(under) - 1}' if len(under) > 1 else ''} não vale no grupo {p.name}",
                               f"{by} está liberado, e a liberação vale para tudo o que termina com esse nome.",
                               "Libere só os endereços necessários, em vez do nome inteiro, ou apague o bloqueio.", screen))
        void = next(((d, by) for d in p.allowed_domains for by in suffixes(d) if by in danger), None)
        if void:
            out.append(finding("dns.void_allow", p.id, "warn", f"A liberação de {void[0]} não vale no grupo {p.name}",
                               f"{void[1]} está na sua lista de sites perigosos, que vence qualquer liberação.",
                               "Se o site é confiável, tire-o da lista de perigosos.", screen))
        if p.default_action == "deny" and not p.allowed_domains and not any(b.enabled and b.allows and b.id in p.blocklists for b in dns.blocklists):
            out.append(finding("dns.nothing_open", p.id, "error", f"O grupo {p.name} não abre nenhum site",
                               "Ele só abre o que está liberado, e a lista de liberados está vazia.", "Libere os sites necessários, ou troque o modo do grupo.", screen))
    # The same computer in two groups, once by its MAC and once by the address reserved for it.
    group = {c: p for p in dns.policies if p.enabled for c in p.clients}
    for r in (r for s in cfg.dhcp if s.enabled for r in s.reservations if r.enabled):
        a, b = group.get(r.mac.lower()), group.get(r.address)
        if a and b and a.id != b.id:
            out.append(finding("dns.two_groups", r.id, "warn", f"O aparelho {r.hostname or r.address} está em dois grupos de sites",
                               f"Pelo MAC ele está em {a.name}, e pelo IP {r.address} em {b.name}.", "Deixe o aparelho em um grupo só.", screen))
    loop = next((x for u in dns.upstreams if (x := u.partition("@")[0].partition("#")[0]) in mine), None) if dns.upstream_mode != "recursive" else None
    if loop:
        out.append(finding("dns.loop", "", "error", "O DNS do ARGOS pergunta para ele mesmo", f"O servidor externo {loop} é o próprio firewall. Os sites não abrem.",
                           "Informe servidores DNS de fora, como 1.1.1.1 e 9.9.9.9.", "sites/servidor"))
    for z in dns.forward_zones:
        if z.enabled and {x.partition("@")[0].partition("#")[0] for x in z.servers} & mine:
            out.append(finding("dns.zone_loop", z.id, "error", f"O domínio {z.domain} é encaminhado para o próprio firewall", "Os nomes desse domínio não resolvem.",
                               "Informe o IP do servidor que conhece esses nomes, como o do Windows Server.", "sites/nomes"))
    return out


# ---------- packages, VPN, notices ----------
def other_findings(cfg: Config, node: str) -> List[Finding]:
    out = []
    for field, package, label in VPNS:
        for t in getattr(cfg.vpn, field):
            if t.enabled and not cfg.has(package):
                out.append(finding("package.missing", f"{field}.{t.id}", "error", f"A VPN \"{name(t)}\" não funciona: falta um pacote",
                                   f"Ela está cadastrada, mas o pacote {label} não está instalado.", "Instale o pacote, ou desligue a VPN.", "pacotes"))
    # A tunnel that connects and then nothing passes. Links to other servers are left out: monitoring needs no rule of its own.
    rs = _Ruleset(cfg, node)
    allows = [r for r in rs.rules if r.action == "allow" and rs.match(r)]
    for field, package, _ in (VPNS[0], VPNS[1], VPNS[3]):
        for t in getattr(cfg.vpn, field) if cfg.has(package) else []:
            id_ = f"vpn_{t.id}"
            people = {"wireguard": lambda: t.peers, "openvpn": lambda: t.clients}.get(field, lambda: [t])()
            if t.enabled and any(getattr(p, "enabled", True) for p in people) and not any(
                    not r.interfaces or id_ in r.interfaces or id_ in r.out_interfaces for r in allows):
                out.append(finding("vpn.no_rule", t.id, "warn", f"A VPN \"{name(t)}\" conecta, mas não alcança a rede",
                                   "Nenhuma regra libera o que chega por ela, e o que nenhuma regra libera é bloqueado.",
                                   f"Crie uma regra com entrada \"{name(t)}\" para o que as pessoas precisam acessar.", "regras"))
    if cfg.devices.approval == "enforce" and not cfg.devices.approval_interfaces:
        out.append(finding("devices.approval", "", "warn", "A aprovação de aparelhos está ligada, mas não vale em nenhuma rede",
                           "Aparelhos novos entram sem ninguém aprovar.", "Escolha em quais redes ela vale.", "aparelhos/opcoes"))
    n = cfg.services.notifications
    if not (n.smtp_host and n.mail_to or n.telegram_token and n.telegram_chat):
        out.append(finding("notify.nobody", "", "info", "Ninguém é avisado quando algo cai", "Os avisos ficam só no painel.",
                           "Cadastre um e-mail ou o Telegram para receber os avisos.", "servicos"))
    return out


def findings(cfg: Config, node: str) -> List[Finding]:
    return (rule_findings(cfg, node) + nat_findings(cfg, node) + network_findings(cfg) + dhcp_findings(cfg) + pair_findings(cfg)
            + dns_findings(cfg) + other_findings(cfg, node))


# ---------- one connection ----------
def _takes(s: Side, address: Any, port: Optional[int], member: Callable[[str, str], bool]) -> bool:
    if s.ports is not None and (port is None or not any(lo <= port <= hi for lo, hi in s.ports)):
        return False
    return s.any or (any(address in n for n in s.nets if n.version == address.version) or any(member(a, str(address)) for a in s.fed)) != s.invert


def decide(cfg: Config, node: str, into: str, out: Optional[str], source: str, target: str, protocol: str, port: Optional[int], now: datetime,
           member: Callable[[str, str], bool]) -> Tuple[str, Optional[Rule]]:
    """(allow | drop | reject, the rule that decides) for a connection through the firewall. No rule: the default, which is to drop.
    member(alias, address): is the address in this fed alias right now?"""
    rs, a, b = _Ruleset(cfg, node), ipaddress.ip_address(source), ipaddress.ip_address(target)
    for r in rs.rules:
        if (r.direction != "forward" or r.interfaces and into not in r.interfaces or r.out_interfaces and out not in r.out_interfaces
                or r.family not in ("any", f"ipv{b.version}") or r.max_conn_per_source and r.action != "allow"
                or r.protocol not in ("any", protocol, *(["tcp_udp"] if protocol in ("tcp", "udp") else [])) or r.schedule and not r.schedule.covers(now)):
            continue
        f = Flat(r, rs)
        # The person asks from any source port: a rule that wants a certain one is not the one deciding.
        if f.source.ports is None and _takes(f.source, a, None, member) and _takes(f.destination, b, port, member):
            return r.action, r
    return "drop", None


def hidden_dns(address: str) -> bool:
    """A known server of encrypted DNS: with that guard on, the web port of these addresses is closed."""
    return inside(address, [ipaddress.ip_network(n) for n in _doh()])
