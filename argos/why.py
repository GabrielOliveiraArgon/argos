"""Two answers of the self-diagnosis: why a device does not reach a site (or nobody reaches a redirect), and the report for support.

The path is walked like the packet does: device, DNS, rules, link, destination. The first step that fails is the cause.
What the kernel has right now is asked of the kernel; the rules are followed on the configuration by analysis.decide().
"""
import ipaddress
import json
import platform
import re
import socket
import subprocess
import time
from typing import Any, Dict, List, Optional, Tuple

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from . import __version__, analysis, api, metrics
from .analysis import host, inside, name, networks_of
from .auth import SECRET, mask
from .contracts import memory_mb
from .model import Config, locked_policies
from .modules import portal
from .modules.dns import local_now

REASONS = {"danger": "está na sua lista de sites perigosos", "encrypted_dns": "é um serviço de DNS criptografado, usado para escapar do filtro",
           "not_allowed": "não está na lista de liberados do grupo, que só abre o que foi liberado", "rule": "foi bloqueado pelo nome no grupo",
           "pattern": "foi pego por uma expressão de bloqueio do grupo"}
STATES = {"blocked": ("está bloqueado", "Desbloqueie o aparelho em Aparelhos."), "paused": ("está com a internet pausada", "Termine a pausa em Aparelhos, ou aguarde o fim dela."),
          "quota": ("já gastou a cota de internet", "Aumente a cota em Aparelhos, ou aguarde o próximo período."),
          "time": ("está fora do horário permitido", "Mude o horário permitido em Aparelhos.")}
Step = Dict[str, Any]


class Ask(BaseModel):
    device: str = Field("", max_length=253)          # an address, a MAC or a name. Empty with a redirect
    target: str = Field("", max_length=2000)         # a site, a link copied from the browser or an address
    port: Optional[int] = Field(None, ge=1, le=65535)
    redirect: str = Field("", max_length=64)         # id of a port forward: "why does nobody get in?"


def step(ok: Optional[bool], title: str, text: str, how: str = "", link: str = "") -> Step:
    """ok None: could not be proved, or worth knowing, and not the cause by itself."""
    return {"ok": ok, "title": title, "text": text, "how": how, "link": link}


def verdict(steps: List[Step], fine: str) -> Dict[str, Any]:
    bad = next((s for s in steps if s["ok"] is False), None)
    doubt = next((s for s in steps if s["ok"] is None and s["how"]), None)
    pick = bad or doubt
    return {"ok": False if bad else None if doubt else True, "title": pick["text"] if pick else fine, "how": pick["how"] if pick else "",
            "link": pick["link"] if pick else "", "steps": steps}


def target_of(text: str) -> Tuple[str, Optional[int]]:
    """(site or address, port) from what people paste: a whole link, a name with a port, an address."""
    text = text.strip()
    m = re.match(r"(?i)(https?)://(?:[^/@]*@)?(\[[0-9a-f:.]+\]|[^/:?#]+)(?::(\d{1,5}))?", text)
    if m:
        return api._host(m[2].strip("[]")), int(m[3]) if m[3] else 443 if m[1].lower() == "https" else 80
    m = re.fullmatch(r"([^/:\s]+):(\d{1,5})(?:/.*)?", text)
    if m:
        return api._host(m[1]), int(m[2])
    return api._host(text if ":" in text else text.partition("/")[0]), None


def address(text: str) -> Optional[str]:
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return None


class Path:
    """One question, one walk."""

    def __init__(self, me: Any):
        self.me, self.cfg, self.ctx, self.node = me, me.engine.running_config(), me.ctx, me.ctx.node
        self.mods, self.near = me.modules, metrics.neighbours(me.ctx)

    # ----- the device -----
    def find(self, text: str) -> Tuple[Optional[str], str, str]:
        """(address, MAC, what to call it) of what was typed."""
        text, cfg = text.strip(), self.cfg
        leases = self.mods["dhcp"].leases() if "dhcp" in self.mods else []
        ip, mac = address(text), text.lower().replace("-", ":")
        known = next((d for d in cfg.devices.known if text.lower() in (d.id, d.name.lower()) or ip in d.addresses or mac in d.macs), None)
        macs = set(known.macs) if known else {mac} if re.fullmatch(r"([0-9a-f]{2}:){5}[0-9a-f]{2}", mac) else set()
        if not ip:
            seen = sorted((n for n in self.near if n["mac"] in macs), key=lambda n: (":" in n["address"], not n["active"]))
            ip = next((n["address"] for n in seen), None) or next((a for a in (known.addresses if known else []) if "/" not in a), None)
            ip = ip or next((l["address"] for l in leases if l["mac"] in macs or l["hostname"] and l["hostname"].lower() == text.lower()), None)
        mac = next((n["mac"] for n in self.near if n["address"] == ip), None) or next(iter(macs), "") or next((l["mac"] for l in leases if l["address"] == ip), "")
        known = known or next((d for d in cfg.devices.known if mac in d.macs), None)
        label = known.name if known else next((l["hostname"] for l in leases if l["address"] == ip and l["hostname"]), "") or text
        return ip, mac, label

    def interface(self, ip: str) -> Optional[Any]:
        """The interface behind which an address lives. None: the internet."""
        cfg = self.cfg
        near = next((n["interface"] for n in self.near if n["address"] == ip), None)
        found = next((i for i in cfg.all_interfaces() if i.enabled and i.role != "wan" and (i.id == near or inside(ip, networks_of(i)))), None)
        if found:
            return found
        via = next((r.via for r in cfg.static_routes if r.enabled and inside(ip, [ipaddress.ip_network(r.network)])), None)
        if via:
            return next((i for i in cfg.all_interfaces() if inside(via, networks_of(i))), None)
        remote = [(t.id, n) for t in cfg.vpn.wireguard for p in t.peers for n in [f"{host(p.address)}", *p.networks]]
        remote += [(t.id, n) for t in cfg.vpn.openvpn_links for n in t.networks] + [(t.id, n) for t in cfg.vpn.ipsec for n in t.remote_networks]
        own = next((id_ for id_, n in remote if inside(ip, [ipaddress.ip_network(n)])), None)
        return cfg.iface(f"vpn_{own}") if own else None

    def device(self, ip: str, mac: str, label: str, i: Any) -> List[Step]:
        cfg, out, title = self.cfg, [], "Aparelho"
        known = next((d for d in cfg.devices.known if d.enabled and (mac in d.macs or ip in d.addresses)), None)
        state = getattr(self.mods.get("devices"), "states", {}).get(known.id, "ok") if known else "ok"
        if state in STATES:
            text, how = STATES[state]
            return [step(False, title, f"{label} {text}.", how, "aparelhos")]
        if not known and cfg.devices.approval == "enforce" and i.id in cfg.devices.approval_interfaces:
            return [step(False, title, f"{label} ainda não foi aprovado, e essa rede só aceita aparelhos aprovados.", "Aprove o aparelho em Aparelhos.", "aparelhos")]
        if i.id in [g.id for g in portal.guests(cfg)] and mac:
            s = portal._read()["sessions"].get(mac)
            if not (s and s["end"] > time.time()) and mac not in cfg.portal.allowed_macs:
                return [step(False, title, f"{label} está na rede de visitantes e ainda não entrou no portal.", "Abra qualquer site no aparelho e digite o código de visitante.", "portal")]
        if i.role in ("lan", "opt") and ":" not in ip:
            from .diagnosis import arping
            if not any(n["address"] == ip and n["active"] for n in self.near) and not arping(i.l3_device, ip):
                out.append(step(None, title, f"{label} ({ip}) não responde na rede agora.", "Confira se ele está ligado, com o cabo ou Wi-Fi conectado e com esse IP.", "aparelhos"))
        return out or [step(True, title, f"{label} ({ip}) está na rede {name(i)}, sem bloqueio nem pausa.")]

    # ----- the name -----
    def policy(self, ip: str, mac: str) -> Any:
        from .modules.devices import group_of
        policies = [p for p in self.cfg.dns.policies if p.enabled]
        id_ = next((p.id for p in policies if mac in p.clients), None) or group_of(self.cfg, ip)
        return next((p for p in policies if p.id == id_), policies[0] if policies else None)

    def lookup(self, site: str, *how: str) -> Tuple[str, List[str]]:
        out = api._run("dig", "+time=3", "+tries=1", "+noall", "+comments", "+answer", *how, "@127.0.0.1", site, "A", timeout=8)["output"]
        status = (re.search(r"status: (\w+)", out) or ["", "TIMEOUT"])[1]
        return status, re.findall(r"\sIN\s+A\s+([\d.]+)", out)

    def dns(self, site: str, ip: str, group: Any) -> Tuple[List[Step], List[str]]:
        cfg, title = self.cfg, "Nome do site"
        if not cfg.dns.enabled:
            return [step(None, title, "O DNS do ARGOS está desligado: quem responde os nomes é outro servidor.")], self.outside(site)
        got = self.mods["dns"].check_domain(site, ip)
        if got["status"] == "blocked":
            kind, _, which = got["reason"].partition(":")
            lists = {b.id: b.name for b in cfg.dns.blocklists}
            group_name = next((p.name for p in cfg.dns.policies if p.id == got["policy"]), "") or (group.name if group else "")
            why = f"está na lista de bloqueio {lists.get(which, which)}" if kind == "list" else f"faz parte de um serviço bloqueado no grupo ({which})" if kind == "service" else \
                REASONS.get(kind, "está bloqueado")
            return [step(False, title, f"{site} {why}. Grupo do aparelho: {group_name}.", f"Se o site é necessário, libere-o no grupo {group_name}.", "sites/politicas")], []
        status, found = self.lookup(site)
        if found:
            return [step(True, title, f"{site} está liberado para o aparelho e aponta para {found[0]}.")], found
        if status == "NXDOMAIN":
            return [step(False, title, f"O nome {site} não existe.", "Confira se o endereço foi digitado certo.")], []
        if status == "SERVFAIL" and self.lookup(site, "+cd")[1]:
            return [step(False, title, f"A assinatura de segurança (DNSSEC) de {site} está errada, e o ARGOS recusa a resposta.",
                         "O erro é do dono do site. Confira também se o relógio do firewall está certo.", "sites/servidor")], []
        if status == "NOERROR":
            return [step(None, title, f"{site} existe, mas não tem endereço IPv4.", "Confira se o endereço está completo, como www antes do nome.")], []
        return [step(False, title, f"O DNS não conseguiu descobrir o endereço de {site}.", "Confira a internet e os servidores externos em Sites e DNS.", "sites/servidor")], []

    @staticmethod
    def outside(site: str) -> List[str]:
        try:
            return sorted({x[4][0] for x in socket.getaddrinfo(site, None, socket.AF_INET)})
        except OSError:
            return []

    # ----- the rules -----
    @staticmethod
    def member(set_: str, ip: str) -> bool:
        return not subprocess.run(["nft", "get", "element", "inet", "argos", set_, "{", ip, "}"], capture_output=True, timeout=10).returncode

    def rules(self, ip: str, group: Any, i: Any, to: str, out: Any, port: Optional[int], named: bool) -> Tuple[List[Step], Optional[str]]:
        """(steps, gateway that the deciding rule asks for)"""
        cfg, title = self.cfg, "Regras"
        exits = [cfg.iface(g.interface) for g in self.active()] if not out else []
        out = out or next((e for e in exits if e), None) or next(iter(cfg.by_role("wan")), None)
        if group and group.filtering and (not group.schedule or group.schedule.covers(local_now(cfg))) and cfg.dns.enabled:
            strict = group.default_action == "deny"
            if (strict or cfg.dns.block_encrypted_dns) and i.role in ("lan", "opt") and (port == 853 or port in (None, 443) and analysis.hidden_dns(to)):
                return [step(False, title, f"{to} é um DNS criptografado de terceiros, e o ARGOS bloqueia para ninguém escapar do filtro.",
                             "Deixe o aparelho com o DNS automático.", "sites/servidor")], None
            lock = next((x for x in locked_policies(cfg.dns) if x.policy.id == group.id), None)
            if lock and out and out.role == "wan" and not named and not inside(to, [ipaddress.ip_network(a) for a in group.allowed_addresses]) and not self.member(
                    lock.set6 if ":" in to else lock.set4, to):
                return [step(False, title, f"O grupo {group.name} só acessa sites abertos pelo nome, e {to} foi pedido direto pelo IP.",
                             f"Inclua {to} nos IPs liberados do grupo {group.name}.", "sites/politicas")], None
        fed = lambda alias, ip_: self.member(("alias6_" if ":" in ip_ else "alias_") + alias, ip_)
        action, rule = analysis.decide(cfg, self.node, i.id, out.id if out else None, ip, to, "tcp", port or 443, local_now(cfg), fed)
        if action != "allow":
            text = f"A regra \"{name(rule)}\" bloqueia esse acesso." if rule else "Nenhuma regra libera esse acesso, e o que nenhuma regra libera é bloqueado."
            return [step(False, title, text, "Mude essa regra, ou crie uma que libere antes dela." if rule else "Crie uma regra liberando esse destino.", "regras")], None
        return [step(True, title, f"A regra \"{name(rule)}\" libera esse acesso.")], rule.gateway

    # ----- the link and the other side -----
    def active(self) -> List[Any]:
        states = self.ctx.state.get("gateways") or {}
        return [g for g in self.cfg.gateways if g.enabled and states.get(g.id, {}).get("active")]

    def links(self, wanted: Optional[str]) -> List[Step]:
        states, title = self.ctx.state.get("gateways") or {}, "Link de internet"
        g = next((g for g in self.cfg.gateways if g.id == wanted and g.enabled), None)
        used = [g] if g and states.get(g.id, {}).get("up") else self.active()
        if not self.cfg.gateways:
            return [step(None, title, "A saída para a internet é a do próprio Linux, sem link cadastrado no ARGOS.")]
        if not used or not any(states.get(x.id, {}).get("up") for x in used):
            return [step(False, title, "Nenhum link de internet está funcionando.", "Veja a causa em Autodiagnóstico, no item do link.", "links")]
        lossy = next((x for x in used if (states[x.id].get("loss_pct") or 0) >= 10), None)
        if lossy:
            return [step(None, title, f"O link {name(lossy)} está perdendo {states[lossy.id]['loss_pct']:.0f}% dos dados.", "Confira o cabo do modem ou ligue para a operadora.", "links")]
        return [step(True, title, f"Sai pelo link {', '.join(map(name, used))}, que está funcionando.")]

    def reach(self, found: List[str], port: Optional[int], outside: bool) -> List[Step]:
        port, tried = port or 443, []
        for a in found[:3]:
            tried.append(api.check_port(api.PortIn(target=a, port=port)))
            if tried[-1]["ok"]:
                return [step(True, "Destino", f"O destino responde na porta {port} ({a}).")]
        refused = any("fechada" in t["output"] for t in tried)
        return [step(False, "Destino", f"O destino {'recusou' if refused else 'não respondeu'} na porta {port}, testado daqui do firewall.",
                     "O problema está no site, fora do ARGOS. Tente mais tarde ou fale com o responsável por ele." if outside else
                     "Confira se o aparelho de destino está ligado, com o serviço aberto e sem bloqueio no firewall dele.")]

    def evidence(self, ip: str, site: str, found: List[str], port: Optional[int], group: Any) -> List[Step]:
        """What the records say about this device and this destination in the last ten minutes, under the configuration in force.
        With a port asked for, the others do not matter."""
        applied = max((r["ts"] for r in self.me.engine.revisions()), default=0)
        since, out = max(time.time() - 600, applied + 5), []
        for r in self.ctx.store.fw(client=ip, since=since, limit=500):
            if r.get("dst") in found and r.get("action") != "allow" and port in (None, r.get("dport")):
                rule = next((name(x) for x in self.cfg.firewall.rules if x.id == r["rule"]), "o bloqueio padrão")
                out.append(step(None, "Registros", f"Às {time.strftime('%H:%M', time.localtime(r['ts']))}, {rule} bloqueou este aparelho na porta {r['dport']} de {r['dst']}.",
                                "O site pode usar mais de uma porta. Veja o bloqueio em Registros.", "registros/fw"))
                break
        recorded = self.cfg.dns.enabled and self.cfg.dns.log_queries and not self.cfg.dns.anonymize_clients and not (group and group.id in self.cfg.devices.unrecorded_policies)
        if site and recorded and not self.ctx.store.dns(client=ip, q=site, since=since, limit=1):
            out.append(step(None, "Registros", "Este aparelho não perguntou por esse site ao ARGOS nos últimos 10 minutos. Ele pode estar com uma resposta antiga guardada, ou usando outro DNS."))
        return out

    def walk(self, q: Ask) -> Dict[str, Any]:
        cfg = self.cfg
        site, port = target_of(q.target)
        port = q.port or port
        ip, mac, label = self.find(q.device)
        if not ip:
            return verdict([step(False, "Aparelho", f"Não encontrei {q.device.strip()} na rede.", "Informe o IP do aparelho, ou confira se ele está ligado.", "aparelhos")], "")
        i = self.interface(ip)
        if not i:
            return verdict([step(False, "Aparelho", f"{ip} não faz parte de nenhuma rede deste firewall.",
                                 "O aparelho está com um IP errado: deixe o IP dele em automático.", "aparelhos")], "")
        steps = self.device(ip, mac, label, i)
        found, group, literal = [site], self.policy(ip, mac), address(site)
        if steps[-1]["ok"] is not False and not literal:
            more, found = self.dns(site, ip, group)
            steps += more
        if any(s["ok"] is False for s in steps) or not found:
            return verdict(steps, "")
        to, ours = found[0], analysis.own(cfg)
        out = self.interface(to)
        if to in ours:
            return verdict([*steps, step(True, "Destino", f"{to} é o próprio firewall."), *self.reach([to], port, False)], "O próprio firewall responde nesse endereço.")
        if out and out.id == i.id and not inside(to, [ipaddress.ip_network(r.network) for r in cfg.static_routes if r.enabled]):
            steps.append(step(True, "Caminho", "Os dois estão na mesma rede: o tráfego vai direto pelo switch, sem passar pelo ARGOS."))
            return verdict(steps + self.reach([to], port, False), "O destino responde. O problema está no aparelho ou no programa que ele usa.")
        rules, wanted = self.rules(ip, group, i, to, out, port, not literal)
        steps += rules
        if any(s["ok"] is False for s in rules):
            return verdict(steps, "")
        if not out:
            steps += self.links(wanted)
        if steps[-1]["ok"] is not False:
            steps += self.reach(found, port, not out)
        return verdict(steps + self.evidence(ip, "" if literal else site, found, port, group),
                       "O caminho está livre: o ARGOS libera e o destino responde. O problema está no aparelho. Feche o navegador, abra de novo e teste.")

    # ----- a redirect, seen from outside -----
    def inward(self, id_: str) -> Dict[str, Any]:
        cfg = self.cfg
        p = next((p for p in cfg.firewall.port_forwards if p.id == id_), None)
        if not p:
            raise HTTPException(404, "esse redirecionamento não está na configuração em vigor")
        label, steps, i = analysis.pf_name(p), [], cfg.iface(p.interface)
        if not p.enabled:
            return verdict([step(False, "Configuração", f"O redirecionamento {label} está desligado.", "Ligue-o em Redirecionamentos.", "nat")], "")
        wrong = [f for f in analysis.findings(cfg, self.node) if f["id"].startswith("nat.") and f["id"].partition(":")[2] == p.id]
        steps += [step(False if f["level"] == "error" or f["kind"] in ("nat.repeated", "nat.interface_off", "nat.panel_port") else None, "Configuração", f["title"] + ".", f["how"], f["link"]) for f in wrong]
        steps = steps or [step(True, "Configuração", f"A porta {p.external_port or p.protocol} vai para {p.target}, sem conflito com outra regra.")]
        g = next((g for g in cfg.gateways if i and g.interface == i.id), None)
        if g and not (self.ctx.state.get("gateways") or {}).get(g.id, {}).get("up", True):
            steps.append(step(False, "Link de internet", f"O link {name(g)} está fora do ar.", "Veja a causa em Autodiagnóstico, no item do link.", "links"))
        hidden = next((w for w in self.mods["firewall"].status()["warnings"] if i and w.startswith(f"O link {name(i)} não tem IP público")), None) if "firewall" in self.mods else None
        if hidden:
            steps.append(step(False, "Link de internet", hidden.partition(":")[0] + ": o acesso de fora para no aparelho da frente.",
                              "Abra a mesma porta no modem da operadora, coloque-o em modo bridge, ou peça um IP público.", "links"))
        if not any(s["title"] == "Link de internet" for s in steps):
            steps.append(step(True, "Link de internet", "O link está no ar."))
        first = p.target_port or int((p.external_port or "0").partition("-")[0])
        if first and p.protocol in ("tcp", "tcp_udp"):
            steps += [{**s, "title": "Aparelho de destino"} for s in self.reach([p.target], first, False)]
        else:
            steps.append(step(None, "Aparelho de destino", "Esse protocolo não dá para testar daqui."))
        if p.source:
            steps.append(step(None, "Origem", f"Só entra quem vem de {', '.join(p.source[:3])}."))
        return verdict(steps, "Do lado do ARGOS está tudo certo, e o aparelho responde. Teste de fora, pela rede do celular: de dentro do escritório nem sempre funciona. "
                              "Se não abrir, a operadora pode estar bloqueando a porta.")


# ---------- the report for support ----------
def _fixed_words() -> set:
    """Every word that the model itself chose: the values of its closed lists. They say nothing about anybody."""
    out, seen = set(), set()

    def visit(model):
        if model in seen:
            return
        seen.add(model)
        for f in model.__fields__.values():
            for t in (f.type_, f.outer_type_):
                out.update(x for x in getattr(t, "__args__", ()) if isinstance(x, str))
            if hasattr(f.type_, "__fields__"):
                visit(f.type_)
    visit(Config)
    return out | {SECRET, "", "dhcp", "ra", "any", "tcp", "udp", "tcp_udp", "icmp", "default"}


class Veil:
    """Replaces everything a person typed by a number, the same one each time, so the report still shows what points to what.
    What stays: the model's own words, small numbers, times, private addresses and names of network cards."""
    KEEP = re.compile(r"\d{1,5}(-\d{1,5})?|\d\d:\d\d|(eth|en[opsx]|wlp|bond|br|ppp)\d[a-z0-9.]{0,14}|(lan|wan|opt)\d?|sync")

    def __init__(self):
        self.words, self.fixed = {}, _fixed_words()

    def text(self, v: str) -> str:
        if v in self.fixed or self.KEEP.fullmatch(v):
            return v
        try:
            n = ipaddress.ip_interface(v)
            if n.version == 4 and (n.ip.is_private or n.ip.is_unspecified) and not n.ip.is_global:
                return v
        except ValueError:
            pass
        return self.words.setdefault(v, f"oculto-{len(self.words) + 1}")

    def __call__(self, v: Any, key: str = "") -> Any:
        if isinstance(v, dict):
            return {k: self(x, k) for k, x in v.items()}
        if isinstance(v, list):
            return [self(x, key) for x in v]
        return self.text(v) if isinstance(v, str) else v


def support(me: Any) -> Dict[str, Any]:
    """Everything here is a number, a word of ARGOS's own or hidden by Veil. Free text from the system never enters: an error
    message may quote a name. What is new here goes through the test that plants marks in every field."""
    engine, ctx = me.engine, me.ctx
    rev, cfg, _ = engine.current()
    units, live = api.services(), metrics.snapshot(ctx)
    if not me.at:
        me.look(full=True)
    count: Dict[str, int] = {}
    for f in me.found:
        count[f"{f['level']} {f['kind']}"] = count.get(f"{f['level']} {f['kind']}", 0) + 1
    history: Dict[str, int] = {}
    for e in ctx.store.events(limit=1000):
        key = f"{e['level']} {e['source']}" if re.fullmatch(r"[a-z]{1,20}", e["source"]) else e["level"]
        history[key] = history.get(key, 0) + 1
    veil = Veil()
    peer = ctx.state.get("peer") or {}
    return {
        "argos": __version__, "gerado": time.strftime("%Y-%m-%d %H:%M"), "linux": platform.release(), "firewall": ctx.node, "papel": ctx.state.get("ha_role"),
        "revisao": rev, "memoria_mb": memory_mb(), "servicos": units, "problemas": count, "eventos_recentes": history,
        "maquina": {k: live.get(k) for k in ("cpu_pct", "mem_pct", "disk_pct", "load1", "temp_c", "conntrack")},
        "links": {veil.text(i): {k: s.get(k) for k in ("up", "active", "latency_ms", "loss_pct")} for i, s in (ctx.state.get("gateways") or {}).items()},
        "outro_firewall": {k: peer.get(k) for k in ("reachable", "in_sync", "role", "version")} if peer else None,
        "verificacoes_nao_feitas": me.skipped, "configuracao": veil(mask(cfg))}


def router(me: Any) -> APIRouter:
    r = APIRouter()

    @r.post("/api/diagnosis/why")
    def why(q: Ask):
        path = Path(me)
        if q.redirect:
            return path.inward(q.redirect)
        try:
            return path.walk(q)
        except ValueError as e:
            raise HTTPException(422, f"não entendi o destino: {e}" if re.search("[çãé]", str(e)) else "não entendi o destino: informe um site, como www.gov.br, ou um IP")

    return r
