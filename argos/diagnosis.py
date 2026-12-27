"""Self-diagnosis: what is wrong right now, what it causes, what to do, and the repair of what is safe to repair alone.

Three sources: the configuration (analysis.py), the sentences the modules already say in status() (EXPLAIN) and a few looks
at the machine and the network (CHECKS). Symptoms of one cause become one item (ROOTS).

It repairs alone only by loading the confirmed configuration again, what a restart of the daemon does: nothing it does by
itself can open or close anything that the administrator did not ask for. The rest is a proposal: the panel puts it in the
draft, and it goes through the usual review and the 60 seconds.
"""
import asyncio
import copy
import ipaddress
import json
import logging
import re
import secrets
import socket
import struct
import subprocess
import threading
import time
from collections import deque
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from . import analysis, api, metrics
from .analysis import Finding, finding, host, name
from .auth import require_admin
from .contracts import RENDERED, VAR, Context
from .engine import ApplyError, write_atomic
from .model import Config
from .modules.dhcp import relays, scopes
from .modules.dns import PROBE
from .modules.firewall import PATH as RULES
from .modules.wan import DIRECT

log = logging.getLogger("argos.diagnosis")
SETTINGS = VAR / "shared" / "diagnosis.json"         # {"auto": bool, "ignored": [finding id, ...]}, copied to the other node by ha
TRIED = VAR / "diagnosis.json"                       # what this firewall already tried and told: a restart must not start the count again
SYS, PROC = Path("/sys/class/net"), Path("/proc")
QUICK_S, FULL_S, DAY_S = 60, 600, 86400
START_S = 120                                        # a daemon that has just started is still putting things in place
SURE_S = 45                                          # a problem must last this long before anything is done about it
TRIES, TRIES_S, GAPS = 3, 3600, (0, 300, 900)        # repairs of one problem in an hour, and the wait before each
FLIP_S = 900
SOURCE = "diagnostico"

# What each part of ARGOS says, explained: (pattern, kind, level, effect, how, link, modules to load again).
# Group 1 is the title; group 2, when there is one, is a detail that goes before the effect.
EXPLAIN: List[Tuple[str, str, str, str, str, str, Tuple[str, ...]]] = [
    (r"(O serviço argos-unbound falhou)", "unit.dns", "error", "Nenhum site abre pelo nome.", "O ARGOS tenta religar sozinho. Se não voltar, veja Registros.", "registros", ("dns",)),
    (r"(O serviço argos-dnsmasq falhou)", "unit.dhcp", "error", "Computadores que ligarem agora ficam sem IP.", "O ARGOS tenta religar sozinho. Se não voltar, veja Registros.", "registros", ("dhcp",)),
    (r"(O serviço argos-keepalived falhou)", "unit.ha", "error", "Se este firewall cair, o outro pode não assumir direito.", "O ARGOS tenta religar sozinho. Se não voltar, veja Registros.", "registros", ("ha",)),
    (r"(O serviço argos-conntrackd falhou)", "unit.sessions", "warn", "Na troca de firewall, as conexões abertas caem e precisam ser refeitas.", "O ARGOS tenta religar sozinho. Se não voltar, veja Registros.", "registros", ("ha",)),
    (r"(O serviço argos-ulogd falhou|O registro do firewall não iniciou) ?.*", "unit.log", "warn", "As regras continuam valendo, mas os bloqueios não aparecem em Registros.", "O ARGOS tenta religar sozinho.", "registros", ("logs",)),
    (r"(O serviço \S+ falhou)", "unit.other", "error", "Essa função está parada.", "Confira a configuração dela em Serviços ou Pacotes, e o motivo em Registros.", "registros", ()),
    (r"(As regras de firewall não estão carregadas)\.", "rules.missing", "error", "Os computadores podem ficar sem internet, e a proteção não está valendo.", "O ARGOS carrega as regras de novo sozinho.", "regras", ("firewall",)),
    (r"(O controle por aparelho não está carregado): .*", "devices.missing", "error", "Bloqueios, pausas e limites por aparelho não valem.", "O ARGOS carrega de novo sozinho.", "aparelhos", ("devices",)),
    (r"(A lista de servidores de DNS criptografado não foi encontrada): .*", "install.broken", "error", "O DNS por HTTPS não está sendo bloqueado, e um navegador pode escapar do filtro.", "Falta um arquivo do ARGOS. Atualize ou instale de novo a mesma versão.", "sistema", ()),
    (r"(As regras do tipo \".+\" ainda não valem): .*", "feeds.waiting", "warn", "A lista de endereços ainda não foi baixada, e até lá a regra não faz nada.", "Confira a internet e o endereço da lista em Grupos.", "grupos", ()),
    (r"(A regra .+ rejeita o que chega pela internet) e .*", "pair.reject", "warn", "Na troca de firewall, a resposta de recusa derruba conexões que estavam funcionando.", "Troque a ação da regra para bloquear, ou escolha só as interfaces internas.", "regras", ()),
    (r"(O NAT de saída .+ usa o IP próprio de cada firewall): .*", "pair.own_nat", "warn", "Na troca de firewall, todas as conexões caem.", "Informe o IP virtual do link como endereço de saída.", "nat", ()),
    (r"(A regra .+ libera também o que vem da internet por IPv6 até os computadores): .*", "rule.open6", "error", "Em IPv6 não há NAT: cada computador pode ser acessado de fora.", "Escolha a interface de entrada na regra, como a rede interna.", "regras", ()),
    (r"(O link .+ não tem IP público \(\S+\)): .*", "link.private", "warn", "Há outro roteador na frente, ou a operadora divide um IP entre clientes. O que vem de fora, como VPN e redirecionamentos, não chega aqui.", "Abra as mesmas portas no aparelho da frente, coloque-o em modo bridge, ou peça um IP público à operadora.", "links", ()),
    (r"(O link .+ recebeu da operadora um endereço na rede \S+, que se repete na interface .+)\. Mude .*", "net.overlap", "error", "A internet por esse link não funciona: o ARGOS não sabe de que lado está cada endereço.", "Mude a rede do modem da operadora, ou a rede interna.", "rede", ()),
    (r"(O link .+ recebeu o prefixo IPv6 .+)", "net.prefix", "warn", "Parte das redes internas fica sem IPv6. O IPv4 continua normal.", "Peça à operadora um prefixo maior, como /56.", "rede", ()),
    (r"(.*(?:LACP|agregação|agregad).*)", "card.bond", "warn", "A agregação funciona com menos cabos do que deveria.", "Confira o cabo e se a porta do switch está no mesmo grupo LACP.", "rede", ()),
    (r"(O Autodiagnóstico não carregou): .*", "install.diagnosis", "error", "A proteção continua, mas nada é conferido nem corrigido sozinho.", "Atualize ou instale de novo a mesma versão do ARGOS.", "sistema", ()),
    (r"(Sem informações do módulo \S+)", "module.silent", "warn", "Parte do ARGOS não respondeu à conferência.", "Se continuar, reinicie o ARGOS em Sistema e baixe o relatório para o suporte.", "sistema", ()),
    # two firewalls
    (r"(O outro firewall não responde)", "peer.silent", "error", "Se este firewall cair agora, ninguém assume.", "Confira se o outro está ligado e o cabo de sincronização entre os dois.", "ha", ()),
    (r"(O outro firewall não respondeu)\. .*", "peer.silent", "error", "Se este firewall cair agora, ninguém assume.", "Confira se o outro está ligado e o cabo de sincronização entre os dois.", "ha", ()),
    (r"(A configuração dos dois firewalls está diferente)", "peer.different", "warn", "Se o outro assumir, vale a configuração antiga dele. A cópia costuma levar poucos segundos.", "Se continuar, abra Alta disponibilidade e veja o motivo.", "ha", ()),
    (r"(Atualização em andamento: os dois firewalls estão em versões diferentes)\. .*", "peer.updating", "info", "A cópia da configuração volta sozinha quando as versões forem iguais.", "Termine a atualização do outro firewall.", "ha", ()),
    (r"(Os dois firewalls têm a mesma revisão com conteúdo diferente)\. .*", "peer.conflict", "error", "A configuração não é mais copiada de um para o outro.", "No firewall principal, faça qualquer alteração e aplique: ela passa a valer nos dois.", "ha", ()),
    (r"(O outro firewall não reconhece a chave deste)\. .*", "peer.key", "error", "A configuração não é copiada, e cada um segue sozinho.", "Refaça o pareamento em Alta disponibilidade.", "ha", ()),
    (r"(Os relógios dos dois firewalls estão diferentes)\. .*", "peer.clock", "error", "Por segurança, um não aceita a configuração do outro.", "Confira os servidores de hora em Serviços.", "servicos", ()),
    (r"(Os dois firewalls estão configurados como o mesmo nó)\. .*", "peer.same", "error", "Eles usam os mesmos endereços, e a rede fica intermitente.", "Refaça o pareamento em Alta disponibilidade.", "ha", ()),
    (r"(A resposta recebida não veio do firewall esperado)\.", "peer.other", "error", "Outro equipamento responde no endereço do segundo firewall.", "Confira o endereço de sincronização e se o IP não está repetido.", "ha", ()),
    (r"(Os dois firewalls estão no comando ao mesmo tempo)\. .*", "peer.both", "error", "Os dois respondem pelo mesmo IP, e a rede fica intermitente.", "Um não enxerga o outro pela rede local: confira o switch e os cabos.", "ha", ()),
    (r"(O outro firewall .+)", "peer.refused", "warn", "A configuração pode não ter sido copiada para o outro firewall.", "Abra Alta disponibilidade e confira se os dois estão na mesma versão.", "ha", ()),
    # sites
    (r"(Lista de bloqueio com falha): (.*)", "dns.list", "warn", "Vale a última cópia baixada. O filtro continua funcionando.", "O ARGOS tenta de novo sozinho. Se continuar, confira o endereço da lista.", "sites/listas", ()),
    (r"(Listas que não cabem na memória deste firewall e não estão valendo: .+?)\. .*", "dns.too_big", "warn", "Os sites dessas listas não são bloqueados.", "Escolha listas menores ou aumente a memória do firewall.", "sites/listas", ()),
    (r"(As expressões de bloqueio não estão valendo): .*", "dns.patterns", "warn", "Sites que só essas expressões pegam estão abrindo.", "Apague as expressões e bloqueie os sites pelo nome, ou reinstale o ARGOS.", "sites/politicas", ()),
    (r"(DNS: .*)", "dns.broken", "error", "O filtro pode estar com a versão anterior das listas.", "Desfaça a última alteração de Sites e DNS, se ela foi agora há pouco.", "sites/servidor", ()),
    (r"(Lista de endereços .+ com falha): (.*)", "feeds.failed", "warn", "As regras que usam essa lista seguem com a última cópia boa, se houver.", "O ARGOS tenta de novo sozinho. Se continuar, confira o endereço da lista em Grupos.", "grupos", ()),
    (r"(Lista de endereços .+ ainda está vazia): .*", "feeds.empty", "warn", "As regras que usam essa lista não reconhecem nenhum endereço.", "Confira a internet e o endereço da lista em Grupos.", "grupos", ()),
    # intrusion detection
    (r"(A detecção de invasões (?:ainda espera|está iniciando).*?):? .*", "ids.starting", "info", "Por enquanto o tráfego passa sem esse exame.", "Aguarde alguns minutos.", "ids", ()),
    (r"(A detecção de invasões está desligada neste firewall): (.*)", "ids.memory", "warn", "O tráfego passa sem esse exame.", "Aumente a memória do firewall, ou desligue a detecção.", "ids", ()),
    (r"(A detecção de invasões [^:]*):? ?.*", "ids.down", "warn", "O tráfego passa sem esse exame. A internet continua.", "Abra Detecção de invasões e confira a interface escolhida e a memória do firewall.", "ids", ()),
    (r"(As regras de detecção de invasões [^:]*?)(?:: (.*)|\.)", "ids.old", "warn", "Ataques recentes podem não ser reconhecidos.", "Confira a internet. O ARGOS baixa de novo sozinho.", "ids", ()),
    # VPN, bandwidth, services
    (r"(VPN .+ sem conexão com o outro lado)\.", "vpn.down", "warn", "O que depende dessa VPN não funciona, como o monitoramento.", "Confira a internet dos dois lados, o endereço do servidor e se o certificado não venceu.", "vpn", ()),
    (r"(VPN .+ está conectada, mas o tráfego não volta direito por ela)\. .*", "vpn.mute", "warn", "A VPN aparece ligada, mas nada funciona por ela.", "Confira a opção de compressão e as regras do outro lado.", "vpn", ()),
    (r"(VPN .+: aguardando a interface .+)\.", "vpn.waiting", "warn", "A VPN só sobe quando essa interface estiver no ar.", "Confira o cabo e a interface em Rede.", "vpn", ()),
    (r"(O link .+ está sem controle de banda): .*", "qos.waiting", "warn", "O link funciona, mas sem prioridade nem limite de velocidade.", "A conexão dele ainda não subiu. Confira o link.", "banda", ()),
    (r"(Falha no controle de banda): (.*)", "qos.failed", "warn", "O tráfego passa sem prioridade nem limite.", "Desfaça a última alteração do controle de banda.", "banda", ()),
    (r"(Há limites de velocidade por aparelho), .*", "qos.package", "warn", "Eles só valem com o pacote Controle de banda instalado.", "Instale o pacote Controle de banda.", "pacotes", ()),
    (r"(O (?:UPnP|RADIUS|IGMP) aguarda .+|(?:UPnP|IGMP) aguarda .+)", "extras.waiting", "warn", "Essa função começa sozinha quando o que falta aparecer.", "Confira a interface ou o link que ela espera.", "servicos", ()),
    (r"(O OSPF/BGP não respondeu .+)", "extras.routing", "warn", "Os outros roteadores podem mandar o tráfego para o firewall errado.", "Reinicie o ARGOS em Sistema, se continuar.", "rede/rotas", ()),
    (r"(DDNS .+?): (.*)", "ddns.failed", "warn", "O nome pode estar apontando para um IP antigo, e quem acessa de fora não chega.", "Confira o usuário, a senha e o nome no provedor.", "servicos", ()),
    (r"(O balanceador aguarda a interface .+)", "balancer.waiting", "warn", "O balanceador só atende quando a interface estiver no ar.", "Confira o cabo e a interface em Rede.", "servicos", ()),
    (r"(Balanceador .+: nenhum servidor responde)", "balancer.down", "error", "Quem acessa por ele vê uma página de erro.", "Confira se os servidores estão ligados e a porta informada.", "servicos", ()),
    (r"(O relógio não está sincronizado): .*", "clock.loose", "warn", "Com a hora errada, VPN, certificados e a segurança do DNS deixam de funcionar.", "Confira a internet e os servidores de hora em Serviços.", "servicos", ()),
    (r"(O nobreak não responde)", "ups.silent", "warn", "Numa queda de energia, o firewall não será desligado com segurança.", "Confira o cabo USB do nobreak.", "servicos", ()),
    (r"(O firewall está na bateria do nobreak)", "ups.battery", "error", "Quando a bateria acabar, a rede para.", "Confira a energia do local.", "servicos", ()),
    (r"(A bateria do nobreak precisa ser trocada)", "ups.old", "warn", "Numa queda de energia, o nobreak pode não segurar.", "Troque a bateria.", "servicos", ()),
    (r"(O Let's Encrypt não emitiu o certificado de [^:]+)(?:: (.*))?", "cert.acme", "warn", "O navegador pode avisar que o painel não é seguro.", "Confira se o nome aponta para este firewall e se a porta 80 está livre.", "servicos", ()),
    (r"(O certificado do painel venceu)", "cert.expired", "error", "O navegador avisa que o painel não é seguro.", "Envie o certificado novo em Serviços.", "servicos", ()),
    (r"(O certificado do painel vence em \d+ dia\(s\)): .*", "cert.expiring", "warn", "Depois disso, o navegador avisa que o painel não é seguro.", "Envie o certificado novo em Serviços.", "servicos", ()),
    (r"(A cópia diária da configuração está parada): .*", "backup.off", "warn", "Se o disco falhar, a configuração se perde.", "Defina a senha da cópia diária em Serviços.", "servicos", ()),
    (r"(A cópia diária falhou): (.*)", "backup.failed", "warn", "Se o disco falhar, a configuração se perde.", "Confira o destino da cópia em Serviços.", "servicos", ()),
    (r"(Avisos não estão sendo entregues): (.*)", "notify.failed", "warn", "Se algo cair, ninguém fica sabendo.", "Confira o servidor de e-mail ou o Telegram em Serviços.", "servicos", ()),
    (r"(A página do portal de visitantes não está no ar): .*", "portal.down", "error", "Visitantes novos não conseguem entrar na rede.", "Reinicie o ARGOS em Sistema, se continuar.", "portal", ()),
]
TITLES = {"unit.dns": "O serviço de nomes (DNS) parou", "unit.dhcp": "O serviço que entrega IPs (DHCP) parou", "unit.ha": "O serviço que troca de firewall parou",
          "unit.sessions": "A cópia de conexões entre os firewalls parou", "unit.log": "O registro dos bloqueios parou"}      # the names of the units say nothing to whoever reads
_EXPLAIN = [(re.compile(p, re.S), *rest) for p, *rest in EXPLAIN]

# (cause, what it explains). The first cause present takes its symptoms. No name here: only that the item keeps its own.
ALL_DOWN = "internet.down"
ONLINE = r"dns\.(silent|list)|feeds\..*|ddns\..*|clock\.loose|vpn\.(down|waiting)|notify\.failed|ids\.old|cert\.acme|qos\.waiting|extras\.waiting|net\.prefix|backup\.failed"
ROOTS = [
    ("disk.full", r"unit\..*|dns\.(list|broken)|feeds\..*|backup\.failed|files\..*|ids\..*"),
    ("clock.wrong", r"clock\.loose|dns\.silent|peer\.clock|vpn\.down|ddns\..*|dns\.list|feeds\..*"),
    (ALL_DOWN, ONLINE + r"|link\.down"),
    ("unit.dns", r"dns\.(silent|broken|list)|feeds\..*|ddns\..*|clock\.loose|notify\.failed"),
    ("dns.silent", r"dns\.list|feeds\..*|ddns\..*|clock\.loose|notify\.failed"),
    ("peer.silent", r"peer\..*"),
    ("rules.missing", r"rules\.changed|files\.firewall"),
]
AREAS = [("internet", "Internet", r"link|internet"), ("rede", "Rede e DHCP", r"net|dhcp|card|route|ip|unit\.dhcp"),
         ("regras", "Regras e redirecionamentos", r"rule|rules|nat|feeds|devices|files\.firewall"),
         ("sites", "Sites e DNS", r"dns|unit\.dns"), ("par", "Dois firewalls", r"pair|peer|unit\.(ha|sessions)"),
         ("vpn", "VPN e serviços", r"vpn|package|ddns|balancer|portal|qos|extras|ids|notify|cert|backup"),
         ("maquina", "Equipamento", r"")]


def area(kind: str) -> str:
    return next(a for a, _, p in AREAS if not p or re.match(rf"(?:{p})(?:\.|$)", kind))


def explain(text: str) -> Finding:
    for pattern, kind, level, effect, how, link, heal in _EXPLAIN:
        m = pattern.fullmatch(text)
        if m:
            detail = (m[2] or "").strip().rstrip(".") if pattern.groups > 1 else ""
            f = finding(kind, m[1], level, TITLES.get(kind, m[1].rstrip(".")), (f"{detail[:1].upper()}{detail[1:]}. " if detail else "") + effect, how, link)
            return {**f, "heal": heal}
    return finding("other", text, "warn", text.rstrip("."), "", "Abra a tela dessa função e confira a configuração.", "registros")


def group(items: List[Finding]) -> List[Finding]:
    """Several symptoms of one cause are one item, with the others listed inside it."""
    out = [dict(f, symptoms=[]) for f in items]
    for cause, pattern in ROOTS:
        root = next((f for f in out if f["kind"] == cause), None)
        if root:
            taken = [f for f in out if f is not root and re.fullmatch(pattern, f["kind"])]
            root["symptoms"] += [t for f in taken for t in (f["title"], *f["symptoms"])]
            out = [f for f in out if all(f is not t for t in taken)]
    order = {"error": 0, "warn": 1, "info": 2}
    return sorted(out, key=lambda f: order[f["level"]])


# ---------- small looks at the machine ----------
def _read(path: Path) -> str:
    try:
        return path.read_text().strip()
    except (OSError, ValueError):                    # no such card, or it is off
        return ""


def cable(device: str) -> bool:
    return _read(SYS / device / "carrier") == "1"


def arping(device: str, address: str, *how: str) -> List[str]:
    """The MACs that answer for an IPv4 address on this network, none of them ours."""
    out = api._run("arping", *how, "-c", "2", "-w", "3", "-I", device, "--", address, timeout=6)["output"]
    ours = {_read(p / "address") for p in SYS.iterdir()} if SYS.exists() else set()
    found = (m.lower() for m in re.findall(r"\[([0-9A-Fa-f:]{17})\]", out))
    return [m for m in dict.fromkeys(found) if m not in ours and not m.startswith("00:00:5e:00:01:")]


def leader(ctx: Context) -> bool:
    return ctx.state.get("ha_role", "standalone") in ("standalone", "master")


def who(cfg: Config, mac: str) -> str:
    d = next((d for d in cfg.devices.known if mac in [m.lower() for m in d.macs]), None)
    return f"{d.name} ({mac})" if d else f"o aparelho de MAC {mac}"


# ---------- checks: (me, cfg, probe) -> findings. A check that breaks is reported as not done, never as a problem ----------
def check_links(me: "Diagnosis", cfg: Config, probe: bool) -> List[Finding]:
    out, states, wan = [], dict(me.ctx.state.get("gateways") or {}), me.modules.get("wan")
    hops = {l.id: l.hop for l in getattr(wan, "links", [])}
    gateways = {g.id: g for g in cfg.gateways if g.enabled and (i := cfg.iface(g.interface)) and i.enabled}
    down = [g for i, g in gateways.items() if i in states and not states[i]["up"]]
    for g in down:
        i, title = cfg.iface(g.interface), f"O link {name(g)} está fora do ar"
        hop, v4 = hops.get(g.id), ":" not in g.monitor
        cause = "cable" if not cable(i.device) else "pppoe" if i.mode == "pppoe" and not cable(i.l3_device) else "lease" if not hop else \
            "modem" if v4 and hop != DIRECT and not arping(i.l3_device, hop) else "provider"
        effect, how = {
            "cable": ("O cabo está desconectado, ou o modem está desligado.", f"Confira o cabo da porta {i.device} e a energia do modem."),
            "pppoe": ("A operadora não aceitou a conexão PPPoE.", "Confira o usuário e a senha do PPPoE em Rede, e se o modem está em modo bridge."),
            "lease": ("O modem não entregou um IP para o ARGOS." if g.address in ("dhcp", "ra") else "A interface do link não subiu.",
                      "Desligue o modem por um minuto e ligue de novo. Se continuar, ligue um computador direto nele para testar."),
            "modem": (f"O cabo está ligado, mas o modem ({hop}) não responde.", "Desligue o modem por um minuto e ligue de novo. Se o IP é fixo, confira o gateway com a operadora."),
            "provider": ("O modem responde, mas a internet não passa por ele.", "O problema é da operadora: ligue para ela. O ARGOS volta a usar o link sozinho."),
        }[cause]
        change = None
        ping = lambda to: api._run("ping", "-n", "-c", "2", "-W", "2", "-I", i.l3_device, "--", to, timeout=8)["ok"]
        if cause == "provider" and v4 and ping(g.monitor):
            continue                                 # it is just coming back: the link needs some good answers in a row
        if cause == "provider" and v4:
            other = next(m for m in ("8.8.8.8", "9.9.9.9", "1.1.1.1") if m not in {x.monitor for x in cfg.gateways})
            if ping(other):
                title, effect = f"O teste do link {name(g)} falha, mas a internet dele funciona", f"O endereço de teste {g.monitor} não responde. O ARGOS deixa de usar um link que está bom."
                how, change = "Troque o endereço de teste do link.", analysis.fix(f"Testar com {other}", "gateways", g.id, set={"monitor": other})
        out.append({**finding("link.down", g.id, "warn", title, effect, how, "links", change), "cause": cause})
    if out and len(out) == len(gateways) and not any(f["change"] for f in out):
        first = out[0]
        out.insert(0, finding(ALL_DOWN, "", "error", "Este firewall está sem internet",
                              f"{first['title']}: {first['effect'][:1].lower()}{first['effect'][1:]}" if len(down) == 1 else "Todos os links estão fora do ar.",
                              first["how"], "links"))
    for id_, s in states.items():
        loss = s.get("loss_pct") or 0
        if id_ in gateways and s["up"] and loss >= 10:
            out.append(finding("link.lossy", id_, "warn", f"O link {name(gateways[id_])} está perdendo dados",
                               f"{loss:.0f}% dos testes se perderam. Chamadas de vídeo cortam e sites demoram.",
                               "Troque o cabo entre o modem e o firewall. Se continuar, ligue para a operadora.", "links"))
    return out


def check_cards(me: "Diagnosis", cfg: Config, probe: bool) -> List[Finding]:
    out = []
    links = {g.interface for g in cfg.gateways if g.enabled}
    for i in cfg.interfaces:
        if not i.enabled or i.vlan_parent:
            continue
        for device in i.members if i.kind in ("bridge", "bond") else [i.device]:
            title = f"{name(i)} ({device})"
            if not (SYS / device).exists():
                out.append(finding("card.missing", device, "error", f"A placa de rede de {title} sumiu", "O sistema não enxerga a placa. Essa rede está parada.",
                                   "Desligue o firewall e confira a placa. Em máquina virtual, confira se o adaptador está conectado.", "rede"))
                continue
            if not cable(device):
                if i.role in ("lan", "opt", "sync") and i.kind not in ("bridge",) and i.id not in links:
                    out.append(finding("card.cable", device, "error" if i.role != "opt" else "warn", f"O cabo de {title} está desconectado",
                                       "Ninguém dessa rede chega ao firewall." if i.role != "sync" else "Os dois firewalls não trocam configuração nem conexões.",
                                       "Confira o cabo e se o switch está ligado.", "rede"))
                continue
            if _read(SYS / device / "duplex") == "half":
                out.append(finding("card.half", device, "warn", f"A porta de {title} está em meio duplex", "Ela não envia e recebe ao mesmo tempo: a rede fica muito lenta.",
                                   "Troque o cabo. No switch, deixe a porta em automático.", "rede"))
            now, bad = time.monotonic(), int(_read(SYS / device / "statistics/rx_crc_errors") or 0)
            then, before = me.crc.get(device, (now, bad))
            if now - then >= FULL_S / 2 or device not in me.crc:
                me.crc[device] = now, bad
                me.crc_bad[device] = bad - before > 100
            if me.crc_bad.get(device):
                out.append(finding("card.errors", device, "warn", f"A porta de {title} recebe dados corrompidos", "Parte do tráfego se perde e é reenviada: a rede fica lenta.",
                                   "Troque o cabo dessa porta. Se continuar, troque a porta do switch.", "rede"))
    return out


def resolves() -> bool:
    """A name that nobody asked for before, so that no cache can answer it: that it does not exist is an answer too.
    The zone is one without DNSSEC, whose denials unbound cannot make up from what it already knows."""
    out = api._run("dig", "+time=4", "+tries=1", "@127.0.0.1", PROBE.format(secrets.token_hex(6)), "A", timeout=6)["output"]
    return "status: NXDOMAIN" in out or "status: NOERROR" in out


def check_dns(me: "Diagnosis", cfg: Config, probe: bool) -> List[Finding]:
    if not cfg.dns.enabled or resolves() or resolves():              # twice: one lost packet is not a problem
        return []
    servers = [u.partition("@")[0].partition("#")[0] for u in cfg.dns.upstreams] if cfg.dns.upstream_mode != "recursive" else []
    silent = [s for s in servers if not api._run("dig", "+time=2", "+tries=1", f"@{s}", ".", "SOA", timeout=5)["ok"]]
    if servers and len(silent) == len(servers):
        effect, how = f"Os servidores DNS de fora não respondem: {', '.join(servers)}.", "Confira a internet. Se ela funciona, escolha outros servidores em Sites e DNS."
    else:
        effect, how = "Nenhum site abre pelo nome.", "O ARGOS reinicia o DNS sozinho quando ele trava. Se continuar, confira o relógio e os servidores externos."
    return [{**finding("dns.silent", "", "error", "O DNS do ARGOS não está resolvendo nomes", effect, how, "sites/servidor"), "news": True}]


def check_units(me: "Diagnosis", cfg: Config, probe: bool) -> List[Finding]:
    """Stopped, not failed: somebody stopped it, or it never started."""
    held = bool(me.ctx.state.get("ha_yielding"))
    want = {"argos-unbound": ("dns", cfg.dns.enabled), "argos-dnsmasq": ("dhcp", bool(scopes(cfg) or relays(cfg)) and leader(me.ctx) and "ha_role" in me.ctx.state),
            "argos-keepalived": ("ha", cfg.ha.enabled and not held), "argos-conntrackd": ("ha", cfg.ha.enabled and cfg.ha.sync_states), "argos-ulogd": ("logs", True)}
    out = []
    for unit, state in me.units.items():
        module, wanted = want.get(unit, ("", False))
        if wanted and state == "inactive":
            f = explain(f"O serviço {unit} falhou")
            out.append({**f, "heal": (module,)})
    return out


def check_rules(me: "Diagnosis", cfg: Config, probe: bool) -> List[Finding]:
    """Has somebody changed the rules by hand since ARGOS loaded them? The number of rules of each chain is compared with the
    first look after each loading. shortcut: a rule swapped for another of the same chain passes; compare the text if it ever matters."""
    out = []
    if _read(PROC / "sys/net/ipv4/ip_forward") == "0" and cfg.by_role("wan"):
        out.append({**finding("rules.forward", "", "error", "O Linux parou de repassar o tráfego entre as redes", "Os computadores ficam sem internet, mesmo com o link funcionando.",
                              "O ARGOS religa sozinho. Outro programa instalado neste servidor pode ter desligado.", "sistema"), "heal": ("firewall",), "news": True})
    with me.engine.still():                          # in the middle of an apply, the file is already new and the rules are not
        text = _read(Path(RULES))
        r = subprocess.run(["nft", "-j", "-t", "list", "table", "inet", "argos"], capture_output=True, timeout=20)
    if r.returncode:
        return out                                   # the firewall module says that it is missing
    count: Dict[str, int] = {}
    for x in json.loads(r.stdout)["nftables"]:
        if "rule" in x:
            count[x["rule"]["chain"]] = count.get(x["rule"]["chain"], 0) + 1
        elif "chain" in x:
            count.setdefault(x["chain"]["name"], 0)
    if me.rules is None or me.rules[0] != text:
        me.rules = text, count
    elif me.rules[1] != count:
        chains = sorted(c for c in {*count, *me.rules[1]} if count.get(c) != me.rules[1].get(c))
        out.append({**finding("rules.changed", "", "error", "As regras em uso não são mais as do ARGOS", f"Alguém ou algum programa mexeu nelas direto no Linux ({', '.join(chains[:3])}).",
                              "O ARGOS carrega as regras certas de novo sozinho.", "regras"), "heal": ("firewall",), "reload": (RULES,), "news": True})
    return out


def check_files(me: "Diagnosis", cfg: Config, probe: bool) -> List[Finding]:
    with me.engine.still():
        if me.engine.pending():
            return me.kept.get("files", [])          # nothing is repaired now, and nothing was solved either
        altered = me.engine.altered()
    found: Dict[str, List[str]] = {}
    for module, path in altered:
        found.setdefault(module, []).append(Path(path).relative_to(RENDERED).as_posix())
    return [{**finding(f"files.{m}", "", "warn", f"Arquivo do ARGOS alterado por fora: {', '.join(paths[:3])}",
                       "Na próxima vez que o serviço reiniciar, ele pode não funcionar como o painel mostra.",
                       "O ARGOS refaz o arquivo sozinho e guarda a versão alterada em /var/lib/argos/altered. Mudanças devem ser feitas pelo painel.", "sistema"),
             "heal": (m,), "news": True} for m, paths in found.items()]


def check_machine(me: "Diagnosis", cfg: Config, probe: bool) -> List[Finding]:
    now, out = metrics.snapshot(me.ctx), []
    disk, mem, temp, ct = now.get("disk_pct") or 0, now.get("mem_pct") or 0, now.get("temp_c") or 0, now.get("conntrack") or {}
    if disk >= 85:
        out.append(finding("disk.full" if disk >= 95 else "disk.high", "", "error" if disk >= 95 else "warn", f"O disco está {disk:.0f}% cheio",
                           "Quando encher, registros, listas e novas configurações deixam de ser gravados.", "Diminua os dias de registro em Sistema, ou aumente o disco.", "sistema"))
    if mem >= 90:
        out.append(finding("memory.high", "", "error" if mem >= 97 else "warn", f"A memória está {mem:.0f}% em uso", "O firewall fica lento e o Linux pode encerrar um serviço.",
                           "Use listas de bloqueio menores, desligue a detecção de invasões ou aumente a memória.", "metricas"))
    if temp >= 75:
        out.append(finding("heat.high", "", "error" if temp >= 85 else "warn", f"O processador está a {temp:.0f} °C", "O equipamento fica lento e pode desligar sozinho.",
                           "Limpe a poeira e confira o ventilador e a ventilação do local.", "metricas"))
    if ct.get("max") and ct["count"] >= 0.85 * ct["max"]:
        out.append(finding("table.full", "", "error", "A tabela de conexões está quase cheia", f"{ct['count']} de {ct['max']} conexões. Quando encher, nenhuma conexão nova abre.",
                           "Procure em Métricas o aparelho com tráfego fora do normal: pode ser vírus ou torrent.", "metricas"))
    if time.time() < Path(__file__).stat().st_mtime - DAY_S:
        out.append(finding("clock.wrong", "", "error", f"A data do firewall está errada: {time.strftime('%d/%m/%Y')}", "VPN, certificados, horários das regras e a segurança do DNS não funcionam.",
                           "Acerte a data na BIOS do equipamento. Se ela volta errada, troque a bateria da placa-mãe.", "servicos"))
    return out


def check_pool(me: "Diagnosis", cfg: Config, probe: bool) -> List[Finding]:
    dhcp, out = me.modules.get("dhcp"), []
    if not dhcp or not leader(me.ctx):
        return out
    used = {int(ipaddress.IPv4Address(l["address"])) for l in dhcp.leases()}
    for s in scopes(cfg):
        lo, hi = (int(ipaddress.IPv4Address(x)) for x in (s.range_start, s.range_end))
        n, size = sum(lo <= u <= hi for u in used), hi - lo + 1
        if size >= 5 and n >= 0.9 * size:
            out.append(finding("dhcp.full", s.id, "error" if n >= size else "warn", f"Os IPs de {name(cfg.iface(s.interface))} estão acabando", f"{n} de {size} já foram entregues. "
                               "Quando acabarem, aparelhos novos ficam sem rede.", "Aumente a faixa do DHCP, ou diminua o tempo de cada IP.", "rede/dhcp"))
    return out


def check_addresses(me: "Diagnosis", cfg: Config, probe: bool) -> List[Finding]:
    """The same address on two devices. Ours is asked for on the wire; the others show by changing owner back and forth."""
    out, now, ours = [], time.monotonic(), analysis.own(cfg)
    seen = metrics.neighbours(me.ctx)
    for n in seen:
        if ":" in n["address"] or not n["active"] or n["address"] in ours:
            continue
        past = me.owners.setdefault(n["address"], deque(maxlen=6))
        if not past or past[-1][0] != n["mac"]:
            past.append((n["mac"], now, n["interface"]))
    me.owners = {a: p for a, p in me.owners.items() if p and now - p[-1][1] < 2 * FLIP_S}
    for a, past in me.owners.items():
        recent = [m for m, at, _ in past if now - at < FLIP_S]
        if any(x in recent[:k - 1] for k, x in enumerate(recent) if k > 1):         # A, B, A: a device that took over an old address does not go back
            i = cfg.iface(past[-1][2])
            if me.full and i and len(arping(i.l3_device, a, "-b")) == 1:
                past.clear()                         # only one of them answers now: somebody solved it
                continue
            two = sorted(set(recent))[:2]
            out.append({**finding("ip.repeated", a, "error", f"Dois aparelhos usam o mesmo IP {a}", f"São {who(cfg, two[0])} e {who(cfg, two[1])}. Os dois ficam com a rede caindo.",
                                  "Deixe um deles em IP automático, ou dê outro IP fixo a ele.", "aparelhos"), "news": True})
    if not me.full:
        return out + [f for f in me.kept.get("addresses", []) if f["kind"] == "ip.ours"]
    shared = analysis.shared_ips(cfg) if leader(me.ctx) else {}
    for i in cfg.by_role("lan", "opt"):
        mine = [host(a) for a in i.addresses.get(me.ctx.node) or []] + [a for a, x in shared.items() if x == i.id]
        for a in mine:
            if ":" in a or not cable(i.l3_device):
                continue
            macs = arping(i.l3_device, a, "-D")
            if macs and arping(i.l3_device, a, "-D"):
                out.append({**finding("ip.ours", a, "error", f"Outro aparelho usa o IP do firewall: {a}", f"É {who(cfg, macs[0])}. Parte dos computadores manda a internet para ele e fica sem acesso.",
                                      "Troque o IP desse aparelho, ou desligue-o até descobrir qual é. Roteadores Wi-Fi costumam vir com esse IP de fábrica.", "aparelhos"), "news": True})
    return out


def check_targets(me: "Diagnosis", cfg: Config, probe: bool) -> List[Finding]:
    out = []
    if not leader(me.ctx):
        return out
    targets: Dict[str, List[str]] = {}
    for p in cfg.firewall.port_forwards:
        if p.enabled and ":" not in p.target:
            targets.setdefault(p.target, []).append(analysis.pf_name(p))
    for target, names in list(targets.items())[:30]:
        i = next((i for i in cfg.by_role("lan", "opt") if analysis.inside(target, analysis.networks_of(i))), None)
        if not i or target in analysis.own(cfg) or not cable(i.l3_device) or arping(i.l3_device, target):
            continue
        d = next((d for d in cfg.devices.known if target in d.addresses or any(r.address == target and r.mac.lower() in d.macs for s in cfg.dhcp for r in s.reservations)), None)
        now = next((n["address"] for n in metrics.neighbours(me.ctx) if d and n["mac"] in d.macs and n["active"] and ":" not in n["address"]), None)
        out.append(finding("nat.silent", target, "warn", f"O aparelho {target}, do redirecionamento \"{names[0]}\", não responde",
                           f"{d.name} está agora com o IP {now}." if now else "Ele está desligado, ou mudou de IP. Quem acessa de fora não consegue entrar.",
                           "Reserve o IP dele no DHCP, ou corrija o destino do redirecionamento." if now else "Ligue o aparelho e confira o IP dele.", "nat"))
    return out


def discover(device: str, mac: bytes, wait: float = 3.0) -> List[Tuple[str, str]]:
    """Ask for an address like a computer that has just been plugged in. Returns (server, MAC) of whoever offers one.
    Nothing is accepted: every server takes its offer back by itself."""
    xid = secrets.token_bytes(4)
    body = struct.pack("!4B", 1, 1, 6, 0) + xid + struct.pack("!HH", 0, 0x8000) + bytes(16) + mac + bytes(10 + 64 + 128)
    body += b"\x63\x82\x53\x63" + bytes((53, 1, 1, 55, 3, 1, 3, 6, 255))
    body += bytes(max(0, 300 - len(body)))
    udp = struct.pack("!HHHH", 68, 67, 8 + len(body), 0) + body
    head = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0, bytes(4), b"\xff" * 4)
    total = sum(struct.unpack("!10H", head))
    total = (total & 0xffff) + (total >> 16)
    head = head[:10] + struct.pack("!H", ~((total & 0xffff) + (total >> 16)) & 0xffff) + head[12:]
    found = []
    with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0800)) as s:
        s.bind((device, 0))
        s.send(b"\xff" * 6 + mac + b"\x08\x00" + head + udp)
        end = time.monotonic() + wait
        while (left := end - time.monotonic()) > 0:
            s.settimeout(left)
            try:
                got = s.recv(2048)
            except socket.timeout:
                break
            ip = got[14:]
            if len(ip) < 20 or ip[9] != 17:
                continue
            data = ip[(ip[0] & 15) * 4:]
            if data[:4] == struct.pack("!HH", 67, 68) and len(data) > 248 and data[8] == 2 and data[12:16] == xid:
                found.append((socket.inet_ntoa(ip[12:16]), got[6:12].hex(":")))
    return list(dict.fromkeys(found))


def check_other_dhcp(me: "Diagnosis", cfg: Config, probe: bool) -> List[Finding]:
    if not probe and time.monotonic() - me.asked < DAY_S:
        return me.kept.get("dhcp", [])
    if not leader(me.ctx):
        return []
    me.asked, out, ours = time.monotonic(), [], analysis.own(cfg)
    for s in scopes(cfg):
        i = cfg.iface(s.interface)
        if not cable(i.l3_device):
            continue
        for server, mac in discover(i.l3_device, bytes.fromhex(_read(SYS / i.l3_device / "address").replace(":", ""))):
            if server not in ours:
                out.append({**finding("dhcp.other", f"{i.id}.{server}", "error", f"Há outro aparelho distribuindo IPs em {name(i)}: {server}",
                                      f"É {who(cfg, mac)}. Quem pega o IP dele sai por outro caminho: fica sem internet ou sem o filtro de sites.",
                                      "Desligue o DHCP desse aparelho. Costuma ser um roteador Wi-Fi ligado pela porta LAN.", "rede/dhcp"), "news": True})
    return out


# (key, what the screen says was looked at, only in a full round, function)
CHECKS: List[Tuple[str, str, bool, Callable]] = [
    ("links", "Links de internet", False, check_links), ("cards", "Placas e cabos de rede", False, check_cards), ("dns", "Resposta do DNS", False, check_dns),
    ("units", "Serviços ligados", False, check_units), ("rules", "Regras em uso no Linux", False, check_rules), ("machine", "Disco, memória, temperatura e data", False, check_machine),
    ("addresses", "IPs repetidos na rede", False, check_addresses), ("files", "Arquivos do ARGOS", True, check_files), ("pool", "IPs livres no DHCP", True, check_pool),
    ("targets", "Aparelhos dos redirecionamentos", True, check_targets), ("dhcp", "Outro DHCP na rede", True, check_other_dhcp)]


CONFIG, PARTS = "Configuração: regras, redes, DHCP, DNS, links, VPN e par", "Avisos das partes do ARGOS"


class Diagnosis:
    def __init__(self, engine: Any, ctx: Context):
        self.engine, self.ctx = engine, ctx
        self.modules = {m.name: m for m in engine.modules}
        self.lock, self.born = threading.Lock(), time.monotonic()
        self.kept: Dict[str, List[Finding]] = {}
        self.skipped: List[str] = []
        self.found: List[Finding] = []
        self.at: Optional[float] = None
        self.full, self.full_at, self.asked, self.soon = False, float("-inf"), float("-inf"), False
        self.first: Dict[str, float] = {}            # finding id -> when it appeared
        self.tries: Dict[str, List[float]] = {}      # finding id -> when a repair was tried
        self.titles: Dict[str, str] = {}
        self.gave_up: set = set()
        self.recent: List[Tuple[str, float]] = []    # attempts on what was solved: a repair that does not last still counts
        self.told: Dict[str, float] = {}
        self.units: Dict[str, str] = {}
        self.rules: Optional[Tuple[str, Dict[str, int]]] = None
        self.owners: Dict[str, deque] = {}
        self.crc: Dict[str, Tuple[float, int]] = {}
        self.crc_bad: Dict[str, bool] = {}
        self._pure: Tuple[Optional[Config], List[Finding]] = (None, [])
        self._saved: Any = None
        self._recall()

    # ----- settings, the same in both firewalls -----
    def settings(self) -> Dict[str, Any]:
        try:
            doc = json.loads(SETTINGS.read_text())
            return {"auto": doc["auto"] is not False, "ignored": [x for x in doc["ignored"] if isinstance(x, str)]}
        except (OSError, ValueError, KeyError, TypeError):       # none yet, or damaged: what a new machine has
            return {"auto": True, "ignored": []}

    def save(self, **new: Any) -> None:
        write_atomic(SETTINGS, json.dumps({**self.settings(), **new}).encode(), 0o600)

    def _recall(self) -> None:
        """Clock times on disk, monotonic ones here. A date from the future, after the clock was wrong, counts as now."""
        try:
            doc, now, date = json.loads(TRIED.read_text()), time.monotonic(), time.time()
            here = lambda t: now - max(0.0, date - float(t))
            read = ({str(i): [here(t) for t in ts] for i, ts in doc["tries"].items()}, [(str(i), here(t)) for i, t in doc["recent"]],
                    {str(i): here(t) for i, t in doc["told"].items()}, {str(i) for i in doc["gave_up"]}, {str(i): str(t) for i, t in doc["titles"].items()})
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            return
        self.tries, self.recent, self.told, self.gave_up, self.titles = read

    def _remember(self) -> None:
        there = lambda t: round(time.time() - time.monotonic() + t)
        doc = {"tries": {i: [there(t) for t in ts] for i, ts in self.tries.items()}, "recent": [[i, there(t)] for i, t in self.recent],
               "told": {i: there(t) for i, t in self.told.items()}, "gave_up": sorted(self.gave_up), "titles": {i: self.titles.get(i, i) for i in self.tries}}
        now = copy.deepcopy((self.tries, self.recent, self.told, self.gave_up))
        if now != self._saved:                       # not the dates: the clock is always being adjusted
            try:
                write_atomic(TRIED, json.dumps(doc).encode(), 0o600)
                self._saved = now
            except Exception as e:                   # a full disk: the count of this process still holds
                log.warning("%s: %r", TRIED, e)

    # ----- a round -----
    def _part(self, label: str, broken: List[str], do: Callable[[], Any], otherwise: Any) -> Any:
        """One part of the round. If it breaks, the others go on and the screen says that this one was not done."""
        try:
            return do()
        except Exception as e:
            log.warning("diagnosis, %s: %r", label, e, exc_info=not isinstance(e, ApplyError))
            broken.append(label)
            return otherwise

    def _said(self) -> List[Finding]:
        self.units = api.services()
        return [explain(w) for w in api.health(self.engine, self.ctx, self.units)[0] if not re.fullmatch(r"O link \S+ está fora do ar", w)]     # check_links knows why

    def _see(self, full: bool, probe: bool) -> List[Finding]:
        cfg, broken = self.engine.running_config(), []
        if self._pure[0] is not cfg:
            pure = self._part(CONFIG, broken, lambda: analysis.findings(cfg, self.ctx.node), None)
            self._pure = (None, []) if pure is None else (cfg, pure)
        said = self._part(PARTS, broken, self._said, [])
        for key, label, only_full, check in CHECKS:
            if full or not only_full or any(f.get("heal") for f in self.kept.get(key, [])):      # about to be repaired: it must still be there
                self.kept[key] = self._part(label, broken, lambda: check(self, cfg, probe), [])
        self.skipped = broken if full else sorted({*broken, *(s for s in self.skipped if any(l == s and o for _, l, o, _ in CHECKS))})
        live = [*said, *(f for k, *_ in CHECKS for f in self.kept.get(k, []))]
        return list({f["id"]: f for f in [*reversed(self._pure[1]), *reversed(live)]}.values())[::-1]

    def look(self, full: bool = False, probe: bool = False) -> None:
        with self.lock:
            self.full, began = full, time.monotonic()
            every = self._see(full, probe)
            if self.engine.worked() > began:         # half of it saw the system from before the change
                every = self._see(full, probe)
            now, broken = time.monotonic(), []
            # After a change, everything has to last again: services and the other firewall take some seconds.
            self.first = {f["id"]: max(self.first.get(f["id"], now), min(now, self.engine.worked())) for f in every}
            every = [f for f in every if f["kind"] != "peer.different" or now - self.first[f["id"]] >= SURE_S]
            self.titles.update((f["id"], f["title"]) for f in every)
            self.titles = {i: t for i, t in self.titles.items() if i in self.first or i in self.tries}
            self._part("avisos", broken, lambda: self._tell(every, now), None)
            if not self.skipped and not self.engine.pending():       # what could not be looked at was not solved
                self._part("histórico", broken, lambda: self._close(now), None)
            self._part("correção", broken, lambda: self._heal(every, now), None)
            self._remember()
            self.found, self.at = self._part("resumo", broken, lambda: group(every), [dict(f, symptoms=[]) for f in every]), time.time()
            if full:
                self.full_at = now

    def _tell(self, every: List[Finding], now: float) -> None:
        """Only what no other part of ARGOS reports, once a day each: this is also what sends the notices."""
        self.told = {i: t for i, t in self.told.items() if now - t < DAY_S}
        ignored = self.settings()["ignored"]
        if any(f.get("news") for f in every) and self.busy():        # an update or a change being tried explains it
            return
        for f in every:
            if f.get("news") and f["id"] not in self.told and f["id"] not in ignored and now - self.first[f["id"]] >= SURE_S:
                self.told[f["id"]] = now
                self.ctx.store.event(f["level"], SOURCE, f["title"], {"effect": f["effect"], "how": f["how"]})

    def _close(self, now: float) -> None:
        """What was tried and is not there any more was solved."""
        for i in [i for i in self.tries if i not in self.first]:
            if self.tries[i] and i not in self.gave_up:
                self.ctx.store.event("info", SOURCE, f"Corrigido sozinho: {self.titles.get(i, i)}", {"id": i, "fixed": True})
            self.gave_up.discard(i)
            self.recent += [(i, t) for t in self.tries.pop(i)]
        self.recent = [(i, t) for i, t in self.recent if now - t < TRIES_S]

    def busy(self) -> bool:
        from . import packages, updater
        return bool(time.monotonic() - self.born < START_S or self.engine.pending() or packages.busy() or updater.busy())

    def _heal(self, every: List[Finding], now: float) -> None:
        sick = [f for f in every if f.get("heal")]
        on = self.settings()["auto"]
        held = bool(sick) and on and self.busy()
        for f in sick:
            i = f["id"]
            past = [t for t in self.tries.get(i, []) if now - t < TRIES_S] + [t for x, t in self.recent if x == i]
            if not on:
                f["auto"] = "off"
            elif len(past) >= TRIES:
                f["auto"] = "failed"
                if i not in self.gave_up:
                    self.gave_up.add(i)
                    self.ctx.store.event("error", SOURCE, f"Não consegui corrigir sozinho: {f['title']}", {"id": i, "how": f["how"]})
            else:
                f["auto"] = "soon"
                if held or now - self.first[i] < SURE_S or past and now - max(past) < GAPS[len(past)]:
                    continue
                self.tries.setdefault(i, []).append(now)
                self.soon = True
                self._remember()                     # before: the repair itself may bring this process down
                try:
                    self.engine.repair(f["heal"], f.get("reload", ()))
                    if RULES in f.get("reload", ()):
                        self.rules = None            # loaded just now: what is there is right
                except ApplyError as e:              # somebody began a change in this instant: it does not count
                    if e.code in ("pending", "busy"):
                        self.tries[i].pop()
                except Exception as e:
                    log.warning("repair %s: %r", i, e)

    # ----- for the panel -----
    def report(self) -> Dict[str, Any]:
        s = self.settings()
        items = [{**{k: v for k, v in f.items() if k not in ("heal", "reload", "news", "cause")}, "auto": f.get("auto"), "area": area(f["kind"]),
                  "ignored": f["id"] in s["ignored"]} for f in list(self.found)]
        return {"at": self.at, "auto": s["auto"], "items": items, "areas": [{"id": a, "label": l} for a, l, _ in AREAS],
                "checked": [l for l in (CONFIG, PARTS, *(l for _, l, *_ in CHECKS)) if l not in self.skipped], "skipped": self.skipped}

    def history(self) -> List[Dict[str, Any]]:
        mine = [{"ts": e["ts"], "level": e["level"], "text": e["message"], "how": "auto" if (e["data"] or {}).get("fixed") else "note"}
                for e in self.ctx.store.events(q=None, limit=1000) if e["source"] == SOURCE]
        current = self.engine.current()[0]
        done = [{"ts": r["ts"], "level": "info", "text": r["comment"], "how": "change", "user": r["user"], "revision": r["revision"], "undo": r["revision"] == current}
                for r in self.engine.revisions() if r["comment"].startswith("Autodiagnóstico: ")]
        return sorted(mine + done, key=lambda x: -x["ts"])[:200]


service: Optional[Diagnosis] = None


class Ignore(BaseModel):
    id: str = Field(..., max_length=500)
    ignore: bool = True


class Auto(BaseModel):
    on: bool


def router(engine: Any, ctx: Context) -> APIRouter:
    """The API's guard already asks for a session, and for an administrator on every POST."""
    global service
    from . import sync, why
    me = service = Diagnosis(engine, ctx)
    r, one = APIRouter(), threading.Lock()

    def writable() -> None:
        ok, reason = sync.writable(ctx)
        if not ok:
            raise HTTPException(409, reason)

    @r.get("/api/diagnosis")
    def state():
        return me.report()

    @r.post("/api/diagnosis/run")
    async def now():
        asked = time.monotonic()
        while not one.acquire(blocking=False):       # several people pressing at once share the answer, and none holds a thread of the panel
            await asyncio.sleep(.1)
        try:
            if me.full_at < asked:
                await asyncio.to_thread(me.look, True, True)
        finally:
            one.release()
        return me.report()

    @r.get("/api/diagnosis/history")
    def history():
        return me.history()

    @r.post("/api/diagnosis/ignore")
    def ignore(x: Ignore):
        writable()
        now = [i for i in me.settings()["ignored"] if i != x.id][-199:]
        me.save(ignored=now + [x.id] * x.ignore)
        return me.report()

    @r.post("/api/diagnosis/auto")
    def auto(x: Auto):
        writable()
        me.save(auto=x.on)
        ctx.store.event("info", "audit", "Correção automática " + ("ligada" if x.on else "desligada"))
        return me.report()

    r.include_router(why.router(me))

    @r.get("/api/diagnosis/report", dependencies=[Depends(require_admin)])
    def support():
        return why.support(me)

    return r


async def run(ctx: Context) -> None:
    await asyncio.sleep(20)                          # the links take a few seconds to prove themselves
    soon = False                                     # something was just repaired: see whether it worked, files included
    while True:
        if service:
            try:
                await asyncio.to_thread(service.look, soon or time.monotonic() - service.full_at >= FULL_S)
            except Exception:
                log.exception("diagnosis")
            soon, service.soon = service.soon, False
        await asyncio.sleep(10 if soon else QUICK_S)
