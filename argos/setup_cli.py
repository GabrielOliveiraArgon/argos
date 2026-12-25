"""`argos setup`: the first-run questions in the terminal, or --answers FILE for unattended installs.

Runs with the daemon stopped. A second firewall answers only its SYNC port, the address of
the first one and the pairing code; the rest is copied.
"""
import argparse
import getpass
import ipaddress
import json
import os
import pathlib
import re
import secrets
import shutil
import subprocess
import sys
import time
from typing import Any, Callable, Dict, List, Optional

from . import wizard
from .contracts import ETC
from .model import Config, User

SYS_NET = pathlib.Path("/sys/class/net")
SYNC_B = "172.31.255.2/30"           # the second firewall, unless told otherwise
USERNAME = r"[a-z][a-z0-9._-]{0,31}"


# ---------- what the machine has ----------
def _ip(*args: str) -> List[Dict[str, Any]]:
    out = subprocess.run(["ip", "-j", "-4", *args], capture_output=True, text=True, check=True).stdout
    return json.loads(out or "[]")


def _read(path: pathlib.Path) -> str:
    try:
        return path.read_text().strip()
    except OSError:                      # carrier is unreadable while the port is down
        return ""


def devices() -> List[Dict[str, Any]]:
    """Physical ports, with the addresses and gateway they have now."""
    # enp0s3 before enp0s10: Enter offers the ports in this order
    found = sorted((p.name for p in SYS_NET.iterdir() if (p / "device").exists()),
                   key=lambda n: [int(x) if x.isdigit() else x for x in re.split(r"(\d+)", n)])
    for name in found:                   # the link light only reads with the port up
        subprocess.run(["ip", "link", "set", "dev", name, "up"], check=False, capture_output=True)
    addrs = {x["ifname"]: [f"{a['local']}/{a['prefixlen']}" for a in x.get("addr_info", [])] for x in _ip("addr")}
    gateways = {r["dev"]: r["gateway"] for r in reversed(_ip("route", "show", "default")) if "gateway" in r}
    return [{"device": n, "mac": _read(SYS_NET / n / "address"),
             "driver": (SYS_NET / n / "device" / "driver").resolve().name,
             "link": _read(SYS_NET / n / "carrier") == "1",
             "addresses": addrs.get(n, []), "gateway": gateways.get(n)} for n in found]


# ---------- asking ----------
def ask(text: str, default: Optional[str] = None, check: Callable[[str], Any] = str) -> str:
    while True:
        v = input(f"{text}{f' [{default}]' if default else ''}: ").strip() or (default or "")
        try:
            if not v:
                raise ValueError("Preencha este campo.")
            check(v)
            return v
        except ValueError as e:
            print(f"  ! {e}")


def yes(text: str, default: bool) -> bool:
    while True:
        v = input(f"{text} [{'S/n' if default else 's/N'}]: ").strip().lower()
        if v in ("", "s", "sim", "n", "nao", "não"):
            return default if not v else v[0] == "s"
        print("  ! Responda s ou n.")


def ask_password() -> str:
    while True:
        p = getpass.getpass("Senha do painel (não aparece na tela): ")
        if not p:
            print("  ! A senha não pode ficar vazia.")
        elif getpass.getpass("Repita a senha: ") != p:
            print("  ! As senhas não são iguais.")
        else:
            return p


def _iface(v: str):
    return wizard.host(v, "")


def _addr(v: str):
    return wizard.address(v, "")


def _same_net(net: ipaddress.IPv4Network):
    def check(v: str):
        if _iface(v).network != net:
            raise ValueError(f"Precisa estar na rede {net}.")
    return check


def show_ports(devs: List[Dict[str, Any]]) -> None:
    print("\nPlacas de rede encontradas:")
    for i, d in enumerate(devs, 1):
        link = "cabo ligado" if d["link"] else "sem cabo"
        print(f"  {i}) {d['device']:<10} {d['mac']}  {link:<11}  {d['driver']:<10} {', '.join(d['addresses'])}")
    if shutil.which("ethtool"):
        print("  Para saber qual é qual, digite p e o número (p1): a luz da placa pisca por 8 segundos.")


def pick_port(role: str, devs: List[Dict[str, Any]], used: List[str], prefer: Optional[str], optional: bool) -> Optional[str]:
    free = [d["device"] for d in devs if d["device"] not in used]
    default = prefer if prefer in free else (free[0] if free else None)
    while True:
        hint = f" [{default}]" if default else ""
        v = input(f"Placa {role}{' (0 = não tem)' if optional else ''}{hint}: ").strip() or default or ""
        if v == "0" and optional:
            return None
        blink = v.lower().startswith("p") and v[1:].strip().isdigit()
        n = v[1:].strip() if blink else v
        name = devs[int(n) - 1]["device"] if n.isdigit() and 1 <= int(n) <= len(devs) else n
        if blink and shutil.which("ethtool"):
            r = subprocess.run(["ethtool", "-p", name, "8"], capture_output=True)
            if r.returncode:
                print("  ! Esta placa não sabe piscar a luz.")
        elif name in free:
            return name
        elif name in used:
            print(f"  ! {name} já foi escolhida.")
        else:
            print("  ! Digite o número ou o nome de uma das placas acima.")


def next_hosts(ip: ipaddress.IPv4Interface, count: int) -> List[str]:
    """The first free addresses after `ip`, wrapping round the network."""
    net = ip.network
    first, size = int(net.network_address), net.num_addresses
    out: List[str] = []
    for step in range(1, min(size, 64)):
        n = first + (int(ip.ip) - first + step) % size
        if n not in (first, first + size - 1):
            out.append(f"{ipaddress.IPv4Address(n)}/{net.prefixlen}")
        if len(out) == count:
            break
    return out + [""] * (count - len(out))


def ask_wan(i: int, dev: Dict[str, Any]) -> Dict[str, Any]:
    w: Dict[str, Any] = {"device": dev["device"], "monitor": wizard.MONITORS[i]}
    print(f"\n--- Internet {i + 1} ({dev['device']}) ---")
    w["name"] = ask("Nome do link (operadora)", f"Link {i + 1}")
    modes = {"1": "dhcp", "2": "static", "3": "pppoe"}
    w["mode"] = modes[ask("IP automático (1), IP fixo (2) ou PPPoE, com usuário e senha (3)", "1",
                          lambda v: v in modes or _raise("Digite 1, 2 ou 3."))]
    if w["mode"] == "pppoe":
        w["pppoe_user"] = ask("Usuário da operadora")
        w["pppoe_password"] = getpass.getpass("Senha da operadora (não aparece na tela): ")
    if w["mode"] == "static":
        w["address"] = ask("IP deste firewall com a máscara, ex. 200.0.0.2/29", next(iter(dev["addresses"]), None), _iface)
        w["gateway"] = ask("Gateway da operadora", dev["gateway"], _addr)
    return w


def _raise(message: str):
    raise ValueError(message)


def ask_first(devs: List[Dict[str, Any]], site: str, state: str) -> Dict[str, Any]:
    show_ports(devs)
    used: List[str] = []
    internet = next((d["device"] for d in devs if d["gateway"]), None)
    ports = {}
    for role, optional in (("WAN1", False), ("WAN2", True), ("LAN", False), ("SYNC", True)):
        # with three ports the usual box is WAN1, WAN2, LAN; with two, WAN1 and LAN
        if role == "WAN2" and len(devs) < 3 or role == "SYNC" and len(devs) - len(used) < 1:
            ports[role] = None
            continue
        ports[role] = pick_port(role, devs, used, internet if role == "WAN1" else None, optional)
        if ports[role]:
            used.append(ports[role])
    by = {d["device"]: d for d in devs}
    a: Dict[str, Any] = {"site_name": site, "state": state, "node": "a", "sync": None, "ha": None}
    a["wans"] = [ask_wan(i, by[ports[r]]) for i, r in enumerate(r for r in ("WAN1", "WAN2") if ports[r])]

    print(f"\n--- Rede interna ({ports['LAN']}) ---")
    gw = ask("IP que os computadores usam como gateway, com a máscara",
             next(iter(by[ports["LAN"]]["addresses"]), "192.168.0.1/24"), _iface)
    ip = _iface(gw)
    a["lan"] = {"device": ports["LAN"], "address": gw}
    if ports["SYNC"] and yes("Vai ter um segundo firewall (alta disponibilidade)?", True):
        same = _same_net(ip.network)
        mine, peer = next_hosts(ip, 2)
        print(f"  {ip.ip} será o IP virtual, que passa sozinho para o firewall que estiver no ar.")
        a["lan"]["address"] = ask("IP próprio do firewall 1 na rede interna", mine, same)
        a["ha"] = {"enabled": True, "lan_vip": gw, "peer_lan": ask("IP próprio do firewall 2 na rede interna", peer, same),
                   "wans": []}
        s = ask("IP do firewall 1 na placa SYNC", "172.31.255.1/30", _iface)
        a["ha"]["peer_sync"] = ask("IP do firewall 2 na placa SYNC", next_hosts(_iface(s), 1)[0], _same_net(_iface(s).network))
        a["sync"] = {"device": ports["SYNC"], "address": s}
        for w in a["wans"]:
            extra = None
            if w["mode"] == "static" and yes(f"{w['name']}: a operadora deu IPs para o firewall 2 e para o IP virtual?", False):
                same = _same_net(_iface(w["address"]).network)
                extra = {"peer_address": ask(f"{w['name']}: IP do firewall 2", None, same),
                         "vip": ask(f"{w['name']}: IP virtual", None, same)}
            a["ha"]["wans"].append(extra)
    elif ports["SYNC"]:
        a["sync"] = {"device": ports["SYNC"], "address": "172.31.255.1/30"}

    print("\n--- DHCP ---")
    a["dhcp"] = {"enabled": yes("O ARGOS vai distribuir IP para os computadores (DHCP)?", True)}
    if a["dhcp"]["enabled"]:
        base, size = int(ip.network.network_address), ip.network.num_addresses
        inside = lambda v: _addr(v) in ip.network or _raise(f"Precisa estar na rede {ip.network}.")
        a["dhcp"]["start"] = ask("Primeiro IP da faixa", str(ipaddress.IPv4Address(base + size * 100 // 256)), inside)
        a["dhcp"]["end"] = ask("Último IP da faixa", str(ipaddress.IPv4Address(base + size * 200 // 256)), inside)
    a["filter"] = ask_filter(ip.network)
    return a


def ask_filter(net: ipaddress.IPv4Network) -> Dict[str, Any]:
    print("\n--- Filtro de sites ---")
    print("  1) Bloquear tudo, menos o liberado (sites de cartório, governo e outros de trabalho)")
    print("  2) Liberar tudo, menos o bloqueado (anúncios e golpes)")
    mode = ask("Modo", "1", lambda v: v in ("1", "2") or _raise("Digite 1 ou 2."))

    def check(v: str):
        for x in v.replace(",", " ").split():
            if x != "nenhum" and _addr(x) not in net:
                raise ValueError(f"{x} está fora da rede {net}.")
    exempt = ask("IPs sem filtro, separados por espaço", "nenhum", check)
    return {"mode": "deny" if mode == "1" else "allow",
            "exempt": [x for x in exempt.replace(",", " ").split() if x != "nenhum"]}


def ask_second(devs: List[Dict[str, Any]]) -> Dict[str, Any]:
    print("\nNo firewall 1, abra Alta disponibilidade e gere o código de pareamento.")
    show_ports(devs)
    dev = pick_port("SYNC", devs, [], None, False)
    addr = ask("IP deste firewall na placa SYNC", SYNC_B, _iface)
    same = lambda v: _addr(v) in _iface(addr).network or _raise(f"Precisa estar na rede {_iface(addr).network}.")
    peer = ask("IP do firewall 1 na placa SYNC", next_hosts(_iface(addr), 3)[0].partition("/")[0] or None, same)
    return {"node": "b", "sync": {"device": dev, "address": addr},
            "pair": {"address": peer, "token": ask("Código de pareamento")}}


def summary(c: Config) -> None:
    print(f"\n=== Resumo: {c.system.site_name} ===")
    for i in c.interfaces:
        text = "IP automático" if i.mode == "dhcp" else f"PPPoE ({i.pppoe_user})" if i.mode == "pppoe" else "como está hoje" if i.mode == "unmanaged" else \
            "  ".join(f"firewall {'1' if n == 'a' else '2'}: {', '.join(v)}" for n, v in sorted(i.addresses.items()))
        print(f"  {i.id.upper():<5} {i.device:<10} {text}")
    for v in c.ha.virtual_ips:
        print(f"  IP virtual {v.interface.upper()}: {v.address}")
    for d in c.dhcp:
        print(f"  DHCP: {d.range_start} até {d.range_end}")
    print("  Entrada pela internet bloqueada, saída pela rede interna liberada.")
    print("  Sites: " + ("só os liberados." if c.dns.policies[0].default_action == "deny" else "todos, menos os bloqueados.")
          + "".join(f" Sem filtro: {', '.join(p.clients)}." for p in c.dns.policies if not p.filtering))
    print("  Recomendado depois, no painel: instalar a detecção de invasões e começar no modo \"detectar\".")
    print("  Sites de cartório (gov.br, CRC, e-Notariado, ONR, CENPROT...) sempre liberados.")
    via = os.environ.get("SSH_CONNECTION", "").split()
    if len(via) == 4:
        print(f"  Atenção: você está conectado por SSH em {via[2]}. O ARGOS só aceita SSH pela LAN e pela SYNC.")


# ---------- applying ----------
def _admin(username: str, password: str) -> User:
    from .auth import hash_password
    return User(username=username, password_hash=hash_password(password), role="admin")


def check_kernel(cfg: Config) -> None:
    """Debian's cloud kernel has no PPPoE, and installed side by side it is the one that boots."""
    if "-cloud-" in os.uname().release and any(i.mode == "pppoe" for i in cfg.interfaces):
        raise RuntimeError("Este Debian usa o kernel \"cloud\", que não tem PPPoE. Instale o pacote linux-image-amd64, "
                           "remova os linux-image com \"cloud\" no nome, reinicie e rode de novo.")


def install_first(answers: Dict[str, Any], admin: User, engine) -> None:
    cfg = wizard.build(answers)
    check_kernel(cfg)
    engine.set_node(answers.get("node", "a"))
    cfg.system.users = [admin]
    engine.apply(cfg, "setup", "Instalação", confirm=False)


def install_second(answers: Dict[str, Any], engine) -> None:
    """Bring the SYNC port up by hand, just enough to fetch everything from the first firewall."""
    from . import sync
    link, pair = answers["sync"], answers["pair"]
    subprocess.run(["ip", "link", "set", "dev", link["device"], "up"], check=True)
    subprocess.run(["ip", "addr", "replace", str(_iface(link.get("address") or SYNC_B)), "dev", link["device"]], check=True)
    try:
        revision, cfg, node = sync.join(str(_addr(pair["address"])), pair["token"])
    except sync.SyncError as e:
        raise RuntimeError(str(e))
    ours = {d["device"] for d in devices()}
    absent = [i.device for i in cfg.interfaces if i.enabled and not i.vlan_parent and i.device not in ours]
    if absent:
        raise RuntimeError(f"O firewall 1 usa as placas {', '.join(absent)}, que não existem aqui. "
                           "As placas precisam ter os mesmos nomes nos dois firewalls.")
    check_kernel(cfg)
    engine.set_node(node)                # "a" when this machine replaces a dead first firewall
    engine.apply(cfg, "setup", "Entrada no par", revision=revision, confirm=False)


def silent_links(cfg: Config, wait_s: float = 20) -> List[Any]:
    """Gateways whose monitored address answers no ping. The daemon must be up: it sets the route of each link."""
    left = [g for g in cfg.gateways if g.enabled and cfg.iface(g.interface).enabled]
    end = time.monotonic() + wait_s                  # a first lease or PPPoE session takes a while
    while left:
        left = [g for g in left if subprocess.run(["ping", "-nq", "-c1", "-W2", "-I", cfg.iface(g.interface).l3_device, g.monitor],
                                                  capture_output=True).returncode]
        if time.monotonic() > end:
            break
        time.sleep(1)
    return left


def _finish(engine) -> None:
    cfg = engine.current()[1]
    vip = cfg.vips_on("lan")
    ip = vip[0].address if vip else cfg.iface("lan").addresses[engine.node][0]
    print(f"\nPronto. Painel: https://{ip.partition('/')[0]}:{cfg.system.web_port}")
    print("O navegador avisa que o certificado é próprio do ARGOS. Isso é esperado.")


def main(argv: List[str]) -> int:
    p = argparse.ArgumentParser(prog="argos setup", description="Primeira configuração do ARGOS.")
    p.add_argument("--answers", metavar="ARQUIVO", help="respostas em JSON, sem perguntas")
    p.add_argument("--force", action="store_true", help="refaz a configuração desta máquina")
    p.add_argument("--links", action="store_true", help="só testa se o endereço monitorado de cada link responde")
    opts = p.parse_args(argv)
    if os.geteuid():
        print("Rode como administrador: sudo argos setup", file=sys.stderr)
        return 1
    from .engine import ApplyError, Engine, load_modules
    engine = Engine(load_modules())
    if opts.links:
        for g in silent_links(engine.current()[1]):
            print(f"  ! {g.description or g.id}: {g.monitor} não respondeu ao ping. O link vai aparecer como caído, mesmo funcionando. "
                  "Confira o cabo ou troque o endereço monitorado no painel.")
        return 0
    if engine.current()[0] and not opts.force:
        print("O ARGOS já está configurado. Use o painel, ou argos setup --force para refazer tudo.", file=sys.stderr)
        return 1
    try:
        if opts.answers:
            answers = json.loads(pathlib.Path(opts.answers).read_text())
            if answers.get("pair"):
                install_second(answers, engine)
            else:
                who = answers.pop("admin", None) or {}
                password = who.get("password") or secrets.token_urlsafe(12)
                install_first(answers, _admin(who.get("username", "admin"), password), engine)
                if not who.get("password"):
                    print(f"Usuário: {who.get('username', 'admin')}  Senha: {password}  (anote, ela não aparece de novo)")
        else:
            interactive(engine)
    except (ApplyError, wizard.AnswerError) as e:
        for x in e.errors:
            print(f"  ! {x['message']}" + (f" ({x['path']})" if x["path"] else ""), file=sys.stderr)
        return 1
    except (EOFError, KeyboardInterrupt):
        print("\nCancelado. Nada foi aplicado.", file=sys.stderr)
        return 1
    except (OSError, ValueError, KeyError, RuntimeError, subprocess.CalledProcessError) as e:
        print(f"Não foi possível concluir: {e}", file=sys.stderr)
        return 1
    _finish(engine)
    return 0


def interactive(engine) -> None:
    print("\nARGOS: primeira configuração. Enter aceita o valor entre colchetes.\n")
    devs = devices()
    if len(devs) < 2:
        raise RuntimeError("O firewall precisa de pelo menos duas placas de rede (internet e rede interna).")
    if ask("Este é o firewall 1 (novo) ou vai se juntar a outro que já funciona (2)?", "1", lambda v: v in ("1", "2") or _raise("Digite 1 ou 2.")) == "2":
        install_second(ask_second(devs), engine)
        return
    site, state, size = None, "SP", "0"
    while True:
        site = ask("Nome do cartório", site)
        state = ask("Estado (sigla)", state, lambda v: re.fullmatch("[A-Za-z]{2}", v) or _raise("Digite a sigla, como SP."))
        size = ask("Classe do cartório no CNJ: 1, 2 ou 3 (0 = não sei)", size,
                   lambda v: v in ("0", "1", "2", "3") or _raise("Digite 1, 2, 3 ou 0."))
        answers = {**ask_first(devs, site, state), "class": int(size)}
        try:
            summary(wizard.build(answers))
        except wizard.AnswerError as e:
            print(f"\n  ! {e}\n  Vamos corrigir.\n")
            continue
        if yes("Confirma?", True):
            break
    print()
    username = ask("Usuário do painel", "admin", lambda v: re.fullmatch(USERNAME, v) or _raise(
        "Use letras minúsculas, números, ponto ou hífen, começando por letra."))
    install_first(answers, _admin(username, ask_password()), engine)
