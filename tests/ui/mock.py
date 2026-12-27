"""Simulated ARGOS for the web UI: the API of docs/ARCHITECTURE.md over the real configuration model.

    python tests/ui/mock.py [port]        then open http://127.0.0.1:8099  (admin / argos-demo-1)

Scenarios for tests: POST /mock {"key": value} merges into MODE, POST /mock/reset starts over.
All data is invented; addresses come from the documentation ranges.
"""
import asyncio
import json
import math
import random
import re
import sys
import time
from urllib.parse import unquote
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

import uvicorn
from fastapi import Body, FastAPI, Request
from fastapi.responses import JSONResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic.v1 import BaseModel, ValidationError

from argos import analysis, diagnosis
from argos.model import Config

K32 = "A" * 43 + "="
OVPN = "-----BEGIN OpenVPN Static key V1-----\n" + "\n".join(["0" * 32] * 16) + "\n-----END OpenVPN Static key V1-----\n"
PEM = "-----BEGIN CERTIFICATE-----\nZGVtbw==\n-----END CERTIFICATE-----\n"
SECRET = "__secret__"
TOKEN = "ARGOS-DEMO-TOKEN"
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self' data:; "
       "connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")


def demo():
    return Config.parse_obj({
        "interfaces": [
            {"id": "wan1", "device": "eth0", "role": "wan", "mode": "static", "description": "Fibra principal", "addresses": {"a": ["203.0.113.2/29"], "b": ["203.0.113.3/29"]}},
            {"id": "wan2", "device": "eth1", "role": "wan", "mode": "dhcp", "description": "Link reserva"},
            {"id": "lan", "device": "eth2", "role": "lan", "mode": "static", "description": "Rede do cartório", "addresses": {"a": ["192.168.0.2/24"], "b": ["192.168.0.3/24"]}},
            {"id": "sync", "device": "eth3", "role": "sync", "mode": "static", "description": "SYNC", "addresses": {"a": ["172.31.255.1/30"], "b": ["172.31.255.2/30"]}}],
        "gateways": [
            {"id": "gw1", "interface": "wan1", "address": "203.0.113.1", "monitor": "1.1.1.1", "description": "Fibra principal", "tier": 1},
            {"id": "gw2", "interface": "wan2", "address": "dhcp", "monitor": "9.9.9.9", "description": "Link reserva", "tier": 2}],
        "static_routes": [{"id": "filial", "network": "10.20.0.0/16", "via": "192.168.0.250", "description": "Unidade do centro"}],
        "firewall": {
            "aliases": [
                {"id": "servidores", "kind": "address", "values": ["192.168.0.10", "192.168.0.11"], "description": "Servidores"},
                {"id": "impressoras", "kind": "address", "values": ["192.168.0.40", "192.168.0.41", "192.168.0.42"], "description": "Impressoras"},
                {"id": "web", "kind": "port", "values": ["80", "443"], "description": "Navegação"},
                {"id": "paises", "kind": "country", "values": ["RU", "KP"], "description": "Países bloqueados"},
                {"id": "abuso", "kind": "url", "values": ["https://listas.example.org/abuso.txt"], "description": "Endereços de abuso"},
                {"id": "sistemas", "kind": "host", "values": ["portal.example.gov", "198.51.100.20"], "description": "Sistemas do trabalho"}],
            "rules": [
                {"id": "sem_smb", "action": "drop", "interfaces": ["lan"], "out_interfaces": ["wan1", "wan2"], "protocol": "tcp_udp", "destination": {"ports": ["135-139", "445"]}, "log": True, "description": "Compartilhamento do Windows não sai para a internet"},
                {"id": "sem_smtp", "action": "reject", "interfaces": ["lan"], "protocol": "tcp", "destination": {"ports": ["25"]}, "log": True, "description": "Envio direto de e-mail"},
                {"id": "impr", "action": "drop", "interfaces": ["lan"], "out_interfaces": ["wan1", "wan2"], "source": {"address_aliases": ["impressoras"]}, "description": "Impressoras sem internet"},
                {"id": "backup", "action": "allow", "interfaces": ["lan"], "protocol": "tcp", "source": {"address_aliases": ["servidores"]}, "destination": {"ports": ["22"], "addresses": ["198.51.100.40"]}, "gateway": "gw2", "schedule": {"days": [0, 1, 2, 3, 4], "start": "22:00", "end": "05:00"}, "description": "Backup noturno pelo link reserva"},
                {"id": "rdp", "enabled": False, "action": "allow", "interfaces": ["wan1"], "protocol": "tcp", "source": {"addresses": ["198.51.100.7"]}, "destination": {"addresses": ["192.168.0.10"], "ports": ["3389"]}, "description": "Acesso do suporte (temporário)"},
                {"id": "lan_sai", "action": "allow", "interfaces": ["lan"], "description": "Rede interna acessa a internet"},
                {"id": "ping_lan", "direction": "input", "action": "allow", "interfaces": ["lan"], "protocol": "icmp", "description": "Ping no firewall"}],
            "port_forwards": [
                {"id": "cam", "interface": "wan1", "external_port": "8443", "target": "192.168.0.30", "target_port": 443, "source": ["198.51.100.0/24"], "description": "Câmeras para a central"}],
            "one_to_one": [{"id": "srv", "interface": "wan1", "external": "203.0.113.5", "internal": "192.168.0.10", "description": "Servidor de sistemas"}]},
        "dns": {
            "blocklists": [
                {"id": "ameacas", "name": "Golpes e vírus", "beats_allowed": True, "url": "https://listas.example.org/ameacas.txt"},
                {"id": "anuncios", "name": "Anúncios e rastreadores", "url": "https://listas.example.org/anuncios.txt"}],
            "danger_domains": ["golpe.example.net"],
            "policies": [
                {"id": "default", "name": "Todos", "blocklists": ["ameacas", "anuncios"], "blocked_domains": ["apostas.example", "jogos.example.com", "torrent.example.net"], "allowed_domains": ["tj.example.org", "gov.br", "jus.br", "e-notariado.org.br", "censec.org.br"], "blocked_services": ["tiktok"], "safe_search": True},
                {"id": "servidores", "name": "Servidores", "clients": ["192.168.0.10"], "filtering": False},
                {"id": "recepcao", "name": "Recepção", "clients": ["192.168.0.64/27"], "default_action": "deny", "blocklists": ["ameacas"], "allowed_domains": ["gov.br", "jus.br", "org.br"]},
                {"id": "diretoria", "name": "Diretoria", "clients": ["192.168.0.20", "192.168.0.21"], "blocklists": ["ameacas"]}],
            "records": [{"id": "srv", "name": "servidor.lan", "value": "192.168.0.10"}, {"id": "arq", "name": "arquivos.lan", "type": "CNAME", "value": "servidor.lan"},
                        {"id": "voip", "name": "_sip._tcp.lan", "type": "SRV", "value": "servidor.lan", "port": 5060}]},
        "dhcp": [{"id": "lan", "interface": "lan", "range_start": "192.168.0.100", "range_end": "192.168.0.200", "options": [{"code": 66, "value": "192.168.0.10"}], "reservations": [
            {"id": "imp1", "mac": "3c:52:82:10:aa:01", "address": "192.168.0.40", "hostname": "impressora-balcao"}]}],
        "ha": {"enabled": True, "sync_interface": "sync", "secret": "x" * 40,
               "nodes": {"a": {"name": "argos-a", "sync_address": "172.31.255.1", "priority": 150}, "b": {"name": "argos-b", "sync_address": "172.31.255.2", "priority": 100}},
               "virtual_ips": [{"id": "vlan", "interface": "lan", "address": "192.168.0.1/24", "vrid": 10, "description": "Gateway da rede"},
                               {"id": "vwan1", "interface": "wan1", "address": "203.0.113.4/29", "vrid": 11, "description": "Entrada da fibra"}]},
        "packages": ["ids", "qos", "portal", "nrpe", "ups", "openvpn", "wireguard"],
        "vpn": {"wireguard": [{"id": "casa", "description": "Acesso de casa", "private_key": K32, "address": "10.99.0.1/24", "public_host": "cartorio.ddns.example", "client_networks": ["192.168.0.0/24"],
                               "peers": [{"id": "ana", "description": "Celular da Ana", "public_key": K32, "private_key": K32, "address": "10.99.0.2"}, {"id": "bruno", "description": "Notebook do Bruno", "public_key": K32, "private_key": K32, "address": "10.99.0.3"}]}],
                "openvpn_links": [{"id": "monit", "description": "Monitoramento", "server": "vpn.example.org", "ca_cert": PEM, "cert": PEM, "key": PEM, "networks": ["10.50.0.0/24"]}]},
        "qos": {"links": [{"interface": "wan1", "download_kbit": 285000, "upload_kbit": 142000}], "default_class": "naveg",
                "classes": [{"id": "voz", "description": "Voz e vídeo", "priority": 1, "min_pct": 20}, {"id": "naveg", "description": "Navegação", "priority": 4, "min_pct": 20}],
                "limits": [{"id": "rec", "description": "Recepção", "clients": ["192.168.0.64/27"], "download_kbit": 20000, "upload_kbit": 5000}]},
        "services": {"nrpe_clients": ["192.168.0.50"], "ddns": [{"id": "casa", "provider": "dyndns2", "hostname": "cartorio.ddns.example", "server": "members.ddns.example", "username": "cartorio", "token": "t0ken"}]},
        "devices": {"people": [{"id": "ana", "name": "Ana Souza", "department": "Atendimento"}, {"id": "bruno", "name": "Bruno Lima", "department": "Protocolo"}],
                    "known": [{"id": "balcao1", "name": "Balcão 1", "kind": "computer", "macs": ["3c:52:82:10:aa:00"], "person": "ana", "limits": {"download_kbit": 20000, "quota": {"megabytes": 5000, "action": "block"}}},
                              {"id": "impressora", "name": "Impressora do balcão", "kind": "printer", "macs": ["3c:52:82:10:aa:01"]},
                              {"id": "celular", "name": "Celular do Bruno", "kind": "phone", "macs": ["3c:52:82:10:aa:02"], "person": "bruno", "blocked": True},
                              {"id": "filial", "name": "Notebook da VPN", "kind": "computer", "addresses": ["10.8.0.2"]}],
                    "group_limits": [{"policy": "recepcao", "limits": {"download_kbit": 10000, "allowed_times": [{"days": [0, 1, 2, 3, 4], "start": "08:00", "end": "18:00"}]}}]},
        "system": {"site_name": "1º Ofício de Exemplo", "users": [
            {"username": "admin", "password_hash": "h", "role": "admin", "totp_secret": "ABCDEFGHIJKLMNOP"},
            {"username": "consulta", "password_hash": "h", "role": "viewer"}]},
    })


SERVICES = [("tiktok", "TikTok", "Redes sociais"), ("instagram", "Instagram", "Redes sociais"), ("facebook", "Facebook", "Redes sociais"), ("youtube", "YouTube", "Vídeo e música"),
            ("netflix", "Netflix", "Vídeo e música"), ("spotify", "Spotify", "Vídeo e música"), ("whatsapp", "WhatsApp", "Mensagens"), ("telegram", "Telegram", "Mensagens"), ("discord", "Discord", "Mensagens"), ("steam", "Steam", "Jogos"), ("roblox", "Roblox", "Jogos")]
MODE, S = {}, {}


def reset(**mode):
    MODE.clear()
    MODE.update({"setup": False, "slow": 0, "fail": [], "empty": False, "ha_role": "master", "gw1": True, "confirm_s": 60, "login": True, **mode})
    cfg = Config() if MODE["empty"] or MODE["setup"] else demo()
    for k in ("vouchers", "gone", "paused", "dns_paused"):
        S.pop(k, None)
    S.update(rev=42, cfg=cfg, prev=None, pending=None, user=None, boot=time.time() - 912345, revs=[
        {"revision": 42, "ts": time.time() - 7200, "user": "admin", "comment": "Bloqueio de jogos"}, {"revision": 41, "ts": time.time() - 90000, "user": "admin", "comment": "Link reserva"},
        {"revision": 40, "ts": time.time() - 400000, "user": "instalador", "comment": "Configuração inicial"}])


reset()
app = FastAPI(openapi_url=None)


def err(status, message, code="error", errors=None):
    return JSONResponse({"error": {"code": code, "message": message, "errors": errors or []}}, status)


def secrets(model, doc, old=None):
    """Walk the model: mask the secret fields of `doc`, or put back the ones of `old` it carries masked."""
    for name, field in model.__fields__.items():
        if name not in doc:
            continue
        sub = field.type_ if isinstance(field.type_, type) and issubclass(field.type_, BaseModel) else None
        prev = getattr(old, name, None)
        if field.field_info.extra.get("secret"):
            if old is None:
                doc[name] = SECRET if doc[name] else doc[name]
            elif doc[name] == SECRET:
                doc[name] = prev
        elif sub and isinstance(doc[name], list):
            key = "id" if "id" in sub.__fields__ else "username"
            for x in doc[name]:
                was = next((p for p in prev or [] if getattr(p, key, 0) == x.get(key)), None)
                secrets(sub, x, None if old is None else was or object())
        elif sub and isinstance(doc[name], dict) and sub.__name__ != "HaNode":
            secrets(sub, doc[name], prev)


def masked(cfg):
    d = json.loads(cfg.json())
    secrets(Config, d)
    return d


def parse(d):
    """-> (Config, errors), with secrets and passwords resolved the way the daemon does it."""
    d, errors = json.loads(json.dumps(d)), []
    for i, u in enumerate(d["system"]["users"]):
        code = u.pop("totp_code", None)
        if u.get("totp_secret") not in (None, SECRET) and code != "123456":
            errors.append({"path": f"system.users.{i}.totp_code", "message": "O código de seis números não confere."})
        if u.pop("password", None):
            u["password_hash"] = "new"
    if d["ha"]["enabled"] and not d["ha"]["secret"]:
        d["ha"]["secret"] = "n" * 40
    secrets(Config, d, S["cfg"])
    try:
        return Config.parse_obj(d), errors
    except ValidationError as e:
        return None, errors + [{"path": ".".join(map(str, x["loc"])), "message": x["msg"]} for x in e.errors()]


@app.middleware("http")
async def guard(request: Request, call_next):
    path = request.url.path
    if path.startswith("/api/"):
        name = path[5:]
        if S["pending"] and time.time() > S["pending"]["expires_at"]:
            S.update(cfg=S["prev"], rev=S["rev"] - 1, pending=None)
        if MODE["slow"]:
            await asyncio.sleep(MODE["slow"])
        if any(name.startswith(f) for f in MODE["fail"]):
            return err(500, "O serviço não respondeu a tempo. Tente de novo em alguns segundos.")
        free = name in ("session", "login") or name.startswith("setup") or (name == "system/devices" and MODE["setup"])
        if not free and not S["user"]:
            return err(401, "Entre de novo para continuar.", "unauthorized")
        if request.method != "GET":
            if request.headers.get("x-argos") != "1":
                return err(403, "Pedido recusado.", "csrf")
            if not free and name != "logout" and S["user"]["role"] != "admin" and not (S["user"]["role"] == "editor" and name.startswith("config/")):
                return err(403, "Seu usuário só pode consultar.", "forbidden")
        if MODE.get("lockout") and request.method == "POST" and request.query_params.get("allow_lockout") != "true" and (name in ("config/apply", "config/rollback") or name.endswith("/restore")):
            return err(409, "O aparelho que você está usando ficaria bloqueado.", "self_lockout")
    r = await call_next(request)
    r.headers["Content-Security-Policy"] = CSP
    r.headers["Cache-Control"] = "no-store"
    return r


@app.post("/mock")
async def mock_mode(request: Request):
    MODE.update(await request.json())
    return MODE


@app.post("/mock/reset")
async def mock_reset(request: Request):
    reset(**(await request.json()))
    return MODE


@app.get("/api/session")
def session():
    u = S["user"]
    return {"setup_needed": MODE["setup"], "user": u and u["username"], "role": u and u["role"], "version": "0.1.0"}


@app.post("/api/login")
async def login(request: Request):
    b = await request.json()
    u = next((u for u in S["cfg"].system.users + demo().system.users if u.username == b.get("username")), None)
    if not u or b.get("password") != "argos-demo-1":
        return err(401, "Usuário ou senha incorretos.", "bad_credentials")
    if MODE.get("totp") and b.get("totp") != "123456":
        return err(401, "O código não confere." if b.get("totp") else "Informe o código do aplicativo.", "totp_required")
    S["user"] = {"username": u.username, "role": u.role}
    return session()


@app.post("/api/logout")
def logout():
    S["user"] = None
    return {}


@app.post("/api/setup/preview")
async def setup_preview(request: Request):
    b = await request.json()
    if b.get("token") != TOKEN:
        return err(403, "O código de instalação não confere.", "bad_token")
    a = b.get("answers") or {}
    if a.get("lan", {}).get("address", "").startswith("0."):
        return {"ok": False, "errors": [{"path": "lan.address", "message": "Endereço da rede interna inválido."}], "config": None}
    return {"ok": True, "errors": [], "config": masked(demo())}


@app.post("/api/setup")
async def setup(request: Request):
    b = await request.json()
    if b.get("token") != TOKEN:
        return err(403, "O código de instalação não confere.", "bad_token")
    S["answers"] = b["answers"]
    reset(answered=b["answers"])
    S["user"] = None if b["answers"].get("pair") else {"username": b["username"], "role": "admin"}   # the pair brings its own users
    return session()


@app.get("/api/system/devices")
def devices():
    return [{"device": f"eth{i}", "mac": f"52:54:00:12:34:0{i}", "up": i != 1, "addresses": ["192.168.0.77/24"] if i == 2 else []} for i in range(4)]


@app.get("/api/config")
def config():
    backup = MODE["ha_role"] == "backup"
    return {"revision": S["rev"], "config": masked(S["cfg"]), "pending": S["pending"], "writable": not backup,
            "writable_reason": "Este é o firewall reserva. Faça as alterações no principal, argos-a." if backup else ""}


@app.post("/api/config/validate")
async def validate(request: Request):
    cfg, errors = parse((await request.json())["config"])
    known = {f["id"] for f in analysis.findings(S["cfg"], "a")}
    return {"ok": not errors, "errors": errors, "warnings": [] if errors else [f for f in analysis.findings(cfg, "a") if f["id"] not in known]}


@app.post("/api/config/apply")
async def apply(request: Request):
    b = await request.json()
    if b["base_revision"] != S["rev"]:
        return err(409, "Outra pessoa aplicou uma alteração antes de você.", "stale")
    cfg, errors = parse(b["config"])
    if errors:
        return err(422, "A configuração tem erros.", "invalid", errors)
    S.update(prev=S["cfg"], cfg=cfg, rev=S["rev"] + 1, pending={"revision": S["rev"] + 1, "expires_at": time.time() + MODE["confirm_s"], "user": S["user"]["username"]}, comment=b.get("comment", ""))
    return {"revision": S["rev"], "confirm_by": S["pending"]["expires_at"]}


@app.post("/api/config/confirm")
def confirm():
    S["pending"] = None
    S["revs"].insert(0, {"revision": S["rev"], "ts": time.time(), "user": S["user"]["username"], "comment": S.get("comment", "")})
    return {}


@app.post("/api/config/rollback")
def rollback():
    if S["pending"]:
        S.update(cfg=S["prev"], rev=S["rev"] - 1, pending=None)
    return {}


@app.get("/api/revisions")
def revisions():
    return S["revs"]


@app.get("/api/revisions/{n}")
def revision(n: int):
    c = masked(S["cfg"])
    if n < S["rev"]:
        c["dns"]["policies"][0]["blocked_domains"] = c["dns"]["policies"][0]["blocked_domains"][:1]
    return {"config": c}


def replace_config():
    S.update(prev=S["cfg"], rev=S["rev"] + 1, pending={"revision": S["rev"] + 1, "expires_at": time.time() + MODE["confirm_s"], "user": S["user"]["username"]}, comment="Restauração")
    return {"revision": S["rev"], "confirm_by": S["pending"]["expires_at"]}


@app.post("/api/revisions/{n}/restore")
def restore(n: int):
    return replace_config()


@app.post("/api/backup")
async def backup(request: Request):
    return Response("ARGOS1" + (await request.json())["passphrase"][::-1])


@app.post("/api/backup/restore")
async def backup_restore(request: Request):
    b = await request.json()
    if b["file"] != "ARGOS1" + b["passphrase"][::-1]:
        if b["file"] != "OUTRO1" + b["passphrase"][::-1]:          # a copy of a computer with other cards
            return err(422, "A senha não abre este arquivo, ou ele está danificado.")
        MODE["restored"] = b.get("devices")
        lacks = [(c, n) for c, n in (("igb0", "FIBRA"), ("igb1", "LAN")) if c not in (b.get("devices") or {})]
        if lacks:
            return err(422, "escolha a placa deste computador", errors=[
                {"path": f"devices.{c}", "message": f"escolha a placa deste computador para {n} (era {c})"} for c, n in lacks])
    return replace_config()


@app.post("/api/import/pfsense")
async def import_pfsense(request: Request):
    """The answers of argos/pfsense.py to a made-up file with three cards and a pair."""
    b = await request.json()
    MODE["import"] = {k: v for k, v in b.items() if k != "file"}
    if "<pfsense>" not in b["file"]:
        return err(422, "O arquivo não é um backup completo do pfSense.")
    dev, other = b.get("devices") or {}, (b.get("peer") or {}).get("lan")
    ports = [{"name": n, "interfaces": [i], "device": dev.get(n)} for n, i in (("igb0", "FIBRA"), ("igb1", "LAN"), ("igb2", "SYNC"))]
    errors = [{"path": f"devices.{p['name']}", "message": f"escolha a placa deste computador para {p['interfaces'][0]}"} for p in ports if p["device"] is None]
    if "" in (dev.get("igb0"), dev.get("igb1")):
        return err(422, "A LAN e pelo menos um link de internet precisam de uma placa.")
    note = lambda status, section, text: {"status": status, "section": section, "text": text}
    notes = [note("imported", "Interfaces", "3: FIBRA (wan), LAN (lan), SYNC (opt1)."), note("imported", "Grupos de IPs e portas", "1: Impressoras."), note("imported", "Regras", "1: Saída da LAN [LAN].")]
    notes += [note("adapted", "Alta disponibilidade", "Ligada. Pareie o segundo firewall pela tela Alta disponibilidade.")] if other else [
        note("adapted", "IP virtual", "192.168.50.1/24 em LAN: virou um endereço fixo deste firewall. O outro firewall não pode ter o mesmo endereço."),
        note("adapted", "Alta disponibilidade", "Ficou desligada: informe o endereço do outro firewall em LAN.")]
    notes += [note("adapted", "Links", "FIBRA_DHCP: não tinha um endereço de teste. O ARGOS vai testar o link com 1.1.1.1."),
              note("skipped", "Sistema", "Usuários, senhas, chaves de SSH e certificados do painel do pfSense nunca são importados."), note("skipped", "Pacotes", "ntopng: use Métricas e Aparelhos.")]
    notes += [note("skipped", "Rede e DHCP", f"{p['interfaces'][0]}: a placa não será usada.") for p in ports if p["device"] == ""]
    if not b.get("check", True):
        return {"notes": notes, **replace_config()}
    lan = {"a": ["192.168.50.2/24"], "b": [other]} if other else {"a": ["192.168.50.2/24", "192.168.50.1/24"]}
    cfg = {"interfaces": [{"id": "wan", "description": "FIBRA", "role": "wan", "mode": "dhcp", "addresses": {}}, {"id": "lan", "description": "LAN", "role": "lan", "mode": "static", "addresses": lan},
                          {"id": "opt1", "description": "SYNC", "role": "sync", "mode": "static", "addresses": {"a": ["172.31.250.1/30"], "b": ["172.31.250.2/30"]}}],
           "ha": {"enabled": bool(other), "virtual_ips": [{"interface": "lan", "address": "192.168.50.1/24"}] if other else []}}
    return {"config": cfg, "notes": notes, "ports": ports, "errors": errors, "revision": S["rev"], "node": "a", "peers": {"lan": "192.168.50.3/24"}}


@app.get("/api/update")
def update():
    return {"current": MODE.get("current", "0.1.0"), "latest": MODE.get("latest", "0.1.0"), "checked_at": time.time() - 5000, "notes": "Correções e melhorias.",
            "state": MODE.get("update_state", "idle"), "error": MODE.get("update_error"), "rejected": MODE.get("rejected", False)}


@app.post("/api/update/check")
def update_check():
    MODE["latest"] = "0.2.0"
    return update()


@app.post("/api/update/install")
def update_install():
    MODE["update_state"] = "preparing"
    return {}


def wave(name, t):
    seed = sum(map(ord, name))
    return .5 + .28 * math.sin(t / 900 + seed) + .14 * math.sin(t / 130 + seed * 3) + .08 * math.sin(t / 37 + seed * 7)


def value(name, label, t):
    if label == "gw1" and not MODE["gw1"] and t > time.time() - 540:
        return {"gw_loss_pct": 100, "gw_latency_ms": None}[name]
    w = wave(name + label, t)
    if name == "gw_loss_pct":
        return 20 if label == "gw2" and 1500 < t % 3600 < 1800 else 0
    if name.startswith("if_"):
        return w * {"wan1": 8.4e7, "wan2": 2.1e6, "lan": 8.6e7}.get(label, 6e5) * (1 if "rx" in name else .22)
    return w * {"gw_latency_ms": 18 if label == "gw1" else 44, "cpu_pct": 32, "mem_pct": 60, "disk_pct": 24, "load1": .9, "temp_c": 74, "conntrack": 7200, "dns_qps": 24, "dns_blocked_pct": 30, "fw_drops_ps": 5}.get(name, 1)


@app.get("/api/metrics/{name}")
def metrics(name: str, since: float, until: float, label: str = "", points: int = 120):
    if MODE["empty"]:
        return {"points": []}
    step = (until - since) / points
    return {"points": [[since + i * step, value(name, label, since + i * step)] for i in range(points + 1)]}


def status_doc():
    t, up, c, role = time.time(), MODE["gw1"], S["cfg"], MODE["ha_role"]
    gws = {g.id: {"up": g.id != "gw1" or up, "latency_ms": value("gw_latency_ms", g.id, t), "loss_pct": 0 if g.id != "gw1" or up else 100, "since": t - (540 if g.id == "gw1" and not up else 86400 * 6), "active": g.id == ("gw1" if up else "gw2")} for g in c.gateways}
    return {"node": "a", "name": "argos-a", "uptime_s": t - S["boot"], "time": t, "version": "0.1.0", "ha_role": role if c.ha.enabled else "standalone",
            "peer": {"reachable": not MODE.get("peer_down"), "revision": S["rev"], "in_sync": not S["pending"] and not MODE.get("peer_down"), "name": "argos-b"} if c.ha.enabled else None, "gateways": gws,
            "services": {f"argos-{u}": "active" for u in ("unbound", "dnsmasq", "keepalived", "conntrackd", "ulogd")},
            "interfaces": [{"id": i.id, "device": i.device, "role": i.role, "up": i.id != "wan1" or up, "addresses": i.addresses.get("a", ["198.51.100.77/24"]), "rx_bps": value("if_rx_bps", i.id, t), "tx_bps": value("if_tx_bps", i.id, t)} for i in c.interfaces],
            "cpu_pct": value("cpu_pct", "", t), "mem_pct": 31.4, "disk_pct": 12.8, "conntrack": {"count": int(value("conntrack", "", t)), "max": 262144},
            "dns": {"queries_24h": 0 if MODE["empty"] else 184213, "blocked_24h": 0 if MODE["empty"] else 27114, "domains_blocked": 0 if MODE["empty"] else 412873}, "fw": {"drops_24h": 0 if MODE["empty"] else 9312},
            "dns_paused_until": S.get("dns_paused"), "warnings": MODE.get("warnings", [])}


@app.get("/api/status")
def status():
    return status_doc()


NAMES = ["portal.example.gov", "mail.example.com", "cdn.example.net", "anuncios.example.org", "apostas.example", "video.example.com", "tj.example.org", "rastreador.example.net"]


def sees_clients():
    u = S["user"]
    return bool(u) and (u["role"] == "admin" or any(x.username == u["username"] and x.site_reports for x in S["cfg"].system.users))


def nameless(row):
    return {k: v for k, v in row.items() if k != "client"}


def dns_row(i, t):
    r = random.Random(i)
    n = r.choice(NAMES)
    if i % 40 == 5:
        return {"id": i, "ts": t, "client": "192.168.0.104", "name": "intranet.example.com", "qtype": "A", "status": "blocked", "reason": "rebind", "policy": "default", "ms": 12}
    b = n in ("anuncios.example.org", "apostas.example", "rastreador.example.net")
    return {"id": i, "ts": t, "client": f"192.168.0.{r.randint(100, 118)}", "name": n, "qtype": r.choice(["A", "A", "AAAA", "HTTPS"]), "status": "blocked" if b else r.choice(["allowed", "cached"]),
            "reason": ("rule" if n == "apostas.example" else "list:anuncios") if b else "", "policy": "default", "ms": 0 if b else r.randint(1, 40)}


def fw_row(i, t):
    r = random.Random(i * 7)
    rule = r.choice(["default", "default", "sem_smb", "sem_smtp", "not_resolved"])
    inb = rule == "default"
    return {"id": i, "ts": t, "rule": rule, "action": "reject" if rule in ("sem_smtp", "not_resolved") else "drop", "iface_in": "wan1" if inb else "lan", "iface_out": "" if inb else "wan1", "proto": r.choice(["tcp", "tcp", "udp"]),
            "src": f"198.51.100.{r.randint(2, 250)}" if inb else f"192.168.0.{r.randint(100, 118)}", "sport": r.randint(1025, 65000), "dst": "203.0.113.2" if inb else f"198.51.100.{r.randint(2, 250)}",
            "dport": r.choice([22, 23, 445, 3389, 8080]) if inb else (25 if rule == "sem_smtp" else 445), "length": 60}


EVENTS = [("info", "ha", "argos-b recebeu a revisão 42"), ("info", "config", "Revisão 42 confirmada por admin"), ("warn", "wan", "Link reserva com 20% de perda"), ("info", "dns", "Listas atualizadas: 412.873 domínios"),
          ("error", "wan", "Fibra principal fora do ar"), ("info", "wan", "Fibra principal voltou depois de 4 min"), ("info", "dhcp", "impressora-balcao recebeu 192.168.0.40"), ("critical", "ha", "argos-b ficou sem contato por 12 s")]


def event_row(i, t):
    lv, src, m = EVENTS[i % len(EVENTS)]
    return {"id": i, "ts": t, "level": lv, "source": src, "message": m, "data": None}


@app.get("/api/logs/{kind}")
def logs(kind: str, q: str = "", status: str = "", client: str = "", rule: str = "", before: int = 1000, limit: int = 100):
    hide = kind == "dns" and not sees_clients()
    if hide and client:
        return err(403, "Seu usuário não pode ver quem acessou cada site.")
    if hide and q and re.fullmatch(r"[0-9a-fA-F.:]+", q):
        return err(422, "digite um pedaço maior do nome do site: esta busca também serviria para um endereço")
    make, gap = {"dns": (dns_row, 7), "fw": (fw_row, 11), "events": (event_row, 1500)}[kind]
    out, i = [], before - 1
    while len(out) < limit and i > 700 and not MODE["empty"]:
        r = make(i, time.time() - (1000 - i) * gap)
        st = r.get("status") or r.get("action") or r.get("level")
        if (not status or st == status) and (not q or q.lower() in json.dumps(r, ensure_ascii=False).lower()) and (not rule or r.get("rule") == rule) and (not client or r.get("client", r.get("src")) == client):
            out.append(nameless(r) if hide else r)
        i -= 1
    return out


@app.get("/api/logs/{kind}/export")
def logs_export(kind: str, request: Request):
    MODE["export"] = {"kind": kind, **request.query_params}
    return Response("\ufeffHorário;Resultado\r\n", media_type="text/csv")


@app.post("/api/dns/pause")
async def dns_pause(request: Request):
    m = (await request.json()).get("minutes")
    if not isinstance(m, int) or not 1 <= m <= 1440:
        return err(422, "Escolha de 1 a 1440 minutos.")
    if MODE["ha_role"] == "backup" or not S["cfg"].dns.enabled:
        return err(409, "O filtro está desligado, ou este não é o firewall principal.")
    S["dns_paused"] = time.time() + m * 60
    return {"dns_paused_until": S["dns_paused"]}


@app.delete("/api/dns/pause")
def dns_resume():
    S["dns_paused"] = None
    return {"dns_paused_until": None}


@app.post("/api/system/power")
async def power(request: Request):
    b = await request.json()
    if b.get("confirm") != "argos-a":
        return err(422, "O nome do firewall não confere.")
    if S["cfg"].ha.enabled and MODE.get("peer_down"):
        return err(409, "O outro firewall não responde. Use o console deste equipamento.", "peer_not_ready")
    MODE["power"] = b["action"]
    return {}


@app.get("/api/top/{kind}")
def top(kind: str, hours: int = 24, limit: int = 6):
    if kind == "clients" and not sees_clients():
        return err(403, "Seu usuário não pode ver quem acessou cada site.")
    keys = {"domains": NAMES, "blocked": ["anuncios.example.org", "rastreador.example.net", "apostas.example", "jogos.example.com"], "clients": [f"192.168.0.{n}" for n in (104, 101, 117, 20, 110, 108)],
            "fw_sources": [f"198.51.100.{n}" for n in (23, 201, 77, 14, 9)], "fw_ports": ["23", "445", "3389", "22", "8080"]}[kind]
    return [] if MODE["empty"] else [{"key": k, "count": int(21000 / (i + 1.4))} for i, k in enumerate(keys[:limit])]


@app.get("/api/rules/counters")
def counters():
    t = int(time.time())
    return {r.id: {"packets": (n + 1) * 913 + t % 977, "bytes": (n + 1) * 1048576 * 7 + t % 977 * 900} for n, r in enumerate(S["cfg"].firewall.rules)}


@app.get("/api/feeds/lists")
def feeds():
    t = time.time()
    return [{"id": a.id, "entries": 11873 if n else 8421, "updated": t - 7200, "error": "o nome portal.example.gov não resolve" if a.kind == "host" and MODE.get("unresolved") else "O servidor da lista não respondeu." if a.kind == "url" and a.id not in S.get("fed", {}) else None,
             "updating": t < S.get("fed", {}).get(a.id, 0)} for n, a in enumerate(x for x in S["cfg"].firewall.aliases if x.kind in ("url", "country", "host"))]


@app.post("/api/feeds/{fid}/update")
def feeds_update(fid: str):
    if not any(a.id == fid and a.kind in ("url", "country", "host") for a in S["cfg"].firewall.aliases):
        return err(404, "Esta lista não existe ou ainda não foi aplicada.", "not_found")
    S.setdefault("fed", {})[fid] = time.time() + 1
    return {}


def sample(gid, name, level, domains, strict=False, note="", **more):
    return {"id": gid, "name": name, "level": level, "default": level != "depends", "strict_only": strict, "note": note, "domains": {d: "" for d in domains}, **more}


PROFILE = {"version": 1, "name": "Cartório", "allow": [
    sample("governo", "Governo e Justiça", "required", ["gov.br", "jus.br"], note="Inclui Receita, CNJ e tribunais."),
    sample("notas", "Notas (e-Notariado, CENSEC)", "required", ["e-notariado.org.br", "censec.org.br", "notariado.org.br"]),
    sample("sp", "Centrais e entidades de São Paulo", "depends", ["arpensp.org.br", "cnbsp.org.br"], states=["SP"]),
    sample("correios", "Correios", "optional", ["correios.com.br"]),
    sample("org", "Todo o .org.br", "optional", ["org.br"], strict=True)],
    "ports": [], "block": {
        "rules": [{"id": "sem_quic", "action": "drop", "protocol": "udp", "destination": {"ports": ["443"]}, "description": "Bloqueia QUIC, para o filtro não ser contornado"}],
        "dns": {"force_dns": True, "block_encrypted_dns": True}, "blocklists": ["anuncios", "phishing"],
        "suggested": {"blocklists": ["adulto", "ameacas"], "service_categories": ["Apostas", "Jogos", "Redes sociais"]}, "keep_services": ["whatsapp"]}}


@app.get("/api/dns/profile")
def profile():
    real = ROOT / "argos/data/cartorio.json"
    return json.loads(real.read_text()) if real.exists() else PROFILE


@app.get("/api/dns/services")
def services():
    return [dict(zip(("id", "name", "category"), s)) for s in SERVICES]


@app.get("/api/dns/lists")
def lists():
    return [{"id": b.id, "entries": [98211, 314662][n % 2], "updated": time.time() - 9000, "error": MODE.get("list_error") if n else None} for n, b in enumerate(S["cfg"].dns.blocklists)]


@app.post("/api/dns/lists/update")
def lists_update():
    return {}


@app.post("/api/dns/forget")
def dns_forget(b: dict = Body(...)):
    return {"ok": bool(b["domain"])}


@app.get("/api/dns/check")
def dns_check(domain: str, client: str = ""):
    p = S["cfg"].dns.policies[0]
    hit = next((d for d in p.blocked_domains if domain == d or domain.endswith("." + d)), None)
    if hit:
        return {"status": "blocked", "reason": "rule", "policy": "default"}
    return {"status": "blocked", "reason": "list:anuncios", "policy": "default"} if "anuncio" in domain else {"status": "allowed", "reason": "", "policy": "default"}


@app.get("/api/dhcp/leases")
def leases():
    return [] if MODE["empty"] else [{"mac": f"3c:52:82:10:aa:{n:02x}", "address": f"192.168.0.{100 + n}" if n != 1 else "192.168.0.40", "hostname": h, "expires": time.time() + 3600 * n, "static": n == 1} for n, h in enumerate(["balcao-01", "impressora-balcao", "protocolo-02", "", "notas-01"], 0)]


def usage_of(n):
    return {"up_bps": 41000 * n, "down_bps": 910000 * n, "day": {"up": 31000000 * n, "down": 870000000 * n}, "week": {"up": 160000000 * n, "down": 4100000000 * n}, "month": {"up": 640000000 * n, "down": 17000000000 * n}}


@app.get("/api/devices")
def devices_live():
    t, out = time.time(), []
    if not sees_clients():
        return err(403, "Seu usuário não pode ver os aparelhos.")
    for n, d in enumerate(S["cfg"].devices.known):
        until = S.get("paused", {}).get(d.id, 0)
        lim = d.limits and json.loads(d.limits.json())
        out.append({"id": d.id, "state": "blocked" if d.blocked else "paused" if until > t else "ok", "paused_until": until if until > t else None, "group": "default", "addresses": d.addresses or [f"192.168.0.{100 + n}"], "interface": "lan",
                    "first_seen": t - 9e6, "last_seen": t - 7200 * n, "online": n < 2, "behind_router": False, "limits": lim, **usage_of(1 if n < 2 else 0),
                    "quota": {"used": 4300000000, "limit": lim["quota"]["megabytes"] * 1000000, "period": lim["quota"]["period"], "since": t - 36000} if lim and lim["quota"] else None})
    known = {m for d in S["cfg"].devices.known for m in d.macs}
    strangers = [{"mac": m, "address": a, "interface": "lan", "first_seen": t - 600, "last_seen": t, "waiting": S["cfg"].devices.approval == "enforce", "private_mac": p, "behind_router": False, "online": True, **usage_of(1)}
                 for m, a, p in (("3c:52:82:10:aa:09", "192.168.0.117", False), ("da:a1:19:00:10:02", "192.168.0.118", True)) if m not in known]
    return {"devices": out, "strangers": [] if MODE["empty"] else strangers, "starts": {}, "node": "a"}


@app.post("/api/devices/{did}/pause")
async def device_pause(did: str, request: Request):
    b = await request.json()
    if did == "impressora" and MODE.get("lockout"):
        return err(409, "Este é o computador que você está usando.", "self_lockout")
    S.setdefault("paused", {})[did] = b.get("until") or time.time() + b["minutes"] * 60
    return {"until": S["paused"][did]}


@app.delete("/api/devices/{did}/pause")
def device_resume(did: str):
    S.setdefault("paused", {}).pop(did, None)
    return {}


@app.get("/api/devices/{key}/usage")
def device_usage(key: str, step: str = "day", since: float = 0):
    gap = {"hour": 3600, "day": 86400, "month": 2592000}[step]
    n = min(60, int((time.time() - since) / gap))
    return {"step": step, "points": [{"start": time.time() - (n - i) * gap, "up": int(wave("up", i * 700) * 4e7), "down": int(wave("down", i * 900) * 9e8)} for i in range(n)]}


@app.get("/api/devices/{key}/connections")
def device_connections(key: str):
    return {"connections": [{"address": "192.168.0.100", "direction": "out", "protocol": "tcp", "remote": f"198.51.100.{n}", "port": 443, "state": "established", "up": 9000 * n, "down": 310000 * n} for n in (12, 40, 77)]}


def device_sites(request):
    me = next((u for u in S["cfg"].system.users if u.username == S["user"]["username"]), None)
    if not me or not me.site_reports:
        return err(403, "seu usuário não tem permissão para abrir relatórios de sites")
    if not S["cfg"].devices.site_reports:
        return err(409, "os relatórios de sites estão desligados")
    why = unquote(request.headers.get("x-argos-reason", ""))
    if not 5 <= len(why) <= 200:
        return err(422, "informe o motivo da consulta, com 5 a 200 caracteres")
    MODE["reason"] = why
    return {"since": float(request.query_params["since"]), "until": float(request.query_params["until"]), "sites": [{"name": n, "queries": 90 - i * 9, "blocked": i % 3, "periods": 3, "first": time.time() - 80000, "last": time.time() - i * 900} for i, n in enumerate(NAMES[:5])]}


@app.get("/api/devices/people/{person}/sites")
def person_sites(person: str, request: Request):
    return device_sites(request)


@app.get("/api/devices/{key}/sites")
def one_sites(key: str, request: Request):
    return device_sites(request)


CATALOG = json.loads((Path(__file__).parent / "packages.json").read_text())
JOBS = {}


# ---------- self-diagnosis: the configuration is really read, the network is invented ----------
def network():
    f = diagnosis.finding
    return [] if MODE["empty"] else [
        f("dhcp.other", "lan", "error", "Há outro aparelho distribuindo IPs em Rede do cartório: 192.168.0.254", "É o aparelho de MAC 02:00:00:00:00:fe. Quem pega o IP dele sai por outro caminho: fica sem internet ou sem o filtro de sites.",
          "Desligue o DHCP desse aparelho. Costuma ser um roteador Wi-Fi ligado pela porta LAN.", "rede/dhcp"),
        {**diagnosis.explain("O serviço argos-ulogd falhou"), "auto": "soon"}, diagnosis.explain("O relógio não está sincronizado: confira a internet"),
        f("link.lossy", "gw2", "warn", "O link Reserva está perdendo dados", "20% dos testes se perderam. Chamadas de vídeo cortam e sites demoram.", "Troque o cabo entre o modem e o firewall. Se continuar, ligue para a operadora.", "links")]


@app.get("/api/diagnosis")
def diagnosis_state():
    d = S.setdefault("diagnosis", {"auto": True, "ignored": []})
    items = diagnosis.group(network() + analysis.findings(S["cfg"], "a"))
    return {"at": time.time() - 25, "auto": d["auto"], "areas": [{"id": a, "label": l} for a, l, _ in diagnosis.AREAS], "checked": ["Configuração: regras, redes, DHCP, DNS, links, VPN e par", *(l for _, l, *_ in diagnosis.CHECKS)], "skipped": [],
            "items": [{**{k: v for k, v in f.items() if k != "heal"}, "auto": f.get("auto"), "area": diagnosis.area(f["kind"]), "ignored": f["id"] in d["ignored"]} for f in items]}


@app.post("/api/diagnosis/run")
def diagnosis_run():
    time.sleep(.4)
    return diagnosis_state()


@app.post("/api/diagnosis/{what}")
async def diagnosis_set(what: str, request: Request):
    b, d = await request.json(), S.setdefault("diagnosis", {"auto": True, "ignored": []})
    if what == "why":
        step = lambda ok, title, text: {"ok": ok, "title": title, "text": text}
        ok = "apostas" not in b.get("target", "")
        text = "O caminho está livre: o ARGOS libera e o destino responde. O problema está no aparelho. Feche o navegador, abra de novo e teste." if ok else f"{b['target']} foi bloqueado pelo nome no grupo. Grupo do aparelho: Todos."
        return {"ok": ok, "title": text, "how": "" if ok else "Se o site é necessário, libere-o no grupo Todos.", "link": "" if ok else "sites/politicas", "steps": [
            step(True, "Aparelho", f"{b.get('device') or 'Câmeras'} está na rede, sem bloqueio nem pausa."), step(ok, "Nome do site", text if not ok else "O site está liberado para o aparelho."), *([step(True, "Regras", "A regra \"Liberar internet\" libera esse acesso.")] if ok else [])]}
    if what == "auto":
        d["auto"] = b["on"]
    else:
        d["ignored"] = [i for i in d["ignored"] if i != b["id"]] + [b["id"]] * b["ignore"]
    return diagnosis_state()


@app.get("/api/diagnosis/history")
def diagnosis_history():
    t = time.time()
    return [] if MODE["empty"] else [{"ts": t - 3600, "level": "info", "text": "Corrigido sozinho: O serviço argos-ulogd falhou", "how": "auto"},
        {"ts": t - 7200, "level": "error", "text": "Outro aparelho usa o IP do firewall: 192.168.0.1", "how": "note"},
        {"ts": t - 9000, "level": "info", "text": "Autodiagnóstico: Desligar a regra repetida", "how": "change", "user": "admin", "revision": S["rev"], "undo": True}]


@app.get("/api/diagnosis/report")
def diagnosis_report():
    return {"argos": "0.1.0", "problemas": {"warn clock.loose": 1}, "configuracao": {"system": {"site_name": "oculto-1"}}}


@app.get("/api/packages")
def packages():
    busy = {j["package"]: i for i, j in JOBS.items() if job(i)["state"] == "running"}
    return [{**p, "unavailable": None, "installed": p["id"] in S["cfg"].packages, "ready": p["id"] in S["cfg"].packages, "job": busy.get(p["id"]), "error": None} for p in CATALOG]


@app.get("/api/packages/jobs/{jid}")
def job(jid: str):
    j = JOBS.get(jid)
    if not j:
        return err(404, "tarefa não encontrada, o painel pode ter reiniciado")
    if j["state"] == "running" and time.time() > j["started"] + 1.5:
        d = json.loads(S["cfg"].json())
        d["packages"] = [x for x in d["packages"] if x != j["package"]] + ([j["package"]] if j["action"] == "install" else [])
        S.update(cfg=Config.parse_obj(d), rev=S["rev"] + 1)
        j["state"] = "done"
    return j


@app.post("/api/packages/{pid}/{action}")
def package_do(pid: str, action: str):
    jid = f"j{len(JOBS)}"
    JOBS[jid] = {"id": jid, "package": pid, "action": action, "state": "running", "started": time.time(), "error": None}
    return JOBS[jid]


@app.get("/api/services/status")
def services_status():
    return {"units": {}, "clock": {"synced": True}, "ddns": [{"id": d.id, "hostname": d.hostname, "address": "203.0.113.2", "updated": time.time() - 5000, "error": None} for d in S["cfg"].services.ddns if d.enabled],
            "balancers": {}, "ups": {"connected": True, "on_battery": False, "charge": 100, "runtime_s": 1860, "load": 21, "replace": False} if "ups" in S["cfg"].packages else None, "warnings": []}


@app.post("/api/services/notifications/test")
def services_test():
    return {"ok": True}


@app.post("/api/services/ddns/{did}/update")
def ddns_update(did: str):
    return {"ok": True}


@app.get("/api/services/neighbors")
def neighbors():
    return {}


@app.get("/api/services/backups")
def backups():
    return [] if MODE["empty"] else [{"name": f"argos-r4{d - 20}-2026-12-{d}.argos", "date": f"2026-12-{d}", "bytes": 48211} for d in (24, 23, 22)]


def vouchers():
    return S.setdefault("vouchers", {"v1": {"id": "v1", "code": "K7PM-4XQ9", "minutes": 480, "until": time.time() + 2e6, "mac": "da:a1:19:00:10:07"}, "v2": {"id": "v2", "code": "H3TR-8WNC", "minutes": 480, "until": time.time() + 2e6, "mac": None}})


@app.get("/api/portal")
def portal():
    on = bool(S["cfg"].portal.interfaces) and "portal" in S["cfg"].packages
    gone = S.get("gone", set())
    sessions = [{"mac": "da:a1:19:00:10:07", "address": "10.99.0.51", "start": time.time() - 900, "end": time.time() + 27000, "voucher": "v1"}] if on and "da:a1:19:00:10:07" not in gone else []
    used = sum(bool(v["mac"]) for v in vouchers().values())
    return {"active": on, "serving": on, "warnings": [], "sessions": sessions, "vouchers": {"free": len(vouchers()) - used, "used": used}}


@app.delete("/api/portal/sessions/{mac}")
def portal_end(mac: str):
    S.setdefault("gone", set()).add(mac)
    vouchers().pop("v1", None)
    return {"ok": True}


@app.get("/api/portal/vouchers")
def portal_vouchers():
    return {"vouchers": list(vouchers().values())}


@app.post("/api/portal/vouchers")
async def portal_create(request: Request):
    b = await request.json()
    new = [{"id": f"n{len(vouchers()) + i}", "code": f"AB{i:02d}-TEST", "minutes": b["minutes"], "until": time.time() + b["days"] * 86400, "mac": None} for i in range(b["count"])]
    vouchers().update({v["id"]: v for v in new})
    return {"vouchers": new}


@app.delete("/api/portal/vouchers/{vid}")
def portal_drop(vid: str):
    vouchers().pop(vid, None)
    return {"ok": True}


@app.get("/api/extras/upnp")
def extras_upnp():
    return [{"port": 50122, "protocol": "udp", "address": "192.168.0.71", "target_port": 50122}]


@app.get("/api/extras/neighbors")
def extras_neighbors():
    return {"ospf": [{"router_id": "10.0.0.2", "address": "192.168.0.254", "interface": "eth2", "state": "Full"}], "bgp": [{"address": "192.168.0.253", "remote_as": 65010, "state": "Established", "received": 4}]}


@app.get("/api/extras/radius/certificate")
def extras_certificate():
    return Response(PEM, media_type="application/x-pem-file")


@app.get("/api/ids/status")
def ids_status():
    return {"state": MODE.get("ids", "on"), "mode": S["cfg"].ids.mode, "rules": 48211, "blocking_rules": 0, "updated": time.time() - 30000, "error": None, "warnings": []}


@app.get("/api/ids/alerts")
def ids_alerts():
    return [] if MODE["empty"] else [{"sid": 2010935, "signature": "ET SCAN Suspicious inbound to MSSQL port 1433", "severity": 2, "count": 41, "blocked": 0, "last": time.time() - 300, "src": "198.51.100.23", "dst": "203.0.113.2", "dport": 1433},
                                     {"sid": 2024364, "signature": "ET SCAN Possible Nmap User-Agent Observed", "severity": 1, "count": 3, "blocked": 0, "last": time.time() - 4000, "src": "198.51.100.77", "dst": "203.0.113.2", "dport": 443}]


@app.post("/api/ids/update")
def ids_update():
    return {}


@app.get("/api/vpn/status")
def vpn_status():
    t, v = time.time(), S["cfg"].vpn
    row = lambda on: {"online": on, "endpoint": None, "handshake": t - (40 if on else 90000), "rx": 48e6, "tx": 312e6}
    out = {w.id: {"kind": "wireguard", "up": None, "public_key": K32, "peers": {p.id: row(n == 0) for n, p in enumerate(w.peers)}} for w in v.wireguard}
    out.update({x.id: {"kind": "openvpn", "up": None, "peers": {c.id: row(False) for c in x.clients}} for x in v.openvpn})
    out.update({x.id: {"kind": "openvpn_link", "up": True, "peers": {}, "mute": False} for x in v.openvpn_links})
    return {"serving": True, "tunnels": {**out, **{x.id: {"kind": "ipsec", "up": False, "peers": {}} for x in v.ipsec}}, "warnings": []}


@app.post("/api/vpn/wireguard/keys")
def vpn_keys():
    return {"private_key": K32, "public_key": K32, "preshared_key": K32}


@app.post("/api/vpn/openvpn/authority")
def vpn_authority():
    return {"ca_cert": PEM, "ca_key": PEM, "cert": PEM, "key": PEM, "tls_crypt": OVPN}


@app.post("/api/vpn/openvpn/client")
async def vpn_client(request: Request):
    MODE["client"] = await request.json()
    return {"certificate": PEM, "private_key": PEM}


@app.get("/api/vpn/profile/{tunnel}/{who}")
def vpn_profile(tunnel: str, who: str):
    return {"filename": f"{tunnel}-{who}.conf", "content": "[Interface]\n", "qr": '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10"><path d="M0 0h4v4H0zM6 0h4v4H6zM0 6h4v4H0z"/></svg>'}


@app.post("/api/vpn/openvpn/import")
async def vpn_import(request: Request):
    b = await request.json()
    MODE["import"] = b
    if "remote " not in b["content"]:
        return err(422, "O arquivo não diz o endereço do servidor (remote).")
    login = "auth-user-pass" in b["content"] and not b.get("username")
    notes = ["As rotas que o servidor enviar são ignoradas: só vão pela VPN as redes informadas aqui."] + (["Esta VPN pede usuário e senha. Informe os dois."] if login else [])
    out = {"id": b["id"], "replaces": any(x.id == b["id"] for x in S["cfg"].vpn.openvpn_links), "server": "vpn.example.org", "port": 1194, "protocol": "udp", "networks": b.get("networks") or [], "file_networks": ["10.60.0.0/24"], "gateway": b.get("gateway"), "legacy_lzo": False,
           "tls_key": "tls-auth", "certificate": "cartorio", "valid_until": "2030-05-01", "needs_login": "auth-user-pass" in b["content"], "notes": notes}
    if b["check"]:
        return {**out, "errors": []}
    d = json.loads(S["cfg"].json())
    d["vpn"]["openvpn_links"] = [x for x in d["vpn"]["openvpn_links"] if x["id"] != b["id"]] + [{"id": b["id"], "description": b.get("description", ""), "server": "vpn.example.org", "ca_cert": PEM, "cert": PEM, "key": PEM, "networks": b.get("networks") or []}]
    S.update(prev=S["cfg"], cfg=Config.parse_obj(d), rev=S["rev"] + 1, pending={"revision": S["rev"] + 1, "expires_at": time.time() + MODE["confirm_s"], "user": S["user"]["username"]}, comment="Importa a VPN")
    return {**out, "revision": S["rev"], "confirm_by": S["pending"]["expires_at"]}


@app.post("/api/tools/{tool}")
async def tool(tool: str, request: Request):
    b = await request.json()
    if tool == "capture":
        return Response(b"pcap", media_type="application/vnd.tcpdump.pcap")
    b.setdefault("target", b.get("mac", ""))
    if " " in b["target"]:
        return err(422, "Informe um IP ou um nome válido.")
    return {"ok": True, "output": f"PING {b['target']} 56(84) bytes of data.\n64 bytes: icmp_seq=1 ttl=57 time=12.4 ms\n64 bytes: icmp_seq=2 ttl=57 time=11.9 ms\n\n2 packets transmitted, 2 received, 0% packet loss"}


@app.get("/api/ha/token")
def ha_token():
    return {"token": "7KQ2-M9XD-4TPA", "expires_at": time.time() + 600}


@app.post("/api/ha/pair")
async def pair(request: Request):
    return {} if (await request.json())["token"].startswith("7KQ2") else err(403, "O código de pareamento não confere ou expirou.")


@app.post("/api/ha/role")
async def ha_role(request: Request):
    MODE["ha_role"] = "backup" if (await request.json())["action"] == "release" else "master"
    return {}


@app.get("/api/stream")
async def stream(request: Request):
    async def gen():
        i = 1000
        while not await request.is_disconnected():
            yield f"event: status\ndata: {json.dumps(status_doc())}\n\n"
            if not MODE["empty"]:
                i += 1
                yield f"event: dns\ndata: {json.dumps(dns_row(i, time.time()) if sees_clients() else nameless(dns_row(i, time.time())))}\n\nevent: fw\ndata: {json.dumps(fw_row(i, time.time()))}\n\n"
            await asyncio.sleep(2)
    return StreamingResponse(gen(), media_type="text/event-stream")


app.mount("/", StaticFiles(directory=ROOT / "web", html=True))

if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=int(sys.argv[1]) if len(sys.argv) > 1 else 8099, log_level="warning", timeout_graceful_shutdown=1)
