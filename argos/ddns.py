"""Dynamic DNS: how to tell each provider the address of a name.

Always HTTPS, leaving by the link the name belongs to. The caller decides when; here a try either
works or raises Refused (the settings are wrong, do not insist) or OSError (try again later). Messages
never carry the URL: with some providers it holds the token.

shortcut: IPv4 only; an AAAA record needs the prefix of each network, add it when a site asks for IPv6.
"""
import base64
import http.client
import ipaddress
import json
import socket
import ssl
from urllib.parse import quote, urlencode

from . import __version__

PORT = 443                                       # the tests use another one
TIMEOUT_S = 15
MAX_REPLY = 1 << 20
AGENT = f"ARGOS-Firewall/{__version__}"
NOIP, DUCKDNS, CLOUDFLARE = "dynupdate.no-ip.com", "www.duckdns.org", "api.cloudflare.com"
WHATISMYIP = "1.1.1.1", "/cdn-cgi/trace"          # by address: works even without DNS

# https://help.dyn.com/return-codes/ : after these, asking again without a change is abuse.
REFUSED = {
    "badauth": "usuário ou senha recusados", "nohost": "o nome não existe nesta conta", "notfqdn": "o nome não é completo",
    "numhost": "nomes demais no pedido", "abuse": "o provedor bloqueou o nome por excesso de pedidos",
    "badagent": "o provedor não aceita este programa", "!donator": "o recurso exige uma conta paga",
    "!yours": "o nome é de outra conta"}


class Refused(Exception):
    """The provider answered no. The text is ready to show."""


def tls():
    return ssl.create_default_context()


def fetch(method, host, path, headers=None, body=None, device=None):
    """(status, text). device: leave by this interface, whatever the main route says."""
    raw, error = None, OSError("nome sem endereço IPv4")
    for *_, address in socket.getaddrinfo(host, PORT, socket.AF_INET, socket.SOCK_STREAM):
        raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            raw.settimeout(TIMEOUT_S)
            if device:
                raw.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, device.encode())
            raw.connect(address)
            break
        except OSError as e:
            raw.close()
            raw, error = None, e
    if raw is None:
        raise error
    conn = http.client.HTTPSConnection(host, PORT, timeout=TIMEOUT_S)
    try:
        conn.sock = tls().wrap_socket(raw, server_hostname=host)
        conn.request(method, path, body, {"User-Agent": AGENT, "Connection": "close", **(headers or {})})
        r = conn.getresponse()
        return r.status, r.read(MAX_REPLY).decode("utf-8", "replace")
    except http.client.HTTPException:
        raise OSError("resposta inválida do servidor") from None
    finally:
        raw.close()
        conn.close()


def seen_address(device=None):
    """The address the internet sees, for a link behind someone else's NAT."""
    status, text = fetch("GET", *WHATISMYIP, device=device)
    found = dict(l.split("=", 1) for l in text.splitlines() if "=" in l).get("ip", "")
    try:
        if not ipaddress.IPv4Address(found).is_global:           # something on the way answered: never publish it
            raise ValueError
        return found
    except ValueError:
        raise OSError(f"resposta inesperada ao consultar o IP externo ({status})") from None


# ---------- providers ----------
def _dyndns2(d, server, address, device):
    login = base64.b64encode(f"{d.username or d.hostname}:{d.token}".encode()).decode()
    status, text = fetch("GET", server, "/nic/update?" + urlencode({"hostname": d.hostname, "myip": address}),
                         {"Authorization": f"Basic {login}"}, device=device)
    code = (text.split() or [""])[0].lower()
    if code in ("good", "nochg"):
        return
    if code in REFUSED:
        raise Refused(REFUSED[code])
    if status in (401, 403):
        raise Refused(REFUSED["badauth"])
    raise OSError(f"o provedor respondeu com erro {status}")      # 911, dnserr, a maintenance page


def _duckdns(d, address, device):
    status, text = fetch("GET", DUCKDNS, "/update?" + urlencode(
        {"domains": d.hostname.removesuffix(".duckdns.org"), "token": d.token, "ip": address}), device=device)
    if status == 200 and text.strip() == "OK":
        return
    if text.strip() == "KO":
        raise Refused("nome ou token recusados")
    raise OSError(f"o provedor respondeu com erro {status}")


def _cloudflare(d, address, device):
    def call(method, path, doc=None):
        status, text = fetch(method, CLOUDFLARE, f"/client/v4{path}",
                             {"Authorization": f"Bearer {d.token}", "Content-Type": "application/json"},
                             json.dumps(doc) if doc else None, device)
        if status in (400, 401, 403):
            raise Refused("token recusado, ele precisa da permissão de editar o DNS da zona")
        try:
            reply = json.loads(text)
            if status == 200 and reply["success"]:
                return reply["result"]
        except (ValueError, KeyError, TypeError):
            pass
        raise OSError(f"o provedor respondeu com erro {status}")
    labels = d.hostname.split(".")
    for n in range(len(labels) - 1):
        zone = next(iter(call("GET", f"/zones?name={quote('.'.join(labels[n:]))}")), None)
        if zone:
            break
    else:
        raise Refused("o domínio não está nesta conta")
    path = f"/zones/{quote(zone['id'], safe='')}/dns_records"
    records = [r for r in call("GET", f"{path}?type=A&name.exact={quote(d.hostname)}")
               if r["name"] == d.hostname and r["type"] == "A"]
    if len(records) != 1:
        raise Refused("o nome tem mais de um registro A" if records else
                      "crie um registro A para o nome no painel do provedor")
    if records[0]["content"] != address:
        call("PATCH", f"{path}/{quote(records[0]['id'], safe='')}", {"content": address})


def update(d, address, device=None):
    """d: a model.Ddns. Returns when the provider has accepted the address."""
    if d.provider == "cloudflare":
        _cloudflare(d, address, device)
    elif d.provider == "duckdns":
        _duckdns(d, address, device)
    else:
        _dyndns2(d, NOIP if d.provider == "noip" else d.server, address, device)
