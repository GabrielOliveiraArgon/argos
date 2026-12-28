"""VPN: WireGuard, OpenVPN (server, and client of a remote server) and IPsec IKEv2.

Everything runs only on the node that holds the virtual addresses (standalone or master); the other
keeps the files ready. Kernel layout:
  wg_<id>, xf_<id>   devices made here            ov_<id>, oc_<id>   made by OpenVPN
  proto 242          routes to the networks behind the tunnels, main table. Each has an "unreachable"
                     twin of worse metric, so nothing leaks to the internet while a tunnel is down
  rule 1400+n        from an address of the link of gateway n -> table 100+n (that table belongs to wan):
                     an answer leaves by the link the client called, not by the default one
Nothing here opens a port or lets traffic through: that is the firewall's.
"""
import asyncio
import base64
import datetime
import hashlib
import ipaddress
import json
import logging
import re
import secrets
import socket
import ssl
import subprocess
import threading
import time
import zlib
from pathlib import Path
from typing import List, Optional

from ..contracts import RENDERED, RUN, File
from ..model import ID, PEM, VPN_ID, OvpnLink, ip

log = logging.getLogger("argos.vpn")
OUT = RENDERED / "vpn"
CCD = OUT / "ccd"
CHARON_CONF = OUT / "strongswan.conf"
SWANCTL = OUT / "swanctl.conf"
LIVE = RUN / "vpn"                               # management sockets, and what charon sees as /etc/swanctl
SWANCTL_LIVE = LIVE / "swanctl" / "swanctl.conf"
UNIT = "argos-openvpn@{}.service"
CHARON = "argos-charon.service"
SYS = Path("/sys/class/net")
PROTO, METRIC_DOWN = "242", 9999
RULES = 1400
SETTLE_S, STATUS_S = 3, 10
HANDSHAKE_S = 180                                # WireGuard renews the session every 2 minutes while there is traffic
SILENT_S = 45
MODERN = "AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305"
DIGESTS, OLD_CIPHERS = (OvpnLink.__fields__[n].type_.__args__ for n in ("auth", "fallback_cipher"))


def ready(package):
    from .. import packages
    return packages.ready(package)


def cmd(*args, stdin=None, check=True):
    """The message of a failure carries the tool's own words, never its input."""
    r = subprocess.run([str(a) for a in args], input=stdin, capture_output=True, text=True, timeout=40)
    if check and r.returncode:
        raise RuntimeError(f"{' '.join(map(str, args[:4]))}: {(r.stderr or r.stdout).strip()[-300:]}")
    return r.stdout


def ip_json(*args):
    """Without the {} that ip leaves in place of what its filters took out."""
    return [x for x in json.loads(cmd("ip", "-j", *args, check=False) or "[]") if x]


def in_use(cfg):
    """(wireguard, openvpn servers, openvpn links, ipsec) that are on and whose package is here."""
    def pick(package, items):
        return [t for t in items if t.enabled] if cfg.has(package) and ready(package) else []
    v = cfg.vpn
    return (pick("wireguard", v.wireguard), pick("openvpn", v.openvpn),
            pick("openvpn", v.openvpn_links), pick("ipsec", v.ipsec))


def device(kind, t):
    return f"{kind}_{t.id}"


def peers(t):
    return [p for p in t.peers if p.enabled]


def host_port(endpoint):
    host, _, port = endpoint.rpartition(":")
    return host, port


def is_address(host):
    try:
        ip(host)
        return True
    except ValueError:
        return False


def bracket(host):
    return f"[{host}]" if ":" in host else host


def if_id(t):
    """Fixed by the id, so adding or moving a tunnel does not disturb the others."""
    return zlib.crc32(t.id.encode()) | 1


def fingerprint(pem):
    body = pem.split("-----")[2]                 # the first certificate of the text
    return hashlib.sha256(base64.b64decode(body)).digest().hex(":").upper()


def client_addresses(server):
    """{client id: address}. Without a fixed one it starts from a hash of the id, so removing a client
    seldom moves the others: firewall rules and reports refer to these addresses."""
    net = ipaddress.ip_network(server.network)
    hosts = net.num_addresses - 3                # not the network, the server or the broadcast
    out = {c.id: c.address for c in server.clients if c.address}
    used = {int(ipaddress.ip_address(a)) - int(net[2]) for a in out.values()}
    if len(server.clients) > hosts:
        raise ValueError(f"VPN {server.id}: a rede {net} só tem lugar para {hosts} dispositivos.")
    for c in server.clients:
        if c.address:
            continue
        n = zlib.crc32(c.id.encode()) % hosts
        while n in used:
            n = (n + 1) % hosts
        used.add(n)
        out[c.id] = str(net[n + 2])
    return out


def wanted_routes(cfg):
    """[(network, device, tunnel)] behind every tunnel in use."""
    wg, _, links, ipsec = in_use(cfg)
    return ([(n, device("wg", t), t) for t in wg for p in peers(t) for n in p.networks]
            + [(n, device("oc", t), t) for t in links for n in t.networks]
            + [(n, device("xf", t), t) for t in ipsec for n in t.remote_networks])


# ---------- renderers ----------
def _wireguard(t):
    out = ["[Interface]", f"PrivateKey = {t.private_key}", f"ListenPort = {t.port}"]
    own, taken = ipaddress.ip_interface(t.address), {}
    keys = [p.public_key for p in peers(t)]
    if len(set(keys)) != len(keys):
        raise ValueError(f"VPN {t.id}: dois dispositivos usam a mesma chave pública.")
    for p in peers(t):
        a = ipaddress.ip_address(p.address)
        if a not in own.network or a == own.ip:
            raise ValueError(f"VPN {t.id}, dispositivo {p.id}: o endereço {a} precisa estar livre e dentro de {own.network}.")
        allowed = [str(a), *p.networks]
        for n in allowed:                        # WireGuard would silently give it to the last one
            if n in taken:
                raise ValueError(f"VPN {t.id}: {n} está em dois dispositivos ({taken[n]} e {p.id}).")
            taken[n] = p.id
        out += ["", "[Peer]", f"PublicKey = {p.public_key}"]
        if p.preshared_key:
            out.append(f"PresharedKey = {p.preshared_key}")
        out.append(f"AllowedIPs = {', '.join(allowed)}")
        if p.endpoint:
            host, port = host_port(p.endpoint)
            if is_address(host):                 # names are resolved by run(): here a DNS failure would refuse the whole file
                out.append(f"Endpoint = {bracket(host)}:{port}")
            if p.keepalive_s:
                out.append(f"PersistentKeepalive = {p.keepalive_s}")
    return "\n".join(out) + "\n"


def _inline(**blocks):
    return [line for tag, text in blocks.items()
            for line in (f"<{tag.replace('_', '-')}>", text.strip(), f"</{tag.replace('_', '-')}>")]


def _openvpn_common(dev, protocol, server):
    return [f"dev {dev}", "dev-type tun", f"proto {protocol}" + ("" if protocol == "udp" else "-server" if server else "-client"),
            "persist-tun", "persist-key", "script-security 1", "verb 3", "tls-version-min 1.2",
            f"management {LIVE}/{dev}.sock unix", "management-client-user root"]


def _server(cfg, t):
    net = ipaddress.ip_network(t.network)
    if net.version != 4 or any(":" in n for n in t.push_networks):
        raise ValueError(f"VPN {t.id}: o servidor OpenVPN trabalha só com redes IPv4.")
    dev = device("ov", t)
    addresses = client_addresses(t)
    active = [c for c in t.clients if c.enabled and not c.revoked]
    out = _openvpn_common(dev, t.protocol, True)
    out += [f"port {t.port}", "topology subnet", f"server {net.network_address} {net.netmask}",
            "keepalive 10 30", f"data-ciphers {MODERN}", "dh none", "remote-cert-tls client",
            # Only the listed certificates enter, so a revoked one is out even if its name is used again.
            f"client-config-dir {CCD}/{dev}", "ccd-exclusive"]
    if t.protocol == "udp":
        out += ["multihome", "explicit-exit-notify 1"]
    for n in map(ipaddress.ip_network, t.push_networks):
        out.append(f'push "route {n.network_address} {n.netmask}"')
    if not t.push_networks:
        out.append('push "redirect-gateway def1"')
    if cfg.dns.enabled:
        out.append(f'push "dhcp-option DNS {net[1]}"')
    # No client: a value nothing has, because an empty list would not be checked.
    allowed = "\n".join(fingerprint(c.certificate) for c in active) or ":".join(["00"] * 32)
    out += _inline(cert=t.cert, key=t.key, ca=t.ca_cert, peer_fingerprint=allowed, tls_crypt=t.tls_crypt)
    files = [File(f"{OUT}/{dev}.conf", "\n".join(out) + "\n", 0o600),
             File(f"{CCD}/{dev}/.keep", "disable\n", 0o600)]         # OpenVPN wants the folder even when empty
    # The certificate's name (CN) is the client's id: that is how issue() makes them.
    return files + [File(f"{CCD}/{dev}/{c.id}", f"ifconfig-push {addresses[c.id]} {net.netmask}\n", 0o600) for c in active]


def _link(cfg, t):
    dev = device("oc", t)
    out = _openvpn_common(dev, t.protocol, False)
    out += ["client", f"remote {t.server} {t.port}", "nobind", "resolv-retry infinite", "connect-retry 5 60",
            "remote-cert-tls server", "auth-nocache",
            # The other side only gets to give us an address: routes are ours, and so is the time to notice a failure.
            "route-nopull", *(f'pull-filter ignore "{o}"' for o in ("route-ipv6", "ifconfig-ipv6", "redirect-", "ping")),
            "ping 5", "ping-restart 30"]
    if t.protocol == "udp":
        out.append("explicit-exit-notify 1")
    if t.gateway:                                # while that gateway is down wan removes the rule and the main route serves
        n = next(n for n, g in enumerate(cfg.gateways, 1) if g.id == t.gateway)
        out.append(f"mark {0x100 + n}")
    # What a server decides to compress is read; ours never goes compressed. Without this a server that
    # pushes compression is refused. legacy_lzo is for one that compresses and does not push it: set by
    # mistake (or missing) the tunnel connects and carries nothing.
    out.append("allow-compression asym")
    if t.legacy_lzo:
        out.append("comp-lzo")
    old = [t.fallback_cipher] if t.fallback_cipher else ["AES-256-CBC", "AES-128-CBC"] if t.legacy_lzo else []    # LZO: an old server
    out += [f"auth {t.auth}", f"data-ciphers {':'.join([MODERN, *old])}", *(f"data-ciphers-fallback {c}" for c in old[:1])]
    files = []
    if t.username:
        files = [File(f"{OUT}/{dev}.login", f"{t.username}\n{t.password}\n", 0o600)]
        out += [f"auth-user-pass {OUT}/{dev}.login", "auth-retry nointeract"]
    if t.tls_auth and t.tls_auth_direction is not None:
        out.append(f"key-direction {t.tls_auth_direction}")
    extra = {k: v for k, v in (("tls_auth", t.tls_auth), ("tls_crypt", t.tls_crypt)) if v}
    out += _inline(cert=t.cert, key=t.key, ca=t.ca_cert, **extra)
    return [File(f"{OUT}/{dev}.conf", "\n".join(out) + "\n", 0o600), *files]


STRONGSWAN = """# Written by ARGOS. Seen by charon as /etc/strongswan.conf.
charon {
    load_modular = yes
    install_routes = no
    install_virtual_ip = no
    retransmit_timeout = 2
    retransmit_base = 1.4
    retransmit_tries = 4
    plugins {
        include strongswan.d/charon/*.conf
    }
}
"""


def _pending_address(t):
    """Stands in the file until the address of a DHCP or PPPoE link is known. Valid as it is: the rest is a comment."""
    return f"%any # {t.interface}"


def _swanctl(cfg, node, tunnels):
    conns, keys, seen = [], [], {}
    for t in tunnels:
        dev = device("xf", t)
        remote_id = t.remote_id or t.remote
        if remote_id in seen:                    # the key is found by this name
            raise ValueError(f"VPN {t.id}: já existe um túnel IPsec para {remote_id} ({seen[remote_id]}).")
        seen[remote_id] = t.id
        if len({":" in n for n in t.local_networks + t.remote_networks}) > 1:
            raise ValueError(f"VPN {t.id}: use só IPv4 ou só IPv6 nas redes de um túnel.")
        ike, esp = "aes256gcm16-prfsha384-ecp384,aes256-sha256-ecp256", "aes256gcm16-ecp384,aes256-sha256-ecp256"
        if t.legacy_crypto:
            ike, esp = ike + ",aes256-sha256-modp2048", esp + ",aes256-sha256-modp2048,aes256-sha256"
        own = f"            id = {t.local_id}\n" if t.local_id else ""
        address = local_address(cfg, node, t) or _pending_address(t)
        conns.append(f"""    {dev} {{
        version = 2
        mobike = no
        local_addrs = {address}
        remote_addrs = {t.remote}
        proposals = {ike}
        dpd_delay = 10s
        keyingtries = 0
        unique = replace
        if_id_in = {if_id(t)}
        if_id_out = {if_id(t)}
        local {{
            auth = psk
{own}        }}
        remote {{
            auth = psk
            id = {remote_id}
        }}
        children {{
            {dev} {{
                local_ts = {",".join(t.local_networks)}
                remote_ts = {",".join(t.remote_networks)}
                esp_proposals = {esp}
                start_action = trap|start
                close_action = trap
                dpd_action = restart
            }}
        }}
    }}
""")
        keys.append(f"""    ike-{dev} {{
        id = {remote_id}
        secret = "{t.psk}"
    }}
""")
    return "connections {\n" + "".join(conns) + "}\nsecrets {\n" + "".join(keys) + "}\n"


def local_address(cfg, node, t):
    """The virtual address when there is one: the other side keeps calling the same place after a failover."""
    i = cfg.iface(t.interface)
    found = [str(ipaddress.ip_interface(a).ip) for a in
             [v.address for v in cfg.vips_on(t.interface)] + (i.addresses.get(node, []) if i.mode == "static" else [])]
    return next((a for a in found if (":" in a) == (":" in t.remote)), None)


def _verify_routes(cfg):
    local = [(i.id, ipaddress.ip_interface(a).network) for i in cfg.all_interfaces() if i.enabled
             for a in {a for l in i.addresses.values() for a in l}]
    seen = {}
    for n, _, t in wanted_routes(cfg):
        net = ipaddress.ip_network(n)
        if net.prefixlen < 2:                    # two halves are the whole too
            raise ValueError(f"VPN {t.id}: informe as redes do outro lado, não a internet inteira ({n}).")
        for who, l in local:
            if l.version == net.version and net.subnet_of(l):
                raise ValueError(f"VPN {t.id}: a rede {n} já é local (interface {who}).")
        if n in seen:
            raise ValueError(f"VPN {t.id}: a rede {n} já é alcançada pela VPN {seen[n]}.")
        seen[n] = t.id


# ---------- what the panel asks for ----------
def wireguard_keys():
    private = base64.b64encode(secrets.token_bytes(32)).decode()    # the curve accepts any 32 bytes
    return {"private_key": private, "public_key": public_key(private),
            "preshared_key": base64.b64encode(secrets.token_bytes(32)).decode()}


def public_key(private):
    from cryptography.hazmat.primitives import serialization as s
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    k = X25519PrivateKey.from_private_bytes(base64.b64decode(private))
    return base64.b64encode(k.public_key().public_bytes(s.Encoding.Raw, s.PublicFormat.Raw)).decode()


def issue(name, usage, ca_cert=None, ca_key=None):
    """(certificate, key) in PEM. usage: "ca" (signed by itself), "server" or "client"."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization as s
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID as Eku, NameOID
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    if usage == "ca":
        issuer, signer = subject, key
    else:
        issuer = x509.load_pem_x509_certificate(ca_cert.encode()).subject
        signer = s.load_pem_private_key(ca_key.encode(), None)
    now, ca = datetime.datetime.utcnow(), usage == "ca"
    b = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer).public_key(key.public_key())
         .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=1))
         .not_valid_after(now + datetime.timedelta(days=3650))
         .add_extension(x509.BasicConstraints(ca, None), True)
         .add_extension(x509.KeyUsage(not ca, False, False, False, False, ca, ca, False, False), True))
    if not ca:
        b = b.add_extension(x509.ExtendedKeyUsage([Eku.SERVER_AUTH if usage == "server" else Eku.CLIENT_AUTH]), False)
    return (b.sign(signer, hashes.SHA256()).public_bytes(s.Encoding.PEM).decode(),
            key.private_bytes(s.Encoding.PEM, s.PrivateFormat.PKCS8, s.NoEncryption()).decode())


def openvpn_authority():
    """What a new OpenVPN server needs."""
    ca_cert, ca_key = issue("ARGOS VPN", "ca")
    cert, key = issue("server", "server", ca_cert, ca_key)
    static = secrets.token_hex(256)
    body = "\n".join(static[i:i + 32] for i in range(0, 512, 32))
    return {"ca_cert": ca_cert, "ca_key": ca_key, "cert": cert, "key": key,
            "tls_crypt": f"-----BEGIN OpenVPN Static key V1-----\n{body}\n-----END OpenVPN Static key V1-----\n"}


def wireguard_profile(cfg, t, p):
    own = ipaddress.ip_interface(t.address)
    networks = list(t.client_networks)
    if not any(own.version == n.version and own.ip in n for n in map(ipaddress.ip_network, networks)):
        networks.append(str(own.ip))             # its DNS answers there
    out = ["[Interface]", f"PrivateKey = {p.private_key}", f"Address = {p.address}/{own.max_prefixlen}", f"MTU = {t.mtu}"]
    if cfg.dns.enabled:
        out.append(f"DNS = {own.ip}")
    out += ["", "[Peer]", f"PublicKey = {public_key(t.private_key)}"]
    if p.preshared_key:
        out.append(f"PresharedKey = {p.preshared_key}")
    out += [f"Endpoint = {bracket(t.public_host)}:{t.port}", f"AllowedIPs = {', '.join(networks)}"]
    if p.keepalive_s:
        out.append(f"PersistentKeepalive = {p.keepalive_s}")
    return "\n".join(out) + "\n"


def openvpn_profile(t, c):
    out = ["client", "dev tun", f"proto {t.protocol}", f"remote {t.public_host} {t.port}", "nobind", "resolv-retry infinite",
           "persist-tun", "persist-key", "remote-cert-tls server", "tls-version-min 1.2", f"data-ciphers {MODERN}", "auth-nocache", "verb 3"]
    if t.protocol == "udp":
        out.append("explicit-exit-notify 1")
    return "\n".join(out + _inline(ca=t.ca_cert, cert=c.certificate, key=c.private_key, tls_crypt=t.tls_crypt)) + "\n"


def qr_code(text):
    """SVG, or None without the tool. The text goes by stdin: arguments are visible to every process."""
    try:
        # As a path: with one square for each dot, thin gaps show between them at some sizes and readers give up.
        return cmd("qrencode", "-t", "SVG", "--svg-path", "--inline", "-o", "-", stdin=text)
    except (OSError, RuntimeError):
        return None


# ---------- a ready .ovpn file ----------
class Refused(ValueError):
    """Says what is wrong with a file, in pt-BR and without quoting it: the file holds a private key."""


_PARTS = re.compile(r"-----BEGIN ([A-Z0-9a-z ]+)-----\n.*?-----END \1-----", re.S)
_INLINE = {"ca": "o certificado da autoridade (ca)", "cert": "o certificado (cert)", "key": "a chave privada (key)",
           "tls-auth": "a chave TLS (tls-auth)", "tls-crypt": "a chave TLS (tls-crypt)"}

# They run a program, read another file or open a door on this machine.
_FORBIDDEN = frozenset("""up down up-restart down-pre route-up route-pre-down ipchange tls-verify auth-user-pass-verify client-connect
    client-disconnect client-crresponse learn-address tls-export-cert plugin script-security setenv setenv-safe config cd chroot tmp-dir
    log log-append status writepid management management-client management-external-key management-external-cert management-hold
    management-query-passwords management-client-user management-client-group management-up-down daemon setcon askpass
    pkcs11-providers pkcs11-id pkcs12 crl-verify capath dh extra-certs http-proxy http-proxy-user-pass socks-proxy engine providers
    dev-node iproute mode server server-bridge client-config-dir""".split())
# Read below, or harmless: what they ask for is already how we connect, or does not matter.
_KNOWN = frozenset("""client tls-client pull dev dev-type proto remote port rport lport nobind bind float local remote-random
    remote-random-hostname resolv-retry connect-retry connect-retry-max connect-timeout server-poll-timeout persist-tun persist-key user group
    ca cert key tls-auth tls-crypt key-direction auth cipher data-ciphers data-ciphers-fallback ncp-ciphers ncp-disable tls-cipher
    tls-ciphersuites tls-groups tls-cert-profile tls-version-min tls-version-max remote-cert-tls ns-cert-type verify-x509-name
    remote-cert-ku remote-cert-eku auth-user-pass auth-nocache auth-retry comp-lzo compress allow-compression comp-noadapt route
    route-ipv6 route-nopull route-metric route-delay route-method redirect-gateway pull-filter topology ifconfig-nowarn keepalive ping
    ping-restart ping-exit ping-timer-rem inactive explicit-exit-notify reneg-sec reneg-bytes tran-window hand-window tls-timeout
    tun-mtu link-mtu mssfix fragment sndbuf rcvbuf txqueuelen passtos fast-io mute mute-replay-warnings replay-window verb
    ignore-unknown-option block-outside-dns register-dns dhcp-option mlock nice disable-dco push-peer-info multihome""".split())


def _pems(text):
    return "\n".join(m.group(0) for m in _PARTS.finditer(text)) + "\n"        # exporters write comments around them


def _identity(cert, key):
    """(name, last day) of the certificate, after checking that the key is its own."""
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization as s
    from cryptography.x509.oid import NameOID
    try:
        c = x509.load_pem_x509_certificate(cert.encode())
    except ValueError:
        raise Refused("O certificado (cert) do arquivo não é válido.") from None
    try:
        k = s.load_pem_private_key(key.encode(), None)
    except TypeError:
        raise Refused("A chave privada está protegida por senha. Gere o arquivo sem senha na chave.") from None
    except Exception:                            # also UnsupportedAlgorithm
        raise Refused("A chave privada (key) do arquivo não é válida.") from None
    form = s.Encoding.DER, s.PublicFormat.SubjectPublicKeyInfo
    if k.public_key().public_bytes(*form) != c.public_key().public_bytes(*form):
        raise Refused("A chave privada não é a deste certificado.")
    name = c.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    return (name[0].value if name else ""), c.not_valid_after


def read_ovpn(text):
    """(fields of an OvpnLink, about) of a client file with everything inside it. Unknown options are left out:
    nothing from the file reaches our configuration except through the model."""
    text = text.replace("\r\n", "\n").lstrip("\ufeff")
    blocks, inside = {}, None
    options, notes = {}, ["As rotas que o servidor enviar são ignoradas: só vão pela VPN as redes informadas aqui."]
    for n, line in enumerate(text.split("\n"), 1):
        tag = line.strip()
        if inside:
            if tag == f"</{inside}>":
                inside = None
            else:
                blocks[inside] += line.rstrip() + "\n"
            continue
        if tag.startswith("<"):
            inside = tag[1:-1]
            if inside in blocks or not tag.endswith(">") or inside not in (*_INLINE, "connection", "tls-crypt-v2", "secret"):
                raise Refused(f"A linha {n} do arquivo abre um bloco que o ARGOS não aceita.")
            blocks[inside] = ""
            continue
        words = line.split("#")[0].split(";")[0].split()
        if not words:
            continue
        name = words[0].lstrip("-")
        if name in _FORBIDDEN:
            raise Refused(f"O arquivo usa a opção {name} (linha {n}), que executa programas ou mexe em outros arquivos. Ela não é aceita.")
        if name not in _KNOWN and name not in ("connection", "tls-crypt-v2", "secret"):   # not quoted: it may be a piece of a key
            raise Refused(f"A linha {n} do arquivo não é uma opção conhecida. O arquivo pode estar cortado.")
        options.setdefault(name, []).append([w.strip("\"'") for w in words[1:]])

    def last(name, default=""):
        return ((options.get(name) or [[]])[-1] or [default])[0]
    if inside:
        raise Refused(f"O arquivo está cortado: o bloco {inside} não termina.")
    if any(len(b) > 20000 for b in blocks.values()):
        raise Refused("O arquivo tem um bloco grande demais.")
    if "connection" in blocks or "tls-crypt-v2" in blocks or "tls-crypt-v2" in options:
        raise Refused("O arquivo usa uma opção que o ARGOS não aceita (connection ou tls-crypt-v2).")
    if "secret" in blocks or "secret" in options:
        raise Refused("O arquivo é de chave compartilhada. O ARGOS só aceita certificados.")
    if last("dev", "tun").startswith("tap") or last("dev-type", "tun") == "tap":
        raise Refused("O arquivo é de uma VPN em modo tap. O ARGOS só aceita tun.")
    for tag, what in _INLINE.items():
        if tag not in blocks and (tag in options or tag in ("ca", "cert", "key")):
            raise Refused(f"Falta {what} dentro do arquivo. Exporte com os certificados incluídos (no pfSense, \"Inline Configurations\").")
    if not options.get("remote") or not options["remote"][0]:
        raise Refused("O arquivo não diz o endereço do servidor (remote).")
    remote = options["remote"][0]
    if len(options["remote"]) > 1:
        notes.append("O arquivo tem mais de um servidor. Só o primeiro foi usado.")
    port = remote[1] if len(remote) > 1 else last("port", "1194")
    protocol = "tcp" if (remote[2] if len(remote) > 2 else last("proto", "udp")).startswith("tcp") else "udp"
    cert, key = _pems(blocks["cert"]), _pems(blocks["key"])
    name, until = _identity(cert, key)
    days = (until - datetime.datetime.utcnow()).days
    if days < 30:
        notes.append("O certificado já venceu." if days < 0 else f"O certificado vence em {days} dias.")
    f = {"server": remote[0], "port": port, "protocol": protocol, "ca_cert": _pems(blocks["ca"]), "cert": cert, "key": key}
    routes = []

    if "tls-crypt" in blocks:
        f["tls_crypt"] = _pems(blocks["tls-crypt"])
    elif "tls-auth" in blocks:
        f["tls_auth"] = _pems(blocks["tls-auth"])
        direction = last("key-direction")
        f["tls_auth_direction"] = int(direction) if direction in ("0", "1") else None
    digest = last("auth", "SHA1").upper().replace("-", "")
    if digest not in DIGESTS:
        raise Refused("O arquivo pede um resumo (auth) que o ARGOS não aceita. Use SHA1, SHA256, SHA384 ou SHA512 no servidor.")
    f["auth"] = digest
    cipher = last("data-ciphers-fallback", last("cipher")).upper()
    f["fallback_cipher"] = cipher if cipher in OLD_CIPHERS else None
    packing = "lzo" if "comp-lzo" in options else last("compress", "stub") if "compress" in options else ""
    f["legacy_lzo"] = packing == "lzo"
    if packing.startswith("lz4"):
        notes.append("O arquivo pede compressão LZ4. A VPN só passa tráfego se o servidor enviar essa opção ou se ela for desligada nele.")

    for r in options.get("route", []):           # only shown: the administrator says what goes through the link
        try:
            routes.append(str(ipaddress.ip_network("/".join(r[:2]), strict=False)))
        except ValueError:
            notes.append("Uma rota do arquivo não foi entendida e ficou de fora.")
    if "redirect-gateway" in options:
        notes.append("O arquivo manda toda a internet pela VPN. O ARGOS não faz isso: só vão por ela as redes informadas.")
    if "verify-x509-name" in options:
        notes.append("O nome do certificado do servidor não é conferido, só que ele é de servidor e da mesma autoridade.")
    return f, {"certificate": name, "valid_until": until.date().isoformat(), "needs_login": "auth-user-pass" in options,
               "file_networks": routes, "notes": notes}


# ---------- live state ----------
def parse_wg(dump):
    """`wg show <dev> dump`, by public key. The first line has the private key: never keep it."""
    out = {}
    for line in dump.splitlines()[1:]:
        f = line.split("\t")
        if len(f) >= 7:
            out[f[0]] = {"endpoint": None if f[2] == "(none)" else f[2], "handshake": int(f[4]) or None,
                         "rx": int(f[5]), "tx": int(f[6])}
    return out


def parse_ovpn_clients(text):
    """`status 3` of the management socket, by client id."""
    head, out = [], {}
    for f in (line.rstrip("\r").split("\t") for line in text.splitlines()):
        if f[:2] == ["HEADER", "CLIENT_LIST"]:
            head = f[2:]
        elif f[0] == "CLIENT_LIST" and head:
            r = dict(zip(head, f[1:]))
            out[r["Common Name"]] = {"endpoint": r["Real Address"], "handshake": int(r["Connected Since (time_t)"]),
                                     "rx": int(r["Bytes Received"]), "tx": int(r["Bytes Sent"])}
    return out


def parse_sas(text):
    """Tunnels with an installed child in `swanctl --list-sas`."""
    return set(re.findall(r"^\s+(xf_[a-z0-9]+): #\d+, reqid \d+, INSTALLED", text, re.M))


def is_mute(dev, state, now):
    """Connected for a minute and useless: it sends, and gets nothing or mostly what is not IP, which the
    kernel drops. That is what a wrong compression setting looks like."""
    m = re.search(r"^(\d+),CONNECTED,SUCCESS,", state, re.M)
    if not m or now - int(m[1]) < 60:
        return False
    try:
        sent, got, dropped = (int((SYS / dev / "statistics" / n).read_text()) for n in ("tx_packets", "rx_packets", "rx_dropped"))
    except OSError:
        return False
    return sent >= 20 and dropped >= got


def ask_openvpn(dev, question):
    """One question to the management socket; "" when nobody answers."""
    try:
        with socket.socket(socket.AF_UNIX) as s:
            s.settimeout(2)
            s.connect(f"{LIVE}/{dev}.sock")
            s.sendall(question.encode() + b"\n")  # with a "quit" after it OpenVPN closes before it answers
            out = b""
            while not out.endswith(b"\nEND\r\n") and (chunk := s.recv(65536)):
                out += chunk
            return out.decode(errors="replace")
    except OSError:
        return ""


class Vpn:
    name = "vpn"

    def __init__(self):
        self.cfg, self.state = None, {}
        self.dirty, self.live, self.problems = set(), {}, []
        self.heard = {}                          # site called by name: (bytes received, when they last grew)
        self.serving = False
        self.clean = False                       # nothing of ours is left in the system
        self.lock = threading.Lock()             # apply runs in the engine's thread

    # ---------- files ----------
    def render(self, cfg, node):
        wg, servers, links, ipsec = in_use(cfg)
        out = [File(f"{OUT}/{device('wg', t)}.conf", _wireguard(t), 0o600) for t in wg]
        _verify_routes(cfg)
        for t in servers:
            out += _server(cfg, t)
        for t in links:
            out += _link(cfg, t)
        if ipsec:
            out += [File(str(CHARON_CONF), STRONGSWAN, 0o600), File(str(SWANCTL), _swanctl(cfg, node, ipsec), 0o600)]
        return out

    def check(self, staged):
        """OpenVPN has no dry run; what usually goes wrong is a pasted certificate."""
        errors = []
        for real, path in staged.items():
            m = re.match(r"(ov|oc)_([a-z0-9]+)\.conf\Z", Path(real).name)
            if m:
                try:
                    # Reads the first certificate and the key of the file. The password keeps it from asking on a terminal.
                    ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(path, password="")
                except (ssl.SSLError, ValueError):
                    errors.append(f"VPN {m[2]}: o certificado e a chave não combinam, estão danificados ou têm senha.")
        return errors

    # ---------- bringing the system to the wanted state ----------
    def apply(self, cfg, node, changed):
        with self.lock:
            self.cfg = cfg
            self.dirty |= set(changed)
        self._settle()

    def unload(self):
        with self.lock:
            self.cfg = None
            self._take_down()

    def _take_down(self):
        self._devices([], [])                # first: the units take seconds to stop, and WireGuard would go on calling from here
        self._units({})
        self._ipsec([])
        self._routes([])
        self._rules({})
        self.serving, self.clean = False, True
        self.dirty.clear()

    def _settle(self):
        with self.lock:
            role = self.state.get("ha_role")
            if role is None or self.cfg is None:     # just started: leave things as they are until ha speaks
                return
            self.problems = []
            wg, servers, links, ipsec = in_use(self.cfg) if role in ("standalone", "master") else ([], [], [], [])
            if not (wg or servers or links or ipsec):
                if not self.clean:
                    self._take_down()
                return
            self.clean, self.serving = False, True
            LIVE.mkdir(mode=0o700, parents=True, exist_ok=True)
            self._rules(self._answers() if wg or servers or ipsec else {})
            self._devices(wg, ipsec)
            self._units({device(k, t): t for k, ts in (("ov", servers), ("oc", links)) for t in ts})
            self._ipsec(ipsec)
            self._routes(wanted_routes(self.cfg))
            self.dirty.clear()

    def _addresses(self, dev, prefix=False):
        return [f"{a['local']}/{a['prefixlen']}" if prefix else a["local"]
                for l in ip_json("addr", "show", "dev", dev, "scope", "global") for a in l.get("addr_info", [])
                if "local" in a]          # the scope filter leaves empty entries

    def _answers(self):
        """{address of a link: gateway number}. Read from the system: it may come from DHCP or PPPoE."""
        out = {}
        for n, g in enumerate(self.cfg.gateways, 1):
            i = self.cfg.iface(g.interface)
            if g.enabled and i and i.enabled:
                for a in self._addresses(i.l3_device):
                    if (":" in a) == (":" in g.monitor):
                        out.setdefault(a, n)
        return out

    def _rules(self, wanted):
        for family in "-4", "-6":
            want = {(RULES + n, a, str(100 + n)) for a, n in wanted.items() if (":" in a) == (family == "-6")}
            have = {(r["priority"], r["src"], str(r.get("table"))) for r in ip_json(family, "rule", "show")
                    if RULES < r["priority"] < RULES + 100}
            for verb, items in (("add", want - have), ("del", have - want)):
                for pref, a, table in items:
                    cmd("ip", family, "rule", verb, "pref", pref, "from", a, "lookup", table)

    def _devices(self, wg, ipsec):
        have = {l["ifname"]: l for kind in ("wireguard", "xfrm") for l in ip_json("-d", "link", "show", "type", kind)}
        want = {device("wg", t) for t in wg} | {device("xf", t) for t in ipsec}
        for dev in set(have) - want:
            if dev.startswith(("wg_", "xf_")):
                cmd("ip", "link", "del", dev)
        for t in wg:
            dev, conf = device("wg", t), f"{OUT}/{device('wg', t)}.conf"
            new = dev not in have
            if new:
                cmd("ip", "link", "add", dev, "type", "wireguard")
            if new or conf in self.dirty:
                try:
                    cmd("wg", "syncconf", dev, conf)     # keeps the sessions of whoever did not change
                except Exception:
                    if new:                      # so the next round does not take it for a configured one
                        cmd("ip", "link", "del", dev, check=False)
                    raise
                self.dirty.discard(conf)
            if self._addresses(dev, prefix=True) != [t.address]:
                cmd("ip", "addr", "flush", "dev", dev, "scope", "global")
                cmd("ip", "addr", "add", t.address, "dev", dev)
            self._up(dev, t.mtu, have)
        for t in ipsec:
            dev, wan = device("xf", t), self.cfg.iface(t.interface).l3_device
            if dev in have and have[dev].get("link") != wan:     # a PPPoE session makes a new device each time
                cmd("ip", "link", "del", dev)
                del have[dev]
            if dev not in have:
                if not ip_json("link", "show", "dev", wan):
                    self.problems.append(f"VPN {t.id}: aguardando a interface {t.interface}.")
                    continue
                cmd("ip", "link", "add", dev, "type", "xfrm", "dev", wan, "if_id", if_id(t))
            self._up(dev, 1400, have)

    @staticmethod
    def _up(dev, mtu, have):
        l = have.get(dev, {})
        if l.get("mtu") != mtu or "UP" not in l.get("flags", []):
            cmd("ip", "link", "set", dev, "mtu", mtu, "up")

    def _units(self, tunnels):
        # A unit waiting for its next try counts as running: systemd is on it.
        lines = cmd("systemctl", "list-units", "--plain", "--no-legend", "--full",
                    "--state=active,activating,reloading", UNIT.format("*")).splitlines()
        running = {m[1] for line in lines if (m := re.match(r"\s*argos-openvpn@(\w+)\.service\s", line))}
        for dev in running - set(tunnels):
            cmd("systemctl", "stop", UNIT.format(dev))
        for dev in tunnels:
            changed = self.dirty & {f"{OUT}/{dev}.conf", f"{OUT}/{dev}.login"}
            if dev not in running or changed:
                self.dirty -= changed            # first: if it fails systemd keeps trying, we must not restart it every round
                cmd("systemctl", "restart", UNIT.format(dev))

    def _ipsec(self, tunnels):
        active = "active" == cmd("systemctl", "is-active", CHARON, check=False).strip()
        if not tunnels:
            if active:
                cmd("systemctl", "stop", CHARON)
            SWANCTL_LIVE.unlink(missing_ok=True)
            return
        text = SWANCTL.read_text()
        for t in tunnels:
            found = [a for a in self._addresses(self.cfg.iface(t.interface).l3_device) if (":" in a) == (":" in t.remote)]
            if found:
                text = text.replace(f"{_pending_address(t)}\n", f"{found[0]}\n")
        old = SWANCTL_LIVE.read_text() if SWANCTL_LIVE.exists() else None
        if text != old:
            SWANCTL_LIVE.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            tmp = SWANCTL_LIVE.with_suffix(".new")
            tmp.touch(mode=0o600)
            tmp.write_text(text)
            tmp.replace(SWANCTL_LIVE)
        try:
            if not active or str(CHARON_CONF) in self.dirty:
                self.dirty.discard(str(CHARON_CONF))
                cmd("systemctl", "restart", CHARON)
            elif text != old:
                cmd("systemctl", "reload", CHARON)
        except Exception:
            SWANCTL_LIVE.unlink(missing_ok=True)  # so the next round tries again
            raise

    def _source(self, networks):
        """An address of ours that the other side accepts, for ARGOS's own traffic through IPsec."""
        nets = [ipaddress.ip_network(n) for n in networks]
        for i in self.cfg.by_role("lan", "opt"):
            for a in map(ipaddress.ip_address, self._addresses(i.l3_device)):
                if any(a.version == n.version and a in n for n in nets):
                    return str(a)
        return None

    def _routes(self, wanted):
        """{(network, device or None for the unreachable twin): source address}"""
        up = {l["ifname"] for l in ip_json("link", "show", "up")} if wanted else set()
        for family in "-4", "-6":
            want = {}
            for net, dev, t in wanted:
                if (":" in net) == (family == "-6"):
                    want[net, None] = None
                    if dev in up:
                        want[net, dev] = self._source(t.local_networks) if dev.startswith("xf_") else None
            have = {(r["dst"], None if r.get("type") == "unreachable" else r.get("dev")): r.get("prefsrc")
                    for r in ip_json(family, "route", "show", "proto", PROTO)}

            def route(verb, key, *more):
                net, dev = key
                how = [net, "dev", dev] if dev else ["unreachable", net, "metric", METRIC_DOWN]
                cmd("ip", family, "route", verb, *how, "proto", PROTO, *more, check=verb != "del")
            for key in set(have) - set(want):    # before adding: the new way may reuse the network
                route("del", key)
            for key, src in want.items():
                if key not in have or src and have[key] != src:
                    route("replace", key, *(["src", src] if src else []))

    # ---------- watching ----------
    def _look(self):
        """Live figures of every tunnel. up is None when there is no other side to be connected to."""
        out, now = {}, time.time()
        wg, servers, links, ipsec = in_use(self.cfg)
        nobody = {"endpoint": None, "handshake": None, "rx": 0, "tx": 0}
        for t in wg:
            seen, rows = parse_wg(cmd("wg", "show", device("wg", t), "dump", check=False)), {}
            for p in peers(t):
                row = seen.get(p.public_key, nobody)
                rows[p.id] = {**row, "online": now - (row["handshake"] or 0) < HANDSHAKE_S, "address": p.address}
            # Without keepalive a silent site is not a broken one.
            sites = [rows[p.id]["online"] for p in peers(t) if p.endpoint and p.keepalive_s]
            out[t.id] = {"kind": "wireguard", "up": all(sites) if sites else None, "peers": rows}
            self._resolve(t, rows)
        for t in servers:
            seen, addresses = parse_ovpn_clients(ask_openvpn(device("ov", t), "status 3")), client_addresses(t)
            out[t.id] = {"kind": "openvpn", "up": None, "peers": {
                c.id: {**seen.get(c.id, nobody), "online": c.id in seen, "address": addresses[c.id]} for c in t.clients}}
        for t in links:
            state = ask_openvpn(device("oc", t), "state")
            out[t.id] = {"kind": "openvpn_link", "up": ",CONNECTED,SUCCESS," in state, "peers": {},
                         "mute": is_mute(device("oc", t), state, now)}
        if ipsec:
            sas = parse_sas(cmd("swanctl", "--list-sas", check=False))
            out.update({t.id: {"kind": "ipsec", "up": device("xf", t) in sas, "peers": {}} for t in ipsec})
        return out

    def _resolve(self, t, rows):
        """A site called by name: WireGuard would resolve it only once, and the address behind it may change."""
        for p in peers(t):
            host, port = host_port(p.endpoint) if p.endpoint else ("", "")
            if not host or is_address(host):
                continue
            # A handshake stands for three minutes after the site is gone: what stopped arriving tells much sooner.
            rx, now = rows[p.id]["rx"], time.monotonic()
            if self.heard.get(p.public_key, (None,))[0] != rx:
                self.heard[p.public_key] = (rx, now)
            if rows[p.id]["online"] and now - self.heard[p.public_key][1] < SILENT_S:
                continue
            try:
                found = socket.getaddrinfo(host, int(port), type=socket.SOCK_DGRAM)[0][4][0]
            except OSError:
                continue
            cmd("wg", "set", device("wg", t), "peer", p.public_key, "endpoint", f"{bracket(found)}:{port}", check=False)

    def _watch(self, ctx):
        live = self._look()
        for id_, t in live.items():
            before = self.live.get(id_, {}).get("up")
            if t["up"] is False and before:
                ctx.store.event("warn", "vpn", f"VPN {id_} perdeu a conexão com o outro lado.", {"vpn": id_})
            elif t["up"] and before is False:
                ctx.store.event("info", "vpn", f"VPN {id_} conectada.", {"vpn": id_})
        self.live = live

    def _hurry(self, again=False):
        """The internet moved to another link: call the servers again now instead of waiting for the timeout."""
        # WireGuard answers from the address it was last reached at, so a site stays on the stand-in link for good.
        for t in in_use(self.cfg)[0]:
            seen = parse_wg(cmd("wg", "show", device("wg", t), "dump", check=False))
            for p in peers(t):
                at = seen.get(p.public_key, {}).get("endpoint")
                if p.endpoint and at:                # the same endpoint again: it forgets which address of ours it used
                    known = ("wg", "set", device("wg", t), "peer", p.public_key)
                    cmd(*known, "endpoint", at, "persistent-keepalive", 0, check=False)
                    if p.keepalive_s:                # turned on again: one goes out now, and the site learns the new address
                        cmd(*known, "persistent-keepalive", p.keepalive_s, check=False)
        if again:
            return
        for t in in_use(self.cfg)[2]:
            cmd("systemctl", "kill", "--signal=USR1", UNIT.format(device("oc", t)), check=False)

    async def _tick(self, ctx, now):
        role = ctx.state.get("ha_role")
        settled = role != self.role or now >= self.settle_at
        if settled:
            self.role, self.settle_at = role, now + SETTLE_S
            await asyncio.to_thread(self._settle)
        active = {k for k, g in ctx.state.get("gateways", {}).items() if g.get("active")}
        moved = self.gateways and active and active != self.gateways
        self.gateways = active or self.gateways
        if moved:
            self.moving_until = now + 5             # a packet of the site already on its way undoes it: insist
        if self.serving and now < self.moving_until:
            await asyncio.to_thread(self._hurry, not moved)
        return settled

    async def _tick_status(self, ctx, now):
        if not self.serving:
            self.live = {}
        elif now >= self.look_at:
            self.look_at = now + STATUS_S
            await asyncio.to_thread(self._watch, ctx)
            return True

    async def run(self, ctx):
        self.state = ctx.state
        self.role, self.gateways, self.settle_at, self.look_at, self.moving_until = None, set(), 0.0, 0.0, 0.0
        failing = {}
        while True:
            for step in self._tick, self._tick_status:       # apart: one broken tunnel must not hide the others
                try:
                    if self.cfg is None:
                        self.cfg = ctx.get_config()
                    if await step(ctx, time.monotonic()):    # a round that only waited proves nothing
                        failing.pop(step, None)
                except Exception as e:
                    if failing.get(step) != str(e):          # once, not every round
                        failing[step] = str(e)
                        ctx.store.event("error", "vpn", f"Falha na VPN: {e}")
            await asyncio.sleep(1)

    def status(self):
        down = [f"VPN {id_} sem conexão com o outro lado." for id_, t in self.live.items() if t["up"] is False]
        down += [f"VPN {id_} está conectada, mas o tráfego não volta direito por ela. Confira a opção de compressão e as regras do outro lado."
                 for id_, t in self.live.items() if t.get("mute")]
        return {"serving": self.serving, "tunnels": self.live, "warnings": [*self.problems, *down]}

    # ---------- API, under /api/vpn ----------
    def router(self, engine, ctx):
        from fastapi import APIRouter, Body, Depends, HTTPException, Request, Response
        from ..auth import require_admin

        def pattern(regex: str) -> str:              # pydantic 2 has no \Z, and its $ accepts no final newline
            return regex.removesuffix(r"\Z") + "$"

        def private(response: Response):
            response.headers["Cache-Control"] = "no-store"
        api = APIRouter(dependencies=[Depends(require_admin), Depends(private)])

        def find(items, id_, what):
            found = next((x for x in items if x.id == id_), None)
            if not found:
                raise HTTPException(404, f"{what} não existe na configuração em vigor")
            return found

        @api.get("/status")
        def _status():
            """status() and the public key of each WireGuard tunnel, which the other side needs, also while nothing runs here."""
            now = self.status()
            tunnels = dict(now["tunnels"])
            for t in engine.running_config().vpn.wireguard:
                tunnels[t.id] = {**tunnels.get(t.id, {"kind": "wireguard", "up": None, "peers": {}}), "public_key": public_key(t.private_key)}
            return {**now, "tunnels": tunnels}

        @api.post("/wireguard/keys")
        def _keys():
            return wireguard_keys()

        @api.post("/openvpn/authority")
        def _authority():
            return openvpn_authority()

        @api.post("/openvpn/client")
        def _client(id: str = Body(..., pattern=pattern(ID)), server: str = Body(..., pattern=pattern(VPN_ID)),
                    ca_cert: Optional[str] = Body(None, max_length=20000, pattern=pattern(PEM)), ca_key: Optional[str] = Body(None, max_length=20000, pattern=pattern(PEM))):
            """ca_cert and ca_key only for a server not applied yet; otherwise the stored ones sign."""
            if not (ca_cert and ca_key):
                t = find(engine.running_config().vpn.openvpn, server, "este servidor")
                ca_cert, ca_key = t.ca_cert, t.ca_key
            try:
                cert, key = issue(id, "client", ca_cert, ca_key)
            except (ValueError, TypeError):
                raise HTTPException(400, "a autoridade certificadora desta VPN não é válida") from None
            return {"certificate": cert, "private_key": key}

        @api.post("/openvpn/import")
        def _import(request: Request, id: str = Body(..., pattern=pattern(VPN_ID)), content: str = Body(..., max_length=100000),
                    networks: Optional[List[str]] = Body(None, max_length=100), gateway: Optional[str] = Body(None, pattern=pattern(ID)),
                    username: str = Body("", max_length=128), password: str = Body("", max_length=128),
                    description: str = Body("", max_length=200), check: bool = Body(True), base_revision: Optional[int] = Body(None)):
            """Makes or renews a link from an .ovpn file. The answer never has the keys: that is why this applies by
            itself instead of handing the fields to the panel. Routes of the file are only shown (file_networks). In a renewal, what is not sent stays as it was."""
            from ..engine import ApplyError, explain
            from ..sync import writable
            rev, cfg, _ = engine.current()
            doc = cfg.document()
            links = doc.setdefault("vpn", {}).setdefault("openvpn_links", [])
            old = next((x for x in links if x["id"] == id), {})
            try:
                f, about = read_ovpn(content)
            except Refused as e:
                raise HTTPException(422, str(e)) from None
            f["networks"] = networks if networks is not None else old.get("networks", [])
            kept = {k: v for k, v in old.items() if k in ("gateway", "description", "enabled", "username", "password")}
            sent = {k: v for k, v in (("gateway", gateway), ("description", description), ("username", username), ("password", password)) if v}
            new = {**kept, **f, **sent, "id": id}
            if about["needs_login"] and not (new.get("username") and new.get("password")):
                about["notes"].append("Esta VPN pede usuário e senha. Informe os dois.")
                if not check:
                    raise HTTPException(422, "Esta VPN pede usuário e senha. Informe os dois.")
            if not cfg.has("openvpn"):
                raise HTTPException(409, "Instale antes o pacote OpenVPN.")
            doc["vpn"]["openvpn_links"] = [new if x is old else x for x in links] if old else [*links, new]
            try:
                cfg = type(cfg).parse_obj(doc)
            except ValueError as e:
                raise ApplyError(explain(e)) from None
            t = next(x for x in cfg.vpn.openvpn_links if x.id == id)
            out = {**about, "id": id, "replaces": bool(old), "server": t.server, "port": t.port, "protocol": t.protocol,
                   "networks": t.networks, "gateway": t.gateway, "legacy_lzo": t.legacy_lzo,
                   "tls_key": "tls-crypt" if t.tls_crypt else "tls-auth" if t.tls_auth else None}
            if check:
                return {**out, "errors": engine.validate(cfg)}
            ok, reason = writable(ctx)
            if not ok:
                raise HTTPException(409, reason)
            n = engine.apply(cfg, request.scope["argos_user"][0], f"Importa a VPN {id} de um arquivo",
                             base=rev if base_revision is None else base_revision)
            return {**out, "revision": n, "confirm_by": (engine.pending() or {}).get("expires_at")}

        @api.get("/profile/{tunnel}/{who}")
        def _profile(tunnel: str, who: str):
            """The file for a person's device. qr is SVG, only for WireGuard: an OpenVPN file does not fit in one."""
            cfg = engine.running_config()
            t = find(cfg.vpn.wireguard + cfg.vpn.openvpn, tunnel, "esta VPN")
            wg = hasattr(t, "peers")
            p = find(t.peers if wg else t.clients, who, "este dispositivo")
            if not p.enabled or getattr(p, "revoked", False):
                raise HTTPException(409, "este dispositivo está desativado")
            if not p.private_key:
                raise HTTPException(409, "a chave privada deste dispositivo não está guardada aqui")
            if not t.public_host:
                raise HTTPException(409, "informe o endereço público desta VPN antes de gerar o arquivo")
            text = wireguard_profile(cfg, t, p) if wg else openvpn_profile(t, p)
            # The WireGuard apps refuse a file name of more than 15 characters.
            return {"filename": f"{tunnel}-{who}"[:15] + ".conf" if wg else f"{tunnel}-{who}.ovpn",
                    "content": text, "qr": qr_code(text) if wg else None}

        return api


module = Vpn()
