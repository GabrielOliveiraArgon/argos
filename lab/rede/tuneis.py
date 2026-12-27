"""The other ends of the tunnels: people on the internet with WireGuard or OpenVPN, and the branch with any of the three."""
import atexit
import secrets
import sys

from comum import *

sys.path.insert(0, str(HERE.parents[1]))
from argos.model import Config                              # noqa: E402
from argos.modules import vpn as mod                        # noqa: E402

TMP = Path(tempfile.mkdtemp(prefix="rede-vpn-"))
FILIAL, MATRIZ_NET = "179.20.0.2", "192.168.50.0/24"
K = {n: mod.wireguard_keys() for n in ("casa", "ana", "bia", "filial")}
CA, LONGE = mod.openvpn_authority(), mod.openvpn_authority()
CERT = {n: mod.issue(n, "client", CA["ca_cert"], CA["ca_key"]) for n in ("ana", "bia")}
LONGE_CERT = mod.issue("matriz", "client", LONGE["ca_cert"], LONGE["ca_key"])
PSK = "lab-" + secrets.token_hex(16)
running = {}


def pessoas():
    for n, ns in ((21, "ana"), (22, "bia")):
        maquina(ns)
        cabo(ns, "eth0", "net", ns)
        em("net", f"ip addr add 179.{n}.0.1/24 dev {ns}")
        em(ns, f"ip addr add 179.{n}.0.2/24 dev eth0; ip route add default via 179.{n}.0.1")
    em("filial", "ip addr add 2001:db8:90::1/64 dev lo nodad")


def solta(name, ns, command):
    para_de(name)
    running[name] = subprocess.Popen(["ip", "netns", "exec", ns, "sh", "-c", command], stdin=subprocess.DEVNULL,
                                     stdout=open(TMP / f"{name}.log", "w"), stderr=subprocess.STDOUT, start_new_session=True)
    return running[name]


def para_de(name, forca=False):
    p = running.pop(name, None)
    if p:
        with contextlib.suppress(ProcessLookupError):
            os.killpg(p.pid, signal.SIGKILL if forca else signal.SIGTERM)
        with contextlib.suppress(subprocess.TimeoutExpired):
            p.wait(5)


def limpa():
    for n in list(running):
        para_de(n, True)
    for ns in ("ana", "bia", "filial"):
        em(ns, "ip link del wgt 2>/dev/null; ip link del ovt 2>/dev/null; ip xfrm state flush; ip xfrm policy flush; true", check=False)


atexit.register(limpa)


# ---------- WireGuard ----------
def wg(peers=("ana", "bia", "filial"), **k):
    """The tunnel as the panel would write it."""
    every = {"ana": {"id": "ana", "address": "10.99.0.2", **K["ana"]}, "bia": {"id": "bia", "address": "10.99.0.3", **K["bia"]},
             "filial": {"id": "filial", "address": "10.99.0.9", "public_key": K["filial"]["public_key"], "networks": ["10.50.0.0/24"],
                        "endpoint": f"{FILIAL}:51830", "keepalive_s": 2, **k.pop("filial", {})}}
    return {"id": "casa", "private_key": K["casa"]["private_key"], "address": "10.99.0.1/24", "public_host": W1,
            "peers": [every[p] if isinstance(p, str) else p for p in peers], **k}


def liga_wg(ns, server=W1, allowed="192.168.50.0/24,10.99.0.0/24", port=0, keep=2, key=None, table=True, psk=None):
    n = {"ana": 2, "bia": 3, "filial": 9}[ns]
    key = key or K[ns]["private_key"]
    psk = K[ns]["preshared_key"] if psk is None and ns != "filial" else psk
    conf_ = f"[Interface]\nPrivateKey={key}\n" + (f"ListenPort={port}\n" if port else "") + \
        f"[Peer]\nPublicKey={K['casa']['public_key']}\nAllowedIPs={allowed}\n" + (f"PresharedKey={psk}\n" if psk else "") + \
        (f"Endpoint={server}:51820\nPersistentKeepalive={keep}\n" if server else "")
    (TMP / f"{ns}.wg").write_text(conf_)
    routes = "".join(f"ip route replace {a} dev wgt{' src 10.50.0.1' if ns == 'filial' else ''};" for a in allowed.split(",") if a != "0.0.0.0/0")
    if "0.0.0.0/0" in allowed:
        routes += "ip route replace 0.0.0.0/1 dev wgt; ip route replace 128.0.0.0/1 dev wgt;" \
                  f"ip route replace {server} via {em(ns, 'ip route show default').split()[2]};"
    em(ns, f"ip link del wgt 2>/dev/null; ip link add wgt type wireguard && wg setconf wgt {TMP}/{ns}.wg && ip addr add 10.99.0.{n}/32 dev wgt && "
           f"ip link set wgt mtu 1420 up; {routes}")


# ---------- OpenVPN ----------
def ov(**k):
    return {"id": "gente", "network": "10.98.0.0/24", "public_host": W1, "push_networks": [MATRIZ_NET], **CA,
            "clients": [{"id": n, "address": f"10.98.0.{20 + i}", "certificate": CERT[n][0], "private_key": CERT[n][1]} for i, n in enumerate(("ana", "bia"))], **k}


def liga_ov(ns, doc, who=None, server=None, extra=""):
    t = Config.parse_obj(doc).vpn.openvpn[0]
    text = mod.openvpn_profile(t, next(c for c in t.clients if c.id == (who or ns))).replace("dev tun\n", "dev ovt\ndev-type tun\n")
    if server:
        text = re.sub(r"^remote \S+", f"remote {server}", text, flags=re.M)
    f = TMP / f"{ns}.ovpn"
    f.write_text(text + "connect-retry 1 2\nserver-poll-timeout 4\n" + extra)
    solta(f"ov-{ns}", ns, f"exec openvpn --config {f}")


def servidor_longe(proto="udp", extra=""):
    """An OpenVPN server at the branch, the one a monitoring company would have."""
    f = TMP / "longe.conf"
    f.write_text("\n".join([f"local {FILIAL}", "port 5001", f"proto {'udp' if proto == 'udp' else 'tcp-server'}", "dev ovt", "dev-type tun", "topology subnet",
                            "dh none", "keepalive 2 8", "server 10.61.0.0 255.255.255.0", "duplicate-cn", extra,
                            *mod._inline(ca=LONGE["ca_cert"], cert=LONGE["cert"], key=LONGE["key"], tls_crypt=LONGE["tls_crypt"])]) + "\n")
    solta("longe", "filial", f"exec openvpn --config {f}")


def oc(**k):
    return {"id": "nagios", "server": FILIAL, "port": 5001, "ca_cert": LONGE["ca_cert"], "cert": LONGE_CERT[0], "key": LONGE_CERT[1],
            "tls_crypt": LONGE["tls_crypt"], "networks": ["10.50.0.0/24"], **k}


# ---------- IPsec ----------
def xf(**k):
    return {"id": "matriz", "interface": "wan1", "remote": FILIAL, "psk": PSK, "local_networks": [MATRIZ_NET], "remote_networks": ["10.50.0.0/24"], **k}


def lado_longe(peers=((W1, PSK, "10.50.0.0/24"),), proposals="aes256gcm16-prfsha384-ecp384", esp="aes256gcm16-ecp384", version=2, start="trap", extra=""):
    """strongSwan at the branch, with its own /run and /etc."""
    d = TMP / "swan"
    d.mkdir(exist_ok=True)
    (d / "strongswan.conf").write_text(mod.STRONGSWAN)
    conns = "".join(f"""  c{n} {{
    version = {version}
    local_addrs = {FILIAL}
    {'remote_addrs = ' + ip_ if start != 'none' else ''}
    dpd_delay = 2s
    unique = replace
    proposals = {proposals}
    {extra}
    local {{
      auth = psk
      id = {FILIAL}
    }}
    remote {{
      auth = psk
      id = {ip_}
    }}
    children {{
      c{n} {{
        local_ts = {net}
        remote_ts = {MATRIZ_NET}
        esp_proposals = {esp}
        start_action = {start}
        dpd_action = clear
      }}
    }}
  }}
""" for n, (ip_, _, net) in enumerate(peers))
    keys = "".join(f"  ike-{n} {{\n    id = {ip_}\n    secret = \"{psk}\"\n  }}\n" for n, (ip_, psk, _) in enumerate(peers))
    (d / "swanctl.conf").write_text(f"connections {{\n{conns}}}\nsecrets {{\n{keys}}}\n")
    solta("swan", "filial", f"exec unshare -m sh -c 'mount -t tmpfs t /run; mount --bind {d}/strongswan.conf /etc/strongswan.conf; "
                            f"mount --bind {d} /etc/swanctl; exec /usr/sbin/charon-systemd'")
    ate(15, lambda: "loaded" in swan("--load-all"), "o outro lado do IPsec no ar")


def swan(args):
    """swanctl of the branch."""
    pid = running["swan"].pid
    r = subprocess.run(["nsenter", "-t", str(pid), "-m", "-n", "swanctl", *args.split()], capture_output=True, text=True)
    return r.stdout


def tunel(id_, who="tunnels", n=None):
    return ((n or no).pede("status")["vpn"][who]).get(id_) or {}


def vpn_doc(rules=(), pacotes=("wireguard", "openvpn", "ipsec"), base=conf, **k):
    top = {x: k.pop(x) for x in ("ifs", "gateways", "fw", "ha") if x in k}
    entra = {"id": "entra", "action": "allow", "interfaces": [f"vpn_{t['id']}" for v in k.values() for t in v]}
    return base(rules=[*(rules or [entra]), SAIDA], packages=list(pacotes), vpn=k, **top)
