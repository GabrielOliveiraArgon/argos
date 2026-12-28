"""The whole system seen from a computer of the office: the real panel API, then what really passes. `all_client.py PHASE`."""
import base64, http.cookiejar, json, os, re, socket, ssl, struct, subprocess, sys, threading, time, urllib.error, urllib.request

PANEL, WEB, OTHER = "https://192.168.50.1:8443", "203.0.113.80", "203.0.113.81"
PASSWORD = "senha-de-laboratorio"
SSH = ["ssh", "-n", "-i", "/root/id_lab", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
       "-o", "LogLevel=ERROR", "-o", "ConnectTimeout=4", "-o", "BatchMode=yes"]
TLS = ssl._create_unverified_context()
failed = 0


def check(text, good, more=""):
    global failed
    failed += not good
    print("PASS" if good else "FAIL", text, "" if good else f"-- {str(more)[:700]}", flush=True)
    return good


def fw(n, command):
    r = subprocess.run([*SSH, f"root@192.168.50.{n + 1}", command], capture_output=True, text=True, timeout=60)
    return r.stdout + r.stderr


class Api:
    def __init__(self, base=PANEL):
        self.base = base
        self.web = urllib.request.build_opener(urllib.request.HTTPSHandler(context=TLS),
                                               urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))

    def call(self, method, path, body=None, headers=None, timeout=30):
        h = {"Content-Type": "application/json", "X-Argos": "1"} if headers is None else headers
        r = urllib.request.Request(self.base + path, None if body is None else json.dumps(body).encode(), h, method=method)
        try:
            with self.web.open(r, timeout=timeout) as x:
                raw, code = x.read(), x.status
        except urllib.error.HTTPError as e:
            raw, code = e.read(), e.code
        except OSError as e:
            return 0, str(e)
        try:
            return code, json.loads(raw)
        except ValueError:
            return code, raw[:200]

    def login(self, user="admin", password=PASSWORD):
        for _ in range(30):
            r = self.call("POST", "/api/login", {"username": user, "password": password})
            if r[0]:
                return r
            time.sleep(1)
        return r

    def signed(self):
        self.login()
        return self

    def change(self, edit, confirm=True):
        """The way of the panel: read, edit, apply, confirm. -> (code, answer)"""
        for _ in range(4):                           # the pair may be saving something of its own
            code, d = self.call("GET", "/api/config")
            if code != 200:
                return code, d
            edit(d["config"])
            code, r = self.call("POST", "/api/config/apply", {"config": d["config"], "base_revision": d["revision"], "comment": "teste"}, timeout=90)
            if code != 409 and code != 503:
                break
            time.sleep(3)
        if code == 200 and confirm:
            code, r = self.call("POST", "/api/config/confirm", {})
        return code, r


def opens(address, port=80, timeout=2.5):
    """'' or the first line the server says: the address it saw."""
    try:
        with socket.create_connection((address, port), timeout) as s:
            s.settimeout(timeout)
            return s.makefile().readline().strip() or "open"
    except OSError:
        return ""


def ask(name, server="192.168.50.1"):
    out = subprocess.run(["dig", "+time=2", "+tries=2", "+noall", "+answer", "+comments", f"@{server}", name], capture_output=True, text=True).stdout
    return re.findall(r"\sA\s+([0-9.]+)", out)


def until(seconds, test):
    end = time.time() + seconds
    while time.time() < end:
        r = test()
        if r:
            return r
        time.sleep(1)
    return test()


def rule(c, **x):
    c["firewall"]["rules"].insert(0, {"action": "reject", "interfaces": ["lan"], **x})


def drop_rule(id_):
    def edit(c):
        c["firewall"]["rules"] = [r for r in c["firewall"]["rules"] if r["id"] != id_]
    return edit


def policy(c, id_="default"):
    return next(p for p in c["dns"]["policies"] if p["id"] == id_)


def apply(a, text, edit):
    r = a.change(edit)
    return check(f"aplica: {text}", r[0] == 200, r)


def phase_api():
    a = Api()
    r = a.login()
    check("entra no painel", r[0] == 200, r)
    for path in ("config", "revisions", "packages", "update", "vpn/status", "ids/status", "ids/alerts", "portal/vouchers", "extras/status",
                 "extras/upnp", "extras/neighbors", "services/status", "services/neighbors", "services/backups", "dns/services", "dns/profile",
                 "dns/lists", "feeds/lists", "dhcp/leases", "rules/counters", "logs/events", "logs/fw", "logs/dns", "top/domains", "ha/token"):
        code, x = a.call("GET", "/api/" + path)
        check(f"GET /api/{path}", code == 200, (code, x))
    anon = Api()
    for method, path in (("GET", "config"), ("GET", "logs/dns"), ("GET", "ha/token"), ("GET", "packages"), ("GET", "vpn/status"), ("GET", "portal/vouchers"),
                         ("POST", "config/apply"), ("POST", "backup"), ("POST", "import/pfsense"), ("POST", "packages/qos/install")):
        code, x = anon.call(method, "/api/" + path, {} if method == "POST" else None)
        check(f"sem entrar, {method} {path} é recusado", code in (401, 403), (code, x))
    code, x = a.call("POST", "/api/config/confirm", {}, headers={"Content-Type": "application/json", "Origin": "https://mal.example"})
    check("pedido vindo de outro site é recusado", code in (400, 401, 403), (code, x))
    code, d = a.call("GET", "/api/config")
    text = json.dumps(d)
    check("a API não entrega o segredo da dupla nem senhas", fw(1, "python3 -c 'import json; print(json.load(open(\"/etc/argos/config.json\"))[\"config\"][\"ha\"][\"secret\"])'").strip() not in text and "scrypt$" not in text)


def phase_filter():
    a = Api(); a.login()

    def dns(c):
        c["dns"].update(upstream_mode="forward", upstreams=["10.10.1.1"], dnssec=False)
    apply(a, "DNS do provedor de teste", dns)
    check("perfil do cartório: site do governo abre", until(20, lambda: ask("www.gov.br")) == [WEB] and opens(WEB), ask("www.gov.br"))
    check("perfil do cartório: o resto não resolve", not ask("cassino.example.com"))
    check("acesso direto por IP, sem consultar o nome, é recusado", not opens(OTHER))
    mine = "10.10.1.4" if a.call("GET", "/api/config")[1]["config"]["ha"]["enabled"] else "10.10.1.2"
    check("sai pelo IP do link, virtual quando há par", opens(WEB) == mine, opens(WEB))
    check("saída em 8443 funciona", ask("www.receita.fazenda.gov.br") and opens(WEB, 8443))
    check("DNS de fora é desviado para o ARGOS", not ask("cassino.example.com", "8.8.8.8") and ask("www.gov.br", "8.8.8.8") == [WEB])

    def exempt(c):
        c["dns"]["policies"].append({"id": "isento", "name": "Isento", "clients": ["192.168.50.100"], "filtering": False})
    apply(a, "computador isento", exempt)
    check("computador isento abre tudo, por nome e por IP", until(20, lambda: ask("cassino.example.com")) and opens(OTHER))

    def free(c):
        c["dns"]["policies"] = [p for p in c["dns"]["policies"] if p["id"] != "isento"]
        policy(c)["default_action"] = "allow"
    apply(a, "modo livre", free)
    check("no modo livre o IP direto abre", until(20, lambda: opens(OTHER)))
    apply(a, "site bloqueado", lambda c: policy(c)["blocked_domains"].append("cassino.example.com"))
    check("site bloqueado e subdomínio não abrem, outro abre", until(20, lambda: not ask("cassino.example.com")) and not ask("www.cassino.example.com") and ask("loja.example.com"))
    apply(a, "site liberado", lambda c: policy(c)["blocked_domains"].remove("cassino.example.com"))
    check("site volta", until(20, lambda: ask("cassino.example.com")))


def crosses(number, address=WEB):
    """A packet of this IP protocol reaches the other side, which answers "protocol unreachable"."""
    with socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP) as hear, socket.socket(socket.AF_INET, socket.SOCK_RAW, number) as say:
        hear.settimeout(0.5)
        for _ in range(4):
            say.sendto(b"\0\0\x08\0" + bytes(24), (address, 0))
            try:
                while True:
                    got = hear.recv(200)[20:]
                    if got[:2] == b"\x03\x02" and got[8 + 9] == number:
                        return True
            except OSError:
                pass
    return False


def phase_firewall():
    a = Api(); a.login()
    check("GRE e o protocolo 253 passam sem regra", crosses(47) and crosses(253))
    apply(a, "regra para GRE", lambda c: rule(c, id="gre", protocol="gre"))
    check("GRE bloqueado, 253 passa", not crosses(47) and crosses(253))
    apply(a, "regra por número de protocolo", lambda c: (drop_rule("gre")(c), rule(c, id="n253", protocol="253")))
    check("253 bloqueado, GRE volta", crosses(47) and not crosses(253))
    apply(a, "sem regra de protocolo", drop_rule("n253"))
    apply(a, "porta 80 bloqueada", lambda c: rule(c, id="p80", protocol="tcp", destination={"ports": ["80"]}))
    check("porta 80 bloqueada, 8443 aberta", not opens(WEB) and opens(WEB, 8443))
    apply(a, "porta liberada", drop_rule("p80"))
    check("porta volta", opens(WEB))
    subprocess.run(["systemd-run", "-q", "--collect", "--unit=serve", sys.executable, os.path.abspath(__file__), "serve"], check=True)
    time.sleep(1)

    def forward(c):
        c["firewall"]["port_forwards"].append({"id": "loja", "interface": "wan1", "protocol": "tcp", "external_port": "8080", "target": "192.168.50.100", "target_port": 8000})
    apply(a, "redirecionamento 8080", forward)
    check("reflexão: o endereço de fora funciona de dentro", opens("10.10.1.4", 8080))
    before = a.call("GET", "/api/config")[1]["revision"]

    def broken(c):
        rule(c, id="quebrada", protocol="tcp", destination={"ports": ["99999"]})
    code, x = a.change(broken)
    check("configuração inválida é recusada com texto", code == 422, (code, x))
    code, x = a.change(lambda c: rule(c, id="semconfirmar", protocol="tcp", destination={"ports": ["80"]}), confirm=False)
    check("alteração sem confirmar vale na hora", code == 200 and not opens(WEB), (code, x))
    check("e volta sozinha em 60 s", until(75, lambda: opens(WEB)))
    check("a revisão não mudou", a.call("GET", "/api/config")[1]["revision"] == before)


def other(what, *args):
    """The same question from a second computer: a namespace of this machine with a card and address of its own."""
    return subprocess.run(["ip", "netns", "exec", "pc2", sys.executable, os.path.abspath(__file__), what, *args],
                          capture_output=True, text=True, timeout=60).stdout.strip()


def phase_devices():
    a = Api(); a.login()
    known = {"id": "caixa", "name": "Caixa 1", "macs": ["02:00:00:00:01:01"]}

    def put(**x):
        def edit(c):
            c["devices"]["known"] = [{**known, **x}]
        return edit
    check("o segundo computador navega", other("see", WEB) != "", other("see", WEB))
    apply(a, "aparelho bloqueado", put(blocked=True))
    check("aparelho bloqueado não sai", until(10, lambda: not other("see", WEB)))
    check("e o outro computador continua navegando", opens(WEB))
    apply(a, "aparelho liberado", put())
    check("aparelho liberado sai", until(10, lambda: other("see", WEB)))
    code, x = a.call("POST", "/api/devices/caixa/pause", {"minutes": 5})
    check("pausa o aparelho", code == 200 and until(10, lambda: not other("see", WEB)), (code, x))
    code, x = a.call("DELETE", "/api/devices/caixa/pause")
    check("tira a pausa", code == 200 and until(10, lambda: other("see", WEB)), (code, x))
    mine = open("/sys/class/net/lan0/address").read().strip()
    code, x = a.change(lambda c: c["devices"]["known"].append({"id": "eu", "name": "Eu", "macs": [mine], "blocked": True}))
    check("não deixa bloquear o próprio aparelho", code == 409, (code, x))

    def limited(c):
        c["packages"] = sorted({*c["packages"], "qos"})
        c["qos"]["links"] = [{"interface": "wan1", "download_kbit": 100000, "upload_kbit": 100000}]
        put(limits={"download_kbit": 4000, "upload_kbit": 4000})(c)
    apply(a, "limite de 4 Mbit/s no aparelho", limited)
    time.sleep(3)
    free, got = speed(), float(other("speed"))
    print(f"MEASURED download com link de 100 Mbit/s: sem limite {free:.1f} Mbit/s, aparelho limitado {got:.1f} Mbit/s")
    check("o limite vale só para o aparelho", 60 < free < 105 and 2 < got < 5, (free, got))
    apply(a, "sem limite", put())


def phase_see(address, port="80"):
    print(opens(address, int(port)))


def phase_speed():
    print(speed())


def speed():
    with socket.create_connection((WEB, 9001), 5) as s:
        n, start = 0, time.time()
        while time.time() - start < 6:
            n += len(s.recv(65536))
        return n * 8 / 6e6


def phase_more():
    a = Api(); a.login()
    code, k = a.call("POST", "/api/vpn/wireguard/keys", {})
    check("gera as chaves da VPN", code == 200, (code, k))
    code2, peer = a.call("POST", "/api/vpn/wireguard/keys", {})

    def vpn(c):
        c["packages"] = sorted({*c["packages"], "wireguard"})
        c["vpn"]["wireguard"] = [{"id": "casa", "private_key": k["private_key"], "address": "10.77.0.1/24", "peers": [
            {"id": "cel", "public_key": peer["public_key"], "address": "10.77.0.2"}]}]
    if code == code2 == 200:
        apply(a, "VPN WireGuard", vpn)
        check("a VPN sobe no firewall ativo", until(20, lambda: "51820" in fw(1, "wg show all listen-port")), fw(1, "wg show; ip -br a; journalctl -u argos -n15 --no-pager"))
        code, x = a.call("GET", "/api/vpn/status")
        check("o painel mostra a VPN", code == 200 and "casa" in json.dumps(x), (code, x))

    def portal(c):
        c["packages"] = sorted({*c["packages"], "portal"})
        c["portal"].update(interfaces=["lan"], method="voucher")
    code, x = a.change(portal)
    check("não deixa pôr o portal na rede que abre o painel", code == 422, (code, x))
    code, b = a.call("POST", "/api/backup", {"passphrase": "frase-de-teste-longa"})
    raw = json.dumps(b)
    check("backup cifrado, sem nada legível", code == 200 and "192.168.50" not in raw and "admin" not in raw, (code, raw[:200]))


def phase_state():
    """Both firewalls: same document, no failed unit, memory."""
    doc = ("python3 -c 'import json, hashlib; d = json.load(open(\"/etc/argos/config.json\")); "
           "print(d[\"revision\"], hashlib.sha256(json.dumps(d[\"config\"], sort_keys=True).encode()).hexdigest())'")
    check("mesma configuração nos dois firewalls", until(40, lambda: fw(1, doc) == fw(2, doc) != ""), (fw(1, doc), fw(2, doc)))
    for n in 1, 2:
        bad = [x for x in fw(n, "systemctl --failed --no-legend --plain").splitlines() if "argos" in x]
        check(f"firewall {n}: nenhum serviço do ARGOS com falha", not bad, bad)
        errors = fw(n, "journalctl -b -p warning --no-pager -o cat -u 'argos*' | sort | uniq -c | sort -rn | head -12")
        print(f"     avisos do firewall {n}:\n" + "".join(f"       {x}\n" for x in errors.splitlines()), end="")
        print(f"MEASURED memória do firewall {n}:", " ".join(fw(n, "free -m | awk 'NR==2 {print \"total\", $2, \"usada\", $3, \"livre\", $7}'").split()))


def phase_stream():
    """One download that has to survive everything. Writes the longest silence to /tmp/gap."""
    s = socket.create_connection((WEB, 9000), 10); s.settimeout(150)
    f, want, last, longest = s.makefile("rb"), 0, time.monotonic(), 0.0
    while True:
        b = f.read(1024)
        if len(b) < 1024 or struct.unpack("!Q", b[:8])[0] != want:
            open("/tmp/gap", "w").write("broken"); return
        want += 1; now = time.monotonic()
        if os.path.exists("/tmp/gap.reset"):
            os.unlink("/tmp/gap.reset"); longest = 0.0
        longest, last = max(longest, now - last), now
        if want % 20 == 0:
            open("/tmp/gap.new", "w").write(f"{longest:.2f} {want}"); os.replace("/tmp/gap.new", "/tmp/gap")


def phase_ghost():
    """A blocked device that is not on the network: the reboot check looks for its MAC in the rules."""
    a = Api(); a.login()
    apply(a, "aparelho bloqueado antes de reiniciar", lambda c: c["devices"]["known"].append(
        {"id": "fantasma", "name": "Fantasma", "macs": ["02:00:00:00:00:99"], "blocked": True}))


def phase_gap(text, limit):
    time.sleep(2)
    a = open("/tmp/gap").read(); time.sleep(2); b = open("/tmp/gap").read()
    print(f"MEASURED {text}: maior silêncio {b.split()[0]} s")
    check(f"{text}: a mesma transferência continua", a != b and b != "broken" and float(b.split()[0]) <= float(limit), (a, b))
    open("/tmp/gap.reset", "w").close()


def phase_role(n, want):
    check(f"firewall {n} fica {want}", until(120, lambda: fw(int(n), "cat /run/argos/ha.state").strip().lower() == want), fw(int(n), "cat /run/argos/ha.state"))


def phase_one_gateway(what, seconds):
    """Who answers for the gateway, all the time, and does the internet open?"""
    rows, end = [], time.time() + float(seconds)
    while time.time() < end:
        out = subprocess.run(["arping", "-I", "lan0", "-c", "2", "-w", "2", "192.168.50.1"], capture_output=True, text=True).stdout
        macs = sorted(set(re.findall(r"\[([0-9A-Fa-f:]{17})\]", out)))
        roles = [fw(n, "cat /run/argos/ha.state").strip() for n in (1, 2)]
        rows.append((len(macs), roles.count("MASTER"), opens(WEB)))
        if len(macs) > 1 or roles.count("MASTER") > 1:
            print("     dois ao mesmo tempo:", time.strftime("%T"), macs, roles)
    # Two in a row: a single look may fall in the middle of a normal change of command.
    twice = [a for a, b in zip(rows, rows[1:]) if min(a[0], b[0]) > 1 or min(a[1], b[1]) > 1]
    print(f"MEASURED {what}: {len(rows)} medidas, dois no comando em {sum(max(r[:2]) > 1 for r in rows)}, sem internet em {sum(not r[2] for r in rows)}")
    check(f"{what}: um só firewall no comando", len(rows) > 10 and not twice, rows)
    check(f"{what}: a internet abre", sum(not r[2] for r in rows) <= 3, rows)


def phase_link(want, wait=40):
    check(f"sai pelo link {want}", until(int(wait), lambda: (opens(OTHER) or opens(WEB)).startswith(want)), (opens(OTHER), opens(WEB)))


def phase_serve():
    s = socket.create_server(("", 8000))
    while True:
        c, who = s.accept()
        c.sendall(f"cliente viu {who[0]}\n".encode()); c.close()


# ---------- second part ----------
MEMORY = "free -m | awk 'NR==2 {print \"total\", $2, \"usada\", $3, \"livre\", $7}'; echo mortes por falta de memória: $(journalctl -k --no-pager | grep -c 'Out of memory')"
PF = """<?xml version="1.0"?><pfsense><version>23.3</version><system><hostname>teste</hostname><domain>exemplo.test</domain><timezone>America/Sao_Paulo</timezone></system>
<interfaces><wan><enable/><if>em0</if><descr>FIBRA</descr><ipaddr>10.10.1.2</ipaddr><subnet>24</subnet><gateway>GA</gateway></wan>
<lan><enable/><if>em1</if><descr>LAN</descr><ipaddr>192.168.50.1</ipaddr><subnet>24</subnet></lan></interfaces>
<gateways><gateway_item><interface>wan</interface><gateway>10.10.1.1</gateway><name>GA</name></gateway_item></gateways>
<aliases><alias><name>Balcao</name><type>host</type><address>192.168.50.101</address></alias></aliases>
<dhcpd><lan><enable/><range><from>192.168.50.120</from><to>192.168.50.130</to></range></lan></dhcpd>
<nat><outbound><mode>automatic</mode></outbound><rule><interface>wan</interface><protocol>tcp</protocol><source><any/></source>
<destination><network>wanip</network><port>8080</port></destination><target>192.168.50.100</target><local-port>8000</local-port><associated-rule-id>nat_1</associated-rule-id><descr>loja</descr></rule></nat>
<filter><rule><type>block</type><interface>lan</interface><ipprotocol>inet</ipprotocol><protocol>tcp</protocol><source><address>Balcao</address></source>
<destination><any/><port>8443</port></destination><descr>sem 8443</descr></rule>
<rule><type>pass</type><interface>lan</interface><ipprotocol>inet</ipprotocol><source><network>lan</network></source><destination><any/></destination><descr>sai</descr></rule>
<rule><type>pass</type><interface>wan</interface><ipprotocol>inet</ipprotocol><protocol>tcp</protocol><source><any/></source><destination><address>192.168.50.100</address><port>8000</port></destination><associated-rule-id>nat_1</associated-rule-id><descr>loja</descr></rule></filter>
<user><name>x</name><password>SEGREDO-INVENTADO</password></user></pfsense>"""


def phase_import():
    a = Api(); a.login()
    subprocess.run(["systemd-run", "-q", "--collect", "--unit=serve", sys.executable, os.path.abspath(__file__), "serve"])
    x = {"file": PF, "devices": {"em0": "wan0", "em1": "lan0"}}
    code, r = a.call("POST", "/api/import/pfsense", {**x, "check": True})
    check("confere o backup do pfSense", code == 200 and not r["errors"], (code, r))
    check("nenhum segredo volta ao navegador", "SEGREDO-INVENTADO" not in json.dumps(r))
    for n in r.get("notes", []):
        print(f"     {n['status']}: {n['section']}: {n['text']}"[:220])
    code, r = a.call("POST", "/api/import/pfsense", {**x, "check": False}, timeout=90)
    check("aplica", code == 200, (code, r))
    code, r = a.call("POST", "/api/config/confirm", {})
    check("confirma", code == 200, (code, r))
    a = Api(); check("a senha do painel continua valendo", a.login()[0] == 200)
    check("a rede sai pela placa escolhida", until(20, lambda: opens(OTHER) == "10.10.1.2"), opens(OTHER))
    check("a regra importada bloqueia só o Balcao", not other("see", OTHER, "8443") and other("see", OTHER) and opens(OTHER, 8443))


PAIR = (PF.replace("<ipaddr>192.168.50.1</ipaddr>", "<ipaddr>192.168.50.2</ipaddr>").replace("</lan></interfaces>", """</lan>
<opt1><enable/><if>em2</if><descr>SYNC</descr><ipaddr>172.31.0.1</ipaddr><subnet>30</subnet></opt1></interfaces>
<virtualip><vip><mode>carp</mode><interface>lan</interface><vhid>7</vhid><uniqid>abc</uniqid><password>SEGREDO-INVENTADO</password>
<subnet>192.168.50.1</subnet><subnet_bits>24</subnet_bits></vip></virtualip>
<hasync><pfsyncinterface>opt1</pfsyncinterface><pfsyncpeerip>172.31.0.2</pfsyncpeerip><password>SEGREDO-INVENTADO</password></hasync>"""))


def phase_solo():
    """An office with one firewall: nothing asks for the other one."""
    a = Api(); a.login()
    st = a.call("GET", "/api/status")[1]
    check("sozinho: sem alerta do outro firewall", not [w for w in st["warnings"] if "firewall" in w] and st["ha_role"] == "standalone" and not st.get("peer"), st)
    check("sozinho: a internet sai", until(20, lambda: opens(OTHER) == "10.10.1.2"), opens(OTHER))
    bad = [e for e in a.call("GET", "/api/logs/events?limit=200")[1] if "firewall" in str(e.get("message", "")).lower() and e["level"] != "info"]
    check("sozinho: nenhum aviso sobre o outro firewall", not bad, bad)
    code, r = a.call("GET", "/api/ha/token")
    check("sozinho: não gera código de par, e diz por quê", code in (409, 422) and "Traceback" not in str(r), (code, r))


def phase_extra():
    """A second inside network with a fixed address, so there is more than the LAN to share later."""
    apply(Api().signed(), "uma rede extra", lambda c: c["interfaces"].append({"id": "extra", "device": "lan0.30", "role": "opt", "vlan_parent": "lan0",
          "vlan_id": 30, "mode": "static", "addresses": {"a": ["10.30.0.1/24"]}}))


def phase_leave():
    """Both on: leaving the pair would give two firewalls the same addresses."""
    code, r = Api().signed().change(lambda c: c["ha"].update(enabled=False, virtual_ips=[]))
    check("com o segundo no ar, o servidor recusa ficar sozinho e diz o que fazer", code == 422 and "Desligue-o" in str(r), (code, r))


def phase_alone():
    a = Api().signed()
    st = a.call("GET", "/api/status")[1]
    check("sozinho de novo, sem alerta de par", st["ha_role"] == "standalone" and not [w for w in st["warnings"] if "firewall" in str(w)], st)
    check("a internet sai", until(20, lambda: opens(OTHER).startswith("10.10.1.")), opens(OTHER))


def phase_protocols():
    """The rules made on the screen."""
    check("feito na tela: GRE e o protocolo 253 não passam", not crosses(47) and not crosses(253))
    check("feito na tela: o serviço pronto fecha a porta 80 e deixa a 8443", not opens(WEB) and opens(WEB, 8443))


def phase_import_pair():
    """Into a pair that is already working: it has to stay a pair, with its own secret."""
    a = Api(); a.login()
    x = {"file": PAIR, "devices": {"em0": "wan0", "em1": "lan0", "em2": "sync0"}, "peer": {"lan": "192.168.50.3/24", "wan": "10.10.1.3/24"}}
    code, r = a.call("POST", "/api/import/pfsense", {**x, "check": True})
    check("dupla: confere o backup do pfSense", code == 200 and not r["errors"], (code, r.get("errors", r)))
    check("dupla: nenhum segredo volta ao navegador", "SEGREDO-INVENTADO" not in json.dumps(r))
    code, r = a.call("POST", "/api/import/pfsense", {**x, "check": False}, timeout=90)
    check("dupla: aplica", code == 200, (code, r))
    code, r = a.call("POST", "/api/config/confirm", {})
    check("dupla: confirma", code == 200, (code, r))
    a = Api(); check("dupla: a senha do painel continua valendo", a.login()[0] == 200)
    check("dupla: os dois se sincronizam de novo", until(60, lambda: (a.call("GET", "/api/status")[1].get("peer") or {}).get("in_sync")),
          a.call("GET", "/api/status")[1].get("peer"))
    check("dupla: a rede sai pela placa escolhida", until(20, lambda: opens(OTHER) == "10.10.1.2"), opens(OTHER))


def phase_daily_copy():
    a = Api(); a.login()
    phrase = "frase-da-copia-diaria"
    apply(a, "senha da cópia diária", lambda c: c["services"].update(auto_backup_passphrase=phrase))
    copies = until(150, lambda: a.call("GET", "/api/services/backups")[1])
    check("a cópia diária aparece", copies, copies)
    want = a.call("GET", "/api/config")[1]["config"]
    file = json.dumps(a.call("GET", f"/api/services/backups/{copies[0]['name']}")[1])
    apply(a, "alteração depois da cópia", lambda c: c["system"].update(site_name="Depois da copia"))
    code, x = a.call("POST", "/api/backup/restore", {"file": file, "passphrase": phrase}, timeout=90)
    check("restaura a cópia diária", code == 200, (code, x))
    a.call("POST", "/api/config/confirm", {})
    a = Api(); a.login()
    check("volta como estava na cópia", a.call("GET", "/api/config")[1]["config"] == want)


def phase_locked():
    a = Api(); a.login()
    apply(a, "DNS do provedor de teste", lambda c: c["dns"].update(upstream_mode="forward", upstreams=["10.10.1.1"], dnssec=False))
    check("modo restrito: site do governo abre, IP direto não", until(20, lambda: ask("www.gov.br") == [WEB]) and opens(WEB) and not opens(OTHER))


def phase_pause():
    a = Api(); a.login()
    code, x = a.call("POST", "/api/dns/pause", {"minutes": 30})
    check("pausa o filtro", code == 200, (code, x))
    check("pausa: IP direto abre no modo restrito", until(8, lambda: opens(OTHER)))
    check("pausa: o painel mostra até quando", until(8, lambda: a.call("GET", "/api/status")[1].get("dns_paused_until")))


def phase_pause_held(text):
    check(f"{text}: a pausa continua", until(10, lambda: opens(OTHER)))
    a = Api(); a.login()
    check(f"{text}: o painel mostra a pausa", until(8, lambda: a.call("GET", "/api/status")[1].get("dns_paused_until")))
    code, x = a.call("DELETE", "/api/dns/pause")
    check("retoma o filtro", code == 200, (code, x))
    check("retomado: IP direto volta a ser recusado", until(8, lambda: not opens(OTHER)))


def phase_names():
    """A group of host names, resolved by ARGOS's own DNS, the same on both firewalls."""
    a = Api(); a.login()

    def group(c):
        c["firewall"]["aliases"].append({"id": "nomes", "description": "Nomes", "kind": "host", "values": ["loja.gov.br"]})
        rule(c, id="pornome", protocol="tcp", destination={"address_aliases": ["nomes"], "ports": ["8443"]})
    apply(a, "grupo por nome de host", group)
    check("grupo por nome: bloqueia só o endereço do nome", until(40, lambda: not opens(WEB, 8443)) and opens(OTHER, 8443))
    for n in (1, 2):
        check(f"firewall {n} tem o endereço do nome", until(40, lambda: WEB in fw(n, "nft list set inet argos alias_nomes")), fw(n, "nft list set inet argos alias_nomes"))
        check(f"firewall {n} tem o que os dois resolveram", until(15, lambda: "loja.gov.br" in fw(n, f"cat /var/lib/argos/shared/hosts-{'ab'[2 - n]}.json")))

    def undo(c):
        drop_rule("pornome")(c)
        c["firewall"]["aliases"] = [x for x in c["firewall"]["aliases"] if x["id"] != "nomes"]
    apply(a, "sem o grupo por nome", undo)


def phase_still_locked(text):
    """No new question to the DNS: a browser keeps the address it has."""
    check(f"{text}: o site já aberto continua, sem perguntar de novo", until(8, lambda: opens(WEB)))
    check(f"{text}: IP direto continua recusado", not opens(OTHER))


def phase_restore():
    a = Api(); a.login()
    apply(a, "um aparelho antes do backup", lambda c: c["devices"]["known"].append({"id": "antes", "name": "Antes", "macs": ["02:00:00:00:00:77"]}))
    want, phrase = a.call("GET", "/api/config")[1]["config"], "frase-de-teste-longa"
    file = json.dumps(a.call("POST", "/api/backup", {"passphrase": phrase})[1])
    apply(a, "alteração depois do backup", lambda c: c["devices"].update(known=[]))
    broken = json.loads(file); broken["data"] = "AAAA" + broken["data"][4:]
    for text, f, word in (("com senha errada", file, "frase-errada-longa"), ("adulterado", json.dumps(broken), phrase)):
        code, x = a.call("POST", "/api/backup/restore", {"file": f, "passphrase": word})
        check(f"backup {text} é recusado", code == 422, (code, x))
    code, x = a.call("POST", "/api/backup/restore", {"file": file, "passphrase": phrase}, timeout=90)
    check("restaura o backup", code == 200, (code, x))
    a.call("POST", "/api/config/confirm", {})
    a = Api(); a.login()
    check("volta idêntico", a.call("GET", "/api/config")[1]["config"] == want)


def phase_hostile():
    a = Api(); a.login()
    for text, edit in (
            ("nome de placa com comando", lambda c: c["interfaces"][0].update(device="wan0; id")),
            ("domínio com quebra de linha", lambda c: policy(c)["blocked_domains"].append("a.com\nserver:")),
            ("endereço com regra dentro", lambda c: rule(c, id="mal", source={"addresses": ["1.1.1.1 } accept"]})),
            ("identificador com caminho", lambda c: rule(c, id="../../etc")),
            ("campo que não existe", lambda c: c.update(xyz=1))):
        code, x = a.change(edit)
        check(f"recusa {text}", code == 422, (code, x))
    code, x = a.change(lambda c: c["devices"]["known"].append({"id": "nome", "name": "<img src=x onerror=alert(1)> $(id) %s", "macs": ["02:00:00:00:00:66"]}))
    check("nome livre estranho é só texto", code == 200 and fw(1, "nft list ruleset | grep -c onerror").strip() == "0", (code, x))
    for path in ("/../../etc/passwd", "/%2e%2e/%2e%2e/etc/argos/config.json", "/js/..%2f..%2f..%2fetc/passwd"):
        code, x = a.call("GET", path)
        check(f"não entrega {path}", "root:" not in str(x) and "secret" not in str(x), (code, x))
    wrong = [Api().call("POST", "/api/login", {"username": "admin", "password": f"errada-{i}"})[0] for i in range(12)]
    check("muitas senhas erradas: passa a recusar por um tempo", 429 in wrong, wrong)


def phase_broken(what):
    """Traffic and the panel while something of the firewall is not right."""
    until(15, lambda: opens(WEB))
    bad = 0
    for _ in range(20):                              # asks again who has the gateway: two firewalls answering fail some, not all
        subprocess.run(["ip", "neigh", "flush", "dev", "lan0"]); bad += not opens(WEB)
    check(f"{what}: a rede continua saindo", not bad, f"{bad} de 20 conexões falharam")
    check(f"{what}: o painel responde", until(8, lambda: Api().call("GET", "/api/session")[0] == 200))


def phase_full():
    a = Api(); r = a.login()
    check("disco cheio: entra no painel", r[0] == 200, r)
    before = a.call("GET", "/api/config")[1]
    code, x = a.change(lambda c: rule(c, id="semdisco", protocol="tcp", destination={"ports": ["81"]}))
    print("     salvar com o disco cheio:", code, str(x)[:300])
    now = a.call("GET", "/api/config")
    check("disco cheio: a configuração continua inteira", now[0] == 200 and (code == 200 or now[1] == before), (code, x, now[0]))
    check("disco cheio: o nome ainda resolve", ask("www.gov.br") == [WEB])


def phase_after(what):
    a = Api(); a.login()
    apply(a, f"{what}: volta a salvar", lambda c: c["system"].update(site_name=f"Depois {what}"[:40]))
    check(f"{what}: o nome resolve", until(30, lambda: ask("www.gov.br") == [WEB]), ask("www.gov.br"))


def phase_events(word):
    a = Api(); a.login()
    x = until(20, lambda: [e for e in json.dumps(a.call("GET", "/api/logs/events")[1], ensure_ascii=False).split("}") if word.lower() in e.lower()])
    check(f"o painel registra: {word}", x)
    print("    ", (x or [""])[0][:220])


def phase_memory():
    for k in 1, 2:
        print(f"MEASURED memória do firewall {k}:", " ".join(fw(k, MEMORY).split()))


def phase_biglist():
    a = Api(); a.login()

    def big(c):
        c["dns"]["blocklists"] = [{"id": "grande", "name": "Grande", "url": "http://203.0.113.82/big.txt"}]
        policy(c).update(default_action="allow", blocklists=["grande"])
    t = time.time()
    apply(a, "lista de 200 mil sites", big)
    a.call("POST", "/api/dns/lists/update", {}, timeout=60)
    check("a lista entra", until(150, lambda: not ask("host199999.blocked691.example")), a.call("GET", "/api/dns/lists"))
    print(f"MEASURED lista de 200 mil sites em vigor em {time.time() - t:.0f} s")
    check("e o resto abre", ask("loja.example.com") == [WEB])
    phase_memory()


def phase_flood(n):
    """n connections open at once, as the firewall counts them, and what the rest of the network feels."""
    n = int(n)
    subprocess.run(["ip", "addr", "add", "192.168.50.102/24", "dev", "lan0"])
    socks = []
    for host in ("192.168.50.100", "192.168.50.102"):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind((host, 0)); socks.append(s)
    start = time.time()
    for i in range(n):
        try:
            socks[i & 1].sendto(b"x", (WEB, 1024 + (i >> 1) % 60000))
        except OSError:                              # the refusal of an earlier one
            pass
        if i % 200 == 0:
            time.sleep(0.004)
    took = time.time() - start
    count = fw(1, "cat /proc/sys/net/netfilter/nf_conntrack_count /proc/sys/net/netfilter/nf_conntrack_max").split()
    print(f"MEASURED {n} conexões pedidas em {took:.1f} s, na tabela {' de '.join(count)}")
    t = time.time(); ok = opens(OTHER); t = time.time() - t
    print(f"MEASURED abrir uma conexão nova durante a carga: {t * 1000:.0f} ms")
    check("todas cabem na tabela", int(count[0]) > n * 0.9, count)
    check("durante a carga a rede navega e o DNS responde", ok and ask("www.gov.br"), (ok, count))
    check("e o painel responde", Api().login()[0] == 200)
    phase_memory()


# ---------- a person who does it wrong ----------
MARK = "/root/antes.json"
WHY = """timedatectl; ls -la /usr/share/dns/root.key /var/lib/argos; cat /run/argos/ha.state; ip -br addr; ip route; systemctl --no-pager --failed; systemctl --no-pager status argos-unbound argos | head -40
journalctl --namespace="*" -b --no-pager -u argos-unbound -o short-precise | tail -40; journalctl --namespace="*" -b --no-pager -u argos -o short-precise | tail -60
unbound-checkconf /etc/argos/rendered/unbound.conf; find /etc/argos /var/lib/argos /var/lib/unbound /etc/unbound -size 0 -type f | head -30; dig +time=2 +tries=1 @127.0.0.1 www.gov.br | head -20; date"""


def settled():
    """Signed in, with the document of now; None while the panel does not answer or a change waits."""
    a = Api()
    if a.call("POST", "/api/login", {"username": "admin", "password": PASSWORD})[0] != 200:
        return None
    code, d = a.call("GET", "/api/config")
    return (a, d) if code == 200 and not d.get("pending") else None


def phase_cut(kind):
    """Starts something that must not be interrupted, and leaves. The power goes right after."""
    a = Api().signed(); d = a.call("GET", "/api/config")[1]
    before = d["config"]
    after = json.loads(json.dumps(before)); after["system"]["site_name"] = f"Corte {int(time.time())}"
    if kind == "restaurar":
        file = json.dumps(a.call("POST", "/api/backup", {"passphrase": "frase-de-teste-longa"})[1])
        a.change(lambda c: c["system"].update(site_name="Depois do backup"))
        after, before = before, a.call("GET", "/api/config")[1]["config"]
    json.dump([before, after], open(MARK, "w"))
    print(f"     {kind}: começa", flush=True)
    if kind == "importar":
        r = a.call("POST", "/api/import/pfsense", {"file": PAIR, "devices": {"em0": "wan0", "em1": "lan0", "em2": "sync0"},
                   "peer": {"lan": "192.168.50.3/24", "wan": "10.10.1.3/24"}, "check": False}, timeout=90)
    elif kind == "restaurar":
        r = a.call("POST", "/api/backup/restore", {"file": file, "passphrase": "frase-de-teste-longa"}, timeout=90)
    else:
        r = a.call("POST", "/api/config/apply", {"config": after, "base_revision": d["revision"], "comment": "corte"}, timeout=90)
    if kind == "confirmar" and r[0] == 200:
        a.call("POST", "/api/config/confirm", {})


def phase_sane(what, exact="1", pair="1"):
    """After the accident nobody typed anything: whole configuration, old or new, the internet and the names work."""
    t = time.time(); got = until(200, settled)
    if not check(f"{what}: o painel volta e não há nada pela metade", got):
        return
    print(f"MEASURED {what}: painel de volta em {time.time() - t:.0f} s")
    now = got[1]["config"]
    if exact == "1":
        before, after = json.load(open(MARK))
        check(f"{what}: a configuração é a de antes ou a nova, inteira", now in (before, after), now["system"]["site_name"])
        print("     ficou a", "nova" if now == after else "de antes")
    check(f"{what}: a internet sai", until(60, lambda: opens(WEB)))
    if not check(f"{what}: os nomes resolvem", until(60, lambda: ask("www.gov.br") == [WEB]), ask("www.gov.br")):
        for k in (2, 3):                             # what each one looks like before anybody repairs it
            print(f"  --- firewall {k - 1}\n" + subprocess.run([*SSH, f"root@192.168.50.{k}", WHY], capture_output=True, text=True).stdout, flush=True)
        t = time.time(); print("     os nomes voltam sozinhos:", until(240, lambda: ask("www.gov.br") == [WEB]), f"{time.time() - t:.0f} s")
    check(f"{what}: a pessoa consegue salvar de novo", until(60, lambda: got[0].change(lambda c: c["system"].update(site_name="Teste"))[0] == 200))
    panels = [f"https://192.168.50.{k}:8443" for k in (2, 3)]
    check(f"{what}: o painel responde nos dois firewalls", until(60, lambda: all(Api(p).call("GET", "/api/session")[0] == 200 for p in panels)),
          [Api(p).call("GET", "/api/session")[0] for p in panels])
    if pair != "1":                                  # different versions: the pair holds the copies on purpose
        return
    peer = lambda: got[0].call("GET", "/api/status")[1].get("peer") or {}
    check(f"{what}: os dois se conversam e ficam com a mesma configuração", until(120, lambda: peer().get("in_sync")), peer())


def phase_update(version):
    """The button of the panel, as the person presses it."""
    a = Api().signed(); a.call("POST", "/api/update/check", {}, timeout=60); r = []; t = time.time()

    def press():
        r[:] = a.call("POST", "/api/update/install", {}, timeout=60)
        return r[0] != 409                           # refused while the pair has not met again after the power came back
    until(180, press); print(f"     botão aceito ou recusado em {time.time() - t:.0f} s: {r}")
    check(f"o painel aceita atualizar para a {version}", r[0] in (200, 202, 204), r)


def phase_lockout():
    """Rules and choices that would close the door of the panel."""
    a = Api().signed(); d = a.call("GET", "/api/config")[1]; json.dump([d["config"], d["config"]], open(MARK, "w"))
    code, x = a.change(lambda c: (c["firewall"].update(rules=[]), rule(c, id="tudo", action="drop"), rule(c, id="entra", action="drop", direction="input")))
    check("apagar todas as regras e bloquear tudo da rede: aplica", code == 200, (code, x))
    check("  e o painel continua abrindo", until(10, settled) and not opens(OTHER))
    a = Api().signed(); a.change(lambda c: c.update(firewall=d["config"]["firewall"])); check("  e dá para desfazer pelo painel", until(20, lambda: opens(OTHER) or opens(WEB)))
    for text, edit in (("painel só pela internet", lambda c: c["system"].update(web_interfaces=["wan1"])),
                       ("placa da rede desligada", lambda c: next(i for i in c["interfaces"] if i["role"] == "lan").update(enabled=False)),
                       ("IP da rede trocado por outro", lambda c: [i.update(addresses={"a": ["10.77.0.2/24"], "b": ["10.77.0.3/24"]}) for i in c["interfaces"] if i["role"] == "lan"]),
                       ("porta do painel trocada", lambda c: c["system"].update(web_port=9443))):
        a = Api().signed(); t = time.time(); code, x = a.change(edit, confirm=False)
        if code in (0, 200):                         # 0: the network went before the answer
            time.sleep(3); back = until(330, settled)
            check(f"{text}: sem confirmação, volta sozinho", back and back[1]["config"] == d["config"], (code, x))
            print(f"MEASURED {text}: painel de volta em {time.time() - t:.0f} s")
        else:
            check(f"{text}: é recusado com explicação", code == 422 and "Traceback" not in str(x), (code, x))
            print("     ", str(x)[:260])
    check("depois de tudo, a rede sai", until(60, lambda: opens(WEB)))


def phase_waiting(kind, seconds="100"):
    """The LAN address of the pair changes and nobody confirms yet. The computers of the office are still on the old network: who answers for their gateway?"""
    subprocess.run("ip addr replace 10.77.0.50/24 dev lan0", shell=True)
    new = {"mesma faixa": {"a": ["192.168.50.12/24"], "b": ["192.168.50.13/24"]}}.get(kind, {"a": ["10.77.0.2/24"], "b": ["10.77.0.3/24"]})
    first = [new["a"][0].split("/")[0], "192.168.50.2"]

    def edit(c):
        lan = next(i for i in c["interfaces"] if i["role"] == "lan"); lan["addresses"] = new
        if kind == "outra faixa com o IP virtual":
            for v in c["ha"]["virtual_ips"]:
                if v["interface"] == lan["id"]:
                    v["address"] = "10.77.0.1/24"
            c["dhcp"] = []

    def role(addresses):
        for a in addresses:
            r = subprocess.run([*SSH, f"root@{a}", "cat /run/argos/ha.state"], capture_output=True, text=True)
            if r.returncode == 0:
                return r.stdout.strip()
        return "?"
    a = Api("https://192.168.50.2:8443").signed(); before = a.call("GET", "/api/config")[1]
    open("/tmp/gap.reset", "w").close(); time.sleep(2)
    t = time.time(); code, x = a.change(edit, confirm=False)
    print(f"     {kind}: aplicar respondeu {code} em {time.time() - t:.0f} s: {str(x)[:200]}")
    if not check(f"{kind}: a troca é aceita e fica em teste", code in (0, 200), x):
        return
    rows, t = [], time.time()
    while time.time() - t < float(seconds):
        out = subprocess.run(["arping", "-I", "lan0", "-c", "2", "-w", "2", "192.168.50.1"], capture_output=True, text=True).stdout
        rows.append((round(time.time() - t), sorted(set(re.findall(r"\[([0-9A-Fa-f:]{17})\]", out))), role(first), role(["192.168.50.3"]), bool(opens(WEB)), ask("www.gov.br") == [WEB]))
    last = None
    for r in rows:
        if r[1:] != last:
            print(f"     {r[0]:3} s: respondem pelo gateway {len(r[1])} {r[1]}; firewall 1 {r[2]}, firewall 2 {r[3]}; internet {'sim' if r[4] else 'NÃO'}, nomes {'sim' if r[5] else 'NÃO'}")
        last = r[1:]
    n = len(rows); print(f"MEASURED {kind}: {n} medidas em {seconds} s; IP duplicado em {sum(len(r[1]) > 1 for r in rows)}, sem gateway em {sum(not r[1] for r in rows)}, "
                         f"os dois no comando em {sum(r[2].upper() == r[3].upper() == 'MASTER' for r in rows)}, sem internet em {sum(not r[4] for r in rows)}, sem nomes em {sum(not r[5] for r in rows)}")
    print(f"MEASURED {kind}: transferência em andamento:", open("/tmp/gap").read())
    check(f"{kind}: um só firewall responde pelo gateway durante a espera", not any(len(r[1]) > 1 for r in rows[3:]))
    check(f"{kind}: um só firewall no comando durante a espera", not any(r[2].upper() == r[3].upper() == "MASTER" for r in rows[3:]))
    alone = kind == "outra faixa com o IP virtual"
    if not alone:                                    # with another virtual address the old gateway is gone: the computers need a new address, and the panel says so before
        check(f"{kind}: a internet dos computadores não para", sum(not r[4] for r in rows) <= 2)
    for address in [] if alone else first:           # the person gives up: the button of the panel; in the last case nobody does anything
        b = Api(f"https://{address}:8443")
        if b.call("GET", "/api/session", timeout=5)[0]:
            b.signed(); print("     desfazer:", b.call("POST", "/api/config/rollback", {}, timeout=60)[0]); break
    check(f"{kind}: {'sem confirmar, volta sozinha' if alone else 'desfeito'}, a configuração é a de antes", until(330, lambda: Api("https://192.168.50.2:8443").signed().call("GET", "/api/config")[1] == before))
    phase_role(1, "master"); phase_role(2, "backup"); check(f"{kind}: a internet sai", until(30, lambda: opens(WEB)))


def phase_both():
    """Two people, one on each firewall, at the same moment, ten times."""
    fine = 0
    for n in range(10):
        two = [Api(f"https://192.168.50.{k}:8443").signed() for k in (2, 3)]
        got = [None, None]

        def press(k):
            got[k] = two[k].change(lambda c: c["system"].update(site_name=f"Pessoa {k + 1} vez {n}"))
        ts = [threading.Thread(target=press, args=(k,)) for k in (0, 1)]
        [t.start() for t in ts]; [t.join() for t in ts]
        fine += any(r[0] == 200 for r in got) and all(r[0] in (200, 403, 409, 422, 503) for r in got)
        if n == 0 or fine <= n:
            print("     respostas:", [(r[0], str(r[1])[:160]) for r in got])
    check("os dois firewalls mexidos ao mesmo tempo, 10 vezes: um vale e o outro é avisado", fine == 10, fine)


def phase_wrong_files():
    """What people pick by mistake in the import and restore screens."""
    a = Api().signed(); before = a.call("GET", "/api/config")[1]
    for text, f in (("vazio", ""), ("foto", "\x89PNG\r\n" + "\0" * 3000), ("planilha", "nome;ip\na;1.1.1.1"), ("XML cortado", PF[:700]), ("outro XML", "<html><body/></html>"), ("JSON de outra coisa", '{"a": [1, 2]}')):
        for path, body in (("import/pfsense", {"file": f, "devices": {}, "check": True}), ("backup/restore", {"file": f, "passphrase": "frase-de-teste-longa"})):
            code, x = a.call("POST", "/api/" + path, body)
            errors = x.get("errors") if isinstance(x, dict) else None
            check(f"arquivo errado ({text}) em {path}: recusado com explicação", (code in (400, 409, 422) or code == 200 and errors) and "Traceback" not in str(x), (code, x))
    check("e nada mudou", a.call("GET", "/api/config")[1] == before)


PARTS = r"""free -m | awk 'NR==2 {print "total", $2, "usada", $3, "livre", $7}'
for u in $(systemctl list-units --type=service --state=running --no-legend --plain 'argos*' unbound 'dnsmasq*' suricata | cut -d' ' -f1); do
  p=$(systemctl show -P MainPID $u); [ "$p" -gt 0 ] && awk -v u=${u%.service} '/VmHWM/ {h=int($2/1024)} /VmRSS/ {r=int($2/1024)} END {printf "%s %d (pico %d)  ", u, r, h}' /proc/$p/status; done
echo; journalctl -k --no-pager | grep -o 'Out of memory: Killed process [0-9]* ([^)]*)' | tail -5"""


WATCH = """import subprocess, time
with open("/var/tmp/memory.log", "w", buffering=1) as log:
    while True:
        free = next(int(l.split()[1]) // 1024 for l in open("/proc/meminfo") if l.startswith("MemAvailable"))
        top = [l.split(None, 1) for l in subprocess.run(["ps", "-eo", "rss,comm", "--sort=-rss", "--no-headers"], capture_output=True, text=True).stdout.splitlines()[:3]]
        print(time.strftime("%T"), "livre", free, *(f"{name} {int(kb) // 1024}" for kb, name in top), file=log)
        time.sleep(3)
"""


class Names:
    """One name a tenth of a second, always a new one, as an office at work: how many got no answer in 2 s."""
    def __enter__(self):
        self.sent = self.lost = 0; self.worst = 0.0; self.on = True
        self.t = [threading.Thread(target=self.run, args=(k,)) for k in range(4)]
        [t.start() for t in self.t]
        return self

    def run(self, k):
        n = 0
        while self.on:
            n += 1; name = f"n{k}x{n}t{int(time.time())}.example.com"; t = time.time()
            q = os.urandom(2) + struct.pack(">5H", 256, 1, 0, 0, 0) + b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0\0\1\0\1"
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.settimeout(2)
                try:
                    s.sendto(q, ("192.168.50.1", 53)); s.recv(512)
                except OSError:
                    self.lost += 1
            self.sent += 1; self.worst = max(self.worst, time.time() - t); time.sleep(max(0, 0.4 - (time.time() - t)))

    def __exit__(self, *x):
        self.on = False; [t.join() for t in self.t]


def phase_small():
    """What each part costs, and what an office feels meanwhile."""
    def ssh(command):
        return subprocess.run([*SSH, "root@192.168.50.1", command], capture_output=True, text=True, timeout=120).stdout.strip()
    until(150, lambda: Api().call("GET", "/api/session", timeout=3)[0] == 200)
    a = Api(); a.login()

    def step(text, act):
        t = time.time()
        with Names() as n:
            good = act()
            time.sleep(10)
        check(text, good)
        print(f"MEASURED {text}: {time.time() - t:.0f} s, nomes sem resposta {n.lost} de {n.sent}, a mais lenta {n.worst:.1f} s\n  " + ssh(PARTS).replace("\n", "\n  "), flush=True)

    def listed(name, n, done=None):
        def edit(c):
            c["dns"]["blocklists"] = [{"id": "grande", "name": "Grande", "url": f"http://203.0.113.82:8088/{name}.txt"}]
            c["dns"].update(upstream_mode="forward", upstreams=["10.10.1.1"], dnssec=False); policy(c).update(default_action="allow", blocklists=["grande"])
        def act():
            r = a.change(edit); a.call("POST", "/api/dns/lists/update", {}, timeout=60)
            return r[0] == 200 and until(240, done or (lambda: not ask(f"host{n - 1:07d}.blocked{(n - 1) % 977}.example") and bool(ask(f"livre{time.time():.0f}.example.com")))) and bool(ask(f"livre{time.time():.0f}.example.com"))
        return act

    def ids():
        def edit(c):
            c["packages"] = sorted({*c["packages"], "ids"}); c["ids"] = {"mode": "block", "rule_urls": ["https://rules.emergingthreats.net/open/suricata-8.0.0/emerging.rules.tar.gz"]}
        r = a.change(edit)
        if r[0] != 200:
            print(r); return False
        def on():
            x = a.call("GET", "/api/ids/status")[1]
            return isinstance(x, dict) and x.get("state") == "on" and x.get("rules", 0) > 20000
        good = until(300, on); print("    ", str(a.call("GET", "/api/ids/status")[1])[:300])
        return good
    disk = lambda: ssh("timeout 40 sh -c 'while :; do dd if=/dev/zero of=/var/tmp/enche bs=1M count=600 conv=fsync 2>/dev/null; done'; rm -f /var/tmp/enche") is not None
    left = lambda: "não cabem na memória" in str(a.call("GET", "/api/status")[1])
    mb = int(ssh("free -m | awk 'NR==2 {print $2}'"))
    step("recém-instalado", lambda: time.sleep(20) or True)
    step("disco ocupado por 40 s", disk)
    # The machine may stop answering: it writes down who grew, for the reading afterwards.
    ssh("echo " + base64.b64encode(WATCH.encode()).decode() + " | base64 -d >/var/tmp/watch.py; systemd-run -q --unit=watch-memory -p OOMScoreAdjust=-900 python3 /var/tmp/watch.py")
    step("lista de 200 mil sites" + " fica de fora, com aviso" * (mb < 900), listed("big", 200000, left if mb < 900 else None))
    step("disco ocupado, com 200 mil sites", disk)
    if mb > 1800:
        step("detecção de intrusão com as regras reais", ids)
        step("tudo ligado e a lista baixada de novo", listed("big", 200000))
        step("tudo ligado e disco ocupado", disk)
    else:
        code, said = a.call("POST", "/api/packages/ids/install", {})
        check("detecção de intrusão recusada por falta de memória", code == 409 and "2 GB" in str(said), said)
    big = listed("huge", 1000000, left)
    step("lista de 1 milhão de sites fica de fora, com aviso", big)
    check("nenhum programa encerrado por falta de memória", not ssh("journalctl -k -b --no-pager | grep -i 'out of memory'"), ssh("journalctl -k -b --no-pager | grep -i 'out of memory' | tail -3"))
    ssh("systemctl stop watch-memory")
    print(ssh("awk 'NR % 2' /var/tmp/memory.log | tail -250"))


def phase_diag(what, *args):
    import diagnosis_client
    getattr(diagnosis_client, what)(*args)


globals()["phase_" + sys.argv[1]](*sys.argv[2:])
sys.exit(bool(failed))
