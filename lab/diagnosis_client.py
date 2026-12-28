"""The self-diagnosis against the real firewall: what it says is compared with what really passes. Loaded by all_client.py (`diag WHAT`)."""
import json, random, subprocess, threading, time
from concurrent import futures
import __main__ as m
from __main__ import OTHER, WEB, Api, apply, ask, check, opens, policy, until

ALONE = not m.Api().signed().call("GET", "/api/config")[1]["config"]["ha"]["enabled"]


def fw(command, n=1):
    r = subprocess.run([*m.SSH, f"root@192.168.50.{1 if ALONE else n + 1}", command], capture_output=True, text=True, timeout=110)
    return r.stdout + r.stderr


def sh(command):
    return subprocess.run(command, shell=True, capture_output=True, text=True, timeout=60)


def items(a, run=True):
    d = (a.call("POST", "/api/diagnosis/run", {}, timeout=90) if run else a.call("GET", "/api/diagnosis"))[1]
    return {i["id"]: i for i in d["items"]} if isinstance(d, dict) and "items" in d else {"?": {"kind": "?", "level": "error", "title": str(d), "symptoms": []}}


def kinds(found):
    return {f["kind"]: f for f in found.values()}


def why(a, target, port=None, device="192.168.50.100"):
    r = a.call("POST", "/api/diagnosis/why", {"device": device, "target": target, "port": port}, timeout=60)[1]
    return r if isinstance(r, dict) else {"title": str(r), "steps": []}


def short(found):
    return {k: f.get("title") for k, f in found.items()}


def start():
    """The office of the tests, free to browse, and nothing to complain about."""
    a = Api().signed()

    def edit(c):
        c["dns"].update(upstream_mode="forward", upstreams=["10.10.1.1"], dnssec=False, blocklists=[])
        policy(c).update(default_action="allow", blocklists=[], blocked_services=[])
    apply(a, "escritório de teste", edit)
    check("a internet de teste abre", until(40, lambda: opens(OTHER) and ask("loja.example.com")))
    found = {}

    def calm():
        nonlocal found
        found = items(a)
        return not [f for f in found.values() if f["level"] == "error"]
    check("recém-instalado: nenhum problema grave inventado", until(60, calm), short(found))
    print("INFO encontrado no recém-instalado:", json.dumps(short(found), ensure_ascii=False))
    times = []
    for _ in range(5):
        t = time.time(); items(a); times.append(time.time() - t)
    print(f"MEASURED uma conferência completa pedida na tela: de {min(times):.1f} a {max(times):.1f} s")
    check("a conferência completa leva menos de 30 s", max(times) < 30, times)


def truth():
    """Random rule sets, really applied. For each destination: what the diagnosis answers and what a connection does."""
    a, rng, bad, n, seen = Api().signed(), random.Random(20261227), [], 0, {True: 0, False: 0}
    before = a.call("GET", "/api/config")[1]["config"]["firewall"]["rules"]
    nets = ["203.0.113.80/32", "203.0.113.81/32", "203.0.113.0/24", "203.0.113.80/31", "10.0.0.0/8"]
    ports = ["80", "443", "8443", "9000", "80-443", "8000-9000", "1-65535"]
    dead = tested = 0
    for turn in range(16):
        rules = []
        for k in range(rng.randrange(2, 7)):
            dst = {"addresses": rng.sample(nets, rng.randrange(0, 3)), "ports": rng.sample(ports, rng.randrange(0, 3)), "invert": False}
            dst["invert"] = bool(dst["addresses"]) and rng.random() < .25
            src = {"addresses": [rng.choice(["192.168.50.100", "192.168.50.101", "192.168.50.0/25"])] if rng.random() < .4 else [], "invert": False}
            rules.append({"id": f"t{turn}_{k}", "action": rng.choice(["allow", "drop", "reject"]), "interfaces": ["lan"], "source": src, "destination": dst, "enabled": rng.random() < .9,
                          "protocol": rng.choice(["tcp", "tcp_udp"]) if dst["ports"] else rng.choice(["any", "tcp", "tcp", "udp"])})
        code, r = a.change(lambda c: c["firewall"].update(rules=rules))
        if code != 200:
            print("INFO conjunto recusado:", str(r)[:200]); continue
        tested += 1
        unreached = {i.split(":", 1)[1] for i, f in items(a).items() if f["kind"] in ("rule.repeated", "rule.unreachable")}
        doors = [(x, p) for x in (WEB, OTHER) for p in (80, 443, 8443, 9000)]
        with futures.ThreadPoolExecutor(8) as pool:
            answers = list(pool.map(lambda d: (bool(opens(*d, 1.5)), why(a, *d)), doors))
            list(pool.map(lambda d: m.other("see", d[0], str(d[1])), doors))      # the other computer passes too, for the counters
        for (address, port), (real, w) in zip(doors, answers):
            n += 1; seen[real] += 1
            if w.get("ok") is not real or not real and not any(s["title"] == "Regras" and s["ok"] is False for s in w["steps"]):
                bad.append((turn, address, port, real, w.get("title"), rules))
        time.sleep(1)
        used = a.call("GET", "/api/rules/counters")[1]
        hits = {i: v for i, v in (used.items() if isinstance(used, dict) else []) if i in unreached and (v.get("packets") if isinstance(v, dict) else v)}
        dead += len(unreached)
        if hits:
            bad.append((turn, "regra dita sem efeito foi usada", hits, rules))
    a.change(lambda c: c["firewall"].update(rules=before))
    print(f"MEASURED {tested} conjuntos de regras em vigor, {n} conexões reais ({seen[True]} abriram, {seen[False]} não), {dead} regras apontadas como sem efeito")
    check("em todas, a resposta de 'por que não funciona?' é o que o firewall faz", not bad and n > 80 and min(seen.values()) > 20, bad[:2])


def causes():
    """One cause at a time, planted for real: the connection fails and the diagnosis names it."""
    a = Api().signed()

    def says(text, target, word, port=80, address=None):
        w = {}

        def good():
            nonlocal w
            w = why(a, target, port)
            return w.get("ok") is False and word in w["title"]
        check(f"causa: {text}", until(25, good), w)
        real = address or (ask(target) or [""])[0]
        check("  e a conexão de verdade também falha", not (real and opens(real, port)), real)
    check("sem defeito: caminho livre", until(20, lambda: why(a, "loja.example.com", 80).get("ok") is True), why(a, "loja.example.com", 80))
    apply(a, "site bloqueado", lambda c: policy(c)["blocked_domains"].append("cassino.example.com")); says("site bloqueado no grupo", "cassino.example.com", "bloqueado")
    apply(a, "volta", lambda c: policy(c)["blocked_domains"].remove("cassino.example.com"))
    # The computer of the tests is also who talks to the panel: the second one is the one blocked.
    apply(a, "aparelho bloqueado", lambda c: c["devices"]["known"].append({"id": "pcx", "name": "Computador X", "macs": ["02:00:00:00:01:01"], "blocked": True}))
    w = until(25, lambda: (lambda w: w if w.get("ok") is False else None)(why(a, WEB, 80, "Computador X")))
    check("causa: aparelho bloqueado", w and "bloqueado" in w["title"], w); check("  e a conexão de verdade também falha", not m.other("see", WEB, "80"), m.other("see", WEB, "80"))
    apply(a, "volta", lambda c: c["devices"].update(known=[d for d in c["devices"]["known"] if d["id"] != "pcx"]))
    apply(a, "grupo só com o liberado", lambda c: policy(c).update(default_action="deny")); says("acesso direto pelo IP num grupo restrito", OTHER, "direto pelo IP", address=OTHER)
    apply(a, "volta", lambda c: policy(c).update(default_action="allow"))
    says("porta fechada no destino", OTHER, "na porta 81", 81, OTHER)


def network():
    a = Api().signed(); found = {}

    def sees(kind, text, seconds=60, gone=False, word=""):
        nonlocal found

        def good():
            nonlocal found
            found = kinds(items(a))
            return (kind not in found) if gone else kind in found and word in json.dumps(found[kind], ensure_ascii=False)
        t = time.time(); r = until(seconds, good)
        check(text, r, found.get(kind) or short(found)); print(f"     {time.time() - t:.0f} s")
    sh("ip netns add rogue; ip link add r1 link lan0 address 02:00:00:00:09:01 type macvlan mode bridge; ip link set r1 netns rogue; ip -n rogue link set lo up; ip -n rogue addr add 192.168.50.250/24 dev r1; ip -n rogue link set r1 up")
    p = subprocess.Popen(["ip", "netns", "exec", "rogue", "dnsmasq", "-k", "--conf-file=/dev/null", "--port=0", "--user=root", "--interface=r1", "--bind-interfaces", "--dhcp-range=192.168.50.230,192.168.50.240,1h", "--dhcp-leasefile=/tmp/rogue"])
    time.sleep(2); sees("dhcp.other", "outro DHCP ligado na rede é achado, com o MAC dele", word="02:00:00:00:09:01")
    p.terminate(); p.wait(); sees("dhcp.other", "sem ele, o aviso some", gone=True)
    vip = "192.168.50.1"
    sh(f"ip -n rogue addr add {vip}/32 dev r1"); sees("ip.ours", "aparelho com o IP do firewall é achado", word="02:00:00:00:09:01")
    sh(f"ip -n rogue addr del {vip}/32 dev r1; ip neigh flush dev lan0"); sees("ip.ours", "corrigido, o aviso some", gone=True)
    sh("ip -n rogue addr add 192.168.50.101/32 dev r1")          # pc2 has it already
    stop = threading.Event()

    def fight():
        while not stop.is_set():
            for ns, dev in (("pc2", "m1"), ("rogue", "r1")):
                sh(f"ip netns exec {ns} arping -q -c 1 -w 1 -U -I {dev} -s 192.168.50.101 192.168.50.101; ip netns exec {ns} ping -c 1 -W 1 -I 192.168.50.101 192.168.50.1"); stop.wait(8)
    t = threading.Thread(target=fight); t.start()
    sees("ip.repeated", "dois aparelhos com o mesmo IP são achados", 120, word="192.168.50.101"); stop.set(); t.join()
    sh("ip netns del rogue"); time.sleep(3)
    apply(a, "redirecionamento para um aparelho desligado", lambda c: c["firewall"]["port_forwards"].append({"id": "vazio", "interface": next(i["id"] for i in c["interfaces"] if i["role"] == "wan"), "external_port": "8081", "target": "192.168.50.77"}))
    sees("nat.silent", "destino de redirecionamento que não responde é achado")
    sh("ip addr add 192.168.50.77/24 dev lan0"); sees("nat.silent", "ligado, o aviso some", gone=True)
    sh("ip addr del 192.168.50.77/24 dev lan0"); apply(a, "volta", lambda c: c["firewall"].update(port_forwards=[x for x in c["firewall"]["port_forwards"] if x["id"] != "vazio"]))


def link(kind, cause):
    """Called with the fault already planted outside."""
    a = Api().signed(); found = {}

    def good():
        nonlocal found
        found = kinds(items(a)); f = found.get(kind)
        return f and cause in json.dumps(f, ensure_ascii=False)
    check(f"link com defeito: {kind}, {cause}", until(90, good), found.get(kind) or short(found))


def fine(seconds="120"):
    a = Api().signed(); found = {}

    def good():
        nonlocal found
        found = items(a)
        return not [f for f in found.values() if f["level"] == "error" or f["kind"].startswith(("link.", "unit.", "rules.", "files.", "peer."))]
    check("defeito retirado: nada mais é acusado", until(int(seconds), good), short(found))


def heals(n="1"):
    """What it repairs alone, with nobody pressing anything."""
    a, n = Api().signed(), int(n)
    until(150, lambda: float(fw("ps -o etimes= -p $(systemctl show -P MainPID argos)", n).split()[0]) > 125)      # it waits two minutes after starting
    rev = a.call("GET", "/api/config")[1]["revision"]

    def alone(text, break_, good, seconds=170, broken=None, said=""):
        out = fw(break_, n)
        if said:
            check(f"{text}: quebrou de verdade", said in out, out)
        if broken:
            check(f"{text}: quebrou de verdade", until(15, broken), out)
        t = time.time(); r = until(seconds, good); check(f"{text}: voltou sozinho", r, out)
        print(f"     {time.time() - t:.0f} s")
    active = lambda unit: fw(f"systemctl is-active argos-{unit}", n).strip() == "active"
    if n == 1:
        alone("DNS parado", "systemctl stop argos-unbound", lambda: active("unbound") and ask("loja.example.com"), broken=lambda: not ask("loja.example.com"))
        alone("DHCP parado", "systemctl stop argos-dnsmasq; systemctl is-active argos-dnsmasq", lambda: active("dnsmasq"), said="inactive")
        alone("repasse do Linux desligado", "sysctl -w net.ipv4.ip_forward=0", lambda: opens(OTHER), broken=lambda: not opens(OTHER))
        alone("regras apagadas direto no Linux", "nft flush chain inet argos forward", lambda: opens(OTHER), broken=lambda: not opens(OTHER))
    alone("registro dos bloqueios parado", "systemctl stop argos-ulogd", lambda: active("ulogd"))
    if not ALONE:
        alone("cópia de conexões parada", "systemctl stop argos-conntrackd", lambda: active("conntrackd"))
        if n == 2:
            alone("keepalived do reserva parado", "systemctl stop argos-keepalived", lambda: active("keepalived"))
    path = fw("find /etc/argos/rendered -type f -name '*.conf' | sort | head -1", n).strip(); good = fw(f"sha256sum {path}", n)
    alone(f"arquivo mexido ({path.rsplit('/', 1)[-1]})", f"echo '# mexido' >> {path}", lambda: fw(f"sha256sum {path}", n) == good, 760)
    check("a versão mexida fica guardada", "mexido" in fw("tail -qn1 $(find /var/lib/argos/altered -type f)", n), fw("ls -R /var/lib/argos/altered", n))
    check("a configuração não mudou", a.call("GET", "/api/config")[1]["revision"] == rev)
    b = Api("https://192.168.50.%d:8443" % (1 if ALONE else n + 1)).signed(); auto = []

    def told():
        nonlocal auto
        auto = [x["text"] for x in b.call("GET", "/api/diagnosis/history")[1] if x["how"] == "auto"]
        return len(auto) >= (4 if ALONE or n == 2 else 5)         # DNS and DHCP come back even sooner, by the watch of their own modules
    check("cada correção está no histórico", until(90, told), auto); print("INFO histórico:", auto)


def insists():
    """A service that can never start: three attempts, one notice, the rest of the network untouched. The waits between attempts are shortened here."""
    a = Api().signed()
    print("INFO", fw("f=$(find /opt/argos/current/ -name diagnosis.py | head -1); sed -i 's/^TRIES, TRIES_S, GAPS = .*/TRIES, TRIES_S, GAPS = 3, 3600, (0, 20, 40)/; s/^START_S = 120/START_S = 10/' $f; grep '^TRIES\\|^START_S' $f; systemctl restart argos"))
    time.sleep(3); until(60, lambda: a.login()[0] == 200); time.sleep(25)
    fw("mkdir -p /run/systemd/system/argos-ulogd.service.d; printf '[Service]\\nExecStart=\\nExecStart=/bin/false\\nRestart=no\\n' >/run/systemd/system/argos-ulogd.service.d/x.conf; systemctl daemon-reload; systemctl restart argos-ulogd")
    gone = lambda: next((x for x in a.call("GET", "/api/diagnosis/history")[1] if x["text"].startswith("Não consegui")), None)
    lost, end = 0, time.time() + 300
    while time.time() < end and not gone():
        lost += not opens(OTHER); time.sleep(1)
    check("serviço que nunca sobe: desiste e avisa", gone(), a.call("GET", "/api/diagnosis/history")[1][:5]); check("a internet não caiu enquanto ele tentava", lost == 0, lost)
    count = lambda: fw("journalctl -u argos-ulogd -b -o cat --no-pager | grep -c Starting").strip()
    before = count(); time.sleep(100)
    check("depois de desistir, não tenta mais", count() == before, (before, count()))
    tried = lambda: fw("python3 -c 'import json; print(json.load(open(\"/var/lib/argos/diagnosis.json\"))[\"tries\"])'").strip()
    was = tried(); fw("systemctl restart argos"); time.sleep(3); until(60, lambda: a.login()[0] == 200); time.sleep(100)
    check("reiniciar o ARGOS não dá tentativas novas", "unit.log" in was and tried().count(",") == was.count(","), (was, tried()))
    said = fw("rm -r /run/systemd/system/argos-ulogd.service.d && systemctl daemon-reload && systemctl restart argos-ulogd && echo certo")
    check("o conserto entrou", said.strip() == "certo", said)
    check("consertado por uma pessoa, o aviso some", until(90, lambda: "unit.log" not in kinds(items(a))), short(items(a)))


def fixes():
    """The button: each proposal goes through apply and confirm, and what passed before still passes."""
    a = Api().signed(); doors = [(x, p) for x in (WEB, OTHER) for p in (80, 443, 8443)]; look = lambda: [bool(opens(*d)) for d in doors]

    def plant(c):
        r = next(r for r in c["firewall"]["rules"] if r["action"] == "allow"); other = {"addresses": [OTHER], "ports": ["443"]}
        c["firewall"]["rules"] = [{"id": "nega", "action": "drop", "interfaces": ["lan"], "protocol": "tcp", "destination": other}, *c["firewall"]["rules"], {**r, "id": "copia", "description": "Copia"},
                                  {"id": "nunca", "action": "allow", "interfaces": ["lan"], "protocol": "tcp", "destination": other}]
    first = a.call("GET", "/api/config")[1]["config"]; apply(a, "regra repetida e regra que nunca vale", plant)
    planted, now, done = a.call("GET", "/api/config")[1], look(), 0
    for i in [i for i in items(a).values() if i["change"] and i["kind"].startswith("rule.")]:
        before = look()

        def press(c):
            for op in i["change"]["ops"]:
                rows = c
                for k in op["list"].split("."):
                    rows = rows[k]
                at = next(x for x in range(len(rows)) if rows[x]["id"] == op["id"])
                if "set" in op:
                    rows[at].update(op["set"])
                if "before" in op:
                    rows.insert(next(x for x in range(len(rows)) if rows[x]["id"] == op["before"]), rows.pop(at))
        apply(a, f"correção: {i['change']['label']}", press); done += 1
        after = look(); check("  o aviso some", i["id"] not in items(a), short(items(a)))
        if i["change"]["ops"][0].get("set") == {"enabled": False}:
            check("  o que passa é igual a antes", after == before, (before, after))
        print("INFO", i["title"], "|", before, after)
    check("houve correções a apertar", done > 0)
    code, r = a.call("POST", f"/api/revisions/{planted['revision']}/restore", {}, timeout=60); a.call("POST", "/api/config/confirm", {})
    check("desfazer volta exatamente à configuração de antes", code == 200 and a.call("GET", "/api/config")[1]["config"] == planted["config"], r)
    check("e o tráfego também", look() == now)
    apply(a, "volta", lambda c: c.update(firewall=first["firewall"]))


def changing():
    """Rules applied, confirmed and undone without a pause while every firewall looks at itself: nobody touched anything by hand, so nothing may say so."""
    a = Api().signed(); nodes = [a] + ([] if ALONE else [Api("https://192.168.50.3:8443").signed()])
    wrong, looks, stop, before = [], [0] * len(nodes), threading.Event(), a.call("GET", "/api/config")[1]["config"]

    def watch(n):
        while not stop.is_set():
            found = items(nodes[n]); looks[n] += "?" not in found
            wrong.extend((n, i, f["title"]) for i, f in found.items() if f["kind"].startswith(("rules", "files")) or i == "?")
    threads = [threading.Thread(target=watch, args=(n,)) for n in range(len(nodes))]
    [t.start() for t in threads]
    done, refused, end = 0, [], time.time() + 150
    while time.time() < end:
        d = a.call("GET", "/api/config")[1]
        d["config"]["firewall"]["rules"] = [{"id": f"troca{k}", "action": "drop", "interfaces": ["lan"], "protocol": "tcp", "destination": {"addresses": ["198.51.100.7"], "ports": [str(7000 + k)]}} for k in range(done % 5)] + before["firewall"]["rules"]
        code, r = a.call("POST", "/api/config/apply", {"config": d["config"], "base_revision": d["revision"], "comment": "troca"}, timeout=60)
        if code != 200:
            refused.append((code, r)); time.sleep(1); continue
        a.call("POST", "/api/config/" + ("rollback" if done % 3 == 2 else "confirm"), {}, timeout=60); done += 1
    stop.set(); [t.join() for t in threads]
    print("INFO", done, "trocas de regras,", looks, "conferências ao mesmo tempo,", len(refused), "recusas", refused[:2])
    check("trocando regras sem parar: ninguém é acusado de mexer nelas", not wrong and done > 10 and min(looks) > 5, (wrong[:3], done, looks))
    apply(a, "volta", lambda c: c.update(firewall=before["firewall"]))
    time.sleep(150)                                  # two rounds alone: a wrong reference would show now
    for n, x in enumerate(nodes, 1):
        check(f"depois, nada é acusado no firewall {n}", not any(k.startswith(("rules", "files")) for k in kinds(items(x))), short(items(x)))
        check(f"e nada foi 'corrigido' à toa no firewall {n}", "regras em uso" not in str(x.call("GET", "/api/diagnosis/history")[1][:8]), x.call("GET", "/api/diagnosis/history")[1][:4])
    rows = a.call("GET", "/api/logs/dns?q=argos-&limit=100")[1]
    check("o teste do DNS não aparece em Registros", isinstance(rows, list) and not [r for r in rows if "google.com" in str(r)], rows[:2] if isinstance(rows, list) else rows)


HAMMER = r"""
import sys, time
from argos import api, diagnosis as D
from argos.contracts import Context
from argos.engine import Engine, load_modules
import sqlite3
from argos.store import Store
a, b = sqlite3.connect("/var/lib/argos/argos.db"), sqlite3.connect("/root/hammer.db"); a.backup(b); a.close(); b.close()
e = Engine(load_modules(), None); x = Context(e.node, e.running_config, Store("/root/hammer.db")); x.state["gateways"] = {g.id: {"up": n > 0, "active": n > 0, "loss_pct": 0} for n, g in enumerate(e.running_config().gateways)}; me = D.Diagnosis(e, x); me.full = True; me.units = api.services()
me._remember = me._heal = me._tell = me._close = lambda *a: None
what = sys.argv[1]; cfg = e.running_config(); n, slow, end = 0, 0, time.time() + 25
def go():
    if what == "tudo": return me.look(True, True)
    if what == "análise": return D.analysis.findings(cfg, e.node)
    if what == "avisos": return api.health(e, x, me.units)
    return dict((k, f) for k, _, _, f in D.CHECKS)[what](me, cfg, True)
while time.time() < end:
    t = time.time()
    try: go()
    except Exception as err: print("erro", repr(err)[:200])
    n += 1; slow = max(slow, time.time() - t)
print(n, "vezes, a mais longa", round(slow, 2), "s")
"""


def names(only=""):
    """Can a look hold the DNS? The computer asks 40 names a second, half of them new, while each check runs without a pause on the firewall."""
    import socket, struct
    a = Api().signed(); keys = ["nada", "links", "cards", "dns", "units", "rules", "machine", "addresses", "files", "pool", "targets", "dhcp", "análise", "avisos", "tudo", "nada"]
    keys = [k for k in keys if not only or k in only.split(",")]; fast = [k for k in ("nada", "machine", "files", "tudo", "nada") if k in keys]
    fw("cat >/root/hammer.py <<'P'\n" + HAMMER + "\nP"); worst = {}

    def asks(stop, late, rate):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(0); sent, n = {}, 0
        while not stop.is_set() or any(time.time() - t < 3 for t in sent.values()):
            if not stop.is_set():
                n += 1; name = f"n{n}-{random.randrange(10 ** 9)}.example.com" if n % 2 else "loja.example.com"
                q = struct.pack("!HHHHHH", n % 65536, 256, 1, 0, 0, 0) + b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0\0\1\0\1"
                sent[n % 65536] = time.time(); s.sendto(q, ("192.168.50.1", 53))
            end = time.time() + 1 / rate
            while time.time() < end:
                try:
                    r = s.recv(2048); t = sent.pop(struct.unpack("!H", r[:2])[0], None)
                    if t:
                        late.append(time.time() - t)
                except OSError:
                    time.sleep(.001)
        late.extend([None] * len(sent))
    for k, rate in [(k, 40) for k in keys] + [(k, 400) for k in fast]:
        stop, late = threading.Event(), []; t = threading.Thread(target=asks, args=(stop, late, rate)); t.start()
        said = fw(f"cd /; PYTHONPATH=/opt/argos/current nice -n 0 python3 -P /root/hammer.py {k}" if k != "nada" else "sleep 25").strip()
        stop.set(); t.join(); ok = sorted(x for x in late if x is not None); lost = len(late) - len(ok)
        print(f"MEASURED {k}, {rate} por segundo: {len(late)} perguntas, {lost} sem resposta, metade em {ok[len(ok) // 2] * 1000:.1f} ms, 99% em {ok[len(ok) * 99 // 100] * 1000:.1f} ms, a pior em {ok[-1] * 1000:.0f} ms | {said[-200:]}")
        worst[f"{k} {rate}"] = lost; check(f"  {k} rodou mesmo", "erro" not in said and "Traceback" not in said, said[-300:])
    check("nenhuma verificação, repetida sem parar, deixa nome sem resposta", not any(worst.values()), worst)
    left = fw("systemctl daemon-reload; echo rc=$?; df -k --output=size,avail /run | tail -1; du -sk /run/log/journal/*.argos-dns"); print("INFO /run:", left.split())
    check("depois de tantos nomes, o Linux ainda aceita mudanças de serviço", "rc=0" in left, left)


def absent():
    """The files of the diagnosis damaged: ARGOS starts, protects, edits, and says what is missing."""
    a = Api().signed(); f = "/opt/argos/current/argos/"
    for file in ("diagnosis.py", "analysis.py", "why.py"):
        fw(f"cp -p {f}{file} /root/kept.py; echo 'isto nao e python (' >{f}{file}; systemctl restart argos"); time.sleep(3)
        check(f"{file} estragado: o painel abre", until(60, lambda: a.login()[0] == 200))
        check("  a internet e o DNS funcionam", until(20, lambda: opens(OTHER) and ask("loja.example.com")))
        apply(a, "  uma alteração ainda entra", lambda c: c["system"].update(site_name=f"Sem {file}"))
        w = a.call("GET", "/api/status")[1].get("warnings", []); check("  o painel avisa", any("Autodiagnóstico não carregou" in x for x in w), w)
        fw(f"cp -p /root/kept.py {f}{file}; systemctl restart argos"); time.sleep(3)
        check("  inteiro de novo, volta a conferir", until(60, lambda: a.login()[0] == 200) and "?" not in items(a))


def cost():
    print("MEASURED memória do serviço ARGOS (KB):", fw("grep -E 'VmRSS|VmHWM' /proc/$(systemctl show -P MainPID argos)/status").split())
    print("MEASURED processador do ARGOS em 55 s de conferências sozinhas (ms):", fw("p=$(systemctl show -P MainPID argos); a=$(awk '{print $14+$15}' /proc/$p/stat); sleep 55; b=$(awk '{print $14+$15}' /proc/$p/stat); echo $(((b-a)*10))").strip())
    log = fw("journalctl -b -u argos -o cat --no-pager | grep -A8 'argos.diagnosis\\|diagnosis.py\\|Traceback' | tail -40").strip()
    check("nenhum erro do autodiagnóstico no sistema", not log, log)


def pair():
    """Two firewalls: each one looks at itself, the reserve does not accuse what is the other's job, and the choices are shared."""
    a, b = Api().signed(), Api("https://192.168.50.3:8443").signed(); found = {}

    def calm():
        nonlocal found
        found = {"principal": items(a), "reserva": items(b)}
        return not any(f["level"] == "error" or f["kind"].startswith(("unit", "peer", "pair")) for x in found.values() for f in x.values())
    good = until(120, calm); told = {k: short(v) for k, v in found.items()}
    check("par sadio: nada de errado em nenhum dos dois", good, told); print("INFO", json.dumps(told, ensure_ascii=False))
    x = next(iter(items(a)), None)
    if x:
        a.call("POST", "/api/diagnosis/ignore", {"id": x, "ignore": True})
        check("ignorar no principal vale também no reserva", until(40, lambda: items(b).get(x, {}).get("ignored")), items(b).get(x))
        a.call("POST", "/api/diagnosis/ignore", {"id": x, "ignore": False})
    code, r = b.call("POST", "/api/diagnosis/auto", {"on": False}); check("no reserva não se muda a escolha", code == 409, (code, r))


def lonely():
    a = Api().signed(); found = {}

    def good():
        nonlocal found
        found = kinds(items(a))
        return "peer.silent" in found or "card.cable" in found
    r = until(90, good); print("INFO", json.dumps({k: [f["title"], f["symptoms"]] for k, f in found.items()}, ensure_ascii=False))
    check("outro firewall fora: o aviso aparece, com uma causa só", r and sum(k.startswith("peer.") for k in found) <= 1, short(found))
