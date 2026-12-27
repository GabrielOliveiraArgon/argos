"""Two firewalls: virtual addresses, what survives a switch, and the ways a pair can go wrong."""
import itertools

from comum import *

area("HA")
a, b = No("a"), No("b")
V, VD, VW1, VW2 = "192.168.50.1", "192.168.60.1", "198.51.100.4", "203.0.113.4"
VIPS = {V: "lan0", VD: "dmz0", VW1: "wan0", VW2: "wan1"}
FAST = tuple({**g, "interval_s": 0.5, "latency_down_ms": 300} for g in (G1, G2))
_port = itertools.count(6000)


def base(**k):
    return par(gateways=k.pop("gateways", FAST), **k)


def prepara():
    servidores.abrir("tcp", 80)
    for n in (a, b):
        n.ligar()
        n.aplica(base())
        n.pede("start")
    pronto()


def papel(n):
    return n.estado()["role"]


def tem(n, vip=V):
    return f" {vip}/" in n.sh(f"ip -o addr show dev {VIPS.get(vip, 'lan0')}")


def manda(n, s=40):
    """n holds the addresses and the other one does not."""
    o = b if n is a else a
    return ate(s, lambda: papel(n) == "master" and tem(n) and (not o.p or not tem(o)), f"{n.ns} no comando")


def igual(s=25):
    return ate(s, lambda: a.estado()["digest"] == b.estado()["digest"] and (a.estado()["peer"] or {}).get("in_sync"), "os dois com a mesma configuração")


def religa(n):
    n.ligar(servindo=True)


def pronto():
    """Both on, first one in command, same configuration, everything plugged."""
    for n in (1, 2):
        em(f"isp{n}", f"ip link set sobe up; tc qdisc del dev sobe root 2>/dev/null; ip route replace default via 10.255.{n}.1; "
                      f"nft delete table inet corte 2>/dev/null; true", check=False)
    em("sw", "nft delete table bridge corte 2>/dev/null; true", check=False)
    for n in (a, b):
        if not n.p:
            religa(n)
        for dev, *_ in No.PORTAS:
            n.cabo(dev, True)
        n.pede("role", action="resume")
    ate(40, lambda: papel(a) == "master" and papel(b) == "backup", "firewall 1 no comando e 2 na reserva")
    if a.estado()["digest"] != b.estado()["digest"] or json.loads(json.dumps(CFG)) != json.loads(json.dumps(base())):
        CFG.clear(), CFG.update(base())
        a.aplica(base())
    igual()
    ate(90, lambda: all(g["up"] for n in (a, b) for g in n.estado()["gateways"].values()), "links no ar nos dois")


CFG = base()


def apaga(n):
    n.desligar()
    n.p = None


def diario(s=20):
    """What both firewalls told in the last seconds, for a case that failed."""
    now = time.time()
    return " // ".join(f"{n.ns} {papel(n)}: " + "; ".join(f"{t - now:.1f} {m}" for t, _, _, m in n.estado()["events"] if now - t < s)
                       + " LOG " + n.sh("date; tail -25 /run/argos-keepalived.log", check=False).replace("\n", " | ") for n in (a, b) if n.p)


def H(situacao, esperado, **k):
    def wrap(f):
        def run():
            pronto()
            if k:
                CFG.clear(), CFG.update(base(**k))
                a.aplica(CFG)
                igual()
                time.sleep(0.5)
            try:
                bad = f()
            except Exception as x:
                bad = [f"{type(x).__name__}: {x}"]
            return bad + [diario()] if bad else []
        return Caso(AREA[0], situacao, esperado, run)
    return wrap


def e(ok, what):
    return [] if ok else [what]


def aberta(ns="pc", dest=X, src=None):
    port = next(_port)
    servidores.abrir("tcp", port)
    c = conecta(ns, dest, port, src, wait=3)
    c.viva()
    time.sleep(1.5)                                     # its copy reaches the other firewall
    return c


def troca_planejada():
    ate(15, lambda: "error" not in a.pede("role", action="release"), "pedido de troca aceito")
    return manda(b)


def pausa(f, dest=X, limit=15):
    """Runs f and says for how long the office had no answer."""
    servidores.abrir("udp", 5999)
    stop, gap = threading.Event(), [0.0]

    def ask():
        last = time.monotonic()
        while not stop.is_set():
            with dentro("pc2"):
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            with s:
                s.settimeout(0.1)
                try:
                    s.connect((dest, 5999)), s.send(b"x"), s.recv(500)
                    now = time.monotonic()
                    gap[0], last = max(gap[0], now - last), now
                except OSError:
                    time.sleep(0.02)
        gap[0] = max(gap[0], time.monotonic() - last)
    t = threading.Thread(target=ask)
    t.start()
    time.sleep(0.5)
    try:
        f()
        time.sleep(3)
    finally:
        stop.set(), t.join()
    return gap[0]


# ---------- normal life ----------
@H("Par em funcionamento normal", "os quatro IPs virtuais estão só no firewall 1")
def _():
    return [f"{v} fora do lugar" for v in VIPS if not tem(a, v) or tem(b, v)]


@H("Internet pelo par", "o site vê o IP virtual do link, e não o IP de um dos firewalls")
def _():
    return confere_todas({f"tcp pc>{X}:80": f"abre net de {VW1}", f"udp pc>{X}:53": f"abre net de {VW1}"})


@H("Firewall reserva acessado pelo IP dele", "o painel e o SSH de cada um abrem pelo próprio IP")
def _():
    return confere_todas({"tcp pc>192.168.50.2:22": "abre fwa", "tcp pc>192.168.50.3:22": "abre fwb", f"tcp pc>{V}:22": "abre fwa"})


@H("Reserva usa o IP virtual (R33)", "ping, DNS e hora pelo IP virtual respondem ao reserva")
def _():
    return confere_todas({f"ping fwb>{V}": "abre", f"udp fwb>{V}:53": "abre fwa", f"udp fwb>{V}:123": "abre fwa"})


@H("Um computador da rede local manda anúncio falso de firewall principal", "observa-se se ele toma o comando")
def _():
    with dentro("pc2"):
        s = socket.socket(socket.AF_INET, socket.SOCK_RAW, 112)
    for _ in range(20):
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)
        s.sendto(struct.pack("!BBBBHH4s", 0x31, 10, 254, 1, 100, 0, socket.inet_aton("169.254.97.1")), ("224.0.0.18", 0))
        time.sleep(0.1)
    s.close()
    return e(papel(a) == "master" and tem(a), "o principal largou o comando")


@H("Internet do firewall reserva parado", "o reserva testa os próprios links e os mostra no ar")
def _():
    return e(all(g["up"] for g in b.estado()["gateways"].values()), "link do reserva fora")


# ---------- the master dies ----------
@H("Firewall principal perde a energia", "a rede volta em até 6 s pelo outro, com o mesmo IP")
def _():
    t = pausa(lambda: (apaga(a), manda(b)))
    return e(t < 6, f"parou por {t:.1f} s") + confere_todas({f"tcp pc>{X}:80": f"abre net de {VW1}"})


@H("Principal perde a energia com um download em andamento", "o download continua sem reconectar")
def _():
    c = aberta()
    apaga(a)
    manda(b)
    ok = c.viva(20)
    c.fecha()
    return e(ok, "a conexão caiu")


@H("Principal perde a energia com 60 conexões abertas", "nenhuma cai")
def _():
    port = next(_port)
    servidores.abrir("tcp", port)
    many = [conecta("pc", f"104.16.0.{n + 1}", port, wait=3) for n in range(60)]
    time.sleep(2)
    apaga(a)
    manda(b)
    with futures.ThreadPoolExecutor(30) as p:
        dead = list(p.map(lambda c: c.viva(20), many)).count(False)
    [c.fecha() for c in many]
    return e(not dead, f"{dead} de 60 caíram")


@H("Principal perde a energia com um visitante num serviço publicado", "o visitante não cai",
   fw={"port_forwards": [{"id": "s", "interface": "wan1", "external_port": "6000-6999", "target": "192.168.50.20"}]})
def _():
    c = aberta("net", VW1, "177.10.0.5")
    apaga(a)
    manda(b)
    ok = c.viva(20)
    c.fecha()
    return e(c.who[0] == "srv" and ok, f"caiu ({c.who})")


@H("Principal perde a energia com uma conexão entre a rede local e a DMZ", "ela não cai")
def _():
    c = aberta(dest="192.168.60.10")
    apaga(a)
    manda(b)
    ok = c.viva(20)
    c.fecha()
    return e(ok, "caiu")


@H("Principal perde a energia com uma conexão mandada pelo segundo link por uma regra", "ela continua, pelo mesmo link", rules=[{**LAN, "gateway": "g2"}])
def _():
    c = aberta()
    apaga(a)
    manda(b)
    ok = c.viva(20)
    c.fecha()
    return e(c.who[1] == VW2 and ok, f"caiu ({c.who[1]})") + confere_todas({f"tcp pc>{X}:80": f"abre net de {VW2}"})


@H("Principal perde a energia no meio de uma chamada UDP", "a chamada continua e o outro lado vê o mesmo IP e a mesma porta")
def _():
    servidores.abrir("udp", 5998)
    with dentro("pc"):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.connect((X, 5998)), s.settimeout(0.3)

    def who():
        try:
            s.send(b"oi")
            return json.loads(s.recv(500))[1::3]
        except OSError:
            return None
    first = [who() for _ in range(6)][-1]
    time.sleep(1.5)
    apaga(a)
    manda(b)
    ate(5, who, "chamada de volta")
    last = who()
    s.close()
    return e(first == last, f"{first} virou {last}")


@H("Programa do IP virtual do principal é encerrado à força", "o serviço volta sozinho e a rede não fica sem dono")
def _():
    antes = a.estado()["starts"]["argos-keepalived"]
    a.sh("p=$(pgrep -P $PPID keepalived); pkill -9 -P $p; kill -9 $p")     # by name it would stop the other firewall too
    time.sleep(6)
    ate(30, lambda: tem(a) != tem(b), "um só dono do IP virtual")
    return e(a.estado()["starts"]["argos-keepalived"] > antes, "o programa não chegou a cair") + confere_todas({f"tcp pc>{X}:80": "abre net"})


# ---------- coming back ----------
@H("Firewall 1 volta depois da queda", "ele reassume sozinho, e a rede para no máximo 3 s")
def _():
    apaga(a)
    manda(b)
    t = pausa(lambda: (religa(a), manda(a, 60)))
    return e(t < 3, f"parou por {t:.1f} s")


@H("Firewall 1 volta com um download aberto no 2 (R27)", "o download atravessa a ida e a volta")
def _():
    c = aberta()
    apaga(a)
    manda(b)
    mid = c.viva(20)
    religa(a)
    manda(a, 60)
    ok = c.viva(20)
    c.fecha()
    return e(mid, "caiu na ida") + e(ok, "caiu na volta")


@H("Firewall 1 volta quando a configuração mudou na ausência dele", "ele recebe a mudança antes de reassumir")
def _():
    apaga(a)
    manda(b)
    doc = base(rules=[{"action": "drop", **tcp("81")}, SAIDA])
    CFG.clear(), CFG.update(doc)
    b.aplica(doc)
    religa(a)
    manda(a, 60)
    return e(a.estado()["digest"] == b.estado()["digest"], "reassumiu com a configuração velha") + confere_todas({f"tcp pc>{X}:81": "barra", f"tcp pc>{X}:80": "abre"})


@H("Volta automática desligada", "o firewall 1 volta como reserva e o 2 continua", ha={"preempt": False})
def _():
    apaga(a)
    manda(b)
    religa(a)
    time.sleep(14)
    kept = papel(b) == "master" and tem(b) and not tem(a)
    ate(20, lambda: "error" not in b.pede("role", action="release"), "troca de volta")
    manda(a)
    return e(kept, "o comando voltou sozinho")


@H("Reserva perde a energia", "ninguém percebe")
def _():
    c = aberta()
    t = pausa(lambda: apaga(b))
    ok = c.viva()
    c.fecha()
    return e(t < 1, f"parou por {t:.1f} s") + e(ok, "conexão caiu")


@H("Os dois perdem a energia e voltam juntos", "só um assume e a internet volta")
def _():
    apaga(a), apaga(b)
    religa(a), religa(b)
    manda(a, 60)
    return confere_todas({f"tcp pc>{X}:80": f"abre net de {VW1}"})


@H("Os dois perdem a energia e só o reserva volta", "ele assume sozinho e a internet volta")
def _():
    apaga(a), apaga(b)
    religa(b)
    manda(b, 40)
    ate(10, lambda: sonda(f"tcp pc>{X}:80")[0] == "abre", "internet")
    return []


# ---------- planned ----------
@H("Troca planejada pelo painel", "a rede para no máximo 1 s")
def _():
    t = pausa(troca_planejada)
    return e(t < 1, f"parou por {t:.1f} s")


@H("Troca planejada com um download e uma sessão aberta", "nada cai")
def _():
    c, d = aberta(), aberta(dest="192.168.60.10")
    troca_planejada()
    ok = c.viva(10), d.viva(10)
    c.fecha(), d.fecha()
    return e(all(ok), str(ok))


@H("Troca planejada e volta, três vezes seguidas", "sempre há um só no comando, e a conexão aberta sobrevive")
def _():
    c, bad = aberta(), []
    for n in range(3):
        troca_planejada()
        a.pede("role", action="resume")
        ate(15, lambda: "error" not in b.pede("role", action="release"), "pedido de volta")
        manda(a)
        b.pede("role", action="resume")
        time.sleep(1.5)
        bad += e(tem(a) and not tem(b), f"dois donos na volta {n + 1}")
    ok = c.viva(10)
    c.fecha()
    return bad + e(ok, "a conexão caiu")


@H("Troca pedida com o reserva desligado", "é recusada, e a rede não fica sem dono")
def _():
    apaga(b)
    ate(15, lambda: not (a.estado()["peer"] or {}).get("reachable"), "ausência percebida")
    r = a.pede("role", action="release")
    return e("error" in r, "aceitou") + e(tem(a), "largou o IP virtual")


@H("Troca pedida no firewall que já é reserva", "é recusada")
def _():
    return e("error" in b.pede("role", action="release"), "aceitou")


# ---------- cables ----------
@H("Cabo da rede local do principal solto", "o outro assume, e a conexão aberta continua")
def _():
    c = aberta()
    a.cabo("lan0", False)
    manda_b = ate(15, lambda: papel(b) == "master" and tem(b), "firewall 2 no comando")
    ok = c.viva(15)
    c.fecha()
    return e(manda_b < 10, f"levou {manda_b:.1f} s") + e(ok, "a conexão caiu")


@H("Cabo da DMZ do principal solto", "o outro assume")
def _():
    a.cabo("dmz0", False)
    ate(25, lambda: papel(b) == "master" and tem(b, VD), "firewall 2 no comando")
    return confere_todas({"tcp pc>192.168.60.10:80": "abre dmz"})


@H("Cabo da DMZ solto nos dois", "ninguém troca, e a internet continua")
def _():
    a.cabo("dmz0", False), b.cabo("dmz0", False)
    time.sleep(12)
    return e(papel(a) == "master" and tem(a), "trocou à toa") + confere_todas({f"tcp pc>{X}:80": "abre net"})


@H("Cabo do primeiro link solto só no principal", "ele continua no comando e usa o segundo link")
def _():
    a.cabo("wan0", False)
    ate(8, lambda: (sonda(f"tcp pc>{X}:80")[1] or ["", ""])[1] == VW2, "saída pelo segundo link")
    return e(papel(a) == "master", "trocou de firewall")


@H("Os dois links do principal soltos, com os do reserva bons", "o reserva assume e a internet volta")
def _():
    a.cabo("wan0", False), a.cabo("wan1", False)
    ate(30, lambda: papel(b) == "master" and tem(b), "firewall 2 no comando")
    ate(5, lambda: sonda(f"tcp pc>{X}:80")[0] == "abre", "internet")
    return []


@H("A internet cai para os dois firewalls", "ninguém troca")
def _():
    em("isp1", "ip link set sobe down"), em("isp2", "ip link set sobe down")
    time.sleep(14)
    return e(papel(a) == "master" and tem(a) and not tem(b), "ficou trocando") + confere_todas({"tcp pc>192.168.60.10:80": "abre dmz"})


@H("Cabo de sincronismo solto", "não há dois principais, e a rede continua")
def _():
    a.cabo("sync0", False)
    time.sleep(8)
    return e(tem(a) and not tem(b), "dois principais") + confere_todas({f"tcp pc>{X}:80": "abre net"})


@H("Configuração alterada com o cabo de sincronismo solto", "ela chega ao outro quando o cabo volta")
def _():
    a.cabo("sync0", False)
    ate(15, lambda: not (a.estado()["peer"] or {}).get("reachable"), "ausência percebida")
    CFG.clear(), CFG.update(base(rules=[{"action": "drop", **tcp("82")}, SAIDA]))
    a.aplica(CFG)
    before = a.estado()["digest"] != b.estado()["digest"]
    a.cabo("sync0", True)
    t = igual(40)
    return e(before, "não estava separado") + e(t < 40, "não chegou")


@H("Switch da rede local barra os anúncios entre os dois (multicast), com o cabo de sincronismo bom (R26)", "só um fica principal, ou o painel diz a causa")
def _():
    em("sw", "nft add table bridge corte; nft add chain bridge corte f '{ type filter hook forward priority 0; }'; nft add rule bridge corte f ip protocol 112 drop")
    time.sleep(17)
    both = tem(a) and tem(b)
    say = [x for n in (a, b) for x in n.pede("status")["ha"]["warnings"]]
    em("sw", "nft delete table bridge corte")
    return e(not both or say, "dois principais sem aviso")


@H("O switch volta a passar os anúncios (R26)", "o par se acerta sozinho em até 15 s")
def _():
    em("sw", "nft add table bridge corte; nft add chain bridge corte f '{ type filter hook forward priority 0; }'; nft add rule bridge corte f ip protocol 112 drop")
    time.sleep(8)
    em("sw", "nft delete table bridge corte")
    ate(15, lambda: tem(a) != tem(b), "um só principal")
    return []


# ---------- same behaviour after a switch ----------
@H("Bloqueio novo depois da troca de firewall (R01)", "a conexão que veio do outro firewall também é cortada")
def _():
    c = aberta()
    troca_planejada()
    alive = c.viva(10)
    CFG.clear(), CFG.update(base(rules=[{"action": "drop", **LAN, "destination": {"addresses": [X]}}, SAIDA]))
    b.aplica(CFG)
    cut = not c.viva(3)
    c.fecha()
    return e(alive, "caiu na troca") + e(cut, "continuou aberta")


@H("Conexão cortada por um bloqueio antes da troca de firewall (R01)", "continua cortada no outro")
def _():
    c = aberta()
    CFG.clear(), CFG.update(base(rules=[{"action": "drop", **LAN, "destination": {"addresses": [X]}}, SAIDA]))
    a.aplica(CFG)
    cut = not c.viva(2)
    igual()
    troca_planejada()
    back = c.viva(4)
    c.fecha()
    return e(cut, "não cortou") + e(not back, "voltou a passar no outro firewall")


@H("Principal da internet volta depois de uma troca de firewall, com a opção de trazer conexões (R16)", "a conexão do reserva é encerrada também no firewall 2",
   gateways=({**FAST[0], "take_back": True}, FAST[1]))
def _():
    troca_planejada()
    em("isp1", "ip link set sobe down")
    ate(12, lambda: (sonda(f"tcp pc>{X}:80")[1] or ["", ""])[1] == VW2, "saída pelo reserva")
    c = aberta()
    em("isp1", "ip link set sobe up; ip route replace default via 10.255.1.1")
    ate(60, lambda: (sonda(f"tcp pc>{X}:80")[1] or ["", ""])[1] == VW1, "volta ao principal")
    time.sleep(1.5)
    ok = c.viva(2)
    c.fecha()
    return e(c.who[1] == VW2 and not ok, "continuou no reserva")


@H("Link principal cai junto com a troca de firewall", "a internet volta pelo segundo link no outro firewall")
def _():
    em("isp1", "ip link set sobe down")
    apaga(a)
    manda(b)
    ate(12, lambda: (sonda(f"tcp pc>{X}:80")[1] or ["", ""])[1] == VW2, "saída pelo segundo link")
    return []


@H("Regras, redirecionamento e NAT depois da troca", "tudo vale igual no outro firewall", rules=[{"action": "drop", **tcp("81")}, SAIDA],
   fw={"port_forwards": [{"id": "s", "interface": "wan1", "external_port": "80", "target": "192.168.50.20"}, {"id": "t", "interface": "wan2", "external_port": "80", "target": "192.168.50.20"}]})
def _():
    probes = {f"tcp pc>{X}:81": "barra", f"tcp pc>{X}:80": f"abre net de {VW1}", f"tcp net@177.10.0.5>{VW1}:80": "abre srv de 177.10.0.5",
              f"tcp net>{VW2}:80": "abre srv", f"tcp pc>{VW1}:80": "abre srv", f"tcp net>{VW1}:22": "barra", "tcp dmz>192.168.50.20:80": "barra"}
    one = confere_todas(probes)
    troca_planejada()
    return one + [f"no firewall 2: {x}" for x in confere_todas(probes)]


# ---------- replication ----------
@H("Regra criada no principal", "vale no reserva em até 5 s, inclusive carregada")
def _():
    CFG.clear(), CFG.update(base(rules=[{"id": "novinha", "action": "drop", **tcp("83")}, SAIDA]))
    a.aplica(CFG)
    t = ate(10, lambda: "r_novinha" in b.sh("nft list table inet argos"), "regra no reserva")
    return e(t < 5, f"levou {t:.1f} s")


@H("Regra, rota e redirecionamento apagados no principal (R30)", "somem também do reserva, inclusive do que está carregado", rules=[{"id": "velha", "action": "drop", **tcp("84")}, SAIDA],
   static_routes=[{"id": "r", "network": "10.20.0.0/16", "via": "192.168.50.254"}], fw={"port_forwards": [{"id": "pfvelho", "interface": "wan1", "external_port": "80", "target": "192.168.50.20"}]})
def _():
    before = "r_velha" in b.sh("nft list table inet argos") and "10.20.0.0/16" in b.sh("ip route")
    CFG.clear(), CFG.update(base())
    a.aplica(CFG)
    igual()
    time.sleep(0.5)
    left = b.sh("nft list table inet argos") + b.sh("ip route")
    return e(before, "não tinha chegado") + [f"sobrou {x}" for x in ("r_velha", "pfvelho", "10.20.0.0/16") if x in left]


@H("Dez gravações seguidas no principal (R28)", "o reserva termina igual, sem aviso falso")
def _():
    since = len(b.pede("state", since=0)["events"])
    for n in range(10):
        CFG.clear(), CFG.update(base(rules=[{"action": "drop", **tcp(str(4100 + n))}, SAIDA]))
        a.aplica(CFG)
    igual(40)
    bad = [x for x in b.pede("state", since=since)["events"] if x[1] in ("error", "critical")]
    return e(not bad, str(bad))


@H("O que é próprio de cada firewall (R29)", "IP e nome de cada um ficam diferentes depois de sincronizar")
def _():
    return e("192.168.50.2/" in a.sh("ip -o addr") and "192.168.50.3/" in b.sh("ip -o addr") and "192.168.50.2/" not in b.sh("ip -o addr"), "IP copiado")


@H("Configuração que o reserva não consegue aplicar", "o principal avisa, e o reserva continua com a anterior")
def _():
    b.sh("ip link set dmz0 down; ip link set dmz0 name sumiu")
    try:
        CFG.clear(), CFG.update(base(rules=[{"action": "drop", **tcp("85")}, SAIDA]))
        a.aplica(CFG)
        time.sleep(6)
        said = (a.estado()["peer"] or {}).get("error") or a.pede("status")["ha"]["warnings"]
        ok = a.estado()["digest"] == b.estado()["digest"]
        return e(ok or said, "ficou diferente sem avisar") + e(tem(a), "o principal largou o comando")
    finally:
        b.sh("ip link set sumiu name dmz0; ip link set dmz0 up; ip addr replace 192.168.60.3/24 dev dmz0")


# ---------- virtual addresses ----------
area("VI")


@H("IP virtual da rede local trocado (R31)", "o novo responde e o antigo some dos dois")
def _():
    vips = [{**v, "address": "192.168.50.9/24"} if v["id"] == "vlan" else v for v in base()["ha"]["virtual_ips"]]
    CFG.clear(), CFG.update(base(ha={"virtual_ips": vips}))
    a.aplica(CFG)
    igual()
    ate(20, lambda: tem(a, "192.168.50.9"), "IP novo")
    return e(not tem(a) and not tem(b), "o antigo ficou") + e(not tem(b, "192.168.50.9"), "o reserva também tem o novo") + confere_todas({"tcp pc>192.168.50.9:22": "abre fwa"})


@H("Identificador do IP virtual trocado (R31)", "um só firewall responde, e o antigo não fica preso")
def _():
    vips = [{**v, "vrid": 77} if v["id"] == "vlan" else v for v in base()["ha"]["virtual_ips"]]
    CFG.clear(), CFG.update(base(ha={"virtual_ips": vips}))
    a.aplica(CFG)
    igual()
    time.sleep(8)
    ate(20, lambda: tem(a) != tem(b), "um só dono")
    return confere_todas({f"tcp pc>{X}:80": "abre net"})


@H("Segundo IP virtual na mesma rede", "os dois respondem no mesmo firewall e mudam juntos",
   ha={"virtual_ips": base()["ha"]["virtual_ips"] + [{"id": "extra", "interface": "lan", "address": "192.168.50.9/24", "vrid": 20}]})
def _():
    one = tem(a) and tem(a, "192.168.50.9")
    troca_planejada()
    return e(one, "não estavam no 1") + e(tem(b) and tem(b, "192.168.50.9") and not tem(a, "192.168.50.9"), "não mudaram juntos")


@H("IP virtual desativado", "ele some dos dois e os outros ficam",
   ha={"virtual_ips": [{**v, "enabled": v["id"] != "vdmz"} for v in base()["ha"]["virtual_ips"]]})
def _():
    return e(not tem(a, VD) and not tem(b, VD), "ficou") + e(tem(a), "o da rede local sumiu também")


@H("IP virtual em IPv6 na rede local", "responde no principal e muda com ele",
   ha={"virtual_ips": base()["ha"]["virtual_ips"] + [{"id": "v6", "interface": "lan", "address": "2001:db8:50::9/64", "vrid": 21}]},
   ifs={"lan": {"addresses": {"a": ["192.168.50.2/24", "2001:db8:50::2/64"], "b": ["192.168.50.3/24", "2001:db8:50::3/64"]}}})
def _():
    ate(10, lambda: tem(a, "2001:db8:50::9"), "IPv6 no principal")
    one = confere_todas({"tcp pc>[2001:db8:50::9]:22": "abre fwa"})
    troca_planejada()
    return one + e(tem(b, "2001:db8:50::9") and not tem(a, "2001:db8:50::9"), "não mudou") + confere_todas({"tcp pc>[2001:db8:50::9]:22": "abre fwb"})


@H("Rede local sabe na hora quem tem o IP virtual", "o endereço físico do IP virtual muda em até 2 s depois da troca")
def _():
    mac = lambda: (re.search(r"lladdr (\S+)", em("pc2", f"ping -c1 -W1 {V} >/dev/null; ip neigh show {V}")) or [0, ""])[1]
    one, want = mac(), b.sh("cat /sys/class/net/lan0/address").strip()
    troca_planejada()
    t = ate(5, lambda: want in em("pc2", f"ip neigh show {V}"), "endereço físico novo")
    return e(one != want, "já era o 2") + e(t < 2, f"levou {t:.1f} s")


@H("IP virtual do link usado por um redirecionamento e pelo NAT ao mesmo tempo", "entrada e saída usam o mesmo IP",
   fw={"port_forwards": [{"id": "s", "interface": "wan1", "external_port": "80", "target": "192.168.50.20", "external_address": VW1}]})
def _():
    return confere_todas({f"tcp net>{VW1}:80": "abre srv", f"tcp srv>{X}:80": f"abre net de {VW1}", "tcp net>198.51.100.2:80": "barra"})


@H("NAT de saída manual com um segundo IP virtual do link", "a conexão sobrevive à troca com esse IP",
   ha={"virtual_ips": base()["ha"]["virtual_ips"] + [{"id": "extra", "interface": "wan1", "address": "198.51.100.40/24", "vrid": 22}]},
   fw={"outbound_mode": "manual", "outbound": [{"id": "o", "interface": "wan1", "to": "198.51.100.40"}]})
def _():
    c = aberta()
    troca_planejada()
    ok = c.viva(10)
    c.fecha()
    return e(c.who[1] == "198.51.100.40" and ok, f"{c.who[1]}, viva: {ok}")


@H("NAT de saída manual com o IP próprio de cada firewall", "o painel avisa que as conexões caem na troca",
   fw={"outbound_mode": "manual", "outbound": [{"id": "o", "interface": "wan1", "description": "Saida antiga"}]})
def _():
    w = a.pede("status")["firewall"]["warnings"]
    return e(any("Saida antiga" in x and "troca" in x for x in w), str(w))


@H("Computador da rede local usando o mesmo IP do IP virtual", "observa-se: a rede continua quando ele sai")
def _():
    em("pc2", f"ip addr add {V}/24 dev eth0")
    time.sleep(1)
    em("pc2", f"ip addr del {V}/24 dev eth0; ip route replace default via {V}")
    ate(70, lambda: sonda(f"tcp pc>{X}:80")[0] == "abre", "internet de volta")
    return []


@H("Alta disponibilidade desligada no par", "o firewall 1 fica sozinho com a internet funcionando, e o IP virtual sai do reserva")
def _():
    doc = base()
    doc["ha"]["enabled"] = False
    doc["interfaces"][0]["addresses"]["a"] = [V + "/24", "192.168.50.2/24"]
    CFG.clear()
    a.aplica(doc)
    time.sleep(2)
    out = confere_todas({f"tcp pc>{X}:80": "abre net"})
    a.aplica(base()), b.aplica(base())
    CFG.update(base())
    return out


def recusa_par(situacao, words, **ha):
    def run():
        pronto()
        doc = base()
        doc["ha"].update(ha)
        out = a.pede("apply", doc=doc)
        text = "; ".join(out["errors"])
        return e(words in text, f"mensagem: {text or 'aceita'}") + e(tem(a), "largou o IP virtual")
    Caso("VI", situacao, f"é recusado com explicação (\"{words}\")", run)


VS = base()["ha"]["virtual_ips"]
recusa_par("Dois IPs virtuais com o mesmo identificador na mesma rede", "mesmo VRID", virtual_ips=VS + [{**VS[0], "id": "x", "address": "192.168.50.8/24"}])
recusa_par("Par com segredo curto", "32 caracteres", secret="curto")
recusa_par("Par sem o endereço de sincronismo do outro", "sincronização", nodes={"a": {"name": "fw1", "sync_address": "172.31.0.1"}, "b": {"name": "fw2"}})
recusa_par("IP virtual numa interface que não existe", "não existe", virtual_ips=[{**VS[0], "interface": "nada"}])
recusa_par("IP virtual com identificador 0", "mínimo", virtual_ips=[{**VS[0], "vrid": 0}])
