"""Links: when one counts as down, where the traffic goes, what happens to the open connections, and the way back.
The product's own times are used, so a return takes 20 s or more: run it in many worlds at once."""
import itertools

from comum import *

area("LK")
_n = itertools.count(1)


def prepara():
    no.ligar(servindo=True)


def dois(**k):
    """Two links, main and reserve. New ids each time, so that no case inherits the bad fame of a link that fell in another."""
    a, b = f"p{next(_n)}", f"r{next(_n)}"
    g1 = {**G1, "id": a, "interval_s": 0.5, "latency_down_ms": 300, "description": "Principal", **k.pop("g1", {})}
    g2 = {**G2, "id": b, "interval_s": 0.5, "latency_down_ms": 300, "description": "Reserva", **k.pop("g2", {})}
    return g1, g2, conf(gateways=k.pop("gateways", None) or (g1, g2, *k.pop("mais", ())), **k)


def inteiro():
    """Everything plugged and healthy again."""
    for n, mon in ((1, "1.1.1.1"), (2, "1.0.0.1")):
        no.cabo(f"wan{n - 1}", True)
        em(f"isp{n}", "ip link set sobe up; tc qdisc del dev sobe root 2>/dev/null; nft delete table inet corte 2>/dev/null; "
                      f"ip route replace default via 10.255.{n}.1; ip -6 route replace default via 2001:db8:ff{n}::1; "
                      f"ip -6 route replace {LAN6}::/64 via 2001:db8:{n}::2", check=False)
        em("net", f"tc qdisc del dev isp{n} root 2>/dev/null; ip addr replace {mon}/32 dev lo", check=False)
    em("net", f"ip -6 route replace {LAN6}::/64 via 2001:db8:ff1::2")


def cai(n):
    """The provider loses the internet; the cable and its router stay up."""
    em(f"isp{n}", "ip link set sobe down")


def volta(n):
    em(f"isp{n}", f"ip link set sobe up; ip route replace default via 10.255.{n}.1; ip -6 route replace default via 2001:db8:ff{n}::1", check=False)


def saida():
    """The address the internet sees now."""
    kind, who = sonda(f"tcp pc>{X}:80")
    return who[1] if kind == "abre" else None


def sobe(gw, up=True, s=15):
    """Waits until the link has this state. The time it took."""
    return ate(s, lambda: no.estado()["gateways"].get(gw["id"], {}).get("up") is up, f"link {'no ar' if up else 'fora'}")


def ativo(gw, s=15):
    return ate(s, lambda: no.estado()["gateways"].get(gw["id"], {}).get("active"), "link em uso")


def eventos(since):
    return [e.get("message", str(e)) if isinstance(e, dict) else str(e) for e in no.pede("state", since=since)["events"]]


def L(situacao, esperado, **k):
    """The function gets (main, reserve) with both links up and in the wanted roles."""
    def wrap(f):
        def run():
            inteiro()
            servidores.abrir("tcp", 80)
            g1, g2, doc = dois(**(k() if callable(k) else k))
            no.aplica(doc)
            for g in (g1, g2):
                if any(x["id"] == g["id"] for x in doc["gateways"]):
                    ate(5, lambda: no.estado()["gateways"].get(g["id"], {}).get("latency_ms") is not None, "primeiro teste do link")
            time.sleep(1.5)
            try:
                return f(g1, g2, doc)
            finally:
                inteiro()
        return Caso("LK", situacao, esperado, run)
    return wrap


def e(ok, what):
    return [] if ok else [what]


# ---------- going down ----------
@L("Provedor principal sem internet, com o cabo ligado", "o tráfego passa ao reserva em até 8 s")
def _(a, b, doc):
    cai(1)
    t = sobe(a, False)
    return e(t < 8, f"levou {t:.1f} s") + e(saida() == W2, "não saiu pelo reserva")


@L("Cabo do link principal solto", "o tráfego passa ao reserva em até 3 s")
def _(a, b, doc):
    no.cabo("wan0", False)
    t = sobe(a, False)
    return e(t < 3, f"levou {t:.1f} s") + e(saida() == W2, "não saiu pelo reserva")


@L("Placa do link principal desativada pelo sistema", "o tráfego passa ao reserva")
def _(a, b, doc):
    no.sh("ip link set wan0 down")
    try:
        t = sobe(a, False)
        return e(t < 3, f"levou {t:.1f} s") + e(saida() == W2, "não saiu pelo reserva")
    finally:
        no.sh("ip link set wan0 up")


@L("Só o reserva cai", "nada muda para quem está navegando")
def _(a, b, doc):
    servidores.abrir("tcp", 5700)
    c = conecta("pc", X, 5700)
    cai(2)
    sobe(b, False)
    ok = c.viva()
    c.fecha()
    return e(ok, "a conexão caiu") + e(saida() == W1, "mudou de link")


@L("Os dois links caem", "há um aviso crítico, e a rede local e a DMZ continuam se falando")
def _(a, b, doc):
    since = len(no.pede("state", since=0)["events"])
    cai(1), cai(2)
    sobe(a, False), sobe(b, False)
    time.sleep(0.5)
    return e(any("Nenhum link de internet" in m for m in eventos(since)), f"sem aviso: {eventos(since)}") + confere_todas({"tcp pc>192.168.60.10:80": "abre dmz", f"tcp pc>{X}:80": "nega"})


@L("Os dois caem e só o reserva volta", "a internet volta por ele em até 5 s, sem esperar a carência")
def _(a, b, doc):
    cai(1), cai(2)
    sobe(a, False), sobe(b, False)
    volta(2)
    t = ate(8, lambda: saida() == W2, "internet pelo reserva")
    return e(t < 5, f"levou {t:.1f} s")


@L("Os dois caem e voltam juntos", "a internet volta em até 5 s")
def _(a, b, doc):
    cai(1), cai(2)
    sobe(a, False), sobe(b, False)
    volta(1), volta(2)
    t = ate(8, saida, "internet de volta")
    return e(t < 5, f"levou {t:.1f} s")


@L("Perda de 100% por só 1 segundo", "não troca de link")
def _(a, b, doc):
    cai(1)
    time.sleep(1)
    volta(1)
    time.sleep(3)
    s = no.estado()["gateways"][a["id"]]
    return e(s["up"] and s["active"], "trocou à toa")


@L("Perda de 10% no link principal", "fica no principal", g1={"loss_down_pct": 60})
def _(a, b, doc):
    em("isp1", "tc qdisc replace dev sobe root netem loss 10%")
    time.sleep(8)
    return e(no.estado()["gateways"][a["id"]]["up"], "caiu com perda pequena")


@L("Perda de 90% no link principal", "passa ao reserva")
def _(a, b, doc):
    em("isp1", "tc qdisc replace dev sobe root netem loss 90%")
    sobe(a, False)
    return e(saida() == W2, "não saiu pelo reserva")


@L("Atraso acima do limite configurado", "passa ao reserva, e o aviso cita a latência")
def _(a, b, doc):
    since = len(no.pede("state", since=0)["events"])
    em("isp1", "tc qdisc replace dev sobe root netem delay 500ms")
    sobe(a, False)
    time.sleep(0.5)
    return e(any("latência" in m for m in eventos(since)), f"aviso: {eventos(since)}") + e(saida() == W2, "não saiu pelo reserva")


@L("Atraso alto, mas abaixo do limite", "fica no principal", g1={"latency_down_ms": 1000})
def _(a, b, doc):
    em("isp1", "tc qdisc replace dev sobe root netem delay 400ms")
    time.sleep(7)
    s = no.estado()["gateways"][a["id"]]
    return e(s["up"], "caiu") + e(380 < (s["latency_ms"] or 0) < 600, f"mostra {s['latency_ms']} ms")


@L("Atraso variando muito (300 ms para mais e para menos)", "não fica trocando de link", g1={"latency_down_ms": 900})
def _(a, b, doc):
    since = len(no.pede("state", since=0)["events"])
    em("isp1", "tc qdisc replace dev sobe root netem delay 300ms 280ms")
    time.sleep(10)
    n = sum("caiu" in m for m in eventos(since))
    return e(n == 0, f"{n} troca(s)")


@L("O IP usado no teste para de responder, com a internet boa (R18)", "observa-se o que acontece com um só IP de teste e dois links")
def _(a, b, doc):
    em("net", "ip addr del 1.1.1.1/32 dev lo; ip route add blackhole 1.1.1.1")
    try:
        sobe(a, False)
        return e(saida() == W2, "ficou sem internet")
    finally:
        em("net", "ip route del blackhole 1.1.1.1; ip addr add 1.1.1.1/32 dev lo")


@L("Um só link, e o IP de teste para de responder com a internet boa (R18)", "a internet continua funcionando", mais=(), g2={"enabled": False})
def _(a, b, doc):
    em("net", "ip addr del 1.1.1.1/32 dev lo; ip route add blackhole 1.1.1.1")
    try:
        sobe(a, False)
        return e(saida() == W1, "cortou a internet que funcionava")
    finally:
        em("net", "ip route del blackhole 1.1.1.1; ip addr add 1.1.1.1/32 dev lo")


@L("Um só link com 70% de perda (R19)", "a conexão aberta e a rota ficam", g2={"enabled": False})
def _(a, b, doc):
    servidores.abrir("tcp", 5701)
    c = conecta("pc", X, 5701)
    em("isp1", "tc qdisc replace dev sobe root netem loss 70%")
    sobe(a, False, 20)
    em("isp1", "tc qdisc del dev sobe root")
    ok = c.viva(15)
    c.fecha()
    return e(ok, "a conexão caiu") + e("default" in no.sh("ip route show default"), "sem rota")


# ---------- open connections ----------
@L("Principal cai com um download em andamento", "o download para, e a nova tentativa abre na hora pelo reserva")
def _(a, b, doc):
    servidores.abrir("tcp", 5702)
    c = conecta("pc", X, 5702)
    cai(1)
    sobe(a, False)
    ate(3, lambda: saida() == W2, "saída pelo reserva")
    d = conecta("pc", X, 5702, wait=3)
    ok = d.viva()
    c.fecha(), d.fecha()
    return e(ok and d.who[1] == W2, f"nova conexão: {d.who}")


@L("Principal cai no meio de uma chamada UDP que não para de falar (R16)", "a chamada continua pelo reserva sem o telefone reiniciar")
def _(a, b, doc):
    servidores.abrir("udp", 5703)
    with dentro("pc"):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.connect((X, 5703)), s.settimeout(0.2)

    def who():
        s.send(b"oi")
        try:
            return json.loads(s.recv(500))[1]
        except (TimeoutError, OSError):
            return None
    first = ate(3, who) is not None and who()
    cai(1)
    t = ate(12, lambda: who() == W2, "chamada pelo reserva")
    s.close()
    return e(first == W1, f"começou por {first}") + e(t < 10, f"levou {t:.1f} s")


@L("Principal cai com conexões abertas pelo reserva", "as do reserva não caem", rules=[{**LAN, "gateway": "RES", "source": {"addresses": ["192.168.50.12"]}}, SAIDA])
def _(a, b, doc):
    doc["firewall"]["rules"][0]["gateway"] = b["id"]
    no.aplica(doc)
    servidores.abrir("tcp", 5704)
    c = conecta("pc", X, 5704, "192.168.50.12")
    cai(1)
    sobe(a, False)
    time.sleep(1)
    ok = c.viva()
    c.fecha()
    return e(c.who[1] == W2, "não estava no reserva") + e(ok, "caiu")


@L("Principal cai com conexões entre a rede local e a DMZ", "elas não caem")
def _(a, b, doc):
    servidores.abrir("tcp", 5705)
    c = conecta("pc", "192.168.60.10", 5705)
    cai(1)
    sobe(a, False)
    time.sleep(1)
    ok = c.viva()
    c.fecha()
    return e(ok, "caiu")


# ---------- coming back ----------
def quem_volta(situacao, esperado, take_back, check, **k):
    @L(situacao, esperado, g1={"take_back": take_back}, **k)
    def _(a, b, doc):
        cai(1)
        sobe(a, False)
        ate(4, lambda: saida() == W2, "saída pelo reserva")
        held = check(None, a, b, doc)
        volta(1)
        sobe(a, True, 45)
        ate(4, lambda: saida() == W1, "volta ao principal")
        time.sleep(1.5)
        return check(held, a, b, doc)


def tcp_aberta(want):
    def check(held, a, b, doc):
        if held is None:
            servidores.abrir("tcp", 5706)
            return conecta("pc", X, 5706)
        ok = held.viva(2)
        held.fecha()
        return e(held.who[1] == W2, f"começou por {held.who[1]}") + e(ok is want, "caiu" if want else "continuou no reserva")
    return check


def fala_udp(want):
    def check(held, a, b, doc):
        if held is None:
            servidores.abrir("udp", 5707)
            with dentro("pc"):
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect((X, 5707)), s.settimeout(0.5)
            stop = threading.Event()

            def keep():                                     # a phone never stops talking
                while not stop.wait(0.3):
                    with contextlib.suppress(OSError):
                        s.send(b"oi")
            threading.Thread(target=keep, daemon=True).start()
            return s, stop
        s, stop = held
        stop.set()
        time.sleep(0.4)
        s.setblocking(False)
        with contextlib.suppress(BlockingIOError):
            while s.recv(500):
                pass
        s.settimeout(1)
        s.send(b"oi")
        got = json.loads(s.recv(500))[1]
        s.close()
        return e(got == want, f"a chamada está em {got}")
    return check


def entrada(held, a, b, doc):
    if held is None:
        servidores.abrir("tcp", 5708)
        return conecta("net", W2, 5708, "177.10.0.5")
    ok = held.viva(2)
    held.fecha()
    return e(ok, "o visitante caiu")


quem_volta("Principal volta com um download aberto no reserva", "novas conexões voltam ao principal, e o download termina no reserva", False, tcp_aberta(True))
quem_volta("Principal volta, com a opção de trazer as conexões ligada (R16)", "a conexão do reserva é encerrada para recomeçar pelo principal", True, tcp_aberta(False))
quem_volta("Principal volta com uma chamada UDP aberta, sem a opção (R16)", "a chamada fica no reserva enquanto falar", False, fala_udp(W2))
quem_volta("Principal volta com uma chamada UDP aberta, com a opção ligada (R16)", "a chamada passa ao principal sozinha", True, fala_udp(W1))
quem_volta("Principal volta com a opção ligada e um visitante num serviço publicado no reserva (R16)", "o visitante não cai", True, entrada,
           fw={"port_forwards": [{"id": "s", "interface": "wan2", "external_port": "5708", "target": "192.168.50.20"}]})


@L("Principal volta com a opção ligada e uma regra que manda um computador pelo reserva (R16)", "a conexão dele não cai", g1={"take_back": True},
   rules=[{**LAN, "source": {"addresses": ["192.168.50.12"]}}, SAIDA])
def _(a, b, doc):
    doc["firewall"]["rules"][0]["gateway"] = b["id"]
    no.aplica(doc)
    cai(1)
    sobe(a, False)
    servidores.abrir("tcp", 5709)
    c = conecta("pc", X, 5709, "192.168.50.12")
    volta(1)
    sobe(a, True, 45)
    time.sleep(1.5)
    ok = c.viva()
    c.fecha()
    return e(c.who[1] == W2 and ok, "caiu")


@L("Regra manda pelo principal, ele cai, e depois volta com a conexão aberta no reserva", "a conexão aberta no reserva não é partida ao meio",
   rules=[{**LAN, "gateway": "PRI"}])
def _(a, b, doc):
    doc["firewall"]["rules"][0]["gateway"] = a["id"]
    no.aplica(doc)
    cai(1)
    sobe(a, False)
    ate(4, lambda: saida() == W2, "saída pelo reserva")
    servidores.abrir("tcp", 5710)
    c = conecta("pc", X, 5710)
    volta(1)
    sobe(a, True, 45)
    time.sleep(1.5)
    ok = c.viva()
    c.fecha()
    return e(c.who[1] == W2, f"começou por {c.who[1]}") + e(ok, "a conexão quebrou") + e(saida() == W1, "as novas não voltaram")


@L("Principal volta e cai de novo dentro da carência", "o tráfego não volta antes da hora")
def _(a, b, doc):
    cai(1)
    sobe(a, False)
    volta(1)
    time.sleep(8)
    early = no.estado()["gateways"][a["id"]]["up"]
    cai(1)
    time.sleep(3)
    return e(not early, "voltou antes de provar que está estável") + e(saida() == W2, "saiu do reserva")


@L("Principal volta", "só recebe tráfego depois de cerca de 20 s sem falha")
def _(a, b, doc):
    cai(1)
    sobe(a, False)
    volta(1)
    t = sobe(a, True, 45)
    return e(18 <= t <= 30, f"levou {t:.1f} s") + e(ate(3, lambda: saida() == W1) < 3, "não voltou")


@L("Link que cai duas vezes em 10 minutos", "a segunda volta espera o dobro")
def _(a, b, doc):
    took = []
    for _ in range(2):
        cai(1)
        sobe(a, False)
        volta(1)
        took.append(sobe(a, True, 70))
    return e(took[1] > took[0] * 1.6, f"{took[0]:.0f} s e {took[1]:.0f} s")


# ---------- what else uses the links ----------
PUBLICADO = {"port_forwards": [{"id": i, "interface": i, "external_port": "80", "target": "192.168.50.20"} for i in ("wan1", "wan2")]}


@L("Serviço publicado nos dois links, principal fora (R11)", "continua abrindo pelo reserva", fw=PUBLICADO)
def _(a, b, doc):
    cai(1)
    sobe(a, False)
    return confere_todas({f"tcp net@177.10.0.5>{W2}:80": "abre srv de 177.10.0.5"})


@L("Serviço publicado nos dois links, reserva fora (R11)", "continua abrindo pelo principal", fw=PUBLICADO)
def _(a, b, doc):
    cai(2)
    sobe(b, False)
    return confere_todas({f"tcp net@177.10.0.5>{W1}:80": "abre srv de 177.10.0.5"})


@L("Visitante conectado pelo reserva quando o principal cai (R11)", "o visitante não cai", fw={"port_forwards": [{"id": "s", "interface": "wan2", "external_port": "5711", "target": "192.168.50.20"}]})
def _(a, b, doc):
    servidores.abrir("tcp", 5711)
    c = conecta("net", W2, 5711)
    cai(1)
    sobe(a, False)
    time.sleep(1)
    ok = c.viva()
    c.fecha()
    return e(ok, "caiu")


@L("Regra manda um computador pelo reserva e o reserva cai", "ele sai pelo principal em vez de ficar sem internet", rules=[{**LAN, "gateway": "RES"}])
def _(a, b, doc):
    doc["firewall"]["rules"][0]["gateway"] = b["id"]
    no.aplica(doc)
    before = saida()
    cai(2)
    sobe(b, False)
    time.sleep(0.5)
    return e(before == W2, f"antes saía por {before}") + e(saida() == W1, "ficou sem internet")


@L("Regra manda um computador pelo reserva, que cai e volta", "ele volta a usar o reserva", rules=[{**LAN, "gateway": "RES"}])
def _(a, b, doc):
    doc["firewall"]["rules"][0]["gateway"] = b["id"]
    no.aplica(doc)
    cai(2)
    sobe(b, False)
    volta(2)
    sobe(b, True, 45)
    time.sleep(0.5)
    return e(saida() == W2, "não voltou ao reserva")


@L("Dois links dividindo a carga e um cai", "todas as conexões novas saem pelo que ficou", g2={"tier": 1})
def _(a, b, doc):
    servidores.abrir("tcp", 5712)
    cai(1)
    sobe(a, False)
    time.sleep(0.5)
    got = {conecta("pc", f"104.16.0.{n}", 5712, wait=2).who[1] for n in range(1, 13)}
    return e(got == {W2}, str(got))


@L("Dois links dividindo a carga, um cai e volta", "a divisão recomeça", g2={"tier": 1})
def _(a, b, doc):
    servidores.abrir("tcp", 5713)
    cai(1)
    sobe(a, False)
    volta(1)
    sobe(a, True, 45)
    time.sleep(0.5)
    got = [conecta("pc", f"104.16.0.{n}", 5713, wait=2).who[1] for n in range(1, 41)]
    return e(min(got.count(W1), got.count(W2)) >= 8, f"{got.count(W1)} e {got.count(W2)}")


@L("Conexões do link que ficou, quando o outro da divisão cai", "elas não caem", g2={"tier": 1})
def _(a, b, doc):
    servidores.abrir("tcp", 5714)
    kept = [c for n in range(1, 21) if (c := conecta("pc", f"104.16.0.{n}", 5714, wait=2)).who[1] == W2]
    cai(1)
    sobe(a, False)
    time.sleep(1)
    dead = sum(not c.viva() for c in kept)
    [c.fecha() for c in kept]
    return e(kept and not dead, f"{dead} de {len(kept)} caíram")


# ---------- configuration in the middle of a failure ----------
@L("Gravar uma regra com o principal fora", "o tráfego continua no reserva")
def _(a, b, doc):
    cai(1)
    sobe(a, False)
    doc["firewall"]["rules"].insert(0, {"id": "nova", "action": "drop", **tcp("81")})
    no.aplica(doc)
    return e(not no.estado()["gateways"][a["id"]]["up"], "deu o principal como bom") + e(saida() == W2, "saiu do reserva")


@L("Trocar a prioridade dos links com os dois no ar", "o tráfego novo passa ao novo principal e a conexão aberta não cai")
def _(a, b, doc):
    servidores.abrir("tcp", 5715)
    c = conecta("pc", X, 5715)
    doc["gateways"][0]["tier"], doc["gateways"][1]["tier"] = 2, 1
    no.aplica(doc)
    ok = c.viva()
    c.fecha()
    return e(saida() == W2, "não trocou") + e(ok, "a conexão aberta caiu")


@L("Desativar o link em uso pelo painel", "o tráfego passa ao outro")
def _(a, b, doc):
    doc["gateways"][0]["enabled"] = False
    no.aplica(doc)
    return e(saida() == W2, "ficou sem internet")


@L("Apagar o link reserva com o principal no ar", "nada muda na navegação")
def _(a, b, doc):
    doc["gateways"] = doc["gateways"][:1]
    no.aplica(doc)
    return e(saida() == W1, "ficou sem internet") + e("lookup 102" not in no.sh("ip rule"), "sobrou regra do link apagado")


@L("Apagar o link principal com ele fora do ar", "o reserva continua")
def _(a, b, doc):
    cai(1)
    sobe(a, False)
    doc["gateways"] = doc["gateways"][1:]
    no.aplica(doc)
    return e(ate(5, lambda: saida() == W2) < 5, "ficou sem internet")


@L("Alguém apaga a rota de saída pelo terminal", "o ARGOS recoloca em até 7 s")
def _(a, b, doc):
    no.sh("ip route del default")
    t = ate(9, lambda: saida() == W1, "rota de volta")
    return e(t < 7, f"levou {t:.1f} s")


@L("Alguém apaga a regra de rota do reserva pelo terminal", "o ARGOS recoloca sozinho")
def _(a, b, doc):
    no.sh("ip rule del pref 1102")
    ate(9, lambda: "\n1102:" in no.sh("ip rule"), "regra de volta")
    return []


@L("Dez quedas e voltas curtas seguidas do principal (R17)", "o tráfego fica no reserva, sem ficar indo e voltando")
def _(a, b, doc):
    since = len(no.pede("state", since=0)["events"])
    for _ in range(10):
        cai(1)
        time.sleep(1.5)
        volta(1)
        time.sleep(0.7)
    ups = sum("Principal voltou" in m for m in eventos(since))
    return e(ups == 0, f"voltou {ups} vezes") + e(saida() == W2, "não está no reserva")


@L("Cabo do principal solto e recolocado (R20)", "o link volta sozinho")
def _(a, b, doc):
    no.cabo("wan0", False)
    sobe(a, False)
    no.cabo("wan0", True)
    sobe(a, True, 45)
    ate(5, lambda: saida() == W1, "volta ao principal")
    return []


@L("Avisos de queda e volta", "cada mudança gera um aviso com o nome do link e o motivo, sem repetir")
def _(a, b, doc):
    since = len(no.pede("state", since=0)["events"])
    no.cabo("wan0", False)
    sobe(a, False)
    time.sleep(2)
    got = eventos(since)
    fell = [m for m in got if "caiu" in m]
    return e(len(fell) == 1 and "Principal" in fell[0] and "cabo" in fell[0], str(got)) + e(sum("saindo por" in m for m in got) == 1, str(got))


@L("Terceiro link como segunda reserva", "com os dois primeiros fora, ele assume", g1={"tier": 1}, g2={"tier": 3},
   mais=({**G2, "id": "x", "interface": "dmz", "address": "192.168.60.10", "monitor": "192.168.60.10", "tier": 2, "interval_s": 0.5},), ifs={"dmz": {"role": "wan"}})
def _(a, b, doc):
    cai(1)
    sobe(a, False)
    time.sleep(0.5)
    r = no.sh("ip route show default")
    return e("dev dmz0" in r, f"rota: {r}")


# ---------- IPv6 ----------
@L("IPv6 do principal cai e o IPv4 continua (R25)", "o IPv4 não é afetado", mais=({**G6, "id": "g6x", "interval_s": 0.5},))
def _(a, b, doc):
    servidores.abrir("tcp", 5716)
    c = conecta("pc", X, 5716)
    em("isp1", "nft add table inet corte; nft add chain inet corte f '{ type filter hook forward priority 0; }'; nft add rule inet corte f meta nfproto ipv6 drop")
    ate(12, lambda: not no.estado()["gateways"]["g6x"]["up"], "queda do IPv6")
    ok = c.viva()
    c.fecha()
    return e(ok, "o IPv4 caiu") + e(saida() == W1, "o IPv4 mudou de link")


@L("IPv4 do principal cai e o IPv6 continua", "o IPv6 fica no link dele", mais=({**G6, "id": "g6y", "interval_s": 0.5},))
def _(a, b, doc):
    em("isp1", "nft add table inet corte; nft add chain inet corte f '{ type filter hook forward priority 0; }'; nft add rule inet corte f meta nfproto ipv4 drop")
    sobe(a, False)
    return e(no.estado()["gateways"]["g6y"]["up"], "o IPv6 caiu junto") + confere_todas({"tcp pc>[2600:9::9]:80": "abre net"})
