"""Bandwidth: links with a speed, classes and a ceiling per address, measured with real traffic."""
from comum import *

area("BW")
FAST = tuple({**g, "interval_s": 0.5, "latency_down_ms": 2000} for g in (G1, G2))
SECONDS = float(os.environ.get("REDE_BANDA", 2.5))
_ports = {}


def serve(port):
    """Answers on every machine outside and in the DMZ: d sends without end, u swallows."""
    def talk(s):
        with s:
            try:
                if s.recv(1) == b"d":
                    while True:
                        s.sendall(bytes(65536))
                while s.recv(65536):
                    pass
            except OSError:
                pass

    def wait(srv):
        while True:
            c = srv.accept()[0]
            threading.Thread(target=talk, args=(c,), daemon=True).start()
    if port not in _ports:
        for ns in ("net", "dmz", "srv"):
            for fam in (socket.AF_INET, socket.AF_INET6):
                with dentro(ns):
                    s = socket.socket(fam)
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                if fam == socket.AF_INET6:
                    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                s.bind(("", port)), s.listen(64)
                threading.Thread(target=wait, args=(s,), daemon=True).start()
        _ports[port] = True


def mede(*flows, during=None):
    """flows: (way, namespace, destination, port[, source[, connections]]). Returns kbit/s of each, all at the same time."""
    total, start = [0] * len(flows), time.monotonic()
    stop = start + 1.5 + SECONDS

    def one(n, way, ns, dest, port, src=None, *_):
        with dentro(ns):
            s = socket.socket(socket.AF_INET6 if ":" in dest else socket.AF_INET)
        with s:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 32768)
            s.settimeout(3)
            try:
                if src:
                    s.bind((src, 0))
                s.connect((dest, port)), s.sendall(way.encode())
                while time.monotonic() < stop:
                    size = len(s.recv(65536)) if way == "d" else s.send(bytes(8192))
                    if time.monotonic() > start + 1.5:
                        total[n] += size
            except OSError:
                pass
    for f in flows:
        serve(f[3])
    threads = [threading.Thread(target=one, args=(n, *f)) for n, f in enumerate(flows) for _ in range(f[5] if len(f) > 5 else 1)]
    for t in threads:
        t.start()
    if during:
        time.sleep(0.7), during()
    for t in threads:
        t.join()
    return [t * 8 // 1000 // SECONDS for t in total]


def perto(got, want, slack=0.2):
    return want * (1 - slack) <= got <= want * (1 + slack)


def quer(names, got, wants, slack=0.2):
    return [f"{n}: {g:.0f} kbit/s, esperado {w}" for n, g, w in zip(names, got, wants)
            if not (g >= w[0] and g <= w[1] if isinstance(w, tuple) else perto(g, w, slack))]


def prepara():
    no.ligar()
    no.aplica(conf(gateways=FAST))
    no.pede("start")


L1 = {"interface": "wan1", "download_kbit": 20000, "upload_kbit": 8000}
L2 = {"interface": "wan2", "download_kbit": 10000, "upload_kbit": 4000}
LIVRE = 60000                                              # more than any ceiling here: nothing is holding it
PC, PC2, SRV = "192.168.50.10", "192.168.50.11", "192.168.50.20"
VOZ, RESTO = {"id": "voz", "priority": 1, "min_pct": 20}, {"id": "resto", "priority": 6, "min_pct": 5}


def q(rules=(SAIDA,), **k):
    return conf(rules=rules, gateways=k.pop("gateways", FAST), packages=["qos"], qos=k)


def B(situacao, esperado, doc, *flows, wants, slack=0.2, antes=None):
    def run():
        no.aplica(doc)
        if antes:
            antes()
        got = mede(*flows)
        bad = quer([f"{f[1]} {f[0]}" for f in flows], got, wants, slack)
        return bad and quer([f"{f[1]} {f[0]}" for f in flows], mede(*flows), wants, slack)      # a busy machine measures low
    Caso("BW", situacao, esperado, run)


def lim(clients, down, up, id_="lim", **k):
    return {"id": id_, "clients": list(clients), "download_kbit": down, "upload_kbit": up, **k}


def D(ns="pc", dest=X, port=5000, src=None, n=1):
    return ("d", ns, dest, port, src, n)


def U(ns="pc", dest=X, port=5000, src=None, n=1):
    return ("u", ns, dest, port, src, n)


B("Banda sem nenhuma configuração", "nada é segurado", conf(gateways=FAST), D(), wants=[(LIVRE, 1e9)])
B("Link com velocidade informada, um computador baixando", "usa a velocidade inteira do link", q(links=[L1]), D(), wants=[20000])
B("Link com velocidade informada, um computador enviando", "respeita a velocidade de envio", q(links=[L1]), U(), wants=[8000])
B("Baixar e enviar ao mesmo tempo", "um não atrapalha o outro", q(links=[L1]), D(), U("pc2"), wants=[20000, 8000], slack=0.3)
B("Dois computadores baixando", "cada um fica com metade", q(links=[L1]), D(), D("pc2"), wants=[10000, 10000], slack=0.3)
B("Um computador com 12 downloads e outro com 1", "a divisão continua meio a meio", q(links=[L1]), D(n=12), D("pc2"), wants=[10000, 10000], slack=0.3)
B("Um computador enviando com 12 conexões e outro com 1", "a divisão continua meio a meio", q(links=[L1]), U(n=12), U("pc2"), wants=[4000, 4000], slack=0.35)
B("Rede local para a DMZ com o link limitado", "tráfego interno não é segurado", q(links=[L1]), D(dest="192.168.60.10"), wants=[(LIVRE, 1e9)])
B("Só o primeiro link com velocidade, e uma regra manda pelo segundo", "o segundo não é segurado",
  q(rules=[{**LAN, "gateway": "g2"}], links=[L1]), D(), wants=[(LIVRE, 1e9)])
B("Dois links com velocidades diferentes", "cada um respeita a sua",
  q(rules=[{**LAN, "gateway": "g2", "source": {"addresses": [PC2]}}, SAIDA], links=[L1, L2]), D(), D("pc2"), wants=[20000, 10000])
B("Limite para um computador", "ele fica no limite e o outro não", q(limits=[lim([PC], 3000, 1500)]), D(), D("pc2"), wants=[3000, (LIVRE, 1e9)])
B("Limite de envio para um computador", "ele fica no limite e o outro não", q(limits=[lim([PC], 3000, 1500)]), U(), U("pc2"), wants=[1500, (LIVRE / 2, 1e9)])
B("Limite para um computador que abre 20 downloads", "a soma respeita o limite", q(limits=[lim([PC], 3000, 1500)]), D(n=20), wants=[3000], slack=0.3)
B("Limite para uma rede inteira", "cada endereço tem o seu limite, e não um para todos", q(limits=[lim(["192.168.50.0/27"], 4000, 2000)]), D(), D("pc2"), wants=[4000, 4000])
B("Limite da rede com um computador que tem outro maior", "vale o mais específico",
  q(limits=[lim(["192.168.50.0/27"], 3000, 1500), lim([PC2], 9000, 3000, "chefe")]), D(), D("pc2"), wants=[3000, 9000])
B("Limite por aparelho com um download em cada link (R09)", "a soma dos dois links respeita o limite, e não o dobro",
  q(rules=[{**tcp("5001"), "gateway": "g2"}, SAIDA], limits=[lim([PC], 4000, 2000)]), D(), D(port=5001), wants=[(500, 3500), (500, 3500)])


def soma():
    no.aplica(q(rules=[{**tcp("5001"), "gateway": "g2"}, SAIDA], limits=[lim([PC], 4000, 2000)]))
    d, u = sum(mede(D(), D(port=5001))), sum(mede(U(), U(port=5001)))
    return quer(["baixar", "enviar"], [d, u], [4000, 2000], 0.25)


Caso("BW", "Limite por aparelho com dois links somados, nos dois sentidos (R09)", "baixar soma 4 Mbit/s e enviar soma 2 Mbit/s", soma)
B("Aparelho limitado abrindo a DMZ", "o limite é só da internet", q(limits=[lim([PC], 3000, 1500)]), D(dest="192.168.60.10"), wants=[(LIVRE, 1e9)])
B("Limite em IPv6", "vale para o endereço IPv6 do computador", conf(gateways=(*FAST, G6), packages=["qos"], qos={"limits": [lim(["2001:db8:50::10/124"], 3000, 1500), lim(["2001:db8:50::a/128"], 3000, 1500, "p")]}),
  D(dest="2600:9::9", src="2001:db8:50::a"), wants=[3000])
B("Limite junto com a velocidade do link", "o limitado fica no dele e o outro usa o que sobra", q(links=[L1], limits=[lim([PC], 3000, 1500)]), D(), D("pc2"), wants=[3000, 17000], slack=0.25)

PRIO = [{**tcp("5001"), "qos_class": "voz"}, {**tcp("5002"), "qos_class": "resto"}, SAIDA]
B("Classe com prioridade disputando com a que tem menos", "a prioritária passa na frente e a outra não para", q(PRIO, links=[L1], classes=[VOZ, RESTO]),
  D(port=5001), D("pc2", port=5002), wants=[(13000, 21000), (500, 7000)])
B("Classe com prioridade, enviando", "a prioritária passa na frente e a outra não para", q(PRIO, links=[L1], classes=[VOZ, RESTO]),
  U(port=5001), U("pc2", port=5002), wants=[(5000, 8800), (150, 3000)])
B("Classe prioritária parada", "a outra usa o link todo", q(PRIO, links=[L1], classes=[VOZ, RESTO]), D(port=5002), wants=[20000])
B("Classe com teto", "ela não passa do teto, mesmo com o link livre", q(PRIO, links=[L1], classes=[VOZ, {**RESTO, "max_pct": 25}]), D(port=5002), wants=[5000])
B("Classe padrão para o que não tem regra", "o resto do tráfego respeita o teto dela", q([{**tcp("5001"), "qos_class": "voz"}, SAIDA], links=[L1], classes=[VOZ, {**RESTO, "max_pct": 25}], default_class="resto"),
  D(), wants=[5000])
B("Classe desligada", "a regra que a usa continua liberando, sem teto", q(PRIO, links=[L1], classes=[VOZ, {**RESTO, "max_pct": 25, "enabled": False}]), D(port=5002), wants=[20000])
B("Visitante baixando de um servidor publicado", "respeita a velocidade de envio do link",
  conf(gateways=FAST, packages=["qos"], qos={"links": [L1]}, fw={"port_forwards": [{"id": "p", "interface": "wan1", "external_port": "5000", "target": SRV}]}),
  D("net", dest=W1), wants=[8000])


def B2(situacao, esperado):
    return lambda f: Caso("BW", situacao, esperado, f)


@B2("Limite mudado com um download em andamento", "o download passa para a velocidade nova sem cair")
def _():
    no.aplica(q(limits=[lim([PC], 3000, 1500)]))
    got = mede(D(), during=lambda: no.aplica(q(limits=[lim([PC], 9000, 1500)])))
    return quer(["baixar"], got, [9000], 0.25)


@B2("Velocidade do link mudada com um download em andamento", "o download passa para a velocidade nova sem cair")
def _():
    no.aplica(q(links=[L1]))
    got = mede(D(), during=lambda: no.aplica(q(links=[{**L1, "download_kbit": 6000}])))
    return quer(["baixar"], got, [6000], 0.25)


@B2("Regra comum gravada com limites ativos", "o limite continua valendo")
def _():
    no.aplica(q(limits=[lim([PC], 3000, 1500)]))
    got = mede(D(), during=lambda: no.aplica(q(rules=[{"action": "drop", **tcp("81")}, SAIDA], limits=[lim([PC], 3000, 1500)])))
    return quer(["baixar"], got, [3000])


@B2("Link principal cai com limite por aparelho", "o limite vale também no segundo link")
def _():
    no.aplica(q(limits=[lim([PC], 3000, 1500)]))
    servidores.abrir("tcp", 80)
    em("isp1", "ip link set sobe down")
    try:
        ate(12, lambda: (sonda(f"tcp pc>{X}:80")[1] or ["", ""])[1] == W2, "saída pelo reserva")
        return quer(["baixar"], mede(D()), [3000])
    finally:
        em("isp1", "ip link set sobe up; ip route replace default via 10.255.1.1")
        ate(90, lambda: no.estado()["gateways"]["g1"]["up"], "link de volta")


@B2("Controle de banda desligado", "tudo volta à velocidade normal e nada sobra no sistema")
def _():
    no.aplica(q(links=[L1], classes=[VOZ], limits=[lim([PC], 3000, 1500)]))
    no.aplica(conf(gateways=FAST))
    left = no.sh("tc qdisc show; nft list tables; ip -br link")
    return quer(["baixar"], mede(D()), [(LIVRE, 1e9)]) + [f"sobrou {x}" for x in ("htb", "cake", "argos_qos", "argosup", "argosd") if x in left]


@B2("Alguém enchendo o link enquanto outro joga ou fala", "o tempo de resposta do outro fica abaixo de 60 ms")
def _():
    no.aplica(q(links=[{**L1, "download_kbit": 10000, "upload_kbit": 3000}]))
    servidores.abrir("udp", 5999)
    times = []

    def ask():
        for _ in range(20):
            t = time.monotonic()
            if sonda(f"udp pc2>{X}:5999")[0] == "abre":
                times.append((time.monotonic() - t) * 1000)
            time.sleep(0.05)
    mede(D(n=4), U(n=4), during=ask)
    times.sort()
    return [] if len(times) > 15 and times[len(times) * 9 // 10] < 60 else [f"{len(times)} respostas, {times[-3:]} ms"]


@B2("Cem limites de uma vez", "a configuração entra em menos de 10 s e o limite vale")
def _():
    t = time.monotonic()
    no.aplica(q(limits=[lim([f"192.168.50.{n}"], 3000, 1500, f"l{n}") for n in range(2, 102)]))
    took = time.monotonic() - t
    return ([] if took < 10 else [f"levou {took:.1f} s"]) + quer(["baixar"], mede(D()), [3000])


def recusa(situacao, words, **k):
    NAO(situacao, q(**k), words)


recusa("Garantias das classes somando mais de 100%", "100%", links=[L1], classes=[{**VOZ, "min_pct": 60}, {**RESTO, "min_pct": 50}])
recusa("Classe com garantia maior que o teto", "acima do máximo", links=[L1], classes=[{**VOZ, "min_pct": 60, "max_pct": 20}])
recusa("Velocidade de link para a rede local", "link", links=[{**L1, "interface": "lan"}])
recusa("Limite para uma rede grande demais", "1024", limits=[lim(["10.0.0.0/8"], 3000, 1500)])
NAO("Regra que usa uma classe que não existe", q(rules=[{**LAN, "qos_class": "nada"}], links=[L1]), "não existe")
