"""Complaints of other firewalls that are about editing: order, names, words the packet filter reserves, a link with no public address."""
from comum import *

area("DV")
PC, PC2, SRV = "192.168.50.10", "192.168.50.11", "192.168.50.20"


def prepara():
    no.ligar()
    no.aplica(conf())


def e(ok, what):
    return [] if ok else [what]


def ordem():
    found = re.findall(r'name "?r_(\w+)"?', no.sh("nft list chain inet argos forward"))
    return [x for x in found if x != "default"]


def D(situacao, esperado):
    return lambda f: Caso("DV", situacao, esperado, f)


def muitas(*ids):
    return conf(rules=[{**tcp(str(4000 + int(i[1:]))), "id": i, "action": "drop"} for i in ids] + [SAIDA])


@D("Várias regras apagadas de uma vez (R02)", "as que ficam continuam na mesma ordem")
def _():
    no.aplica(muitas(*[f"n{n}" for n in range(1, 21)]))
    left = [f"n{n}" for n in range(1, 21) if n not in (2, 3, 7, 11, 19)]
    no.aplica(muitas(*left))
    return e(ordem()[:15] == left, str(ordem())) + confere_todas({f"tcp pc>{X}:4007": "abre", f"tcp pc>{X}:4008": "barra"})


@D("Regra criada no topo da lista (R02)", "ela vale primeiro e as outras não trocam de lugar")
def _():
    base = [f"n{n}" for n in range(1, 11)]
    no.aplica(muitas(*base))
    doc = muitas(*base)
    doc["firewall"]["rules"].insert(0, {"id": "topo", "action": "allow", **tcp("4005")})
    no.aplica(doc)
    return e(ordem()[:11] == ["topo", *base], str(ordem())) + confere_todas({f"tcp pc>{X}:4005": "abre", f"tcp pc>{X}:4006": "barra"})


@D("Regra arrastada do fim para o meio (R02)", "só ela muda de lugar")
def _():
    base = [f"n{n}" for n in range(1, 11)]
    no.aplica(muitas(*base))
    moved = [*base[:3], "n10", *base[3:9]]
    no.aplica(muitas(*moved))
    return e(ordem()[:10] == moved, str(ordem()))


@D("Apagar regras de uma interface (R02)", "a ordem das regras da outra não muda")
def _():
    rules = [{"id": f"{i}{n}", "action": "drop", "interfaces": [i], "protocol": "tcp", "destination": {"ports": [str(4100 + n)]}} for n in range(5) for i in ("lan", "dmz")]
    no.aplica(conf(rules=rules + [SAIDA]))
    no.aplica(conf(rules=[r for r in rules if r["id"] not in ("lan1", "lan3")] + [SAIDA]))
    return e([x for x in ordem() if x.startswith("dmz")] == [f"dmz{n}" for n in range(5)], str(ordem()))


def grupo(id_="chefia", nome="Chefia", valores=(PC,)):
    return {"aliases": [{"id": id_, "kind": "address", "description": nome, "values": list(valores)}]}


@D("Nome de um grupo em uso trocado (R05)", "as regras continuam valendo e a conexão aberta não cai")
def _():
    no.aplica(conf(rules=[usa("chefia")], fw=grupo()))
    servidores.abrir("tcp", 80)
    c = conecta("pc", X, 80, PC)
    no.aplica(conf(rules=[usa("chefia")], fw=grupo(nome="Diretoria")))
    ok = c.viva()
    c.fecha()
    return e(ok, "caiu") + confere_todas({f"tcp pc@{PC}>{X}:80": "abre", f"tcp pc2>{X}:80": "barra"})


NAO("Grupo apagado enquanto uma regra ainda o usa (R05)", conf(rules=[usa("chefia")]), "não existe")
NAO("Grupo de portas apagado enquanto uma regra ainda o usa (R05)", conf(rules=[{**LAN, "protocol": "tcp", "destination": {"port_aliases": ["web"]}}]), "não existe")


@D("Conteúdo de um grupo mudado, com três regras que o usam (R07)", "as três passam a valer para o computador novo na mesma gravação")
def _():
    rules = [{**usa("g"), "protocol": "tcp", "destination": {"ports": [p]}} for p in ("80", "81", "82")]
    no.aplica(conf(rules=rules, fw=grupo("g")))
    no.aplica(conf(rules=rules, fw=grupo("g", valores=[PC2])))
    return confere_todas({**{f"tcp pc2>{X}:{p}": "abre" for p in (80, 81, 82)}, **{f"tcp pc@{PC}>{X}:{p}": "barra" for p in (80, 81, 82)}})


RESERVADAS = ("accept", "drop", "table", "chain", "set", "ip", "tcp", "counter", "log", "any", "inet", "map", "jump", "mark", "meta", "ct")


@D("Regras com nomes que são palavras do filtro de pacotes: accept, drop, table... (R06)", "carregam e cada uma vale")
def _():
    no.aplica(conf(rules=[{**tcp(str(4200 + n)), "id": w, "action": "drop"} for n, w in enumerate(RESERVADAS)] + [SAIDA]))
    return confere_todas({**{f"tcp pc>{X}:{4200 + n}": "barra" for n in range(len(RESERVADAS))}, f"tcp pc>{X}:80": "abre"})


@D("Grupos com nomes que são palavras do filtro de pacotes (R06)", "carregam e cada um vale")
def _():
    no.aplica(conf(rules=[{**usa(w), "protocol": "tcp", "destination": {"ports": [str(4200 + n)]}} for n, w in enumerate(RESERVADAS)],
                   fw={"aliases": [{"id": w, "kind": "address", "values": [PC]} for w in RESERVADAS]}))
    return confere_todas({**{f"tcp pc@{PC}>{X}:{4200 + n}": "abre" for n in range(len(RESERVADAS))}, f"tcp pc2>{X}:4200": "barra"})


@D("Interfaces chamadas any, drop e table (R06)", "carregam e a internet funciona")
def _():
    names = {"lan": "any", "dmz": "drop", "wan2": "table"}
    text = json.dumps(conf())
    for old, new in names.items():
        text = text.replace(f'"id": "{old}"', f'"id": "{new}"').replace(f'"interfaces": ["{old}"]', f'"interfaces": ["{new}"]').replace(f'"interface": "{old}"', f'"interface": "{new}"')
    no.aplica(json.loads(text))
    return confere_todas({f"tcp pc>{X}:80": "abre", f"tcp dmz>{X}:80": "barra"})


@D("Nome de regra com aspas, acentos, quebra de comando e símbolos (R06)", "carrega como simples texto, e nada é executado")
def _():
    names = ['Regra "do João"', "a; drop table inet argos", "$(touch /run/furo)", "`id`", "ação — 50% #1 \\ {}", "x" * 120]
    no.aplica(conf(rules=[{**tcp(str(4300 + n)), "action": "drop", "log": True, "description": t} for n, t in enumerate(names)] + [SAIDA]))
    return confere_todas({**{f"tcp pc>{X}:{4300 + n}": "barra" for n in range(len(names))}, f"tcp pc>{X}:80": "abre"}) + e("furo" not in no.sh("ls /run"), "executou")


NAO("Nome interno de regra com ponto e vírgula (R06)", conf(rules=[{**tcp("80"), "id": "a; flush ruleset"}, SAIDA]), "formato inválido")
NAO("Grupo que mistura portas e endereços (R06)", conf(fw={"aliases": [{"id": "g", "kind": "port", "values": ["80", "192.168.50.1"]}]}), "porta inválida")
NAO("Protocolo inventado (R06)", conf(rules=[{**LAN, "protocol": "tpc"}]), "protocolo inválido")
NAO("Endereço com máscara escrita errada (R06)", conf(rules=[de("192.168.50.0/255.255.0.255")]), "valor inválido")

ATRAS = {"wan1": {"addresses": {"a": ["198.51.100.2/24", "2001:db8:1::2/64"]}}, "wan2": {"addresses": {"a": ["100.70.1.2/24"]}}}
PF = {"port_forwards": [{"id": "s", "interface": "wan2", "external_port": "80", "target": SRV}]}


@D("Redirecionamento num link sem IP público, atrás de outro roteador (R15)", "o painel diz a causa e o que fazer, e só daquele link")
def _():
    no.aplica(conf(ifs=ATRAS, gateways=(G1,), fw=PF))
    w = [x for x in no.pede("status")["firewall"]["warnings"] if "IP público" in x]
    return e(len(w) == 1 and "wan2" in w[0] and "100.70.1.2" in w[0], str(w))


@D("Link sem IP público e nada publicado nele (R15)", "não aparece aviso à toa")
def _():
    no.aplica(conf(ifs=ATRAS, gateways=(G1,)))
    return e(not [x for x in no.pede("status")["firewall"]["warnings"] if "IP público" in x], "avisou à toa")


@D("Redirecionamento num link com IP público (R15)", "não aparece aviso")
def _():
    no.aplica(conf(fw=PF))
    return e(not [x for x in no.pede("status")["firewall"]["warnings"] if "IP público" in x], "avisou à toa")


# ---------- dynamic DNS: the module itself, with an invented provider ----------
class Provedor:
    """What the internet would answer, and what it was told."""

    def __init__(self, live, visto=None):
        sys.path.insert(0, str(HERE.parents[1]))
        import argos.modules.services as sv
        from types import SimpleNamespace
        self.sv, self.live, self.visto, self.recebeu, self.eventos = sv, live, visto, [], []
        self.gw = {"g1": {"up": True, "active": True}, "g2": {"up": True, "active": False}}
        self.agora = 1_800_000_000.0
        sv.SHARED = Path(tempfile.mkdtemp()) / "services.json"
        sv.addresses = lambda dev: [self.live[dev]] if self.live.get(dev) else []
        sv.time = SimpleNamespace(time=lambda: self.agora, monotonic=lambda: self.agora, sleep=time.sleep)
        sv.ddns.fetch = self.fetch
        self.m = sv.Services()
        self.papel = "standalone"

    def fetch(self, method, host, path, headers=None, body=None, device=None):
        if "trace" in path:
            if not self.visto:
                raise OSError("sem resposta")
            return 200, f"ip={self.visto}\n"
        self.recebeu.append((re.search(r"ip=([\d.]+)", path)[1], device))
        return 200, "OK"

    def passa(self, doc, vezes=3):
        from types import SimpleNamespace
        from argos.model import Config
        cfg = Config.parse_obj(doc)
        self.m.ctx = SimpleNamespace(node="a", get_config=lambda: cfg, state={"ha_role": self.papel, "gateways": self.gw},
                                     store=SimpleNamespace(event=lambda *x: self.eventos.append(x)))
        for _ in range(vezes):
            self.agora += 60
            self.m._ddns()

    def ativo(self, n):
        self.gw = {f"g{k}": {"up": k == n, "active": k == n} for k in (1, 2)}


DDNS = {"services": {"ddns": [{"id": "casa", "provider": "duckdns", "hostname": "escritorio.duckdns.org", "token": "inventado"}]}}
PUB = {"wan0": "177.10.0.5", "wan1": "45.33.32.156"}


@D("Link atrás de outro roteador e o serviço que diz o IP público sem responder (R23)", "o DDNS não publica o IP privado, e avisa uma vez")
def _():
    p = Provedor({"wan0": "192.168.1.7"})
    p.passa(conf(**DDNS), 10)
    return e(not p.recebeu, str(p.recebeu)) + e(len(p.eventos) == 1 and p.eventos[0][0] == "warn", str(p.eventos))


@D("Alguém no caminho responde um IP privado como se fosse o público (R23)", "o DDNS não publica, e avisa")
def _():
    p = Provedor({"wan0": "192.168.1.7"}, visto="10.0.0.9")
    p.passa(conf(**DDNS), 5)
    return e(not p.recebeu and bool(p.eventos), f"{p.recebeu} {p.eventos}")


@D("O IP público fica conhecido só depois (R23)", "o DDNS publica assim que souber, sem ninguém mexer")
def _():
    p = Provedor({"wan0": "192.168.1.7"})
    p.passa(conf(**DDNS), 5)
    p.visto = "177.10.0.5"
    p.passa(conf(**DDNS), 5)
    return e(p.recebeu == [("177.10.0.5", "wan0")], str(p.recebeu))


@D("Link principal cai, volta, e o DDNS está ligado (R24)", "o nome vai para o IP do segundo link e depois volta ao do primeiro, uma vez cada")
def _():
    p = Provedor(PUB)
    for n in (1, 2, 1):
        p.ativo(n)
        p.passa(conf(**DDNS), 4)
    return e(p.recebeu == [("177.10.0.5", "wan0"), ("45.33.32.156", "wan1"), ("177.10.0.5", "wan0")], str(p.recebeu))


@D("Dois nomes, um preso a cada link, e o segundo link cai (R24)", "nenhum dos nomes passa para o IP do outro link")
def _():
    two = [{**DDNS["services"]["ddns"][0], "id": f"n{n}", "hostname": f"link{n}.duckdns.org", "gateway": f"g{n}"} for n in (1, 2)]
    p = Provedor(PUB)
    p.passa(conf(services={"ddns": two}))
    p.ativo(1)
    p.passa(conf(services={"ddns": two}), 5)
    return e(set(p.recebeu) == {("177.10.0.5", "wan0"), ("45.33.32.156", "wan1")}
             and len(p.recebeu) == 2, str(p.recebeu))


@D("Dois firewalls com DDNS, e o reserva vê um link que o ativo não vê (R24)", "só o ativo publica")
def _():
    p = Provedor(PUB)
    p.papel = "backup"
    p.ativo(2)
    p.passa(par(**DDNS), 5)
    return e(not p.recebeu, str(p.recebeu))
