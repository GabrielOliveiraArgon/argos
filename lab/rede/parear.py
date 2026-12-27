"""Two firewalls that do not know each other yet become a pair."""
from comum import *

area("PR")
a, b = No("a"), No("b")
SO_B = {"lan": {"addresses": {"a": ["192.168.50.3/24"]}}, "dmz": {"addresses": {"a": ["192.168.60.3/24"]}}, "sync": {"addresses": {"a": ["172.31.0.2/30"]}},
        "wan1": {"addresses": {"a": ["198.51.100.3/24"]}}, "wan2": {"addresses": {"a": ["203.0.113.3/24"]}}}


def prepara():
    a.ligar()
    a.aplica(par())
    a.pede("start")


def novo():
    """The second machine, fresh from the installation."""
    global b
    if b.p:
        b.desligar()
        b.p = None
        shutil.rmtree(b.disk)
    b = No("b")
    b.ligar()
    b.aplica(json.loads(json.dumps(conf(ifs=SO_B, gateways=(G1, G2))).replace('"a": [', '"b": [')))
    b.pede("start")
    ate(20, lambda: a.estado()["role"] == "master", "firewall 1 no comando")


def P(situacao, esperado):
    return lambda f: Caso("PR", situacao, esperado, f)


def e(ok, what):
    return [] if ok else [what]


def pede(token, address="172.31.0.1"):
    return b.pede("pair", address=address, token=token)


@P("Segundo firewall entra pelo código (R35)", "recebe a configuração e vira reserva em até 30 s, sem ninguém digitar IPs")
def _():
    novo()
    r = pede(a.pede("token")["token"])
    if "error" in r:
        return [str(r)]
    t = ate(30, lambda: b.estado()["role"] == "backup" and (a.estado()["peer"] or {}).get("in_sync"), "par formado")
    return e("192.168.50.3/" in b.sh("ip -o addr") and " 192.168.50.1/" not in b.sh("ip -o addr"), "IPs errados no reserva")


@P("Código digitado errado (R35)", "é recusado com explicação, e nada muda no segundo firewall")
def _():
    novo()
    a.pede("token")
    before = b.estado()["digest"]
    r = pede("AAAA-BBBB-CCCC-DDDD")
    return e("error" in r and "ódigo" in r["error"]["message"], str(r)) + e(b.estado()["digest"] == before, "mudou")


@P("Mesmo código usado de novo por outra máquina (R35)", "não serve")
def _():
    novo()
    code = a.pede("token")["token"]
    pede(code)
    novo()
    return e("error" in pede(code), "aceitou o código usado")


@P("Endereço do primeiro firewall errado (R35)", "o painel diz que não achou, em até 10 s")
def _():
    novo()
    t = time.monotonic()
    r = pede(a.pede("token")["token"], "172.31.0.9")
    return e("error" in r and "endereço" in r["error"]["message"].lower(), str(r)) + e(time.monotonic() - t < 10, "demorou")


@P("Segundo firewall sem uma das placas do primeiro (R35)", "a entrada é recusada dizendo a placa, e ele volta a ser o que era")
def _():
    novo()
    b.sh("ip link set dmz0 down; ip link set dmz0 name eth9")
    before = b.estado()["digest"]
    r = pede(a.pede("token")["token"])
    return e("error" in r and "dmz0" in json.dumps(r), str(r)[:400]) + e(b.estado()["digest"] == before and b.estado()["node"] == "b", "não voltou")
