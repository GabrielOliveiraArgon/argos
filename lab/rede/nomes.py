"""Names and filtering on a pair of firewalls, and groups made of names. unbound is the real one; the servers of the internet are dnsmasq."""
import os
import random

os.environ["REDE_DNS"] = "1"                         # before any firewall starts
import ha as par_                                    # noqa: E402
from ha import *                                     # noqa: E402

CASOS.clear()
area("DN")
SITE = "45.33.32.156"


def base(filtros=(), fw=None, rules=None, **k):
    """pc is in the group with a block of its own; pc2 follows the group of everybody."""
    dns = {"force_dns": False, "block_encrypted_dns": False, "dnssec": False, "upstream_mode": "forward", "upstreams": ["9.9.9.9", "1.1.1.1"],
           "log_queries": False, "policies": [{"id": "default", "name": "Todos", "blocked_domains": ["jogo.exemplo"]},
                                              {"id": "caixa", "name": "Caixa", "clients": ["192.168.50.10"], "blocked_domains": ["video.exemplo"], **dict(filtros)}]}
    return par(gateways=FAST, dns=dns, **({"rules": rules} if rules else {}), **({"fw": fw} if fw else {}), **k)


par_.base = base
CFG.clear(), CFG.update(base())


def prepara():
    sh("net", "dnsmasq --conf-file=/dev/null --port=53 --bind-interfaces --except-interface=lo --listen-address=9.9.9.9,1.1.1.1 --no-resolv --no-hosts "
              f"--address=/#/{SITE} --address=/bom.exemplo/8.8.4.4 --address=/ruim.exemplo/ --pid-file=/run/dn.pid --user=root")
    par_.prepara()
    ate(40, lambda: pergunta("a.exemplo") == SITE, "DNS no ar")


def pergunta(nome, ns="pc", at=V, wait=2.0, src=None):
    """One question as a computer sends it. The address, the word for the refusal, or None without an answer."""
    ident = random.randrange(65536)
    q = struct.pack("!6H", ident, 0x100, 1, 0, 0, 0) + b"".join(bytes([len(p)]) + p.encode() for p in nome.split(".")) + b"\0\0\1\0\1"
    with dentro(ns):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    with s:
        s.settimeout(wait)
        try:
            s.bind((src or "", 0))
            s.sendto(q, (at, 53))
            while True:
                r = s.recv(4096)
                if r[:2] == q[:2]:
                    break
        except OSError:
            return None
    code = r[3] & 15
    if code or not struct.unpack("!H", r[6:8])[0]:
        return "não existe" if code == 3 else f"erro {code}"
    return socket.inet_ntoa(r[-4:])


def N(situacao, esperado):
    def wrap(f):
        def run():
            pronto()
            ate(40, lambda: pergunta("a.exemplo") == SITE and pergunta("video.exemplo") == "não existe", "DNS no ar")
            return f()
        return Caso("DN", situacao, esperado, run)
    return wrap


def e(ok, what):
    return [] if ok else [what]


def filtros_certos(liberado=False):
    got = {(ns, n): pergunta(n, ns) for ns in ("pc", "pc2") for n in ("video.exemplo", "jogo.exemplo", f"n{random.random()}.exemplo"[:12] + ".exemplo")}
    v = {k: x for k, x in got.items() if k[1] in ("video.exemplo", "jogo.exemplo")}
    want = {("pc", "video.exemplo"): SITE if liberado else "não existe", ("pc", "jogo.exemplo"): SITE,
            ("pc2", "video.exemplo"): SITE, ("pc2", "jogo.exemplo"): "não existe"}
    return e(v == want, str(v)) + e(all(got.values()), f"sem resposta: {got}")


@N("Firewall principal perde a energia com a rede usando o DNS dele (R36)", "nomes e filtro voltam pelo outro em até 10 s, cada grupo com as suas regras")
def _():
    apaga(a)
    t = ate(40, lambda: pergunta(f"b{random.randrange(10**6)}.exemplo", wait=0.5) == SITE, "DNS pelo outro")
    return e(t < 10, f"levou {t:.0f} s") + filtros_certos()


@N("Pausa do bloqueio feita 3 s antes de o firewall cair (R37)", "o outro firewall respeita a pausa")
def _():
    a.pede("pause", minutes=5)
    ate(10, lambda: pergunta("video.exemplo") == SITE, "pausa valendo no 1")
    time.sleep(3)
    apaga(a)
    manda(b)
    t = ate(20, lambda: pergunta("video.exemplo") == SITE, "pausa valendo no 2")
    b.pede("pause", minutes=0)
    back = ate(20, lambda: pergunta("video.exemplo") == "não existe", "bloqueio de volta")
    return e(t < 10 and back < 10, f"{t:.0f} s, {back:.0f} s")


@N("Site liberado 3 s antes de o firewall cair (R37)", "a liberação já vale no outro")
def _():
    CFG.clear(), CFG.update(base(filtros={"allowed_domains": ["video.exemplo"]}))
    a.aplica(CFG)
    time.sleep(3)
    apaga(a)
    manda(b)
    ate(20, lambda: pergunta("a.exemplo") == SITE, "DNS no 2")
    return filtros_certos(liberado=True)


@N("Site bloqueado com o firewall reserva desligado, que depois assume (R37)", "ele recebe o bloqueio ao voltar, antes de precisar dele")
def _():
    apaga(b)
    CFG.clear(), CFG.update(base(filtros={"blocked_domains": ["video.exemplo", "novo.exemplo"]}))
    a.aplica(CFG)
    religa(b)
    igual(60)
    apaga(a)
    manda(b)
    ate(20, lambda: pergunta("a.exemplo") == SITE, "DNS no 2")
    return e(pergunta("novo.exemplo") == "não existe", "o bloqueio novo não chegou") + filtros_certos()


@N("Pergunta feita direto ao firewall reserva (R36)", "ele já responde com o mesmo filtro, sem esperar a troca")
def _():
    got = [pergunta(n, at="192.168.50.3") for n in ("video.exemplo", "a.exemplo")]
    return e(got == ["não existe", SITE], str(got))


@N("10 mil consultas pelo IP virtual: antes, durante e depois de trocar de firewall (R34)", "nenhuma fica sem resposta para um computador que repete a pergunta, como todos fazem")
def _():
    lost, again, slow = [], 0, 0.0
    for n in range(10000):
        if n == 3000:
            a.pede("role", action="release")
        if n == 7000:
            a.pede("role", action="resume")
        t = time.monotonic()
        for go in range(4):
            if pergunta(f"q{n % 400}.exemplo", wait=(0.5, 1, 2, 4)[go]):
                break
            again += 1
        else:
            lost.append(n)
        slow = max(slow, time.monotonic() - t)
    return e(not lost, f"{len(lost)} sem resposta") + e(slow < 5, f"a mais demorada levou {slow:.1f} s") + e(again < 20, f"{again} repetições")


@N("20 gravações seguidas com computadores consultando nomes (R34)", "nenhuma consulta fica sem resposta")
def _():
    out, stop = [], threading.Event()

    def ask():
        n = 0
        while not stop.is_set():
            n += 1
            out.append(pergunta(f"g{n % 50}.exemplo") or pergunta(f"g{n % 50}.exemplo"))
            time.sleep(0.01)
    th = threading.Thread(target=ask)
    th.start()
    for n in range(20):
        CFG.clear(), CFG.update(base(filtros={"blocked_domains": ["video.exemplo", f"x{n}.exemplo"]}))
        a.aplica(CFG)
    stop.set(), th.join()
    return e(None not in out and len(out) > 100, f"{out.count(None)} de {len(out)} sem resposta")


@N("Link principal cai com a rede consultando nomes novos", "os nomes continuam abrindo pelo segundo link em até 8 s")
def _():
    em("isp1", "ip link set sobe down")
    time.sleep(0.2)
    t = ate(40, lambda: pergunta(f"l{random.randrange(10**6)}.exemplo", wait=1) == SITE, "nome novo")
    return e(t < 8, f"levou {t:.0f} s")


GRUPO = {"aliases": [{"id": "parceiros", "kind": "host", "description": "Parceiros", "values": ["177.10.0.5", "bom.exemplo", "ruim.exemplo"]}]}


def com_nomes():
    CFG.clear(), CFG.update(base(fw=GRUPO, rules=[usa("parceiros", side="destination")]))
    a.aplica(CFG)
    servidores.abrir("tcp", 80)
    ate(30, lambda: sonda("tcp pc>8.8.4.4:80")[0] == "abre", "nome bom valendo")


@N("Grupo com IPs e nomes, e um dos nomes não existe (R04)", "os IPs e os nomes bons valem, e o painel aponta o nome ruim")
def _():
    com_nomes()
    bad = confere_todas({"tcp pc>177.10.0.5:80": "abre", "tcp pc>8.8.4.4:80": "abre", f"tcp pc>{X}:80": "barra"})
    text = json.dumps(a.pede("status")["feeds"], ensure_ascii=False)
    return bad + e("ruim.exemplo não resolve" in text and "bom.exemplo não resolve" not in text, text[:300])


@N("Grupo com nomes e o firewall troca (R04)", "o outro firewall já conhece os endereços, mesmo com os servidores de nomes fora do ar")
def _():
    com_nomes()
    igual()
    time.sleep(6)
    em("net", "nft add table inet mudo; nft 'add chain inet mudo i { type filter hook input priority 0; }'; nft add rule inet mudo i udp dport 53 drop")
    try:
        apaga(a)
        manda(b)
        return confere_todas({"tcp pc>177.10.0.5:80": "abre", "tcp pc>8.8.4.4:80": "abre", f"tcp pc>{X}:80": "barra"})
    finally:
        em("net", "nft delete table inet mudo")
