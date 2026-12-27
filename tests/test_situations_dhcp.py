"""DHCP as an office uses it: networks, reservations, phones, network boot and a damaged lease file."""
import shutil
import time
from types import SimpleNamespace

import pytest
from pydantic.v1 import ValidationError
from situations import case, situations

from argos.engine import contradictions
from argos.model import Config
from argos.modules import dhcp as H

A, B = "52:54:00:00:00:0a", "52:54:00:00:00:0b"


def config(*scopes, vip=(), nets=("192.168.50.2/24", "192.168.60.2/24"), **iface):
    ha = {"enabled": True, "secret": "x" * 32, "nodes": {"a": {"sync_address": "172.31.0.1"}, "b": {"sync_address": "172.31.0.2"}},
          "virtual_ips": [{"id": f"v{n}", "interface": i, "address": a, "vrid": n + 1} for n, (i, a) in enumerate(vip)]} if vip else {}
    return Config(ha=ha, dhcp=list(scopes), interfaces=[
        {"id": i, "device": d, "role": r, "mode": "static", "addresses": {"a": [n]}, **(iface if i == "lan" else {})}
        for i, d, r, n in zip(("lan", "wifi"), ("eth1", "eth2"), ("lan", "opt"), nets)])


def scope(**k):
    return {"id": "s", "interface": "lan", "range_start": "192.168.50.100", "range_end": "192.168.50.200", **k}


WIFI = scope(id="w", interface="wifi", range_start="192.168.60.100", range_end="192.168.60.200")


def fix(address, mac=A, **k):
    return {"id": "r" + address.replace(".", "") + mac[-2:].lower(), "mac": mac, "address": address, **k}


def text(cfg, node="a"):
    return H.module.render(cfg, node)[0].content


@situations(
    "cfg, inside, outside",
    case("rede sem DHCP ligado", "nenhuma placa atendida", config(), [], ["interface=", "dhcp-range"]),
    case("DHCP desligado em uma rede", "só a outra é atendida", config(scope(enabled=False), WIFI), ["interface=eth2\n"], ["interface=eth1"]),
    case("placa desligada com DHCP configurado", "não é atendida", config(scope(), WIFI, enabled=False), ["interface=eth2\n"], ["interface=eth1", "192.168.50.100"]),
    case("P38: duas redes com DHCP", "cada uma recebe o próprio roteador", config(scope(), WIFI), ["tag:s,option:router,192.168.50.2\n", "tag:w,option:router,192.168.60.2\n"], []),
    case("roteador escrito à mão", "vale o escrito", config(scope(router="192.168.50.254")), ["option:router,192.168.50.254\n", "option:dns-server,192.168.50.254\n"], []),
    case("DNS escrito à mão", "vale o escrito, na ordem", config(scope(dns=["10.0.0.5", "10.0.0.6"])), ["option:dns-server,10.0.0.5,10.0.0.6\n"], []),
    case("dois firewalls com IP virtual", "aparelhos usam o IP virtual", config(scope(), vip=[("lan", "192.168.50.1/24")]), ["option:router,192.168.50.1\n"], []),
    case("IP virtual de outra rede na mesma placa", "escolhe o da rede certa", config(scope(), vip=[("lan", "10.9.9.1/24"), ("lan", "192.168.50.1/24")]), ["option:router,192.168.50.1\n"], ["10.9.9.1"]),
    case("IP virtual só na outra placa", "não é usado aqui", config(scope(), vip=[("wifi", "192.168.60.1/24")]), ["option:router,192.168.50.2\n"], []),
    case("tempo de empréstimo de dois minutos (evento)", "aceito", config(scope(lease_minutes=2)), [",255.255.255.0,2m\n"], []),
    case("rede grande /16", "máscara correta", config(scope(netmask="255.255.0.0", range_start="10.1.0.10", range_end="10.1.200.250"), nets=("10.1.0.1/16", "192.168.60.2/24")),
         ["10.1.0.10,10.1.200.250,255.255.0.0", "option:router,10.1.0.1\n"], []),
    case("rede pequena /28", "aceita", config(scope(netmask="255.255.255.240", range_start="192.168.50.3", range_end="192.168.50.14")), ["255.255.255.240"], []),
    case("faixa de um endereço só", "aceita", config(scope(range_end="192.168.50.100")), ["192.168.50.100,192.168.50.100"], []),
    case("domínio próprio da empresa", "enviado aos aparelhos", config(scope(domain="Cartorio.LAN")), ["option:domain-name,cartorio.lan\n"], []),
    case("reserva sem nome", "aceita", config(scope(reservations=[fix("192.168.50.20")])), [f"dhcp-host={A},192.168.50.20\n"], []),
    case("reserva desligada", "não é escrita", config(scope(reservations=[fix("192.168.50.20", enabled=False)])), [], ["dhcp-host"]),
    case("P33: reserva dentro da própria faixa", "aceita", config(scope(reservations=[fix("192.168.50.150")])), ["192.168.50.150\n"], []),
    case("mesmo notebook com reserva no cabo e no Wi-Fi", "aceito, um endereço em cada rede",
         config(scope(reservations=[fix("192.168.50.20")]), {**WIFI, "reservations": [fix("192.168.60.20")]}), [f"{A},192.168.50.20", f"{A},192.168.60.20"], []),
    case("telefone IP com servidor de configuração (66)", "enviado como texto", config(scope(options=[{"code": 66, "value": "http://10.0.0.9/cfg"}])), ['66,"http://10.0.0.9/cfg"\n'], []),
    case("controladora de Wi-Fi (43) em texto", "enviado entre aspas", config(scope(options=[{"code": 43, "value": "f104c0a8320a"}])), ['43,"f104c0a8320a"\n'], []),
    case("número de um byte (23)", "tamanho respeitado", config(scope(options=[{"code": 23, "kind": "number", "value": "64", "size": 8}])), ["23,64b\n"], []),
    case("número de quatro bytes (2)", "tamanho respeitado", config(scope(options=[{"code": 2, "kind": "number", "value": "10800", "size": 32}])), ["2,10800i\n"], []),
    case("opção só para uma rede", "não vai para a outra", config(scope(options=[{"code": 42, "kind": "ip", "value": "10.0.0.5"}]), WIFI), ["tag:s,42,10.0.0.5\n"], ["tag:w,42"]),
    case("boot pela rede com o mesmo arquivo nos dois modos", "uma linha só", config(scope(boot_server="10.0.0.5", boot_file="x.0", boot_file_uefi="x.0")), ["dhcp-boot=tag:s,x.0,,10.0.0.5\n"], ["boot-uefi,x.0"]),
)
def test_file(tmp_path, cfg, inside, outside):
    t = text(cfg)
    assert all(x in t for x in inside), t
    assert not any(x in t for x in outside), t
    if shutil.which("dnsmasq"):                      # the real program reads the file too
        (tmp_path / "f").write_text(t)
        assert H.module.check({H.CONF: tmp_path / "f"}) == []


@situations(
    "scope_, words",
    case("faixa ao contrário (200 a 100)", "recusada", scope(range_start="192.168.50.200", range_end="192.168.50.100"), "não cabe"),
    case("P35: faixa que passa para a rede vizinha", "recusada", scope(range_end="192.168.51.20"), "não cabe"),
    case("duas reservas para o mesmo endereço", "recusadas", scope(reservations=[fix("192.168.50.20"), fix("192.168.50.20", B)]), "repetida"),
    case("mesmo aparelho com dois endereços na mesma rede", "recusado", scope(reservations=[fix("192.168.50.20"), fix("192.168.50.21")]), "repetida"),
    case("P35: mesmo MAC em maiúsculas e minúsculas", "reconhecido como repetido", scope(reservations=[fix("192.168.50.20"), fix("192.168.50.21", A.upper())]), "repetida"),
    case("reserva de outra rede", "recusada", scope(reservations=[fix("192.168.60.20")]), "fora das redes"),
)
def test_check(tmp_path, scope_, words):
    (tmp_path / "f").write_text(text(config(scope_)))
    assert any(words in e for e in H.module.check({H.CONF: tmp_path / "f"}))


@situations(
    "cfg, refused",
    case("P35: reserva com o endereço do firewall", "recusada, derrubaria a rede", config(scope(reservations=[fix("192.168.50.2")])), True),
    case("reserva com o IP virtual", "recusada, derrubaria a rede", config(scope(reservations=[fix("192.168.50.1")]), vip=[("lan", "192.168.50.1/24")]), True),
    case("reserva desligada com o endereço do firewall", "aceita", config(scope(reservations=[fix("192.168.50.2", enabled=False)])), False),
    case("reserva com endereço livre", "aceita", config(scope(reservations=[fix("192.168.50.9")])), False),
)
def test_own_address(cfg, refused):
    assert bool(contradictions(cfg)) is refused


@situations(
    "k",
    case("empréstimo de um minuto", "recusado", dict(lease_minutes=1)),
    case("empréstimo de mais de 30 dias", "recusado", dict(lease_minutes=43201)),
    case("faixa em IPv6", "recusada", dict(range_start="fd00::1")),
    case("MAC com letras inválidas", "recusado", dict(reservations=[fix("192.168.50.20", "zz:54:00:00:00:01")])),
    case("nome de reserva com espaço", "recusado", dict(reservations=[fix("192.168.50.20", hostname="pc balcao")])),
    case("P35: nome de reserva com quebra de linha", "recusado", dict(reservations=[fix("192.168.50.20", hostname="pc\ndhcp-script=/x")])),
    case("opção que o ARGOS já envia (roteador, 3)", "recusada", dict(options=[{"code": 3, "kind": "ip", "value": "10.0.0.1"}])),
    case("mesma opção duas vezes", "recusada", dict(options=[{"code": 66, "value": "a"}, {"code": 66, "value": "b"}])),
    case("P35: texto de opção com aspas", "recusado", dict(options=[{"code": 66, "value": 'a" b'}])),
    case("número grande demais para um byte", "recusado", dict(options=[{"code": 23, "kind": "number", "value": "256", "size": 8}])),
    case("boot pela rede sem arquivo", "recusado", dict(boot_server="10.0.0.5")),
    case("arquivo de boot com vírgula", "recusado", dict(boot_server="10.0.0.5", boot_file="a,b")),
    case("domínio com espaço", "recusado", dict(domain="minha rede")),
)
def test_refused(k):
    with pytest.raises(ValidationError):
        config(scope(**k))


NOW = int(time.time())
RES = config(scope(reservations=[fix("192.168.50.20", hostname="balcao")]), {**WIFI, "reservations": [fix("192.168.60.20")]})


@situations(
    "leases, want",
    case("nenhum aparelho ainda", "mostra só as reservas", "", {"192.168.50.20": True, "192.168.60.20": True}),
    case("aparelho reservado conectado no cabo", "aparece uma vez no cabo, e a reserva do Wi-Fi continua", f"{NOW + 86400} {A} 192.168.50.20 pc *", {"192.168.50.20": True, "192.168.60.20": True}),
    case("P33: aparelho ainda com o endereço antigo", "mostra o endereço em uso, não o reservado", f"{NOW + 86400} {A} 192.168.50.111 pc *", {"192.168.50.111": False, "192.168.60.20": True}),
    case("empréstimo vencido", "não aparece", f"{NOW - 60} {B} 192.168.50.111 pc *", {"192.168.50.20": True, "192.168.60.20": True}),
    case("empréstimo sem prazo", "aparece", f"0 {B} 192.168.50.111 pc *", {"192.168.50.20": True, "192.168.50.111": False, "192.168.60.20": True}),
    case("linha cortada por queda de luz", "as outras continuam aparecendo", f"{NOW + 86400} {B} 192.168.50.111 pc *\n{NOW + 86400} {B} 192.168.5", {"192.168.50.20": True, "192.168.50.111": False, "192.168.60.20": True}),
    case("endereço estragado no arquivo", "a tela não quebra", f"{NOW + 86400} {B} 192.168.50.999 pc *", {"192.168.50.20": True, "192.168.60.20": True}),
    case("empréstimos IPv6 no arquivo", "ignorados", f"duid 00:01\n{NOW + 86400} 1234 fd00::5 pc 00:01", {"192.168.50.20": True, "192.168.60.20": True}),
    case("lixo no arquivo", "ignorado", "\x00\x00\x00\nabc", {"192.168.50.20": True, "192.168.60.20": True}),
)
def test_leases(tmp_path, monkeypatch, leases, want):
    (tmp_path / "l").write_text(leases)
    monkeypatch.setattr(H, "LEASES", tmp_path / "l")
    m = H.DhcpModule()
    m.cfg = RES
    assert {x["address"]: x["static"] for x in m.leases()} == want


def test_order_and_name(tmp_path, monkeypatch):
    """lista de aparelhos em ordem de endereço (9 antes de 10) e nome desconhecido em branco"""
    (tmp_path / "l").write_text(f"{NOW + 86400} {A} 192.168.50.10 * *\n{NOW + 86400} {B} 192.168.50.9 pc *")
    monkeypatch.setattr(H, "LEASES", tmp_path / "l")
    m = H.DhcpModule()
    m.cfg = config(scope())
    assert [(x["address"], x["hostname"]) for x in m.leases()] == [("192.168.50.9", "pc"), ("192.168.50.10", "")]


@situations(
    "steps, want",
    case("firewall reserva", "não entrega endereços", [("backup", True, 1)], []),
    case("reserva assume", "começa a entregar", [("backup", True, 1), ("master", True, 1)], ["restart"]),
    case("principal volta a ser reserva", "para de entregar", [("master", True, 1), ("backup", True, 0)], ["restart", "stop"]),
    case("firewall único", "entrega", [("standalone", True, 1)], ["restart"]),
    case("serviço caiu sozinho", "é levantado de novo", [("master", True, 1), ("master", True, 1)], ["restart", "restart"]),
    case("nenhuma rede com DHCP e o serviço rodando", "é parado", [("master", False, 0)], ["stop"]),
)
def test_who_serves(monkeypatch, steps, want):
    """steps: role, is there a scope, what is-active answers"""
    calls, active = [], [0]

    def run(*a, **k):
        if a[1] != "is-active":
            calls.append(a[1])
        return SimpleNamespace(returncode=active[0] if a[1] == "is-active" else 0, stderr="")
    monkeypatch.setattr(H, "run", run)
    m = H.DhcpModule()
    for role, has, active[0] in steps:
        m.state = {"ha_role": role}
        m.cfg = config(scope()) if has else config()
        m._settle()
    assert calls == want


def test_service_that_does_not_start(monkeypatch):
    """serviço de DHCP que não inicia é avisado e tentado de novo"""
    monkeypatch.setattr(H, "run", lambda *a, **k: SimpleNamespace(returncode=1, stderr="porta em uso"))
    m = H.DhcpModule()
    m.cfg, m.state = config(scope()), {"ha_role": "master"}
    for _ in range(2):
        with pytest.raises(RuntimeError, match="porta em uso"):
            m._settle()
    assert not m.status()["serving"]
