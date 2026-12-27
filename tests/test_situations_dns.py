"""Who opens what: every answer is asked of View.verdict (the panel and the log) and of the compiled unbound file."""
from datetime import datetime
from types import SimpleNamespace

import pytest
from pydantic.v1 import ValidationError
from situations import case, situations
from test_dns import build, config, put, unbound

from argos import lists
from argos.model import Config, Schedule
from argos.engine import contradictions
from argos.modules import dns as D


@pytest.fixture(autouse=True)
def tmp_lists(tmp_path, monkeypatch):
    monkeypatch.setattr(lists, "DIR", tmp_path)


PC, BOSS, V6 = "192.168.50.20", "192.168.50.9", "fd00:50::9"
LISTS = [{"id": "ads", "name": "Anúncios", "url": "https://x.example/a"}, {"id": "bad", "name": "Golpes", "url": "https://x.example/b", "beats_allowed": True},
         {"id": "off", "name": "Desligada", "url": "https://x.example/c", "enabled": False}]


def P(id="default", **k):
    return {"id": id, "name": id, **k}


def G(*clients, **k):
    return [P(**{x: v for x, v in k.items() if x == "never"}), P("grupo", clients=list(clients), **k)]


def rec(name, value, type="A", **k):
    return {"id": "r" + str(abs(hash((name, value, type))) % 10**8), "name": name, "value": value, "type": type, **k}


ADS = [P(blocklists=["ads"])]
DENY = [P(default_action="deny", allowed_domains=["gov.br", "banco.com.br"], only_resolved=False)]
ZONE = [{"id": "z", "domain": "rede.interna", "servers": ["10.0.0.5"]}]
OPEN, CLOSED = "allowed", "blocked"


@situations(
    "dns, name, client, status, reason",
    # names
    case("site da lista digitado em maiúsculas", "bloqueado", dict(policies=ADS), "ADS.COM", PC, CLOSED, "list:ads"),
    case("site com ponto no final para tentar escapar", "bloqueado", dict(policies=ADS), "ads.com.", PC, CLOSED, "list:ads"),
    case("subdomínio de cinco níveis de um site da lista", "bloqueado", dict(policies=ADS), "a.b.c.d.e.ads.com", PC, CLOSED, "list:ads"),
    case("site cujo nome termina igual ao bloqueado (badads.com)", "abre, é outro site", dict(policies=ADS), "badads.com", PC, OPEN, ""),
    case("site bloqueado com .br no fim", "abre, é outro site", dict(policies=ADS), "ads.com.br", PC, OPEN, ""),
    case("domínio pai de um item da lista", "abre, só o filho está na lista", dict(policies=ADS), "vendor.com", PC, OPEN, ""),
    case("filho listado de um pai livre", "bloqueado", dict(policies=ADS), "track.vendor.com", PC, CLOSED, "list:ads"),
    case("P23: site com acento bloqueado à mão", "bloqueado na forma que o navegador envia", dict(policies=[P(blocked_domains=["promoção.com"])]),
         "www.xn--promoo-7ta5a.com", PC, CLOSED, "rule"),
    case("bloqueio digitado com *. na frente", "vale para o site e os subdomínios", dict(policies=[P(blocked_domains=["*.jogos.com"])]), "jogos.com", PC, CLOSED, "rule"),
    case("bloqueio de um final inteiro (.zip)", "todo site .zip bloqueado", dict(policies=[P(blocked_domains=["zip"])]), "fatura.zip", PC, CLOSED, "rule"),
    case("bloqueio só de um subdomínio", "o site principal abre", dict(policies=[P(blocked_domains=["chat.firma.com"])]), "www.firma.com", PC, OPEN, ""),
    case("consulta do nome raiz", "respondida", dict(policies=ADS), ".", PC, OPEN, ""),
    case("consulta reversa de endereço da rede", "respondida", dict(policies=ADS), "20.50.168.192.in-addr.arpa", PC, OPEN, ""),
    case("P23: nome com sublinhado (_ldap._tcp)", "respondido", dict(policies=ADS), "_ldap._tcp.firma.com", PC, OPEN, ""),
    # allowed against blocked
    case("site liberado que está na lista", "abre", dict(policies=[P(blocklists=["ads"], allowed_domains=["ads.com"])]), "www.ads.com", PC, OPEN, "allowed"),
    case("subdomínio liberado de site bloqueado", "abre só ele", dict(policies=[P(blocklists=["ads"], allowed_domains=["ok.ads.com"])]), "x.ok.ads.com", PC, OPEN, "allowed"),
    case("irmão do subdomínio liberado", "continua bloqueado", dict(policies=[P(blocklists=["ads"], allowed_domains=["ok.ads.com"])]), "no.ads.com", PC, CLOSED, "list:ads"),
    case("mesmo site liberado e bloqueado à mão", "o liberado vence", dict(policies=[P(blocked_domains=["a.com"], allowed_domains=["a.com"])]), "a.com", PC, OPEN, "allowed"),
    case("pai liberado e filho bloqueado à mão", "o liberado vence", dict(policies=[P(blocked_domains=["x.a.com"], allowed_domains=["a.com"])]), "x.a.com", PC, OPEN, "allowed"),
    case("site liberado dentro de um serviço bloqueado", "só ele abre", dict(policies=[P(blocked_services=["facebook"], allowed_domains=["business.facebook.com"])]),
         "business.facebook.com", PC, OPEN, "allowed"),
    case("resto do serviço bloqueado", "continua bloqueado", dict(policies=[P(blocked_services=["facebook"], allowed_domains=["business.facebook.com"])]),
         "www.facebook.com", PC, CLOSED, "service:facebook"),
    # danger
    case("site de golpe que alguém liberou por engano", "bloqueado", dict(policies=[P(blocklists=["bad"], allowed_domains=["golpe.com"])]), "golpe.com", PC, CLOSED, "list:bad"),
    case("site na lista de golpes e na de anúncios", "aparece como golpe", dict(policies=[P(blocklists=["ads", "bad"], allowed_domains=["both.com"])]), "both.com", PC, CLOSED, "list:bad"),
    case("perigo escrito à mão, liberado no grupo", "bloqueado", dict(danger_domains=["pix-falso.com"], policies=[P(allowed_domains=["pix-falso.com"])]),
         "www.pix-falso.com", PC, CLOSED, "danger"),
    case("perigo escrito à mão em grupo sem filtro", "abre, o grupo não é filtrado", dict(danger_domains=["pix-falso.com"], policies=G(BOSS, filtering=False)),
         "pix-falso.com", BOSS, OPEN, ""),
    case("lista de golpes que o grupo não usa", "não vale para ele", dict(policies=[P(blocklists=["ads"])]), "golpe.com", PC, OPEN, ""),
    case("lista marcada no grupo e desligada em geral", "não bloqueia", dict(policies=[P(blocklists=["off"])]), "off.com", PC, OPEN, ""),
    # restricted group
    case("P28: grupo restrito em site liberado", "abre", dict(policies=DENY), "www.receita.gov.br", PC, OPEN, "allowed"),
    case("P28: grupo restrito em site comum", "bloqueado", dict(policies=DENY), "www.jornal.com", PC, CLOSED, "not_allowed"),
    case("grupo restrito em nome parecido com o liberado", "bloqueado", dict(policies=DENY), "banco.com.br.golpe.net", PC, CLOSED, "not_allowed"),
    case("grupo restrito em nome colado ao liberado", "bloqueado", dict(policies=DENY), "falsobanco.com.br", PC, CLOSED, "not_allowed"),
    case("grupo restrito e nome próprio da empresa", "abre", dict(policies=DENY, records=[rec("sistema.lan", "10.0.0.8")]), "sistema.lan", PC, OPEN, "record"),
    case("grupo restrito e domínio do servidor interno", "abre", dict(policies=DENY, forward_zones=ZONE), "pc1.rede.interna", PC, OPEN, "allowed"),
    case("grupo restrito sem nenhum site liberado", "nada abre", dict(policies=[P(default_action="deny", only_resolved=False)]), "gov.br", PC, CLOSED, "not_allowed"),
    case("grupo restrito e verificação de certificado", "bloqueada até ser liberada", dict(policies=DENY), "ocsp.digicert.com", PC, CLOSED, "not_allowed"),
    case("grupo restrito que liberou o Google com busca segura", "vai para a busca segura",
         dict(policies=[P(default_action="deny", only_resolved=False, allowed_domains=["google.com"], safe_search=True)]), "www.google.com", PC, OPEN, "safe_search"),
    case("grupo restrito com site também na lista de anúncios", "liberado vence",
         dict(policies=[P(default_action="deny", only_resolved=False, allowed_domains=["ads.com"], blocklists=["ads"])]), "ads.com", PC, OPEN, "allowed"),
    case("nome interno sem ponto no grupo restrito", "bloqueado", dict(policies=DENY), "wpad", PC, CLOSED, "not_allowed"),
    # who is asking
    case("P28: computador fora de qualquer grupo", "vale o grupo Todos", dict(policies=ADS + [P("grupo", clients=[BOSS])]), "ads.com", PC, CLOSED, "list:ads"),
    case("endereço único dentro de uma rede com outro grupo", "vale o do endereço", dict(policies=[P(), P("rede", clients=["192.168.50.0/24"], blocklists=["ads"]), P("um", clients=[BOSS])]),
         "ads.com", BOSS, OPEN, ""),
    case("mesma situação com os grupos em outra ordem", "a ordem não muda o resultado", dict(policies=[P("um", clients=[BOSS]), P("rede", clients=["192.168.50.0/24"], blocklists=["ads"]), P()]),
         "ads.com", BOSS, OPEN, ""),
    case("meia rede num grupo e a rede inteira em outro", "vale a parte menor", dict(policies=[P(), P("rede", clients=["192.168.50.0/24"]), P("meia", clients=["192.168.50.0/26"], blocklists=["ads"])]),
         "ads.com", PC, CLOSED, "list:ads"),
    case("grupo desligado", "seus computadores voltam para Todos", dict(policies=ADS + [P("grupo", clients=[BOSS], enabled=False)]), "ads.com", BOSS, CLOSED, "list:ads"),
    case("grupo por IPv6", "vale para o endereço IPv6", dict(policies=[P(), P("grupo", clients=["fd00:50::/64"], blocklists=["ads"])]), "ads.com", V6, CLOSED, "list:ads"),
    case("grupo só com IPv4 e consulta por IPv6", "vale o grupo Todos", dict(policies=ADS + [P("grupo", clients=[BOSS])]), "ads.com", V6, CLOSED, "list:ads"),
    case("grupo que cobre tudo (0.0.0.0/0)", "vence o grupo Todos", dict(policies=ADS + [P("tudo", clients=["0.0.0.0/0"])]), "ads.com", "192.168.50.1", OPEN, ""),
    case("dois grupos com listas diferentes", "cada um com a sua", dict(policies=[P(blocklists=["ads"]), P("grupo", clients=[BOSS], blocklists=["bad"])]), "ads.com", BOSS, OPEN, ""),
    case("computador da VPN em faixa privada", "filtrado como os outros", dict(policies=ADS), "ads.com", "10.99.0.2", CLOSED, "list:ads"),
    case("sala remota com IP público autorizado", "filtrada", dict(policies=ADS, extra_clients=["198.51.100.0/24"]), "ads.com", "198.51.100.7", CLOSED, "list:ads"),
    # services
    case("P26: WhatsApp bloqueado e WhatsApp Web", "bloqueado", dict(policies=[P(blocked_services=["whatsapp"])]), "web.whatsapp.com", PC, CLOSED, "service:whatsapp"),
    case("Instagram bloqueado e Facebook livre", "o Facebook abre", dict(policies=[P(blocked_services=["instagram"])]), "www.facebook.com", PC, OPEN, ""),
    case("YouTube bloqueado e Google livre", "a busca do Google abre", dict(policies=[P(blocked_services=["youtube"])]), "www.google.com", PC, OPEN, ""),
    case("P26: YouTube bloqueado e endereço dos vídeos", "bloqueado", dict(policies=[P(blocked_services=["youtube"])]), "r1---sn-abc.googlevideo.com", PC, CLOSED, "service:youtube"),
    case("P26: X bloqueado", "o antigo twitter.com também", dict(policies=[P(blocked_services=["x"])]), "twitter.com", PC, CLOSED, "service:x"),
    case("X bloqueado e site com x no nome (netflix.com)", "abre", dict(policies=[P(blocked_services=["x"])]), "www.netflix.com", PC, OPEN, ""),
    case("acesso remoto AnyDesk bloqueado", "bloqueado", dict(policies=[P(blocked_services=["anydesk"])]), "relays.net.anydesk.com", PC, CLOSED, "service:anydesk"),
    case("apostas bloqueadas", "bloqueado", dict(policies=[P(blocked_services=["bet365"])]), "www.bet365.bet.br", PC, CLOSED, "service:bet365"),
    case("inteligência artificial bloqueada", "bloqueado", dict(policies=[P(blocked_services=["chatgpt"])]), "chatgpt.com", PC, CLOSED, "service:chatgpt"),
    case("mesmo site bloqueado por serviço e à mão", "bloqueado", dict(policies=[P(blocked_services=["tiktok"], blocked_domains=["tiktok.com"])]), "www.tiktok.com", PC, CLOSED, "rule"),
    # encrypted DNS
    case("P24: Firefox procurando DNS próprio", "avisado para usar o da rede", dict(), "use-application-dns.net", PC, CLOSED, "encrypted_dns"),
    case("P24: iPhone com Relay Privado", "bloqueado, volta ao DNS da rede", dict(), "mask.icloud.com", PC, CLOSED, "encrypted_dns"),
    case("DNS criptografado liberado nas opções", "abre", dict(block_encrypted_dns=False), "dns.google", PC, OPEN, ""),
    case("P24: DNS criptografado para o grupo sem filtro", "abre", dict(policies=G(BOSS, filtering=False)), "dns.google", BOSS, OPEN, ""),
    case("site da Cloudflare que não é DNS", "abre", dict(), "www.cloudflare.com", PC, OPEN, ""),
    # safe search
    case("busca segura no Google do Brasil", "vai para a versão segura", dict(policies=[P(safe_search=True)]), "www.google.com.br", PC, OPEN, "safe_search"),
    case("busca segura e outros serviços do Google", "e-mail abre normal", dict(policies=[P(safe_search=True)]), "mail.google.com", PC, OPEN, ""),
    case("busca segura no YouTube", "modo restrito", dict(policies=[P(safe_search=True)]), "www.youtube.com", PC, OPEN, "safe_search"),
    case("busca segura com o YouTube bloqueado", "continua bloqueado", dict(policies=[P(safe_search=True, blocked_services=["youtube"])]), "www.youtube.com", PC, CLOSED, "service:youtube"),
    case("busca segura com o Google na lista", "continua bloqueado", dict(policies=[P(safe_search=True, blocked_domains=["google.com"])]), "www.google.com", PC, CLOSED, "rule"),
    case("busca segura e Google liberado à mão", "segue na versão segura", dict(policies=[P(safe_search=True, allowed_domains=["google.com"])]), "www.google.com", PC, OPEN, "safe_search"),
    case("busca segura só no grupo das crianças", "os outros têm a busca comum", dict(policies=[P(), P("kids", clients=[BOSS], safe_search=True)]), "www.google.com", PC, OPEN, ""),
    case("busca segura no Bing", "vai para a versão segura", dict(policies=[P(safe_search=True)]), "www.bing.com", PC, OPEN, "safe_search"),
    # own records
    case("P16: nome próprio igual a um site da lista", "o nome da empresa vence", dict(policies=ADS, records=[rec("ads.com", "10.0.0.8")]), "ads.com", PC, OPEN, "record"),
    case("nome próprio desligado", "volta a valer a lista", dict(policies=ADS, records=[rec("ads.com", "10.0.0.8", enabled=False)]), "ads.com", PC, CLOSED, "list:ads"),
    case("P16: nome próprio dentro de um domínio bloqueado", "só ele abre", dict(policies=[P(blocked_domains=["firma.com"])], records=[rec("srv.firma.com", "10.0.0.8")]),
         "srv.firma.com", PC, OPEN, "record"),
    case("vizinho do nome próprio em domínio bloqueado", "continua bloqueado", dict(policies=[P(blocked_domains=["firma.com"])], records=[rec("srv.firma.com", "10.0.0.8")]),
         "www.firma.com", PC, CLOSED, "rule"),
    case("P22: apelido (CNAME) próprio para site bloqueado", "o apelido responde", dict(policies=ADS, records=[rec("atalho.lan", "ads.com", "CNAME")]), "atalho.lan", PC, OPEN, "record"),
    case("nome próprio apontando para um domínio de perigo", "o nome da empresa vence", dict(danger_domains=["firma.com"], records=[rec("srv.firma.com", "10.0.0.8")]),
         "srv.firma.com", PC, OPEN, "record"),
    # internal domain
    case("domínio do Active Directory que caiu numa lista", "segue resolvendo", dict(policies=[P(blocked_domains=["rede.interna"])], forward_zones=ZONE), "dc1.rede.interna", PC, OPEN, "allowed"),
    case("domínio interno desligado", "volta a valer o bloqueio", dict(policies=[P(blocked_domains=["rede.interna"])], forward_zones=[{**ZONE[0], "enabled": False}]),
         "dc1.rede.interna", PC, CLOSED, "rule"),
    case("resposta em modo zero", "bloqueado do mesmo jeito", dict(policies=ADS, block_mode="zero"), "ads.com", PC, CLOSED, "list:ads"),
)
def test_who_opens_what(dns, name, client, status, reason):
    put("ads", "ads.com", "track.vendor.com", "both.com")
    put("bad", "golpe.com", "both.com")
    put("off", "off.com")
    view, conf = build(config(blocklists=LISTS, **dns))
    assert view.verdict(name, client)[:2] == (status, reason)
    said = unbound(conf, view.records)(name.lower().rstrip("."), client)
    wall = "always_null" if dns.get("block_mode") == "zero" else "always_nxdomain"
    assert (said == wall) == (status == CLOSED) and said != "refused"
    assert (said == "redirect") == (reason == "safe_search")


MON, TUE, FRI, SAT, SUN = (datetime(2026, 12, d) for d in (21, 22, 25, 26, 27))


@situations(
    "schedule, when, on",
    case("horário comercial, um minuto antes de abrir", "filtro ainda desligado", dict(start="08:00", end="18:00"), MON.replace(hour=7, minute=59), False),
    case("horário comercial, no minuto de abrir", "filtro ligado", dict(start="08:00", end="18:00"), MON.replace(hour=8), True),
    case("horário comercial, no último minuto", "filtro ainda ligado", dict(start="08:00", end="18:00"), MON.replace(hour=18, second=59), True),
    case("horário comercial, um minuto depois", "filtro desligado", dict(start="08:00", end="18:00"), MON.replace(hour=18, minute=1), False),
    case("só dias úteis, no sábado", "filtro desligado", dict(days=[0, 1, 2, 3, 4]), SAT.replace(hour=10), False),
    case("P29: noite de sexta até sábado de manhã, sexta 23h", "filtro ligado", dict(days=[4], start="22:00", end="06:00"), FRI.replace(hour=23), True),
    case("noite de sexta até sábado de manhã, sábado 5h", "filtro ligado", dict(days=[4], start="22:00", end="06:00"), SAT.replace(hour=5), True),
    case("noite de sexta até sábado de manhã, sexta 5h", "desligado, a noite de quinta não foi pedida", dict(days=[4], start="22:00", end="06:00"), FRI.replace(hour=5), False),
    case("noite de sexta até sábado de manhã, sábado 23h", "filtro desligado", dict(days=[4], start="22:00", end="06:00"), SAT.replace(hour=23), False),
    case("P29: noite de domingo que entra na segunda", "a virada da semana funciona", dict(days=[6], start="22:00", end="06:00"), MON.replace(hour=3), True),
    case("dia inteiro (00:00 às 23:59), último segundo", "filtro ligado", dict(), SUN.replace(hour=23, minute=59, second=59), True),
    case("início igual ao fim", "vale só naquele minuto", dict(start="12:00", end="12:00"), TUE.replace(hour=12, minute=1), False),
)
def test_hours(schedule, when, on):
    assert D.in_schedule(Schedule(**schedule), when) is on
    view, conf = build(config(policies=[P(blocked_domains=["a.com"], schedule=schedule)]), when)
    assert (view.verdict("a.com", PC)[0] == CLOSED) is on
    assert (unbound(conf, view.records)("a.com", PC) == "always_nxdomain") is on if on else True


def text(**dns):
    return D.module.render(config(**dns), "a")[0].content


@situations(
    "dns, inside, outside",
    case("DNS pela porta comum com servidor escrito para TLS", "usa a porta 53", dict(upstream_mode="forward", upstreams=["9.9.9.9@853#dns.quad9.net"]), ["forward-addr: 9.9.9.9@53\n"], ["@853"]),
    case("servidor externo em porta própria", "porta mantida", dict(upstream_mode="forward", upstreams=["10.1.1.1@5353"]), ["forward-addr: 10.1.1.1@5353\n"], []),
    case("servidor externo IPv6 com TLS", "endereço e nome corretos", dict(upstreams=["2620:fe::fe@853#dns.quad9.net"]), ["forward-addr: 2620:fe::fe@853#dns.quad9.net\n"], []),
    case("TLS sem porta escrita", "usa 853", dict(upstreams=["9.9.9.9#dns.quad9.net"]), ["forward-addr: 9.9.9.9@853#dns.quad9.net\n"], []),
    case("modo recursivo", "nenhum servidor de terceiros", dict(upstream_mode="recursive"), ["root-hints"], ["forward-zone:"]),
    case("modo recursivo com domínio interno", "só o domínio interno é encaminhado", dict(upstream_mode="recursive", forward_zones=ZONE), ['name: "rede.interna."\nforward-addr: 10.0.0.5'], ['name: "."']),
    case("domínio interno com dois servidores", "os dois são usados", dict(forward_zones=[{**ZONE[0], "servers": ["10.0.0.5", "10.0.0.6"]}]), ["forward-addr: 10.0.0.5\nforward-addr: 10.0.0.6\n"], []),
    case("P18: domínio interno sem assinatura DNSSEC", "aceito", dict(forward_zones=ZONE), ['domain-insecure: "rede.interna."'], []),
    case("P18: domínio interno terminado em .test", "o DNS não responde por conta própria", dict(forward_zones=[{**ZONE[0], "domain": "firma.test"}]), ['local-zone: "test." nodefault'], []),
    case("P18: consulta reversa de 172.20", "encaminhada", dict(forward_zones=[{**ZONE[0], "domain": "20.172.in-addr.arpa"}]), ['local-zone: "20.172.in-addr.arpa." nodefault'], []),
    case("domínio interno desligado", "não aparece no DNS", dict(forward_zones=[{**ZONE[0], "enabled": False}]), [], ["rede.interna"]),
    case("DNSSEC desligado", "sem validação", dict(dnssec=False), ['module-config: "iterator"'], ["validator"]),
    case("registro de consultas desligado", "nada é gravado", dict(log_queries=False), [], ["log-replies"]),
    case("DNS cifrado por TLS para os aparelhos", "só a porta 853 abre", dict(serve_dot=True), ['ports: "53 853"'], ["53 853 8053"]),
    case("DNS cifrado por HTTPS para os aparelhos", "só a porta 8053 abre", dict(serve_doh=True), ['ports: "53 8053"'], ["53 853 "]),
    case("nome próprio com IPv4 e IPv6", "responde os dois", dict(records=[rec("s.lan", "10.0.0.8"), rec("s.lan", "fd00::8", "AAAA")]), ["IN A 10.0.0.8", "IN AAAA fd00::8"], []),
    case("dois servidores no mesmo nome", "responde os dois endereços", dict(records=[rec("s.lan", "10.0.0.8"), rec("s.lan", "10.0.0.9")]), ["IN A 10.0.0.8", "IN A 10.0.0.9"], []),
    case("nome próprio comum", "só ele, subdomínio não", dict(records=[rec("s.lan", "10.0.0.8")]), ['local-zone: "s.lan." transparent'], ["redirect"]),
    case("apelido de um apelido de um nome próprio", "responde o endereço final", dict(records=[rec("a.lan", "b.lan", "CNAME"), rec("b.lan", "s.lan", "CNAME"), rec("s.lan", "10.0.0.8")]),
         ["a.lan. 300 IN A 10.0.0.8", "b.lan. 300 IN A 10.0.0.8"], ["CNAME"]),
    case("apelido com curinga para nome próprio", "subdomínios respondem também", dict(records=[rec("a.lan", "s.lan", "CNAME", wildcard=True), rec("s.lan", "10.0.0.8")]), ['local-zone: "a.lan." redirect'], []),
    case("nome próprio desligado", "não é escrito", dict(records=[rec("s.lan", "10.0.0.8", enabled=False)]), [], ["s.lan"]),
    case("texto SPF com aspas simples", "escrito sem quebrar o arquivo", dict(records=[rec("s.lan", "a' b", "TXT")]), ["\\039"], ["a' b"]),
    case("proteção contra endereço interno vindo de fora", "faixas privadas recusadas", dict(), ["private-address: 192.168.0.0/16", "private-address: 169.254.0.0/16"], ["private-address: 127"]),
    case("proteção desligada", "sem recusa", dict(rebind_protection=False), [], ["private-address"]),
    case("apelido próprio para sistema com endereço interno", "aceito na proteção", dict(records=[rec("erp.lan", "erp.vendor.com", "CNAME")]), ['private-domain: "erp.vendor.com."'], []),
    case("nome da empresa proposital no texto livre", "nome do grupo não vai para o arquivo", dict(policies=[{"id": "default", "name": 'x" include: "/etc/shadow'}]), [], ["shadow"]),
)
def test_file(dns, inside, outside):
    t = text(**dns)
    assert all(x in t for x in inside), t
    assert not any(x in t for x in outside)


@situations(
    "dns",
    case("servidor externo com texto no lugar do endereço", "recusado", dict(upstreams=["dns.google"])),
    case("servidor externo com porta 99999", "recusado", dict(upstreams=["1.1.1.1@99999#x.com"])),
    case("servidor externo com quebra de linha", "recusado", dict(upstreams=["1.1.1.1\nserver:"])),
    case("nome próprio com curinga escrito no nome", "recusado, há opção própria", dict(records=[rec("*.lan", "10.0.0.1")])),
    case("registro A com endereço IPv6", "recusado", dict(records=[rec("a.lan", "fd00::1")])),
    case("registro AAAA com endereço IPv4", "recusado", dict(records=[rec("a.lan", "10.0.0.1", "AAAA")])),
    case("registro SRV sem porta", "recusado", dict(records=[rec("_sip._udp.lan", "pbx.lan", "SRV")])),
    case("registro A com porta", "recusado", dict(records=[rec("a.lan", "10.0.0.1", port=80)])),
    case("texto TXT com aspas duplas", "recusado", dict(records=[rec("a.lan", 'x" y', "TXT")])),
    case("texto TXT com barra invertida", "recusado", dict(records=[rec("a.lan", "x\\y", "TXT")])),
    case("texto TXT com mais de 255 letras", "recusado", dict(records=[rec("a.lan", "x" * 256, "TXT")])),
    case("grupo com nome de computador no lugar do IP", "recusado", dict(policies=[P(), P("g", clients=["pc-01"])])),
    case("grupo com máscara impossível", "recusado", dict(policies=[P(), P("g", clients=["10.0.0.0/33"])])),
    case("site bloqueado com http:// na frente", "recusado com aviso", dict(policies=[P(blocked_domains=["https://a.com/x"])])),
    case("site bloqueado com espaço no meio", "recusado", dict(policies=[P(blocked_domains=["a b.com"])])),
    case("domínio interno sem servidor", "recusado", dict(forward_zones=[{"id": "z", "domain": "a.lan", "servers": []}])),
    case("lista com endereço que não é da web", "recusada", dict(blocklists=[{"id": "x", "name": "x", "url": "file:///etc/passwd"}])),
    case("sem o grupo Todos", "recusado", dict(policies=[P("outro", clients=["10.0.0.1"])])),
    case("dois grupos com o mesmo identificador", "recusado", dict(policies=[P(), P("g"), P("g")])),
    case("grupo usando lista que não existe", "recusado", dict(policies=[P(blocklists=["fantasma"])])),
    case("horário 24:00", "recusado", dict(policies=[P(schedule=dict(start="22:00", end="24:00"))])),
    case("horário sem nenhum dia", "recusado", dict(policies=[P(schedule=dict(days=[]))])),
    case("atualização de listas a cada zero hora", "recusada", dict(list_update_hours=0)),
)
def test_refused(dns):
    with pytest.raises(ValidationError):
        config(**dns)


@situations(
    "dns, words",
    case("mesmo computador em dois grupos", "recusado, não dá para saber qual vale", dict(policies=[P(), P("g", clients=[PC]), P("h", clients=[PC])]), "dois grupos"),
    case("P21: apelido apontando para ele mesmo", "aceito, é a exceção de um curinga", dict(records=[rec("a.lan", "a.lan", "CNAME")]), None),
    case("dois apelidos em círculo", "recusado", dict(records=[rec("a.lan", "b.lan", "CNAME"), rec("b.lan", "a.lan", "CNAME")]), "ele mesmo"),
    case("nome com endereço e apelido ao mesmo tempo", "recusado", dict(records=[rec("a.lan", "b.com", "CNAME"), rec("a.lan", "10.0.0.1")]), "é um apelido"),
    case("mesmo computador em dois grupos, um deles desligado", "aceito", dict(policies=[P(), P("g", clients=[PC]), P("h", clients=[PC], enabled=False)]), None),
    case("computador num grupo e a rede dele em outro", "aceito", dict(policies=[P(), P("g", clients=[PC]), P("h", clients=["192.168.50.0/24"])]), None),
    case("dois apelidos para o mesmo destino", "aceito", dict(records=[rec("a.lan", "x.com", "CNAME"), rec("b.lan", "x.com", "CNAME")]), None),
    case("serviço bloqueado que saiu do catálogo numa versão nova", "a configuração continua abrindo", dict(policies=[P(blocked_services=["orkut"])]), None),
)
def test_contradiction(dns, words):
    """Said when the change is saved. A configuration already in use is never refused at the start."""
    said = [e["message"] for e in contradictions(config(**dns))]
    assert bool(said) == bool(words) and all(words in x for x in said)


def line(name="ok.com", client=PC, qtype="A", rcode="NOERROR", took="0.012300", cached=0, size=99):
    return f"[1700000000] unbound[1:0] reply: {client} {name}. {qtype} IN {rcode} {took} {cached} {size}"


@situations(
    "given, want",
    case("site bloqueado no registro", "motivo é a lista", line("ads.com", rcode="NXDOMAIN"), dict(status="blocked", reason="list:ads", policy="default")),
    case("resposta guardada na memória", "aparece como rápida, do cache", line(cached=1), dict(status="cached")),
    case("site bloqueado repetido", "bloqueado, não cache", line("ads.com", cached=1, rcode="NXDOMAIN"), dict(status="blocked")),
    case("servidor externo fora do ar", "erro com o motivo", line(rcode="SERVFAIL"), dict(status="error", reason="servfail")),
    case("consulta recusada", "erro com o motivo", line(rcode="REFUSED"), dict(status="error", reason="refused")),
    case("site que não existe", "não é bloqueio nem erro", line(rcode="NXDOMAIN"), dict(status="allowed", reason="")),
    case("consulta por IPv6", "cliente registrado inteiro", line(client="fd00:50::9"), dict(client="fd00:50::9")),
    case("consulta do tipo HTTPS", "tipo registrado", line(qtype="HTTPS"), dict(qtype="HTTPS")),
    case("consulta do tipo desconhecido", "registrada", line(qtype="TYPE64"), dict(qtype="TYPE64")),
    case("consulta feita pelo próprio firewall", "não é filtrada", line("ads.com", client="127.0.0.1"), dict(status="allowed", policy="")),
    case("nome em letras misturadas (proteção 0x20)", "gravado em minúsculas", line("Www.OK.cOm"), dict(name="www.ok.com")),
    case("resposta em zero segundo", "tempo zero, sem erro", line(took="0.000000"), dict(ms=0.0)),
    case("resposta de cinco segundos", "tempo em milésimos", line(took="5.000000"), dict(ms=5000.0)),
    case("pergunta interna de conferência", "não entra no registro", line("argos-check.invalid", qtype="TXT"), None),
    case("mensagem comum do serviço", "não entra no registro", "[1] unbound[1:0] notice: init module 0: validator", None),
    case("linha cortada no meio", "ignorada", line()[:50], None),
    case("linha vazia", "ignorada", "", None),
    case("nome com texto de invasão", "gravado como texto, sem executar", line("<script>x</script>.com"), dict(name="<script>x</script>.com")),
    case("resposta vazia de um site externo com endereço interno", "marcada como proteção", line("bad.example.org", size=44), dict(status="blocked", reason="rebind")),
    case("resposta vazia de site liberado à mão", "não é marcada", line("intra.vendor.com", size=45), dict(status="allowed")),
)
def test_log(given, want):
    put("ads", "ads.com")
    m = D.DnsModule()
    m.view, _ = build(config(blocklists=LISTS, policies=[P(blocklists=["ads"], allowed_domains=["intra.vendor.com"])]))
    row = m.row(given)
    assert row is None if want is None else {k: row[k] for k in want} == want


def test_five_groups_and_many_lists_agree():
    """vinte grupos com listas, exceções e serviços misturados"""
    import random
    rnd = random.Random(7)
    names = [f"{a}.{b}.com" for a in "abcdef" for b in "uvwxyz"] + [f"{b}.com" for b in "uvwxyz"]
    for i in range(6):
        put(f"l{i}", *rnd.sample(names, 12))
    pols = [P(blocklists=["l0"])] + [
        P(f"g{i}", clients=[f"192.168.{i}.0/24"], blocklists=rnd.sample([f"l{n}" for n in range(6)], 3), allowed_domains=rnd.sample(names, 6),
          blocked_domains=rnd.sample(names, 4), default_action=rnd.choice(["allow", "deny"]), only_resolved=False, safe_search=rnd.random() < .5) for i in range(1, 20)]
    view, conf = build(config(blocklists=[{"id": f"l{i}", "name": "x", "url": "https://x.example/x", "beats_allowed": i == 5} for i in range(6)], policies=pols))
    ask = unbound(conf, view.records)
    for i in range(20):
        for n in names + ["x." + n for n in names]:
            assert (ask(n, f"192.168.{i}.7") == "always_nxdomain") == (view.verdict(n, f"192.168.{i}.7")[0] == CLOSED), (i, n)
