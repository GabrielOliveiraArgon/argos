"""The compiled filters are checked against View.verdict through a small model of unbound's tag matching.
lab/test_dns.sh proves the same against the real unbound."""
import base64
import tomllib
import asyncio
import json
import re
import time
from datetime import datetime
from types import SimpleNamespace

import httpx
import pytest

from argos import lists
from argos.model import Config, Schedule, norm_domain
from argos.modules import dns as D


@pytest.fixture(autouse=True)
def tmp_lists(tmp_path, monkeypatch):
    monkeypatch.setattr(lists, "DIR", tmp_path)


def config(**dns):
    return Config(interfaces=[{"id": "lan", "device": "eth2", "role": "lan", "mode": "static",
                               "addresses": {"a": ["203.0.113.2/24"]}}], dns=dns)


def put(id_, *names):
    lists.write(lists.DIR / f"{id_}.txt", (n + "\n" for n in sorted(names)))


BL = [{"id": "ads", "name": "Ads", "url": "https://x.example/a"}, {"id": "bad", "name": "Bad", "url": "https://x.example/b"}]
DNS = dict(
    blocklists=BL,
    policies=[
        {"id": "default", "name": "Todos", "blocklists": ["ads"], "blocked_domains": ["blocked.com", "google.net"],
         "allowed_domains": ["ok.tracker.com"], "blocked_services": ["tiktok"]},
        {"id": "strict", "name": "Balcao", "clients": ["192.168.50.0/25"], "blocklists": ["ads", "bad"], "safe_search": True,
         "blocked_domains": ["duckduckgo.com"], "allowed_domains": ["blocked.com"]},
        {"id": "free", "name": "TI", "clients": ["192.168.50.9"], "filtering": False, "blocklists": ["ads"], "safe_search": True},
        {"id": "safe", "name": "Safe", "clients": ["192.168.60.0/24"], "safe_search": True}],
    records=[{"id": "r1", "name": "srv.tracker.com", "value": "192.168.50.7"},
             {"id": "r2", "name": "alias.lan", "type": "CNAME", "value": "srv.tracker.com"},
             {"id": "r3", "name": "out.lan", "type": "CNAME", "value": "example.org"}])


def build(cfg, now=datetime(2026, 12, 23, 10, 0)):
    view = D.View(cfg, now)
    lines, index = D.compile_filters(cfg, view)
    lists.write(D.lists.DIR / "index", (f"{d}\t{','.join(index[d])}\n" for d in sorted(index)))
    view.index = lists.Index(lists.DIR / "index")
    return view, "".join(lines)


def unbound(conf, records):
    """What unbound does with the file: the closest zone sharing a tag, first tag in definition order."""
    order = " ".join(re.findall(r'define-tag: "(.*)"', conf)).split()
    zones = {n: t.split() for n, t in re.findall(r'local-zone-tag: "(.*)\." "(.*)"', conf)}
    tags = {n: t.split() for n, t in re.findall(r'access-control-tag: (\S+) "(.*)"', conf)}
    acts = {(n, t): a for n, t, a in re.findall(r"access-control-tag-action: (\S+) (\S+) (\S+)", conf)}
    nets = re.findall(r"access-control: (\S+) allow", conf)

    def ask(name, client):
        import ipaddress
        ip = ipaddress.ip_address(client)
        net = max((n for n in map(ipaddress.ip_network, nets) if ip in n), key=lambda n: n.prefixlen, default=None)
        if net is None:
            return "refused"
        for s in D.suffixes(name):
            if s in records:
                return "record"
            hit = [t for t in order if t in zones.get(s, []) and t in tags.get(str(net), [])]
            if hit:
                return acts[str(net), hit[0]]
        return "resolve"
    return ask


def test_compiled_filters_agree_with_verdict():
    put("ads", "ads.com", "x.ads.com", "tracker.com", "ok.tracker.com", "deep.ok.tracker.com")
    put("bad", "bad.com", "ads.com", "www.google.com")
    cfg = config(**DNS)
    view, conf = build(cfg)
    ask = unbound(conf, view.records)
    names = ["ads.com", "x.ads.com", "y.x.ads.com", "tracker.com", "t.tracker.com", "ok.tracker.com", "deep.ok.tracker.com",
             "srv.tracker.com", "blocked.com", "www.blocked.com", "notblocked.com", "com", "bad.com", "a.bad.com", "example.org",
             "www.google.com", "www.google.com.br", "google.com", "duckduckgo.com", "www.duckduckgo.com", "www.tiktok.com",
             "dns.google", "use-application-dns.net", "alias.lan", "www.youtube.com", "www.google.net"]
    kinds = {"always_nxdomain": "blocked", "always_transparent": "allowed", "redirect": "allowed", "resolve": "allowed", "record": "allowed"}
    for client in ("192.168.50.200", "192.168.50.5", "192.168.50.9", "192.168.60.4", "203.0.113.50"):
        for n in names:
            real, (status, reason, _) = ask(n, client), view.verdict(n, client)
            assert kinds[real] == status, (client, n, real, status, reason)
            assert (real == "redirect") == (reason == "safe_search"), (client, n, real, reason)
    assert ask("ads.com", "198.51.100.1") == "refused"
    assert view.verdict("x.ads.com", "192.168.50.200") == ("blocked", "list:ads", "default")
    assert view.verdict("www.tiktok.com", "192.168.50.200")[1] == "service:tiktok"
    assert view.verdict("blocked.com", "192.168.50.5") == ("allowed", "allowed", "strict")
    assert view.verdict("ads.com", "192.168.50.9") == ("allowed", "", "free")
    assert view.verdict("www.duckduckgo.com", "192.168.50.5")[:2] == ("blocked", "rule")
    assert '"x.ads.com."' not in conf                # covered by its parent


def test_danger_allow_block_default_order():
    """danger beats allowed, allowed beats blocks, and a closed group blocks the rest."""
    put("bad", "evil.gov.br", "worst.com")
    put("ads", "gov.br", "ads.com")
    cfg = config(blocklists=[BL[0], {**BL[1], "beats_allowed": True}], danger_domains=["golpe.org.br"], forward_zones=[{"id": "z", "domain": "rede.interna", "servers": ["10.0.0.5"]}],
                 records=[{"id": "r", "name": "srv.lan", "value": "192.168.50.7"}],
                 policies=[{"id": "default", "name": "Todos", "blocklists": ["ads", "bad"], "safe_search": True, "default_action": "deny",
                            "allowed_domains": ["gov.br", "ok.worst.com", "www.google.com", "sub.evil.gov.br", "org.br"],
                            "blocked_domains": ["x.org.br"]},
                           {"id": "open", "name": "Aberto", "clients": ["192.168.50.9"]}])
    view, conf = build(cfg)
    ask, c = unbound(conf, view.records), "192.168.50.200"
    want = {"www.gov.br": "allowed", "gov.br": "allowed", "evil.gov.br": "list:bad", "a.evil.gov.br": "list:bad", "sub.evil.gov.br": "list:bad",
            "ok.worst.com": "list:bad", "ads.com": "list:ads", "random.com": "not_allowed", "com": "not_allowed", "srv.lan": "record",
            "pc.rede.interna": "allowed", "www.google.com": "safe_search", "www.google.com.br": "not_allowed", "x.org.br": "allowed",
            "www.golpe.org.br": "danger"}
    for n, reason in want.items():
        status, got, _ = view.verdict(n, c)
        assert got == reason, n
        assert (ask(n, c) == "always_nxdomain") == (status == "blocked"), (n, ask(n, c))
        assert (ask(n, "192.168.50.9") == "always_nxdomain") == (reason == "danger"), n


LOCKED = [{"id": "default", "name": "T"}, {"id": "balcao", "name": "B", "clients": ["192.168.50.5"], "default_action": "deny",
                                           "allowed_domains": ["gov.br"]}]


def test_locked_group_has_its_own_resolver():
    cfg = config(policies=LOCKED)
    main, own = D.module.render(cfg, "a")
    assert own.path.endswith("/locked-balcao.conf")
    for line in ("port=5401", "server=127.0.0.1#53@127.0.1.2", "cache-size=0", "nftset=/#/4#inet#argos#ok4_balcao,6#inet#argos#ok6_balcao"):
        assert line in own.content.splitlines()
    _, conf = build(cfg)
    assert 'access-control-tag: 127.0.1.2 "b_balcao a_balcao"' in conf    # what it asks gets the group's answer
    assert len(D.module.render(config(policies=[LOCKED[0], {**LOCKED[1], "only_resolved": False}]), "a")) == 1


def test_locked_group_log():
    m = D.DnsModule()
    m.view, _ = build(config(policies=LOCKED))
    r = m.row("dnsmasq: query[A] www.site.com from 192.168.50.5")
    assert (r["client"], r["status"], r["reason"], r["policy"]) == ("192.168.50.5", "blocked", "not_allowed", "balcao")
    assert m.row("dnsmasq: query[AAAA] www.gov.br from 192.168.50.5")["status"] == "allowed"
    assert m.row("dnsmasq: forwarded www.gov.br to 127.0.0.1") is None
    assert m.row("[1] unbound[1:0] reply: 127.0.1.2 www.gov.br. A IN NOERROR 0.01 0 56") is None


def test_addresses_given_out_travel(tmp_path, monkeypatch):
    locked, sent = D.locked_policies(config(policies=LOCKED).dns), []

    class R:
        returncode, stderr = 0, ""
        stdout = '{"nftables": [{"metainfo": {}}, {"set": {"elem": [{"elem": {"val": "203.0.113.9", "timeout": 3600, "expires": 9}}]}}]}'
    monkeypatch.setattr(D, "GIVEN", tmp_path / "resolved.json")
    monkeypatch.setattr(D, "run", lambda *a, **k: R)
    monkeypatch.setattr(D.subprocess, "run", lambda *a, input, **k: sent.append(input) or R)
    assert D.DnsModule._given(locked) == {"ok4_balcao": ["203.0.113.9"], "ok6_balcao": ["203.0.113.9"]}
    D.GIVEN.write_text('{"ok4_balcao": ["203.0.113.9", "2001:db8::1"], "other": ["1.1.1.1"]}')
    D.DnsModule._load_given(locked, True)
    assert sent == ["flush set inet argos ok4_balcao\nadd element inet argos ok4_balcao { 203.0.113.9 }\nflush set inet argos ok6_balcao\n"]
    D.GIVEN.write_text('{"ok4_balcao": ["1.1.1.1 }; flush ruleset"]}')
    with pytest.raises(ValueError):
        D.DnsModule._load_given(locked, True)


def test_schedule():
    s = Schedule(days=[0, 4], start="22:00", end="06:00")
    at = lambda d, h: D.in_schedule(s, datetime(2026, 12, d, h))
    assert at(21, 23) and at(22, 5) and at(25, 22) and at(26, 6)     # Monday 21, Friday 25
    assert not at(21, 5) and not at(22, 23) and not at(21, 12)
    pol = [{"id": "default", "name": "T", "blocked_domains": ["a.com"], "schedule": {"days": [2], "start": "08:00", "end": "18:00"}}]
    assert build(config(policies=pol))[0].verdict("a.com", "10.0.0.1")[0] == "blocked"
    assert build(config(policies=pol), datetime(2026, 12, 23, 19, 0))[0].verdict("a.com", "10.0.0.1")[0] == "allowed"


def test_second_stage_render():
    t = D.module.render(config(serve_dot=True, serve_doh=True, extra_clients=["198.51.100.0/24"],
                               records=[{"id": "r", "name": "app.lan", "value": "10.0.0.8", "wildcard": True}],
                               forward_zones=[{"id": "z", "domain": "50.168.192.in-addr.arpa", "servers": ["10.0.0.5", "fd00::5"]}]), "a")[0].content
    assert 'interface-automatic-ports: "53 853 8053"' in t and "tls-service-key" in t
    assert 'local-zone: "168.192.in-addr.arpa." nodefault' in t
    assert 'name: "50.168.192.in-addr.arpa."\nforward-addr: 10.0.0.5\nforward-addr: fd00::5\n' in t
    assert 'local-zone: "app.lan." redirect\nlocal-data: \'app.lan. 300 IN A 10.0.0.8\'' in t
    assert "198.51.100.0/24" in D.networks(config(extra_clients=["198.51.100.0/24"]))


def test_render_upstreams_and_records():
    def text(**k):
        return D.module.render(config(**k), "a")[0].content
    t = text(**DNS)
    assert "forward-addr: 1.1.1.1@853#cloudflare-dns.com" in t and "forward-tls-upstream: yes" in t
    assert "local-data: 'alias.lan. 300 IN A 192.168.50.7'" in t
    assert 'local-zone: "out.lan." redirect\nlocal-data: "out.lan. 300 IN CNAME example.org."' in t
    assert "forward-addr: 1.1.1.1@53\n" in text(upstream_mode="forward")
    assert "forward-zone" not in text(upstream_mode="recursive")
    assert "trust-anchor" not in text(dnssec=False)


def test_upstream_over_https():
    """The stamp follows dnscrypt.info/stamps-specifications; the lab asks real servers with it."""
    assert D.doh_stamp("1.1.1.1@853#cloudflare-dns.com") == "sdns://AgAAAAAAAAAABzEuMS4xLjEAEmNsb3VkZmxhcmUtZG5zLmNvbQovZG5zLXF1ZXJ5"
    assert base64.urlsafe_b64decode(D.doh_stamp("fd00::5@8443#dns.lan/outro")[7:] + "==").endswith(b"\x0e[fd00::5]:8443\0\x07dns.lan\x06/outro")
    files = {f.path: f.content for f in D.module.render(Config.parse_obj({"packages": ["doh"], "dns": {"upstream_mode": "forward_https"}}), "a")}
    assert "forward-addr: 127.0.0.1@5053\n" in files[D.CONF] and "do-not-query-localhost: no" in files[D.CONF] and "forward-tls" not in files[D.CONF]
    assert tomllib.loads(files[D.DOH])["static"]["s1"]["stamp"] == D.doh_stamp("9.9.9.9#dns.quad9.net")
    with pytest.raises(ValueError, match="needs the package"):
        Config.parse_obj({"dns": {"upstream_mode": "forward_https"}})
    with pytest.raises(ValueError, match="precisa do nome"):
        D.doh_stamp("1.1.1.1")


def test_power_cut_between_the_two_files_of_unbound(tmp_path, monkeypatch):
    """The import had written unbound.conf and not yet the filters. After the boot the filters said "nothing to load",
    and unbound went on with the servers of the import: no name resolved until somebody restarted it."""
    conf, loaded = tmp_path / "unbound.conf", {}

    def start():
        loaded["text"] = conf.read_text() + (D.FILTERS.read_text() if D.FILTERS.exists() else "")

    def run(*args, **kw):
        if args[0] == "systemctl" and args[1] in ("reload", "restart"):
            start()
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    def ask(name):
        return re.search(rf'local-data: "{re.escape(name)}\. 0 IN TXT (\w+)"|$', loaded["text"]).group(1) or ""
    monkeypatch.setattr(D, "FILTERS", tmp_path / "filters.conf")
    monkeypatch.setattr(D, "INDEX", tmp_path / "index")
    monkeypatch.setattr(D, "run", run)
    monkeypatch.setattr(D, "_ask", lambda name: ask(name).encode())
    old, new = (config(upstream_mode="forward", upstreams=[f"192.0.2.{n}"]) for n in (1, 2))

    def boot(cfg, on_disk):
        conf.write_text(on_disk.render(cfg, "a")[0].content)
    m = D.DnsModule()
    boot(old, m)
    start()
    m.cfg = old
    m._load()
    boot(new, m)                                     # the import, cut here
    start()
    assert "192.0.2.2" in loaded["text"]
    m = D.DnsModule()                                # the daemon after the boot puts the confirmed one back
    boot(old, m)
    m.cfg = old
    m._load()
    assert "192.0.2.1@53" in loaded["text"] and "192.0.2.2" not in loaded["text"]


def test_check_needs_tls_name(tmp_path, monkeypatch):
    f = tmp_path / "u"
    f.write_text(D.module.render(config(upstreams=["1.1.1.1"]), "a")[0].content)
    assert "nome TLS" in D.module.check({D.CONF: f})[0]
    inner = [{"id": "z", "domain": "rede.interna", "servers": ["10.0.0.5"]}]
    monkeypatch.setattr(D.DnsModule, "_checkconf", staticmethod(lambda text, filters: []))
    f.write_text(D.module.render(config(forward_zones=inner), "a")[0].content)
    assert D.module.check({D.CONF: f}) == []         # an internal server needs no TLS name
    f.write_text(D.module.render(config(upstreams=[], forward_zones=inner, upstream_mode="forward"), "a")[0].content)
    assert "ao menos um" in D.module.check({D.CONF: f})[0]


def test_parse_formats_and_rubbish():
    got, unused = lists.parse(["# c", "! c", "[Adblock]", "0.0.0.0 a.com b.com # x", "192.168.0.9 real.com", "||c.com^", "||d.com^$important",
                       "||e.com^$third-party", "||f.com/path", "@@||b.com^", "*.g.com", ".h.com", "i.com", "com", "0.0.0.0", "bad_\".com",
                       "x.com##.ad", "J.COM", "<html>", "0.0.0.0 0.0.0.0", "ação.com.br", 'k.com" include: "/etc/shadow'])
    assert got == sorted(["a.com", "c.com", "d.com", "g.com", "h.com", "i.com", "j.com", norm_domain("ação.com.br")]) and unused == 9


def test_index_finds_every_name():
    names = sorted({f"d{i * 7919 % 5000}.example{i % 13}.com" for i in range(3000)} | {"a.com", "a.com.br"})
    lists.write(lists.DIR / "index", (f"{n}\tl{len(n)}\n" for n in names))
    ix = lists.Index(lists.DIR / "index")
    assert all(ix.get(n) == [f"l{len(n)}"] for n in names)
    assert ix.get("a.co") == ix.get("zzz.com") == ix.get("0.com") == []


def test_update_keeps_the_old_copy_on_failure(monkeypatch):
    cfg = config(blocklists=BL[:1])
    answers = [(["a.com"], "e1", 0), httpx.ConnectError("x"), (None, "e1", 0)]

    def fake(url, etag, allows=False):
        a = answers.pop(0)
        if isinstance(a, Exception):
            raise a
        return a
    monkeypatch.setattr(lists, "_download", fake)
    assert lists.update(cfg.dns) == (True, [])
    assert lists.update(cfg.dns) == (False, [])      # not due
    changed, errors = lists.update(cfg.dns, force=True)
    assert not changed and errors[0][0] == "Ads" and list(lists.read("ads")) == ["a.com"]
    assert lists.update(cfg.dns, force=True) == (False, []) and lists.state()["ads"]["error"] is None
    lists.update(config().dns)
    assert list(lists.read("ads")) == [] and lists.state() == {}


def test_log_line():
    m = D.DnsModule()
    m.view, _ = build(config(**DNS))
    line = "[1700000000] unbound[1:0] reply: 192.168.50.200 {} A IN {} 0.012300 {} 99"
    assert m.row(line.format("www.Blocked.com.", "NXDOMAIN", 1))["status"] == "blocked"
    r = m.row(line.format("ok.com.", "NOERROR", 0))
    assert (r["status"], r["ms"], r["client"], r["qtype"]) == ("allowed", 12.3, "192.168.50.200", "A")
    assert m.row(line.format("ok.com.", "NOERROR", 1))["status"] == "cached"
    assert m.row(line.format("ok.com.", "SERVFAIL", 0))["reason"] == "servfail"
    ours = line.replace("192.168.50.200", "127.0.0.1").format("argos-0123456789ab.google.com.", "NXDOMAIN", 0)
    assert "127.0.0.1" in ours and m.row(ours) is None                               # the question of the self-diagnosis
    assert m.row(line.format("argos-0123456789ab.google.com.", "NXDOMAIN", 0)) and m.row(ours.replace("argos-", "x-"))
    m.cfg = config(anonymize_clients=True)
    assert m.row(line.format("ok.com.", "NOERROR", 0))["client"] == ""
    assert m.row(line.replace("50.200", "50.5").format("forcesafesearch.google.com.", "NOERROR", 0))["reason"] == "safe_search"
    m.cfg = Config(**{**config(**DNS).dict(), "devices": {"unrecorded_policies": ["strict"]}})
    assert m.row(line.format("ok.com.", "NOERROR", 0))
    assert m.row(line.replace("50.200", "50.5").format("ok.com.", "NOERROR", 0)) is None
    assert m.row("[1] unbound[1:0] info: start of service") is None


def test_text_mail_and_service_records():
    recs = [{"id": "t", "name": "firm.com", "type": "TXT", "value": "v=spf1 it's ~all"},
            {"id": "m1", "name": "firm.com", "type": "MX", "value": "mx1.firm.com"},
            {"id": "m2", "name": "firm.com", "type": "MX", "value": "mx2.firm.com", "priority": 20},
            {"id": "s", "name": "_sip._tcp.lan", "type": "SRV", "value": "pbx.lan", "port": 5060, "weight": 5},
            {"id": "a", "name": "pbx.lan", "value": "10.0.0.8"}, {"id": "p", "name": "pbx.lan", "type": "TXT", "value": "x"},
            {"id": "c", "name": "alias.lan", "type": "CNAME", "value": "firm.com"}]
    t = D.module.render(config(records=recs), "a")[0].content
    # typetransparent: the site of firm.com still opens
    assert ("""local-zone: "firm.com." typetransparent\nlocal-data: 'firm.com. 300 IN TXT "v=spf1 it\\039s ~all"'\n"""
            "local-data: 'firm.com. 300 IN MX 10 mx1.firm.com.'\nlocal-data: 'firm.com. 300 IN MX 20 mx2.firm.com.'\n") in t
    assert "local-data: '_sip._tcp.lan. 300 IN SRV 10 5 5060 pbx.lan.'" in t and 'local-zone: "pbx.lan." transparent' in t
    assert 'local-data: "alias.lan. 300 IN CNAME firm.com."' in t


def test_inside_addresses_from_outside():
    k = dict(rebind_exceptions=["intra.org"], forward_zones=[{"id": "z", "domain": "rede.interna", "servers": ["10.0.0.5"]}],
             policies=[{"id": "default", "name": "T", "allowed_domains": ["gov.br"]}],
             records=[{"id": "c", "name": "app.lan", "type": "CNAME", "value": "app.firm.com"}, {"id": "a", "name": "own.com", "value": "10.0.0.8"}])
    t = D.module.render(config(**k), "a")[0].content
    assert t.count("private-address: ") == 10 and "127.0.0.0" not in t
    assert [x for x in t.splitlines() if x.startswith("private-domain")] == [
        f'private-domain: "{d}."' for d in ("app.firm.com", "gov.br", "intra.org", "rede.interna")]
    assert "private-" not in D.module.render(config(rebind_protection=False, **k), "a")[0].content
    m = D.DnsModule()

    def reason(name, size, qtype="A"):
        return m.row(f"reply: 192.168.50.200 {name}. {qtype} IN NOERROR 0.001 0 {size}")["reason"]
    m.view, _ = build(config(**k))
    # sizes seen in unbound: nothing but the question, with EDNS and without
    assert reason("bad.example.org", 44) == reason("bad.example.org", 33) == reason("bad.example.org", 44, "AAAA") == "rebind"
    assert reason("bad.example.org", 81, "AAAA") == reason("bad.example.org", 44, "MX") == ""      # no such address: an SOA comes along
    assert reason("own.com", 36, "AAAA") == "record" and reason("x.intra.org", 40) == ""
    m.view, _ = build(config(rebind_protection=False))
    assert reason("bad.example.org", 44) == ""


def test_pause(monkeypatch, tmp_path):
    monkeypatch.setattr(D, "PAUSE", tmp_path / "p.json")
    put("ads", "ads.com")
    put("bad", "bad.com")
    pol = {"name": "T", "blocklists": ["ads", "bad"], "blocked_domains": ["b.com"], "blocked_services": ["tiktok"], "safe_search": True}
    cfg = config(blocklists=[BL[0], {**BL[1], "beats_allowed": True}], danger_domains=["golpe.com"],
                 policies=[{**pol, "id": "default"}, {**pol, "id": "deny", "clients": ["192.168.50.5"], "default_action": "deny"}])
    view = D.View(cfg, datetime(2026, 12, 23, 10, 0), paused=True)
    lines, index = D.compile_filters(cfg, view)
    lists.write(lists.DIR / "index", (f"{d}\t{','.join(index[d])}\n" for d in sorted(index)))
    view.index = lists.Index(lists.DIR / "index")
    ask = unbound("".join(lines), view.records)
    for client in ("192.168.50.200", "192.168.50.5"):
        for name in ("ads.com", "b.com", "www.tiktok.com", "www.google.com", "other.org"):
            assert view.verdict(name, client)[:2] == ("allowed", "") and ask(name, client) == "resolve"
        for name, why in (("bad.com", "list:bad"), ("x.golpe.com", "danger"), ("use-application-dns.net", "encrypted_dns")):
            assert view.verdict(name, client)[:2] == ("blocked", why) and ask(name, client) == "always_nxdomain"

    now = time.time()
    for text, on in ((f'{{"until": {now + 60}}}', True), (f'{{"until": {now - 1}}}', False), ('{"until": 0}', False), ("{", False), ("[]", False),
                     ('{"until": "x"}', False), ('{"until": 9e99}', False), ('{"until": NaN}', False)):
        D.PAUSE.write_text(text)
        assert (D.paused_until() is not None) is on

    sent = []
    monkeypatch.setattr(D.subprocess, "run", lambda *a, **k: sent.append(k["input"]) or SimpleNamespace(returncode=0))
    m = D.DnsModule()
    m.cfg = cfg
    lists.write(D.PAUSE, [f'{{"until": {now + 600}}}'])
    m._open_locked()
    assert re.fullmatch(r"flush set inet argos dns_paused\nadd element inet argos dns_paused \{ ipv4 timeout (59\d|600)s, ipv6 timeout \1s \}\n", sent[0])
    lists.write(D.PAUSE, ['{"until": 0}'])
    m._open_locked()
    assert sent[1] == "flush set inet argos dns_paused\n"
    m.cfg = config()
    m._open_locked()
    assert len(sent) == 2                            # no locked group: the set does not exist


def test_pause_that_fails_is_undone(monkeypatch, tmp_path):
    monkeypatch.setattr(D, "PAUSE", tmp_path / "p.json")
    m, ctx = D.DnsModule(), SimpleNamespace(state={})
    monkeypatch.setattr(m, "_sync", lambda ctx: None)
    assert m.pause(ctx, 5) == ctx.state["dns_paused_until"] == D.paused_until()
    assert m.pause(ctx, 0) is None and ctx.state["dns_paused_until"] is None

    def fail(ctx):
        raise RuntimeError("x")
    monkeypatch.setattr(m, "_sync", fail)
    with pytest.raises(RuntimeError):
        m.pause(ctx, 5)
    assert D.paused_until() is None


@pytest.mark.parametrize("method, says", [("POST", "continua funcionando como antes"), ("DELETE", "vai tentar de novo sozinho")])
def test_a_pause_that_fails_says_so_in_words(monkeypatch, tmp_path, method, says):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from argos import auth
    monkeypatch.setattr(D, "PAUSE", tmp_path / "p.json")
    monkeypatch.setattr(auth, "require_admin", lambda request: "admin")
    m, ctx = D.DnsModule(), SimpleNamespace(state={}, get_config=config, store=None)
    monkeypatch.setattr(m, "_sync", lambda ctx: (_ for _ in ()).throw(RuntimeError("DNS: unbound")))
    app = FastAPI()
    app.include_router(m.router(None, ctx))
    r = TestClient(app).request(method, "/pause", json={"minutes": 5} if method == "POST" else None)
    assert r.status_code == 503 and says in r.json()["detail"] and "unbound" not in r.text


def test_services_data():
    ids = [s["id"] for s in D.module.services()]
    assert len(ids) == len(set(ids)) > 50
    names = [d for s in lists.data("services") for d in s["domains"]] + lists.data("encrypted_dns")["domains"]
    assert all(norm_domain(n) == n and "." in n for n in names)


def test_pause_route(monkeypatch, tmp_path):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    monkeypatch.setattr(D, "PAUSE", tmp_path / "p.json")
    m, cfg, events, who = D.DnsModule(), [config()], [], ["ana", "admin"]
    monkeypatch.setattr(m, "_sync", lambda ctx: None)
    ctx = SimpleNamespace(state={}, get_config=lambda: cfg[0], store=SimpleNamespace(event=lambda *a: events.append(a)))
    app = FastAPI()

    async def signed(scope, receive, send):
        scope["argos_user"] = tuple(who)
        await app(scope, receive, send)
    app.include_router(m.router(None, ctx), prefix="/api/dns")
    http = TestClient(signed)
    until = http.post("/api/dns/pause", json={"minutes": 15}).json()["dns_paused_until"]
    assert 890 < until - time.time() <= 900 and m.status()["paused_until"] == until
    assert events[0][1] == "audit" and "ana pausou o filtro de sites por 15 min" == events[0][2]
    assert http.delete("/api/dns/pause").json() == {"dns_paused_until": None} and D.paused_until() is None
    for bad in (0, 1441, "x", None):
        assert http.post("/api/dns/pause", json={"minutes": bad}).status_code == 422
    who[1] = "viewer"
    assert http.post("/api/dns/pause", json={"minutes": 5}).status_code == 403
    who[1], cfg[0] = "admin", config(enabled=False)
    assert http.post("/api/dns/pause", json={"minutes": 5}).status_code == 409
    ha = {"enabled": True, "secret": "x" * 32, "nodes": {"a": {"sync_address": "172.31.0.1"}, "b": {"sync_address": "172.31.0.2"}}}
    cfg[0], ctx.state["ha_role"] = Config(ha=ha), "backup"
    assert http.post("/api/dns/pause", json={"minutes": 5}).status_code == 409 and D.paused_until() is None


def test_a_pause_of_the_other_node_starts_and_ends(monkeypatch, tmp_path):
    monkeypatch.setattr(D, "PAUSE", tmp_path / "p.json")
    m, cfg, seen = D.DnsModule(), config(), []
    ctx = SimpleNamespace(state={}, get_config=lambda: cfg, store=SimpleNamespace(event=lambda *a: seen.append(a)))

    def sync(ctx):
        m.cfg, m.until = cfg, D.paused_until()
        m.view = D.View(cfg, D.local_now(cfg), paused=m.until is not None)
        seen.append(m.view.moment[1])
    monkeypatch.setattr(m, "_sync", sync)

    async def go():
        t = asyncio.create_task(m._follow(ctx))
        await asyncio.sleep(0.2)
        lists.write(D.PAUSE, [f'{{"until": {time.time() + 1.5}}}'])
        await asyncio.sleep(3.2)
        t.cancel()
    asyncio.run(go())
    assert seen == [False, True, False]              # start of the daemon, pause, end by itself; nothing in between


# ---------- expressions and lists that let through ----------
def test_block_by_expression_in_one_group():
    cfg = config(records=[{"id": "r", "name": "cassino.lan", "value": "192.168.50.7"}], policies=[
        {"id": "default", "name": "Todos", "blocked_patterns": ["cassino", r"(^|[.-])bets?\d*[.-]"], "allowed_domains": ["cassino.gov.br"]},
        {"id": "balcao", "name": "B", "clients": ["192.168.50.0/28"], "blocked_patterns": ["^www\\.google\\."], "safe_search": True},
        {"id": "ti", "name": "TI", "clients": ["192.168.50.9"], "filtering": False, "blocked_patterns": ["cassino"]}])
    view, _ = build(cfg)
    c = "192.168.50.200"
    for name, why in {"www.cassino-legal.com": "pattern", "CASSINO.com.": "pattern", "bet365.com": "pattern", "bet.br": "pattern", "alphabet.com": "",
                      "x.cassino.gov.br": "allowed", "cassino.lan": "record", "example.org": ""}.items():
        assert view.verdict(name, c)[1] == why, name
    assert view.verdict("cassino.com", "192.168.50.9") == ("allowed", "", "ti")          # exempt
    assert view.verdict("cassino.com", "192.168.50.5") == ("allowed", "", "balcao")      # another group
    assert view.verdict("www.google.com", "192.168.50.5")[1] == "safe_search"
    text = D.module.render(cfg, "a")[0].content
    assert 'module-config: "python validator iterator"' in text and "python-script: " in text
    assert "python" not in D.module.render(config(), "a")[0].content
    paused = D.View(cfg, datetime(2026, 12, 23, 10, 0), paused=True)
    assert D.compile_patterns(cfg, paused) == "" and paused.verdict("cassino.com", c)[0] == "allowed"


def test_unbound_answers_like_the_verdict(tmp_path, monkeypatch):
    """unbound_filter with stand-ins for what unbound gives it."""
    from argos import unbound_filter as F
    cfg = config(block_mode="zero", policies=[
        {"id": "default", "name": "Todos", "blocked_patterns": ["cassino"], "allowed_domains": ["ok.cassino.com"]},
        {"id": "ti", "name": "TI", "clients": ["192.168.50.9"]}])
    (tmp_path / "patterns.json").write_text(D.compile_patterns(cfg, build(cfg)[0]))
    for n, v in dict(MODULE_EVENT_NEW=0, MODULE_EVENT_PASS=1, MODULE_EVENT_MODDONE=2, MODULE_WAIT_MODULE="wait", MODULE_FINISHED="done", MODULE_ERROR="error",
                     RCODE_NOERROR=0, RCODE_NXDOMAIN=3, RR_TYPE_A=1, RR_TYPE_AAAA=28, RR_CLASS_IN=1, PKT_QR=1, PKT_RA=2).items():
        setattr(F, n, v)
    F.DNSMessage = lambda *a: SimpleNamespace(answer=[], set_return_msg=lambda q: setattr(q, "sent", a))
    F.group.cache_clear(), F.blockers.cache_clear()
    assert F.FILE == str(D.PATTERNS)
    monkeypatch.setattr(F, "FILE", str(tmp_path / "patterns.json"))
    F.init_standard(0, None)

    def ask(name, client, kind=1):
        reply = SimpleNamespace(query_reply=SimpleNamespace(addr=client)) if client else None
        q = SimpleNamespace(qinfo=SimpleNamespace(qname_str=name + ".", qtype=kind), mesh_info=SimpleNamespace(reply_list=reply), ext_state={}, no_cache_store=0,
                            return_rcode=None, sent=None)
        F.operate(0, 0, q, None)
        return q.ext_state[0], q.no_cache_store, bool(q.sent)
    assert ask(F.PROBE, None) == ("done", 1, True)
    assert ask("www.Cassino.com", "192.168.50.200") == ("done", 1, True)
    assert ask("www.cassino.com", "192.168.50.200", 15) == ("done", 1, True)             # a message even without an address, or it is SERVFAIL
    assert ask("www.cassino.com", "192.168.50.9") == ("wait", 1, False)                  # let through, and never cached for the others
    assert ask("www.cassino.com", None) == ("wait", 1, False)                            # unbound's own question
    assert ask("a.ok.cassino.com", "192.168.50.200") == ("wait", 0, False)
    assert ask("example.org", "192.168.50.200") == ("wait", 0, False)
    (tmp_path / "patterns.json").write_text("{")
    F.log_err = lambda *a: None
    F.blockers.cache_clear()
    F.init_standard(0, None)
    assert ask(F.PROBE, None) == ("wait", 0, False)                                      # and the panel hears of it
    assert ask("cassino.com", "192.168.50.200") == ("wait", 0, False)                    # damaged file: DNS goes on


@pytest.mark.parametrize("bad", ["", "(", "a b", ".*", "a*", "gov", "(?=x)y", "x" * 201, "ação"])
def test_expressions_that_are_refused(bad):
    with pytest.raises(ValueError):
        config(policies=[{"id": "default", "name": "T", "blocked_patterns": [bad]}])


def test_list_that_lets_through():
    allow = {"id": "ok", "name": "Ok", "url": "https://x.example/ok", "allows": True}
    put("ads", "banco.com", "ads.com", "loja.com")
    put("ok", "banco.com", "cdn.ads.com", "jogo.com", "loja.com", "site.com")
    cfg = config(blocklists=[BL[0], allow], danger_domains=["loja.com"], policies=[
        {"id": "default", "name": "Todos", "blocklists": ["ads", "ok"], "blocked_domains": ["jogo.com", "ads.site.com"], "blocked_patterns": ["banco"]},
        {"id": "x", "name": "X", "clients": ["192.168.50.9"], "blocklists": ["ads"]}])
    view, conf = build(cfg)
    ask, c = unbound(conf, view.records), "192.168.50.200"
    for name, status in {"www.banco.com": "allowed", "cdn.ads.com": "allowed", "ads.com": "blocked", "jogo.com": "blocked", "ads.site.com": "blocked",
                         "loja.com": "blocked"}.items():
        assert view.verdict(name, c)[0] == status, name
        assert (ask(name, c) == "always_nxdomain") == (status == "blocked"), name
    assert view.verdict("banco.com", "192.168.50.9")[0] == "blocked"
    with pytest.raises(ValueError):
        config(blocklists=[{**allow, "beats_allowed": True}])
    text = ["@@||a.com^", "||b.com^", "c.com", "0.0.0.0 d.com", "# x", "com.br"]
    assert lists.parse(text, allows=True)[0] == ["a.com", "b.com", "c.com", "d.com"]


def test_lists_too_big_for_the_memory_stay_out_and_the_panel_says_so(monkeypatch):
    put("ads", "tracker.com"); put("bad", "evil.com"); put("huge", "huge.com")
    held = {"ads": 70_000, "bad": 150_000, "huge": 1_000_000}
    lists.write(lists.DIR / "state.json", [json.dumps({i: {"entries": n} for i, n in held.items()})])
    huge = {"id": "huge", "name": "Enorme", "url": "https://x.example/h"}
    cfg = config(blocklists=[huge, *BL], policies=[{"id": "default", "name": "Todos", "blocklists": ["huge", "ads", "bad"]}])
    m = D.DnsModule()
    for mb, kept in (4000, {"tracker.com", "evil.com", "huge.com"}), (967, {"tracker.com", "evil.com"}), (460, set()):
        monkeypatch.setattr(lists, "memory_mb", lambda: mb)
        m.cfg, m.view = cfg, D.View(cfg, datetime(2026, 12, 23, 10, 0))
        assert set(D.compile_filters(cfg, m.view)[1]) == kept
        said = [w for w in m.status()["warnings"] if "não cabem na memória" in w]
        assert bool(said) == (mb < 4000) and all("Enorme" in w for w in said)
    monkeypatch.setattr(lists, "memory_mb", lambda: 1973)                # intrusion detection takes its share
    assert lists.fitting(["mid"], [], False)[2] > 700_000 and lists.fitting(["mid"], [], True)[2] < 400_000
