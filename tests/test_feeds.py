"""Address lists. What the kernel does with them is proven by lab/test_feeds.sh."""
import http.server
import subprocess
import threading
import time
import types

import pytest

from argos.model import Config
from argos.modules import feeds

NRO = """2|nro|20261223|5|19821213|20261223|+0000
nro|*|asn|*|1|summary
nro|*|ipv4|*|{v4}|summary
nro|*|ipv6|*|2|summary
arin|US|asn|1|1|20010920|assigned|x|e-stats
arin|US|ipv4|8.8.8.0|256|20250818|assigned|x|e-stats
lacnic|BR|ipv4|200.160.0.0|768|20250818|allocated|x|e-stats
lacnic|BR|ipv4|200.160.3.0|256|20250818|assigned|x|e-stats
lacnic|BR|ipv4|200.7.0.0|256|20250818|reserved|x|e-stats
lacnic|BR|ipv6|2001:1280::|32|20071219|assigned|x|e-stats
iana|ZZ|ipv6|::|8|19960801|reserved|ietf|iana
"""


READY = "add element inet argos ready_geo { ipv4, ipv6 }\n"


def cfg(*aliases):
    return Config.parse_obj({"firewall": {"aliases": list(aliases)}})


def country(*codes, id="geo", **k):
    return {"id": id, "kind": "country", "values": list(codes), **k}


def url(*urls, id="lista", **k):
    return {"id": id, "kind": "url", "values": list(urls), **k}


@pytest.fixture
def web():
    """A list server whose answer each test sets."""
    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            s = self.server
            s.asked.append(self.headers.get("If-None-Match"))
            same = s.etag and self.headers.get("If-None-Match") == s.etag
            self.send_response(304 if same else s.code)
            if s.etag:
                self.send_header("ETag", s.etag)
            self.send_header("Content-Length", str(0 if same else len(s.body) + s.missing))
            self.end_headers()
            if not same:
                self.wfile.write(s.body)

        def log_message(self, *a):
            pass
    s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    s.asked, s.etag, s.code, s.body, s.missing = [], "", 200, b"198.51.100.1\n", 0
    s.url = f"http://127.0.0.1:{s.server_port}/l.txt"
    threading.Thread(target=s.serve_forever, args=(0.01,), daemon=True).start()
    yield s
    s.shutdown()
    s.server_close()


@pytest.fixture
def m(tmp_path, monkeypatch, web):
    monkeypatch.setattr(feeds, "DIR", tmp_path / "var")
    monkeypatch.setattr(feeds, "OUT", tmp_path / "out")
    monkeypatch.setattr(feeds, "SHARED", tmp_path / "shared")
    monkeypatch.setattr(feeds, "COUNTRY_URL", web.url)
    mod = feeds.FeedsModule()
    mod.live, mod.calls, mod.refuse, mod.code = False, [], "", 0

    def nft(*args, text=""):
        if args[0] == "-t":
            return subprocess.CompletedProcess(args, 0 if mod.live else 1, "", "")
        mod.calls.append((args, text))
        return subprocess.CompletedProcess(args, mod.code or (1 if mod.refuse else 0), "", mod.refuse)
    monkeypatch.setattr(feeds, "nft", nft)
    return mod


def out(id):
    p = feeds.OUT / f"{id}.nft"
    return p.read_text() if p.exists() else None


def later(monkeypatch, seconds):
    now = time.time()
    monkeypatch.setattr(feeds.time, "time", lambda: now + seconds)


# ---------- parsers ----------
def test_countries_keep_only_assigned_public_space():
    got = list(feeds.parse_countries(NRO.format(v4=4).splitlines(True)))
    assert [x.split()[0] for x in got] == ["US", "BR", "BR", "BR"]
    assert got[1] == f"BR 4 {200 << 24 | 160 << 16} {(200 << 24 | 160 << 16) + 767}\n"      # not a power of two


@pytest.mark.parametrize("text", [NRO.format(v4=5), "", "<html>erro</html>", NRO.format(v4=4).replace("|768|", "|x|"),
                                  NRO.format(v4=4).replace("|32|", "|200|")])
def test_countries_refuse_a_cut_or_broken_file(text):
    with pytest.raises(ValueError, match="arquivo de países"):
        list(feeds.parse_countries(text.splitlines(True)))


def test_list_formats():
    lines = ["# comment", "", "198.51.100.7", "203.0.113.0/24 ; SBL1", "192.0.2.9,malware,2026", "198.51.100.20-198.51.100.30",
             "2001:db8::/48", "198.51.100.9/255.255.255.0", "example.com", "1.2.3.4-2001:db8::1", "9.9.9.9-9.9.9.1"]
    assert len(list(feeds.parse_list(lines))) == 6


def test_list_never_takes_local_or_huge_networks():
    bad = ["0.0.0.0/0", "::/0", "10.0.0.0/8", "192.168.1.1", "172.0.0.0/8", "100.64.0.0/10", "127.0.0.1", "169.254.1.1",
           "224.0.0.1", "255.255.255.255", "2.0.0.0/7", "1.0.0.0-9.255.255.255", "2000::/3", "fe80::1", "fc00::/7", "::1"]
    for line in bad:
        with pytest.raises(ValueError, match="nenhum endereço"):
            list(feeds.parse_list([line]))


def test_list_text_never_reaches_the_ruleset():
    evil = ["198.51.100.1 } ; flush ruleset", "fe80::1%x}\nflush ruleset", "2001:db8::1%};flush", "198.51.100.2;}"]
    got = list(feeds.parse_list(evil))
    assert all(set(x) <= set("-0123456789 \n") for x in got)


def test_list_limit(monkeypatch):
    monkeypatch.setattr(feeds, "MAX_ENTRIES", 3)
    with pytest.raises(ValueError, match="limite"):
        list(feeds.parse_list([f"198.51.100.{i}" for i in range(4)]))


# ---------- from the source to the set ----------
def test_country_end_to_end_and_change_without_internet(m, web):
    web.body = NRO.format(v4=4).encode()
    c = cfg(country("BR"))
    assert m.refresh(c) == []
    m.apply(c, "a", [])
    assert out("geo") == ("add element inet argos alias_geo { 200.160.0.0-200.160.3.255 }\n"
                          "add element inet argos alias6_geo { 2001:1280::-2001:1280:ffff:ffff:ffff:ffff:ffff:ffff }\n" + READY)
    web.shutdown()
    m.apply(cfg(country("US")), "a", [])
    assert out("geo") == "add element inet argos alias_geo { 8.8.8.0-8.8.8.255 }\n" + READY        # no line for the empty family
    m.apply(c, "a", [])                              # rollback
    assert "200.160.0.0" in out("geo")


def test_live_set_changes_in_one_transaction_and_only_when_needed(m, web):
    c = cfg(url(web.url))
    m.refresh(c)
    m.apply(c, "a", [])
    assert [args for args, _ in m.calls] == [("-c", "-f", "-")]     # no table yet: the firewall loads the file later
    assert "inet argos " not in m.calls[0][1]        # validated away from the live table
    m.live = True
    m.apply(c, "a", [])
    assert len(m.calls) == 1
    web.body = b"198.51.100.2\n"
    feeds.cache(next(iter(feeds.sources(c.firewall.aliases[0])))).unlink()
    m.refresh(c)
    m.apply(c, "a", [])
    assert m.calls[1][0] == ("-c", "-f", "-")
    assert m.calls[2] == (("-f", "-"), "flush set inet argos alias_lista\nflush set inet argos alias6_lista\nflush set inet argos ready_lista\n"
                                       "add element inet argos alias_lista { 198.51.100.2 }\n"
                                       "add element inet argos ready_lista { ipv4, ipv6 }\n")


def test_ready_only_when_every_source_has_a_copy(m, web):
    """"All but this list" must not count while part of the list is unknown."""
    c = cfg(url(web.url, "http://127.0.0.1:9/x"))
    m.refresh(c)
    m.apply(c, "a", [])
    assert "198.51.100.1" in out("lista") and "ready_" not in out("lista")
    c = cfg(url(web.url))
    m.apply(c, "a", [])
    assert "ready_lista" in out("lista")


def test_file_is_in_place_before_the_live_swap(m, web, monkeypatch):
    """A firewall reload in between loads the file, so it must already hold the new content."""
    seen = []
    monkeypatch.setattr(feeds, "swap", lambda i, text: seen.append(out(i) == text))
    c = cfg(url(web.url))
    m.refresh(c)
    m.apply(c, "a", [])
    assert seen == [True]


@pytest.mark.parametrize("fault", [{"code": 500}, {"body": b""}, {"body": b"<html>login</html>"}, {"missing": 50}])
def test_failed_download_keeps_the_last_good_copy(m, web, monkeypatch, fault):
    c = cfg(url(web.url, description="Minha lista"))
    m.refresh(c)
    m.apply(c, "a", [])
    good = out("lista")
    for k, v in fault.items():
        setattr(web, k, v)
    later(monkeypatch, 25 * 3600)
    [(name, why)] = m.refresh(c)
    m.apply(c, "a", [])
    assert name == "Minha lista" and web.url not in why
    assert out("lista") == good
    assert "Vale a última cópia boa" in m.status()["warnings"][0]
    asked = len(web.asked)
    assert m.refresh(c) == [] and len(web.asked) == asked       # waits before trying again


def test_no_internet_at_all(m):
    c = cfg(url("http://127.0.0.1:9/x"))
    assert m.refresh(c)[0][1] == "falha ao baixar (ConnectError)"
    m.apply(c, "a", [])
    assert out("lista") == ""
    st = m.status()
    assert st["lists"][0]["entries"] == 0 and st["lists"][0]["updated"] is None and len(st["warnings"]) == 2


def test_interval_and_etag(m, web, monkeypatch):
    web.etag = '"1"'
    c = cfg(url(web.url, update_hours=2))
    m.refresh(c)
    m.refresh(c)
    assert web.asked == [None]
    later(monkeypatch, 3 * 3600)
    assert m.refresh(c) == []
    assert web.asked == [None, '"1"']
    later(monkeypatch, -400 * 86400)                 # the clock was ahead
    m.refresh(c)
    assert len(web.asked) == 3


def test_refused_by_nft_keeps_the_file_and_fails_the_apply(m, web):
    c = cfg(url(web.url))
    m.refresh(c)
    m.apply(c, "a", [])
    good, m.refuse = out("lista"), "Error: no"
    with pytest.raises(RuntimeError, match="recusou"):
        m.apply(cfg(url(web.url, "http://127.0.0.1:9/x")), "a", [])
    assert out("lista") == good
    m.refuse = ""
    m.apply(c, "a", [])
    assert m.status()["warnings"] == []


def test_out_of_memory_says_so_and_keeps_the_file(m, web):
    c = cfg(url(web.url))
    m.refresh(c)
    m.code = -9
    with pytest.raises(RuntimeError, match="faltou memória"):
        m.apply(c, "a", [])
    assert out("lista") is None


def test_removed_disabled_and_unloaded(m, web, monkeypatch):
    c = cfg(url(web.url), url(web.url, id="dois"), {"id": "end", "kind": "address", "values": ["192.0.2.1"]})
    m.refresh(c)
    m.apply(c, "a", [])
    assert len(web.asked) == 1 and out("end") is None           # one download serves both
    m.apply(cfg(url(web.url), url(web.url, id="dois", enabled=False)), "a", [])
    assert out("lista") and out("dois") is None
    m.unload()
    m.unload()
    assert out("lista") is None
    kept = list(feeds.DIR.glob("*.txt"))
    m.refresh(cfg())
    assert list(feeds.DIR.glob("*.txt")) == kept                # still there for a rollback
    later(monkeypatch, 8 * 86400)
    m.refresh(cfg())
    assert not list(feeds.DIR.glob("*.txt"))


def test_update_now(m, web):
    c = cfg(url(web.url), url(web.url + "?2", id="dois"))
    ctx = types.SimpleNamespace(get_config=lambda: c)
    with pytest.raises(ValueError, match="não encontrada"):
        m.update("lista")                            # nothing applied yet
    m._follow(ctx)
    assert len(web.asked) == 2
    web.body = b"198.51.100.9\n"
    m.update("lista")
    assert {x["id"]: x["updating"] for x in m.status()["lists"]} == {"lista": True, "dois": False}
    assert len(web.asked) == 2                       # the call itself downloads nothing
    m._follow(ctx)
    assert len(web.asked) == 3 and "198.51.100.9" in out("lista") and "198.51.100.1 " in out("dois")
    assert not any(x["updating"] for x in m.status()["lists"])
    web.code = 500
    m.update("lista")
    m._follow(ctx)
    assert "198.51.100.9" in out("lista") and m.asked == set()


def test_run_follows_the_configuration_and_ends_on_cancel(m, web):
    import asyncio
    events, current = [], [cfg(url(web.url))]
    ctx = types.SimpleNamespace(node="a", get_config=lambda: current[0], store=types.SimpleNamespace(event=lambda *a: events.append(a)))

    async def go():
        t = asyncio.create_task(m.run(ctx))
        for _ in range(100):
            await asyncio.sleep(0.02)
            if out("lista"):
                break
        t.cancel()
        with pytest.raises(asyncio.CancelledError):
            await t
    asyncio.run(go())
    assert "198.51.100.1" in out("lista") and events == [] and m.stop.is_set()


# ---------- names ----------
def host(*values, id="nomes", **k):
    return {"id": id, "kind": "host", "values": list(values), **k}


@pytest.fixture
def dns(monkeypatch):
    """What each name answers, and who was asked."""
    answers, asked = {}, []

    def lookup(name, own):
        asked.append((name, own))
        return answers.get(name, [])
    monkeypatch.setattr(feeds, "lookup", lookup)
    return types.SimpleNamespace(answers=answers, asked=asked)


def step(m, c, node="a"):
    """One pass of the background work of a node."""
    return m._follow(types.SimpleNamespace(node=node, get_config=lambda: c), hosts=True)


def addresses():
    line = out("nomes").splitlines()[0]
    return set(line[line.index("{") + 2:-2].split(", "))


def test_names_and_addresses_in_one_group(m, dns):
    dns.answers.update({"a.example.com": ["198.51.100.1", "2001:db8::1"], "b.example.com": ["192.168.1.5"]})
    c = cfg(host("a.example.com", "b.example.com", "203.0.113.0/24", "10.0.0.9"))
    assert step(m, c) == []
    assert out("nomes") == ("add element inet argos alias_nomes { 10.0.0.9, 192.168.1.5, 198.51.100.1, 203.0.113.0-203.0.113.255 }\n"
                            "add element inet argos alias6_nomes { 2001:db8::1 }\n"
                            "add element inet argos ready_nomes { ipv4, ipv6 }\n")
    [st] = m.status()["lists"]
    assert st["entries"] == 5 and st["updated"] and not st["error"] and m.status()["warnings"] == []
    assert feeds.names_file("a").stat().st_mode & 0o777 == 0o600
    assert sorted(dns.asked) == [("a.example.com", True), ("b.example.com", True)]
    step(m, c)
    assert len(dns.asked) == 2 and len(m.calls) == 1             # nothing due, nothing loaded again


def test_name_lookup_uses_the_system_resolver_without_our_dns(m, dns):
    c = cfg(host("a.example.com"))
    c.dns.enabled = False
    step(m, c)
    assert dns.asked == [("a.example.com", False)]


def test_rotating_name_keeps_each_address_for_an_hour(m, dns, monkeypatch):
    c, t0 = cfg(host("a.example.com")), time.time()
    for minute, answer, want in ((0, "198.51.100.1", {"198.51.100.1"}), (6, "198.51.100.3", {"198.51.100.1", "198.51.100.3"}),
                                 (59, "198.51.100.5", {"198.51.100.1", "198.51.100.3", "198.51.100.5"}),
                                 (65, "198.51.100.5", {"198.51.100.3", "198.51.100.5"}), (130, "198.51.100.5", {"198.51.100.5"})):
        monkeypatch.setattr(feeds.time, "time", lambda: t0 + minute * 60)
        dns.answers["a.example.com"] = [answer]
        step(m, c)
        assert addresses() == want, minute


def test_name_that_stops_resolving_keeps_its_last_addresses(m, dns, monkeypatch):
    c, t0 = cfg(host("a.example.com", description="Sistema")), time.time()
    dns.answers["a.example.com"] = ["198.51.100.1"]
    step(m, c)
    good = out("nomes")
    dns.answers.clear()
    news = []
    for minute in 6, 8, 12, 600, 60 * 24 * 30:
        monkeypatch.setattr(feeds.time, "time", lambda: t0 + minute * 60)
        news.append(step(m, c))
        assert out("nomes") == good and "ready_nomes" in good
    assert news == [[], [], [("Sistema", "o nome a.example.com não resolve")], [], []]       # said once, and not for one lost answer
    assert "a.example.com não resolve. Vale a última cópia boa." in m.status()["warnings"][0]
    dns.answers["a.example.com"] = ["198.51.100.2"]
    monkeypatch.setattr(feeds.time, "time", lambda: t0 + 86400 * 31)
    assert step(m, c) == [] and addresses() == {"198.51.100.2"} and m.status()["warnings"] == []


def test_name_never_resolved_is_not_ready(m, dns):
    dns.answers["a.example.com"] = ["198.51.100.1"]
    c = cfg(host("a.example.com", "nada.example.com"))
    assert step(m, c) == [("nomes", "o nome nada.example.com não resolve")]
    assert "198.51.100.1" in out("nomes") and "ready_" not in out("nomes")
    assert m.status()["lists"][0]["updated"] is None
    dns.answers["nada.example.com"] = ["198.51.100.2"]
    m.update("nomes")                                # by hand: does not wait
    step(m, c)
    assert "ready_nomes" in out("nomes") and m.asked == set()


def test_both_nodes_use_what_either_one_saw(m, dns):
    c = cfg(host("a.example.com"))
    dns.answers["a.example.com"] = ["198.51.100.1"]
    step(m, c, "a")
    dns.answers["a.example.com"] = ["198.51.100.3"]  # another answer of the rotation
    step(m, c, "b")
    both = out("nomes")
    assert addresses() == {"198.51.100.1", "198.51.100.3"}
    step(m, c, "a")
    assert out("nomes") == both


def test_node_without_internet_uses_the_other_one(m, dns):
    c = cfg(host("a.example.com"))
    dns.answers["a.example.com"] = ["198.51.100.1"]
    step(feeds.FeedsModule(), c, "a")
    dns.answers.clear()
    assert step(m, c, "b") == []                     # no warning: the group is right
    assert "198.51.100.1" in out("nomes") and "ready_nomes" in out("nomes") and m.status()["warnings"] == []


def test_other_node_with_a_wrong_clock_or_a_damaged_file(m, dns):
    c = cfg(host("a.example.com"))
    dns.answers["a.example.com"] = ["198.51.100.1"]
    feeds.write(feeds.names_file("b"), ['{"a.example.com": {"seen": {"198.51.100.9": %d, "x }; flush ruleset": 1}, "tried": 0, "error": null}}'
                                        % (time.time() + 9e6)])
    step(m, c)
    assert addresses() == {"198.51.100.1", "198.51.100.9"}
    for bad in "", "[]", "{", '{"a.example.com": 1}', '{"a.example.com": {"seen": {"198.51.100.9": "x"}}}':
        feeds.write(feeds.names_file("b"), [bad])
        step(m, c)
        assert addresses() == {"198.51.100.1"}


def test_name_out_of_use_stays_for_a_rollback(m, dns, monkeypatch):
    c = cfg(host("a.example.com"))
    dns.answers["a.example.com"] = ["198.51.100.1"]
    step(m, c)
    step(m, cfg())
    assert out("nomes") is None and "a.example.com" in feeds.saved("a")
    m.apply(c, "a", [])
    assert "198.51.100.1" in out("nomes") and len(dns.asked) == 1            # without a lookup
    later(monkeypatch, 8 * 86400)
    step(m, cfg())
    assert feeds.saved("a") == {}


def test_lookup_reads_only_usable_addresses(monkeypatch):
    text = ("a.example.com.\t60\tIN\tCNAME\tb.example.com.\nb.example.com.\t60\tIN\tA\t198.51.100.1\n"
            "b.example.com.\t60\tIN\tA\t0.0.0.0\nb.example.com.\t60\tIN\tA\t127.0.0.1\nb.example.com.\t60\tIN\tAAAA\t::\n"
            "b.example.com.\t60\tIN\tAAAA\t2001:db8::1\nb.example.com.\t60\tIN\tA\t192.168.1.5\n;; no servers could be reached\n")
    calls = []
    monkeypatch.setattr(feeds.subprocess, "run", lambda cmd, **k: calls.append(cmd) or subprocess.CompletedProcess(cmd, 0, text, ""))
    assert feeds.lookup("a.example.com", True) == ["198.51.100.1", "2001:db8::1", "192.168.1.5"]
    feeds.lookup("a.example.com", False)
    assert "@127.0.0.1" in calls[0] and "@127.0.0.1" not in calls[1]

    def missing(*a, **k):
        raise FileNotFoundError
    monkeypatch.setattr(feeds.subprocess, "run", missing)
    assert feeds.lookup("a.example.com", True) == []


def test_download_keeps_a_small_window(web):
    """A full link drops packets, and names stop resolving. Linux answers the double of what was asked."""
    import socket
    from argos import lists
    with lists.fetch(web.url + "/any", {}) as r:
        line = r.extensions["network_stream"].get_extra_info("socket")
        assert line.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF) == 2 * lists.WINDOW
