"""Services: files, units, dynamic DNS against a provider made here, notices, NRPE checks, UPS, certificate, backup.
Nothing leaves this machine: every host name resolves to 127.0.0.1 and systemd is a recorder. All names are made up."""
import asyncio
import base64
import http.server
import json
import os
import re
import smtplib
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from argos import checks, ddns, notify  # noqa: E402
from argos.model import Config  # noqa: E402
from argos.modules import services as sv  # noqa: E402

ALL = ("haproxy", "mdns", "snmp", "acme", "lldp", "ups", "nrpe", "node_exporter")
TOKEN = "senha-inventada-42"
WINCO = dict(id="casa", provider="dyndns2", hostname="fw.example.org", server="ddns.example.net", token=TOKEN)


def config(packages=(), services=None, **over):
    return Config(**{**dict(
        interfaces=[dict(id="lan", device="eth2", role="lan", mode="static", addresses={"a": ["10.0.0.2/24"], "b": ["10.0.0.3/24"]}),
                    dict(id="opt", device="eth3.20", role="opt", vlan_parent="eth3", vlan_id=20),
                    dict(id="w0", device="eth0", role="wan", mode="dhcp"),
                    dict(id="w1", device="eth1", role="wan", mode="pppoe", pppoe_user="u", pppoe_password="p")],
        gateways=[dict(id="g0", interface="w0", address="dhcp", monitor="1.1.1.1"),
                  dict(id="g1", interface="w1", address="dhcp", monitor="1.0.0.1", tier=2)],
        packages=list(packages), services=services or {}), **over})


class Store:
    def __init__(self):
        self.seen, self.subs = [], []

    def event(self, level, source, message, data=None):
        item = {"ts": time.time(), "level": level, "source": source, "message": message}
        self.seen.append((level, source, message))
        for s in list(self.subs):
            s("event", item)

    def subscribe(self, callback):
        self.subs.append(callback)
        return lambda: self.subs.remove(callback)

    def totals(self, hours):
        return {"dns": 10, "blocked": 3, "drops": 7}

    def top(self, kind, hours, limit):
        return [{"key": "ruim.example", "count": 3}]

    def events(self, status=None, limit=100, since=0):
        return [{"ts": t} for t in (time.time() - 10, time.time() - 90000) if t >= since]


@pytest.fixture
def box(monkeypatch, tmp_path):
    """The module with its paths in tmp_path, a recorder instead of the system, and a clock that can be moved."""
    calls, states, answers = [], {u: "inactive" for u in sv.UNITS}, {}

    def run(*args, timeout=40):
        args = [str(a) for a in args]
        calls.append(args)
        out, code = "", 0
        if args[:2] == ["systemctl", "is-active"]:
            out = "\n".join(states[u] for u in args[2:])
        elif args[0] == "systemctl":
            for u in args[2:]:
                if u in states:
                    states[u] = "inactive" if args[1] == "stop" else "active"
        elif args[0] in answers:
            out, code = answers[args[0]]
        return SimpleNamespace(stdout=out, stderr="", returncode=code)

    def put(path, data, mode):
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        Path(path).write_bytes(data)
    for name in "CHECKS", "SHARED", "BACKUPS", "ACME", "PENDING", "ETC", "OWN":
        monkeypatch.setattr(sv, name, tmp_path / name.lower())
    (tmp_path / "etc").mkdir()
    monkeypatch.setattr(sv, "ready", lambda package: True)
    monkeypatch.setattr(sv, "run", run)
    monkeypatch.setattr(sv, "put", put)
    monkeypatch.setattr(sv, "index", lambda device: 7)
    monkeypatch.setattr(sv, "addresses", lambda device: {"eth0": ["8.8.8.10"], "ppp_w1": ["8.8.4.20"]}.get(device, []))
    monkeypatch.setattr(sv.Services, "_newer", staticmethod(lambda: None))
    m = sv.Services()
    b = SimpleNamespace(m=m, calls=calls, states=states, answers=answers, cfg=config(), store=Store(), tmp=tmp_path)
    m.ctx = SimpleNamespace(node="a", get_config=lambda: b.cfg, store=b.store, state={"ha_role": "standalone", "gateways": {
        "g0": dict(up=True, active=True, latency_ms=9.4, loss_pct=0.0), "g1": dict(up=True, active=False, latency_ms=None, loss_pct=100.0)}})
    b.acted = lambda: [c[1:] for c in calls if c[0] == "systemctl" and c[1] != "is-active"]
    return b


def files(cfg, node="a"):
    return {Path(f.path).name: f for f in sv.Services().render(cfg, node)}


# ---------- files ----------
def test_only_the_clock_without_packages(box):
    got = files(config(services=dict(nrpe_clients=["10.9.0.5"], exporter_clients=["10.9.0.5"])))
    assert set(got) == {"chrony.conf"}
    assert got["chrony.conf"].path == "/etc/argos/rendered/chrony.conf"          # the path AppArmor allows
    assert "\nallow\n" in got["chrony.conf"].content and "\nport" not in got["chrony.conf"].content


def test_clock_is_set_even_when_nobody_is_served(box):
    text = files(config(services=dict(ntp_server=False)))["chrony.conf"].content
    assert "server a.st1.ntp.br iburst" in text and text.endswith("port 0\n") and "allow" not in text
    assert "argos-chrony.service" in sv.plan(config(services=dict(ntp_server=False)))
    with pytest.raises(ValueError, match="servidor de hora"):
        files(config(services=dict(ntp_upstreams=[])))


def test_packages_not_installed_do_nothing(box, monkeypatch):
    monkeypatch.setattr(sv, "ready", lambda package: False)
    cfg = config(ALL, dict(nrpe_clients=["10.9.0.5"], snmp_community="c", snmp_clients=["10.9.0.5"], lldp_interfaces=["lan"]))
    assert list(sv.plan(cfg)) == ["argos-chrony.service"] and set(files(cfg)) == {"chrony.conf"}


def test_nothing_runs_without_authorized_clients(box):
    assert list(sv.plan(config(("nrpe", "node_exporter", "snmp", "mdns", "lldp", "haproxy")))) == ["argos-chrony.service"]


def test_nrpe_file(box):
    f = files(config(("nrpe",), dict(nrpe_clients=["10.9.0.5", "10.8.0.0/24"])))["nrpe.cfg"]
    assert (f.mode, f.owner) == (0o640, "root:nagios")
    lines = f.content.splitlines()
    assert "server_port=5666" in lines and "allowed_hosts=10.9.0.5,10.8.0.0/24" in lines and "dont_blame_nrpe=0" in lines
    assert "$ARG" not in f.content
    names = set(re.findall(r"command\[(\w[\w.-]*)\]", f.content))
    assert names >= {f"check_{n}" for n in "load root var swap ram uptime version temperature zombie_procs total_procs users "
                     "ip_externo ha_role ha_sync dns update interface_status_eth0 wan_connection_eth0 wan_ip_eth0 "
                     "wan_connection_eth1 lan_ip_eth2 interface_status_eth2".split()}
    assert "check_wan_ip_eth2" not in names and "check_lan_ip_eth0" not in names
    ours = re.findall(r"checks\.py (\w+)", f.content)
    assert all(callable(getattr(checks, "check_" + n)) for n in ours)
    with pytest.raises(ValueError, match="Nagios"):
        files(config(("nrpe",), dict(nrpe_clients=[f"10.9.{n}.0/24" for n in range(200)])))


def test_other_files(box):
    got = files(config(ALL, dict(snmp_community="leitura", snmp_clients=["10.9.0.5", "2001:db8::/64"], mdns_interfaces=["lan", "opt"],
                                 lldp_interfaces=["lan", "opt"], ups_driver="nutdrv_qx")))
    snmp = got["snmpd.conf"]
    assert snmp.mode == 0o600 and "rocommunity leitura 10.9.0.5 -V argos" in snmp.content
    assert "rocommunity6 leitura 2001:db8::/64 -V argos" in snmp.content and "rwcommunity" not in snmp.content
    assert "allow-interfaces=eth2,eth3.20\n" in got["avahi.conf"].content
    assert got["argos.conf"].content == "configure system interface pattern eth2,eth3\nconfigure lldp status rx-only\n"
    assert "driver = nutdrv_qx" in got["ups.conf"].content and got["upsd.conf"].content == "LISTEN 127.0.0.1 3493\n"


def balancer(**over):
    return dict(id="site", interface="w1", port=443, mode="https", hosts=["www.example.org", "*.example.net"],
                servers=[dict(address="10.0.0.20", port=8443), dict(address="2001:db8::20", port=443)], **over)


def test_haproxy_file(box):
    text = files(config(("haproxy",), dict(load_balancers=[balancer()])))["haproxy.cfg"].content
    assert "bind 0.0.0.0:443 interface ppp_w1" in text                # never on every interface
    assert "accept if { req.ssl_sni -i www.example.org }" in text and "accept if { req.ssl_sni -m end -i .example.net }" in text
    assert text.index("content reject") > text.rindex("content accept")
    assert "server s1 10.0.0.20:8443" in text and "server s2 [2001:db8::20]:443" in text
    with pytest.raises(ValueError, match="nomes"):
        files(config(("haproxy",), dict(load_balancers=[{**balancer(), "hosts": []}])))


def test_bad_names_are_refused(box):
    for bad, word in ((dict(ddns=[{**WINCO, "server": None}]), "servidor"), (dict(ddns=[{**WINCO, "hostname": "*.example.org"}]), "curinga"),
                      (dict(acme_domain="*.example.org"), "curinga")):
        with pytest.raises(ValueError, match=word):
            files(config(("acme",), bad))


def test_every_unit_is_ours_and_has_a_file():
    here = Path(__file__).resolve().parent.parent / "packaging" / "units"
    for u in sv.UNITS:
        assert (here / re.sub(r"@[^.]+", "@", u)).exists(), u


# ---------- units ----------
def test_units_follow_the_configuration(box):
    m, cfg = box.m, config(("nrpe", "node_exporter"), dict(nrpe_clients=["10.9.0.5"], exporter_clients=["10.9.0.5"]))
    m.apply(cfg, "a", [str(sv.CHRONY), str(sv.NRPE)])
    assert box.acted() == [["start", f"argos-{u}.service"] for u in ("chrony", "nrpe", "node-exporter")]
    box.calls.clear()
    m.apply(cfg, "a", [])
    assert box.acted() == []                                          # nothing changed, nothing touched
    m.apply(cfg, "a", [str(sv.NRPE)])
    assert box.acted() == [["restart", "argos-nrpe.service"]]
    box.calls.clear()
    m.apply(config(), "a", [str(sv.NRPE)])
    assert box.acted() == [["stop", "argos-nrpe.service", "argos-node-exporter.service"]]
    m.unload()
    assert box.states["argos-chrony.service"] == "inactive"


def test_missing_ups_does_not_refuse_the_configuration(box):
    box.m.apply(config(("ups",)), "a", [])
    assert ["start", "--no-block", "argos-ups-driver@usbhid-ups.service"] in box.acted()


def test_service_that_keeps_restarting_is_a_warning(box):
    box.m.cfg = box.cfg = config(("ups",))
    said = "O serviço argos-upsd falhou"
    for state, warned in (("active", False), ("activating", False), ("activating", True), ("failed", True), ("active", False)):
        box.states["argos-upsd.service"] = box.states["argos-ups-driver@usbhid-ups.service"] = state
        box.m._watch()
        warnings = box.m.status()["warnings"]
        assert (said in warnings) == warned and not any("driver" in w for w in warnings)


def test_balancer_waits_for_its_interface_and_follows_it(box, monkeypatch):
    cfg = box.cfg = config(("haproxy",), dict(load_balancers=[balancer()]))
    monkeypatch.setattr(sv, "index", lambda device: None)
    box.m.apply(cfg, "a", [str(sv.HAPROXY)])
    assert box.states["argos-haproxy.service"] == "inactive"
    assert "O balanceador aguarda a interface ppp_w1" in box.m.status()["warnings"]
    monkeypatch.setattr(sv, "index", lambda device: 9)
    box.m._watch()
    assert box.states["argos-haproxy.service"] == "active" and not box.m.missing
    box.calls.clear()
    box.m._watch()
    assert box.acted() == []
    monkeypatch.setattr(sv, "index", lambda device: 10)               # a new PPPoE session
    box.m._watch()
    assert box.acted() == [["reload-or-restart", "argos-haproxy.service"]]


# ---------- a provider of our own ----------
@pytest.fixture(scope="module")
def cert(tmp_path_factory):
    d = tmp_path_factory.mktemp("tls")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "2",
                    "-subj", "/CN=teste", "-addext", "subjectAltName=DNS:*.example.net,DNS:api.cloudflare.com,DNS:www.duckdns.org,"
                    "DNS:dynupdate.no-ip.com,DNS:api.telegram.org,IP:1.1.1.1", "-keyout", d / "key", "-out", d / "crt"],
                   check=True, capture_output=True)
    return d


@pytest.fixture
def provider(cert, monkeypatch):
    seen, script = [], {"reply": (200, "good 8.8.8.10")}

    class Handler(http.server.BaseHTTPRequestHandler):
        def answer(self):
            body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
            seen.append(SimpleNamespace(method=self.command, path=self.path, headers=dict(self.headers), body=body))
            reply = script["reply"]
            code, text = reply(seen[-1]) if callable(reply) else reply
            self.send_response(code)
            self.end_headers()
            self.wfile.write(text.encode())
        do_GET = do_POST = do_PATCH = answer

        def log_message(self, *args):
            pass
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(cert / "crt", cert / "key")
    server.socket = tls.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
    monkeypatch.setattr(ddns, "PORT", server.server_port)
    monkeypatch.setattr(ddns, "tls", lambda: ssl.create_default_context(cafile=cert / "crt"))
    monkeypatch.setattr(ddns.socket, "getaddrinfo", lambda host, port, *a: [(2, 1, 6, "", ("127.0.0.1", port))])
    real, devices = ddns.fetch, []

    def fetch(*args, device=None, **kw):                              # binding to eth0 needs root: only note it
        args, device = (args[:5], args[5]) if len(args) > 5 else (args, device)
        devices.append(device)
        return real(*args, **kw)
    monkeypatch.setattr(ddns, "fetch", fetch)
    yield SimpleNamespace(seen=seen, script=script, devices=devices)
    server.shutdown()
    server.server_close()


def entry(**over):
    return config(services=dict(ddns=[{**WINCO, **over}])).services.ddns[0]


def test_dyndns2_request(provider):
    ddns.update(entry(), "8.8.8.10")
    r = provider.seen[0]
    assert (r.method, r.path) == ("GET", "/nic/update?hostname=fw.example.org&myip=8.8.8.10")
    # The provider of the notary offices uses the name itself as the user.
    assert base64.b64decode(r.headers["Authorization"].split()[1]).decode() == f"fw.example.org:{TOKEN}"
    ddns.update(entry(username="conta"), "8.8.8.10")
    assert base64.b64decode(provider.seen[1].headers["Authorization"].split()[1]).decode() == f"conta:{TOKEN}"
    assert r.headers["User-Agent"].startswith("ARGOS-Firewall/")


@pytest.mark.parametrize("reply,error", [
    ((200, "good 8.8.8.10"), None), ((200, "nochg 8.8.8.10"), None), ((200, "badauth"), ddns.Refused), ((401, "<html>"), ddns.Refused),
    ((200, "nohost"), ddns.Refused), ((200, "abuse"), ddns.Refused), ((500, "911"), OSError), ((200, "dnserr"), OSError),
    ((200, ""), OSError), ((200, "<html>good</html>"), OSError)])
def test_dyndns2_answers(provider, reply, error):
    provider.script["reply"] = reply
    if not error:
        return ddns.update(entry(provider="noip", server=None), "8.8.8.10")
    with pytest.raises(error) as e:
        ddns.update(entry(), "8.8.8.10")
    assert TOKEN not in str(e.value)


def test_certificate_of_the_provider_is_checked(provider, monkeypatch):
    monkeypatch.setattr(ddns, "tls", ssl.create_default_context)
    with pytest.raises(ssl.SSLError):
        ddns.update(entry(), "8.8.8.10")
    assert not provider.seen                                          # the password never left


def test_duckdns(provider):
    d = entry(provider="duckdns", hostname="cartorio.duckdns.org", server=None)
    provider.script["reply"] = (200, "OK")
    ddns.update(d, "8.8.8.10")
    assert provider.seen[0].path == f"/update?domains=cartorio&token={TOKEN}&ip=8.8.8.10"
    provider.script["reply"] = (200, "KO")
    with pytest.raises(ddns.Refused):
        ddns.update(d, "8.8.8.10")


def test_cloudflare(provider):
    d = entry(provider="cloudflare", hostname="fw.sub.example.org", server=None)
    records = [dict(id="r1", name="fw.sub.example.org", type="A", content="8.8.4.4")]

    def reply(r):
        assert r.headers["Authorization"] == f"Bearer {TOKEN}"
        if r.path.startswith("/client/v4/zones?"):
            return 200, json.dumps({"success": True, "result": [{"id": "z1"}] if r.path.endswith("name=example.org") else []})
        if r.method == "PATCH":
            records[0].update(json.loads(r.body))
        return 200, json.dumps({"success": True, "result": records})
    provider.script["reply"] = reply
    ddns.update(d, "8.8.8.10")
    assert provider.seen[-1].path == "/client/v4/zones/z1/dns_records/r1" and records[0]["content"] == "8.8.8.10"
    n = len(provider.seen)
    ddns.update(d, "8.8.8.10")
    assert all(r.method == "GET" for r in provider.seen[n:])          # already right: nothing written
    records.clear()
    with pytest.raises(ddns.Refused, match="registro A"):
        ddns.update(d, "8.8.8.10")
    provider.script["reply"] = (403, "{}")
    with pytest.raises(ddns.Refused, match="token"):
        ddns.update(d, "8.8.8.10")


def test_external_address(provider):
    provider.script["reply"] = (200, "fl=1\nip=8.8.4.4\nts=1\n")
    assert ddns.seen_address() == "8.8.4.4"
    for bad in "1.2.3.4\\evil", "192.168.1.7", "100.64.3.9":
        provider.script["reply"] = (200, f"ip={bad}")
        with pytest.raises(OSError):
            ddns.seen_address()


# ---------- when to update ----------
@pytest.fixture
def clock(monkeypatch):
    c = SimpleNamespace(t=1_800_000_000.0)
    monkeypatch.setattr(sv.time, "time", lambda: c.t)
    monkeypatch.setattr(sv.time, "monotonic", lambda: c.t)
    return c


def test_ddns_updates_once_and_after_a_change_of_link(box, provider, clock):
    box.cfg = config(services=dict(ddns=[WINCO]))
    box.m._ddns()
    assert len(provider.seen) == 1 and provider.devices == ["eth0"]
    for _ in range(50):
        clock.t += 5
        box.m._ddns()
    assert len(provider.seen) == 1
    box.m.ctx.state["gateways"]["g0"].update(up=False, active=False)
    box.m.ctx.state["gateways"]["g1"].update(up=True, active=True)
    box.m._ddns()
    assert provider.seen[-1].path.endswith("myip=8.8.4.20") and provider.devices[-1] == "ppp_w1" and len(provider.seen) == 2
    clock.t += sv.DDNS_REFRESH_S + 1                                  # a free name must not expire
    box.m._ddns()
    assert len(provider.seen) == 3
    assert TOKEN not in json.dumps([box.store.seen, box.m.status()]) and TOKEN not in sv.SHARED.read_text()


def test_ddns_after_a_failover(box, provider, clock):
    """The other node updated the name: this one says nothing as a reserve and repeats it when it takes over."""
    box.cfg = config(services=dict(ddns=[WINCO]))
    box.m.ctx.state["ha_role"] = "backup"
    who = ["dyndns2", "fw.example.org", "ddns.example.net"]
    sv.put(sv.SHARED, json.dumps({"report": "2026-01-01", "ddns": {"casa": {"who": who, "address": "8.8.8.10", "at": clock.t - 3600}}}).encode(), 0)
    box.m._ddns()
    assert not provider.seen
    box.m.ctx.state["ha_role"] = "master"
    box.m._ddns()
    box.m._ddns()
    assert len(provider.seen) == 1 and sv.read(sv.SHARED)["report"] == "2026-01-01"
    for role in "backup", "master", "backup", "master":               # roles going back and forth are not a flood
        box.m.ctx.state["ha_role"] = role
        clock.t += 5
        box.m._ddns()
    assert len(provider.seen) == 1


def test_ddns_fixed_link_and_virtual_address(box, provider, clock):
    box.cfg = config(services=dict(ddns=[{**WINCO, "gateway": "g1"}]))
    box.m._ddns()
    assert provider.devices == ["ppp_w1"]
    box.m.ctx.state["gateways"]["g1"]["up"] = False
    clock.t += 9999999
    box.m._ddns()
    assert len(provider.seen) == 1                                    # its link is down: the other one is not used
    ha = dict(enabled=True, secret="x" * 32, nodes={n: dict(name=n, sync_address=f"172.31.0.{k}") for k, n in ((1, "a"), (2, "b"))},
              virtual_ips=[dict(id="v", interface="w0", address="8.8.8.99/24", vrid=5)])
    box.cfg = config(services=dict(ddns=[WINCO]), ha=ha)
    box.m._ddns()
    assert provider.seen[-1].path.endswith("myip=8.8.8.99")


def test_ddns_behind_nat_asks_for_the_external_address(box, provider, clock, monkeypatch):
    monkeypatch.setattr(sv, "addresses", lambda device: ["100.64.3.9"])
    provider.script["reply"] = lambda r: (200, "ip=8.8.4.77\n") if "trace" in r.path else (200, "good")
    box.cfg = config(services=dict(ddns=[WINCO]))
    for _ in range(20):
        clock.t += 5
        box.m._ddns()
    assert [r.path.partition("?")[0] for r in provider.seen] == ["/cdn-cgi/trace", "/nic/update"]
    assert "myip=8.8.4.77" in provider.seen[1].path


def test_ddns_failures_wait(box, provider, clock):
    box.m.cfg = box.cfg = config(services=dict(ddns=[WINCO]))
    provider.script["reply"] = (500, "911")
    for _ in range(3600 // 5):
        box.m._ddns()
        clock.t += 5
    assert 5 <= len(provider.seen) <= 7                               # 0, 1, 3, 7, 15, 31 minutes
    assert len([e for e in box.store.seen if "não atualizado" in e[2]]) == 1
    assert any("DDNS fw.example.org" in w for w in box.m.status()["warnings"])
    provider.seen.clear()
    provider.script["reply"] = (200, "badauth")
    clock.t += 3600
    for _ in range(3600 // 5):
        box.m._ddns()
        clock.t += 5
    assert len(provider.seen) == 1
    provider.script["reply"] = (200, "good")
    box.cfg = config(services=dict(ddns=[{**WINCO, "token": "outra-senha"}]))     # corrected: at once
    box.m._ddns()
    assert len(provider.seen) == 2 and box.m.status()["ddns"][0]["error"] is None


def test_ddns_does_not_flood_when_the_result_cannot_be_saved(box, provider, clock, monkeypatch):
    def full(*a):
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(sv, "put", full)
    box.cfg = config(services=dict(ddns=[WINCO]))
    with pytest.raises(OSError):
        box.m._ddns()
    for _ in range(6):
        clock.t += 5
        box.m._ddns()
    assert len(provider.seen) == 1


# ---------- notices ----------
MAIL = dict(smtp_host="mail.example.net", mail_from="fw@example.org", mail_to=["ti@example.org"], smtp_user="fw", smtp_password=TOKEN)
CHAT = dict(telegram_token="123:abc", telegram_chat="-100")


@pytest.fixture
def notifier(box, clock):
    n = box.m.notifier = notify.Notifier(box.m.ctx)
    yield n
    n.stop()


def test_telegram_gathers_and_keeps_what_was_not_delivered(box, provider, clock, notifier):
    box.cfg = config(services=dict(notifications=CHAT), system=dict(site_name="Ofício de Teste"))
    box.store.event("info", "wan", "nada demais")
    notifier.tick()
    clock.t += 60
    notifier.tick()
    assert not provider.seen                                          # below the level
    provider.script["reply"] = (502, "")
    box.store.event("critical", "wan", "Link 1 caiu")
    box.store.event("warn", "dns", "outra coisa")
    clock.t += notify.GATHER_S
    notifier.tick()
    assert len(provider.seen) == 1 and provider.seen[0].path == "/bot123:abc/sendMessage"
    said = json.loads(provider.seen[0].body)
    assert said["chat_id"] == "-100" and said["text"].startswith("ARGOS Ofício de Teste (argos-a): Link 1 caiu (e mais 1)")
    notifier.tick()
    assert len(provider.seen) == 1
    provider.script["reply"] = (200, "{}")
    for _ in range(100):                                              # delivered once, and its own failure is not a notice
        clock.t += 5
        notifier.tick()
    assert len(provider.seen) == 2 and provider.seen[1].body == provider.seen[0].body
    assert notifier.error is None and "123:abc" not in str(box.store.seen)


def test_notices_do_not_grow_without_end(box, clock, notifier):
    box.cfg = config(services=dict(notifications=CHAT))
    for n in range(500):
        box.store.event("error", "x", str(n))
    assert len(notifier.waiting) == notify.MAX_WAITING and notifier.lost == 300


class Smtp:
    log, tls, fail = [], True, None

    def __init__(self, host, port, timeout, context=None):
        Smtp.log.append(("open", host, port, type(self).__name__))

    __enter__ = lambda self: self
    __exit__ = lambda self, *a: None
    ehlo = lambda self: None
    has_extn = lambda self, name: Smtp.tls

    def starttls(self, context):
        assert context.verify_mode == ssl.CERT_REQUIRED
        Smtp.log.append(("tls",))

    def login(self, user, password):
        if Smtp.fail:
            raise Smtp.fail
        Smtp.log.append(("login", user, password))

    def send_message(self, m):
        Smtp.log.append(("mail", m["To"], m["Subject"], m.get_content()))


def test_mail(box, monkeypatch):
    monkeypatch.setattr(smtplib, "SMTP", Smtp)
    monkeypatch.setattr(smtplib, "SMTP_SSL", type("Ssl", (Smtp,), {}))
    n = config(services=dict(notifications=MAIL)).services.notifications
    monkeypatch.setattr(Smtp, "log", [])
    notify.send_mail(n, "Assunto", "Olá")
    assert [x[0] for x in Smtp.log] == ["open", "tls", "login", "mail"]
    monkeypatch.setattr(Smtp, "tls", False)
    monkeypatch.setattr(Smtp, "log", [])
    with pytest.raises(OSError, match="senha não foi enviada"):
        notify.send_mail(n, "Assunto", "Olá")
    assert [x[0] for x in Smtp.log] == ["open"]
    monkeypatch.setattr(Smtp, "tls", True)
    monkeypatch.setattr(Smtp, "fail", smtplib.SMTPAuthenticationError(535, TOKEN.encode()))
    with pytest.raises(OSError) as e:
        notify.send_mail(n, "Assunto", "Olá")
    assert str(e.value) == "e-mail: usuário ou senha recusados"
    monkeypatch.setattr(Smtp, "log", [])
    monkeypatch.setattr(Smtp, "fail", None)
    notify.send_mail(n.copy(update={"smtp_port": 465}), "Assunto", "Olá")
    assert Smtp.log[0][3] == "Ssl" and ("tls",) not in Smtp.log


def test_daily_report_once_and_only_by_the_active_node(box, monkeypatch):
    said = []
    box.m.notifier = SimpleNamespace(say=lambda *a: said.append(a), error=None)
    box.cfg = config(services=dict(notifications=dict(CHAT, daily_report=True)))

    class Day(sv.datetime):
        hour_now = 6

        @classmethod
        def now(cls, tz):
            return cls(2026, 1, 31, cls.hour_now, tzinfo=tz)
    monkeypatch.setattr(sv, "datetime", Day)
    box.m._daily()
    assert not said                                                   # too early
    Day.hour_now = 7
    box.m.ctx.state["ha_role"] = "backup"
    box.m._daily()
    assert not said
    box.m.ctx.state["ha_role"] = "master"
    box.m._daily()
    box.m._daily()
    assert len(said) == 1 and sv.read(sv.SHARED) == {"report": "2026-01-31"}
    assert "bloqueadas: 3" in said[0][1] and "g1: no ar" in said[0][1] and "ruim.example: 3" in said[0][1]
    assert "1 críticos" in said[0][1]                                 # the event of yesterday does not count


# ---------- NRPE checks ----------
def fresh(**over):
    dev = dict(up=True, addresses=["8.8.8.10"], gateway=dict(up=True, latency_ms=9.4, loss_pct=0.0))
    return {**dict(at=time.monotonic(), version="1.2.3", update=None, role="master", peer=dict(reachable=True, in_sync=True),
                   devices={"eth0": dev, "eth2": dict(up=False, addresses=[], gateway=None)}, external="8.8.8.10"), **over}


def test_checks(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(checks, "STATE", tmp_path / "checks.json")

    def ask(*args, **over):
        checks.STATE.write_text(json.dumps(fresh(**over)))
        return checks.main(args), capsys.readouterr().out.strip()
    assert ask("wan_connection", "eth0") == (0, "OK: link no ar, perda 0%, latência 9 ms | perda=0% latencia=9ms")
    down = dict(eth0=dict(up=True, addresses=[], gateway=dict(up=False, latency_ms=None, loss_pct=100.0)))
    assert ask("wan_connection", "eth0", devices=down)[0] == 2 and ask("wan_ip", "eth0", devices=down)[0] == 2
    assert ask("interface_status", "eth2")[0] == 2 and ask("wan_ip", "eth0") == (0, "OK: 8.8.8.10")
    assert ask("ha_role")[0] == 0 and ask("ha_role", role="fault")[0] == 2 and ask("ha_role", role=None)[0] == 2
    assert ask("ha_sync")[0] == 0 and ask("ha_sync", peer=dict(reachable=True, in_sync=False))[0] == 1
    assert ask("ha_sync", peer=dict(reachable=False, in_sync=False))[0] == 2 and ask("ha_sync", peer=None)[0] == 2
    assert ask("ha_sync", role="standalone", peer=None)[0] == 0
    assert ask("update")[0] == 0 and ask("update", update="1.3.0")[0] == 1 and ask("version") == (0, "OK: ARGOS 1.2.3")
    assert ask("ip_externo", external=None)[0] == 3 and ask("ram")[0] in (0, 1, 2) and ask("uptime")[0] in (0, 1)
    assert ask("interface_status", "eth9")[0] == 3 and ask("nada")[0] == 3
    assert ask("version", at=time.monotonic() - 1000) == (2, "CRÍTICO: o serviço do ARGOS está parado")
    checks.STATE.unlink()
    assert checks.main(["version"]) == 2


def test_check_dns(monkeypatch):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        monkeypatch.setattr(checks, "DNS", s.getsockname())

        def serve(rcode, answers):
            data, who = s.recvfrom(512)
            s.sendto(data[:2] + struct.pack(">HHHHH", 0x8180 | rcode, 1, answers, 0, 0) + data[12:], who)
        for rcode, answers, code in ((0, 1, 0), (2, 0, 2), (0, 0, 2)):
            t = threading.Thread(target=serve, args=(rcode, answers))
            t.start()
            assert checks.check_dns(None)[0] == code
            t.join()


def test_checks_run_as_a_program_without_a_locale():
    r = subprocess.run([sys.executable, "-I", checks.__file__, "ram"], capture_output=True, env={"LC_ALL": "C"})
    assert r.returncode in (0, 1, 2) and "memória" in r.stdout.decode()


def test_the_daemon_writes_what_the_checks_read(box, monkeypatch, capsys):
    box.cfg = config(("nrpe",), dict(nrpe_clients=["10.9.0.5"]))
    box.m.apply(box.cfg, "a", [])
    monkeypatch.setattr(sv, "SYS", box.tmp)
    (box.tmp / "eth0").mkdir()
    (box.tmp / "eth0" / "carrier").write_text("1\n")
    box.m._watch()
    monkeypatch.setattr(checks, "STATE", sv.CHECKS)
    for args, code in ((["wan_connection", "eth0"], 0), (["wan_ip", "eth0"], 0), (["ip_externo"], 0), (["ha_role"], 0), (["ha_sync"], 0),
                       (["interface_status", "eth2"], 2), (["wan_connection", "eth1"], 0), (["update"], 0)):
        assert checks.main(args) == code, capsys.readouterr().out


# ---------- UPS ----------
def test_ups_turns_off_only_with_two_low_readings_on_battery(box, monkeypatch):
    monkeypatch.setattr(sv.time, "sleep", lambda s: None)
    box.m.cfg = box.cfg = config(("ups",), dict(ups_shutdown_pct=30))

    def read(status, charge):
        box.answers["upsc"] = (f"battery.charge: {charge}\nups.status: {status}\n", 0) if status else ("", 1)
        box.m._watch_ups()
    off = ["poweroff"]
    for status, charge in (("OL", 10), ("OL", 10), ("OL CHRG", 10), ("OB DISCHRG", 90), ("OB", 30), ("OL", 30), ("OB", 29)):
        read(status, charge)
    assert off not in box.acted()
    read("OB", 28)
    assert box.acted() == [off]
    read("OB", 27)
    assert box.acted() == [off]                                       # once
    levels = [e[0] for e in box.store.seen]
    assert levels.count("critical") == 1 and ("info", "nobreak", "A energia voltou.") in box.store.seen
    read(None, 0)
    assert box.store.seen[-1][0] == "critical" and "O nobreak não responde" in box.m.status()["warnings"]


def test_last_notice_leaves_before_the_shutdown(box, provider, clock, notifier, monkeypatch):
    box.m.cfg = box.cfg = config(("ups",), dict(notifications=CHAT))
    box.answers["upsc"] = ("battery.charge: 5\nups.status: OB LB\n", 0)

    def sleep(s):
        clock.t += s
        notifier.tick()
    monkeypatch.setattr(sv.time, "sleep", sleep)
    box.m._watch_ups()
    clock.t += notify.GATHER_S
    notifier.tick()                                                   # "faltou energia" has just left
    box.m._watch_ups()
    assert ["poweroff"] in box.acted() and len(provider.seen) == 2 and "vai desligar" in json.loads(provider.seen[1].body)["text"]


def test_remote_ups(box):
    box.cfg = config(("ups",), dict(ups_host="nut.example.org"))
    box.answers["upsc"] = ("rack\n", 0)
    box.m._watch_ups()
    assert box.calls[-1] == ["upsc", "rack@nut.example.org"] and "argos-upsd.service" not in sv.plan(box.cfg)


# ---------- certificate ----------
def test_certificate(box, cert, clock):
    box.cfg = config(("acme",), dict(acme_domain="fw.example.org", acme_email="ti@example.org"))
    live = sv.ACME / "live" / "argos"
    live.mkdir(parents=True)
    (live / "fullchain.pem").write_bytes((cert / "crt").read_bytes())
    (live / "privkey.pem").write_bytes((cert / "key").read_bytes())
    for f in "tls.crt", "tls.key":
        (sv.ETC / f).write_bytes(b"old")
    asked = lambda: len([c for c in box.calls if c[0] == "certbot"])
    box.m.ctx.state["ha_role"] = "backup"
    box.m._certificate()
    assert not asked()
    box.m.ctx.state["ha_role"] = "master"
    box.answers["certbot"] = ("  Detail: 8.8.8.10: Connection refused\n", 1)
    box.m._certificate()
    box.m._certificate()
    assert asked() == 1 and "Connection refused" in box.m.acme_error
    box.answers["certbot"] = ("", 0)
    clock.t += sv.ACME_RETRY_S
    sv.PENDING.write_text("{}")
    box.m._certificate()
    assert (sv.ETC / "tls.crt").read_bytes() == b"old"                # somebody is confirming a change
    sv.PENDING.unlink()
    clock.t += 121
    box.m._certificate()
    assert (sv.ETC / "tls.key").read_bytes() == (cert / "key").read_bytes()
    assert box.acted() == [["restart", "--no-block", "argos.service"]] and box.m.acme_error is None
    clock.t += sv.ACME_CHECK_S
    box.m._certificate()
    assert len(box.acted()) == 1                                      # the same certificate: no restart


def test_own_certificate(box, cert, tmp_path):
    crt, key = (cert / "crt").read_text(), (cert / "key").read_text()
    subprocess.run(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", tmp_path / "other"], check=True, capture_output=True)
    for bad in dict(panel_certificate=crt), dict(panel_key=key), dict(panel_certificate="x", panel_key=key), dict(panel_certificate=key, panel_key=key), \
            dict(panel_certificate=crt, panel_key=(tmp_path / "other").read_text()):
        with pytest.raises(ValueError):
            config((), bad)
    box.m.cfg = box.cfg = config(("acme",), dict(acme_domain="fw.example.org", panel_certificate="Bag Attributes\r\n" + crt.replace("\n", "\r\n"), panel_key=key))
    for f in "tls.crt", "tls.key":
        (sv.ETC / f).write_bytes(b"old")
    box.m.ctx.state["ha_role"] = "backup"                             # both firewalls use it
    box.m._certificate()
    assert (sv.ETC / "tls.crt").read_text() == crt and (sv.ETC / "tls.key").read_text() == key
    box.m._certificate()
    assert box.acted() == [["restart", "--no-block", "argos.service"]] and not any(c[0] == "certbot" for c in box.calls)
    assert any("vence em" in w for w in box.m.status()["warnings"])    # the test's certificate lasts two days
    box.cfg = config()
    box.m._certificate()
    box.m._certificate()
    assert not (sv.ETC / "tls.crt").exists() and len(box.acted()) == 2  # the daemon makes its own when it starts


# ---------- backup ----------
def test_daily_backup(box, monkeypatch):
    sealed = []
    monkeypatch.setitem(sys.modules, "argos.auth", SimpleNamespace(
        seal=lambda doc, phrase: sealed.append((doc, phrase)) or "cifrado", unseal=lambda text, phrase: sealed[-1][0]))
    box.m.cfg = box.cfg = config()
    box.m._daily()
    assert not sealed and any("cópia diária" in w for w in box.m.status()["warnings"])
    (sv.ETC / "config.json").write_text(json.dumps({"revision": 12, "config": {"schema_version": 1}}))
    sv.BACKUPS.mkdir()
    for d in range(1, 6):
        (sv.BACKUPS / f"argos-r9{d}-2025-01-0{d}.argos").write_text("x")
    (sv.BACKUPS / "leia.txt").write_text("not ours")
    box.m.cfg = box.cfg = config(services=dict(auto_backup_passphrase="frase bem comprida", auto_backup_keep=3))
    box.m._daily()
    box.m._daily()
    assert len(sealed) == 1 and sealed[0][0]["revision"] == 12 and sealed[0][1] == "frase bem comprida"
    names = [b["name"] for b in box.m.backups()]
    assert len(names) == 3 and names[0].startswith("argos-r12-") and names[2] == "argos-r94-2025-01-04.argos"
    assert (sv.BACKUPS / "leia.txt").exists() and not box.m.status()["warnings"]


# ---------- API ----------
def test_api(box, provider, monkeypatch):
    from fastapi import FastAPI, HTTPException
    from fastapi.testclient import TestClient
    who = {"admin": False}

    def require_admin():
        if not who["admin"]:
            raise HTTPException(403)
    monkeypatch.setitem(sys.modules, "argos.auth", SimpleNamespace(require_admin=require_admin))
    app = FastAPI()

    @app.middleware("http")
    async def session(request, call_next):
        request.scope["argos_user"] = ("ana", "admin")
        return await call_next(request)
    app.include_router(box.m.router(None, box.m.ctx), prefix="/api/services")
    web = TestClient(app)
    box.m.cfg = box.cfg = config(services=dict(ddns=[WINCO], notifications=CHAT))
    assert web.post("/api/services/ddns/casa/update").json() == {"ok": True}
    assert web.post("/api/services/ddns/casa/update").status_code == 200 and len(provider.seen) == 2      # asked, so it is sent again
    assert web.post("/api/services/ddns/outra/update").status_code == 404
    status = web.get("/api/services/status")
    assert status.json()["ddns"][0]["address"] == "8.8.8.10" and TOKEN not in status.text and "123:abc" not in status.text
    provider.script["reply"] = (200, "badauth")
    answer = web.post("/api/services/ddns/casa/update")
    assert answer.status_code == 502 and "senha recusados" in answer.text and TOKEN not in answer.text
    box.m.ctx.state["ha_role"] = "backup"
    assert web.post("/api/services/ddns/casa/update").status_code == 409
    assert web.post("/api/services/notifications/test").status_code == 503
    box.m.notifier = notify.Notifier(box.m.ctx)
    provider.script["reply"] = (401, "{}")
    answer = web.post("/api/services/notifications/test")
    assert answer.status_code == 502 and "token recusado" in answer.text and "123:abc" not in answer.text
    sv.BACKUPS.mkdir()
    (sv.BACKUPS / "argos-r3-2026-01-31.argos").write_text("cifrado")
    assert web.get("/api/services/backups").json()[0]["name"] == "argos-r3-2026-01-31.argos"
    assert web.get("/api/services/backups/argos-r3-2026-01-31.argos").status_code == 403
    who["admin"] = True
    assert web.get("/api/services/backups/argos-r3-2026-01-31.argos").text == "cifrado"
    assert ("info", "audit", "ana baixou a cópia argos-r3-2026-01-31.argos") in box.store.seen
    assert ("info", "audit", "ana pediu a atualização do DDNS fw.example.org") in box.store.seen
    assert web.get("/api/services/backups/..%2Fshared").status_code == 404
    assert web.get("/api/services/neighbors").json() == {}


# ---------- the whole ----------
def test_run_starts_and_ends_cleanly(box):
    async def go():
        task = asyncio.create_task(box.m.run(box.m.ctx))
        await asyncio.sleep(0.3)
        assert len(box.store.subs) == 1
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
    asyncio.run(go())
    assert not box.store.subs and box.m.notifier


def test_real_programs_accept_the_files(box, tmp_path):
    """Only where they are installed: in the lab, not on a development machine."""
    tools = {"haproxy": lambda p: ["haproxy", "-c", "-f", p], "chronyd": lambda p: ["chronyd", "-p", "-f", p]}
    got = files(config(("haproxy",), dict(load_balancers=[balancer()])))
    ran = 0
    for tool, name in (("haproxy", "haproxy.cfg"), ("chronyd", "chrony.conf")):
        if any(os.access(f"{d}/{tool}", os.X_OK) for d in ("/usr/sbin", "/usr/bin")):
            path = tmp_path / name
            path.write_text(got[name].content)
            r = subprocess.run(tools[tool](path), capture_output=True, text=True, env={"PATH": "/usr/sbin:/usr/bin"})
            assert r.returncode == 0, r.stderr
            ran += 1
    if not ran:
        pytest.skip("haproxy and chronyd are not installed here")


def test_status_before_the_start_has_everything_the_screens_read():
    assert set(type(sv.module)().status()) == {"units", "clock", "ddns", "balancers", "ups", "warnings"}


# ---------- Zabbix and NetFlow ----------
def test_zabbix_and_netflow_files(box):
    cfg = config(("zabbix", "netflow"), dict(zabbix_clients=["10.9.0.5", "10.9.1.0/24"], netflow_collector="10.9.0.6:2055", netflow_interface="lan"))
    got = {f.path.rsplit("/", 1)[1]: f.content for f in box.m.render(cfg, "a")}
    assert "Server=10.9.0.5,10.9.1.0/24\n" in got["zabbix.conf"] and "ServerActive" not in got["zabbix.conf"] and "DenyKey=system.run[*]" in got["zabbix.conf"]
    assert "UserParameter=argos.ha_role," in got["zabbix.conf"]
    assert got["netflow.env"] == f"DEVICE={cfg.iface('lan').l3_device}\nCOLLECTOR=10.9.0.6:2055\n"
    assert {"argos-zabbix.service", "argos-softflowd.service"} <= set(sv.plan(cfg))
    for bad in "10.9.0.6", "10.9.0.6:0", "10.9.0.6:1-2", "x y:1", "10.9.0.6:1\nX=1":
        with pytest.raises(ValueError):
            config(("netflow",), dict(netflow_collector=bad))
