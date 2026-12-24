import json

import pytest

from argos.model import Config, Limits
from argos.modules import qos
from argos.modules.qos import Plan, Qos, plan


def config(**over):
    base = {
        "packages": ["qos"],
        "interfaces": [
            {"id": "lan", "device": "eth2", "role": "lan"},
            {"id": "guests", "device": "eth2.20", "role": "opt"},
            {"id": "sync", "device": "eth3", "role": "sync"},
            {"id": "w0", "device": "eth0", "role": "wan", "mode": "pppoe", "pppoe_user": "u"},
            {"id": "w1", "device": "eth1", "role": "wan"},
        ],
        "qos": {
            "links": [{"interface": "w0", "download_kbit": 100000, "upload_kbit": 50000},
                      {"interface": "w1", "download_kbit": 20000, "upload_kbit": 10000}],
            "classes": [{"id": "voice", "priority": 1, "min_pct": 20},
                        {"id": "off", "enabled": False, "min_pct": 90},
                        {"id": "bulk", "priority": 7, "min_pct": 5, "max_pct": 50}],
        },
    }
    return Config(**{**base, **over})


def device(id_, down=None, up=None, **over):
    return {"id": id_, "name": id_, "addresses": [f"10.0.0.{id_[1:]}"], "limits": {"download_kbit": down, "upload_kbit": up}, **over}


def test_without_the_package_nothing_is_done():
    assert plan(config(packages=[]), {1: Limits(download_kbit=100)}) == Plan({}, {}, "")


def test_each_link_is_shaped_both_ways_on_the_device_that_carries_ip():
    p = plan(config(), {})
    assert set(p.trees) == {"ppp_w0", "argosd1", "eth1", "argosd2"}      # no ceilings: the inside is left alone
    assert set(p.hooks) == {"ppp_w0", "eth1"} and "cpmark 0xf00000" in p.hooks["eth1"]
    assert "redirect dev argosd2" in p.hooks["eth1"]
    assert "rate 50000kbit" in p.trees["ppp_w0"].head and "rate 100000kbit" in p.trees["argosd1"].head
    assert "dual-srchost nat" in p.trees["eth1"].head and "dual-dsthost nat" in p.trees["argosd2"].head


def test_classes_keep_their_number_and_their_mark():
    head = plan(config(), {}).trees["eth1"].head
    assert "classid 2:11 htb rate 2000kbit ceil 10000kbit" in head and "prio 1" in head
    assert "handle 0x100000/0xf00000 fw classid 2:11" in head
    assert "2:12" not in head                                           # disabled, but it still holds number 2
    assert "classid 2:13 htb rate 500kbit ceil 5000kbit" in head and "handle 0x300000/0xf00000 fw classid 2:13" in head
    assert "htb default 10" in head and "classid 2:10 htb rate 7500kbit" in head


@pytest.mark.parametrize("default, minor", [("voice", "11"), ("off", "10")])
def test_default_class(default, minor):
    c = config()
    c.qos.default_class = default
    head = plan(c, {}).trees["eth1"].head
    assert f"htb default {minor}\n" in head and ("classid 2:10 " in head) == (minor == "10")


def test_ceiling_per_device_holds_across_links_and_inside_networks():
    c = config(devices={"known": [device("d1", enabled=False), device("d2", 5000, 1000), device("d3", 7000)]})
    p = plan(c, qos._limits_now(c))
    assert p.trees["argosup"].leaves == {0x1002: 1000}
    assert p.trees["eth2"].leaves == p.trees["eth2.20"].leaves == {0x1002: 5000, 0x1003: 7000}
    assert all("argosup" in p.hooks[d] for d in ("eth2", "eth2.20")) and "argosup" not in p.hooks["eth1"]
    assert "eth3" not in p.trees and "eth3" not in p.hooks and p.table == ""


def test_upload_goes_by_every_mac_and_address_of_the_device():
    c = config(devices={"known": [device("d1", 5000), device("d2", up=100, macs=["AA:00:00:00:00:01", "aa:00:00:00:00:02"],
                                                             addresses=["10.0.0.9", "fd00::9"])]},
               qos={"limits": [{"id": "l", "clients": ["10.0.0.9"], "download_kbit": 64, "upload_kbit": 64}]})
    filters = [f.split("parent 1: ")[1] for f in plan(c, qos._limits_now(c)).trees["argosup"].filters.splitlines()]
    assert filters == ["protocol all prio 1 flower src_mac aa:00:00:00:00:01 classid 1:1002",
                       "protocol all prio 1 flower src_mac aa:00:00:00:00:02 classid 1:1002",
                       "protocol ip prio 2 flower src_ip 10.0.0.9 classid 1:1002",
                       "protocol ipv6 prio 3 flower src_ip fd00::9 classid 1:1002",
                       "protocol ip prio 4 flower src_ip 10.0.0.9 classid 1:3000"]


def test_device_ceilings_work_without_link_speeds():
    p = plan(config(qos={}), {1: Limits(upload_kbit=100)})
    assert set(p.trees) == {"argosup"} and set(p.hooks) == {"eth2", "eth2.20"}


def test_address_limits():
    c = config(qos={"limits": [
        {"id": "all", "clients": ["10.0.0.0/30", "fd00::1"], "download_kbit": 1000, "upload_kbit": 500},
        {"id": "one", "clients": ["10.0.0.2"], "download_kbit": 9000, "upload_kbit": 900},
        {"id": "off", "enabled": False, "clients": ["10.9.0.0/24"], "download_kbit": 64, "upload_kbit": 64}]})
    p = plan(c, {4: Limits(download_kbit=2000)})
    assert len(p.trees["argosup"].leaves) == 5
    ceilings = {}
    for item in p.table.split("elements = {")[1].split("}")[0].split(","):
        address, classid = item.split(" : ")
        ceilings[address.strip()] = p.trees["eth2"].leaves[int(classid.strip()[2:], 16)]
    assert ceilings == {"10.0.0.0": 1000, "10.0.0.1": 1000, "10.0.0.2": 9000, "10.0.0.3": 1000}     # the smallest network wins
    # A device with its own ceiling keeps it, only in the direction that has one.
    assert [line.strip() for line in p.table.splitlines() if "accept" in line and "hook" not in line] == \
        ['iifname { "ppp_w0", "eth1" } meta priority { 1:1004 } accept']
    assert "ip6 daddr map @ceiling6" in p.table


def test_too_many_addresses_and_repeated_link_are_explained():
    many = [{"id": f"l{n}", "clients": [f"10.0.{n * 4}.0/22"], "download_kbit": 64, "upload_kbit": 64} for n in range(5)]
    with pytest.raises(ValueError, match="4096"):
        qos.module.render(config(qos={"limits": many}), "a")
    twice = [{"interface": "w1", "download_kbit": 64, "upload_kbit": 64}] * 2
    with pytest.raises(ValueError, match="duas vezes"):
        qos.module.render(config(qos={"links": twice}), "a")


def test_numbers_never_meet():
    assert qos.DEVICES + 5000 < qos.ADDRESSES and qos.ADDRESSES + qos.MAX_ADDRESSES < 0xffff


class Kernel:
    """Records the commands; the devices exist, and tc says nothing was left behind."""
    def __init__(self, monkeypatch, *devices):
        self.devices, self.calls, self.fail = {d: n for n, d in enumerate(devices, 1)}, [], ""
        monkeypatch.setattr(qos, "_run", self.run)
        monkeypatch.setattr(qos, "_present", lambda: dict(self.devices))

    def run(self, *args, text=None, check=True):
        self.calls.append(" ".join(args) + ("\n" + text if text else ""))
        if check and self.fail and self.fail in self.calls[-1]:
            raise RuntimeError("recusado")
        if args[:3] == ("ip", "link", "add"):
            self.devices[args[3]] = max(self.devices.values()) + 1
        if args[:3] == ("ip", "link", "del"):
            del self.devices[args[3]]
        return "[]" if "-j" in args else ""

    def take(self):
        out, self.calls = "\n".join(self.calls), []
        return out


def limited(down, **over):
    return config(devices={"known": [device("d1", down, 1000), device("d2", 3000, 3000)]}, **over)


def test_only_what_changed_is_touched(monkeypatch):
    k, q = Kernel(monkeypatch, "eth0", "eth1", "eth2", "eth2.20", "ppp_w0"), Qos()
    q.apply(limited(5000), "a", [])
    first = k.take()
    assert first.index("dev argosup parent 1: classid 1:1001") < first.index("dev eth1 clsact\n")       # queues, then filters
    q.apply(limited(5000), "a", [])
    assert k.take() == ""
    q.apply(limited(8000), "a", [])
    text = k.take()
    assert text.count("class change") == 2 and "qdisc" not in text and "1:1002" not in text
    q.unload()
    text = k.take()
    assert text.index("qdisc del dev eth1 clsact") < text.index("ip link del argosup")                 # filters first
    assert q.trees == {} and q.hooks == {} and "argosup" not in k.devices


def test_a_link_that_comes_back_is_loaded_again(monkeypatch):
    k, q = Kernel(monkeypatch, "eth1", "eth2", "eth2.20"), Qos()
    q.apply(limited(5000), "a", [])
    assert q.status()["links"] == [{"interface": "w0", "loaded": False}, {"interface": "w1", "loaded": True}]
    assert "w0" in q.status()["warnings"][0]
    k.take()
    k.devices["ppp_w0"] = 90
    q.tick()
    assert "dev ppp_w0 root handle 2:" in k.take() and q.status()["warnings"] == []
    k.devices["ppp_w0"] = 91
    q.tick()
    assert "dev ppp_w0 clsact\nfilter" in k.take()


def test_a_class_is_removed_after_its_filters(monkeypatch):
    k, q = Kernel(monkeypatch, "eth1", "eth2", "eth2.20", "ppp_w0"), Qos()
    q.apply(limited(5000), "a", [])
    k.take()
    q.apply(config(devices={"known": [device("d1", 5000, 1000)]}), "a", [])
    text = k.take()
    assert text.index("filter del dev argosup") < text.index("class del dev argosup classid 1:1002") < text.index("filter add dev argosup")


def test_after_a_failure_everything_is_loaded_again(monkeypatch):
    k, q = Kernel(monkeypatch, "eth1", "eth2", "eth2.20"), Qos()
    q.apply(limited(5000), "a", [])
    k.fail = "class change dev eth2 "
    with pytest.raises(RuntimeError):
        q.apply(limited(8000), "a", [])
    k.fail = ""
    k.take()
    q.apply(limited(5000), "a", [])
    assert "qdisc replace dev eth2 root handle 1:" in k.take()


def test_limits_without_the_package_warn(monkeypatch):
    Kernel(monkeypatch, "eth1")
    q = Qos()
    q.apply(limited(5000, packages=[]), "a", [])
    assert "pacote" in q.status()["warnings"][0]
