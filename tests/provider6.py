"""A provider for tests: router announcements and a DHCPv6 server that delegates one prefix.

  provider6.py DEV CONF     CONF is JSON {"prefix": "x::/56" | null, "wan": "y::/64", "address": "z" | null, "life": seconds},
                            address: plus one byte of the client's identity, for whoever asks, and announced as "managed";
                            read again for every packet. What it does is printed. Needs root and argos on the path.
"""
import ipaddress
import json
import socket
import struct
import subprocess
import sys
import time

from argos import ipv6

IA_NA, IAADDR = 3, 5


def answer(packet, conf):
    """Reply to one client message, or None."""
    kind, opts = packet[0], ipv6.options(packet[4:])
    if kind not in (ipv6.SOLICIT, ipv6.REQUEST, ipv6.RENEW, ipv6.REBIND):
        return None
    ids, life, t = dict(opts), conf.get("life", 600), conf.get("life", 600) // 2
    out = bytes([ipv6.ADVERTISE if kind == ipv6.SOLICIT else ipv6.REPLY]) + packet[1:4]
    out += ipv6.option(ipv6.CLIENT_ID, ids[ipv6.CLIENT_ID]) + ipv6.option(ipv6.SERVER_ID, b"\0\3\0\1server")
    times = struct.pack("!II", t, t * 3 // 2)
    head = ids.get(ipv6.IA_PD, b"")[:4] + times
    if not ids.get(ipv6.IA_PD):
        pass
    elif conf.get("prefix"):
        net = ipaddress.ip_network(conf["prefix"])
        out += ipv6.option(ipv6.IA_PD, head + ipv6.option(
            ipv6.IAPREFIX, struct.pack("!IIB", life, life * 2, net.prefixlen) + net.network_address.packed))
    else:
        out += ipv6.option(ipv6.IA_PD, head + ipv6.option(ipv6.STATUS, b"\0\6no prefix"))
    if conf.get("address") and IA_NA in ids:
        out += ipv6.option(IA_NA, ids[IA_NA][:4] + times + ipv6.option(
            IAADDR, (ipaddress.IPv6Address(conf["address"]) + ids[ipv6.CLIENT_ID][-1]).packed + struct.pack("!II", life, life * 2)))
    return out


def main(dev, path):
    import select
    from argos.modules.network import ra_packet
    index = socket.if_nametoindex(dev)
    ra = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6)
    ra.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, dev.encode())
    ra.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 255)
    s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, dev.encode())
    s.bind(("::", 547))
    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_JOIN_GROUP, socket.inet_pton(socket.AF_INET6, "ff02::1:2") + struct.pack("@I", index))
    while True:
        conf = json.load(open(path))
        if select.select([s], [], [], 2)[0]:
            packet, peer = s.recvfrom(4096)
            out = answer(packet, conf)
            print(f"{time.time():.1f} type={packet[0]} client={dict(ipv6.options(packet[4:]))[ipv6.CLIENT_ID].hex()} "
                  f"from={peer[0].split('%')[0]} pd={ipv6.IA_PD in dict(ipv6.options(packet[4:]))} prefix={conf.get('prefix')}", flush=True)
            if out:
                s.sendto(out, peer)
                if packet[0] != ipv6.SOLICIT and ipv6.IA_PD in dict(ipv6.options(packet[4:])) and conf.get("prefix"):   # the prefix is routed to whoever holds the lease
                    subprocess.run(["ip", "-6", "route", "replace", conf["prefix"], "via", peer[0].split("%")[0], "dev", dev], check=True)
        else:
            try:
                out = ra_packet([(ipaddress.ip_network(conf["wan"]), 600, 1200)], None, 60)
                out = out[:5] + bytes([0x80 if conf.get("address") else 0]) + out[6:]
                ra.sendto(out, ("ff02::1", 0, 0, index))
            except OSError:                  # cable out
                pass


if __name__ == "__main__":
    main(*sys.argv[1:])
