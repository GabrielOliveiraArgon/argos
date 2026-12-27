"""The other side of lab/test_services.sh, standard library only.

  services_peer.py web        HTTPS on 443 as DDNS provider, Telegram and "what is my address"; requests go to /root/req.log.
                              /root/reply, when it exists, is the provider's answer
  services_peer.py site       HTTPS on 443 and HTTP on 80 as the office's server behind the balancer
  services_peer.py ntp HOST   asks the time; fails if nobody answers or the server is not synchronized
  services_peer.py zabbix HOST KEY SOURCE      asks the agent as a Zabbix server does, and prints the value
  services_peer.py mdns-ask DEVICE_ADDRESS     sends a question to the mDNS group
  services_peer.py mdns-hear DEVICE_ADDRESS    waits for that question for 20 s
"""
import http.server
import json
import socket
import ssl
import struct
import sys
import threading
import time
from pathlib import Path

GROUP = "224.0.0.251"
QUESTION = struct.pack(">HHHHHH", 0, 0, 1, 0, 0, 0) + b"\x0aargos-test\x04_tcp\x05local\0" + struct.pack(">HH", 12, 1)
# The address each link has "on the internet".
OUTSIDE = {"10.10.1.": "8.8.8.1", "10.10.2.": "8.8.4.2"}


class Handler(http.server.BaseHTTPRequestHandler):
    site = False

    def answer(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        source = self.client_address[0]
        text = "office server"
        if not self.site:
            with open("/root/req.log", "a") as f:
                f.write(json.dumps({"host": self.headers["Host"], "path": self.path, "source": source,
                                    "auth": self.headers.get("Authorization"), "body": body}) + "\n")
            reply = Path("/root/reply")
            text = (f"ip={next((v for k, v in OUTSIDE.items() if source.startswith(k)), '')}\n" if "trace" in self.path
                    else "{}" if "/bot" in self.path else reply.read_text() if reply.exists() else "good")
        self.send_response(200)
        self.send_header("Content-Length", str(len(text.encode())))     # without it curl takes the end for a cut
        self.end_headers()
        self.wfile.write(text.encode())
    do_GET = do_POST = answer

    def log_message(self, *args):
        pass


def serve(site):
    Handler.site = site
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain("/root/crt.pem", "/root/key.pem")
    secure = http.server.ThreadingHTTPServer(("0.0.0.0", 443), Handler)
    secure.socket = tls.wrap_socket(secure.socket, server_side=True, do_handshake_on_connect=False)
    if site:
        plain = http.server.ThreadingHTTPServer(("0.0.0.0", 80), Handler)
        threading.Thread(target=plain.serve_forever, daemon=True).start()
    secure.serve_forever()


def ntp(host):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(2)
        s.connect((host, 123))
        s.send(b"\x23" + bytes(47))
        reply = s.recv(512)
    leap, stratum = reply[0] >> 6, reply[1]
    off = struct.unpack(">I", reply[40:44])[0] - 2208988800 - time.time()
    print(f"leap {leap}, stratum {stratum}, {off:.0f} s away")
    sys.exit(leap == 3 or not 1 <= stratum < 16 or abs(off) > 2)


def zabbix(host, key, source):
    with socket.create_connection((host, 10050), 10, (source, 0)) as s:
        s.sendall(b"ZBXD\1" + struct.pack("<II", len(key), 0) + key.encode())
        reply = b""
        try:
            while part := s.recv(4096):
                reply += part
        except OSError:                              # an unwelcome source is cut
            pass
    print(reply[13:].decode())


def mdns(verb, address):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(address))
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)
        s.bind(("", 5353))
        if verb == "mdns-ask":
            return s.sendto(QUESTION, (GROUP, 5353))
        s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, socket.inet_aton(GROUP) + socket.inet_aton(address))
        end = time.time() + 20
        while time.time() < end:
            s.settimeout(max(0.1, end - time.time()))
            if b"argos-test" in s.recv(9000):
                return
        sys.exit("nothing heard")


if __name__ == "__main__":
    verb, *rest = sys.argv[1:]
    if verb in ("web", "site"):
        serve(verb == "site")
    elif verb == "ntp":
        ntp(*rest)
    elif verb == "zabbix":
        zabbix(*rest)
    else:
        mdns(verb, *rest)
