"""The page of the guest portal, port 8081: `python3 -m argos.portal_app`, as an ordinary user.

It talks to strangers, so it knows and can do almost nothing: argos.modules.portal decides, over a unix socket.
One request per connection, with hard limits on size, time and number. The Host header is only compared, never repeated.
"""
import asyncio
import html
import json
import signal
import socket
from collections import Counter
from pathlib import Path
from string import Template
from typing import Any, Dict, Optional, Tuple
from urllib.parse import parse_qs

PORT = 8081
PAGE, SOCKET = Path("/etc/argos/rendered/portal.json"), "/run/argos/portal.sock"
WEB = Path(__file__).parent.parent / "web_portal"
REQUEST_S, MAX_HEAD, MAX_BODY = 15, 8192, 1024
MAX_OPEN, MAX_OPEN_EACH = 256, 16
ERRORS = {
    "bad_code": (403, "Código inválido, vencido ou já usado em outro aparelho. Confira e tente de novo."),
    "slow_down": (429, "Muitas tentativas. Aguarde alguns minutos e tente de novo."),
    "full": (503, "A rede de visitantes está cheia. Tente de novo mais tarde."),
}
UNAVAILABLE = (503, "O acesso está indisponível agora. Tente de novo em instantes ou procure o atendimento.")
STATUS = {200: "OK", 302: "Found", 303: "See Other", 400: "Bad Request", 403: "Forbidden", 429: "Too Many Requests",
          503: "Service Unavailable"}
HEADERS = ("Connection: close", "Cache-Control: no-store", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY",
           "Referrer-Policy: no-referrer", "Content-Security-Policy: default-src 'none'; style-src 'self'; form-action 'self'; "
           "base-uri 'none'; frame-ancestors 'none'")


class Bad(Exception):
    pass


def response(status: int, body: bytes = b"", kind: str = "text/html; charset=utf-8", location: str = "") -> bytes:
    head = [f"HTTP/1.1 {status} {STATUS[status]}", *HEADERS, f"Content-Type: {kind}", f"Content-Length: {len(body)}"]
    return "\r\n".join(head + ([f"Location: {location}"] if location else [])).encode() + b"\r\n\r\n" + body


def duration(minutes: int) -> str:
    for size, one, many in ((1440, "dia", "dias"), (60, "hora", "horas")):
        if minutes >= 2 * size or minutes == size:
            n = round(minutes / size)
            return f"{n} {one if n == 1 else many}"
    return f"{minutes} minuto{'' if minutes == 1 else 's'}"


def page(settings: Dict[str, Any], answer: Dict[str, Any], problem: str = "") -> bytes:
    """Everything that varies goes through html.escape; the markup is in web_portal/."""
    def part(name: str, **values: str) -> str:
        return Template((WEB / f"{name}.html").read_text()).substitute({k: html.escape(v) for k, v in values.items()})
    if answer.get("open"):
        left = answer.get("left")
        body = part("open", left=f"O acesso vale por mais {duration(left)}." if left else "Este aparelho não precisa de cadastro.")
    else:
        body = part("problem", text=problem) if problem else ""
        if answer.get("error") != "unavailable":
            terms = part("terms", terms=settings["terms"]) if settings["terms"].strip() else ""
            fields = part("voucher") if settings["method"] == "voucher" else ""
            button = "Aceitar e conectar" if terms else "Conectar"
            body += '<form method="post" action="/">' + terms + fields + part("submit", button=button) + "</form>"
    title = settings["title"].strip() or "Wi-Fi para visitantes"
    return part("page", title=title).replace("<!-- body -->", body).encode()


async def ask(**question: str) -> Dict[str, Any]:
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_unix_connection(SOCKET), 5)
        try:
            writer.write(json.dumps(question).encode() + b"\n")
            return json.loads(await asyncio.wait_for(reader.readline(), 10))
        finally:
            writer.close()
    except (OSError, ValueError, asyncio.TimeoutError):
        return {"error": "unavailable"}


async def read_request(reader: asyncio.StreamReader) -> Tuple[str, str, str, bytes]:
    """method, target, Host, body"""
    try:
        head = (await reader.readuntil(b"\r\n\r\n")).decode("latin1").split("\r\n")
        method, target, version = head[0].split(" ")
    except (asyncio.LimitOverrunError, ValueError):
        raise Bad
    if method not in ("GET", "HEAD", "POST") or not version.startswith("HTTP/1."):
        raise Bad
    fields = [(k.lower(), v.strip()) for k, _, v in (line.partition(":") for line in head[1:])]
    host = next((v for k, v in fields if k == "host"), "")
    if method != "POST":
        return method, target, host, b""
    lengths = [v for k, v in fields if k == "content-length"]
    if len(lengths) != 1 or not (lengths[0].isascii() and lengths[0].isdigit() and len(lengths[0]) < 5) or int(lengths[0]) > MAX_BODY:
        raise Bad
    return method, target, host, await reader.readexactly(int(lengths[0]))


def home(sockname: Tuple[Any, ...]) -> Optional[str]:
    """This page by the address the guest reached. None for a link-local one, which needs a zone that no browser takes."""
    address = sockname[0].partition("%")[0].replace("::ffff:", "")
    if address.startswith("fe80:"):
        return None
    return f"http://{f'[{address}]' if ':' in address else address}:{PORT}/"


async def handle(method: str, target: str, host: str, body: bytes, client: str, here: Optional[str]) -> bytes:
    if target == "/portal.css":
        return response(200, (WEB / "portal.css").read_bytes(), "text/css; charset=utf-8")
    if here and (target != "/" or host != here[7:-1]):   # going somewhere else, and brought here by the firewall
        return response(302, location=here)
    if method == "POST":
        try:
            code = parse_qs(body.decode("ascii"), max_num_fields=5).get("code", [""])[0]
        except ValueError:
            raise Bad
        answer = await ask(op="enter", address=client, code=code[:40])
        if answer.get("open") and here:
            return response(303, location=here)         # so that reloading the page does not send the form again
    else:
        answer = await ask(op="state", address=client)
    status, problem = (200, "") if "error" not in answer else ERRORS.get(answer["error"], UNAVAILABLE)
    return response(status, page(json.loads(PAGE.read_text()), answer, problem))


class Server:
    def __init__(self) -> None:
        self.open: Counter = Counter()

    async def client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        who = (writer.get_extra_info("peername") or ("",))[0].partition("%")[0].replace("::ffff:", "")
        if self.open[who] >= MAX_OPEN_EACH or sum(self.open.values()) >= MAX_OPEN:
            return writer.transport.abort()
        self.open[who] += 1
        try:
            await asyncio.wait_for(self._serve(reader, writer, who), REQUEST_S)
        except (OSError, EOFError, asyncio.TimeoutError):
            writer.transport.abort()                    # a slow or gone guest holds nothing here
        finally:
            self.open[who] -= 1
            self.open += Counter()                      # forget the zeros
            writer.close()

    @staticmethod
    async def _serve(reader, writer, who: str) -> None:
        method = ""
        try:
            method, target, host, body = await read_request(reader)
            out = await handle(method, target, host, body, who, home(writer.get_extra_info("sockname")))
        except Bad:
            out = response(400)
        writer.write(out.partition(b"\r\n\r\n")[0] + b"\r\n\r\n" if method == "HEAD" else out)
        await writer.drain()
        writer.close()
        await writer.wait_closed()


async def main() -> None:
    v6 = socket.has_ipv6 and Path("/proc/net/if_inet6").exists()
    sock = socket.create_server(("::" if v6 else "0.0.0.0", PORT), family=socket.AF_INET6 if v6 else socket.AF_INET,
                                dualstack_ipv6=v6, backlog=128)
    stop = asyncio.Event()
    asyncio.get_running_loop().add_signal_handler(signal.SIGTERM, stop.set)
    server = await asyncio.start_server(Server().client, sock=sock, limit=MAX_HEAD)
    await stop.wait()
    server.close()


if __name__ == "__main__":
    asyncio.run(main())
