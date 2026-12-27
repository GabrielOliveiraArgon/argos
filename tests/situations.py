"""One situation of the office per test. Its name is "situation => what is expected", which lab/situations.py turns
into the table of docs/SITUACOES.md."""
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest


def case(what: str, want: str, *values):
    return pytest.param(*values, id=f"{what} => {want}")


def situations(*names):
    """names: the arguments of the test, then the cases."""
    args, *cases = names
    return pytest.mark.parametrize(args, cases)


class Web:
    def __init__(self):
        self.pages, self.asked = {}, []
        web = self

        class H(BaseHTTPRequestHandler):
            def do_GET(self):
                web.asked.append((self.path, self.headers.get("If-None-Match")))
                status, headers, body = web.pages[self.path]
                if headers.get("ETag") and self.headers.get("If-None-Match") == headers["ETag"]:
                    status, body = 304, b""
                self.send_response(status)
                for k, v in {"Content-Length": str(len(body)), **headers}.items():
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a):
                pass
        self.http = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.http.server_port}"
        threading.Thread(target=self.http.serve_forever, args=(0.01,), daemon=True).start()

    def put(self, path, body=b"ads.com\n", status=200, **headers):
        self.pages[path] = (status, {k.replace("_", "-"): v for k, v in headers.items()}, body)


@pytest.fixture
def web(monkeypatch):
    for k in ("http_proxy", "HTTP_PROXY", "all_proxy", "ALL_PROXY"):
        monkeypatch.delenv(k, raising=False)
    w = Web()
    yield w
    w.http.shutdown()
    w.http.server_close()
