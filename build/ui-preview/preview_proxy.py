"""Local UI preview proxy.

Serves the on-disk frontend from internal/panel/ and transparently forwards all
/panel/api/* requests to the already-running main service on 127.0.0.1:17863.
No second scheduler is started; no secrets are written to disk or logged.
"""
import http.client
import http.server
import pathlib
import urllib.parse

ROOT = pathlib.Path(__file__).resolve().parents[2]
PANEL_DIR = ROOT / "internal" / "panel"
UPSTREAM_HOST = "127.0.0.1"
UPSTREAM_PORT = 17863
LISTEN_PORT = 18766

FILES = {
    "/panel/theme.css": ("theme.css", "text/css; charset=utf-8"),
    "/panel/mobile.css": ("mobile.css", "text/css; charset=utf-8"),
    "/panel/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/panel/mobile.js": ("mobile.js", "text/javascript; charset=utf-8"),
}


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def _serve(self, method):
        path = urllib.parse.urlsplit(self.path).path
        if method == "GET" and path in ("/panel", "/panel/"):
            body = (PANEL_DIR / "index.html").read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if method == "GET" and path in FILES:
            rel, ct = FILES[path]
            body = (PANEL_DIR / rel).read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", ct)
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else None
        conn = http.client.HTTPConnection(UPSTREAM_HOST, UPSTREAM_PORT, timeout=120)
        headers = {}
        for k in ("Authorization", "Content-Type", "Accept"):
            if self.headers.get(k):
                headers[k] = self.headers[k]
        try:
            conn.request(method, self.path, body=body, headers=headers)
            resp = conn.getresponse()
            data = resp.read()
            self.send_response(resp.status)
            for k, v in resp.getheaders():
                if k.lower() not in ("transfer-encoding", "connection", "content-length"):
                    self.send_header(k, v)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        finally:
            conn.close()

    def do_GET(self):
        self._serve("GET")

    def do_POST(self):
        self._serve("POST")


if __name__ == "__main__":
    http.server.ThreadingHTTPServer(("127.0.0.1", LISTEN_PORT), Handler).serve_forever()
