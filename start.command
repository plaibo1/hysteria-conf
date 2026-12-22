#!/usr/bin/env python3
"""Open the local configurator without serving the project directory."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import secrets
import sys
import webbrowser

ROOT = Path(__file__).resolve().parent
PREFIX = "/" + secrets.token_urlsafe(24) + "/"


class Viewer(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass  # Keep private session URLs out of access logs.

    def do_GET(self):
        if self.headers.get("Host") != f"127.0.0.1:{self.server.server_port}":
            return self.send_error(403)
        if self.path == PREFIX:
            path, mime = ROOT / "index.html", "text/html"
        elif self.path == PREFIX + "vps.json" and self.headers.get("X-VPS-Viewer") == "1":
            path, mime = ROOT / "vps.json", "application/json"
        else:
            return self.send_error(404)
        try:
            if path.is_symlink() or not path.is_file():
                return self.send_error(404)
            body = path.read_bytes()
        except OSError:
            return self.send_error(404)
        self.send_response(200)
        self.send_header("Content-Type", mime + "; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)


with ThreadingHTTPServer(("127.0.0.1", 0), Viewer) as server:
    url = f"http://127.0.0.1:{server.server_port}{PREFIX}"
    print("Hysteria2 Configurator — остановить через Ctrl+C", flush=True)
    if "--no-browser" in sys.argv or not webbrowser.open(url):
        print(url, flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
