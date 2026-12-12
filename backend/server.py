#!/usr/bin/env python3
"""Email Threat Platform — API + dashboard server. Standard library only.

Run from the project root:
    python3 backend/server.py            # http://localhost:8000
    PORT=8080 python3 backend/server.py

Endpoints:
    GET  /                 dashboard
    GET  /api/health       {status, online_geo}
    GET  /api/sample?name=phishing|legit   raw .eml text
    POST /api/analyze      {"raw": "<.eml text>"} -> forensic report JSON
    POST /api/report.md    {"raw": ...} -> markdown report (text/plain)

Geolocation: online lookup is ON by default on the server (ip-api.com,
4s timeout, cached). Set GEO_ONLINE=0 to force offline mode.
URLs from emails are never fetched and never rendered as clickable
links by the frontend.
"""
from __future__ import annotations

import json
import os
import sys
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse, parse_qs

ROOT = Path(__file__).resolve().parent.parent
FRONTEND = ROOT / "frontend"
SAMPLES = ROOT / "samples"

sys.path.insert(0, str(Path(__file__).resolve().parent))
from engine.email_parser import parse_email, extract_iocs  # noqa: E402
from engine.threat_engine import analyze_threat  # noqa: E402
from engine.geolocation import GeoLocator  # noqa: E402
from engine.forensic import analyze as forensic_analyze  # noqa: E402

GEO = GeoLocator(allow_online=os.environ.get("GEO_ONLINE", "1") != "0")


def analyze_raw(raw: str) -> dict:
    parsed = parse_email(raw)
    threat = analyze_threat(parsed)
    geo_hops = GEO.locate_hops(parsed["received_hops"])
    iocs = extract_iocs(parsed)
    return forensic_analyze(parsed, threat, geo_hops, iocs)


class Handler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(FRONTEND), **kwargs)

    def log_message(self, *args):  # quieter logs
        sys.stderr.write("%s - %s\n" % (self.address_string(), args[0] % args[1:]))

    def _json(self, obj, status=200):
        body = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):  # noqa: N802
        path = urlparse(self.path).path
        query = parse_qs(urlparse(self.path).query)
        if path == "/api/health":
            return self._json({"status": "ok", "online_geo": GEO.allow_online})
        if path == "/api/sample":
            name = (query.get("name", ["phishing"])[0] or "phishing").replace("/", "")
            f = SAMPLES / f"{name}.eml"
            if not f.exists():
                return self._json({"error": "unknown sample"}, 404)
            body = f.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if path == "/":
            self.path = "/index.html"
        return super().do_GET()

    def do_POST(self):  # noqa: N802
        path = urlparse(self.path).path
        if path not in ("/api/analyze", "/api/report.md"):
            return self._json({"error": "not found"}, 404)
        length = int(self.headers.get("Content-Length", 0) or 0)
        try:
            payload = json.loads(self.rfile.read(length) or b"{}")
        except Exception:
            return self._json({"error": "invalid JSON"}, 400)
        raw = payload.get("raw", "")
        if not raw.strip():
            return self._json({"error": "empty email: send {\"raw\": \"<.eml text>\"}"}, 400)
        try:
            report = analyze_raw(raw)
        except Exception as e:  # never 500 on a malformed email
            return self._json({"error": f"could not parse email: {e}"}, 400)
        if path == "/api/report.md":
            body = report["markdown"].encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        return self._json(report)


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8000"))
    print(f"Email Threat Platform on http://localhost:{port}  (online geo: {GEO.allow_online})")
    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()
