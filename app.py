"""SAPPHION (formerly SOC Copilot Team) - local web server (standard library only).

    python3 app.py            # then open http://127.0.0.1:8765
    python3 app.py --reset    # start over with fresh synthetic data
Runs only on this computer (127.0.0.1). No accounts, no hosting, no real data.
"""
import json, mimetypes, subprocess, sys
from urllib.parse import urlsplit, parse_qs, unquote
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import api, engine

STATIC = Path(__file__).with_name("static")
PORT = 8765

class H(BaseHTTPRequestHandler):
    def _send(self, code, body, ctype="application/json"):
        b = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(code); self.send_header("Content-Type", ctype); self.send_header("Cache-Control", "no-cache"); self.send_header("Content-Length", str(len(b)))
        self.end_headers(); self.wfile.write(b)

    def do_GET(self):
        u = urlsplit(self.path); path = unquote(u.path)
        if path in ("/", "/index.html"):
            return self._send(200, (STATIC / "index.html").read_bytes(), "text/html; charset=utf-8")
        if path.startswith("/static/"):                       # only files inside static/, no traversal
            f = (STATIC / path[len("/static/"):]).resolve()
            if STATIC.resolve() in f.parents and f.is_file():
                return self._send(200, f.read_bytes(), (mimetypes.guess_type(f.name)[0] or "application/octet-stream") + "; charset=utf-8")
            return self._send(404, {"error": "not found"})
        if path == "/api/state": return self._send(200, engine.state())
        if path.startswith("/api/"):
            try: return self._send(200, api.handle(path, parse_qs(u.query)))
            except api.ApiError as e: return self._send(e.code, {"error": str(e)})
        self._send(404, {"error": "not found"})

    def do_POST(self):
        src = parse_qs(urlsplit(self.path).query).get("source", ["live"])[-1]
        if src != "live":                                    # research snapshots are read-only: no decisions, overrides or actions
            return self._send(403, {"error": f"'{src}' is a read-only research source; analyst actions are only allowed in live mode"})
        self.path = urlsplit(self.path).path
        n = int(self.headers.get("Content-Length") or 0)
        try: body = json.loads(self.rfile.read(n) or b"{}")
        except json.JSONDecodeError: return self._send(400, {"error": "bad json"})
        try:
            if self.path == "/api/simulate": engine.simulate(int(body.get("n", 20)), float(body.get("attack_rate", 0.3)))
            elif self.path == "/api/hire": engine.hire(body["name"], bool(body.get("on", True)))
            elif self.path == "/api/analyst": engine.add_analyst(body["name"].strip()[:40], body.get("role", "Analyst")[:60], body.get("skills", "triage")[:80], body.get("rate", 40))
            elif self.path == "/api/decide": engine.decide(int(body["case_id"]), "threat" if body["decision"] == "threat" else "false_alarm", str(body.get("note", ""))[:200])
            elif self.path == "/api/redteam": engine.red_team()
            elif self.path == "/api/approve": engine.approve(int(body["action_id"]), bool(body.get("ok", True)))
            elif self.path == "/api/reset": engine.init(reset=True)
            else: return self._send(404, {"error": "not found"})
        except (KeyError, ValueError, TypeError) as e:
            return self._send(400, {"error": str(e)})
        self._send(200, engine.state())

    def log_message(self, *a): pass

if __name__ == "__main__":
    engine.init(reset="--reset" in sys.argv)
    if not all(s["path"].exists() for s in api.SOURCES.values() if s["kind"] == "research"):
        print("Building research snapshots from committed evaluation files...")
        subprocess.run([sys.executable, str(Path(__file__).with_name("research_data") / "build_snapshots.py")], check=False)
    print(f"SAPPHION running at http://127.0.0.1:{PORT}  (Ctrl+C to stop)")
    ThreadingHTTPServer(("127.0.0.1", PORT), H).serve_forever()
