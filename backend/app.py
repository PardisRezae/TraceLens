import json
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

from backend.parser import event_dicts, load_events
from backend.report import build_markdown_report
from backend.rule_engine import run_detections
from backend.rules import load_rules


PROJECT_ROOT = Path(__file__).resolve().parents[1]
FRONTEND_DIR = PROJECT_ROOT / "frontend"
HOST = "127.0.0.1"
PORT = 8000


def build_payload() -> dict[str, object]:
    events = load_events()
    rules = load_rules()
    alerts = run_detections(events, rules)
    return {
        "events": event_dicts(events),
        "rules": [rule.to_dict() for rule in rules],
        "alerts": [alert.to_dict() for alert in alerts],
    }


class TraceLensHandler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(FRONTEND_DIR), **kwargs)

    def log_message(self, format: str, *args: object) -> None:
        return

    def _send_json(self, payload: object, status: int = 200) -> None:
        body = json.dumps(payload, indent=2).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_text(self, body_text: str, content_type: str = "text/plain") -> None:
        body = body_text.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", f"{content_type}; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        path = urlparse(self.path).path

        if path == "/api/health":
            self._send_json({"status": "ok", "service": "TraceLens"})
            return

        if path == "/api/events":
            self._send_json(build_payload()["events"])
            return

        if path == "/api/rules":
            self._send_json(build_payload()["rules"])
            return

        if path == "/api/alerts":
            self._send_json(build_payload()["alerts"])
            return

        if path == "/api/report":
            self._send_text(build_markdown_report(), "text/markdown")
            return

        return super().do_GET()


def run_server(host: str = HOST, port: int = PORT) -> None:
    server = ThreadingHTTPServer((host, port), TraceLensHandler)
    try:
        print(f"TraceLens dashboard running at http://{host}:{port}", flush=True)
    except OSError:
        pass
    server.serve_forever()


if __name__ == "__main__":
    run_server()
