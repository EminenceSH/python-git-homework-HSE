"""Local-only demo server emulating VirusTotal v3 file-report authentication.

This server is temporary, binds exclusively to 127.0.0.1, and does not
contact the VirusTotal service. Its report is an expressly synthetic fixture.
"""

from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
from threading import Thread

DEMO_HASH = "44d88612fea8a8f36de82e1278abb02f"
DEMO_API_KEY = "LOCAL_DEMO_KEY_NOT_A_REAL_SECRET"
FIXTURE = Path(__file__).resolve().parent / "mock_report.json"


class MockVirusTotalHandler(BaseHTTPRequestHandler):
    """Respond to GET /api/v3/files/{hash} after a demo key check."""

    def do_GET(self):  # noqa: N802 - standard-library handler convention
        if self.headers.get("x-apikey") != DEMO_API_KEY:
            self.send_json(401, {"error": {"code": "UnauthorizedError",
                                           "message": "Demo API key is missing or incorrect"}})
            return
        if self.path != f"/api/v3/files/{DEMO_HASH}":
            self.send_json(404, {"error": {"code": "NotFoundError",
                                           "message": "No mock report for this hash"}})
            return
        self.send_json(200, json.loads(FIXTURE.read_text(encoding="utf-8")))

    def send_json(self, status_code: int, data: dict) -> None:
        body = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        """Avoid printing HTTP request metadata to the console."""


@contextmanager
def running_mock_server():
    """Start a loopback-only server in a thread, then shut it down reliably."""
    server = ThreadingHTTPServer(("127.0.0.1", 0), MockVirusTotalHandler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)
