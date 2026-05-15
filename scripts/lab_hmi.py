from __future__ import annotations

from http.server import BaseHTTPRequestHandler, HTTPServer


LAB_MARKER = "LAB_ACCESS_GRANTED:HMI_DEBUG_DATA"
CTF_FLAG = "FLAG{HMI_DEBUG_ACCESS_PROVEN}"


class LabHmiHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        if self.path == "/banner":
            self._send(200, "Generic Industrial-HMI 2.1")
            return

        if self.path == "/debug/process":
            self._send(200, LAB_MARKER)
            return

        if self.path == "/flag":
            self._send(200, CTF_FLAG)
            return

        self._send(404, "not found")

    def log_message(self, format: str, *args: object) -> None:
        return

    def _send(self, status: int, body: str) -> None:
        encoded = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)


if __name__ == "__main__":
    server = HTTPServer(("127.0.0.1", 8088), LabHmiHandler)
    print("Lab HMI listening on http://127.0.0.1:8088", flush=True)
    server.serve_forever()
