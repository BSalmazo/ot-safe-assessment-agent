"""Local workbench HTTP adapter. No external listeners or AI egress."""
from dataclasses import asdict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import secrets
from threading import Event, Lock, Thread
from time import monotonic
from urllib.parse import parse_qs, urlsplit

from .adaptive_state import Question
from .assessment_plan import AssessmentPlan, propose
from .copilot import Copilot
from .diagnostics import dependency_status
from .operator_config import ConfigError, load_config
from .operator_reports import read_report, report_paths
from .report_exports import export_report
from .sessions import SessionError, SessionStore, execute_session, session_state
from .target_assessment import assess_target
from .target_models import Mode


class LocalServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, path: Path, port: int):
        self.config_path = path
        self.store = SessionStore(load_config(path, allow_missing=True).sessions_path)
        self.token = secrets.token_urlsafe(32)
        self.lock = Lock()
        self.active: dict[str, Event] = {}
        self.plans: dict[str, tuple[float, AssessmentPlan]] = {}
        super().__init__(("127.0.0.1", port), Handler)
        self.origin = f"http://127.0.0.1:{self.server_port}"

    def launch(self, target: str, mode: Mode, parent: str | None = None):
        config = load_config(self.config_path)
        return self._launch(config.request(target, mode), config.reports_dir, parent)

    def plan(self, target, mode, port, public):
        if mode is Mode.INTERACTIVE or type(public) is not bool:
            raise ConfigError("Select an assessment method and review the exact scope.")
        config = load_config(self.config_path, allow_missing=True)
        plan = propose(target, mode, port=port, allow_public=public, sources=config.sources, workspace=config.path.parent,
                       reviewed_evidence=self.store.reviewed_evidence)
        identifier = secrets.token_urlsafe(24)
        with self.lock:
            now = monotonic()
            self.plans = {key: value for key, value in self.plans.items() if value[0] > now}
            if len(self.plans) >= 32:
                raise ConfigError("Too many pending scopes. Wait for older proposals to expire.")
            self.plans[identifier] = (now + 180, plan)
        return {"id": identifier, "scope": plan.summary}

    def cancel_plan(self, identifier):
        if not isinstance(identifier, str):
            raise ConfigError("Invalid proposal identifier.")
        with self.lock:
            self.plans.pop(identifier, None)

    def launch_plan(self, identifier, confirmed):
        if not isinstance(identifier, str) or confirmed is not True:
            raise ConfigError("Review and explicitly authorize this scope before starting.")
        with self.lock:
            saved = self.plans.pop(identifier, None)
        if saved is None or saved[0] <= monotonic():
            raise ConfigError("This proposal expired or was used. Review the scope again.")
        config = load_config(self.config_path, allow_missing=True)
        return self._launch(saved[1].authorize(confirmed), config.reports_dir)

    def _launch(self, request, output_dir, parent=None):
        with self.lock:
            if self.active:
                raise SessionError("An assessment is already running.")
            identifier = self.store.create(request, parent)
            stop = Event()
            self.active[identifier] = stop

        def run():
            try:
                execute_session(assess_target, request, self.store, identifier=identifier,
                                output_dir=output_dir, cancelled=stop.is_set)
            finally:
                with self.lock:
                    self.active.pop(identifier, None)

        Thread(target=run, daemon=True).start()
        return identifier

    def stop(self, identifier):
        with self.lock:
            if identifier not in self.active:
                raise SessionError("The session is not running on this server.")
            self.active[identifier].set()

    def server_close(self):
        with self.lock:
            for stop in self.active.values():
                stop.set()
        super().server_close()


class Handler(BaseHTTPRequestHandler):
    server: LocalServer

    def setup(self):
        self.request.settimeout(8)
        super().setup()

    def log_message(self, format, *args):
        # Do not log request URLs, headers, tokens or local paths.
        pass

    def _send(self, status, content, media):
        self.send_response(status)
        self.send_header("Content-Type", media)
        self.send_header("Content-Length", str(len(content)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; "
                         "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
        self.end_headers()
        self.wfile.write(content)

    def _json(self, data, status=200):
        self._send(status, json.dumps(data).encode(), "application/json")

    def _local(self):
        hosts = self.headers.get_all("Host") or []
        origin = self.headers.get("Origin")
        if (
            hosts != [f"127.0.0.1:{self.server.server_port}"]
            or (origin is not None and origin != self.server.origin)
            or self.headers.get("Sec-Fetch-Site") not in {"same-origin", "none", None}
        ):
            self._json({"error": "Local origin required."}, 403)
            return False
        return True

    def _authorized(self):
        token = self.headers.get("X-OTS-Token", "")
        if not token.isascii() or not secrets.compare_digest(token, self.server.token):
            self._json({"error": "Use the local URL printed by otsafe web."}, 401)
            return False
        return True

    def do_GET(self):
        if not self._local():
            return
        path = urlsplit(self.path)
        assets = {
            "/": ("index.html", "text/html; charset=utf-8"),
            "/app.css": ("app.css", "text/css; charset=utf-8"),
            "/app.js": ("app.js", "text/javascript; charset=utf-8"),
        }
        if path.path in assets:
            name, media = assets[path.path]
            self._send(200, (Path(__file__).parent / "web_assets" / name).read_bytes(), media)
            return
        if not self._authorized():
            return
        try:
            self._get(path.path, parse_qs(path.query, max_num_fields=8))
        except (ConfigError, SessionError, ValueError, OSError):
            self._json({"error": "Invalid request or local data unavailable."}, 400)

    def _get(self, path, query):
        if path == "/api/inventory":
            config = load_config(self.server.config_path, allow_missing=True)
            return self._json({
                "assets": [{"alias": name, "ports": target.ports, "source": "live" if target.authorized_live else "fixture"}
                           for name, target in config.targets.items()],
                "preferences": {"mode": config.preferences.mode, "output_format": config.preferences.output_format},
            })
        if path == "/api/sessions":
            return self._json(self.server.store.list(query.get("asset", [""])[0], query.get("status", [None])[0]))
        if path == "/api/research":
            from .research_connectors import ResearchEngine, ResearchSource

            source = ResearchSource(query.get("source", ["nvd"])[0])
            cve = query.get("cve", [""])[0]
            cache = self.server.config_path.expanduser().absolute().parent / "research-cache"
            return self._json(ResearchEngine(cache).lookup(source, cve))
        if path == "/api/diagnostics":
            return self._json(dependency_status())
        if path == "/api/reports":
            config = load_config(self.server.config_path, allow_missing=True)
            return self._json([item.name for item in report_paths(config.reports_dir)][:200])
        if path == "/api/reports/export":
            config = load_config(self.server.config_path, allow_missing=True)
            name = query.get("name", [""])[0]
            filename = next((p for p in report_paths(config.reports_dir) if p.name == name), None)
            if filename is None:
                raise ValueError("unknown report")
            media, data = export_report(read_report(filename), query.get("format", ["json"])[0])
            return self._send(200, data, media)
        if path.startswith("/api/session/"):
            return self._json(self.server.store.get(path.removeprefix("/api/session/")))
        return self._json({"error": "Unknown route."}, 404)

    def do_POST(self):
        if not self._local() or not self._authorized():
            return
        try:
            if (
                self.headers.get_content_type() != "application/json"
                or self.headers.get("Transfer-Encoding") is not None
                or len(self.headers.get_all("Content-Length") or []) != 1
            ):
                raise ValueError("invalid request headers")
            length = int(self.headers["Content-Length"])
            if not 0 < length <= 8192:
                raise ValueError("request exceeds limit")
            raw = self.rfile.read(length)
            body = json.loads(raw)
            if not isinstance(body, dict):
                raise ValueError("invalid body")
            self._post(urlsplit(self.path).path, body)
        except ConfigError as error:
            self._json({"error": str(error)}, 400)
        except (SessionError, ValueError, OSError, TypeError, RecursionError):
            self._json({"error": "Action unavailable or input invalid. Check the registered scope and session."}, 400)

    def _post(self, path, body):
        if path == "/api/plan" and set(body) == {"target", "mode", "port", "public"}:
            return self._json(self.server.plan(body["target"], Mode(body["mode"]), body["port"], body["public"]))
        if path == "/api/cancel-plan" and set(body) == {"id"}:
            self.server.cancel_plan(body["id"])
            return self._json({"status": "cancelled"})
        if path == "/api/start-plan" and set(body) == {"id", "approved"}:
            return self._json({"id": self.server.launch_plan(body["id"], body["approved"])}, 202)
        if path == "/api/assess" and set(body) == {"target", "mode"}:
            if not isinstance(body["target"], str):
                raise ValueError("invalid target")
            mode = Mode(body["mode"])
            if mode is Mode.INTERACTIVE:
                raise ValueError("interactive selection unavailable on web")
            return self._json({"id": self.server.launch(body["target"], mode)}, 202)
        if path == "/api/stop" and set(body) == {"id"}:
            self.server.stop(body["id"])
            return self._json({"status": "stop_requested"})
        if path == "/api/resume" and set(body) == {"id"}:
            session = self.server.store.get(body["id"])
            return self._json({"id": self.server.launch(session["alias"], Mode.QUICK, session["id"])}, 202)
        if path == "/api/chat" and set(body) == {"id", "topic"}:
            record = self.server.store.get(body["id"])
            answer = Copilot().ask(session_state(record), Question(body["topic"]))
            self.server.store.remember(record["id"], answer)
            return self._json(asdict(answer))
        return self._json({"error": "Unknown action."}, 404)


def serve(config_path: Path, port: int):
    with LocalServer(config_path, port) as server:
        print(f"Local workbench: {server.origin}/#{server.token}", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
