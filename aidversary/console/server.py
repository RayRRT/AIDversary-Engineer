"""HTTP layer: request routing, static files and the JSON API.

Thin and deterministic. It never fires live-lab actions on its own; real
emulation and detection deployment stay in the CLI, behind the signed scope and
the console confirmation.
"""
from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from ..config import Config
from . import attack, auth, authoring, history_views, report, runner, settings
from .agent_api import AGENTS, agent_llm
from .state import build_state


def make_handler(config: Config):
    class Handler(BaseHTTPRequestHandler):
        server_version = "AIDversaryConsole/1.0"

        # -- response helpers ---------------------------------------------
        def _json(self, code: int, payload: dict) -> None:
            self._send(code, "application/json; charset=utf-8",
                       json.dumps(payload).encode("utf-8"))

        def _send(self, code: int, content_type: str, data: bytes,
                  extra_headers: dict | None = None) -> None:
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            for k, v in (extra_headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(data)

        def _read_body(self) -> dict:
            length = int(self.headers.get("Content-Length", "0"))
            return json.loads(self.rfile.read(length) or b"{}")

        def _static(self, path: str) -> None:
            name = "index.html" if path in ("/", "") else path.lstrip("/")
            target = (settings.WEB_DIR / name).resolve()
            if settings.WEB_DIR not in target.parents or not target.is_file():
                self._json(404, {"error": "not found"})
                return
            ctype = settings.CONTENT_TYPES.get(target.suffix, "text/plain; charset=utf-8")
            self._send(200, ctype, target.read_bytes())

        # -- auth ---------------------------------------------------------
        def _current_user(self):
            return auth.user_from_cookie(config, self.headers.get("Cookie"))

        def _serve_login(self) -> None:
            self._send(200, "text/html; charset=utf-8", auth.login_page())

        def _gate(self, path: str) -> bool:
            """Return True if the request may proceed. Handles login/logout and
            blocks everything else until authenticated (when auth is enabled)."""
            if path.startswith("/api/runner/"):
                return True   # runner endpoints authenticate with a bearer token themselves
            if not auth.enabled(config):
                return True
            user = self._current_user()
            if not user:
                if path.startswith("/api/"):
                    self._json(401, {"error": "authentication required"})
                else:
                    self._serve_login()   # unauthenticated HTML -> the login page
                return False
            # RBAC: a tenant-scoped (non-admin) user gets a read-only dashboard —
            # only the tenant-filtered /api/state (+ static + logout). Every other
            # API is admin-only, so one tenant can never see another's data.
            if not auth.is_admin(config, user) and path.startswith("/api/") and path != "/api/state":
                self._json(403, {"error": "forbidden: this account is scoped to its tenant dashboard"})
                return False
            return True

        # -- GET ----------------------------------------------------------
        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            q = parse_qs(parsed.query)
            source = q.get("source", ["production"])[0]

            if parsed.path == "/login":
                self._serve_login()
                return
            if parsed.path == "/logout":
                # clear the cookie; back to login (or to the app if auth is off)
                hdrs = {"Set-Cookie": "aidv_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"}
                if auth.enabled(config):
                    self._send(200, "text/html; charset=utf-8", auth.login_page(), hdrs)
                else:
                    self._send(302, "text/plain; charset=utf-8", b"", {**hdrs, "Location": "/"})
                return
            if not self._gate(parsed.path):
                return

            if parsed.path == "/api/state":
                db = settings.sim_db_path(config) if source == "simulation" else None
                user = self._current_user()
                admin = auth.is_admin(config, user)
                tenant = None if admin else auth.tenant_of(config, user)
                self._guard(lambda: self._json(200, build_state(
                    config, db, tenant=tenant, is_admin=admin, viewer=user)))
                return
            if parsed.path == "/api/technique":
                tid = (q.get("id", [""])[0]).strip()
                if not tid:
                    self._json(400, {"error": "id is required"})
                    return
                db = settings.resolve_db(config, source)
                self._guard(lambda: self._json(200, attack.technique_detail(db, tid)))
                return
            if parsed.path == "/api/runner/scope":
                self._runner_scope(q)
                return
            if parsed.path == "/api/report":
                db = settings.resolve_db(config, source)
                try:
                    html = report.report_html(config, db).encode("utf-8")
                except Exception as exc:
                    self._json(500, {"error": str(exc)})
                    return
                self._send(200, "text/html; charset=utf-8", html, {
                    "Content-Disposition": f'attachment; filename="aidversary-report-{source}.html"',
                })
                return
            if parsed.path.startswith("/api/"):
                self._json(404, {"error": "unknown endpoint"})
                return
            self._static(parsed.path)

        # -- POST ---------------------------------------------------------
        def do_POST(self) -> None:
            if self.path == "/login":
                self._do_login()
                return
            if not self._gate(self.path):
                return
            if self.path == "/api/engagement":
                self._guard(lambda: self._json(200, authoring.write_draft_scope(self._read_body())),
                            client_error=True)
                return
            if self.path == "/api/run":
                self._guard(lambda: self._json(200, runner.run_simulated(
                    config, self._require_scope())), client_error=True)
                return
            if self.path == "/api/campaign/simulate":
                def _run():
                    body = self._read_body()
                    scope = str(body.get("scope", "")).strip()
                    if not scope:
                        raise ValueError("scope file is required")
                    self._json(200, runner.run_simulated_campaign(config, scope, body.get("cycles", 3)))
                self._guard(_run, client_error=True)
                return
            if self.path == "/api/campaign/control":
                self._guard(lambda: self._json(200, self._campaign_control()), client_error=True)
                return
            if self.path in ("/api/alert/test", "/api/alert/regressions"):
                self._guard(lambda: self._json(200, self._alert(self.path)), client_error=True)
                return
            if self.path == "/api/run/preflight":
                # Authorize + plan a REAL run. Never fires the lab from the browser.
                self._guard(lambda: self._json(200, runner.preflight_real(
                    config, self._require_scope())), client_error=True)
                return
            if self.path.startswith("/api/agent/"):
                self._run_agent(self.path[len("/api/agent/"):])
                return
            if self.path == "/api/runner/ingest":
                self._runner_ingest()
                return
            self._json(404, {"error": "unknown endpoint"})

        # -- runner (control-plane) API: bearer-token auth, tenant from token ----
        def _runner_tenant(self):
            return auth.runner_tenant(config, self.headers.get("Authorization"))

        def _runner_ingest(self) -> None:
            """Cloud ingest: a runner POSTs a signed results bundle. The tenant is
            taken from the runner's token (never from the bundle)."""
            tenant = self._runner_tenant()
            if tenant is None:
                self._json(401, {"error": "invalid or missing runner token"})
                return
            from .. import sync
            try:
                bundle = self._read_body()
                res = sync.import_bundle(config.db_path, bundle,
                                         key=config.scope_signing_key,
                                         require_signature=True, tenant=tenant)
                res["tenant"] = tenant
                self._json(200, res)
            except sync.SyncSignatureError as exc:
                self._json(403, {"error": str(exc)})
            except sync.SyncError as exc:
                self._json(400, {"error": str(exc)})
            except Exception as exc:
                self._json(400, {"error": str(exc)})

        def _runner_scope(self, q: dict) -> None:
            """Cloud scope pull: a runner fetches an assigned signed scope by name."""
            tenant = self._runner_tenant()
            if tenant is None:
                self._json(401, {"error": "invalid or missing runner token"})
                return
            name = (q.get("name", [""])[0] or "").strip()
            if not name:
                self._json(400, {"error": "name is required"})
                return
            base = Path(settings.SCOPES_DIR).resolve()
            target = (base / Path(name).name).resolve()
            if base not in target.parents or not target.is_file():
                self._json(404, {"error": "unknown scope"})
                return
            self._send(200, "application/x-yaml; charset=utf-8", target.read_bytes())

        def _do_login(self) -> None:
            if not auth.enabled(config):
                self._json(404, {"error": "auth is not enabled"})
                return
            try:
                body = self._read_body()
            except Exception:
                self._json(400, {"error": "bad request"})
                return
            user = str(body.get("user", ""))
            password = str(body.get("password", ""))
            if auth.credentials_ok(config, user, password):
                token = auth.make_token(config, user)
                self._send(200, "application/json; charset=utf-8", b'{"ok":true}',
                           {"Set-Cookie": f"aidv_session={token}; HttpOnly; SameSite=Strict; Path=/"})
            else:
                self._json(401, {"error": "invalid credentials"})

        def _campaign_control(self) -> dict:
            """Schedule / resume (advance) / reset a simulated campaign.
            No wall-clock firing: the operator steps it; real runs stay in the CLI."""
            body = self._read_body()
            action = str(body.get("action", "")).strip()
            if action == "schedule":
                scope = str(body.get("scope", "")).strip()
                if not scope:
                    raise ValueError("scope file is required")
                return runner.schedule_campaign(config, scope, body.get("cycles", 3),
                                                body.get("interval_seconds", 0.0))
            cid = str(body.get("campaign_id", "")).strip()
            if not cid:
                raise ValueError("campaign_id is required")
            if action == "advance":
                return runner.advance_campaign(config, cid,
                                               body.get("batch", runner.SIM_BATCH_DEFAULT))
            if action == "reset":
                return runner.reset_campaign(config, cid)
            raise ValueError(f"unknown action '{action}'")

        def _alert(self, path: str) -> dict:
            """Send a webhook alert. Explicit operator action; refused (clearly)
            when no webhook is configured. Never fired automatically."""
            from . import alerting
            body = self._read_body()
            try:
                if path.endswith("/test"):
                    return alerting.send_test(config)
                db = settings.resolve_db(config, str(body.get("source", "")).strip())
                from ..store import Store
                store = Store(db)
                try:
                    alerts = history_views.alerts(db, store)
                finally:
                    store.close()
                return alerting.notify_regressions(config, alerts)
            except alerting.AlertingNotConfigured as exc:
                raise ValueError(str(exc))

        def _require_scope(self) -> str:
            scope = str(self._read_body().get("scope", "")).strip()
            if not scope:
                raise ValueError("scope file is required")
            return scope

        def _run_agent(self, kind: str) -> None:
            fn = AGENTS.get(kind)
            if fn is None:
                self._json(404, {"error": f"unknown agent '{kind}'"})
                return
            try:
                body = self._read_body()
                exercise = str(body.get("exercise", "")).strip()
                model = str(body.get("model", "")).strip()
                source = str(body.get("source", "")).strip()
                db = settings.resolve_db(config, source)
                if not exercise:
                    self._json(400, {"error": "exercise is required"})
                    return
                if model and model.lower() != "deterministic":
                    from ..llm import LLMError, LLMNotConfigured
                    try:
                        self._json(200, agent_llm(config, exercise, kind, model, db))
                    except LLMNotConfigured as exc:
                        self._json(200, {
                            "text": fn(config, exercise, db), "engine": "deterministic",
                            "note": (f"Claude not available ({exc}); showing the deterministic "
                                     f"agent. Add ANTHROPIC_API_KEY to .env to enable models."),
                        })
                    except LLMError as exc:
                        self._json(502, {"error": f"LLM error: {exc}"})
                    return
                self._json(200, {"text": fn(config, exercise, db), "engine": "deterministic"})
            except Exception as exc:
                self._json(500, {"error": str(exc)})

        def _guard(self, fn, client_error: bool = False) -> None:
            """Run fn; turn exceptions into a clean JSON error (no stack trace)."""
            try:
                fn()
            except Exception as exc:
                self._json(400 if client_error else 500, {"error": str(exc)})

        def log_message(self, fmt, *args):  # concise access log
            print(f"[console] {self.address_string()} {fmt % args}", flush=True)

    return Handler


def serve(config: Config, host: str = "0.0.0.0", port: int = 8008) -> None:
    httpd = ThreadingHTTPServer((host, port), make_handler(config))
    shown = "127.0.0.1" if host in ("0.0.0.0", "") else host
    print(f"AIDversary operator console on http://{shown}:{port}/", flush=True)
    if host in ("0.0.0.0", ""):
        print(f"  (reachable on the LAN at http://<this-host-ip>:{port}/)", flush=True)
    if auth.enabled(config):
        names = ", ".join(f"{u.name}{'' if u.is_admin else '→' + u.tenant}" for u in config.console.users)
        print(f"  auth: ON ({len(config.console.users)} user(s): {names}; {config.console.session_hours}h sessions)", flush=True)
    else:
        print("  auth: OFF — anyone who can reach this port can use the console.", flush=True)
        if host in ("0.0.0.0", ""):
            print("        Set AIDVERSARY_CONSOLE_USER + AIDVERSARY_CONSOLE_PASSWORD, or bind --host 127.0.0.1.", flush=True)
    print("  Ctrl+C to stop.", flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nconsole stopped.", flush=True)
    finally:
        httpd.server_close()
