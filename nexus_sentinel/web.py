import csv
from http import HTTPStatus
from io import StringIO
import json
from ipaddress import ip_address
import os
import socket
import threading
from pathlib import Path
from socketserver import ThreadingMixIn
from urllib.parse import unquote, parse_qs, urlparse
from wsgiref.simple_server import WSGIRequestHandler, WSGIServer, make_server

from nexus_sentinel.auth import LOCAL_USER, AuthError, AuthManager, ROLES, has_role
from nexus_sentinel.jobs import JobError, JobManager
from nexus_sentinel.live_checks import run_live_checks
from nexus_sentinel import reports, stix_export
from nexus_sentinel.weight_learning import status as review_learning_status
from nexus_sentinel.ml import get_model_report
from nexus_sentinel.service import AnalysisService


ASSET_DIR = Path(__file__).parent / "webapp"
DEFAULT_STORAGE_PATH = Path("data") / "nexus_sentinel.db"
LEGACY_HISTORY_PATH = Path("data") / "analysis_history.json"
SYNC_BATCH_LIMIT = 100
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 9010
MAX_REQUEST_BYTES = 10 * 1024 * 1024
SECURITY_HEADERS = [
    (
        "Content-Security-Policy",
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; connect-src 'self'; object-src 'none'; "
        "base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
    ),
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    ("Referrer-Policy", "no-referrer"),
    ("Cache-Control", "no-store"),
    # Other sites can't embed our responses or keep a handle on our window.
    ("Cross-Origin-Resource-Policy", "same-origin"),
    ("Cross-Origin-Opener-Policy", "same-origin"),
    ("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()"),
    ("Server", "NexusSentinel"),  # wsgiref would otherwise send its exact Python version
]
if os.environ.get("NEXUS_SENTINEL_SECURE_COOKIES", "").strip() == "1":
    SECURITY_HEADERS.append(("Strict-Transport-Security", "max-age=31536000"))


class _ThreadingWSGIServer(ThreadingMixIn, WSGIServer):
    daemon_threads = True


class _QuietHandler(WSGIRequestHandler):
    # Don't advertise the exact Python version in the Server header.
    server_version = "NexusSentinel"
    sys_version = ""


def _allowed_hosts() -> set[str]:
    configured = os.environ.get("NEXUS_SENTINEL_ALLOWED_HOSTS", "")
    hosts = {"127.0.0.1", "localhost", "::1", "[::1]"}
    hosts.update(part.strip().lower() for part in configured.split(",") if part.strip())
    return hosts


class DashboardApp:
    def __init__(
        self,
        storage_path: str | Path | None = None,
        live_fetcher=None,
        legacy_json_path: str | Path | None = None,
    ) -> None:
        self._service = AnalysisService(
            storage_path=storage_path,
            live_fetcher=live_fetcher,
            legacy_json_path=legacy_json_path,
        )
        self._jobs = JobManager(self._service)
        self.auth = AuthManager(self._service.store)
        self._learning_lock = threading.Lock()

    @property
    def jobs(self) -> JobManager:
        return self._jobs

    def __call__(self, environ: dict, start_response) -> list[bytes]:
        path = environ.get("PATH_INFO", "/")
        method = environ.get("REQUEST_METHOD", "GET")

        if method not in {"GET", "POST"}:
            return self._json_response(
                start_response,
                405,
                {"error": "Only GET and POST requests are supported right now."},
            )

        rejection = _reject_unsafe_request(environ, method)
        if rejection is not None:
            status_code, message = rejection
            return self._json_response(start_response, status_code, {"error": message})

        # ---- sign-in and roles (see auth.py) ----
        if path == "/healthz":
            self._service.store.query_one("SELECT 1")
            return self._json_response(start_response, 200, {"status": "ok"})
        if path == "/styles.css":
            return self._file_response(start_response, "styles.css", "text/css")
        auth_on = self.auth.enabled()
        user = self.auth.user_for_token(self.auth.token_from_environ(environ)) if auth_on else dict(LOCAL_USER)
        environ["nexus.user"] = user
        environ["nexus.address"] = _client_address(environ)
        if path.startswith("/api/auth/"):
            return self._handle_auth(environ, start_response, path, method, auth_on, user)
        if path in ("/login", "/login.js"):
            if path == "/login.js":
                return self._file_response(start_response, "login.js", "application/javascript")
            if user is not None:
                return self._redirect(start_response, "/")
            return self._file_response(start_response, "login.html", "text/html")
        if user is None:
            if method == "GET" and (path == "/" or path.startswith("/reports/")):
                return self._redirect(start_response, "/login")
            return self._json_response(start_response, 401, {"error": "Please sign in.", "sign_in": True})
        needed = _required_role(path, method, environ)
        if not has_role(user, needed):
            self.auth.audit(user, "denied", f"{method} {path}", f"needs {needed}", environ["nexus.address"])
            return self._json_response(start_response, 403, {"error": f"Your role ({user['role']}) can't do this. Ask an admin for {needed} access."})
        if path.startswith("/api/admin/"):
            return self._handle_admin(environ, start_response, path, method, user)

        if path == "/":
            return self._file_response(start_response, "index.html", "text/html")
        if path == "/app.js":
            return self._file_response(
                start_response, "app.js", "application/javascript"
            )
        if path == "/campaigns.js":
            return self._file_response(
                start_response, "campaigns.js", "application/javascript"
            )
        if path in ("/alerts.js", "/account.js", "/admin.js"):
            return self._file_response(start_response, path[1:], "application/javascript")
        if path == "/api/analyze":
            return self._handle_analyze(environ, start_response)
        if path == "/api/analyze-batch":
            return self._handle_analyze_batch(environ, start_response)
        if path == "/api/jobs" or path.startswith("/api/jobs/"):
            return self._handle_jobs(environ, start_response, path, method)
        if (path.startswith("/api/reports/") or path.startswith("/reports/")) and method == "GET":
            return self._handle_report(environ, start_response, path)
        if path == "/api/feeds" and method == "GET":
            feeds = self._service.feeds
            return self._json_response(start_response, 200, {"feeds": feeds.status(), "matches": feeds.scan_matches(limit=100)})
        if path == "/api/feeds/refresh" and method == "POST":
            started = self._service.feeds.refresh_in_background(on_refresh=self._service.alerts.on_feed_refresh)
            if started:
                self._audit(environ, "feed_refresh")
            return self._json_response(start_response, 202 if started else 409, {"started": started, "feeds": self._service.feeds.status()})
        if path.startswith(("/api/alerts", "/api/watchlist")):
            return self._handle_alerts(environ, start_response, path, method)
        if path.startswith("/api/stix/") and method == "GET":
            return self._handle_stix(environ, start_response, path)
        if path == "/api/feedback" or path.startswith("/api/feedback/"):
            return self._handle_feedback(environ, start_response, path, method)
        if path.startswith(("/api/campaigns", "/api/domains/", "/api/relationships")) and method == "GET":
            return self._handle_graph(environ, start_response, path)
        if path == "/api/similar-groups":
            return self._json_response(
                start_response,
                200,
                {
                    "similar_groups": self._service.list_similar_groups(),
                    "overview": self._service.overview(),
                },
            )
        if path == "/api/threatlens":
            query = parse_qs(environ.get("QUERY_STRING", ""))
            return self._json_response(
                start_response,
                200,
                {"threatlens": self._service.threatlens_summary(_parse_range_days(query))},
            )
        if path == "/api/threatlens/download":
            query = parse_qs(environ.get("QUERY_STRING", ""))
            return self._json_download_response(
                start_response,
                200,
                {"threatlens": self._service.threatlens_summary(_parse_range_days(query))},
                filename="nexus-sentinel-threatlens-report.json",
            )
        if path == "/api/model-report":
            return self._json_response(
                start_response,
                200,
                {"model_report": get_model_report()},
            )
        if path == "/api/model-report/download":
            return self._json_download_response(
                start_response,
                200,
                {"model_report": get_model_report()},
                filename="nexus-sentinel-model-report.json",
            )
        return self._json_response(start_response, 404, {"error": "Not found"})

    # ---------------------------------------------------------------- auth
    def _audit(self, environ: dict, action: str, target: str = "", detail: str = "") -> None:
        self.auth.audit(environ.get("nexus.user"), action, target, detail, environ.get("nexus.address", ""))

    def _handle_auth(self, environ: dict, start_response, path: str, method: str, auth_on: bool, user) -> list[bytes]:
        address = environ["nexus.address"]
        if path == "/api/auth/me" and method == "GET":
            return self._json_response(
                start_response, 200 if user else 401, {"auth_enabled": auth_on, "user": user, "roles": list(ROLES)}
            )
        if path == "/api/auth/login" and method == "POST":
            if not auth_on:
                return self._json_response(start_response, 400, {"error": "Sign-in is not switched on."})
            try:
                payload = self._read_json_body(environ)
                signed_in, token = self.auth.login(str(payload.get("username", "")), str(payload.get("password", "")), address)
            except AuthError as error:
                return self._json_response(start_response, 401, {"error": str(error)})
            except ValueError as error:
                return self._json_response(start_response, 400, {"error": str(error)})
            return self._json_response(start_response, 200, {"user": signed_in}, [("Set-Cookie", self.auth.session_cookie(token))])
        if path == "/api/auth/logout" and method == "POST":
            if user and auth_on:
                self.auth.audit(user, "logout", user["username"], "", address)
            self.auth.logout(self.auth.token_from_environ(environ))
            return self._json_response(start_response, 200, {"signed_out": True}, [("Set-Cookie", self.auth.clear_cookie())])
        if path == "/api/auth/password" and method == "POST":
            if not user or user.get("local"):
                return self._json_response(start_response, 401, {"error": "Please sign in."})
            try:
                payload = self._read_json_body(environ)
                if not self.auth.confirm_password(user["username"], str(payload.get("current_password", "")), address):
                    raise AuthError("The current password is wrong (or there were too many tries).")
                self.auth.set_password(user["username"], str(payload.get("new_password", "")))
            except AuthError as error:
                return self._json_response(start_response, 400, {"error": str(error)})
            except ValueError as error:
                return self._json_response(start_response, 400, {"error": str(error)})
            self.auth.audit(user, "password_changed", user["username"], "own password", address)
            return self._json_response(start_response, 200, {"changed": True, "sign_in": True}, [("Set-Cookie", self.auth.clear_cookie())])
        return self._json_response(start_response, 404, {"error": "Not found."})

    def _handle_admin(self, environ: dict, start_response, path: str, method: str, user: dict) -> list[bytes]:
        if path == "/api/admin/users" and method == "GET":
            return self._json_response(start_response, 200, {"users": self.auth.list_users(), "auth_enabled": self.auth.enabled()})
        if path in ("/api/admin/users", "/api/admin/users/update") and method == "POST":
            try:
                payload = self._read_json_body(environ)
                username = str(payload.get("username", "")).strip().lower()
                if path == "/api/admin/users":
                    created = self.auth.create_user(username, str(payload.get("password", "")), str(payload.get("role", "viewer")))
                    self._audit(environ, "user_created", created["username"], f"role {created['role']}")
                else:
                    if username == str(user.get("username")) and ("role" in payload or payload.get("disabled")):
                        raise AuthError("You can't change your own role or disable yourself.")
                    if "role" in payload:
                        self.auth.set_role(username, str(payload["role"]))
                        self._audit(environ, "role_changed", username, f"role {payload['role']}")
                    if "disabled" in payload:
                        self.auth.set_disabled(username, bool(payload["disabled"]))
                        self._audit(environ, "user_disabled" if payload["disabled"] else "user_enabled", username)
                    if payload.get("password"):
                        self.auth.set_password(username, str(payload["password"]))
                        self._audit(environ, "password_reset", username)
            except (AuthError, ValueError) as error:
                return self._json_response(start_response, 400, {"error": str(error)})
            return self._json_response(start_response, 200, {"users": self.auth.list_users(), "auth_enabled": self.auth.enabled()})
        if path == "/api/admin/audit" and method == "GET":
            query = parse_qs(environ.get("QUERY_STRING", ""))
            return self._json_response(
                start_response, 200, {"entries": self.auth.audit_entries(_int_param(query, "limit", 200)), "chain": self.auth.verify_audit_chain()}
            )
        if path == "/api/admin/learn-weights" and method == "POST":
            try:
                payload = self._read_json_body(environ)
            except ValueError:
                payload = {}
            if payload.get("reset"):
                from nexus_sentinel.weight_learning import reset

                switched = reset()
                self._audit(environ, "learning_reset", "", "switched off" if switched else "nothing to switch off")
                return self._json_response(start_response, 200, {"reset": switched, "learning": review_learning_status()})
            if not self._learning_lock.acquire(blocking=False):
                return self._json_response(start_response, 409, {"error": "Learning is already running."})
            self._audit(environ, "learning_started")
            threading.Thread(target=self._learn_weights, args=(dict(user), environ["nexus.address"]), daemon=True).start()
            return self._json_response(start_response, 202, {"started": True})
        return self._json_response(start_response, 404, {"error": "Not found."})

    def _learn_weights(self, user: dict, address: str) -> None:
        from nexus_sentinel.ml import engine_model_id
        from nexus_sentinel.weight_learning import NotEnoughReviews, learn

        try:
            result = learn(self._service.store, model_id=engine_model_id())
            detail = f"{result['examples']} examples; {'adopted' if result['adopted'] else 'not adopted (expert weights predict as well)'}"
        except NotEnoughReviews as error:
            detail = f"not enough reviews: {error}"
        except Exception as error:  # recorded, never raised into the server
            detail = f"failed: {error}"
        finally:
            self._learning_lock.release()
        self.auth.audit(user, "learning_finished", "", detail, address)

    def _redirect(self, start_response, location: str) -> list[bytes]:
        start_response("303 See Other", [("Location", location), *SECURITY_HEADERS])
        return [b""]

    def _handle_analyze(self, environ: dict, start_response) -> list[bytes]:
        query = parse_qs(environ.get("QUERY_STRING", ""))
        raw_url = (query.get("url") or [""])[0].strip()
        private_scan = (query.get("private") or ["1"])[0].strip().lower() in {
            "1",
            "true",
            "yes",
            "on",
        }

        if not raw_url:
            return self._json_response(
                start_response, 400, {"error": "A url query parameter is required."}
            )

        url = _normalize_submitted_url(raw_url)
        if not url:
            return self._json_response(
                start_response,
                400,
                {"error": "Enter a full URL or link, such as https://example.com"},
            )

        record = self._service.analyze(url, save=not private_scan)
        payload = record.to_dict()
        # Relationships are computed against saved history even for private
        # scans; the private scan itself is never stored.
        payload["relationships"] = self._service.graph.related_for_record(payload)
        return self._json_response(start_response, 200, payload)

    def _handle_analyze_batch(self, environ: dict, start_response) -> list[bytes]:
        if environ.get("REQUEST_METHOD", "GET") != "POST":
            return self._json_response(
                start_response,
                405,
                {"error": "Batch analysis requires a POST request."},
            )

        try:
            payload = self._read_json_body(environ)
        except ValueError as error:
            return self._json_response(start_response, 400, {"error": str(error)})

        csv_text = str(payload.get("csv_text", "")).strip()
        private_scan = bool(payload.get("private", True))
        if not private_scan and not has_role(environ.get("nexus.user"), "analyst"):
            return self._json_response(start_response, 403, {"error": "Saving results to the shared history needs the analyst role."})

        if not csv_text:
            return self._json_response(
                start_response,
                400,
                {"error": "Upload a CSV file with at least one URL."},
            )

        try:
            urls = _extract_urls_from_csv_text(csv_text, limit=SYNC_BATCH_LIMIT)
        except ValueError as error:
            return self._json_response(start_response, 400, {"error": str(error)})

        results = self._service.analyze_batch(urls, save=not private_scan)
        summary = {
            "total_urls": len(results),
            "safe": sum(1 for result in results if result.classification == "safe"),
            "suspicious": sum(
                1 for result in results if result.classification == "suspicious"
            ),
            "phishing": sum(
                1 for result in results if result.classification == "phishing"
            ),
            "saved_to_history": not private_scan,
        }
        return self._json_response(
            start_response,
            200,
            {
                "results": [record.to_dict() for record in results],
                "summary": summary,
                "overview": self._service.overview(),
            },
        )

    def _handle_jobs(self, environ: dict, start_response, path: str, method: str) -> list[bytes]:
        parts = [part for part in path.split("/") if part][2:]  # after api/jobs
        query = parse_qs(environ.get("QUERY_STRING", ""))

        if not parts:
            if method == "GET":
                return self._json_response(start_response, 200, {"jobs": self._jobs.list_jobs(), "limits": self._job_limits()})
            return self._create_job(environ, start_response)

        job_id = parts[0]
        action = parts[1] if len(parts) > 1 else ""
        if self._jobs.get(job_id) is None:
            return self._json_response(start_response, 404, {"error": "Job not found."})

        if action == "" and method == "GET":
            return self._json_response(start_response, 200, {"job": self._jobs.get(job_id)})
        if action == "cancel" and method == "POST":
            self._audit(environ, "job_cancelled", job_id)
            return self._json_response(start_response, 200, {"job": self._jobs.cancel(job_id)})
        if action == "results" and method == "GET":
            return self._json_response(
                start_response,
                200,
                self._jobs.results(
                    job_id,
                    offset=_int_param(query, "offset", 0),
                    limit=_int_param(query, "limit", 100),
                    classification=(query.get("classification") or [None])[0],
                    sort=(query.get("sort") or ["score_desc"])[0],
                ),
            )
        if action == "download" and method == "GET":
            fmt = (query.get("format") or ["csv"])[0]
            self._audit(environ, "export", f"job {job_id}", fmt)
            if fmt == "jsonl":
                body, content_type, extension = self._jobs.stream_jsonl(job_id), "application/x-ndjson", "jsonl"
            else:
                body, content_type, extension = self._jobs.stream_csv(job_id), "text/csv; charset=utf-8", "csv"
            start_response(
                "200 OK",
                [
                    ("Content-Type", content_type),
                    ("Content-Disposition", f'attachment; filename="nexus-sentinel-{job_id}.{extension}"'),
                    *SECURITY_HEADERS,
                ],
            )
            return body
        return self._json_response(start_response, 404, {"error": "Not found"})

    def _handle_alerts(self, environ: dict, start_response, path: str, method: str) -> list[bytes]:
        alerts = self._service.alerts
        if path == "/api/alerts" and method == "GET":
            query = parse_qs(environ.get("QUERY_STRING", ""))
            unread_only = (query.get("unread") or [""])[0] == "1"
            return self._json_response(
                start_response,
                200,
                {
                    "alerts": alerts.list(limit=200, unread_only=unread_only),
                    "unread": alerts.unread_count(),
                    "watchlist": alerts.watchlist(),
                    "webhook": bool(alerts.webhook_url),
                },
            )
        if path == "/api/alerts/read" and method == "POST":
            try:
                payload = self._read_json_body(environ)
            except ValueError as error:
                return self._json_response(start_response, 400, {"error": str(error)})
            raw_id = payload.get("id")
            if raw_id is not None and (isinstance(raw_id, bool) or not isinstance(raw_id, int)):
                return self._json_response(start_response, 400, {"error": "id must be a number."})
            changed = alerts.mark_read(raw_id)
            if raw_id is None:
                self._audit(environ, "alerts_read_all", "", f"{changed} alerts")
            return self._json_response(start_response, 200, {"changed": changed, "unread": alerts.unread_count()})
        if path == "/api/watchlist" and method == "POST":
            try:
                payload = self._read_json_body(environ)
                entry = alerts.watch(str(payload.get("domain", "")), str(payload.get("note", "")))
            except ValueError as error:
                return self._json_response(start_response, 400, {"error": str(error)})
            self._audit(environ, "watch_added", entry["domain"])
            return self._json_response(start_response, 201, {"watch": entry, "watchlist": alerts.watchlist()})
        if path == "/api/watchlist/remove" and method == "POST":
            try:
                payload = self._read_json_body(environ)
            except ValueError as error:
                return self._json_response(start_response, 400, {"error": str(error)})
            removed = alerts.unwatch(str(payload.get("domain", "")))
            if removed:
                self._audit(environ, "watch_removed", str(payload.get("domain", "")))
            return self._json_response(start_response, 200 if removed else 404, {"removed": removed, "watchlist": alerts.watchlist()})
        return self._json_response(start_response, 404, {"error": "Not found."})

    def _handle_feedback(self, environ: dict, start_response, path: str, method: str) -> list[bytes]:
        feedback = self._service.feedback
        query = parse_qs(environ.get("QUERY_STRING", ""))
        if path == "/api/feedback" and method == "GET":
            label = (query.get("label") or [""])[0] or None
            try:
                limit = int((query.get("limit") or ["100"])[0])
                offset = int((query.get("offset") or ["0"])[0])
            except ValueError:
                return self._json_response(start_response, 400, {"error": "limit and offset must be numbers."})
            return self._json_response(
                start_response, 200, {"feedback": feedback.list(limit=limit, offset=offset, label=label), "summary": feedback.summary(), "learning": review_learning_status()}
            )
        if path == "/api/feedback" and method == "POST":
            try:
                payload = self._read_json_body(environ)
            except ValueError as error:
                return self._json_response(start_response, 400, {"error": str(error)})
            url = str(payload.get("url", "")).strip()
            record = self._latest_saved_record(url)
            if record is None and payload.get("engine_classification") in ("safe", "suspicious", "phishing"):
                # Private scans are not saved; the dashboard sends the verdict it showed.
                record = {"classification": payload["engine_classification"], "risk_engine": {"probability": payload.get("engine_probability")}}
            user = environ.get("nexus.user") or {}
            try:
                entry = feedback.add(
                    url,
                    str(payload.get("label", "")),
                    scope=str(payload.get("scope", "url")),
                    note=str(payload.get("note", "")),
                    # Signed-in users can't put someone else's name on a review.
                    analyst=str(payload.get("analyst", "")) if user.get("local") else str(user.get("username", "")),
                    record=record,
                )
            except ValueError as error:
                return self._json_response(start_response, 400, {"error": str(error)})
            self._audit(environ, "review_added", entry.get("url") or entry.get("domain", ""), f"{entry['label']} ({entry['scope']})")
            return self._json_response(start_response, 201, {"feedback": entry, "summary": feedback.summary()})
        if path == "/api/feedback/export.csv" and method == "GET":
            self._audit(environ, "export", "reviews csv")
            buffer = StringIO()
            writer = csv.writer(buffer)
            writer.writerow(["URLs", "Labels"])
            for url, label in feedback.export_rows():
                # Only real web URLs: they cannot start a spreadsheet formula,
                # and the file stays usable as a training dataset.
                if url.lower().startswith(("http://", "https://")):
                    writer.writerow([url, label])
            body = buffer.getvalue().encode("utf-8")
            start_response(
                "200 OK",
                [
                    ("Content-Type", "text/csv; charset=utf-8"),
                    ("Content-Disposition", 'attachment; filename="nexus-sentinel-analyst-labels.csv"'),
                    ("Content-Length", str(len(body))),
                    *SECURITY_HEADERS,
                ],
            )
            return [body]
        parts = path.split("/")
        if len(parts) == 5 and parts[4] == "retract" and method == "POST":
            try:
                feedback_id = int(parts[3])
            except ValueError:
                return self._json_response(start_response, 404, {"error": "Feedback not found."})
            if not feedback.retract(feedback_id):
                return self._json_response(start_response, 404, {"error": "Feedback not found or already retracted."})
            self._audit(environ, "review_retracted", str(feedback_id))
            return self._json_response(start_response, 200, {"retracted": feedback_id, "summary": feedback.summary()})
        return self._json_response(start_response, 404, {"error": "Not found."})

    def _handle_report(self, environ: dict, start_response, path: str) -> list[bytes]:
        parts = [part for part in path.split("/") if part]
        if parts[0] == "api":
            parts = parts[1:]
        if len(parts) != 3 or parts[1] not in ("domain", "campaign"):
            return self._json_response(start_response, 404, {"error": "Not found."})
        kind, subject = parts[1], unquote(parts[2]).strip().lower()[:253]
        report = reports.domain_report(self._service, subject) if kind == "domain" else reports.campaign_report(self._service, subject)
        if report is None:
            return self._json_response(start_response, 404, {"error": f"No saved {kind} named {subject}."})
        safe_name = "".join(ch if ch.isalnum() or ch in ".-_" else "_" for ch in subject)
        if path.startswith("/reports/"):
            body = reports.to_html(report).encode("utf-8")
            start_response("200 OK", [("Content-Type", "text/html; charset=utf-8"), ("Content-Length", str(len(body))), *SECURITY_HEADERS])
            return [body]
        if (parse_qs(environ.get("QUERY_STRING", "")).get("format") or ["json"])[0] == "md":
            body = reports.to_markdown(report).encode("utf-8")
            start_response(
                "200 OK",
                [
                    ("Content-Type", "text/markdown; charset=utf-8"),
                    ("Content-Disposition", f'attachment; filename="nexus-sentinel-{kind}-{safe_name}.md"'),
                    ("Content-Length", str(len(body))),
                    *SECURITY_HEADERS,
                ],
            )
            return [body]
        return self._json_response(start_response, 200, {"report": report})

    def _handle_stix(self, environ: dict, start_response, path: str) -> list[bytes]:
        """STIX 2.1 bundles: /api/stix/feed?range=7|30|all, /api/stix/domain/<d>, /api/stix/campaign/<id>; ?tlp=white|green|amber|red."""
        query = parse_qs(environ.get("QUERY_STRING", ""))
        tlp = (query.get("tlp") or ["amber"])[0].lower()
        if tlp not in stix_export.TLP:
            return self._json_response(start_response, 400, {"error": "tlp must be white, green, amber or red."})
        parts = [part for part in path.split("/") if part][2:]  # after api/stix
        if parts == ["feed"]:
            bundle = stix_export.feed_bundle(self._service, _parse_range_days(query), tlp)
            name = "feed"
        elif len(parts) == 2 and parts[0] in ("domain", "campaign"):
            subject = unquote(parts[1]).strip().lower()[:253]
            builder = stix_export.domain_bundle if parts[0] == "domain" else stix_export.campaign_bundle
            bundle = builder(self._service, subject, tlp)
            name = f"{parts[0]}-" + "".join(ch if ch.isalnum() or ch in ".-_" else "_" for ch in subject)
        else:
            return self._json_response(start_response, 404, {"error": "Not found."})
        if bundle is None:
            return self._json_response(
                start_response, 404, {"error": "Nothing to export: no saved phishing or suspicious results here (websites marked safe by a reviewer are never exported)."}
            )
        self._audit(environ, "export", f"stix {name}", f"tlp {tlp}")
        body = json.dumps(bundle, indent=2).encode("utf-8")
        start_response(
            "200 OK",
            [
                ("Content-Type", "application/stix+json;version=2.1"),
                ("Content-Disposition", f'attachment; filename="nexus-sentinel-stix-{name}.json"'),
                ("Content-Length", str(len(body))),
                *SECURITY_HEADERS,
            ],
        )
        return [body]

    def _latest_saved_record(self, url: str) -> dict[str, object] | None:
        if not url:
            return None
        row = self._service.store.query_one("SELECT record_json FROM scans WHERE url = ? ORDER BY id DESC LIMIT 1", (url,))
        return json.loads(row["record_json"]) if row else None

    def _handle_graph(self, environ: dict, start_response, path: str) -> list[bytes]:
        graph = self._service.graph
        parts = [part for part in path.split("/") if part][1:]  # drop "api"
        query = parse_qs(environ.get("QUERY_STRING", ""))

        if parts == ["campaigns"]:
            return self._json_response(start_response, 200, {"campaigns": graph.campaigns(), "overview": graph.overview()})
        if len(parts) >= 2 and parts[0] == "campaigns":
            if len(parts) == 3 and parts[2] == "graph":
                if graph.campaign(parts[1]) is None:
                    return self._json_response(start_response, 404, {"error": "Campaign not found."})
                return self._json_response(start_response, 200, {"graph": graph.subgraph(campaign_id=parts[1])})
            campaign = graph.campaign(parts[1])
            if campaign is None:
                return self._json_response(start_response, 404, {"error": "Campaign not found."})
            return self._json_response(start_response, 200, {"campaign": campaign})
        if parts == ["relationships", "explain"]:
            first = (query.get("a") or [""])[0].strip()
            second = (query.get("b") or [""])[0].strip()
            if not first or not second:
                return self._json_response(start_response, 400, {"error": "Both a and b domains are required."})
            return self._json_response(start_response, 200, {"relationship": graph.explain(first, second)})
        if len(parts) == 3 and parts[0] == "domains":
            domain = parts[1].strip().lower()[:253]
            if parts[2] == "history":
                return self._json_response(start_response, 200, {"history": graph.domain_history(domain)})
            if parts[2] == "related":
                return self._json_response(start_response, 200, {"domain": domain, "related": graph.related(domain)})
            if parts[2] == "graph":
                return self._json_response(start_response, 200, {"graph": graph.subgraph(domain=domain)})
        return self._json_response(start_response, 404, {"error": "Not found"})

    def _create_job(self, environ: dict, start_response) -> list[bytes]:
        try:
            payload = self._read_json_body(environ)
        except ValueError as error:
            return self._json_response(start_response, 400, {"error": str(error)})
        csv_text = str(payload.get("csv_text", "")).strip()
        if not csv_text:
            return self._json_response(start_response, 400, {"error": "Upload a CSV file with at least one URL."})
        mode = str(payload.get("mode", "quick"))
        save = not bool(payload.get("private", True))
        try:
            urls = _extract_urls_from_csv_text(csv_text, limit=self._jobs.limits.quick_max_urls * 2)
            job = self._jobs.submit(
                urls,
                mode=mode,
                save=save,
                source_name=str(payload.get("source_name", "")),
            )
        except (ValueError, JobError) as error:
            return self._json_response(start_response, 400, {"error": str(error)})
        self._audit(environ, "job_created", str(job.get("id", "")), f"{len(urls)} links, {mode}, {'saved' if save else 'not saved'}")
        return self._json_response(start_response, 202, {"job": job})

    def _job_limits(self) -> dict[str, object]:
        limits = self._jobs.limits
        return {
            "quick_max_urls": limits.quick_max_urls,
            "live_max_urls": limits.live_max_urls,
            "recommended_urls": limits.recommended_urls,
            "live_available": self._service.has_live_fetcher,
            "sync_max_urls": SYNC_BATCH_LIMIT,
        }

    def _file_response(
        self, start_response, filename: str, content_type: str
    ) -> list[bytes]:
        body = (ASSET_DIR / filename).read_bytes()
        start_response(
            "200 OK",
            [("Content-Type", f"{content_type}; charset=utf-8"), *SECURITY_HEADERS],
        )
        return [body]

    def _json_response(
        self, start_response, status_code: int, payload: dict[str, object], extra_headers: list | None = None
    ) -> list[bytes]:
        return self._json_download_response(
            start_response,
            status_code,
            payload,
            filename=None,
            extra_headers=extra_headers,
        )

    def _json_download_response(
        self,
        start_response,
        status_code: int,
        payload: dict[str, object],
        filename: str | None,
        extra_headers: list | None = None,
    ) -> list[bytes]:
        body = json.dumps(payload).encode("utf-8")
        status_text = f"{status_code} {HTTPStatus(status_code).phrase}"
        headers = [("Content-Type", "application/json"), *SECURITY_HEADERS, *(extra_headers or [])]
        if filename:
            headers.append(
                ("Content-Disposition", f'attachment; filename="{filename}"')
            )
        start_response(status_text, headers)
        return [body]

    def _read_json_body(self, environ: dict) -> dict[str, object]:
        raw_length = environ.get("CONTENT_LENGTH", "")
        try:
            content_length = int(raw_length) if raw_length else 0
        except (TypeError, ValueError):
            content_length = 0

        if content_length > MAX_REQUEST_BYTES:
            raise ValueError("Request body is too large (limit is 10 MB).")
        body = environ["wsgi.input"].read(min(content_length, MAX_REQUEST_BYTES) or 0)
        if not body:
            raise ValueError("Request body is required.")

        try:
            payload = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise ValueError("Request body must be valid JSON.") from error

        if not isinstance(payload, dict):
            raise ValueError("Request body must be a JSON object.")
        return payload


def main() -> None:
    # The old JSON history (if any) is imported into SQLite on first run.
    # NEXUS_SENTINEL_DB_PATH points at another database (e.g. a clean demo).
    storage_path = Path(os.environ.get("NEXUS_SENTINEL_DB_PATH", "").strip() or DEFAULT_STORAGE_PATH)
    app = DashboardApp(
        storage_path=storage_path,
        live_fetcher=run_live_checks,
        legacy_json_path=LEGACY_HISTORY_PATH,
    )
    # Threat feeds refresh in the background (NEXUS_SENTINEL_FEEDS=off to disable).
    if os.environ.get("NEXUS_SENTINEL_FEEDS", "on").strip().lower() not in ("off", "0", "false"):
        app._service.feeds.start_scheduler(on_refresh=app._service.alerts.on_feed_refresh)
    # Periodic alert checks: campaigns, stale feeds, drift (NEXUS_SENTINEL_ALERTS=off to disable).
    if os.environ.get("NEXUS_SENTINEL_ALERTS", "on").strip().lower() not in ("off", "0", "false"):
        app._service.alerts.start_scheduler()
    host, port = _pick_available_address(DEFAULT_HOST, DEFAULT_PORT)
    with make_server(host, port, app, server_class=_ThreadingWSGIServer, handler_class=_QuietHandler) as server:
        print(f"Nexus Sentinel dashboard running on http://{host}:{port}")
        server.serve_forever()


ANALYST_POST_PREFIXES = ("/api/feedback", "/api/watchlist", "/api/alerts/read", "/api/jobs")
ANALYST_GET_PREFIXES = ("/api/stix/", "/api/feedback/export.csv")


def _required_role(path: str, method: str, environ: dict) -> str:
    """Minimum role per route. Checks that depend on the request body (saving a
    batch) are made in the handlers."""
    if path.startswith("/api/admin/") or (path == "/api/feeds/refresh"):
        return "admin"
    if method == "POST" and path.startswith(ANALYST_POST_PREFIXES):
        return "analyst"
    if method == "GET" and (path.startswith(ANALYST_GET_PREFIXES) or (path.startswith("/api/jobs/") and path.endswith("/download"))):
        return "analyst"  # bulk exports of saved intelligence
    if path == "/api/analyze":
        private = (parse_qs(environ.get("QUERY_STRING", "")).get("private") or ["1"])[0].strip().lower()
        if private not in {"1", "true", "yes", "on"}:
            return "analyst"  # saving to the shared history
    return "viewer"


def _client_address(environ: dict) -> str:
    # Behind a reverse proxy every request comes from the proxy; with
    # NEXUS_SENTINEL_TRUST_PROXY=1 the address the proxy appended is used instead.
    if os.environ.get("NEXUS_SENTINEL_TRUST_PROXY", "").strip() == "1":
        forwarded = str(environ.get("HTTP_X_FORWARDED_FOR") or "").split(",")[-1].strip()
        if forwarded:
            return forwarded[:64]
    return str(environ.get("REMOTE_ADDR") or "")[:64]


def _reject_unsafe_request(environ: dict, method: str) -> tuple[int, str] | None:
    # DNS-rebinding defence: a malicious site that points its own hostname at
    # 127.0.0.1 would arrive with its hostname in the Host header.
    host_header = str(environ.get("HTTP_HOST") or environ.get("SERVER_NAME") or "")
    hostname = host_header.rsplit(":", 1)[0] if not host_header.startswith("[") else host_header.split("]")[0] + "]"
    if hostname.lower() not in _allowed_hosts():
        return 403, "This host name is not allowed. Set NEXUS_SENTINEL_ALLOWED_HOSTS to permit it."

    # Browsers label every request with Sec-Fetch-Site. The API only answers
    # this site's own pages or a typed address, never another site (including
    # other apps on localhost), so GETs that save (analyze?private=0) or export
    # can't be triggered from elsewhere even while sign-in is off.
    path = str(environ.get("PATH_INFO") or "")
    fetch_site = str(environ.get("HTTP_SEC_FETCH_SITE") or "").strip().lower()
    if path.startswith("/api/") and fetch_site in ("cross-site", "same-site"):
        return 403, "Requests from other websites are not allowed."

    if method == "POST":
        # A browser always sends Origin on cross-site POSTs: refuse foreign ones.
        origin = str(environ.get("HTTP_ORIGIN") or "").strip()
        if origin and origin != "null":
            origin_host = (urlparse(origin).hostname or "").lower()
            if origin_host not in {host.strip("[]") for host in _allowed_hosts()} or origin_host != hostname.lower().strip("[]"):
                return 403, "Cross-site requests are not allowed."
        elif origin == "null":
            return 403, "Cross-site requests are not allowed."
        # Browsers cannot send cross-site application/json without a CORS
        # preflight (which this server never approves), so this blocks CSRF.
        content_type = str(environ.get("CONTENT_TYPE") or "").split(";", 1)[0].strip().lower()
        if content_type != "application/json":
            return 415, "POST requests must use Content-Type: application/json."
        try:
            declared = int(environ.get("CONTENT_LENGTH") or 0)
        except ValueError:
            declared = 0
        if declared > MAX_REQUEST_BYTES:
            return 413, "Request body is too large (limit is 10 MB)."
    return None


def _pick_available_address(host: str, starting_port: int) -> tuple[str, int]:
    for port in range(starting_port, starting_port + 20):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if sock.connect_ex((host, port)) != 0:
                return host, port
    raise RuntimeError("No open port found between 9010 and 9029.")


def _normalize_submitted_url(url: str) -> str | None:
    trimmed = url.strip()
    if not trimmed:
        return None

    try:
        parsed = urlparse(trimmed if "://" in trimmed else f"https://{trimmed}")
    except ValueError:
        return None

    hostname = parsed.hostname or ""
    if not hostname:
        return None
    if parsed.scheme not in {"http", "https"}:
        return None
    if hostname == "localhost" or "." in hostname:
        return parsed.geturl()
    try:
        ip_address(hostname)
    except ValueError:
        return None
    return parsed.geturl()


def _extract_urls_from_csv_text(csv_text: str, limit: int = SYNC_BATCH_LIMIT) -> list[str]:
    reader = csv.reader(StringIO(csv_text))
    urls: list[str] = []

    for row in reader:
        for cell in row:
            normalized = _normalize_submitted_url(cell)
            if normalized:
                urls.append(normalized)
                if len(urls) > limit:
                    raise ValueError(
                        f"Upload up to {limit:,} URLs at a time."
                        + (" Use a background job for larger lists." if limit == SYNC_BATCH_LIMIT else "")
                    )

    if not urls:
        raise ValueError("No valid URLs were found in the CSV file.")

    return urls


def _int_param(query: dict[str, list[str]], name: str, default: int) -> int:
    try:
        return int((query.get(name) or [default])[0])
    except (TypeError, ValueError):
        return default


def _parse_range_days(query: dict[str, list[str]]) -> int | None:
    raw_value = (query.get("range") or ["all"])[0].strip().lower()
    if raw_value in {"", "all"}:
        return None
    if raw_value not in {"7", "30"}:
        return None
    return int(raw_value)


if __name__ == "__main__":
    main()
