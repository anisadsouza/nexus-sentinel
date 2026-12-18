"""Final security tests (batch 6, step 7): route permissions, CSRF, XSS,
SSRF on the alert webhook, session handling, headers and input handling.
See docs/SECURITY_TESTING.md for the full list and the results."""
import json
import re
import socket
import unittest
from pathlib import Path
from unittest.mock import patch

from nexus_sentinel import alerts as alerts_module
from nexus_sentinel import auth
from nexus_sentinel.netsafe import UnsafeTargetError
from nexus_sentinel.web import DashboardApp
from tests.test_auth import PASSWORD, call, header

WEBAPP = Path(__file__).resolve().parent.parent / "nexus_sentinel" / "webapp"

# Every route the server answers: (method, path, query, payload).
ROUTES = [
    ("GET", "/", "", None),
    ("GET", "/app.js", "", None),
    ("GET", "/campaigns.js", "", None),
    ("GET", "/alerts.js", "", None),
    ("GET", "/account.js", "", None),
    ("GET", "/admin.js", "", None),
    ("GET", "/api/analyze", "url=https://example.com/", None),
    ("POST", "/api/analyze-batch", "", {"csv_text": "https://example.com/"}),
    ("GET", "/api/jobs", "", None),
    ("POST", "/api/jobs", "", {"csv_text": "https://example.com/"}),
    ("GET", "/api/jobs/x", "", None),
    ("POST", "/api/jobs/x/cancel", "", {}),
    ("GET", "/api/jobs/x/results", "", None),
    ("GET", "/api/jobs/x/download", "", None),
    ("GET", "/api/reports/domain/example.com", "", None),
    ("GET", "/reports/domain/example.com", "", None),
    ("GET", "/api/feeds", "", None),
    ("POST", "/api/feeds/refresh", "", {}),
    ("GET", "/api/alerts", "", None),
    ("POST", "/api/alerts/read", "", {}),
    ("POST", "/api/watchlist", "", {"domain": "example.com"}),
    ("POST", "/api/watchlist/remove", "", {"domain": "example.com"}),
    ("GET", "/api/stix/feed", "", None),
    ("GET", "/api/feedback", "", None),
    ("POST", "/api/feedback", "", {"url": "https://example.com/", "label": "phishing"}),
    ("POST", "/api/feedback/1/retract", "", {}),
    ("GET", "/api/feedback/export.csv", "", None),
    ("GET", "/api/campaigns", "", None),
    ("GET", "/api/campaigns/x", "", None),
    ("GET", "/api/domains/example.com/history", "", None),
    ("GET", "/api/relationships/explain", "a=a.com&b=b.com", None),
    ("GET", "/api/similar-groups", "", None),
    ("GET", "/api/threatlens", "", None),
    ("GET", "/api/threatlens/download", "", None),
    ("GET", "/api/model-report", "", None),
    ("GET", "/api/model-report/download", "", None),
    ("GET", "/api/admin/users", "", None),
    ("POST", "/api/admin/users", "", {}),
    ("POST", "/api/admin/users/update", "", {}),
    ("GET", "/api/admin/audit", "", None),
    ("POST", "/api/admin/learn-weights", "", {"reset": True}),
    ("POST", "/api/auth/password", "", {}),
]
PUBLIC = {("GET", "/healthz"), ("GET", "/styles.css"), ("GET", "/login"), ("GET", "/login.js"), ("POST", "/api/auth/login"), ("POST", "/api/auth/logout")}
REQUIRED_HEADERS = ("Content-Security-Policy", "X-Content-Type-Options", "X-Frame-Options", "Referrer-Policy", "Cache-Control", "Cross-Origin-Resource-Policy")


class SecureApp(unittest.TestCase):
    def setUp(self) -> None:
        patcher = patch.object(auth, "PBKDF2_ITERATIONS", 1000)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.app = DashboardApp()
        self.app.auth.create_user("root", PASSWORD, "admin")
        self.app.auth.create_user("vic", PASSWORD, "viewer")

    def cookie(self, name="root"):
        _s, headers, _d = call(self.app, "POST", "/api/auth/login", {"username": name, "password": PASSWORD})
        return header(headers, "Set-Cookie").split(";")[0]


class RoutePermissionTests(SecureApp):
    def test_every_route_needs_sign_in(self) -> None:
        for method, path, query, payload in ROUTES:
            status, headers, _ = call(self.app, method, path, payload, query=query)
            if method == "GET" and (path == "/" or path.startswith("/reports/")):
                self.assertEqual((status, header(headers, "Location")), (303, "/login"), path)
            else:
                self.assertEqual(status, 401, f"{method} {path}")

    def test_only_listed_routes_are_public(self) -> None:
        for method, path in PUBLIC:
            payload = {"username": "x", "password": "y"} if method == "POST" else None
            status, _h, _d = call(self.app, method, path, payload)
            self.assertNotIn(status, (403, 404), f"{method} {path}")

    def test_viewer_matrix_is_complete(self) -> None:
        """Every route is either allowed for a viewer or refused with 403, never a server error."""
        cookie = self.cookie("vic")
        refused = set()
        for method, path, query, payload in ROUTES:
            status, _h, data = call(self.app, method, path, payload, cookie=cookie, query=query)
            self.assertLess(status, 500, f"{method} {path}: {data}")
            if status == 403:
                refused.add((method, path))
        expected = {
            ("POST", "/api/jobs"), ("POST", "/api/jobs/x/cancel"), ("GET", "/api/jobs/x/download"),
            ("POST", "/api/feeds/refresh"), ("POST", "/api/alerts/read"), ("POST", "/api/watchlist"),
            ("POST", "/api/watchlist/remove"), ("GET", "/api/stix/feed"), ("POST", "/api/feedback"),
            ("POST", "/api/feedback/1/retract"), ("GET", "/api/feedback/export.csv"), ("GET", "/api/admin/users"),
            ("POST", "/api/admin/users"), ("POST", "/api/admin/users/update"), ("GET", "/api/admin/audit"),
            ("POST", "/api/admin/learn-weights"),
        }
        self.assertEqual(refused, expected)

    def test_unknown_methods_and_paths(self) -> None:
        cookie = self.cookie()
        for method in ("PUT", "DELETE", "PATCH", "OPTIONS", "TRACE"):
            self.assertEqual(call(self.app, method, "/api/alerts", cookie=cookie)[0], 405)
        for path in ("/../nexus_sentinel/web.py", "/%2e%2e/web.py", "/app.js/../../web.py", "/webapp/index.html", "/.env", "/data/nexus_sentinel.db"):
            self.assertIn(call(self.app, "GET", path, cookie=cookie)[0], (404,), path)


class CsrfTests(SecureApp):
    def test_cross_site_requests_refused(self) -> None:
        cookie = self.cookie()
        for site in ("cross-site", "same-site"):
            status, _h, _d = call(self.app, "GET", "/api/analyze", cookie=cookie, query="url=https://example.com/&private=0", headers={"HTTP_SEC_FETCH_SITE": site})
            self.assertEqual(status, 403, site)
        for site in ("same-origin", "none"):
            status, _h, _d = call(self.app, "GET", "/api/alerts", cookie=cookie, headers={"HTTP_SEC_FETCH_SITE": site})
            self.assertEqual(status, 200, site)

    def test_cross_site_save_refused_without_sign_in(self) -> None:
        open_app = DashboardApp()  # sign-in off: the local admin
        status, _h, _d = call(open_app, "GET", "/api/analyze", query="url=https://example.com/&private=0", headers={"HTTP_SEC_FETCH_SITE": "cross-site"})
        self.assertEqual(status, 403)
        self.assertEqual(open_app._service.store.count_scans(), 0)

    def test_form_posts_and_foreign_hosts_refused(self) -> None:
        cookie = self.cookie()
        for content_type in ("application/x-www-form-urlencoded", "multipart/form-data", "text/plain"):
            status, _h, _d = call(self.app, "POST", "/api/watchlist", {"domain": "a.com"}, cookie=cookie, headers={"CONTENT_TYPE": content_type})
            self.assertEqual(status, 415, content_type)
        status, _h, _d = call(self.app, "GET", "/api/alerts", cookie=cookie, headers={"HTTP_HOST": "attacker.example"})
        self.assertEqual(status, 403)
        status, _h, _d = call(self.app, "POST", "/api/watchlist", {"domain": "a.com"}, cookie=cookie, origin="https://attacker.example")
        self.assertEqual(status, 403)

    def test_body_limits_and_bad_json(self) -> None:
        cookie = self.cookie()
        status, _h, _d = call(self.app, "POST", "/api/watchlist", {"domain": "a.com"}, cookie=cookie, headers={"CONTENT_LENGTH": str(50 * 1024 * 1024)})
        self.assertEqual(status, 413)
        for raw in (b"[1,2]", b"{not json", b"\xff\xfe"):
            status, _h, _d = call(self.app, "POST", "/api/watchlist", cookie=cookie, raw_body=raw)
            self.assertEqual(status, 400, raw)


class SessionTests(SecureApp):
    def test_session_fixation_and_token_handling(self) -> None:
        planted = "ns_session=attacker-chosen-value"
        self.assertEqual(call(self.app, "GET", "/api/alerts", cookie=planted)[0], 401)
        status, headers, data = call(self.app, "POST", "/api/auth/login", {"username": "root", "password": PASSWORD}, cookie=planted)
        issued = header(headers, "Set-Cookie").split(";")[0]
        self.assertNotEqual(issued, planted)
        self.assertNotIn(issued.split("=", 1)[1], json.dumps(data))  # token only in the cookie
        self.assertNotEqual(issued, self.cookie())  # fresh token per sign-in

    def test_tampered_and_oversized_tokens(self) -> None:
        cookie = self.cookie()
        name, token = cookie.split("=", 1)
        for bad in (token[:-1] + ("A" if token[-1] != "A" else "B"), token + "x", "x" * 5000, "", "' OR 1=1 --"):
            self.assertEqual(call(self.app, "GET", "/api/alerts", cookie=f"{name}={bad}")[0], 401)

    def test_sign_out_everywhere_on_role_change(self) -> None:
        viewer = self.cookie("vic")
        root = self.cookie()
        call(self.app, "POST", "/api/admin/users/update", {"username": "vic", "role": "analyst"}, cookie=root)
        self.assertEqual(call(self.app, "GET", "/api/alerts", cookie=viewer)[0], 401)

    def test_password_check_does_not_create_sessions(self) -> None:
        cookie = self.cookie("vic")
        before = self.app.auth.store.query_one("SELECT COUNT(*) AS n FROM sessions")["n"]
        call(self.app, "POST", "/api/auth/password", {"current_password": "wrong", "new_password": "x"}, cookie=cookie)
        self.assertEqual(self.app.auth.store.query_one("SELECT COUNT(*) AS n FROM sessions")["n"], before)

    def test_blocked_sign_in_does_no_hashing(self) -> None:
        for _ in range(auth.LOCK_FAILURES):
            call(self.app, "POST", "/api/auth/login", {"username": "root", "password": "wrong-password-xx"})
        with patch.object(auth, "verify_password", side_effect=AssertionError("hashed while blocked")):
            status, _h, _d = call(self.app, "POST", "/api/auth/login", {"username": "root", "password": PASSWORD})
        self.assertEqual(status, 401)


class HeaderTests(SecureApp):
    def test_headers_on_every_kind_of_response(self) -> None:
        cookie = self.cookie()
        cases = [
            ("GET", "/", None, cookie, ""),
            ("GET", "/login", None, None, ""),
            ("GET", "/", None, None, ""),  # redirect
            ("GET", "/api/alerts", None, None, ""),  # 401
            ("GET", "/api/nope", None, cookie, ""),  # 404
            ("PUT", "/api/alerts", None, cookie, ""),  # 405
            ("GET", "/api/feedback/export.csv", None, cookie, ""),  # download
            ("GET", "/api/admin/users", None, self.cookie("vic"), ""),  # 403
        ]
        for method, path, payload, auth_cookie, query in cases:
            _status, headers, _ = call(self.app, method, path, payload, cookie=auth_cookie, query=query)
            for name in REQUIRED_HEADERS:
                self.assertIsNotNone(header(headers, name), f"{name} missing on {method} {path}")
        csp = header(call(self.app, "GET", "/login")[1], "Content-Security-Policy")
        self.assertIn("script-src 'self'", csp)
        self.assertNotIn("unsafe-eval", csp)
        self.assertNotRegex(csp.split("script-src")[1].split(";")[0], "unsafe-inline")
        self.assertIn("frame-ancestors 'none'", csp)


class XssTests(SecureApp):
    PAYLOAD = '<img src=x onerror=alert(1)>"\'</script>'

    def test_stored_values_come_back_as_json_only(self) -> None:
        cookie = self.cookie()
        call(self.app, "POST", "/api/watchlist", {"domain": "kit-host.top", "note": self.PAYLOAD}, cookie=cookie)
        status, headers, _ = call(self.app, "GET", "/api/alerts", cookie=cookie)
        self.assertEqual(header(headers, "Content-Type"), "application/json")
        self.assertEqual(header(headers, "X-Content-Type-Options"), "nosniff")

    def test_report_page_escapes(self) -> None:
        cookie = self.cookie()
        service = self.app._service
        record = service.analyze("https://kit-host.top/login")
        service.feedback.add(record.url, "phishing", note=self.PAYLOAD)
        status, _h, page = call(self.app, "GET", "/reports/domain/kit-host.top", cookie=cookie)
        self.assertEqual(status, 200)
        self.assertNotIn("<img src=x", page)
        self.assertNotIn("<script", page.lower())

    def test_pages_have_no_inline_script(self) -> None:
        for page in WEBAPP.glob("*.html"):
            html = page.read_text()
            self.assertNotRegex(html, r"<script(?![^>]*\bsrc=)[^>]*>", page.name)
            self.assertNotRegex(html, r"\son[a-z]+\s*=", page.name)
            self.assertNotIn("javascript:", html.lower(), page.name)

    def test_scripts_avoid_dangerous_sinks(self) -> None:
        for script in WEBAPP.glob("*.js"):
            source = script.read_text()
            for sink in ("eval(", "new Function(", "document.write(", "outerHTML", "insertAdjacentHTML", "setTimeout(\"", "setInterval(\""):
                self.assertNotIn(sink, source, f"{sink} in {script.name}")


class WebhookSsrfTests(unittest.TestCase):
    def test_refuses_internal_targets(self) -> None:
        for url in (
            "https://127.0.0.1/hook",
            "https://[::1]/hook",
            "https://10.1.2.3/hook",
            "https://169.254.169.254/latest/meta-data/",
            "https://[fd00::1]/hook",
            "https://0.0.0.0/hook",
            "http://hooks.example/x",
            "https://hooks.example:8443/x",
            "file:///etc/passwd",
            "gopher://hooks.example/",
        ):
            with self.assertRaises(UnsafeTargetError, msg=url):
                alerts_module._post_webhook(url, b"{}", {})

    def test_name_resolving_to_private_address(self) -> None:
        fake = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.168.1.10", 443))]
        with patch("socket.getaddrinfo", return_value=fake):
            with self.assertRaises(UnsafeTargetError):
                alerts_module._post_webhook("https://hooks.example/x", b"{}", {})

    def test_live_inspection_setting_does_not_open_the_webhook(self) -> None:
        with patch.dict("os.environ", {"NEXUS_SENTINEL_ALLOW_PRIVATE_FETCH": "1"}):
            with self.assertRaises(UnsafeTargetError):
                alerts_module._post_webhook("https://127.0.0.1/hook", b"{}", {})


class InjectionTests(SecureApp):
    def test_sql_metacharacters_are_data(self) -> None:
        cookie = self.cookie()
        for value in ("' OR '1'='1", "a.com'; DROP TABLE scans; --", 'x" UNION SELECT password_hash FROM users --'):
            status, _h, data = call(self.app, "GET", f"/api/domains/{value}/history", cookie=cookie)
            self.assertEqual(status, 200)
            self.assertNotIn("pbkdf2", json.dumps(data))
            call(self.app, "GET", "/api/jobs/x/results", cookie=cookie, query=f"sort={value}&classification={value}")
        self.assertEqual(self.app._service.store.query_one("SELECT COUNT(*) AS n FROM users")["n"], 2)

    def test_download_names_cannot_inject_headers(self) -> None:
        cookie = self.cookie()
        status, headers, _ = call(self.app, "GET", '/api/stix/domain/a.com"\r\nSet-Cookie: x=1', cookie=cookie)
        self.assertIsNone(header(headers, "Set-Cookie"))
        self.assertIn(status, (400, 404))


if __name__ == "__main__":
    unittest.main()
