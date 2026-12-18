import json
import unittest
from datetime import datetime, timedelta, timezone
from io import BytesIO
from unittest.mock import patch
from wsgiref.util import setup_testing_defaults

from nexus_sentinel import auth
from nexus_sentinel.auth import AuthError, AuthManager, hash_password, verify_password
from nexus_sentinel.store import Store
from nexus_sentinel.web import DashboardApp

PASSWORD = "correct horse battery"


def call(app, method, path, payload=None, cookie=None, query="", origin=None, address="198.51.100.7", headers=None, raw_body=None):
    """Run one request; returns (status code, headers, parsed JSON or text)."""
    environ = {}
    setup_testing_defaults(environ)
    body = raw_body if raw_body is not None else (json.dumps(payload).encode() if payload is not None else b"")
    environ.update(
        {
            "PATH_INFO": path,
            "QUERY_STRING": query,
            "REQUEST_METHOD": method,
            "wsgi.input": BytesIO(body),
            "CONTENT_LENGTH": str(len(body)),
            "REMOTE_ADDR": address,
        }
    )
    if method == "POST":
        environ["CONTENT_TYPE"] = "application/json"
    if cookie:
        environ["HTTP_COOKIE"] = cookie
    if origin:
        environ["HTTP_ORIGIN"] = origin
    environ.update(headers or {})
    result = {}

    def start_response(status, headers, exc_info=None):
        result["status"] = int(status.split()[0])
        result["headers"] = headers

    text = b"".join(app(environ, start_response)).decode()
    try:
        data = json.loads(text)
    except ValueError:
        data = text
    return result["status"], result["headers"], data


def header(headers, name):
    return next((value for key, value in headers if key.lower() == name.lower()), None)


class FastHashing(unittest.TestCase):
    """Real PBKDF2 at 600k iterations is slow; tests use fewer (the stored hash records its count)."""

    def setUp(self) -> None:
        patcher = patch.object(auth, "PBKDF2_ITERATIONS", 1000)
        patcher.start()
        self.addCleanup(patcher.stop)


class PasswordTests(FastHashing):
    def test_hash_and_verify(self) -> None:
        stored = hash_password(PASSWORD)
        self.assertTrue(stored.startswith("pbkdf2_sha256$1000$"))
        self.assertTrue(verify_password(PASSWORD, stored))
        self.assertFalse(verify_password(PASSWORD + "x", stored))
        self.assertNotEqual(stored, hash_password(PASSWORD))  # random salt
        for broken in ("", "md5$1$a$b", "pbkdf2_sha256$x$y$z"):
            self.assertFalse(verify_password(PASSWORD, broken))

    def test_default_strength(self) -> None:
        patch.stopall()
        self.assertGreaterEqual(auth.PBKDF2_ITERATIONS, 600_000)

    def test_password_rules(self) -> None:
        for bad in ("short", "a" * 300, "aaaaaaaaaaaaaaaa", "alice-is-the-best-1"):
            with self.assertRaises(AuthError):
                auth.check_password_rules(bad, "alice")
        auth.check_password_rules(PASSWORD, "alice")

    def test_old_hash_is_upgraded_at_sign_in(self) -> None:
        manager = AuthManager(Store())
        manager.create_user("alice", PASSWORD, "viewer")
        manager.store.execute("UPDATE users SET password_hash = ?", (hash_password(PASSWORD, iterations=10),))
        manager.login("alice", PASSWORD)
        self.assertIn("$1000$", manager.store.query_one("SELECT password_hash FROM users")["password_hash"])


class UserManagementTests(FastHashing):
    def setUp(self) -> None:
        super().setUp()
        self.manager = AuthManager(Store())

    def test_validation(self) -> None:
        for name in ("", "A", "has space", "x" * 80, "../etc"):
            with self.assertRaises(AuthError):
                self.manager.create_user(name, PASSWORD)
        self.manager.create_user("Alice", PASSWORD, "admin")
        self.assertEqual(self.manager.list_users()[0]["username"], "alice")
        with self.assertRaises(AuthError):
            self.manager.create_user("alice", PASSWORD)
        with self.assertRaises(AuthError):
            self.manager.create_user("bob", PASSWORD, "root")

    def test_always_one_active_admin(self) -> None:
        self.manager.create_user("alice", PASSWORD, "admin")
        with self.assertRaises(AuthError):
            self.manager.set_role("alice", "viewer")
        with self.assertRaises(AuthError):
            self.manager.set_disabled("alice", True)
        self.manager.create_user("bob", PASSWORD, "admin")
        self.manager.set_disabled("alice", True)

    def test_token_is_stored_hashed(self) -> None:
        self.manager.create_user("alice", PASSWORD)
        _user, token = self.manager.login("alice", PASSWORD)
        stored = self.manager.store.query_one("SELECT token_hash FROM sessions")["token_hash"]
        self.assertNotEqual(stored, token)
        self.assertGreaterEqual(len(token), 43)  # 256 bits
        self.assertEqual(self.manager.user_for_token(token)["username"], "alice")
        self.assertIsNone(self.manager.user_for_token(stored))

    def test_sessions_expire_and_end_on_changes(self) -> None:
        self.manager.create_user("alice", PASSWORD, "admin")
        self.manager.create_user("bob", PASSWORD, "analyst")
        _u, token = self.manager.login("bob", PASSWORD)
        old = (datetime.now(timezone.utc) - timedelta(hours=3)).isoformat()
        self.manager.store.execute("UPDATE sessions SET last_seen = ?", (old,))
        self.assertIsNone(self.manager.user_for_token(token))  # idle too long
        _u, token = self.manager.login("bob", PASSWORD)
        self.manager.store.execute("UPDATE sessions SET created_at = ?", ((datetime.now(timezone.utc) - timedelta(hours=13)).isoformat(),))
        self.assertIsNone(self.manager.user_for_token(token))  # too old in total
        changes = {
            "carol": lambda: self.manager.set_password("carol", "another long passphrase"),
            "dave": lambda: self.manager.set_role("dave", "viewer"),
            "erin": lambda: self.manager.set_disabled("erin", True),
        }
        for name, change in changes.items():
            self.manager.create_user(name, PASSWORD, "analyst")
            _u, token = self.manager.login(name, PASSWORD)
            change()
            self.assertIsNone(self.manager.user_for_token(token), name)

    def test_throttling_and_generic_errors(self) -> None:
        self.manager.create_user("alice", PASSWORD)
        messages = set()
        for _ in range(auth.LOCK_FAILURES):
            with self.assertRaises(AuthError) as caught:
                self.manager.login("alice", "wrong password!!", "203.0.113.5")
            messages.add(str(caught.exception))
        with self.assertRaises(AuthError) as unknown:
            self.manager.login("nobody", "wrong password!!", "203.0.113.9")
        messages.add(str(unknown.exception))
        self.assertEqual(messages, {auth.GENERIC_LOGIN_ERROR})  # no user-name probing
        with self.assertRaises(AuthError):  # locked even with the right password
            self.manager.login("alice", PASSWORD, "203.0.113.6")
        with self.assertRaises(AuthError):  # and that address is locked for other names
            self.manager.login("someone", PASSWORD, "203.0.113.5")
        actions = [row["action"] for row in self.manager.store.query("SELECT action FROM audit_log")]
        self.assertIn("login_blocked", actions)

    def test_disabled_user_cannot_sign_in(self) -> None:
        self.manager.create_user("alice", PASSWORD, "admin")
        self.manager.create_user("bob", PASSWORD)
        self.manager.set_disabled("bob", True)
        with self.assertRaises(AuthError):
            self.manager.login("bob", PASSWORD)

    def test_audit_chain_detects_edits(self) -> None:
        for index in range(4):
            self.manager.audit({"username": "alice", "role": "admin"}, "export", f"x{index}")
        self.assertEqual(self.manager.verify_audit_chain(), {"ok": True, "entries": 4, "broken_at": None})
        self.manager.store.execute("UPDATE audit_log SET target = 'edited' WHERE id = 2")
        self.assertEqual(self.manager.verify_audit_chain()["broken_at"], 2)
        self.manager.store.execute("UPDATE audit_log SET target = 'x1' WHERE id = 2")
        self.manager.store.execute("DELETE FROM audit_log WHERE id = 3")
        self.assertEqual(self.manager.verify_audit_chain()["broken_at"], 4)


class WebAuthTests(FastHashing):
    def setUp(self) -> None:
        super().setUp()
        self.app = DashboardApp()
        self.app.auth.create_user("root", PASSWORD, "admin")
        self.app.auth.create_user("ana", PASSWORD, "analyst")
        self.app.auth.create_user("vic", PASSWORD, "viewer")
        self.cookies = {name: self.sign_in(name) for name in ("root", "ana", "vic")}

    def sign_in(self, name, address="198.51.100.7"):
        status, headers, data = call(self.app, "POST", "/api/auth/login", {"username": name, "password": PASSWORD}, address=address)
        self.assertEqual(status, 200, data)
        cookie = header(headers, "Set-Cookie")
        for flag in ("HttpOnly", "SameSite=Strict", "Path=/"):
            self.assertIn(flag, cookie)
        return cookie.split(";")[0]

    def test_auth_off_by_default(self) -> None:
        app = DashboardApp()
        self.assertFalse(app.auth.enabled())
        status, _h, data = call(app, "GET", "/api/auth/me")
        self.assertEqual((status, data["user"]["username"], data["auth_enabled"]), (200, "local", False))
        self.assertEqual(call(app, "GET", "/api/alerts")[0], 200)

    def test_env_forces_auth_on(self) -> None:
        with patch.dict("os.environ", {"NEXUS_SENTINEL_AUTH": "1"}):
            app = DashboardApp()
            self.assertEqual(call(app, "GET", "/api/alerts")[0], 401)

    def test_signed_out_requests(self) -> None:
        status, headers, _ = call(self.app, "GET", "/")
        self.assertEqual((status, header(headers, "Location")), (303, "/login"))
        self.assertEqual(call(self.app, "GET", "/reports/domain/x.com")[0], 303)
        for path in ("/api/analyze", "/api/alerts", "/api/campaigns", "/app.js", "/api/admin/users"):
            self.assertEqual(call(self.app, "GET", path, query="url=https://a.com")[0], 401, path)
        for path in ("/login", "/login.js", "/styles.css", "/healthz"):
            self.assertEqual(call(self.app, "GET", path)[0], 200, path)
        self.assertEqual(call(self.app, "GET", "/", cookie="ns_session=forged-token")[0], 303)

    def test_secure_cookie_option(self) -> None:
        with patch.dict("os.environ", {"NEXUS_SENTINEL_SECURE_COOKIES": "1"}):
            status, headers, _ = call(self.app, "POST", "/api/auth/login", {"username": "ana", "password": PASSWORD})
            cookie = header(headers, "Set-Cookie")
            self.assertTrue(cookie.startswith("__Host-ns_session="))
            self.assertIn("Secure", cookie)
            self.assertEqual(call(self.app, "GET", "/api/alerts", cookie=cookie.split(";")[0])[0], 200)

    def test_route_permissions(self) -> None:
        # (method, path, payload, query, minimum role)
        matrix = [
            ("GET", "/api/alerts", None, "", "viewer"),
            ("GET", "/api/campaigns", None, "", "viewer"),
            ("GET", "/api/analyze", None, "url=https://example.com/&private=1", "viewer"),
            ("GET", "/api/analyze", None, "url=https://example.com/&private=0", "analyst"),
            ("POST", "/api/analyze-batch", {"csv_text": "https://example.com/", "private": False}, "", "analyst"),
            ("POST", "/api/feedback", {"url": "https://example.com/", "label": "phishing"}, "", "analyst"),
            ("POST", "/api/watchlist", {"domain": "example.com"}, "", "analyst"),
            ("POST", "/api/alerts/read", {}, "", "analyst"),
            ("POST", "/api/jobs", {"csv_text": "https://example.com/"}, "", "analyst"),
            ("GET", "/api/feedback/export.csv", None, "", "analyst"),
            ("GET", "/api/stix/feed", None, "range=all", "analyst"),
            ("GET", "/api/admin/users", None, "", "admin"),
            ("GET", "/api/admin/audit", None, "", "admin"),
            ("POST", "/api/admin/users", {"username": "zed", "password": PASSWORD, "role": "viewer"}, "", "admin"),
        ]
        rank = {"vic": 0, "ana": 1, "root": 2}
        need = {"viewer": 0, "analyst": 1, "admin": 2}
        for method, path, payload, query, minimum in matrix:
            for name, cookie in self.cookies.items():
                status, _h, data = call(self.app, method, path, payload, cookie=cookie, query=query)
                if rank[name] >= need[minimum]:
                    self.assertNotIn(status, (401, 403), f"{name} {method} {path}: {data}")
                else:
                    self.assertEqual(status, 403, f"{name} {method} {path}")
        denied = self.app.auth.store.query("SELECT username FROM audit_log WHERE action = 'denied'")
        self.assertTrue(denied)

    def test_viewer_can_check_privately(self) -> None:
        status, _h, data = call(self.app, "POST", "/api/analyze-batch", {"csv_text": "https://example.com/", "private": True}, cookie=self.cookies["vic"])
        self.assertEqual(status, 200, data)

    def test_review_records_the_signed_in_user(self) -> None:
        status, _h, data = call(
            self.app, "POST", "/api/feedback", {"url": "https://kit.top/a", "label": "phishing", "analyst": "someone-else"}, cookie=self.cookies["ana"]
        )
        self.assertEqual(status, 201, data)
        self.assertEqual(data["feedback"]["analyst"], "ana")
        entry = self.app.auth.audit_entries()[0]
        self.assertEqual((entry["username"], entry["action"]), ("ana", "review_added"))

    def test_logout_ends_the_session(self) -> None:
        cookie = self.cookies["ana"]
        status, headers, _ = call(self.app, "POST", "/api/auth/logout", {}, cookie=cookie)
        self.assertIn("Max-Age=0", header(headers, "Set-Cookie"))
        self.assertEqual(call(self.app, "GET", "/api/alerts", cookie=cookie)[0], 401)

    def test_change_own_password(self) -> None:
        cookie = self.cookies["vic"]
        status, _h, data = call(self.app, "POST", "/api/auth/password", {"current_password": "nope", "new_password": "a brand new passphrase"}, cookie=cookie)
        self.assertEqual(status, 400)
        status, _h, data = call(
            self.app, "POST", "/api/auth/password", {"current_password": PASSWORD, "new_password": "a brand new passphrase"}, cookie=cookie
        )
        self.assertEqual(status, 200, data)
        self.assertEqual(call(self.app, "GET", "/api/alerts", cookie=cookie)[0], 401)  # signed out everywhere
        self.app.auth.login("vic", "a brand new passphrase")

    def test_admin_cannot_demote_or_block_themself(self) -> None:
        for change in ({"role": "viewer"}, {"disabled": True}):
            status, _h, _d = call(self.app, "POST", "/api/admin/users/update", {"username": "root", **change}, cookie=self.cookies["root"])
            self.assertEqual(status, 400)

    def test_cross_site_post_is_refused(self) -> None:
        for origin in ("https://evil.example", "null", "http://localhost.evil.example"):
            status, _h, _d = call(self.app, "POST", "/api/auth/login", {"username": "ana", "password": PASSWORD}, origin=origin)
            self.assertEqual(status, 403, origin)
        status, _h, _d = call(self.app, "POST", "/api/auth/login", {"username": "ana", "password": PASSWORD}, origin="http://127.0.0.1")
        self.assertEqual(status, 200)

    def test_audit_api_reports_chain(self) -> None:
        status, _h, data = call(self.app, "GET", "/api/admin/audit", cookie=self.cookies["root"])
        self.assertEqual(status, 200)
        self.assertTrue(data["chain"]["ok"])
        self.assertEqual({entry["action"] for entry in data["entries"]}, {"login"})


class CliTests(FastHashing):
    def test_create_and_list(self) -> None:
        import contextlib
        import io
        import os
        import tempfile

        with tempfile.TemporaryDirectory() as folder, contextlib.redirect_stdout(io.StringIO()):
            db = os.path.join(folder, "t.db")
            with patch.dict("os.environ", {"NEXUS_SENTINEL_NEW_PASSWORD": PASSWORD}):
                self.assertEqual(auth._cli(["--db", db, "create-user", "alice", "--role", "admin"]), 0)
                self.assertEqual(auth._cli(["--db", db, "create-user", "alice"]), 1)  # taken
            self.assertEqual(auth._cli(["--db", db, "verify-audit"]), 0)
            manager = AuthManager(Store(db))
            self.assertEqual(manager.list_users()[0]["role"], "admin")
            self.assertTrue(manager.enabled())


if __name__ == "__main__":
    unittest.main()
