from http.server import BaseHTTPRequestHandler, HTTPServer
import shutil
import ssl
import subprocess
import tempfile
import threading
import unittest
from unittest.mock import patch

from nexus_sentinel.live_checks import run_live_checks
from nexus_sentinel.netsafe import (
    FetchPolicy,
    UnsafeTargetError,
    is_public_address,
    resolve_public_addresses,
    safe_fetch,
    validate_url,
)


class AddressPolicyTests(unittest.TestCase):
    def test_non_public_addresses_are_rejected(self) -> None:
        for address in (
            "127.0.0.1", "10.1.2.3", "172.16.0.5", "192.168.1.5", "169.254.169.254",
            "100.64.0.1", "0.0.0.0", "224.0.0.1", "::1", "fe80::1", "::ffff:10.0.0.1",
            "fd00::1", "not-an-ip",
        ):
            self.assertFalse(is_public_address(address), address)

    def test_public_addresses_are_allowed(self) -> None:
        for address in ("93.184.216.34", "1.1.1.1", "2606:4700:4700::1111"):
            self.assertTrue(is_public_address(address), address)

    def test_literal_private_host_is_refused(self) -> None:
        with self.assertRaises(UnsafeTargetError):
            resolve_public_addresses("192.168.1.5", 80, FetchPolicy())

    def test_scheme_and_port_are_validated(self) -> None:
        policy = FetchPolicy()
        with self.assertRaises(UnsafeTargetError):
            validate_url("file:///etc/passwd", policy)
        with self.assertRaises(UnsafeTargetError):
            validate_url("http://example.com:6379/", policy)
        scheme, host, port, target = validate_url("https://Example.com/a?b=1#frag", policy)
        self.assertEqual((scheme, host, port, target), ("https", "example.com", 443, "/a?b=1"))

    def test_live_checks_report_blocked_status_for_internal_targets(self) -> None:
        content, redirect, _infra = run_live_checks("http://169.254.169.254/latest/meta-data/", collect_infrastructure=False)
        self.assertEqual(content["status"], "blocked")
        self.assertEqual(redirect["status"], "blocked")
        self.assertIn("blocked", content["notes"])


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802 - stdlib naming
        if self.path == "/to-internal":
            self.send_response(302)
            self.send_header("Location", "http://169.254.169.254/latest/meta-data/")
            self.end_headers()
            return
        if self.path == "/loop":
            self.send_response(302)
            self.send_header("Location", "/loop")
            self.end_headers()
            return
        body = b"<html><title>Sign in</title><form action='https://collector.test/p'><input type='password'></form></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args) -> None:
        return


class RedirectValidationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.server = HTTPServer(("127.0.0.1", 0), _Handler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        # Treat the loopback test server as "public" so only the redirect
        # target is judged by the real policy.
        real_check = is_public_address
        cls.patcher = patch(
            "nexus_sentinel.netsafe.is_public_address",
            side_effect=lambda address: address == "127.0.0.1" or real_check(address),
        )
        cls.patcher.start()
        cls.policy = FetchPolicy(allowed_ports=frozenset({80, 443, cls.port}), timeout=2)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.patcher.stop()
        cls.server.shutdown()
        cls.server.server_close()

    def test_redirect_to_internal_address_is_blocked(self) -> None:
        result = safe_fetch(f"http://127.0.0.1:{self.port}/to-internal", self.policy)
        self.assertTrue(result.blocked)
        self.assertFalse(result.ok)
        self.assertEqual(result.hops[0].status, 302)

    def test_redirect_loops_are_bounded(self) -> None:
        result = safe_fetch(f"http://127.0.0.1:{self.port}/loop", self.policy)
        self.assertEqual(result.error, "too many redirects")
        self.assertLessEqual(len(result.hops), self.policy.max_redirects + 1)

    def test_credentials_in_url_are_not_forwarded_and_page_is_parsed(self) -> None:
        result = safe_fetch(f"http://user:secret@127.0.0.1:{self.port}/", self.policy)
        self.assertTrue(result.ok)
        self.assertNotIn("secret", result.final_url)

        content, redirect, infra = run_live_checks(f"http://127.0.0.1:{self.port}/", policy=self.policy, collect_infrastructure=False)
        self.assertEqual(content["status"], "fetched")
        self.assertTrue(content["password_field_detected"])
        self.assertTrue(content["form_action_external_detected"])
        self.assertEqual(redirect["server_ip"], "127.0.0.1")


@unittest.skipUnless(shutil.which("openssl"), "openssl CLI is needed to create a test certificate")
class SelfSignedCertificateTests(unittest.TestCase):
    def test_self_signed_certificate_is_reported_as_unverified_with_details(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            key, cert = f"{tmp_dir}/key.pem", f"{tmp_dir}/cert.pem"
            subprocess.run(
                ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", cert,
                 "-days", "2", "-subj", "/CN=phish.test"],
                check=True, capture_output=True,
            )
            server = HTTPServer(("127.0.0.1", 0), _Handler)
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(cert, key)
            server.socket = context.wrap_socket(server.socket, server_side=True)
            port = server.server_address[1]
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                with patch(
                    "nexus_sentinel.netsafe.is_public_address",
                    side_effect=lambda address: address == "127.0.0.1",
                ):
                    result = safe_fetch(
                        f"https://127.0.0.1:{port}/",
                        FetchPolicy(allowed_ports=frozenset({port}), timeout=3),
                    )
            finally:
                server.shutdown()
                server.server_close()

        self.assertTrue(result.ok, result.error)
        self.assertIn(result.tls["verified"], {False, None})  # None only if no CA store exists
        self.assertEqual(len(result.tls["sha256"]), 64)
        if result.tls["verified"] is False:
            self.assertIn("self", result.tls["verification_error"].lower())
            self.assertEqual(result.tls["subject_cn"], "phish.test")


if __name__ == "__main__":
    unittest.main()
