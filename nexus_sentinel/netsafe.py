"""SSRF-safe HTTP fetching for inspecting untrusted URLs.

Protections:
* only http/https on an allow-listed set of ports;
* the hostname is resolved once and *every* resolved address must be a public
  (globally routable) address - private, loopback, link-local, CGNAT,
  multicast, reserved and cloud-metadata ranges are refused;
* the TCP connection is pinned to the validated IP, so a second DNS answer
  cannot rebind the request to an internal address;
* every redirect hop is re-validated the same way;
* credentials embedded in the URL (user:pass@host) are never forwarded;
* response size, redirect count, per-operation timeout and overall deadline
  are bounded.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from functools import lru_cache
import hashlib
import http.client
from ipaddress import IPv4Address, IPv6Address, ip_address
import os
import socket
import ssl
import time
from urllib.parse import urljoin, urlsplit, urlunsplit

USER_AGENT = "NexusSentinel/2.0 (+phishing-analysis)"
REDIRECT_CODES = {301, 302, 303, 307, 308}


class UnsafeTargetError(ValueError):
    """Raised when a URL points somewhere the fetcher must not connect to."""


@dataclass(frozen=True)
class FetchPolicy:
    timeout: float = 5.0
    total_deadline: float = 15.0
    max_redirects: int = 5
    max_bytes: int = 500_000
    allowed_ports: frozenset[int] = frozenset({80, 443, 8000, 8008, 8080, 8443, 8888})
    allow_private: bool = False

    @classmethod
    def from_env(cls, **overrides) -> "FetchPolicy":
        allow_private = os.environ.get("NEXUS_SENTINEL_ALLOW_PRIVATE_FETCH", "").strip() == "1"
        overrides.setdefault("allow_private", allow_private)
        return cls(**overrides)


@dataclass
class RedirectHop:
    url: str
    status: int | None
    ip: str | None

    def to_dict(self) -> dict[str, object]:
        return {"url": self.url, "status": self.status, "ip": self.ip}


@dataclass
class FetchResult:
    requested_url: str
    final_url: str | None = None
    status: int | None = None
    headers: dict[str, str] = field(default_factory=dict)
    body: bytes = b""
    truncated: bool = False
    hops: list[RedirectHop] = field(default_factory=list)
    peer_ip: str | None = None
    tls: dict[str, object] | None = None
    error: str | None = None
    blocked: bool = False
    elapsed_ms: int = 0

    @property
    def ok(self) -> bool:
        return self.error is None and self.status is not None

    @property
    def redirect_chain(self) -> list[str]:
        """URLs visited after the first request (compatible with the old format)."""
        return [hop.url for hop in self.hops[1:]]


def is_public_address(address: str) -> bool:
    try:
        ip = ip_address(address.split("%", 1)[0])
    except ValueError:
        return False
    if isinstance(ip, IPv6Address):
        mapped = ip.ipv4_mapped or ip.sixtofour
        if mapped is not None:
            return is_public_address(str(mapped))
        if ip.teredo:
            return False
    # is_global excludes private, loopback, link-local (incl. 169.254.169.254
    # metadata), CGNAT 100.64/10, documentation, benchmarking and reserved.
    return bool(ip.is_global) and not ip.is_multicast


def resolve_public_addresses(host: str, port: int, policy: FetchPolicy) -> list[str]:
    host = host.strip("[]")
    try:
        literal = ip_address(host)
    except ValueError:
        literal = None

    if literal is not None:
        addresses = [str(literal)]
    else:
        try:
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except socket.gaierror as error:
            raise UnsafeTargetError(f"could not resolve {host} ({error.strerror or error})") from error
        except UnicodeError as error:
            raise UnsafeTargetError(f"invalid hostname {host}") from error
        addresses = []
        for info in infos:
            address = info[4][0]
            if address not in addresses:
                addresses.append(address)

    if not addresses:
        raise UnsafeTargetError(f"no addresses found for {host}")
    if not policy.allow_private:
        blocked = [address for address in addresses if not is_public_address(address)]
        if blocked:
            raise UnsafeTargetError(
                f"{host} resolves to a private or reserved address ({blocked[0]}); "
                "live inspection is blocked to prevent server-side request forgery"
            )
    # Prefer IPv4 for wider reachability.
    addresses.sort(key=lambda value: 0 if isinstance(ip_address(value.split('%')[0]), IPv4Address) else 1)
    return addresses


def validate_url(url: str, policy: FetchPolicy) -> tuple[str, str, int, str]:
    """Return (scheme, host, port, request_target) or raise UnsafeTargetError."""
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError as error:
        raise UnsafeTargetError(f"malformed URL ({error})") from error
    scheme = parts.scheme.lower()
    if scheme not in {"http", "https"}:
        raise UnsafeTargetError(f"scheme '{scheme or 'none'}' is not allowed")
    host = (parts.hostname or "").lower()
    if not host:
        raise UnsafeTargetError("URL has no hostname")
    port = port or (443 if scheme == "https" else 80)
    if port not in policy.allowed_ports:
        raise UnsafeTargetError(f"port {port} is not allowed for live inspection")
    target = urlunsplit(("", "", parts.path or "/", parts.query, ""))
    return scheme, host, port, target


class _PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, host: str, port: int, pinned_ip: str, timeout: float) -> None:
        super().__init__(host, port, timeout=timeout)
        self._pinned_ip = pinned_ip

    def connect(self) -> None:
        self.sock = socket.create_connection((self._pinned_ip, self.port), self.timeout)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(
        self, host: str, port: int, pinned_ip: str, timeout: float, context: ssl.SSLContext
    ) -> None:
        super().__init__(host, port, timeout=timeout, context=context)
        self._pinned_ip = pinned_ip
        self._tls_context = context

    def connect(self) -> None:
        raw = socket.create_connection((self._pinned_ip, self.port), self.timeout)
        try:
            # SNI and certificate checks use the real hostname, not the IP.
            self.sock = self._tls_context.wrap_socket(raw, server_hostname=self.host)
        except Exception:
            raw.close()
            raise


def safe_fetch(url: str, policy: FetchPolicy | None = None) -> FetchResult:
    policy = policy or FetchPolicy.from_env()
    started = time.monotonic()
    result = FetchResult(requested_url=url)
    current = _strip_credentials(url)

    for _hop_index in range(policy.max_redirects + 1):
        if time.monotonic() - started > policy.total_deadline:
            result.error = "overall time limit reached"
            break
        try:
            scheme, host, port, target = validate_url(current, policy)
            addresses = resolve_public_addresses(host, port, policy)
        except UnsafeTargetError as error:
            result.error = str(error)
            result.blocked = "private or reserved" in str(error) or "not allowed" in str(error)
            break

        pinned_ip = addresses[0]
        try:
            status, headers, body, truncated, tls = _single_request(
                scheme, host, port, target, pinned_ip, policy
            )
        except (OSError, http.client.HTTPException, ssl.SSLError) as error:
            result.error = _describe_error(error)
            result.hops.append(RedirectHop(current, None, pinned_ip))
            break

        result.hops.append(RedirectHop(current, status, pinned_ip))
        result.peer_ip = pinned_ip
        if tls is not None:
            result.tls = tls

        location = headers.get("location")
        if status in REDIRECT_CODES and location:
            next_url = _strip_credentials(urljoin(current, location.strip()))
            if len(result.hops) > policy.max_redirects:
                result.error = "too many redirects"
                break
            current = next_url
            continue

        result.final_url = current
        result.status = status
        result.headers = headers
        result.body = body
        result.truncated = truncated
        break
    else:
        result.error = "too many redirects"

    if result.final_url is None and result.hops:
        result.final_url = result.hops[-1].url
    result.elapsed_ms = int((time.monotonic() - started) * 1000)
    return result


def _single_request(scheme, host, port, target, pinned_ip, policy):
    tls_info: dict[str, object] | None = None
    host_header = host if port in {80, 443} else f"{host}:{port}"
    request_headers = {
        "Host": host_header,
        "User-Agent": USER_AGENT,
        "Accept": "text/html,application/xhtml+xml;q=0.9,*/*;q=0.5",
        "Accept-Language": "en-US,en;q=0.8",
        "Accept-Encoding": "identity",
        "Connection": "close",
    }

    if scheme == "https":
        connection, tls_info = _open_tls_connection(host, port, pinned_ip, policy)
    else:
        connection = _PinnedHTTPConnection(host, port, pinned_ip, policy.timeout)

    try:
        connection.request("GET", target, headers=request_headers)
        response = connection.getresponse()
        body = response.read(policy.max_bytes + 1)
        truncated = len(body) > policy.max_bytes
        headers = {key.lower(): value for key, value in response.getheaders()}
        return response.status, headers, body[: policy.max_bytes], truncated, tls_info
    finally:
        connection.close()


_SYSTEM_CA_BUNDLES = (
    "/etc/ssl/cert.pem",  # macOS, Alpine
    "/etc/ssl/certs/ca-certificates.crt",  # Debian, Ubuntu
    "/etc/pki/tls/certs/ca-bundle.crt",  # RHEL, Fedora
    "/etc/ssl/ca-bundle.pem",  # openSUSE
)


@lru_cache(maxsize=1)
def trusted_tls_context() -> ssl.SSLContext | None:
    """A verifying TLS context with real trust anchors, or None if this
    system has no CA certificates at all (some Python builds ship without
    them). Without trust anchors every certificate would look invalid, so
    callers must treat verification as unknown instead."""
    context = ssl.create_default_context()
    if context.cert_store_stats().get("x509_ca", 0):
        return context
    candidates: list[str] = []
    try:
        import certifi  # type: ignore

        candidates.append(certifi.where())
    except ImportError:
        pass
    candidates.extend(_SYSTEM_CA_BUNDLES)
    for bundle in candidates:
        if os.path.exists(bundle):
            try:
                context.load_verify_locations(cafile=bundle)
            except (OSError, ssl.SSLError):
                continue
            if context.cert_store_stats().get("x509_ca", 0):
                return context
    return None


def _open_tls_connection(host, port, pinned_ip, policy):
    """Connect with full verification; if that fails, record why and retry
    without verification so the page can still be inspected (nothing is ever
    submitted, so unverified TLS only affects what we read)."""
    verified_context = trusted_tls_context()
    if verified_context is None:
        verification_error = "no trusted CA certificates are installed on this system"
        verified_state: bool | None = None
    else:
        connection = _PinnedHTTPSConnection(host, port, pinned_ip, policy.timeout, verified_context)
        try:
            connection.connect()
            return connection, _describe_certificate(connection.sock, verified=True, error=None)
        except ssl.SSLCertVerificationError as error:
            connection.close()
            verification_error = error.verify_message or str(error)
            verified_state = False

    insecure_context = ssl.create_default_context()
    insecure_context.check_hostname = False
    insecure_context.verify_mode = ssl.CERT_NONE
    connection = _PinnedHTTPSConnection(host, port, pinned_ip, policy.timeout, insecure_context)
    connection.connect()
    return connection, _describe_certificate(connection.sock, verified=verified_state, error=verification_error)


def _describe_certificate(sock, verified: bool | None, error: str | None) -> dict[str, object]:
    info: dict[str, object] = {
        "verified": verified,
        "verification_error": error,
        "protocol": None,
        "sha256": None,
        "subject_cn": None,
        "issuer": None,
        "san": [],
        "not_before": None,
        "not_after": None,
    }
    try:
        info["protocol"] = sock.version()
        der = sock.getpeercert(binary_form=True)
        if der:
            info["sha256"] = hashlib.sha256(der).hexdigest()
        details = sock.getpeercert() if verified is True else _decode_der_certificate(der)
    except (OSError, ValueError, ssl.SSLError):
        details = None
    if details:
        info["subject_cn"] = _cert_name_value(details.get("subject"), "commonName")
        issuer_org = _cert_name_value(details.get("issuer"), "organizationName")
        issuer_cn = _cert_name_value(details.get("issuer"), "commonName")
        info["issuer"] = " / ".join(filter(None, (issuer_org, issuer_cn))) or None
        info["san"] = [value for kind, value in details.get("subjectAltName", ()) if kind == "DNS"][:50]
        info["not_before"] = _cert_time(details.get("notBefore"))
        info["not_after"] = _cert_time(details.get("notAfter"))
    return info


def _decode_der_certificate(der: bytes | None) -> dict | None:
    """Parse an unverified certificate. Uses `cryptography` when installed,
    otherwise CPython's internal decoder; returns None if neither works."""
    if not der:
        return None
    try:
        from cryptography import x509  # type: ignore
        from cryptography.x509.oid import NameOID  # type: ignore

        cert = x509.load_der_x509_certificate(der)

        def name_tuple(name, oid, key):
            values = name.get_attributes_for_oid(oid)
            return ((key, values[0].value),) if values else ()

        try:
            san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
            dns_names = [("DNS", value) for value in san.value.get_values_for_type(x509.DNSName)]
        except x509.ExtensionNotFound:
            dns_names = []
        return {
            "subject": (name_tuple(cert.subject, NameOID.COMMON_NAME, "commonName"),),
            "issuer": (
                name_tuple(cert.issuer, NameOID.ORGANIZATION_NAME, "organizationName"),
                name_tuple(cert.issuer, NameOID.COMMON_NAME, "commonName"),
            ),
            "subjectAltName": tuple(dns_names),
            "notBefore": cert.not_valid_before_utc.strftime("%b %d %H:%M:%S %Y GMT"),
            "notAfter": cert.not_valid_after_utc.strftime("%b %d %H:%M:%S %Y GMT"),
        }
    except Exception:
        pass
    try:
        import tempfile

        pem = ssl.DER_cert_to_PEM_cert(der)
        with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as handle:
            handle.write(pem)
            temp_path = handle.name
        try:
            return ssl._ssl._test_decode_cert(temp_path)  # type: ignore[attr-defined]
        finally:
            os.unlink(temp_path)
    except Exception:
        return None


def _cert_name_value(name, key: str) -> str | None:
    for rdn in name or ():
        for item in rdn:
            if len(item) == 2 and item[0] == key:
                return str(item[1])
    return None


def _cert_time(value) -> str | None:
    if not value:
        return None
    try:
        from datetime import datetime, timezone

        return datetime.fromtimestamp(ssl.cert_time_to_seconds(value), tz=timezone.utc).isoformat()
    except (ValueError, OverflowError):
        return None


def _strip_credentials(url: str) -> str:
    try:
        parts = urlsplit(url)
    except ValueError:
        return url
    if "@" not in parts.netloc:
        return url
    netloc = parts.netloc.rsplit("@", 1)[1]
    return urlunsplit((parts.scheme, netloc, parts.path, parts.query, parts.fragment))


def _describe_error(error: BaseException) -> str:
    if isinstance(error, socket.timeout) or isinstance(error, TimeoutError):
        return "request timed out"
    if isinstance(error, ssl.SSLError):
        return f"TLS error ({error.reason or error})"
    if isinstance(error, ConnectionRefusedError):
        return "connection refused"
    return str(error) or error.__class__.__name__
