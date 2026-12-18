"""Sign-in, roles and the audit log.

Roles (each includes the one before):

* **viewer**: sees the dashboard, checks links without saving them, opens reports.
* **analyst**: also saves checks, runs batch jobs, reviews results ("It's phishing" /
  "It's safe"), manages the watchlist and alerts, exports STIX and review data.
* **admin**: also manages users, refreshes threat feeds, runs learning from reviews
  and reads the audit log.

Sign-in is on when ``NEXUS_SENTINEL_AUTH=1`` or when at least one user exists.
With it off (a fresh local install) every request acts as the built-in local
admin, so the dashboard keeps working on 127.0.0.1 out of the box; the audit
log then records the user as ``local``.

Passwords: PBKDF2-HMAC-SHA256, 600,000 iterations, 16-byte random salt, constant-
time comparison; old hashes are upgraded at the next sign-in. Sessions: a 256-bit
random token in an HttpOnly, SameSite=Strict cookie (Secure, with the
``__Host-`` prefix, when ``NEXUS_SENTINEL_SECURE_COOKIES=1``); only its SHA-256
is stored. Sessions end after 2 hours without use or 12 hours in total, at
sign-out, and when the user's password, role or status changes.

Failed sign-ins: 5 failures in 15 minutes for one user name or one address lock
that name/address for 15 minutes. Unknown user names cost the same time as known
ones, and every failure gives the same message.

The audit log is append-only from the application and hash-chained: each row
stores SHA-256(previous hash + its own content), so editing or deleting a row
in the database is detectable with ``verify_audit_chain``.

Command line (uses ``NEXUS_SENTINEL_DB_PATH`` or ``data/nexus_sentinel.db``)::

    python -m nexus_sentinel.auth create-user alice --role admin
    python -m nexus_sentinel.auth set-password alice
    python -m nexus_sentinel.auth set-role alice analyst
    python -m nexus_sentinel.auth disable-user alice   (enable-user to undo)
    python -m nexus_sentinel.auth list-users
    python -m nexus_sentinel.auth verify-audit
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import threading
import time
from datetime import datetime, timedelta, timezone

ROLES = ("viewer", "analyst", "admin")
ROLE_RANK = {role: rank for rank, role in enumerate(ROLES)}
PBKDF2_ITERATIONS = 600_000
MIN_PASSWORD_LENGTH = 12
MAX_PASSWORD_LENGTH = 256          # long inputs would make hashing a denial-of-service lever
USERNAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,62}$")
SESSION_IDLE = timedelta(hours=2)
SESSION_MAX = timedelta(hours=12)
LOCK_FAILURES = 5
LOCK_WINDOW = 15 * 60              # seconds
LOCAL_USER = {"id": None, "username": "local", "role": "admin", "local": True}
GENERIC_LOGIN_ERROR = "Wrong user name or password, or too many attempts. Try again in a few minutes."


class AuthError(ValueError):
    pass


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def hash_password(password: str, iterations: int | None = None) -> str:
    iterations = iterations or PBKDF2_ITERATIONS
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return f"pbkdf2_sha256${iterations}${_b64(salt)}${_b64(digest)}"


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, iterations, salt, digest = stored.split("$")
        if scheme != "pbkdf2_sha256":
            return False
        computed = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), base64.b64decode(salt), int(iterations))
        return hmac.compare_digest(computed, base64.b64decode(digest))
    except (ValueError, TypeError):
        return False


def _needs_rehash(stored: str) -> bool:
    try:
        return int(stored.split("$")[1]) < PBKDF2_ITERATIONS
    except (IndexError, ValueError):
        return True


def check_password_rules(password: str, username: str = "") -> None:
    if not isinstance(password, str) or len(password) < MIN_PASSWORD_LENGTH:
        raise AuthError(f"Use a password of at least {MIN_PASSWORD_LENGTH} characters.")
    if len(password) > MAX_PASSWORD_LENGTH:
        raise AuthError(f"Use a password of at most {MAX_PASSWORD_LENGTH} characters.")
    if len(username) >= 4 and username.lower() in password.lower():
        raise AuthError("The password must not contain the user name.")
    if len(set(password)) < 5:
        raise AuthError("That password is too easy to guess.")


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


class _Throttle:
    """In-memory failure counter per key (user name or address)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._failures: dict[str, list[float]] = {}

    def blocked(self, *keys: str) -> bool:
        cutoff = time.monotonic() - LOCK_WINDOW
        with self._lock:
            return any(len([t for t in self._failures.get(key, []) if t > cutoff]) >= LOCK_FAILURES for key in keys if key)

    def fail(self, *keys: str) -> None:
        now = time.monotonic()
        with self._lock:
            if len(self._failures) > 10_000:  # bound memory under a spray of names
                cutoff = now - LOCK_WINDOW
                self._failures = {k: v for k, v in self._failures.items() if v and v[-1] > cutoff}
            for key in keys:
                if key:
                    self._failures.setdefault(key, []).append(now)
                    self._failures[key] = self._failures[key][-LOCK_FAILURES * 2:]

    def clear(self, key: str) -> None:
        with self._lock:
            self._failures.pop(key, None)


class AuthManager:
    def __init__(self, store) -> None:
        self.store = store
        self.throttle = _Throttle()
        self._audit_lock = threading.Lock()
        self._dummy: str | None = None

    @property
    def _dummy_hash(self) -> str:
        # Verified for unknown user names so they cost as much time as real ones.
        if self._dummy is None:
            self._dummy = hash_password(secrets.token_hex(16))
        return self._dummy

    # ------------------------------------------------------------ settings
    def enabled(self) -> bool:
        if os.environ.get("NEXUS_SENTINEL_AUTH", "").strip() == "1":
            return True
        return self.user_count() > 0

    @staticmethod
    def secure_cookies() -> bool:
        return os.environ.get("NEXUS_SENTINEL_SECURE_COOKIES", "").strip() == "1"

    def cookie_name(self) -> str:
        return "__Host-ns_session" if self.secure_cookies() else "ns_session"

    def session_cookie(self, token: str) -> str:
        parts = [f"{self.cookie_name()}={token}", "Path=/", "HttpOnly", "SameSite=Strict", f"Max-Age={int(SESSION_MAX.total_seconds())}"]
        if self.secure_cookies():
            parts.append("Secure")
        return "; ".join(parts)

    def clear_cookie(self) -> str:
        parts = [f"{self.cookie_name()}=", "Path=/", "HttpOnly", "SameSite=Strict", "Max-Age=0"]
        if self.secure_cookies():
            parts.append("Secure")
        return "; ".join(parts)

    # ------------------------------------------------------------ users
    def user_count(self) -> int:
        return int(self.store.query_one("SELECT COUNT(*) AS n FROM users")["n"])

    def list_users(self) -> list[dict[str, object]]:
        return [
            dict(row)
            for row in self.store.query("SELECT id, username, role, disabled, created_at, last_login FROM users ORDER BY username")
        ]

    def _get(self, username: str):
        return self.store.query_one("SELECT * FROM users WHERE username = ?", (str(username or "").strip().lower(),))

    def create_user(self, username: str, password: str, role: str = "viewer") -> dict[str, object]:
        username = str(username or "").strip().lower()
        if not USERNAME_RE.match(username):
            raise AuthError("User names are 2-63 characters: lower-case letters, digits, dot, dash or underscore.")
        if role not in ROLES:
            raise AuthError("Role must be viewer, analyst or admin.")
        check_password_rules(password, username)
        if self._get(username):
            raise AuthError("That user name is taken.")
        self.store.execute(
            "INSERT INTO users(username, password_hash, role, disabled, created_at) VALUES (?, ?, ?, 0, ?)",
            (username, hash_password(password), role, _now().isoformat()),
        )
        return {key: value for key, value in dict(self._get(username)).items() if key != "password_hash"}

    def set_password(self, username: str, password: str) -> None:
        row = self._require(username)
        check_password_rules(password, row["username"])
        self.store.execute("UPDATE users SET password_hash = ? WHERE id = ?", (hash_password(password), row["id"]))
        self.end_sessions(row["id"])

    def set_role(self, username: str, role: str) -> None:
        row = self._require(username)
        if role not in ROLES:
            raise AuthError("Role must be viewer, analyst or admin.")
        if row["role"] == "admin" and role != "admin":
            self._keep_one_admin(row["id"])
        self.store.execute("UPDATE users SET role = ? WHERE id = ?", (role, row["id"]))
        self.end_sessions(row["id"])

    def set_disabled(self, username: str, disabled: bool) -> None:
        row = self._require(username)
        if disabled and row["role"] == "admin":
            self._keep_one_admin(row["id"])
        self.store.execute("UPDATE users SET disabled = ? WHERE id = ?", (1 if disabled else 0, row["id"]))
        if disabled:
            self.end_sessions(row["id"])

    def _require(self, username: str):
        row = self._get(username)
        if row is None:
            raise AuthError("No such user.")
        return row

    def _keep_one_admin(self, user_id: int) -> None:
        others = self.store.query_one(
            "SELECT COUNT(*) AS n FROM users WHERE role = 'admin' AND disabled = 0 AND id != ?", (user_id,)
        )["n"]
        if not others:
            raise AuthError("There must always be at least one active admin.")

    # ------------------------------------------------------------ sessions
    def login(self, username: str, password: str, address: str = "") -> tuple[dict[str, object], str]:
        """Returns (user, session token). Raises AuthError with one generic message."""
        name = str(username or "").strip().lower()[:64]
        password = str(password or "")[:MAX_PASSWORD_LENGTH]
        keys = (f"user:{name}", f"addr:{address}")
        if self.throttle.blocked(*keys):
            # No hashing here: blocked attempts must stay cheap (no CPU amplification).
            self.audit({"username": name or "?", "role": ""}, "login_blocked", name, "too many failed attempts", address)
            raise AuthError(GENERIC_LOGIN_ERROR)
        row = self._get(name)
        ok = verify_password(password, row["password_hash"] if row else self._dummy_hash)
        if not row or not ok or row["disabled"]:
            self.throttle.fail(*keys)
            self.audit({"username": name or "?", "role": ""}, "login_failed", name, "disabled account" if row and ok else "", address)
            raise AuthError(GENERIC_LOGIN_ERROR)
        self.throttle.clear(f"user:{name}")
        if _needs_rehash(row["password_hash"]):
            self.store.execute("UPDATE users SET password_hash = ? WHERE id = ?", (hash_password(password), row["id"]))
        token = secrets.token_urlsafe(32)
        now = _now().isoformat()
        self.store.execute(
            "INSERT INTO sessions(token_hash, user_id, created_at, last_seen, address) VALUES (?, ?, ?, ?, ?)",
            (_token_hash(token), row["id"], now, now, address[:64]),
        )
        self.store.execute("UPDATE users SET last_login = ? WHERE id = ?", (now, row["id"]))
        user = {"id": row["id"], "username": row["username"], "role": row["role"]}
        self.audit(user, "login", row["username"], "", address)
        return user, token

    def confirm_password(self, username: str, password: str, address: str = "") -> bool:
        """Re-check a signed-in user's password (e.g. before changing it). Throttled, no new session."""
        keys = (f"user:{username}", f"addr:{address}")
        if self.throttle.blocked(*keys):
            return False
        row = self._get(username)
        if row and verify_password(str(password or "")[:MAX_PASSWORD_LENGTH], row["password_hash"]):
            return True
        self.throttle.fail(*keys)
        return False

    def user_for_token(self, token: str | None) -> dict[str, object] | None:
        if not token or len(token) > 200:
            return None
        row = self.store.query_one(
            "SELECT s.token_hash, s.created_at, s.last_seen, u.id, u.username, u.role, u.disabled"
            " FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = ?",
            (_token_hash(token),),
        )
        if row is None:
            return None
        now = _now()
        expired = (
            row["disabled"]
            or now - datetime.fromisoformat(row["last_seen"]) > SESSION_IDLE
            or now - datetime.fromisoformat(row["created_at"]) > SESSION_MAX
        )
        if expired:
            self.store.execute("DELETE FROM sessions WHERE token_hash = ?", (row["token_hash"],))
            return None
        # Write last_seen at most once a minute.
        if now - datetime.fromisoformat(row["last_seen"]) > timedelta(minutes=1):
            self.store.execute("UPDATE sessions SET last_seen = ? WHERE token_hash = ?", (now.isoformat(), row["token_hash"]))
        return {"id": row["id"], "username": row["username"], "role": row["role"]}

    def logout(self, token: str | None) -> None:
        if token:
            self.store.execute("DELETE FROM sessions WHERE token_hash = ?", (_token_hash(token),))

    def end_sessions(self, user_id: int) -> None:
        self.store.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))

    def token_from_environ(self, environ: dict) -> str | None:
        cookie = str(environ.get("HTTP_COOKIE") or "")
        name = self.cookie_name()
        for part in cookie.split(";"):
            key, _, value = part.strip().partition("=")
            if key == name:
                return value
        return None

    # ------------------------------------------------------------ audit log
    def audit(self, user: dict | None, action: str, target: str = "", detail: str = "", address: str = "") -> None:
        user = user or LOCAL_USER
        # BEGIN IMMEDIATE also serialises against other processes (e.g. the CLI).
        with self._audit_lock, self.store.transaction() as conn:
            previous = conn.execute("SELECT entry_hash FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
            prev_hash = previous["entry_hash"] if previous else ""
            row = {
                "at": _now().isoformat(),
                "username": str(user.get("username") or "")[:64],
                "role": str(user.get("role") or ""),
                "action": action[:64],
                "target": str(target or "")[:300],
                "detail": str(detail or "")[:500],
                "address": str(address or "")[:64],
            }
            entry_hash = _chain_hash(prev_hash, row)
            conn.execute(
                "INSERT INTO audit_log(at, username, role, action, target, detail, address, prev_hash, entry_hash)"
                " VALUES (:at, :username, :role, :action, :target, :detail, :address, :prev_hash, :entry_hash)",
                {**row, "prev_hash": prev_hash, "entry_hash": entry_hash},
            )

    def audit_entries(self, limit: int = 200) -> list[dict[str, object]]:
        return [
            dict(row)
            for row in self.store.query(
                "SELECT id, at, username, role, action, target, detail, address FROM audit_log ORDER BY id DESC LIMIT ?",
                (max(1, min(int(limit), 1000)),),
            )
        ]

    def verify_audit_chain(self) -> dict[str, object]:
        prev_hash = ""
        count = 0
        for row in self.store.query("SELECT * FROM audit_log ORDER BY id"):
            data = {key: row[key] for key in ("at", "username", "role", "action", "target", "detail", "address")}
            if row["prev_hash"] != prev_hash or row["entry_hash"] != _chain_hash(prev_hash, data):
                return {"ok": False, "entries": count, "broken_at": row["id"]}
            prev_hash = row["entry_hash"]
            count += 1
        return {"ok": True, "entries": count, "broken_at": None}


def _chain_hash(prev_hash: str, row: dict[str, object]) -> str:
    payload = prev_hash + json.dumps(row, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def has_role(user: dict | None, minimum: str) -> bool:
    return bool(user) and ROLE_RANK.get(str(user.get("role")), -1) >= ROLE_RANK[minimum]


# ---------------------------------------------------------------- command line
def _cli(argv: list[str] | None = None) -> int:
    import argparse
    import getpass
    from pathlib import Path

    from nexus_sentinel.store import Store

    parser = argparse.ArgumentParser(prog="python -m nexus_sentinel.auth", description="Manage Nexus Sentinel users.")
    parser.add_argument("--db", default=os.environ.get("NEXUS_SENTINEL_DB_PATH") or str(Path("data") / "nexus_sentinel.db"))
    sub = parser.add_subparsers(dest="command", required=True)
    create = sub.add_parser("create-user")
    create.add_argument("username")
    create.add_argument("--role", choices=ROLES, default="viewer")
    sub.add_parser("set-password").add_argument("username")
    role = sub.add_parser("set-role")
    role.add_argument("username")
    role.add_argument("role", choices=ROLES)
    sub.add_parser("disable-user").add_argument("username")
    sub.add_parser("enable-user").add_argument("username")
    sub.add_parser("list-users")
    sub.add_parser("verify-audit")
    args = parser.parse_args(argv)

    manager = AuthManager(Store(args.db))
    cli_user = {"username": f"cli:{getpass.getuser()}", "role": "admin"}

    def ask_password() -> str:
        # NEXUS_SENTINEL_NEW_PASSWORD lets scripts (e.g. a container entrypoint) set it non-interactively.
        provided = os.environ.get("NEXUS_SENTINEL_NEW_PASSWORD")
        if provided:
            return provided
        first = getpass.getpass("New password: ")
        if first != getpass.getpass("Repeat password: "):
            raise AuthError("The passwords do not match.")
        return first

    try:
        if args.command == "create-user":
            user = manager.create_user(args.username, ask_password(), args.role)
            manager.audit(cli_user, "user_created", user["username"], f"role {user['role']}")
            print(f"Created {user['username']} ({user['role']}). Sign-in is now required for the dashboard.")
        elif args.command == "set-password":
            manager.set_password(args.username, ask_password())
            manager.audit(cli_user, "password_changed", args.username)
            print("Password changed; existing sessions were signed out.")
        elif args.command == "set-role":
            manager.set_role(args.username, args.role)
            manager.audit(cli_user, "role_changed", args.username, f"role {args.role}")
            print("Role changed.")
        elif args.command in ("disable-user", "enable-user"):
            manager.set_disabled(args.username, args.command == "disable-user")
            manager.audit(cli_user, "user_disabled" if args.command == "disable-user" else "user_enabled", args.username)
            print("Done.")
        elif args.command == "list-users":
            for user in manager.list_users():
                print(f"{user['username']:<24} {user['role']:<8} {'disabled' if user['disabled'] else 'active':<9} last sign-in {user['last_login'] or 'never'}")
        elif args.command == "verify-audit":
            result = manager.verify_audit_chain()
            print(f"Audit log OK ({result['entries']} entries)." if result["ok"] else f"Audit log was changed at entry {result['broken_at']}.")
            return 0 if result["ok"] else 1
    except AuthError as error:
        print(error)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(_cli())
