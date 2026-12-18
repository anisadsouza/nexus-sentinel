# Security testing

Final security pass for Nexus Sentinel 2.0 (batch 6, step 7), run on 2026-12-19.
Automated tests live in `tests/test_security.py`, `tests/test_auth.py`,
`tests/test_web.py`, `tests/test_alerts.py` and `tests/test_feeds.py`; run them with
`.venv/bin/python -m unittest`.

## Scope and method

| Area | How it was tested |
|---|---|
| Access control | Every route the server answers (42 entries in `ROUTES`) is requested signed out and as each role. |
| CSRF | Cross-site and same-site requests (`Sec-Fetch-Site`), form content types, foreign `Origin`, foreign `Host`. |
| XSS | Stored script payloads in notes, watchlist and alert text; report HTML; static checks of every page and script. A heuristic scan of all `${…}` interpolations in the dashboard scripts was reviewed by hand. |
| SSRF | Alert webhook against loopback, private, link-local (cloud metadata), IPv6 unique-local, `0.0.0.0`, plain HTTP, other ports, `file:`/`gopher:`, and a name that resolves to a private address. Live inspection was covered earlier (`tests/test_web.py`, `netsafe.py`). |
| Sessions | Fixation, tampered and oversized tokens, sign-out, idle and absolute expiry, sign-out on password/role/status change, cookie flags. |
| Sign-in | Brute-force throttling, identical errors for unknown and known names, no hashing while blocked. |
| Input handling | Oversized bodies, invalid JSON, SQL metacharacters in paths and query parameters, header injection through download names, path traversal. |
| Static analysis | `bandit -r nexus_sentinel scripts` (run from a separate virtual environment, not a project dependency). |
| Dependencies | `pip-audit` against the packages installed in `.venv`. |
| Live server | `curl` against the running threaded server with sign-in on (headers, cookies, 401/403/413/415/404 paths). |

To check that the tests catch regressions, each protection was switched off in turn
(cross-site check, export permission, a security header); the matching tests failed,
and passed again once the code was restored.

## Results

All automated tests pass (199 at the time of writing). Findings from this pass and
what was done:

| # | Finding | Severity | Status |
|---|---|---|---|
| 1 | `GET /api/analyze?private=0` saves a scan. While sign-in is off (local use), any website open in the same browser could have added scans to the shared history with an `<img>` tag. | Medium | Fixed: every `/api/` request marked `Sec-Fetch-Site: cross-site` or `same-site` is refused (this also covers other apps on localhost). |
| 2 | The PhishTank feed was downloaded over plain HTTP. Someone on the network path could add or remove listings, which count as verdict evidence. | Medium | Fixed: feeds are HTTPS-only, and redirects that leave HTTPS are refused. |
| 3 | A blocked sign-in still ran the password hash, so blocked attempts cost the server the same CPU as real ones. | Low | Fixed: blocked attempts return at once; the error message is the same. |
| 4 | Changing your own password re-ran the full sign-in, which created an extra session and an audit entry. | Low | Fixed: a separate, throttled password check. |
| 5 | The alert webhook inherited `NEXUS_SENTINEL_ALLOW_PRIVATE_FETCH` (meant for live inspection in a lab). | Low | Fixed: private webhook targets need their own `NEXUS_SENTINEL_ALERT_WEBHOOK_ALLOW_PRIVATE=1`. |
| 6 | The `Server` header revealed the exact Python version. | Info | Fixed: `Server: NexusSentinel`. |
| 7 | Two safety checks used `assert`, which `python -O` removes (domain-split leakage in training, held-out separation in learning from reviews). | Low | Fixed: explicit errors. |
| 8 | A few server-generated values in the AI-details view were inserted without escaping (not attacker-controlled). | Info | Fixed: escaped for defence in depth. |
| 9 | New response headers: `Cross-Origin-Resource-Policy` and `Cross-Origin-Opener-Policy: same-origin`, `Permissions-Policy`; `Strict-Transport-Security` when `NEXUS_SENTINEL_SECURE_COOKIES=1`. | Hardening | Added. |

### Static analysis (bandit)

1 high, 17 medium, 15 low before the fixes; reviewed one by one:

- **B324 SHA-1** (`graph.py`): campaign identifiers only, not security. Marked `usedforsecurity=False`.
- **B608 "SQL injection"** (13 places): false positives. Every query passes values as `?` parameters; the
  f-strings only join placeholders (`?,?,?`) or fixed, whitelisted fragments (sort orders, filters).
  `tests/test_security.py::InjectionTests` sends injection strings through the same paths.
- **B310 `urlopen`**: the feed downloader (now HTTPS-only with a redirect guard) and offline scripts with
  fixed HTTPS URLs.
- **B101 `assert`**: two replaced with explicit errors (finding 7).
- **B110 `try/except/pass`, B311 `random`, B105**: intentional. Alerting and feeds must never break a scan,
  `random` only shuffles training data with a fixed seed, and B105 flags `None` defaults.

### Dependencies (pip-audit)

No known vulnerabilities in the runtime dependencies (numpy, scikit-learn, shap, pandas, joblib, openpyxl).
`setuptools 82.0.1` in the virtual environment has advisories PYSEC-2026-3447 and GHSA-xmj3-9gf7-h52w. It is a
packaging tool, not used by the running app; upgrade it with `.venv/bin/pip install -U setuptools`.

## Controls in place (summary)

- **Network**: listens on 127.0.0.1 by default; `Host` allowlist (DNS-rebinding defence).
- **Sign-in**: PBKDF2-SHA256 (600k iterations); 256-bit session tokens stored as SHA-256; HttpOnly,
  SameSite=Strict cookie (`__Host-`, Secure with HTTPS); 2 h idle / 12 h maximum; throttling per name and address.
- **Authorisation**: one permission table (`web._required_role`) checked before any handler; the dashboard hides
  only for clarity.
- **CSRF**: JSON-only POST, `Origin` check, `Sec-Fetch-Site` check, SameSite=Strict.
- **XSS**: strict CSP with no inline script, `esc()` on every interpolated value, escaped report HTML.
- **SSRF**: DNS pinning, per-hop redirect validation, public addresses only, port allowlist (live inspection and webhook).
- **Integrity**: hash-chained audit log; analyst-cleared sites never exported; feeds HTTPS-only and treated as evidence,
  not verdicts.

## Known limitations and advice for deployment

- **Not a hardened HTTP server**: wsgiref has no protection against slow clients (slowloris) or connection floods. On a
  network, put it behind a reverse proxy (nginx, Caddy) that terminates TLS, limits request time and size, and
  rate-limits. Set `NEXUS_SENTINEL_SECURE_COOKIES=1`, and set `NEXUS_SENTINEL_TRUST_PROXY=1` only when the proxy sets
  `X-Forwarded-For`.
- **Sign-in throttling is in memory**: it resets on restart and is per process.
- **Signed-in spam**: a signed-in user could fill the audit log with refused requests; each entry is small and the log
  shows who did it.
- **Sign-in off means local admin**: without users, anyone who can reach the port is an admin. Keep the default
  127.0.0.1 binding, or create a user first.
- **No multi-factor sign-in**: use a proxy with single sign-on if that is required.
- **The audit chain detects edits but cannot prevent them**: someone with write access to the database file can rebuild
  the whole chain. For stronger guarantees, ship entries to an external log store.
