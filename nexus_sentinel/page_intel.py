"""Website intelligence: form destinations, static JavaScript analysis,
tracking identifiers and structural (template) fingerprints.

Nothing here executes page code. JavaScript is inspected as text only.
"""

from __future__ import annotations

import hashlib
from html.parser import HTMLParser
import re
from urllib.parse import urljoin, urlparse

MAX_SCRIPT_CHARS = 400_000
MAX_TAGS = 4_000

# (id, points-hint label, regex, description). Patterns are deliberately
# specific to keep false positives on ordinary sites low.
_JS_PATTERNS: tuple[tuple[str, str, re.Pattern[str], str], ...] = (
    ("telegram_exfiltration", "high", re.compile(r"api\.telegram\.org/bot\d{6,}:[\w-]{20,}", re.I),
     "Sends data to a Telegram bot, a common way phishing kits deliver stolen credentials."),
    ("discord_webhook_exfiltration", "high", re.compile(r"discord(?:app)?\.com/api/webhooks/\d+/[\w-]+", re.I),
     "Posts data to a Discord webhook, a common credential drop."),
    ("keylogger", "high", re.compile(r"addEventListener\(\s*['\"]key(?:down|up|press)['\"][^)]*\)[\s\S]{0,400}?(?:fetch|XMLHttpRequest|sendBeacon|\$\.(?:post|ajax)|\.send\()", re.I),
     "Captures keystrokes and sends them over the network."),
    ("credential_harvest_script", "high", re.compile(r"(?:password|passwd|pass)['\"]?\]?\)?\.value[\s\S]{0,300}?(?:fetch\(|XMLHttpRequest|sendBeacon|\$\.(?:post|ajax)\()", re.I),
     "Reads a password field and sends it with a script instead of a normal form."),
    ("packed_javascript", "medium", re.compile(r"eval\(function\(p,a,c,k,e,(?:r|d)\)"),
     "Uses a JavaScript packer that hides what the code does."),
    ("obfuscator_identifiers", "medium", re.compile(r"(?:_0x[a-f0-9]{4,6}[\s\S]{0,40}){8,}"),
     "Contains machine-obfuscated code (javascript-obfuscator style identifiers)."),
    ("eval_decoded_payload", "medium", re.compile(r"(?:eval|Function)\s*\(\s*(?:atob|unescape|decodeURIComponent|window\.atob)\s*\(", re.I),
     "Decodes a hidden payload and executes it."),
    ("document_write_decoded", "medium", re.compile(r"document\.write\s*\(\s*(?:atob|unescape|decodeURIComponent)\s*\(", re.I),
     "Writes decoded hidden content into the page."),
    ("large_base64_blob", "low", re.compile(r"['\"][A-Za-z0-9+/]{2000,}={0,2}['\"]"),
     "Embeds a very large encoded blob in a script."),
    ("disable_right_click", "low", re.compile(r"contextmenu['\"][\s\S]{0,80}?preventDefault|oncontextmenu\s*=\s*['\"]?\s*return\s+false", re.I),
     "Blocks right-click, a common way to hinder inspection."),
    ("devtools_detection", "low", re.compile(r"devtools(?:open|detector|-detect)|setInterval\([^)]{0,60}debugger", re.I),
     "Tries to detect or block browser developer tools."),
    ("ip_geolocation_lookup", "low", re.compile(r"(?:ipapi\.co|ip-api\.com|ipinfo\.io|geoplugin\.net|api\.ipify\.org)", re.I),
     "Looks up the visitor's IP or location, often used by kits to log victims or filter out researchers."),
)

_TRACKING_PATTERNS = (
    ("google_analytics", re.compile(r"\bUA-\d{4,10}-\d{1,4}\b")),
    ("google_tag", re.compile(r"\bG-[A-Z0-9]{8,12}\b")),
    ("google_tag_manager", re.compile(r"\bGTM-[A-Z0-9]{5,8}\b")),
    ("facebook_pixel", re.compile(r"fbq\(\s*['\"]init['\"]\s*,\s*['\"](\d{10,20})['\"]")),
    ("yandex_metrica", re.compile(r"\bym\(\s*(\d{6,10})\s*,\s*['\"]init['\"]")),
    ("telegram_bot", re.compile(r"api\.telegram\.org/bot(\d{6,}):", re.I)),
)

_COMMON_CDN_HOSTS = (
    "googleapis.com", "gstatic.com", "jsdelivr.net", "cdnjs.cloudflare.com", "unpkg.com",
    "jquery.com", "bootstrapcdn.com", "cloudflare.com", "googletagmanager.com",
    "google-analytics.com", "fontawesome.com", "recaptcha.net",
)


class _PageParser(HTMLParser):
    def __init__(self, base_url: str) -> None:
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self.forms: list[dict[str, object]] = []
        self.scripts: list[str] = []
        self.script_sources: list[str] = []
        self.resource_urls: list[str] = []
        self.icon_urls: list[str] = []
        self.tag_sequence: list[str] = []
        self.title_parts: list[str] = []
        self._script_chars = 0
        self._in_script = False
        self._in_title = False
        self._current_form: dict[str, object] | None = None

    def handle_starttag(self, tag: str, attrs) -> None:
        tag = tag.lower()
        attributes = {key.lower(): (value or "") for key, value in attrs if key}
        if len(self.tag_sequence) < MAX_TAGS:
            self.tag_sequence.append(tag)

        if tag == "form":
            action = attributes.get("action", "").strip()
            self._current_form = {
                "action": urljoin(self.base_url, action) if action and not action.lower().startswith(("mailto:", "javascript:")) else action,
                "method": (attributes.get("method") or "get").lower(),
                "input_types": [],
                "input_names": [],
            }
            self.forms.append(self._current_form)
        elif tag in {"input", "select", "textarea"} and self._current_form is not None:
            input_type = (attributes.get("type") or tag).lower()
            if len(self._current_form["input_types"]) < 40:
                self._current_form["input_types"].append(input_type)
                name = (attributes.get("name") or attributes.get("id") or "")[:40]
                if name:
                    self._current_form["input_names"].append(name)
        elif tag == "script":
            source = attributes.get("src", "").strip()
            if source:
                self.script_sources.append(urljoin(self.base_url, source))
            else:
                self._in_script = True
        elif tag == "link":
            rel = attributes.get("rel", "").lower()
            href = attributes.get("href", "").strip()
            if href and "icon" in rel:
                self.icon_urls.append(urljoin(self.base_url, href))
            elif href and "stylesheet" in rel:
                self.resource_urls.append(urljoin(self.base_url, href))
        elif tag in {"img", "iframe", "source"}:
            source = attributes.get("src", "").strip()
            if source and not source.startswith("data:"):
                self.resource_urls.append(urljoin(self.base_url, source))
        elif tag == "title":
            self._in_title = True

    def handle_endtag(self, tag: str) -> None:
        tag = tag.lower()
        if tag == "form":
            self._current_form = None
        elif tag == "script":
            self._in_script = False
        elif tag == "title":
            self._in_title = False

    def handle_data(self, data: str) -> None:
        if self._in_script and self._script_chars < MAX_SCRIPT_CHARS:
            chunk = data[: MAX_SCRIPT_CHARS - self._script_chars]
            self.scripts.append(chunk)
            self._script_chars += len(chunk)
        elif self._in_title:
            self.title_parts.append(data.strip())


def analyze_page(html: str, base_url: str) -> dict[str, object]:
    parser = _PageParser(base_url)
    try:
        parser.feed(html)
        parser.close()
    except Exception:  # malformed HTML is normal on phishing pages
        pass

    page_host = (urlparse(base_url).hostname or "").lower()
    inline_js = "\n".join(parser.scripts)
    forms = [_describe_form(form, page_host) for form in parser.forms[:20]]
    script_findings = _scan_javascript(inline_js + "\n" + html[:MAX_SCRIPT_CHARS])
    tracking_ids = _tracking_ids(html)
    resource_hosts = sorted(
        {
            host
            for host in (urlparse(url).hostname for url in parser.script_sources + parser.resource_urls)
            if host and host != page_host
        }
    )[:50]

    return {
        "forms": forms,
        "credential_form_count": sum(1 for form in forms if form["collects_password"]),
        "form_action_hosts": sorted({form["action_host"] for form in forms if form["action_host"] and form["action_host"] != page_host}),
        "form_to_email": any(form["submits_to_email"] for form in forms),
        "script_findings": script_findings,
        "script_hosts": sorted({urlparse(url).hostname or "" for url in parser.script_sources} - {"", page_host})[:30],
        "uncommon_script_hosts": [
            host for host in sorted({urlparse(url).hostname or "" for url in parser.script_sources} - {"", page_host})
            if not any(host == cdn or host.endswith("." + cdn) for cdn in _COMMON_CDN_HOSTS)
        ][:30],
        "resource_hosts": resource_hosts,
        "tracking_ids": tracking_ids,
        "icon_url": parser.icon_urls[0] if parser.icon_urls else urljoin(base_url, "/favicon.ico"),
        "fingerprints": {
            "dom_simhash": f"{simhash(_shingles(parser.tag_sequence)):016x}" if len(parser.tag_sequence) >= 8 else None,
            "dom_sha256": hashlib.sha256(" ".join(parser.tag_sequence).encode()).hexdigest() if parser.tag_sequence else None,
            "title_sha256": hashlib.sha256(" ".join(parser.title_parts).strip().lower().encode()).hexdigest() if any(parser.title_parts) else None,
            "tag_count": len(parser.tag_sequence),
        },
    }


def _describe_form(form: dict[str, object], page_host: str) -> dict[str, object]:
    action = str(form.get("action") or "")
    lowered = action.lower()
    action_host = (urlparse(action).hostname or "").lower() if lowered.startswith(("http://", "https://")) else ""
    input_types = list(form.get("input_types", []))
    names = " ".join(str(name).lower() for name in form.get("input_names", []))
    return {
        "action": action[:300],
        "action_host": action_host,
        "method": form.get("method", "get"),
        "external": bool(action_host and page_host and action_host != page_host),
        "submits_to_email": lowered.startswith("mailto:"),
        "collects_password": "password" in input_types,
        "collects_card": bool(re.search(r"card|cvv|cvc|expir|ccnum", names)),
        "collects_identity": bool(re.search(r"ssn|social|dob|birth|passport", names)),
        "input_types": input_types[:15],
    }


def _scan_javascript(text: str) -> list[dict[str, str]]:
    findings = []
    for finding_id, severity, pattern, description in _JS_PATTERNS:
        match = pattern.search(text)
        if match:
            findings.append(
                {
                    "id": finding_id,
                    "severity": severity,
                    "description": description,
                    "evidence": _redact(match.group(0))[:120],
                }
            )
    return findings


def _tracking_ids(html: str) -> list[dict[str, str]]:
    found: list[dict[str, str]] = []
    seen: set[str] = set()
    for kind, pattern in _TRACKING_PATTERNS:
        for match in pattern.finditer(html[:2_000_000]):
            value = match.group(1) if match.groups() else match.group(0)
            key = f"{kind}:{value}"
            if key not in seen:
                seen.add(key)
                found.append({"type": kind, "value": value})
            if len(found) >= 20:
                return found
    return found


def _redact(evidence: str) -> str:
    # Never echo live bot tokens or webhook secrets back to analysts verbatim.
    evidence = re.sub(r"(bot\d{6,}:)[\w-]{6,}", r"\1<redacted>", evidence)
    return re.sub(r"(webhooks/\d+/)[\w-]+", r"\1<redacted>", evidence)


def _shingles(tags: list[str], size: int = 3) -> list[str]:
    return [" ".join(tags[index:index + size]) for index in range(max(len(tags) - size + 1, 0))]


def simhash(features: list[str], bits: int = 64) -> int:
    weights = [0] * bits
    for feature in features:
        value = int.from_bytes(hashlib.blake2b(feature.encode(), digest_size=8).digest(), "big")
        for bit in range(bits):
            weights[bit] += 1 if value >> bit & 1 else -1
    return sum(1 << bit for bit in range(bits) if weights[bit] > 0)


def hamming_distance(first: str | int, second: str | int) -> int:
    first_int = int(first, 16) if isinstance(first, str) else first
    second_int = int(second, 16) if isinstance(second, str) else second
    return bin(first_int ^ second_int).count("1")
