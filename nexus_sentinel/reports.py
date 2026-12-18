"""Investigation reports for a domain or a campaign.

A report answers the questions an analyst is asked after a detection:
what was found, why it was flagged, which indicators to block or search
for, what it is connected to, how it changed over time, what an analyst
decided, and what to do next. Every report is built from saved evidence
only and is available as JSON, Markdown and a printable HTML page.
"""

from __future__ import annotations

from datetime import datetime, timezone
import html
import json

INDICATOR_KINDS = {
    "ip": "IP addresses",
    "nameserver": "Name servers",
    "mail_server": "Mail servers",
    "tls_certificate": "TLS certificate SHA-256",
    "tracking_id": "Tracking IDs",
    "telegram_bot": "Telegram bots",
    "form_collector": "Form destinations (where data is sent)",
    "landing_domain": "Redirect destinations",
    "redirect_via": "Redirect hops",
    "script_host": "Uncommon script hosts",
    "favicon": "Site icon SHA-256",
    "dom_simhash": "Page template fingerprint",
}
CAVEAT = (
    "This report is built from automated scans and saved history. Shared infrastructure suggests a common operator "
    "but no single DNS, TLS or page signal proves malicious intent. Confirm before taking action that affects others."
)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


# ---------------------------------------------------------------- builders

def domain_report(service, domain: str) -> dict[str, object] | None:
    domain = domain.strip().lower()
    store = service.store
    scans = store.query(
        "SELECT id, url, analyzed_at, risk_score, classification, record_json FROM scans"
        " WHERE registered_domain = ? ORDER BY id DESC LIMIT 200",
        (domain,),
    )
    if not scans:
        return None
    latest = json.loads(scans[0]["record_json"])
    engine = latest.get("risk_engine") or {}
    graph = service.graph
    history = graph.domain_history(domain)
    campaign_id = history.get("campaign_id")
    campaign = graph.campaign(campaign_id) if campaign_id else None
    feedback_rows = [item for item in service.feedback.list(limit=200, include_inactive=True) if item["domain"] == domain]
    active_label = next((item["label"] for item in feedback_rows if item["active"]), None)
    verdict = str(latest.get("classification") or scans[0]["classification"])
    report = {
        "report_type": "domain",
        "generated_at": _now(),
        "subject": domain,
        "summary": {
            "domain": domain,
            "verdict": verdict,
            "risk_score": latest.get("risk_score"),
            "probability": engine.get("probability"),
            "analyst_label": active_label,
            "automatic_verdict": (engine.get("automatic") or {}).get("classification"),
            "first_seen": history.get("first_seen"),
            "last_seen": scans[0]["analyzed_at"],
            "scan_count": history.get("scan_count", len(scans)),
            "live_scan_count": history.get("live_scan_count"),
            "urls": sorted({row["url"] for row in scans})[:50],
            "campaign": _campaign_brief(campaign),
            "brands_targeted": sorted({finding.get("brand") for finding in ((latest.get("extracted_features") or {}).get("domain_profile") or {}).get("impersonation", []) if finding.get("brand")}),
        },
        "why": _why(latest),
        "indicators": _indicators(store, [domain]),
        "infrastructure": _infrastructure_brief(latest.get("infrastructure") or {}),
        "website": _website_brief(latest.get("content_analysis") or {}),
        "relationships": [
            {"domain": item["domain"], "score": item["score"], "strength": item["strength"], "summary": item["summary"]}
            for item in graph.related(domain, limit=15)
        ],
        "history": history.get("events", [])[-50:],
        "analyst_feedback": feedback_rows[:50],
        "recommended_actions": _domain_actions(verdict, active_label, latest, campaign),
        "caveat": CAVEAT,
    }
    return report


def campaign_report(service, campaign_id: str) -> dict[str, object] | None:
    campaign = service.graph.campaign(campaign_id)
    if campaign is None:
        return None
    members = list(campaign["domains"])
    return {
        "report_type": "campaign",
        "generated_at": _now(),
        "subject": campaign_id,
        "summary": {
            "campaign_id": campaign_id,
            "verdict": campaign["verdict"],
            "verdict_label": campaign["verdict_label"],
            "status": campaign.get("status"),
            "priority": campaign.get("priority"),
            "priority_reasons": campaign.get("priority_reasons", []),
            "size": campaign["size"],
            "first_seen": campaign.get("first_seen"),
            "last_seen": campaign.get("last_seen"),
            "brands_targeted": campaign.get("brands", []),
            "analyst_confirmed": campaign.get("analyst_confirmed", []),
            "analyst_cleared": campaign.get("analyst_cleared", []),
        },
        "members": [
            {key: member.get(key) for key in ("domain", "classification", "max_risk", "first_seen", "last_seen", "scan_count", "analyst_label")}
            for member in campaign.get("members", [])
        ],
        "why": [
            {"a": link["a"], "b": link["b"], "score": link["score"], "strength": link["strength"],
             "evidence": [{"label": item["label"], "value": item["value"], "weight": item["weight"], "reason": item["reason"]} for item in link["evidence"] if not item.get("commodity")]}
            for link in campaign.get("links", [])[:40]
        ],
        "indicators": _indicators(service.store, members),
        "shared_values": campaign.get("shared_values", []),
        "history": campaign.get("timeline", [])[-80:],
        "recommended_actions": _campaign_actions(campaign),
        "caveat": CAVEAT,
    }


def _campaign_brief(campaign: dict[str, object] | None) -> dict[str, object] | None:
    if not campaign:
        return None
    return {key: campaign.get(key) for key in ("id", "verdict_label", "size", "status", "priority")}


def _why(record: dict[str, object]) -> dict[str, object]:
    engine = record.get("risk_engine") or {}
    components = []
    for component in engine.get("components", []):
        items = [
            {"label": item.get("label"), "detail": item.get("reason") or item.get("description") or "", "log_odds": item.get("log_odds"), "points": item.get("points")}
            for item in component.get("items", [])[:6]
        ]
        components.append({"label": component.get("label"), "kind": component.get("kind"), "log_odds": component.get("log_odds"), "points": component.get("points"), "items": items})
    return {
        "engine": engine.get("engine"),
        "components": components,
        "floors": [floor.get("reason") for floor in engine.get("floors_applied", [])],
        "analyst": engine.get("analyst"),
        "rule_findings": [item.get("reason") for item in record.get("score_breakdown", [])][:15],
    }


def _indicators(store, domains: list[str]) -> dict[str, list[str]]:
    indicators: dict[str, list[str]] = {"Domains": sorted(domains)}
    if not domains:
        return indicators
    marks = ",".join("?" * len(domains[:500]))
    rows = store.query(
        f"SELECT DISTINCT kind, value, commodity FROM observations WHERE domain IN ({marks}) ORDER BY kind, value",
        domains[:500],
    )
    for row in rows:
        if row["kind"] in INDICATOR_KINDS and not row["commodity"]:
            indicators.setdefault(INDICATOR_KINDS[row["kind"]], []).append(str(row["value"]).replace("telegram_bot:", "bot "))
    return {key: values[:100] for key, values in indicators.items()}


def _infrastructure_brief(infrastructure: dict[str, object]) -> dict[str, object]:
    if not infrastructure:
        return {}
    registration = infrastructure.get("registration") or {}
    tls = infrastructure.get("tls") or {}
    return {
        "status": infrastructure.get("status"),
        "addresses": [item.get("ip") for item in infrastructure.get("addresses", []) if isinstance(item, dict)][:10],
        "providers": infrastructure.get("providers", []),
        "registrar": registration.get("registrar"),
        "domain_age_days": registration.get("age_days"),
        "tls_issuer": tls.get("issuer"),
        "tls_verified": tls.get("verified"),
        "tls_age_days": tls.get("age_days"),
    }


def _website_brief(content: dict[str, object]) -> dict[str, object]:
    if content.get("status") != "fetched":
        return {"status": content.get("status") or "not_fetched"}
    return {
        "status": "fetched",
        "title": content.get("page_title"),
        "password_field": content.get("password_field_detected"),
        "form_destinations": content.get("form_action_hosts", [])[:10],
        "script_findings": [item.get("title") or item.get("id") for item in content.get("script_findings", [])][:10],
        "brand_keywords": content.get("brand_keywords_detected", [])[:10],
    }


def _domain_actions(verdict: str, analyst_label: str | None, record: dict[str, object], campaign) -> list[str]:
    label = analyst_label or ("phishing" if verdict == "phishing" else None)
    actions: list[str] = []
    if analyst_label == "legitimate":
        return ["An analyst marked this domain legitimate. No blocking action; keep monitoring if it changes infrastructure."]
    if label == "phishing":
        actions += [
            "Block the domain and the listed indicators at the email gateway, web proxy and DNS resolver.",
            "Search mail and proxy logs for the URLs and indicators to find users who received or opened the link.",
            "Ask users who entered credentials to reset their password and revoke active sessions; check for MFA fatigue prompts.",
        ]
        brands = ((record.get("extracted_features") or {}).get("domain_profile") or {}).get("impersonation", [])
        if brands:
            actions.append("Report the impersonation to the targeted brand's abuse team and to the registrar/hosting provider.")
        if not analyst_label:
            actions.append("Confirm the verdict and record it as analyst feedback so later scans and the model learn from it.")
    elif verdict == "suspicious":
        actions += [
            "Run a live check if it has not been done, and review the page and redirect evidence.",
            "Hold the link (quarantine the email) until an analyst confirms or clears it, then record the decision as feedback.",
        ]
    else:
        actions.append("No action needed from the automatic checks. Re-scan if the link is reported again.")
    if campaign:
        actions.append(f"Review the related campaign {campaign['id']} ({campaign['size']} domains): the same operator may use the other domains.")
    return actions


def _campaign_actions(campaign: dict[str, object]) -> list[str]:
    if campaign.get("analyst_cleared") and len(campaign["analyst_cleared"]) == campaign["size"]:
        return ["All members were marked legitimate. No action."]
    actions = []
    if campaign["verdict"] in ("confirmed_phishing_campaign", "phishing_campaign"):
        actions += [
            "Block every member domain and the shared indicators (certificates, tracking IDs, form destinations, bots).",
            "Hunt for the shared indicators in proxy, DNS and mail logs: new domains reusing them belong to the same operator.",
        ]
    else:
        actions.append("Review the members flagged suspicious; confirm or clear each and record analyst feedback.")
    if campaign.get("status") == "active":
        actions.append("The campaign is active: re-scan members regularly to catch infrastructure changes.")
    if campaign.get("brands"):
        actions.append("Notify the targeted brands: " + ", ".join(campaign["brands"]) + ".")
    return actions


# ---------------------------------------------------------------- rendering

def to_markdown(report: dict[str, object]) -> str:
    summary = report["summary"]
    title = f"Nexus Sentinel investigation report: {report['subject']}"
    lines = [f"# {title}", "", f"Generated {report['generated_at'][:19].replace('T', ' ')} UTC", "", "## Summary", ""]
    for key, value in summary.items():
        if value in (None, [], ""):
            continue
        if key == "priority_reasons":
            value = "; ".join(f"{item['reason']} (+{item['points']})" for item in value)
        elif isinstance(value, list):
            value = ", ".join(str(item) for item in value[:20])
        elif isinstance(value, dict):
            value = ", ".join(f"{k}: {v}" for k, v in value.items() if v is not None)
        lines.append(f"- **{key.replace('_', ' ').capitalize()}:** {value}")
    lines += ["", "## Why", ""]
    why = report.get("why")
    if isinstance(why, dict):
        for component in why.get("components", []):
            weight = component.get("log_odds") if component.get("log_odds") is not None else component.get("points")
            lines.append(f"- **{component['label']}** ({component.get('kind')}): {weight}")
            for item in component.get("items", []):
                lines.append(f"  - {item['label']}{(': ' + item['detail']) if item.get('detail') else ''}")
        for floor in why.get("floors", []):
            lines.append(f"- Minimum verdict applied: {floor}")
        if why.get("analyst"):
            lines.append(f"- Analyst verdict: {why['analyst'].get('label')} ({why['analyst'].get('note') or 'no note'})")
    elif isinstance(why, list):
        for link in why:
            lines.append(f"- {link['a']} ↔ {link['b']} ({link['strength']}, {round(float(link['score']) * 100)}%)")
            for item in link["evidence"]:
                lines.append(f"  - {item['label']}: `{item['value']}` — {item['reason']}")
    lines += ["", "## Indicators", ""]
    for kind, values in report.get("indicators", {}).items():
        lines.append(f"- **{kind}:** " + ", ".join(f"`{value}`" for value in values))
    if report.get("members"):
        lines += ["", "## Members", "", "| Domain | Verdict | Max risk | First seen | Analyst |", "| --- | --- | --- | --- | --- |"]
        for member in report["members"]:
            lines.append(f"| {member['domain']} | {member.get('classification') or ''} | {member.get('max_risk') or ''} | {str(member.get('first_seen') or '')[:10]} | {member.get('analyst_label') or ''} |")
    if report.get("relationships"):
        lines += ["", "## Related domains", ""]
        lines += [f"- {item['domain']} ({item['strength']}, {round(float(item['score']) * 100)}%): {item['summary']}" for item in report["relationships"]]
    if report.get("history"):
        lines += ["", "## History", ""]
        lines += [f"- {str(event.get('at'))[:10]} — {event.get('description')}" for event in report["history"]]
    if report.get("analyst_feedback"):
        lines += ["", "## Analyst feedback", ""]
        lines += [f"- {str(item['created_at'])[:10]} {item['label']} ({item['scope']}){' — ' + item['note'] if item.get('note') else ''}{'' if item['active'] else ' (superseded)'}" for item in report["analyst_feedback"]]
    lines += ["", "## Recommended actions", ""] + [f"1. {action}" for action in report.get("recommended_actions", [])]
    lines += ["", "---", "", f"_{report['caveat']}_", ""]
    return "\n".join(lines)


def to_html(report: dict[str, object]) -> str:
    """Printable, self-contained page (no scripts). Every value is escaped."""
    body = _markdown_to_html(to_markdown(report))
    title = html.escape(f"Nexus Sentinel report: {report['subject']}")
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>{title}</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<link rel="icon" href="data:,">
<style>
body {{ font: 15px/1.55 -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; color: #0f172a; max-width: 900px; margin: 32px auto; padding: 0 20px; }}
h1 {{ font-size: 1.5rem; border-bottom: 2px solid #0f172a; padding-bottom: 8px; }}
h2 {{ font-size: 1.1rem; margin-top: 28px; color: #334155; text-transform: uppercase; letter-spacing: .04em; }}
code {{ background: #f1f5f9; padding: 1px 4px; border-radius: 4px; word-break: break-all; font-size: .88em; }}
table {{ border-collapse: collapse; width: 100%; font-size: .9em; }} td, th {{ border: 1px solid #cbd5e1; padding: 4px 8px; text-align: left; }}
li {{ margin: 3px 0; }} em {{ color: #64748b; }}
@media print {{ body {{ margin: 0; }} }}
</style></head><body>{body}</body></html>"""


def _inline(text: str) -> str:
    escaped = html.escape(text)
    parts = escaped.split("`")
    for index in range(1, len(parts), 2):
        parts[index] = f"<code>{parts[index]}</code>"
    escaped = "".join(parts)
    while "**" in escaped:
        escaped = escaped.replace("**", "<strong>", 1).replace("**", "</strong>", 1)
    return escaped


def _markdown_to_html(markdown: str) -> str:
    """Tiny renderer for the subset produced by ``to_markdown``."""
    out: list[str] = []
    open_list: str | None = None
    table: list[list[str]] = []

    def close_list() -> None:
        nonlocal open_list
        if open_list:
            out.append(f"</{open_list}>")
            open_list = None

    def flush_table() -> None:
        if table:
            head, *rows = table
            out.append("<table><thead><tr>" + "".join(f"<th>{_inline(cell)}</th>" for cell in head) + "</tr></thead><tbody>")
            out.extend("<tr>" + "".join(f"<td>{_inline(cell)}</td>" for cell in row) + "</tr>" for row in rows)
            out.append("</tbody></table>")
            table.clear()

    for line in markdown.splitlines():
        if line.startswith("|"):
            close_list()
            cells = [cell.strip() for cell in line.strip("|").split("|")]
            if not all(set(cell) <= {"-", " "} for cell in cells):
                table.append(cells)
            continue
        flush_table()
        if line.startswith("# "):
            close_list(); out.append(f"<h1>{_inline(line[2:])}</h1>")
        elif line.startswith("## "):
            close_list(); out.append(f"<h2>{_inline(line[3:])}</h2>")
        elif line.startswith("  - "):
            out.append(f"<ul><li>{_inline(line[4:])}</li></ul>")
        elif line.startswith("- ") or line.startswith("1. "):
            kind = "ul" if line.startswith("- ") else "ol"
            if open_list != kind:
                close_list(); out.append(f"<{kind}>"); open_list = kind
            out.append(f"<li>{_inline(line[2:] if kind == 'ul' else line[3:])}</li>")
        elif line.startswith("_") and line.endswith("_"):
            close_list(); out.append(f"<p><em>{html.escape(line.strip('_'))}</em></p>")
        elif line == "---":
            close_list(); out.append("<hr>")
        elif line.strip():
            close_list(); out.append(f"<p>{_inline(line)}</p>")
    close_list()
    flush_table()
    return "\n".join(out)
