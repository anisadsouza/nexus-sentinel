"""STIX 2.1 export of saved results, so other security tools can import them.

What is exported (only websites judged phishing or suspicious, or confirmed as
phishing by an analyst; websites an analyst marked safe are never exported):

* ``indicator`` for each website (``[domain-name:value = '...']``) and for up to
  ``MAX_URLS_PER_DOMAIN`` of its links (``[url:value = '...']``).
  ``indicator_types`` is ``malicious-activity`` for phishing and
  ``anomalous-activity`` for suspicious; ``confidence`` is the risk score
  (95 when an analyst confirmed it).
* ``domain-name`` observables with ``resolves_to_refs`` to the ``ipv4-addr`` /
  ``ipv6-addr`` observables seen in live scans (shared hosting and CDN
  addresses are left out: they are not indicators).
* a ``note`` per website explaining the verdict in plain words, with the
  caveat that no single signal proves intent.
* for a campaign, a ``campaign`` object and ``indicates`` relationships.
* a producer ``identity`` and a TLP marking (default TLP:AMBER, because
  results can describe internal traffic).

Object ids are random UUIDv4 (as STIX 2.1 recommends for SDOs), created once
and stored in the ``stix_ids`` table, so exporting the same website twice gives
the same ids and importers update rather than duplicate. Observables use the
STIX-defined deterministic UUIDv5 over their ``value``, so their ids match
other producers'. Bundles pass the OASIS ``stix2-validator`` in strict mode.
"""
from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone

from nexus_sentinel.reports import CAVEAT

SPEC_VERSION = "2.1"
STIX_SCO_NAMESPACE = uuid.UUID("00abedb4-aa42-466c-9c01-fed23315a9b7")  # defined by STIX 2.1 for SCO ids
MAX_URLS_PER_DOMAIN = 25
MAX_FEED_DOMAINS = 2000

# Predefined TLP 1.0 marking definitions from the STIX 2.1 specification.
TLP = {
    "white": "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9",
    "green": "marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da",
    "amber": "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82",
    "red": "marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed",
}
_TLP_CREATED = "2017-01-20T00:00:00.000Z"
IDENTITY_KEY = "identity:nexus-sentinel"


def _ts(value: object = None) -> str:
    """STIX timestamp: UTC with millisecond precision and a Z suffix."""
    if isinstance(value, str) and value:
        try:
            moment = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            moment = datetime.now(timezone.utc)
    else:
        moment = datetime.now(timezone.utc)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    moment = moment.astimezone(timezone.utc)
    return moment.strftime("%Y-%m-%dT%H:%M:%S.") + f"{moment.microsecond // 1000:03d}Z"


def _sdo_id(store, kind: str, key: str) -> str:
    """Stable random UUIDv4 id for an exported object (created on first export)."""
    name = f"{kind}:{key}"
    row = store.query_one("SELECT stix_id FROM stix_ids WHERE key = ?", (name,))
    if row:
        return str(row["stix_id"])
    store.execute("INSERT OR IGNORE INTO stix_ids(key, stix_id) VALUES (?, ?)", (name, f"{kind}--{uuid.uuid4()}"))
    return str(store.query_one("SELECT stix_id FROM stix_ids WHERE key = ?", (name,))["stix_id"])


def _sco_id(kind: str, value: str) -> str:
    # STIX 2.1 §2.9: UUIDv5 over the canonical JSON of the id contributing properties.
    return f"{kind}--{uuid.uuid5(STIX_SCO_NAMESPACE, json.dumps({'value': value}, separators=(',', ':'), ensure_ascii=False))}"


def pattern_literal(value: str) -> str:
    """Quote a value for a STIX pattern string literal."""
    return "'" + value.replace("\\", "\\\\").replace("'", "\\'") + "'"


def _identity(identity_id: str, created: str) -> dict[str, object]:
    return {
        "type": "identity",
        "spec_version": SPEC_VERSION,
        "id": identity_id,
        "created": created,
        "modified": created,
        "name": "Nexus Sentinel",
        "identity_class": "system",
        "description": "Phishing link analysis. Verdicts are automated unless marked as analyst-confirmed.",
    }


def _marking(tlp: str) -> dict[str, object]:
    return {
        "type": "marking-definition",
        "spec_version": SPEC_VERSION,
        "id": TLP[tlp],
        "created": _TLP_CREATED,
        "definition_type": "tlp",
        "name": f"TLP:{tlp.upper()}",
        "definition": {"tlp": tlp},
    }


class _Builder:
    def __init__(self, service, tlp: str) -> None:
        if tlp not in TLP:
            raise ValueError(f"Unknown TLP level: {tlp}")
        self.service = service
        self.tlp = tlp
        self.objects: dict[str, dict[str, object]] = {}
        self.now = _ts()
        self.analyst = service.feedback.labels_for_domains
        self.identity_id = _sdo_id(service.store, "identity", IDENTITY_KEY)

    def sdo_id(self, kind: str, key: str) -> str:
        return _sdo_id(self.service.store, kind, key)

    def add(self, obj: dict[str, object]) -> str:
        self.objects.setdefault(str(obj["id"]), obj)
        return str(obj["id"])

    def _common(self, created: str) -> dict[str, object]:
        return {
            "spec_version": SPEC_VERSION,
            "created": created,
            "modified": self.now if self.now > created else created,
            "created_by_ref": self.identity_id,
            "object_marking_refs": [TLP[self.tlp]],
        }

    def domain(self, domain: str) -> list[str]:
        """Indicators for one website; returns their ids (empty if not exportable)."""
        store = self.service.store
        rows = store.query(
            "SELECT url, analyzed_at, risk_score, classification, record_json FROM scans"
            " WHERE registered_domain = ? ORDER BY id DESC LIMIT 200",
            (domain,),
        )
        if not rows:
            return []
        label = self.analyst([domain]).get(domain)
        latest = json.loads(rows[0]["record_json"])
        verdict = str(latest.get("classification") or rows[0]["classification"])
        if label == "legitimate":
            return []  # an analyst cleared it: never share it as an indicator
        if label != "phishing" and verdict not in ("phishing", "suspicious"):
            return []
        confirmed = label == "phishing"
        malicious = confirmed or verdict == "phishing"
        first_seen = _ts(rows[-1]["analyzed_at"])
        last_seen = _ts(rows[0]["analyzed_at"])
        confidence = 95 if confirmed else max(1, min(int(rows[0]["risk_score"]), 100))
        labels = ["phishing"] + (["analyst-confirmed"] if confirmed else [])
        indicator_types = ["malicious-activity"] if malicious else ["anomalous-activity"]
        verdict_word = "confirmed phishing (analyst)" if confirmed else ("likely phishing" if malicious else "suspicious")

        ids = []
        domain_indicator = {
            "type": "indicator",
            "id": self.sdo_id("indicator", f"domain:{domain}"),
            **self._common(first_seen),
            "name": f"Phishing website {domain}",
            "description": f"Nexus Sentinel judged {domain} {verdict_word} (risk score {rows[0]['risk_score']}/100). {CAVEAT}",
            "indicator_types": indicator_types,
            "pattern": f"[domain-name:value = {pattern_literal(domain)}]",
            "pattern_type": "stix",
            "pattern_version": SPEC_VERSION,
            "valid_from": first_seen,
            "confidence": confidence,
            "labels": labels,
        }
        ids.append(self.add(domain_indicator))
        for url in list(dict.fromkeys(row["url"] for row in rows))[:MAX_URLS_PER_DOMAIN]:
            ids.append(
                self.add(
                    {
                        "type": "indicator",
                        "id": self.sdo_id("indicator", f"url:{url}"),
                        **self._common(first_seen),
                        "name": f"Phishing link on {domain}",
                        "description": f"A link on {domain}, which Nexus Sentinel judged {verdict_word}. {CAVEAT}",
                        "indicator_types": indicator_types,
                        "pattern": f"[url:value = {pattern_literal(url)}]",
                        "pattern_type": "stix",
                        "pattern_version": SPEC_VERSION,
                        "valid_from": first_seen,
                        "confidence": confidence,
                        "labels": labels,
                    }
                )
            )

        # Observed infrastructure: the website and the (non-shared) addresses it resolved to.
        addresses = []
        for row in store.query(
            "SELECT DISTINCT value FROM observations WHERE domain = ? AND kind = 'ip' AND commodity = 0 LIMIT 50", (domain,)
        ):
            value = str(row["value"])
            kind = "ipv6-addr" if ":" in value else "ipv4-addr"
            addresses.append(self.add({"type": kind, "spec_version": SPEC_VERSION, "id": _sco_id(kind, value), "value": value}))
        observable = {"type": "domain-name", "spec_version": SPEC_VERSION, "id": _sco_id("domain-name", domain), "value": domain}
        if addresses:
            observable["resolves_to_refs"] = addresses
        self.add(observable)

        reasons = _plain_reasons(latest)
        self.add(
            {
                "type": "note",
                "id": self.sdo_id("note", f"domain:{domain}"),
                **self._common(last_seen),
                "abstract": f"Why {domain} was flagged",
                "content": "\n".join(
                    [f"Verdict: {verdict_word}, risk score {rows[0]['risk_score']}/100, seen {len(rows)} time(s) from {first_seen} to {last_seen}."]
                    + [f"- {reason}" for reason in reasons]
                    + [CAVEAT]
                ),
                "object_refs": [domain_indicator["id"]],
            }
        )
        return ids

    def campaign(self, campaign: dict[str, object]) -> str | None:
        indicator_ids: list[str] = []
        for domain in campaign.get("domains", []):
            indicator_ids += self.domain(str(domain))[:1]  # the website indicator
        if not indicator_ids:
            return None
        created = _ts(campaign.get("first_seen"))
        shared = sorted({str(item.get("label")) for item in campaign.get("linking_evidence", []) if item.get("label")})
        campaign_id = self.add(
            {
                "type": "campaign",
                "id": self.sdo_id("campaign", str(campaign["id"])),
                **self._common(created),
                "name": f"Nexus Sentinel campaign {campaign['id']}",
                "description": (
                    f"{campaign.get('verdict_label', 'Related websites')}: {campaign.get('size')} websites"
                    + (f" sharing {', '.join(shared).lower()}" if shared else "")
                    + (f"; targets {', '.join(campaign.get('brands', []))}" if campaign.get("brands") else "")
                    + f". {CAVEAT}"
                ),
                "first_seen": created,
                "last_seen": _ts(campaign.get("last_seen")),
                "objective": "Credential or payment-data theft (phishing)",
            }
        )
        for indicator_id in indicator_ids:
            self.add(
                {
                    "type": "relationship",
                    "id": self.sdo_id("relationship", f"{indicator_id}>{campaign_id}"),
                    **self._common(created),
                    "relationship_type": "indicates",
                    "source_ref": indicator_id,
                    "target_ref": campaign_id,
                }
            )
        return campaign_id

    def bundle(self) -> dict[str, object] | None:
        if not self.objects:
            return None
        head = [_identity(self.identity_id, _TLP_CREATED), _marking(self.tlp)]
        return {
            "type": "bundle",
            "id": f"bundle--{uuid.uuid4()}",
            "objects": head + list(self.objects.values()),
        }


def _plain_reasons(record: dict[str, object]) -> list[str]:
    engine = record.get("risk_engine") or {}
    reasons = []
    for component in engine.get("components", []):
        for item in component.get("items", []):
            if float(item.get("log_odds") or 0) > 0.2:
                reasons.append(str(item.get("reason") or item.get("label")))
    for floor in engine.get("floors_applied", []):
        reasons.append(str(floor.get("reason")))
    if not reasons:
        reasons = [str(item.get("reason")) for item in record.get("score_breakdown", [])[:6]]
    return list(dict.fromkeys(reason for reason in reasons if reason and reason != "None"))[:8]


def domain_bundle(service, domain: str, tlp: str = "amber") -> dict[str, object] | None:
    builder = _Builder(service, tlp)
    return builder.bundle() if builder.domain(domain.strip().lower()) else None


def campaign_bundle(service, campaign_id: str, tlp: str = "amber") -> dict[str, object] | None:
    campaign = service.graph.campaign(campaign_id)
    if campaign is None:
        return None
    builder = _Builder(service, tlp)
    return builder.bundle() if builder.campaign(campaign) else None


def feed_bundle(service, days: int | None = 30, tlp: str = "amber") -> dict[str, object] | None:
    """Every exportable website seen in the last ``days`` days (all time if None)."""
    sql = "SELECT registered_domain, MAX(id) AS last FROM scans WHERE classification IN ('phishing', 'suspicious')"
    params: list[object] = []
    if days:
        since = datetime.now(timezone.utc).timestamp() - days * 86400
        sql += " AND analyzed_at >= ?"
        params.append(datetime.fromtimestamp(since, timezone.utc).isoformat())
    sql += " GROUP BY registered_domain ORDER BY last DESC LIMIT ?"
    params.append(MAX_FEED_DOMAINS)
    builder = _Builder(service, tlp)
    domains = [row["registered_domain"] for row in service.store.query(sql, params) if row["registered_domain"]]
    labels = builder.analyst(domains) if domains else {}
    # Analyst-confirmed websites are included even if the latest automatic verdict was safe.
    confirmed = [row["domain"] for row in service.store.query("SELECT DISTINCT domain FROM feedback WHERE active = 1 AND label = 'phishing'")]
    for domain in list(dict.fromkeys(domains + confirmed)):
        if labels.get(domain) != "legitimate":
            builder.domain(domain)
    for campaign in service.graph.campaigns():
        if campaign.get("verdict") in ("phishing_campaign", "confirmed_phishing_campaign") and any(
            builder.sdo_id("indicator", f"domain:{domain}") in builder.objects for domain in campaign.get("domains", [])
        ):
            builder.campaign(campaign)
    return builder.bundle()
