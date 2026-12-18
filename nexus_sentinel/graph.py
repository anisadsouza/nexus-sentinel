"""Infrastructure relationship graph, campaign clustering and history.

How two domains become related
-------------------------------
For every pair of domains that share an observed value (certificate, IP,
tracking ID, ...), each shared value contributes an *evidence weight*:

* base weight per kind (see observations.EVIDENCE_KINDS);
* provider/commodity infrastructure (CDN IPs, Cloudflare name servers,
  Gmail MX, shared certificates) is reduced to a token weight;
* infrastructure and template values shared by many domains are
  down-weighted by sqrt(5 / degree); account identifiers are not, because a
  tracking ID on 40 sites still points to one operator.

Only the strongest piece of evidence per kind counts, and kinds are combined
with noisy-OR: score = 1 - prod(1 - w_k). Pairs scoring >= 0.5 are linked,
and campaigns are connected components of pairs scoring >= 0.6. Every link
keeps its evidence so the UI can show exactly why two domains are connected.

A relationship says "probably the same operator or kit". It does not say
"malicious". Campaign verdicts come only from the scans' own classifications.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import math
import threading

from nexus_sentinel.observations import (
    COMMODITY_WEIGHT,
    EVIDENCE_KINDS,
    observations_for_record,
)
from nexus_sentinel.page_intel import hamming_distance
from nexus_sentinel.store import Store

LINK_THRESHOLD = 0.5
CAMPAIGN_THRESHOLD = 0.6
MAX_DEGREE = 250  # values shared by more domains than this are ignored entirely
TEMPLATE_MAX_BITS = 3
DEGREE_FREE_UNTIL = 5
CAVEAT = (
    "Websites that share these things are often run by the same people or built from the same "
    "phishing kit, but no single shared detail proves it. Each website's result comes from its own check."
)
INFRA_HISTORY_KINDS = ("ip", "nameserver", "mail_server", "tls_certificate", "registrar")
PAGE_HISTORY_KINDS = ("dom_simhash", "favicon", "form_collector", "tracking_id", "telegram_bot", "landing_domain")
HISTORY_LABELS = {
    "ip": "IP addresses",
    "nameserver": "name servers",
    "mail_server": "mail servers",
    "tls_certificate": "TLS certificate",
    "registrar": "registrar",
    "dom_simhash": "page template",
    "favicon": "site icon",
    "form_collector": "form destination",
    "tracking_id": "tracking IDs",
    "telegram_bot": "Telegram bot",
    "landing_domain": "redirect destination",
}


@dataclass
class Evidence:
    kind: str
    value: str
    weight: float
    degree: int
    commodity: bool

    def to_dict(self) -> dict[str, object]:
        spec = EVIDENCE_KINDS[self.kind]
        if self.commodity:
            reason = "Shared provider infrastructure: many unrelated sites share this, so it is very weak evidence."
        elif spec.category != "identifier" and self.degree > DEGREE_FREE_UNTIL:
            reason = f"{spec.explanation} Shared by {self.degree} domains, so it is down-weighted."
        else:
            reason = spec.explanation
        return {
            "kind": self.kind,
            "label": spec.label,
            "category": spec.category,
            "value": _display_value(self.kind, self.value),
            "weight": round(self.weight, 3),
            "shared_by_domains": self.degree,
            "commodity": self.commodity,
            "reason": reason,
        }


@dataclass
class _Pair:
    evidence: dict[str, Evidence] = field(default_factory=dict)

    def add(self, item: Evidence) -> None:
        current = self.evidence.get(item.kind)
        if current is None or item.weight > current.weight:
            self.evidence[item.kind] = item

    @property
    def score(self) -> float:
        return combine([item.weight for item in self.evidence.values()])


def combine(weights: list[float]) -> float:
    remaining = 1.0
    for weight in weights:
        remaining *= 1.0 - max(0.0, min(weight, 0.99))
    return round(1.0 - remaining, 4)


def evidence_weight(kind: str, degree: int, commodity: bool) -> float:
    spec = EVIDENCE_KINDS[kind]
    if commodity:
        return COMMODITY_WEIGHT
    weight = spec.weight
    if spec.category != "identifier" and degree > DEGREE_FREE_UNTIL:
        weight *= math.sqrt(DEGREE_FREE_UNTIL / degree)
    return weight


def strength_label(score: float) -> str:
    if score >= 0.8:
        return "strong"
    if score >= LINK_THRESHOLD:
        return "moderate"
    return "weak"


@dataclass
class _GraphData:
    pairs: dict[tuple[str, str], _Pair]
    adjacency: dict[str, dict[str, _Pair]]
    campaigns: list[dict[str, object]]
    campaign_of: dict[str, str]


class RelationshipGraph:
    def __init__(self, store: Store) -> None:
        self._store = store
        self._lock = threading.Lock()
        self._cache: tuple[int, _GraphData] | None = None

    # ----- building ------------------------------------------------------
    def _data(self) -> _GraphData:
        version = self._store.observation_version()
        with self._lock:
            if self._cache is None or self._cache[0] != version:
                self._cache = (version, self._build())
            return self._cache[1]

    def _build(self) -> _GraphData:
        pairs: dict[tuple[str, str], _Pair] = defaultdict(_Pair)
        linking_kinds = [kind for kind in EVIDENCE_KINDS if kind != "dom_simhash"]
        placeholders = ",".join("?" for _ in linking_kinds)
        rows = self._store.query(
            f"SELECT kind, value, MAX(commodity) AS commodity, COUNT(DISTINCT domain) AS degree,"
            f" GROUP_CONCAT(DISTINCT domain) AS domains FROM observations WHERE kind IN ({placeholders})"
            f" GROUP BY kind, value HAVING degree BETWEEN 2 AND ?",
            [*linking_kinds, MAX_DEGREE],
        )
        for row in rows:
            domains = sorted(set(str(row["domains"]).split(",")))
            weight = evidence_weight(row["kind"], int(row["degree"]), bool(row["commodity"]))
            for index, first in enumerate(domains):
                for second in domains[index + 1:]:
                    pairs[(first, second)].add(
                        Evidence(row["kind"], row["value"], weight, int(row["degree"]), bool(row["commodity"]))
                    )

        for first, second, evidence in self._template_pairs():
            pairs[(first, second)].add(evidence)

        adjacency: dict[str, dict[str, _Pair]] = defaultdict(dict)
        for (first, second), pair in pairs.items():
            adjacency[first][second] = pair
            adjacency[second][first] = pair

        campaigns, campaign_of = self._cluster(pairs)
        return _GraphData(dict(pairs), dict(adjacency), campaigns, campaign_of)

    def _template_pairs(self) -> list[tuple[str, str, Evidence]]:
        """Near-duplicate page templates via SimHash LSH bands: any two hashes
        within 3 bits share at least one exact 16-bit band."""
        band_rows = self._store.query(
            "SELECT value, GROUP_CONCAT(DISTINCT domain) AS domains, COUNT(DISTINCT domain) AS degree"
            " FROM observations WHERE kind = 'dom_band' GROUP BY value HAVING degree BETWEEN 2 AND ?",
            (MAX_DEGREE,),
        )
        candidates: set[tuple[str, str]] = set()
        for row in band_rows:
            domains = sorted(set(str(row["domains"]).split(",")))
            for index, first in enumerate(domains):
                for second in domains[index + 1:]:
                    candidates.add((first, second))
        if not candidates:
            return []
        involved = sorted({domain for pair in candidates for domain in pair})
        hashes: dict[str, set[str]] = defaultdict(set)
        for chunk in _chunks(involved, 500):
            for row in self._store.query(
                f"SELECT DISTINCT domain, value FROM observations WHERE kind = 'dom_simhash' AND domain IN ({','.join('?' for _ in chunk)})",
                chunk,
            ):
                hashes[row["domain"]].add(row["value"])
        template_degree: dict[str, int] = defaultdict(int)
        matches: list[tuple[str, str, str, int]] = []
        for first, second in candidates:
            best = min(
                ((hamming_distance(a, b), a, b) for a in hashes[first] for b in hashes[second]),
                default=None,
            )
            if best and best[0] <= TEMPLATE_MAX_BITS:
                matches.append((first, second, best[1], best[0]))
                template_degree[first] += 1
                template_degree[second] += 1
        results = []
        for first, second, value, distance in matches:
            degree = max(template_degree[first], template_degree[second]) + 1
            weight = evidence_weight("dom_simhash", degree, False)
            results.append((first, second, Evidence("dom_simhash", f"{value} ({distance} bit difference)", weight, degree, False)))
        return results

    def _cluster(self, pairs: dict[tuple[str, str], _Pair]) -> tuple[list[dict[str, object]], dict[str, str]]:
        parent: dict[str, str] = {}

        def find(node: str) -> str:
            parent.setdefault(node, node)
            while parent[node] != node:
                parent[node] = parent[parent[node]]
                node = parent[node]
            return node

        for (first, second), pair in pairs.items():
            if pair.score >= CAMPAIGN_THRESHOLD:
                root_a, root_b = find(first), find(second)
                if root_a != root_b:
                    parent[root_b] = root_a

        groups: dict[str, list[str]] = defaultdict(list)
        for node in list(parent):
            groups[find(node)].append(node)

        campaigns: list[dict[str, object]] = []
        campaign_of: dict[str, str] = {}
        for members in groups.values():
            if len(members) < 2:
                continue
            info = self._domain_info(members)
            ordered = sorted(members, key=lambda domain: (info.get(domain, {}).get("first_seen") or "", domain))
            campaign_id = "cmp_" + hashlib.sha1(ordered[0].encode(), usedforsecurity=False).hexdigest()[:10]
            internal = [
                (pair_key, pair) for pair_key, pair in pairs.items()
                if pair_key[0] in members and pair_key[1] in members and pair.score >= CAMPAIGN_THRESHOLD
            ]
            evidence_counts: dict[str, int] = defaultdict(int)
            for _key, pair in internal:
                for kind in pair.evidence:
                    if pair.evidence[kind].weight > COMMODITY_WEIGHT:
                        evidence_counts[kind] += 1
            verdict = _campaign_verdict(info)
            campaigns.append(
                {
                    "id": campaign_id,
                    "size": len(members),
                    "domains": ordered,
                    "first_seen": min((v.get("first_seen") for v in info.values() if v.get("first_seen")), default=None),
                    "last_seen": max((v.get("last_seen") for v in info.values() if v.get("last_seen")), default=None),
                    "scan_count": sum(int(v.get("scan_count", 0)) for v in info.values()),
                    "max_risk": max((int(v.get("max_risk", 0)) for v in info.values()), default=0),
                    "verdict": verdict["key"],
                    "verdict_label": verdict["label"],
                    "links": len(internal),
                    "strongest_link": round(max((pair.score for _key, pair in internal), default=0.0), 3),
                    "linking_evidence": [
                        {"kind": kind, "label": EVIDENCE_KINDS[kind].label, "links": count}
                        for kind, count in sorted(evidence_counts.items(), key=lambda item: -item[1])
                    ],
                    "brands": self._brands_for(members),
                }
            )
            for member in members:
                campaign_of[member] = campaign_id
        campaigns.sort(key=lambda item: (-int(item["size"]), -int(item["max_risk"]), str(item["id"])))
        return campaigns, campaign_of

    # ----- queries -------------------------------------------------------
    def related(self, domain: str, min_score: float = LINK_THRESHOLD, limit: int = 25) -> list[dict[str, object]]:
        domain = domain.lower()
        neighbours = self._data().adjacency.get(domain, {})
        ranked = sorted(neighbours.items(), key=lambda item: -item[1].score)
        return [
            _relationship_payload(other, pair)
            for other, pair in ranked
            if pair.score >= min_score
        ][:limit]

    def explain(self, first: str, second: str) -> dict[str, object]:
        first, second = first.lower(), second.lower()
        key = tuple(sorted((first, second)))
        pair = self._data().pairs.get(key)  # type: ignore[arg-type]
        if pair is None:
            return {"a": first, "b": second, "score": 0.0, "strength": "none", "linked": False,
                    "evidence": [], "caveat": CAVEAT, "summary": "No shared infrastructure has been observed between these domains."}
        payload = _relationship_payload(second, pair)
        payload.update({"a": first, "b": second, "linked": pair.score >= LINK_THRESHOLD, "caveat": CAVEAT})
        return payload

    def related_for_record(self, record: dict[str, object], limit: int = 10) -> dict[str, object]:
        """Relationships for a record that may not be saved (private scans)."""
        observations = observations_for_record(record)
        own_domain = observations[0].domain if observations else ""
        pairs: dict[str, _Pair] = defaultdict(_Pair)
        for item in observations:
            if item.kind == "dom_simhash" or item.kind not in EVIDENCE_KINDS:
                continue
            rows = self._store.query(
                "SELECT DISTINCT domain FROM observations WHERE kind = ? AND value = ? AND domain != ? LIMIT ?",
                (item.kind, item.value, own_domain, MAX_DEGREE + 1),
            )
            others = [row["domain"] for row in rows]
            if not others or len(others) >= MAX_DEGREE:
                continue
            degree = len(others) + 1
            weight = evidence_weight(item.kind, degree, item.commodity)
            for other in others:
                pairs[other].add(Evidence(item.kind, item.value, weight, degree, item.commodity))
        own_hashes = [item.value for item in observations if item.kind == "dom_simhash"]
        for item in observations:
            if item.kind != "dom_band":
                continue
            for row in self._store.query(
                "SELECT DISTINCT o2.domain, o2.value FROM observations o1 JOIN observations o2"
                " ON o2.scan_id = o1.scan_id AND o2.kind = 'dom_simhash'"
                " WHERE o1.kind = 'dom_band' AND o1.value = ? AND o1.domain != ? LIMIT 300",
                (item.value, own_domain),
            ):
                distance = min((hamming_distance(own, row["value"]) for own in own_hashes), default=64)
                if distance <= TEMPLATE_MAX_BITS:
                    pairs[row["domain"]].add(
                        Evidence("dom_simhash", f"{row['value']} ({distance} bit difference)", EVIDENCE_KINDS["dom_simhash"].weight, 2, False)
                    )
        ranked = sorted(pairs.items(), key=lambda item: -item[1].score)
        linked = [_relationship_payload(other, pair) for other, pair in ranked if pair.score >= LINK_THRESHOLD]
        data = self._data()
        campaigns = sorted({data.campaign_of[item["domain"]] for item in linked if item["domain"] in data.campaign_of})
        return {
            "domain": own_domain,
            "related": linked[:limit],
            "related_count": len(linked),
            "weak_overlaps": sum(1 for _other, pair in ranked if pair.score < LINK_THRESHOLD),
            "campaigns": [campaign for campaign in data.campaigns if campaign["id"] in campaigns],
            "caveat": CAVEAT,
        }

    def campaigns(self) -> list[dict[str, object]]:
        """Campaigns with analyst labels, status and priority (highest first).
        Labels change without new scans, so they are applied at read time."""
        campaigns = [dict(item) for item in self._data().campaigns]
        labels = self._analyst_labels([domain for item in campaigns for domain in item["domains"]])
        for item in campaigns:
            _add_intelligence(item, labels)
        campaigns.sort(key=lambda item: (-int(item["priority"]), -int(item["size"]), str(item["id"])))
        return campaigns

    def campaign(self, campaign_id: str) -> dict[str, object] | None:
        data = self._data()
        summary = next((item for item in data.campaigns if item["id"] == campaign_id), None)
        if summary is None:
            return None
        members = list(summary["domains"])
        info = self._domain_info(members)
        links = []
        for index, first in enumerate(members):
            for second in members[index + 1:]:
                pair = data.pairs.get(tuple(sorted((first, second))))  # type: ignore[arg-type]
                if pair and pair.score >= LINK_THRESHOLD:
                    payload = _relationship_payload(second, pair)
                    payload["a"], payload["b"] = first, second
                    links.append(payload)
        links.sort(key=lambda item: -float(item["score"]))
        labels = self._analyst_labels(members)
        summary = _add_intelligence(dict(summary), labels)
        return {
            **summary,
            "members": [{"domain": domain, **info.get(domain, {}), "analyst_label": labels.get(domain)} for domain in members],
            "links": links[:200],
            "shared_values": self._shared_values(members),
            "timeline": self._campaign_timeline(members, info),
            "caveat": CAVEAT,
        }

    def subgraph(self, domain: str | None = None, campaign_id: str | None = None, max_nodes: int = 80) -> dict[str, object]:
        """Bipartite view for the UI: domain nodes linked to the evidence
        nodes (certificate, IP, tracking ID, ...) that connect them."""
        data = self._data()
        if campaign_id:
            campaign = next((item for item in data.campaigns if item["id"] == campaign_id), None)
            domains = list(campaign["domains"]) if campaign else []
        elif domain:
            domain = domain.lower()
            domains = [domain] + [item["domain"] for item in self.related(domain, limit=max_nodes // 3)]
        else:
            domains = []
        domains = domains[: max_nodes // 2]
        domain_set = set(domains)
        info = self._domain_info(domains)
        nodes: dict[str, dict[str, object]] = {
            f"d:{name}": {
                "id": f"d:{name}",
                "type": "domain",
                "label": name,
                "classification": info.get(name, {}).get("classification"),
                "max_risk": info.get(name, {}).get("max_risk"),
                "focus": name == domain,
            }
            for name in domains
        }
        edges: list[dict[str, object]] = []
        seen_edges: set[tuple[str, str]] = set()
        for (first, second), pair in data.pairs.items():
            if first not in domain_set or second not in domain_set or pair.score < LINK_THRESHOLD:
                continue
            for item in pair.evidence.values():
                if item.commodity or item.weight < 0.1:
                    continue
                evidence_id = f"e:{item.kind}:{item.value}"
                if evidence_id not in nodes:
                    if len(nodes) >= max_nodes:
                        continue
                    nodes[evidence_id] = {
                        "id": evidence_id,
                        "type": "evidence",
                        "kind": item.kind,
                        "label": f"{EVIDENCE_KINDS[item.kind].label}: {_display_value(item.kind, item.value)}",
                        "weight": round(item.weight, 3),
                    }
                for member in (first, second):
                    key = (f"d:{member}", evidence_id)
                    if key not in seen_edges:
                        seen_edges.add(key)
                        edges.append({"source": key[0], "target": key[1], "kind": item.kind, "weight": round(item.weight, 3)})
        return {"nodes": list(nodes.values()), "edges": edges, "caveat": CAVEAT}

    def domain_history(self, domain: str) -> dict[str, object]:
        domain = domain.lower()
        scans = self._store.query(
            "SELECT id, analyzed_at, classification, risk_score, url FROM scans WHERE registered_domain = ? ORDER BY analyzed_at, id",
            (domain,),
        )
        if not scans:
            return {"domain": domain, "found": False, "events": [], "values": {}}
        observations = self._store.query(
            "SELECT scan_id, observed_at, kind, value FROM observations WHERE domain = ? ORDER BY observed_at, scan_id",
            (domain,),
        )
        by_scan: dict[int, dict[str, set[str]]] = defaultdict(lambda: defaultdict(set))
        value_spans: dict[str, dict[str, dict[str, object]]] = defaultdict(dict)
        for row in observations:
            by_scan[row["scan_id"]][row["kind"]].add(row["value"])
            if row["kind"] in INFRA_HISTORY_KINDS + PAGE_HISTORY_KINDS + ("brand_target", "provider"):
                span = value_spans[row["kind"]].setdefault(
                    row["value"], {"value": _display_value(row["kind"], row["value"]), "first_seen": row["observed_at"], "last_seen": row["observed_at"], "scans": 0}
                )
                span["last_seen"] = row["observed_at"]
                span["scans"] = int(span["scans"]) + 1

        events: list[dict[str, object]] = [
            {"at": scans[0]["analyzed_at"], "type": "first_seen", "description": f"First saved check: {scans[0]['classification']}, score {scans[0]['risk_score']}/100."}
        ]
        previous_infra: dict[str, set[str]] | None = None
        previous_page: dict[str, set[str]] | None = None
        previous_classification = scans[0]["classification"]
        previous_page_up: bool | None = None
        for scan in scans:
            snapshot = by_scan.get(scan["id"], {})
            collected = snapshot.get("collected", set())
            at = scan["analyzed_at"]
            if scan["classification"] != previous_classification:
                events.append({"at": at, "type": "verdict_changed",
                               "description": f"Result changed from {previous_classification} to {scan['classification']} (score {scan['risk_score']}/100)."})
                previous_classification = scan["classification"]
            if "infrastructure" in collected:
                page_up = "page" in collected
                if previous_page_up is not None and page_up != previous_page_up:
                    events.append({"at": at, "type": "page_online" if page_up else "page_offline",
                                   "description": "Page became reachable." if page_up else "Page stopped responding or was blocked."})
                previous_page_up = page_up
                current = {kind: set(snapshot.get(kind, set())) for kind in INFRA_HISTORY_KINDS}
                if previous_infra is not None:
                    events.extend(_change_events(previous_infra, current, at))
                previous_infra = current
            if "page" in collected:
                current_page = {kind: set(snapshot.get(kind, set())) for kind in PAGE_HISTORY_KINDS}
                if previous_page is not None:
                    events.extend(_change_events(previous_page, current_page, at))
                previous_page = current_page

        return {
            "domain": domain,
            "found": True,
            "first_seen": scans[0]["analyzed_at"],
            "last_seen": scans[-1]["analyzed_at"],
            "scan_count": len(scans),
            "live_scan_count": sum(1 for scan in scans if "infrastructure" in by_scan.get(scan["id"], {}).get("collected", set())),
            "latest_classification": scans[-1]["classification"],
            "values": {
                kind: sorted(spans.values(), key=lambda span: str(span["first_seen"]))
                for kind, spans in value_spans.items()
            },
            "events": events,
            "campaign_id": self._data().campaign_of.get(domain),
        }

    def overview(self) -> dict[str, object]:
        data = self._data()
        linked = [pair for pair in data.pairs.values() if pair.score >= LINK_THRESHOLD]
        campaigns = self.campaigns()
        return {
            "campaigns": len(campaigns),
            "phishing_campaigns": sum(1 for item in campaigns if item["verdict"] in ("phishing_campaign", "confirmed_phishing_campaign")),
            "confirmed_campaigns": sum(1 for item in campaigns if item["verdict"] == "confirmed_phishing_campaign"),
            "active_campaigns": sum(1 for item in campaigns if item["status"] == "active"),
            "linked_domains": len({domain for key, pair in data.pairs.items() if pair.score >= LINK_THRESHOLD for domain in key}),
            "links": len(linked),
            "strong_links": sum(1 for pair in linked if pair.score >= 0.8),
        }

    # ----- helpers -------------------------------------------------------
    def _analyst_labels(self, domains: list[str]) -> dict[str, str]:
        from nexus_sentinel.feedback import FeedbackStore

        try:
            return FeedbackStore(self._store).labels_for_domains(sorted(set(domains)))
        except Exception:  # older database without the feedback table
            return {}

    def _domain_info(self, domains: list[str]) -> dict[str, dict[str, object]]:
        info: dict[str, dict[str, object]] = {}
        for chunk in _chunks(sorted(set(domains)), 500):
            marks = ",".join("?" for _ in chunk)
            for row in self._store.query(
                f"SELECT registered_domain AS domain, MIN(analyzed_at) AS first_seen, MAX(analyzed_at) AS last_seen,"
                f" COUNT(*) AS scan_count, MAX(risk_score) AS max_risk,"
                f" SUM(classification = 'phishing') AS phishing, SUM(classification = 'suspicious') AS suspicious"
                f" FROM scans WHERE registered_domain IN ({marks}) GROUP BY registered_domain",
                chunk,
            ):
                latest = self._store.query_one(
                    "SELECT classification FROM scans WHERE registered_domain = ? ORDER BY analyzed_at DESC, id DESC LIMIT 1",
                    (row["domain"],),
                )
                info[row["domain"]] = {
                    "first_seen": row["first_seen"],
                    "last_seen": row["last_seen"],
                    "scan_count": int(row["scan_count"]),
                    "max_risk": int(row["max_risk"] or 0),
                    "phishing_scans": int(row["phishing"] or 0),
                    "suspicious_scans": int(row["suspicious"] or 0),
                    "classification": latest["classification"] if latest else None,
                }
        return info

    def _brands_for(self, members: list[str]) -> list[str]:
        brands: set[str] = set()
        for chunk in _chunks(members, 500):
            for row in self._store.query(
                f"SELECT DISTINCT value FROM observations WHERE kind = 'brand_target' AND domain IN ({','.join('?' for _ in chunk)})",
                chunk,
            ):
                brands.add(row["value"])
        return sorted(brands)[:12]

    def _shared_values(self, members: list[str]) -> list[dict[str, object]]:
        if len(members) < 2:
            return []
        marks = ",".join("?" for _ in members[:500])
        kinds = [kind for kind in EVIDENCE_KINDS if kind != "dom_simhash"]
        rows = self._store.query(
            f"SELECT kind, value, MAX(commodity) AS commodity, COUNT(DISTINCT domain) AS members FROM observations"
            f" WHERE domain IN ({marks}) AND kind IN ({','.join('?' for _ in kinds)})"
            f" GROUP BY kind, value HAVING members >= 2 ORDER BY members DESC LIMIT 40",
            [*members[:500], *kinds],
        )
        return [
            {
                "kind": row["kind"],
                "label": EVIDENCE_KINDS[row["kind"]].label,
                "value": _display_value(row["kind"], row["value"]),
                "members": int(row["members"]),
                "commodity": bool(row["commodity"]),
            }
            for row in rows
        ]

    def _campaign_timeline(self, members: list[str], info: dict[str, dict[str, object]]) -> list[dict[str, object]]:
        events: list[dict[str, object]] = []
        ordered = sorted(members, key=lambda domain: (info.get(domain, {}).get("first_seen") or "", domain))
        for index, domain in enumerate(ordered):
            first_seen = info.get(domain, {}).get("first_seen")
            if first_seen:
                events.append({
                    "at": first_seen,
                    "type": "campaign_started" if index == 0 else "domain_joined",
                    "domain": domain,
                    "description": f"{domain} first seen" + (" (the first website in this group)" if index == 0 else " and linked to the group"),
                })
        marks = ",".join("?" for _ in members[:500])
        start = events[0]["at"] if events else None
        for row in self._store.query(
            f"SELECT value, MIN(observed_at) AS first_seen, COUNT(DISTINCT domain) AS domains FROM observations"
            f" WHERE kind = 'brand_target' AND domain IN ({marks}) GROUP BY value ORDER BY first_seen",
            members[:500],
        ):
            if start and row["first_seen"] > start:
                events.append({"at": row["first_seen"], "type": "new_target_brand",
                               "description": f"The group started imitating {row['value']} ({row['domains']} website{'s' if int(row['domains']) != 1 else ''})."})
        for domain in members[:50]:
            for event in self.domain_history(domain)["events"]:
                if event["type"] not in {"first_seen"}:
                    events.append({**event, "domain": domain, "description": f"{domain}: {event['description']}"})
        events.sort(key=lambda item: str(item["at"]))
        return events[:300]


def _relationship_payload(other: str, pair: _Pair) -> dict[str, object]:
    evidence = sorted(pair.evidence.values(), key=lambda item: -item.weight)
    meaningful = [item for item in evidence if not item.commodity]
    summary_parts = [EVIDENCE_KINDS[item.kind].label.lower() for item in meaningful[:3]]
    return {
        "domain": other,
        "score": round(pair.score, 3),
        "strength": strength_label(pair.score),
        "summary": ("Linked by " + ", ".join(summary_parts) + ".") if summary_parts else "Only shared provider infrastructure (weak).",
        "evidence": [item.to_dict() for item in evidence],
    }


ACTIVE_DAYS = 14
_VERDICT_PRIORITY = {"confirmed_phishing_campaign": 40, "phishing_campaign": 30, "suspicious_cluster": 15, "related_infrastructure": 0}


def _campaign_status(last_seen: object, now: datetime | None = None) -> str:
    try:
        seen = datetime.fromisoformat(str(last_seen))
    except ValueError:
        return "unknown"
    if seen.tzinfo is None:
        seen = seen.replace(tzinfo=timezone.utc)
    now = now or datetime.now(timezone.utc)
    return "active" if (now - seen).days <= ACTIVE_DAYS else "dormant"


def _add_intelligence(campaign: dict[str, object], labels: dict[str, str]) -> dict[str, object]:
    """Analyst labels, active/dormant status and an explainable priority."""
    members = list(campaign["domains"])
    confirmed = sorted(domain for domain in members if labels.get(domain) == "phishing")
    cleared = sorted(domain for domain in members if labels.get(domain) == "legitimate")
    if confirmed:
        campaign["verdict"] = "confirmed_phishing_campaign"
        campaign["verdict_label"] = f"Confirmed phishing group ({len(confirmed)} website{'s' if len(confirmed) != 1 else ''} confirmed by a reviewer)"
    status = _campaign_status(campaign.get("last_seen"))
    reasons: list[dict[str, object]] = []

    def add(points: float, reason: str) -> None:
        if points > 0:
            reasons.append({"points": int(round(points)), "reason": reason})

    add(_VERDICT_PRIORITY.get(str(campaign["verdict"]), 0), str(campaign["verdict_label"]))
    add(min(20.0, 6.0 * math.log2(max(int(campaign["size"]), 1))), f"{campaign['size']} linked websites")
    add(20 if status == "active" else 0, f"Active: seen in the last {ACTIVE_DAYS} days")
    add(10 * float(campaign.get("strongest_link") or 0), f"Strongest connection {round(float(campaign.get('strongest_link') or 0) * 100)}% sure")
    add(5 if campaign.get("brands") else 0, "Imitates " + ", ".join(campaign.get("brands") or []) if campaign.get("brands") else "")
    add(5 if int(campaign.get("max_risk") or 0) >= 90 else 0, "A website in it scored 90 or more")
    priority = min(100, sum(int(item["points"]) for item in reasons))
    if cleared and len(cleared) == len(members):
        priority = 0
        reasons = [{"points": 0, "reason": "Every member was marked legitimate by an analyst"}]
    campaign.update(
        {
            "status": status,
            "priority": priority,
            "priority_reasons": reasons,
            "analyst_confirmed": confirmed,
            "analyst_cleared": cleared,
        }
    )
    return campaign


def _campaign_verdict(info: dict[str, dict[str, object]]) -> dict[str, str]:
    if any(int(item.get("phishing_scans", 0)) for item in info.values()):
        return {"key": "phishing_campaign", "label": "Phishing group (at least one website judged phishing)"}
    if any(int(item.get("suspicious_scans", 0)) for item in info.values()):
        return {"key": "suspicious_cluster", "label": "Related websites that need care"}
    return {"key": "related_infrastructure", "label": "Related websites (none judged phishing)"}


def _change_events(previous: dict[str, set[str]], current: dict[str, set[str]], at: str) -> list[dict[str, object]]:
    events = []
    for kind, values in current.items():
        before = previous.get(kind, set())
        if values == before or (not values and not before):
            continue
        added, removed = sorted(values - before), sorted(before - values)
        label = HISTORY_LABELS.get(kind, kind)
        parts = []
        if added:
            parts.append("added " + ", ".join(_display_value(kind, value) for value in added[:4]))
        if removed:
            parts.append("removed " + ", ".join(_display_value(kind, value) for value in removed[:4]))
        events.append({
            "at": at,
            "type": f"{kind}_changed",
            "kind": kind,
            "added": [_display_value(kind, value) for value in added[:10]],
            "removed": [_display_value(kind, value) for value in removed[:10]],
            "description": f"{label[:1].upper()}{label[1:]} changed: " + "; ".join(parts) + ".",
        })
    return events


def _display_value(kind: str, value: str) -> str:
    if kind in {"tls_certificate", "favicon"} and len(value) >= 32:
        return value[:16] + "…"
    if kind == "telegram_bot":
        return value.replace("telegram_bot:", "bot ")
    return value


def _chunks(items: list[str], size: int):
    for index in range(0, len(items), size):
        yield items[index:index + size]
