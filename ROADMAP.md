# Nexus Sentinel 2.0 Roadmap

Status key: **Existing** (was already there), **Improved** (existing feature reworked), **Done** (new and implemented with tests), **In progress**, **Planned**, **Optional** (research extension, depends on data).

## Batch log

| Batch | Scope | Status |
| ----- | ----- | ------ |
| 1 | Domain intelligence and brand impersonation, SSRF-safe live fetching, web security hardening (XSS, CSP, CSRF, DNS rebinding, body limits, threaded server) | Done |
| 2 | SQLite storage and reliable large-batch background jobs (chunked, resumable, cancellable, streamed exports); 25× faster scoring | Done |
| 2 (verification) | Browser click-through of the job UI (headless Chrome), 100k crash/resume/cancel tests, memory reduction (22 KB → 1.3 KB per history record), atomic history writes, rule-threshold evaluation | Done |
| 2b | DNS/TLS/RDAP infrastructure collection, website intelligence (forms, static JS, DOM fingerprint, tracking IDs, favicon) | Done |
| 3 | Infrastructure relationship graph, evidence-weighted and explainable campaigns, historical change tracking, Campaigns dashboard tab | Done |
| 4 | Explainable risk engine, investigation reports, STIX 2.1 export, threat-intel feeds | Planned |
| 5 | Analyst feedback, cases, prioritisation, authentication and roles, audit log, monitoring and alerts, batch jobs | Planned |
| 6 | Leakage-safe ML evaluation, domain-separated testing, calibration, adversarial robustness, drift | Planned |
| 7 | Dashboard for investigations, benchmarks, documentation | Planned |

## Core development

| # | Feature | Status | Notes |
| - | ------- | ------ | ----- |
| 1 | Infrastructure relationship graph | Done | `observations.py` turns each saved scan into normalised observations (IP, name server, mail server, TLS certificate, tracking ID, Telegram bot, form collector, landing domain, redirect host, script host, DOM SimHash, favicon), stored in an indexed SQLite table. `graph.py` links domains by weighted evidence combined with noisy-OR: identifiers (Telegram bot 0.95, tracking ID 0.90, form collector 0.85, TLS certificate 0.80) count most; IPs, name servers and template matches count less and are down-weighted when many domains share them; shared hosting/CDN/mail providers count 0.03, so they never link sites on their own. Template similarity alone (0.45) is below the link threshold (0.5) and needs a second signal. |
| 2 | Advanced website and DOM analysis | Done | `page_intel.py`: form destinations (off-site collectors, mailto), card/identity fields, static JavaScript analysis (Telegram/Discord exfiltration, keyloggers, script-based password capture, packers/obfuscation, anti-inspection), tracking IDs (GA, GTM, Facebook pixel, Yandex, Telegram bot IDs), DOM template SimHash, favicon hash. Secrets in evidence are redacted. |
| 3 | Brand impersonation and visual similarity | In progress | Homoglyph, lookalike-character, typosquatting, combosquatting, TLD-swap, brand-in-subdomain/path and free-hosting abuse detection are done (`domain_intel.py`). Visual (screenshot) similarity requires a headless browser and is not implemented; DOM/template similarity is planned instead. |
| 4 | Campaign tracking and evolution | Done | Campaigns are connected groups of links ≥ 0.6. Each link shows every piece of evidence with its weight and a plain-language reason, plus a caveat that no single DNS, TLS or page signal proves malicious intent. A campaign's verdict comes from its members' own analyses (phishing campaign / suspicious cluster / related infrastructure), not from the link. Timeline: campaign started, domain joined, new target brand, and member changes. Dashboard: Campaigns tab with list, explanation cards, member table, shared values, timeline and a force-directed graph; single results show a Related infrastructure section. API: `/api/campaigns`, `/api/campaigns/<id>`, `/api/campaigns/<id>/graph`, `/api/relationships/explain?a=&b=`, `/api/domains/<d>/history|related|graph`. |
| 5 | Explainable investigation and risk-scoring engine | In progress | Every rule now carries a category (url, impersonation, content, redirect). Fused engine is batch 4. |
| 6 | Adversarial robustness testing | Planned | Batch 6. |
| 7 | Domain- and time-separated ML evaluation | Planned | Batch 6. The current dataset has no timestamps, so time-separated testing needs a dated dataset. |
| 8 | Automated monitoring and alerts | Planned | Batch 5. |
| 9 | Analyst feedback and false-positive handling | Planned | Batch 5. |
| 10 | Investigation case management | Planned | Batch 5. |
| 11 | STIX 2.1 and JSON exports | Planned | Batch 4. JSON exports for single results and ThreatLens already exist. |
| 12 | Threat-intelligence feed integration | Planned | Batch 4. |

## Additional engineering

| # | Feature | Status | Notes |
| - | ------- | ------ | ----- |
| 13 | Authentication and role-based access control | Planned | Batch 5. |
| 14 | Audit logs | Planned | Batch 5. |
| 15 | Historical infrastructure tracking | Done | Per domain: first seen, verdict changes, page online/offline, and added/removed values for IPs, name servers, mail servers, certificates, registrar, tracking IDs, form collectors, landing site, templates and icons, with first/last-seen spans for each value. Infrastructure is only compared between live scans that collected it, so quick scans never create false "changes". Storage schema v2 backfills observations from older databases automatically. |
| 16 | Performance and scalability benchmarking | In progress | Quick-mode jobs run at ~350 URLs/s (100,000 URLs in about 5 minutes, including a crash and resume). CSV export of 20k rows streams in 0.2 s. Live inspection takes about 1.5–5 s per URL (DNS and RDAP run in parallel with the fetch). A formal benchmark script is batch 7. |
| 17 | Automated and security testing | In progress | SSRF, redirect validation, credential stripping, security headers, Host-header, CSRF and job reliability tests (failure isolation, cancellation, resume after restart, limits, CSV formula-injection) added. `python -m unittest` now discovers the suite (75 tests). |
| 18 | Deployment and documentation | Planned | Batch 7. |

## Research extensions

| # | Feature | Status | Notes |
| - | ------- | ------ | ----- |
| 19 | Multimodal machine learning | Optional | Needs labelled page/infrastructure data, which the stored evidence from batches 2 and 3 will start to provide. |
| 20 | Graph-based machine learning | Optional | Depends on enough labelled graph data. |
| 21 | Concept drift detection | Planned | Batch 6 (feature distribution drift, PSI). |
| 22 | Human-in-the-loop model improvement | Planned | Batches 5 and 6 (feedback stored, then used to build curated training data). |

## Known issues to fix

- **Fixed in batch 1:** the live fetcher followed redirects to internal addresses (SSRF); page titles and URLs were rendered unescaped in the dashboard (stored XSS).
- **Batch 6:** decision thresholds are tuned on the test set (leakage); page features are always `False` during training but used at inference (train/serve skew); the random split lets the same domain appear in both train and test; the README says RandomForest but the saved model is GradientBoosting.
- **Fixed in batch 2:** large uploads no longer run inside one HTTP request. They are background jobs (quick mode up to 100,000 URLs, live mode up to 2,000), and the synchronous endpoint is back to 100. Every prediction started a thread pool (`n_jobs=-1`) and rebuilt the SHAP explainer, which made concurrent scoring about 25× slower. Similar-group counting scanned the whole history for each URL (quadratic) and now uses a running counter.
- **Fixed (batch 2 verification):** history held ~22 KB per record in memory (≈2.2 GB for 100k). It now keeps a slim ~1.3 KB view, with full evidence in SQLite. Measured with 100k saved results: 5.8 s cold load, 1.55 s ThreatLens summary, 367 MB peak for the whole process. Job progress and history rows now commit in one transaction. A SIGKILL at 40% of a 100k job resumed to exactly 100,000 rows with no loss or duplication. Cancelling a 100k job stops in about 160 ms.
- **Fixed (batch 2b):** this Python build has no CA certificates, so every HTTPS site looked "certificate invalid". The fetcher now finds a trust store (certifi or the OS bundle), and reports "unknown" rather than "failed" if none exists.
- **Measured, fix in batch 4:** on URL-only data (domain-split held-out half, `scripts/evaluate_rule_thresholds.py`) the rule score at the current thresholds has precision 1.00 but recall 0.09, so most phishing URLs in quick-mode jobs are labelled safe. Lowering the threshold to 13 would give precision 0.96 and recall 0.52 on URL-only data. It is deliberately not changed, because live page evidence would push legitimate login pages over a low threshold. Batch 4 will combine the rule evidence with the ML model (F1 ≈ 0.89 on this task) and calibrate it with the same protocol.
- **Batch 3 limits:** relationships only use saved live scans (quick scans contribute landing/redirect data only). The graph is rebuilt in memory when history changes; values shared by more than 250 domains are ignored as commodity infrastructure.
- Lookalike and homoglyph domains were raised to reach "suspicious" on their own in batch 2.
