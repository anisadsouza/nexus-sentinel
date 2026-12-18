# Nexus Sentinel 2.0 Roadmap

Status key: **Existing** (was already there), **Improved** (existing feature reworked), **Done** (new and implemented with tests), **In progress**, **Planned**, **Optional** (research extension, depends on data).

## Batch log

| Batch | Scope | Status |
| ----- | ----- | ------ |
| 1 | Domain intelligence and brand impersonation, SSRF-safe live fetching, web security hardening (XSS, CSP, CSRF, DNS rebinding, body limits, threaded server) | Done |
| 2 | SQLite storage and reliable large-batch background jobs (chunked, resumable, cancellable, streamed exports); 25× faster scoring | Done |
| 2b | DNS/TLS/RDAP infrastructure collection, website intelligence (forms, static JS, DOM fingerprint, tracking IDs) | Planned |
| 3 | Infrastructure relationship graph, evidence-based campaigns, historical change tracking | Planned |
| 4 | Explainable risk engine, investigation reports, STIX 2.1 export, threat-intel feeds | Planned |
| 5 | Analyst feedback, cases, prioritisation, authentication and roles, audit log, monitoring and alerts, batch jobs | Planned |
| 6 | Leakage-safe ML evaluation, domain-separated testing, calibration, adversarial robustness, drift | Planned |
| 7 | Dashboard for investigations, benchmarks, documentation | Planned |

## Core development

| # | Feature | Status | Notes |
| - | ------- | ------ | ----- |
| 1 | Infrastructure relationship graph | Planned | Batch 3. Server IP and TLS certificate fingerprint are already captured per fetch (batch 1). |
| 2 | Advanced website and DOM analysis | Planned | Batch 2. |
| 3 | Brand impersonation and visual similarity | In progress | Homoglyph, lookalike-character, typosquatting, combosquatting, TLD-swap, brand-in-subdomain/path and free-hosting abuse detection are done (`domain_intel.py`). Visual (screenshot) similarity requires a headless browser and is not implemented; DOM/template similarity is planned instead. |
| 4 | Campaign tracking and evolution | Planned | Batch 3. |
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
| 15 | Historical infrastructure tracking | Planned | Batch 3. |
| 16 | Performance and scalability benchmarking | In progress | First measurements: quick-mode jobs run at ~300–380 URLs/s (20,001 URLs in 60 s end to end), CSV export of 20k rows streams in 0.2 s. A formal benchmark script is batch 7. |
| 17 | Automated and security testing | In progress | SSRF, redirect validation, credential stripping, security headers, Host-header, CSRF and job reliability tests (failure isolation, cancellation, resume after restart, limits, CSV formula-injection) added. `python -m unittest` now discovers the suite (53 tests). |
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
- **Still open:** saved history is also kept in memory for ThreatLens. Saving very large jobs (tens of thousands of rows) into history raises memory use. Moving ThreatLens aggregation into SQL queries is planned. Private jobs (the default) are not affected.
- **Batch 4:** the rule-score thresholds need recalibration. For example, `login…secure-update….top/verify` scores 34, just under "suspicious". Lookalike and homoglyph domains were raised to reach "suspicious" on their own in batch 2.
