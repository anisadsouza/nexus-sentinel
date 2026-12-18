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
| 4 | Detection intelligence: fused explainable risk engine (rules + ML), recalibrated thresholds, domain-split validation/test, evaluation on newer samples and unseen domains, adversarial suite, domain reputation | Done |
| 5 | Investigation reports, campaign intelligence improvements, analyst feedback | Done |
| 6 | STIX 2.1 export, threat-intelligence feeds, alerts, authentication, deployment and final security testing; UI polish (responsive/mobile QA, wording) last, as part of deployment prep | Planned |

## Core development

| # | Feature | Status | Notes |
| - | ------- | ------ | ----- |
| 1 | Infrastructure relationship graph | Done | `observations.py` turns each saved scan into normalised observations (IP, name server, mail server, TLS certificate, tracking ID, Telegram bot, form collector, landing domain, redirect host, script host, DOM SimHash, favicon), stored in an indexed SQLite table. `graph.py` links domains by weighted evidence combined with noisy-OR: identifiers (Telegram bot 0.95, tracking ID 0.90, form collector 0.85, TLS certificate 0.80) count most; IPs, name servers and template matches count less and are down-weighted when many domains share them; shared hosting/CDN/mail providers count 0.03, so they never link sites on their own. Template similarity alone (0.45) is below the link threshold (0.5) and needs a second signal. |
| 2 | Advanced website and DOM analysis | Done | `page_intel.py`: form destinations (off-site collectors, mailto), card/identity fields, static JavaScript analysis (Telegram/Discord exfiltration, keyloggers, script-based password capture, packers/obfuscation, anti-inspection), tracking IDs (GA, GTM, Facebook pixel, Yandex, Telegram bot IDs), DOM template SimHash, favicon hash. Secrets in evidence are redacted. |
| 3 | Brand impersonation and visual similarity | In progress | Homoglyph, lookalike-character, typosquatting, combosquatting, TLD-swap, brand-in-subdomain/path and free-hosting abuse detection are done (`domain_intel.py`). Visual (screenshot) similarity requires a headless browser and is not implemented; DOM/template similarity is planned instead. |
| 4 | Campaign tracking and evolution | Done | Campaigns are connected groups of links ≥ 0.6. Each link shows every piece of evidence with its weight and a plain-language reason, plus a caveat that no single DNS, TLS or page signal proves malicious intent. A campaign's verdict comes from its members' own analyses (phishing campaign / suspicious cluster / related infrastructure), not from the link. Timeline: campaign started, domain joined, new target brand, and member changes. Dashboard: Campaigns tab with list, explanation cards, member table, shared values, timeline and a force-directed graph; single results show a Related infrastructure section. API: `/api/campaigns`, `/api/campaigns/<id>`, `/api/campaigns/<id>/graph`, `/api/relationships/explain?a=&b=`, `/api/domains/<d>/history|related|graph`. |
| 5 | Explainable investigation and risk-scoring engine | Done (scoring) | `risk_engine.py` adds evidence on the log-odds scale: learned URL model (SHAP per feature), learned impersonation weight, fixed expert weights for page, redirect, infrastructure and link-format evidence, domain reputation, and floors. Each result shows a "How the score was built" panel. Relationship evidence (batch 5): a live scan strongly linked (≥ 0.8) to a domain an analyst confirmed adds +2.5 and a suspicious floor; a link to a domain last scanned as phishing adds +1.5. |
| 6 | Adversarial robustness testing | Done | `adversarial.py`: 88 cases (homoglyphs, ASCII lookalikes, typo/combo-squatting, misleading subdomains, user-info tricks, decimal/hex IPs, punycode, encoded paths, free hosting, https+www disguise, plus official-page controls), run in tests and in `scripts/evaluate_detection.py`. Robustness checks on the test split: adding `www.` never hides phishing; switching http→https hides ~4% (small fixed weight for no HTTPS). |
| 7 | Domain- and time-separated ML evaluation | Done | Registered-domain split 60/20/20; model selection, fusion and thresholds on validation; test scored once. The dataset has no dates, so newer samples come from PhishTank submissions in 2026 on domains absent from training, plus OpenPhish. Results in `docs/EVALUATION.md`. |
| 8 | Automated monitoring and alerts | Planned | Batch 6. |
| 9 | Analyst feedback and false-positive handling | Done | `feedback.py`: analysts confirm phishing or mark legitimate, for one URL or a whole domain, with a note. The label overrides the automatic verdict on later scans (phishing ≥ 70, legitimate ≤ 34); the automatic result is kept beside it for audit. A Feedback tab shows agreement, false positives and missed phishing (measured only on reviewed links), retract, and CSV export of URL-level labels for retraining. API: `GET/POST /api/feedback`, `POST /api/feedback/<id>/retract`, `GET /api/feedback/export.csv`. |
| 10 | Investigation reports | Done | `reports.py`: domain and campaign reports (summary, why, indicators, infrastructure, website, relationships, history, analyst decisions, recommended actions, caveat) as JSON, Markdown or a self-contained printable HTML page with every value escaped and no scripts. `/reports/domain/<d>`, `/reports/campaign/<id>`, `/api/reports/...?format=md`. Full case management (assignment, notes thread) is not built. |
| 11 | STIX 2.1 and JSON exports | Planned | Batch 6. JSON exports for single results and ThreatLens already exist. |
| 12 | Threat-intelligence feed integration | Planned | Batch 6. Feeds are already used offline for evaluation (`scripts/download_eval_feeds.py`). |

## Additional engineering

| # | Feature | Status | Notes |
| - | ------- | ------ | ----- |
| 13 | Authentication and role-based access control | Planned | Batch 6. |
| 14 | Audit logs | Planned | Batch 6. |
| 15 | Historical infrastructure tracking | Done | Per domain: first seen, verdict changes, page online/offline, and added/removed values for IPs, name servers, mail servers, certificates, registrar, tracking IDs, form collectors, landing site, templates and icons, with first/last-seen spans for each value. Infrastructure is only compared between live scans that collected it, so quick scans never create false "changes". Storage schema v2 backfills observations from older databases automatically. |
| 16 | Performance and scalability benchmarking | In progress | Quick-mode jobs run at ~350 URLs/s (100,000 URLs in about 5 minutes, including a crash and resume). CSV export of 20k rows streams in 0.2 s. Live inspection takes about 1.5–5 s per URL (DNS and RDAP run in parallel with the fetch). A formal benchmark script is batch 7. |
| 17 | Automated and security testing | In progress | SSRF, redirect validation, credential stripping, security headers, Host-header, CSRF and job reliability tests (failure isolation, cancellation, resume after restart, limits, CSV formula-injection) added. `python -m unittest` now discovers the suite (91 tests). |
| 18 | Deployment and documentation | Planned | Batch 6. |

## Research extensions

| # | Feature | Status | Notes |
| - | ------- | ------ | ----- |
| 19 | Multimodal machine learning | Optional | Needs labelled page/infrastructure data, which the stored evidence from batches 2 and 3 will start to provide. |
| 20 | Graph-based machine learning | Optional | Depends on enough labelled graph data. |
| 21 | Concept drift detection | Planned | The dataset audit and the 2026 feed comparison already show drift (HTTPS share of phishing: 57% in training data vs ~96% in 2026). Automated PSI monitoring is planned with alerts (batch 6). |
| 22 | Human-in-the-loop model improvement | Planned | Batches 5 and 6 (feedback stored, then used to build curated training data). |

## Known issues to fix

- **Fixed in batch 1:** the live fetcher followed redirects to internal addresses (SSRF); page titles and URLs were rendered unescaped in the dashboard (stored XSS).
- **Fixed in batch 4:** thresholds were tuned on the test set (leakage); page features were always `False` in training but used at inference (train/serve skew); a random split let the same domain appear in train and test; the ML score never influenced the verdict; the README named the wrong model. The new engine is trained and evaluated with a domain split, uses URL-only learned features, and takes page evidence through documented expert weights.
- **Fixed in batch 2:** large uploads no longer run inside one HTTP request. They are background jobs and the synchronous endpoint is back to 100. Every prediction started a thread pool (`n_jobs=-1`) and rebuilt the SHAP explainer, which made concurrent scoring about 25× slower. Similar-group counting scanned the whole history for each URL (quadratic) and now uses a running counter.
- **Batch limits (decided after batch 4):** batch processing is frozen as a supporting feature. Defaults are 5,000 URLs per quick job, 1,000 per live job, about 1,000 recommended; all configurable. The 100k figures below are stress-test results, not product limits.
- **Fixed (batch 2 verification):** history held ~22 KB per record in memory (≈2.2 GB for 100k). It now keeps a slim ~1.3 KB view, with full evidence in SQLite. Measured with 100k saved results: 5.8 s cold load, 1.55 s ThreatLens summary, 367 MB peak for the whole process. Job progress and history rows now commit in one transaction. A SIGKILL at 40% of a 100k job resumed to exactly 100,000 rows with no loss or duplication. Cancelling a 100k job stops in about 160 ms.
- **Fixed (batch 2b):** this Python build has no CA certificates, so every HTTPS site looked "certificate invalid". The fetcher now finds a trust store (certifi or the OS bundle), and reports "unknown" rather than "failed" if none exists.
- **Fixed in batch 4 (was: measured):** on URL-only data (domain-split held-out half, `scripts/evaluate_rule_thresholds.py`) the rule score at the current thresholds has precision 1.00 but recall 0.09, so most phishing URLs in quick-mode jobs are labelled safe. Lowering the threshold to 13 would give precision 0.96 and recall 0.52 on URL-only data. It is deliberately not changed, because live page evidence would push legitimate login pages over a low threshold. Batch 4 will combine the rule evidence with the ML model (F1 ≈ 0.89 on this task) and calibrate it with the same protocol.
- **Batch 3 limits:** relationships only use saved live scans (quick scans contribute landing/redirect data only). The graph is rebuilt in memory when history changes; values shared by more than 250 domains are ignored as commodity infrastructure.
- **Batch 4 findings and limits:** the training dataset has shortcuts (`www.`, HTTPS and no query string mean "legitimate" far more than in real traffic), so they are kept out of the learned model. Recall on 2026 PhishTank URLs (61%) is lower than on the test split (79%): newer phishing uses HTTPS and popular hosting platforms more. Fixed weights for page, redirect and infrastructure evidence are expert choices until labelled live data exists (analyst feedback, batch 5). Probabilities are calibrated on balanced data. Known false positives include Zoom meeting links and some OneDrive pages (shared platforms get no reputation credit).
- **Batch 4 follow-up (false positives on deep links), fixed:** a dashboard check flagged numbered shop pages as phishing, and a new evaluation set of 9,306 real links cited on Wikipedia showed 28% flagged. Cause: the training set's legitimate URLs rarely have digits or depth in the path. Augmentation alone reached 24%. Adding about 5,000 real legitimate deep links (other random Wikipedia articles, domain-separate from the evaluation set) to training brought it to 8.5%. Real sign-in pages: 1 of 101 flagged. PhishTank 2026 recall went from 80% to 76% and OpenPhish from 91% to 89%. `docs.python.org/3/` is safe again. Displayed scores are now bounded to 1–99%.
- **Batch 5 campaign intelligence:** campaigns get a status (active if a member was seen in the last 14 days, else dormant) and a 0–100 priority with listed reasons (verdict, size, activity, link strength, brands, max risk). One analyst-confirmed member makes it a confirmed phishing campaign; if every member is cleared, priority is 0.
- Lookalike and homoglyph domains were raised to reach "suspicious" on their own in batch 2.
