# Nexus Sentinel

Nexus Sentinel is a phishing analysis platform for checking suspicious links, understanding why they may be risky, and spotting broader phishing patterns across saved results.

It combines rule-based URL analysis, live page and redirect checks, and a machine learning layer with SHAP-backed explainability. ThreatLens builds on top of saved scans to turn individual results into trends, repeated themes, and intelligence-style summaries.

## What It Does

### Single Link Analysis

Submit one URL and Nexus Sentinel returns:

- a risk score out of 100
- a `safe`, `suspicious`, or `phishing` classification
- plain-language reasons behind the result
- live page signals such as login forms, password fields, hidden fields, urgent wording, and embedded frames
- destination and redirect checks
- model-based explanation signals

### Batch CSV Analysis

Upload a CSV of URLs and it runs as a background job, so large lists are handled reliably:

- **Quick scan** (URL, impersonation and ML checks): up to 5,000 unique URLs per job (about 1,000 recommended), roughly 500 URLs per second
- **Live checks** (also visits each page and follows redirects): up to 1,000 URLs per job
- Limits are configurable (`NEXUS_SENTINEL_JOB_QUICK_MAX`, `NEXUS_SENTINEL_JOB_LIVE_MAX`, `NEXUS_SENTINEL_JOB_RECOMMENDED`). The job system was tested with 100,000 URLs (crash, resume and cancel), but batch size is not the focus: detection quality is.
- live progress with processing rate and estimated time remaining
- cancel at any time; results processed before cancelling are kept
- jobs interrupted by a restart resume automatically
- one failing URL is recorded and the job carries on
- duplicate URLs removed automatically
- results stored in SQLite chunk by chunk, so memory stays flat
- server-side filtering, sorting and paging
- full results streamed as CSV or JSON lines

Limits can be changed with `NEXUS_SENTINEL_JOB_QUICK_MAX`, `NEXUS_SENTINEL_JOB_LIVE_MAX`, `NEXUS_SENTINEL_JOB_WORKERS` and `NEXUS_SENTINEL_JOB_CHUNK`. The older synchronous endpoint (`/api/analyze-batch`) remains for small lists of up to 100 URLs.

### ThreatLens

ThreatLens is the intelligence layer built on top of saved Nexus Sentinel results.

Instead of only asking, "Is this URL risky?", ThreatLens asks, "What do these results reveal together?"

It helps surface:

- repeated phishing groups
- common scam themes
- activity trends over time
- repeated warning patterns
- likely brand targeting patterns
- short intelligence-style summaries

### Campaigns and Infrastructure History

The Campaigns tab links domains that share real infrastructure in saved live scans, and shows exactly why.

- Evidence is weighted: a shared Telegram bot, tracking ID, form collector or TLS certificate is strong; a shared IP, name server or page template is weaker; shared hosting or CDN infrastructure is almost ignored.
- Every link lists each piece of evidence, its weight and a plain-language reason.
- A campaign's verdict comes from its members' own analysis, never from the link alone. No single DNS, TLS or page signal proves malicious intent.
- Domain history shows when a domain first appeared and when its IPs, certificates, name servers, trackers or verdict changed.
- A force-directed graph shows domains and the evidence that connects them.

## Detection Approach

Nexus Sentinel uses multiple detection layers instead of relying on one signal.

### Rule-Based Analysis

The rule engine scores URL and page signals such as:

- suspicious keywords
- unusual domain endings
- IP-based hostnames
- encoded characters
- redirect behavior
- live page risk indicators

### Infrastructure and Website Intelligence

Live analysis also collects:

- DNS records (A/AAAA, CNAME, name servers, mail servers, SPF) using a built-in DNS client
- hosting and DNS providers (Cloudflare, AWS, Azure and others), so shared provider infrastructure is not mistaken for a real link between sites
- domain registration date and registrar (RDAP), with very new domains scored as risky
- TLS certificate validity, issuer, age and SHA-256 fingerprint
- where forms send data (off-site collectors, `mailto:`), and requests for card or identity details
- static JavaScript analysis: Telegram/Discord exfiltration, keyloggers, script-based password capture, obfuscation, anti-inspection tricks (nothing is executed; secrets are redacted)
- tracking IDs (Google Analytics/Tag Manager, Facebook pixel, Yandex, Telegram bot IDs) and page-template and favicon fingerprints, which later link related phishing sites

Set `NEXUS_SENTINEL_INFRA=0` to skip infrastructure lookups, or `NEXUS_SENTINEL_RDAP=0` to skip registration lookups.

### Live Page and Redirect Checks

The system can inspect:

- login and password forms
- urgent wording
- hidden fields
- embedded frames
- external scripts
- external form actions
- brand wording mismatch clues
- cross-domain redirects
- HTTPS-to-HTTP downgrades

### Fused Risk Engine (rules + machine learning)

The final verdict comes from one explainable engine that adds evidence on the log-odds scale. The dashboard's "How the score was built" panel shows every part:

- **URL pattern model (learned):** a gradient-boosting model over hostname and path features, with SHAP explanations.
- **Brand impersonation (learned weight):** homoglyph, lookalike, typo, combo-squatting and misleading-subdomain findings.
- **Page content, redirects, infrastructure and link format (fixed expert weights):** the training data has no page or infrastructure evidence, so these weights are documented in `nexus_sentinel/risk_engine.py` rather than learned.
- **Domain reputation (fixed weight, lowers risk):** brands' official domains and widely used sites (Tranco top list). Never applied to platforms where anyone can publish (free hosting, shared documents, forms, shorteners).
- **Floors:** a few findings set a minimum verdict, such as a homoglyph domain (phishing) or a Telegram exfiltration script (phishing).

How it was trained and tested (`scripts/train_risk_engine.py`):

- The data is split by registered domain: 60% train, 20% validation and 20% test. No site appears in two splits.
- The model is chosen, the fusion weights are fitted and the thresholds are set on validation. The thresholds aim for at most 5% of legitimate URLs flagged and at most 1% called phishing. The test split is scored once, at the end.
- Dataset shortcuts are removed. In the training data `www.`, HTTPS and a missing query string almost always mean "legitimate", so the learned model never sees them. Shortener links and URLs on brands' own domains are excluded from training. Legitimate training URLs are augmented with sign-in paths, common and numbered subdomains, and numeric-ID/date paths (train split only).

Results on the untouched test split (unseen domains) and newer samples (`scripts/evaluate_detection.py`, full report in `docs/EVALUATION.md`):

| | Old rule score | Fused engine |
| --- | --- | --- |
| Test split: phishing flagged | 11.7% | 75.4% |
| Test split: legitimate flagged | 0.0% | 6.0% |
| PhishTank 2026 phishing on unseen domains, flagged | 0.7% | 76.4% |
| OpenPhish current feed, flagged | 2.0% | 89.2% |
| Popular legitimate homepages (rank > 100k), flagged | 0.0% | 4.3% |
| Real deep links cited on Wikipedia (articles, PDFs, archives), flagged | 1.1% | 8.5% |
| Real sign-in and account pages, flagged | 0 / 101 | 1 / 101 |
| Adversarial suite (`nexus_sentinel/adversarial.py`) | not measured | 88 / 88 cases pass |

"Flagged" means suspicious or phishing.

**Real legitimate deep links in training.** The main dataset's legitimate URLs are mostly short (8% have a digit in the path, against 36% of phishing URLs), so the model first learned that any depth or number in a path means phishing: 24% of real links cited on Wikipedia were flagged. Training now also uses about 5,000 links cited in other random Wikipedia articles (`python scripts/download_eval_feeds.py --only wikipedia-train`, saved to `data/training/legit_deep_links.csv`), split by domain like every other row. No domain is shared with the Wikipedia evaluation set. This cut Wikipedia false alarms to 8.5% and real sign-in pages to 1 of 101. The cost is a few points of recall on new phishing (PhishTank 2026: 80% → 76%). The test split now also contains these realistic links, so its numbers are not directly comparable with earlier runs. Without the file, training uses the main dataset only.

**Learning from reviews.** When people mark results as "It's phishing" or "It's safe", those answers can re-tune the fixed weights for page, redirect and website-age clues: `python scripts/learn_expert_weights.py`. Safeguards:
- It needs reviews from at least 30 websites, with 10 of each answer.
- Each website counts once, however many of its pages were reviewed.
- A weight moves only if at least 8 reviewed websites show that clue, and never by more than 1.5 (on the log-odds scale) from the expert value.
- Evidence about links to other reviewed sites is left out, so it can't leak answers.
- The new weights are used only if they predict reviews on held-out websites better than the current ones.
- They switch off automatically after the URL model is retrained, and can be undone with `--reset` or `NEXUS_SENTINEL_LEARNED_WEIGHTS=0`.

The running dashboard picks them up without a restart.

Displayed scores are kept between 1% and 99%: no automated check is ever certain, so a safe result never claims 0% risk.

Without the optional ML dependencies the engine falls back to the rule score and its 35/70 thresholds.

## What Makes It Different

Nexus Sentinel is designed as more than a phishing detector.

It is:

- a link analysis tool
- an explainability-focused safety tool
- a lightweight threat intelligence platform

The first answer stays simple enough for everyday use, while deeper technical details are still available when needed.

## Current Status

Already working:

- single-link analysis
- batch CSV analysis
- rule-based scoring
- live page checks
- redirect checks
- AI explanation layer
- SHAP-backed model flow
- ThreatLens summaries and grouping
- downloadable CSV and JSON reports
- campaigns with priority, status and evidence-weighted links
- analyst feedback: confirm or correct a verdict per URL or domain; the label overrides later scans and is exported for retraining (Feedback tab)
- public phishing lists (OpenPhish, PhishTank) downloaded every 6 hours; a listing is one clue, not an automatic verdict, and out-of-date lists are ignored
- alerts (Alerts tab, optional signed webhook): watched websites changing, confirmed phishing sites back online, growing campaigns, feed problems, safe-judged links that appear on a list, and drift in recent scans
- sign-in with three roles (viewer, analyst, admin), an Admin tab for people and learning, and a tamper-evident activity log
- STIX 2.1 export for other security tools (`/api/stix/feed`, `/api/stix/domain/<domain>`, `/api/stix/campaign/<id>`; validated with the OASIS validator)
- investigation reports for a domain or campaign (`/reports/domain/<domain>`, `/reports/campaign/<id>`, also as JSON or Markdown)
- UI explanations and safety tips
- automated test coverage for core flows

Remaining work:

- deployment prep and production configuration
- final public testing
- model hardening with broader datasets
- threshold tuning and benchmark refreshes
- false-positive reduction (about 8.5% of ordinary deep links are still flagged; see Detection Approach)
- responsive and mobile QA
- final naming and wording polish

## Safety

Live inspection visits untrusted websites, so the fetcher only connects to public internet addresses. It pins each connection to the address it validated, re-checks every redirect, never forwards credentials embedded in a link, and caps response size, redirects and time. The dashboard escapes all page-derived text and sends a strict Content Security Policy. It also rejects unknown Host headers (DNS rebinding) and non-JSON POSTs (CSRF).

## Run Locally

Create a virtual environment, install the base dependencies, and start the dashboard:

```bash
python -m venv .venv
source .venv/bin/activate
python -m nexus_sentinel.web
```

The dashboard runs on `http://127.0.0.1:9010` by default and will try the next available port through `9029` if needed. Results are stored in `data/nexus_sentinel.db` (SQLite). Any older `data/analysis_history.json` history is imported automatically on first run.

### Demo walkthrough (about 5 minutes)

1. Start it with the ML engine (first start trains the model, about a minute; later starts are instant):

   ```bash
   source .venv/bin/activate
   pip install -r requirements-ml.txt     # once
   python -m nexus_sentinel.web
   ```

   Open the address it prints (normally `http://127.0.0.1:9010`). Without `requirements-ml.txt` the dashboard still works, with rule scoring only.

2. **Link Check:** use the *Safe example* and *High-risk example* buttons, or paste `https://paypa1-account-verify.top/signin.php`. "How we got this score" lists the clues; "Technical details" holds the full evidence. Under it, *It's phishing* / *It's safe* records a review.
3. **Batch:** upload `examples/demo_urls.csv` (real sites plus made-up phishing-style links). Keep **Quick scan** for the demo: live checks would contact the listed sites. Tick *Save results to ThreatLens history* to feed ThreatLens, Campaigns and reports. Watch progress, then filter and export CSV or JSONL.
4. **ThreatLens:** trends, themes and repeated warning signs across saved scans.
5. **Campaigns:** campaigns form only from saved live scans that share infrastructure. Use the domain lookup (for example `paypa1-account-verify.top`) for history and the *Investigation report* link (printable page or Markdown).
6. **Reviews:** the answers from step 2, agreement with the checker, undo, and the CSV export for retraining.
7. **Alerts:** add a website to the watchlist, see feed status and *Update now*, and any alerts. For a demo without contacting OpenPhish/PhishTank, start with `NEXUS_SENTINEL_FEEDS=off`.

### Sign-in and roles

A fresh local install has no users and no sign-in: the dashboard only listens on 127.0.0.1 and every request acts as a built-in local admin. As soon as one user exists (or with `NEXUS_SENTINEL_AUTH=1`) everyone must sign in. Create the first admin from a terminal:

```bash
python -m nexus_sentinel.auth create-user alice --role admin     # asks for a password (12+ characters)
```

(or in the Admin tab while sign-in is still off). Then add people in the Admin tab, or with `create-user`, `set-role`, `set-password`, `disable-user`, `list-users`; `verify-audit` checks the activity log has not been edited.

| Role | Can |
|---|---|
| viewer | check links without saving, read results, ThreatLens, campaigns, alerts and reports |
| analyst | also save checks, check lists, review results, manage the watchlist and alerts, export STIX and review data |
| admin | also manage people, update the phishing lists, run learning from reviews, read the activity log |

Set `NEXUS_SENTINEL_SECURE_COOKIES=1` when the dashboard is served over HTTPS, and `NEXUS_SENTINEL_TRUST_PROXY=1` only behind a reverse proxy that sets `X-Forwarded-For` (used for sign-in throttling and the activity log).

Feed and alert settings: `NEXUS_SENTINEL_FEEDS=off` (no feed downloads), `NEXUS_SENTINEL_FEED_INTERVAL_HOURS` (default 6), `NEXUS_SENTINEL_ALERTS=off` (no periodic checks), `NEXUS_SENTINEL_ALERT_WEBHOOK=https://...` (POST each new alert as JSON; public https addresses only) and `NEXUS_SENTINEL_ALERT_SECRET` (adds an `X-Nexus-Signature: sha256=<HMAC>` header so the receiver can verify it).

For a clean demo that leaves your real history alone, use a separate database: `NEXUS_SENTINEL_DB_PATH=data/demo.db python -m nexus_sentinel.web` (`data/*.db` is gitignored).

To analyze a single URL from the command line:

```bash
python -m nexus_sentinel.cli https://example.com/login
```

Optional ML dependencies are listed in `requirements-ml.txt`. With them installed, the URL model trains itself on first use. To retrain and re-evaluate explicitly:

```bash
pip install -r requirements-ml.txt
python scripts/train_risk_engine.py          # domain-split train / validation / test
python scripts/download_eval_feeds.py        # optional: PhishTank, OpenPhish, Tranco, Wikipedia evaluation links (data/external/)
python scripts/download_eval_feeds.py --only wikipedia-train   # optional: real legitimate deep links for training (run after the line above)
python scripts/evaluate_detection.py         # newer samples, real sign-in pages, adversarial suite
```

## Test

```bash
python -m unittest
```

## Project Structure

```text
NexusSentinel/
├── nexus_sentinel/
│   ├── __init__.py
│   ├── adversarial.py        # adversarial URL suite
│   ├── cli.py
│   ├── detector.py           # rule evidence + fused verdict
│   ├── dns_client.py
│   ├── domain_intel.py
│   ├── graph.py
│   ├── feedback.py
│   ├── reports.py
│   ├── stix_export.py        # STIX 2.1 bundles
│   ├── feeds.py              # OpenPhish / PhishTank feeds
│   ├── auth.py               # users, roles, sessions, audit log (+ CLI)
│   ├── alerts.py             # alerts, watchlist, drift, webhook
│   ├── weight_learning.py    # expert weights learned from reviews
│   ├── infrastructure.py
│   ├── jobs.py
│   ├── live_checks.py
│   ├── ml.py                 # loads the trained URL model
│   ├── netsafe.py
│   ├── observations.py
│   ├── page_intel.py
│   ├── reputation.py
│   ├── risk_engine.py        # explainable fusion, thresholds, floors
│   ├── risk_model.py         # URL model features
│   ├── service.py
│   ├── store.py
│   ├── training.py           # domain-split training and evaluation
│   ├── url_features.py
│   ├── web.py
│   ├── data/
│   │   ├── abused_platforms.txt
│   │   └── popular_domains.txt.gz
│   └── webapp/
│       ├── app.js
│       ├── campaigns.js
│       ├── index.html
│       └── styles.css
├── tests/
│   ├── test_detector.py
│   ├── test_domain_intel.py
│   ├── test_feedback_reports.py
│   ├── test_stix_export.py
│   ├── test_feeds.py
│   ├── test_alerts.py
│   ├── test_auth.py
│   ├── test_graph.py
│   ├── test_intel_modules.py
│   ├── test_jobs.py
│   ├── test_netsafe.py
│   ├── test_risk_engine.py
│   ├── test_service.py
│   └── test_web.py
├── scripts/
│   ├── data/legit_hard_urls.txt
│   ├── download_eval_feeds.py
│   ├── evaluate_detection.py
│   ├── evaluate_rule_thresholds.py
│   ├── train_risk_engine.py
│   └── update_reputation_list.py
├── docs/
│   └── EVALUATION.md
├── requirements-ml.txt
├── ROADMAP.md
└── README.md
```

## Direction

The long-term direction for Nexus Sentinel is a public web product with stronger model quality, clear explainability, and broader phishing intelligence through ThreatLens.
