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

- **Quick scan** (URL, impersonation and ML checks): up to 100,000 unique URLs per job, roughly 300+ URLs per second
- **Live checks** (also visits each page and follows redirects): up to 2,000 URLs per job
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

### Machine Learning and Explainability

The platform includes a dataset-backed machine learning layer alongside the rule engine.

- selected model: `RandomForestClassifier`
- explanation layer: `SHAP`
- calibration: sigmoid calibration when available
- train/test split: `80/20`
- dataset: `ESDAUNG PhishDataset balanced set`
- labeled rows: `20,000`

Current held-out benchmark snapshot:

- accuracy: `0.8905`
- precision: `0.9194`
- recall: `0.8560`
- F1 score: `0.8866`

The dashboard also exposes:

- confusion matrix
- ROC AUC
- average precision
- candidate model comparison
- decision thresholds
- benchmark history
- rule-versus-model agreement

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
- UI explanations and safety tips
- automated test coverage for core flows

Remaining work:

- deployment prep and production configuration
- final public testing
- model hardening with broader datasets
- threshold tuning and benchmark refreshes
- false-positive reduction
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

To analyze a single URL from the command line:

```bash
python -m nexus_sentinel.cli https://example.com/login
```

Optional ML dependencies are listed in `requirements-ml.txt`.

## Test

```bash
python -m unittest
```

## Project Structure

```text
NexusSentinel/
├── nexus_sentinel/
│   ├── __init__.py
│   ├── cli.py
│   ├── detector.py
│   ├── dns_client.py
│   ├── domain_intel.py
│   ├── graph.py
│   ├── infrastructure.py
│   ├── jobs.py
│   ├── live_checks.py
│   ├── ml.py
│   ├── netsafe.py
│   ├── observations.py
│   ├── page_intel.py
│   ├── service.py
│   ├── store.py
│   ├── url_features.py
│   ├── web.py
│   └── webapp/
│       ├── app.js
│       ├── campaigns.js
│       ├── index.html
│       └── styles.css
├── tests/
│   ├── test_detector.py
│   ├── test_domain_intel.py
│   ├── test_graph.py
│   ├── test_intel_modules.py
│   ├── test_jobs.py
│   ├── test_netsafe.py
│   ├── test_service.py
│   └── test_web.py
├── scripts/
│   └── evaluate_rule_thresholds.py
├── requirements-ml.txt
├── ROADMAP.md
└── README.md
```

## Direction

The long-term direction for Nexus Sentinel is a public web product with stronger model quality, clear explainability, and broader phishing intelligence through ThreatLens.
