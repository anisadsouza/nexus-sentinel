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

Upload a CSV file with up to 100 URLs and review the results together.

The batch workflow supports:

- summary cards
- filtering and sorting
- row-level explanations
- CSV export of analyzed results
- a sample CSV shortcut in the interface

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

## Run Locally

Create a virtual environment, install the base dependencies, and start the dashboard:

```bash
python -m venv .venv
source .venv/bin/activate
python -m nexus_sentinel.web
```

The dashboard runs on `http://127.0.0.1:9010` by default and will try the next available port through `9029` if needed.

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
│   ├── live_checks.py
│   ├── ml.py
│   ├── service.py
│   ├── url_features.py
│   ├── web.py
│   └── webapp/
│       ├── app.js
│       ├── index.html
│       └── styles.css
├── tests/
│   ├── test_detector.py
│   ├── test_service.py
│   └── test_web.py
├── requirements-ml.txt
└── README.md
```

## Direction

The long-term direction for Nexus Sentinel is a public web product with stronger model quality, clear explainability, and broader phishing intelligence through ThreatLens.
