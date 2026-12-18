"""Evaluate the trained risk engine beyond the training dataset.

Usage:  python scripts/evaluate_detection.py [--limit 5000] [--since 2026-01-01]

Sets (all scored offline, URL only, nothing is fetched):
* PhishTank verified phishing submitted since --since, on domains that never
  appear in the training dataset ("newer samples, unseen domains")
* OpenPhish current feed (unseen domains only)
* Tranco ranks 100,001+ (popular legitimate domains outside the reputation
  list, so the reputation signal cannot help), as homepage URLs
* scripts/data/legit_hard_urls.txt: real sign-in, account and payment pages
* the adversarial suite (nexus_sentinel/adversarial.py)

Run scripts/download_eval_feeds.py first for the external feeds. Results are
merged into data/models/url_risk_engine_report.json and docs/EVALUATION.md.
"""
import argparse
import csv
from datetime import datetime, timezone
import json
from pathlib import Path
import random
import sys

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from nexus_sentinel import risk_engine  # noqa: E402
from nexus_sentinel.adversarial import run_suite  # noqa: E402
from nexus_sentinel.detector import analyze_url  # noqa: E402
from nexus_sentinel.ml import _get_engine, _resolve_dataset_paths, update_report  # noqa: E402
from nexus_sentinel.training import EngineScorer, domain_of, load_labelled, rule_inputs, verdict_metrics  # noqa: E402

parser = argparse.ArgumentParser()
parser.add_argument("--limit", type=int, default=5000)
parser.add_argument("--since", default="2026-01-01")
parser.add_argument("--seed", type=int, default=7)
args = parser.parse_args()

bundle = _get_engine()
if bundle is None:
    sys.exit("The trained engine is not available. Run scripts/train_risk_engine.py first.")
scorer = EngineScorer(bundle.model, bundle.kind, bundle.params)
training_domains = {domain_of(url) for url, _ in load_labelled(_resolve_dataset_paths())}
external = ROOT / "data" / "external"
rng = random.Random(args.seed)


def sample(items):
    items = list(dict.fromkeys(items))
    rng.shuffle(items)
    return items[: args.limit]


def unseen(urls):
    return [url for url in urls if domain_of(url) not in training_domains]


def evaluate(name, urls, label, description):
    if not urls:
        return None
    rules = [rule_inputs(url) for url in urls]
    labels = [label] * len(urls)
    fused = verdict_metrics(labels, [r["classification"] for r in scorer.score(urls, rules)])
    legacy = verdict_metrics(labels, [risk_engine.legacy_classification(score) for _b, score in rules])
    key = "recall" if label == 1 else "false_positive_rate"
    row = {
        "set": name,
        "description": description,
        "samples": len(urls),
        "label": "phishing" if label else "legitimate",
        "metric": key,
        "fused": {level: fused[level][key] for level in fused},
        "legacy_rules": {level: legacy[level][key] for level in legacy},
    }
    print(f"{name:34s} n={len(urls):5d} {key:20s} fused: flag={row['fused']['suspicious_or_worse']} phish={row['fused']['phishing_level']}"
          f" | legacy: flag={row['legacy_rules']['suspicious_or_worse']} phish={row['legacy_rules']['phishing_level']}")
    return row


results = []
phishtank = external / "phishtank.csv"
if phishtank.exists():
    with phishtank.open(encoding="utf-8", errors="replace") as handle:
        rows = list(csv.DictReader(handle))
    recent = [row["url"] for row in rows if row.get("submission_time", "") >= args.since]
    results.append(evaluate("phishtank_recent_unseen", sample(unseen(recent)), 1,
                            f"PhishTank verified phishing submitted since {args.since}, domains absent from training data"))
openphish = external / "openphish.txt"
if openphish.exists():
    urls = [line.strip() for line in openphish.read_text(encoding="utf-8").splitlines() if line.strip().startswith("http")]
    results.append(evaluate("openphish_current_unseen", sample(unseen(urls)), 1, "OpenPhish community feed, domains absent from training data"))
tranco = external / "tranco.csv"
if tranco.exists():
    with tranco.open(encoding="utf-8") as handle:
        domains = [row[1] for row in csv.reader(handle) if len(row) >= 2 and 100_000 < int(row[0]) <= 100_000 + args.limit]
    homepages = unseen([f"https://{domain}/" for domain in domains])
    results.append(evaluate("tranco_100k_plus_homepages", homepages, 0, "Popular legitimate domains outside the reputation list (rank > 100,000)"))
wikipedia = external / "wikipedia_links.txt"
if wikipedia.exists():
    from nexus_sentinel.training import reputation_inputs

    links = unseen([line.strip() for line in wikipedia.read_text(encoding="utf-8").splitlines() if line.strip()])
    results.append(evaluate("wikipedia_cited_links", sample(links), 0,
                            "Real deep links cited on Wikipedia (news, records, products), domains absent from training data"))
    obscure = [url for url in links if not reputation_inputs(url)["popular_rank"] and not reputation_inputs(url)["official_brand"]]
    results.append(evaluate("wikipedia_cited_links_no_reputation", sample(obscure), 0,
                            "Same, only domains outside the reputation list (tests the URL model itself)"))
hard = ROOT / "scripts" / "data" / "legit_hard_urls.txt"
hard_urls = [line.strip() for line in hard.read_text(encoding="utf-8").splitlines() if line.strip() and not line.startswith("#")]
results.append(evaluate("legit_sign_in_and_account_pages", hard_urls, 0, "Real sign-in, account, payment and documentation pages"))
results = [row for row in results if row]

hard_failures = []
for url in hard_urls:
    result = analyze_url(url)
    if result.classification != "safe":
        hard_failures.append({"url": url, "classification": result.classification, "score": result.risk_score})


def classify(url):
    result = analyze_url(url)
    return result.classification, result.risk_score


adversarial = run_suite(classify)
print(f"\nadversarial suite: {adversarial['passed']}/{adversarial['cases']} passed")
for name, entry in adversarial["by_technique"].items():
    print(f"  {name:22s} {entry['passed']}/{entry['cases']} ({entry['expect']})")
for failure in adversarial["failures"]:
    print("  FAIL", failure)
print("\nflagged legitimate sign-in pages:", hard_failures)

evaluated_at = datetime.now(timezone.utc).isoformat()
update_report({"external_evaluation": {"evaluated_at": evaluated_at, "since": args.since, "sets": results,
               "legit_false_positives": hard_failures}, "adversarial": adversarial})

# ---- docs/EVALUATION.md
report = json.loads((ROOT / "data" / "models" / "url_risk_engine_report.json").read_text(encoding="utf-8"))


def pct(value):
    return "n/a" if value is None else f"{value * 100:.1f}%"


lines = [
    "# Nexus Sentinel detection evaluation",
    "",
    f"Generated by `scripts/train_risk_engine.py` and `scripts/evaluate_detection.py` on {evaluated_at[:10]}.",
    "",
    "## Protocol",
    "",
    *[f"- **{key.replace('_', ' ').capitalize()}:** {value}" for key, value in report["protocol"].items()],
    f"- **Selected model:** {report['model_name']} (validation average precision; see candidates below).",
    f"- **Thresholds (fused probability):** suspicious ≥ {report['fusion']['thresholds']['suspicious']}, phishing ≥ {report['fusion']['thresholds']['phishing']}.",
    "",
    "## Untouched test split (unseen domains)",
    "",
    "| System | Flagged recall | Flagged FPR | Flagged precision | Phishing-verdict recall | Phishing-verdict FPR |",
    "| ------ | -------------- | ----------- | ----------------- | ----------------------- | -------------------- |",
]
for row in report["test_comparison"]:
    s, p = row["suspicious_or_worse"], row["phishing_level"]
    lines.append(f"| {row['system']} | {pct(s['recall'])} | {pct(s['false_positive_rate'])} | {pct(s['precision'])} | {pct(p['recall'])} | {pct(p['false_positive_rate'])} |")
test = report["test"]
lines += [
    "",
    f"Fused probability on test: ROC-AUC {test.get('roc_auc')}, average precision {test.get('average_precision')}, "
    f"Brier {test.get('brier')}, expected calibration error {test.get('ece')}.",
    "",
    "\"Flagged\" means suspicious or phishing. FPR = share of legitimate URLs flagged.",
    "",
    "## Candidate URL models (trained on train, compared on validation, reported on test)",
    "",
    "| Model | Validation AP | Validation ROC-AUC | Test AP | Test ROC-AUC | Deployable |",
    "| ----- | ------------- | ------------------ | ------- | ------------ | ---------- |",
]
for c in report["candidate_models"]:
    lines.append(f"| {c['model_name']} | {c['validation_average_precision']} | {c['validation_roc_auc']} | {c['test_average_precision']} | {c['test_roc_auc']} | {'yes' if c['deployable'] else 'no (not additive in log-odds)'} |")
lines += [
    "",
    "## Newer samples, unseen domains and real-world legitimate pages",
    "",
    "| Set | Samples | Metric | Fused: flagged | Fused: phishing | Legacy rules: flagged | Legacy rules: phishing |",
    "| --- | ------- | ------ | -------------- | --------------- | --------------------- | ---------------------- |",
]
for row in results:
    lines.append(f"| {row['description']} | {row['samples']} | {row['metric'].replace('_', ' ')} | {pct(row['fused']['suspicious_or_worse'])} | {pct(row['fused']['phishing_level'])} | {pct(row['legacy_rules']['suspicious_or_worse'])} | {pct(row['legacy_rules']['phishing_level'])} |")
lines += ["", "## Adversarial suite", "", f"{adversarial['passed']} of {adversarial['cases']} required cases pass.", "",
          "| Technique | Expectation | Passed |", "| --------- | ----------- | ------ |"]
for name, entry in adversarial["by_technique"].items():
    lines.append(f"| {name.replace('_', ' ')} | {entry['expect']} | {entry['passed']}/{entry['cases']} |")
if adversarial["failures"]:
    lines += ["", "Failures:", ""] + [f"- `{f['url']}` → {f['classification']} (expected {f['expect']})" for f in adversarial["failures"]]
robust = report.get("robustness", {})
lines += ["", "## Robustness to free formatting changes (test split)", ""]
for name, entry in robust.items():
    lines.append(f"- **{name.replace('_', ' ')}:** {json.dumps(entry)}")
audit = report.get("dataset_audit", {})
lines += [
    "",
    "## Dataset shortcut audit",
    "",
    "| Class | HTTPS | www. | Query string |",
    "| ----- | ----- | ---- | ------------ |",
    *[f"| {name} | {pct(audit[name]['https'])} | {pct(audit[name]['www'])} | {pct(audit[name]['query_string'])} |" for name in ("legitimate", "phishing") if name in audit],
    "",
    audit.get("note", ""),
    "",
    "## Limits",
    "",
    "- The training data has no page, redirect or infrastructure evidence, so those signals use fixed expert weights (listed in `nexus_sentinel/risk_engine.py`) rather than learned ones.",
    "- Probabilities are calibrated on a balanced dataset; real traffic has far fewer phishing links, so the share of flagged links that are truly phishing will be lower in practice than the precision above.",
    "- The training data has no dates, so a strict time-based split is not possible; the PhishTank set above (recent submissions on unseen domains) is the closest substitute.",
    "",
]
(ROOT / "docs").mkdir(exist_ok=True)
(ROOT / "docs" / "EVALUATION.md").write_text("\n".join(lines), encoding="utf-8")
print("\nwrote docs/EVALUATION.md")
