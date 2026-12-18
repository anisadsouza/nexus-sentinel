"""Evaluate rule-score thresholds on the labelled dataset (URL-only, offline).

Domain-grouped 50/50 split: thresholds are chosen on the calibration half,
results are reported on the held-out half only, so no domain appears in both.

Usage:  python scripts/evaluate_rule_thresholds.py [path/to/dataset.xlsx|csv]

Limitation: the dataset contains URLs only, so page and infrastructure rules
never fire here. Thresholds that look best on URL-only data would raise
false positives on live scans, where legitimate login pages add points.
"""
import hashlib
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pandas as pd  # noqa: E402  (optional dependency, see requirements-ml.txt)
from nexus_sentinel.detector import assess_rules  # noqa: E402
from nexus_sentinel.domain_intel import registered_domain  # noqa: E402
from urllib.parse import urlparse  # noqa: E402

DATASET = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("data/training/esdaung_phishdataset_balanced_20000.xlsx")
frame = (pd.read_csv(DATASET) if DATASET.suffix == ".csv" else pd.read_excel(DATASET)).dropna()
frame["URLs"] = frame["URLs"].astype(str).str.strip()
frame = frame.drop_duplicates("URLs")
conflicts = frame.groupby("URLs")["Labels"].nunique()
frame = frame[~frame["URLs"].isin(conflicts[conflicts > 1].index)]

rows = []
for url, label in zip(frame["URLs"], frame["Labels"]):
    try:
        host = urlparse(url if "://" in url else "//" + url).hostname or ""
    except ValueError:
        host = ""
    domain = registered_domain(host)
    half = int(hashlib.sha256(domain.encode()).hexdigest(), 16) % 2  # domain-grouped split
    result = assess_rules(url)  # rule points only (the fused engine is evaluated by evaluate_detection.py)
    rows.append((half, int(label), result.score, [b["rule"] for b in result.breakdown]))

def metrics(data, threshold):
    tp = sum(1 for _, y, s, _ in data if y == 1 and s >= threshold)
    fp = sum(1 for _, y, s, _ in data if y == 0 and s >= threshold)
    fn = sum(1 for _, y, s, _ in data if y == 1 and s < threshold)
    tn = sum(1 for _, y, s, _ in data if y == 0 and s < threshold)
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {"t": threshold, "precision": round(precision, 3), "recall": round(recall, 3),
            "fpr": round(fp / (fp + tn), 3) if fp + tn else 0.0, "f1": round(f1, 3)}

calibration = [r for r in rows if r[0] == 0]
held_out = [r for r in rows if r[0] == 1]
print("rows", len(rows), "calibration", len(calibration), "held-out", len(held_out))
print("score distribution (legit / phish) at deciles:")
for label in (0, 1):
    scores = sorted(s for _, y, s, _ in calibration if y == label)
    print(" ", label, [scores[int(len(scores) * q / 10)] for q in range(10)] + [scores[-1]])

print("\nCURRENT thresholds on held-out: suspicious>=35", metrics(held_out, 35), "| phishing>=70", metrics(held_out, 70))
sweep = [metrics(calibration, t) for t in range(5, 100)]
best_f1 = max(sweep, key=lambda m: m["f1"])
fpr10 = min((m for m in sweep if m["fpr"] <= 0.10), key=lambda m: m["t"])
prec95 = min((m for m in sweep if m["precision"] >= 0.95 and m["recall"] > 0), key=lambda m: m["t"], default=None)
print("calibration: best-F1", best_f1, "| lowest t with FPR<=10%", fpr10, "| lowest t with precision>=95%", prec95)
for name, m in (("best-F1", best_f1), ("FPR<=10%", fpr10), ("precision>=95%", prec95)):
    if m:
        print(f"HELD-OUT at {name} t={m['t']}:", metrics(held_out, m["t"]))

from collections import Counter
fires = {0: Counter(), 1: Counter()}
for _, y, _, rules in calibration:
    fires[y].update(rules)
n0 = sum(1 for r in calibration if r[1] == 0); n1 = len(calibration) - n0
print("\nrule firing rate  legit% / phish%  (lift)")
for rule in sorted(set(fires[0]) | set(fires[1]), key=lambda r: -(fires[1][r] / n1)):
    a, b = fires[0][rule] / n0 * 100, fires[1][rule] / n1 * 100
    print(f"  {rule:32s} {a:5.1f} / {b:5.1f}   ({(b + 0.1) / (a + 0.1):.1f}x)")
