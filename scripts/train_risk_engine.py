"""Train and evaluate the fused risk engine (domain-separated split).

Usage:  python scripts/train_risk_engine.py

Writes data/models/url_risk_engine.joblib and url_risk_engine_report.json.
Needs the optional ML dependencies (pip install -r requirements-ml.txt).
Set NEXUS_SENTINEL_DATASET_PATH to train on other labelled files
(columns: URLs, Labels with 1 = phishing).
"""
import json
from pathlib import Path
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from nexus_sentinel.ml import train_and_save  # noqa: E402

started = time.time()
report = train_and_save(progress=print)
print(f"\ntrained in {time.time() - started:.1f}s: {report['model_name']}")
print("thresholds:", report["fusion"]["thresholds"])
print("\nTEST (untouched, unseen domains):")
for row in report["test_comparison"]:
    print(" ", row["system"])
    for level in ("suspicious_or_worse", "phishing_level"):
        m = row[level]
        print(f"     {level:20s} precision={m['precision']} recall={m['recall']} FPR={m['false_positive_rate']}")
print("  probability:", {k: report["test"].get(k) for k in ("roc_auc", "average_precision", "brier", "ece")})
print("\nrobustness:", json.dumps(report["robustness"], indent=1))
print("\ncandidates:", json.dumps(report["candidate_models"], indent=1))
