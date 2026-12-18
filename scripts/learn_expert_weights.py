"""Learn the fused engine's expert weights from analyst reviews.

    python scripts/learn_expert_weights.py                 # uses data/nexus_sentinel.db
    python scripts/learn_expert_weights.py --db data/demo.db

Writes data/models/expert_weights.json. The learned weights are used only if
they beat the fixed expert weights on held-out websites (see
nexus_sentinel/weight_learning.py). The running dashboard picks them up on the
next scan; no restart needed. Undo with --reset (or set
NEXUS_SENTINEL_LEARNED_WEIGHTS=0). Retraining the URL model also switches them
off until they are learned again.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from nexus_sentinel.store import Store  # noqa: E402
from nexus_sentinel.weight_learning import NotEnoughReviews, learn, reset  # noqa: E402

parser = argparse.ArgumentParser()
parser.add_argument("--db", default=os.environ.get("NEXUS_SENTINEL_DB_PATH") or str(ROOT / "data" / "nexus_sentinel.db"))
parser.add_argument("--force", action="store_true", help="fit even below the minimum number of reviews (for experiments)")
parser.add_argument("--reset", action="store_true", help="switch learned weights off and go back to the fixed expert weights")
args = parser.parse_args()

if args.reset:
    print("learned weights switched off; the fixed expert weights are used" if reset() else "no learned weights to switch off")
    sys.exit(0)

if not Path(args.db).exists():
    sys.exit(f"No database at {args.db}")
from nexus_sentinel.ml import engine_model_id  # noqa: E402

try:
    result = learn(Store(args.db), force=args.force, model_id=engine_model_id())
except NotEnoughReviews as error:
    sys.exit(str(error))
print(json.dumps({key: result[key] for key in ("examples", "websites", "phishing", "legitimate", "validation", "adopted", "changes")}, indent=2))
print("adopted: the engine now uses these weights" if result["adopted"] else "not adopted: the expert weights predict held-out reviews as well or better")
