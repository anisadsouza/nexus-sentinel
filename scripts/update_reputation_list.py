"""Rebuild nexus_sentinel/data/popular_domains.txt.gz from the Tranco list.

Usage:  python scripts/update_reputation_list.py [top-1m.csv | top-1m.csv.zip] [--size 20000]

Without a file argument it downloads https://tranco-list.eu/top-1m.csv.zip.
Tranco: Le Pochat et al., "Tranco: A Research-Oriented Top Sites Ranking
Hardened Against Manipulation", NDSS 2019.
"""
import argparse
import csv
import gzip
import io
from pathlib import Path
import sys
import urllib.request
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from nexus_sentinel.reputation import POPULAR_LIST_PATH, is_user_content_host  # noqa: E402

parser = argparse.ArgumentParser()
parser.add_argument("source", nargs="?")
parser.add_argument("--size", type=int, default=20000)
args = parser.parse_args()

if args.source:
    raw = Path(args.source).read_bytes()
else:
    with urllib.request.urlopen("https://tranco-list.eu/top-1m.csv.zip", timeout=60) as response:  # noqa: S310
        raw = response.read()
if raw[:2] == b"PK":
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        raw = archive.read(archive.namelist()[0])

domains = []
for row in csv.reader(io.StringIO(raw.decode("utf-8"))):
    if len(row) >= 2 and not is_user_content_host(row[1]):
        domains.append(row[1].strip().lower())
    if len(domains) >= args.size:
        break

POPULAR_LIST_PATH.parent.mkdir(parents=True, exist_ok=True)
with gzip.open(POPULAR_LIST_PATH, "wt", encoding="utf-8") as handle:
    handle.write("# Popular registered domains (Tranco top list, user-content platforms removed)\n")
    handle.write("\n".join(domains) + "\n")
print(f"wrote {len(domains)} domains to {POPULAR_LIST_PATH}")
