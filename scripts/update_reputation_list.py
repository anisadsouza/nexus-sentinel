"""Rebuild nexus_sentinel/data/popular_domains.txt.gz from the Tranco list
and nexus_sentinel/data/abused_platforms.txt from PhishTank history.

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

from nexus_sentinel.reputation import ABUSED_PLATFORMS_PATH, POPULAR_LIST_PATH, is_user_content_host  # noqa: E402
from nexus_sentinel.training import domain_of  # noqa: E402

parser = argparse.ArgumentParser()
parser.add_argument("source", nargs="?")
parser.add_argument("--size", type=int, default=20000)
parser.add_argument("--phishtank", default=str(Path(__file__).resolve().parent.parent / "data" / "external" / "phishtank.csv"),
                    help="PhishTank CSV used to find popular platforms that host phishing")
parser.add_argument("--abuse-before", default="2026-01-01",
                    help="only use reports submitted before this date (keeps later reports usable for evaluation)")
parser.add_argument("--abuse-min-reports", type=int, default=3)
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
content = "# Popular registered domains (Tranco top list, user-content platforms removed)\n" + "\n".join(domains) + "\n"
with gzip.GzipFile(POPULAR_LIST_PATH, "wb", mtime=0) as handle:  # mtime=0: identical bytes for identical lists
    handle.write(content.encode("utf-8"))
print(f"wrote {len(domains)} domains to {POPULAR_LIST_PATH}")

# Popular domains with repeated phishing reports behave like shared platforms.
phishtank = Path(args.phishtank)
if phishtank.exists():
    from collections import Counter

    with phishtank.open(encoding="utf-8", errors="replace") as handle:
        reports = Counter(
            domain_of(row["url"]) for row in csv.DictReader(handle) if row.get("submission_time", "") < args.abuse_before
        )
    popular = set(domains)
    abused = sorted(domain for domain, count in reports.items() if count >= args.abuse_min_reports and domain in popular)
    ABUSED_PLATFORMS_PATH.write_text(
        f"# Popular domains with >= {args.abuse_min_reports} PhishTank reports before {args.abuse_before}\n"
        "# (treated as shared platforms: no popularity credit)\n" + "\n".join(abused) + "\n",
        encoding="utf-8",
    )
    print(f"wrote {len(abused)} abused platforms to {ABUSED_PLATFORMS_PATH}")
