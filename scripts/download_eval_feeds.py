"""Download public evaluation feeds into data/external/ (gitignored).

* PhishTank verified-online phishing URLs (with submission dates)
* OpenPhish community feed (current phishing URLs)
* Tranco top-1M list (popular legitimate domains)
* External links cited in random Wikipedia articles (real legitimate deep
  links: news articles, records, product and organisation pages)

Usage:  python scripts/download_eval_feeds.py [--only wikipedia] [--wikipedia-batches 150]

URLs are only downloaded as text for offline scoring; they are never visited.
"""
import argparse
import bz2
import csv
from collections import Counter
import io
import json
from pathlib import Path
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from nexus_sentinel.netsafe import trusted_tls_context  # noqa: E402
from nexus_sentinel.training import domain_of  # noqa: E402

TLS = trusted_tls_context()

parser = argparse.ArgumentParser()
parser.add_argument("--only", choices=["phishtank.csv", "openphish.txt", "tranco.csv", "wikipedia", "wikipedia-train"])
parser.add_argument("--wikipedia-batches", type=int, default=150, help="20 random articles per batch")
parser.add_argument("--per-domain", type=int, default=2)
parser.add_argument("--train-batches", type=int, default=80, help="wikipedia-train: 20 random articles per batch")
args = parser.parse_args()

OUT = Path(__file__).resolve().parent.parent / "data" / "external"
OUT.mkdir(parents=True, exist_ok=True)
SOURCES = {
    "phishtank.csv": "http://data.phishtank.com/data/online-valid.csv.bz2",
    "openphish.txt": "https://openphish.com/feed.txt",
    "tranco.csv": "https://tranco-list.eu/top-1m.csv.zip",
}
for name, url in SOURCES.items():
    if args.only and args.only != name:
        continue
    request = urllib.request.Request(url, headers={"User-Agent": "nexus-sentinel-evaluation"})
    with urllib.request.urlopen(request, timeout=120, context=TLS) as response:  # noqa: S310
        raw = response.read()
    if url.endswith(".bz2"):
        raw = bz2.decompress(raw)
    elif url.endswith(".zip"):
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            raw = archive.read(archive.namelist()[0])
    (OUT / name).write_bytes(raw)
    print(f"{name}: {len(raw):,} bytes")


def wikipedia_links(batches: int, per_domain: int) -> list[str]:
    api = "https://en.wikipedia.org/w/api.php?" + urllib.parse.urlencode(
        {"action": "query", "generator": "random", "grnnamespace": 0, "grnlimit": 20,
         "prop": "extlinks", "ellimit": 500, "format": "json"}
    )
    per = Counter()
    links: list[str] = []
    for _ in range(batches):
        request = urllib.request.Request(api, headers={"User-Agent": "nexus-sentinel-evaluation/1.0"})
        pages = None
        for attempt in range(5):
            try:
                with urllib.request.urlopen(request, timeout=60, context=TLS) as response:  # noqa: S310
                    pages = json.load(response).get("query", {}).get("pages", {})
                break
            except urllib.error.HTTPError as error:
                if error.code != 429:
                    raise
                time.sleep(10 * (attempt + 1))  # rate limited: back off
        if pages is None:
            break
        for page in pages.values():
            for item in page.get("extlinks", []):
                url = item.get("*", "")
                if not url.startswith(("http://", "https://")) or "archive.org" in url:
                    continue
                domain = domain_of(url)
                if per[domain] < per_domain:
                    per[domain] += 1
                    links.append(url)
        time.sleep(2.0)  # be polite to the public API
    return links


if args.only == "wikipedia-train":
    # A separate random sample used as legitimate TRAINING data. Every domain in
    # the Wikipedia evaluation set is left out, so that set stays unseen.
    eval_file = OUT / "wikipedia_links.txt"
    if not eval_file.exists():
        sys.exit("Download the evaluation set first (--only wikipedia), so its domains can be excluded.")
    eval_domains = {domain_of(line.strip()) for line in eval_file.read_text(encoding="utf-8").splitlines() if line.strip()}
    links = [url for url in wikipedia_links(args.train_batches, args.per_domain) if domain_of(url) not in eval_domains]
    target = OUT.parent / "training" / "legit_deep_links.csv"
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(["URLs", "Labels"])
        writer.writerows([url, 0] for url in links)
    print(f"{target.name}: {len(links):,} legitimate training links ({len(eval_domains):,} evaluation domains excluded)")

if args.only in (None, "wikipedia"):
    links = wikipedia_links(args.wikipedia_batches, args.per_domain)
    (OUT / "wikipedia_links.txt").write_text("\n".join(links) + "\n", encoding="utf-8")
    print(f"wikipedia_links.txt: {len(links):,} links")
