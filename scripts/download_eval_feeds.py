"""Download public evaluation feeds into data/external/ (gitignored).

* PhishTank verified-online phishing URLs (with submission dates)
* OpenPhish community feed (current phishing URLs)
* Tranco top-1M list (popular legitimate domains)

URLs are only downloaded as text for offline scoring; they are never visited.
"""
import bz2
import io
from pathlib import Path
import urllib.request
import zipfile

OUT = Path(__file__).resolve().parent.parent / "data" / "external"
OUT.mkdir(parents=True, exist_ok=True)
SOURCES = {
    "phishtank.csv": "http://data.phishtank.com/data/online-valid.csv.bz2",
    "openphish.txt": "https://openphish.com/feed.txt",
    "tranco.csv": "https://tranco-list.eu/top-1m.csv.zip",
}
for name, url in SOURCES.items():
    request = urllib.request.Request(url, headers={"User-Agent": "nexus-sentinel-evaluation"})
    with urllib.request.urlopen(request, timeout=120) as response:  # noqa: S310
        raw = response.read()
    if url.endswith(".bz2"):
        raw = bz2.decompress(raw)
    elif url.endswith(".zip"):
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            raw = archive.read(archive.namelist()[0])
    (OUT / name).write_bytes(raw)
    print(f"{name}: {len(raw):,} bytes")
