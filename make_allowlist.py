"""Builds trusted_domains.txt from the Tranco top-sites list.

Needs internet ONCE. The finished app only reads the local text file.
"""
import csv
import io
import urllib.request
import zipfile

from clones import REAL_DOMAINS, registered_domain
from trust import is_shared_hosting

URL = 'https://tranco-list.eu/top-1m.csv.zip'
TOP_N = 100_000
EXTRA = ['gov.ph', 'pna.gov.ph', 'deped.gov.ph', 'dost.gov.ph', 'bsp.gov.ph',
         'sec.gov.ph', 'bir.gov.ph', 'dti.gov.ph', 'bayad.com']


def build(rows, top_n=TOP_N):
    domains = []
    for row in rows:
        if len(domains) >= top_n:
            break
        if len(row) < 2 or not row[0].strip().isdigit():
            continue                                    # skip header/blank lines
        d = row[1].strip().lower()
        if d and not is_shared_hosting(d):
            domains.append(d)
    extra = [registered_domain(d) for d in list(REAL_DOMAINS.values()) + EXTRA]
    return sorted(set(domains) | set(extra))


def main():
    print("Downloading the Tranco top sites list (a few MB)...")
    req = urllib.request.Request(URL, headers={'User-Agent': 'Mozilla/5.0'})
    data = urllib.request.urlopen(req, timeout=180).read()
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        text = z.read(z.namelist()[0]).decode('utf-8', errors='replace')
    domains = build(csv.reader(io.StringIO(text)))
    with open('trusted_domains.txt', 'w', encoding='utf-8') as f:
        f.write("\n".join(domains))
    print(f"Saved trusted_domains.txt with {len(domains)} domains\nDONE!")


if __name__ == '__main__':
    main()