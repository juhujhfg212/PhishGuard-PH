"""Removes abused domains from the allowlist using TRAINING data only.

A registered domain is removed when, in the training split, it has at least
MIN_PHISH_HOSTS phishing hosts and phishing is at least MIN_SHARE of its hosts.
The test split is never read, so later evaluation stays fair.
Run after make_allowlist.py (safe to run again: it always starts from the raw list).
"""
import os
import shutil

import pandas as pd

from clones import REAL_DOMAINS, registered_domain
from train_v2 import SEED, prepare, split
from trust import is_shared_hosting

MIN_PHISH_HOSTS = 3
MIN_SHARE = 0.5


def main():
    if not os.path.exists('trusted_domains_raw.txt'):
        shutil.copy('trusted_domains.txt', 'trusted_domains_raw.txt')
    with open('trusted_domains_raw.txt', encoding='utf-8') as f:
        raw = set(line.strip() for line in f if line.strip())

    df = prepare(pd.read_csv('urls.csv'))
    train_all, _ = split(df, 0.20, SEED)                  # test split is ignored
    train_all = train_all[~train_all['host'].map(is_shared_hosting)]
    g = train_all.groupby('group')['phish'].agg(['sum', 'count'])
    g['share'] = g['sum'] / g['count']
    abused = g[(g['sum'] >= MIN_PHISH_HOSTS) & (g['share'] >= MIN_SHARE)]

    protect = {registered_domain(d) for d in REAL_DOMAINS.values()}
    remove = sorted((set(abused.index) & raw) - protect)
    print(f"Allowlist before: {len(raw)} domains")
    print(f"Abused domains removed (from training data): {len(remove)}")
    for d in remove[:40]:
        print(f"  {d:35s} phishing hosts: {int(g.loc[d, 'sum'])} of {int(g.loc[d, 'count'])}")
    if len(remove) > 40:
        print(f"  ... and {len(remove) - 40} more")

    keep = sorted(raw - set(remove))
    with open('trusted_domains.txt', 'w', encoding='utf-8') as f:
        f.write("\n".join(keep))
    with open('abused_domains.txt', 'w', encoding='utf-8') as f:
        f.write("\n".join(remove))
    print(f"Allowlist after: {len(keep)} domains\nSaved trusted_domains.txt and abused_domains.txt\nDONE!")


if __name__ == '__main__':
    main()