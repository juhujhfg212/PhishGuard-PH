"""PhishGuard PH v2 - download PhiUSIIL (UCI id 967) and keep only URL + label.

Needs internet ONCE (training time). The finished app runs fully offline.
Label convention (same as the dataset): 1 = legitimate, 0 = phishing.
"""
import re
from urllib.parse import urlparse

import pandas as pd


def host_of(url):
    try:
        return (urlparse(url if '://' in url else 'http://' + url).hostname or '')
    except ValueError:
        return ''


def summarize(df):
    """Print class balance and checks for shortcuts the model could cheat with."""
    print("\n===== CLASS BALANCE =====")
    print(df['label'].map({1: 'legitimate', 0: 'phishing'}).value_counts())

    d = df.copy()
    d['host'] = d['url'].map(host_of)
    d['path'] = d['url'].map(
        lambda u: urlparse(u if '://' in u else 'http://' + u).path.strip('/'))
    d['has_path'] = d['path'] != ''
    d['https'] = d['url'].str.lower().str.startswith('https')
    d['length'] = d['url'].str.len()
    d['www'] = d['host'].str.startswith('www.')

    g = d.groupby('label')
    out = pd.DataFrame({
        'has a path (%)': g['has_path'].mean() * 100,
        'uses https (%)': g['https'].mean() * 100,
        'starts with www (%)': g['www'].mean() * 100,
        'avg URL length': g['length'].mean(),
        'unique hosts': g['host'].nunique(),
    }).round(1)
    out.index = out.index.map({1: 'legitimate', 0: 'phishing'})
    print("\n===== SHORTCUT CHECK (big gaps = model may cheat) =====")
    print(out.T)

    overlap = set(d[d.label == 1]['host']) & set(d[d.label == 0]['host'])
    print(f"\nHosts that appear in BOTH classes: {len(overlap)}")


def main():
    from ucimlrepo import fetch_ucirepo
    print("Downloading PhiUSIIL (about 54 MB)... please wait...")
    data = fetch_ucirepo(id=967)
    X, y = data.data.features, data.data.targets

    df = pd.DataFrame({'url': X['URL'].astype(str).str.strip(),
                       'label': y.iloc[:, 0].astype(int)})
    before = len(df)
    df = df[df['url'].str.len() > 3].drop_duplicates(subset='url')
    print(f"Rows: {before} -> {len(df)} after removing duplicate/empty URLs")

    df.to_csv("urls.csv", index=False)
    summarize(df)
    print("\nSaved urls.csv\nDONE!")


if __name__ == "__main__":
    main()