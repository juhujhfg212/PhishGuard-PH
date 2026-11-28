"""PhishGuard PH v2 - evaluate the COMPLETE system and each layer on its own.

Test A: held-out dataset domains (bare hostnames, so https/www/path can't leak).
Test B: ph_test.csv, realistic Philippine URLs with paths (run make_ph_test.py first).
"""
import numpy as np
import pandas as pd

from clones import detect_clones
from detector import (RULE_CAP, T_DANGER, T_SUSPICIOUS, W_CLONE, W_ML, W_RULE,
                      analyze)
from host_features import HOST_FEATURE_NAMES, host_row, normalize_host
from ml_layer import load_ml
from rules import rule_flags

CONFIGS = [
    ('ML only', ('ml',)), ('Rules only', ('rules',)), ('Clone only', ('clone',)),
    ('ML + Rules', ('ml', 'rules')), ('ML + Clone', ('ml', 'clone')),
    ('Rules + Clone', ('rules', 'clone')),
    ('FULL SYSTEM (ML+Rules+Clone)', ('ml', 'rules', 'clone')),
]


def ml_batch(urls, bundle):
    hosts = [normalize_host(u) for u in urls]
    X = pd.DataFrame([host_row(u) for u in urls], columns=HOST_FEATURE_NAMES)
    X['ngram_p'] = bundle['lr'].predict_proba(bundle['vec'].transform(hosts))[:, 1]
    p = bundle['gb'].predict_proba(X[bundle['features']])[:, 1]
    p[[i for i, h in enumerate(hosts) if not h]] = 0.0
    return p


def components(urls, bundle):
    return pd.DataFrame({
        'ml': ml_batch(urls, bundle),
        'n_rules': [len(rule_flags(u)) for u in urls],
        'clone': [int(bool(detect_clones(u))) for u in urls],
    })


def scores(c, layers):
    s = np.zeros(len(c))
    if 'ml' in layers:
        s += W_ML * c['ml'].values
    if 'rules' in layers:
        s += W_RULE * np.minimum(c['n_rules'].values, RULE_CAP)
    if 'clone' in layers:
        s += W_CLONE * c['clone'].values
    return np.round(np.minimum(s, 100), 1)


def stats(y_phish, pred):
    tp = int(((pred == 1) & (y_phish == 1)).sum()); fp = int(((pred == 1) & (y_phish == 0)).sum())
    fn = int(((pred == 0) & (y_phish == 1)).sum()); tn = int(((pred == 0) & (y_phish == 0)).sum())
    prec = tp / (tp + fp) if tp + fp else 0.0
    rec = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
    return {'accuracy': (tp + tn) / len(y_phish), 'precision': prec, 'recall': rec,
            'f1': f1, 'fpr': fp / (fp + tn) if fp + tn else 0.0}


def table(title, c, y, threshold):
    lines = [f"\n**{title}**\n", "| Configuration | Accuracy | Precision | Recall | F1 | False-alarm rate |",
             "|---|---|---|---|---|---|"]
    for name, layers in CONFIGS:
        r = stats(y, (scores(c, layers) >= threshold).astype(int))
        lines.append(f"| {name} | {r['accuracy']:.1%} | {r['precision']:.1%} | "
                     f"{r['recall']:.1%} | {r['f1']:.3f} | {r['fpr']:.1%} |")
    return "\n".join(lines)


def report(name, urls, y, bundle, out):
    c = components(urls, bundle)
    out.append(f"\n## {name}\n\n{int((y == 1).sum())} phishing / {int((y == 0).sum())} legitimate")
    out.append(table(f"Flag as phishing when verdict is SUSPICIOUS or DANGEROUS (score >= {T_SUSPICIOUS})",
                     c, y, T_SUSPICIOUS))
    out.append(table(f"Flag as phishing only when verdict is DANGEROUS (score >= {T_DANGER})",
                     c, y, T_DANGER))
    return c


def main():
    bundle = load_ml()
    out = ["# PhishGuard PH v2 - system evaluation"]

    a = pd.read_csv('test_urls.csv')
    hosts = [normalize_host(u) for u in a['url']]
    keep = [i for i, h in enumerate(hosts) if h]
    ya = (a['label'].values[keep] == 0).astype(int)
    report("Test A - held-out dataset domains (bare hostnames)",
           [hosts[i] for i in keep], ya, bundle, out)

    try:
        b = pd.read_csv('ph_test.csv')
    except FileNotFoundError:
        print("ph_test.csv not found - run make_ph_test.py first"); b = None
    if b is not None:
        yb = (b['label'].values == 0).astype(int)
        cb = report("Test B - Philippine stress-test set (full URLs with paths)",
                    list(b['url']), yb, bundle, out)
        # consistency check: vectorised evaluation must equal the real detector
        for i in np.random.RandomState(0).choice(len(b), min(25, len(b)), replace=False):
            real = analyze(b['url'][i], ml_bundle=bundle)['score']
            fast = scores(cb.iloc[[i]], ('ml', 'rules', 'clone'))[0]
            assert abs(real - fast) < 0.11, (b['url'][i], real, fast)
        full = scores(cb, ('ml', 'rules', 'clone'))
        b = b.assign(score=full, flagged=(full >= T_SUSPICIOUS).astype(int))
        out.append("\n**Test B - full system detection by attack type (flagged = suspicious or dangerous)**\n")
        out.append("| Attack type | Count | Flagged |\n|---|---|---|")
        for kind, g in b.groupby('kind'):
            if g['label'].iloc[0] == 0:
                out.append(f"| {kind} | {len(g)} | {int(g['flagged'].sum())} ({g['flagged'].mean():.0%}) |")
            else:
                out.append(f"| {kind} (legit, false alarms) | {len(g)} | {int(g['flagged'].sum())} ({g['flagged'].mean():.0%}) |")
        miss = b[(b.label == 0) & (b.flagged == 0)]
        fa = b[(b.label == 1) & (b.flagged == 1)]
        out.append("\n**Missed phishing (Test B)**: " + (", ".join(f"{u} ({s})" for u, s in zip(miss.url, miss.score)) or "none"))
        out.append("\n**False alarms (Test B)**: " + (", ".join(f"{u} ({s})" for u, s in zip(fa.url, fa.score)) or "none"))

    text = "\n".join(out)
    print(text)
    with open('evaluation_results.md', 'w', encoding='utf-8') as f:
        f.write(text)
    print("\nSaved evaluation_results.md\nDONE!")


if __name__ == '__main__':
    main()