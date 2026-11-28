"""Measures the effect of the trusted-domain allowlist on Test A and Test B."""
import numpy as np
import pandas as pd

from detector import (RULE_CAP, T_DANGER, T_SUSPICIOUS, W_CLONE, W_ML, W_RULE,
                      analyze)
from evaluate_system import components, stats
from host_features import normalize_host, registered_domain
from ml_layer import load_ml
from trust import is_trusted, load_trusted

HDR = "| System | Accuracy | Precision | Recall | F1 | False-alarm rate |\n|---|---|---|---|---|---|"


def full_scores(c, trusted):
    s = (W_ML * c['ml'].values * (1 - trusted)
         + W_RULE * np.minimum(c['n_rules'].values, RULE_CAP)
         + W_CLONE * c['clone'].values)
    return np.round(np.minimum(s, 100), 1)


def row(name, y, s, t):
    r = stats(y, (s >= t).astype(int))
    return (f"| {name} | {r['accuracy']:.1%} | {r['precision']:.1%} | "
            f"{r['recall']:.1%} | {r['f1']:.3f} | {r['fpr']:.1%} |")


def main():
    trusted_set = load_trusted()
    if not trusted_set:
        print("trusted_domains.txt not found - run make_allowlist.py first"); return
    bundle = load_ml()
    out = ["# PhishGuard PH v2 - effect of the trusted-domain allowlist",
           f"\nAllowlist size: {len(trusted_set)} domains"]

    # ---------- Test A ----------
    a = pd.read_csv('test_urls.csv')
    a['host'] = a['url'].map(normalize_host)
    a = a[a['host'].str.len() > 0].reset_index(drop=True)
    ya = (a['label'].values == 0).astype(int)
    tra = np.array([is_trusted(h, trusted_set) for h in a['host']], dtype=float)
    out.append("\n## Safety check (Test A domains)\n")
    out.append(f"- legitimate hosts in allowlist: {tra[ya == 0].mean():.1%}")
    out.append(f"- phishing hosts in allowlist:   {tra[ya == 1].mean():.2%}   (lower is safer)")
    bad = a[(ya == 1) & (tra == 1)]['host'].map(registered_domain).value_counts().head(12)
    out.append("\nMost common registered domains among TRUSTED phishing hosts:\n")
    out.append(", ".join(f"{d} ({n})" for d, n in bad.items()) or "none")

    ca = components(list(a['host']), bundle)
    out.append(f"\n## Test A - held-out dataset domains (flag at score >= {T_SUSPICIOUS})\n\n{HDR}")
    out.append(row("Full system, no allowlist", ya, full_scores(ca, np.zeros(len(a))), T_SUSPICIOUS))
    out.append(row("Full system + allowlist", ya, full_scores(ca, tra), T_SUSPICIOUS))

    # ---------- Test B ----------
    b = pd.read_csv('ph_test.csv')
    y = (b['label'].values == 0).astype(int)
    c = components(list(b['url']), bundle)
    tr = np.array([is_trusted(normalize_host(u), trusted_set) for u in b['url']], dtype=float)
    s_no, s_yes = full_scores(c, np.zeros(len(b))), full_scores(c, tr)
    for i in np.random.RandomState(0).choice(len(b), min(25, len(b)), replace=False):
        real = analyze(b['url'][i], ml_bundle=bundle, use_allowlist=True)['score']
        assert abs(real - s_yes[i]) < 0.11, (b['url'][i], real, s_yes[i])

    out.append(f"\n## Test B - Philippine stress-test set\n\n"
               f"NOTE: its legitimate URLs are mostly popular sites, so the allowlist helps by design.\n")
    out.append(f"**Flag at score >= {T_SUSPICIOUS}**\n\n{HDR}")
    out.append(row("Full system, no allowlist", y, s_no, T_SUSPICIOUS))
    out.append(row("Full system + allowlist", y, s_yes, T_SUSPICIOUS))
    out.append(f"\n**Flag only when DANGEROUS (score >= {T_DANGER})**\n\n{HDR}")
    out.append(row("Full system, no allowlist", y, s_no, T_DANGER))
    out.append(row("Full system + allowlist", y, s_yes, T_DANGER))

    b = b.assign(score=s_yes, flagged=(s_yes >= T_SUSPICIOUS).astype(int))
    out.append("\n**By attack type (with allowlist)**\n\n| Type | Count | Flagged |\n|---|---|---|")
    for kind, g in b.groupby('kind'):
        tag = kind if g['label'].iloc[0] == 0 else f"{kind} (legit = false alarms)"
        out.append(f"| {tag} | {len(g)} | {int(g['flagged'].sum())} ({g['flagged'].mean():.0%}) |")
    miss = b[(b.label == 0) & (b.flagged == 0)]
    fa = b[(b.label == 1) & (b.flagged == 1)]
    out.append("\n**Missed phishing**: " + (", ".join(f"{u} ({s})" for u, s in zip(miss.url, miss.score)) or "none"))
    out.append("\n**False alarms**: " + (", ".join(f"{u} ({s})" for u, s in zip(fa.url, fa.score)) or "none"))

    text = "\n".join(out)
    print(text)
    with open('evaluation_allowlist.md', 'w', encoding='utf-8') as f:
        f.write(text)
    print("\nSaved evaluation_allowlist.md\nDONE!")


if __name__ == '__main__':
    main()