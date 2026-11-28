"""PhishGuard PH v2 - ML layer upgrade: hostname char n-grams + gradient boosting.

Uses the SAME domain-grouped splits as train_v2.py, so numbers are comparable.
Threshold is chosen on the validation set; the test set is touched once.
"""
import json

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import GroupKFold, cross_val_predict

from train_v2 import SEED, metrics, prepare, split, to_X


def new_vec():
    return TfidfVectorizer(analyzer='char', ngram_range=(2, 4), min_df=5,
                           max_features=200000, sublinear_tf=True, dtype=np.float32)


def new_lr():
    return LogisticRegression(max_iter=300, C=1.0)


def fit_stack(train):
    vec = new_vec()
    H = vec.fit_transform(train['host'])
    # out-of-fold n-gram probabilities, grouped by domain, so the booster
    # never sees a probability the n-gram model produced on its own training data
    oof = cross_val_predict(new_lr(), H, train['phish'], groups=train['group'],
                            cv=GroupKFold(5), method='predict_proba')[:, 1]
    lr = new_lr().fit(H, train['phish'])
    X = to_X(train)
    X['ngram_p'] = oof
    gb = HistGradientBoostingClassifier(random_state=SEED).fit(X, train['phish'])
    return {'vec': vec, 'lr': lr, 'gb': gb, 'features': list(X.columns)}


def stack_proba(stack, df):
    X = to_X(df)
    X['ngram_p'] = stack['lr'].predict_proba(stack['vec'].transform(df['host']))[:, 1]
    return stack['gb'].predict_proba(X)[:, 1]


def main():
    df = prepare(pd.read_csv('urls.csv'))
    train_all, test = split(df, 0.20, SEED)
    train, val = split(train_all, 0.20, SEED + 1)
    print(f"train {len(train)} | validation {len(val)} | test {len(test)}")

    print("Training n-gram + booster stack (a few minutes)...")
    stack = fit_stack(train)
    pv = stack_proba(stack, val)

    print("\n===== THRESHOLD SWEEP (validation) =====")
    best_t, best_f1 = 0.5, -1
    for t in np.arange(0.20, 0.81, 0.05):
        r = metrics(val['phish'], (pv >= t).astype(int))
        print(f"t={t:.2f}  recall={r['recall_phishing']:.3f}  "
              f"precision={r['precision_phishing']:.3f}  "
              f"FPR={r['false_positive_rate']:.3f}  F1={r['f1_phishing']:.3f}")
        if r['false_positive_rate'] <= 0.05 and r['f1_phishing'] > best_f1:
            best_t, best_f1 = float(t), r['f1_phishing']
    print(f"\nChosen threshold (best F1 with FPR <= 5%): {best_t:.2f}")

    pt = stack_proba(stack, test)
    result = metrics(test['phish'], (pt >= best_t).astype(int))
    print("\n===== FINAL TEST RESULT (touched once, unseen domains) =====")
    for k, v in result.items():
        print(f"  {k}: {v:.4f}" if isinstance(v, float) else f"  {k}: {v}")

    joblib.dump({**stack, 'threshold': best_t, 'positive_class': 'phishing',
                 'version': 'v2b'}, 'phishguard_v2b.pkl')
    with open('metrics_v2b.json', 'w') as f:
        json.dump({'threshold': best_t, 'test': result}, f, indent=2)
    print("\nSaved phishguard_v2b.pkl, metrics_v2b.json\nDONE!")


if __name__ == '__main__':
    main()