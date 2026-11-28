"""PhishGuard PH v2 - train + honestly evaluate the ML layer.

Reads urls.csv (from download_data.py). Splits by registered DOMAIN so the same
site never appears in both train and test. Phishing is the positive class.
"""
import json

import joblib
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (accuracy_score, confusion_matrix, f1_score,
                             precision_score, recall_score)
from sklearn.model_selection import GroupShuffleSplit
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

from host_features import (HOST_FEATURE_NAMES, host_row, normalize_host,
                           registered_domain)

SEED = 42


def metrics(y_true, y_pred):
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred).ravel()
    return {
        'accuracy': accuracy_score(y_true, y_pred),
        'precision_phishing': precision_score(y_true, y_pred),
        'recall_phishing': recall_score(y_true, y_pred),
        'f1_phishing': f1_score(y_true, y_pred),
        'false_positive_rate': fp / (fp + tn),
        'tn': int(tn), 'fp': int(fp), 'fn': int(fn), 'tp': int(tp),
    }


def prepare(df):
    df = df.copy()
    df['host'] = df['url'].map(normalize_host)
    df = df[df['host'].str.len() > 0]
    both = df.groupby('host')['label'].nunique()
    df = df[~df['host'].isin(both[both > 1].index)]       # conflicting hosts
    df = df.drop_duplicates(subset='host')
    df['phish'] = (df['label'] == 0).astype(int)           # 1 = phishing
    df['group'] = df['host'].map(registered_domain)
    return df.reset_index(drop=True)


def split(df, frac, seed):
    gss = GroupShuffleSplit(n_splits=1, test_size=frac, random_state=seed)
    a, b = next(gss.split(df, groups=df['group']))
    return df.iloc[a].reset_index(drop=True), df.iloc[b].reset_index(drop=True)


def to_X(df):
    return pd.DataFrame([host_row(u) for u in df['url']], columns=HOST_FEATURE_NAMES)


def main():
    df = prepare(pd.read_csv('urls.csv'))
    print(f"Unique hosts after cleaning: {len(df)}")
    print(df['phish'].map({1: 'phishing', 0: 'legitimate'}).value_counts(), "\n")

    train_all, test = split(df, 0.20, SEED)
    train, val = split(train_all, 0.20, SEED + 1)
    print(f"train {len(train)} | validation {len(val)} | test {len(test)}")
    Xtr, Xva, Xte = to_X(train), to_X(val), to_X(test)

    candidates = {
        'Logistic Regression': make_pipeline(StandardScaler(), LogisticRegression(max_iter=2000)),
        'Random Forest': RandomForestClassifier(n_estimators=200, min_samples_leaf=3,
                                                n_jobs=-1, random_state=SEED),
        'Gradient Boosting': HistGradientBoostingClassifier(random_state=SEED),
    }

    print("\n===== MODEL SELECTION (validation set) =====")
    scores = {}
    for name, m in candidates.items():
        m.fit(Xtr, train['phish'])
        r = metrics(val['phish'], m.predict(Xva))
        scores[name] = r['f1_phishing']
        print(f"{name:20s} F1(phish)={r['f1_phishing']:.4f} "
              f"recall={r['recall_phishing']:.4f} FPR={r['false_positive_rate']:.4f}")
    best = max(scores, key=scores.get)
    print(f"\nWINNER (by validation F1): {best}")

    final = candidates[best]
    final.fit(pd.concat([Xtr, Xva]), pd.concat([train['phish'], val['phish']]))
    result = metrics(test['phish'], final.predict(Xte))
    print("\n===== FINAL TEST RESULT (touched once, unseen domains) =====")
    for k, v in result.items():
        print(f"  {k}: {v:.4f}" if isinstance(v, float) else f"  {k}: {v}")

    joblib.dump({'model': final, 'features': HOST_FEATURE_NAMES,
                 'positive_class': 'phishing', 'name': best, 'version': 'v2'},
                'phishguard_v2.pkl')
    test[['url', 'label']].to_csv('test_urls.csv', index=False)
    with open('metrics_v2.json', 'w') as f:
        json.dump({'model': best, 'validation_f1': scores, 'test': result,
                   'n_train': len(train) + len(val), 'n_test': len(test)}, f, indent=2)
    print("\nSaved phishguard_v2.pkl, test_urls.csv, metrics_v2.json\nDONE!")


if __name__ == '__main__':
    main()