"""Layer 1 (v2): domain-level ML model. Loads phishguard_v2b.pkl, fully offline."""
import functools

import joblib
import pandas as pd

from host_features import HOST_FEATURE_NAMES, host_row, normalize_host


@functools.lru_cache(maxsize=2)
def load_ml(path='phishguard_v2b.pkl'):
    return joblib.load(path)


def ml_probability(url, bundle=None):
    """Probability (0..1) that the URL's DOMAIN looks like phishing."""
    bundle = bundle or load_ml()
    host = normalize_host(url)
    if not host:
        return 0.0
    X = pd.DataFrame([host_row(url)], columns=HOST_FEATURE_NAMES)
    X['ngram_p'] = bundle['lr'].predict_proba(bundle['vec'].transform([host]))[:, 1]
    return float(bundle['gb'].predict_proba(X[bundle['features']])[:, 1][0])