"""PhishGuard PH v2 - the full triple-layer detector in ONE function.

Score (0-100) = ML points + rule points + clone points
  ML     : 40 x P(phishing)   (domain-name model; skipped for well-known domains)
  Rules  : 8 points per warning, capped at 5     (max 40)
  Clone  : 45 points if any clone flag           (brand impersonation)
Verdict : >= 50 dangerous | >= 25 suspicious | else safe
Well-known domains (trusted_domains.txt, shared-hosting excluded) skip the ML
points only: rules and clone checks still apply to them.
"""
from clones import detect_clones
from host_features import normalize_host
from rules import rule_flags
from trust import is_trusted

ALL_LAYERS = ('ml', 'rules', 'clone')
W_ML, W_RULE, RULE_CAP, W_CLONE = 40, 8, 5, 45
T_DANGER, T_SUSPICIOUS = 50, 25


def verdict_for(score):
    if score >= T_DANGER:
        return 'dangerous'
    return 'suspicious' if score >= T_SUSPICIOUS else 'safe'


def analyze(url, layers=ALL_LAYERS, ml_bundle=None, use_allowlist=True):
    """Run the chosen layers and combine them. Returns a dict."""
    out = {'url': url, 'ml_prob': None, 'trusted': False,
           'rule_flags': [], 'clone_flags': []}
    score = 0.0
    if 'ml' in layers:
        from ml_layer import ml_probability
        out['ml_prob'] = ml_probability(url, ml_bundle)
        if use_allowlist and is_trusted(normalize_host(url)):
            out['trusted'] = True
        else:
            score += W_ML * out['ml_prob']
    if 'rules' in layers:
        out['rule_flags'] = rule_flags(url)
        score += W_RULE * min(len(out['rule_flags']), RULE_CAP)
    if 'clone' in layers:
        out['clone_flags'] = detect_clones(url)
        score += W_CLONE if out['clone_flags'] else 0
    out['score'] = round(min(score, 100), 1)
    out['verdict'] = verdict_for(out['score'])
    return out