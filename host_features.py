"""PhishGuard PH v2 - domain-level features for the ML layer.

The dataset's legitimate URLs are all 'https://www.<site>' with no path, so
scheme / www / path would be a shortcut. The ML layer therefore sees ONLY the
bare hostname. Path, https, keywords etc. are judged by the rule layer.
"""
from urllib.parse import urlparse

from features import (IP_RE, KEYWORDS, RISKY_TLDS, SHORTENERS,
                      TWO_PART_SUFFIXES, _entropy)

HOST_FEATURE_NAMES = [
    'host_length', 'num_labels', 'num_subdomains', 'num_hyphens',
    'num_digits', 'digit_ratio', 'labels_with_digits', 'host_entropy',
    'longest_label', 'vowel_ratio', 'main_label_length', 'tld_length',
    'has_ip_host', 'is_shortener', 'is_risky_tld', 'is_punycode',
    'num_keywords_host',
]


def normalize_host(url):
    """'https://www.Example.com/a?b=1' -> 'example.com'."""
    url = (url or '').strip()
    try:
        host = (urlparse(url if '://' in url else 'http://' + url).hostname or '')
    except ValueError:
        host = ''
    host = host.lower()
    return host[4:] if host.startswith('www.') else host


def registered_domain(host):
    parts = host.split('.')
    if len(parts) >= 3 and '.'.join(parts[-2:]) in TWO_PART_SUFFIXES:
        return '.'.join(parts[-3:])
    return '.'.join(parts[-2:]) if len(parts) >= 2 else host


def host_features(url):
    host = normalize_host(url)
    labels = [l for l in host.split('.') if l]
    suffix_len = 2 if '.'.join(labels[-2:]) in TWO_PART_SUFFIXES else 1
    tld = labels[-1] if labels else ''
    main = labels[-suffix_len - 1] if len(labels) > suffix_len else (labels[0] if labels else '')
    n = max(len(host), 1)
    digits = sum(c.isdigit() for c in host)
    return {
        'host_length': len(host),
        'num_labels': len(labels),
        'num_subdomains': max(0, len(labels) - suffix_len - 1),
        'num_hyphens': host.count('-'),
        'num_digits': digits,
        'digit_ratio': digits / n,
        'labels_with_digits': sum(any(c.isdigit() for c in l) for l in labels),
        'host_entropy': _entropy(host),
        'longest_label': max((len(l) for l in labels), default=0),
        'vowel_ratio': sum(c in 'aeiou' for c in host) / n,
        'main_label_length': len(main),
        'tld_length': len(tld),
        'has_ip_host': int(bool(IP_RE.match(host))),
        'is_shortener': int(host in SHORTENERS),
        'is_risky_tld': int(tld in RISKY_TLDS),
        'is_punycode': int('xn--' in host),
        'num_keywords_host': sum(k in host for k in KEYWORDS),
    }


def host_row(url):
    f = host_features(url)
    return [f[name] for name in HOST_FEATURE_NAMES]