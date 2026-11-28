"""PhishGuard PH v2 - URL-only feature extractor.

Every feature is computed from the URL text alone (no internet, no WHOIS,
no page download), so training and the app use exactly the same function.
"""
import math
import re
from urllib.parse import urlparse

TWO_PART_SUFFIXES = {'com.ph', 'gov.ph', 'org.ph', 'net.ph', 'edu.ph',
                     'co.uk', 'com.au', 'co.jp', 'com.br', 'co.in'}
SHORTENERS = {'bit.ly', 'tinyurl.com', 'goo.gl', 't.co', 'ow.ly', 'is.gd',
              'buff.ly', 'adf.ly', 'tiny.cc', 'cutt.ly', 'rb.gy', 'shorturl.at'}
RISKY_TLDS = {'xyz', 'top', 'icu', 'click', 'link', 'gq', 'tk', 'ml', 'ga',
              'cf', 'work', 'support', 'rest', 'cyou', 'buzz', 'live', 'shop'}
KEYWORDS = ('login', 'signin', 'verify', 'secure', 'update', 'account',
            'password', 'confirm', 'bank', 'wallet', 'otp', 'promo',
            'free', 'claim', 'bonus', 'gift', 'suspend', 'limited')
IP_RE = re.compile(r'^\d{1,3}(\.\d{1,3}){3}$')

FEATURE_NAMES = [
    'url_length', 'host_length', 'path_length', 'query_length',
    'num_dots', 'num_hyphens_host', 'num_subdomains', 'path_depth',
    'digit_ratio_url', 'digit_ratio_host', 'letter_ratio_url',
    'num_special_chars', 'host_entropy', 'longest_host_label',
    'is_https', 'has_ip_host', 'has_at_symbol', 'has_unusual_port',
    'double_slash_in_path', 'is_shortener', 'is_risky_tld',
    'is_punycode', 'num_keywords', 'path_has_script_ext',
]


def _entropy(s):
    if not s:
        return 0.0
    counts = {c: s.count(c) for c in set(s)}
    return -sum((n / len(s)) * math.log2(n / len(s)) for n in counts.values())


def extract_features(url):
    """Return a dict {feature_name: number} for one URL."""
    url = (url or '').strip()
    full = url if '://' in url else 'http://' + url
    try:
        p = urlparse(full)
        host = (p.hostname or '').lower()
        path, query = p.path or '', p.query or ''
        try:
            port = p.port
        except ValueError:
            port = None
    except ValueError:
        host, path, query, port = '', '', '', None

    labels = [l for l in host.split('.') if l]
    suffix_len = 2 if '.'.join(labels[-2:]) in TWO_PART_SUFFIXES else 1
    tld = labels[-1] if labels else ''
    low = full.lower()
    n = max(len(full), 1)

    return {
        'url_length': len(full),
        'host_length': len(host),
        'path_length': len(path),
        'query_length': len(query),
        'num_dots': host.count('.'),
        'num_hyphens_host': host.count('-'),
        'num_subdomains': max(0, len(labels) - suffix_len - 1),
        'path_depth': path.count('/'),
        'digit_ratio_url': sum(c.isdigit() for c in full) / n,
        'digit_ratio_host': sum(c.isdigit() for c in host) / max(len(host), 1),
        'letter_ratio_url': sum(c.isalpha() for c in full) / n,
        'num_special_chars': sum(full.count(c) for c in '?=&%_~#'),
        'host_entropy': _entropy(host),
        'longest_host_label': max((len(l) for l in labels), default=0),
        'is_https': int(low.startswith('https://')),
        'has_ip_host': int(bool(IP_RE.match(host))),
        'has_at_symbol': int('@' in url),
        'has_unusual_port': int(port is not None and port not in (80, 443)),
        'double_slash_in_path': int('//' in path),
        'is_shortener': int(host in SHORTENERS),
        'is_risky_tld': int(tld in RISKY_TLDS),
        'is_punycode': int('xn--' in host),
        'num_keywords': sum(k in low for k in KEYWORDS),
        'path_has_script_ext': int(bool(re.search(
            r'\.(php|exe|zip|apk|scr|html?)(\?|$)', path.lower()))),
    }


def url_to_row(url):
    """Features as a list in the fixed FEATURE_NAMES order."""
    f = extract_features(url)
    return [f[name] for name in FEATURE_NAMES]