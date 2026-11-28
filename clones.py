"""Layer 3 (v2): clone / homoglyph / typo-squat detection."""
import re
from urllib.parse import urlparse

REAL_DOMAINS = {
    'gcash': 'gcash.com', 'maya': 'maya.ph', 'bdo': 'bdo.com.ph',
    'bpi': 'bpi.com.ph', 'metrobank': 'metrobank.com.ph',
    'shopee': 'shopee.ph', 'lazada': 'lazada.com.ph', 'grab': 'grab.com',
    'globe': 'globe.com.ph', 'smart': 'smart.com.ph', 'paypal': 'paypal.com',
    'facebook': 'facebook.com', 'google': 'google.com',
    'netflix': 'netflix.com', 'philhealth': 'philhealth.gov.ph',
    'sss': 'sss.gov.ph', 'pagibig': 'pagibigfund.gov.ph',
}

# Real domains owned by the brands above (extend this list over time)
SAFE_EXTRA = {
    'googleapis.com', 'googleusercontent.com', 'googlevideo.com',
    'googletagmanager.com', 'google-analytics.com', 'gstatic.com',
    'fbcdn.net', 'facebook.net', 'paypalobjects.com', 'nflxvideo.net',
}

# Short or everyday-word brands: only flag on an exact word match
AMBIGUOUS = {'smart', 'grab', 'globe', 'maya', 'sss', 'bdo', 'bpi'}

MULTI_SUFFIXES = {'com.ph', 'gov.ph', 'org.ph', 'net.ph', 'edu.ph',
                  'co.uk', 'com.au', 'co.jp'}

SWAPS = {'0': 'o', '1': 'l', '3': 'e', '4': 'a',
         '5': 's', '7': 't', '8': 'b', '9': 'g'}


def registered_domain(host):
    parts = host.split('.')
    if len(parts) >= 3 and '.'.join(parts[-2:]) in MULTI_SUFFIXES:
        return '.'.join(parts[-3:])
    return '.'.join(parts[-2:]) if len(parts) >= 2 else host


def is_official(host):
    reg = registered_domain(host)
    official = {registered_domain(d) for d in REAL_DOMAINS.values()}
    return reg in official or reg in SAFE_EXTRA


def edit_distance(a, b):
    """Damerau-Levenshtein (swaps of neighbouring letters count as 1)."""
    d = [[0] * (len(b) + 1) for _ in range(len(a) + 1)]
    for i in range(len(a) + 1):
        d[i][0] = i
    for j in range(len(b) + 1):
        d[0][j] = j
    for i in range(1, len(a) + 1):
        for j in range(1, len(b) + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            d[i][j] = min(d[i - 1][j] + 1, d[i][j - 1] + 1,
                          d[i - 1][j - 1] + cost)
            if (i > 1 and j > 1 and a[i - 1] == b[j - 2]
                    and a[i - 2] == b[j - 1]):
                d[i][j] = min(d[i][j], d[i - 2][j - 2] + 1)
    return d[-1][-1]


def normalize(label):
    for fake, real in SWAPS.items():
        label = label.replace(fake, real)
    return label.replace('rn', 'm').replace('vv', 'w')


def detect_clones(url):
    """Return a list of human-readable clone flags (empty = clean)."""
    flags = []
    try:
        p = urlparse(url if '://' in url else 'http://' + url)
        host = (p.hostname or '').lower()
        user = p.username or ''
    except ValueError:
        return flags
    if not host:
        return flags

    if user:
        flags.append(f"'@' trick: '{user}' before the '@' hides the "
                     f"real host '{host}'")

    if 'xn--' in host or not host.isascii():
        flags.append("Look-alike (punycode/non-ASCII) characters in domain")

    if is_official(host):
        return flags

    main = registered_domain(host).split('.')[0]
    main_norm = normalize(main)
    tokens = set(re.split(r'[.\-_]', host))

    for brand, real in REAL_DOMAINS.items():
        for name in {brand, real.split('.')[0]}:
            if name in tokens:
                flags.append(f"Brand spoofing: '{name}' appears in "
                             f"{host}, but the real site is {real}")
            elif name not in AMBIGUOUS and len(name) >= 5 and name in host:
                flags.append(f"Brand embedded in domain: '{name}' in "
                             f"{host}, real site is {real}")
            elif main_norm != main and (
                    main_norm == name or
                    (name not in AMBIGUOUS and name in main_norm)):
                flags.append(f"Character substitution: '{main}' looks "
                             f"like '{name}' (real site: {real})")
            elif name not in AMBIGUOUS and len(name) >= 5 and main != name:
                limit = 1 if len(name) < 8 else 2
                if 0 < edit_distance(main, name) <= limit:
                    flags.append(f"Typo-squatting: '{main}' is a near "
                                 f"miss of '{name}' (real site: {real})")
            if flags and flags[-1] and not flags[-1].startswith("'@'") \
                    and not flags[-1].startswith("Look-alike"):
                return flags
    return flags