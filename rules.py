"""Layer 2 (v2): rule engine on the FULL URL text. Fully offline."""
import re
from urllib.parse import urlparse

from features import IP_RE, KEYWORDS, RISKY_TLDS, SHORTENERS, TWO_PART_SUFFIXES


def rule_flags(url):
    """Return a list of human-readable warnings (empty = nothing suspicious)."""
    url = (url or '').strip()
    had_scheme = '://' in url
    full = url if had_scheme else 'http://' + url
    try:
        p = urlparse(full)
        host = (p.hostname or '').lower()
        path = p.path or ''
        try:
            port = p.port
        except ValueError:
            port = None
    except ValueError:
        return ["Malformed URL"]

    low = full.lower()
    labels = [l for l in host.split('.') if l]
    suffix_len = 2 if '.'.join(labels[-2:]) in TWO_PART_SUFFIXES else 1
    subdomains = max(0, len(labels) - suffix_len - 1)
    tld = labels[-1] if labels else ''
    flags = []

    if IP_RE.match(host):
        flags.append("Uses an IP address instead of a domain name")
    if len(full) > 75:
        flags.append("URL is very long (over 75 characters)")
    if host in SHORTENERS:
        flags.append("Link shortener hides the real destination")
    if '//' in path:
        flags.append("Double slash inside the path (possible redirect trick)")
    if '-' in host:
        flags.append("Hyphen in the domain name (common in impersonation)")
    if subdomains >= 3:
        flags.append("Too many subdomains")
    if had_scheme and low.startswith('http://'):
        flags.append("Not using HTTPS")
    if port is not None and port not in (80, 443):
        flags.append("Unusual port number")
    if 'https' in host:
        flags.append("The word 'https' appears inside the domain (fake security cue)")
    if 'mailto:' in low:
        flags.append("Sends form data by email")
    found = [k for k in KEYWORDS if k in low]
    if len(found) >= 2:
        flags.append("Suspicious keywords: " + ", ".join(found[:4]))
    if tld in RISKY_TLDS:
        flags.append(f"Domain ends in '.{tld}', often used for throwaway sites")
    if 'xn--' in host:
        flags.append("Punycode domain (look-alike characters)")
    if re.search(r'\.(exe|apk|scr|zip)(\?|$)', path.lower()):
        flags.append("Link points to a downloadable file")
    return flags