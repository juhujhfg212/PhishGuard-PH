"""Trusted-domain allowlist (offline). Loaded from trusted_domains.txt.

A host is trusted only when (1) its registered domain is on the list,
(2) it is not shared hosting or a link shortener, and (3) it is the bare domain
or uses a common service label (accounts., mail., en., ...). Hosting platforms
hand every customer a random subdomain, so (3) keeps them from being trusted.
"""
import functools
import re

from clones import registered_domain
from features import SHORTENERS

# Services where ANYONE can publish a page under someone else's domain.
SHARED_HOSTING = (
    'github.io', 'githubusercontent.com', 'herokuapp.com', 'blogspot.com',
    'web.app', 'firebaseapp.com', 'pages.dev', 'workers.dev', 'netlify.app',
    'vercel.app', 'weebly.com', 'wixsite.com', 'wordpress.com',
    'azurewebsites.net', 'cloudfront.net', 'amazonaws.com', 'appspot.com',
    'glitch.me', 'repl.co', 'ngrok.io', 'duckdns.org', '000webhostapp.com',
    'onrender.com', 'surge.sh', 'myshopify.com', 'notion.site', 'sharepoint.com',
    'sites.google.com', 'docs.google.com', 'drive.google.com', 'forms.gle',
    'script.google.com', 'storage.googleapis.com', 'forms.office.com',
    'onedrive.live.com', '1drv.ms', 'dropbox.com', 'typeform.com', 'airtable.com',
)

# Link shorteners / forwarders: the real destination is hidden, never trust.
OPAQUE_LINKS = set(SHORTENERS) | {'short.gy', 'page.link', 'app.link', 't.ly',
                                  'tiny.one', 'bl.ink', 'soo.gd', 's.id', 'rebrand.ly'}

COMMON_LABELS = {
    'www', 'm', 'mobile', 'mail', 'webmail', 'email', 'accounts', 'account',
    'login', 'signin', 'sso', 'auth', 'id', 'my', 'myaccount', 'secure',
    'online', 'ebank', 'help', 'support', 'care', 'docs', 'developer',
    'developers', 'dev', 'api', 'learn', 'blog', 'news', 'shop', 'store',
    'app', 'apps', 'web', 'portal', 'cdn', 'static', 'media', 'play',
}
LANG_RE = re.compile(r'^[a-z]{2}(-[a-z]{2})?$')


@functools.lru_cache(maxsize=2)
def load_trusted(path='trusted_domains.txt'):
    try:
        with open(path, encoding='utf-8') as f:
            return frozenset(line.strip().lower() for line in f if line.strip())
    except FileNotFoundError:
        return frozenset()


def is_shared_hosting(host):
    return any(host == s or host.endswith('.' + s) for s in SHARED_HOSTING)


def _only_common_labels(host, reg):
    if host == reg:
        return True
    sub = host[:-(len(reg) + 1)]
    return all(l in COMMON_LABELS or LANG_RE.match(l) for l in sub.split('.'))


def is_trusted(host, trusted=None):
    host = (host or '').lower().strip('.')
    if not host or host in OPAQUE_LINKS or is_shared_hosting(host):
        return False
    trusted = load_trusted() if trusted is None else trusted
    reg = registered_domain(host)
    return reg in trusted and _only_common_labels(host, reg)