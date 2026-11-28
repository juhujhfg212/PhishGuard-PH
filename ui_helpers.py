"""PhishGuard PH v2 - interface helpers (plain Python, no Streamlit)."""
import html
import re
from urllib.parse import urlparse

from features import IP_RE
from host_features import normalize_host, registered_domain
from ui_en import EN
from ui_fil import FIL
from ui_flags import tips, translate_flag  # re-exported for app_v2.py

STRINGS = {'en': EN, 'fil': FIL}


def t(lang, key, **kw):
    s = STRINGS[lang].get(key) or STRINGS['en'][key]
    return s.format(**kw) if kw else s


def md_escape(text):
    """Stop link text from turning into markdown formatting or links."""
    return re.sub(r'([\\`*_{}\[\]()#+\-.!|<>~$])', r'\\\1', text)


def validate(url):
    """Return an error-message key, or None when the link can be checked."""
    url = (url or '').strip()
    if not url:
        return 'err_empty'
    if len(url) > 2048:
        return 'err_long'
    if re.search(r'[\s<>"\'`\\]', url):
        return 'err_chars'
    if '://' in url:
        if not re.match(r'^https?://', url, re.I):
            return 'err_scheme'
    elif re.match(r'^[a-z][a-z0-9+.\-]*:(?!\d)', url, re.I):
        return 'err_scheme'                       # javascript:, data:, mailto: ...
    host = normalize_host(url)
    if not host or not (IP_RE.match(host) or '.' in host):
        return 'err_format'
    return None


def anatomy_html(url):
    """HTML showing the link with its real domain emphasised.
    Returns (html, registered_domain, has_userinfo)."""
    full = url if '://' in url else 'http://' + url
    p = urlparse(full)
    host = (p.hostname or '')
    reg = host if IP_RE.match(host) else registered_domain(host)
    sub = host[:-len(reg)] if (host.endswith(reg) and host != reg) else ''
    scheme = full.split('://', 1)[0] + '://'
    userinfo = (p.netloc.rsplit('@', 1)[0] + '@') if '@' in p.netloc else ''
    try:
        port = f":{p.port}" if p.port else ''
    except ValueError:
        port = ''
    rest = port + p.path + (('?' + p.query) if p.query else '') + (('#' + p.fragment) if p.fragment else '')
    e = html.escape
    dim = 'opacity:.55'
    parts = [f'<span style="{dim}">{e(scheme)}</span>']
    if userinfo:
        parts.append(f'<span style="{dim};text-decoration:line-through">{e(userinfo)}</span>')
    if sub:
        parts.append(f'<span style="{dim}">{e(sub)}</span>')
    parts.append(f'<strong style="text-decoration:underline;text-underline-offset:4px">{e(reg)}</strong>')
    if rest:
        parts.append(f'<span style="{dim}">{e(rest)}</span>')
    box = ('<div style="font-family:monospace;font-size:1.05rem;word-break:break-all;'
           'padding:.6rem .8rem;border:1px solid rgba(128,128,128,.4);border-radius:8px">'
           + ''.join(parts) + '</div>')
    return box, reg, bool(userinfo)