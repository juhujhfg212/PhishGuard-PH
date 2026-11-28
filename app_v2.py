# ============================================
# PhishGuard PH v7 - Welcome Dashboard + Analyzer
# CpE Elective 1 Final Project
# ============================================

import re
import time
from urllib.parse import urlparse, unquote
from difflib import SequenceMatcher
import joblib
import pandas as pd
import streamlit as st

st.set_page_config(
    page_title="PhishGuard PH",
    page_icon="🛡️",
    layout="centered",
    initial_sidebar_state="collapsed",
)

# ============================================
# CUSTOM CSS
# ============================================
st.markdown("""
<style>
:root{--bd:rgba(255,255,255,.12)}
html{scroll-behavior:smooth}
.stApp{background:#070b14;color:#f1f5f9}
.stApp::before,.stApp::after{content:"";position:fixed;width:520px;height:520px;border-radius:50%;filter:blur(110px);opacity:.28;z-index:0;pointer-events:none;animation:float 18s ease-in-out infinite alternate}
.stApp::before{background:#0ea5e9;top:-160px;left:-160px}
.stApp::after{background:#8b5cf6;bottom:-180px;right:-160px;animation-delay:-9s}
[data-testid="stHeader"]{background:transparent}
.block-container{position:relative;z-index:1;max-width:900px}
@keyframes float{to{transform:translate(90px,60px) scale(1.15)}}
@keyframes up{from{opacity:0;transform:translateY(18px)}to{opacity:1;transform:none}}
@keyframes grad{50%{background-position:100% 50%}}
@keyframes glow{50%{box-shadow:0 0 42px 4px rgba(220,53,69,.55)}}
@keyframes slide{from{opacity:0;transform:translateX(-18px)}to{opacity:1;transform:none}}
[data-testid="stMarkdownContainer"] p,[data-testid="stMarkdownContainer"] li,[data-testid="stMarkdownContainer"] h1,[data-testid="stMarkdownContainer"] h2,[data-testid="stMarkdownContainer"] h3,[data-testid="stMarkdownContainer"] h4,[data-testid="stSpinner"] *,label{color:#e2e8f0}
[data-testid="stMarkdownContainer"] h3{border-left:4px solid #0ea5e9;padding-left:12px;margin-top:14px;letter-spacing:.2px}
.hero{position:relative;text-align:center;padding:56px 22px;border-radius:26px;margin-bottom:26px;color:#fff;background:linear-gradient(135deg,#1a1a2e,#16213e,#0f3460,#1a1a2e);background-size:300% 300%;animation:up .6s both,grad 12s ease infinite;border:1px solid var(--bd);box-shadow:0 24px 70px rgba(14,165,233,.2),inset 0 1px 0 rgba(255,255,255,.12);overflow:hidden}
.hero::before{content:"";position:absolute;inset:0;background:radial-gradient(circle at 50% 0,rgba(56,189,248,.28),transparent 60%)}
.hero>*{position:relative}
.hero h1{font-size:46px!important;padding:0!important;margin-bottom:12px;letter-spacing:-.5px;color:#fff!important;text-shadow:0 0 28px rgba(56,189,248,.65)}
.hero p{font-size:18px;opacity:.92;color:#fff!important}
.layer-card,.stat-card,.feature-item,div[style*="display:flex; gap:15px"]>div{transition:transform .25s,box-shadow .25s}
.layer-card{position:relative;overflow:hidden;padding:28px 20px;border-radius:18px;text-align:center;color:#fff;box-shadow:0 8px 24px rgba(0,0,0,.3);border:1px solid rgba(255,255,255,.2);animation:up .6s both}
.layer-card::after,div[style*="display:flex; gap:15px"]>div::after{content:"";position:absolute;inset:0;background:linear-gradient(160deg,rgba(255,255,255,.24),transparent 55%);pointer-events:none}
.layer-card:hover{transform:translateY(-8px) scale(1.02);box-shadow:0 18px 40px rgba(0,0,0,.45)}
.layer-card h2,.layer-card h3,.layer-card h4,.layer-card p{color:#fff!important;padding:0!important}
.layer-card h2{font-size:38px;filter:drop-shadow(0 4px 8px rgba(0,0,0,.35))}
.layer-card p{font-size:14px;margin-top:8px;opacity:.95}
.layer1{background:linear-gradient(135deg,#667eea,#764ba2)}
.layer2{background:linear-gradient(135deg,#f093fb,#f5576c)}
.layer3{background:linear-gradient(135deg,#4facfe,#00c6d8)}
.stat-card{padding:22px 14px;border-radius:16px;text-align:center;background:linear-gradient(145deg,rgba(26,26,46,.9),rgba(22,33,62,.9));border:1px solid var(--bd);box-shadow:0 6px 18px rgba(0,0,0,.3);animation:up .6s both}
.stat-card:hover{transform:translateY(-5px);box-shadow:0 12px 30px rgba(14,165,233,.28);border-color:rgba(56,189,248,.5)}
.stat-number{font-size:34px;font-weight:800;background:linear-gradient(90deg,#00f2fe,#a78bfa);-webkit-background-clip:text;background-clip:text;-webkit-text-fill-color:transparent;color:#00f2fe}
.stat-label{font-size:14px;color:#cbd5e1}
.feature-row{display:flex;flex-wrap:wrap;gap:12px;margin:10px 0}
.feature-item{flex:1;min-width:120px;padding:14px 8px;background:linear-gradient(135deg,#0f3460,#16213e);border-radius:12px;text-align:center;color:#fff;font-weight:700;font-size:15px;border:1px solid rgba(79,172,254,.55)}
.feature-item:hover{transform:translateY(-4px);box-shadow:0 8px 22px rgba(79,172,254,.4)}
.verdict-box{padding:34px 22px;border-radius:20px;text-align:center;margin:16px 0;color:#fff;animation:up .5s both}
.verdict-box h2,.verdict-box p{color:#fff!important}
.verdict-box h2{font-size:28px;text-shadow:0 2px 12px rgba(0,0,0,.35)}
.verdict-box p{font-size:17px;opacity:.95}
.safe-box{background:linear-gradient(135deg,#28a745,#1f9d55);border:3px solid #34d399;box-shadow:0 10px 40px rgba(40,167,69,.35)}
.suspicious-box{background:linear-gradient(135deg,#f59e0b,#d97706);border:3px solid #fbbf24;box-shadow:0 10px 40px rgba(217,119,6,.35)}
.danger-box{background:linear-gradient(135deg,#ef4444,#b91c1c);border:3px solid #f87171;box-shadow:0 10px 40px rgba(220,53,69,.4);animation:up .5s both,glow 2.4s ease-in-out .6s infinite}
div[style*="display:flex; gap:15px"]{flex-wrap:wrap}
div[style*="display:flex; gap:15px"]>div{position:relative;overflow:hidden;min-width:150px;border:1px solid rgba(255,255,255,.22);border-radius:16px!important}
div[style*="display:flex; gap:15px"]>div:hover{transform:translateY(-6px);box-shadow:0 16px 34px rgba(0,0,0,.45)!important}
div[style*="display:flex; gap:15px"]>div>*{position:relative;z-index:1}
div[style*="border-left:6px solid"]{border-radius:12px!important;box-shadow:0 3px 10px rgba(0,0,0,.2);animation:slide .45s ease both;transition:transform .2s}
div[style*="border-left:6px solid"]:hover{transform:translateX(6px)}
[data-testid="stMarkdownContainer"] table{width:100%;border-collapse:separate;border-spacing:0;border-radius:14px;overflow:hidden;border:1px solid var(--bd);background:rgba(255,255,255,.03)}
[data-testid="stMarkdownContainer"] th,[data-testid="stMarkdownContainer"] td{padding:12px 14px;border:0;border-bottom:1px solid rgba(255,255,255,.07);color:#e2e8f0}
[data-testid="stMarkdownContainer"] th{background:rgba(14,165,233,.16);font-weight:700}
[data-testid="stMarkdownContainer"] tr:nth-child(even) td{background:rgba(255,255,255,.035)}
[data-testid="stMarkdownContainer"] tr:hover td{background:rgba(56,189,248,.1)}
.stButton>button{border-radius:12px;padding:.7rem 1.2rem;font-weight:700;border:1px solid var(--bd);color:#fff;background:rgba(51,65,85,.8);transition:transform .2s,box-shadow .2s}
.stButton>button p{color:#fff}
.stButton>button[kind="primary"],.stButton>button[data-testid="stBaseButton-primary"]{border:0;background:linear-gradient(120deg,#0ea5e9,#8b5cf6,#0ea5e9);background-size:200% 100%;box-shadow:0 8px 24px rgba(14,165,233,.35);transition:background-position .5s,transform .2s,box-shadow .2s}
.stButton>button[kind="primary"]:hover,.stButton>button[data-testid="stBaseButton-primary"]:hover{background-position:100% 0;box-shadow:0 12px 32px rgba(139,92,246,.5);color:#fff}
.stButton>button:hover{transform:translateY(-2px);color:#fff;border-color:#38bdf8}
.stButton>button:active{transform:scale(.97)}
[data-testid="stTextInput"] [data-baseweb="input"],[data-testid="stTextInput"] [data-baseweb="base-input"]{background:rgba(15,23,42,.75);border-radius:14px}
[data-testid="stTextInput"] [data-baseweb="input"]{border:1px solid var(--bd);transition:border-color .2s,box-shadow .2s}
[data-testid="stTextInput"] [data-baseweb="input"]:focus-within{border-color:#38bdf8;box-shadow:0 0 0 4px rgba(56,189,248,.22),0 0 24px rgba(56,189,248,.25)}
[data-testid="stTextInput"] input{color:#fff;padding:16px 18px;font-size:16px}
[data-testid="stTextInput"] input::placeholder{color:#64748b}
[data-testid="stExpander"]{background:rgba(255,255,255,.05);border:1px solid var(--bd);border-radius:14px}
[data-testid="stExpander"] summary,[data-testid="stExpander"] summary p{color:#e2e8f0;font-weight:700}
[data-testid="stAlert"]{background:rgba(255,255,255,.08);border:1px solid var(--bd);border-radius:14px}
[data-testid="stAlert"] *{color:#f1f5f9!important}
[data-testid="stProgress"] div[role="progressbar"]>div{background:linear-gradient(90deg,#0ea5e9,#8b5cf6,#ec4899);box-shadow:0 0 18px rgba(139,92,246,.7)}
hr{border:0!important;height:1px!important;background:linear-gradient(90deg,transparent,rgba(148,163,184,.45),transparent)!important}
@media(prefers-reduced-motion:reduce){*,::before,::after{animation:none!important;transition:none!important}}
</style>
""", unsafe_allow_html=True)

# ---------- MODEL LOADERS ----------
@st.cache_resource
def load_model():
    return joblib.load("phishguard_model.pkl")

@st.cache_resource
def load_features():
    return joblib.load("feature_list.pkl")

model = load_model()
feature_names = load_features()

REAL_DOMAINS = {
    'gcash': 'gcash.com', 'maya': 'maya.ph', 'bdo': 'bdo.com.ph',
    'bpi': 'bpi.com.ph', 'metrobank': 'metrobank.com.ph',
    'shopee': 'shopee.ph', 'lazada': 'lazada.com.ph', 'grab': 'grab.com',
    'globe': 'globe.com.ph', 'smart': 'smart.com.ph', 'paypal': 'paypal.com',
    'facebook': 'facebook.com', 'google': 'google.com', 'netflix': 'netflix.com',
    'philhealth': 'philhealth.gov.ph', 'sss': 'sss.gov.ph',
    'pagibig': 'pagibigfund.gov.ph',
}

KNOWN_CCTLD = ('.com.ph', '.gov.ph', '.edu.ph', '.net.ph', '.org.ph', '.co.uk', '.com.au')

SENSITIVE_KEYWORDS = [
    # Banking & Service Segments
    'personal', 'business', 'enterprise', 'corporate', 'commercial',
    'merchant', 'partner', 'invest', 'wealth', 'cards', 'loans', 'credit',
    'wallet', 'savings', 'transfer', 'remit', 'sendmoney', 'bills', 'cashin',
    
    # Authentication & Security
    'online', 'banking', 'login', 'signin', 'portal', 'dashboard',
    'account', 'accounts', 'verify', 'verification', 'update', 'recover',
    'security', 'authenticate', 'password', 'credential', 'secure', 'otp',
    'device', 'profile', 'settings', 'confirm'
]

MALWARE_EXTENSIONS = [
    # Android / Mobile Banking Trojans
    '.apk', '.ipa', '.xapk',
    # Windows & Cross-Platform Executables / Scripts
    '.exe', '.bat', '.scr', '.vbs', '.cmd', '.msi', '.ps1', '.jar', '.pif', '.gadget', '.hta', '.cpl', '.msc',
    # Stealth Droppers & Disk Images
    '.iso', '.img', '.vhd', '.rar', '.7z', '.cab', '.dmg', '.deb', '.rpm', '.bin', '.dll', '.sh'
]

# ---------- ALGORITHMS: LEVENSHTEIN & HOMOGLYPH ----------
def levenshtein_distance(s1, s2):
    """Calculates edit distance between two strings."""
    if len(s1) < len(s2):
        return levenshtein_distance(s2, s1)
    if len(s2) == 0:
        return len(s1)
    
    previous_row = range(len(s2) + 1)
    for i, c1 in enumerate(s1):
        current_row = [i + 1]
        for j, c2 in enumerate(s2):
            insertions = previous_row[j + 1] + 1
            deletions = current_row[j] + 1
            substitutions = previous_row[j] + (c1 != c2)
            current_row.append(min(insertions, deletions, substitutions))
        previous_row = current_row
    return previous_row[-1]

def normalize_text(text):
    """Substitutes ASCII leetspeak and international Unicode/Cyrillic homoglyphs."""
    homoglyphs = {
        # Leetspeak & Symbols
        '0': 'o', '1': 'l', '|': 'l', '!': 'i', '3': 'e', '4': 'a',
        '@': 'a', '5': 's', '$': 's', '7': 't', '+': 't', '8': 'b',
        '9': 'g', 'vv': 'w', 'rn': 'm', 'cl': 'd',
        
        # Cyrillic Lookalikes (IDN Homograph vectors)
        '\u0430': 'a', '\u0441': 'c', '\u0435': 'e', '\u043e': 'o',
        '\u0440': 'p', '\u0455': 's', '\u0456': 'i', '\u0458': 'j',
        '\u0445': 'x', '\u0443': 'y', '\u0432': 'b', '\u043d': 'h',
        
        # Greek Lookalikes
        '\u03b1': 'a', '\u03bf': 'o', '\u03bd': 'v', '\u03c1': 'p'
    }
    res = text.lower()
    for fake, real in homoglyphs.items():
        res = res.replace(fake, real)
    return res

def squash_consecutive(text):
    """Reduces consecutive duplicate characters: 'bussin' -> 'busin'."""
    return re.sub(r'(.)\1+', r'\1', text)

# ---------- VALIDATION ----------
def validate_url(url):
    if not url or not url.strip():
        return False, "Please enter a URL to analyze."
    url = url.strip()
    if len(url) < 4:
        return False, "URL is too short."
    if len(url) > 2000:
        return False, "URL is too long (max 2000 characters)."
    if not any(c.isalnum() for c in url):
        return False, "URL contains no valid characters."
    
    clean = url if url.startswith(('http://', 'https://')) else 'http://' + url
    try:
        norm_parsed = clean.replace('\\', '/')
        parsed = urlparse(norm_parsed)
        host = parsed.hostname or ''
        if not host:
            return False, "Could not extract a domain."
        if '.' not in host and not re.match(r'^\d{1,3}(\.\d{1,3}){3}$', host):
            return False, "URL does not contain a valid domain."
    except Exception:
        return False, "URL format is invalid."
        
    return True, ""

# ---------- CLONE, PATH & HOMOGLYPH DETECTOR ----------
def detect_clones(domain, full_url=""):
    clone_flags = []
    domain_lower = domain.lower().strip('.')
    
    # Check if domain belongs to an authentic whitelisted brand
    is_authentic_brand = False
    for brand, real_domain in REAL_DOMAINS.items():
        if (domain_lower == real_domain or domain_lower.endswith('.' + real_domain)) and ("xn--" not in domain_lower):
            is_authentic_brand = True
            break

    # 1. IDN Homograph & Punycode Attack Check
    if "xn--" in domain_lower:
        clone_flags.append("Punycode domain detected ('xn--') — potential IDN homograph impersonation")
        
    try:
        domain_lower.encode('ascii')
    except UnicodeEncodeError:
        clone_flags.append("IDN Homograph exploit: Non-ASCII/Unicode lookalike characters found in domain name")

    # 2. Trojan / Malware Payload Dropper Detection
    normalized_url = full_url.replace('\\', '/')
    parsed = urlparse(normalized_url if normalized_url.startswith(('http://', 'https://')) else 'http://' + normalized_url)
    clean_path = unquote(parsed.path.lower())
    
    for ext in MALWARE_EXTENSIONS:
        if clean_path.endswith(ext) or f"{ext}/" in clean_path or f"{ext}?" in full_url.lower() or f"{ext}#" in full_url.lower():
            clone_flags.append(f"Trojan/Malware Payload detected: Direct download of executable file '{ext}'")
            break

    # 3. Backslash & Illegal RFC Characters Check
    if '\\' in full_url:
        clone_flags.append("Contains unencoded backslash ('\\') — potential path confusion / parser differential anomaly")
        
    illegal_chars = [c for c in ['|', '{', '}', '^', '`', '<', '>', '"', '[', ']', ' '] if c in full_url]
    if illegal_chars:
        clone_flags.append(f"Contains unescaped illegal URI character(s): {' '.join(set(illegal_chars))}")

    # 4. Open Redirect & Param Tampering Check
    redirect_params = ['redirect=', 'url=', 'dest=', 'destination=', 'next=', 'goto=', 'target=', 'return=', 'link=', 'forward=', 'to=http']
    if any(param in full_url.lower() for param in redirect_params):
        clone_flags.append("Potential open-redirect parameter detected (attacker could forward user away from official site)")

    # 5. Embedded Script / XSS Payloads
    decoded_url = unquote(full_url.lower())
    xss_patterns = ['<script', 'javascript:', 'onerror=', 'onload=', '<img', '<svg', 'data:text/html']
    if any(p in decoded_url for p in xss_patterns):
        clone_flags.append("Malicious scripting/XSS payload detected inside URL parameters")

    # 6. Extract path & query tokens for Fuzzy / Leetspeak analysis
    raw_path_query = unquote(parsed.path + ("?" + parsed.query if parsed.query else ""))
    raw_tokens = re.findall(r'[a-zA-Z0-9|!@+$]+', raw_path_query.lower())
    
    for raw_tok in raw_tokens:
        if len(raw_tok) < 3:
            continue
            
        norm_tok = normalize_text(raw_tok)
        squashed_tok = squash_consecutive(norm_tok)
        
        # Check A: Obfuscated Keyword (e.g., pers0na| or p@ssword)
        for kw in SENSITIVE_KEYWORDS:
            if norm_tok == kw and raw_tok != kw:
                clone_flags.append(f"Obfuscated keyword in path: '{raw_tok}' masquerading as '{kw}'")
                break
        
        # Check B: Levenshtein & Fuzzy Similarity Check
        for kw in SENSITIVE_KEYWORDS:
            if norm_tok == kw:
                continue  # Exact match on sensitive keyword is authentic (e.g., /personal)
            
            dist = levenshtein_distance(norm_tok, kw)
            squashed_dist = levenshtein_distance(squashed_tok, squash_consecutive(kw))
            sim_ratio = SequenceMatcher(None, norm_tok, kw).ratio()
            
            is_typo = False
            if len(kw) >= 7 and (dist <= 2 or squashed_dist <= 1) and abs(len(norm_tok) - len(kw)) <= 2:
                is_typo = True
            elif 4 <= len(kw) <= 6 and dist <= 1 and abs(len(norm_tok) - len(kw)) <= 1:
                is_typo = True
            elif len(kw) >= 5 and 0.75 <= sim_ratio < 1.0 and abs(len(norm_tok) - len(kw)) <= 2:
                is_typo = True
                
            if is_typo:
                clone_flags.append(f"Path typo anomaly: '{raw_tok}' closely mimics sensitive keyword '{kw}'")
                break

    # 7. Handle @ userinfo split attacks
    if '@' in full_url:
        try:
            username = (parsed.username or '').lower()
            hostname = (parsed.hostname or '').lower()
            combined = username + hostname
            for brand, real_domain in REAL_DOMAINS.items():
                real_base = real_domain.split('.')[0]
                if real_base in combined:
                    clone_flags.append(f"@ split attack: '{username}@{hostname}' mimics '{brand}'")
                    break
        except Exception:
            pass

    # =========================================================================
    # DOMAIN-LEVEL CHECKS (Only executed if the domain is UNVERIFIED / UNTRUSTED)
    # =========================================================================
    if not is_authentic_brand:
        # 8. Domain-level visual spoofing (Homoglyphs)
        normalized_domain = normalize_text(domain_lower)
        if normalized_domain != domain_lower:
            for brand, real_domain in REAL_DOMAINS.items():
                real_base = real_domain.split('.')[0]
                if real_base in normalized_domain and real_base not in domain_lower:
                    clone_flags.append(f"Character substitution: '{domain_lower}' mimics '{real_base}'")
                    break

        # 9. Domain similarity / Typosquatting (Length-Scaled)
        domain_clean = domain_lower
        for ext in KNOWN_CCTLD + ('.com', '.org', '.net', '.ph', '.gov'):
            if domain_clean.endswith(ext):
                domain_clean = domain_clean[:-len(ext)]
                break
        parts = domain_clean.split('.')
        
        for brand, real_domain in REAL_DOMAINS.items():
            real_base = real_domain.split('.')[0]
            brand_len = len(real_base)
            
            for part in parts:
                if not part or part == real_base:
                    continue
                
                similarity = SequenceMatcher(None, part, real_base).ratio()
                dist = levenshtein_distance(part, real_base)
                
                is_domain_typo = False
                # 3-letter acronyms (bdo, bpi, sss): Edit distance must be <= 1 with high similarity
                if brand_len <= 3 and len(part) <= 3:
                    if dist <= 1 and similarity >= 0.80:
                        is_domain_typo = True
                elif 4 <= brand_len <= 6:
                    if dist <= 1 or (similarity >= 0.80 and dist <= 2):
                        is_domain_typo = True
                else:
                    if (dist <= 2 or similarity >= 0.75) and abs(len(part) - brand_len) <= 2:
                        is_domain_typo = True

                if is_domain_typo:
                    clone_flags.append(f"Typo-squatting: '{part}' is {similarity:.0%} similar to '{real_base}'")

        # 10. Subdomain / Brand Spoofing
        for brand, real_domain in REAL_DOMAINS.items():
            if brand in domain_lower and not domain_lower.endswith(real_domain):
                main = '.'.join(domain_lower.split('.')[-2:])
                clone_flags.append(f"Brand spoofing: '{brand}' found but domain is {main}, not {real_domain}")

    return list(set(clone_flags))

# ---------- FEATURE EXTRACTION ----------
def extract_features(url):
    clean_url = url.replace('\\', '/')
    if not clean_url.startswith(('http://', 'https://')):
        clean_url = 'http://' + clean_url
    try:
        parsed = urlparse(clean_url)
        domain = parsed.hostname or ''
        netloc = parsed.netloc or ''
    except Exception:
        return None, []
        
    features, red_flags = {}, []
    
    # IP Address Check
    if re.match(r'^\d{1,3}(\.\d{1,3}){3}$', domain):
        features['having_ip_address'] = -1
        red_flags.append("Uses IP address instead of domain")
    else:
        features['having_ip_address'] = 1
        
    # Length Checks
    if len(url) < 54:
        features['url_length'] = 1
    elif len(url) <= 75:
        features['url_length'] = 0
        red_flags.append("URL is moderately long")
    else:
        features['url_length'] = -1
        red_flags.append("URL is suspiciously long (>75 chars)")
        
    # Shorteners
    shorteners = ['bit.ly','tinyurl','goo.gl','t.co','ow.ly','is.gd','buff.ly','adf.ly','tiny.cc']
    if any(s in url.lower() for s in shorteners):
        features['shortining_service'] = -1
        red_flags.append("Uses URL shortener (hides destination)")
    else:
        features['shortining_service'] = 1
        
    # Obfuscation Symbols
    if '@' in url:
        features['having_at_symbol'] = -1
        red_flags.append("Contains '@' symbol (hiding trick)")
    else:
        features['having_at_symbol'] = 1
        
    if '//' in url[7:]:
        features['double_slash_redirecting'] = -1
        red_flags.append("Double-slash redirect detected")
    else:
        features['double_slash_redirecting'] = 1
        
    if '-' in netloc:
        features['prefix_suffix'] = -1
        red_flags.append("Hyphens in domain (impersonation)")
    else:
        features['prefix_suffix'] = 1
        
    # ccTLD-Aware Subdomain Check
    safe_domain = domain.lower()
    if safe_domain.startswith('www.'):
        safe_domain = safe_domain[4:]
    dot_domain = safe_domain
    for cctld in KNOWN_CCTLD:
        if dot_domain.endswith(cctld):
            dot_domain = dot_domain[:-len(cctld)]
            break
            
    dots = dot_domain.count('.')
    if dots == 0:
        features['having_sub_domain'] = 1
    elif dots == 1:
        features['having_sub_domain'] = 0
        red_flags.append("Multiple subdomains")
    else:
        features['having_sub_domain'] = -1
        red_flags.append("Too many subdomains")
        
    # Protocol & Port
    features['sslfinal_state'] = 1 if url.startswith('https') else -1
    if not url.startswith('https'):
        red_flags.append("No HTTPS encryption")
        
    try:
        port = parsed.port
        if port and port not in [80, 443]:
            features['port'] = -1
            red_flags.append("Unusual port number")
        else:
            features['port'] = 1
    except Exception:
        features['port'] = 1
        
    if 'https' in domain:
        features['https_token'] = -1
        red_flags.append("Fake 'https' in domain name")
    else:
        features['https_token'] = 1
        
    if 'mailto:' in url.lower():
        features['submitting_to_email'] = -1
        red_flags.append("Submits data via email")
    else:
        features['submitting_to_email'] = 1
        
    features['abnormal_url'] = 1
    features['redirect'] = -1 if url.count('//') > 1 else 1
    features['on_mouseover'] = -1 if 'onmouseover' in url.lower() else 1
    
    ph_brands = list(REAL_DOMAINS.keys())
    found_brands = [b for b in ph_brands if b in url.lower()]
    if found_brands:
        brand = found_brands[0]
        real = REAL_DOMAINS.get(brand, '')
        if real and not domain.endswith(real):
            red_flags.append(f"'{brand}' mentioned but domain != {real}")
            
    row = [features.get(name, 1) for name in feature_names]
    return pd.DataFrame([row], columns=feature_names), red_flags

# ============================================
# SESSION STATE (page navigation)
# ============================================
if 'page' not in st.session_state:
    st.session_state.page = 'welcome'
if 'loading' not in st.session_state:
    st.session_state.loading = False

# ============================================
# PAGE 1: WELCOME DASHBOARD
# ============================================
if st.session_state.page == 'welcome':

    # --- HERO SECTION ---
    st.markdown("""
    <div class="hero">
        <h1>🛡️ PhishGuard PH</h1>
        <p>Triple-Layer Offline Phishing Detector for Filipinos</p>
        <p style="font-size: 14px; opacity: 0.7;">
        AI-Powered | No Internet Required | 100% Private</p>
    </div>
    """, unsafe_allow_html=True)

    # --- STATS ---
    st.markdown("### 📊 By the Numbers")
    s1, s2, s3, s4 = st.columns(4)
    with s1:
        st.markdown("""
        <div class="stat-card">
            <div class="stat-number">11,055</div>
            <div class="stat-label">URLs Trained</div>
        </div>
        """, unsafe_allow_html=True)
    with s2:
        st.markdown("""
        <div class="stat-card">
            <div class="stat-number">91.04%</div>
            <div class="stat-label">AI Accuracy</div>
        </div>
        """, unsafe_allow_html=True)
    with s3:
        st.markdown("""
        <div class="stat-card">
            <div class="stat-number">14</div>
            <div class="stat-label">Features Analyzed</div>
        </div>
        """, unsafe_allow_html=True)
    with s4:
        st.markdown("""
        <div class="stat-card">
            <div class="stat-number">17</div>
            <div class="stat-label">Brands Protected</div>
        </div>
        """, unsafe_allow_html=True)

    st.markdown("")

    # --- HOW IT WORKS ---
    st.markdown("### 🔍 How It Works")
    st.markdown(
        "PhishGuard uses **3 layers of defense** to catch "
        "phishing attacks that other tools miss:")

    c1, c2, c3 = st.columns(3)
    with c1:
        st.markdown("""
        <div class="layer-card layer1">
            <h2>🤖</h2>
            <h3>Layer 1</h3>
            <h4>AI Model</h4>
            <p>Random Forest classifier trained on 11,055 real
            phishing URLs. Analyzes 14 URL characteristics.</p>
        </div>
        """, unsafe_allow_html=True)
    with c2:
        st.markdown("""
        <div class="layer-card layer2">
            <h2>📏</h2>
            <h3>Layer 2</h3>
            <h4>Rule Engine</h4>
            <p>Checks for known phishing patterns: shorteners,
            suspicious keywords, missing HTTPS, and more.</p>
        </div>
        """, unsafe_allow_html=True)
    with c3:
        st.markdown("""
        <div class="layer-card layer3">
            <h2>🕵️</h2>
            <h3>Layer 3</h3>
            <h4>Clone Detector</h4>
            <p>Catches visual clone attacks like gc4sh.com,
            payp@l.com, and rnaya.ph that fool human eyes.</p>
        </div>
        """, unsafe_allow_html=True)

    st.markdown("")

    # --- PROTECTED BRANDS ---
    st.markdown("### 🏢 Protected Filipino Brands")
    st.markdown("""
    <div class="feature-row">
        <div class="feature-item">💚 GCash</div>
        <div class="feature-item">💙 Maya</div>
        <div class="feature-item">🏦 BDO</div>
        <div class="feature-item">🏦 BPI</div>
        <div class="feature-item">🏦 Metrobank</div>
    </div>
    <div class="feature-row">
        <div class="feature-item">🛒 Shopee</div>
        <div class="feature-item">🛒 Lazada</div>
        <div class="feature-item">🚗 Grab</div>
        <div class="feature-item">📱 Globe</div>
        <div class="feature-item">📱 Smart</div>
    </div>
    <div class="feature-row">
        <div class="feature-item">🏥 PhilHealth</div>
        <div class="feature-item">🏛️ SSS</div>
        <div class="feature-item">🏠 Pag-IBIG</div>
        <div class="feature-item">💳 PayPal</div>
        <div class="feature-item">🌐 + more</div>
    </div>
    """, unsafe_allow_html=True)

    st.markdown("")

    # --- WHY OFFLINE ---
    st.markdown("### 🔒 Why Offline?")
    st.markdown("""
    | Feature | PhishGuard PH | Online Tools |
    |---------|--------------|-------------|
    | Internet Required | ❌ No | ✅ Yes |
    | Your Data Stays Private | ✅ Yes | ❌ No |
    | Works During Outages | ✅ Yes | ❌ No |
    | No API Keys Needed | ✅ Yes | ❌ No |
    | Free Forever | ✅ Yes | ❌ Paid tiers |
    """)

    st.markdown("")

    # --- START BUTTON ---
    st.markdown("---")
    _, mid, _ = st.columns([1, 2, 1])
    with mid:
        start_clicked = st.button(
            "🚀  Start Scanning URLs",
            type="primary",
            use_container_width=True
        )
    if start_clicked:
        st.session_state.loading = True
        st.rerun()

    # --- LOADING ANIMATION ---
    if st.session_state.get('loading', False):

        # Clear the page
        st.markdown("""
        <div style="text-align:center; padding:80px 20px;">
            <h1>🛡️</h1>
        </div>
        """, unsafe_allow_html=True)

        # Step 1
        with st.spinner("🔄 Loading AI Model..."):
            time.sleep(1.2)

        # Step 2
        with st.spinner("🔄 Loading Rule Engine..."):
            time.sleep(0.8)

        # Step 3
        with st.spinner("🔄 Loading Clone Detector..."):
            time.sleep(0.8)

        # Step 4
        with st.spinner("🔄 Loading Brand Database (17 brands)..."):
            time.sleep(0.6)

        # Step 5
        with st.spinner("🔄 Preparing Offline Environment..."):
            time.sleep(0.6)

        # Progress bar
        progress = st.progress(0, text="Initializing PhishGuard PH...")
        for i in range(101):
            time.sleep(0.02)
            progress.progress(i, text=f"Initializing PhishGuard PH... {i}%")

        time.sleep(0.5)

        # Done!
        st.session_state.loading = False
        st.session_state.page = 'analyzer'
        st.rerun()

    st.markdown("")
    st.markdown(
        "<div style='text-align:center; color:#999; "
        "font-size:12px;'>"
        "PhishGuard PH v7 | CpE Elective 1 Final Project | "
        "100% Offline</div>",
        unsafe_allow_html=True
    )

# ============================================
# PAGE 2: URL ANALYZER
# ============================================
elif st.session_state.page == 'analyzer':

    # --- Back Button ---
    if st.button("⬅️ Back to Dashboard"):
        st.session_state.page = 'welcome'
        st.rerun()

    st.markdown("""
    <div style="text-align:center; padding: 15px 0;">
        <h1>🛡️ PhishGuard PH</h1>
        <p style="color:#666;">Triple-Layer URL Analyzer</p>
    </div>
    """, unsafe_allow_html=True)
    st.divider()

    # --- Input ---
    st.markdown("#### 🔗 Enter URL to Analyze")
    url_input = st.text_input(
        label="URL",
        placeholder="e.g. http://gc4sh.com/login",
        label_visibility="collapsed",
        key="url_input"
    )

    col_btn, col_clear, _ = st.columns([1.3, 1, 2.2])
    with col_btn:
        analyze_clicked = st.button(
            "🔍  Analyze URL",
            type="primary",
            use_container_width=True
        )
    with col_clear:
        if st.button("🗑️ Clear", use_container_width=True):
            st.rerun()

    # --- Analysis ---
    if analyze_clicked:
        is_valid, error_msg = validate_url(url_input)

        if not is_valid:
            st.markdown("---")
            st.error(f"⚠️ **Invalid Input:** {error_msg}")
            st.info(
                "💡 **Tip:** Enter a full URL like "
                "`http://example.com`"
            )
        else:
            clean_url = url_input.strip()
            norm_for_domain = clean_url.replace('\\', '/')

            try:
                p = urlparse(
                    norm_for_domain if norm_for_domain.startswith(
                        ('http://', 'https://'))
                    else 'http://' + norm_for_domain)
                current_domain = (p.hostname or '').lower()
                if current_domain.startswith('www.'):
                    current_domain = current_domain[4:]
            except Exception:
                current_domain = ''

            # Domain is trusted ONLY if it matches ASCII bytes and isn't punycode
            is_trusted = ((current_domain in REAL_DOMAINS.values())
                          and ("xn--" not in current_domain))

            with st.spinner("Running triple-layer analysis..."):
                features_df, rule_flags = extract_features(clean_url)

                if features_df is None:
                    st.error("❌ Could not parse the URL.")
                else:
                    # Layer 3: Clone / Payload
                    clone_flags = detect_clones(current_domain, clean_url)
                    clone_says = len(clone_flags) > 0

                    # Critical Trojan / Malware payload
                    trojan_detected = any(
                        "Trojan/Malware Payload" in f for f in clone_flags)

                    # Clear sub-domain false alarms on authentic roots
                    if is_trusted and not trojan_detected:
                        rule_flags = [f for f in rule_flags
                                      if "Multiple subdomains" not in f]

                    # Layer 1: ML
                    ml_pred = model.predict(features_df)[0]
                    ml_prob = model.predict_proba(features_df)[0]
                    ml_phish = ml_prob[0] * 100
                    ml_says = (ml_pred == 0) and not (
                        is_trusted and not clone_says)

                    # Layer 2: Rules
                    rule_count = len(rule_flags)
                    rule_says = rule_count >= 3
                    clone_count = len(clone_flags)

                    all_flags = rule_flags + clone_flags

                    # Dynamic 3-state verdict
                    if (trojan_detected or ml_says or rule_says
                            or (clone_says and not is_trusted)):
                        verdict_state = "danger"
                    elif clone_says or rule_count >= 1:
                        verdict_state = "suspicious"
                    else:
                        verdict_state = "safe"

                    st.markdown("---")

                    # Verdict
                    if verdict_state == "danger":
                        if trojan_detected:
                            st.markdown("""
                            <div class="verdict-box danger-box">
                                <h2>🚨 DANGER: MALICIOUS FILE / TROJAN DETECTED!</h2>
                                <p>This link initiates a dangerous executable
                                file download. DO NOT open or install!</p>
                            </div>
                            """, unsafe_allow_html=True)
                        else:
                            st.markdown("""
                            <div class="verdict-box danger-box">
                                <h2>🚨 DANGER: LIKELY PHISHING!</h2>
                                <p>DO NOT click this link or enter
                                any personal information!</p>
                            </div>
                            """, unsafe_allow_html=True)
                    elif verdict_state == "suspicious":
                        st.markdown("""
                        <div class="verdict-box suspicious-box">
                            <h2>⚠️ SUSPICIOUS LINK / ANOMALY DETECTED</h2>
                            <p>Illegal characters, open redirects, or path
                            irregularities detected. Proceed with caution.</p>
                        </div>
                        """, unsafe_allow_html=True)
                    else:
                        st.markdown("""
                        <div class="verdict-box safe-box">
                            <h2>✅ URL APPEARS SAFE</h2>
                            <p>No major threats detected.
                            Stay vigilant!</p>
                        </div>
                        """, unsafe_allow_html=True)

                    st.markdown("")

                    # Three Cards
                    st.markdown("#### 📊 Analysis Breakdown")

                    ai_bg = ("#dc3545" if (ml_says or trojan_detected)
                             else "#198754")
                    ai_text = ("DANGER" if trojan_detected else
                               "PHISHING" if ml_says else "SAFE")
                    ai_val = ("100.0%" if trojan_detected
                              else f"{ml_phish:.1f}%")

                    rule_bg = ("#dc3545" if (rule_says or trojan_detected) else
                               "#fd7e14" if rule_count >= 1
                               else "#198754")
                    rule_text = ("DANGER" if (rule_says or trojan_detected) else
                                 "WARNING" if rule_count >= 1
                                 else "NORMAL")
                    rule_val = f"{rule_count} flags"

                    clone_red = clone_says and (
                        not is_trusted or trojan_detected)
                    clone_bg = ("#dc3545" if clone_red else
                                "#fd7e14" if clone_says
                                else "#198754")
                    clone_text = ("CLONE FOUND!" if clone_red else
                                  "ANOMALY" if clone_says
                                  else "CLEAN")
                    clone_val = f"{clone_count} clones"

                    st.markdown(f"""
                    <div style="display:flex; gap:15px;
                         margin:15px 0;">
                        <div style="flex:1; background:{ai_bg};
                             color:white; padding:20px;
                             border-radius:12px; text-align:center;
                             box-shadow:0 4px 8px
                             rgba(0,0,0,0.2);">
                            <div style="font-size:14px;
                                 opacity:0.9;">🤖 AI Model</div>
                            <div style="font-size:32px;
                                 font-weight:bold;
                                 margin:8px 0;">{ai_val}</div>
                            <div style="font-size:16px;
                                 font-weight:bold;
                                 background:rgba(255,255,255,0.25);
                                 padding:4px 12px;
                                 border-radius:20px;
                                 display:inline-block;">
                                 {ai_text}</div>
                        </div>
                        <div style="flex:1; background:{rule_bg};
                             color:white; padding:20px;
                             border-radius:12px; text-align:center;
                             box-shadow:0 4px 8px
                             rgba(0,0,0,0.2);">
                            <div style="font-size:14px;
                                 opacity:0.9;">📏 Rule Engine</div>
                            <div style="font-size:32px;
                                 font-weight:bold;
                                 margin:8px 0;">{rule_val}</div>
                            <div style="font-size:16px;
                                 font-weight:bold;
                                 background:rgba(255,255,255,0.25);
                                 padding:4px 12px;
                                 border-radius:20px;
                                 display:inline-block;">
                                 {rule_text}</div>
                        </div>
                        <div style="flex:1; background:{clone_bg};
                             color:white; padding:20px;
                             border-radius:12px; text-align:center;
                             box-shadow:0 4px 8px
                             rgba(0,0,0,0.2);">
                            <div style="font-size:14px;
                                 opacity:0.9;">🕵️ Clone</div>
                            <div style="font-size:32px;
                                 font-weight:bold;
                                 margin:8px 0;">{clone_val}</div>
                            <div style="font-size:16px;
                                 font-weight:bold;
                                 background:rgba(255,255,255,0.25);
                                 padding:4px 12px;
                                 border-radius:20px;
                                 display:inline-block;">
                                 {clone_text}</div>
                        </div>
                    </div>
                    """, unsafe_allow_html=True)

                    # Flags
                    st.markdown(
                        f"#### 🚩 Detected Issues "
                        f"({len(all_flags)})")

                    if not all_flags:
                        st.markdown("""
                        <div style="padding:15px 20px;
                             background:#198754; color:white;
                             border-radius:8px; font-size:16px;
                             font-weight:bold; margin:8px 0;">
                            ✅ No suspicious characteristics!
                        </div>
                        """, unsafe_allow_html=True)
                    else:
                        for flag in all_flags:
                            if flag in clone_flags:
                                st.markdown(f"""
                                <div style="padding:12px 16px;
                                     background:#f8d7da;
                                     color:#842029;
                                     border-left:6px solid #dc3545;
                                     border-radius:6px;
                                     font-size:15px;
                                     margin:6px 0;
                                     font-weight:500;">
                                    🕵️ <b>CLONE:</b> {flag}
                                </div>
                                """, unsafe_allow_html=True)
                            else:
                                st.markdown(f"""
                                <div style="padding:12px 16px;
                                     background:#fff3cd;
                                     color:#664d03;
                                     border-left:6px solid #ff9800;
                                     border-radius:6px;
                                     font-size:15px;
                                     margin:6px 0;
                                     font-weight:500;">
                                    ⚠️ {flag}
                                </div>
                                """, unsafe_allow_html=True)

                    # Safety Tips
                    if verdict_state != "safe":
                        st.markdown("")
                        st.markdown(
                            "#### 🛡️ What You Should Do")
                        st.markdown("""
                        | ❌ DO NOT | ✅ DO |
                        |-----------|-------|
                        | Click the link | Report as spam |
                        | Enter password | Delete the message |
                        | Share OTP code | Contact real company |
                        | Download files | Warn friends & family |
                        """)

                    # Technical
                    st.markdown("")
                    with st.expander("🔧 Technical Details"):
                        tc1, tc2 = st.columns(2)
                        with tc1:
                            st.write("**Detection:** Triple-Layer")
                            st.write("**ML Model:** Random Forest")
                            st.write("**Accuracy:** 91.04%")
                            st.write("**Training:** 11,055 URLs")
                        with tc2:
                            st.write("**Features:** 14 URL-based")
                            st.write("**Clone DB:** 17 brands")
                            triggered = []
                            if ml_says:
                                triggered.append("AI")
                            if rule_says:
                                triggered.append("Rules")
                            if clone_says:
                                triggered.append("Clone")
                            st.write(
                                f"**Triggered:** "
                                f"{', '.join(triggered)}")
                            st.write(
                                f"**Phish Prob:** {ml_phish:.1f}%")

    st.markdown("---")
    st.markdown(
        "<div style='text-align:center; color:#999; "
        "font-size:12px;'>"
        "PhishGuard PH v7 | CpE Elective 1 | "
        "100% Offline</div>",
        unsafe_allow_html=True
    )