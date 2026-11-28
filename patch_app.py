"""PhishGuard PH v2 - patches app.py in place (backup: app_before_patch.py)."""
import os, re, shutil, sys

SRC = "app.py"
if not os.path.exists("app_before_patch.py"):
    shutil.copy(SRC, "app_before_patch.py")
with open(SRC, encoding="utf-8") as f:
    text = f.read()

ok = True
def step(name, new_text, expected=True):
    global text, ok
    if expected:
        text = new_text
        print("[OK]     ", name)
    else:
        ok = False
        print("[MISSING]", name)

def sub(name, pattern, repl):
    new, n = re.subn(pattern, lambda m: repl(m) if callable(repl) else repl,
                     text, count=1, flags=re.S)
    step(name, new, n == 1)

# 1. imports
sub("imports", r"\nimport re\n", "\nimport re\nimport html\nfrom clones import detect_clones\n")

# 2. CSS stray brace
sub("CSS stray brace", r"(\.stat-label\s*\{[^}]*\})\s*\}", lambda m: m.group(1))

# 3. remove old clone detector function
a = text.find("# CLONE DETECTOR")
b = text.find("# FEATURE EXTRACTION")
if a != -1 and b != -1 and a < b:
    a = text.rfind("# =====", 0, a)
    b = text.rfind("# =====", 0, b)
    step("remove old detect_clones", text[:a] + text[b:], True)
else:
    step("remove old detect_clones", text, False)

# 4. scheme-less input must not be flagged as 'No HTTPS'
sub("had_scheme",
    r"if not url\.startswith\('http://'\) and not url\.startswith\('https://'\):\s*url = 'http://' \+ url",
    "had_scheme = url.startswith(('http://', 'https://'))\n    if not had_scheme:\n        url = 'http://' + url")
sub("ssl check", r"if url\.startswith\('https'\):",
    "if url.startswith('https') or not had_scheme:")

# 5. shortener: compare hostname, not substring of whole URL
sub("shortener",
    r"is_shortener = any\(s in url\.lower\(\) for s in shorteners\)",
    "is_shortener = any(domain == s or domain.endswith('.' + s) for s in\n"
    "                       ('bit.ly', 'tinyurl.com', 'goo.gl', 't.co', 'ow.ly',\n"
    "                        'is.gd', 'buff.ly', 'adf.ly', 'tiny.cc'))")

# 6. brand rule: look at domain words, and fix the endswith bypass
sub("brand words",
    r"found_brands = \[b for b in ph_brands if b in url\.lower\(\)\]",
    "dom_tokens = set(re.split(r'[.\\-_]', domain))\n"
    "    found_brands = [b for b in ph_brands if b in dom_tokens]")
sub("brand bypass", r"if real and real not in domain:",
    "if real and not (domain == real or domain.endswith('.' + real)):")

# 7. new clone call
sub("clone call", r"detect_clones\(dom,\s*clean_url\)", "detect_clones(clean_url)")

# 8. escape flags before showing them as HTML
sub("html escape", r"clone_says = len\(clone_flags\) > 0",
    "clone_flags = [html.escape(f) for f in clone_flags]\n"
    + " " * 20 + "rule_flags = [html.escape(f) for f in rule_flags]\n"
    + " " * 20 + "clone_says = len(clone_flags) > 0")

# 9. weighted score instead of OR
sub("weighted score", r"is_phishing = \(ml_says or rule_says\s+or clone_says\)",
    "score = (0.5 * ml_phish + 8 * min(rule_count, 5)\n"
    + " " * 20 + "         + (45 if clone_flags else 0))\n"
    + " " * 20 + "is_phishing = score >= 50")

if not ok:
    print("\nSome edits were NOT applied. app.py was left unchanged.")
    sys.exit(1)
with open(SRC, "w", encoding="utf-8") as f:
    f.write(text)
print("\nAll edits applied. Backup saved as app_before_patch.py")