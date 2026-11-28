from clones import detect_clones

SHOULD_FLAG = [
    "http://gc4sh.com/login", "http://rnaya.ph", "http://paypa1.com",
    "http://gcash.verify-account.com", "http://notgcash.com",
    "http://gcahs.com", "http://faceb00k.com", "http://payp@l.com",
    "http://paypal.com@evil.ru",
]
SHOULD_PASS = [
    "https://www.gcash.com/login", "https://help.gcash.com.ph.evil".replace(".evil", "") if False else "https://help.gcash.com",
    "https://claude.ai", "https://www.microsoft.com", "https://learn.microsoft.com",
    "http://smartphone.com", "https://grabcad.com", "https://www.bdo.com.ph",
    "https://mail2.example.com", "https://cloudflare.com",
    "https://fonts.googleapis.com", "gcash.com/login",
]

bad = 0
for u in SHOULD_FLAG:
    ok = bool(detect_clones(u))
    bad += not ok
    print("PASS" if ok else "FAIL", "(should flag)", u)
for u in SHOULD_PASS:
    f = detect_clones(u)
    ok = not f
    bad += not ok
    print("PASS" if ok else "FAIL", "(should be clean)", u, f if f else "")
print(f"\n{bad} failure(s)")