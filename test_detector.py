import os
from detector import analyze

RC = ('rules', 'clone')          # deterministic layers (no model file needed)
DANGEROUS = ["http://gc4sh-verify-account.xyz/login.php", "http://notgcash.com/login",
             "http://paypal.com@evil.ru", "http://192.168.1.5:8080/bank//update",
             "http://gcash.verify-account.com/otp"]
SAFE = ["https://www.gcash.com/login", "https://claude.ai", "gcash.com/login",
        "https://www.microsoft.com/en-us/", "https://learn.microsoft.com/docs",
        "https://www.bdo.com.ph", "https://mail2.example.com"]

bad = 0
for u in DANGEROUS:
    r = analyze(u, layers=RC); ok = r['verdict'] != 'safe'
    bad += not ok; print("PASS" if ok else "FAIL", f"[{r['verdict']:10s} {r['score']:5}]", u)
for u in SAFE:
    r = analyze(u, layers=RC); ok = r['verdict'] == 'safe'
    bad += not ok; print("PASS" if ok else "FAIL", f"[{r['verdict']:10s} {r['score']:5}]", u, r['rule_flags'] + r['clone_flags'])

if os.path.exists('phishguard_v2b.pkl'):
    print("\nFull system (ML + rules + clone):")
    for u in DANGEROUS + SAFE:
        r = analyze(u)
        print(f"  {r['verdict']:10s} score={r['score']:5}  ml={r['ml_prob']:.2f}  {u}")
print(f"\n{bad} failure(s)")