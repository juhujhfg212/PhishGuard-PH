from features import FEATURE_NAMES, extract_features, url_to_row

URLS = [
    "https://www.gcash.com/login",
    "gcash.com/login",
    "http://gc4sh-verify-account.xyz/login.php?id=123&otp=1",
    "http://192.168.1.5:8080/bank//update",
    "http://paypal.com@evil.ru",
    "https://bit.ly/3abc",
    "",
    "http://[bad",
    "http://xn--pypal-4ve.com",
]
fails = 0
for u in URLS:
    f = extract_features(u)
    row = url_to_row(u)
    ok = list(f) == FEATURE_NAMES and len(row) == len(FEATURE_NAMES)
    fails += not ok
    print("PASS" if ok else "FAIL", repr(u))

f = extract_features("http://gc4sh-verify-account.xyz/login.php?id=123&otp=1")
checks = {
    "risky tld": f['is_risky_tld'] == 1,
    "not https": f['is_https'] == 0,
    "hyphens": f['num_hyphens_host'] == 2,
    "script ext": f['path_has_script_ext'] == 1,
    "keywords": f['num_keywords'] >= 3,
}
g = extract_features("http://192.168.1.5:8080/bank//update")
checks.update({"ip": g['has_ip_host'] == 1, "port": g['has_unusual_port'] == 1,
               "dbl slash": g['double_slash_in_path'] == 1})
h = extract_features("gcash.com/login")
checks["no scheme ok"] = h['host_length'] == 9 and h['is_https'] == 0
checks["shortener"] = extract_features("https://bit.ly/3abc")['is_shortener'] == 1
checks["microsoft not shortener"] = extract_features("https://www.microsoft.com")['is_shortener'] == 0
checks["@ trick"] = extract_features("http://paypal.com@evil.ru")['has_at_symbol'] == 1
for name, ok in checks.items():
    fails += not ok
    print("PASS" if ok else "FAIL", name)
print(f"\n{fails} failure(s) | {len(FEATURE_NAMES)} features")