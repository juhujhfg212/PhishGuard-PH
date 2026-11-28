# PhishGuard PH v2 - system evaluation

## Test A - held-out dataset domains (bare hostnames)

15340 phishing / 26450 legitimate

**Flag as phishing when verdict is SUSPICIOUS or DANGEROUS (score >= 25)**

| Configuration | Accuracy | Precision | Recall | F1 | False-alarm rate |
|---|---|---|---|---|---|
| ML only | 87.0% | 95.2% | 67.9% | 0.793 | 2.0% |
| Rules only | 63.3% | 100.0% | 0.0% | 0.000 | 0.0% |
| Clone only | 63.5% | 95.1% | 0.5% | 0.010 | 0.0% |
| ML + Rules | 86.9% | 93.9% | 68.9% | 0.795 | 2.6% |
| ML + Clone | 87.0% | 95.2% | 67.9% | 0.793 | 2.0% |
| Rules + Clone | 63.5% | 95.1% | 0.5% | 0.010 | 0.0% |
| FULL SYSTEM (ML+Rules+Clone) | 86.9% | 93.9% | 68.9% | 0.794 | 2.6% |

**Flag as phishing only when verdict is DANGEROUS (score >= 50)**

| Configuration | Accuracy | Precision | Recall | F1 | False-alarm rate |
|---|---|---|---|---|---|
| ML only | 63.3% | 0.0% | 0.0% | 0.000 | 0.0% |
| Rules only | 63.3% | 0.0% | 0.0% | 0.000 | 0.0% |
| Clone only | 63.3% | 0.0% | 0.0% | 0.000 | 0.0% |
| ML + Rules | 65.9% | 100.0% | 7.1% | 0.132 | 0.0% |
| ML + Clone | 63.5% | 97.5% | 0.5% | 0.010 | 0.0% |
| Rules + Clone | 63.4% | 96.7% | 0.4% | 0.008 | 0.0% |
| FULL SYSTEM (ML+Rules+Clone) | 66.0% | 99.7% | 7.4% | 0.138 | 0.0% |

## Test B - Philippine stress-test set (full URLs with paths)

50 phishing / 63 legitimate

**Flag as phishing when verdict is SUSPICIOUS or DANGEROUS (score >= 25)**

| Configuration | Accuracy | Precision | Recall | F1 | False-alarm rate |
|---|---|---|---|---|---|
| ML only | 73.5% | 69.2% | 72.0% | 0.706 | 25.4% |
| Rules only | 68.1% | 100.0% | 28.0% | 0.438 | 0.0% |
| Clone only | 73.5% | 100.0% | 40.0% | 0.571 | 0.0% |
| ML + Rules | 79.6% | 72.9% | 86.0% | 0.789 | 25.4% |
| ML + Clone | 78.8% | 72.4% | 84.0% | 0.778 | 25.4% |
| Rules + Clone | 82.3% | 100.0% | 60.0% | 0.750 | 0.0% |
| FULL SYSTEM (ML+Rules+Clone) | 81.4% | 73.8% | 90.0% | 0.811 | 25.4% |

**Flag as phishing only when verdict is DANGEROUS (score >= 50)**

| Configuration | Accuracy | Precision | Recall | F1 | False-alarm rate |
|---|---|---|---|---|---|
| ML only | 55.8% | 0.0% | 0.0% | 0.000 | 0.0% |
| Rules only | 55.8% | 0.0% | 0.0% | 0.000 | 0.0% |
| Clone only | 55.8% | 0.0% | 0.0% | 0.000 | 0.0% |
| ML + Rules | 80.5% | 100.0% | 56.0% | 0.718 | 0.0% |
| ML + Clone | 73.5% | 100.0% | 40.0% | 0.571 | 0.0% |
| Rules + Clone | 73.5% | 100.0% | 40.0% | 0.571 | 0.0% |
| FULL SYSTEM (ML+Rules+Clone) | 86.7% | 100.0% | 70.0% | 0.824 | 0.0% |

**Test B - full system detection by attack type (flagged = suspicious or dangerous)**

| Attack type | Count | Flagged |
|---|---|---|
| at-trick | 3 | 3 (100%) |
| brand-in-path | 5 | 5 (100%) |
| brand-official (legit, false alarms) | 27 | 5 (19%) |
| clone | 22 | 22 (100%) |
| evasive | 8 | 4 (50%) |
| everyday (legit, false alarms) | 27 | 7 (26%) |
| hard-legit (legit, false alarms) | 9 | 4 (44%) |
| ip-address | 3 | 3 (100%) |
| risky-tld-no-brand | 5 | 5 (100%) |
| shortener | 4 | 3 (75%) |

**Missed phishing (Test B)**: https://cutt.ly/maya-bonus (14.1), https://www.silverlinepromos.com/ (5.0), https://www.mybillspayments.co/pay (23.5), https://www.bluepeak-rewards.com/claim (15.9), https://www.freshdealz.ph/vouchers (13.2)

**False alarms (Test B)**: https://help.gcash.com/hc/en-us/articles/123 (39.1), https://shopee.ph/flash_sale (31.4), https://shopee.ph/product/123456/7890123 (31.4), https://accounts.google.com/signin/v2/identifier (47.7), https://mail.google.com/mail/u/0/#inbox (39.7), https://en.wikipedia.org/wiki/Philippines (35.2), https://github.com/login (29.9), https://learn.microsoft.com/en-us/azure/ (38.4), https://www.spotify.com/ph-en/ (25.6), https://web.whatsapp.com/ (39.8), https://www.cloudflare.com/learning/ (28.9), https://docs.python.org/3/library/urllib.parse.html (34.5), https://mail2.example.org/inbox (26.5), https://my-account.example.com/settings (47.8), https://secure.bankofamerica.com/login/sign-in/signOnV2Screen.go (47.4), https://login.live.com/ (39.9)