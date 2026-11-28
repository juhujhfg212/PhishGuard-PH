# PhishGuard PH v2 - effect of the trusted-domain allowlist

Allowlist size: 99812 domains

## Safety check (Test A domains)

- legitimate hosts in allowlist: 7.3%
- phishing hosts in allowlist:   0.46%   (lower is safer)

Most common registered domains among TRUSTED phishing hosts:

ddns.info (3), ooguy.com (1), dlvr.it (1), sanjevani.com (1), cutt.us (1), myvnc.com (1), ezua.com (1), sunellddns.com (1), qrco.de (1), dtdns.com (1), gg.gg (1), lnkd.in (1)

## Test A - held-out dataset domains (flag at score >= 25)

| System | Accuracy | Precision | Recall | F1 | False-alarm rate |
|---|---|---|---|---|---|
| Full system, no allowlist | 86.9% | 93.9% | 68.9% | 0.794 | 2.6% |
| Full system + allowlist | 87.0% | 94.3% | 68.7% | 0.795 | 2.4% |

## Test B - Philippine stress-test set

NOTE: its legitimate URLs are mostly popular sites, so the allowlist helps by design.

**Flag at score >= 25**

| System | Accuracy | Precision | Recall | F1 | False-alarm rate |
|---|---|---|---|---|---|
| Full system, no allowlist | 81.4% | 73.8% | 90.0% | 0.811 | 25.4% |
| Full system + allowlist | 93.8% | 95.7% | 90.0% | 0.928 | 3.2% |

**Flag only when DANGEROUS (score >= 50)**

| System | Accuracy | Precision | Recall | F1 | False-alarm rate |
|---|---|---|---|---|---|
| Full system, no allowlist | 86.7% | 100.0% | 70.0% | 0.824 | 0.0% |
| Full system + allowlist | 86.7% | 100.0% | 70.0% | 0.824 | 0.0% |

**By attack type (with allowlist)**

| Type | Count | Flagged |
|---|---|---|
| at-trick | 3 | 3 (100%) |
| brand-in-path | 5 | 5 (100%) |
| brand-official (legit = false alarms) | 27 | 0 (0%) |
| clone | 22 | 22 (100%) |
| evasive | 8 | 4 (50%) |
| everyday (legit = false alarms) | 27 | 0 (0%) |
| hard-legit (legit = false alarms) | 9 | 2 (22%) |
| ip-address | 3 | 3 (100%) |
| risky-tld-no-brand | 5 | 5 (100%) |
| shortener | 4 | 3 (75%) |

**Missed phishing**: https://cutt.ly/maya-bonus (14.1), https://www.silverlinepromos.com/ (5.0), https://www.mybillspayments.co/pay (23.5), https://www.bluepeak-rewards.com/claim (15.9), https://www.freshdealz.ph/vouchers (13.2)

**False alarms**: https://mail2.example.org/inbox (26.5), https://my-account.example.com/settings (47.8)