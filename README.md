# 🛡️ PhishGuard PH

### Triple-Layer Offline Phishing URL Detector for Filipinos

**CpE Elective 1 – Applied Machine Learning and Software Development**
**1st Semester, A.Y. 2026-2027**

---

## 📌 Overview

PhishGuard PH is an offline phishing URL detection tool designed to protect Filipino internet users from online scams targeting GCash, Maya, BDO, BPI, Shopee, and other popular platforms. It combines **Machine Learning**, **Rule-Based Analysis**, and **Clone/Homoglyph Detection** to judge a URL **using only the URL text itself**. No internet connection is needed or used.

---

## 🎯 Problem Statement

The Philippines is one of the most targeted countries in Southeast Asia for phishing attacks. With the widespread adoption of GCash, Maya, and online banking, Filipino users are frequently exposed to fraudulent links via SMS, email, and social media. Many users lack the technical knowledge to identify malicious URLs, leading to financial loss and data theft. PhishGuard PH provides a simple, offline tool that instantly evaluates URL safety. Its beneficiaries are everyday Filipino internet users, students, and small business owners.

---

## 🔌 What "Offline" Means in This Project

Every layer works on the URL string only. The app never performs DNS lookups, WHOIS lookups, certificate checks, or page downloads, and it sends no data anywhere.

| Layer | Input it uses | Needs internet? |
|---|---|---|
| Layer 1 – ML model | Numeric features computed from the URL text | No (model is loaded from a local `.pkl` file) |
| Layer 2 – Rule engine | Patterns found in the URL text (shortener, `@`, IP host, no HTTPS, keywords…) | No |
| Layer 3 – Clone detector | Domain/path text compared with a built-in list of 17 brands | No |

### How the three layers are combined

Each layer votes independently, and the final verdict follows these rules:

| Verdict | Condition |
|---|---|
| 🚨 **DANGER** | ML model says phishing, **or** 3+ rule flags, **or** a clone/impersonation found on an untrusted domain, **or** a malware/executable download link |
| ⚠️ **SUSPICIOUS** | None of the above, but at least one rule flag or an anomaly (illegal characters, open-redirect parameter, odd path) |
| ✅ **SAFE** | No layer found anything |

A domain that exactly matches an official brand domain (for example `gcash.com`) is treated as trusted, and the ML vote is ignored for it unless a clone or malware flag also fires.

> ⚠️ **TODO (author):** if your final app uses the score-based pipeline in `detector.py` (the one evaluated below, with thresholds at score ≥ 25 = Suspicious and ≥ 50 = Dangerous), replace the table above with that pipeline's scoring weights, so the README matches the code you present.

---

## 🧠 Detection Architecture

### Layer 1: AI Model (Machine Learning)
- **Algorithm:** Random Forest Classifier
- **Baseline:** Logistic Regression
- **Original model (v1):** trained on the UCI Phishing Websites dataset using 14 URL-based features
- **Improved models (v2 / v2b):** retrained on raw URLs (`urls.csv`) using only features that can be computed from the URL text offline (host length, number of labels and hyphens, digit ratio, entropy, vowel ratio, TLD length, shortener/IP/punycode/risky-TLD flags, keyword count, character n-gram probability). v2b also uses a character n-gram TF-IDF model with Logistic Regression and Gradient Boosting.
  - ⚠️ **TODO (author):** state the number of URLs in `urls.csv`, where it came from, and its phishing/legitimate split.

### Layer 2: Rule Engine
- Checks 14+ known phishing patterns
- Detects URL shorteners, IP-address hosts, `@` tricks, double-slash redirects, missing HTTPS, unusual ports, and fake `https` in the domain
- Detects brand impersonation, open-redirect parameters, and script-injection text in the URL

### Layer 3: Clone/Homoglyph Detector
- Character substitution detection (0→o, 1→l, 4→a, rn→m, Cyrillic/Greek lookalikes)
- Typo-squatting similarity analysis
- Brand spoofing detection (17 PH/global brands)
- `@` split attack detection (for example `payp@l.com`)
- Punycode / non-ASCII domain detection and executable-download detection

---

## 📊 Datasets

| Detail | UCI Phishing Websites (v1 model) |
|---|---|
| **Source** | UCI Machine Learning Repository (ID: 327) |
| **Records** | 11,055 original URLs |
| **Features** | 30 total (14 used) |
| **Classes** | Phishing (4,898) / Legitimate (6,157) |
| **Missing values** | 0 |
| **Split** | 80% training / 20% testing (stratified) |

**Trusted-domain allowlist:** `trusted_domains.txt` (99,812 domains) lowers false alarms on well-known sites. ⚠️ **TODO (author):** state where this list came from.

---

## 📈 Evaluation

The evaluation is split into two parts, because the accuracy of the ML classifier alone is not the accuracy of the complete system.

### Part 1 – ML classifier alone (UCI test split)

| Metric | Logistic Regression | Random Forest |
|---|---|---|
| Accuracy | 89.51% | **91.04%** |
| Precision | 88.22% | **89.95%** |
| Recall | 93.66% | **94.48%** |
| F1-Score | 90.86% | **92.16%** |

These numbers describe **only Layer 1**, on the UCI dataset's pre-extracted features.

### Part 2 – Complete system (all three layers working from the URL text)

Produced by `evaluate_system.py` and `evaluate_allowlist.py`. Results are in `evaluation_results.md` and `evaluation_allowlist.md`.

**Test A: held-out dataset hostnames** (15,340 phishing / 26,450 legitimate; bare hostnames, no paths). Flag at score ≥ 25.

| Configuration | Accuracy | Precision | Recall | F1 | False-alarm rate |
|---|---|---|---|---|---|
| ML only | 87.0% | 95.2% | 67.9% | 0.793 | 2.0% |
| Rules only | 63.3% | 100.0% | 0.0% | 0.000 | 0.0% |
| Clone only | 63.5% | 95.1% | 0.5% | 0.010 | 0.0% |
| **Full system** | 86.9% | 93.9% | 68.9% | 0.794 | 2.6% |
| Full system + allowlist | 87.0% | 94.3% | 68.7% | 0.795 | 2.4% |

On bare hostnames the rule and clone layers have almost nothing to inspect (no path, no query), so the full system is only marginally better than ML alone here.

**Test B: Philippine stress-test set** (50 phishing / 63 legitimate, full URLs with paths; hand-built in `make_ph_test.py` → `ph_test.csv`).

*Flag when Suspicious or Dangerous (score ≥ 25):*

| Configuration | Accuracy | Precision | Recall | F1 | False-alarm rate |
|---|---|---|---|---|---|
| ML only | 73.5% | 69.2% | 72.0% | 0.706 | 25.4% |
| Rules only | 68.1% | 100.0% | 28.0% | 0.438 | 0.0% |
| Clone only | 73.5% | 100.0% | 40.0% | 0.571 | 0.0% |
| **Full system** | 81.4% | 73.8% | 90.0% | 0.811 | 25.4% |
| Full system + allowlist | 93.8% | 95.7% | 90.0% | 0.928 | 3.2% |

*Flag only when Dangerous (score ≥ 50):*

| Configuration | Accuracy | Precision | Recall | F1 | False-alarm rate |
|---|---|---|---|---|---|
| ML only | 55.8% | 0.0% | 0.0% | 0.000 | 0.0% |
| Rules + Clone | 73.5% | 100.0% | 40.0% | 0.571 | 0.0% |
| ML + Rules | 80.5% | 100.0% | 56.0% | 0.718 | 0.0% |
| **Full system** | 86.7% | 100.0% | 70.0% | 0.824 | 0.0% |

**Takeaway:** on full Philippine-style URLs, combining the layers beats any single layer. At the Dangerous threshold, ML alone catches none of the phishing URLs, while the full system catches 70% with no false alarms.

**Detection by attack type (full system + allowlist):**

| Type | Count | Flagged |
|---|---|---|
| clone (e.g. `gc4sh.com`) | 22 | 22 (100%) |
| brand-in-path | 5 | 5 (100%) |
| IP-address host | 3 | 3 (100%) |
| `@` trick | 3 | 3 (100%) |
| risky TLD, no brand | 5 | 5 (100%) |
| shortener | 4 | 3 (75%) |
| evasive | 8 | 4 (50%) |
| legitimate, brand-official / everyday (false alarms) | 27 / 27 | 0 / 0 |
| legitimate, hard cases (false alarms) | 9 | 2 (22%) |

---

## ⚠️ Limitations (please read)

1. **The UCI dataset dates from 2015 and has pre-extracted features.** Some of them cannot be obtained from a URL alone while offline. In the v1 model, `sslfinal_state` (originally a certificate check) is approximated by whether the URL starts with `https`; `abnormal_url` is a constant; `on_mouseover` and `redirect` only look at text inside the URL. This is why the v2/v2b models were retrained on features computed purely from the URL string.
2. **No live checks.** The app cannot see domain age, WHOIS data, DNS records, TLS certificates, or what the page actually contains. A phishing site with a clean-looking URL and no brand keywords can be missed (see the missed examples below).
3. **Recall is modest at the strict threshold.** On Test A, the full system recalls 68.9% of phishing hosts at score ≥ 25 and only 7.4% at score ≥ 50. The strict threshold favors precision and few false alarms over catching everything.
4. **False alarms without the allowlist.** On the Philippine test set, 25.4% of legitimate URLs were flagged without the allowlist (3.2% with it). The legitimate URLs in that set are mostly popular sites, so the allowlist result is optimistic.
5. **The allowlist is not perfectly safe.** 0.46% of phishing hosts in Test A were on the allowlist, mostly free dynamic-DNS and link-shortening services (for example `ddns.info`, `lnkd.in`).
6. **Small, hand-built stress test.** Test B has 113 URLs written by the author, so its percentages carry wide uncertainty. Test A is larger but contains hostnames only.
7. **Static knowledge.** Offline means the brand list, allowlist, and models do not update themselves. Attackers adapt, so these need periodic updates and retraining.

**Missed phishing in Test B:** `https://cutt.ly/maya-bonus`, `https://www.silverlinepromos.com/`, `https://www.mybillspayments.co/pay`, `https://www.bluepeak-rewards.com/claim`, `https://www.freshdealz.ph/vouchers`.

---

## 💻 Tech Stack

| Component | Technology |
|---|---|
| Language | Python 3.11 |
| ML library | scikit-learn 1.9.0 |
| Data processing | pandas 3.0.5, numpy 2.4.6 |
| App framework | Streamlit 1.66.1 |
| Model storage | joblib 1.5.3 |
| Dataset source | ucimlrepo 0.0.7 |

---

## 🚀 Installation and Setup

### Prerequisites
- Windows 10/11
- Python 3.11+
- PowerShell or Command Prompt

### Step 1: Clone the repository
```bash
git clone https://github.com/juhujhfg212/PhishGuard-PH.git
cd PhishGuard-PH
```

### Step 2: Create and activate a virtual environment
```powershell
python -m venv venv
venv\Scripts\activate
```

### Step 3: Install dependencies
```powershell
pip install -r requirements.txt
```

### Step 4: Run the app
```powershell
streamlit run app_v2.py
```
Your browser opens at `http://localhost:8501`. No internet connection is needed once the dependencies are installed.

---

## 📖 Usage Guide

1. On the welcome dashboard, read the project statistics and architecture overview, then click **🚀 Start Scanning URLs**.
2. Type or paste a URL into the box, for example `http://gc4sh.com/login`, then click **🔍 Analyze URL** (or press Enter).
3. Read the **verdict banner**: Safe, Suspicious, or Danger.
4. Check the **Analysis Breakdown**: three cards show what the AI model, the rule engine, and the clone detector each concluded.
5. Read **Detected Issues** for the exact reasons, and follow **What You Should Do** if the link is flagged.
6. Open **Technical Details** to see which layers triggered and the model's phishing probability.

**Input validation:** empty input, URLs that are too short (under 4 characters) or too long (over 2,000), inputs with no valid characters, and URLs with no readable domain are rejected with a clear message.

**Try these:**

| URL | Expected result |
|---|---|
| `http://gc4sh.com/login` | 🚨 Danger (clone of GCash) |
| `https://www.gcash.com` | ✅ Safe (official domain) |

---

## 🗂️ Project Structure

| File | Purpose |
|---|---|
| `app_v2.py` | Streamlit application (dashboard + analyzer) |
| `features.py`, `host_features.py` | Feature extraction from the URL text |
| `rules.py` | Layer 2 – rule engine |
| `clones.py` | Layer 3 – clone/homoglyph detector |
| `ml_layer.py`, `detector.py` | Model loading and combined scoring |
| `trust.py`, `make_allowlist.py`, `refine_allowlist.py` | Trusted-domain allowlist |
| `step2_download.py`, `step3_prepare.py`, `step4_train.py`, `step4b_retrain.py` | Original v1 pipeline: dataset download, preparation, and model training |
| `train_v2.py`, `improve_v2.py`, `download_data.py` | Data download and model training for the v2 models |
| `evaluate_system.py`, `evaluate_allowlist.py`, `make_ph_test.py` | System-level evaluation and test-set creation |
| `evaluation_results.md`, `evaluation_allowlist.md`, `metrics_v2.json`, `metrics_v2b.json` | Saved evaluation results |
| `phishguard_model.pkl`, `phishguard_v2.pkl`, `phishguard_v2b.pkl`, `feature_list.pkl` | Trained models and feature list |
| `test_features.py`, `test_detector.py`, `tests_clones.py` | Test scripts |

---

## 🤖 AI Tools Disclosure

Claude (Anthropic) was used as a coding and design assistant during development, including the Streamlit interface, the shareable single-file HTML version, and code review. The author reviewed the code and can explain the data, models, and results.

⚠️ **TODO (author):** confirm this list is accurate and add any other AI tools you used.

---

## 🙏 Acknowledgments

- UCI Machine Learning Repository – Phishing Websites Dataset (ID: 327)
- Caraga State University – Cabadbaran Campus
- Ms. Issa Joyce C. Carsula, CpE Elective 1 instructor