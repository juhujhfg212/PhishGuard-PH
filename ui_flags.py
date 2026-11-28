"""PhishGuard PH v2 - safety tips and plain-language wording of warnings.

The detector produces technical English warnings (rules.py, clones.py).
translate_flag() rewrites each one in plain English or Filipino for display.
Unknown warnings are shown unchanged, so nothing is ever lost.
"""
import re

TIPS = {
 'en': {
  'dangerous': ["Don't open the link or enter passwords, OTPs, or card numbers.",
                "If you already clicked, change your password and contact your bank or e-wallet right away.",
                "Report it to the real company through its official app or website.",
                "Warn the person who sent it - their account may be hacked."],
  'suspicious': ["Don't click yet. Open the company's official app, or type its website yourself.",
                 "Be careful with messages that rush you or promise free money or prizes."],
 },
 'fil': {
  'dangerous': ["Huwag buksan ang link o maglagay ng password, OTP, o card number.",
                "Kung nabuksan mo na, palitan agad ang password at makipag-ugnayan sa bangko o e-wallet mo.",
                "I-report ito sa tunay na kumpanya gamit ang opisyal nilang app o website.",
                "Balaan ang nagpadala nito - baka na-hack ang account niya."],
  'suspicious': ["Huwag munang i-click. Buksan ang opisyal na app ng kumpanya, o i-type mismo ang website nila.",
                 "Mag-ingat sa mga mensaheng nagmamadali o nangangako ng libreng pera o premyo."],
 },
}

# exact warning text from rules.py / clones.py  ->  plain wording per language
RULES = {
 "Uses an IP address instead of a domain name": {
  'en': "The link uses a string of numbers (an IP address) instead of a website name",
  'fil': "Gumagamit ang link ng mga numero (IP address) sa halip na pangalan ng website"},
 "URL is very long (over 75 characters)": {
  'en': "The link is unusually long",
  'fil': "Hindi karaniwan ang haba ng link"},
 "Link shortener hides the real destination": {
  'en': "This is a shortened link, so you can't see where it really goes",
  'fil': "Pinaikling link ito, kaya hindi mo makikita kung saan talaga papunta"},
 "Double slash inside the path (possible redirect trick)": {
  'en': "A strange double slash in the link, which can send you to a different site",
  'fil': "May kakaibang dobleng slash sa link na maaaring magdala sa ibang site"},
 "Hyphen in the domain name (common in impersonation)": {
  'en': "The website name has a hyphen (-), which fake sites often use",
  'fil': "May gitling (-) sa pangalan ng website, na madalas gamitin ng mga pekeng site"},
 "Too many subdomains": {
  'en': "The website name has too many parts before the main name",
  'fil': "Napakaraming bahagi ng pangalan ng website bago ang pangunahing pangalan"},
 "Not using HTTPS": {
  'en': "The connection is not secure (no HTTPS)",
  'fil': "Hindi secure ang koneksyon (walang HTTPS)"},
 "Unusual port number": {
  'en': "The link uses an unusual connection number (port)",
  'fil': "May kakaibang numero ng koneksyon (port) ang link"},
 "The word 'https' appears inside the domain (fake security cue)": {
  'en': "The word 'https' is part of the website name to make it look secure",
  'fil': "Nasa pangalan ng website ang salitang 'https' para magmukhang secure"},
 "Sends form data by email": {
  'en': "What you type would be sent by email instead of a secure form",
  'fil': "Ipapadala sa email ang tina-type mo sa halip na secure na form"},
 "Punycode domain (look-alike characters)": {
  'en': "The website name uses special characters that look like normal letters",
  'fil': "May espesyal na karakter sa pangalan ng website na kamukha ng karaniwang letra"},
 "Link points to a downloadable file": {
  'en': "The link downloads a file to your device",
  'fil': "Nagda-download ng file sa device mo ang link"},
 "Malformed URL": {
  'en': "The link is not written correctly",
  'fil': "Mali ang pagkakasulat ng link"},
 "Look-alike (punycode/non-ASCII) characters in domain": {
  'en': "The website name uses special characters that look like normal letters",
  'fil': "May espesyal na karakter sa pangalan ng website na kamukha ng karaniwang letra"},
}

# warnings that contain changing details (regex on the English text)
PATTERNS = [
 (re.compile(r"^Suspicious keywords: (.+)$"),
  {'en': "Suspicious words in the link: {0}",
   'fil': "Kahina-hinalang salita sa link: {0}"}),
 (re.compile(
   r"^Domain ends in '[.](.+)', often used for throwaway sites$"),
  {'en': "The website ends in '.{0}', which scammers often use for short-lived fake sites",
   'fil': "Nagtatapos sa '.{0}' ang website, na madalas gamitin ng mga scammer sa mga pansamantalang pekeng site"}),
 (re.compile(
   r"^'@' trick: '(.*)' before the '@' hides the real host '(.*)'$"),
  {'en': "Trick: everything before the '@' ('{0}') is ignored. The link really goes to '{1}'",
   'fil': "Panlilinlang: binabalewala ang lahat ng nasa harap ng '@' ('{0}'). Ang totoong pupuntahan ng link ay '{1}'"}),
 (re.compile(
   r"^Brand spoofing: '(.+)' appears in (.+), "
   r"but the real site is (.+)$"),
  {'en': "Pretending to be '{0}': the name appears in {1}, but the real website is {2}",
   'fil': "Nagpapanggap na '{0}': nasa {1} ang pangalan, pero ang tunay na website ay {2}"}),
 (re.compile(
   r"^Brand embedded in domain: '(.+)' in (.+), "
   r"real site is (.+)$"),
  {'en': "The name '{0}' is hidden inside {1}. The real website is {2}",
   'fil': "Nakatago ang pangalang '{0}' sa loob ng {1}. Ang tunay na website ay {2}"}),
 (re.compile(
   r"^Character substitution: '(.+)' looks like '(.+)' "
   r"[(]real site: (.+)[)]$"),
  {'en': "'{0}' swaps letters for look-alike numbers or symbols to copy '{1}' (real website: {2})",
   'fil': "Pinalitan ng '{0}' ang mga letra ng kamukhang numero o simbolo para gayahin ang '{1}' (tunay na website: {2})"}),
 (re.compile(
   r"^Typo-squatting: '(.+)' is a near miss of '(.+)' "
   r"[(]real site: (.+)[)]$"),
  {'en': "'{0}' is a misspelling of '{1}' (real website: {2})",
   'fil': "Maling baybay ng '{1}' ang '{0}' (tunay na website: {2})"}),
]


def tips(lang, verdict):
    return TIPS[lang].get(verdict, [])


def translate_flag(flag, lang):
    """Plain-language version of one detector warning (English or Filipino)."""
    lang = lang if lang in ('en', 'fil') else 'en'
    if flag in RULES:
        return RULES[flag][lang]
    for rx, templates in PATTERNS:
        m = rx.match(flag)
        if m:
            return templates[lang].format(*m.groups())
    return flag