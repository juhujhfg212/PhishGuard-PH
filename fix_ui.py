"""Repairs the PATTERNS_FIL block in ui_helpers.py (pasted lines got split)."""
FILE = 'ui_helpers.py'
src = open(FILE, encoding='utf-8').read()
a = src.find('PATTERNS_FIL = [')
b = src.find('def t(lang')
if a == -1 or b == -1 or a > b:
    raise SystemExit('Could not find the block. Send me lines 120-150.')

block = '''PATTERNS_FIL = [
 (re.compile(r"^Suspicious keywords: (.+)$"),
  "Kahina-hinalang salita: {0}"),
 (re.compile(
   r"^Domain ends in '[.](.+)', often used for throwaway sites$"),
  "Nagtatapos sa '.{0}', madalas gamitin sa "
  "mga pansamantalang pekeng site"),
 (re.compile(
   r"^'@' trick: '(.*)' before the '@' hides the real host '(.*)'$"),
  "'@' na panlilinlang: itinatago ng '{0}' "
  "bago ang '@' ang tunay na host na '{1}'"),
 (re.compile(
   r"^Brand spoofing: '(.+)' appears in (.+), "
   r"but the real site is (.+)$"),
  "Panggagaya ng brand: lumalabas ang '{0}' "
  "sa {1}, pero ang tunay na site ay {2}"),
 (re.compile(
   r"^Brand embedded in domain: '(.+)' in (.+), "
   r"real site is (.+)$"),
  "May brand sa loob ng domain: '{0}' sa {1}, "
  "ang tunay na site ay {2}"),
 (re.compile(
   r"^Character substitution: '(.+)' looks like '(.+)' "
   r"[(]real site: (.+)[)]$"),
  "Pinalitang karakter: ang '{0}' ay kamukha "
  "ng '{1}' (tunay na site: {2})"),
 (re.compile(
   r"^Typo-squatting: '(.+)' is a near miss of '(.+)' "
   r"[(]real site: (.+)[)]$"),
  "Maling baybay (typo-squatting): ang '{0}' "
  "ay malapit sa '{1}' (tunay na site: {2})"),
]


'''
new = src[:a] + block + src[b:]
try:
    compile(new, FILE, 'exec')
except SyntaxError as e:
    raise SystemExit(f'Still a problem at line {e.lineno}: {e.msg}. '
                     f'Send me that line.')
open(FILE, 'w', encoding='utf-8').write(new)
print('Fixed! ui_helpers.py now compiles. Run: streamlit run app_v2.py')