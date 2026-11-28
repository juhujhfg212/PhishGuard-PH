"""Creates ph_test.csv - a hand-made Philippine stress-test set.

The URLs are only STRINGS fed to the detector. They are never visited.
label: 1 = legitimate, 0 = phishing. 'kind' is used for error analysis.
Phishing URLs here are invented by us, so treat results as a stress test,
not an independent benchmark.
"""
import pandas as pd

LEGIT = {
 'brand-official': [
  "https://www.gcash.com/", "https://www.gcash.com/login",
  "https://help.gcash.com/hc/en-us/articles/123",
  "https://www.bdo.com.ph/personal/deposits", "https://online.bdo.com.ph/",
  "https://www.bpi.com.ph/personal/accounts",
  "https://www.metrobank.com.ph/articles/security-tips",
  "https://shopee.ph/flash_sale", "https://shopee.ph/product/123456/7890123",
  "https://www.lazada.com.ph/shop/official-store/?spm=a2o4l.home.0.0",
  "https://www.lazada.com.ph/products/phone-i123456.html",
  "https://www.grab.com/ph/download/", "https://www.globe.com.ph/prepaid",
  "https://www.smart.com.ph/prepaid/promos",
  "https://www.paypal.com/ph/signin", "https://www.facebook.com/login/",
  "https://www.facebook.com/groups/12345/",
  "https://accounts.google.com/signin/v2/identifier",
  "https://mail.google.com/mail/u/0/#inbox",
  "https://www.google.com/search?q=gcash+promo",
  "https://www.netflix.com/ph/login",
  "https://www.philhealth.gov.ph/about_us/",
  "https://www.sss.gov.ph/sss/appmanager/pages.jsp?page=home",
  "https://www.pagibigfund.gov.ph/Membership.html",
  "https://maya.ph/", "https://www.maya.ph/personal",
  "http://www.philhealth.gov.ph/",
 ],
 'everyday': [
  "https://www.wikipedia.org/", "https://en.wikipedia.org/wiki/Philippines",
  "https://www.youtube.com/watch?v=abc123XYZ", "https://github.com/login",
  "https://www.microsoft.com/en-us/microsoft-365",
  "https://learn.microsoft.com/en-us/azure/", "https://claude.ai/",
  "https://www.amazon.com/gp/css/homepage.html",
  "https://www.linkedin.com/in/someone", "https://www.reddit.com/r/Philippines/",
  "https://www.inquirer.net/", "https://www.rappler.com/nation/",
  "https://www.gmanetwork.com/news/", "https://www.pna.gov.ph/",
  "https://www.deped.gov.ph/", "https://www.dost.gov.ph/", "https://www.gov.ph/",
  "https://www.bsp.gov.ph/", "https://www.sec.gov.ph/", "https://www.apple.com/ph/",
  "https://www.spotify.com/ph-en/", "https://www.zoom.us/signin",
  "https://web.whatsapp.com/", "https://www.cloudflare.com/learning/",
  "http://example.com/index.html",
  "https://stackoverflow.com/questions/12345/how-to-x",
  "https://docs.python.org/3/library/urllib.parse.html",
 ],
 'hard-legit': [
  "https://www.7-eleven.com.ph/", "https://www.coca-cola.com/ph/en",
  "https://www.t-mobile.com/", "https://mail2.example.org/inbox",
  "https://my-account.example.com/settings",
  "https://secure.bankofamerica.com/login/sign-in/signOnV2Screen.go",
  "https://login.live.com/", "https://signin.ebay.com/ws/eBayISAPI.dll?SignIn",
  "https://www.bayad.com/bills-payment",
 ],
}
PHISH = {
 'clone': [
  "http://gc4sh.com/login", "http://gcash-ph.com/verify",
  "http://gcash.promo-claim.xyz/", "http://rnaya.ph/login",
  "http://maya-wallet.top/otp", "http://bd0-online.com/login",
  "http://bdo-secure-login.com.ph.verify-id.net/", "http://bpi-onl1ne.com/signin",
  "http://metr0bank.com.ph.secure-update.xyz/login",
  "http://shopee-ph.top/voucher", "http://sh0pee.ph.claim-prize.click/",
  "http://lazada-promo.xyz/free-gift", "http://paypa1.com/signin",
  "http://paypal-secure-login.com/update", "http://faceb00k-login.com/",
  "http://facebook.com.security-check.top/login",
  "http://netfIix-billing.com/update", "http://philhealth-ph.xyz/claim",
  "http://sss-gov-ph.top/member", "http://pagibig-fund.net/loan",
  "http://gl0be-promo.com/free-data", "http://smart-ph.click/load",
 ],
 'brand-in-path': [
  "http://secure-login.example-host.xyz/gcash/verify",
  "http://login.verify-account.info/bdo/online",
  "http://myaccount-update.work/paypal/signin",
  "http://free-rewards.click/lazada/claim-gift",
  "http://account-verify.top/facebook/login.php",
 ],
 'at-trick': [
  "http://gcash.com@evil-site.ru/login", "http://www.bdo.com.ph@192.168.4.7/online",
  "http://paypal.com:secure@phish.xyz/",
 ],
 'ip-address': [
  "http://203.177.45.12/gcash/login", "http://45.77.12.9:8080/bank/verify.php",
  "http://192.168.0.10/bpi/signin",
 ],
 'shortener': [
  "http://bit.ly/3xGcash", "https://tinyurl.com/gcash-promo-2026",
  "https://cutt.ly/maya-bonus", "https://rb.gy/bdo-verify",
 ],
 'risky-tld-no-brand': [
  "http://account-suspended-notice.top/verify", "http://free-gift-claim.click/winner",
  "http://update-your-wallet.xyz/otp?id=88", "http://secure-bank-login.icu/signin",
  "http://delivery-fee-payment.shop/track?id=991",
 ],
 'evasive': [
  "https://www.silverlinepromos.com/", "https://www.kaiserlogistics-ph.com/track",
  "https://secureportal.cloud-docs.com/view", "https://www.mybillspayments.co/pay",
  "https://www.bluepeak-rewards.com/claim", "https://www.freshdealz.ph/vouchers",
  "https://pay.billsph.net/otp", "https://www.promo-ph.com/gcash",
 ],
}
rows = [(u, 1, k) for k, us in LEGIT.items() for u in us]
rows += [(u, 0, k) for k, us in PHISH.items() for u in us]
df = pd.DataFrame(rows, columns=['url', 'label', 'kind'])
df.to_csv('ph_test.csv', index=False)
print(f"Saved ph_test.csv: {int((df.label == 1).sum())} legitimate, "
      f"{int((df.label == 0).sum())} phishing")