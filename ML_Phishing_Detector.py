import re
import socket
import requests
import pandas as pd
from urllib.parse import urlparse, parse_qs
from sklearn.ensemble import RandomForestClassifier
from bs4 import BeautifulSoup
from collections import Counter

# Load dataset to get column order
df = pd.read_csv("phishing_features_test_output.csv")
X = df.drop(columns=["id", "url", "label", "class_label"])
y = df["class_label"]

model = RandomForestClassifier(n_estimators=100, random_state=42)
model.fit(X, y)

# Sensitive keywords list
sensitive_words = ['secure', 'account', 'webscr', 'login', 'ebayisapi', 'signin', 'banking']

def get_domain(url):
    try:
        return urlparse(url).netloc
    except:
        return ""

def extract_features(url):
    if not url.startswith("http://") and not url.startswith("https://"):
        url = "https://" + url

    parsed = urlparse(url)
    domain = parsed.netloc
    path = parsed.path
    query = parsed.query

    # Safe request
    try:
        response = requests.get(url, timeout=5)
        html = response.text
    except:
        html = ""

    soup = BeautifulSoup(html, 'html.parser')

    # External resources
    ext_resources = [tag.get('src') or tag.get('href') for tag in soup.find_all(['script', 'link', 'img']) if tag.get('src') or tag.get('href')]
    external_count = sum(1 for link in ext_resources if link and urlparse(link).netloc and domain not in urlparse(link).netloc)
    total_resources = len(ext_resources)

    # Forms
    forms = soup.find_all('form')
    insecure_forms = sum(1 for form in forms if form.get('action') and not str(form.get('action')).startswith('https'))
    relative_forms = sum(1 for form in forms if form.get('action') and str(form.get('action')).startswith('/'))
    ext_forms = sum(1 for form in forms if form.get('action') and domain not in urlparse(str(form.get('action'))).netloc)

    hyperlinks = soup.find_all('a')
    null_links = sum(1 for a in hyperlinks if a.get('href') in [None, '#', 'javascript:void(0)', ''])
    ext_meta_links = soup.find_all(['meta', 'script', 'link'])

    features = {
        "numdots": url.count('.'),
        "subdomainlevel": len(domain.split('.')) - 2,
        "pathlevel": path.count('/'),
        "urllength": len(url),
        "numdash": url.count('-'),
        "numdashinhostname": domain.count('-'),
        "numunderscore": url.count('_'),
        "numquerycomponents": len(parse_qs(query)),
        "numampersand": url.count('&'),
        "numnumericchars": len(re.findall(r'\d', url)),
        "nohttps": 0 if url.startswith("https") else 1,
        "randomstring": 1 if len(Counter(url)) / len(url) < 0.5 else 0,
        "ipaddress": 1 if re.match(r"^(\d{1,3}\.){3}\d{1,3}$", domain) else 0,
        "domaininpaths": 1 if domain.lower() in path.lower() else 0,
        "hostnamelength": len(domain),
        "pathlength": len(path),
        "querylength": len(query),
        "numsensitivewords": sum(word in url.lower() for word in sensitive_words),
        "embeddedbrandname": 1 if "paypal" in domain and "paypal" not in url else 0,
        "pctexthyperlinks": len(hyperlinks)/len(soup.find_all()) if soup.find_all() else 0,
        "pctextresourceurls": external_count / total_resources if total_resources else 0,
        "extfavicon": 1 if soup.find('link', rel='icon') and domain not in urlparse(str(soup.find('link', rel='icon').get('href'))).netloc else 0,
        "insecureforms": insecure_forms,
        "relativeformaction": relative_forms,
        "extformaction": ext_forms,
        "pctnullselfredirecthyperlinks": null_links / len(hyperlinks) if hyperlinks else 0,
        "frequentdomainnamemismatch": 1 if "login" in path and "google" not in domain else 0,
        "iframeorframe": 1 if soup.find(['iframe', 'frame']) else 0,
        "subdomainlevelrt": len(domain.split('.')),
        "urllengthrt": len(url) / 100,
        "pctextresourceurlsrt": external_count / 100,
        "abnormalextformactionr": ext_forms / (len(forms) or 1),
        "extmetascriptlinkrt": len(ext_meta_links)/100,
        "pctextnullselfredirecthyperlinksrt": null_links / 100,
        "domain_length": len(domain),
        "num_digits": sum(c.isdigit() for c in domain)
    }

    return pd.DataFrame([features])

def predict_url(url):
    print(f"\n[+] Scanning: {url}")
    features_df = extract_features(url)
    features_df = features_df[X.columns]

    prediction = model.predict(features_df)[0]
    if prediction == 1:
        print("[!] ⚠️ This URL is predicted to be PHISHING.")
    else:
        print("[✓] ✅ This URL is predicted to be legitimate.")

    print("\n[+] Indicators:")
    for col in features_df.columns:
        val = features_df[col].iloc[0]
        if val != 0:
            print(f" - {col}: {val}")

if __name__ == "__main__":
    while True:
        url_input = input("\nEnter a URL (or 'exit'): ").strip()
        if url_input.lower() == "exit":
            break
        try:
            predict_url(url_input)
        except Exception as e:
            print(f"[!] Error: {e}")
    

# # Example usage
# test_url = "http://micros0ft-login.bit.ly/secure-update"
# analyze_url(test_url)