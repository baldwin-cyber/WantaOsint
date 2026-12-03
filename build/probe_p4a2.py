import base64, requests, re

API = "https://api.github.com/repos/kivy/python-for-android"

def fetch(path, ref):
    url = API + "/contents/" + path + "?ref=" + ref
    r = requests.get(url, timeout=30)
    if r.status_code != 200:
        return None
    return base64.b64decode(r.json()["content"]).decode("utf-8", "ignore")

for ref in ["v2024.01.21", "v2023.09.16", "master"]:
    print("=====", ref)
    listing = requests.get(API + "/contents/pythonforandroid/recipes/python3?ref=" + ref, timeout=30).json()
    if isinstance(listing, list):
        print("  files:", [item["name"] for item in listing])
    text = fetch("pythonforandroid/recipes/python3/__init__.py", ref)
    if text:
        for line in text.splitlines():
            if re.match(r"^\s*(version|homepage|name)\s*=", line):
                print("   ", line.strip())
    for alt in ["pythonforandroid/recipes/python3/recipe.py"]:
        t2 = fetch(alt, ref)
        if t2:
            for line in t2.splitlines():
                if re.match(r"^\s*(version)\s*=", line):
                    print("   [recipe.py]", line.strip())
    kivy = fetch("pythonforandroid/recipes/kivy/__init__.py", ref)
    if kivy:
        for line in kivy.splitlines():
            if "cython" in line.lower() or "version" in line.lower():
                print("   [kivy]", line.strip()[:160])
