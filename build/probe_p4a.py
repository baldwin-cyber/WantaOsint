import re, requests

API = "https://api.github.com/repos/kivy/python-for-android"
tags = requests.get(API + "/tags?per_page=40", timeout=30).json()
names = [t["name"] for t in tags]
print("TAGS:", names[:25])

def recipe_version(ref):
    url = API + "/contents/pythonforandroid/recipes/python3/__init__.py?ref=" + ref
    r = requests.get(url, timeout=30)
    if r.status_code != 200:
        return None
    import base64
    text = base64.b64decode(r.json()["content"]).decode("utf-8", "ignore")
    m = re.search(r"^version\s*=\s*[\'\"]([^\'\"]+)", text, re.M)
    return m.group(1) if m else "?"

for ref in names[:12]:
    v = recipe_version(ref)
    print("  ", ref, "-> python3", v)

for ref in ["master", "develop"]:
    print("  ", ref, "-> python3", recipe_version(ref))
