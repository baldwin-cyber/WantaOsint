import requests, re

urls = [
  "https://raw.githubusercontent.com/Buildozer/buildozer/v1.5.0/buildozer/__init__.py",
  "https://raw.githubusercontent.com/Buildozer/buildozer/1.5.0/buildozer/__init__.py",
  "https://raw.githubusercontent.com/Buildozer/buildozer/master/buildozer/__init__.py",
]
text = None
for url in urls:
    r = requests.get(url, timeout=60)
    print(url, "->", r.status_code, len(r.text))
    if r.status_code == 200 and text is None:
        text = r.text

if text:
    lines = text.splitlines()
    hits = [i for i, l in enumerate(lines) if "branch" in l]
    print("--- branch satirlari ---")
    for i in hits[:40]:
        print("  ", i + 1, lines[i].strip()[:160])
    print("--- load_config ---")
    start = None
    for i, l in enumerate(lines):
        if "def load_config" in l:
            start = i
            break
    if start is not None:
        for l in lines[start:start + 55]:
            print("  ", l.rstrip()[:160])
