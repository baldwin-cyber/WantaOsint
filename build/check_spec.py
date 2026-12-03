import base64, os, requests

home = os.path.expanduser("~")
token = open(os.path.join(home, "Desktop", "github_token.txt"), encoding="utf-8").read().strip()
H = {"Authorization": "Bearer " + token, "Accept": "application/vnd.github+json", "User-Agent": "wanta"}
BASE = "https://api.github.com/repos/baldwin-cyber/WantaOsint"

r = requests.get(BASE + "/contents/android/buildozer.spec", headers=H, timeout=30)
print("spec status:", r.status_code)
if r.status_code == 200:
    text = base64.b64decode(r.json()["content"]).decode("utf-8", "ignore")
    print("--- REPO SPEC ---")
    print(text)

print("--- BUILDOZER 1.5.0 p4a.branch KULLANIMI ---")
src = requests.get("https://raw.githubusercontent.com/Buildozer/buildozer/v1.5.0/buildozer/__init__.py", timeout=60)
if src.status_code == 200:
    lines = src.text.splitlines()
    for i, line in enumerate(lines):
        if "p4a.branch" in line or "p4a_commit" in line or "branch" in line and "clone" in line:
            print("  ", i + 1, line.strip())
    for i, line in enumerate(lines):
        if "clone" in line and "p4a" in " ".join(lines[max(0,i-6):i]):
            print("  CTX:", " | ".join(x.strip() for x in lines[max(0,i-8):i+3]))
