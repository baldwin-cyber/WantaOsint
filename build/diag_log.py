import io, os, zipfile, requests, re

home = os.path.expanduser("~")
token = open(os.path.join(home, "Desktop", "github_token.txt"), encoding="utf-8").read().strip()
H = {"Authorization": "Bearer " + token, "Accept": "application/vnd.github+json", "User-Agent": "wanta"}
BASE = "https://api.github.com/repos/baldwin-cyber/WantaOsint"
runs = requests.get(BASE + "/actions/runs?per_page=3", headers=H, timeout=30).json()
run = runs["workflow_runs"][0]
jobs = requests.get(BASE + "/actions/runs/" + str(run["id"]) + "/jobs", headers=H, timeout=30).json()
job = jobs["jobs"][0]
resp = requests.get(BASE + "/actions/jobs/" + str(job["id"]) + "/logs", headers=H, timeout=180)
text = ""
content = resp.content
if content[:2] == b"PK":
    with zipfile.ZipFile(io.BytesIO(content)) as z:
        for item in z.namelist():
            text += z.read(item).decode("utf-8", "ignore")
else:
    text = content.decode("utf-8", "ignore")
lines = [l for l in text.splitlines() if l.strip()]
def show(title, pattern, limit=25):
    print("=== " + title + " ===")
    hits = [l for l in lines if re.search(pattern, l, re.I)]
    for l in hits[:limit]:
        print("  " + l[:260])
    print("  (toplam " + str(len(hits)) + ")")
show("CYTHON", r"cython", 30)
show("PYTHON RECIPE", r"python3.*(3\.\d+\.\d+|recipe)|Recipe python3", 25)
show("P4A VERSION", r"pythonforandroid|p4a|buildozer 1\.|Version:", 25)
show("BOOTSTRAP", r"bootstrap", 20)
