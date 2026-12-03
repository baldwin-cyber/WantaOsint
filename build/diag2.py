import base64, io, os, re, zipfile, requests

home = os.path.expanduser("~")
token = open(os.path.join(home, "Desktop", "github_token.txt"), encoding="utf-8").read().strip()
H = {"Authorization": "Bearer " + token, "Accept": "application/vnd.github+json", "User-Agent": "wanta"}
BASE = "https://api.github.com/repos/baldwin-cyber/WantaOsint"
runs = requests.get(BASE + "/actions/runs?per_page=3", headers=H, timeout=30).json()
run = runs["workflow_runs"][0]
print("RUN", run["id"], run["status"], run["conclusion"])
jobs = requests.get(BASE + "/actions/runs/" + str(run["id"]) + "/jobs", headers=H, timeout=30).json()
job = jobs["jobs"][0]
resp = requests.get(BASE + "/actions/jobs/" + str(job["id"]) + "/logs", headers=H, timeout=240)
text = ""
content = resp.content
if content[:2] == b"PK":
    with zipfile.ZipFile(io.BytesIO(content)) as z:
        for item in z.namelist():
            text += z.read(item).decode("utf-8", "ignore")
else:
    text = content.decode("utf-8", "ignore")
lines = [l for l in text.splitlines() if l.strip()]
print("TOPLAM SATIR:", len(lines))

def show(title, pattern, limit=18, tail=False):
    print("=== " + title + " ===")
    hits = [l for l in lines if re.search(pattern, l)]
    picked = hits[-limit:] if tail else hits[:limit]
    for l in picked:
        print("  " + l[:250])

show("P4A SURUMU", r"python-for-android|p4a.*checkout|Recommended android|NDK version")
show("PYTHON INDIRME", r"Downloading hostpython3|Downloading python3 from")
show("CYTHON KURULUMU", r"cython==|Cython~=|Detected supported Cython|Found Cython at")
show("HATA TAIL", r"error:|Error:|ERROR|Command failed|failed to execute|Traceback", 30, tail=True)
