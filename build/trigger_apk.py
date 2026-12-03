import os, time, json, requests

home = os.path.expanduser("~")
token = open(os.path.join(home, "Desktop", "github_token.txt"), encoding="utf-8").read().strip()
H = {"Authorization": "Bearer " + token, "Accept": "application/vnd.github+json",
     "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "wanta-osint"}
BASE = "https://api.github.com/repos/baldwin-cyber/WantaOsint"

# 1) workflow dosyasi repoda var mi (push sonrasi gorunur mu)
r = requests.get(BASE + "/contents/.github/workflows/apk.yml", headers=H, timeout=30)
print("workflow dosyasi:", r.status_code)

# 2) tetikle
d = requests.post(BASE + "/actions/workflows/apk.yml/dispatches", headers=H,
                  json={"ref": "main", "inputs": {"tag": "v1.0.0"}}, timeout=30)
print("dispatch:", d.status_code, d.text[:200])

time.sleep(6)
runs = requests.get(BASE + "/actions/workflows/apk.yml/runs?per_page=5", headers=H, timeout=30)
print("runs:", runs.status_code)
if runs.status_code == 200:
    for item in runs.json().get("workflow_runs", []):
        print("  run id:", item["id"], "| status:", item["status"], "| conclusion:", item["conclusion"],
              "| event:", item["event"], "|", item["html_url"])
