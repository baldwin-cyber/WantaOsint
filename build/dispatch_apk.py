import os, requests, time

home = os.path.expanduser("~")
token = open(os.path.join(home, "Desktop", "github_token.txt"), encoding="utf-8").read().strip()
H = {"Authorization": "Bearer " + token, "Accept": "application/vnd.github+json",
     "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "wanta-osint"}
BASE = "https://api.github.com/repos/baldwin-cyber/WantaOsint"

r = requests.post(BASE + "/actions/workflows/apk.yml/dispatches", headers=H,
                  json={"ref": "main", "inputs": {"tag": "v1.0.0"}}, timeout=30)
print("dispatch:", r.status_code, r.text[:160])
time.sleep(8)
runs = requests.get(BASE + "/actions/workflows/apk.yml/runs?per_page=3", headers=H, timeout=30).json()
for run in runs.get("workflow_runs", []):
    print("RUN", run["id"], run["status"], run["conclusion"], run["event"], run["head_branch"], run["head_sha"][:7])
