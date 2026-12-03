import os, requests, json

home = os.path.expanduser("~")
token = open(os.path.join(home, "Desktop", "github_token.txt"), encoding="utf-8").read().strip()
H = {"Authorization": "Bearer " + token, "Accept": "application/vnd.github+json",
     "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "wanta-osint"}
BASE = "https://api.github.com/repos/baldwin-cyber/WantaOsint"

runs = requests.get(BASE + "/actions/workflows/apk.yml/runs?per_page=3", headers=H, timeout=30).json()
for run in runs.get("workflow_runs", []):
    print("RUN", run["id"], run["status"], run["conclusion"], run["event"], run["head_branch"], run["head_sha"][:7])

run_id = runs["workflow_runs"][0]["id"]
jobs = requests.get(BASE + "/actions/runs/{}/jobs".format(run_id), headers=H, timeout=30).json()
for job in jobs.get("jobs", []):
    print("JOB:", job["name"], "|", job["status"], "|", job["conclusion"])
    for step in job.get("steps", []):
        print("   -", step["name"], ":", step["status"], step["conclusion"])

rel = requests.get(BASE + "/releases/tags/v1.0.0", headers=H, timeout=30).json()
print("RELEASE assets:", [(a["name"], a["size"]) for a in rel.get("assets", [])])

tree = requests.get(BASE + "/contents/", headers=H, timeout=30).json()
print("REPO ROOT:", [item["name"] for item in tree] if isinstance(tree, list) else tree)
