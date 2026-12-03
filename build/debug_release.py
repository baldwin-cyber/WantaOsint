import json, os, requests

home = os.path.expanduser("~")
token = open(os.path.join(home, "Desktop", "github_token.txt"), encoding="utf-8").read().strip()
H = {"Authorization": "Bearer " + token, "Accept": "application/vnd.github+json",
     "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "wanta-osint"}

r = requests.get("https://api.github.com/user", headers=H, timeout=30)
print("scopes:", r.headers.get("X-OAuth-Scopes"))
print("x-accepted:", r.headers.get("X-Accepted-OAuth-Scopes"))

r2 = requests.get("https://api.github.com/repos/baldwin-cyber/WantaOsint/releases/latest", headers=H, timeout=30)
print("release status:", r2.status_code)
if r2.status_code == 200:
    rel = r2.json()
    print("release id:", rel["id"], "url:", rel["html_url"])
    print("upload_url:", rel["upload_url"])
    print("assets:", [(a["name"], a["size"]) for a in rel.get("assets", [])])
    print("upload_perm:", rel.get("permissions"))

r3 = requests.get("https://api.github.com/repos/baldwin-cyber/WantaOsint", headers=H, timeout=30)
print("repo status:", r3.status_code, "private:", r3.json().get("private"), "perms:", r3.json().get("permissions"))
