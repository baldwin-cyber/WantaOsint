import io, os, requests, tarfile, zipfile

home = os.path.expanduser("~")
token = open(os.path.join(home, "Desktop", "github_token.txt"), encoding="utf-8").read().strip()
H = {"Authorization": "Bearer " + token, "Accept": "application/vnd.github+json", "User-Agent": "wanta"}
BASE = "https://api.github.com/repos/baldwin-cyber/WantaOsint"

apk_path = os.path.join(home, "Downloads", "wantaosint-1.0.0-arm64-v8a_armeabi-v7a-debug.apk")
with zipfile.ZipFile(apk_path) as archive:
    private = archive.read("assets/private.tar")
with tarfile.open(fileobj=io.BytesIO(private)) as tar:
    names = tar.getnames()
print("private.tar girdi sayisi:", len(names))
py_files = [n for n in names if n.endswith(".py")]
print("python dosyalari:", len(py_files))
for name in py_files[:12]:
    print("   ", name)
print("kivy var:", any("kivy" in n for n in names))
print("requests var:", any("requests" in n for n in names))
print("dns var:", any("dns" in n for n in names))
