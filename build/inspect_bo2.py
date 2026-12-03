import glob, os, re, tarfile, tempfile

path = glob.glob(os.path.join(tempfile.gettempdir(), "bo150", "buildozer-1.5.0.tar.gz"))[0]
tar = tarfile.open(path)
member = [m for m in tar.getmembers() if m.name.endswith("buildozer/__init__.py")][0]
text = tar.extractfile(member).read().decode("utf-8", "ignore")
lines = text.splitlines()

print("=== 400-460 arasi ===")
for i in range(399, min(465, len(lines))):
    print("  ", i + 1, lines[i].rstrip()[:170])

print("=== clone cagrilari ===")
for i, line in enumerate(lines):
    if "clone" in line:
        for j in range(max(0, i - 12), i + 4):
            print("  ", j + 1, lines[j].rstrip()[:170])
        print("  ---")
