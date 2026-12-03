import glob, os, re, tarfile, tempfile

path = glob.glob(os.path.join(tempfile.gettempdir(), "bo150", "buildozer-1.5.0.tar.gz"))[0]
tar = tarfile.open(path)
member = [m for m in tar.getmembers() if m.name.endswith("buildozer/__init__.py")][0]
text = tar.extractfile(member).read().decode("utf-8", "ignore")
lines = text.splitlines()

print("=== branch ile ilgili satirlar ===")
for i, line in enumerate(lines):
    if "branch" in line:
        print("  ", i + 1, line.strip()[:170])

print("=== load_config ===")
for i, line in enumerate(lines):
    if "def load_config" in line:
        for item in lines[i:i + 60]:
            print("  ", item.rstrip()[:170])
        break
