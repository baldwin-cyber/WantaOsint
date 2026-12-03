import io, os, tarfile, zipfile

home = os.path.expanduser("~")
apk_path = os.path.join(home, "Downloads", "wantaosint-1.0.0-arm64-v8a_armeabi-v7a-debug.apk")
with zipfile.ZipFile(apk_path) as archive:
    print("APK icindeki tum dosyalar:")
    for name in archive.namelist():
        info = archive.getinfo(name)
        print("   ", name, info.file_size)
    private = archive.read("assets/private.tar")

with tarfile.open(fileobj=io.BytesIO(private)) as tar:
    print("private.tar icerigi:")
    for member in tar.getmembers():
        print("   ", member.name, member.size)
