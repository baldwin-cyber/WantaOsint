[app]
title = Wanta OSINT
package.name = wantaosint
package.domain = org.wanta.osint

source.dir = ..
source.include_exts = py,png,jpg,jpeg,kv,atlas,ttf,json,ico,md,txt
source.include_patterns = src/wanta_osint/**/*.py, android/assets/*.png, README.md, LICENSE
source.exclude_patterns = .git,.github,tests,build,dist,__pycache__,*.pyc,*.spec,smoke_tmp.py

version = 1.4.0

requirements = python3,kivy==2.3.0,requests,dnspython

orientation = portrait
fullscreen = 0

android.permissions = INTERNET,ACCESS_NETWORK_STATE,READ_CALL_LOG,READ_PHONE_STATE,READ_CONTACTS
android.api = 33
android.minapi = 21
android.ndk_api = 21
android.archs = arm64-v8a,armeabi-v7a
android.allow_backup = True
android.accept_sdk_license = True

# p4a master surumu Python 3.14 recipe'sini getiriyor ve Kivy derlemesi
# Cython API uyumsuzlugu ile kiliyor. v2024.01.21 Python 3.11.5 kullanir ve
# Kivy 2.3.0 ile sorunsuz derlenir. Bu ayar [app] bolumunde olmalidir.
p4a.branch = v2024.01.21

[buildozer]
log_level = 2
warn_on_root = 0
