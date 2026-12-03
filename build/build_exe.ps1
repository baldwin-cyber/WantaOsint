# Wanta OSINT - Windows EXE derleme betigi
# Kullanim:  powershell -ExecutionPolicy Bypass -File build\build_exe.ps1

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root

Write-Host "[1/4] Ikonlar uretiliyor..." -ForegroundColor Cyan
python build\make_icon.py

Write-Host "[2/4] PyInstaller calisiyor..." -ForegroundColor Cyan
python -m PyInstaller --clean --noconfirm build\WantaOsint.spec

$Exe = Join-Path $Root "dist\WantaOsint.exe"
if (Test-Path $Exe) {
    Write-Host "[3/4] EXE bulundu: $Exe" -ForegroundColor Green
    Write-Host ("      Boyut: {0:N1} MB" -f ((Get-Item $Exe).Length / 1MB))
} else {
    throw "EXE uretilemedi"
}

Write-Host "[4/4] Masaustune kopyalaniyor..." -ForegroundColor Cyan
$Desktop = [Environment]::GetFolderPath("Desktop")
$Target = Join-Path $Desktop "WantaOsint.exe"
Copy-Item $Exe $Target -Force
Write-Host "Tamam: $Target" -ForegroundColor Green
