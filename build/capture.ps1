$ErrorActionPreference = "Stop"
Add-Type -AssemblyName System.Drawing
Add-Type @"
using System;
using System.Runtime.InteropServices;
public class WinApi {
  [DllImport("user32.dll", SetLastError=true)] public static extern IntPtr FindWindow(string cls, string title);
  [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr hWnd, out RECT rect);
  [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr hWnd);
  [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr hWnd, int cmd);
  [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr hWnd);
  [StructLayout(LayoutKind.Sequential)] public struct RECT { public int Left, Top, Right, Bottom; }
}
"@

$exe = "$env:USERPROFILE\Desktop\WantaOsint.exe"
$p = Start-Process -FilePath $exe -PassThru
$hwnd = [IntPtr]::Zero
for ($i = 0; $i -lt 25; $i++) {
  Start-Sleep -Seconds 2
  foreach ($title in @("Wanta OSINT v1.0.0", "Wanta OSINT")) {
    $h = [WinApi]::FindWindow($null, $title)
    if ($h -ne [IntPtr]::Zero -and [WinApi]::IsWindowVisible($h)) { $hwnd = $h; break }
  }
  if ($hwnd -ne [IntPtr]::Zero) { break }
  if ($p.HasExited) { Write-Output ("EXE KAPANDI kod=" + $p.ExitCode); break }
}
if ($hwnd -eq [IntPtr]::Zero) {
  Write-Output "PENCERE BULUNAMADI"
  if (-not $p.HasExited) { Stop-Process -Id $p.Id -Force }
  exit 1
}
[WinApi]::ShowWindow($hwnd, 3) | Out-Null
[WinApi]::SetForegroundWindow($hwnd) | Out-Null
Start-Sleep -Seconds 3
$rect = New-Object WinApi+RECT
[WinApi]::GetWindowRect($hwnd, [ref]$rect) | Out-Null
$w = $rect.Right - $rect.Left
$h = $rect.Bottom - $rect.Top
Write-Output ("PENCERE: {0}x{1}" -f $w, $h)
$bmp = New-Object System.Drawing.Bitmap $w, $h
$gfx = [System.Drawing.Graphics]::FromImage($bmp)
$gfx.CopyFromScreen($rect.Left, $rect.Top, 0, 0, (New-Object System.Drawing.Size($w, $h)))
$out = "$env:USERPROFILE\Desktop\WantaOsint\build\gui_screenshot.png"
$bmp.Save($out, [System.Drawing.Imaging.ImageFormat]::Png)
$gfx.Dispose(); $bmp.Dispose()
if (-not $p.HasExited) { Stop-Process -Id $p.Id -Force }
Write-Output ("KAYDEDILDI: {0}" -f $out)
