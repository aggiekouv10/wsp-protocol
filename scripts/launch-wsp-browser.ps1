$ErrorActionPreference = "Stop"
$repo = "C:\Users\Aggie\Desktop\wsp-protcol"
$launchFile = Join-Path $repo "results\wsp_browser_launch.json"

if (-not (Test-Path $launchFile)) {
    Write-Error "Missing $launchFile. Start wsp.exe demo first."
    exit 1
}

$cfg = Get-Content $launchFile -Raw | ConvertFrom-Json
$url = $cfg.browser_tls_url
$pin = $cfg.spki_pin
$profileDir = Join-Path $repo "results\wsp_chrome_app_profile"

$chrome = "C:\Program Files\Google\Chrome\Application\chrome.exe"
if (-not (Test-Path $chrome)) {
    $chrome = "C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"
}

$args = @(
    "--app=$url",
    "--ignore-certificate-errors-spki-list=$pin",
    "--user-data-dir=$profileDir",
    "--no-first-run",
    "--no-default-browser-check",
    "--window-size=1440,940",
    "--window-position=80,40",
    "--new-window"
)

Write-Host "Launching frameless PQ WSP:// Browser ($url)..."
$proc = Start-Process -FilePath $chrome -ArgumentList $args -WindowStyle Normal -PassThru

Add-Type @"
using System;
using System.Runtime.InteropServices;
public static class WinFocus {
    [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr hWnd);
}
"@

# Wait up to 10s for the window handle to appear, then pop it to the foreground
for ($i = 0; $i -lt 40; $i++) {
    Start-Sleep -Milliseconds 250
    $w = Get-Process -Name "chrome","msedge" -ErrorAction SilentlyContinue |
        Where-Object { $_.MainWindowTitle -like "*WSP://*" -and $_.MainWindowHandle -ne 0 } |
        Select-Object -First 1
    if ($w) {
        [WinFocus]::ShowWindow($w.MainWindowHandle, 9) | Out-Null
        [WinFocus]::SetForegroundWindow($w.MainWindowHandle) | Out-Null
        Write-Host "Popped up window PID=$($w.Id) Title='$($w.MainWindowTitle)'"
        break
    }
}

# Keep daemon alive while any process using our WSP profile is still open
while ($true) {
    Start-Sleep -Seconds 2
    $alive = Get-Process -Name "chrome","msedge" -ErrorAction SilentlyContinue |
        Where-Object { $_.MainWindowTitle -like "*WSP://*" }
    if (-not $alive -and $proc.HasExited) {
        break
    }
}
