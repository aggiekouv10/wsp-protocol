# Production PowerShell installer for WSP-TP (`wsp.exe` + `wsp.dll` + `wsp.h`).
# Usage: irm https://raw.githubusercontent.com/aggiekouv10/wsp-protocol/main/packaging/install.ps1 | iex
$ErrorActionPreference = "Stop"

$Repo = "aggiekouv10/wsp-protocol"
$Version = if ($env:WSP_VERSION) { $env:WSP_VERSION } else { "latest" }
$InstallDir = if ($env:WSP_INSTALL_DIR) { $env:WSP_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA "wsp" }
$Asset = "wsp-windows-x64.zip"
$BaseUrl = if ($Version -eq "latest") {
    "https://github.com/$Repo/releases/latest/download"
} else {
    "https://github.com/$Repo/releases/download/$Version"
}

$Tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("wsp-install-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $Tmp -Force | Out-Null

try {
    $ZipPath = Join-Path $Tmp $Asset
    $SumsPath = Join-Path $Tmp "SHA256SUMS.txt"
    Write-Host "Downloading $Asset from $BaseUrl..."
    Invoke-WebRequest -Uri "$BaseUrl/$Asset" -OutFile $ZipPath
    Invoke-WebRequest -Uri "$BaseUrl/SHA256SUMS.txt" -OutFile $SumsPath

    $Expected = (Get-Content $SumsPath | Where-Object { $_ -match "\s+$Asset$" } | Select-Object -First 1).Split(" ", [System.StringSplitOptions]::RemoveEmptyEntries)[0].ToLowerInvariant()
    $Actual = (Get-FileHash -Algorithm SHA256 -Path $ZipPath).Hash.ToLowerInvariant()
    if ($Expected -and ($Actual -ne $Expected)) {
        throw "SHA-256 mismatch for $Asset (expected $Expected, got $Actual)"
    }

    Expand-Archive -Path $ZipPath -DestinationPath $Tmp -Force
    $Extracted = Get-ChildItem -Path $Tmp -Directory -Filter "wsp-*" | Select-Object -First 1

    New-Item -ItemType Directory -Path (Join-Path $InstallDir "bin"), (Join-Path $InstallDir "lib"), (Join-Path $InstallDir "include") -Force | Out-Null
    Copy-Item (Join-Path $Extracted.FullName "bin\wsp.exe") (Join-Path $InstallDir "bin\wsp.exe") -Force
    Copy-Item (Join-Path $Extracted.FullName "lib\*") (Join-Path $InstallDir "lib\") -Force
    Copy-Item (Join-Path $Extracted.FullName "include\wsp.h") (Join-Path $InstallDir "include\wsp.h") -Force
    Copy-Item (Join-Path $Extracted.FullName "lib\wsp.dll") (Join-Path $InstallDir "bin\wsp.dll") -Force

    Write-Host "Installed wsp.exe -> $(Join-Path $InstallDir 'bin\wsp.exe')"
    Write-Host "Installed wsp.dll -> $(Join-Path $InstallDir 'lib\wsp.dll')"
    Write-Host "Add $(Join-Path $InstallDir 'bin') to PATH and run 'wsp doctor' to verify."
} finally {
    Remove-Item -Path $Tmp -Recurse -Force -ErrorAction SilentlyContinue
}
