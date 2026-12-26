# muse-pc-use installer
# Usage: irm -UseBasicParsing https://raw.githubusercontent.com/n3vzery/muse-pc-use/main/install.ps1 | iex
# Pinned install: this script installs exactly $PinnedVersion and
# verifies the exe against $PinnedSha256 below. It never takes the
# newest release and never a prerelease, so an audited copy of this
# script installs the audited binary. To install another version on
# purpose, download this file and run: .\install.ps1 -Version vX.Y.Z
# (the hash then comes from that release's SHA256SUMS.txt).
param(
    [string]$Version = '',
    [string]$ExpectedSha256 = ''
)

$ErrorActionPreference = 'Stop'
$Repo = 'n3vzery/muse-pc-use'
$PinnedVersion = 'v0.10.1'
$PinnedSha256 = 'f1a3223259fbfba5436ecfafec61f03c2aadf2dbfaf306731a15838b89509687'
$InstallDir = Join-Path $env:LOCALAPPDATA 'muse-pc-use'
$ExeName = 'muse-host-agent.exe'
if (-not $Version) { $Version = $PinnedVersion }
if ($Version -notmatch '^v\d+\.\d+\.\d+$') {
    Write-Host "ERROR: Version must look like v1.2.3, got $Version" -ForegroundColor Red
    return
}
$IsPinned = ($Version -eq $PinnedVersion)
if (-not $ExpectedSha256 -and $IsPinned) { $ExpectedSha256 = $PinnedSha256 }

function Fail($Message) {
    Write-Host "ERROR: $Message" -ForegroundColor Red
    return
}

Write-Host "muse-pc-use installer, pinned version $Version" -ForegroundColor Cyan

# 1. Direct asset URLs of the pinned release. No releases list, no
# latest lookup: the version above is the whole decision.
$base = "https://github.com/$Repo/releases/download/$Version"
$assetUrl = "$base/$ExeName"
$sumsUrl = "$base/SHA256SUMS.txt"

# 2. Download to a temp folder and verify the hash before touching anything.
$tempDir = Join-Path $env:TEMP ("muse-pc-use-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tempDir | Out-Null
try {
    $tempExe = Join-Path $tempDir $ExeName
    Invoke-WebRequest -UseBasicParsing $assetUrl -OutFile $tempExe
    # Windows PowerShell 5.1 without -UseBasicParsing returns parsed content
    # or raw bytes for text files, which broke the hash parse. Download the
    # sums file and read it as text instead.
    $tempSums = Join-Path $tempDir 'SHA256SUMS.txt'
    Invoke-WebRequest -UseBasicParsing $sumsUrl -OutFile $tempSums
    $sumsText = Get-Content $tempSums -Raw
    $expected = $null
    if ($sumsText -match ('(?m)^([0-9a-fA-F]{64})\s+\*?' + [regex]::Escape($ExeName) + '\s*$')) {
        $expected = $Matches[1]
    }
    $actual = (Get-FileHash $tempExe -Algorithm SHA256).Hash
    if ($ExpectedSha256 -and $actual -ne $ExpectedSha256.ToUpper()) {
        Fail "Pinned SHA-256 mismatch. Expected $ExpectedSha256, got $actual. Nothing was installed."
        return
    }
    if (-not $expected -or $actual -ne $expected.ToUpper()) {
        Fail "SHA-256 mismatch. Expected $expected, got $actual. Nothing was installed."
        return
    }
    Write-Host "Verified $ExeName $Version, SHA-256 OK ($actual)."

    # 3. Install per-user, no admin rights needed.
    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
    $targetExe = Join-Path $InstallDir $ExeName
    if (Test-Path $targetExe) {
        Get-Process -Name 'muse-host-agent' -ErrorAction SilentlyContinue |
            Where-Object { $_.Path -eq $targetExe } | Stop-Process -Force
        Start-Sleep -Milliseconds 500
    }
    Copy-Item $tempExe $targetExe -Force
    Write-Host "Installed to $targetExe"
} finally {
    Remove-Item $tempDir -Recurse -Force -ErrorAction SilentlyContinue
}

# 4. Desktop shortcut and autostart. The shortcut target is exact,
# double-click starts the agent or opens the dashboard when running.
# Autostart is the per-user HKCU Run entry launching the watchdog.
try {
    $desktop = [Environment]::GetFolderPath('Desktop')
    $shell = New-Object -ComObject WScript.Shell
    $shortcut = $shell.CreateShortcut((Join-Path $desktop 'muse-pc-use.lnk'))
    $shortcut.TargetPath = $targetExe
    $shortcut.Arguments = '--open-dashboard'
    $shortcut.WorkingDirectory = $InstallDir
    $shortcut.IconLocation = "$targetExe,0"
    $shortcut.Description = 'muse-pc-use agent dashboard'
    $shortcut.Save()
    Write-Host "Desktop shortcut created: $(Join-Path $desktop 'muse-pc-use.lnk')"
} catch {
    Write-Host "Desktop shortcut failed: $_" -ForegroundColor Yellow
}
try {
    $runKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
    Set-ItemProperty -Path $runKey -Name 'muse-pc-use' -Value "`"$targetExe`" --watchdog"
    Write-Host 'Autostart enabled (HKCU Run, watchdog first).'
} catch {
    Write-Host "Autostart failed: $_" -ForegroundColor Yellow
}

# 5. Start the agent detached and hidden, so closing this PowerShell
# window does not take the agent down with it. The pairing key and all
# controls live in the dashboard, the console window is not needed.
Start-Process $targetExe -WindowStyle Hidden

# 5. Verify the dashboard answers before claiming success.
$dashboard = 'http://127.0.0.1:8765/'
$ready = $false
foreach ($attempt in 1..15) {
    try {
        $null = Invoke-WebRequest -UseBasicParsing $dashboard -TimeoutSec 2
        $ready = $true
        break
    } catch {
        Start-Sleep -Seconds 1
    }
}
if ($ready) {
    Write-Host 'Agent started and dashboard verified. Opening it for pairing.' -ForegroundColor Green
    Start-Process $dashboard
} else {
    Write-Host "Agent installed but the dashboard did not answer at $dashboard yet." -ForegroundColor Yellow
    Write-Host "Start it manually: Start-Process `"$targetExe`""
}
Write-Host "Dashboard: $dashboard"
Write-Host 'Connection: Tailscale Serve is the working transport (see docs/CONNECT.md).'
Write-Host 'In the dashboard: copy the pairing key into the Muse custom connector card. Never paste the key in chat.'
