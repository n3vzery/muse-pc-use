# muse-pc-use installer
# Usage: irm -UseBasicParsing https://raw.githubusercontent.com/n3vzery/muse-pc-use/main/install.ps1 | iex
# Downloads the latest release, verifies SHA-256, installs per-user, starts the agent.

$ErrorActionPreference = 'Stop'
$Repo = 'n3vzery/muse-pc-use'
$InstallDir = Join-Path $env:LOCALAPPDATA 'muse-pc-use'
$ExeName = 'muse-host-agent.exe'

function Fail($Message) {
    Write-Host "ERROR: $Message" -ForegroundColor Red
    return
}

Write-Host 'muse-pc-use installer' -ForegroundColor Cyan

# 1. Find the latest release and its assets.
try {
    # Take the newest release of any kind from the list endpoint.
    # Full releases since v0.5.0; older ones were prereleases, and
    # /releases/latest would have skipped those.
    $releases = Invoke-RestMethod -UseBasicParsing "https://api.github.com/repos/$Repo/releases?per_page=1" -Headers @{ 'User-Agent' = 'muse-pc-use-installer' }
    $release = $releases | Select-Object -First 1
    if (-not $release) { throw 'no releases' }
} catch {
    Fail "No release found for $Repo yet. The project is still in design stage."
    return
}

$asset = $release.assets | Where-Object { $_.name -eq $ExeName } | Select-Object -First 1
$sums = $release.assets | Where-Object { $_.name -eq 'SHA256SUMS.txt' } | Select-Object -First 1
if (-not $asset -or -not $sums) {
    Fail "Release $($release.tag_name) has no $ExeName or SHA256SUMS.txt asset."
    return
}

# 2. Download to a temp folder and verify the hash before touching anything.
$tempDir = Join-Path $env:TEMP ("muse-pc-use-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tempDir | Out-Null
try {
    $tempExe = Join-Path $tempDir $ExeName
    Invoke-WebRequest -UseBasicParsing $asset.browser_download_url -OutFile $tempExe
    # Windows PowerShell 5.1 without -UseBasicParsing returns parsed content
    # or raw bytes for text files, which broke the hash parse. Download the
    # sums file and read it as text instead.
    $tempSums = Join-Path $tempDir 'SHA256SUMS.txt'
    Invoke-WebRequest -UseBasicParsing $sums.browser_download_url -OutFile $tempSums
    $sumsText = Get-Content $tempSums -Raw
    $expected = $null
    if ($sumsText -match ('(?m)^([0-9a-fA-F]{64})\s+\*?' + [regex]::Escape($ExeName) + '\s*$')) {
        $expected = $Matches[1]
    }
    $actual = (Get-FileHash $tempExe -Algorithm SHA256).Hash
    if (-not $expected -or $actual -ne $expected.ToUpper()) {
        Fail "SHA-256 mismatch. Expected $expected, got $actual. Nothing was installed."
        return
    }
    Write-Host "Verified $ExeName $($release.tag_name), SHA-256 OK."

    # 3. Install per-user, no admin rights needed.
    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
    $targetExe = Join-Path $InstallDir $ExeName
    if (Test-Path $targetExe) {
        Get-Process -Name 'muse-host-agent' -ErrorAction SilentlyContinue | Stop-Process -Force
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
