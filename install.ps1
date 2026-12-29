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
$PinnedVersion = 'v1.1.4'
# Filled from the published v1.1.4 release exe. While empty
# in a future release tag, the pinned install refuses to run
# (fail closed) until the hash follow-up commit lands on main.
$PinnedSha256 = '63dbf7ea9a3dccb875f97806b353194fd8edbe00f65abaa8f947ad33a53dc369'
$InstallDir = Join-Path $env:LOCALAPPDATA 'muse-pc-use'
$ExeName = 'muse-host-agent.exe'
if (-not $Version) { $Version = $PinnedVersion }
if ($Version -notmatch '^v\d+\.\d+\.\d+$') {
    Write-Host "ERROR: Version must look like v1.2.3, got $Version" -ForegroundColor Red
    return
}
$IsPinned = ($Version -eq $PinnedVersion)
if (-not $ExpectedSha256 -and $IsPinned) { $ExpectedSha256 = $PinnedSha256 }
if ($IsPinned -and $ExpectedSha256 -notmatch '^[0-9a-fA-F]{64}$') {
    Write-Host "ERROR: pinned SHA-256 is not filled in this copy of install.ps1." -ForegroundColor Red
    Write-Host 'This happens in a release tag before the hash follow-up commit.'
    Write-Host 'Use the script from main instead: https://raw.githubusercontent.com/n3vzery/muse-pc-use/main/install.ps1'
    Write-Host 'Nothing was installed.'
    return
}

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
    Write-Host "Downloaded $ExeName $Version, SHA-256 OK ($actual). Installing..."

    # Upgrade backup: keep the previous exe next to the new one
    # before anything is stopped or replaced, so a failed copy
    # can restore it and the failure text can say what remains.
    $targetExeEarly = Join-Path $InstallDir $ExeName
    $backupExe = Join-Path $InstallDir ($ExeName + '.bak')
    $hadPrevious = Test-Path $targetExeEarly
    $backupMade = $false
    if ($hadPrevious) {
        try {
            Copy-Item $targetExeEarly $backupExe -Force -ErrorAction Stop
            $backupMade = $true
            Write-Host "Previous exe backed up to $backupExe"
        } catch {
            Fail "Could not back up the previous exe to $backupExe : $_ Nothing was updated."
            return
        }
    }

    # 3. Install per-user, no admin rights needed.
    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
    $targetExe = Join-Path $InstallDir $ExeName
    # A running agent (and its watchdog) locks the exe. Stop only
    # processes from the install dir, wait until they are really
    # gone, and retry the copy: the watchdog may revive the agent
    # between stop and copy. Never claim success on a failed copy.
    $installed = $false
    foreach ($attempt in 1..5) {
        $running = Get-Process -Name 'muse-host-agent' -ErrorAction SilentlyContinue |
            Where-Object { $_.Path -eq $targetExe }
        if ($running) {
            Write-Host "Stopping running agent/watchdog from $InstallDir ..."
            $running | Stop-Process -Force -ErrorAction SilentlyContinue
            foreach ($wait in 1..20) {
                Start-Sleep -Milliseconds 250
                $left = Get-Process -Name 'muse-host-agent' -ErrorAction SilentlyContinue |
                    Where-Object { $_.Path -eq $targetExe }
                if (-not $left) { break }
            }
        }
        try {
            Copy-Item $tempExe $targetExe -Force -ErrorAction Stop
            $installedHash = (Get-FileHash $targetExe -Algorithm SHA256).Hash
            if ($installedHash -ne $actual) { throw "installed hash $installedHash does not match verified $actual" }
            $installed = $true
            break
        } catch {
            Write-Host "Copy attempt $attempt failed: $_" -ForegroundColor Yellow
            Start-Sleep -Seconds 1
        }
    }
    if (-not $installed) {
        $restored = $false
        if ($backupMade -and -not (Test-Path $targetExe)) {
            try {
                Copy-Item $backupExe $targetExe -Force -ErrorAction Stop
                $restored = $true
            } catch {
                Write-Host "Restore of the previous exe also failed: $_" -ForegroundColor Yellow
            }
        }
        if ($restored) {
            Fail "Could not replace $targetExe (file in use?). The previous exe was restored from $backupExe and nothing was updated. Stop the agent from the dashboard (Stop agent and watchdog), then run the installer again."
        } elseif ($hadPrevious -and (Test-Path $targetExe)) {
            Fail "Could not replace $targetExe (file in use?). The previous exe is still in place, a backup is at $backupExe, and nothing was updated. Stop the agent from the dashboard (Stop agent and watchdog), then run the installer again."
        } elseif ($backupMade) {
            Fail "Could not replace $targetExe and it is now missing. The previous exe backup is at $backupExe : copy it back to $targetExe by hand, then run the installer again."
        } else {
            Fail "Could not install $targetExe (file in use?). Nothing was installed. Stop anything using that path, then run the installer again."
        }
        return
    }
    Write-Host "Installed to $targetExe, hash verified on disk."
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
    # Clear a StartupApproved block (Task Manager / Settings
    # Startup disable) so the Run entry really launches at logon.
    $approvedKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run'
    if (Test-Path $approvedKey) {
        $blocked = Get-ItemProperty -Path $approvedKey -Name 'muse-pc-use' -ErrorAction SilentlyContinue
        if ($blocked) {
            Remove-ItemProperty -Path $approvedKey -Name 'muse-pc-use' -ErrorAction Stop
            Write-Host 'Cleared the StartupApproved block on autostart.'
        }
    }
    Write-Host 'Autostart enabled (HKCU Run, watchdog first).'
} catch {
    Write-Host "Autostart failed: $_" -ForegroundColor Yellow
}

# 5. Start the agent detached and hidden, so closing this PowerShell
# window does not take the agent down with it. The pairing key and all
# controls live in the dashboard, the console window is not needed.
Start-Process $targetExe -WindowStyle Hidden

# 6. Verify the answering service is this agent at the
# installed version before claiming success: any HTTP service
# on the port is not enough, the dashboard must name
# muse-pc-use and the version just installed.
$dashboard = 'http://127.0.0.1:8765/'
$versionNumber = $Version.TrimStart('v')
$ready = $false
$sawHttp = $false
foreach ($attempt in 1..15) {
    try {
        $response = Invoke-WebRequest -UseBasicParsing $dashboard -TimeoutSec 2
        $sawHttp = $true
        $body = [string]$response.Content
        if ($body -match 'muse-pc-use' -and $body -match [regex]::Escape($versionNumber)) {
            $ready = $true
            break
        }
        Start-Sleep -Seconds 1
    } catch {
        Start-Sleep -Seconds 1
    }
}
if ($ready) {
    Write-Host "Agent started and dashboard verified as muse-pc-use $Version. Opening it for pairing." -ForegroundColor Green
    Start-Process $dashboard
} elseif ($sawHttp) {
    Write-Host "Something answers at $dashboard but it did not identify as muse-pc-use $Version, so success is not claimed." -ForegroundColor Yellow
    Write-Host 'Another service may hold port 8765, or an older agent is still running. Stop it, then start the installed agent:'
    Write-Host "Start-Process `"$targetExe`""
} else {
    Write-Host "Agent installed but the dashboard did not answer at $dashboard yet." -ForegroundColor Yellow
    Write-Host "Start it manually: Start-Process `"$targetExe`""
}
Write-Host "Dashboard: $dashboard"
Write-Host 'Connection: Tailscale Serve is the working transport (see docs/CONNECT.md).'
Write-Host 'In the dashboard: prefer a scoped client key from the Keys panel for each client (the master pairing key is full access, keys have no expiry, revoke or rotate when done). Paste the key into the Muse custom connector card only, never in chat.'
