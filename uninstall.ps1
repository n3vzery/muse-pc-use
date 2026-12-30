# muse-pc-use uninstaller
# Usage: irm -UseBasicParsing https://raw.githubusercontent.com/n3vzery/muse-pc-use/main/uninstall.ps1 | iex
# Stops the agent and watchdog, removes autostart, the desktop
# shortcut and %LOCALAPPDATA%\muse-pc-use. Nothing else is touched.
# Download this file and run .\uninstall.ps1 -Force to skip the prompt.
param(
    [switch]$Force
)

$ErrorActionPreference = 'Continue'
$InstallDir = Join-Path $env:LOCALAPPDATA 'muse-pc-use'
$ExeName = 'muse-host-agent.exe'
$TargetExe = Join-Path $InstallDir $ExeName

$failed = $false
Write-Host 'muse-pc-use uninstaller' -ForegroundColor Cyan
Write-Host "This removes: the rescue scheduled task, agent and watchdog processes,"
Write-Host "the HKCU Run autostart entry, the desktop shortcut, and $InstallDir."
Write-Host 'Tailscale and its Serve config are not touched.'
if (-not $Force) {
    $answer = Read-Host 'Continue? [y/N]'
    if ($answer -notmatch '^[yY]') {
        Write-Host 'Cancelled, nothing removed.'
        return
    }
}

# 0. Rescue task first: its 5-minute trigger would otherwise
# revive the watchdog in the middle of the uninstall.
$RescueTaskName = 'muse-pc-use rescue'
& schtasks.exe /Query /TN $RescueTaskName 2>$null | Out-Null
if ($LASTEXITCODE -eq 0) {
    & schtasks.exe /Delete /TN $RescueTaskName /F | Out-Null
    if ($LASTEXITCODE -eq 0) {
        Write-Host 'Removed rescue scheduled task.'
    } else {
        $failed = $true
        Write-Host "Rescue task removal failed (schtasks exit $LASTEXITCODE); delete '$RescueTaskName' in Task Scheduler or it will keep reviving the agent." -ForegroundColor Red
    }
} else {
    Write-Host 'No rescue scheduled task.'
}

# 1. Stop agent and watchdog: only processes whose exe is ours.
$procs = Get-Process -Name 'muse-host-agent' -ErrorAction SilentlyContinue |
    Where-Object { $_.Path -eq $TargetExe }
if ($procs) {
    $procs | Stop-Process -Force
    Start-Sleep -Milliseconds 800
    Write-Host "Stopped $($procs.Count) agent/watchdog process(es)."
} else {
    Write-Host 'No agent/watchdog process running from the install dir.'
}

# 2. Autostart: remove the Run value only if it points at our exe.
$runKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
try {
    $current = (Get-ItemProperty -Path $runKey -Name 'muse-pc-use' -ErrorAction Stop).'muse-pc-use'
    if ($current -like "*$TargetExe*") {
        Remove-ItemProperty -Path $runKey -Name 'muse-pc-use'
        Write-Host 'Removed HKCU Run autostart entry.'
    } else {
        Write-Host "HKCU Run entry points elsewhere, left alone: $current"
    }
} catch {
    Write-Host 'No HKCU Run autostart entry.'
}

# 3. Desktop shortcut: remove only if its target is our exe.
$shortcutPath = Join-Path ([Environment]::GetFolderPath('Desktop')) 'muse-pc-use.lnk'
if (Test-Path $shortcutPath) {
    try {
        $shell = New-Object -ComObject WScript.Shell
        $target = $shell.CreateShortcut($shortcutPath).TargetPath
        if ($target -eq $TargetExe) {
            Remove-Item $shortcutPath -Force
            Write-Host "Removed desktop shortcut $shortcutPath"
        } else {
            Write-Host "Desktop shortcut points elsewhere, left alone: $target"
        }
    } catch {
        Write-Host "Desktop shortcut check failed: $_" -ForegroundColor Yellow
    }
} else {
    Write-Host 'No desktop shortcut.'
}

# 4. Install folder: verify the resolved path before deleting.
if (Test-Path $InstallDir) {
    $resolved = (Resolve-Path $InstallDir).Path
    $expected = Join-Path $env:LOCALAPPDATA 'muse-pc-use'
    if ($resolved -ne $expected) {
        Write-Host "Refusing to delete unexpected path: $resolved" -ForegroundColor Red
        exit 1
    }
    Remove-Item $resolved -Recurse -Force -ErrorAction SilentlyContinue
    if (Test-Path $resolved) {
        $failed = $true
        Write-Host "Folder still present (file in use?): $resolved" -ForegroundColor Red
        Write-Host 'Close anything using it and run the uninstaller again.'
    } else {
        Write-Host "Removed folder $resolved"
    }
} else {
    Write-Host 'Install folder already gone.'
}

# Also clear a StartupApproved entry for our autostart name.
$approvedKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run'
try {
    if (Get-ItemProperty -Path $approvedKey -Name 'muse-pc-use' -ErrorAction Stop) {
        Remove-ItemProperty -Path $approvedKey -Name 'muse-pc-use' -ErrorAction Stop
        Write-Host 'Removed StartupApproved entry.'
    }
} catch {
    # No entry, nothing to clear.
}

if ($failed) {
    Write-Host 'muse-pc-use was NOT fully uninstalled.' -ForegroundColor Red
    exit 1
}
Write-Host 'muse-pc-use uninstalled.' -ForegroundColor Green
Write-Host 'Optional: remove the Tailscale Serve entry with: tailscale serve --https=443 off'
