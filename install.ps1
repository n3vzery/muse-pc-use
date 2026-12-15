# muse-pc-use installer
# Usage: irm https://raw.githubusercontent.com/n3vzery/muse-pc-use/main/install.ps1 | iex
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
    $release = Invoke-RestMethod "https://api.github.com/repos/$Repo/releases/latest" -Headers @{ 'User-Agent' = 'muse-pc-use-installer' }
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
    Invoke-WebRequest $asset.browser_download_url -OutFile $tempExe
    $sumsText = (Invoke-WebRequest $sums.browser_download_url).Content
    $expected = ($sumsText -split "`n" | Where-Object { $_ -match [regex]::Escape($ExeName) } | Select-Object -First 1) -split '\s+' | Select-Object -First 1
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

# 4. Tailscale is the transport. The agent is reachable only inside the tailnet.
$tailscale = Get-Command tailscale -ErrorAction SilentlyContinue
if (-not $tailscale) {
    Write-Host 'Tailscale not found. Install it from https://tailscale.com/download and sign in, then run this installer again.' -ForegroundColor Yellow
} else {
    Write-Host 'Tailscale found.'
}

# 5. Start the agent and open the local dashboard for pairing.
Start-Process $targetExe
Start-Sleep -Seconds 2
Write-Host 'Agent started. Open the dashboard from the tray icon to pair with Muse.' -ForegroundColor Green
Write-Host 'Next steps only you can do: approve the Muse device in your tailnet, paste the pairing key into the Muse connector card.'
