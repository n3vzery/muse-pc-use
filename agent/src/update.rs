//! Self-update from GitHub releases of n3vzery/muse-pc-use.
//!
//! Trust rules: download URLs are constructed here from a validated
//! tag, never taken from API payloads; the exe is SHA-256 verified
//! against the release SHA256SUMS.txt before anything is touched;
//! downgrades are refused unless explicitly allowed. Nothing installs
//! silently: a dashboard click or an approved self_update tool call
//! starts it, the launch check only reports availability.
//!
//! Swap on Windows: the running exe is renamed aside (allowed for a
//! running image), the verified exe moves into place, and a detached
//! PowerShell watchdog waits for this process to exit, starts the new
//! agent, and polls the dashboard for the new version. If the new
//! agent does not answer in time, the watchdog restores the old exe
//! and starts it. Turbo resets to Approve on restart by design and
//! the terminal session dies with the old process.

use sha2::{Digest, Sha256};
use std::path::Path;

pub const RELEASES_API: &str =
    "https://api.github.com/repos/n3vzery/muse-pc-use/releases?per_page=5";
const DOWNLOAD_BASE: &str = "https://github.com/n3vzery/muse-pc-use/releases/download";
const MAX_EXE_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq)]
pub struct Release {
    pub tag: String,
    pub version: (u64, u64, u64),
}

/// Parse "v0.4.1" or "0.4.1" into a comparable triple.
pub fn parse_version(text: &str) -> Option<(u64, u64, u64)> {
    let core = text.trim().trim_start_matches('v');
    let core = core.split(['-', '+']).next()?;
    let mut parts = core.split('.');
    let major: u64 = parts.next()?.parse().ok()?;
    let minor: u64 = parts.next()?.parse().ok()?;
    let patch: u64 = parts.next()?.parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

/// A tag is safe to embed in a pinned download URL only if it is a
/// plain version tag: no slashes, no dots-only tricks, no spaces.
pub fn valid_tag(tag: &str) -> bool {
    tag.len() <= 32
        && tag.starts_with('v')
        && parse_version(tag).is_some()
        && tag
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
}

pub fn asset_url(tag: &str, asset: &str) -> Result<String, String> {
    if !valid_tag(tag) {
        return Err(format!(
            "bad_request: refusing untrusted release tag: {tag}"
        ));
    }
    if asset != "muse-host-agent.exe" && asset != "SHA256SUMS.txt" {
        return Err("bad_request: unknown release asset".to_string());
    }
    Ok(format!("{DOWNLOAD_BASE}/{tag}/{asset}"))
}

/// Pick the freshest non-draft release (prereleases included, the
/// installer does the same; /releases/latest would skip them).
pub fn select_release(api_json: &serde_json::Value) -> Result<Release, String> {
    // Windows PowerShell 5.1 ConvertTo-Json shapes seen live: a plain
    // array, a single object (one-element array unwrapped), and an
    // object wrapping the array as {"value": [...], "Count": n}.
    let single;
    let list: &[serde_json::Value] = if let Some(array) = api_json.as_array() {
        array
    } else if let Some(array) = api_json.get("value").and_then(|v| v.as_array()) {
        array
    } else if api_json.get("tag_name").is_some() {
        single = [api_json.clone()];
        &single
    } else {
        return Err("update check: unexpected GitHub response".to_string());
    };
    for item in list {
        if item.get("draft").and_then(|v| v.as_bool()).unwrap_or(false) {
            continue;
        }
        let tag = item
            .get("tag_name")
            .and_then(|v| v.as_str())
            .unwrap_or_default();
        if let Some(version) = parse_version(tag) {
            if valid_tag(tag) {
                return Ok(Release {
                    tag: tag.to_string(),
                    version,
                });
            }
        }
    }
    Err("update check: no usable release found".to_string())
}

/// Decide whether installing `release` over `current` is allowed.
pub fn ensure_installable(
    current: (u64, u64, u64),
    release: &Release,
    allow_downgrade: bool,
) -> Result<(), String> {
    if release.version > current {
        return Ok(());
    }
    if release.version == current {
        return Err(format!("bad_request: {} is already installed", release.tag));
    }
    if allow_downgrade {
        return Ok(());
    }
    Err(format!(
        "bad_request: refusing downgrade to {} without allow_downgrade",
        release.tag
    ))
}

/// Expected exe hash from a SHA256SUMS.txt body.
pub fn expected_hash(sums: &str) -> Option<String> {
    for line in sums.lines() {
        let mut parts = line.split_whitespace();
        let hash = parts.next()?;
        let name = parts.next().unwrap_or_default().trim_start_matches('*');
        if name == "muse-host-agent.exe"
            && hash.len() == 64
            && hash.chars().all(|c| c.is_ascii_hexdigit())
        {
            return Some(hash.to_lowercase());
        }
    }
    None
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    crate::hex(&Sha256::digest(bytes))
}

/// Verify downloaded bytes before they touch the install location.
pub fn verify_download(bytes: &[u8], sums: &str) -> Result<String, String> {
    if bytes.len() as u64 > MAX_EXE_BYTES || bytes.len() < 1024 {
        return Err("update: downloaded exe has an implausible size".to_string());
    }
    if !bytes.starts_with(b"MZ") {
        return Err("update: downloaded file is not a Windows exe".to_string());
    }
    let expected = expected_hash(sums)
        .ok_or_else(|| "update: SHA256SUMS.txt has no muse-host-agent.exe entry".to_string())?;
    let actual = sha256_hex(bytes);
    if actual != expected {
        return Err(format!(
            "update: SHA-256 mismatch, expected {expected}, got {actual}; nothing installed"
        ));
    }
    Ok(actual)
}

#[cfg(windows)]
fn powershell_to_file(script: &str, timeout_secs: u64) -> Result<(), String> {
    use std::process::{Command, Stdio};
    let mut child = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("update: start PowerShell: {e}"))?;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(timeout_secs);
    loop {
        match child.try_wait() {
            Ok(Some(status)) if status.success() => return Ok(()),
            Ok(Some(status)) => return Err(format!("update: download failed: {status}")),
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    let _ = child.kill();
                    return Err("update: download timed out".to_string());
                }
                std::thread::sleep(std::time::Duration::from_millis(250));
            }
            Err(e) => return Err(format!("update: download wait: {e}")),
        }
    }
}

fn ps_quote(path: &Path) -> String {
    format!("'{}'", path.display().to_string().replace('\'', "''"))
}

/// PowerShell script that writes the reduced releases list to `file`.
///
/// The assignment to $r is load-bearing on Windows PowerShell 5.1:
/// Invoke-RestMethod returns the JSON array as one object, so piping
/// it straight into Select-Object yields {"tag_name":null,...}
/// (live bug in v0.4.2, update_check "no usable release found").
/// Assigning first, then ForEach-Object, enumerates properly.
/// Verified live on the user PC 2026-12-15; do not simplify.
fn check_script(file: &Path) -> String {
    format!(
        "$ProgressPreference='SilentlyContinue'; $r = Invoke-RestMethod -Uri '{RELEASES_API}' -Headers @{{'User-Agent'='muse-pc-use'}}; $r | ForEach-Object {{ [pscustomobject]@{{tag_name=$_.tag_name; draft=$_.draft}} }} | ConvertTo-Json | Set-Content -Encoding utf8 {}",
        ps_quote(file)
    )
}

/// Fetch the releases list. No HTTP crate in the agent; PowerShell is
/// already a hard dependency, same as the cloudflared download.
#[cfg(windows)]
pub fn check_latest(agent_dir: &Path) -> Result<Release, String> {
    let dir = agent_dir.join("update");
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let file = dir.join("releases.json");
    let script = check_script(&file);
    powershell_to_file(&script, 30)?;
    let text = std::fs::read_to_string(&file).map_err(|e| e.to_string())?;
    let value: serde_json::Value =
        serde_json::from_str(text.trim_start_matches('\u{feff}')).map_err(|e| e.to_string())?;
    select_release(&value)
}

#[cfg(not(windows))]
pub fn check_latest(_agent_dir: &Path) -> Result<Release, String> {
    Err("self-update is Windows only".to_string())
}

#[cfg(windows)]
fn download(url: &str, target: &Path) -> Result<(), String> {
    let script = format!(
        "$ProgressPreference='SilentlyContinue'; Invoke-WebRequest -UseBasicParsing -Uri '{url}' -OutFile {}",
        ps_quote(target)
    );
    powershell_to_file(&script, 300)
}

/// Watchdog script text. Extracted so tests can pin its shape.
///
/// Live failure 2026-12-15 (0.4.3 to 0.4.4): the swap succeeded but
/// the agent never restarted and the user relaunched it by hand.
/// Evidence on the PC: watchdog.ps1 still present, no .failed exe,
/// new exe in place. Cause, reproduced on that PC: the default
/// execution policy is Restricted (all scopes Undefined), so
/// `powershell -File watchdog.ps1` is refused before line one runs.
/// spawn_watchdog therefore passes -ExecutionPolicy Bypass, process
/// scope only, which changes nothing on the machine. The script
/// also logs each step to watchdog.log so a future failure leaves
/// evidence instead of silence.
#[allow(clippy::too_many_arguments)]
fn watchdog_script(
    pid: u32,
    exe: &Path,
    old: &Path,
    failed: &Path,
    log: &Path,
    flag: &Path,
    port: u16,
    version: &str,
) -> String {
    format!(
        "$ErrorActionPreference='SilentlyContinue'\n\
         function Log($m) {{ Add-Content -Encoding utf8 {log} ((Get-Date -Format o) + ' ' + $m) }}\n\
         Log 'watchdog start, waiting for old agent pid {pid}'\n\
         Wait-Process -Id {pid} -Timeout 30\n\
         Log 'old agent exited, starting new agent'\n\
         Start-Process -FilePath {exe}\n\
         $ok=$false\n\
         for ($i=0; $i -lt 60; $i++) {{\n\
         \x20 Start-Sleep -Milliseconds 500\n\
         \x20 try {{ $html=(Invoke-WebRequest -UseBasicParsing -TimeoutSec 2 -Uri 'http://127.0.0.1:{port}/').Content; if ($html -match 'Agent {version}') {{ $ok=$true; break }} }} catch {{}}\n\
         }}\n\
         if ($ok) {{ Log 'new agent answering, update ok'; Remove-Item -Force {flag}; Remove-Item -Force {old}; Remove-Item -Force $MyInvocation.MyCommand.Path; exit 0 }}\n\
         Log 'new agent did not answer, rolling back'\n\
         Get-Process | Where-Object {{ $_.Path -eq {exe} }} | Stop-Process -Force\n\
         Start-Sleep -Milliseconds 500\n\
         Move-Item -Force {exe} {failed}\n\
         Move-Item -Force {old} {exe}\n\
         Start-Process -FilePath {exe}\n\
         Log 'rollback started'\n\
         Remove-Item -Force {flag}\n\
         Remove-Item -Force $MyInvocation.MyCommand.Path\n",
        pid = pid,
        exe = ps_quote(exe),
        old = ps_quote(old),
        failed = ps_quote(failed),
        log = ps_quote(log),
        flag = ps_quote(flag),
        port = port,
        version = version,
    )
}

/// Spawn the watchdog so it survives this process exiting.
///
/// Live failure 2026-12-15 (0.4.5 to 0.5.0): swap ok, watchdog.ps1
/// present, no watchdog.log, agent never restarted. Reproduced on
/// that PC with a minimal Rust spawner: CREATE_NO_WINDOW plus the
/// detached flag plus CREATE_NEW_PROCESS_GROUP spawns PowerShell
/// successfully, but the script never runs, PowerShell dies during
/// host init with no console at all. Dropping the detached flag
/// (CREATE_NO_WINDOW still hides it) runs and survives the parent
/// exiting, verified live. CREATE_BREAKAWAY_FROM_JOB additionally
/// escapes a kill-on-close job if the agent was started inside
/// one; if breakaway is denied, retry without it. Stdio is null
/// so no inherited console or pipe handles leak into the child.
/// After spawning, wait for the script's first log line; a child
/// that exits or stays silent is retried once, then reported.
#[cfg(windows)]
fn spawn_watchdog(watchdog: &Path, log: &Path) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
    const CREATE_BREAKAWAY_FROM_JOB: u32 = 0x0100_0000;
    let powershell = std::env::var_os("SystemRoot")
        .map(|root| {
            Path::new(&root)
                .join("System32")
                .join("WindowsPowerShell")
                .join("v1.0")
                .join("powershell.exe")
        })
        .filter(|path| path.exists())
        .unwrap_or_else(|| Path::new("powershell.exe").to_path_buf());
    let _ = std::fs::remove_file(log);
    let mut last_error = String::new();
    for flags in [
        CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP | CREATE_BREAKAWAY_FROM_JOB,
        CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP,
    ] {
        let mut child = match Command::new(&powershell)
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-WindowStyle",
                "Hidden",
                "-File",
            ])
            .arg(watchdog)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(flags)
            .spawn()
        {
            Ok(child) => child,
            Err(e) => {
                last_error = format!("update: start watchdog: {e}");
                continue;
            }
        };
        // The script logs before waiting for this process to exit,
        // so a live watchdog proves itself within a few seconds.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            if log.exists() {
                return Ok(());
            }
            match child.try_wait() {
                Ok(Some(status)) => {
                    last_error = format!("update: watchdog exited early: {status}");
                    break;
                }
                Ok(None) if std::time::Instant::now() < deadline => {
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
                Ok(None) => {
                    // Alive but no log yet; it owns the restart now,
                    // a second watchdog would race it. Accept it.
                    return Ok(());
                }
                Err(e) => {
                    last_error = format!("update: watchdog wait: {e}");
                    break;
                }
            }
        }
    }
    Err(last_error)
}

/// Download, verify, swap, and hand over to the watchdog. On success
/// the caller schedules this process to exit; the watchdog starts the
/// new agent (or rolls back). Returns the installed tag.
#[cfg(windows)]
pub fn perform_update(
    agent_dir: &Path,
    port: u16,
    current_version: &str,
    allow_downgrade: bool,
) -> Result<String, String> {
    let current = parse_version(current_version)
        .ok_or_else(|| "update: unparsable current version".to_string())?;
    let release = check_latest(agent_dir)?;
    ensure_installable(current, &release, allow_downgrade)?;

    let dir = agent_dir.join("update");
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let new_exe = dir.join("muse-host-agent.exe.new");
    let sums_file = dir.join("SHA256SUMS.txt");
    download(&asset_url(&release.tag, "SHA256SUMS.txt")?, &sums_file)?;
    download(&asset_url(&release.tag, "muse-host-agent.exe")?, &new_exe)?;
    let sums = std::fs::read_to_string(&sums_file).map_err(|e| e.to_string())?;
    let bytes = std::fs::read(&new_exe).map_err(|e| e.to_string())?;
    verify_download(&bytes, &sums)?;

    let current_exe = std::env::current_exe().map_err(|e| e.to_string())?;
    // Pause the supervisor watchdog before the swap: the update
    // watchdog below owns this restart, and a supervisor restart
    // mid-swap would race it. The flag is fresh-checked by the
    // supervisor, removed by the update script, and cleared by
    // the new agent at startup, so it cannot stick.
    crate::watchdog::write_flag(&crate::watchdog::update_flag(agent_dir));
    let old_exe = current_exe.with_extension(format!("exe.old-{}", std::process::id()));
    // Rename the running image aside, move the verified one in.
    std::fs::rename(&current_exe, &old_exe)
        .map_err(|e| format!("update: cannot move running exe aside: {e}"))?;
    if let Err(e) = std::fs::rename(&new_exe, &current_exe) {
        // Cross-volume rename can fail; copy, then verify size.
        let copied = std::fs::copy(&new_exe, &current_exe)
            .map_err(|copy_err| format!("update: install failed: {e} / {copy_err}"));
        if let Err(message) = copied {
            let _ = std::fs::rename(&old_exe, &current_exe);
            return Err(message);
        }
        let _ = std::fs::remove_file(&new_exe);
    }

    let version_text = release.tag.trim_start_matches('v').to_string();
    let watchdog = dir.join("watchdog.ps1");
    let script = watchdog_script(
        std::process::id(),
        &current_exe,
        &old_exe,
        &dir.join("muse-host-agent.exe.failed"),
        &dir.join("watchdog.log"),
        &crate::watchdog::update_flag(agent_dir),
        port,
        &version_text,
    );
    std::fs::write(&watchdog, script).map_err(|e| e.to_string())?;
    spawn_watchdog(&watchdog, &dir.join("watchdog.log"))?;
    Ok(release.tag)
}

#[cfg(not(windows))]
pub fn perform_update(
    _agent_dir: &Path,
    _port: u16,
    _current_version: &str,
    _allow_downgrade: bool,
) -> Result<String, String> {
    Err("self-update is Windows only".to_string())
}

/// Remove stale renamed-aside exes from a finished update. Runs at
/// startup in the new agent, when the old image is no longer running.
pub fn cleanup_old_exes() {
    let Ok(current) = std::env::current_exe() else {
        return;
    };
    let Some(dir) = current.parent() else {
        return;
    };
    let Some(stem) = current.file_name().map(|n| n.to_string_lossy().to_string()) else {
        return;
    };
    if let Ok(read) = std::fs::read_dir(dir) {
        for entry in read.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name.starts_with(&format!("{stem}.old-")) {
                let _ = std::fs::remove_file(entry.path());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_compare_and_tag_validation() {
        assert_eq!(parse_version("v0.4.1"), Some((0, 4, 1)));
        assert!(parse_version("v0.4.1") > parse_version("0.4.0"));
        assert_eq!(parse_version("banana"), None);
        assert!(valid_tag("v0.4.1"));
        assert!(!valid_tag("v0.4.1/../../evil"));
        assert!(!valid_tag("latest"));
        assert!(asset_url("v0.4.1", "muse-host-agent.exe")
            .unwrap()
            .starts_with("https://github.com/n3vzery/muse-pc-use/releases/download/v0.4.1/"));
        assert!(asset_url("v0.4.1", "evil.exe").is_err());
    }

    #[test]
    fn downgrade_and_same_version_refused() {
        let older = Release {
            tag: "v0.3.0".to_string(),
            version: (0, 3, 0),
        };
        assert!(ensure_installable((0, 4, 0), &older, false).is_err());
        assert!(ensure_installable((0, 4, 0), &older, true).is_ok());
        let same = Release {
            tag: "v0.4.0".to_string(),
            version: (0, 4, 0),
        };
        assert!(ensure_installable((0, 4, 0), &same, true).is_err());
    }

    #[test]
    fn hash_mismatch_refused() {
        let mut exe = b"MZ".to_vec();
        exe.resize(2048, 0);
        let good = format!("{}  muse-host-agent.exe\n", sha256_hex(&exe));
        assert!(verify_download(&exe, &good).is_ok());
        let bad = format!("{}  muse-host-agent.exe\n", "0".repeat(64));
        let err = verify_download(&exe, &bad).unwrap_err();
        assert!(err.contains("SHA-256 mismatch"), "got: {err}");
        assert!(verify_download(b"not an exe at all, padded........", &good).is_err());
    }

    #[test]
    fn select_release_skips_drafts_keeps_prereleases() {
        let api = serde_json::json!([
            {"tag_name": "v0.5.0", "draft": true, "prerelease": true},
            {"tag_name": "v0.4.1", "draft": false, "prerelease": true},
            {"tag_name": "v0.4.0", "draft": false, "prerelease": true}
        ]);
        assert_eq!(select_release(&api).unwrap().tag, "v0.4.1");
    }

    #[test]
    fn select_release_handles_powershell_json_shapes() {
        // Single object: ConvertTo-Json unwraps a one-element array.
        let single = serde_json::json!({"tag_name": "v0.4.2", "draft": false});
        assert_eq!(select_release(&single).unwrap().tag, "v0.4.2");
        // Value-wrapped object: Windows PowerShell 5.1 wraps the
        // piped array as {"value": [...], "Count": n} (live bug,
        // update_check 500 on the user PC 2026-12-15).
        let wrapped = serde_json::json!({
            "value": [
                {"tag_name": "v0.4.2", "draft": false},
                {"tag_name": "v0.4.1", "draft": false}
            ],
            "Count": 2
        });
        assert_eq!(select_release(&wrapped).unwrap().tag, "v0.4.2");
        // Drafts still skipped inside the wrapped shape.
        let wrapped_draft = serde_json::json!({
            "value": [
                {"tag_name": "v0.5.0", "draft": true},
                {"tag_name": "v0.4.2", "draft": false}
            ],
            "Count": 2
        });
        assert_eq!(select_release(&wrapped_draft).unwrap().tag, "v0.4.2");
        assert!(select_release(&serde_json::json!({"nope": 1})).is_err());
        // The exact null shape v0.4.2 produced live must refuse.
        let nulls = serde_json::json!({"tag_name": null, "draft": null});
        assert!(select_release(&nulls).is_err());
    }

    #[test]
    fn watchdog_script_shape_and_bypass() {
        // Regression pin for the live 2026-12-15 failure: default
        // Restricted execution policy refused -File watchdog.ps1.
        // The spawn must carry -ExecutionPolicy Bypass (checked in
        // source, spawn is Windows-only) and the script must log,
        // poll the dashboard and roll back on timeout.
        let script = watchdog_script(
            1234,
            Path::new("C:\\agent\\muse-host-agent.exe"),
            Path::new("C:\\agent\\muse-host-agent.exe.old-1234"),
            Path::new("C:\\agent\\update\\muse-host-agent.exe.failed"),
            Path::new("C:\\agent\\update\\watchdog.log"),
            Path::new("C:\\agent\\update\\update-in-flight.flag"),
            8765,
            "0.4.5",
        );
        assert!(script.contains("Wait-Process -Id 1234"));
        assert!(script.contains("Agent 0.4.5"));
        assert!(script.contains("watchdog.log"));
        assert!(script.contains("rolling back"));
        // The supervisor pause flag must be cleared on both the
        // success and the rollback path.
        assert_eq!(script.matches("update-in-flight.flag").count(), 2);
        // Windows CI checks out with CRLF, normalize before matching.
        let source = include_str!("update.rs").replace("\r\n", "\n");
        assert!(
            source.contains("\"-ExecutionPolicy\",") && source.contains("\"Bypass\""),
            "watchdog spawn lost -ExecutionPolicy Bypass"
        );
        // Live 2026-12-15: the detached-process flag made
        // PowerShell die before line one, no log, no restart.
        // Pin the surviving flag set and null stdio.
        assert!(source.contains("CREATE_BREAKAWAY_FROM_JOB"));
        assert!(source.contains("CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP"));
        assert!(
            !source.contains(concat!("DETACHED", "_PROCESS")),
            "watchdog spawn regained the flag that kills PowerShell"
        );
        assert!(source.contains("Stdio::null()"));
    }

    #[test]
    fn check_script_keeps_powershell51_enumeration_form() {
        // Pin the live-verified form: assignment to $r, then
        // ForEach-Object. A direct pipe into Select-Object yields
        // null fields on Windows PowerShell 5.1 (v0.4.2 live bug).
        let script = check_script(Path::new("C:\\tmp\\releases.json"));
        assert!(script.contains("$r = Invoke-RestMethod"), "got: {script}");
        assert!(script.contains("$r | ForEach-Object"), "got: {script}");
        assert!(script.contains("[pscustomobject]@{tag_name=$_.tag_name; draft=$_.draft}"));
        assert!(!script.contains("Select-Object"), "got: {script}");
        assert!(script.contains("Set-Content -Encoding utf8 'C:\\tmp\\releases.json'"));
    }
}
