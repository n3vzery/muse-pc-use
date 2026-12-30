//! Self-update from GitHub releases of n3vzery/muse-pc-use.
//!
//! Trust rules: download URLs are constructed here from a validated
//! tag, never taken from API payloads; the exe is SHA-256 verified
//! against the release SHA256SUMS.txt before anything is touched;
//! downgrades are refused unless explicitly allowed. Nothing installs
//! silently: a dashboard click or an approved self_update tool call
//! starts it, the launch check only reports availability.
//!
//! Swap on Windows: the running exe is renamed aside to
//! muse-host-agent.prev.exe (allowed for a running image), the
//! verified exe moves into place, and a detached PowerShell
//! watchdog waits for this process to exit, starts the new
//! agent, and polls the dashboard for the new version. If the new
//! agent does not answer in time, the watchdog restores the old exe
//! and starts it. The prev exe is then kept for 7 days under the
//! transactional update journal below, which also rolls back a
//! new version that never reaches first health. Turbo resets to
//! Approve on restart by design and the terminal session dies
//! with the old process.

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

// ------------------------------------------------------------------
// Transactional update journal (v0.13).
//
// update-journal.json in the agent dir records one update attempt:
// from/to versions, the current stage and unix timestamps, written
// atomically (temp file + sync + rename, see config::atomic_write)
// at every stage transition, so a crash or power loss at any point
// leaves a truthful record instead of a guess.
//
// Stages, forward only: started -> downloaded -> verified ->
// swapped -> first-health-ok. rolled-back is terminal and reachable
// only from swapped. The previous exe is kept next to the agent as
// muse-host-agent.prev.exe (kept-at timestamp in the journal) for
// 7 days after a healthy update, then pruned at startup.
//
// Rollback decision, deliberately conservative. The PowerShell
// update watchdog already rolls back when the new agent does not
// answer within about 30 s of the swap. This journal covers the
// slower failures that watchdog cannot see: the new version starts,
// answers once, then crashes before proving a clean startup, or the
// PC reboots mid-first-boot. Rules:
// - Only a journal in stage swapped (never reached first-health-ok)
//   with the prev exe still present can roll back.
// - A boot marker (update/first-boot.marker) is written on the
//   first startup of the new version. Finding that marker still
//   present at a later startup, older than the health deadline,
//   means a previous boot of the new version died before health-ok:
//   that is the crash evidence. Journal age alone is NOT evidence:
//   the PC may simply have been off since the swap, and rolling
//   back a version that was never tried would be wrong. A fresh
//   marker (inside the deadline) also does nothing, because a
//   duplicate launch can race the real first boot.
// - At most one rollback per journal: stage rolled-back plus the
//   rollback_done flag are recorded before the exe swap, so even a
//   crash mid-rollback cannot loop. The restored prev version then
//   starts under the supervisor watchdog as usual; this process
//   exits so the watchdog owns the restart.
// - first-health-ok is written by the new version after it binds
//   its port and completes agent startup (main.rs hook), matching
//   the to_version in the journal. A version mismatch never marks
//   health and never rolls back: some other binary is running.

use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// How long the prev exe is kept after a healthy update.
pub const PREV_EXE_KEEP_SECS: u64 = 7 * 24 * 60 * 60;
/// A first boot that has not reached health-ok within this window
/// counts as failed. Generous: binding a port and starting the
/// tray takes seconds, even on a slow PC.
pub const FIRST_HEALTH_DEADLINE_SECS: u64 = 180;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum UpdateStage {
    Started,
    Downloaded,
    Verified,
    Swapped,
    FirstHealthOk,
    RolledBack,
}

impl UpdateStage {
    fn rank(self) -> u8 {
        match self {
            UpdateStage::Started => 0,
            UpdateStage::Downloaded => 1,
            UpdateStage::Verified => 2,
            UpdateStage::Swapped => 3,
            UpdateStage::FirstHealthOk => 4,
            UpdateStage::RolledBack => 4,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateJournal {
    pub from_version: String,
    pub to_version: String,
    pub stage: UpdateStage,
    pub started_at: u64,
    pub updated_at: u64,
    /// File name of the kept previous exe, next to the agent exe.
    #[serde(default)]
    pub prev_exe: Option<String>,
    /// Unix seconds when the prev exe was kept (the swap moment).
    #[serde(default)]
    pub prev_kept_at: Option<u64>,
    /// Set before a rollback swap; guarantees max one rollback.
    #[serde(default)]
    pub rollback_done: bool,
}

impl UpdateJournal {
    pub fn new(from_version: &str, to_version: &str, now: u64) -> Self {
        UpdateJournal {
            from_version: from_version.to_string(),
            to_version: to_version.to_string(),
            stage: UpdateStage::Started,
            started_at: now,
            updated_at: now,
            prev_exe: None,
            prev_kept_at: None,
            rollback_done: false,
        }
    }

    /// Forward-only stage transition. Terminal stages
    /// (first-health-ok, rolled-back) accept no further moves,
    /// and rolled-back is reachable only from swapped.
    pub fn advance(&mut self, stage: UpdateStage, now: u64) -> Result<(), String> {
        let legal = match (self.stage, stage) {
            (UpdateStage::Swapped, UpdateStage::RolledBack) => true,
            (_, UpdateStage::RolledBack) => false,
            (UpdateStage::FirstHealthOk, _) | (UpdateStage::RolledBack, _) => false,
            (from, to) => to.rank() > from.rank(),
        };
        if !legal {
            return Err(format!(
                "update journal: illegal stage transition {:?} -> {:?}",
                self.stage, stage
            ));
        }
        self.stage = stage;
        self.updated_at = now;
        if stage == UpdateStage::RolledBack {
            self.rollback_done = true;
        }
        Ok(())
    }
}

pub fn journal_path(agent_dir: &Path) -> PathBuf {
    agent_dir.join("update-journal.json")
}

fn first_boot_marker(agent_dir: &Path) -> PathBuf {
    agent_dir.join("update").join("first-boot.marker")
}

/// Kept previous exe path: muse-host-agent.prev.exe next to the
/// running exe, whatever directory the agent lives in.
pub fn prev_exe_path(current_exe: &Path) -> PathBuf {
    current_exe.with_file_name("muse-host-agent.prev.exe")
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn read_journal(agent_dir: &Path) -> Option<UpdateJournal> {
    let text = std::fs::read_to_string(journal_path(agent_dir)).ok()?;
    serde_json::from_str(text.trim_start_matches('\u{feff}')).ok()
}

pub fn write_journal(agent_dir: &Path, journal: &UpdateJournal) -> Result<(), String> {
    let text = serde_json::to_string_pretty(journal).map_err(|e| e.to_string())?;
    crate::config::atomic_write(&journal_path(agent_dir), text.as_bytes())
}

/// Record a stage for the update from `from_version` to
/// `to_version`, creating the journal on the first call. A journal
/// for a different update pair is replaced only by a fresh Started
/// record; stray stage writes for another pair are refused so an
/// old journal can never be advanced by accident.
pub fn record_stage(
    agent_dir: &Path,
    from_version: &str,
    to_version: &str,
    stage: UpdateStage,
    now: u64,
) -> Result<UpdateJournal, String> {
    let mut journal = match read_journal(agent_dir) {
        // A fresh Started is a retry: it replaces a journal whose
        // attempt already ended (download/verify failure, rollback,
        // completed update), so the same version pair can be tried
        // again. A swapped journal is a trial boot still pending
        // its verdict; that one is never silently restarted.
        Some(existing)
            if stage == UpdateStage::Started && existing.stage != UpdateStage::Swapped =>
        {
            UpdateJournal::new(from_version, to_version, now)
        }
        Some(existing)
            if existing.from_version == from_version && existing.to_version == to_version =>
        {
            existing
        }
        _ if stage == UpdateStage::Started => UpdateJournal::new(from_version, to_version, now),
        _ => {
            return Err(
                "update journal: no journal for this update, refusing stage write".to_string(),
            )
        }
    };
    if stage != UpdateStage::Started || journal.stage != UpdateStage::Started {
        journal.advance(stage, now)?;
    }
    write_journal(agent_dir, &journal)?;
    Ok(journal)
}

/// Record the swap together with the kept prev exe name and the
/// kept-at timestamp the 7-day prune counts from.
pub fn record_swapped(
    agent_dir: &Path,
    from_version: &str,
    to_version: &str,
    prev_exe_name: &str,
    now: u64,
) -> Result<UpdateJournal, String> {
    let mut journal = read_journal(agent_dir)
        .filter(|j| j.from_version == from_version && j.to_version == to_version)
        .ok_or_else(|| "update journal: no journal for this update".to_string())?;
    journal.prev_exe = Some(prev_exe_name.to_string());
    journal.prev_kept_at = Some(now);
    journal.advance(UpdateStage::Swapped, now)?;
    write_journal(agent_dir, &journal)?;
    Ok(journal)
}

/// Pure rollback decision, unit tested. `marker_age_secs` is the
/// age of the first-boot marker, None when no marker exists (the
/// new version has not booted yet, or health-ok cleared it).
pub fn should_rollback(
    journal: &UpdateJournal,
    prev_exe_exists: bool,
    marker_age_secs: Option<u64>,
) -> bool {
    journal.stage == UpdateStage::Swapped
        && !journal.rollback_done
        && prev_exe_exists
        && matches!(marker_age_secs, Some(age) if age > FIRST_HEALTH_DEADLINE_SECS)
}

/// Pure prune decision: the prev exe goes away once it is older
/// than the keep window, but never while a swapped journal still
/// awaits first health, because rollback may still need it.
pub fn should_prune_prev(
    journal: Option<&UpdateJournal>,
    prev_kept_at: Option<u64>,
    now: u64,
) -> bool {
    if let Some(journal) = journal {
        if journal.stage == UpdateStage::Swapped {
            return false;
        }
    }
    match prev_kept_at {
        Some(kept_at) => now.saturating_sub(kept_at) > PREV_EXE_KEEP_SECS,
        None => false,
    }
}

fn file_mtime_unix(path: &Path) -> Option<u64> {
    std::fs::metadata(path)
        .ok()?
        .modified()
        .ok()?
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .map(|d| d.as_secs())
}

/// Prune the prev exe when it outlived the keep window. Age comes
/// from the journal kept-at timestamp, falling back to the file
/// mtime when no journal records it.
pub fn prune_prev_exe(agent_dir: &Path, current_exe: &Path, now: u64) -> bool {
    let prev = prev_exe_path(current_exe);
    if !prev.exists() {
        return false;
    }
    let journal = read_journal(agent_dir);
    let kept_at = journal
        .as_ref()
        .and_then(|j| j.prev_kept_at)
        .or_else(|| file_mtime_unix(&prev));
    if should_prune_prev(journal.as_ref(), kept_at, now) {
        return std::fs::remove_file(&prev).is_ok();
    }
    false
}

/// Startup hook, called by main before config load. Returns true
/// when a rollback was performed and this process must exit so the
/// supervisor watchdog starts the restored prev exe. Also writes
/// the first-boot marker on the trial boot of a swapped update
/// and prunes an expired prev exe. Never panics, never loops:
/// every failure path leaves the running exe alone.
pub fn startup_rollback_check_at(
    agent_dir: &Path,
    current_exe: &Path,
    current_version: &str,
    now: u64,
) -> bool {
    prune_prev_exe(agent_dir, current_exe, now);
    let Some(mut journal) = read_journal(agent_dir) else {
        return false;
    };
    if journal.stage != UpdateStage::Swapped {
        return false;
    }
    // The PowerShell update watchdog may already have rolled the
    // exe back without touching the journal: if the from-version
    // is running again, close the journal as rolled-back and drop
    // the stale trial marker, so a later manual reinstall of the
    // to-version gets a fresh trial instead of an instant rollback.
    if parse_version(current_version) == parse_version(&journal.from_version) {
        if journal.advance(UpdateStage::RolledBack, now).is_ok() {
            let _ = write_journal(agent_dir, &journal);
        }
        let _ = std::fs::remove_file(first_boot_marker(agent_dir));
        return false;
    }
    // Only the new version itself judges its own first boot. If
    // some other version is running (manual reinstall, downgrade),
    // the journal is stale history, not a rollback order.
    if parse_version(current_version) != parse_version(&journal.to_version) {
        return false;
    }
    let marker = first_boot_marker(agent_dir);
    let marker_age = file_mtime_unix(&marker).map(|mtime| now.saturating_sub(mtime));
    let prev = prev_exe_path(current_exe);
    if !should_rollback(&journal, prev.exists(), marker_age) {
        if marker_age.is_none() {
            // Trial boot: leave the marker that a later startup
            // will read as crash evidence if health-ok never lands.
            if let Some(parent) = marker.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            let _ = std::fs::write(&marker, format!("{now}\n"));
        }
        return false;
    }
    // Record rolled-back BEFORE touching exes: max one rollback
    // per journal even if this process dies mid-swap.
    if journal.advance(UpdateStage::RolledBack, now).is_err() {
        return false;
    }
    if write_journal(agent_dir, &journal).is_err() {
        return false;
    }
    let failed = agent_dir.join("update").join("muse-host-agent.exe.failed");
    if let Some(parent) = failed.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = std::fs::remove_file(&failed);
    // Renaming the running image aside is allowed on Windows, the
    // same move perform_update relies on.
    if std::fs::rename(current_exe, &failed).is_err() {
        return false;
    }
    if std::fs::rename(&prev, current_exe).is_err() {
        // Put the new exe back rather than leave no exe at all.
        let _ = std::fs::rename(&failed, current_exe);
        return false;
    }
    let _ = std::fs::remove_file(&marker);
    eprintln!(
        "muse-host-agent: update to {} never reached first health, rolled back to {}",
        journal.to_version, journal.from_version
    );
    true
}

/// main.rs hook: one line before config load, exit on rollback so
/// the supervisor watchdog starts the restored exe.
pub fn startup_rollback_check() -> bool {
    let agent_dir = crate::config_dir();
    let Ok(current_exe) = std::env::current_exe() else {
        return false;
    };
    startup_rollback_check_at(&agent_dir, &current_exe, crate::VERSION, now_unix())
}

/// Health-ok hook, called by main after the port is bound and
/// agent startup completed: the new version proved a clean start.
/// Clears the first-boot marker. No-op without a swapped journal
/// for this version.
pub fn mark_first_health_ok_at(agent_dir: &Path, current_version: &str, now: u64) -> bool {
    let Some(mut journal) = read_journal(agent_dir) else {
        return false;
    };
    if journal.stage != UpdateStage::Swapped
        || parse_version(current_version) != parse_version(&journal.to_version)
    {
        return false;
    }
    if journal.advance(UpdateStage::FirstHealthOk, now).is_err() {
        return false;
    }
    if write_journal(agent_dir, &journal).is_err() {
        return false;
    }
    let _ = std::fs::remove_file(first_boot_marker(agent_dir));
    true
}

/// main.rs hook: one line after watchdog::agent_startup.
pub fn mark_first_health_ok() {
    mark_first_health_ok_at(&crate::config_dir(), crate::VERSION, now_unix());
}

#[cfg(windows)]
fn powershell_to_file(script: &str, timeout_secs: u64) -> Result<(), String> {
    use std::process::{Command, Stdio};
    let mut download = Command::new("powershell.exe");
    crate::console::no_window(&mut download);
    let mut child = download
        .args(["-WindowStyle", "Hidden", "-NoProfile", "-NonInteractive", "-Command", script])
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
         Start-Process -WindowStyle Hidden -FilePath {exe} -ArgumentList '--supervised'\n\
         $ok=$false\n\
         for ($i=0; $i -lt 60; $i++) {{\n\
         \x20 Start-Sleep -Milliseconds 500\n\
         \x20 try {{ $html=(Invoke-WebRequest -UseBasicParsing -TimeoutSec 2 -Uri 'http://127.0.0.1:{port}/').Content; if ($html -match 'Agent {version}') {{ $ok=$true; break }} }} catch {{}}\n\
         }}\n\
         if ($ok) {{ Log 'new agent answering, update ok, prev exe kept for rollback window'; Remove-Item -Force {flag}; Remove-Item -Force $MyInvocation.MyCommand.Path; exit 0 }}\n\
         Log 'new agent did not answer, rolling back'\n\
         Get-Process | Where-Object {{ $_.Path -eq {exe} }} | Stop-Process -Force\n\
         Start-Sleep -Milliseconds 500\n\
         Move-Item -Force {exe} {failed}\n\
         Move-Item -Force {old} {exe}\n\
         Start-Process -WindowStyle Hidden -FilePath {exe} -ArgumentList '--supervised'\n\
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

/// Single-flight guard for perform_update: two parallel calls
/// would race the same download files, journal and exe swap.
/// The server adds its own single-flight at the call site; this
/// one keeps the invariant inside update.rs for every caller.
static UPDATE_IN_FLIGHT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

struct UpdateGuard;

impl UpdateGuard {
    fn acquire() -> Option<Self> {
        UPDATE_IN_FLIGHT
            .compare_exchange(
                false,
                true,
                std::sync::atomic::Ordering::SeqCst,
                std::sync::atomic::Ordering::SeqCst,
            )
            .ok()
            .map(|_| UpdateGuard)
    }
}

impl Drop for UpdateGuard {
    fn drop(&mut self) {
        UPDATE_IN_FLIGHT.store(false, std::sync::atomic::Ordering::SeqCst);
    }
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
    let guard = UpdateGuard::acquire()
        .ok_or_else(|| "update: an update is already in progress".to_string())?;
    let result = perform_update_inner(agent_dir, port, current_version, allow_downgrade);
    if result.is_ok() {
        // The swap landed and this process is about to exit for
        // the watchdog: never allow a second update in-process.
        std::mem::forget(guard);
    }
    result
}

#[cfg(windows)]
fn perform_update_inner(
    agent_dir: &Path,
    port: u16,
    current_version: &str,
    allow_downgrade: bool,
) -> Result<String, String> {
    let current = parse_version(current_version)
        .ok_or_else(|| "update: unparsable current version".to_string())?;
    let release = check_latest(agent_dir)?;
    ensure_installable(current, &release, allow_downgrade)?;
    // Transaction journal first: if it cannot be written, do not
    // start an update that a crash would leave unrecorded.
    let from_version = current_version.trim_start_matches('v').to_string();
    let to_version = release.tag.trim_start_matches('v').to_string();
    record_stage(
        agent_dir,
        &from_version,
        &to_version,
        UpdateStage::Started,
        now_unix(),
    )?;

    let dir = agent_dir.join("update");
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let new_exe = dir.join("muse-host-agent.exe.new");
    let sums_file = dir.join("SHA256SUMS.txt");
    download(&asset_url(&release.tag, "SHA256SUMS.txt")?, &sums_file)?;
    download(&asset_url(&release.tag, "muse-host-agent.exe")?, &new_exe)?;
    record_stage(
        agent_dir,
        &from_version,
        &to_version,
        UpdateStage::Downloaded,
        now_unix(),
    )?;
    let sums = std::fs::read_to_string(&sums_file).map_err(|e| e.to_string())?;
    let bytes = std::fs::read(&new_exe).map_err(|e| e.to_string())?;
    verify_download(&bytes, &sums)?;
    record_stage(
        agent_dir,
        &from_version,
        &to_version,
        UpdateStage::Verified,
        now_unix(),
    )?;

    let current_exe = std::env::current_exe().map_err(|e| e.to_string())?;
    // Pause the supervisor watchdog before the swap: the update
    // watchdog below owns this restart, and a supervisor restart
    // mid-swap would race it. The flag is fresh-checked by the
    // supervisor, removed by the update script, and cleared by
    // the new agent at startup, so it cannot stick.
    crate::watchdog::write_flag(&crate::watchdog::update_flag(agent_dir));
    // The running image becomes the kept prev exe (7-day rollback
    // window, see journal notes above), replacing any prev exe
    // from an older update.
    let old_exe = prev_exe_path(&current_exe);
    let _ = std::fs::remove_file(&old_exe);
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

    // Swap landed. Journal it before handing over; a journal
    // failure here must not strand the restart, the PowerShell
    // watchdog still covers the immediate rollback.
    if let Err(e) = record_swapped(
        agent_dir,
        &from_version,
        &to_version,
        "muse-host-agent.prev.exe",
        now_unix(),
    ) {
        eprintln!("muse-host-agent: update journal swapped record failed: {e}");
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
/// Legacy .old-<pid> names only: muse-host-agent.prev.exe is the
/// journal rollback copy and is pruned by age, never here.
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
    fn update_guard_is_single_flight() {
        let guard = UpdateGuard::acquire().expect("first acquire");
        assert!(UpdateGuard::acquire().is_none());
        drop(guard);
        assert!(UpdateGuard::acquire().is_some());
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
    fn journal_temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "muse-pc-use-journal-test-{name}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn journal_stage_transitions_forward_only() {
        let mut journal = UpdateJournal::new("0.12.0", "0.13.0", 100);
        assert_eq!(journal.stage, UpdateStage::Started);
        journal.advance(UpdateStage::Downloaded, 110).unwrap();
        journal.advance(UpdateStage::Verified, 120).unwrap();
        // Backwards and repeats are refused.
        assert!(journal.advance(UpdateStage::Downloaded, 130).is_err());
        assert!(journal.advance(UpdateStage::Verified, 130).is_err());
        // Rolled-back only from swapped.
        assert!(journal.advance(UpdateStage::RolledBack, 130).is_err());
        journal.advance(UpdateStage::Swapped, 140).unwrap();
        journal.advance(UpdateStage::FirstHealthOk, 150).unwrap();
        assert_eq!(journal.updated_at, 150);
        // Terminal: nothing leaves first-health-ok.
        assert!(journal.advance(UpdateStage::RolledBack, 160).is_err());
        assert!(journal.advance(UpdateStage::Started, 160).is_err());

        let mut failed = UpdateJournal::new("0.12.0", "0.13.0", 100);
        failed.advance(UpdateStage::Swapped, 140).unwrap();
        failed.advance(UpdateStage::RolledBack, 200).unwrap();
        assert!(failed.rollback_done);
        assert!(failed.advance(UpdateStage::FirstHealthOk, 210).is_err());
    }

    #[test]
    fn journal_record_stage_round_trip_atomic() {
        let dir = journal_temp_dir("round-trip");
        // Stage write without a journal for the pair is refused.
        assert!(record_stage(&dir, "0.12.0", "0.13.0", UpdateStage::Verified, 100).is_err());
        record_stage(&dir, "0.12.0", "0.13.0", UpdateStage::Started, 100).unwrap();
        record_stage(&dir, "0.12.0", "0.13.0", UpdateStage::Downloaded, 110).unwrap();
        record_stage(&dir, "0.12.0", "0.13.0", UpdateStage::Verified, 120).unwrap();
        let journal =
            record_swapped(&dir, "0.12.0", "0.13.0", "muse-host-agent.prev.exe", 130).unwrap();
        assert_eq!(journal.stage, UpdateStage::Swapped);
        assert_eq!(journal.prev_kept_at, Some(130));
        let on_disk = read_journal(&dir).unwrap();
        assert_eq!(on_disk.from_version, "0.12.0");
        assert_eq!(on_disk.to_version, "0.13.0");
        assert_eq!(on_disk.started_at, 100);
        // On-disk stage names are the kebab-case spec names.
        let text = std::fs::read_to_string(journal_path(&dir)).unwrap();
        assert!(text.contains("\"stage\": \"swapped\""), "got: {text}");
        // No temp file left behind.
        assert!(!std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .any(|e| e.file_name().to_string_lossy().contains(".tmp-")));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn journal_retry_same_pair_after_failure() {
        let dir = journal_temp_dir("retry");
        record_stage(&dir, "0.12.0", "0.13.0", UpdateStage::Started, 100).unwrap();
        record_stage(&dir, "0.12.0", "0.13.0", UpdateStage::Downloaded, 110).unwrap();
        // Download/verify failure, then retry the same pair.
        let journal = record_stage(&dir, "0.12.0", "0.13.0", UpdateStage::Started, 200).unwrap();
        assert_eq!(journal.stage, UpdateStage::Started);
        assert_eq!(journal.started_at, 200);
        record_stage(&dir, "0.12.0", "0.13.0", UpdateStage::Downloaded, 210).unwrap();
        record_stage(&dir, "0.12.0", "0.13.0", UpdateStage::Verified, 220).unwrap();
        record_swapped(&dir, "0.12.0", "0.13.0", "muse-host-agent.prev.exe", 230).unwrap();
        // Swapped trial pending: a fresh Started must not reset it.
        assert!(record_stage(&dir, "0.12.0", "0.13.0", UpdateStage::Started, 240).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rollback_decision_is_conservative() {
        let mut journal = UpdateJournal::new("0.12.0", "0.13.0", 100);
        // Not swapped yet: never.
        assert!(!should_rollback(&journal, true, Some(10_000)));
        journal.advance(UpdateStage::Swapped, 200).unwrap();
        // No boot marker: new version never tried, age alone is
        // not failure evidence (PC may have been off).
        assert!(!should_rollback(&journal, true, None));
        // Fresh marker: first boot may still be in progress.
        assert!(!should_rollback(&journal, true, Some(10)));
        assert!(!should_rollback(
            &journal,
            true,
            Some(FIRST_HEALTH_DEADLINE_SECS)
        ));
        // Stale marker: a boot died before health-ok.
        assert!(should_rollback(
            &journal,
            true,
            Some(FIRST_HEALTH_DEADLINE_SECS + 1)
        ));
        // No prev exe: nothing to roll back to.
        assert!(!should_rollback(&journal, false, Some(10_000)));
        // Health-ok reached: never.
        let mut healthy = journal.clone();
        healthy.advance(UpdateStage::FirstHealthOk, 300).unwrap();
        assert!(!should_rollback(&healthy, true, Some(10_000)));
        // Already rolled back: max one per journal.
        let mut done = journal.clone();
        done.advance(UpdateStage::RolledBack, 300).unwrap();
        assert!(!should_rollback(&done, true, Some(10_000)));
    }

    #[test]
    fn prev_exe_prune_by_age_never_while_awaiting_health() {
        let kept_at = 1_000_000;
        let mut journal = UpdateJournal::new("0.12.0", "0.13.0", kept_at);
        journal.advance(UpdateStage::Swapped, kept_at).unwrap();
        journal.prev_kept_at = Some(kept_at);
        let after_window = kept_at + PREV_EXE_KEEP_SECS + 1;
        // Swapped and awaiting health: prev exe is untouchable.
        assert!(!should_prune_prev(
            Some(&journal),
            Some(kept_at),
            after_window
        ));
        journal
            .advance(UpdateStage::FirstHealthOk, kept_at + 60)
            .unwrap();
        assert!(!should_prune_prev(
            Some(&journal),
            Some(kept_at),
            kept_at + PREV_EXE_KEEP_SECS
        ));
        assert!(should_prune_prev(
            Some(&journal),
            Some(kept_at),
            after_window
        ));
        // No timestamp known: keep, do not guess.
        assert!(!should_prune_prev(Some(&journal), None, after_window));
        // No journal at all: mtime age decides (passed in as kept_at).
        assert!(should_prune_prev(None, Some(kept_at), after_window));
    }

    #[test]
    fn startup_trial_boot_then_health_ok() {
        let dir = journal_temp_dir("trial-boot");
        let exe = dir.join("muse-host-agent.exe");
        std::fs::write(&exe, "new").unwrap();
        std::fs::write(prev_exe_path(&exe), "old").unwrap();
        record_stage(&dir, "0.12.0", "0.13.0", UpdateStage::Started, 100).unwrap();
        record_swapped(&dir, "0.12.0", "0.13.0", "muse-host-agent.prev.exe", 110).unwrap();
        // First startup of the new version, long after the swap:
        // trial boot, marker written, no rollback.
        let now = 110 + 30 * 24 * 60 * 60;
        assert!(!startup_rollback_check_at(&dir, &exe, "0.13.0", now));
        assert!(first_boot_marker(&dir).exists());
        // Clean startup marks health and clears the marker.
        assert!(mark_first_health_ok_at(&dir, "0.13.0", now + 5));
        assert!(!first_boot_marker(&dir).exists());
        assert_eq!(
            read_journal(&dir).unwrap().stage,
            UpdateStage::FirstHealthOk
        );
        // Later startups: no rollback, prev exe pruned after 7 days
        // from kept-at (already past here).
        assert!(!startup_rollback_check_at(&dir, &exe, "0.13.0", now + 10));
        assert!(
            !prev_exe_path(&exe).exists(),
            "prev exe pruned after keep window"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn startup_rolls_back_once_after_failed_first_boot() {
        let dir = journal_temp_dir("rollback");
        let exe = dir.join("muse-host-agent.exe");
        std::fs::write(&exe, "new-broken").unwrap();
        std::fs::write(prev_exe_path(&exe), "old-good").unwrap();
        record_stage(&dir, "0.12.0", "0.13.0", UpdateStage::Started, 100).unwrap();
        record_swapped(&dir, "0.12.0", "0.13.0", "muse-host-agent.prev.exe", 110).unwrap();
        // Trial boot writes the marker, then the process dies
        // before health-ok. Marker mtime is real now, so judge
        // with a now past the deadline.
        let boot_now = now_unix();
        assert!(!startup_rollback_check_at(&dir, &exe, "0.13.0", boot_now));
        let later = boot_now + FIRST_HEALTH_DEADLINE_SECS + 60;
        assert!(startup_rollback_check_at(&dir, &exe, "0.13.0", later));
        assert_eq!(std::fs::read_to_string(&exe).unwrap(), "old-good");
        assert_eq!(
            std::fs::read_to_string(dir.join("update").join("muse-host-agent.exe.failed")).unwrap(),
            "new-broken"
        );
        let journal = read_journal(&dir).unwrap();
        assert_eq!(journal.stage, UpdateStage::RolledBack);
        assert!(journal.rollback_done);
        // Restored old version starts: no second rollback, ever.
        assert!(!startup_rollback_check_at(
            &dir,
            &exe,
            "0.12.0",
            later + 3600
        ));
        assert_eq!(std::fs::read_to_string(&exe).unwrap(), "old-good");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn health_ok_requires_matching_swapped_version() {
        let dir = journal_temp_dir("health-version");
        record_stage(&dir, "0.12.0", "0.13.0", UpdateStage::Started, 100).unwrap();
        // Not swapped yet.
        assert!(!mark_first_health_ok_at(&dir, "0.13.0", 110));
        record_swapped(&dir, "0.12.0", "0.13.0", "muse-host-agent.prev.exe", 120).unwrap();
        // Wrong running version never marks health.
        assert!(!mark_first_health_ok_at(&dir, "0.12.0", 130));
        assert_eq!(read_journal(&dir).unwrap().stage, UpdateStage::Swapped);
        assert!(mark_first_health_ok_at(&dir, "v0.13.0", 140));
        // Second call is a no-op.
        assert!(!mark_first_health_ok_at(&dir, "0.13.0", 150));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
