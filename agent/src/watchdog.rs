//! Self-reviving watchdog: the same exe run with `--watchdog`.
//!
//! Why it exists: on 2026-12-15 the agent process died while the
//! user was away from the PC. The PC, Chrome and Tailscale stayed
//! alive, health returned 502 through Tailscale Serve, and nothing
//! on the machine could bring the agent back. The watchdog is a
//! tiny supervisor that polls the dashboard on 127.0.0.1 and
//! restarts the agent when it stops answering, dead or hung.
//!
//! Shape, chosen over a second binary or a PowerShell loop: same
//! exe, `--watchdog` mode, so the installer, the self-update swap
//! and the hash verification keep covering exactly one file. The
//! agent spawns the watchdog detached at startup; autostart starts
//! the watchdog, which starts the agent. A named mutex keeps one
//! watchdog per user session, duplicates exit silently.
//!
//! Intentional stop stays stopped for this boot: tray Quit and
//! the dashboard stop button write `watchdog-stop.flag` with the
//! current boot id, the watchdog sees it and exits. A manual
//! agent launch clears the flag, so starting the agent by hand
//! re-arms supervision, and a flag left over from before a reboot
//! is stale and cleared, so autostart can never be silently
//! disabled forever by an old stop. The kill switch to Observe
//! is a mode change and never touches the watchdog. The agent
//! also revives a dead watchdog while it runs, so supervision
//! has no single point of silent failure.
//!
//! Self-update coordination: `perform_update` writes
//! `update/update-in-flight.flag` before the swap, the watchdog
//! pauses while that flag is fresh, and the update PowerShell
//! watchdog owns the restart as before. The new agent clears the
//! flag at startup. When the exe file changes under a running
//! watchdog (an update landed), the watchdog hands over to a
//! fresh `--watchdog` from the new exe once the agent answers, so
//! supervision code updates too instead of running the old image
//! until reboot. Elevated relaunch writes a short grace flag so
//! the watchdog does not race the UAC relaunch.
//!
//! Security: the watchdog binds nothing, polls localhost only and
//! adds no endpoints. It restarts the agent exe next to itself
//! and kills a hung agent only when the pid file points at a
//! process whose image path is that same exe. A local process
//! that can kill the agent can kill the watchdog too; this is
//! crash recovery, not tamper resistance.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const POLL_SECS: u64 = 15;
/// Consecutive failed polls before a restart once the agent has
/// been seen healthy: 3 polls at 15 s means a dead agent is back
/// in about 45 s, a single slow dashboard render never restarts.
const FAIL_THRESHOLD: u32 = 3;
/// Before the first healthy answer (autostart starts the watchdog
/// first) one failed poll is enough to start the agent: cold start
/// must not wait out two poll intervals with nothing running. A
/// duplicate spawn while the agent is already starting is harmless,
/// the second copy waits on --wait-port and exits if the first
/// binds. Update and relaunch pauses still gate this.
const COLD_FAIL_THRESHOLD: u32 = 1;
/// Poll cadence: slow while healthy, fast while the agent is down
/// or starting, so revival lands in about 20 s instead of 45 s
/// without polling a healthy dashboard every two seconds forever.
pub const FAST_POLL_SECS: u64 = 2;

pub fn poll_delay_secs(healthy: bool, paused: bool) -> u64 {
    if healthy {
        POLL_SECS
    } else if paused {
        5
    } else {
        FAST_POLL_SECS
    }
}
/// Crash-loop cap: at most this many restarts per rolling hour,
/// with growing backoff between them, so a broken agent cannot
/// spin the CPU or fill the disk with logs.
const MAX_RESTARTS_PER_HOUR: usize = 10;
const UPDATE_PAUSE_MAX_AGE_SECS: u64 = 600;
const GRACE_MAX_AGE_SECS: u64 = 120;
const LOG_CAP_BYTES: u64 = 256 * 1024;
/// Agent action log (actions.log, appended in main.rs State::log)
/// rotation budget: rotate at 4 MB, keep 3 rotations, so the log
/// family stays under about 16 MB on disk.
pub const LOG_ROTATE_CAP_BYTES: u64 = 4 * 1024 * 1024;
pub const LOG_ROTATIONS: usize = 3;

/// Rotate `path` when it exceeds `cap_bytes`: path -> path.1,
/// path.1 -> path.2, ... keeping `keep` numbered rotations and
/// dropping the oldest. Best effort and silent, like every log
/// write here: a failed rotation must never block the caller.
/// Call before appending. Integration point for actions.log:
/// main.rs State::log, before OpenOptions append, call
/// watchdog::rotate_log_if_needed(&self.log_path,
/// watchdog::LOG_ROTATE_CAP_BYTES, watchdog::LOG_ROTATIONS).
pub fn rotate_log_if_needed(path: &Path, cap_bytes: u64, keep: usize) {
    if keep == 0 {
        return;
    }
    let Ok(meta) = std::fs::metadata(path) else {
        return;
    };
    if meta.len() <= cap_bytes {
        return;
    }
    let rotated = |n: usize| {
        let mut name = path.as_os_str().to_os_string();
        name.push(format!(".{n}"));
        PathBuf::from(name)
    };
    let _ = std::fs::remove_file(rotated(keep));
    for n in (1..keep).rev() {
        let _ = std::fs::rename(rotated(n), rotated(n + 1));
    }
    // Legacy single rotation from before v0.13 (watchdog.log.old):
    // adopt it as the oldest slot instead of orphaning it.
    let mut legacy = path.as_os_str().to_os_string();
    legacy.push(".old");
    let legacy = PathBuf::from(legacy);
    if legacy.exists() {
        if rotated(keep).exists() {
            // Chain already full: the legacy file is the oldest
            // log, dropping it is normal rotation.
            let _ = std::fs::remove_file(&legacy);
        } else {
            let _ = std::fs::rename(&legacy, rotated(keep));
        }
    }
    let _ = std::fs::rename(path, rotated(1));
}

pub fn stop_flag(dir: &Path) -> PathBuf {
    dir.join("watchdog-stop.flag")
}
pub fn grace_flag(dir: &Path) -> PathBuf {
    dir.join("watchdog-grace.flag")
}
pub fn update_flag(dir: &Path) -> PathBuf {
    dir.join("update").join("update-in-flight.flag")
}
pub fn status_path(dir: &Path) -> PathBuf {
    dir.join("watchdog-status.json")
}
pub fn log_path(dir: &Path) -> PathBuf {
    dir.join("watchdog.log")
}
pub fn pid_path(dir: &Path) -> PathBuf {
    dir.join("agent.pid")
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// A flag counts only while fresh, so a stale flag from a crashed
/// update or relaunch can never pause supervision forever.
fn flag_fresh(path: &Path, now: u64, max_age_secs: u64) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    let Ok(modified) = meta.modified() else {
        return false;
    };
    let Ok(modified) = modified.duration_since(UNIX_EPOCH) else {
        return false;
    };
    now.saturating_sub(modified.as_secs()) <= max_age_secs
}

/// Atomic flag write: temp file in the same directory, fsync,
/// rename over the target. A plain fs::write truncates the live
/// flag first, and a watchdog reading it mid-write saw an empty
/// file, called it stale and deleted the intentional stop.
pub fn write_flag_atomic(path: &Path, contents: &str) -> std::io::Result<()> {
    use std::io::Write;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    let write_tmp = |tmp: &Path| -> std::io::Result<()> {
        let mut file = std::fs::File::create(tmp)?;
        file.write_all(contents.as_bytes())?;
        file.sync_all()
    };
    if let Err(e) = write_tmp(&tmp) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    match std::fs::rename(&tmp, path) {
        Ok(()) => Ok(()),
        Err(e) => {
            // Windows rename cannot replace an existing file in
            // some states; one remove-and-retry, still atomic
            // enough because readers treat a fresh missing or
            // unparseable flag conservatively.
            let _ = std::fs::remove_file(path);
            std::fs::rename(&tmp, path).map_err(|_| e)
        }
    }
}

pub fn write_flag(path: &Path) {
    let _ = write_flag_atomic(path, &format!("{}\n", now_unix()));
}

/// Agent startup: a manual launch is intent to run, so clear the
/// stop flag and any stale coordination flags, record the pid for
/// hung-agent recovery, then make sure a watchdog exists.
pub fn agent_startup(dir: &Path, port: u16) {
    let _ = std::fs::remove_file(stop_flag(dir));
    let _ = std::fs::remove_file(update_flag(dir));
    let _ = std::fs::remove_file(grace_flag(dir));
    let _ = std::fs::write(pid_path(dir), format!("{}\n", std::process::id()));
    if std::env::var_os("MUSE_PC_USE_NO_WATCHDOG").is_some()
        || std::env::args().any(|a| a == "--no-watchdog")
    {
        return;
    }
    #[cfg(windows)]
    {
        if let Ok(exe) = std::env::current_exe() {
            let port_arg = port.to_string();
            match spawn_detached(&exe, &["--watchdog", "--port", &port_arg]) {
                Ok(outcome) if !outcome.breakaway => log_line(
                    dir,
                    "watchdog spawn used fallback flags (breakaway from job refused)",
                ),
                Ok(_) => {}
                Err(e) => log_line(dir, &format!("watchdog spawn at agent start failed: {e}")),
            }
        }
        spawn_watchdog_supervisor(dir.to_path_buf(), port);
        // Rescue task self-repair off the startup path: schtasks
        // can take seconds and the agent must bind first. Only
        // when autostart is on; off is the owner's opt-out.
        let repair_dir = dir.to_path_buf();
        std::thread::spawn(move || {
            if let Some(message) =
                crate::rescue::self_repair(&repair_dir, crate::win::autostart_enabled())
            {
                log_line(&repair_dir, &message);
            }
        });
    }
    #[cfg(not(windows))]
    let _ = port;
}

/// The watchdog revives the agent; this thread is the other half:
/// if the watchdog itself dies while the agent runs (killed,
/// crashed, an update handover that never landed), the agent
/// respawns it. Without this, one watchdog death silently ended
/// supervision until the next manual launch or reboot. Intentional
/// stop and update or relaunch pauses are respected, and the
/// named mutex makes a redundant spawn exit on its own.
#[cfg(windows)]
fn spawn_watchdog_supervisor(dir: PathBuf, port: u16) {
    std::thread::spawn(move || loop {
        std::thread::sleep(Duration::from_secs(45));
        let now = now_unix();
        if stop_flag_active(&dir, now) {
            continue;
        }
        if flag_fresh(&update_flag(&dir), now, UPDATE_PAUSE_MAX_AGE_SECS)
            || flag_fresh(&grace_flag(&dir), now, GRACE_MAX_AGE_SECS)
        {
            continue;
        }
        if read_status(&dir).running(now) {
            continue;
        }
        if let Ok(exe) = std::env::current_exe() {
            let port_arg = port.to_string();
            match spawn_detached(&exe, &["--watchdog", "--port", &port_arg]) {
                Ok(outcome) => log_line(
                    &dir,
                    if outcome.breakaway {
                        "agent revived watchdog (status stale)"
                    } else {
                        "agent revived watchdog (status stale, fallback flags, breakaway refused)"
                    },
                ),
                Err(e) => log_line(&dir, &format!("agent watchdog revive failed: {e}")),
            }
        }
    });
}

/// Current boot id, for boot-scoping the stop flag.
pub fn current_boot_id() -> String {
    #[cfg(windows)]
    {
        crate::win::boot_id()
    }
    #[cfg(not(windows))]
    {
        "boot-0".to_string()
    }
}

fn boot_secs(boot_id: &str) -> Option<u64> {
    boot_id.strip_prefix("boot-")?.parse().ok()
}

/// Is a stop flag still an intentional stop, or leftover from a
/// previous boot? Pure, unit tested. A flag from before this boot
/// is stale: autostart starting the watchdog after a reboot is
/// newer intent than a stop clicked before shutdown, and honoring
/// the old flag made autostart silently never start anything.
/// Boot ids derive from wall clock minus uptime, so a small clock
/// step must not flip the verdict: 120 s tolerance. An unparseable
/// flag is stale, never a silent permanent stop.
pub fn stop_flag_is_stale(contents: &str, current_boot_id: &str, now: u64) -> bool {
    let mut lines = contents.lines();
    let written: Option<u64> = lines.next().and_then(|l| l.trim().parse().ok());
    let flag_boot = lines.next().map(|l| l.trim().to_string());
    let Some(written) = written else {
        return true;
    };
    if now.saturating_sub(written) > 7 * 24 * 3600 {
        return true;
    }
    match (
        flag_boot.as_deref().and_then(boot_secs),
        boot_secs(current_boot_id),
    ) {
        (Some(flag), Some(current)) => flag.abs_diff(current) > 120,
        // Old format, timestamp only: stale when it predates this boot.
        (None, Some(current)) => written + 120 < current,
        _ => false,
    }
}

/// Stop flag present and still intentional for this boot. A stale
/// flag is removed here so every caller (watchdog loop, agent
/// supervisor, dashboard, doctor) agrees and it cannot linger.
pub fn stop_flag_active(dir: &Path, now: u64) -> bool {
    let path = stop_flag(dir);
    let Ok(contents) = std::fs::read_to_string(&path) else {
        return false;
    };
    if stop_flag_is_stale(&contents, &current_boot_id(), now) {
        // A fresh unparseable flag is a write in flight or a
        // torn read, not a previous boot leftover: honor it and
        // let a later poll re-read the finished contents.
        let fresh = std::fs::metadata(&path)
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .is_some_and(|t| now.saturating_sub(t.as_secs()) <= 10);
        if fresh && contents.trim().is_empty() {
            return true;
        }
        let _ = std::fs::remove_file(&path);
        log_line(
            dir,
            "stale watchdog stop flag from a previous boot, cleared",
        );
        false
    } else {
        true
    }
}

/// Intentional stop: tray Quit and the dashboard stop button.
/// The watchdog sees the flag within one poll and exits. The flag
/// carries this boot id, so it stops supervision for this boot
/// only; after a reboot autostart wins again unless the user
/// stops it again. Starting the agent by hand also re-arms.
pub fn request_stop(dir: &Path) -> std::io::Result<()> {
    // Errors propagate: callers must not exit on a failed flag
    // write, or the watchdog reads the exit as a crash and
    // respawns the agent the user just told to stop.
    let path = stop_flag(dir);
    let contents = format!("{}\n{}\n", now_unix(), current_boot_id());
    let mut last = None;
    for _ in 0..5 {
        match write_flag_atomic(&path, &contents) {
            Ok(()) => {
                // Read back: an AV lock or a racing clear must
                // not turn Exit into a silent respawn.
                if std::fs::read_to_string(&path).is_ok_and(|c| c == contents) {
                    return Ok(());
                }
                last = Some(std::io::Error::other("stop flag read-back mismatch"));
            }
            Err(e) => last = Some(e),
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Err(last.expect("five attempts ran"))
}

/// Short pause while the agent relaunches itself (elevated
/// opt-in or out), so the watchdog does not race the relaunch.
pub fn request_grace(dir: &Path) {
    write_flag(&grace_flag(dir));
}

#[derive(Debug, PartialEq)]
pub enum Action {
    Wait,
    Restart,
    Paused,
    ExitStop,
}

/// Pure restart decision logic, unit tested without processes.
/// `now` is unix seconds; the caller polls every POLL_SECS.
pub struct Policy {
    failures: u32,
    seen_healthy: bool,
    restarts: Vec<u64>,
    pub restart_count: u64,
    pub last_restart: Option<u64>,
    cap_logged: bool,
}

impl Policy {
    pub fn new(restart_count: u64, last_restart: Option<u64>, restarts: Vec<u64>) -> Self {
        Policy {
            failures: 0,
            seen_healthy: false,
            restarts,
            restart_count,
            last_restart,
            cap_logged: false,
        }
    }

    fn backoff_secs(&self, now: u64) -> u64 {
        let recent = self
            .restarts
            .iter()
            .filter(|t| now.saturating_sub(**t) < 3600)
            .count();
        // 30, 60, 120, 240, then 480 s between restarts.
        30u64 << recent.min(4)
    }

    pub fn on_poll(&mut self, now: u64, healthy: bool, stop: bool, paused: bool) -> Action {
        if stop {
            return Action::ExitStop;
        }
        if paused {
            self.failures = 0;
            return Action::Paused;
        }
        if healthy {
            self.failures = 0;
            self.seen_healthy = true;
            self.cap_logged = false;
            return Action::Wait;
        }
        self.failures += 1;
        let threshold = if self.seen_healthy {
            FAIL_THRESHOLD
        } else {
            COLD_FAIL_THRESHOLD
        };
        if self.failures < threshold {
            return Action::Wait;
        }
        self.restarts.retain(|t| now.saturating_sub(*t) < 3600);
        if self.restarts.len() >= MAX_RESTARTS_PER_HOUR {
            return Action::Wait;
        }
        // Backoff keys off the last attempt, success or failed
        // spawn, so a broken exe cannot retry every poll.
        if let Some(last) = self.restarts.iter().max() {
            if now.saturating_sub(*last) < self.backoff_secs(now) {
                return Action::Wait;
            }
        }
        self.failures = 0;
        // Not counted yet: the caller records the restart only
        // after the spawn succeeds, so a failed spawn (exe
        // locked, deleted mid-update) never inflates the count
        // or the last_restart time health reports.
        Action::Restart
    }

    /// Record a restart whose spawn actually succeeded.
    pub fn record_restart(&mut self, now: u64) {
        self.restarts.push(now);
        self.restart_count += 1;
        self.last_restart = Some(now);
    }

    /// Record a failed spawn attempt for backoff and the hourly
    /// cap without counting it as a restart: a broken exe must
    /// still back off instead of retrying every poll, but
    /// restart_count stays the number of agents really started.
    pub fn record_spawn_failure(&mut self, now: u64) {
        self.restarts.push(now);
    }

    pub fn cap_reached(&self, now: u64) -> bool {
        self.restarts
            .iter()
            .filter(|t| now.saturating_sub(**t) < 3600)
            .count()
            >= MAX_RESTARTS_PER_HOUR
    }

    pub fn take_cap_log(&mut self, now: u64) -> bool {
        if self.cap_reached(now) && !self.cap_logged {
            self.cap_logged = true;
            true
        } else {
            false
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct Status {
    pub pid: u32,
    pub version: String,
    pub last_check: u64,
    pub restart_count: u64,
    pub last_restart: Option<u64>,
    pub restarts: Vec<u64>,
}

impl Status {
    pub fn running(&self, now: u64) -> bool {
        self.pid != 0 && now.saturating_sub(self.last_check) <= 60
    }
}

pub fn read_status(dir: &Path) -> Status {
    let Ok(text) = std::fs::read_to_string(status_path(dir)) else {
        return Status::default();
    };
    let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) else {
        return Status::default();
    };
    Status {
        pid: value.get("pid").and_then(|v| v.as_u64()).unwrap_or(0) as u32,
        version: value
            .get("version")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string(),
        last_check: value
            .get("last_check")
            .and_then(|v| v.as_u64())
            .unwrap_or(0),
        restart_count: value
            .get("restart_count")
            .and_then(|v| v.as_u64())
            .unwrap_or(0),
        last_restart: value.get("last_restart").and_then(|v| v.as_u64()),
        restarts: value
            .get("restarts")
            .and_then(|v| v.as_array())
            .map(|items| items.iter().filter_map(|v| v.as_u64()).collect())
            .unwrap_or_default(),
    }
}

fn write_status(dir: &Path, policy: &Policy, now: u64) {
    let value = serde_json::json!({
        "pid": std::process::id(),
        "version": crate::VERSION,
        "last_check": now,
        "restart_count": policy.restart_count,
        "last_restart": policy.last_restart,
        "restarts": policy.restarts,
    });
    let tmp = dir.join(format!("watchdog-status.json.tmp.{}", std::process::id()));
    if std::fs::write(&tmp, value.to_string()).is_ok() {
        let _ = std::fs::rename(&tmp, status_path(dir));
    }
}

/// On intentional stop the status must say not running at once,
/// not stay fresh-looking for a minute with a dead pid.
fn write_status_stopped(dir: &Path, policy: &Policy, now: u64) {
    let value = serde_json::json!({
        "pid": 0,
        "version": crate::VERSION,
        "last_check": now,
        "restart_count": policy.restart_count,
        "last_restart": policy.last_restart,
        "restarts": policy.restarts,
        "stopped": true,
    });
    let tmp = dir.join(format!("watchdog-status.json.tmp.{}", std::process::id()));
    if std::fs::write(&tmp, value.to_string()).is_ok() {
        let _ = std::fs::rename(&tmp, status_path(dir));
    }
}

pub fn version_line() -> String {
    format!("muse-host-agent {}", crate::VERSION)
}

/// Structured self check for `--doctor --json`, also the facts
/// behind the plain-text report. Binds nothing; the one network
/// touch is the same localhost poll the watchdog uses. Almost
/// read-only: checking the stop flag clears a stale one from a
/// previous boot and appends that cleanup to watchdog.log, the
/// same cleanup every stop-flag caller does (v0.18.1 docs fix:
/// doctor was called read-only, that was not quite true).
/// Never prints key material: config is parsed for mode, port
/// and the persisted paused/guide_mode flags only. But doctor
/// output is wider than readiness.json: it also carries local
/// paths (agent_dir, log, and on Windows autostart_command,
/// which usually contains the Windows username), boot_id and
/// the watchdog pid. No secrets, still not paste-safe for a
/// public issue without redacting those fields first.
pub fn doctor_value(dir: &Path, port_arg: Option<u16>) -> serde_json::Value {
    let port = port_arg.unwrap_or_else(|| config_port(dir));
    let now = now_unix();
    let status = read_status(dir);
    let healthy = poll_healthy(port);
    let config_text = std::fs::read_to_string(dir.join("config.json")).ok();
    let config_value: Option<serde_json::Value> = config_text
        .as_deref()
        .and_then(|text| serde_json::from_str(text).ok());
    let mode = config_value
        .as_ref()
        .and_then(|v| v.get("mode"))
        .and_then(|v| v.as_str())
        .map(str::to_string);
    // Paused and guide mode are persisted in config since
    // v0.18.1, so config is the truth doctor reads without an
    // API key, agent running or not. The last readiness file
    // is the fallback for configs written before that.
    let last_readiness: Option<serde_json::Value> =
        std::fs::read_to_string(crate::safety::readiness_path(dir))
            .ok()
            .and_then(|text| serde_json::from_str(&text).ok());
    let flag = |key: &str| {
        config_value
            .as_ref()
            .and_then(|v| v.get(key))
            .and_then(|v| v.as_bool())
            .or_else(|| {
                last_readiness
                    .as_ref()
                    .and_then(|v| v.get(key))
                    .and_then(|v| v.as_bool())
            })
            .unwrap_or(false)
    };
    let paused = flag("paused");
    let guide_mode = flag("guide_mode");
    let facts = crate::safety::ReadinessFacts {
        version: crate::VERSION.to_string(),
        mode: mode.clone(),
        port: Some(port),
        paused,
        guide_mode,
        config_present: Some(config_text.is_some()),
        config_parseable: config_text.as_ref().map(|_| config_value.is_some()),
        dashboard_answering: Some(healthy),
        watchdog_running: Some(status.running(now)),
        stop_flag_active: Some(stop_flag_active(dir, now)),
        ..Default::default()
    };
    let readiness = crate::safety::readiness_value(&facts, now);
    #[allow(unused_mut)]
    let mut value = serde_json::json!({
        "ok": true,
        "version": crate::VERSION,
        "agent_dir": dir.display().to_string(),
        "port": port,
        "mode": mode,
        "boot_id": current_boot_id(),
        "dashboard_answering": healthy,
        "watchdog": {
            "running": status.running(now),
            "pid": status.pid,
            "version": if status.version.is_empty() { serde_json::Value::Null } else { serde_json::json!(status.version) },
            "restart_count": status.restart_count,
            "last_restart": status.last_restart,
        },
        "stop_flag_active": stop_flag_active(dir, now),
        "update_pause": flag_fresh(&update_flag(dir), now, UPDATE_PAUSE_MAX_AGE_SECS),
        "config_present": config_text.is_some(),
        "config_parseable": config_value.is_some(),
        "readiness_file_present": last_readiness.is_some(),
        "paused": paused,
        "guide_mode": guide_mode,
        "ready": readiness["ready"],
        "problems": readiness["problems"],
        "log": log_path(dir).display().to_string(),
    });
    #[cfg(windows)]
    {
        let autostart = crate::win::autostart_status();
        value["autostart"] = serde_json::json!(autostart.state);
        value["autostart_command"] = serde_json::json!(autostart.run_command);
        value["elevated"] = serde_json::json!(crate::win::is_elevated());
    }
    // Rescue task, Tailscale and relay: the three layers that
    // decide whether a dead peer revives or stays dead. Fresh
    // probes here, doctor is the one place that pays for them.
    value["rescue_task"] = crate::rescue::status_fresh().health_value();
    value["tailscale"] = crate::tunnel::doctor_tailscale(port, dir);
    let relay_field = |key: &str| {
        config_value
            .as_ref()
            .and_then(|v| v.get(key))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string()
    };
    let relay_status = crate::relay_client::RelayStatus::load(dir);
    value["relay"] = relay_status.health_value(
        crate::relay_client::relay_configured(
            &relay_field("relay_url"),
            !relay_field("relay_token").is_empty(),
            &relay_field("relay_id"),
        ),
        config_value
            .as_ref()
            .and_then(|v| v.get("relay_sealed_only"))
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
    );
    value
}

/// Plain-text self check for `--doctor`: every fact a user or a
/// Muse needs to see why the agent is or is not reachable,
/// without opening the dashboard, plus each readiness problem
/// with its plain fix. Never prints key material, but it does
/// print local paths (and on Windows the autostart command),
/// so redact before pasting into a public issue. Checking the
/// stop flag may clear a stale one, see doctor_value.
pub fn doctor_report(dir: &Path, port_arg: Option<u16>) -> String {
    let value = doctor_value(dir, port_arg);
    let text = |key: &str| {
        value
            .get(key)
            .map(|v| match v {
                serde_json::Value::String(s) => s.clone(),
                other => other.to_string(),
            })
            .unwrap_or_default()
    };
    let watchdog = &value["watchdog"];
    let mut lines = vec![
        version_line(),
        format!("agent_dir: {}", text("agent_dir")),
        format!("port: {}", text("port")),
        format!("mode: {}", value["mode"].as_str().unwrap_or("unknown")),
        format!("boot_id: {}", text("boot_id")),
        format!(
            "dashboard: {}",
            if value["dashboard_answering"].as_bool() == Some(true) {
                "answering on 127.0.0.1"
            } else {
                "not answering"
            }
        ),
        format!(
            "watchdog: {} (pid {}, version {}, restarts {}, last_restart {})",
            if watchdog["running"].as_bool() == Some(true) {
                "running"
            } else {
                "not running"
            },
            watchdog["pid"],
            watchdog["version"].as_str().unwrap_or("unknown"),
            watchdog["restart_count"],
            watchdog["last_restart"]
        ),
        format!(
            "stop_flag: {}",
            if value["stop_flag_active"].as_bool() == Some(true) {
                "active, intentional stop this boot; start the agent by hand to re-arm"
            } else {
                "none"
            }
        ),
        format!("update_pause: {}", text("update_pause")),
        format!("config_present: {}", text("config_present")),
        format!("config_parseable: {}", text("config_parseable")),
        format!("paused: {}", text("paused")),
        format!("guide_mode: {}", text("guide_mode")),
        format!("readiness_file_present: {}", text("readiness_file_present")),
        format!("ready: {}", text("ready")),
        format!("log: {}", text("log")),
    ];
    #[cfg(windows)]
    {
        lines.push(format!("autostart: {}", text("autostart")));
        if let Some(command) = value["autostart_command"].as_str() {
            lines.push(format!("autostart_command: {command}"));
        }
        lines.push(format!("elevated: {}", text("elevated")));
    }
    lines.push(format!(
        "rescue_task: {} ({})",
        value["rescue_task"]["state"].as_str().unwrap_or("unknown"),
        value["rescue_task"]["detail"].as_str().unwrap_or("")
    ));
    lines.push(format!(
        "tailscale: {} (backend {}, dns {}, serve {}, serve_seen {})",
        value["tailscale"]["state"].as_str().unwrap_or("unknown"),
        value["tailscale"]["backend"].as_str().unwrap_or("unknown"),
        value["tailscale"]["dns"].as_str().unwrap_or("none"),
        value["tailscale"]["serve"],
        value["tailscale"]["serve_seen"]
    ));
    if let Some(conflict) = value["tailscale"]["serve_conflict"].as_str() {
        lines.push(format!("tailscale_serve_conflict: {conflict}"));
    }
    lines.push(format!(
        "tailscale_fix: {}",
        value["tailscale"]["fix"].as_str().unwrap_or("")
    ));
    lines.push(format!(
        "relay: configured {}, last_ok_unix {}, last_error {}",
        value["relay"]["configured"],
        value["relay"]["last_ok_unix"],
        value["relay"]["last_error"].as_str().unwrap_or("none")
    ));
    if let Some(problems) = value["problems"].as_array() {
        if problems.is_empty() {
            lines.push("problems: none".to_string());
        }
        for problem in problems {
            lines.push(format!(
                "problem[{}] {}: {} Fix: {}",
                problem["severity"].as_str().unwrap_or("warning"),
                problem["id"].as_str().unwrap_or("?"),
                problem["message"].as_str().unwrap_or(""),
                problem["fix"].as_str().unwrap_or("")
            ));
        }
    }
    lines.join("\n")
}

/// One writer at a time inside this process: the agent's
/// watchdog-supervisor thread and the watchdog loop both append
/// here, and interleaved partial lines made the log unreadable
/// exactly when it was needed. Cross-process appends stay
/// best effort, each line is one write.
static LOG_MUTEX: std::sync::Mutex<()> = std::sync::Mutex::new(());

pub fn log_line(dir: &Path, message: &str) {
    let _guard = LOG_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let path = log_path(dir);
    rotate_log_if_needed(&path, LOG_CAP_BYTES, LOG_ROTATIONS);
    if let Ok(mut file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
    {
        let _ = writeln!(file, "{} {message}", now_unix());
    }
}

/// Panic hook that leaves evidence: watchdog panics land in
/// watchdog.log, agent panics in agent-console.log, with thread,
/// location and payload, then the previous hook still runs. A
/// silent panic in a hidden process was indistinguishable from
/// a kill, which is how a dead peer stayed unexplained.
pub fn install_panic_hook(path: PathBuf) {
    static INSTALLED: std::sync::Once = std::sync::Once::new();
    INSTALLED.call_once(move || {
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            let thread = std::thread::current();
            let name = thread.name().unwrap_or("unnamed");
            let payload = if let Some(text) = info.payload().downcast_ref::<&str>() {
                (*text).to_string()
            } else if let Some(text) = info.payload().downcast_ref::<String>() {
                text.clone()
            } else {
                "non-string panic payload".to_string()
            };
            let location = info
                .location()
                .map(|l| format!("{}:{}:{}", l.file(), l.line(), l.column()))
                .unwrap_or_else(|| "unknown location".to_string());
            rotate_log_if_needed(&path, LOG_CAP_BYTES, LOG_ROTATIONS);
            if let Ok(mut file) = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&path)
            {
                let _ = writeln!(
                    file,
                    "{} panic in thread {name} at {location}: {payload}",
                    now_unix()
                );
            }
            previous(info);
        }));
    });
}

/// Total health-poll budget: connect, write and every read
/// share one deadline, so a trickling or hung dashboard can
/// never stretch a poll past it (per-read timeouts alone reset
/// on every byte and a slow drip held the watchdog for minutes).
pub const POLL_DEADLINE_SECS: u64 = 8;

/// One health poll: the dashboard on localhost, the same page the
/// update watchdog polls. No new endpoint, no credentials needed,
/// and a hung state mutex or listener shows up as a timeout.
fn poll_healthy(port: u16) -> bool {
    poll_healthy_deadline(port, Duration::from_secs(POLL_DEADLINE_SECS))
}

fn poll_healthy_deadline(port: u16, budget: Duration) -> bool {
    let deadline = std::time::Instant::now() + budget;
    let remaining = |deadline: std::time::Instant| {
        deadline.saturating_duration_since(std::time::Instant::now())
    };
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    let connect_budget = remaining(deadline).min(Duration::from_secs(3));
    if connect_budget.is_zero() {
        return false;
    }
    let Ok(mut stream) = std::net::TcpStream::connect_timeout(&addr, connect_budget) else {
        return false;
    };
    let request = format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n");
    if stream
        .set_write_timeout(Some(remaining(deadline).min(Duration::from_secs(3))))
        .is_err()
        || stream.write_all(request.as_bytes()).is_err()
    {
        return false;
    }
    let mut buf = Vec::with_capacity(8192);
    let mut chunk = [0u8; 4096];
    loop {
        let left = remaining(deadline);
        if left.is_zero() {
            return false;
        }
        if stream.set_read_timeout(Some(left)).is_err() {
            return false;
        }
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                let text = String::from_utf8_lossy(&buf);
                if text.contains("muse-pc-use") && text.contains("200") {
                    return true;
                }
                if buf.len() > 256 * 1024 {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    let text = String::from_utf8_lossy(&buf);
    text.contains("muse-pc-use") && text.contains("200")
}

/// Spawn a detached sibling process that survives this one.
/// Flag set learned live in the update watchdog: CREATE_NO_WINDOW
/// plus CREATE_NEW_PROCESS_GROUP, breakaway from a kill-on-close
/// job when allowed, never the detached-process flag (it killed
/// PowerShell during host init; a plain Rust exe would survive,
/// but one proven flag set for every spawn is easier to trust).
/// How a detached spawn landed. `breakaway` false means the
/// CREATE_BREAKAWAY_FROM_JOB attempt was refused (job does not
/// allow it) and the fallback flag set was used: the child then
/// dies with the parent job, which callers log instead of
/// silently assuming survival.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SpawnOutcome {
    pub breakaway: bool,
}

#[cfg(windows)]
pub fn spawn_detached(exe: &Path, args: &[&str]) -> Result<SpawnOutcome, String> {
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
    const CREATE_BREAKAWAY_FROM_JOB: u32 = 0x0100_0000;
    let mut last_error = String::new();
    for (flags, breakaway) in [
        (
            CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP | CREATE_BREAKAWAY_FROM_JOB,
            true,
        ),
        (CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP, false),
    ] {
        match Command::new(exe)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(flags)
            .spawn()
        {
            Ok(_) => return Ok(SpawnOutcome { breakaway }),
            Err(e) => last_error = e.to_string(),
        }
    }
    Err(last_error)
}

#[cfg(not(windows))]
pub fn spawn_detached(exe: &Path, args: &[&str]) -> Result<SpawnOutcome, String> {
    std::process::Command::new(exe)
        .args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map(|_| SpawnOutcome { breakaway: true })
        .map_err(|e| e.to_string())
}

/// Single watchdog per user session. The returned guard keeps the
/// mutex or lock file alive for the process lifetime.
#[cfg(windows)]
fn acquire_singleton(wait: bool) -> Option<isize> {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{GetLastError, ERROR_ALREADY_EXISTS};
    use windows::Win32::System::Threading::CreateMutexW;
    let name: Vec<u16> = "Local\\muse-pc-use-watchdog"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let deadline = std::time::Instant::now() + Duration::from_secs(15);
    loop {
        unsafe {
            match CreateMutexW(None, false, PCWSTR(name.as_ptr())) {
                Ok(handle) => {
                    if GetLastError() == ERROR_ALREADY_EXISTS {
                        let _ = windows::Win32::Foundation::CloseHandle(handle);
                        if wait && std::time::Instant::now() < deadline {
                            std::thread::sleep(Duration::from_millis(500));
                            continue;
                        }
                        return None;
                    }
                    return Some(handle.0 as isize);
                }
                Err(_) => return None,
            }
        }
    }
}

#[cfg(not(windows))]
fn acquire_singleton(_wait: bool) -> Option<isize> {
    // Development stub: the shipped binary is Windows-only. A lock
    // file is enough to keep local experiments single-instance.
    let path = std::env::temp_dir().join("muse-pc-use-watchdog.lock");
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
    {
        Ok(_) => Some(1),
        Err(_) => None,
    }
}

/// Kill a hung agent before restarting it. Only the pid the agent
/// itself recorded, and only when that process image is the same
/// exe the watchdog would start, so a recycled pid is never hit.
#[cfg(windows)]
fn kill_hung_agent(dir: &Path, exe: &Path) -> Option<u32> {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, TerminateProcess, PROCESS_NAME_WIN32,
        PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE,
    };
    let pid: u32 = std::fs::read_to_string(pid_path(dir))
        .ok()?
        .trim()
        .parse()
        .ok()?;
    if pid == std::process::id() {
        return None;
    }
    unsafe {
        let handle = OpenProcess(
            PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION,
            false,
            pid,
        )
        .ok()?;
        let mut buf = [0u16; 1024];
        let mut size = buf.len() as u32;
        let image = QueryFullProcessImageNameW(
            handle,
            PROCESS_NAME_WIN32,
            windows::core::PWSTR(buf.as_mut_ptr()),
            &mut size,
        )
        .ok()
        .map(|_| String::from_utf16_lossy(&buf[..size as usize]));
        let same = image
            .as_deref()
            .map(|path| path.eq_ignore_ascii_case(&exe.to_string_lossy()))
            .unwrap_or(false);
        let killed = same && TerminateProcess(handle, 1).is_ok();
        let _ = CloseHandle(handle);
        if killed {
            Some(pid)
        } else {
            None
        }
    }
}

#[cfg(not(windows))]
fn kill_hung_agent(_dir: &Path, _exe: &Path) -> Option<u32> {
    None
}

fn exe_stamp(exe: &Path) -> Option<(u64, u64)> {
    let meta = std::fs::metadata(exe).ok()?;
    let modified = meta
        .modified()
        .ok()?
        .duration_since(UNIX_EPOCH)
        .ok()?
        .as_secs();
    Some((modified, meta.len()))
}

fn config_port(dir: &Path) -> u16 {
    std::fs::read_to_string(dir.join("config.json"))
        .ok()
        .and_then(|text| serde_json::from_str::<serde_json::Value>(&text).ok())
        .and_then(|value| value.get("port").and_then(|v| v.as_u64()))
        .and_then(|port| u16::try_from(port).ok())
        .unwrap_or(crate::DEFAULT_PORT)
}

/// Watchdog entry point (`--watchdog [--port N] [--watchdog-wait]`).
/// Never returns on success; duplicates and stop-flag exits are
/// clean process exits.
pub fn run(dir: &Path, port_arg: Option<u16>, wait: bool) -> ! {
    install_panic_hook(log_path(dir));
    // Autostart and the rescue task launch the watchdog
    // directly; it logs to a file and must not hang as a visible
    // console at logon.
    #[cfg(windows)]
    unsafe {
        let _ = windows::Win32::System::Console::FreeConsole();
    }
    // Intentional stop this boot: exit quietly before the
    // singleton and the start log line. The rescue task fires
    // every five minutes; honoring Exit must not spam the log
    // or revive anything, and a manual agent launch clears the
    // flag and re-arms everything.
    if stop_flag_active(dir, now_unix()) {
        std::process::exit(0);
    }
    let Some(_singleton) = acquire_singleton(wait) else {
        std::process::exit(0);
    };
    let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("muse-host-agent.exe"));
    let port = port_arg.unwrap_or_else(|| config_port(dir));
    let previous = read_status(dir);
    let mut policy = Policy::new(
        previous.restart_count,
        previous.last_restart,
        previous.restarts,
    );
    let stamp_at_start = exe_stamp(&exe);
    log_line(
        dir,
        &format!(
            "watchdog start pid={} version={} port={port}",
            std::process::id(),
            crate::VERSION
        ),
    );
    loop {
        // One panicking iteration must not kill supervision:
        // the panic hook logs it, catch_unwind keeps the loop
        // (and the singleton) alive, and the rescue task is the
        // layer under even this.
        let iteration = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let now = now_unix();
            let stop = stop_flag_active(dir, now);
            let paused = flag_fresh(&update_flag(dir), now, UPDATE_PAUSE_MAX_AGE_SECS)
                || flag_fresh(&grace_flag(dir), now, GRACE_MAX_AGE_SECS);
            let healthy = !stop && !paused && poll_healthy(port);
            match policy.on_poll(now, healthy, stop, paused) {
                Action::ExitStop => {
                    log_line(dir, "watchdog stop flag seen, exiting");
                    write_status_stopped(dir, &policy, now);
                    std::process::exit(0);
                }
                Action::Restart => {
                    let killed = kill_hung_agent(dir, &exe);
                    let reason = match killed {
                        Some(pid) => format!("agent hung, killed pid {pid}, restarting"),
                        None => "agent not answering, restarting".to_string(),
                    };
                    log_line(dir, &reason);
                    // Recheck immediately before respawn: Exit may
                    // have landed during the health poll above.
                    if stop_flag_active(dir, now_unix()) {
                        log_line(dir, "watchdog stop flag seen before respawn, exiting");
                        write_status_stopped(dir, &policy, now_unix());
                        std::process::exit(0);
                    }
                    match spawn_detached(&exe, &["--wait-port", "--supervised"]) {
                        Ok(outcome) => {
                            // Counted only now, after the spawn
                            // really succeeded.
                            policy.record_restart(now_unix());
                            log_line(
                                dir,
                                &format!(
                                    "agent restart spawned (restart {} total{})",
                                    policy.restart_count,
                                    if outcome.breakaway {
                                        ""
                                    } else {
                                        ", fallback flags, breakaway from job refused"
                                    }
                                ),
                            );
                        }
                        Err(e) => {
                            policy.record_spawn_failure(now_unix());
                            log_line(
                                dir,
                                &format!(
                                    "agent restart spawn failed, not counted, backing off: {e}"
                                ),
                            );
                        }
                    }
                }
                Action::Wait | Action::Paused => {
                    if policy.take_cap_log(now) {
                        log_line(
                            dir,
                            "restart cap reached (10 per hour), waiting for the window to pass",
                        );
                    }
                }
            }
            write_status(dir, &policy, now);
            // An update swapped the exe under this watchdog: hand
            // over to the new binary so supervision code stays
            // current. A failed handover spawn keeps this
            // watchdog running instead of exiting into nothing.
            if healthy
                && !stop_flag_active(dir, now_unix())
                && stamp_at_start.is_some()
                && exe_stamp(&exe) != stamp_at_start
            {
                let port_arg = port.to_string();
                match spawn_detached(
                    &exe,
                    &["--watchdog", "--watchdog-wait", "--port", &port_arg],
                ) {
                    Ok(outcome) => {
                        log_line(
                            dir,
                            if outcome.breakaway {
                                "exe changed on disk, handing over to new watchdog"
                            } else {
                                "exe changed on disk, handing over to new watchdog (fallback flags, breakaway refused)"
                            },
                        );
                        std::process::exit(0);
                    }
                    Err(e) => {
                        log_line(
                            dir,
                            &format!("watchdog handover spawn failed, staying: {e}"),
                        );
                    }
                }
            }
            poll_delay_secs(healthy, paused)
        }));
        let delay = match iteration {
            Ok(delay) => delay,
            Err(_) => {
                log_line(dir, "watchdog iteration panicked, supervision continues");
                FAST_POLL_SECS
            }
        };
        std::thread::sleep(Duration::from_secs(delay));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy() -> Policy {
        Policy::new(0, None, Vec::new())
    }

    #[test]
    fn healthy_polls_never_restart() {
        let mut p = policy();
        for t in 0..20 {
            assert_eq!(p.on_poll(t * 15, true, false, false), Action::Wait);
        }
        assert_eq!(p.restart_count, 0);
    }

    #[test]
    fn cold_start_starts_agent_on_first_failure() {
        // Autostart path: watchdog first, no agent yet. Cold start
        // spawns at once instead of waiting out poll intervals.
        let mut p = policy();
        assert_eq!(p.on_poll(0, false, false, false), Action::Restart);
        // Not counted until the spawn succeeds.
        assert_eq!(p.restart_count, 0);
        assert_eq!(p.last_restart, None);
        p.record_restart(0);
        assert_eq!(p.restart_count, 1);
        assert_eq!(p.last_restart, Some(0));
    }

    #[test]
    fn poll_cadence_fast_while_down_slow_while_healthy() {
        assert_eq!(poll_delay_secs(true, false), POLL_SECS);
        assert_eq!(poll_delay_secs(false, false), FAST_POLL_SECS);
        assert_eq!(poll_delay_secs(false, true), 5);
    }

    #[test]
    fn stop_flag_scoped_to_one_boot() {
        let now = 2_000_000;
        // Same boot: intentional, honored.
        assert!(!stop_flag_is_stale(
            "1999900\nboot-1900000\n",
            "boot-1900000",
            now
        ));
        // Small clock step between write and read: still honored.
        assert!(!stop_flag_is_stale(
            "1999900\nboot-1900060\n",
            "boot-1900000",
            now
        ));
        // Previous boot: stale, autostart wins after reboot.
        assert!(stop_flag_is_stale(
            "1800000\nboot-1700000\n",
            "boot-1900000",
            now
        ));
        // Old timestamp-only format from before this boot: stale.
        assert!(stop_flag_is_stale("1800000\n", "boot-1900000", now));
        // Old format written this boot: honored.
        assert!(!stop_flag_is_stale("1999900\n", "boot-1900000", now));
        // Garbage and ancient flags never stop supervision forever.
        assert!(stop_flag_is_stale("junk", "boot-1900000", now));
        assert!(stop_flag_is_stale(
            &format!("{}\nboot-1900000\n", now - 8 * 24 * 3600),
            "boot-1900000",
            now
        ));
    }

    #[test]
    fn dead_agent_restarts_after_three_failures() {
        let mut p = policy();
        assert_eq!(p.on_poll(0, true, false, false), Action::Wait);
        assert_eq!(p.on_poll(15, false, false, false), Action::Wait);
        assert_eq!(p.on_poll(30, false, false, false), Action::Wait);
        assert_eq!(p.on_poll(45, false, false, false), Action::Restart);
    }

    #[test]
    fn one_slow_poll_does_not_restart() {
        let mut p = policy();
        p.on_poll(0, true, false, false);
        assert_eq!(p.on_poll(15, false, false, false), Action::Wait);
        assert_eq!(p.on_poll(30, false, false, false), Action::Wait);
        assert_eq!(p.on_poll(45, true, false, false), Action::Wait);
        // Failure count reset by the healthy poll.
        assert_eq!(p.on_poll(60, false, false, false), Action::Wait);
        assert_eq!(p.on_poll(75, false, false, false), Action::Wait);
        assert_eq!(p.on_poll(90, false, false, false), Action::Restart);
    }

    #[test]
    fn doctor_reads_persisted_flags_and_clears_stale_stop_flag() {
        let dir =
            std::env::temp_dir().join(format!("muse-pc-use-doctor-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("config.json"),
            r#"{"port": 9, "mode": "approve", "paused": true, "guide_mode": true}"#,
        )
        .unwrap();
        // A stale stop flag from a previous boot: doctor clears
        // it (and logs), it is not strictly read-only.
        std::fs::write(stop_flag(&dir), "junk\n").unwrap();
        let value = doctor_value(&dir, Some(9));
        assert_eq!(value["paused"], true, "persisted pause from config");
        assert_eq!(value["guide_mode"], true, "persisted guide from config");
        assert_eq!(value["stop_flag_active"], false);
        assert!(!stop_flag(&dir).exists(), "stale stop flag cleared");
        assert!(log_path(&dir).exists(), "cleanup appended to watchdog.log");
        // Doctor is wider than readiness: local paths and boot
        // id are present, which is why the docs say redact
        // before pasting publicly. No key material anywhere.
        for key in ["agent_dir", "log", "boot_id", "watchdog", "problems"] {
            assert!(value.get(key).is_some(), "missing {key}");
        }
        let text = value.to_string();
        assert!(!text.contains("key_hash"), "{text}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn stop_flag_always_exits() {
        let mut p = policy();
        assert_eq!(p.on_poll(0, true, true, false), Action::ExitStop);
        assert_eq!(p.on_poll(15, false, true, false), Action::ExitStop);
        // Stop wins over an update pause too.
        assert_eq!(p.on_poll(30, false, true, true), Action::ExitStop);
    }

    #[test]
    fn request_stop_roundtrip_and_fresh_empty_flag_honored() {
        let dir =
            std::env::temp_dir().join(format!("muse-pc-use-stop-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        request_stop(&dir).unwrap();
        assert!(stop_flag_active(&dir, now_unix()));
        // A fresh empty flag is a torn write, honored not deleted.
        std::fs::write(stop_flag(&dir), "").unwrap();
        assert!(stop_flag_active(&dir, now_unix()));
        assert!(stop_flag(&dir).exists());
        // Write errors propagate instead of exiting into respawn.
        let file_dir = dir.join("not-a-dir");
        std::fs::write(&file_dir, "x").unwrap();
        assert!(request_stop(&file_dir).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn update_pause_never_restarts_and_resets_failures() {
        let mut p = policy();
        p.on_poll(0, true, false, false);
        assert_eq!(p.on_poll(15, false, false, true), Action::Paused);
        assert_eq!(p.on_poll(30, false, false, true), Action::Paused);
        assert_eq!(p.on_poll(45, false, false, true), Action::Paused);
        // Pause over, failures count from zero again.
        assert_eq!(p.on_poll(60, false, false, false), Action::Wait);
        assert_eq!(p.on_poll(75, false, false, false), Action::Wait);
        assert_eq!(p.on_poll(90, false, false, false), Action::Restart);
    }

    #[test]
    fn backoff_spaces_crash_loop_restarts() {
        let mut p = policy();
        p.on_poll(0, true, false, false);
        // First restart at 45 s.
        p.on_poll(15, false, false, false);
        p.on_poll(30, false, false, false);
        assert_eq!(p.on_poll(45, false, false, false), Action::Restart);
        p.record_restart(45);
        // Agent dies again at once: three failures by 90 s, but
        // backoff after one recent restart is 60 s, so the second
        // restart waits until 105 s.
        assert_eq!(p.on_poll(60, false, false, false), Action::Wait);
        assert_eq!(p.on_poll(75, false, false, false), Action::Wait);
        assert_eq!(p.on_poll(90, false, false, false), Action::Wait);
        assert_eq!(p.on_poll(105, false, false, false), Action::Restart);
        p.record_restart(105);
        assert_eq!(p.restart_count, 2);
    }

    #[test]
    fn restart_cap_per_hour() {
        let restarts: Vec<u64> = (0..10).map(|i| 1000 + i * 60).collect();
        let mut p = Policy::new(10, Some(1540), restarts);
        p.on_poll(2000, true, false, false);
        p.on_poll(2015, false, false, false);
        p.on_poll(2030, false, false, false);
        // Cap reached: no restart inside the rolling hour.
        assert_eq!(p.on_poll(2045, false, false, false), Action::Wait);
        assert!(p.cap_reached(2045));
        assert!(p.take_cap_log(2045));
        assert!(!p.take_cap_log(2045), "cap log fires once");
        // After the oldest restart leaves the hour, restarts resume
        // on the next failed poll (failures already past threshold).
        let later = 1000 + 3600 + 120;
        assert_eq!(p.on_poll(later, false, false, false), Action::Restart);
    }

    #[test]
    fn status_round_trip_and_staleness() {
        let dir =
            std::env::temp_dir().join(format!("muse-pc-use-watchdog-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let mut p = policy();
        p.on_poll(100, true, false, false);
        p.on_poll(115, false, false, false);
        p.on_poll(130, false, false, false);
        assert_eq!(p.on_poll(145, false, false, false), Action::Restart);
        p.record_restart(145);
        write_status(&dir, &p, 145);
        let status = read_status(&dir);
        assert_eq!(status.restart_count, 1);
        assert_eq!(status.last_restart, Some(145));
        assert_eq!(status.restarts, vec![145]);
        assert!(status.running(145));
        assert!(status.running(205));
        assert!(!status.running(206), "stale status is not running");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn flags_are_fresh_only_inside_their_window() {
        let dir = std::env::temp_dir().join(format!(
            "muse-pc-use-watchdog-flag-test-{}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&dir);
        let flag = update_flag(&dir);
        assert!(!flag_fresh(&flag, now_unix(), 600));
        write_flag(&flag);
        let now = now_unix();
        assert!(flag_fresh(&flag, now, 600));
        assert!(!flag_fresh(&flag, now + 601, 600));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn failed_spawn_backs_off_without_counting() {
        let mut p = policy();
        assert_eq!(p.on_poll(0, false, false, false), Action::Restart);
        p.record_spawn_failure(0);
        assert_eq!(p.restart_count, 0, "failed spawn is not a restart");
        assert_eq!(p.last_restart, None);
        // Backoff still applies: no immediate retry loop.
        assert_eq!(p.on_poll(2, false, false, false), Action::Wait);
        assert_eq!(p.on_poll(100, false, false, false), Action::Restart);
    }

    #[test]
    fn health_poll_has_a_total_deadline() {
        // Trickle server: one byte every 100 ms forever. A
        // per-read timeout would never fire; the total deadline
        // must cut the poll off.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf);
                for _ in 0..100 {
                    if stream.write_all(b"x").is_err() {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
            }
        });
        let started = std::time::Instant::now();
        assert!(!poll_healthy_deadline(port, Duration::from_millis(400)));
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "poll outlived its deadline: {:?}",
            started.elapsed()
        );
        // A real dashboard-shaped answer inside the budget passes.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf);
                let _ = stream.write_all(b"HTTP/1.1 200 OK\r\n\r\nmuse-pc-use dashboard");
            }
        });
        assert!(poll_healthy_deadline(port, Duration::from_secs(5)));
        // Nothing listening: fast false, not a hang.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        assert!(!poll_healthy_deadline(port, Duration::from_secs(5)));
    }

    #[test]
    fn log_rotation_caps_and_keeps_three() {
        let dir =
            std::env::temp_dir().join(format!("muse-pc-use-rotation-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let log = dir.join("actions.log");
        // Under the cap: no rotation.
        std::fs::write(&log, "small").unwrap();
        rotate_log_if_needed(&log, 16, 3);
        assert_eq!(std::fs::read_to_string(&log).unwrap(), "small");
        assert!(!dir.join("actions.log.1").exists());
        // Over the cap four times: keep .1 .2 .3, drop the oldest.
        for generation in 1..=4 {
            std::fs::write(&log, format!("generation-{generation}-padding")).unwrap();
            rotate_log_if_needed(&log, 16, 3);
            assert!(!log.exists(), "rotated away, next append recreates");
        }
        assert!(std::fs::read_to_string(dir.join("actions.log.1"))
            .unwrap()
            .contains("generation-4"));
        assert!(std::fs::read_to_string(dir.join("actions.log.2"))
            .unwrap()
            .contains("generation-3"));
        assert!(std::fs::read_to_string(dir.join("actions.log.3"))
            .unwrap()
            .contains("generation-2"));
        assert!(!dir.join("actions.log.4").exists());
        // Legacy watchdog.log.old is adopted, not orphaned.
        let legacy_log = dir.join("watchdog.log");
        std::fs::write(&legacy_log, "current-padding-over-cap").unwrap();
        std::fs::write(dir.join("watchdog.log.old"), "legacy").unwrap();
        rotate_log_if_needed(&legacy_log, 16, 3);
        assert_eq!(
            std::fs::read_to_string(dir.join("watchdog.log.3")).unwrap(),
            "legacy"
        );
        assert!(!dir.join("watchdog.log.old").exists());
        // Missing file and keep=0 are silent no-ops.
        rotate_log_if_needed(&dir.join("nope.log"), 16, 3);
        std::fs::write(&log, "generation-x-padding").unwrap();
        rotate_log_if_needed(&log, 16, 0);
        assert!(log.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
