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
//! Intentional stop stays stopped: tray Quit and the dashboard
//! stop button write `watchdog-stop.flag`, the watchdog sees it
//! and exits. A manual agent launch clears the flag, so starting
//! the agent by hand re-arms supervision. The kill switch to
//! Observe is a mode change and never touches the watchdog.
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
/// first) two failed polls are enough to start the agent.
const COLD_FAIL_THRESHOLD: u32 = 2;
/// Crash-loop cap: at most this many restarts per rolling hour,
/// with growing backoff between them, so a broken agent cannot
/// spin the CPU or fill the disk with logs.
const MAX_RESTARTS_PER_HOUR: usize = 10;
const UPDATE_PAUSE_MAX_AGE_SECS: u64 = 600;
const GRACE_MAX_AGE_SECS: u64 = 120;
const LOG_CAP_BYTES: u64 = 256 * 1024;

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

pub fn write_flag(path: &Path) {
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = std::fs::write(path, format!("{}\n", now_unix()));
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
            let _ = spawn_detached(&exe, &["--watchdog", "--port", &port_arg]);
        }
    }
    #[cfg(not(windows))]
    let _ = port;
}

/// Intentional stop: tray Quit and the dashboard stop button.
/// The watchdog sees the flag within one poll and exits.
pub fn request_stop(dir: &Path) {
    write_flag(&stop_flag(dir));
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
        if let Some(last) = self.last_restart {
            if now.saturating_sub(last) < self.backoff_secs(now) {
                return Action::Wait;
            }
        }
        self.failures = 0;
        self.restarts.push(now);
        self.restart_count += 1;
        self.last_restart = Some(now);
        Action::Restart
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
    let tmp = dir.join("watchdog-status.json.tmp");
    if std::fs::write(&tmp, value.to_string()).is_ok() {
        let _ = std::fs::rename(&tmp, status_path(dir));
    }
}

fn log_line(dir: &Path, message: &str) {
    let path = log_path(dir);
    if let Ok(meta) = std::fs::metadata(&path) {
        if meta.len() > LOG_CAP_BYTES {
            let _ = std::fs::rename(&path, dir.join("watchdog.log.old"));
        }
    }
    if let Ok(mut file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
    {
        let _ = writeln!(file, "{} {message}", now_unix());
    }
}

/// One health poll: the dashboard on localhost, the same page the
/// update watchdog polls. No new endpoint, no credentials needed,
/// and a hung state mutex or listener shows up as a timeout.
fn poll_healthy(port: u16) -> bool {
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    let Ok(mut stream) = std::net::TcpStream::connect_timeout(&addr, Duration::from_secs(3)) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
    let request = format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n");
    if stream.write_all(request.as_bytes()).is_err() {
        return false;
    }
    let mut buf = Vec::with_capacity(8192);
    let mut chunk = [0u8; 4096];
    loop {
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
#[cfg(windows)]
pub fn spawn_detached(exe: &Path, args: &[&str]) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
    const CREATE_BREAKAWAY_FROM_JOB: u32 = 0x0100_0000;
    let mut last_error = String::new();
    for flags in [
        CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP | CREATE_BREAKAWAY_FROM_JOB,
        CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP,
    ] {
        match Command::new(exe)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(flags)
            .spawn()
        {
            Ok(_) => return Ok(()),
            Err(e) => last_error = e.to_string(),
        }
    }
    Err(last_error)
}

#[cfg(not(windows))]
pub fn spawn_detached(exe: &Path, args: &[&str]) -> Result<(), String> {
    std::process::Command::new(exe)
        .args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map(|_| ())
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
        let now = now_unix();
        let stop = stop_flag(dir).exists();
        let paused = flag_fresh(&update_flag(dir), now, UPDATE_PAUSE_MAX_AGE_SECS)
            || flag_fresh(&grace_flag(dir), now, GRACE_MAX_AGE_SECS);
        let healthy = !stop && !paused && poll_healthy(port);
        match policy.on_poll(now, healthy, stop, paused) {
            Action::ExitStop => {
                log_line(dir, "watchdog stop flag seen, exiting");
                write_status(dir, &policy, now);
                std::process::exit(0);
            }
            Action::Restart => {
                let killed = kill_hung_agent(dir, &exe);
                let reason = match killed {
                    Some(pid) => format!("agent hung, killed pid {pid}, restarting"),
                    None => "agent not answering, restarting".to_string(),
                };
                log_line(
                    dir,
                    &format!("{reason} (restart {} total)", policy.restart_count),
                );
                match spawn_detached(&exe, &["--wait-port"]) {
                    Ok(()) => log_line(dir, "agent restart spawned"),
                    Err(e) => log_line(dir, &format!("agent restart spawn failed: {e}")),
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
        // An update swapped the exe under this watchdog: hand over
        // to the new binary so supervision code stays current.
        if healthy && stamp_at_start.is_some() && exe_stamp(&exe) != stamp_at_start {
            log_line(dir, "exe changed on disk, handing over to new watchdog");
            let port_arg = port.to_string();
            let _ = spawn_detached(
                &exe,
                &["--watchdog", "--watchdog-wait", "--port", &port_arg],
            );
            std::process::exit(0);
        }
        std::thread::sleep(Duration::from_secs(POLL_SECS));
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
    fn cold_start_starts_agent_after_two_failures() {
        // Autostart path: watchdog first, no agent yet.
        let mut p = policy();
        assert_eq!(p.on_poll(0, false, false, false), Action::Wait);
        assert_eq!(p.on_poll(15, false, false, false), Action::Restart);
        assert_eq!(p.restart_count, 1);
        assert_eq!(p.last_restart, Some(15));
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
    fn stop_flag_always_exits() {
        let mut p = policy();
        assert_eq!(p.on_poll(0, true, true, false), Action::ExitStop);
        assert_eq!(p.on_poll(15, false, true, false), Action::ExitStop);
        // Stop wins over an update pause too.
        assert_eq!(p.on_poll(30, false, true, true), Action::ExitStop);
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
        // Agent dies again at once: three failures by 90 s, but
        // backoff after one recent restart is 60 s, so the second
        // restart waits until 105 s.
        assert_eq!(p.on_poll(60, false, false, false), Action::Wait);
        assert_eq!(p.on_poll(75, false, false, false), Action::Wait);
        assert_eq!(p.on_poll(90, false, false, false), Action::Wait);
        assert_eq!(p.on_poll(105, false, false, false), Action::Restart);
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
}
