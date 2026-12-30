//! Per-user rescue scheduled task: the layer under the watchdog.
//!
//! Why it exists: on 2026-12-30 the PC peer went dead on every
//! port and neither agent nor watchdog could be reached or
//! revived remotely. The watchdog only helps while it lives; if
//! both processes die (kill, crash, a bad update handover), only
//! a logon brings them back. The rescue task closes that hole:
//! Task Scheduler starts `exe --watchdog` at logon and every
//! five minutes, per-user, no admin. The watchdog singleton
//! mutex makes the five-minute launch a quiet no-op while a
//! watchdog already runs, and an active stop flag makes it exit
//! quietly, so an intentional stop is never undone by the task.
//! The task is tied to autostart: turning autostart on creates
//! it, turning autostart off deletes it, the uninstaller deletes
//! it, and the agent self-repairs it at startup when autostart
//! is on and the task is missing or stale (points at another
//! exe, lost a trigger, was disabled).
//!
//! Honest limits: the task runs as the logged-on user, so it
//! cannot start before logon, cannot start the Tailscale service
//! (that needs admin), and a user who deletes the task and turns
//! autostart off has opted out. Crash recovery, not tamper
//! resistance, same as the watchdog.

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub const TASK_NAME: &str = "muse-pc-use rescue";
#[cfg_attr(not(windows), allow(dead_code))]
pub const REPEAT_INTERVAL: &str = "PT5M";

/// XML-escape text interpolated into the task definition. The
/// exe path and the user name are the only interpolated values;
/// both can carry `&` or `<` on real machines, and an unescaped
/// one makes schtasks reject the whole task silently.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn xml_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(c),
        }
    }
    out
}

/// The scheduled-task definition. Pure, unit tested: logon plus
/// a five-minute repetition, IgnoreNew so a launch while the
/// watchdog runs is dropped by the scheduler too, battery
/// settings off so a laptop on battery still revives,
/// StartWhenAvailable so a missed run fires after sleep, Hidden
/// false so the owner can see and delete it in Task Scheduler,
/// and ExecutionTimeLimit PT0S because the watchdog is meant to
/// run forever (the 72 h default would kill it on day three).
#[cfg_attr(not(windows), allow(dead_code))]
pub fn task_xml(exe: &Path, user: &str) -> String {
    let exe_text = exe.to_string_lossy();
    let workdir = exe
        .parent()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>muse-pc-use rescue: starts the watchdog at logon and every 5 minutes so a dead agent revives without a reboot. Tied to autostart; turning autostart off or uninstalling removes this task.</Description>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
      <UserId>{user}</UserId>
    </LogonTrigger>
    <TimeTrigger>
      <Repetition>
        <Interval>{interval}</Interval>
        <StopAtDurationEnd>false</StopAtDurationEnd>
      </Repetition>
      <StartBoundary>2026-01-01T00:00:00</StartBoundary>
      <Enabled>true</Enabled>
    </TimeTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>{user}</UserId>
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>LeastPrivilege</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings>
      <StopOnIdleEnd>false</StopOnIdleEnd>
      <RestartOnIdle>false</RestartOnIdle>
    </IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>7</Priority>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{exe}</Command>
      <Arguments>--watchdog</Arguments>
      <WorkingDirectory>{workdir}</WorkingDirectory>
    </Exec>
  </Actions>
</Task>
"#,
        user = xml_escape(user),
        interval = REPEAT_INTERVAL,
        exe = xml_escape(&exe_text),
        workdir = xml_escape(&workdir),
    )
}

/// schtasks /XML wants UTF-16LE with a BOM; a UTF-8 file with an
/// encoding declaration is rejected on some Windows builds.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn xml_utf16le_bom(xml: &str) -> Vec<u8> {
    let mut bytes = vec![0xFF, 0xFE];
    for unit in xml.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    bytes
}

/// Current user as DOMAIN\name for the task principal. Env vars
/// are what the interactive session itself carries; USERNAME
/// alone still resolves for a local account.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn current_user() -> String {
    let name = std::env::var("USERNAME").unwrap_or_default();
    match std::env::var("USERDOMAIN") {
        Ok(domain) if !domain.is_empty() && !name.is_empty() => format!("{domain}\\{name}"),
        _ => name,
    }
}

/// Rescue task state for health, dashboard and doctor. `state`
/// is one of: "on", "missing", "stale", "disabled", "error",
/// "unsupported" (not Windows). `detail` is the plain reason.
#[derive(Debug, Clone, PartialEq)]
pub struct RescueStatus {
    pub state: &'static str,
    pub detail: String,
}

impl RescueStatus {
    pub fn is_on(&self) -> bool {
        self.state == "on"
    }
    pub fn health_value(&self) -> serde_json::Value {
        serde_json::json!({
            "name": TASK_NAME,
            "state": self.state,
            "detail": self.detail,
        })
    }
}

/// Classify `schtasks /Query /TN <name> /XML` output against the
/// exe it must launch. Pure, unit tested. Stale covers every
/// drift that would silently stop revival: another exe path, a
/// missing --watchdog argument, a lost logon or five-minute
/// trigger, a changed multiple-instances policy.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn classify_task_xml(xml: &str, exe: &Path) -> RescueStatus {
    let lower = xml.to_lowercase();
    let exe_lower = xml_escape(&exe.to_string_lossy()).to_lowercase();
    if lower.contains("<enabled>false</enabled>")
        && lower.contains("<settings>")
        && lower
            .split("<settings>")
            .nth(1)
            .is_some_and(|settings| settings.contains("<enabled>false</enabled>"))
    {
        return RescueStatus {
            state: "disabled",
            detail: "rescue task exists but is disabled in Task Scheduler".to_string(),
        };
    }
    let mut problems: Vec<&str> = Vec::new();
    if !lower.contains(&exe_lower) {
        problems.push("points at another exe");
    }
    if !lower.contains("--watchdog") {
        problems.push("missing --watchdog argument");
    }
    if !lower.contains("<logontrigger>") {
        problems.push("missing logon trigger");
    }
    if !lower.contains(&format!(
        "<interval>{}</interval>",
        REPEAT_INTERVAL.to_lowercase()
    )) {
        problems.push("missing 5 minute repetition");
    }
    if !lower.contains("<multipleinstancespolicy>ignorenew</multipleinstancespolicy>") {
        problems.push("multiple instances policy is not IgnoreNew");
    }
    if problems.is_empty() {
        RescueStatus {
            state: "on",
            detail: "logon plus every 5 minutes, launches this exe --watchdog".to_string(),
        }
    } else {
        RescueStatus {
            state: "stale",
            detail: problems.join(", "),
        }
    }
}

#[cfg(windows)]
fn run_schtasks(args: &[&str]) -> Result<std::process::Output, String> {
    use std::process::{Command, Stdio};
    let mut cmd = Command::new("schtasks.exe");
    crate::console::no_window(&mut cmd);
    let mut child = cmd
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("start schtasks: {e}"))?;
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => {
                return child
                    .wait_with_output()
                    .map_err(|e| format!("schtasks output: {e}"))
            }
            Ok(None) if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                return Err("schtasks timed out after 15 s".to_string());
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(50)),
            Err(e) => return Err(format!("schtasks wait: {e}")),
        }
    }
}

fn output_text(output: &std::process::Output) -> String {
    let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr);
    if !stderr.trim().is_empty() {
        if !text.trim().is_empty() {
            text.push(' ');
        }
        text.push_str(stderr.trim());
    }
    text.trim().to_string()
}

/// Fresh query, no cache. Doctor and self-repair use this;
/// health and the dashboard use the cached wrapper below so a
/// health poll never spawns schtasks.
pub fn status_fresh() -> RescueStatus {
    #[cfg(windows)]
    {
        let exe = match std::env::current_exe() {
            Ok(exe) => exe,
            Err(e) => {
                return RescueStatus {
                    state: "error",
                    detail: format!("current exe unknown: {e}"),
                }
            }
        };
        match run_schtasks(&["/Query", "/TN", TASK_NAME, "/XML"]) {
            Ok(output) if output.status.success() => {
                classify_task_xml(&String::from_utf8_lossy(&output.stdout), &exe)
            }
            Ok(output) => {
                let text = output_text(&output);
                // Localized Windows: the error text is not a
                // reliable missing signal, so ask the task list.
                // Absent there means missing in any language;
                // present but unqueryable stays an honest error.
                let listed = run_schtasks(&["/Query", "/FO", "CSV", "/NH"])
                    .map(|list| {
                        String::from_utf8_lossy(&list.stdout)
                            .lines()
                            .any(|line| line.contains(TASK_NAME))
                    })
                    .unwrap_or(true);
                if !listed
                    || text.to_lowercase().contains("cannot find")
                    || text.to_lowercase().contains("does not exist")
                {
                    RescueStatus {
                        state: "missing",
                        detail: "no rescue task registered".to_string(),
                    }
                } else {
                    RescueStatus {
                        state: "error",
                        detail: format!("schtasks query failed: {text}"),
                    }
                }
            }
            Err(e) => RescueStatus {
                state: "error",
                detail: e,
            },
        }
    }
    #[cfg(not(windows))]
    {
        RescueStatus {
            state: "unsupported",
            detail: "rescue task is Windows only".to_string(),
        }
    }
}

static CACHE: Mutex<Option<(Instant, RescueStatus)>> = Mutex::new(None);
static REFRESHING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
const CACHE_TTL: Duration = Duration::from_secs(60);

/// Cached status for health and dashboard. Never blocks the
/// caller on schtasks: a slow query inside a health poll would
/// trip the watchdog deadline and look like a hung agent.
/// Stale or first call returns the last known value (or
/// "checking") and refreshes on a background thread, at most
/// one query per minute.
pub fn status_cached() -> RescueStatus {
    let (stale, known) = {
        let cache = CACHE.lock().unwrap_or_else(|e| e.into_inner());
        match cache.as_ref() {
            Some((at, status)) => (at.elapsed() >= CACHE_TTL, status.clone()),
            None => (
                true,
                RescueStatus {
                    state: "checking",
                    detail: "rescue task query in flight".to_string(),
                },
            ),
        }
    };
    if stale
        && REFRESHING
            .compare_exchange(
                false,
                true,
                std::sync::atomic::Ordering::SeqCst,
                std::sync::atomic::Ordering::SeqCst,
            )
            .is_ok()
    {
        std::thread::spawn(|| {
            let status = status_fresh();
            *CACHE.lock().unwrap_or_else(|e| e.into_inner()) = Some((Instant::now(), status));
            REFRESHING.store(false, std::sync::atomic::Ordering::SeqCst);
        });
    }
    known
}

fn invalidate_cache() {
    *CACHE.lock().unwrap_or_else(|e| e.into_inner()) = None;
}

/// Create or replace the rescue task for this exe. The XML file
/// lands in the agent dir (kept, so the owner can read exactly
/// what was registered) and schtasks consumes it by fixed argv,
/// no shell anywhere in the path.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn ensure_task(agent_dir: &Path) -> Result<(), String> {
    #[cfg(windows)]
    {
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let user = current_user();
        if user.is_empty() {
            return Err("current user unknown, cannot register rescue task".to_string());
        }
        let xml = task_xml(&exe, &user);
        std::fs::create_dir_all(agent_dir).map_err(|e| format!("agent dir: {e}"))?;
        let xml_path: PathBuf = agent_dir.join("rescue-task.xml");
        std::fs::write(&xml_path, xml_utf16le_bom(&xml))
            .map_err(|e| format!("write {}: {e}", xml_path.display()))?;
        let xml_arg = xml_path.to_string_lossy().into_owned();
        let output = run_schtasks(&["/Create", "/TN", TASK_NAME, "/XML", &xml_arg, "/F"])?;
        invalidate_cache();
        if output.status.success() {
            Ok(())
        } else {
            Err(format!("schtasks create failed: {}", output_text(&output)))
        }
    }
    #[cfg(not(windows))]
    {
        let _ = agent_dir;
        Err("rescue task is Windows only".to_string())
    }
}

/// Delete the rescue task. Already missing counts as removed;
/// any other failure is reported, because a task left behind
/// would keep reviving an agent the owner told to stop.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn remove_task() -> Result<(), String> {
    #[cfg(windows)]
    {
        if status_fresh().state == "missing" {
            invalidate_cache();
            return Ok(());
        }
        let output = run_schtasks(&["/Delete", "/TN", TASK_NAME, "/F"])?;
        invalidate_cache();
        if output.status.success() {
            Ok(())
        } else {
            Err(format!("schtasks delete failed: {}", output_text(&output)))
        }
    }
    #[cfg(not(windows))]
    {
        Ok(())
    }
}

/// Agent-start self-repair, run on a background thread by the
/// watchdog startup path: autostart on plus a missing, stale or
/// disabled rescue task means re-register it and log the result.
/// Autostart off is the owner's opt-out and is respected: no
/// task is created behind their back.
#[cfg(windows)]
pub fn self_repair(agent_dir: &Path, autostart_on: bool) -> Option<String> {
    if !autostart_on {
        return None;
    }
    let status = status_fresh();
    if status.is_on() {
        return None;
    }
    Some(match ensure_task(agent_dir) {
        Ok(()) => format!(
            "rescue task self-repaired (was {}: {})",
            status.state, status.detail
        ),
        Err(e) => format!(
            "rescue task self-repair failed (was {}: {}): {e}",
            status.state, status.detail
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exe() -> PathBuf {
        PathBuf::from(r"C:\Users\a & b\AppData\Local\muse-pc-use\muse-host-agent.exe")
    }

    #[test]
    fn task_xml_has_every_required_setting() {
        let xml = task_xml(&exe(), r"PC\a & b");
        for needle in [
            "<LogonTrigger>",
            "<Interval>PT5M</Interval>",
            "<MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>",
            "<StartWhenAvailable>true</StartWhenAvailable>",
            "<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>",
            "<StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>",
            "<Hidden>false</Hidden>",
            "<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>",
            "<Arguments>--watchdog</Arguments>",
            "<LogonType>InteractiveToken</LogonType>",
            "<RunLevel>LeastPrivilege</RunLevel>",
        ] {
            assert!(xml.contains(needle), "missing {needle}");
        }
        // Path and user are escaped, never raw.
        assert!(xml.contains(r"C:\Users\a &amp; b\AppData"), "{xml}");
        assert!(xml.contains(r"<UserId>PC\a &amp; b</UserId>"), "{xml}");
        assert!(!xml.contains("a & b"), "unescaped ampersand: {xml}");
    }

    #[test]
    fn xml_is_utf16le_with_bom() {
        let bytes = xml_utf16le_bom("<Task/>");
        assert_eq!(&bytes[..2], &[0xFF, 0xFE]);
        assert_eq!(bytes.len(), 2 + "<Task/>".len() * 2);
        assert_eq!(&bytes[2..4], &[b'<', 0]);
    }

    #[test]
    fn classify_on_stale_and_disabled() {
        let xml = task_xml(&exe(), r"PC\user");
        assert_eq!(classify_task_xml(&xml, &exe()).state, "on");
        // Another exe: stale, named.
        let other = PathBuf::from(r"C:\elsewhere\muse-host-agent.exe");
        let stale = classify_task_xml(&xml, &other);
        assert_eq!(stale.state, "stale");
        assert!(stale.detail.contains("another exe"), "{}", stale.detail);
        // Lost repetition: stale.
        let no_repeat = xml.replace("<Interval>PT5M</Interval>", "<Interval>PT1H</Interval>");
        let stale = classify_task_xml(&no_repeat, &exe());
        assert_eq!(stale.state, "stale");
        assert!(stale.detail.contains("5 minute"), "{}", stale.detail);
        // Disabled in Settings: its own state, not stale.
        let disabled = xml.replace(
            "<Enabled>true</Enabled>\n    <Hidden>",
            "<Enabled>false</Enabled>\n    <Hidden>",
        );
        assert_eq!(classify_task_xml(&disabled, &exe()).state, "disabled");
        // Empty query output is stale, never on.
        assert_eq!(classify_task_xml("", &exe()).state, "stale");
    }

    #[test]
    fn escape_covers_all_five() {
        assert_eq!(
            xml_escape(r#"a&b<c>d"e'f"#),
            "a&amp;b&lt;c&gt;d&quot;e&apos;f"
        );
    }
}
