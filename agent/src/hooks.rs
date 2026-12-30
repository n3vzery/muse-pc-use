//! PreToolUse / PostToolUse hooks (v0.14).
//!
//! Hooks are owner-configured shell commands that run around tool
//! calls. They are edited only in the local dashboard and persisted
//! in the agent config file; nothing here parses hook definitions
//! from the API or from tool parameters, and the coordinator must
//! never accept them from there. A hook definition arriving over
//! /v1/* or MCP would be remote code execution by design, so the
//! only constructors of a saved [`HooksConfig`] are the dashboard
//! handler and config load.
//!
//! The payload handed to a hook on stdin is a small JSON object:
//! event, tool, a redacted summary and the effective mode, plus an
//! outcome word for PostToolUse. It never carries tool parameters,
//! file contents, clipboard content, typed text or secrets. The
//! summary is expected to come from params_summary (already
//! redacted) and is scrubbed again here with an allowlist, so even
//! a raw summary passed by mistake cannot leak its tail.
//!
//! Failure policy: a PreToolUse hook may block the call or only
//! warn, per its on_failure setting. A PostToolUse hook can only
//! warn; the tool already ran, so blocking is meaningless and a
//! post hook configured with block is rejected at validation time
//! and treated as warn by the runner if it ever gets through.

use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Hard cap for one hook run, whatever the config says.
pub(crate) const MAX_TIMEOUT_SECS: u64 = 30;
pub(crate) const DEFAULT_TIMEOUT_SECS: u64 = 10;
/// Dashboard sanity caps, enforced by validation.
pub(crate) const MAX_HOOKS: usize = 32;
pub(crate) const MAX_COMMAND_CHARS: usize = 8192;
pub(crate) const MAX_MATCHER_CHARS: usize = 128;
/// Captured hook output kept per stream; draining continues past
/// the cap so a chatty hook cannot deadlock on a full pipe.
const OUTPUT_CAP_BYTES: usize = 8 * 1024;
const SUMMARY_MAX_CHARS: usize = 300;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum HookEvent {
    #[serde(alias = "PreToolUse")]
    PreToolUse,
    #[serde(alias = "PostToolUse")]
    PostToolUse,
}

impl HookEvent {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            HookEvent::PreToolUse => "pre_tool_use",
            HookEvent::PostToolUse => "post_tool_use",
        }
    }
}

/// What a failing hook does. Block is only valid for PreToolUse.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum HookFailureAction {
    Block,
    #[default]
    Warn,
}

/// One dashboard-configured hook. Serialized as part of the agent
/// config; every field has a default except event and command, so
/// an old or hand-trimmed config entry still loads and is then
/// checked by [`HooksConfig::validate`].
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct Hook {
    pub(crate) event: HookEvent,
    /// Glob over the tool name: `*` any run, `?` one char,
    /// case-insensitive. `*` alone matches every tool.
    #[serde(default = "default_matcher")]
    pub(crate) matcher: String,
    /// Shell command line, run with PowerShell on Windows and
    /// `sh -c` elsewhere. The JSON payload arrives on stdin.
    pub(crate) command: String,
    /// Seconds before the hook process tree is killed. Clamped
    /// to 1..=30 at run time and by normalization.
    #[serde(default = "default_timeout_secs")]
    pub(crate) timeout_secs: u64,
    #[serde(default)]
    pub(crate) on_failure: HookFailureAction,
    #[serde(default = "default_enabled")]
    pub(crate) enabled: bool,
}

fn default_matcher() -> String {
    "*".to_string()
}

fn default_timeout_secs() -> u64 {
    DEFAULT_TIMEOUT_SECS
}

fn default_enabled() -> bool {
    true
}

impl Hook {
    pub(crate) fn matches(&self, event: HookEvent, tool: &str) -> bool {
        self.enabled && self.event == event && matcher_matches(&self.matcher, tool)
    }

    /// Timeout actually used: config value clamped to 1..=30.
    pub(crate) fn effective_timeout_secs(&self) -> u64 {
        self.timeout_secs.clamp(1, MAX_TIMEOUT_SECS)
    }

    /// Failure action actually used. PostToolUse is warn-only
    /// even if an unvalidated config says block.
    pub(crate) fn effective_on_failure(&self) -> HookFailureAction {
        match self.event {
            HookEvent::PreToolUse => self.on_failure,
            HookEvent::PostToolUse => HookFailureAction::Warn,
        }
    }

    fn validate(&self, index: usize) -> Result<(), String> {
        let label = format!("hook {}", index + 1);
        let matcher = self.matcher.trim();
        if matcher.is_empty() {
            return Err(format!("{label}: matcher must not be empty"));
        }
        if matcher.chars().count() > MAX_MATCHER_CHARS {
            return Err(format!(
                "{label}: matcher is longer than {MAX_MATCHER_CHARS} chars"
            ));
        }
        if !matcher
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ':' | '*' | '?'))
        {
            return Err(format!(
                "{label}: matcher may only contain letters, digits, _ - . : * ?"
            ));
        }
        let command = self.command.trim();
        if command.is_empty() {
            return Err(format!("{label}: command must not be empty"));
        }
        if command.chars().count() > MAX_COMMAND_CHARS {
            return Err(format!(
                "{label}: command is longer than {MAX_COMMAND_CHARS} chars"
            ));
        }
        if command.contains('\0') {
            return Err(format!("{label}: command must not contain NUL"));
        }
        if self.event == HookEvent::PostToolUse && self.on_failure == HookFailureAction::Block {
            return Err(format!(
                "{label}: post_tool_use hooks can only warn, not block"
            ));
        }
        Ok(())
    }
}

/// All configured hooks, in dashboard order. Stored in the agent
/// config under a `hooks` field with `#[serde(default)]`, so
/// configs from before v0.14 load with no hooks.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub(crate) struct HooksConfig {
    #[serde(default)]
    pub(crate) hooks: Vec<Hook>,
}

impl HooksConfig {
    /// Parse a dashboard-submitted JSON object and validate it.
    /// This is for the dashboard handler only; never feed API or
    /// tool-parameter JSON into it.
    pub(crate) fn from_json_str(text: &str) -> Result<Self, String> {
        let config: HooksConfig =
            serde_json::from_str(text).map_err(|e| format!("bad hooks config: {e}"))?;
        config.normalized()
    }

    pub(crate) fn validate(&self) -> Result<(), String> {
        if self.hooks.len() > MAX_HOOKS {
            return Err(format!("at most {MAX_HOOKS} hooks are allowed"));
        }
        for (index, hook) in self.hooks.iter().enumerate() {
            hook.validate(index)?;
        }
        Ok(())
    }

    /// Validate, then trim matcher and command and clamp every
    /// timeout into 1..=30. The dashboard saves the normalized
    /// form so what is stored is what will run.
    pub(crate) fn normalized(mut self) -> Result<Self, String> {
        self.validate()?;
        for hook in &mut self.hooks {
            hook.matcher = hook.matcher.trim().to_string();
            hook.command = hook.command.trim().to_string();
            hook.timeout_secs = hook.effective_timeout_secs();
        }
        Ok(self)
    }

    /// Enabled hooks for this event and tool, in config order,
    /// with their config indexes for reporting.
    pub(crate) fn matching<'a>(&'a self, event: HookEvent, tool: &str) -> Vec<(usize, &'a Hook)> {
        self.hooks
            .iter()
            .enumerate()
            .filter(|(_, hook)| hook.matches(event, tool))
            .collect()
    }

    /// Fast path for the tool-call path: skip hook work entirely
    /// when nothing is enabled.
    pub(crate) fn has_enabled(&self) -> bool {
        self.hooks.iter().any(|hook| hook.enabled)
    }
}

/// Glob match for tool names: `*` any run, `?` one char,
/// case-insensitive. Iterative with star backtracking, so a
/// pathological matcher cannot blow up like a recursive match.
pub(crate) fn matcher_matches(pattern: &str, tool: &str) -> bool {
    let p: Vec<char> = pattern.trim().to_lowercase().chars().collect();
    let t: Vec<char> = tool.trim().to_lowercase().chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star: Option<(usize, usize)> = None;
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some((pi, ti));
            pi += 1;
        } else if let Some((star_pi, star_ti)) = star {
            pi = star_pi + 1;
            star = Some((star_pi, star_ti + 1));
            ti = star_ti + 1;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// JSON payload written to the hook's stdin. Built only through
/// [`HookPayload::new`], which redacts the summary and sanitizes
/// tool, mode and outcome, so no caller can smuggle raw tool
/// parameters, file contents or clipboard text into a hook.
#[derive(Clone, Debug, Serialize)]
pub(crate) struct HookPayload {
    pub(crate) event: HookEvent,
    pub(crate) tool: String,
    pub(crate) summary: String,
    pub(crate) mode: String,
    /// PostToolUse only: ok, error, denied or cancelled.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) outcome: Option<String>,
}

impl HookPayload {
    pub(crate) fn new(event: HookEvent, tool: &str, summary: &str, mode: &str) -> Self {
        HookPayload {
            event,
            tool: sanitize_tool(tool),
            summary: redact_summary(summary),
            mode: sanitize_mode(mode),
            outcome: None,
        }
    }

    pub(crate) fn with_outcome(mut self, outcome: &str) -> Self {
        self.outcome = match outcome.trim().to_ascii_lowercase().as_str() {
            "ok" | "error" | "denied" | "cancelled" => Some(outcome.trim().to_ascii_lowercase()),
            _ => None,
        };
        self
    }

    fn to_json(&self) -> String {
        serde_json::to_string(self).unwrap_or_else(|_| "{\"event\":\"pre_tool_use\"}".to_string())
    }
}

fn sanitize_tool(tool: &str) -> String {
    let cleaned: String = tool
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ':'))
        .take(64)
        .collect();
    if cleaned.is_empty() {
        "unknown".to_string()
    } else {
        cleaned
    }
}

fn sanitize_mode(mode: &str) -> String {
    match mode.trim().to_ascii_lowercase().as_str() {
        "observe" | "approve" | "auto" | "turbo" => mode.trim().to_ascii_lowercase(),
        _ => "unknown".to_string(),
    }
}

/// Allowlist redaction for the summary. Only known-safe
/// key=value fields survive, with value shapes checked per key;
/// bare tokens, unknown fields and sensitive fields are dropped
/// together with any tail up to the next safe field, because
/// values like element labels and filters can contain spaces.
/// A shell summary keeps only the program name after cmd=, never
/// its arguments. The result is one line, capped, and "-" when
/// nothing safe remains.
pub(crate) fn redact_summary(summary: &str) -> String {
    const NUMERIC_KEYS: &[&str] = &[
        "chars",
        "old_chars",
        "new_chars",
        "pattern_chars",
        "count",
        "bytes",
        "offset",
        "limit",
        "depth",
        "monitor",
        "pid",
        "exit",
        "ms",
        "wait_ms",
        "max_results",
        "timeout_ms",
        "watch_id",
        "job_id",
        "x",
        "y",
        "keys",
        "edits",
        "actions",
        "quality",
    ];
    const BOOL_KEYS: &[&str] = &[
        "recursive",
        "case_sensitive",
        "regex",
        "append",
        "allow_downgrade",
    ];
    const WORD_KEYS: &[&str] = &[
        "format",
        "encoding",
        "tool",
        "kind",
        "mode",
        "result",
        "session",
        "checkpoint_id",
    ];
    const PATH_KEYS: &[&str] = &["path", "cwd", "paths"];

    let mut out: Vec<String> = Vec::new();
    for token in summary.split_whitespace() {
        let Some((key, value)) = token.split_once('=') else {
            // Bare token: file content, clipboard text, a shell
            // argument or a label tail. Never kept.
            continue;
        };
        let key_lc = key.to_ascii_lowercase();
        if key_lc == "cmd" {
            // Keep the program name only, and only when it looks
            // like one; an assignment or credentialed URL as the
            // first token is dropped whole. Arguments after it
            // are bare tokens or unknown fields and stay dropped
            // until a safe field such as chars= resumes.
            let program = value.trim_matches(|c| matches!(c, '"' | '\'' | ';' | '&' | '|'));
            if !program.is_empty()
                && program.len() <= 64
                && program.chars().all(|c| {
                    c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '\\' | '/' | ':')
                })
            {
                out.push(format!("cmd={program}"));
            } else {
                out.push("cmd=<redacted>".to_string());
            }
            continue;
        }
        let kept: Option<String> = if NUMERIC_KEYS.contains(&key_lc.as_str()) {
            if !value.is_empty() && value.chars().all(|c| c.is_ascii_digit() || c == '-') {
                Some(token.to_string())
            } else {
                Some(format!("{key}=<redacted>"))
            }
        } else if BOOL_KEYS.contains(&key_lc.as_str()) {
            if matches!(value, "true" | "false") {
                Some(token.to_string())
            } else {
                Some(format!("{key}=<redacted>"))
            }
        } else if key_lc == "scale" {
            if value.parse::<f64>().is_ok() {
                Some(token.to_string())
            } else {
                Some(format!("{key}=<redacted>"))
            }
        } else if key_lc == "sha256" {
            if (value.len() == 12 || value.len() == 64)
                && value.chars().all(|c| c.is_ascii_hexdigit())
            {
                Some(token.to_string())
            } else {
                Some(format!("{key}=<redacted>"))
            }
        } else if WORD_KEYS.contains(&key_lc.as_str()) {
            if !value.is_empty()
                && value.len() <= 64
                && value
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
            {
                Some(token.to_string())
            } else {
                Some(format!("{key}=<redacted>"))
            }
        } else if PATH_KEYS.contains(&key_lc.as_str()) {
            // A path is the point of a file hook, but a value
            // shaped like a credentialed URL is not a path.
            if value.is_empty() || value.contains("://") || value.contains('@') {
                Some(format!("{key}=<redacted>"))
            } else {
                Some(token.to_string())
            }
        } else {
            None
        };
        // Unknown or sensitive fields (element, combo, filter,
        // id, name, query, title, token, secret, text, content,
        // ...) are dropped; their space-separated tail consists
        // of bare tokens, which are dropped above, until the
        // next safe key=value field resumes.
        if let Some(field) = kept {
            out.push(field);
        }
    }
    let joined = out.join(" ");
    let cleaned: String = joined
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(SUMMARY_MAX_CHARS)
        .collect();
    let cleaned = cleaned.trim().to_string();
    if cleaned.is_empty() {
        "-".to_string()
    } else {
        cleaned
    }
}

/// Outcome of one hook run. The command text is deliberately not
/// repeated here: it is dashboard config and may contain anything
/// the owner typed, so logs carry the matcher and index instead.
#[derive(Clone, Debug)]
pub(crate) struct HookRunResult {
    pub(crate) hook_index: usize,
    pub(crate) matcher: String,
    pub(crate) success: bool,
    pub(crate) exit_code: Option<i32>,
    pub(crate) timed_out: bool,
    pub(crate) spawn_error: Option<String>,
    pub(crate) stdout: String,
    pub(crate) stderr: String,
    pub(crate) duration_ms: u64,
    /// Effective action if this run failed.
    pub(crate) on_failure: HookFailureAction,
}

impl HookRunResult {
    fn failure_reason(&self) -> String {
        if let Some(error) = &self.spawn_error {
            format!("could not start: {error}")
        } else if self.timed_out {
            "timed out and was killed".to_string()
        } else {
            match self.exit_code {
                Some(code) => format!("exit code {code}"),
                None => "killed by a signal".to_string(),
            }
        }
    }
}

/// Result of running every matching hook for one event.
#[derive(Clone, Debug, Default)]
pub(crate) struct HookReport {
    pub(crate) results: Vec<HookRunResult>,
    /// True only for a PreToolUse hook with on_failure=block.
    pub(crate) blocked: bool,
    /// One line per failed warn hook, safe to log or surface.
    pub(crate) warnings: Vec<String>,
}

impl HookReport {
    /// Error line for the blocked tool call, None when allowed.
    pub(crate) fn blocked_reason(&self) -> Option<String> {
        if !self.blocked {
            return None;
        }
        self.results
            .iter()
            .find(|r| !r.success && r.on_failure == HookFailureAction::Block)
            .map(|r| {
                format!(
                    "blocked by pre_tool_use hook {} (matcher {}): {}",
                    r.hook_index + 1,
                    r.matcher,
                    r.failure_reason()
                )
            })
    }
}

/// Run every enabled hook matching the payload event and tool, in
/// config order, sequentially. A blocking PreToolUse failure
/// stops the remaining hooks; warn failures are collected and the
/// rest still run. PostToolUse never blocks. `cwd` is the working
/// directory for hook commands, normally the agent dir.
pub(crate) fn run_hooks(config: &HooksConfig, payload: &HookPayload, cwd: &Path) -> HookReport {
    let mut report = HookReport::default();
    for (index, hook) in config.matching(payload.event, &payload.tool) {
        let result = run_hook(index, hook, payload, cwd);
        if !result.success {
            match result.on_failure {
                HookFailureAction::Block => {
                    report.blocked = true;
                    report.results.push(result);
                    break;
                }
                HookFailureAction::Warn => {
                    report.warnings.push(format!(
                        "{} hook {} (matcher {}) failed: {}",
                        payload.event.as_str(),
                        index + 1,
                        result.matcher,
                        result.failure_reason()
                    ));
                }
            }
        }
        report.results.push(result);
    }
    report
}

/// Run one hook. Never returns Err: spawn failures, timeouts and
/// non-zero exits are all reported as a failed result so the
/// caller applies the on_failure policy uniformly.
pub(crate) fn run_hook(
    hook_index: usize,
    hook: &Hook,
    payload: &HookPayload,
    cwd: &Path,
) -> HookRunResult {
    let started = Instant::now();
    let mut result = HookRunResult {
        hook_index,
        matcher: hook.matcher.clone(),
        success: false,
        exit_code: None,
        timed_out: false,
        spawn_error: None,
        stdout: String::new(),
        stderr: String::new(),
        duration_ms: 0,
        on_failure: hook.effective_on_failure(),
    };
    if hook.command.trim().is_empty() {
        result.spawn_error = Some("empty command".to_string());
        result.duration_ms = started.elapsed().as_millis() as u64;
        return result;
    }

    let mut command = shell_command(&hook.command);
    apply_clean_env(&mut command, payload);
    let mut child = match command
        .current_dir(cwd)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(child) => child,
        Err(e) => {
            result.spawn_error = Some(e.to_string());
            result.duration_ms = started.elapsed().as_millis() as u64;
            return result;
        }
    };
    let pid = child.id();

    // Payload on stdin from a thread: a hook that never reads
    // stdin must not block the runner on a full pipe.
    let payload_json = payload.to_json();
    let stdin_thread = child.stdin.take().map(|mut stdin| {
        std::thread::spawn(move || {
            let _ = stdin.write_all(payload_json.as_bytes());
            let _ = stdin.write_all(b"\n");
        })
    });
    let stdout_thread = child.stdout.take().map(drain_capped);
    let stderr_thread = child.stderr.take().map(drain_capped);

    let timeout = Duration::from_secs(hook.effective_timeout_secs());
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) => {
                if started.elapsed() >= timeout {
                    result.timed_out = true;
                    kill_tree(pid);
                    let _ = child.kill();
                    break child.wait().ok();
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => {
                result.spawn_error = Some(e.to_string());
                break None;
            }
        }
    };
    if let Some(thread) = stdin_thread {
        let _ = thread.join();
    }
    result.stdout = stdout_thread
        .and_then(|t| t.join().ok())
        .unwrap_or_default();
    result.stderr = stderr_thread
        .and_then(|t| t.join().ok())
        .unwrap_or_default();
    result.exit_code = status.and_then(|s| s.code());
    result.success = !result.timed_out
        && result.spawn_error.is_none()
        && status.map(|s| s.success()).unwrap_or(false);
    result.duration_ms = started.elapsed().as_millis() as u64;
    result
}

fn shell_command(command: &str) -> Command {
    #[cfg(windows)]
    {
        let mut cmd = Command::new(crate::files::shell_program());
        crate::console::no_window(&mut cmd);
        cmd.args(["-WindowStyle", "Hidden", "-NoProfile", "-NonInteractive", "-Command", command]);
        cmd
    }
    #[cfg(not(windows))]
    {
        let mut cmd = Command::new("sh");
        cmd.args(["-c", command]);
        cmd
    }
}

/// Clean minimal environment: the agent process environment is
/// never inherited, so tokens or keys present there cannot leak
/// into a hook. Only the variables a shell and ordinary tools
/// need to start are copied from the parent, plus three hook
/// identity variables. The payload itself travels on stdin.
fn apply_clean_env(command: &mut Command, payload: &HookPayload) {
    command.env_clear();
    #[cfg(windows)]
    const ALLOWED: &[&str] = &[
        "PATH",
        "PATHEXT",
        "SystemRoot",
        "WINDIR",
        "ComSpec",
        "TEMP",
        "TMP",
        "USERPROFILE",
        "APPDATA",
        "LOCALAPPDATA",
        "OS",
        "NUMBER_OF_PROCESSORS",
        "PROCESSOR_ARCHITECTURE",
    ];
    #[cfg(not(windows))]
    const ALLOWED: &[&str] = &["PATH", "HOME", "TMPDIR", "LANG", "LC_ALL", "USER"];
    for name in ALLOWED {
        if let Some(value) = std::env::var_os(name) {
            command.env(name, value);
        }
    }
    command.env("MUSE_HOOK_EVENT", payload.event.as_str());
    command.env("MUSE_HOOK_TOOL", &payload.tool);
    command.env("MUSE_HOOK_MODE", &payload.mode);
}

/// Drain a pipe keeping at most OUTPUT_CAP_BYTES, but keep
/// reading to EOF so the hook never blocks on a full pipe.
fn drain_capped(mut pipe: impl Read + Send + 'static) -> std::thread::JoinHandle<String> {
    std::thread::spawn(move || {
        let mut kept: Vec<u8> = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            match pipe.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if kept.len() < OUTPUT_CAP_BYTES {
                        let take = (OUTPUT_CAP_BYTES - kept.len()).min(n);
                        kept.extend_from_slice(&chunk[..take]);
                    }
                }
            }
        }
        String::from_utf8_lossy(&kept).into_owned()
    })
}

/// Kill a timed-out hook and anything it spawned, same shape as
/// the job manager: taskkill /T on Windows, children first
/// elsewhere. The direct child is also killed by the caller.
fn kill_tree(pid: u32) {
    #[cfg(windows)]
    {
        let mut kill = Command::new("taskkill.exe");
        crate::console::no_window(&mut kill);
        let _ = kill
            .args(["/PID", &pid.to_string(), "/T", "/F"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    #[cfg(not(windows))]
    {
        let _ = Command::new("pkill")
            .args(["-TERM", "-P", &pid.to_string()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        let _ = Command::new("kill")
            .args(["-TERM", &pid.to_string()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    let _ = pid;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hook(event: HookEvent, matcher: &str, command: &str) -> Hook {
        Hook {
            event,
            matcher: matcher.to_string(),
            command: command.to_string(),
            timeout_secs: DEFAULT_TIMEOUT_SECS,
            on_failure: HookFailureAction::Warn,
            enabled: true,
        }
    }

    #[test]
    fn matcher_glob() {
        assert!(matcher_matches("*", "run_command"));
        assert!(matcher_matches("run_*", "run_command"));
        assert!(matcher_matches("*_file", "write_file"));
        assert!(matcher_matches("write_file", "write_file"));
        assert!(matcher_matches("WRITE_*", "write_file"), "case-insensitive");
        assert!(matcher_matches("write?file", "write_file"));
        assert!(matcher_matches("w*e*f*e", "write_file"));
        assert!(matcher_matches(" * ", "screenshot"), "trimmed");
        assert!(!matcher_matches("write_*", "read_file"));
        assert!(!matcher_matches("write_file", "write_files"));
        assert!(!matcher_matches("?", "ab"));
        assert!(!matcher_matches("", "run_command"));
        // Pathological pattern stays fast with backtracking.
        assert!(!matcher_matches(
            "*a*a*a*a*a*b",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        ));
    }

    #[test]
    fn config_parse_defaults_and_round_trip() {
        let config = HooksConfig::from_json_str(
            r#"{"hooks":[
                {"event":"pre_tool_use","matcher":"write_*","command":"check.ps1","on_failure":"block"},
                {"event":"PostToolUse","command":"notify.ps1","timeout_secs":5}
            ]}"#,
        )
        .unwrap();
        assert_eq!(config.hooks.len(), 2);
        assert_eq!(config.hooks[0].timeout_secs, DEFAULT_TIMEOUT_SECS);
        assert_eq!(config.hooks[0].on_failure, HookFailureAction::Block);
        assert!(config.hooks[0].enabled);
        assert_eq!(config.hooks[1].event, HookEvent::PostToolUse);
        assert_eq!(config.hooks[1].matcher, "*");
        assert_eq!(config.hooks[1].on_failure, HookFailureAction::Warn);
        // Serialized form loads back identically, and an old
        // config without the field means no hooks.
        let text = serde_json::to_string(&config).unwrap();
        let back: HooksConfig = serde_json::from_str(&text).unwrap();
        assert_eq!(back.hooks.len(), 2);
        assert!(text.contains("\"pre_tool_use\""));
        let empty: HooksConfig = serde_json::from_str("{}").unwrap();
        assert!(empty.hooks.is_empty());
        assert!(!empty.has_enabled());
    }

    #[test]
    fn config_validate_rejects_bad_hooks() {
        // Empty and whitespace-only commands.
        for command in ["", "   ", "\n\t"] {
            let config = HooksConfig {
                hooks: vec![hook(HookEvent::PreToolUse, "*", command)],
            };
            assert!(config.validate().is_err(), "command {command:?}");
            assert!(config.normalized().is_err());
        }
        // Empty matcher and matcher with shell characters.
        for matcher in ["", "  ", "write file", "write;rm", "a/b"] {
            let config = HooksConfig {
                hooks: vec![hook(HookEvent::PreToolUse, matcher, "x")],
            };
            assert!(config.validate().is_err(), "matcher {matcher:?}");
        }
        // PostToolUse cannot block.
        let mut post = hook(HookEvent::PostToolUse, "*", "x");
        post.on_failure = HookFailureAction::Block;
        let config = HooksConfig { hooks: vec![post] };
        let err = config.validate().unwrap_err();
        assert!(err.contains("can only warn"), "{err}");
        // Unknown event and failure action fail at parse time.
        assert!(
            HooksConfig::from_json_str(r#"{"hooks":[{"event":"whenever","command":"x"}]}"#)
                .is_err()
        );
        assert!(HooksConfig::from_json_str(
            r#"{"hooks":[{"event":"pre_tool_use","command":"x","on_failure":"explode"}]}"#
        )
        .is_err());
        // Too many hooks.
        let config = HooksConfig {
            hooks: (0..=MAX_HOOKS)
                .map(|_| hook(HookEvent::PreToolUse, "*", "x"))
                .collect(),
        };
        assert!(config.validate().is_err());
    }

    #[test]
    fn timeout_is_clamped() {
        let mut h = hook(HookEvent::PreToolUse, "*", "x");
        h.timeout_secs = 0;
        assert_eq!(h.effective_timeout_secs(), 1);
        h.timeout_secs = 9999;
        assert_eq!(h.effective_timeout_secs(), MAX_TIMEOUT_SECS);
        h.timeout_secs = 7;
        assert_eq!(h.effective_timeout_secs(), 7);
        // Normalization stores the clamped value.
        let config = HooksConfig::from_json_str(
            r#"{"hooks":[{"event":"pre_tool_use","command":" x ","timeout_secs":3600}]}"#,
        )
        .unwrap();
        assert_eq!(config.hooks[0].timeout_secs, MAX_TIMEOUT_SECS);
        assert_eq!(config.hooks[0].command, "x");
    }

    #[test]
    fn post_hook_never_blocks_even_unvalidated() {
        let mut post = hook(HookEvent::PostToolUse, "*", "x");
        post.on_failure = HookFailureAction::Block;
        assert_eq!(post.effective_on_failure(), HookFailureAction::Warn);
        let mut pre = hook(HookEvent::PreToolUse, "*", "x");
        pre.on_failure = HookFailureAction::Block;
        assert_eq!(pre.effective_on_failure(), HookFailureAction::Block);
    }

    #[test]
    fn matching_respects_event_tool_and_enabled() {
        let mut disabled = hook(HookEvent::PreToolUse, "*", "x");
        disabled.enabled = false;
        let config = HooksConfig {
            hooks: vec![
                hook(HookEvent::PreToolUse, "write_*", "a"),
                hook(HookEvent::PostToolUse, "*", "b"),
                disabled,
            ],
        };
        let pre = config.matching(HookEvent::PreToolUse, "write_file");
        assert_eq!(pre.len(), 1);
        assert_eq!(pre[0].0, 0);
        assert!(config
            .matching(HookEvent::PreToolUse, "read_file")
            .is_empty());
        assert_eq!(
            config.matching(HookEvent::PostToolUse, "read_file").len(),
            1
        );
    }

    #[test]
    fn payload_redaction_keeps_only_safe_fields() {
        // Already-redacted params_summary shapes survive.
        assert_eq!(
            redact_summary(r"path=C:\proj\a.txt chars=42 append=false encoding=text"),
            r"path=C:\proj\a.txt chars=42 append=false encoding=text"
        );
        assert_eq!(
            redact_summary(r"cwd=C:\proj cmd=git chars=18 sha256=0123456789ab"),
            r"cwd=C:\proj cmd=git chars=18 sha256=0123456789ab"
        );
        assert_eq!(redact_summary("chars=12"), "chars=12");
        assert_eq!(redact_summary("-"), "-");
        // Raw shell command: program only, arguments and the
        // credentialed URL never survive.
        let out = redact_summary("cmd=git push https://user:secret-token@host/r.git chars=55");
        assert_eq!(out, "cmd=git chars=55");
        assert!(!out.contains("secret-token"));
        // Assignment as first token is not a program name.
        assert_eq!(
            redact_summary("cmd=TOKEN=hunter2 run chars=20"),
            "cmd=<redacted> chars=20"
        );
        // Clipboard, typed text and file content shapes.
        for raw in [
            "text=my clipboard secret",
            "content=file body here",
            "just some raw file content",
            "element=Password hunter2 id=e123 chars=9",
            "combo=ctrl+v chars=3",
            "filter=secret-window-title",
            "token=abc123 path=C:\\a.txt",
            "authorization=Bearer abc123",
        ] {
            let out = redact_summary(raw);
            for leaked in ["secret", "hunter2", "abc123", "e123", "ctrl+v", "clipboard"] {
                assert!(!out.contains(leaked), "{raw:?} -> {out:?}");
            }
        }
        assert_eq!(
            redact_summary("element=Save id=e9 chars=9"),
            "chars=9",
            "safe field after a dropped tail resumes"
        );
        // Value shapes are checked, not just keys.
        assert_eq!(redact_summary("chars=notanumber"), "chars=<redacted>");
        assert_eq!(redact_summary("sha256=zzzz"), "sha256=<redacted>");
        assert_eq!(
            redact_summary("path=https://user:pass@host/x"),
            "path=<redacted>"
        );
        // One line, capped.
        let out = redact_summary(&format!("path=C:\\{}\nchars=1", "a".repeat(500)));
        assert!(!out.contains('\n'));
        assert!(out.chars().count() <= SUMMARY_MAX_CHARS);
    }

    #[test]
    fn payload_json_shape_and_sanitizing() {
        let payload = HookPayload::new(
            HookEvent::PostToolUse,
            "write_file",
            r"path=C:\a.txt chars=3 text=secret",
            "Turbo",
        )
        .with_outcome("ok");
        let value: serde_json::Value = serde_json::from_str(&payload.to_json()).unwrap();
        assert_eq!(value["event"], "post_tool_use");
        assert_eq!(value["tool"], "write_file");
        assert_eq!(value["mode"], "turbo");
        assert_eq!(value["outcome"], "ok");
        assert!(!value["summary"].as_str().unwrap().contains("secret"));
        // Unknown mode and outcome never pass through raw.
        let payload = HookPayload::new(HookEvent::PreToolUse, "x; rm", "-", "root")
            .with_outcome("secret outcome");
        assert_eq!(payload.tool, "xrm");
        assert_eq!(payload.mode, "unknown");
        assert!(payload.outcome.is_none());
        let value: serde_json::Value = serde_json::from_str(&payload.to_json()).unwrap();
        assert!(value.get("outcome").is_none());
    }
}
