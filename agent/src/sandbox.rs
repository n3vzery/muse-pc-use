//! Worker sandbox for shell spawns: run_command, background jobs and
//! terminal sessions (v0.14).
//!
//! Levels:
//! - Off: plain spawn, parent environment inherited. Turbo only, or an
//!   explicit config choice. Nothing in this module is applied.
//! - Level1: job object containment (kill on close, active process
//!   limit, optional memory cap, no breakaway) plus a clean
//!   environment built from an allowlist with secret-like names
//!   stripped. The child is created suspended, assigned to the job,
//!   then resumed, so no grandchild can slip out before assignment.
//! - Level2: Level1 plus a write-restricted token from
//!   CreateRestrictedToken (DISABLE_MAX_PRIVILEGE, WRITE_RESTRICTED,
//!   restricting SIDs Everyone, BUILTIN\Users and RESTRICTED
//!   S-1-5-12), spawned with CreateProcessAsUserW.
//!
//! Honest limits, do not oversell this in docs or UI:
//! - Level1 is containment and environment hygiene, not isolation.
//!   The shell still runs as the user and can read and write wherever
//!   the user ACLs allow. The hard-deny path list stays a file-tool
//!   boundary; it does not bind a shell.
//! - Level2 gates writes only. Reads still use the normal token SIDs,
//!   so the child can read what the user can read. There is no
//!   network block and no AppContainer. Privileges are dropped.
//! - Level2 writes succeed only where a restricting SID also has
//!   write access. A plain user profile, TEMP and most allowlist
//!   folders do not grant that, so writes there fail until the owner
//!   grants modify to S-1-5-12 on the folders that should stay
//!   writable (see writable_acl_hint). That ACL change is a user or
//!   coordinator decision; this module never mutates ACLs. For that
//!   reason Level2 is opt-in through config and Level1 is the
//!   default for Approve and Auto.
//!
//! Fallback rule: when a level above Off was requested and any step
//! fails (job create, job configure, token create, assign, spawn),
//! the call returns Err and nothing is spawned. Callers in Approve,
//! Auto and Observe must surface that error and must never retry the
//! same command unsandboxed. The only degraded path is non-Windows
//! development builds with allow_non_windows_env_only set explicitly:
//! environment filtering still applies, job and token do not exist,
//! and the report says so (degraded = true). The shipped binary is
//! Windows, where no degraded path exists.
//!
//! Lifetime rule: the job handle lives in JobGuard clones held by
//! PreparedSandbox, SandboxedChild and SandboxedProcess. Kill on
//! close fires when the last clone drops. Whoever owns a running
//! child or session must keep its SandboxedChild, SandboxedProcess
//! or a JobGuard clone for the whole run; dropping it early kills
//! the tree, which is the containment working as designed.

#![allow(dead_code)]

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::process::ExitStatus;

/// Environment marker set for sandboxed children, value is the level
/// name (level1 or level2). Scripts can detect the sandbox; the
/// marker carries no secret and cannot be overridden by extra env.
pub const SANDBOX_ENV_VAR: &str = "MUSE_SANDBOX_LEVEL";

/// String form of the RESTRICTED well-known SID, one of the Level2
/// restricting SIDs. Folders that must stay writable at Level2 need
/// a modify grant for this SID.
pub const RESTRICTED_SID: &str = "S-1-5-12";

/// Default cap on processes inside one job (shell plus everything it
/// spawns). Generous for builds, small enough to stop a fork bomb.
pub const DEFAULT_MAX_PROCESSES: u32 = 128;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum SandboxLevel {
    Off,
    Level1,
    Level2,
    Level3,
}

impl SandboxLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            SandboxLevel::Off => "off",
            SandboxLevel::Level1 => "level1",
            SandboxLevel::Level2 => "level2",
            SandboxLevel::Level3 => "level3",
        }
    }
}

impl fmt::Display for SandboxLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Parse the config string for the sandbox level. None, empty and
/// whitespace mean the default, Level1. Unknown values are an error,
/// never a silent Off: a typo in config must not drop the sandbox.
pub fn parse_level_config(value: Option<&str>) -> Result<SandboxLevel, SandboxError> {
    let Some(raw) = value else {
        return Ok(SandboxLevel::Level1);
    };
    match raw.trim().to_ascii_lowercase().as_str() {
        "" => Ok(SandboxLevel::Level1),
        "off" | "none" | "disabled" | "0" => Ok(SandboxLevel::Off),
        "level1" | "level-1" | "l1" | "job" | "1" => Ok(SandboxLevel::Level1),
        "level2" | "level-2" | "l2" | "restricted" | "2" => Ok(SandboxLevel::Level2),
        "level3" | "level-3" | "l3" | "dedicated" | "3" => Ok(SandboxLevel::Level3),
        other => Err(SandboxError::InvalidConfig(format!(
            "unknown sandbox level {other:?}, expected off, level1, level2 or level3"
        ))),
    }
}

#[derive(Clone, Debug)]
pub struct SandboxPolicy {
    pub level: SandboxLevel,
    /// Active process limit for the job. 0 disables the limit.
    pub max_processes: u32,
    /// Optional job-wide committed memory cap in bytes. None by
    /// default: a hard cap breaks linkers and builds in ways that
    /// look like random crashes, so it stays an explicit choice.
    /// Some(0) is invalid and fails at prepare time.
    pub memory_limit_bytes: Option<u64>,
    /// Job UI restrictions (desktop, clipboard, display settings,
    /// global atoms, user handles). Off by default because clipboard
    /// access from scripts is a legitimate user workflow.
    pub ui_restrictions: bool,
    /// Extra environment names allowed past the allowlist. Secret-like
    /// names are still stripped; see is_secret_like_name.
    pub extra_env_allow: Vec<String>,
    /// Non-Windows only: allow an environment-only degraded spawn
    /// instead of an UnsupportedPlatform error. Ignored on Windows,
    /// where a requested level either applies fully or errors.
    /// Intended for development and local tests; the coordinator
    /// wiring should set it from cfg!(not(windows)) if Linux tests
    /// must keep spawning shells in Approve or Auto.
    pub allow_non_windows_env_only: bool,
    /// Level3 spike gate: dedicated users provisioned by owner.
    pub level3_offline_user: String,
    pub level3_online_user: String,
    pub level3_network: String,
}

impl SandboxPolicy {
    pub fn new(level: SandboxLevel) -> Self {
        SandboxPolicy {
            level,
            max_processes: DEFAULT_MAX_PROCESSES,
            memory_limit_bytes: None,
            ui_restrictions: false,
            extra_env_allow: Vec::new(),
            allow_non_windows_env_only: false,
            level3_offline_user: String::new(),
            level3_online_user: String::new(),
            level3_network: String::new(),
        }
    }

    /// Policy for a dashboard mode plus the config level string.
    /// Turbo is always Off, whatever config says: Turbo is the
    /// owner's explicit bypass. Approve, Auto and Observe take the
    /// config level, defaulting to Level1. Observe normally blocks
    /// spawns upstream; if one reaches here it is still sandboxed.
    /// The config string is validated even for Turbo so a typo
    /// surfaces now instead of at the next mode switch. Unknown
    /// modes are an error, never a silent Off.
    pub fn for_mode(mode: &str, config_level: Option<&str>) -> Result<Self, SandboxError> {
        let configured = parse_level_config(config_level)?;
        match mode.trim().to_ascii_lowercase().as_str() {
            "turbo" => Ok(SandboxPolicy::new(SandboxLevel::Off)),
            "approve" | "auto" | "observe" => Ok(SandboxPolicy::new(configured)),
            other => Err(SandboxError::InvalidConfig(format!(
                "unknown mode {other:?}, expected observe, approve, auto or turbo"
            ))),
        }
    }

    pub fn level3_gate(&self) -> Result<(), SandboxError> {
        if self.level != SandboxLevel::Level3 {
            return Ok(());
        }
        let network = if self.level3_network.trim().is_empty() {
            "offline"
        } else {
            self.level3_network.trim()
        };
        if !matches!(network, "offline" | "online") {
            return Err(SandboxError::InvalidConfig(
                "sandbox level3 network must be offline or online".into(),
            ));
        }
        for (label, user) in [
            ("offline", &self.level3_offline_user),
            ("online", &self.level3_online_user),
        ] {
            let user = user.trim();
            if ["system", "administrator", "guest", "defaultaccount"]
                .iter()
                .any(|r| user.eq_ignore_ascii_case(r))
                || user.is_empty()
                || user.len() > 64
                || !user
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
            {
                return Err(SandboxError::UnsupportedPlatform(format!(
                    "sandbox level3 gate: {label} dedicated user is not provisioned in dashboard; agent never creates accounts, see docs/SANDBOX-LEVEL3.md"
                )));
            }
        }
        if self
            .level3_offline_user
            .trim()
            .eq_ignore_ascii_case(self.level3_online_user.trim())
        {
            return Err(SandboxError::InvalidConfig(
                "sandbox level3 offline and online users must differ".into(),
            ));
        }
        Err(SandboxError::UnsupportedPlatform(
            "sandbox level3 gate: dedicated users are named, but broker spawn, firewall proof and ACL proof are not verified on this PC; refusing instead of falling back, see docs/SANDBOX-LEVEL3.md".into(),
        ))
    }

    fn validate(&self) -> Result<(), SandboxError> {
        self.level3_gate()?;
        if self.memory_limit_bytes == Some(0) {
            return Err(SandboxError::InvalidConfig(
                "sandbox memory limit of 0 bytes is invalid, use None for no cap".to_string(),
            ));
        }
        Ok(())
    }
}

/// Every variant means: do not spawn. There is no variant that a
/// caller in Approve, Auto or Observe may retry unsandboxed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SandboxError {
    InvalidConfig(String),
    UnsupportedPlatform(String),
    JobCreate(String),
    JobConfigure(String),
    JobAssign(String),
    TokenCreate(String),
    SpawnFailed(String),
}

impl fmt::Display for SandboxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (kind, detail) = match self {
            SandboxError::InvalidConfig(d) => ("invalid config", d),
            SandboxError::UnsupportedPlatform(d) => ("unsupported platform", d),
            SandboxError::JobCreate(d) => ("job object creation failed", d),
            SandboxError::JobConfigure(d) => ("job object configure failed", d),
            SandboxError::JobAssign(d) => ("assign to job object failed", d),
            SandboxError::TokenCreate(d) => ("restricted token creation failed", d),
            SandboxError::SpawnFailed(d) => ("spawn failed", d),
        };
        write!(f, "sandbox: {kind}: {detail}")
    }
}

impl std::error::Error for SandboxError {}

/// What actually applied to one spawn, for logs, the dashboard and
/// tool results. Stripped names only, never values, so the report is
/// safe to log and to return to the caller.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SandboxReport {
    pub level: SandboxLevel,
    pub job_applied: bool,
    pub token_applied: bool,
    pub env_applied: bool,
    pub stripped_env_names: Vec<String>,
    /// True only for the explicit non-Windows environment-only path.
    pub degraded: bool,
    pub note: String,
}

impl SandboxReport {
    fn off() -> Self {
        SandboxReport {
            level: SandboxLevel::Off,
            job_applied: false,
            token_applied: false,
            env_applied: false,
            stripped_env_names: Vec::new(),
            degraded: false,
            note: "sandbox off, plain spawn with inherited environment".to_string(),
        }
    }

    /// One line for logs and tool results.
    pub fn summary(&self) -> String {
        format!(
            "sandbox={} job={} token={} env={} stripped={} degraded={}",
            self.level,
            self.job_applied,
            self.token_applied,
            self.env_applied,
            self.stripped_env_names.len(),
            self.degraded
        )
    }
}

// ---------------------------------------------------------------------
// Clean environment
// ---------------------------------------------------------------------

/// Names allowed into a sandboxed child, compared case-insensitively.
/// Paths, profile locations and toolchain homes that normal shells
/// and builds need. Anything not listed is stripped, which is what
/// keeps API keys and tokens out by construction.
const ENV_ALLOWLIST: &[&str] = &[
    // Windows shell basics.
    "PATH",
    "PATHEXT",
    "SYSTEMROOT",
    "WINDIR",
    "COMSPEC",
    "TEMP",
    "TMP",
    "USERPROFILE",
    "HOMEDRIVE",
    "HOMEPATH",
    "APPDATA",
    "LOCALAPPDATA",
    "PROGRAMDATA",
    "PROGRAMFILES",
    "PROGRAMFILES(X86)",
    "COMMONPROGRAMFILES",
    "COMMONPROGRAMFILES(X86)",
    "PROCESSOR_ARCHITECTURE",
    "PROCESSOR_IDENTIFIER",
    "PROCESSOR_LEVEL",
    "PROCESSOR_REVISION",
    "NUMBER_OF_PROCESSORS",
    "OS",
    "USERNAME",
    "USERDOMAIN",
    "COMPUTERNAME",
    "LOGONSERVER",
    "PSMODULEPATH",
    "POWERSHELL_TELEMETRY_OPTOUT",
    "POWERSHELL_UPDATECHECK",
    // Locale and time. LC_ prefixed names are allowed by prefix.
    "LANG",
    "LANGUAGE",
    "TZ",
    // Unix development shells.
    "HOME",
    "SHELL",
    "TERM",
    "USER",
    "LOGNAME",
    // Toolchain homes and build settings, paths and flags only.
    "CARGO_HOME",
    "RUSTUP_HOME",
    "RUSTC",
    "RUSTFLAGS",
    "CARGO_TARGET_DIR",
    "GOPATH",
    "GOROOT",
    "JAVA_HOME",
    "DOTNET_ROOT",
    "DOTNET_CLI_TELEMETRY_OPTOUT",
    "VIRTUAL_ENV",
    "CONDA_PREFIX",
    "NODE_PATH",
    "PYTHONPATH",
    "PYTHONHOME",
    // Display behaviour, no credentials.
    "NO_COLOR",
    "FORCE_COLOR",
    "CLICOLOR",
];

/// Substrings that mark a name as secret-like. Checked even for
/// allowlisted and explicitly allowed names, so an extra_env_allow
/// entry cannot smuggle a credential in.
const SECRET_SUBSTRINGS: &[&str] = &[
    "TOKEN",
    "SECRET",
    "PASSWORD",
    "PASSWD",
    "CREDENTIAL",
    "PRIVATE_KEY",
    "API_KEY",
    "APIKEY",
    "ACCESS_KEY",
    "COOKIE",
    "BEARER",
    "SESSION_KEY",
    "SIGNING_KEY",
    "ENCRYPTION_KEY",
];

/// Prefixes whose whole family is treated as secret-like.
const SECRET_PREFIXES: &[&str] = &[
    "AWS_",
    "AZURE_",
    "GOOGLE_",
    "GCP_",
    "GH_",
    "GITHUB_",
    "OPENAI_",
    "ANTHROPIC_",
    "NPM_",
    "NUGET_",
    "DOCKER_",
    "SSH_",
    "GPG_",
];

const SECRET_EXACT: &[&str] = &[
    "KUBECONFIG",
    "DATABASE_URL",
    "REDIS_URL",
    "MONGODB_URI",
    "PGPASSWORD",
    "MYSQL_PWD",
    "AUTH",
];

/// Name-based secret detection. Values are never inspected. AUTH is
/// matched as a whole word segment so AUTHOR and similar plain names
/// survive, while names like SERVICE_AUTH or AUTH_HEADER do not.
pub fn is_secret_like_name(name: &str) -> bool {
    let upper = name.trim().to_ascii_uppercase();
    if upper.is_empty() {
        return true;
    }
    if SECRET_EXACT.contains(&upper.as_str()) {
        return true;
    }
    if SECRET_PREFIXES.iter().any(|p| upper.starts_with(p)) {
        return true;
    }
    if SECRET_SUBSTRINGS.iter().any(|s| upper.contains(s)) {
        return true;
    }
    if upper.ends_with("_KEY") || upper.starts_with("KEY_") {
        return true;
    }
    upper
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|segment| segment == "AUTH" || segment == "PWD" && upper != "PWD")
}

pub fn is_allowlisted_name(name: &str, extra_allow: &[String]) -> bool {
    let upper = name.trim().to_ascii_uppercase();
    if ENV_ALLOWLIST.contains(&upper.as_str()) || upper.starts_with("LC_") {
        return true;
    }
    extra_allow
        .iter()
        .any(|extra| extra.trim().eq_ignore_ascii_case(&upper))
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CleanEnv {
    /// Sorted case-insensitively by name, duplicates collapsed with
    /// the later value winning. Original name casing is kept.
    pub vars: Vec<(String, String)>,
    /// Names that were present but stripped, sorted, no values.
    pub stripped: Vec<String>,
}

impl CleanEnv {
    pub fn get(&self, name: &str) -> Option<&str> {
        self.vars
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// Build a clean environment from a source iterator. Allowlisted
/// names pass, secret-like names never pass, everything else is
/// stripped and reported by name.
pub fn clean_env<I>(source: I, extra_allow: &[String]) -> CleanEnv
where
    I: IntoIterator<Item = (String, String)>,
{
    let mut kept: BTreeMap<String, (String, String)> = BTreeMap::new();
    let mut stripped: Vec<String> = Vec::new();
    for (name, value) in source {
        let trimmed = name.trim();
        if trimmed.is_empty() || trimmed.contains('=') {
            continue;
        }
        if is_secret_like_name(trimmed) || !is_allowlisted_name(trimmed, extra_allow) {
            stripped.push(trimmed.to_string());
            continue;
        }
        kept.insert(trimmed.to_ascii_uppercase(), (trimmed.to_string(), value));
    }
    stripped.sort_by_key(|n| n.to_ascii_uppercase());
    stripped.dedup_by(|a, b| a.eq_ignore_ascii_case(b));
    CleanEnv {
        vars: kept.into_values().collect(),
        stripped,
    }
}

/// Clean environment from the current process environment. Non-UTF8
/// names or values are dropped and reported by lossy name; Windows
/// environment values that a shell needs are text in practice.
pub fn clean_env_current(extra_allow: &[String]) -> CleanEnv {
    clean_env(
        std::env::vars_os().filter_map(|(name, value)| {
            match (name.into_string(), value.into_string()) {
                (Ok(n), Ok(v)) => Some((n, v)),
                (Err(n), _) => Some((n.to_string_lossy().into_owned(), String::new())),
                (_, Err(_)) => None,
            }
        }),
        extra_allow,
    )
}

/// Merge caller-supplied extra variables into a clean environment.
/// Extras are explicit, so the allowlist does not apply to them, but
/// secret-like names are still stripped and reported. The sandbox
/// marker is set last by the spawn path and cannot be overridden.
pub fn merge_extra_env(base: &CleanEnv, extra: &[(String, String)]) -> CleanEnv {
    let mut kept: BTreeMap<String, (String, String)> = base
        .vars
        .iter()
        .map(|(n, v)| (n.to_ascii_uppercase(), (n.clone(), v.clone())))
        .collect();
    let mut stripped = base.stripped.clone();
    for (name, value) in extra {
        let trimmed = name.trim();
        if trimmed.is_empty() || trimmed.contains('=') {
            continue;
        }
        if is_secret_like_name(trimmed) || trimmed.eq_ignore_ascii_case(SANDBOX_ENV_VAR) {
            stripped.push(trimmed.to_string());
            continue;
        }
        kept.insert(
            trimmed.to_ascii_uppercase(),
            (trimmed.to_string(), value.clone()),
        );
    }
    stripped.sort_by_key(|n| n.to_ascii_uppercase());
    stripped.dedup_by(|a, b| a.eq_ignore_ascii_case(b));
    CleanEnv {
        vars: kept.into_values().collect(),
        stripped,
    }
}

/// Apply the clean environment to a std Command, for call sites that
/// keep the std spawn path. Note this is environment hygiene only:
/// no job object and no token attach through a std Command, so a
/// Level1 or Level2 policy must go through spawn_sandboxed or
/// PreparedSandbox instead. Returns what was applied and stripped.
pub fn apply_clean_env(command: &mut std::process::Command, policy: &SandboxPolicy) -> CleanEnv {
    let env = clean_env_current(&policy.extra_env_allow);
    command.env_clear();
    for (name, value) in &env.vars {
        command.env(name, value);
    }
    if policy.level != SandboxLevel::Off {
        command.env(SANDBOX_ENV_VAR, policy.level.as_str());
    }
    env
}

/// The icacls command that makes one folder writable at Level2 by
/// granting modify, inheritable, to the RESTRICTED SID. This module
/// only formats the hint; running it is an owner decision, ideally
/// from the dashboard with the exact folders named.
pub fn writable_acl_hint(dir: &Path) -> String {
    format!(
        "icacls \"{}\" /grant *{}:(OI)(CI)M",
        dir.display(),
        RESTRICTED_SID
    )
}

// ---------------------------------------------------------------------
// Spawn specification
// ---------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StdioKind {
    Null,
    Piped,
    Inherit,
}

/// One spawn request. Defaults match run_command and jobs: stdin
/// null, stdout and stderr piped.
#[derive(Clone, Debug)]
pub struct SpawnSpec {
    pub program: OsString,
    pub args: Vec<OsString>,
    pub cwd: Option<PathBuf>,
    pub stdin: StdioKind,
    pub stdout: StdioKind,
    pub stderr: StdioKind,
    /// Explicit extra variables, secret-like names still stripped at
    /// Level1 and Level2. At Off they are applied unfiltered, since
    /// Off is the owner's plain spawn.
    pub extra_env: Vec<(String, String)>,
    /// Extra Windows creation flags, for example CREATE_NO_WINDOW
    /// (0x0800_0000). CREATE_SUSPENDED and CREATE_UNICODE_ENVIRONMENT
    /// are managed by this module and should not be passed here.
    /// Ignored on non-Windows.
    pub extra_creation_flags: u32,
}

impl SpawnSpec {
    pub fn new(program: impl Into<OsString>) -> Self {
        SpawnSpec {
            program: program.into(),
            args: Vec::new(),
            cwd: None,
            stdin: StdioKind::Null,
            stdout: StdioKind::Piped,
            stderr: StdioKind::Piped,
            extra_env: Vec::new(),
            extra_creation_flags: if cfg!(windows) { 0x0800_0000 } else { 0 },
        }
    }

    pub fn arg(mut self, arg: impl AsRef<OsStr>) -> Self {
        self.args.push(arg.as_ref().to_os_string());
        self
    }

    pub fn args<I, S>(mut self, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        self.args
            .extend(args.into_iter().map(|a| a.as_ref().to_os_string()));
        self
    }

    pub fn cwd(mut self, cwd: impl Into<PathBuf>) -> Self {
        self.cwd = Some(cwd.into());
        self
    }

    pub fn stdin(mut self, kind: StdioKind) -> Self {
        self.stdin = kind;
        self
    }

    pub fn stdout(mut self, kind: StdioKind) -> Self {
        self.stdout = kind;
        self
    }

    pub fn stderr(mut self, kind: StdioKind) -> Self {
        self.stderr = kind;
        self
    }

    pub fn extra_env(mut self, extra: Vec<(String, String)>) -> Self {
        self.extra_env = extra;
        self
    }
}

/// Shell spawn matching the existing run_command and job paths:
/// PowerShell with -NoProfile -NonInteractive -Command on Windows,
/// sh -c elsewhere. The caller passes files::shell_program() so the
/// pwsh preference stays in one place.
pub fn shell_spec(shell_program: &str, command: &str, cwd: &Path) -> SpawnSpec {
    #[cfg(windows)]
    {
        // -WindowStyle Hidden on top of CREATE_NO_WINDOW: with
        // Windows Terminal as the default terminal the console
        // allocation can still flash a window on some builds
        // (friend report on v1.1.7, every run_command flashed).
        SpawnSpec::new(shell_program)
            .args([
                "-WindowStyle",
                "Hidden",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                command,
            ])
            .cwd(cwd.to_path_buf())
    }
    #[cfg(not(windows))]
    {
        let _ = shell_program;
        SpawnSpec::new("sh")
            .args(["-c", command])
            .cwd(cwd.to_path_buf())
    }
}

/// Quote one argument for a Windows command line, following the
/// CommandLineToArgvW rules: quote when empty or containing space,
/// tab or quote; backslashes before a quote or at the end double.
pub fn quote_windows_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.contains([' ', '\t', '"']) {
        return arg.to_string();
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        match ch {
            '\\' => backslashes += 1,
            '"' => {
                out.extend(std::iter::repeat_n('\\', backslashes * 2 + 1));
                out.push('"');
                backslashes = 0;
            }
            _ => {
                out.extend(std::iter::repeat_n('\\', backslashes));
                backslashes = 0;
                out.push(ch);
            }
        }
    }
    out.extend(std::iter::repeat_n('\\', backslashes * 2));
    out.push('"');
    out
}

pub fn windows_command_line(program: &str, args: &[OsString]) -> String {
    let mut line = quote_windows_arg(program);
    for arg in args {
        line.push(' ');
        line.push_str(&quote_windows_arg(&arg.to_string_lossy()));
    }
    line
}

// ---------------------------------------------------------------------
// Job guard
// ---------------------------------------------------------------------

/// Cloneable handle to one job object. The last clone dropping
/// closes the job, and kill on close then terminates every process
/// still inside. terminate kills the whole tree now, which is the
/// cancel and kill-switch path for jobs and terminal sessions.
#[derive(Clone)]
pub struct JobGuard {
    #[cfg(windows)]
    inner: std::sync::Arc<win::JobInner>,
    #[cfg(not(windows))]
    _private: (),
}

impl JobGuard {
    /// Terminate every process in the job. Returns false when there
    /// is no job (non-Windows stub) or termination failed.
    pub fn terminate(&self, exit_code: u32) -> bool {
        #[cfg(windows)]
        {
            self.inner.terminate(exit_code)
        }
        #[cfg(not(windows))]
        {
            let _ = exit_code;
            false
        }
    }
}

impl fmt::Debug for JobGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("JobGuard")
    }
}

// ---------------------------------------------------------------------
// Prepared sandbox
// ---------------------------------------------------------------------

/// A prepared sandbox: job object, restricted token and clean
/// environment created up front, so setup failure surfaces before
/// any spawn attempt. One PreparedSandbox per command, job or
/// terminal session. Reusing one for several spawns puts them all
/// in the same job, so one terminate or last-drop kills them all.
pub struct PreparedSandbox {
    policy: SandboxPolicy,
    clean: Option<CleanEnv>,
    job: Option<JobGuard>,
    #[cfg(windows)]
    token: Option<win::OwnedHandle>,
    degraded: bool,
    note: String,
}

impl PreparedSandbox {
    pub fn prepare(policy: SandboxPolicy) -> Result<Self, SandboxError> {
        policy.validate()?;
        if policy.level == SandboxLevel::Off {
            return Ok(PreparedSandbox {
                policy,
                clean: None,
                job: None,
                #[cfg(windows)]
                token: None,
                degraded: false,
                note: SandboxReport::off().note,
            });
        }
        let clean = clean_env_current(&policy.extra_env_allow);
        Self::prepare_with_clean(policy, clean)
    }

    /// Prepare with a caller-built clean environment, for tests and
    /// for callers that filter a captured environment snapshot.
    pub fn prepare_with_clean(
        policy: SandboxPolicy,
        clean: CleanEnv,
    ) -> Result<Self, SandboxError> {
        policy.validate()?;
        if policy.level == SandboxLevel::Off {
            return Ok(PreparedSandbox {
                policy,
                clean: None,
                job: None,
                #[cfg(windows)]
                token: None,
                degraded: false,
                note: SandboxReport::off().note,
            });
        }
        #[cfg(windows)]
        {
            let job = win::create_job(&policy)?;
            let token = if policy.level == SandboxLevel::Level2 {
                // Token failure drops the job and errors. Nothing
                // has spawned, and the caller must not fall back.
                Some(win::create_restricted_token()?)
            } else {
                None
            };
            let note = if policy.level == SandboxLevel::Level2 {
                "job object plus write-restricted token, clean environment".to_string()
            } else {
                "job object containment, clean environment".to_string()
            };
            Ok(PreparedSandbox {
                policy,
                clean: Some(clean),
                job: Some(job),
                token,
                degraded: false,
                note,
            })
        }
        #[cfg(not(windows))]
        {
            if !policy.allow_non_windows_env_only {
                return Err(SandboxError::UnsupportedPlatform(format!(
                    "sandbox {} needs Windows job objects and tokens; \
                     set allow_non_windows_env_only for development builds",
                    policy.level
                )));
            }
            Ok(PreparedSandbox {
                policy,
                clean: Some(clean),
                job: None,
                degraded: true,
                note: "non-Windows degraded spawn: clean environment only, \
                       no job object, no restricted token"
                    .to_string(),
            })
        }
    }

    pub fn level(&self) -> SandboxLevel {
        self.policy.level
    }

    pub fn policy(&self) -> &SandboxPolicy {
        &self.policy
    }

    pub fn job_guard(&self) -> Option<JobGuard> {
        self.job.clone()
    }

    /// Report for the prepared state before per-spawn extra env.
    pub fn report(&self) -> SandboxReport {
        SandboxReport {
            level: self.policy.level,
            job_applied: self.job.is_some(),
            #[cfg(windows)]
            token_applied: self.token.is_some(),
            #[cfg(not(windows))]
            token_applied: false,
            env_applied: self.clean.is_some(),
            stripped_env_names: self
                .clean
                .as_ref()
                .map(|c| c.stripped.clone())
                .unwrap_or_default(),
            degraded: self.degraded,
            note: self.note.clone(),
        }
    }

    /// Environment for one spawn: None means inherit the parent
    /// environment untouched (Off with no extras). At Level1 and
    /// Level2 the clean base, filtered extras and the marker apply.
    fn env_for_spawn(&self, spec: &SpawnSpec) -> Option<CleanEnv> {
        match (&self.clean, self.policy.level) {
            (Some(base), level) => {
                let mut env = merge_extra_env(base, &spec.extra_env);
                env.vars
                    .push((SANDBOX_ENV_VAR.to_string(), level.as_str().to_string()));
                env.vars.sort_by_key(|(name, _)| name.to_ascii_uppercase());
                Some(env)
            }
            (None, _) if spec.extra_env.is_empty() => None,
            (None, _) => {
                // Off with explicit extras: parent environment plus
                // extras, unfiltered, matching a plain spawn.
                let mut kept: BTreeMap<String, (String, String)> = std::env::vars()
                    .map(|(n, v)| (n.to_ascii_uppercase(), (n, v)))
                    .collect();
                for (name, value) in &spec.extra_env {
                    kept.insert(name.to_ascii_uppercase(), (name.clone(), value.clone()));
                }
                Some(CleanEnv {
                    vars: kept.into_values().collect(),
                    stripped: Vec::new(),
                })
            }
        }
    }

    fn spawn_report(&self, env: &Option<CleanEnv>) -> SandboxReport {
        let mut report = self.report();
        if let Some(env) = env {
            report.env_applied = self.policy.level != SandboxLevel::Off;
            report.stripped_env_names = env.stripped.clone();
        }
        report
    }

    /// Spawn with piped or null or inherited stdio per the spec.
    /// The returned child owns a job guard clone; keep it alive for
    /// the whole run. On any error nothing is left running.
    pub fn spawn(&self, spec: &SpawnSpec) -> Result<SandboxedChild, SandboxError> {
        let env = self.env_for_spawn(spec);
        let report = self.spawn_report(&env);
        #[cfg(windows)]
        {
            let inner = win::spawn_piped(self, spec, env.as_ref())?;
            Ok(SandboxedChild { inner, report })
        }
        #[cfg(not(windows))]
        {
            let inner = spawn_std(spec, env.as_ref())?;
            Ok(SandboxedChild { inner, report })
        }
    }

    /// Windows only, for the ConPTY terminal path: spawn with a
    /// caller-built STARTUPINFOW (or STARTUPINFOEXW cast to its
    /// first field) and extra creation flags such as
    /// EXTENDED_STARTUPINFO_PRESENT. Token, clean environment, job
    /// assignment and resume are handled here exactly like spawn,
    /// so the terminal gets the same containment as run_command.
    /// The caller keeps owning the pseudo console and pipes; the
    /// returned SandboxedProcess owns the process handle and a job
    /// guard clone and must be stored with the session.
    ///
    /// # Safety
    /// startup must point to a valid, fully initialized STARTUPINFOW
    /// for the duration of the call, with cb set by the caller.
    #[cfg(windows)]
    pub unsafe fn spawn_with_startup(
        &self,
        spec: &SpawnSpec,
        startup: *mut windows::Win32::System::Threading::STARTUPINFOW,
        creation_flags: u32,
        inherit_handles: bool,
    ) -> Result<SandboxedProcess, SandboxError> {
        let env = self.env_for_spawn(spec);
        let report = self.spawn_report(&env);
        let (pid, process) = win::spawn_core(
            self,
            spec,
            env.as_ref(),
            startup,
            creation_flags | spec.extra_creation_flags,
            inherit_handles,
        )?;
        Ok(SandboxedProcess {
            pid,
            process: Some(process),
            job: self.job.clone(),
            report,
        })
    }
}

/// One-shot convenience: prepare plus spawn. This is the
/// run_command and job_start path.
pub fn spawn_sandboxed(
    policy: SandboxPolicy,
    spec: &SpawnSpec,
) -> Result<SandboxedChild, SandboxError> {
    PreparedSandbox::prepare(policy)?.spawn(spec)
}

/// Process handle plus job guard from spawn_with_startup, for the
/// terminal backend. Dropping it closes the process handle and, if
/// it holds the last job guard clone, kills the tree.
pub struct SandboxedProcess {
    pid: u32,
    #[cfg(windows)]
    process: Option<win::OwnedHandle>,
    #[cfg(not(windows))]
    process: Option<()>,
    job: Option<JobGuard>,
    report: SandboxReport,
}

impl SandboxedProcess {
    pub fn pid(&self) -> u32 {
        self.pid
    }

    pub fn report(&self) -> &SandboxReport {
        &self.report
    }

    pub fn job_guard(&self) -> Option<JobGuard> {
        self.job.clone()
    }

    /// Raw process handle value, for backends that store handles as
    /// isize like term::Backend. Ownership stays with this struct;
    /// the value is valid only while it lives.
    #[cfg(windows)]
    pub fn process_handle(&self) -> isize {
        self.process.as_ref().map(|h| h.as_isize()).unwrap_or(0)
    }

    /// Split into parts for a backend that manages the raw process
    /// handle itself. The caller then owns closing the handle and
    /// must keep the job guard for the session lifetime.
    #[cfg(windows)]
    pub fn into_parts(self) -> (u32, isize, Option<JobGuard>, SandboxReport) {
        let handle = self.process.map(|h| h.into_isize()).unwrap_or(0);
        (self.pid, handle, self.job, self.report)
    }

    /// Terminate the whole tree through the job, or just the
    /// process when no job applies (Off).
    pub fn terminate(&self, exit_code: u32) -> bool {
        if let Some(job) = &self.job {
            return job.terminate(exit_code);
        }
        #[cfg(windows)]
        {
            if let Some(process) = &self.process {
                return win::terminate_process(process, exit_code);
            }
            false
        }
        #[cfg(not(windows))]
        {
            let _ = exit_code;
            false
        }
    }
}

impl fmt::Debug for SandboxedProcess {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SandboxedProcess")
            .field("pid", &self.pid)
            .field("report", &self.report)
            .finish()
    }
}

// ---------------------------------------------------------------------
// Sandboxed child
// ---------------------------------------------------------------------

/// A spawned child with the small surface run_command and jobs use:
/// id, piped stdio takes (plain File pipes, Read and Write),
/// try_wait, wait and kill. Kill goes through
/// the job when one applies, so the whole tree dies, not just the
/// shell. Dropping a still-running child closes its job guard clone;
/// if that was the last clone, kill on close ends the tree.
pub struct SandboxedChild {
    inner: InnerChild,
    report: SandboxReport,
}

impl SandboxedChild {
    pub fn id(&self) -> u32 {
        self.inner.id()
    }

    pub fn report(&self) -> &SandboxReport {
        &self.report
    }

    pub fn job_guard(&self) -> Option<JobGuard> {
        self.inner.job_guard()
    }

    pub fn take_stdin(&mut self) -> Option<File> {
        self.inner.stdin.take()
    }

    pub fn take_stdout(&mut self) -> Option<File> {
        self.inner.stdout.take()
    }

    pub fn take_stderr(&mut self) -> Option<File> {
        self.inner.stderr.take()
    }

    pub fn try_wait(&mut self) -> std::io::Result<Option<ExitStatus>> {
        self.inner.try_wait()
    }

    pub fn wait(&mut self) -> std::io::Result<ExitStatus> {
        self.inner.wait()
    }

    /// Kill the tree through the job when present, else the child.
    pub fn kill(&mut self) -> std::io::Result<()> {
        self.inner.kill()
    }
}

impl fmt::Debug for SandboxedChild {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SandboxedChild")
            .field("pid", &self.id())
            .field("report", &self.report)
            .finish()
    }
}

struct InnerChild {
    pid: u32,
    stdin: Option<File>,
    stdout: Option<File>,
    stderr: Option<File>,
    job: Option<JobGuard>,
    #[cfg(windows)]
    process: win::OwnedHandle,
    #[cfg(windows)]
    exit: Option<ExitStatus>,
    #[cfg(not(windows))]
    child: std::process::Child,
}

impl InnerChild {
    fn id(&self) -> u32 {
        self.pid
    }

    fn job_guard(&self) -> Option<JobGuard> {
        self.job.clone()
    }

    fn try_wait(&mut self) -> std::io::Result<Option<ExitStatus>> {
        #[cfg(windows)]
        {
            if let Some(status) = self.exit {
                return Ok(Some(status));
            }
            match win::poll_exit(&self.process) {
                Ok(Some(status)) => {
                    self.exit = Some(status);
                    Ok(Some(status))
                }
                other => other,
            }
        }
        #[cfg(not(windows))]
        {
            self.child.try_wait()
        }
    }

    fn wait(&mut self) -> std::io::Result<ExitStatus> {
        #[cfg(windows)]
        {
            if let Some(status) = self.exit {
                return Ok(status);
            }
            let status = win::wait_exit(&self.process)?;
            self.exit = Some(status);
            Ok(status)
        }
        #[cfg(not(windows))]
        {
            self.child.wait()
        }
    }

    fn kill(&mut self) -> std::io::Result<()> {
        if let Some(job) = &self.job {
            if job.terminate(1) {
                return Ok(());
            }
        }
        #[cfg(windows)]
        {
            if win::terminate_process(&self.process, 1) {
                Ok(())
            } else {
                Err(std::io::Error::last_os_error())
            }
        }
        #[cfg(not(windows))]
        {
            self.child.kill()
        }
    }
}

#[cfg(not(windows))]
fn spawn_std(spec: &SpawnSpec, env: Option<&CleanEnv>) -> Result<InnerChild, SandboxError> {
    use std::process::{Command, Stdio};
    fn stdio(kind: StdioKind) -> Stdio {
        match kind {
            StdioKind::Null => Stdio::null(),
            StdioKind::Piped => Stdio::piped(),
            StdioKind::Inherit => Stdio::inherit(),
        }
    }
    let mut command = Command::new(&spec.program);
    command
        .args(&spec.args)
        .stdin(stdio(spec.stdin))
        .stdout(stdio(spec.stdout))
        .stderr(stdio(spec.stderr));
    if let Some(cwd) = &spec.cwd {
        command.current_dir(cwd);
    }
    if let Some(env) = env {
        command.env_clear();
        for (name, value) in &env.vars {
            command.env(name, value);
        }
    }
    let mut child = command.spawn().map_err(|e| {
        SandboxError::SpawnFailed(format!("{}: {e}", spec.program.to_string_lossy()))
    })?;
    use std::os::unix::io::{FromRawFd, IntoRawFd};
    Ok(InnerChild {
        pid: child.id(),
        stdin: child
            .stdin
            .take()
            .map(|p| unsafe { File::from_raw_fd(p.into_raw_fd()) }),
        stdout: child
            .stdout
            .take()
            .map(|p| unsafe { File::from_raw_fd(p.into_raw_fd()) }),
        stderr: child
            .stderr
            .take()
            .map(|p| unsafe { File::from_raw_fd(p.into_raw_fd()) }),
        job: None,
        child,
    })
}

// ---------------------------------------------------------------------
// Windows implementation
// ---------------------------------------------------------------------

#[cfg(windows)]
mod win {
    use super::*;
    use std::os::windows::io::FromRawHandle;
    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::Foundation::{
        CloseHandle, HANDLE, HANDLE_FLAGS, HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE,
        WAIT_OBJECT_0, WAIT_TIMEOUT,
    };
    use windows::Win32::Security::{
        CreateRestrictedToken, CreateWellKnownSid, DuplicateTokenEx, SecurityImpersonation,
        TokenPrimary, WinBuiltinUsersSid, WinRestrictedCodeSid, WinWorldSid, DISABLE_MAX_PRIVILEGE,
        PSID, SECURITY_ATTRIBUTES, SID_AND_ATTRIBUTES, TOKEN_ACCESS_MASK, TOKEN_ADJUST_DEFAULT,
        TOKEN_ASSIGN_PRIMARY, TOKEN_DUPLICATE, TOKEN_QUERY, WRITE_RESTRICTED,
    };
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };
    use windows::Win32::System::Console::{
        GetStdHandle, STD_ERROR_HANDLE, STD_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
    };
    use windows::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JobObjectBasicUIRestrictions,
        JobObjectExtendedLimitInformation, SetInformationJobObject, TerminateJobObject,
        JOBOBJECT_BASIC_UI_RESTRICTIONS, JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT,
        JOB_OBJECT_LIMIT_ACTIVE_PROCESS, JOB_OBJECT_LIMIT_JOB_MEMORY,
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOB_OBJECT_UILIMIT, JOB_OBJECT_UILIMIT_DESKTOP,
        JOB_OBJECT_UILIMIT_DISPLAYSETTINGS, JOB_OBJECT_UILIMIT_EXITWINDOWS,
        JOB_OBJECT_UILIMIT_GLOBALATOMS, JOB_OBJECT_UILIMIT_HANDLES,
        JOB_OBJECT_UILIMIT_READCLIPBOARD, JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS,
        JOB_OBJECT_UILIMIT_WRITECLIPBOARD,
    };
    use windows::Win32::System::Pipes::CreatePipe;
    use windows::Win32::System::Threading::{
        CreateProcessAsUserW, DeleteProcThreadAttributeList, GetCurrentProcess, GetExitCodeProcess,
        InitializeProcThreadAttributeList, OpenProcessToken, ResumeThread, TerminateProcess,
        UpdateProcThreadAttribute, WaitForSingleObject, CREATE_SUSPENDED,
        CREATE_UNICODE_ENVIRONMENT, EXTENDED_STARTUPINFO_PRESENT, LPPROC_THREAD_ATTRIBUTE_LIST,
        PROCESS_CREATION_FLAGS, PROCESS_INFORMATION, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
        STARTF_USESHOWWINDOW, STARTF_USESTDHANDLES, STARTUPINFOEXW, STARTUPINFOW,
    };

    pub struct OwnedHandle(HANDLE);

    // Handles are process-wide kernel objects; moving or sharing the
    // wrapper between threads is sound as long as ownership is
    // unique, which the type enforces. JobGuard relies on this for
    // cancel from another thread.
    unsafe impl Send for OwnedHandle {}
    unsafe impl Sync for OwnedHandle {}

    impl OwnedHandle {
        fn new(handle: HANDLE) -> Self {
            OwnedHandle(handle)
        }

        fn get(&self) -> HANDLE {
            self.0
        }

        pub fn as_isize(&self) -> isize {
            self.0 .0 as isize
        }

        pub fn into_isize(self) -> isize {
            let value = self.as_isize();
            std::mem::forget(self);
            value
        }
    }

    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    pub struct JobInner {
        handle: OwnedHandle,
    }

    impl JobInner {
        pub fn terminate(&self, exit_code: u32) -> bool {
            unsafe { TerminateJobObject(self.handle.get(), exit_code).is_ok() }
        }
    }

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    pub fn create_job(policy: &SandboxPolicy) -> Result<JobGuard, SandboxError> {
        unsafe {
            let handle = CreateJobObjectW(None, PCWSTR::null())
                .map_err(|e| SandboxError::JobCreate(e.to_string()))?;
            let job = JobGuard {
                inner: std::sync::Arc::new(JobInner {
                    handle: OwnedHandle::new(handle),
                }),
            };
            // Kill on close always. Breakaway is never granted, so
            // children cannot leave the job with CREATE_BREAKAWAY.
            let mut flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE.0;
            if policy.max_processes > 0 {
                flags |= JOB_OBJECT_LIMIT_ACTIVE_PROCESS.0;
            }
            if policy.memory_limit_bytes.is_some() {
                flags |= JOB_OBJECT_LIMIT_JOB_MEMORY.0;
            }
            let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT(flags);
            info.BasicLimitInformation.ActiveProcessLimit = policy.max_processes;
            if let Some(bytes) = policy.memory_limit_bytes {
                info.JobMemoryLimit = usize::try_from(bytes).unwrap_or(usize::MAX);
            }
            SetInformationJobObject(
                handle,
                JobObjectExtendedLimitInformation,
                &info as *const _ as *const core::ffi::c_void,
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
            .map_err(|e| SandboxError::JobConfigure(e.to_string()))?;
            if policy.ui_restrictions {
                let ui = JOBOBJECT_BASIC_UI_RESTRICTIONS {
                    UIRestrictionsClass: JOB_OBJECT_UILIMIT(
                        JOB_OBJECT_UILIMIT_DESKTOP.0
                            | JOB_OBJECT_UILIMIT_DISPLAYSETTINGS.0
                            | JOB_OBJECT_UILIMIT_EXITWINDOWS.0
                            | JOB_OBJECT_UILIMIT_GLOBALATOMS.0
                            | JOB_OBJECT_UILIMIT_HANDLES.0
                            | JOB_OBJECT_UILIMIT_READCLIPBOARD.0
                            | JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS.0
                            | JOB_OBJECT_UILIMIT_WRITECLIPBOARD.0,
                    ),
                };
                SetInformationJobObject(
                    handle,
                    JobObjectBasicUIRestrictions,
                    &ui as *const _ as *const core::ffi::c_void,
                    std::mem::size_of::<JOBOBJECT_BASIC_UI_RESTRICTIONS>() as u32,
                )
                .map_err(|e| SandboxError::JobConfigure(e.to_string()))?;
            }
            Ok(job)
        }
    }

    /// Write-restricted token derived from the agent token.
    /// Restricting SIDs: Everyone, BUILTIN\Users and RESTRICTED, so
    /// a write must be granted to one of those as well as to the
    /// normal token SIDs. DISABLE_MAX_PRIVILEGE drops every
    /// privilege except SeChangeNotifyPrivilege. Because the token
    /// is a restricted version of the caller's own primary token,
    /// CreateProcessAsUserW needs no SeAssignPrimaryTokenPrivilege.
    pub fn create_restricted_token() -> Result<OwnedHandle, SandboxError> {
        unsafe {
            let mut current = HANDLE::default();
            OpenProcessToken(
                GetCurrentProcess(),
                TOKEN_ACCESS_MASK(TOKEN_DUPLICATE.0 | TOKEN_QUERY.0),
                &mut current,
            )
            .map_err(|e| SandboxError::TokenCreate(format!("OpenProcessToken: {e}")))?;
            let current = OwnedHandle::new(current);

            // SECURITY_MAX_SID_SIZE is 68 bytes.
            let mut sid_buffers: Vec<Vec<u8>> = Vec::new();
            let mut restricting: Vec<SID_AND_ATTRIBUTES> = Vec::new();
            for kind in [WinWorldSid, WinBuiltinUsersSid, WinRestrictedCodeSid] {
                let mut buffer = vec![0u8; 68];
                let mut size = buffer.len() as u32;
                CreateWellKnownSid(
                    kind,
                    None,
                    Some(PSID(buffer.as_mut_ptr() as *mut core::ffi::c_void)),
                    &mut size,
                )
                .map_err(|e| SandboxError::TokenCreate(format!("CreateWellKnownSid: {e}")))?;
                restricting.push(SID_AND_ATTRIBUTES {
                    Sid: PSID(buffer.as_mut_ptr() as *mut core::ffi::c_void),
                    Attributes: 0,
                });
                sid_buffers.push(buffer);
            }

            let mut restricted = HANDLE::default();
            CreateRestrictedToken(
                current.get(),
                windows::Win32::Security::CREATE_RESTRICTED_TOKEN_FLAGS(
                    DISABLE_MAX_PRIVILEGE.0 | WRITE_RESTRICTED.0,
                ),
                None,
                None,
                Some(&restricting),
                &mut restricted,
            )
            .map_err(|e| SandboxError::TokenCreate(format!("CreateRestrictedToken: {e}")))?;
            let restricted = OwnedHandle::new(restricted);
            drop(sid_buffers);

            // Duplicate to a primary token with the access
            // CreateProcessAsUserW needs. Restricting SIDs survive
            // duplication.
            let mut primary = HANDLE::default();
            DuplicateTokenEx(
                restricted.get(),
                TOKEN_ACCESS_MASK(
                    TOKEN_ASSIGN_PRIMARY.0
                        | TOKEN_DUPLICATE.0
                        | TOKEN_QUERY.0
                        | TOKEN_ADJUST_DEFAULT.0,
                ),
                None,
                SecurityImpersonation,
                TokenPrimary,
                &mut primary,
            )
            .map_err(|e| SandboxError::TokenCreate(format!("DuplicateTokenEx: {e}")))?;
            Ok(OwnedHandle::new(primary))
        }
    }

    fn env_block(env: &CleanEnv) -> Vec<u16> {
        let mut block: Vec<u16> = Vec::new();
        for (name, value) in &env.vars {
            block.extend(format!("{name}={value}").encode_utf16());
            block.push(0);
        }
        block.push(0);
        if block.len() == 1 {
            block.push(0);
        }
        block
    }

    /// Resolve a bare program name against the spawn environment
    /// PATH so CreateProcess does not fall back to its own search
    /// order, which includes directories a planted exe could abuse.
    /// Names with a path separator pass through unchanged. When
    /// resolution fails the bare name is used and the OS reports the
    /// error, matching a plain spawn failure.
    fn resolve_program(program: &str, env: Option<&CleanEnv>) -> String {
        if program.contains('\\') || program.contains('/') {
            return program.to_string();
        }
        let path_value = env
            .and_then(|e| e.get("PATH").map(|v| v.to_string()))
            .or_else(|| std::env::var("PATH").ok())
            .unwrap_or_default();
        let candidates: Vec<String> = if program.to_ascii_lowercase().ends_with(".exe") {
            vec![program.to_string()]
        } else {
            vec![format!("{program}.exe"), program.to_string()]
        };
        for dir in path_value.split(';').filter(|d| !d.trim().is_empty()) {
            for candidate in &candidates {
                let full = Path::new(dir.trim().trim_matches('"')).join(candidate);
                if full.is_file() {
                    return full.to_string_lossy().into_owned();
                }
            }
        }
        program.to_string()
    }

    /// Core spawn: create suspended, assign to the job, resume. Any
    /// failure after creation terminates the suspended child, so a
    /// failed sandbox step never leaves an unsandboxed process.
    ///
    /// # Safety
    /// startup must be valid for the call, as documented on
    /// PreparedSandbox::spawn_with_startup.
    pub unsafe fn spawn_core(
        prepared: &PreparedSandbox,
        spec: &SpawnSpec,
        env: Option<&CleanEnv>,
        startup: *mut STARTUPINFOW,
        creation_flags: u32,
        inherit_handles: bool,
    ) -> Result<(u32, OwnedHandle), SandboxError> {
        let program = spec.program.to_string_lossy().into_owned();
        let resolved = resolve_program(&program, env);
        let app_wide = wide(&resolved);
        let mut cmdline = wide(&windows_command_line(&resolved, &spec.args));
        let cwd_wide = spec.cwd.as_ref().map(|cwd| wide(&cwd.to_string_lossy()));
        let block = env.map(env_block);

        let mut flags = creation_flags | CREATE_SUSPENDED.0;
        if block.is_some() {
            flags |= CREATE_UNICODE_ENVIRONMENT.0;
        }
        let token = prepared.token.as_ref().map(|t| t.get());
        let mut info = PROCESS_INFORMATION::default();
        let created = CreateProcessAsUserW(
            token,
            PCWSTR(app_wide.as_ptr()),
            Some(PWSTR(cmdline.as_mut_ptr())),
            None,
            None,
            inherit_handles,
            PROCESS_CREATION_FLAGS(flags),
            block
                .as_ref()
                .map(|b| b.as_ptr() as *const core::ffi::c_void),
            cwd_wide
                .as_ref()
                .map(|c| PCWSTR(c.as_ptr()))
                .unwrap_or(PCWSTR::null()),
            startup,
            &mut info,
        );
        if let Err(e) = created {
            return Err(SandboxError::SpawnFailed(format!("{program}: {e}")));
        }
        let process = OwnedHandle::new(info.hProcess);
        let thread = OwnedHandle::new(info.hThread);

        if let Some(job) = &prepared.job {
            if let Err(e) = AssignProcessToJobObject(job.inner.handle.get(), process.get()) {
                let _ = TerminateProcess(process.get(), 1);
                return Err(SandboxError::JobAssign(e.to_string()));
            }
        }
        if ResumeThread(thread.get()) == u32::MAX {
            let error = windows::core::Error::from_thread();
            let _ = TerminateProcess(process.get(), 1);
            return Err(SandboxError::SpawnFailed(format!(
                "ResumeThread for {program}: {error}"
            )));
        }
        Ok((info.dwProcessId, process))
    }

    struct StdioSetup {
        startup: STARTUPINFOEXW,
        attr_storage: Vec<u8>,
        handle_list: Vec<HANDLE>,
        child_ends: Vec<OwnedHandle>,
        stdin: Option<File>,
        stdout: Option<File>,
        stderr: Option<File>,
    }

    impl StdioSetup {
        fn finish(mut self) {
            unsafe {
                if !self.attr_storage.is_empty() {
                    DeleteProcThreadAttributeList(LPPROC_THREAD_ATTRIBUTE_LIST(
                        self.attr_storage.as_mut_ptr() as *mut core::ffi::c_void,
                    ));
                }
            }
            // Child ends close in the parent either way: after a
            // successful spawn the child owns its copies, and pipes
            // reach EOF when the tree exits.
            self.child_ends.clear();
        }
    }

    fn inheritable_attributes() -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: std::ptr::null_mut(),
            bInheritHandle: true.into(),
        }
    }

    fn nul_handle() -> Result<OwnedHandle, SandboxError> {
        unsafe {
            let name = wide("NUL");
            let attributes = inheritable_attributes();
            // GENERIC_READ | GENERIC_WRITE.
            let handle = CreateFileW(
                PCWSTR(name.as_ptr()),
                0x8000_0000 | 0x4000_0000,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                Some(&attributes),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                None,
            )
            .map_err(|e| SandboxError::SpawnFailed(format!("open NUL: {e}")))?;
            Ok(OwnedHandle::new(handle))
        }
    }

    fn make_pipe() -> Result<(OwnedHandle, OwnedHandle), SandboxError> {
        unsafe {
            let attributes = inheritable_attributes();
            let mut read = HANDLE::default();
            let mut write = HANDLE::default();
            CreatePipe(&mut read, &mut write, Some(&attributes), 0)
                .map_err(|e| SandboxError::SpawnFailed(format!("CreatePipe: {e}")))?;
            Ok((OwnedHandle::new(read), OwnedHandle::new(write)))
        }
    }

    fn clear_inherit(handle: &OwnedHandle) {
        unsafe {
            let _ = windows::Win32::Foundation::SetHandleInformation(
                handle.get(),
                HANDLE_FLAG_INHERIT.0,
                HANDLE_FLAGS(0),
            );
        }
    }

    /// One stdio slot: returns the child handle to put in
    /// STARTUPINFO, plus parent-side pipe ends to keep. Child ends
    /// that this process must close after spawn go to child_ends;
    /// inherited std handles are borrowed and never closed here.
    fn stdio_slot(
        kind: StdioKind,
        is_input: bool,
        std_handle: STD_HANDLE,
        child_ends: &mut Vec<OwnedHandle>,
    ) -> Result<(HANDLE, Option<OwnedHandle>), SandboxError> {
        match kind {
            StdioKind::Null => {
                let nul = nul_handle()?;
                let handle = nul.get();
                child_ends.push(nul);
                Ok((handle, None))
            }
            StdioKind::Inherit => {
                let inherited = unsafe { GetStdHandle(std_handle) }
                    .ok()
                    .filter(|h| !h.is_invalid() && h.0 != INVALID_HANDLE_VALUE.0);
                match inherited {
                    Some(handle) => Ok((handle, None)),
                    // A GUI agent may have no std handles; NUL keeps
                    // the child from seeing invalid handles.
                    None => stdio_slot(StdioKind::Null, is_input, std_handle, child_ends),
                }
            }
            StdioKind::Piped => {
                let (read, write) = make_pipe()?;
                if is_input {
                    clear_inherit(&write);
                    let handle = read.get();
                    child_ends.push(read);
                    Ok((handle, Some(write)))
                } else {
                    clear_inherit(&read);
                    let handle = write.get();
                    child_ends.push(write);
                    Ok((handle, Some(read)))
                }
            }
        }
    }

    pub fn spawn_piped(
        prepared: &PreparedSandbox,
        spec: &SpawnSpec,
        env: Option<&CleanEnv>,
    ) -> Result<InnerChild, SandboxError> {
        let mut child_ends: Vec<OwnedHandle> = Vec::new();
        let (stdin_handle, stdin_parent) =
            stdio_slot(spec.stdin, true, STD_INPUT_HANDLE, &mut child_ends)?;
        let (stdout_handle, stdout_parent) =
            stdio_slot(spec.stdout, false, STD_OUTPUT_HANDLE, &mut child_ends)?;
        let (stderr_handle, stderr_parent) =
            stdio_slot(spec.stderr, false, STD_ERROR_HANDLE, &mut child_ends)?;

        // Restrict inheritance to exactly the three std handles, so
        // agent sockets, files and pipe ends do not leak into the
        // child even though bInheritHandles is true.
        let mut handle_list: Vec<HANDLE> = Vec::new();
        for handle in [stdin_handle, stdout_handle, stderr_handle] {
            if !handle_list.contains(&handle) {
                handle_list.push(handle);
            }
        }
        let mut attr_size: usize = 0;
        unsafe {
            let _ = InitializeProcThreadAttributeList(None, 1, None, &mut attr_size);
        }
        let mut attr_storage = vec![0u8; attr_size];
        let attr_list =
            LPPROC_THREAD_ATTRIBUTE_LIST(attr_storage.as_mut_ptr() as *mut core::ffi::c_void);
        let setup_result = unsafe {
            InitializeProcThreadAttributeList(Some(attr_list), 1, None, &mut attr_size)
                .map_err(|e| SandboxError::SpawnFailed(format!("attribute list: {e}")))?;
            UpdateProcThreadAttribute(
                attr_list,
                0,
                PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
                Some(handle_list.as_ptr() as *const core::ffi::c_void),
                std::mem::size_of::<HANDLE>() * handle_list.len(),
                None,
                None,
            )
            .map_err(|e| SandboxError::SpawnFailed(format!("handle list: {e}")))
        };
        if let Err(e) = setup_result {
            unsafe {
                DeleteProcThreadAttributeList(attr_list);
            }
            return Err(e);
        }

        let mut startup = STARTUPINFOEXW::default();
        startup.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
        // SW_HIDE plus CREATE_NO_WINDOW in extra_creation_flags:
        // belt and braces so a console child never flashes a
        // window, Windows Terminal delegation included.
        startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
        startup.StartupInfo.wShowWindow = 0; // SW_HIDE
        startup.StartupInfo.hStdInput = stdin_handle;
        startup.StartupInfo.hStdOutput = stdout_handle;
        startup.StartupInfo.hStdError = stderr_handle;
        startup.lpAttributeList = attr_list;

        let mut setup = StdioSetup {
            startup,
            attr_storage,
            handle_list,
            child_ends,
            stdin: None,
            stdout: None,
            stderr: None,
        };
        let flags = EXTENDED_STARTUPINFO_PRESENT.0 | spec.extra_creation_flags;
        let spawned = unsafe {
            spawn_core(
                prepared,
                spec,
                env,
                &mut setup.startup.StartupInfo,
                flags,
                true,
            )
        };
        let (pid, process) = match spawned {
            Ok(pair) => pair,
            Err(e) => {
                setup.finish();
                return Err(e);
            }
        };
        // Parent pipe ends become the std child pipe types. The
        // handle list storage only had to live through the spawn.
        setup.stdin = stdin_parent
            .map(|h| unsafe { File::from_raw_handle(h.into_isize() as *mut core::ffi::c_void) });
        setup.stdout = stdout_parent
            .map(|h| unsafe { File::from_raw_handle(h.into_isize() as *mut core::ffi::c_void) });
        setup.stderr = stderr_parent
            .map(|h| unsafe { File::from_raw_handle(h.into_isize() as *mut core::ffi::c_void) });
        let stdin = setup.stdin.take();
        let stdout = setup.stdout.take();
        let stderr = setup.stderr.take();
        setup.finish();
        Ok(InnerChild {
            pid,
            stdin,
            stdout,
            stderr,
            job: prepared.job.clone(),
            process,
            exit: None,
        })
    }

    pub fn terminate_process(process: &OwnedHandle, exit_code: u32) -> bool {
        unsafe { TerminateProcess(process.get(), exit_code).is_ok() }
    }

    fn exit_status(process: &OwnedHandle) -> std::io::Result<ExitStatus> {
        use std::os::windows::process::ExitStatusExt;
        unsafe {
            let mut code: u32 = 0;
            GetExitCodeProcess(process.get(), &mut code)
                .map_err(|e| std::io::Error::from_raw_os_error(e.code().0))?;
            Ok(ExitStatus::from_raw(code))
        }
    }

    pub fn poll_exit(process: &OwnedHandle) -> std::io::Result<Option<ExitStatus>> {
        let waited = unsafe { WaitForSingleObject(process.get(), 0) };
        if waited == WAIT_TIMEOUT {
            Ok(None)
        } else if waited == WAIT_OBJECT_0 {
            exit_status(process).map(Some)
        } else {
            Err(std::io::Error::last_os_error())
        }
    }

    pub fn wait_exit(process: &OwnedHandle) -> std::io::Result<ExitStatus> {
        let waited = unsafe { WaitForSingleObject(process.get(), u32::MAX) };
        if waited == WAIT_OBJECT_0 {
            exit_status(process)
        } else {
            Err(std::io::Error::last_os_error())
        }
    }
}

// ---------------------------------------------------------------------
// Tests: pure logic only, no Windows calls, so they run everywhere.
// ---------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn pairs(items: &[(&str, &str)]) -> Vec<(String, String)> {
        items
            .iter()
            .map(|(n, v)| (n.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn level_parsing_defaults_and_aliases() {
        assert_eq!(parse_level_config(None).unwrap(), SandboxLevel::Level1);
        assert_eq!(parse_level_config(Some("")).unwrap(), SandboxLevel::Level1);
        assert_eq!(
            parse_level_config(Some("  ")).unwrap(),
            SandboxLevel::Level1
        );
        assert_eq!(parse_level_config(Some("off")).unwrap(), SandboxLevel::Off);
        assert_eq!(parse_level_config(Some("0")).unwrap(), SandboxLevel::Off);
        assert_eq!(
            parse_level_config(Some("Level1")).unwrap(),
            SandboxLevel::Level1
        );
        assert_eq!(
            parse_level_config(Some(" job ")).unwrap(),
            SandboxLevel::Level1
        );
        assert_eq!(
            parse_level_config(Some("level2")).unwrap(),
            SandboxLevel::Level2
        );
        assert_eq!(
            parse_level_config(Some("restricted")).unwrap(),
            SandboxLevel::Level2
        );
    }

    #[test]
    fn level_parsing_unknown_is_error_not_off() {
        let err = parse_level_config(Some("levl1")).unwrap_err();
        assert!(matches!(err, SandboxError::InvalidConfig(_)));
        assert!(err.to_string().starts_with("sandbox: "));
    }

    #[test]
    fn policy_for_mode_turbo_off_approve_auto_default_level1() {
        assert_eq!(
            SandboxPolicy::for_mode("turbo", Some("level2"))
                .unwrap()
                .level,
            SandboxLevel::Off
        );
        assert_eq!(
            SandboxPolicy::for_mode("approve", None).unwrap().level,
            SandboxLevel::Level1
        );
        assert_eq!(
            SandboxPolicy::for_mode("auto", None).unwrap().level,
            SandboxLevel::Level1
        );
        assert_eq!(
            SandboxPolicy::for_mode("auto", Some("level2"))
                .unwrap()
                .level,
            SandboxLevel::Level2
        );
        assert_eq!(
            SandboxPolicy::for_mode("observe", None).unwrap().level,
            SandboxLevel::Level1
        );
        assert_eq!(
            SandboxPolicy::for_mode("approve", Some("off"))
                .unwrap()
                .level,
            SandboxLevel::Off
        );
        assert!(SandboxPolicy::for_mode("yolo", None).is_err());
        // A config typo surfaces even in Turbo.
        assert!(SandboxPolicy::for_mode("turbo", Some("levl2")).is_err());
    }

    #[test]
    fn secret_like_names() {
        for name in [
            "OPENAI_API_KEY",
            "GITHUB_TOKEN",
            "MY_SECRET",
            "DB_PASSWORD",
            "AWS_SESSION_TOKEN",
            "SERVICE_AUTH",
            "AUTH_HEADER",
            "SIGNING_KEY",
            "PRIVATE_KEY_PATH",
            "SSH_AUTH_SOCK",
            "KUBECONFIG",
            "DATABASE_URL",
            "CARGO_REGISTRY_TOKEN",
            "SOME_CREDENTIAL_FILE",
        ] {
            assert!(is_secret_like_name(name), "{name}");
        }
        for name in ["PATH", "AUTHOR", "HOME", "CARGO_HOME", "PWD", "LANG"] {
            assert!(!is_secret_like_name(name), "{name}");
        }
    }

    #[test]
    fn clean_env_allowlist_and_stripping() {
        let env = clean_env(
            pairs(&[
                ("PATH", "C:\\Windows"),
                ("SystemRoot", "C:\\Windows"),
                ("OPENAI_API_KEY", "sk-test"),
                ("RANDOM_THING", "x"),
                ("LC_ALL", "en_US"),
                ("CARGO_HOME", "C:\\cargo"),
            ]),
            &[],
        );
        assert_eq!(env.get("path"), Some("C:\\Windows"));
        assert_eq!(env.get("SYSTEMROOT"), Some("C:\\Windows"));
        assert_eq!(env.get("LC_ALL"), Some("en_US"));
        assert_eq!(env.get("CARGO_HOME"), Some("C:\\cargo"));
        assert_eq!(env.get("OPENAI_API_KEY"), None);
        assert_eq!(env.stripped, vec!["OPENAI_API_KEY", "RANDOM_THING"]);
    }

    #[test]
    fn clean_env_extra_allow_cannot_smuggle_secrets() {
        let extra = vec!["MY_TOOL_HOME".to_string(), "MY_TOOL_TOKEN".to_string()];
        let env = clean_env(
            pairs(&[("MY_TOOL_HOME", "C:\\tool"), ("MY_TOOL_TOKEN", "abc")]),
            &extra,
        );
        assert_eq!(env.get("MY_TOOL_HOME"), Some("C:\\tool"));
        assert_eq!(env.get("MY_TOOL_TOKEN"), None);
        assert_eq!(env.stripped, vec!["MY_TOOL_TOKEN"]);
    }

    #[test]
    fn clean_env_dedup_case_insensitive_later_wins() {
        let env = clean_env(pairs(&[("Path", "one"), ("PATH", "two")]), &[]);
        assert_eq!(env.vars.len(), 1);
        assert_eq!(env.get("path"), Some("two"));
    }

    #[test]
    fn merge_extra_env_filters_secrets_and_marker() {
        let base = clean_env(pairs(&[("PATH", "C:\\Windows")]), &[]);
        let merged = merge_extra_env(
            &base,
            &pairs(&[
                ("MY_FLAG", "1"),
                ("MY_TOKEN", "abc"),
                (SANDBOX_ENV_VAR, "off"),
            ]),
        );
        assert_eq!(merged.get("MY_FLAG"), Some("1"));
        assert_eq!(merged.get("MY_TOKEN"), None);
        assert_eq!(merged.get(SANDBOX_ENV_VAR), None);
        assert!(merged.stripped.contains(&"MY_TOKEN".to_string()));
    }

    #[test]
    fn windows_quoting() {
        assert_eq!(quote_windows_arg("plain"), "plain");
        assert_eq!(quote_windows_arg(""), "\"\"");
        assert_eq!(quote_windows_arg("a b"), "\"a b\"");
        assert_eq!(quote_windows_arg("a\"b"), "\"a\\\"b\"");
        assert_eq!(quote_windows_arg("a b\\"), "\"a b\\\\\"");
        assert_eq!(
            windows_command_line(
                "powershell.exe",
                &pairs(&[("x", "y")])
                    .into_iter()
                    .map(|(a, _)| OsString::from(a))
                    .collect::<Vec<_>>()
            ),
            "powershell.exe x"
        );
    }

    #[test]
    fn acl_hint_names_restricted_sid() {
        let hint = writable_acl_hint(Path::new("C:\\work"));
        assert!(hint.contains(RESTRICTED_SID));
        assert!(hint.contains("C:\\work"));
    }

    #[test]
    fn report_summary_shape() {
        let report = SandboxReport::off();
        assert_eq!(
            report.summary(),
            "sandbox=off job=false token=false env=false stripped=0 degraded=false"
        );
    }

    #[test]
    fn memory_limit_zero_is_invalid() {
        let mut policy = SandboxPolicy::new(SandboxLevel::Level1);
        policy.memory_limit_bytes = Some(0);
        assert!(matches!(
            PreparedSandbox::prepare(policy),
            Err(SandboxError::InvalidConfig(_))
        ));
    }

    #[cfg(not(windows))]
    #[test]
    fn non_windows_level1_needs_explicit_degraded_opt_in() {
        let policy = SandboxPolicy::new(SandboxLevel::Level1);
        assert!(matches!(
            PreparedSandbox::prepare(policy),
            Err(SandboxError::UnsupportedPlatform(_))
        ));
    }

    #[cfg(not(windows))]
    #[test]
    fn degraded_spawn_filters_env_and_sets_marker() {
        use std::io::Read;
        let mut policy = SandboxPolicy::new(SandboxLevel::Level1);
        policy.allow_non_windows_env_only = true;
        let clean = clean_env(pairs(&[("PATH", "/usr/bin:/bin")]), &[]);
        let prepared = PreparedSandbox::prepare_with_clean(policy, clean).unwrap();
        let spec = SpawnSpec::new("sh")
            .args([
                "-c",
                "printf '%s|%s' \"$MUSE_SANDBOX_LEVEL\" \"${MY_TOKEN:-absent}\"",
            ])
            .extra_env(pairs(&[("MY_TOKEN", "abc")]));
        let mut child = prepared.spawn(&spec).unwrap();
        assert!(child.report().degraded);
        assert!(child.report().env_applied);
        assert!(!child.report().job_applied);
        let mut out = String::new();
        child
            .take_stdout()
            .unwrap()
            .read_to_string(&mut out)
            .unwrap();
        assert_eq!(out, "level1|absent");
        assert!(child.wait().unwrap().success());
    }

    #[cfg(not(windows))]
    #[test]
    fn off_spawn_is_plain() {
        use std::io::Read;
        let spec = SpawnSpec::new("sh").args(["-c", "printf hi"]);
        let mut child = spawn_sandboxed(SandboxPolicy::new(SandboxLevel::Off), &spec).unwrap();
        assert_eq!(child.report().level, SandboxLevel::Off);
        let mut out = String::new();
        child
            .take_stdout()
            .unwrap()
            .read_to_string(&mut out)
            .unwrap();
        assert_eq!(out, "hi");
        assert!(child.wait().unwrap().success());
    }
}
