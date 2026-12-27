//! Post-edit syntax diagnostics. Honest scope: this is not an LSP
//! client. A resident language server executes project code and
//! indexes for minutes on weak hardware; one-shot write-free
//! syntax checkers give the edit-broke-the-file signal in
//! milliseconds, argv-only through the same sandbox as shell
//! tools, never failing or rolling back the edit. Owner-configured
//! checkers in config.json (dashboard trust level, like hooks)
//! replace the builtin per extension. See docs/DIAGNOSTICS.md.

use serde::{Deserialize, Serialize};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

#[derive(Serialize, Deserialize, Clone)]
pub(crate) struct DiagnosticsConfig {
    #[serde(default = "default_true")]
    pub(crate) enabled: bool,
    #[serde(default = "default_timeout_ms")]
    pub(crate) timeout_ms: u64,
    #[serde(default)]
    pub(crate) checkers: Vec<CheckerConfig>,
}

#[derive(Serialize, Deserialize, Clone)]
pub(crate) struct CheckerConfig {
    pub(crate) extensions: Vec<String>,
    /// Absolute program path, validated on use.
    pub(crate) program: String,
    #[serde(default)]
    pub(crate) args: Vec<String>,
}

fn default_true() -> bool {
    true
}
fn default_timeout_ms() -> u64 {
    3000
}

impl Default for DiagnosticsConfig {
    fn default() -> Self {
        DiagnosticsConfig {
            enabled: true,
            timeout_ms: default_timeout_ms(),
            checkers: Vec::new(),
        }
    }
}

const MAX_FILES: usize = 10;
const MAX_DIAGS: usize = 20;

fn extension(path: &Path) -> String {
    path.extension()
        .map(|e| e.to_string_lossy().to_lowercase())
        .unwrap_or_default()
}

/// Resolve a builtin checker program from PATH dirs only, absolute
/// result, never a bare name (CreateProcess would search cwd and a
/// planted python.exe in the repo would win). WindowsApps stubs
/// (Store python) are excluded.
fn resolve_on_path(name: &str, edited_parent: &Path) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    // Canonical edited tree root for the planted-checker test:
    // comparing a canonical candidate against a raw parent let
    // symlinks, junctions and 8.3 names slip a planted checker
    // inside the edited tree past the check.
    let edited_canon = std::fs::canonicalize(edited_parent).ok();
    let names: Vec<String> = if cfg!(windows) {
        vec![
            format!("{name}.exe"),
            format!("{name}.cmd"),
            name.to_string(),
        ]
    } else {
        vec![name.to_string()]
    };
    for dir in std::env::split_paths(&path_var) {
        if dir.as_os_str().is_empty() || !dir.is_absolute() {
            continue;
        }
        for candidate_name in &names {
            let candidate = dir.join(candidate_name);
            if !candidate.is_file() {
                continue;
            }
            let Ok(canon) = std::fs::canonicalize(&candidate) else {
                continue;
            };
            let text = canon.to_string_lossy().to_lowercase();
            if text.contains("windowsapps") {
                continue;
            }
            // A checker inside the edited tree could be planted.
            // Test both the raw candidate (a .cmd shim in the
            // tree can point anywhere) and the canonical target.
            if candidate.starts_with(edited_parent)
                || edited_canon
                    .as_ref()
                    .map(|root| canon.starts_with(root) || candidate.starts_with(root))
                    .unwrap_or(false)
            {
                continue;
            }
            return Some(canon);
        }
    }
    None
}

struct Checker {
    label: String,
    program: Option<PathBuf>,
    args: Vec<String>,
    configured: bool,
}

fn checker_for(config: &DiagnosticsConfig, path: &Path) -> Option<Checker> {
    let ext = extension(path);
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    for (idx, checker) in config.checkers.iter().enumerate() {
        if checker
            .extensions
            .iter()
            .any(|e| e.trim_start_matches('.').eq_ignore_ascii_case(&ext))
        {
            let program = PathBuf::from(&checker.program);
            let valid = program.is_absolute()
                && checker.args.iter().any(|a| a.contains("{path}"))
                && !checker.args.iter().any(|a| a.contains('\0'));
            return Some(Checker {
                label: format!("config:{idx}"),
                program: if valid && program.is_file() {
                    Some(program)
                } else {
                    None
                },
                args: checker.args.clone(),
                configured: true,
            });
        }
    }
    let path_text = path.to_string_lossy().to_string();
    let (label, program, args): (&str, Option<PathBuf>, Vec<String>) = match ext.as_str() {
        "json" => {
            return Some(Checker {
                label: "builtin:json".into(),
                program: None,
                args: vec![],
                configured: false,
            })
        }
        "py" => {
            let python = resolve_on_path("python", parent)
                .or_else(|| resolve_on_path("python3", parent))
                .or_else(|| resolve_on_path("py", parent));
            (
                "builtin:python",
                python,
                vec![
                    "-c".into(),
                    "import sys;compile(open(sys.argv[1],'rb').read(),sys.argv[1],'exec')".into(),
                    path_text,
                ],
            )
        }
        "js" | "cjs" | "mjs" => (
            "builtin:node",
            resolve_on_path("node", parent),
            vec!["--check".into(), path_text],
        ),
        "go" => (
            "builtin:gofmt",
            resolve_on_path("gofmt", parent),
            vec!["-e".into(), path_text],
        ),
        "rs" => (
            "builtin:rustfmt",
            resolve_on_path("rustfmt", parent),
            vec![
                "--edition".into(),
                "2021".into(),
                "--emit".into(),
                "stdout".into(),
                path_text,
            ],
        ),
        _ => return None,
    };
    // Builtin not installed: feature absent, omit silently.
    program.map(|program| Checker {
        label: label.to_string(),
        program: Some(program),
        args,
        configured: false,
    })
}

fn parse_diagnostics(path: &Path, stderr: &str, stdout: &str) -> Vec<serde_json::Value> {
    let mut diags = Vec::new();
    let base = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default();
    for line in stderr.lines().chain(stdout.lines()) {
        if diags.len() >= MAX_DIAGS {
            break;
        }
        let trimmed = line.trim();
        // path:line:col: message or path:line: message
        let mut found = None;
        for marker in [&base, &path.to_string_lossy().to_string()] {
            if marker.is_empty() {
                continue;
            }
            if let Some(pos) = trimmed.find(marker.as_str()) {
                let rest = &trimmed[pos + marker.len()..];
                let rest = rest.strip_prefix(':').unwrap_or(rest);
                let mut parts = rest.splitn(3, ':');
                if let Some(line_no) = parts.next().and_then(|p| p.trim().parse::<u64>().ok()) {
                    let (column, message) = match parts.next() {
                        Some(second) => match second.trim().parse::<u64>() {
                            Ok(col) => (Some(col), parts.next().unwrap_or("").trim().to_string()),
                            Err(_) => (None, second.trim().to_string()),
                        },
                        None => (None, String::new()),
                    };
                    found = Some((line_no, column, message));
                    break;
                }
            }
        }
        if let Some((line_no, column, message)) = found {
            let message: String = message.chars().take(300).collect();
            diags.push(serde_json::json!({
                "line": line_no, "column": column,
                "severity": "error",
                "message": if message.is_empty() { "syntax error".to_string() } else { message },
            }));
        }
    }
    if diags.is_empty() {
        // Python form: File "x.py", line N plus SyntaxError line.
        let mut line_no = None;
        let mut message = String::new();
        for line in stderr.lines() {
            if let Some(pos) = line.find(", line ") {
                line_no = line[pos + 7..]
                    .trim()
                    .trim_end_matches(|c: char| !c.is_ascii_digit())
                    .parse::<u64>()
                    .ok();
            }
            if line.contains("SyntaxError:") || line.contains("Error:") {
                message = line.trim().chars().take(300).collect();
            }
        }
        if line_no.is_some() || !message.is_empty() {
            diags.push(serde_json::json!({
                "line": line_no, "column": null, "severity": "error",
                "message": if message.is_empty() { "syntax error".to_string() } else { message },
            }));
        }
    }
    diags
}

fn run_checker(
    checker: &Checker,
    path: &Path,
    budget: Duration,
    policy: &crate::sandbox::SandboxPolicy,
) -> serde_json::Value {
    let started = Instant::now();
    let base = |status: &str, exit: Option<i32>, diags: Vec<serde_json::Value>| {
        serde_json::json!({
            "path": path.to_string_lossy(),
            "status": status,
            "checker": checker.label,
            "exit_code": exit,
            "duration_ms": started.elapsed().as_millis() as u64,
            "diagnostics": diags,
        })
    };
    if checker.label == "builtin:json" {
        return match std::fs::read(path) {
            Ok(bytes) => match serde_json::from_slice::<serde_json::Value>(&bytes) {
                Ok(_) => base("ok", Some(0), vec![]),
                Err(e) => base(
                    "errors",
                    Some(1),
                    vec![serde_json::json!({
                        "line": e.line(), "column": e.column(),
                        "severity": "error",
                        "message": e.to_string().chars().take(300).collect::<String>(),
                    })],
                ),
            },
            Err(e) => base(
                "spawn_failed",
                None,
                vec![
                    serde_json::json!({"line": null, "column": null, "severity": "error", "message": e.to_string()}),
                ],
            ),
        };
    }
    let Some(program) = &checker.program else {
        return base("unavailable", None, vec![]);
    };
    let path_text = path.to_string_lossy().to_string();
    let dir_text = path
        .parent()
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_default();
    let args: Vec<std::ffi::OsString> = checker
        .args
        .iter()
        .map(|a| {
            std::ffi::OsString::from(a.replace("{path}", &path_text).replace("{dir}", &dir_text))
        })
        .collect();
    let mut spec = crate::sandbox::SpawnSpec::new(program.as_os_str());
    spec.args = args;
    spec.cwd = path.parent().map(|p| p.to_path_buf());
    spec.extra_env = vec![("PYTHONDONTWRITEBYTECODE".into(), "1".into())];
    let mut child = match crate::sandbox::spawn_sandboxed(policy.clone(), &spec) {
        Ok(child) => child,
        Err(e) => {
            return base(
                "spawn_failed",
                None,
                vec![
                    serde_json::json!({"line": null, "column": null, "severity": "error", "message": e.to_string().chars().take(300).collect::<String>()}),
                ],
            )
        }
    };
    let mut stdout_pipe = child.take_stdout();
    let mut stderr_pipe = child.take_stderr();
    // Pipe readers report over channels so the join has a
    // deadline: a checker that spawns a grandchild inheriting
    // the pipes keeps them open after the checker itself is
    // killed, and a plain join would hang past the timeout.
    let (stdout_tx, stdout_rx) = std::sync::mpsc::channel::<String>();
    let (stderr_tx, stderr_rx) = std::sync::mpsc::channel::<String>();
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(pipe) = stdout_pipe.as_mut() {
            let _ = pipe.take(64 * 1024).read_to_end(&mut buf);
            // Drain the rest so gofmt/rustfmt cannot deadlock.
            let _ = std::io::copy(pipe, &mut std::io::sink());
        }
        let _ = stdout_tx.send(String::from_utf8_lossy(&buf).to_string());
    });
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(pipe) = stderr_pipe.as_mut() {
            let _ = pipe.take(64 * 1024).read_to_end(&mut buf);
            let _ = std::io::copy(pipe, &mut std::io::sink());
        }
        let _ = stderr_tx.send(String::from_utf8_lossy(&buf).to_string());
    });
    let deadline = Instant::now() + budget;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) => {
                if Instant::now() >= deadline || crate::cancel_requested() {
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(_) => break None,
        }
    };
    // Bounded wait for pipe EOF; on expiry the reader threads
    // are detached (they die with the process or when the
    // grandchild finally closes the pipe) and the call reports
    // timeout instead of hanging.
    let pipe_deadline = deadline.max(Instant::now() + Duration::from_millis(250));
    let stdout = stdout_rx
        .recv_timeout(pipe_deadline.saturating_duration_since(Instant::now()))
        .unwrap_or_default();
    let stderr = stderr_rx
        .recv_timeout(pipe_deadline.saturating_duration_since(Instant::now()))
        .unwrap_or_default();
    let status = if status.is_some() && started.elapsed() > budget + Duration::from_millis(500) {
        None
    } else {
        status
    };
    match status {
        None => base("timeout", None, vec![]),
        Some(status) if status.success() => base("ok", status.code(), vec![]),
        Some(status) => {
            let mut diags = parse_diagnostics(path, &stderr, &stdout);
            if diags.is_empty() {
                let first = stderr
                    .lines()
                    .find(|l| !l.trim().is_empty())
                    .unwrap_or("checker failed")
                    .trim()
                    .chars()
                    .take(300)
                    .collect::<String>();
                diags.push(serde_json::json!({
                    "line": null, "column": null, "severity": "error", "message": first,
                }));
            }
            base("errors", status.code(), diags)
        }
    }
}

/// Diagnostics for written files, or None when nothing applies
/// (disabled, opted out, or no checker for any file) so edit
/// responses stay byte-identical for e.g. markdown.
pub(crate) fn diagnose(
    config: &DiagnosticsConfig,
    paths: &[PathBuf],
    policy: &crate::sandbox::SandboxPolicy,
) -> Option<serde_json::Value> {
    if !config.enabled {
        return None;
    }
    let mut seen: Vec<PathBuf> = Vec::new();
    for path in paths {
        if !seen.contains(path) {
            seen.push(path.clone());
        }
    }
    let applicable: Vec<(PathBuf, Checker)> = seen
        .iter()
        .filter_map(|p| checker_for(config, p).map(|c| (p.clone(), c)))
        .collect();
    if applicable.is_empty() {
        return None;
    }
    let started = Instant::now();
    let budget_total = Duration::from_millis(config.timeout_ms.clamp(100, 10_000));
    let mut files = Vec::new();
    let mut skipped = 0usize;
    for (idx, (path, checker)) in applicable.iter().enumerate() {
        let remaining = budget_total.saturating_sub(started.elapsed());
        if idx >= MAX_FILES || remaining.is_zero() {
            skipped += 1;
            files.push(serde_json::json!({
                "path": path.to_string_lossy(), "status": "skipped",
                "checker": checker.label, "exit_code": null,
                "duration_ms": 0, "diagnostics": [],
            }));
            continue;
        }
        files.push(run_checker(checker, path, remaining, policy));
    }
    let rank = |s: &str| match s {
        "errors" => 4,
        "timeout" => 3,
        "spawn_failed" => 2,
        "unavailable" => 1,
        _ => 0,
    };
    let status = files
        .iter()
        .filter_map(|f| f["status"].as_str())
        .max_by_key(|s| rank(s))
        .unwrap_or("ok")
        .to_string();
    let error_count: usize = files
        .iter()
        .map(|f| f["diagnostics"].as_array().map(|a| a.len()).unwrap_or(0))
        .sum();
    Some(serde_json::json!({
        "status": status,
        "checked": files.iter().filter(|f| f["status"] != "skipped").count(),
        "skipped": skipped,
        "error_count": error_count,
        "duration_ms": started.elapsed().as_millis() as u64,
        "files": files,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_builtin_reports_line_and_column() {
        let dir = std::env::temp_dir().join(format!("muse-diag-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("bad.json");
        std::fs::write(&path, "{\n  \"a\": }").unwrap();
        let policy = crate::sandbox::SandboxPolicy::new(crate::sandbox::SandboxLevel::Off);
        let out = diagnose(&DiagnosticsConfig::default(), &[path.clone()], &policy).unwrap();
        assert_eq!(out["status"], "errors");
        assert_eq!(out["files"][0]["diagnostics"][0]["line"], 2);
        std::fs::write(&path, "{\"a\": 1}").unwrap();
        let out = diagnose(&DiagnosticsConfig::default(), &[path], &policy).unwrap();
        assert_eq!(out["status"], "ok");
        let md = dir.join("x.md");
        std::fs::write(&md, "# hi").unwrap();
        assert!(diagnose(&DiagnosticsConfig::default(), &[md], &policy).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn parse_forms() {
        let path = Path::new("/tmp/a.js");
        let diags = parse_diagnostics(path, "/tmp/a.js:3:5: Unexpected token", "");
        assert_eq!(diags[0]["line"], 3);
        assert_eq!(diags[0]["column"], 5);
        let py = Path::new("/tmp/a.py");
        let diags = parse_diagnostics(
            py,
            "  File \"/tmp/a.py\", line 2\nSyntaxError: invalid syntax",
            "",
        );
        assert_eq!(diags[0]["line"], 2);
    }
}
