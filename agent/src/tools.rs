use crate::*;
use serde::Deserialize;

#[derive(Deserialize, Default)]
pub(crate) struct ClickParams {
    x: i32,
    y: i32,
    #[serde(default = "default_button")]
    button: String,
    #[serde(default)]
    double: bool,
}
pub(crate) fn default_button() -> String {
    "left".to_string()
}

#[derive(Deserialize, Default)]
pub(crate) struct MoveParams {
    x: i32,
    y: i32,
}

#[derive(Deserialize, Default)]
pub(crate) struct ScrollParams {
    x: i32,
    y: i32,
    #[serde(default)]
    delta_y: i32,
    #[serde(default)]
    delta_x: i32,
}

#[derive(Deserialize, Default)]
pub(crate) struct TypeParams {
    text: String,
}

#[derive(Deserialize, Default)]
pub(crate) struct KeyParams {
    combo: String,
}

/// Read tools never wait for approval. Mutating tools follow the mode.
pub(crate) fn is_gui_tool(tool: &str) -> bool {
    matches!(
        tool,
        "screenshot"
            | "click"
            | "type_text"
            | "key"
            | "move_mouse"
            | "scroll"
            | "ui_tree"
            | "find_element"
            | "click_element"
            | "type_element"
            | "batch"
            | "clipboard_get"
            | "clipboard_set"
            | "list_monitors"
            | "wait_for_visual_change"
    )
}

pub(crate) fn tool_is_read(tool: &str) -> Option<bool> {
    match tool {
        "health"
        | "screenshot"
        | "list_windows"
        | "list_dir"
        | "read_file"
        | "stat"
        | "search_files"
        | "grep_files"
        | "command_output"
        | "update_check"
        | "term_read"
        | "term_status"
        | "job_list"
        | "job_status"
        | "job_output"
        | "list_processes"
        | "watch_poll"
        | "ui_tree"
        | "find_element"
        | "clipboard_get"
        | "list_monitors"
        | "checkpoint_list"
        | "glob_files"
        | "repo_map"
        | "history"
        | "wait_for_visual_change"
        | "plan_status" => Some(true),
        "click" | "type_text" | "key" | "move_mouse" | "scroll" | "write_file" | "edit_file"
        | "create_dir" | "delete_file" | "run_command" | "self_update" | "term_start"
        | "term_send" | "term_interrupt" | "term_stop" | "job_start" | "job_cancel"
        | "kill_process" | "watch_start" | "watch_stop" | "click_element" | "type_element"
        | "batch" | "clipboard_set" | "undo_last" | "batch_edit" | "undo_to" | "apply_patch"
        | "plan_submit" | "plan_revoke" => Some(false),
        _ => None,
    }
}

/// Destructive or secret-touching calls that need approval even
/// in Auto mode. Token-based, not substring: aliases, .NET file
/// APIs, encoded commands and direct references to hard-deny
/// paths all route to the Approve card. This is a gate, not a
/// sandbox: shell still runs as the user (see SECURITY.md), Turbo
/// stays bypass by the user's explicit choice.
pub(crate) fn is_destructive(tool: &str, body: &serde_json::Value) -> bool {
    if tool == "delete_file" || tool == "kill_process" || tool == "undo_last" || tool == "undo_to" {
        // Undo overwrites the current file and can delete a file
        // created since the checkpoint, so it asks like a delete
        // in Auto and allow rules cannot skip its card.
        return true;
    }
    if tool == "apply_patch" {
        return body
            .get("patch")
            .and_then(|v| v.as_str())
            .and_then(|text| patch::parse_patch(text).ok())
            .map(|parsed| {
                parsed
                    .ops
                    .iter()
                    .any(|op| matches!(op.kind, patch::FileOpKind::Delete))
            })
            .unwrap_or(false);
    }
    if tool == "self_update" {
        // A downgrade is destructive in its own right. A normal
        // self_update still always gets a card in Approve and
        // Auto (approval_gate), allow rules cannot skip it.
        return body
            .get("allow_downgrade")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
    }
    if tool != "run_command" && tool != "term_send" && tool != "job_start" {
        return false;
    }
    let command = body
        .get(if tool == "term_send" {
            "text"
        } else {
            "command"
        })
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_lowercase()
        .replace('`', "");
    // Secret paths and credential stores, wherever they appear.
    const SECRET_MARKERS: &[&str] = &[
        ".ssh",
        ".gnupg",
        "appdata",
        ".aws",
        ".kube",
        ".docker",
        ".env",
        ".npmrc",
        "id_rsa",
        "id_ed25519",
        "id_ecdsa",
        "id_*",
        ".pem",
        ".key",
        ".pfx",
        ".p12",
        ".kdbx",
        ".ppk",
        "login data",
        "local state",
        "key4.db",
        "cert9.db",
        "logins.json",
        "web data",
        "credential",
        "lsass",
        "sam hive",
        "ntds",
    ];
    if SECRET_MARKERS.iter().any(|m| command.contains(m)) {
        return true;
    }
    // Obfuscation and in-memory execution shapes.
    const OBFUSCATED: &[&str] = &[
        "-encodedcommand",
        "-enc ",
        "-enc\t",
        "frombase64string",
        "invoke-expression",
        "iex ",
        "iex(",
        "downloadstring",
        "downloadfile",
        "[io.file]",
        "[system.io.file]",
        "[io.directory]",
        "reflection.assembly",
        "virtualalloc",
    ];
    if OBFUSCATED.iter().any(|m| command.contains(m)) {
        return true;
    }
    // Command-position verbs and aliases, tokenized on shell
    // separators so `x; rm y` and `& del y` are caught while a
    // file named remove-item.txt is not.
    const VERBS: &[&str] = &[
        "remove-item",
        "ri",
        "rm",
        "del",
        "erase",
        "rmdir",
        "rd",
        "clear-content",
        "clc",
        "format",
        "format-volume",
        "clear-disk",
        "initialize-disk",
        "shutdown",
        "restart-computer",
        "stop-computer",
        "diskpart",
        "cipher",
        "reg",
        "regedit",
        "bcdedit",
        "vssadmin",
        "wbadmin",
        "takeown",
        "icacls",
        "set-executionpolicy",
        "stop-service",
        "kill",
        "taskkill",
        "new-itemproperty",
        "set-itemproperty",
        "remove-itemproperty",
    ];
    let mut at_command_start = true;
    for token in command
        .split(|c: char| c.is_whitespace() || matches!(c, ';' | '|' | '&' | '(' | ')' | '{' | '}'))
    {
        let token = token.trim_matches(|c| matches!(c, '"' | '\'' | ','));
        if token.is_empty() {
            continue;
        }
        if at_command_start {
            let verb = token.rsplit('\\').next().unwrap_or(token);
            let verb = verb.strip_suffix(".exe").unwrap_or(verb);
            if VERBS.contains(&verb) {
                return true;
            }
            // Registry drives anywhere in command position.
            if verb.starts_with("hklm:") || verb.starts_with("hkcu:") {
                return true;
            }
        }
        at_command_start = false;
    }
    // Separators restart command position; the split above lost
    // them, so also scan segments directly.
    for segment in command.split([';', '|', '&', '\n']) {
        let first = segment
            .trim()
            .trim_start_matches(['(', '{', ' '])
            .split_whitespace()
            .next()
            .unwrap_or("")
            .trim_matches(|c| matches!(c, '"' | '\''));
        let verb = first.rsplit('\\').next().unwrap_or(first);
        let verb = verb.strip_suffix(".exe").unwrap_or(verb);
        if VERBS.contains(&verb) {
            return true;
        }
        if shell_segment_destructive(segment) {
            return true;
        }
    }
    false
}

/// One shell segment against the named bypass shapes: interpreter
/// wrappers that hide the real verb from command position
/// (cmd /c, powershell -Command/-e and friends), destructive
/// git subcommands, robocopy mirroring, and wildcard reads of
/// secret-shaped paths (gc with a wildcard). Best effort by
/// design: this routes to the Approve card, it is not a sandbox.
fn shell_segment_destructive(segment: &str) -> bool {
    let tokens: Vec<String> = segment
        .split_whitespace()
        .map(|t| {
            t.trim_matches(|c| matches!(c, '"' | '\'' | ',' | '(' | ')' | '{' | '}'))
                .to_string()
        })
        .filter(|t| !t.is_empty())
        .collect();
    let Some(first) = tokens.first() else {
        return false;
    };
    let verb = first.rsplit(['\\', '/']).next().unwrap_or(first);
    let verb = verb.strip_suffix(".exe").unwrap_or(verb);
    let args = &tokens[1..];
    match verb {
        // The wrapper itself is the bypass: the inner command
        // never sits in command position of the outer segment.
        "cmd" => args.iter().any(|a| matches!(a.as_str(), "/c" | "/k")),
        "powershell" | "pwsh" => args.iter().any(|a| {
            matches!(
                a.as_str(),
                "-command" | "-c" | "-e" | "-enc" | "-encodedcommand" | "-file" | "-f"
            ) || a.starts_with("-command:")
                || a.starts_with("-encodedcommand:")
        }),
        "git" => git_segment_destructive(args),
        "robocopy" => args.iter().any(|a| matches!(a.as_str(), "/mir" | "/purge")),
        // Wildcard read of a secret-shaped path: gc ~\.s*\* and
        // gc .*\* evade the literal secret markers, the dotfile
        // wildcard shape does not. Plain gc *.txt stays safe.
        "gc" | "get-content" | "cat" | "type" => {
            let joined = tokens.join(" ");
            joined.contains('*')
                && (joined.contains("\\.")
                    || joined.contains("/.")
                    || joined.contains(".*")
                    || joined.contains("id_"))
        }
        _ => false,
    }
}

/// git clean -fdx, git reset --hard and git push --force are
/// destructive; git status, git clean -n and a plain push are
/// not. Global git options that take a value are skipped so
/// git -C repo clean -fd still lands on the subcommand.
fn git_segment_destructive(args: &[String]) -> bool {
    let mut index = 0;
    while index < args.len() {
        let arg = args[index].as_str();
        if matches!(
            arg,
            "-c" | "-C" | "--git-dir" | "--work-tree" | "--namespace"
        ) {
            index += 2;
            continue;
        }
        if arg.starts_with('-') {
            index += 1;
            continue;
        }
        break;
    }
    let Some(subcommand) = args.get(index).map(|a| a.as_str()) else {
        return false;
    };
    let rest = &args[index + 1..];
    let has_short_flag = |flag: char| {
        rest.iter().any(|a| {
            a.starts_with('-') && !a.starts_with("--") && a[1..].chars().any(|c| c == flag)
        })
    };
    match subcommand {
        "clean" => has_short_flag('f') || rest.iter().any(|a| a == "--force"),
        "reset" => rest.iter().any(|a| a == "--hard"),
        "push" => {
            has_short_flag('f')
                || rest.iter().any(|a| {
                    a == "--force"
                        || a.starts_with("--force-with-lease")
                        || (a.starts_with('+') && a.len() > 1)
                })
        }
        _ => false,
    }
}

/// Subject an approval rule matches against: command text for
/// shell tools, path for file tools, tool name otherwise.
pub(crate) fn approval_subject(tool: &str, body: &serde_json::Value) -> String {
    match tool {
        "run_command" | "job_start" => body
            .get("command")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string(),
        "term_send" => body
            .get("text")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string(),
        "term_start" => body
            .get("cwd")
            .and_then(|v| v.as_str())
            .filter(|cwd| !cwd.trim().is_empty())
            .unwrap_or(tool)
            .to_string(),
        "batch_edit" => body
            .get("edits")
            .and_then(|v| v.as_array())
            .map(|edits| {
                edits
                    .iter()
                    .filter_map(|edit| edit.get("path").and_then(|v| v.as_str()))
                    .collect::<Vec<_>>()
                    .join("\n")
            })
            .filter(|paths| !paths.is_empty())
            .unwrap_or_else(|| tool.to_string()),
        "apply_patch" => body
            .get("patch")
            .and_then(|v| v.as_str())
            .and_then(|text| patch::parse_patch(text).ok())
            .map(|parsed| {
                parsed
                    .ops
                    .iter()
                    .map(|op| op.path.clone())
                    .collect::<Vec<_>>()
                    .join(", ")
            })
            .filter(|paths| !paths.is_empty())
            .unwrap_or_else(|| tool.to_string()),
        "undo_to" => body
            .get("id")
            .and_then(|v| v.as_str())
            .filter(|id| !id.is_empty())
            .unwrap_or(tool)
            .to_string(),
        "click_element" | "type_element" => body
            .get("id")
            .and_then(|v| v.as_str())
            .filter(|id| !id.is_empty())
            .unwrap_or(tool)
            .to_string(),
        _ => body
            .get("path")
            .and_then(|v| v.as_str())
            .unwrap_or(tool)
            .to_string(),
    }
}

/// Persisted form of a shell command: first token, length and a
/// short hash only. The full command can carry tokens, passwords
/// and headers, so it never reaches the action log, history or
/// the job journal. The first token itself is dropped when it
/// looks like an assignment or a credentialed URL.
pub(crate) fn redacted_command(command: &str) -> String {
    // Already in redacted form (a journal entry loaded back):
    // keep it byte for byte instead of re-redacting the summary.
    let parts: Vec<&str> = command.split_whitespace().collect();
    if parts.len() == 3
        && parts[1]
            .strip_prefix("chars=")
            .is_some_and(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()))
        && parts[2]
            .strip_prefix("sha256=")
            .is_some_and(|h| h.len() == 12 && h.chars().all(|c| c.is_ascii_hexdigit()))
    {
        return command.to_string();
    }
    let first_raw = command.split_whitespace().next().unwrap_or("");
    let first = first_raw.trim_matches(|c| matches!(c, '"' | '\'' | ';' | '&' | '|' | '(' | ')'));
    let first = if first.is_empty()
        || first.contains('=')
        || first.contains('@')
        || first.contains("://")
    {
        "<redacted>"
    } else {
        first
    };
    let first: String = first.chars().filter(|c| !c.is_control()).take(64).collect();
    format!(
        "{} chars={} sha256={}",
        if first.is_empty() {
            "<redacted>"
        } else {
            &first
        },
        command.chars().count(),
        &sha256_hex(command)[..12]
    )
}

/// Pattern a session approval remembers: first command token plus
/// glob for shell, parent folder glob for files, exact subject
/// otherwise. Approving one git command no longer approves all
/// shell commands for the session.
#[cfg(test)]
pub(crate) fn approval_pattern(tool: &str, body: &serde_json::Value) -> String {
    let subject = approval_subject(tool, body);
    match tool {
        "run_command" | "job_start" | "term_send" => {
            let first = subject.split_whitespace().next().unwrap_or("");
            if first.is_empty() {
                "*".to_string()
            } else {
                format!("{first} *")
            }
        }
        _ => match subject.rfind(['\\', '/']) {
            Some(idx) if idx > 0 => format!("{}*", &subject[..=idx]),
            _ => subject,
        },
    }
}

pub(crate) fn rule_matches(rule: &ApprovalRule, tool: &str, subject: &str) -> bool {
    (rule.tool == "*" || rule.tool == tool) && files::glob_match(&rule.pattern, subject)
}

/// Short parameter summary for the log. Typed text is logged by length only.
pub(crate) fn params_summary(tool: &str, body: &serde_json::Value) -> String {
    match tool {
        "type_text" => {
            let len = body
                .get("text")
                .and_then(|v| v.as_str())
                .map(|s| s.chars().count())
                .unwrap_or(0);
            format!("chars={len}")
        }
        "key" => format!(
            "combo={}",
            body.get("combo").and_then(|v| v.as_str()).unwrap_or("")
        ),
        "click" | "move_mouse" | "scroll" => format!(
            "x={} y={}",
            body.get("x").and_then(|v| v.as_i64()).unwrap_or(0),
            body.get("y").and_then(|v| v.as_i64()).unwrap_or(0)
        ),
        "screenshot" => format!(
            "format={} scale={}",
            body.get("format")
                .and_then(|v| v.as_str())
                .unwrap_or("jpeg"),
            body.get("scale").and_then(|v| v.as_f64()).unwrap_or(1.0)
        ),
        "ui_tree" => format!(
            "root={} max_depth={} query={}",
            body.get("root")
                .and_then(|v| v.as_str())
                .unwrap_or("foreground"),
            body.get("max_depth").and_then(|v| v.as_u64()).unwrap_or(6),
            gui::parse_element_query(body, false)
                .ok()
                .flatten()
                .map(|q| q.summary())
                .unwrap_or_else(|| "none".to_string())
        ),
        // Searched names can be screen content: fields only.
        "find_element" => format!(
            "root={} query={}",
            body.get("root")
                .and_then(|v| v.as_str())
                .unwrap_or("desktop"),
            gui::parse_element_query(body, true)
                .map(|q| q.map(|q| q.summary()).unwrap_or_else(|| "none".to_string()))
                .unwrap_or_else(|_| "invalid".to_string())
        ),
        // Element name on the card, resolved best-effort; typed
        // text is chars only, like type_text.
        "click_element" => {
            let id = body.get("id").and_then(|v| v.as_str()).unwrap_or("");
            #[cfg(windows)]
            let label = win_gui::element_label(id);
            #[cfg(not(windows))]
            let label = id.to_string();
            format!("element={label} id={id}")
        }
        "type_element" => {
            let id = body.get("id").and_then(|v| v.as_str()).unwrap_or("");
            #[cfg(windows)]
            let label = win_gui::element_label(id);
            #[cfg(not(windows))]
            let label = id.to_string();
            let chars = body
                .get("text")
                .and_then(|v| v.as_str())
                .map(|t| t.chars().count())
                .unwrap_or(0);
            format!("element={label} id={id} chars={chars}")
        }
        "batch" => gui::batch_summary(body),
        // Clipboard content is never logged, chars only.
        "clipboard_set" => format!(
            "chars={}",
            body.get("text")
                .and_then(|v| v.as_str())
                .map(|t| t.chars().count())
                .unwrap_or(0)
        ),
        "clipboard_get" | "list_monitors" | "list_windows" | "health" => "-".to_string(),
        // Sent input is logged by length only, like typed text: it
        // can be a prompt answer or a password.
        "term_send" => format!(
            "name={} chars={}",
            body.get("name")
                .and_then(|v| v.as_str())
                .unwrap_or("default"),
            body.get("text")
                .and_then(|v| v.as_str())
                .map(|t| t.chars().count())
                .unwrap_or(0)
        ),
        "term_start" => format!(
            "name={} cwd={}",
            body.get("name")
                .and_then(|v| v.as_str())
                .unwrap_or("default"),
            body.get("cwd").and_then(|v| v.as_str()).unwrap_or("")
        ),
        "watch_start" => format!(
            "path={} recursive={}",
            body.get("path").and_then(|v| v.as_str()).unwrap_or(""),
            body.get("recursive")
                .and_then(|v| v.as_bool())
                .unwrap_or(true)
        ),
        "watch_poll" | "watch_stop" => format!(
            "watch_id={}",
            body.get("watch_id").and_then(|v| v.as_u64()).unwrap_or(0)
        ),
        "term_read" => format!(
            "offset={}",
            body.get("offset").and_then(|v| v.as_u64()).unwrap_or(0)
        ),
        "run_command" | "job_start" => format!(
            "cwd={} cmd={}",
            body.get("cwd").and_then(|v| v.as_str()).unwrap_or(""),
            redacted_command(body.get("command").and_then(|v| v.as_str()).unwrap_or(""))
        ),
        "job_status" | "job_cancel" => format!(
            "job_id={}",
            body.get("job_id").and_then(|v| v.as_u64()).unwrap_or(0)
        ),
        "job_output" => format!(
            "job_id={} offset={}",
            body.get("job_id").and_then(|v| v.as_u64()).unwrap_or(0),
            body.get("offset").and_then(|v| v.as_u64()).unwrap_or(0)
        ),
        "list_processes" => format!(
            "filter={}",
            body.get("filter").and_then(|v| v.as_str()).unwrap_or("")
        ),
        "kill_process" => format!(
            "pid={}",
            body.get("pid").and_then(|v| v.as_u64()).unwrap_or(0)
        ),
        "write_file" => format!(
            "path={} chars={} append={} encoding={}",
            body.get("path").and_then(|v| v.as_str()).unwrap_or(""),
            write_text_param(body)
                .map(|t| t.chars().count())
                .unwrap_or(0),
            body.get("append")
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
            body.get("encoding")
                .and_then(|v| v.as_str())
                .unwrap_or("text")
        ),
        // Edit strings are file contents: lengths only in the log.
        "edit_file" => format!(
            "path={} old_chars={} new_chars={}",
            body.get("path").and_then(|v| v.as_str()).unwrap_or(""),
            body.get("old")
                .and_then(|v| v.as_str())
                .map(|t| t.chars().count())
                .unwrap_or(0),
            body.get("new")
                .and_then(|v| v.as_str())
                .map(|t| t.chars().count())
                .unwrap_or(0)
        ),
        "grep_files" => format!(
            "path={} pattern_chars={}",
            body.get("path").and_then(|v| v.as_str()).unwrap_or(""),
            body.get("pattern")
                .and_then(|v| v.as_str())
                .map(|t| t.chars().count())
                .unwrap_or(0)
        ),
        "batch_edit" => {
            let edits = body.get("edits").and_then(|v| v.as_array());
            let paths: Vec<String> = edits
                .map(|a| {
                    a.iter()
                        .filter_map(|e| {
                            e.get("path")
                                .and_then(|v| v.as_str())
                                .map(|x| x.to_string())
                        })
                        .collect()
                })
                .unwrap_or_default();
            format!(
                "edits={} paths={}",
                edits.map(|a| a.len()).unwrap_or(0),
                paths.join(",")
            )
        }
        "glob_files" => format!(
            "path={} pattern_chars={}",
            body.get("path").and_then(|v| v.as_str()).unwrap_or(""),
            body.get("pattern")
                .and_then(|v| v.as_str())
                .map(|t| t.chars().count())
                .unwrap_or(0)
        ),
        "undo_to" => format!(
            "id={}",
            body.get("id").and_then(|v| v.as_str()).unwrap_or("")
        ),
        "history" => format!(
            "limit={} tool={}",
            body.get("limit").and_then(|v| v.as_u64()).unwrap_or(50),
            body.get("tool").and_then(|v| v.as_str()).unwrap_or("")
        ),
        "apply_patch" => {
            let text = body.get("patch").and_then(|v| v.as_str()).unwrap_or("");
            let files = patch::parse_patch(text).map(|p| p.ops.len()).unwrap_or(0);
            format!("files={files} chars={}", text.chars().count())
        }
        "plan_submit" => format!(
            "title_chars={} steps={}",
            body.get("title")
                .and_then(|v| v.as_str())
                .map(|s| s.chars().count())
                .unwrap_or(0),
            body.get("steps")
                .and_then(|v| v.as_array())
                .map(|a| a.len())
                .unwrap_or(0)
        ),
        "plan_revoke" => format!(
            "plan_id={}",
            body.get("plan_id").and_then(|v| v.as_u64()).unwrap_or(0)
        ),
        "plan_status" => "-".to_string(),
        "checkpoint_list" | "job_list" => "-".to_string(),
        "wait_for_visual_change" => format!(
            "timeout_ms={}",
            body.get("timeout_ms")
                .and_then(|v| v.as_u64())
                .unwrap_or(10000)
        ),
        "self_update" => format!(
            "allow_downgrade={}",
            body.get("allow_downgrade")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
        ),
        "command_output" => format!(
            "offset={}",
            body.get("offset").and_then(|v| v.as_u64()).unwrap_or(0)
        ),
        _ => body
            .get("path")
            .and_then(|v| v.as_str())
            .map(|p| format!("path={p}"))
            .unwrap_or_else(|| "-".to_string()),
    }
}

/// Extract write_file text from `text` or its `content` alias.
pub(crate) fn write_text_param(body: &serde_json::Value) -> Result<&str, String> {
    body.get("text")
        .and_then(|v| v.as_str())
        .or_else(|| body.get("content").and_then(|v| v.as_str()))
        .ok_or_else(|| {
            "bad_request: write_file needs a text field (content is an alias)".to_string()
        })
}

/// Map a tool error message to an HTTP status and error code. Deny
/// rules and allowlist escapes are clean 403s, caller mistakes 400,
/// everything else stays 500.
pub(crate) fn tool_error(message: &str) -> (u16, &'static str, String) {
    if let Some(rest) = message.strip_prefix("forbidden: ") {
        (403, "forbidden", rest.to_string())
    } else if let Some(rest) = message.strip_prefix("bad_request: ") {
        (400, "bad_request", rest.to_string())
    } else if message.starts_with("update: ") || message.starts_with("update check: ") {
        // Upstream (GitHub/PowerShell) failure, not an agent crash:
        // 502 with the real message instead of a bare 500.
        (502, "update_failed", message.to_string())
    } else {
        (500, "tool_failed", message.to_string())
    }
}

/// Plan an apply_patch against checked paths. Every op path
/// passes check_path (for_create on Add), file contents are read
/// through the checked path, and the plan is all-or-nothing.
pub(crate) fn apply_patch_plan(
    body: &serde_json::Value,
    allowlist: &[String],
    agent_dir: &std::path::Path,
    bypass: bool,
) -> Result<
    (
        patch::PatchPlan,
        std::collections::HashMap<String, std::path::PathBuf>,
    ),
    String,
> {
    let text = body
        .get("patch")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "bad_request: apply_patch needs a patch string".to_string())?;
    let parsed = patch::parse_patch(text)?;
    if parsed.ops.len() > 50 {
        return Err(
            "bad_request: apply_patch touches at most 50 files, the checkpoint rotation cap"
                .to_string(),
        );
    }
    let mut checked = std::collections::HashMap::new();
    let mut contents = std::collections::HashMap::new();
    for op in &parsed.ops {
        let for_create = matches!(op.kind, patch::FileOpKind::Add { .. });
        let path = files::check_path(allowlist, agent_dir, &op.path, for_create, bypass)?;
        if path.is_file() {
            let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
            if size > 16 * 1024 * 1024 {
                return Err(format!(
                    "bad_request: {} is over the 16 MB patch read cap",
                    op.path
                ));
            }
            let raw = std::fs::read(&path).map_err(|e| format!("read {}: {e}", op.path))?;
            let content = String::from_utf8(raw)
                .map_err(|_| format!("bad_request: {} is not UTF-8 text", op.path))?;
            contents.insert(op.path.clone(), content);
        }
        checked.insert(op.path.clone(), path);
    }
    let plan = patch::plan_patch(&parsed, &contents)?;
    Ok((plan, checked))
}

/// Resolve the optional cwd of run_command, job_start and
/// term_start. Missing or empty cwd defaults like term_start
/// always did: the first allowlist root, else the home
/// directory. A relative cwd resolves from home (check_path
/// absolutizes relative paths from home), and the result passes
/// the same allowlist and hard deny gate as any path.
pub(crate) fn resolve_cwd(
    body: &serde_json::Value,
    allowlist: &[String],
    agent_dir: &std::path::Path,
    bypass: bool,
    tool: &str,
) -> Result<std::path::PathBuf, String> {
    let cwd_raw = body.get("cwd").and_then(|v| v.as_str()).unwrap_or("");
    if cwd_raw.trim().is_empty() {
        let first = allowlist
            .first()
            .cloned()
            .or_else(|| files::default_allowlist().into_iter().next())
            .ok_or_else(|| format!("bad_request: {tool} needs a cwd, allowlist is empty"))?;
        files::check_path(allowlist, agent_dir, &first, false, bypass)
    } else {
        files::check_path(allowlist, agent_dir, cwd_raw, false, bypass)
    }
}

/// Parse kill_process pid without truncation: a pid over
/// u32::MAX is a caller error, never a wrapped small pid that
/// kills the wrong process.
pub(crate) fn parse_pid(body: &serde_json::Value) -> Result<u32, String> {
    let pid = body
        .get("pid")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| "bad_request: kill_process needs a numeric pid".to_string())?;
    u32::try_from(pid).map_err(|_| format!("bad_request: pid {pid} is out of range"))
}

pub(crate) fn run_file_tool(
    tool: &str,
    body: &serde_json::Value,
    allowlist: &[String],
    agent_dir: &std::path::Path,
    bypass: bool,
    terminal: &std::sync::Arc<Mutex<Terminal>>,
    sandbox_policy: &sandbox::SandboxPolicy,
) -> Option<Result<serde_json::Value, String>> {
    let raw_path = body.get("path").and_then(|v| v.as_str()).unwrap_or("");
    let checked =
        |for_create: bool| files::check_path(allowlist, agent_dir, raw_path, for_create, bypass);
    let result = match tool {
        "list_dir" => {
            let depth = body.get("depth").and_then(|v| v.as_u64()).unwrap_or(1) as usize;
            let filter = body.get("filter").and_then(|v| v.as_str());
            checked(false)
                .and_then(|p| files::list_dir_opts_report(&p, depth, filter))
                .map(|(entries, truncated, scanned)| {
                    serde_json::json!({
                        "entries": entries,
                        "truncated": truncated,
                        "scanned": scanned,
                    })
                })
        }
        "read_file" => {
            let offset = body.get("offset").and_then(|v| v.as_u64()).unwrap_or(0);
            let length = body
                .get("length")
                .and_then(|v| v.as_u64())
                .map(|n| n as usize);
            match body.get("encoding").and_then(|v| v.as_str()) {
                None | Some("text") | Some("utf-8") => {
                    let line_numbers = body
                        .get("line_numbers")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    checked(false).and_then(|p| {
                        files::read_file_chunk_opts(&p, offset, length, false, line_numbers)
                    })
                }
                Some("base64") => {
                    checked(false).and_then(|p| files::read_file_chunk(&p, offset, length, true))
                }
                Some(other) => Err(format!(
                    "bad_request: read_file encoding must be base64 or omitted, got {other}"
                )),
            }
        }
        "grep_files" => {
            let pattern = body.get("pattern").and_then(|v| v.as_str()).unwrap_or("");
            let max_results = body
                .get("max_results")
                .and_then(|v| v.as_u64())
                .map(|n| n as usize)
                .unwrap_or(files::GREP_DEFAULT_RESULTS);
            let case_sensitive = body
                .get("case_sensitive")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let use_regex = body.get("regex").and_then(|v| v.as_bool()).unwrap_or(false);
            let context_lines = body
                .get("context_lines")
                .and_then(|v| v.as_u64())
                .unwrap_or(0) as usize;
            checked(false).and_then(|p| {
                files::grep_files_opts(
                    &p,
                    pattern,
                    max_results,
                    case_sensitive,
                    allowlist,
                    agent_dir,
                    bypass,
                    use_regex,
                    context_lines,
                )
            })
        }
        "command_output" => {
            let offset = body.get("offset").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
            let length = body
                .get("length")
                .and_then(|v| v.as_u64())
                .map(|n| n as usize);
            let terminal = terminal.lock().unwrap();
            match &terminal.last_output {
                Some((stdout, stderr, stdout_total, stderr_total)) => {
                    Ok(files::command_output_page(
                        stdout,
                        stderr,
                        *stdout_total,
                        *stderr_total,
                        offset,
                        length,
                    ))
                }
                None => Err("bad_request: no run_command output retained yet".to_string()),
            }
        }
        "stat" => checked(false).and_then(|p| files::stat(&p)),
        "write_file" => {
            // `text` is the field, `content` is an accepted alias. A
            // missing field is an error, never a silent empty write.
            match write_text_param(body) {
                Ok(text) => {
                    let append = body
                        .get("append")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    // encoding base64 carries binary chunks (zip,
                    // DLL) in the same text field; deny, allowlist
                    // and approval are the shared checked() path.
                    let decoded = match body.get("encoding").and_then(|v| v.as_str()) {
                        None | Some("text") | Some("utf-8") => Ok(None),
                        Some("base64") => files::decode_base64_chunk(text).map(Some),
                        Some(other) => Err(format!(
                            "bad_request: write_file encoding must be base64 or omitted, got {other}"
                        )),
                    };
                    decoded.and_then(|bytes| {
                        // Validate before the checkpoint: write-cap
                        // and target-shape refusals must not leave
                        // a checkpoint behind, and a checkpoint
                        // failure refuses the mutation itself, the
                        // same policy as apply_patch.
                        let payload_len = bytes
                            .as_ref()
                            .map(|b| b.len())
                            .unwrap_or_else(|| text.len());
                        if payload_len > files::WRITE_CAP_BYTES {
                            return Err(format!(
                                "bad_request: content over {} byte cap",
                                files::WRITE_CAP_BYTES
                            ));
                        }
                        checked(true).and_then(|p| {
                            if p.is_dir() {
                                return Err(
                                    "bad_request: path is a directory, use create_dir or delete_file"
                                        .to_string(),
                                );
                            }
                            if p.parent().map(|parent| !parent.is_dir()).unwrap_or(true) {
                                return Err(
                                    "bad_request: parent directory does not exist, use create_dir first"
                                        .to_string(),
                                );
                            }
                            let checkpointed = if files::checkpoint_possible(&p) {
                                if !files::checkpoint_before(agent_dir, &p, "write_file") {
                                    return Err(format!(
                                        "write_file refused: checkpoint failed for {}, nothing was changed",
                                        p.display()
                                    ));
                                }
                                true
                            } else {
                                false
                            };
                            let result = match (append, bytes) {
                                (true, Some(bytes)) => files::append_file_bytes(&p, &bytes)
                                    .map(|size| serde_json::json!({"ok": true, "size": size})),
                                (false, Some(bytes)) => files::write_file_bytes(&p, &bytes)
                                    .map(|_| serde_json::json!({"ok": true, "size": bytes.len()})),
                                (true, None) => files::append_file(&p, text)
                                    .map(|size| serde_json::json!({"ok": true, "size": size})),
                                (false, None) => files::write_file(&p, text)
                                    .map(|_| serde_json::json!({"ok": true})),
                            };
                            result.map(|mut v| {
                                v["checkpointed"] = serde_json::json!(checkpointed);
                                v
                            })
                        })
                    })
                }
                Err(message) => Err(message),
            }
        }
        "edit_file" => {
            let old = body.get("old").and_then(|v| v.as_str());
            let new = body.get("new").and_then(|v| v.as_str());
            match (old, new) {
                (Some(old), Some(new)) => checked(false).and_then(|p| {
                    // Validate first so a refused edit leaves no
                    // checkpoint behind.
                    files::edit_preview_opts(
                        &p,
                        old,
                        new,
                        body.get("replace_all")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(false),
                    )?;
                    if !files::checkpoint_before(agent_dir, &p, "edit_file") {
                        return Err(format!(
                            "edit_file refused: checkpoint failed for {}, nothing was changed",
                            p.display()
                        ));
                    }
                    let checkpointed = true;
                    files::edit_file_opts(
                        &p,
                        old,
                        new,
                        body.get("replace_all")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(false),
                    )
                    .map(|mut v| {
                        v["checkpointed"] = serde_json::json!(checkpointed);
                        v
                    })
                }),
                _ => Err("bad_request: edit_file needs old and new strings".to_string()),
            }
        }
        "create_dir" => checked(true)
            .and_then(|p| files::create_dir(&p))
            .map(|_| serde_json::json!({"ok": true})),
        "delete_file" => checked(false).and_then(|p| {
            // Validate first: a non-empty directory refusal
            // leaves no checkpoint, and a checkpoint failure
            // refuses the delete, like apply_patch.
            if p.is_dir() {
                let mut children = std::fs::read_dir(&p).map_err(|e| e.to_string())?;
                if children.next().is_some() {
                    return Err(
                        "bad_request: directory is not empty, recursive delete is not supported"
                            .to_string(),
                    );
                }
            }
            let checkpointed = if files::checkpoint_possible(&p) {
                if !files::checkpoint_before(agent_dir, &p, "delete_file") {
                    return Err(format!(
                        "delete_file refused: checkpoint failed for {}, nothing was changed",
                        p.display()
                    ));
                }
                true
            } else {
                false
            };
            files::delete_file(&p)
                .map(|_| serde_json::json!({"ok": true, "checkpointed": checkpointed}))
        }),
        "undo_last" => match files::checkpoint_peek_path(agent_dir) {
            None => Err("bad_request: no checkpoint to undo".to_string()),
            Some(target) => {
                // The restore target passes the same gate as a
                // write, so a tampered checkpoint cannot point
                // into a denied path.
                files::check_path(allowlist, agent_dir, &target, true, bypass)
                    .and_then(|_| files::undo_last(agent_dir))
            }
        },
        "checkpoint_list" => Ok(files::checkpoint_list(agent_dir)),
        "history" => files::history(
            agent_dir,
            body.get("limit").and_then(|v| v.as_u64()).unwrap_or(50) as usize,
            body.get("tool").and_then(|v| v.as_str()),
        ),
        "glob_files" => {
            let pattern = body.get("pattern").and_then(|v| v.as_str()).unwrap_or("");
            let max_results = body
                .get("max_results")
                .and_then(|v| v.as_u64())
                .map(|n| n as usize)
                .unwrap_or(files::GLOB_DEFAULT_RESULTS);
            checked(false).and_then(|p| {
                files::glob_files(&p, pattern, max_results, allowlist, agent_dir, bypass)
            })
        }
        "repo_map" => {
            let max_depth = body.get("max_depth").and_then(|v| v.as_u64()).unwrap_or(8) as usize;
            let max_entries = body
                .get("max_entries")
                .and_then(|v| v.as_u64())
                .unwrap_or(400) as usize;
            let symbols = body
                .get("symbols")
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
            let exclude: Vec<String> = body
                .get("exclude")
                .and_then(|v| v.as_array())
                .map(|items| {
                    items
                        .iter()
                        .filter_map(|v| v.as_str())
                        .filter(|s| !s.contains(['/', '\\']))
                        .take(32)
                        .map(|s| s.to_string())
                        .collect()
                })
                .unwrap_or_default();
            checked(false).and_then(|p| {
                files::repo_map(
                    &p,
                    max_depth,
                    max_entries,
                    symbols,
                    &exclude,
                    allowlist,
                    agent_dir,
                    bypass,
                )
            })
        }
        "undo_to" => {
            let id = body.get("id").and_then(|v| v.as_str()).unwrap_or("");
            match files::checkpoint_peek_paths_to(agent_dir, id) {
                Ok(targets) => {
                    for target in &targets {
                        if let Err(e) =
                            files::check_path(allowlist, agent_dir, target, true, bypass)
                        {
                            return Some(Err(e));
                        }
                    }
                    files::undo_to(agent_dir, id)
                }
                Err(e) => Err(e),
            }
        }
        "batch_edit" => {
            let Some(items) = body.get("edits").and_then(|v| v.as_array()) else {
                return Some(Err(
                    "bad_request: batch_edit needs an edits array".to_string()
                ));
            };
            let mut edits = Vec::new();
            for item in items {
                let (Some(raw), Some(old), Some(new)) = (
                    item.get("path").and_then(|v| v.as_str()),
                    item.get("old").and_then(|v| v.as_str()),
                    item.get("new").and_then(|v| v.as_str()),
                ) else {
                    return Some(Err(
                        "bad_request: each batch edit needs path, old and new".to_string()
                    ));
                };
                match files::check_path(allowlist, agent_dir, raw, false, bypass) {
                    Ok(path) => edits.push(files::BatchEdit {
                        path,
                        old: old.to_string(),
                        new: new.to_string(),
                        replace_all: item
                            .get("replace_all")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(false),
                    }),
                    Err(e) => return Some(Err(e)),
                }
            }
            files::batch_edit_checkpointed(agent_dir, &edits)
        }
        "apply_patch" => match apply_patch_plan(body, allowlist, agent_dir, bypass) {
            Ok((plan, checked)) => {
                let mut checkpoint_failed: Option<String> = None;
                for write in &plan.writes {
                    // New files checkpoint too (existed=false), so
                    // undo can remove what the patch created, and
                    // a checkpoint failure refuses the patch.
                    if let Some(path) = checked.get(&write.path) {
                        if !files::checkpoint_before(agent_dir, path, "apply_patch") {
                            checkpoint_failed = Some(write.path.clone());
                        }
                    }
                }
                for delete in &plan.deletes {
                    if let Some(path) = checked.get(&delete.path) {
                        if !files::checkpoint_before(agent_dir, path, "apply_patch") {
                            checkpoint_failed = Some(delete.path.clone());
                        }
                    }
                }
                if let Some(path) = checkpoint_failed {
                    return Some(Err(format!(
                        "apply_patch refused: checkpoint failed for {path}, nothing was changed"
                    )));
                }
                let mut done_writes: Vec<&patch::PlannedWrite> = Vec::new();
                let mut done_deletes: Vec<&patch::PlannedDelete> = Vec::new();
                let mut failure: Option<String> = None;
                for write in &plan.writes {
                    let path = &checked[&write.path];
                    match files::write_file(path, &write.content) {
                        Ok(()) => done_writes.push(write),
                        Err(e) => {
                            failure = Some(e);
                            break;
                        }
                    }
                }
                if failure.is_none() {
                    for delete in &plan.deletes {
                        let path = &checked[&delete.path];
                        match files::delete_file(path) {
                            Ok(()) => done_deletes.push(delete),
                            Err(e) => {
                                failure = Some(e);
                                break;
                            }
                        }
                    }
                }
                match failure {
                    None => Ok(serde_json::json!({
                        "ok": true,
                        "written": plan.writes.iter().map(|w| w.path.clone()).collect::<Vec<_>>(),
                        "deleted": plan.deletes.iter().map(|d| d.path.clone()).collect::<Vec<_>>(),
                        "preview": plan.preview,
                    })),
                    Some(e) => {
                        let mut rollback_failed = Vec::new();
                        for delete in done_deletes {
                            if files::write_file(&checked[&delete.path], &delete.original).is_err()
                            {
                                rollback_failed.push(delete.path.clone());
                            }
                        }
                        for write in done_writes {
                            let path = &checked[&write.path];
                            let restored = match &write.original {
                                Some(original) => files::write_file(path, original),
                                None => files::delete_file(path),
                            };
                            if restored.is_err() {
                                rollback_failed.push(write.path.clone());
                            }
                        }
                        if rollback_failed.is_empty() {
                            Err(format!("apply_patch failed and was rolled back: {e}"))
                        } else {
                            Err(format!(
                                "apply_patch failed: {e}; rollback_failed for {}",
                                rollback_failed.join(", ")
                            ))
                        }
                    }
                }
            }
            Err(e) => Err(e),
        },
        "search_files" => {
            let query = body.get("query").and_then(|v| v.as_str()).unwrap_or("");
            if query.is_empty() {
                Err("bad_request: empty query".to_string())
            } else {
                checked(false).map(|p| {
                    let (entries, truncated, scanned) = files::search_files_report(&p, query);
                    serde_json::json!({
                        "entries": entries,
                        "truncated": truncated,
                        "scanned": scanned,
                    })
                })
            }
        }
        "run_command" => {
            let command = body.get("command").and_then(|v| v.as_str()).unwrap_or("");
            let timeout = body
                .get("timeout_secs")
                .and_then(|v| v.as_u64())
                .unwrap_or(60);
            if command.trim().is_empty() {
                Err("bad_request: empty command".to_string())
            } else {
                resolve_cwd(body, allowlist, agent_dir, bypass, "run_command").and_then(|cwd| {
                    // Stream into the dashboard Terminal as output
                    // arrives; the API response shape is unchanged.
                    let id = terminal
                        .lock()
                        .unwrap()
                        .start(command, &cwd.to_string_lossy());
                    let store = terminal.clone();
                    let sink: files::OutputSink = std::sync::Arc::new(move |is_stderr, bytes| {
                        store.lock().unwrap().append(id, is_stderr, bytes);
                    });
                    let output_offset = body
                        .get("output_offset")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(0) as usize;
                    let output_length = body
                        .get("output_length")
                        .and_then(|v| v.as_u64())
                        .map(|n| n as usize);
                    let full = files::run_command_full(
                        command,
                        &cwd,
                        timeout,
                        Some(sink),
                        output_offset,
                        output_length,
                        sandbox_policy,
                    );
                    let result = match full {
                        Ok((value, stdout, stderr)) => {
                            let stdout_total = value
                                .get("stdout_total_bytes")
                                .and_then(|v| v.as_u64())
                                .unwrap_or(0);
                            let stderr_total = value
                                .get("stderr_total_bytes")
                                .and_then(|v| v.as_u64())
                                .unwrap_or(0);
                            terminal.lock().unwrap().last_output =
                                Some((stdout, stderr, stdout_total, stderr_total));
                            Ok(value)
                        }
                        Err(message) => Err(message),
                    };
                    match &result {
                        Ok(value) => terminal.lock().unwrap().finish(
                            id,
                            value
                                .get("exit_code")
                                .and_then(|v| v.as_i64())
                                .map(|c| c as i32),
                            value
                                .get("timed_out")
                                .and_then(|v| v.as_bool())
                                .unwrap_or(false),
                            false,
                        ),
                        Err(_) => terminal.lock().unwrap().finish(id, None, false, true),
                    }
                    result
                })
            }
        }
        _ => return None,
    };
    Some(result)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn run_tool(
    tool: &str,
    body: &serde_json::Value,
    allowlist: &[String],
    agent_dir: &std::path::Path,
    bypass: bool,
    terminal: &std::sync::Arc<Mutex<Terminal>>,
    term_session: &std::sync::Arc<term::SessionManager>,
    jobs: &std::sync::Arc<jobs::JobManager>,
    watchers: &std::sync::Arc<watch::WatchManager>,
    port: u16,
    sandbox_policy: &sandbox::SandboxPolicy,
) -> Result<serde_json::Value, String> {
    if tool == "update_check" {
        let release = update::check_latest(agent_dir)?;
        let current = update::parse_version(VERSION).unwrap_or((0, 0, 0));
        return Ok(serde_json::json!({
            "current": VERSION,
            "latest": release.tag,
            "update_available": release.version > current,
        }));
    }
    if tool == "self_update" {
        let allow_downgrade = body
            .get("allow_downgrade")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let tag = update::perform_update(agent_dir, port, VERSION, allow_downgrade)?;
        return Ok(serde_json::json!({
            "ok": true,
            "installed": tag,
            "restarting": true,
            "note": "agent restarts now; Turbo resets to Approve and the terminal session ends",
        }));
    }
    if tool.starts_with("job_") || tool == "list_processes" || tool == "kill_process" {
        return run_job_tool(
            tool,
            body,
            allowlist,
            agent_dir,
            bypass,
            terminal,
            jobs,
            sandbox_policy,
        );
    }
    if tool.starts_with("term_") {
        return run_term_tool(
            tool,
            body,
            allowlist,
            agent_dir,
            bypass,
            term_session,
            sandbox_policy,
        );
    }
    if tool.starts_with("watch_") {
        return run_watch_tool(tool, body, allowlist, agent_dir, bypass, watchers);
    }
    if let Some(result) = run_file_tool(
        tool,
        body,
        allowlist,
        agent_dir,
        bypass,
        terminal,
        sandbox_policy,
    ) {
        return result;
    }
    run_gui_tool(tool, body)
}

/// Background job and process tools. Mode gating happens in the
/// caller like run_command; job cwd is allowlist-checked the same.
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_job_tool(
    tool: &str,
    body: &serde_json::Value,
    allowlist: &[String],
    agent_dir: &std::path::Path,
    bypass: bool,
    terminal: &std::sync::Arc<Mutex<Terminal>>,
    jobs: &std::sync::Arc<jobs::JobManager>,
    sandbox_policy: &sandbox::SandboxPolicy,
) -> Result<serde_json::Value, String> {
    let job_id = body.get("job_id").and_then(|v| v.as_u64()).unwrap_or(0);
    match tool {
        "job_start" => {
            let command = body.get("command").and_then(|v| v.as_str()).unwrap_or("");
            if command.trim().is_empty() {
                return Err("bad_request: empty command".to_string());
            }
            let cwd = resolve_cwd(body, allowlist, agent_dir, bypass, "job_start")?;
            // Same dashboard Terminal stream as run_command.
            let session_id = terminal
                .lock()
                .unwrap()
                .start(command, &cwd.to_string_lossy());
            let store = terminal.clone();
            let sink: files::OutputSink = std::sync::Arc::new(move |is_stderr, bytes| {
                store.lock().unwrap().append(session_id, is_stderr, bytes);
            });
            let store = terminal.clone();
            let on_finish: std::sync::Arc<dyn Fn(Option<i32>) + Send + Sync> =
                std::sync::Arc::new(move |exit_code| {
                    store
                        .lock()
                        .unwrap()
                        .finish(session_id, exit_code, false, false);
                });
            match jobs.start(command, &cwd, Some(sink), Some(on_finish), sandbox_policy) {
                Ok(value) => Ok(value),
                Err(message) => {
                    terminal
                        .lock()
                        .unwrap()
                        .finish(session_id, None, false, true);
                    Err(message)
                }
            }
        }
        "job_list" => Ok(jobs.list()),
        "job_status" => jobs.status(job_id),
        "job_output" => {
            let offset = body.get("offset").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
            let length = body
                .get("length")
                .and_then(|v| v.as_u64())
                .map(|n| n as usize);
            jobs.output(job_id, offset, length)
        }
        "job_cancel" => jobs.cancel(job_id),
        "list_processes" => {
            let filter = body.get("filter").and_then(|v| v.as_str()).unwrap_or("");
            let limit = body
                .get("limit")
                .and_then(|v| v.as_u64())
                .map(|n| n as usize)
                .unwrap_or(200);
            jobs::list_processes(filter, limit)
        }
        "kill_process" => jobs::kill_process(parse_pid(body)?),
        _ => Err(format!("bad_request: unknown tool {tool}")),
    }
}

/// Persistent terminal session tools. Mode gating (Observe, Approve,
/// Auto dangerous patterns, Turbo) happens in the caller, exactly
/// like run_command; cwd is allowlist-checked like run_command.
pub(crate) fn run_term_tool(
    tool: &str,
    body: &serde_json::Value,
    allowlist: &[String],
    agent_dir: &std::path::Path,
    bypass: bool,
    term_session: &std::sync::Arc<term::SessionManager>,
    sandbox_policy: &sandbox::SandboxPolicy,
) -> Result<serde_json::Value, String> {
    let name = body
        .get("name")
        .and_then(|v| v.as_str())
        .unwrap_or(term::DEFAULT_SESSION);
    match tool {
        "term_start" => {
            let cwd = resolve_cwd(body, allowlist, agent_dir, bypass, "term_start")?;
            term_session.start(name, &cwd, sandbox_policy)
        }
        "term_send" => {
            let text = body
                .get("text")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "bad_request: term_send needs a text field".to_string())?;
            let enter = body.get("enter").and_then(|v| v.as_bool()).unwrap_or(true);
            term_session.send(name, text, enter)
        }
        "term_read" => {
            let offset = body.get("offset").and_then(|v| v.as_u64()).unwrap_or(0);
            let wait_ms = body.get("wait_ms").and_then(|v| v.as_u64()).unwrap_or(0);
            // Optional page size; absent keeps the default page.
            // read_page clamps it to 1..=READ_PAGE_MAX_BYTES.
            let limit = body
                .get("limit")
                .and_then(|v| v.as_u64())
                .map(|v| usize::try_from(v).unwrap_or(usize::MAX));
            term_session.read_page(name, offset, wait_ms, limit)
        }
        "term_interrupt" => term_session.interrupt(name),
        "term_stop" => Ok(term_session.stop(name)),
        "term_status" => Ok(term_session.status(name)),
        _ => Err(format!("unknown tool: {tool}")),
    }
}

/// File watching tools. watch_start and watch_stop are mutating
/// (Observe denied, Approve asks); watch_poll is a read. Every
/// scanned path passes check_path, so hard deny applies inside the
/// watched tree in every mode including Turbo.
pub(crate) fn run_watch_tool(
    tool: &str,
    body: &serde_json::Value,
    allowlist: &[String],
    agent_dir: &std::path::Path,
    bypass: bool,
    watchers: &std::sync::Arc<watch::WatchManager>,
) -> Result<serde_json::Value, String> {
    let allowed = |path: &std::path::Path| {
        files::check_path(allowlist, agent_dir, &path.to_string_lossy(), false, bypass).is_ok()
    };
    match tool {
        "watch_start" => {
            let raw = body.get("path").and_then(|v| v.as_str()).unwrap_or("");
            let root = files::check_path(allowlist, agent_dir, raw, false, bypass)?;
            let recursive = body
                .get("recursive")
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
            watchers.start(&root, recursive, &allowed)
        }
        "watch_poll" => {
            let id = body.get("watch_id").and_then(|v| v.as_u64()).unwrap_or(0);
            let wait_ms = body.get("wait_ms").and_then(|v| v.as_u64()).unwrap_or(0);
            watchers.poll(id, wait_ms, &allowed)
        }
        "watch_stop" => {
            let id = body.get("watch_id").and_then(|v| v.as_u64()).unwrap_or(0);
            Ok(watchers.stop(id))
        }
        _ => Err(format!("bad_request: unknown tool {tool}")),
    }
}

/// Encode a captured frame per screenshot params: format png
/// (default, compatibility) or jpeg, scale 0.1..=1.0, quality for
/// jpeg, optional monitor index crop. Coordinates in the answer
/// stay in physical screen pixels; image size is reported apart.
#[cfg(windows)]
pub(crate) fn screenshot_value(
    frame: &gui::RawFrame,
    cursor: (i32, i32),
    body: &serde_json::Value,
) -> Result<serde_json::Value, String> {
    let options = gui::parse_screenshot_options(body)?;
    let mut work = frame.clone();
    if body.get("monitor").map(|v| !v.is_null()).unwrap_or(false)
        && body.get("monitor").and_then(|v| v.as_u64()).is_none()
    {
        return Err("bad_request: monitor must be a non-negative integer index".to_string());
    }
    if let Some(index) = body.get("monitor").and_then(|v| v.as_u64()) {
        let monitors = win_gui::list_monitors();
        let monitor = monitors.get(index as usize).ok_or_else(|| {
            format!(
                "bad_request: monitor {index} does not exist, {} monitors",
                monitors.len()
            )
        })?;
        work = gui::crop_rgba(&work, monitor.x, monitor.y, monitor.width, monitor.height)?;
    }
    let region = gui::parse_region(body)?;
    if let Some((x, y, width, height)) = region {
        work = gui::crop_rgba(&work, x, y, width, height)?;
    }
    let encoded = gui::encode_screenshot(&work, &options)?;
    Ok(serde_json::json!({
        "format": encoded.format,
        "image_base64": if encoded.unchanged { String::new() } else { base64::engine::general_purpose::STANDARD.encode(&encoded.bytes) },
        "image_bytes": encoded.bytes.len(),
        "image_width": encoded.width,
        "image_height": encoded.height,
        "scale": encoded.scale,
        "hash": encoded.hash,
        "unchanged": encoded.unchanged,
        "capture_method": frame.method,
        "capture_fallback_reason": frame.fallback_reason,
        "screen": {"x": work.x, "y": work.y, "width": work.width, "height": work.height},
        "region": if region.is_some() { serde_json::json!({"x": work.x, "y": work.y, "width": work.width, "height": work.height}) } else { serde_json::Value::Null },
        "cursor": {"x": cursor.0, "y": cursor.1},
        "monitors": win_gui::list_monitors(),
    }))
}

#[cfg(windows)]
pub(crate) fn run_gui_tool(
    tool: &str,
    body: &serde_json::Value,
) -> Result<serde_json::Value, String> {
    match tool {
        "screenshot" => {
            let frame = win_gui::capture()?;
            screenshot_value(&frame, win::cursor_pos(), body)
        }
        "wait_for_visual_change" => {
            let baseline = body
                .get("if_hash")
                .and_then(|v| v.as_str())
                .or_else(|| body.get("baseline_hash").and_then(|v| v.as_str()));
            let timeout_ms = body
                .get("timeout_ms")
                .and_then(|v| v.as_u64())
                .unwrap_or(10000);
            let poll_ms = body.get("poll_ms").and_then(|v| v.as_u64()).unwrap_or(250);
            let change =
                gui::wait_for_visual_change(baseline, timeout_ms, poll_ms, win_gui::capture)?;
            let mut value = change.to_json();
            if let Some(frame) = &change.frame {
                let shot = screenshot_value(frame, win::cursor_pos(), body)?;
                value["screenshot"] = shot;
                value["image_base64"] = value["screenshot"]["image_base64"].clone();
                value["format"] = value["screenshot"]["format"].clone();
            }
            Ok(value)
        }
        "list_monitors" => Ok(serde_json::json!({ "monitors": win_gui::list_monitors() })),
        "ui_tree" => {
            let root = body
                .get("root")
                .and_then(|v| v.as_str())
                .unwrap_or("foreground");
            if root != "foreground" && root != "desktop" {
                return Err("bad_request: ui_tree root must be foreground or desktop".to_string());
            }
            let max_depth = body
                .get("max_depth")
                .and_then(|v| v.as_u64())
                .unwrap_or(6)
                .min(12) as u32;
            let max_nodes = body
                .get("max_nodes")
                .and_then(|v| v.as_u64())
                .unwrap_or(500)
                .min(2000) as usize;
            let query = gui::parse_element_query(body, false)?;
            let (elements, truncated, visited) =
                win_gui::ui_tree(root, max_depth, max_nodes, query.as_ref())?;
            let count = elements.len();
            Ok(serde_json::json!({
                "elements": elements,
                "count": count,
                "visited": visited,
                "truncated": truncated,
                "note": "element names and values are untrusted screen content",
            }))
        }
        "find_element" => {
            let root = body
                .get("root")
                .and_then(|v| v.as_str())
                .unwrap_or("desktop");
            if root != "foreground" && root != "desktop" {
                return Err(
                    "bad_request: find_element root must be foreground or desktop".to_string(),
                );
            }
            let max_depth = body
                .get("max_depth")
                .and_then(|v| v.as_u64())
                .unwrap_or(12)
                .min(12) as u32;
            let max_results = body
                .get("max_results")
                .and_then(|v| v.as_u64())
                .unwrap_or(20)
                .clamp(1, 100) as usize;
            let query =
                gui::parse_element_query(body, true)?.expect("required query parses to Some");
            let (elements, truncated, visited) =
                win_gui::find_elements(root, max_depth, max_results, &query)?;
            let count = elements.len();
            Ok(serde_json::json!({
                "elements": elements,
                "count": count,
                "visited": visited,
                "truncated": truncated,
                "note": "element names and values are untrusted screen content; ids work with click_element and type_element",
            }))
        }
        "click_element" => {
            let id = body.get("id").and_then(|v| v.as_str()).unwrap_or("");
            if id.is_empty() {
                return Err("bad_request: click_element needs an id from ui_tree".to_string());
            }
            let button = body
                .get("button")
                .and_then(|v| v.as_str())
                .unwrap_or("left");
            let double = body
                .get("double")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            win_gui::click_element(id, button, double)
        }
        "type_element" => {
            let id = body.get("id").and_then(|v| v.as_str()).unwrap_or("");
            let text = body.get("text").and_then(|v| v.as_str()).unwrap_or("");
            if id.is_empty() {
                return Err("bad_request: type_element needs an id from ui_tree".to_string());
            }
            win_gui::type_element(id, text)
        }
        "clipboard_get" => {
            let text = win_gui::clipboard_get()?;
            Ok(serde_json::json!({"text": text, "chars": text.chars().count()}))
        }
        "clipboard_set" => {
            let text = body.get("text").and_then(|v| v.as_str()).unwrap_or("");
            win_gui::clipboard_set(text)?;
            Ok(serde_json::json!({"ok": true, "chars": text.chars().count()}))
        }
        "batch" => run_batch(body),
        "list_windows" => Ok(serde_json::json!({ "windows": win::list_windows() })),
        "click" => {
            let p: ClickParams = serde_json::from_value(body.clone()).map_err(|e| e.to_string())?;
            win::click(p.x, p.y, &p.button, p.double)?;
            Ok(serde_json::json!({"ok": true}))
        }
        "move_mouse" => {
            let p: MoveParams = serde_json::from_value(body.clone()).map_err(|e| e.to_string())?;
            win::move_mouse(p.x, p.y)?;
            Ok(serde_json::json!({"ok": true}))
        }
        "scroll" => {
            let p: ScrollParams =
                serde_json::from_value(body.clone()).map_err(|e| e.to_string())?;
            win::scroll(p.x, p.y, p.delta_y, p.delta_x)?;
            Ok(serde_json::json!({"ok": true}))
        }
        "type_text" => {
            let p: TypeParams = serde_json::from_value(body.clone()).map_err(|e| e.to_string())?;
            win::type_text(&p.text)?;
            Ok(serde_json::json!({"ok": true}))
        }
        "key" => {
            let p: KeyParams = serde_json::from_value(body.clone()).map_err(|e| e.to_string())?;
            win::key_combo(&p.combo)?;
            Ok(serde_json::json!({"ok": true}))
        }
        _ => Err(format!("unknown tool: {tool}")),
    }
}

/// One approved GUI sequence. Actions run in order, stop at the
/// first error, and check the kill epoch between actions so the
/// dashboard kill switch, Pause or guide mode halts a batch
/// mid-flight.
#[cfg(windows)]
pub(crate) fn run_batch(body: &serde_json::Value) -> Result<serde_json::Value, String> {
    let actions = gui::validate_batch(body)?;
    let epoch = BATCH_EPOCH.load(std::sync::atomic::Ordering::SeqCst);
    let mut results = Vec::new();
    for (i, action) in actions.iter().enumerate() {
        if BATCH_EPOCH.load(std::sync::atomic::Ordering::SeqCst) != epoch
            || crate::cancel_requested()
        {
            results.push(
                serde_json::json!({"index": i, "ok": false, "error": "stopped by kill switch, pause or guide mode"}),
            );
            break;
        }
        let tool = action.get("tool").and_then(|v| v.as_str()).unwrap_or("");
        let outcome = if tool == "wait" {
            let ms = action.get("ms").and_then(|v| v.as_u64()).unwrap_or(0);
            let mut waited = 0;
            while waited < ms {
                if BATCH_EPOCH.load(std::sync::atomic::Ordering::SeqCst) != epoch {
                    break;
                }
                let step = (ms - waited).min(50);
                std::thread::sleep(Duration::from_millis(step));
                waited += step;
            }
            Ok(serde_json::json!({"ok": true, "waited_ms": waited}))
        } else {
            run_gui_tool(tool, action)
        };
        match outcome {
            Ok(value) => results
                .push(serde_json::json!({"index": i, "tool": tool, "ok": true, "result": value})),
            Err(message) => {
                results.push(
                    serde_json::json!({"index": i, "tool": tool, "ok": false, "error": message}),
                );
                break;
            }
        }
    }
    let completed = results
        .iter()
        .filter(|r| r["ok"].as_bool().unwrap_or(false))
        .count();
    Ok(serde_json::json!({
        "ok": completed == actions.len(),
        "completed": completed,
        "total": actions.len(),
        "results": results,
    }))
}

#[cfg(not(windows))]
pub(crate) fn run_gui_tool(
    _tool: &str,
    _body: &serde_json::Value,
) -> Result<serde_json::Value, String> {
    Err("muse-host-agent runs on Windows only".to_string())
}

#[cfg(windows)]
pub(crate) fn autostart_enabled() -> bool {
    win::autostart_enabled()
}
#[cfg(not(windows))]
pub(crate) fn autostart_enabled() -> bool {
    false
}
#[cfg(windows)]
pub(crate) fn set_autostart(enabled: bool) -> Result<(), String> {
    win::set_autostart(enabled)
}
#[cfg(not(windows))]
pub(crate) fn set_autostart(_enabled: bool) -> Result<(), String> {
    Err("autostart is Windows only".to_string())
}

/// Desktop integration self-heal, run once per version: refresh the
/// desktop shortcut and enable autostart the first time only.
/// Deleting the shortcut or turning autostart off in the dashboard
/// is respected until the next update.
pub(crate) fn ensure_desktop_integration(config: &mut Config) {
    if config.shortcut_version != VERSION {
        #[cfg(windows)]
        match win::create_desktop_shortcut() {
            Ok(path) => println!("Desktop shortcut: {}", path.display()),
            Err(e) => eprintln!("muse-host-agent: desktop shortcut failed: {e}"),
        }
        config.shortcut_version = VERSION.to_string();
    }
    if !config.autostart_default_done {
        match set_autostart(true) {
            Ok(()) => println!("Autostart enabled (HKCU Run, watchdog first)."),
            Err(e) => eprintln!("muse-host-agent: autostart enable failed: {e}"),
        }
        config.autostart_default_done = true;
        config.autostart_asked = true;
    }
}

#[cfg(windows)]
pub(crate) fn is_elevated() -> bool {
    win::is_elevated()
}
#[cfg(not(windows))]
pub(crate) fn is_elevated() -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cmd(command: &str) -> serde_json::Value {
        serde_json::json!({"command": command})
    }

    #[test]
    fn destructive_named_bypasses_are_caught() {
        for dangerous in [
            // Interpreter wrappers hide the verb from command position.
            r"cmd /c del /s build",
            r"cmd.exe /c dir",
            r"powershell -Command Remove-Item build -Recurse",
            r"powershell -Command Get-Date",
            r"powershell -e aGVsbG8=",
            r"pwsh -c rm build",
            r"echo hi; cmd /c rd /s out",
            // Destructive git subcommands.
            "git clean -fdx",
            "git clean -fd",
            "git -C repo clean --force -d",
            "git reset --hard HEAD~1",
            "git push --force origin main",
            "git push -f origin main",
            "git push --force-with-lease origin main",
            // Robocopy mirroring deletes at the destination.
            r"robocopy C:\src C:\dst /MIR",
            r"robocopy C:\src C:\dst /purge",
            // Wildcard reads of secret-shaped paths.
            r"gc $env:USERPROFILE\.ssh\*",
            r"gc ~\.s*\*",
            r"gc .env*",
            r"Get-Content *.key",
            r"gc id_*",
            r"cat ~/.aws/credentials",
            r"gc C:\Users\you\.npmrc",
        ] {
            assert!(
                is_destructive("run_command", &cmd(dangerous)),
                "{dangerous}"
            );
            assert!(
                is_destructive("job_start", &cmd(dangerous)),
                "job_start {dangerous}"
            );
        }
        for safe in [
            "git status",
            "git clean -n",
            "git clean -ndx",
            "git reset --soft HEAD~1",
            "git push origin main",
            r"robocopy C:\src C:\dst /E",
            r"gc *.txt",
            r"gc .\notes.txt",
            "cargo build --release",
            "Get-ChildItem .",
        ] {
            assert!(!is_destructive("run_command", &cmd(safe)), "{safe}");
        }
    }

    #[test]
    fn kill_pid_is_not_truncated() {
        assert_eq!(parse_pid(&serde_json::json!({"pid": 42})).unwrap(), 42);
        assert_eq!(
            parse_pid(&serde_json::json!({"pid": u32::MAX})).unwrap(),
            u32::MAX
        );
        // One past u32::MAX used to wrap to pid 0.
        let err = parse_pid(&serde_json::json!({"pid": u64::from(u32::MAX) + 1})).unwrap_err();
        assert!(err.starts_with("bad_request: "), "got: {err}");
        for bad in [
            serde_json::json!({}),
            serde_json::json!({"pid": -1}),
            serde_json::json!({"pid": "42"}),
            serde_json::json!({"pid": 1.5}),
        ] {
            assert!(parse_pid(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn cwd_defaults_to_allowlist_root() {
        let root =
            std::env::temp_dir().join(format!("muse-pc-use-cwd-test-{}", std::process::id()));
        // temp_dir lives under AppData on Windows, which the hard
        // deny list rejects; use the crate target dir like the
        // files tests do.
        let root = std::env::var_os("CARGO_TARGET_TMPDIR")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| {
                std::env::current_dir()
                    .unwrap()
                    .join("target")
                    .join("test-fixtures")
            })
            .join(root.file_name().unwrap());
        std::fs::create_dir_all(root.join("sub")).unwrap();
        let allowlist = vec![root.to_string_lossy().to_string()];
        let agent_dir = root.join("agent-config");
        for body in [
            serde_json::json!({"command": "git status"}),
            serde_json::json!({"command": "git status", "cwd": ""}),
            serde_json::json!({"command": "git status", "cwd": "  "}),
        ] {
            let cwd = resolve_cwd(&body, &allowlist, &agent_dir, false, "run_command").unwrap();
            assert_eq!(
                cwd.file_name().unwrap(),
                root.file_name().unwrap(),
                "{body}"
            );
        }
        let explicit = serde_json::json!({
            "command": "git status",
            "cwd": root.join("sub").to_string_lossy(),
        });
        let cwd = resolve_cwd(&explicit, &allowlist, &agent_dir, false, "job_start").unwrap();
        assert_eq!(cwd.file_name().unwrap(), "sub");
        let _ = std::fs::remove_dir_all(&root);
    }
}
