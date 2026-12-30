use crate::*;
use serde::{Deserialize, Serialize};

/// Where a request entered the agent. This is decided by the
/// dispatch path in code, never by request headers: the relay
/// client passes Relay explicitly, so a relayed request with a
/// spoofed local Host or Origin header still cannot reach the
/// dashboard. The loopback listener serves both the local
/// dashboard and proxied remote API traffic (Tailscale Serve,
/// Cloudflare Tunnel), so listener requests are classified by
/// classify_listener_request, which can only demote a request
/// to RemoteApi, never promote relay traffic to local.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum TransportOrigin {
    /// Direct request to the loopback listener with a local Host
    /// and no proxy forwarding headers. Only this origin may
    /// reach the dashboard routes.
    LocalDashboard,
    /// Proxied remote API traffic on the loopback listener.
    RemoteApi,
    /// Request dispatched by the self-host relay client.
    Relay,
}

impl TransportOrigin {
    pub(crate) fn may_reach_dashboard(self) -> bool {
        self == TransportOrigin::LocalDashboard
    }

    /// Non-local origins may reach the API surface only.
    pub(crate) fn may_reach_path(self, path: &str) -> bool {
        self.may_reach_dashboard() || path.starts_with("/v1/") || path == "/mcp"
    }
}

/// Headers a proxy adds when forwarding. Their presence on the
/// loopback listener means the request came through Tailscale
/// Serve, cloudflared or another proxy, so it is remote API
/// traffic even if the forwarded Host looks local.
const PROXY_HEADERS: &[&str] = &[
    "cf-connecting-ip",
    "cf-ray",
    "cf-visitor",
    "forwarded",
    "via",
    "x-forwarded-for",
    "x-forwarded-host",
    "x-forwarded-proto",
    "x-real-ip",
];

/// Classify a request that arrived on the loopback listener.
/// Fail closed for the dashboard: a missing or non-local Host,
/// or any proxy forwarding header, demotes to RemoteApi. The
/// API routes stay reachable either way and still need the
/// pairing key, so demotion never breaks a remote client.
pub(crate) fn classify_listener_request(request: &HttpRequest, port: u16) -> TransportOrigin {
    if PROXY_HEADERS
        .iter()
        .any(|name| header_value(request, name).is_some())
    {
        return TransportOrigin::RemoteApi;
    }
    // Exact host and port only. A bare "localhost" or a
    // different port is some other local service (or a DNS
    // rebinding attempt against it), never this dashboard.
    let local_hosts = [format!("127.0.0.1:{port}"), format!("localhost:{port}")];
    match header_value(request, "host") {
        Some(host) if local_hosts.iter().any(|h| h == &host.trim().to_lowercase()) => {
            TransportOrigin::LocalDashboard
        }
        _ => TransportOrigin::RemoteApi,
    }
}

/// Headers allowed to cross the relay into the agent. Everything
/// else is stripped, in particular Host, Origin, Cookie and all
/// forwarding headers, which a relay client could otherwise
/// spoof to look like the local dashboard. Applied by the relay
/// when queueing and again by the agent relay client before
/// dispatch, so a compromised or buggy relay cannot widen it.
const FORWARDED_HEADER_ALLOWLIST: &[&str] = &[
    "accept",
    "authorization",
    "content-type",
    "mcp-method",
    "mcp-protocol-version",
];

pub(crate) fn sanitize_forwarded_headers(headers: &[(String, String)]) -> Vec<(String, String)> {
    headers
        .iter()
        .filter(|(name, _)| {
            FORWARDED_HEADER_ALLOWLIST
                .iter()
                .any(|allowed| name.eq_ignore_ascii_case(allowed))
        })
        .cloned()
        .collect()
}

/// Session approvals expire 30 minutes after the user grants
/// them and are bound to one working directory (shell and file
/// tools) or one element (click_element). They live in memory
/// only and die with the agent, the kill switch and Observe.
pub(crate) const SESSION_APPROVAL_TTL_SECS: u64 = 30 * 60;

/// Everything the local approval card needs to show the full,
/// untruncated call. PendingApproval (main.rs) currently carries
/// only summary, preview and pattern, so execute_tool puts
/// full_text into preview (dashboard-only, never logged) and
/// pattern_display into pattern. Integration note for whoever
/// owns main.rs and dashboard.rs: add a card: ApprovalCardData
/// field to PendingApproval and render full_text in a pre block,
/// pattern_display next to the session button, and hide or
/// disable the session button when session_eligible is false.
/// Until then the existing preview and pattern rendering already
/// shows the full text and the session scope.
// Fields beyond full_text and pattern_display are read by the
// dashboard integration described above, not yet by this file.
#[allow(dead_code)]
#[derive(Clone, Debug)]
pub(crate) struct ApprovalCardData {
    pub(crate) tool: String,
    pub(crate) summary: String,
    pub(crate) full_text: String,
    pub(crate) cwd: String,
    pub(crate) pattern_display: String,
    pub(crate) session_eligible: bool,
    pub(crate) session_pattern: Option<String>,
    pub(crate) destructive: bool,
}

/// The approval gate decision for one call, pure for tests.
#[derive(Clone, PartialEq, Debug)]
pub(crate) enum ApprovalGate {
    Allowed,
    /// Covered by an approved plan; execute_tool consumes it.
    AllowedByPlan(plan::PlanMatch),
    NeedsCard,
    /// A deny rule matched. Hard block: no card is offered and
    /// neither an allow rule, a session approval, Auto nor Turbo
    /// can override it. The user edits the rule in the dashboard
    /// if the block is wrong.
    HardDeny,
}

/// GUI input that needs a card in Auto mode. Integration note:
/// is_destructive in tools.rs classifies shell and file calls
/// only, so GUI input used to run unapproved in Auto, including
/// typing into a terminal or pasting the clipboard. This hook
/// is the enforcement point because execute_tool is the single
/// path for REST, MCP and relay; if tools.rs later grows its
/// own GUI classification, replace this body and keep the gate
/// order in approval_gate (allow rules and session approvals
/// may cover GUI input, never a destructive call). Mouse move
/// and scroll stay free in Auto: they cannot enter text or
/// activate anything by themselves.
pub(crate) fn gui_auto_needs_approval(tool: &str, body: &serde_json::Value) -> bool {
    match tool {
        // term_start opens a shell: in Auto it asks like the
        // input that will follow it, unless an allow rule covers
        // term_start itself. batch_edit stays free in Auto like
        // edit_file (same allowlist and checkpoints, SECURITY.md);
        // undo asks as destructive.
        "click" | "type_text" | "key" | "click_element" | "type_element" | "clipboard_set"
        | "term_start" => true,
        "batch" => body
            .get("actions")
            .and_then(|v| v.as_array())
            .map(|actions| {
                actions.iter().any(|action| {
                    let inner = action.get("tool").and_then(|v| v.as_str()).unwrap_or("");
                    gui_auto_needs_approval(inner, action)
                })
            })
            .unwrap_or(true),
        _ => false,
    }
}

/// Working directory a call is bound to for session approvals
/// and the card: the explicit cwd for shell tools, the parent
/// folder for file tools, empty for GUI tools.
pub(crate) fn call_cwd(tool: &str, body: &serde_json::Value) -> String {
    match tool {
        "run_command" | "job_start" | "term_start" => body
            .get("cwd")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string(),
        "write_file" | "edit_file" | "create_dir" | "delete_file" => {
            let path = body.get("path").and_then(|v| v.as_str()).unwrap_or("");
            match path.rfind(['\\', '/']) {
                Some(idx) if idx > 0 => path[..idx].to_string(),
                _ => String::new(),
            }
        }
        _ => String::new(),
    }
}

/// Windows paths compare case-insensitively and either slash
/// works, so normalize before binding a session approval.
fn normalize_cwd(cwd: &str) -> String {
    let mut normalized = cwd.trim().replace('/', "\\").to_lowercase();
    while normalized.len() > 3 && normalized.ends_with('\\') {
        normalized.pop();
    }
    normalized
}

/// Interpreters and shell wrappers never get a session approval:
/// approving "python *" or "powershell *" once would approve
/// arbitrary code for the whole session window.
const SESSION_INTERPRETERS: &[&str] = &[
    "bash",
    "bun",
    "bunx",
    "cmd",
    "command",
    "cscript",
    "deno",
    "env",
    "fish",
    "iex",
    "invoke-expression",
    "lua",
    "mshta",
    "node",
    "npx",
    "osascript",
    "perl",
    "php",
    "powershell",
    "pwsh",
    "py",
    "python",
    "python3",
    "regsvr32",
    "ruby",
    "runas",
    "rundll32",
    "sh",
    "start",
    "sudo",
    "wscript",
    "wsl",
    "xargs",
    "zsh",
];

/// Flags that turn an otherwise session-approvable command into
/// a destructive one. Checked when the pattern is created and
/// again on every session-covered call, so approving
/// "git push *" can never cover "git push --force".
fn session_dangerous_token(first: &str, second: &str, token: &str) -> bool {
    let token = token.to_lowercase();
    if token == "--force"
        || token.starts_with("--force-with-lease")
        || token == "--hard"
        || token == "--mirror"
        || token == "--delete"
        || token == "--prune"
        || token == "--no-preserve-root"
        || token == "--discard-changes"
    {
        return true;
    }
    if first != "git" {
        return false;
    }
    // Combined short flags count: git clean -fd, git push -fv and
    // git checkout -f are the same force as a bare -f.
    let short_flags = token
        .strip_prefix('-')
        .filter(|rest| !rest.starts_with('-') && !rest.is_empty());
    if let Some(flags) = short_flags {
        if flags.contains('f')
            && matches!(second, "push" | "clean" | "checkout" | "switch" | "branch")
        {
            return true;
        }
        if second == "clean" && flags.chars().any(|c| matches!(c, 'd' | 'x' | 'X')) {
            return true;
        }
        if second == "branch" && flags.contains('D') {
            return true;
        }
    }
    if second == "branch" && token == "-d" {
        return true;
    }
    if second == "commit" && token == "--amend" {
        return true;
    }
    if second == "stash" && matches!(token.as_str(), "drop" | "clear" | "pop") {
        return true;
    }
    if token == "--" && matches!(second, "checkout" | "restore" | "reset" | "clean") {
        return true;
    }
    // git checkout . / git restore . discard worktree changes
    // without any flag; a pathspec glob does the same wider.
    if matches!(second, "checkout" | "restore")
        && (token == "." || token.starts_with("./") || token.starts_with(".\\") || token == "*")
    {
        return true;
    }
    // Force and delete refspecs: git push origin +main:main
    // rewrites the remote branch, git push origin :main deletes it.
    if second == "push" && (token.starts_with('+') || token.starts_with(':')) {
        return true;
    }
    false
}

/// Session pattern for a shell command, or None when the call
/// must not be session-approved. The pattern keeps at least two
/// tokens ("git status *", never "git *"), the second token may
/// not be a flag (no "git -c ..." config injection), shell
/// chaining and redirection disqualify the call, and
/// interpreters are excluded outright.
fn session_shell_pattern(subject: &str) -> Option<String> {
    if subject
        .chars()
        .any(|c| matches!(c, ';' | '&' | '|' | '>' | '<' | '`' | '\n' | '\r'))
        || subject.contains("$(")
        || subject.contains("${")
    {
        return None;
    }
    let tokens: Vec<&str> = subject.split_whitespace().collect();
    if tokens.len() < 2 {
        return None;
    }
    let first_raw = tokens[0].trim_matches(|c| matches!(c, '"' | '\''));
    let first = first_raw
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(first_raw)
        .to_lowercase();
    let first = first
        .strip_suffix(".exe")
        .or_else(|| first.strip_suffix(".bat"))
        .or_else(|| first.strip_suffix(".cmd"))
        .or_else(|| first.strip_suffix(".ps1"))
        .unwrap_or(&first)
        .to_string();
    if first.is_empty()
        || first.starts_with('-')
        || first.contains('=')
        || first.starts_with("python")
        || SESSION_INTERPRETERS.contains(&first.as_str())
    {
        return None;
    }
    let second = tokens[1].trim_matches(|c| matches!(c, '"' | '\''));
    if second.is_empty() || second.starts_with('-') {
        return None;
    }
    // Subcommands whose plain form already discards work or
    // rewrites state never get a session pattern, whatever flags
    // the first approved call carried: git clean, git restore,
    // git reset. git checkout stays session-eligible for branch
    // switches, with pathspec and force forms rejected by
    // session_dangerous_token on every covered call.
    if first == "git"
        && matches!(
            second.to_lowercase().as_str(),
            "clean" | "restore" | "reset"
        )
    {
        return None;
    }
    if tokens[..2].iter().any(|t| t.contains(['*', '?', '[', ']'])) {
        return None;
    }
    if tokens[2..]
        .iter()
        .any(|t| session_dangerous_token(&first, second, t))
    {
        return None;
    }
    if tokens.len() == 2 {
        Some(subject.trim().to_string())
    } else {
        Some(format!("{} {} *", tokens[0], tokens[1]))
    }
}

/// What a session approval for this call would cover, or None
/// when session approval is not offered: term_send and the
/// other terminal tools, batch, text entry, key combos,
/// clipboard writes, process kills, self update and every
/// destructive call always ask per call.
#[derive(Clone, Debug)]
pub(crate) struct SessionGrantTemplate {
    pub(crate) pattern: String,
    pub(crate) cwd: String,
}

pub(crate) fn session_grant_template(
    tool: &str,
    body: &serde_json::Value,
) -> Option<SessionGrantTemplate> {
    if is_destructive(tool, body) {
        return None;
    }
    let subject = approval_subject(tool, body);
    let cwd = call_cwd(tool, body);
    let pattern = match tool {
        "run_command" | "job_start" => session_shell_pattern(&subject)?,
        "write_file" | "edit_file" => {
            if cwd.is_empty() {
                return None;
            }
            format!("{cwd}\\*")
        }
        "create_dir" => {
            if subject.trim().is_empty() {
                return None;
            }
            subject.trim().to_string()
        }
        "click" | "move_mouse" | "scroll" => gui_session_subject(tool, body),
        "click_element" => {
            let id = body.get("id").and_then(|v| v.as_str()).unwrap_or("").trim();
            if id.is_empty() {
                return None;
            }
            id.to_string()
        }
        _ => return None,
    };
    Some(SessionGrantTemplate { pattern, cwd })
}

/// Coordinate-bound session subject for raw GUI input: approving
/// one click never approves a click anywhere else, with another
/// button, or a double click. Scroll binds its deltas too.
fn gui_session_subject(tool: &str, body: &serde_json::Value) -> String {
    let x = body.get("x").and_then(|v| v.as_i64()).unwrap_or(0);
    let y = body.get("y").and_then(|v| v.as_i64()).unwrap_or(0);
    match tool {
        "click" => format!(
            "click x={x} y={y} button={} double={}",
            body.get("button")
                .and_then(|v| v.as_str())
                .unwrap_or("left"),
            body.get("double")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
        ),
        "scroll" => format!(
            "scroll x={x} y={y} delta_y={} delta_x={}",
            body.get("delta_y").and_then(|v| v.as_i64()).unwrap_or(0),
            body.get("delta_x").and_then(|v| v.as_i64()).unwrap_or(0)
        ),
        _ => format!("{tool} x={x} y={y}"),
    }
}

/// Subject a session pattern matches against. click_element is
/// bound to the element id, everything else uses the approval
/// subject (command text or path).
fn session_subject(tool: &str, body: &serde_json::Value) -> String {
    if tool == "click_element" {
        body.get("id")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string()
    } else if matches!(tool, "click" | "move_mouse" | "scroll") {
        gui_session_subject(tool, body)
    } else {
        approval_subject(tool, body)
    }
}

#[derive(Serialize, Deserialize)]
struct SessionGrant {
    pattern: String,
    cwd: String,
    expires_unix: u64,
}

/// Session approvals are stored in State.session_approvals as
/// (tool, encoded grant) because that field lives in main.rs;
/// the encoding carries pattern, cwd binding and expiry.
pub(crate) fn encode_session_grant(template: &SessionGrantTemplate, expires_unix: u64) -> String {
    let grant = SessionGrant {
        pattern: template.pattern.clone(),
        cwd: template.cwd.clone(),
        expires_unix,
    };
    format!("v2:{}", serde_json::to_string(&grant).unwrap_or_default())
}

fn decode_session_grant(encoded: &str) -> Option<SessionGrant> {
    serde_json::from_str(encoded.strip_prefix("v2:")?).ok()
}

pub(crate) fn session_grant_expired(encoded: &str, now_unix: u64) -> bool {
    match decode_session_grant(encoded) {
        Some(grant) => now_unix >= grant.expires_unix,
        // Unparseable or legacy entries fail closed.
        None => true,
    }
}

/// True when a stored session approval covers this exact call:
/// same tool, not expired, same cwd, pattern matches, and the
/// call itself is still session-eligible, so a dangerous flag
/// or an interpreter can never ride an earlier grant.
pub(crate) fn session_grant_matches(
    tool: &str,
    body: &serde_json::Value,
    encoded: &str,
    now_unix: u64,
) -> bool {
    let Some(grant) = decode_session_grant(encoded) else {
        return false;
    };
    if now_unix >= grant.expires_unix {
        return false;
    }
    if session_grant_template(tool, body).is_none() {
        return false;
    }
    if normalize_cwd(&grant.cwd) != normalize_cwd(&call_cwd(tool, body)) {
        return false;
    }
    files::glob_match(&grant.pattern, &session_subject(tool, body))
}

/// Tool and subject pairs a deny rule is matched against for
/// one call. A deny rule names one tool, but equivalent tools
/// reach the same effect or data, so the hard block follows the
/// effect, not the spelling: batch_edit is edit and write per
/// edited path, undo is write and delete, job_start and
/// term_send are run_command, a batch is its inner actions,
/// click_element is click, type_element is type_text, the path
/// readers are read_file, job_list is job_status and job_output,
/// wait_for_visual_change is screenshot, job_cancel is
/// kill_process. Subjects are exact where the call names them
/// (command text, path); where the equivalent target is not in
/// the call (undo target, a shell term_start will open) the
/// subject is "*", so a blanket deny blocks and a narrow one
/// does not overreach. Undo targets are also checked by path in
/// execute_tool, where the checkpoint store is reachable.
/// Allow rules deliberately do not expand this way: widening a
/// deny is fail-closed, widening an allow would grant more.
fn deny_equivalents(tool: &str, body: &serde_json::Value) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    let mut push = |out: &mut Vec<(String, String)>, tool: &str, subject: String| {
        let pair = (tool.to_string(), subject);
        if !out.contains(&pair) {
            out.push(pair);
        }
    };
    deny_equivalents_into(tool, body, 0, &mut out, &mut push);
    out
}

type DenyPush<'a> = &'a mut dyn FnMut(&mut Vec<(String, String)>, &str, String);

fn deny_equivalents_into(
    tool: &str,
    body: &serde_json::Value,
    depth: usize,
    out: &mut Vec<(String, String)>,
    push: DenyPush,
) {
    let subject = approval_subject(tool, body);
    push(out, tool, subject.clone());
    match tool {
        "apply_patch" => {
            for path in subject.split('\n') {
                for equivalent in [
                    "apply_patch",
                    "batch_edit",
                    "edit_file",
                    "write_file",
                    "delete_file",
                ] {
                    push(out, equivalent, path.to_string());
                }
            }
        }
        "batch_edit" => {
            if let Some(edits) = body.get("edits").and_then(|v| v.as_array()) {
                for edit in edits {
                    let path = edit
                        .get("path")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    for equivalent in ["batch_edit", "edit_file", "write_file"] {
                        push(out, equivalent, path.clone());
                    }
                }
            }
        }
        "write_file" | "edit_file" => {
            for equivalent in ["write_file", "edit_file", "batch_edit"] {
                push(out, equivalent, subject.clone());
            }
        }
        "undo_last" | "undo_to" => {
            for equivalent in [
                "undo_last",
                "undo_to",
                "write_file",
                "edit_file",
                "batch_edit",
                "delete_file",
            ] {
                push(out, equivalent, "*".to_string());
            }
        }
        "run_command" | "job_start" | "term_send" => {
            for equivalent in ["run_command", "job_start", "term_send"] {
                push(out, equivalent, subject.clone());
            }
        }
        "term_start" => {
            // Opening a shell runs nothing yet and every later
            // term_send is gated on its own text, so only a
            // blanket shell deny blocks the start itself.
            for equivalent in ["run_command", "job_start", "term_send"] {
                push(out, equivalent, "*".to_string());
            }
        }
        "batch" => {
            if depth < 4 {
                if let Some(actions) = body.get("actions").and_then(|v| v.as_array()) {
                    for action in actions {
                        let inner = action.get("tool").and_then(|v| v.as_str()).unwrap_or("");
                        if !inner.is_empty() && inner != "wait" {
                            deny_equivalents_into(inner, action, depth + 1, out, push);
                        }
                    }
                }
            }
        }
        "click" | "click_element" => {
            push(out, "click", "*".to_string());
            push(out, "click_element", "*".to_string());
        }
        "type_text" | "type_element" => {
            push(out, "type_text", "*".to_string());
            push(out, "type_element", "*".to_string());
        }
        "read_file" | "list_dir" | "stat" | "search_files" | "grep_files" | "glob_files"
        | "watch_start" => {
            for equivalent in [
                "read_file",
                "list_dir",
                "stat",
                "search_files",
                "grep_files",
                "glob_files",
            ] {
                push(out, equivalent, subject.clone());
            }
            // Folder-root readers reach everything under the root,
            // so a deny over the contents blocks the root call too.
            if matches!(
                tool,
                "list_dir" | "search_files" | "grep_files" | "glob_files" | "watch_start"
            ) && !subject.is_empty()
            {
                let under = format!("{}\\*", subject.trim_end_matches(['\\', '/']));
                for equivalent in ["read_file", "list_dir", "grep_files", "glob_files"] {
                    push(out, equivalent, under.clone());
                }
            }
        }
        "job_list" | "job_status" | "job_output" => {
            for equivalent in ["job_list", "job_status", "job_output"] {
                push(out, equivalent, "*".to_string());
            }
        }
        "job_cancel" => {
            push(out, "kill_process", "*".to_string());
        }
        "screenshot" | "wait_for_visual_change" => {
            push(out, "screenshot", "*".to_string());
            push(out, "wait_for_visual_change", "*".to_string());
        }
        _ => {}
    }
}

/// True when any deny rule hard-blocks this call, equivalents
/// included. Shared by approval_gate and the undo target check.
pub(crate) fn deny_rule_blocks(
    tool: &str,
    body: &serde_json::Value,
    rules: &[ApprovalRule],
) -> bool {
    let equivalents = deny_equivalents(tool, body);
    rules.iter().any(|rule| {
        rule.decision == "deny"
            && equivalents
                .iter()
                .any(|(tool, subject)| rule_matches(rule, tool, subject))
    })
}

/// The one approval decision, shared by REST, MCP and relay.
/// Order matters: deny rules hard-block first (equivalents
/// included), destructive calls and self_update always get a
/// card in Approve and Auto (allow rules and session approvals
/// cannot skip it), then allow rules and session approvals, then
/// the mode default. Turbo skips cards by the user's explicit
/// choice but never a deny rule.
pub(crate) fn approval_gate(
    mode: &str,
    is_read: bool,
    tool: &str,
    body: &serde_json::Value,
    rules: &[ApprovalRule],
    session_approvals: &[(String, String, String)],
    now_unix: u64,
) -> ApprovalGate {
    approval_gate_plans(
        mode,
        is_read,
        tool,
        body,
        rules,
        session_approvals,
        now_unix,
        None,
        "master",
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn approval_gate_plans(
    mode: &str,
    is_read: bool,
    tool: &str,
    body: &serde_json::Value,
    rules: &[ApprovalRule],
    session_approvals: &[(String, String, String)],
    now_unix: u64,
    plans: Option<&plan::PlanBook>,
    client_id: &str,
) -> ApprovalGate {
    if deny_rule_blocks(tool, body, rules) {
        return ApprovalGate::HardDeny;
    }
    if is_read || mode == "turbo" {
        return ApprovalGate::Allowed;
    }
    if is_destructive(tool, body) || tool == "self_update" {
        return ApprovalGate::NeedsCard;
    }
    let subject = approval_subject(tool, body);
    let allowed = rules
        .iter()
        .any(|r| r.decision == "allow" && rule_matches(r, tool, &subject))
        || session_approvals.iter().any(|(client, t, grant)| {
            client == client_id && t == tool && session_grant_matches(tool, body, grant, now_unix)
        });
    if allowed {
        return ApprovalGate::Allowed;
    }
    // Fail closed: only Auto (non-GUI) and Turbo (returned
    // above) skip the card. Approve, Observe and any unknown
    // mode string need one, so a typo like "Approve" in the
    // config can never bypass approval.
    let needs_card = !(mode == "auto" && !gui_auto_needs_approval(tool, body));
    if needs_card {
        // Plan last: budget is spent only when a card would
        // otherwise show. Deny and destructive already returned.
        if let Some(plans) = plans {
            if let Some(matched) = plans.peek_for(tool, &subject, now_unix, client_id) {
                let step_cwd = plans
                    .get(matched.plan_id)
                    .and_then(|plan| plan.steps.get(matched.step_index))
                    .and_then(|step| step.cwd.clone());
                let cwd_ok = match step_cwd {
                    None => true,
                    Some(cwd) => normalize_cwd(&cwd) == normalize_cwd(&call_cwd(tool, body)),
                };
                if cwd_ok {
                    return ApprovalGate::AllowedByPlan(matched);
                }
            }
        }
        return ApprovalGate::NeedsCard;
    }
    ApprovalGate::Allowed
}

/// Sandbox policy for one call: Turbo is Off always, other
/// modes use the dashboard config level (default level1).
pub(crate) fn sandbox_policy_for_config(
    mode: &str,
    config_level: &str,
    offline_user: &str,
    online_user: &str,
    network: &str,
) -> Result<sandbox::SandboxPolicy, String> {
    let mut policy =
        sandbox::SandboxPolicy::for_mode(mode, Some(config_level)).map_err(|e| e.to_string())?;
    policy.allow_non_windows_env_only = cfg!(not(windows));
    policy.level3_offline_user = offline_user.to_string();
    policy.level3_online_user = online_user.to_string();
    policy.level3_network = network.to_string();
    Ok(policy)
}

/// Retire terminal sessions spawned under a sandbox policy
/// that no longer matches the effective mode and config, after
/// a mode, sandbox level or persistent-Turbo change. Sessions
/// matching the current policy keep running. Observe is not
/// handled here: its callers stop every session. A policy that
/// cannot be built stops nothing and is logged as an error,
/// never claimed as applied.
fn invalidate_stale_term_sessions(state: &mut State, reason: &str) {
    let mode = state.effective_mode();
    let policy = sandbox_policy_for_config(
        &mode,
        &state.config.sandbox_level.clone(),
        &state.config.sandbox_level3_offline_user.clone(),
        &state.config.sandbox_level3_online_user.clone(),
        &state.config.sandbox_level3_network.clone(),
    );
    match policy {
        Ok(policy) => {
            let stopped = state.term_session.invalidate_stale_sessions(&policy);
            state.log(
                "dashboard",
                &format!("term sessions invalidated ({reason}): {stopped} stopped"),
                "ok",
            );
        }
        Err(message) => state.log(
            "dashboard",
            &format!("term sessions not invalidated ({reason}): {message}"),
            "error",
        ),
    }
}

/// Full local card text for one call. The params are shown in
/// full, typed and clipboard text included, because the user
/// cannot approve what the card hides; this text is dashboard
/// only and must never enter the persisted log, which keeps the
/// redacted summary.
pub(crate) fn approval_card_data(
    tool: &str,
    body: &serde_json::Value,
    summary: &str,
    mode: &str,
) -> ApprovalCardData {
    let template = session_grant_template(tool, body);
    let cwd = call_cwd(tool, body);
    let destructive = is_destructive(tool, body);
    let pattern_display = match &template {
        Some(template) if template.cwd.is_empty() => {
            format!(
                "{} ({} min)",
                template.pattern,
                SESSION_APPROVAL_TTL_SECS / 60
            )
        }
        Some(template) => format!(
            "{} (cwd: {}, {} min)",
            template.pattern,
            template.cwd,
            SESSION_APPROVAL_TTL_SECS / 60
        ),
        None => "session approval not available for this call".to_string(),
    };
    let params = serde_json::to_string_pretty(body).unwrap_or_else(|_| "{}".to_string());
    let params = if params.chars().count() > 60_000 {
        let kept: String = params.chars().take(60_000).collect();
        format!(
            "{kept}\n[truncated on the card: {} chars total]",
            params.chars().count()
        )
    } else {
        params
    };
    let session_line = match &template {
        Some(template) => format!(
            "session approval: pattern {} bound to cwd {} for {} minutes",
            template.pattern,
            if template.cwd.is_empty() {
                "(none)"
            } else {
                &template.cwd
            },
            SESSION_APPROVAL_TTL_SECS / 60
        ),
        None => "session approval: not available for this call".to_string(),
    };
    let full_text = format!(
        "tool: {tool}\nmode: {mode}\ncwd: {}\nsubject: {}\ndestructive: {}\n{session_line}\nparams (full, local card only):\n{params}",
        if cwd.is_empty() { "(none)" } else { &cwd },
        session_subject(tool, body),
        if destructive {
            "yes, allow rules and session approvals cannot skip this card"
        } else {
            "no"
        },
    );
    ApprovalCardData {
        tool: tool.to_string(),
        summary: summary.to_string(),
        full_text,
        cwd,
        pattern_display,
        session_eligible: template.is_some(),
        session_pattern: template.map(|t| t.pattern),
        destructive,
    }
}

/// Session templates for cards currently waiting, keyed by
/// approval id. The dashboard decision handler consumes the
/// template when the user picks "for this session"; the pattern
/// text on the card is display only and is never parsed back.
static SESSION_TEMPLATES: std::sync::OnceLock<
    Mutex<std::collections::HashMap<u64, (String, SessionGrantTemplate)>>,
> = std::sync::OnceLock::new();

fn session_templates(
) -> &'static Mutex<std::collections::HashMap<u64, (String, SessionGrantTemplate)>> {
    SESSION_TEMPLATES.get_or_init(|| Mutex::new(std::collections::HashMap::new()))
}

fn register_session_template(id: u64, tool: &str, template: Option<SessionGrantTemplate>) {
    let mut templates = session_templates().lock().unwrap();
    if templates.len() > 128 {
        templates.clear();
    }
    if let Some(template) = template {
        templates.insert(id, (tool.to_string(), template));
    }
}

fn take_session_template(id: u64) -> Option<(String, SessionGrantTemplate)> {
    session_templates().lock().unwrap().remove(&id)
}

pub(crate) fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

// Kept as the State-taking entry point; the dashboard handler
// itself uses the parts form so PIN hashing stays off the lock.
#[allow(dead_code)]
pub(crate) fn check_dashboard_write(
    state: &State,
    request: &HttpRequest,
    form: &str,
) -> Result<(), (u16, String)> {
    check_dashboard_write_parts(state.port, &state.csrf_token, request, form)
}

/// Same check from cloned parts, so the dashboard handler can
/// run it (and the owner PIN hashing) without holding the
/// global State lock.
pub(crate) fn check_dashboard_write_parts(
    port: u16,
    csrf_token: &str,
    request: &HttpRequest,
    form: &str,
) -> Result<(), (u16, String)> {
    if let Some(origin) = header_value(request, "origin") {
        let normalized = origin.trim().trim_end_matches('/').to_lowercase();
        let allowed = [
            format!("http://127.0.0.1:{port}"),
            format!("http://localhost:{port}"),
        ];
        // Some browsers send Origin: null for a local page while
        // still proving same-origin via Sec-Fetch-Site. Accept
        // only that exact proof; CSRF token still required.
        let fetch_same_origin = normalized == "null"
            && header_value(request, "sec-fetch-site")
                .map(|v| v.trim().eq_ignore_ascii_case("same-origin"))
                .unwrap_or(false);
        if !allowed.iter().any(|a| a == &normalized) && !fetch_same_origin {
            return Err((
                403,
                error_json("forbidden", "cross-origin dashboard write", false),
            ));
        }
    }
    let csrf = form_value(form, "csrf").unwrap_or_default();
    if csrf_token.is_empty() || !constant_time_eq(csrf.as_bytes(), csrf_token.as_bytes()) {
        return Err((403, error_json("forbidden", "bad CSRF token", false)));
    }
    Ok(())
}

pub(crate) fn url_decode(text: &str) -> String {
    let bytes = text.replace('+', " ").into_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(value) = u8::from_str_radix(hex, 16) {
                    out.push(value);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

/// One application/x-www-form-urlencoded field, URL-decoded
/// exactly once here so every dashboard caller (relay URL,
/// token and id included) gets the value the browser sent:
/// https%3A%2F%2Frelay.example%2Fpath%3Fx%3D1 is a URL with a
/// query, not a literal string with percent signs. Callers must
/// not decode again, or a literal %20 in a value becomes a space.
pub(crate) fn form_value(form: &str, name: &str) -> Option<String> {
    form.split('&').find_map(|pair| {
        let (k, v) = pair.split_once('=')?;
        if url_decode(k) == name {
            Some(url_decode(v))
        } else {
            None
        }
    })
}

#[cfg(windows)]
pub(crate) fn capture_frame() -> Result<Frame, String> {
    Ok(Frame {
        captured_at: Instant::now(),
        raw: win_gui::capture()?,
        cursor: win::cursor_pos(),
    })
}

#[cfg(not(windows))]
pub(crate) fn capture_frame() -> Result<Frame, String> {
    Err("muse-host-agent runs on Windows only".to_string())
}

/// GUI activity turns screen watch on by itself. A background thread keeps
/// the latest frame fresh at a few frames per second and stops after
/// 60 seconds without GUI calls. No manual toggle, no streaming.
pub(crate) fn touch_watch(state_mutex: &std::sync::Arc<Mutex<State>>) {
    let spawn = {
        let mut state = state_mutex.lock().unwrap();
        state.watch_until = Some(Instant::now() + Duration::from_secs(60));
        if state.watch_running {
            false
        } else {
            state.watch_running = true;
            true
        }
    };
    if spawn {
        let state_mutex = state_mutex.clone();
        std::thread::spawn(move || loop {
            {
                let state = state_mutex.lock().unwrap();
                if !state.watch_active() {
                    drop(state);
                    let mut state = state_mutex.lock().unwrap();
                    state.watch_running = false;
                    state.frame_buffer = None;
                    break;
                }
            }
            if let Ok(frame) = capture_frame() {
                let mut state = state_mutex.lock().unwrap();
                state.frame_buffer = Some(frame);
            }
            std::thread::sleep(Duration::from_millis(300));
        });
    }
}

/// True only when a self_update call actually installed a new
/// agent and asked for the restart. A dry-run or guide-mode
/// plan is also an Ok result, and exiting on it would kill the
/// agent for a call that executed nothing, so the explicit
/// installed/restarting fields are required and any plan
/// marker vetoes the exit.
pub(crate) fn update_installed(tool: &str, result: &serde_json::Value) -> bool {
    tool == "self_update"
        && result.get("restarting").and_then(|v| v.as_bool()) == Some(true)
        && result
            .get("installed")
            .and_then(|v| v.as_str())
            .is_some_and(|tag| !tag.is_empty())
        && result.get("dry_run").and_then(|v| v.as_bool()) != Some(true)
        && result.get("planned").is_none()
}

/// After a self_update that installed, the watchdog owns the
/// restart: this process exits so the new agent can bind the
/// port. Any other Ok result (dry-run plan included) leaves
/// the agent running.
pub(crate) fn schedule_exit_if_updated(tool: &str, result: &serde_json::Value) {
    if update_installed(tool, result) {
        std::thread::spawn(|| {
            std::thread::sleep(Duration::from_millis(700));
            std::process::exit(0);
        });
    }
}

/// Single-flight for perform_update, shared by the dashboard
/// update button and the self_update tool: two concurrent
/// updates would race on the same download and swap files.
static UPDATE_IN_FLIGHT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub(crate) struct UpdateGuard;

impl Drop for UpdateGuard {
    fn drop(&mut self) {
        UPDATE_IN_FLIGHT.store(false, std::sync::atomic::Ordering::SeqCst);
    }
}

/// None when an update is already running.
pub(crate) fn try_begin_update() -> Option<UpdateGuard> {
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

/// Global cap on approval cards waiting for a decision. Each
/// card holds a blocked caller thread, so an unbounded queue
/// is a thread and memory exhaustion vector for any key that
/// can call a mutating tool.
pub(crate) const MAX_PENDING_APPROVALS: usize = 32;

/// How long a shown pairing or client key stays rendered in
/// the dashboard before it expires on its own. The dashboard
/// polls, so without a TTL the secret would re-render forever
/// until manually dismissed.
pub(crate) const SHOWN_KEY_TTL: Duration = Duration::from_secs(600);

/// First-seen expiry per shown secret, keyed by the secret
/// hash so the registry itself never holds key material and a
/// rotated key starts a fresh TTL.
static SHOWN_KEY_EXPIRY: std::sync::OnceLock<
    Mutex<std::collections::HashMap<String, (String, Instant)>>,
> = std::sync::OnceLock::new();

fn shown_key_expiry() -> &'static Mutex<std::collections::HashMap<String, (String, Instant)>> {
    SHOWN_KEY_EXPIRY.get_or_init(|| Mutex::new(std::collections::HashMap::new()))
}

fn shown_key_expired(registry_key: &str, secret: &str, now: Instant, ttl: Duration) -> bool {
    let mut registry = shown_key_expiry().lock().unwrap();
    let hash = sha256_hex(secret);
    match registry.get(registry_key) {
        Some((seen_hash, expiry)) if seen_hash == &hash => now >= *expiry,
        _ => {
            registry.insert(registry_key.to_string(), (hash, now + ttl));
            false
        }
    }
}

/// Clear shown secrets whose TTL ran out. Called before every
/// dashboard render and dashboard write, which is every path
/// that can display them (the page polls while open).
pub(crate) fn expire_shown_keys(state: &mut State) {
    expire_shown_keys_at(state, Instant::now(), SHOWN_KEY_TTL);
}

fn expire_shown_keys_at(state: &mut State, now: Instant, ttl: Duration) {
    if let Some(key) = state.pairing_key.clone() {
        if shown_key_expired("pairing", &key, now, ttl) {
            state.pairing_key = None;
            shown_key_expiry().lock().unwrap().remove("pairing");
            state.log("dashboard", "shown pairing key expired", "ok");
        }
    }
    if let Some((_, _, key)) = state.shown_client_key.clone() {
        if shown_key_expired("client", &key, now, ttl) {
            state.shown_client_key = None;
            shown_key_expiry().lock().unwrap().remove("client");
            state.log("dashboard", "shown client key expired", "ok");
        }
    }
}

/// Save a candidate config. On failure the dashboard notice
/// says so and the caller must not commit the change or log
/// ok: a security setting that only exists in memory silently
/// reverts on restart, which is how a rotated-away key or a
/// removed deny rule comes back.
fn save_or_notice(state: &mut State, config: &Config) -> Result<(), String> {
    match save_config(&state.config_path.clone(), config) {
        Ok(()) => Ok(()),
        Err(e) => {
            state.key_notice = Some(format!("Could not save config: {e}"));
            Err(e)
        }
    }
}

/// One tool failure, shared by REST and MCP so both report the
/// same status, code and message for the same refusal.
#[derive(Debug)]
pub(crate) struct ToolFailure {
    status: u16,
    code: &'static str,
    message: String,
}

fn autostart_state() -> String {
    #[cfg(windows)]
    {
        win::autostart_status().state.to_string()
    }
    #[cfg(not(windows))]
    {
        "unsupported".to_string()
    }
}
fn boot_id_value() -> String {
    #[cfg(windows)]
    {
        win::boot_id()
    }
    #[cfg(not(windows))]
    {
        "unknown".to_string()
    }
}
/// The kill switch, shared by the dashboard button, double-Esc
/// and the tray menu: Observe at once, batch epoch bumped,
/// terminal, jobs and watchers stopped, session approvals and
/// plans revoked, pending cards rejected, Pause cleared in
/// memory and in the persisted config. Guide mode stays as the
/// user set it. Readiness is refreshed so readiness.json never
/// keeps reporting the pre-kill mode or pause (v0.18.1).
pub(crate) fn apply_kill_switch(state: &mut State, source: &str) {
    bump_batch_epoch();
    state.term_session.stop_all();
    state.jobs.cancel_all();
    state.watchers.stop_all();
    state.config.mode = "observe".to_string();
    state.config.turbo_until = None;
    state.paused = false;
    state.config.paused = false;
    state.session_approvals.clear();
    state.plans.revoke_all(now_unix());
    for pending in state.pending.iter_mut() {
        if pending.decision.is_none() {
            pending.decision = Some(false);
        }
    }
    // Observe applies in memory at once, save or not: the kill
    // switch must never wait on the disk. A failed save is
    // reported as an error, not ok, because the persisted
    // config still holds the old mode and a restart would
    // resurrect it.
    let config = state.config.clone();
    match save_or_notice(state, &config) {
        Ok(()) => {
            state.log(source, "kill switch to observe", "ok");
            tl(state, "mode", None, "kill switch to observe", "ok");
        }
        Err(e) => {
            state.log(
                source,
                &format!("kill switch to observe in memory, config not saved: {e}"),
                "error",
            );
            tl(
                state,
                "mode",
                None,
                "kill switch to observe, config not saved",
                "error",
            );
        }
    }
    refresh_readiness(state);
}

/// Rebuild readiness.json from live state and return the value.
/// Called on agent start, on every health call, and on every
/// dashboard or tray change that alters mode, Pause, guide mode
/// or persistent Turbo (v0.18.1), so the file never lags the
/// dashboard until the next health poll. The file is
/// rewritten only when the content (minus the timestamp)
/// changed, so health polling stays cheap. Problems carry plain
/// fixes and never secrets (see safety::readiness_value).
pub(crate) fn refresh_readiness(state: &mut State) -> serde_json::Value {
    let mode = state.effective_mode();
    let watchdog_status = watchdog::read_status(&state.agent_dir);
    let facts = safety::ReadinessFacts {
        version: VERSION.to_string(),
        mode: Some(mode),
        port: Some(state.port),
        paused: state.paused,
        guide_mode: state.guide_mode,
        config_present: Some(state.config_path.exists()),
        config_parseable: Some(true),
        dashboard_answering: Some(true),
        watchdog_running: Some(watchdog_status.running(now_unix())),
        stop_flag_active: Some(false),
        allowlist_empty: Some(state.config.allowlist.is_empty()),
        tailscale_detected: if state.tailscale_state == "checking" {
            None
        } else {
            Some(state.tailscale_dns.is_some())
        },
        tailscale_serve: state.tailscale_serve,
        tunnel_enabled_no_url: Some(state.config.tunnel_enabled && state.tunnel_url.is_none()),
        jobs_degraded: Some(state.jobs.degraded_reason().is_some()),
        sandbox_level3_selected: Some(
            crate::sandbox::parse_level_config(Some(&state.config.sandbox_level))
                == Ok(crate::sandbox::SandboxLevel::Level3),
        ),
        update_available: state.update_available.clone(),
    };
    let value = safety::readiness_value(&facts, now_unix());
    let mut signature = value.clone();
    if let Some(obj) = signature.as_object_mut() {
        obj.remove("updated_unix");
    }
    let signature = signature.to_string();
    if signature != state.readiness_cache {
        let _ = safety::write_readiness(&state.agent_dir, &value);
        state.readiness_cache = signature;
    }
    value
}

pub(crate) fn health_value(state: &mut State, show_tunnel: bool) -> serde_json::Value {
    #[cfg(windows)]
    let pc = win::computer_name();
    #[cfg(not(windows))]
    let pc = "unknown".to_string();
    let watchdog_status = watchdog::read_status(&state.agent_dir);
    let watchdog_now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let readiness = refresh_readiness(state);
    serde_json::json!({
        "ok": true,
        "api_version": perf::API_VERSION,
        "api_stability": "stable-v1",
        "version": VERSION,
        "pc_name": pc,
        "mode": state.effective_mode(),
        "paused": state.paused,
        "guide_mode": state.guide_mode,
        "overlay": crate::overlay::health_value(),
        "console": crate::console::health_value(),
        "dry_run": {"per_call_param": "dry_run", "guide_mode_forces_dry_run": state.guide_mode},
        "readiness": {
            "ready": readiness["ready"],
            "problems": readiness["problems"],
            "file": "readiness.json",
        },
        "turbo_persistent": state.config.turbo_persistent,
        "elevated": is_elevated(),
        "elevated_opt_in": state.config.elevated_opt_in,
        "autostart": autostart_enabled(),
        "autostart_state": autostart_state(),
        "boot_id": boot_id_value(),
        "watchdog": {
            "running": watchdog_status.running(watchdog_now),
            "pid": watchdog_status.pid,
            "restart_count": watchdog_status.restart_count,
            "last_restart": watchdog_status.last_restart,
            "version": watchdog_status.version,
        },
        "rescue_task": crate::rescue::status_cached().health_value(),
        "tailscale": {
            "state": state.tailscale_state,
            "backend": state.tailscale_backend,
            "dns": state.tailscale_dns,
            "serve": state.tailscale_serve,
            "serve_seen": state.tailscale_serve_seen,
            "serve_conflict": state.tailscale_serve_conflict,
            "heal_status": state.tailscale_heal_status,
            "last_heal_unix": state.tailscale_last_heal_unix,
        },
        "relay": state.relay_status.health_value(
            relay_client::relay_configured(
                &state.config.relay_url,
                !state.config.relay_token.is_empty(),
                &state.config.relay_id,
            ),
            state.config.relay_sealed_only,
        ),
        "tunnel_enabled": state.config.tunnel_enabled,
        "tunnel_url": if show_tunnel {
            serde_json::json!(state.tunnel_url)
        } else {
            serde_json::Value::Null
        },
        "resources": resources::snapshot(state.started_at.elapsed().as_secs()),
        "checkpoints": files::checkpoint_count(&state.agent_dir),
        "sandbox_level": if state.config.sandbox_level.is_empty() { "level1".to_string() } else { state.config.sandbox_level.clone() },
        "sandbox": {
            "level": if state.config.sandbox_level.is_empty() { "level1".to_string() } else { state.config.sandbox_level.clone() },
            "level3_gate": if crate::sandbox::parse_level_config(Some(&state.config.sandbox_level)) == Ok(crate::sandbox::SandboxLevel::Level3) { "blocked-until-broker-firewall-acl-proof" } else { "not-selected" },
            "level3_network": if state.config.sandbox_level3_network.is_empty() { "offline".to_string() } else { state.config.sandbox_level3_network.clone() },
            "level3_users_named": !state.config.sandbox_level3_offline_user.trim().is_empty() && !state.config.sandbox_level3_online_user.trim().is_empty()
        },
        "owner_pin_enabled": !state.config.owner_pin_hash.is_empty(),
        "phone_approve": {"mode": "local-pin-only-no-phone-route", "remote_dashboard": false, "webauthn": "design-only-needs-https-rp"},
        "performance": state.perf.health_json(),
        "hooks_enabled": state.config.hooks.has_enabled(),
        "plans_active": state.plans.active(now_unix()).len(),
        "plans_pending": state.plans.pending(now_unix()).len(),
        "degraded": state.jobs.degraded_reason().is_some(),
        "jobs": {
            "degraded": state.jobs.degraded_reason().is_some(),
            "degraded_reason": state.jobs.degraded_reason(),
            "next_id": state.jobs.next_id_value(),
        },
    })
}

/// Path-specific deny check for undo: the restore targets live
/// in the checkpoint store, not the call body, so a deny on
/// write, edit or delete over the target path blocks the undo.
/// Checked before the card and again after it, since a new
/// checkpoint can land while the card waits.
fn undo_target_denied(state: &State, tool: &str, body: &serde_json::Value) -> bool {
    if !matches!(tool, "undo_last" | "undo_to") {
        return false;
    }
    let targets: Vec<String> = if tool == "undo_last" {
        files::checkpoint_peek_path(&state.agent_dir)
            .into_iter()
            .collect()
    } else {
        files::checkpoint_peek_paths_to(
            &state.agent_dir,
            body.get("id").and_then(|v| v.as_str()).unwrap_or(""),
        )
        .unwrap_or_default()
    };
    targets.iter().any(|target| {
        ["write_file", "edit_file", "batch_edit", "delete_file"]
            .iter()
            .any(|equivalent| {
                deny_rule_blocks(
                    equivalent,
                    &serde_json::json!({"path": target}),
                    &state.config.approval_rules,
                )
            })
    })
}

/// Timeline record beside the action log. Summaries are the
/// same redacted params_summary strings the log carries;
/// timeline::record scrubs them again. Best effort only.
fn tl(state: &State, kind: &str, tool: Option<&str>, summary: &str, result: &str) {
    timeline::record(
        &state.agent_dir,
        kind,
        tool,
        summary,
        result,
        None,
        None,
        None,
    );
}

/// GUI tools that change what is on screen, for timeline
/// thumbnails. Reads, mouse move and clipboard set are out:
/// they leave no visual change worth a frame.
fn gui_mutating(tool: &str, body: &serde_json::Value) -> bool {
    match tool {
        "click" | "type_text" | "key" | "click_element" | "type_element" | "scroll" => true,
        "batch" => body
            .get("actions")
            .and_then(|v| v.as_array())
            .map(|actions| {
                actions.iter().any(|action| {
                    let inner = action.get("tool").and_then(|v| v.as_str()).unwrap_or("");
                    gui_mutating(inner, action)
                })
            })
            .unwrap_or(false),
        _ => false,
    }
}

/// Capture one timeline thumbnail (longest side capped) when
/// the opt-in is on. Best effort: capture or encode failure
/// just leaves the event without a frame.
fn capture_thumb(agent_dir: &std::path::Path, tag: &str) -> Option<String> {
    if !timeline::thumbnails_enabled(agent_dir) {
        return None;
    }
    let frame = capture_frame().ok()?;
    let longest = frame.raw.width.max(frame.raw.height);
    let scale = if longest > timeline::THUMB_MAX_DIM {
        timeline::THUMB_MAX_DIM as f64 / longest as f64
    } else {
        1.0
    };
    let scaled = gui::scale_rgba(&frame.raw, scale);
    let jpeg = gui::encode_jpeg(&scaled, 70).ok()?;
    timeline::store_thumb(agent_dir, &jpeg, tag)
}

/// Checkpoint ids newest first, from the public list shape.
fn checkpoint_ids(agent_dir: &std::path::Path) -> Vec<String> {
    files::checkpoint_list(agent_dir)
        .get("checkpoints")
        .and_then(|v| v.as_array())
        .map(|items| {
            items
                .iter()
                .filter_map(|item| item.get("id").and_then(|v| v.as_str()).map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

/// Oldest checkpoint created since the before snapshot, so
/// undo_to on it restores every file a batch touched, not
/// just the last one.
fn new_checkpoint_id(agent_dir: &std::path::Path, before: &[String]) -> Option<String> {
    checkpoint_ids(agent_dir)
        .into_iter()
        .rfind(|id| !before.contains(id))
}

/// One query-string field from a request URL, URL-decoded once.
fn query_value(url: &str, name: &str) -> Option<String> {
    let query = url.split_once('?')?.1;
    query.split('&').find_map(|pair| {
        let (k, v) = pair.split_once('=')?;
        if url_decode(k) == name {
            Some(url_decode(v))
        } else {
            None
        }
    })
}

/// The single tool execution path for REST and MCP: Observe
/// refusal, Approve cards, Auto destructive checks, Turbo bypass,
/// allowlist and hard deny inside run_tool, logging with the same
/// redacted summaries. Neither transport can widen access.
pub(crate) fn execute_tool(
    state_mutex: &std::sync::Arc<Mutex<State>>,
    identity: &keys::AuthIdentity,
    tool: &str,
    body: &serde_json::Value,
) -> Result<serde_json::Value, ToolFailure> {
    execute_tool_cancellable(state_mutex, identity, tool, body, None)
}

thread_local! {
    /// Approval-card wait accumulated by execute_tool_inner on
    /// this thread, so the wrapper can record agent work with
    /// the human wait subtracted (perf::record_excluding).
    static APPROVAL_WAIT_MS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

pub(crate) fn execute_tool_cancellable(
    state_mutex: &std::sync::Arc<Mutex<State>>,
    identity: &keys::AuthIdentity,
    tool: &str,
    body: &serde_json::Value,
    cancel: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
) -> Result<serde_json::Value, ToolFailure> {
    let started = Instant::now();
    // Save and restore so a nested execute on this thread
    // cannot steal or lose the outer call's approval wait.
    let previous_wait = APPROVAL_WAIT_MS.with(|cell| cell.replace(0));
    let result = execute_tool_inner(state_mutex, identity, tool, body, cancel);
    let approval_wait_ms = APPROVAL_WAIT_MS.with(|cell| cell.replace(previous_wait + cell.get()));
    if tool != "health" {
        if let Ok(mut state) = state_mutex.lock() {
            state.perf.record_excluding(
                tool,
                started.elapsed().as_millis() as u64,
                approval_wait_ms,
            );
        }
    }
    result
}

/// Safety recheck after the approval card wait and again after
/// hooks, before the tool runs (v0.18.1). Guide mode or Pause
/// toggled on while a card waited must stop the approved call:
/// guide returns the dry-run plan, pause refuses GUI input, and
/// neither runs PreToolUse hooks, which are shell commands with
/// side effects of their own. A key revoked during the wait
/// also stops here, before hooks. None means clear to proceed.
fn safety_recheck(
    state: &mut State,
    identity: &keys::AuthIdentity,
    tool: &str,
    body: &serde_json::Value,
    summary: &str,
    is_read: bool,
    needs_approval: bool,
) -> Option<Result<serde_json::Value, ToolFailure>> {
    let key_still_valid = if identity.is_master() {
        state.config.key_hash == identity.key_hash
    } else {
        state
            .config
            .client_keys
            .iter()
            .any(|k| k.id == identity.id && k.key_hash == identity.key_hash)
    };
    if !key_still_valid {
        state.log(tool, summary, "key revoked before run");
        return Some(Err(ToolFailure {
            status: 403,
            code: "scope_denied",
            message: "key revoked".to_string(),
        }));
    }
    if state.guide_mode && !is_read {
        let mode = state.effective_mode();
        let blocked = deny_rule_blocks(tool, body, &state.config.approval_rules)
            || undo_target_denied(state, tool, body);
        let value = safety::planned_action(
            tool,
            body,
            summary,
            &mode,
            true,
            state.paused,
            blocked,
            mode != "observe" && needs_approval,
        );
        state.log(
            tool,
            summary,
            "dry-run planned, not executed (guide mode before run)",
        );
        tl(
            state,
            "tool",
            Some(tool),
            summary,
            "dry-run planned, not executed (guide mode before run)",
        );
        return Some(Ok(value));
    }
    if state.paused && safety::pausable(tool, body) {
        state.log(tool, summary, "paused by user before run");
        tl(
            state,
            "tool",
            Some(tool),
            summary,
            "paused by user before run",
        );
        return Some(Err(ToolFailure {
            status: 409,
            code: "paused",
            message: "GUI input is paused by the user in the dashboard".to_string(),
        }));
    }
    None
}

fn execute_tool_inner(
    state_mutex: &std::sync::Arc<Mutex<State>>,
    identity: &keys::AuthIdentity,
    tool: &str,
    body: &serde_json::Value,
    cancel: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
) -> Result<serde_json::Value, ToolFailure> {
    crate::set_cancel_flag(cancel.clone());
    let fail = |status: u16, code: &'static str, message: String| ToolFailure {
        status,
        code,
        message,
    };
    let Some(is_read) = tool_is_read(tool) else {
        return Err(fail(404, "unknown_tool", format!("unknown tool: {tool}")));
    };
    if !identity.allows(tool, body) {
        let mut state = state_mutex.lock().unwrap();
        let summary = params_summary(tool, body);
        state.log(
            tool,
            &summary,
            &format!("scope denied client={}", identity.id),
        );
        return Err(fail(
            403,
            "scope_denied",
            format!(
                "key '{}' lacks the scope for {tool}; create a wider client key in the dashboard",
                identity.name
            ),
        ));
    }
    let summary = params_summary(tool, body);
    let dry_requested = match safety::dry_run_requested(body) {
        Ok(v) => v,
        Err(message) => return Err(fail(400, "bad_request", message)),
    };
    if tool == "batch" {
        if let Some(message) = safety::batch_inner_dry_run_error(body, dry_requested) {
            return Err(fail(400, "bad_request", message));
        }
    }
    let (mode, gate) = {
        let mut state = state_mutex.lock().unwrap();
        let mode_before = state.config.mode.clone();
        let mode = state.effective_mode();
        if mode != mode_before {
            // Turbo expiry lands here; the tray kill switch in
            // main.rs also surfaces as a mode change on the next
            // tool call, since main.rs owns that handler.
            tl(&state, "mode", None, &format!("mode={mode}"), "ok");
            if mode == "observe" {
                state.term_session.stop_all();
            } else {
                invalidate_stale_term_sessions(&mut state, "mode change");
            }
        }
        let now = now_unix();
        state
            .session_approvals
            .retain(|(_, _, grant)| !session_grant_expired(grant, now));
        let gate = approval_gate_plans(
            &mode,
            is_read,
            tool,
            body,
            &state.config.approval_rules,
            &state.session_approvals,
            now,
            Some(&state.plans),
            &identity.id,
        );
        // Plan budget is consumed late, just before run_tool,
        // after hooks and the mode/deny recheck.
        let undo_target_denied = undo_target_denied(&state, tool, body);
        // Central safety gate, before deny/observe/approval:
        // a dry run (per-call dry_run, or guide mode forcing one
        // for mutating tools) returns the planned action and
        // executes nothing, in every mode, paused or not. Scope
        // was already checked above, so planning cannot widen a
        // key. Deny and observe blocks are reported inside the
        // plan instead of hiding the plan behind an error.
        let effective_dry = tool != "health" && (dry_requested || (state.guide_mode && !is_read));
        if effective_dry {
            let value = safety::planned_action(
                tool,
                body,
                &summary,
                &mode,
                state.guide_mode,
                state.paused,
                gate == ApprovalGate::HardDeny || undo_target_denied,
                mode != "observe" && gate == ApprovalGate::NeedsCard,
            );
            state.log(tool, &summary, "dry-run planned, not executed");
            tl(
                &state,
                "tool",
                Some(tool),
                &summary,
                "dry-run planned, not executed",
            );
            return Ok(value);
        }
        // User-input pause: GUI input and batch refuse while the
        // user holds the mouse and keyboard. Reads, file and
        // shell tools still run; health above all reports it.
        if state.paused && safety::pausable(tool, body) {
            state.log(tool, &summary, "paused by user");
            tl(&state, "tool", Some(tool), &summary, "paused by user");
            return Err(fail(
                409,
                "paused",
                "GUI input is paused by the user in the dashboard; wait for Resume or plan with dry_run".to_string(),
            ));
        }
        if gate == ApprovalGate::HardDeny || undo_target_denied {
            state.log(tool, &summary, "denied by approval rule");
            tl(
                &state,
                "tool",
                Some(tool),
                &summary,
                "denied by approval rule",
            );
            return Err(fail(
                403,
                "denied_by_rule",
                "a deny approval rule blocks this call, edit the rule in the dashboard".to_string(),
            ));
        }
        if tool == "health" {
            // Health goes through the same gate as every tool:
            // a deny rule on health hard-blocks it here, on
            // REST /v1/health and on the MCP health resource.
            // No timeline event: health is polled, recording it
            // would evict real actions from the timeline cap.
            let show_tunnel =
                identity.is_master() || identity.scopes.iter().any(|s| s == "admin" || s == "full");
            let health_started = Instant::now();
            let mut value = health_value(&mut state, show_tunnel);
            // Recorded after the value is built, so this sample
            // appears in the next health response, not its own.
            state
                .perf
                .record_health(health_started.elapsed().as_millis() as u64);
            value["client"] = serde_json::json!({
                "id": identity.id, "name": identity.name, "scopes": identity.scopes,
            });
            return Ok(value);
        }
        if mode == "observe" && !is_read {
            state.log(tool, "-", "denied observe mode");
            tl(&state, "tool", Some(tool), &summary, "denied observe mode");
            return Err(fail(
                403,
                "observe_mode",
                "Observe mode is read only, switch mode in the dashboard".to_string(),
            ));
        }
        // Plan tools: submit creates the pending plan whose
        // dashboard card is the approval, so it never needs a
        // per-call card itself. Deny rules above still block it,
        // Observe above still refuses it.
        if tool == "plan_submit" {
            let request: plan::PlanRequest = match serde_json::from_value(body.clone()) {
                Ok(req) => req,
                Err(e) => return Err(fail(400, "bad_request", format!("plan_submit: {e}"))),
            };
            return match state
                .plans
                .submit_owned(request, now, &identity.id, &identity.name)
            {
                Ok(id) => {
                    state.log(tool, &summary, &format!("plan #{id} pending"));
                    tl(
                        &state,
                        "approval",
                        Some(tool),
                        &summary,
                        &format!("plan #{id} pending"),
                    );
                    Ok(
                        serde_json::json!({"ok": true, "plan_id": id, "status": "pending", "note": "approve the plan card in the dashboard"}),
                    )
                }
                Err(e) => Err(fail(400, "bad_request", format!("plan_submit: {e:?}"))),
            };
        }
        if tool == "plan_status" {
            let now2 = now_unix();
            let see_all =
                identity.is_master() || identity.scopes.iter().any(|s| s == "admin" || s == "full");
            let plans: Vec<serde_json::Value> = state.plans.plans().iter()
                .filter(|plan| see_all || plan.owner_id == identity.id)
                .map(|plan| {
                serde_json::json!({
                    "id": plan.id, "title": plan.title,
                    "status": format!("{:?}", plan.effective_status(now2)).to_lowercase(),
                    "budget": plan.budget, "used": plan.used,
                    "seconds_left": plan.seconds_left(now2),
                    "steps": plan.steps.iter().map(|s| serde_json::json!({"tool": s.tool, "summary": s.summary, "pattern": s.pattern, "used": s.used})).collect::<Vec<_>>(),
                })
            }).collect();
            return Ok(serde_json::json!({"plans": plans}));
        }
        if tool == "plan_revoke" {
            let id = body.get("plan_id").and_then(|v| v.as_u64()).unwrap_or(0);
            let owned = state.plans.get(id).map(|p| p.owner_id.clone());
            let see_all =
                identity.is_master() || identity.scopes.iter().any(|s| s == "admin" || s == "full");
            if !see_all && owned.as_deref() != Some(identity.id.as_str()) {
                return Err(fail(404, "not_found", format!("plan {id} not found")));
            }
            return match state.plans.revoke(id, now) {
                Ok(()) => Ok(serde_json::json!({"ok": true, "plan_id": id, "status": "revoked"})),
                Err(e) => Err(fail(400, "bad_request", format!("plan_revoke: {e:?}"))),
            };
        }
        (mode, gate)
    };
    let plan_match = match &gate {
        ApprovalGate::AllowedByPlan(matched) => Some(matched.clone()),
        _ => None,
    };
    let needs_approval = gate == ApprovalGate::NeedsCard;
    if needs_approval {
        if tool == "batch" {
            if let Err(message) = gui::validate_batch(body) {
                let (status, code, text) = tool_error(&message);
                let mut state = state_mutex.lock().unwrap();
                state.log(tool, &summary, "invalid batch");
                tl(&state, "tool", Some(tool), &summary, "invalid batch");
                drop(state);
                return Err(fail(status, code, text));
            }
        }
        // The card shows the full call text (approval_card_data),
        // dashboard only and never logged. edit_file adds a diff
        // preview, validated now so the user never approves a
        // broken edit.
        let card = approval_card_data(tool, body, &summary, &mode);
        let diff_preview = if tool == "apply_patch" {
            let (allowlist, agent_dir) = {
                let state = state_mutex.lock().unwrap();
                (state.config.allowlist.clone(), state.agent_dir.clone())
            };
            match apply_patch_plan(body, &allowlist, &agent_dir, mode == "turbo") {
                Ok((plan, _)) => Some(plan.preview),
                Err(message) => {
                    let (status, code, text) = tool_error(&message);
                    {
                        let mut state = state_mutex.lock().unwrap();
                        state.log(tool, &summary, "invalid patch");
                        tl(&state, "tool", Some(tool), &summary, "invalid patch");
                    }
                    return Err(fail(status, code, text));
                }
            }
        } else if tool == "batch_edit" {
            let (allowlist, agent_dir) = {
                let state = state_mutex.lock().unwrap();
                (state.config.allowlist.clone(), state.agent_dir.clone())
            };
            let mut edits = Vec::new();
            let mut err = None;
            if let Some(items) = body.get("edits").and_then(|v| v.as_array()) {
                for item in items {
                    let raw = item.get("path").and_then(|v| v.as_str()).unwrap_or("");
                    match files::check_path(&allowlist, &agent_dir, raw, false, mode == "turbo") {
                        Ok(path) => edits.push(files::BatchEdit {
                            path,
                            old: item
                                .get("old")
                                .and_then(|v| v.as_str())
                                .unwrap_or("")
                                .to_string(),
                            new: item
                                .get("new")
                                .and_then(|v| v.as_str())
                                .unwrap_or("")
                                .to_string(),
                            replace_all: item
                                .get("replace_all")
                                .and_then(|v| v.as_bool())
                                .unwrap_or(false),
                        }),
                        Err(e) => {
                            err = Some(e);
                            break;
                        }
                    }
                }
            }
            match err {
                Some(e) => {
                    let (status, code, text) = tool_error(&e);
                    {
                        let mut state = state_mutex.lock().unwrap();
                        state.log(tool, &summary, "invalid batch edit");
                        tl(&state, "tool", Some(tool), &summary, "invalid batch edit");
                    }
                    return Err(fail(status, code, text));
                }
                None => match files::batch_edit_preview(&edits) {
                    Ok(preview) => Some(preview),
                    Err(message) => {
                        let (status, code, text) = tool_error(&message);
                        {
                            let mut state = state_mutex.lock().unwrap();
                            state.log(tool, &summary, "invalid batch edit");
                            tl(&state, "tool", Some(tool), &summary, "invalid batch edit");
                        }
                        return Err(fail(status, code, text));
                    }
                },
            }
        } else if tool == "edit_file" {
            let (allowlist, agent_dir) = {
                let state = state_mutex.lock().unwrap();
                (state.config.allowlist.clone(), state.agent_dir.clone())
            };
            let raw_path = body.get("path").and_then(|v| v.as_str()).unwrap_or("");
            let old = body.get("old").and_then(|v| v.as_str()).unwrap_or("");
            let new = body.get("new").and_then(|v| v.as_str()).unwrap_or("");
            match files::check_path(&allowlist, &agent_dir, raw_path, false, mode == "turbo")
                .and_then(|path| {
                    files::edit_preview_opts(
                        &path,
                        old,
                        new,
                        body.get("replace_all")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(false),
                    )
                }) {
                Ok(preview) => Some(preview),
                Err(message) => {
                    let (status, code, text) = tool_error(&message);
                    let mut state = state_mutex.lock().unwrap();
                    state.log(tool, &summary, "invalid edit");
                    tl(&state, "tool", Some(tool), &summary, "invalid edit");
                    drop(state);
                    return Err(fail(status, code, text));
                }
            }
        } else {
            None
        };
        let preview = Some(match diff_preview {
            Some(diff) => format!("{}\ndiff preview:\n{diff}", card.full_text),
            None => card.full_text.clone(),
        });
        let timeout_secs: u64 = std::env::var("MUSE_PC_USE_APPROVAL_TIMEOUT_SECS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(APPROVAL_TIMEOUT_SECS_DEFAULT);
        let id = {
            let mut state = state_mutex.lock().unwrap();
            let waiting = state
                .pending
                .iter()
                .filter(|p| p.decision.is_none())
                .count();
            if waiting >= MAX_PENDING_APPROVALS {
                state.log(tool, &summary, "approval queue full");
                tl(
                    &state,
                    "approval",
                    Some(tool),
                    &summary,
                    "approval queue full",
                );
                drop(state);
                return Err(fail(
                    429,
                    "approval_queue_full",
                    format!(
                        "too many approval cards waiting ({MAX_PENDING_APPROVALS}), decide or wait for them to time out, then retry"
                    ),
                ));
            }
            let id = state.next_approval_id;
            state.next_approval_id += 1;
            state.pending.push(PendingApproval {
                id,
                tool: tool.to_string(),
                summary: summary.clone(),
                preview,
                pattern: card.pattern_display.clone(),
                decision: None,
                created_unix: now_unix(),
                timeout_secs,
                client_id: identity.id.clone(),
                client_name: identity.name.clone(),
            });
            state.log(tool, &summary, "waiting approval");
            id
        };
        register_session_template(id, tool, session_grant_template(tool, body));
        let approval_started = Instant::now();
        let deadline = Instant::now() + Duration::from_secs(timeout_secs);
        let decision = loop {
            std::thread::sleep(Duration::from_millis(200));
            if cancel
                .as_ref()
                .is_some_and(|f| f.load(std::sync::atomic::Ordering::SeqCst))
            {
                state_mutex.lock().unwrap().pending.retain(|p| p.id != id);
                break Some(false);
            }
            let mut state = state_mutex.lock().unwrap();
            if let Some(pos) = state.pending.iter().position(|p| p.id == id) {
                if let Some(decision) = state.pending[pos].decision {
                    state.pending.remove(pos);
                    break Some(decision);
                }
            } else {
                break Some(false);
            }
            if Instant::now() >= deadline {
                state.pending.retain(|p| p.id != id);
                break None;
            }
        };
        // The session decision handler consumes the template when
        // it grants one; drop any leftover on reject, timeout or
        // cancel so a stale card can never mint a grant later.
        let _ = take_session_template(id);
        APPROVAL_WAIT_MS
            .with(|cell| cell.set(cell.get() + approval_started.elapsed().as_millis() as u64));
        let mut state = state_mutex.lock().unwrap();
        match decision {
            Some(true) => {
                state.log(tool, &summary, "approved");
                tl(&state, "approval", Some(tool), &summary, "approved");
            }
            Some(false) => {
                state.log(tool, &summary, "rejected");
                tl(&state, "approval", Some(tool), &summary, "rejected");
                return Err(fail(
                    403,
                    "rejected",
                    "the user rejected this call".to_string(),
                ));
            }
            None => {
                state.log(tool, &summary, "approval timeout");
                tl(&state, "approval", Some(tool), &summary, "approval timeout");
                return Err(fail(
                    403,
                    "approval_timeout",
                    "no approval within the timeout".to_string(),
                ));
            }
        }
        drop(state);
        // The mode and rules can change while the card waits; a
        // kill switch to Observe or a new deny rule must not let
        // an approved mutating call through.
        let (mode_now, denied_now) = {
            let mut state = state_mutex.lock().unwrap();
            let mode_now = state.effective_mode();
            let denied_now = approval_gate(
                &mode_now,
                is_read,
                tool,
                body,
                &state.config.approval_rules,
                &[],
                now_unix(),
            ) == ApprovalGate::HardDeny
                || undo_target_denied(&state, tool, body);
            (mode_now, denied_now)
        };
        if denied_now {
            let mut state = state_mutex.lock().unwrap();
            state.log(tool, &summary, "denied by approval rule after approval");
            tl(
                &state,
                "tool",
                Some(tool),
                &summary,
                "denied by approval rule after approval",
            );
            drop(state);
            return Err(fail(
                403,
                "denied_by_rule",
                "a deny approval rule blocks this call, edit the rule in the dashboard".to_string(),
            ));
        }
        if mode_now == "observe" && !is_read {
            let mut state = state_mutex.lock().unwrap();
            state.log(tool, &summary, "denied observe mode after approval");
            tl(
                &state,
                "tool",
                Some(tool),
                &summary,
                "denied observe mode after approval",
            );
            drop(state);
            return Err(fail(
                403,
                "observe_mode",
                "Observe mode is read only, switch mode in the dashboard".to_string(),
            ));
        }
    }
    let (
        allowlist,
        agent_dir,
        terminal,
        term_session,
        jobs,
        watchers,
        port,
        mode_now,
        hooks_config,
        sandbox_level,
        sandbox_l3,
        diagnostics_config,
    ) = {
        let mut state = state_mutex.lock().unwrap();
        (
            state.config.allowlist.clone(),
            state.agent_dir.clone(),
            state.terminal.clone(),
            state.term_session.clone(),
            state.jobs.clone(),
            state.watchers.clone(),
            state.port,
            state.effective_mode(),
            state.config.hooks.clone(),
            state.config.sandbox_level.clone(),
            (
                state.config.sandbox_level3_offline_user.clone(),
                state.config.sandbox_level3_online_user.clone(),
                state.config.sandbox_level3_network.clone(),
            ),
            state.config.diagnostics.clone(),
        )
    };
    // Guide or Pause toggled during the card wait stops the
    // call here, before PreToolUse hooks run any shell command.
    {
        let mut state = state_mutex.lock().unwrap();
        if let Some(result) = safety_recheck(
            &mut state,
            identity,
            tool,
            body,
            &summary,
            is_read,
            needs_approval,
        ) {
            return result;
        }
    }
    let sandbox_policy = match sandbox_policy_for_config(
        &mode_now,
        &sandbox_level,
        &sandbox_l3.0,
        &sandbox_l3.1,
        &sandbox_l3.2,
    ) {
        Ok(policy) => policy,
        Err(message) => return Err(fail(500, "sandbox_config", message)),
    };
    // PreToolUse hooks (dashboard-configured only). A blocking
    // hook failure refuses the call before it runs.
    if hooks_config.has_enabled() {
        let payload =
            hooks::HookPayload::new(hooks::HookEvent::PreToolUse, tool, &summary, &mode_now);
        let report = hooks::run_hooks(&hooks_config, &payload, &agent_dir);
        for warning in &report.warnings {
            state_mutex.lock().unwrap().log(tool, &summary, warning);
        }
        if report.blocked {
            let reason = report
                .blocked_reason()
                .unwrap_or_else(|| "blocked by hook".to_string());
            let mut state = state_mutex.lock().unwrap();
            state.log(tool, &summary, "blocked by hook");
            tl(&state, "tool", Some(tool), &summary, "blocked by hook");
            drop(state);
            return Err(fail(403, "blocked_by_hook", reason));
        }
    }
    if is_gui_tool(tool) {
        touch_watch(state_mutex);
    }
    // Recheck after card and hooks: kill switch, Observe, guide
    // mode, Pause, a new deny rule or a revoked plan during the
    // wait stops the call.
    {
        let mut state = state_mutex.lock().unwrap();
        let mode_recheck = state.effective_mode();
        if deny_rule_blocks(tool, body, &state.config.approval_rules)
            || undo_target_denied(&state, tool, body)
        {
            state.log(tool, &summary, "denied by approval rule before run");
            drop(state);
            return Err(fail(
                403,
                "denied_by_rule",
                "a deny approval rule blocks this call".to_string(),
            ));
        }
        // Guide mode is in this recheck too: toggled on during
        // the card wait or while hooks ran, it turns the call
        // into a dry-run plan instead of executing it. Plan
        // budget below is not consumed for a planned call.
        if let Some(result) = safety_recheck(
            &mut state,
            identity,
            tool,
            body,
            &summary,
            is_read,
            needs_approval,
        ) {
            drop(state);
            return result;
        }
        if mode_recheck == "observe" && !is_read {
            state.log(tool, &summary, "denied observe mode before run");
            drop(state);
            return Err(fail(
                403,
                "observe_mode",
                "Observe mode is read only".to_string(),
            ));
        }
        if let Some(matched) = &plan_match {
            if state.plans.consume(matched, now_unix()) {
                state.log(
                    tool,
                    &summary,
                    &format!("covered by plan #{}", matched.plan_id),
                );
                tl(
                    &state,
                    "approval",
                    Some(tool),
                    &summary,
                    &format!("covered by plan #{}", matched.plan_id),
                );
            } else {
                state.log(tool, &summary, "plan no longer active");
                drop(state);
                return Err(fail(
                    403,
                    "plan_inactive",
                    "the covering plan was revoked, expired or exhausted".to_string(),
                ));
            }
        }
    }
    if tool == "screenshot" {
        touch_watch(state_mutex);
        // Answer from the frame buffer when it is fresh. This
        // runs after the recheck above: the buffer fast path
        // used to return before it, so a key revoked (or a
        // deny rule added) during the approval wait still got
        // a screenshot.
        let fresh_frame = {
            let state = state_mutex.lock().unwrap();
            state.frame_buffer.as_ref().and_then(|frame| {
                if frame.captured_at.elapsed() < Duration::from_millis(500) {
                    Some((frame.raw.clone(), frame.cursor))
                } else {
                    None
                }
            })
        };
        let fresh = fresh_frame.and_then(|(raw, cursor)| {
            #[cfg(windows)]
            let value = screenshot_value(&raw, cursor, body).ok().map(|mut v| {
                v["from_buffer"] = serde_json::json!(true);
                v
            });
            #[cfg(not(windows))]
            let value: Option<serde_json::Value> = None;
            value
        });
        if let Some(value) = fresh {
            let mut state = state_mutex.lock().unwrap();
            state.log(tool, &summary, "ok buffer");
            tl(&state, "tool", Some(tool), &summary, "ok buffer");
            drop(state);
            return Ok(value);
        }
    }
    // Timeline hooks around the actual run: checkpoint ids
    // before a file mutation (the diff after names the undo
    // point), screen thumbnails before and after a GUI
    // mutation when the opt-in is on.
    let checkpoints_before = if matches!(
        tool,
        "write_file" | "edit_file" | "batch_edit" | "delete_file" | "apply_patch"
    ) {
        Some(checkpoint_ids(&agent_dir))
    } else {
        None
    };
    let undo_checkpoint_id = match tool {
        "undo_to" => body.get("id").and_then(|v| v.as_str()).map(str::to_string),
        "undo_last" => checkpoint_ids(&agent_dir).into_iter().next(),
        _ => None,
    };
    let thumb_before = if gui_mutating(tool, body) {
        capture_thumb(&agent_dir, "before")
    } else {
        None
    };
    // Single-flight self-update: a second approved update
    // while one is downloading and swapping would race it on
    // the same files. The guard drops when this call returns.
    let _update_guard = if tool == "self_update" {
        match try_begin_update() {
            Some(guard) => Some(guard),
            None => {
                let mut state = state_mutex.lock().unwrap();
                state.log(tool, &summary, "update already in progress");
                drop(state);
                return Err(fail(
                    409,
                    "update_in_progress",
                    "a self-update is already running, wait for the agent to restart".to_string(),
                ));
            }
        }
    } else {
        None
    };
    // Control session (v1.1.0): first GUI action asks Allow
    // unless Turbo+persistent; takeover refuses GUI input.
    if safety::pausable(tool, body) && mode_now != "observe" {
        let turbo_persistent = state_mutex.lock().unwrap().config.turbo_persistent;
        if let Err((code, message)) = crate::overlay::ensure_session(&mode_now, turbo_persistent) {
            let mut state = state_mutex.lock().unwrap();
            state.log(tool, &summary, code);
            tl(&state, "tool", Some(tool), &summary, code);
            return Err(fail(409, code, message));
        }
        crate::overlay::note_action(tool, body);
    }
    let mut result = run_tool(
        tool,
        body,
        &allowlist,
        &agent_dir,
        mode_now == "turbo",
        &terminal,
        &term_session,
        &jobs,
        &watchers,
        port,
        &sandbox_policy,
    );
    // Post-edit syntax diagnostics: data in the response only,
    // never fails or rolls back the edit.
    if matches!(tool, "edit_file" | "batch_edit" | "apply_patch")
        && body
            .get("diagnostics")
            .and_then(|v| v.as_bool())
            .unwrap_or(true)
    {
        if let Ok(value) = &mut result {
            let mut paths: Vec<std::path::PathBuf> = Vec::new();
            match tool {
                "edit_file" => {
                    if let Some(raw) = body.get("path").and_then(|v| v.as_str()) {
                        if let Ok(p) = files::check_path(
                            &allowlist,
                            &agent_dir,
                            raw,
                            false,
                            mode_now == "turbo",
                        ) {
                            paths.push(p);
                        }
                    }
                }
                "batch_edit" => {
                    if let Some(items) = body.get("edits").and_then(|v| v.as_array()) {
                        for item in items {
                            if let Some(raw) = item.get("path").and_then(|v| v.as_str()) {
                                if let Ok(p) = files::check_path(
                                    &allowlist,
                                    &agent_dir,
                                    raw,
                                    false,
                                    mode_now == "turbo",
                                ) {
                                    paths.push(p);
                                }
                            }
                        }
                    }
                }
                _ => {
                    if let Some(written) = value.get("written").and_then(|v| v.as_array()) {
                        let root = body.get("path").and_then(|v| v.as_str()).unwrap_or("");
                        for item in written {
                            if let Some(rel) = item.as_str() {
                                let raw =
                                    if std::path::Path::new(rel).is_absolute() || root.is_empty() {
                                        rel.to_string()
                                    } else {
                                        format!("{root}\\{rel}")
                                    };
                                if let Ok(p) = files::check_path(
                                    &allowlist,
                                    &agent_dir,
                                    &raw,
                                    false,
                                    mode_now == "turbo",
                                ) {
                                    paths.push(p);
                                }
                            }
                        }
                    }
                }
            }
            if let Some(diag) = diagnostics::diagnose(&diagnostics_config, &paths, &sandbox_policy)
            {
                value["diagnostics"] = diag;
            }
        }
    }
    // PostToolUse hooks: warn only, never block the result.
    if hooks_config.has_enabled() {
        let outcome = if result.is_ok() { "ok" } else { "error" };
        let payload =
            hooks::HookPayload::new(hooks::HookEvent::PostToolUse, tool, &summary, &mode_now)
                .with_outcome(outcome);
        let report = hooks::run_hooks(&hooks_config, &payload, &agent_dir);
        for warning in &report.warnings {
            state_mutex.lock().unwrap().log(tool, &summary, warning);
        }
    }
    let thumb_after = if thumb_before.is_some() || gui_mutating(tool, body) {
        capture_thumb(&agent_dir, "after")
    } else {
        None
    };
    let checkpoint_id = undo_checkpoint_id.or_else(|| {
        checkpoints_before
            .as_deref()
            .and_then(|before| new_checkpoint_id(&agent_dir, before))
    });
    let kind = if matches!(tool, "undo_last" | "undo_to") {
        "checkpoint"
    } else {
        "tool"
    };
    // Health is polled by clients and the dashboard; recording
    // every poll would evict real actions from the timeline cap.
    let record_timeline = tool != "health";
    match result {
        Ok(value) => {
            let mut state = state_mutex.lock().unwrap();
            state.log(tool, &summary, "ok");
            if record_timeline {
                timeline::record(
                    &state.agent_dir,
                    kind,
                    Some(tool),
                    &summary,
                    "ok",
                    checkpoint_id.as_deref(),
                    thumb_before.as_deref(),
                    thumb_after.as_deref(),
                );
            }
            Ok(value)
        }
        Err(message) => {
            let mut state = state_mutex.lock().unwrap();
            state.log(tool, &summary, "error");
            if record_timeline {
                timeline::record(
                    &state.agent_dir,
                    kind,
                    Some(tool),
                    &summary,
                    "error",
                    checkpoint_id.as_deref(),
                    thumb_before.as_deref(),
                    thumb_after.as_deref(),
                );
            }
            drop(state);
            let (status, code, message) = tool_error(&message);
            Err(fail(status, code, message))
        }
    }
}

/// MCP Streamable HTTP endpoint. Same pairing key, same tool
/// execution path as REST; Origin validation for DNS rebinding;
/// the dashboard host guard already limited remote traffic to
/// /v1/* and /mcp. Stateless: no Mcp-Session-Id is issued, every
/// POST stands alone, GET gets 405 because no server stream is
/// offered.
pub(crate) fn handle_mcp(
    state_mutex: &std::sync::Arc<Mutex<State>>,
    request: &HttpRequest,
    body_text: &str,
) -> HttpResponse {
    let respond = |status: u16, body: String| json_response(status, body);
    if !mcp::origin_valid(
        header_value(request, "origin"),
        header_value(request, "host"),
    ) {
        return respond(
            403,
            mcp::rpc_error(serde_json::Value::Null, -32000, "invalid Origin").to_string(),
        );
    }
    let identity = {
        let mut state = state_mutex.lock().unwrap();
        match check_auth(&mut state, request) {
            Ok(identity) => identity,
            Err((status, _)) => {
                state.log("auth", "/mcp", &format!("denied {status}"));
                drop(state);
                auth_failure_delay(status);
                return respond(
                    status,
                    mcp::rpc_error(serde_json::Value::Null, -32001, "bad or missing API key")
                        .to_string(),
                );
            }
        }
    };
    if request.method != "POST" {
        let mut resp = json_response(
            405,
            mcp::rpc_error(
                serde_json::Value::Null,
                -32000,
                "method not allowed, POST only",
            )
            .to_string(),
        );
        resp.headers.push(("Allow".into(), "POST".into()));
        return resp;
    }
    let message: serde_json::Value = match serde_json::from_str(body_text) {
        Ok(v) => v,
        Err(e) => {
            return respond(
                400,
                mcp::rpc_error(
                    serde_json::Value::Null,
                    -32700,
                    &format!("parse error: {e}"),
                )
                .to_string(),
            );
        }
    };
    let Some(obj) = message.as_object() else {
        return respond(
            400,
            mcp::rpc_error(serde_json::Value::Null, -32600, "invalid request").to_string(),
        );
    };
    let id = obj.get("id").cloned();
    let rpc_method = obj.get("method").and_then(|v| v.as_str()).unwrap_or("");
    if obj.get("jsonrpc").and_then(|v| v.as_str()) != Some("2.0") || rpc_method.is_empty() {
        return respond(
            400,
            mcp::rpc_error(
                id.unwrap_or(serde_json::Value::Null),
                -32600,
                "invalid request",
            )
            .to_string(),
        );
    }
    // Notifications are acknowledged and never dispatch anything,
    // so a tools/call without an id runs no tool.
    if id.is_none() {
        if rpc_method == "notifications/cancelled" {
            if let Some(request_id) = obj.get("params").and_then(|p| p.get("requestId")) {
                request_cancel(&identity.id, request_id);
            }
        }
        return HttpResponse::empty(202);
    }
    let id = id.unwrap();
    // Transport metadata headers, when present, must agree with the
    // body. Absent headers mean a legacy client and are accepted.
    if let Some(header_method) = header_value(request, "mcp-method") {
        if header_method != rpc_method {
            return respond(
                400,
                mcp::rpc_error(id, -32000, "Mcp-Method header does not match body").to_string(),
            );
        }
    }
    if let Some(version) = header_value(request, "mcp-protocol-version").map(|v| v.to_string()) {
        if !mcp::SUPPORTED_VERSIONS.contains(&version.as_str())
            && rpc_method != "initialize"
            && rpc_method != "server/discover"
        {
            return respond(
                400,
                mcp::rpc_error(
                    id,
                    -32000,
                    &format!(
                        "unsupported protocol version {version}, supported: {}",
                        mcp::SUPPORTED_VERSIONS.join(", ")
                    ),
                )
                .to_string(),
            );
        }
    }
    let params = obj
        .get("params")
        .cloned()
        .unwrap_or_else(|| serde_json::json!({}));
    match rpc_method {
        "initialize" => {
            let requested = params.get("protocolVersion").and_then(|v| v.as_str());
            respond(
                200,
                mcp::rpc_result(id, mcp::initialize_result(requested, VERSION)).to_string(),
            )
        }
        "server/discover" => {
            respond(
                200,
                mcp::rpc_result(id, mcp::discover_result(VERSION)).to_string(),
            )
        }
        "ping" => {
            respond(200, mcp::rpc_result(id, serde_json::json!({})).to_string())
        }
        "tools/list" => {
            respond(
                200,
                mcp::rpc_result(id, serde_json::json!({"tools": mcp::tool_definitions().into_iter().filter(|tool| identity.allows_tool_name(tool["name"].as_str().unwrap_or(""))).collect::<Vec<_>>()}))
                    .to_string(),
            )
        }
        "resources/list" => {
            respond(
                200,
                mcp::rpc_result(
                    id,
                    serde_json::json!({"resources": mcp::resource_definitions()}),
                )
                .to_string(),
            )
        }
        "resources/templates/list" => {
            respond(
                200,
                mcp::rpc_result(
                    id,
                    serde_json::json!({"resourceTemplates": mcp::resource_templates()}),
                )
                .to_string(),
            )
        }
        "resources/read" => {
            let uri = params.get("uri").and_then(|v| v.as_str()).unwrap_or("");
            let request = match mcp::parse_resource_uri(uri) {
                Ok(r) => r,
                Err(e) => return respond(200, mcp::rpc_error(id, -32602, &e).to_string()),
            };
            let result = match request {
                mcp::ResourceRequest::Health => {
                    execute_tool(state_mutex, &identity, "health", &serde_json::json!({}))
                        .map(|v| mcp::text_resource(uri, "application/json", v.to_string()))
                }
                mcp::ResourceRequest::History => execute_tool(
                    state_mutex,
                    &identity,
                    "history",
                    &serde_json::json!({"limit": 50}),
                )
                .map(|v| mcp::text_resource(uri, "application/json", v.to_string())),
                mcp::ResourceRequest::Checkpoints => execute_tool(
                    state_mutex,
                    &identity,
                    "checkpoint_list",
                    &serde_json::json!({}),
                )
                .map(|v| mcp::text_resource(uri, "application/json", v.to_string())),
                mcp::ResourceRequest::Jobs => {
                    execute_tool(state_mutex, &identity, "job_list", &serde_json::json!({}))
                        .map(|v| mcp::text_resource(uri, "application/json", v.to_string()))
                }
                mcp::ResourceRequest::Screenshot => {
                    execute_tool(state_mutex, &identity, "screenshot", &serde_json::json!({})).map(
                        |v| {
                            mcp::blob_resource(
                                uri,
                                "image/jpeg",
                                v.get("image_base64")
                                    .and_then(|x| x.as_str())
                                    .unwrap_or("")
                                    .to_string(),
                            )
                        },
                    )
                }
                mcp::ResourceRequest::File(path) => execute_tool(
                    state_mutex,
                    &identity,
                    "read_file",
                    &serde_json::json!({"path": path}),
                )
                .map(|v| {
                    mcp::text_resource(
                        uri,
                        "text/plain",
                        v.get("text")
                            .and_then(|x| x.as_str())
                            .unwrap_or("")
                            .to_string(),
                    )
                }),
            };
            respond(
                200,
                match result {
                    Ok(v) => mcp::rpc_result(id, v).to_string(),
                    Err(f) => mcp::rpc_error(id, -32000, &format!("{}: {}", f.code, f.message))
                        .to_string(),
                },
            )
        }
        "tools/call" => {
            let name = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
            if tool_is_read(name).is_none() {
                return respond(
                    200,
                    mcp::rpc_error(id, -32602, &format!("unknown tool: {name}")).to_string(),
                );
            }
            let arguments = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| serde_json::json!({}));
            if !arguments.is_object() {
                return respond(
                    200,
                    mcp::rpc_error(id, -32602, "arguments must be an object").to_string(),
                );
            }
            match execute_tool(state_mutex, &identity, name, &arguments) {
                Ok(value) => {
                    schedule_exit_if_updated(name, &value);
                    respond(
                        200,
                        mcp::rpc_result(id, mcp::tool_result_content(name, value)).to_string(),
                    )
                }
                Err(failure) => {
                    respond(
                        200,
                        mcp::rpc_result(
                            id,
                            mcp::tool_error_content(&format!(
                                "{}: {}",
                                failure.code, failure.message
                            )),
                        )
                        .to_string(),
                    )
                }
            }
        }
        _ => {
            respond(
                404,
                mcp::rpc_error(id, -32601, &format!("method not found: {rpc_method}")).to_string(),
            )
        }
    }
}

/// Listener entry point: classify the transport from the
/// listener context, then dispatch. Relay traffic must use
/// handle_with_origin with TransportOrigin::Relay instead, so
/// its origin comes from code, not from forwarded headers.
#[cfg(test)]
pub(crate) fn handle(
    state_mutex: &std::sync::Arc<Mutex<State>>,
    request: &HttpRequest,
) -> HttpResponse {
    let port = state_mutex.lock().unwrap().port;
    let origin = classify_listener_request(request, port);
    handle_with_origin(state_mutex, request, origin)
}

pub(crate) fn handle_with_origin(
    state_mutex: &std::sync::Arc<Mutex<State>>,
    request: &HttpRequest,
    origin: TransportOrigin,
) -> HttpResponse {
    let method = request.method.as_str();
    let path = request.url.split('?').next().unwrap_or("").to_string();
    let body_text = if method == "POST" {
        request.body.clone()
    } else {
        String::new()
    };

    // Dashboard routes exist only on the local transport,
    // whatever Host or Origin headers the request carries.
    // Remote API and relay traffic may reach /v1/* and /mcp.
    if !origin.may_reach_path(&path) {
        return json_response(404, error_json("not_found", "no such route", false));
    }

    if path == "/mcp" {
        return handle_mcp(state_mutex, request, &body_text);
    }

    // Dashboard, local transport only (guard above), plus CSRF
    // and same-origin checks on writes.
    if method == "GET" && path == "/" && origin.may_reach_dashboard() {
        let mut state = state_mutex.lock().unwrap();
        expire_shown_keys(&mut state);
        let notice = query_value(&request.url, "dashboard_write")
            .filter(|v| v == "forbidden")
            .map(|_| "That dashboard action was rejected (origin or CSRF check). Reload the page and try again; nothing was applied.");
        return HttpResponse::html(dashboard_html_notice(&mut state, notice));
    }
    // Timeline replay, local dashboard only: the guard above
    // already 404s relay and remote traffic on /dashboard/*,
    // the explicit origin check keeps that true if routes move.
    if method == "GET" && path == "/dashboard/timeline.json" && origin.may_reach_dashboard() {
        let agent_dir = state_mutex.lock().unwrap().agent_dir.clone();
        let limit = query_value(&request.url, "limit")
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(200);
        let since = query_value(&request.url, "since").and_then(|v| v.parse::<u64>().ok());
        let (events, degraded) = timeline::read(&agent_dir, limit, since);
        return json_response(
            200,
            serde_json::json!({"events": events, "degraded": degraded}).to_string(),
        );
    }
    if method == "GET" && origin.may_reach_dashboard() {
        if let Some(name) = path.strip_prefix("/dashboard/thumb/") {
            let agent_dir = state_mutex.lock().unwrap().agent_dir.clone();
            // HttpResponse bodies are text; the JPEG crosses as
            // base64 with a marker header and axum_handler
            // decodes it back to bytes. Relay and remote
            // traffic never reach this route (guard above).
            return match timeline::read_thumb(&agent_dir, &url_decode(name)) {
                Some(bytes) => {
                    use base64::Engine;
                    HttpResponse {
                        status: 200,
                        headers: vec![
                            ("Content-Type".into(), "image/jpeg".into()),
                            ("X-Timeline-Thumb-Base64".into(), "1".into()),
                            ("Cache-Control".into(), "no-store".into()),
                        ],
                        body: base64::engine::general_purpose::STANDARD.encode(bytes),
                    }
                }
                None => json_response(404, error_json("not_found", "no such thumbnail", false)),
            };
        }
    }
    // Setup wizard live re-probe, local dashboard only like the
    // page itself: step state, hostname, mode, key_state. The
    // pairing key itself is never in this body.
    if method == "GET" && path == "/dashboard/setup.json" && origin.may_reach_dashboard() {
        let mut state = state_mutex.lock().unwrap();
        expire_shown_keys(&mut state);
        return json_response(200, setup_state_json(&mut state).to_string());
    }
    if method == "POST" && path.starts_with("/dashboard/") && origin.may_reach_dashboard() {
        // timeline-undo takes a JSON body {checkpoint_id, csrf};
        // every other dashboard write is a form. The CSRF and
        // same-origin check itself is the shared one either way.
        let undo_json: Option<serde_json::Value> = if path == "/dashboard/timeline-undo" {
            serde_json::from_str(&body_text).ok()
        } else {
            None
        };
        let check_form = match &undo_json {
            Some(value) => format!(
                "csrf={}",
                value.get("csrf").and_then(|v| v.as_str()).unwrap_or("")
            ),
            None => body_text.clone(),
        };
        // Clone the few fields the checks need, then release
        // the State lock: owner PIN hashing is 100k SHA-256
        // rounds and must not stall every other request behind
        // the global lock. The precomputed results are only
        // trusted after re-locking if the stored PIN hash is
        // unchanged; a PIN changed in between fails closed.
        let (port, csrf_token, pin_salt, pin_hash) = {
            let state = state_mutex.lock().unwrap();
            (
                state.port,
                state.csrf_token.clone(),
                state.config.owner_pin_salt.clone(),
                state.config.owner_pin_hash.clone(),
            )
        };
        if let Err((status, body)) =
            check_dashboard_write_parts(port, &csrf_token, request, &check_form)
        {
            // A browser form must never land on a raw JSON page;
            // fetch callers keep their 403 JSON so success logic
            // never runs on a rejection.
            let is_fetch = path == "/dashboard/timeline-undo"
                || header_value(request, "sec-fetch-mode")
                    .map(|v| !v.trim().eq_ignore_ascii_case("navigate"))
                    .unwrap_or(false)
                || header_value(request, "accept")
                    .map(|v| v.contains("application/json"))
                    .unwrap_or(false);
            {
                let mut state = state_mutex.lock().unwrap();
                state.log("dashboard", &format!("write rejected {path}"), "error");
            }
            if is_fetch {
                return json_response(status, body);
            }
            return HttpResponse::redirect("/?dashboard_write=forbidden");
        }
        let pin_matches = |pin: &str| {
            !pin_hash.is_empty()
                && constant_time_eq(
                    owner_pin_hash(&pin_salt, pin).as_bytes(),
                    pin_hash.as_bytes(),
                )
        };
        let presented_pin_valid =
            pin_matches(&form_value(&body_text, "owner_pin").unwrap_or_default());
        let current_pin_valid =
            pin_matches(&form_value(&body_text, "current_pin").unwrap_or_default());
        // A replacement PIN hash is also precomputed here, with
        // its fresh salt, for the owner-pin branch below.
        let new_pin_prepared: Option<Result<(String, String), String>> =
            if path == "/dashboard/owner-pin" {
                let new_pin = form_value(&body_text, "new_pin").unwrap_or_default();
                if valid_owner_pin(&new_pin) {
                    Some(random_hex(16).map(|salt| {
                        let hash = owner_pin_hash(&salt, &new_pin);
                        (salt, hash)
                    }))
                } else {
                    None
                }
            } else {
                None
            };
        let mut state = state_mutex.lock().unwrap();
        expire_shown_keys(&mut state);
        let pin_unchanged =
            state.config.owner_pin_hash == pin_hash && state.config.owner_pin_salt == pin_salt;
        let presented_pin_valid = presented_pin_valid && pin_unchanged;
        let current_pin_valid = current_pin_valid && pin_unchanged;
        // Owner PIN, when set, also gates privilege-raising
        // dashboard writes: unlock once in the PIN panel, valid
        // five minutes. Safe-direction writes (kill, stop,
        // reject, observe, revoke) never need it.
        let pin_privilege_write = matches!(
            path.as_str(),
            "/dashboard/turbo-persistent"
                | "/dashboard/elevated"
                | "/dashboard/approval-rules"
                | "/dashboard/allowlist-add"
                | "/dashboard/sandbox"
                | "/dashboard/hooks"
                | "/dashboard/client-keys-create"
                | "/dashboard/rotate-key"
                | "/dashboard/relay"
                | "/dashboard/relay-sealed-generate"
                | "/dashboard/relay-sealed-only"
                | "/dashboard/tunnel"
                | "/dashboard/autostart"
                | "/dashboard/update"
                | "/dashboard/timeline-undo"
        ) || (path == "/dashboard/mode"
            && form_value(&body_text, "mode").as_deref() != Some("observe"))
            // Resume and guide-off re-enable execution, so they
            // are privilege writes; Pause and guide-on are safe
            // direction and never need the PIN.
            || ((path == "/dashboard/pause" || path == "/dashboard/guide")
                && form_value(&body_text, "enabled").as_deref() != Some("1"))
            || (path == "/dashboard/control"
                && matches!(
                    form_value(&body_text, "action").as_deref(),
                    Some("allow") | Some("return")
                ))
            || (path == "/dashboard/control"
                && form_value(&body_text, "action").as_deref() == Some("overlay")
                && form_value(&body_text, "enabled").as_deref() != Some("1"))
            // Hiding the control pill removes a safety notice,
            // same PIN treatment as disabling the overlay;
            // showing it again is free.
            || (path == "/dashboard/control"
                && form_value(&body_text, "action").as_deref() == Some("control_pill")
                && form_value(&body_text, "enabled").as_deref() != Some("1"));
        let pin_unlocked = state
            .owner_pin_unlocked_until
            .map(|until| Instant::now() < until)
            .unwrap_or(false);
        if pin_privilege_write && !state.config.owner_pin_hash.is_empty() && !pin_unlocked {
            state.log(
                "dashboard",
                "privilege write blocked: unlock owner pin first",
                "error",
            );
            return HttpResponse::redirect("/");
        }
        match path.as_str() {
            "/dashboard/mode" => {
                if let Some(mode) = form_value(&body_text, "mode")
                    .filter(|m| ["observe", "approve", "auto", "turbo"].contains(&m.as_str()))
                {
                    let mut config = state.config.clone();
                    config.turbo_until = if mode == "turbo" {
                        form_value(&body_text, "turbo_minutes")
                            .and_then(|v| v.parse::<u64>().ok())
                            .map(|minutes| {
                                SystemTime::now()
                                    .duration_since(UNIX_EPOCH)
                                    .map(|d| d.as_secs() + minutes * 60)
                                    .unwrap_or(0)
                            })
                    } else {
                        None
                    };
                    config.mode = mode.clone();
                    // Observe is the safe direction and applies
                    // in memory even if the save fails, with the
                    // failure logged as an error. Raising the
                    // mode is save-then-commit: an unsaved Turbo
                    // must not run now and vanish on restart.
                    match save_or_notice(&mut state, &config) {
                        Ok(()) => {
                            state.config = config;
                            state.log("dashboard", &format!("mode={mode}"), "ok");
                            tl(&state, "mode", None, &format!("mode={mode}"), "ok");
                        }
                        Err(e) if mode == "observe" => {
                            state.config = config;
                            state.log(
                                "dashboard",
                                &format!("mode=observe in memory, config not saved: {e}"),
                                "error",
                            );
                            tl(
                                &state,
                                "mode",
                                None,
                                "mode=observe, config not saved",
                                "error",
                            );
                        }
                        Err(e) => {
                            state.log(
                                "dashboard",
                                &format!("mode={mode} not applied, config not saved: {e}"),
                                "error",
                            );
                        }
                    }
                    if state.config.mode == "observe" && mode == "observe" {
                        bump_batch_epoch();
                        state.session_approvals.clear();
                        state.plans.revoke_all(now_unix());
                        state.term_session.stop_all();
                        state.jobs.cancel_all();
                        state.watchers.stop_all();
                    } else if mode != "observe" && state.config.mode == mode {
                        // Applied non-Observe change: sessions
                        // spawned under the old policy retire.
                        invalidate_stale_term_sessions(&mut state, "mode change");
                    }
                    refresh_readiness(&mut state);
                }
            }
            "/dashboard/kill" => {
                apply_kill_switch(&mut state, "dashboard");
            }
            "/dashboard/pause" => {
                let enabled = form_value(&body_text, "enabled").as_deref() == Some("1");
                // Persisted: a restart restores the pause.
                // Pause-on applies in memory even if the save
                // fails (safe direction, error logged); Resume
                // is save-then-commit.
                let mut config = state.config.clone();
                config.paused = enabled;
                let label = if enabled {
                    "gui input paused"
                } else {
                    "gui input resumed"
                };
                match save_or_notice(&mut state, &config) {
                    Ok(()) => {
                        state.config = config;
                        state.paused = enabled;
                        state.log("dashboard", label, "ok");
                        tl(
                            &state,
                            "mode",
                            None,
                            if enabled { "paused" } else { "resumed" },
                            "ok",
                        );
                    }
                    Err(e) if enabled => {
                        state.config = config;
                        state.paused = true;
                        state.log(
                            "dashboard",
                            &format!("gui input paused in memory, config not saved: {e}"),
                            "error",
                        );
                        tl(&state, "mode", None, "paused, config not saved", "error");
                    }
                    Err(e) => {
                        state.log(
                            "dashboard",
                            &format!("resume not applied, config not saved: {e}"),
                            "error",
                        );
                    }
                }
                if state.paused && enabled {
                    // Stop a running batch between actions too.
                    bump_batch_epoch();
                }
                refresh_readiness(&mut state);
            }
            "/dashboard/control" => {
                match form_value(&body_text, "action").as_deref() {
                    Some("allow") => crate::overlay::allow(),
                    Some("deny") => crate::overlay::deny(),
                    Some("take") => crate::overlay::take_control(),
                    Some("return") => crate::overlay::return_control(),
                    Some("overlay") => {
                        let enabled = form_value(&body_text, "enabled").as_deref() == Some("1");
                        let mut config = state.config.clone();
                        config.overlay_enabled = enabled;
                        if save_or_notice(&mut state, &config).is_ok() {
                            state.config = config;
                            crate::overlay::set_enabled(enabled);
                        }
                    }
                    Some("control_pill") => {
                        let show = form_value(&body_text, "enabled").as_deref() == Some("1");
                        let mut config = state.config.clone();
                        config.control_pill_never_show = !show;
                        if save_or_notice(&mut state, &config).is_ok() {
                            state.config = config;
                            crate::overlay::set_never_show(!show);
                        }
                    }
                    _ => {}
                }
                state.log("dashboard", "control session updated", "ok");
            }
            "/dashboard/guide" => {
                let enabled = form_value(&body_text, "enabled").as_deref() == Some("1");
                // Persisted: a restart restores guide mode.
                // Guide-on applies in memory even if the save
                // fails (safe direction, error logged); guide
                // off re-enables execution and is
                // save-then-commit.
                let mut config = state.config.clone();
                config.guide_mode = enabled;
                let label = if enabled {
                    "guide mode on, mutating calls are dry-run plans"
                } else {
                    "guide mode off"
                };
                match save_or_notice(&mut state, &config) {
                    Ok(()) => {
                        state.config = config;
                        state.guide_mode = enabled;
                        state.log("dashboard", label, "ok");
                        tl(
                            &state,
                            "mode",
                            None,
                            if enabled {
                                "guide mode on"
                            } else {
                                "guide mode off"
                            },
                            "ok",
                        );
                    }
                    Err(e) if enabled => {
                        state.config = config;
                        state.guide_mode = true;
                        state.log(
                            "dashboard",
                            &format!("guide mode on in memory, config not saved: {e}"),
                            "error",
                        );
                        tl(
                            &state,
                            "mode",
                            None,
                            "guide mode on, config not saved",
                            "error",
                        );
                    }
                    Err(e) => {
                        state.log(
                            "dashboard",
                            &format!("guide mode off not applied, config not saved: {e}"),
                            "error",
                        );
                    }
                }
                if state.guide_mode && enabled {
                    // Stop a running batch between actions too,
                    // same as Pause: guide-on means nothing more
                    // executes, including an approved batch.
                    bump_batch_epoch();
                }
                refresh_readiness(&mut state);
            }
            "/dashboard/turbo-persistent" => {
                let enabled = form_value(&body_text, "enabled").as_deref() == Some("1");
                let mut config = state.config.clone();
                config.turbo_persistent = enabled;
                if enabled {
                    config.mode = "turbo".to_string();
                    config.turbo_until = None;
                }
                // On raises privilege: save-then-commit. Off is
                // the safe direction and applies in memory even
                // if the save fails, with the error logged.
                let label = format!("turbo-persistent={}", if enabled { "on" } else { "off" });
                match save_or_notice(&mut state, &config) {
                    Ok(()) => {
                        state.config = config;
                        state.log("dashboard", &label, "ok");
                        tl(&state, "mode", None, &label, "ok");
                    }
                    Err(e) if !enabled => {
                        state.config = config;
                        state.log(
                            "dashboard",
                            &format!("{label} in memory, config not saved: {e}"),
                            "error",
                        );
                        tl(&state, "mode", None, &label, "error");
                    }
                    Err(e) => {
                        state.log(
                            "dashboard",
                            &format!("{label} not applied, config not saved: {e}"),
                            "error",
                        );
                    }
                }
                if state.config.turbo_persistent == enabled {
                    invalidate_stale_term_sessions(&mut state, "turbo-persistent toggle");
                }
                refresh_readiness(&mut state);
            }
            "/dashboard/elevated" => {
                let enabled = form_value(&body_text, "enabled").as_deref() == Some("1");
                let mut config = state.config.clone();
                config.elevated_opt_in = enabled;
                // Save-then-commit, and no relaunch at all when
                // the opt-in could not be persisted.
                let saved = match save_or_notice(&mut state, &config) {
                    Ok(()) => {
                        state.config = config;
                        state.log(
                            "dashboard",
                            &format!("elevated-opt-in={}", if enabled { "on" } else { "off" }),
                            "ok",
                        );
                        true
                    }
                    Err(e) => {
                        state.log(
                            "dashboard",
                            &format!("elevated opt-in not applied, config not saved: {e}"),
                            "error",
                        );
                        false
                    }
                };
                if saved {
                    // Relaunch only when the current token does not match
                    // the choice. UAC cancel keeps this agent running and
                    // the flag stays as the recorded opt-in.
                    #[cfg(windows)]
                    {
                        let want = enabled;
                        if want != win::is_elevated() {
                            // Pause the watchdog across the relaunch so
                            // it does not race the new agent for the port.
                            watchdog::request_grace(&state.agent_dir);
                            let result = if want {
                                win::relaunch_elevated()
                            } else {
                                win::relaunch_normal()
                            };
                            match result {
                                Ok(()) => {
                                    state.log(
                                        "dashboard",
                                        "elevated relaunch started, exiting",
                                        "ok",
                                    );
                                    std::thread::spawn(|| {
                                        std::thread::sleep(Duration::from_millis(700));
                                        std::process::exit(0);
                                    });
                                }
                                Err(message) => {
                                    state.log(
                                        "dashboard",
                                        "elevated relaunch",
                                        &format!("error {message}"),
                                    );
                                }
                            }
                        }
                    }
                }
            }
            "/dashboard/owner-pin" => {
                let new_pin = form_value(&body_text, "new_pin").unwrap_or_default();
                let remove = form_value(&body_text, "decision").as_deref() == Some("remove");
                let unlock = form_value(&body_text, "decision").as_deref() == Some("unlock");
                let locked = state
                    .owner_pin_locked_until
                    .map(|t| t > Instant::now())
                    .unwrap_or(false);
                if locked {
                    state.log("dashboard", "owner pin locked", "error");
                } else if !state.config.owner_pin_hash.is_empty() && !current_pin_valid {
                    state.owner_pin_failures += 1;
                    if state.owner_pin_failures >= 5 {
                        state.owner_pin_locked_until =
                            Some(Instant::now() + Duration::from_secs(300));
                        state.owner_pin_failures = 0;
                    }
                    state.log("dashboard", "owner pin change rejected", "error");
                } else if unlock {
                    state.owner_pin_failures = 0;
                    state.owner_pin_unlocked_until =
                        Some(Instant::now() + Duration::from_secs(300));
                    state.log("dashboard", "owner pin unlocked for 5 minutes", "ok");
                } else if remove {
                    let mut config = state.config.clone();
                    config.owner_pin_salt.clear();
                    config.owner_pin_hash.clear();
                    match save_config(&state.config_path.clone(), &config) {
                        Ok(()) => {
                            state.config = config;
                            state.owner_pin_unlocked_until = None;
                            state.log("dashboard", "owner pin removed", "ok");
                        }
                        Err(e) => state.log(
                            "dashboard",
                            "owner pin remove",
                            &format!("error could not save config: {e}"),
                        ),
                    }
                } else if valid_owner_pin(&new_pin) {
                    match new_pin_prepared.clone() {
                        Some(Ok((salt, hash))) => {
                            let mut config = state.config.clone();
                            config.owner_pin_hash = hash;
                            config.owner_pin_salt = salt;
                            match save_config(&state.config_path.clone(), &config) {
                                Ok(()) => {
                                    state.config = config;
                                    state.owner_pin_failures = 0;
                                    state.owner_pin_unlocked_until =
                                        Some(Instant::now() + Duration::from_secs(300));
                                    state.log("dashboard", "owner pin set", "ok");
                                }
                                Err(e) => state.log(
                                    "dashboard",
                                    "owner pin set",
                                    &format!("error could not save config: {e}"),
                                ),
                            }
                        }
                        Some(Err(e)) => {
                            state.log("dashboard", "owner pin set", &format!("error {e}"))
                        }
                        None => {
                            state.log("dashboard", "owner pin set", "error pin hash not prepared")
                        }
                    }
                } else {
                    state.log(
                        "dashboard",
                        "owner pin rejected: use 6-64 chars, no spaces",
                        "error",
                    );
                }
            }
            "/dashboard/approve" => {
                let id = form_value(&body_text, "id").and_then(|v| v.parse::<u64>().ok());
                let decision = form_value(&body_text, "decision").unwrap_or_default();
                let pin_locked = state
                    .owner_pin_locked_until
                    .map(|t| t > Instant::now())
                    .unwrap_or(false);
                let pin_ok = decision == "reject"
                    || state.config.owner_pin_hash.is_empty()
                    || (!pin_locked && (pin_unlocked || presented_pin_valid));
                if pin_ok && decision != "reject" {
                    state.owner_pin_failures = 0;
                }
                if !pin_ok {
                    state.owner_pin_failures += 1;
                    if state.owner_pin_failures >= 5 {
                        state.owner_pin_locked_until =
                            Some(Instant::now() + Duration::from_secs(300));
                        state.owner_pin_failures = 0;
                    }
                    state.log("dashboard", "approval owner pin rejected", "error");
                }
                if pin_ok {
                    if let Some(id) = id {
                        let pending = state
                            .pending
                            .iter()
                            .find(|p| p.id == id)
                            .map(|p| (p.tool.clone(), p.client_id.clone(), p.decision));
                        if let Some((tool, client_id, existing)) = pending {
                            if existing.is_some() {
                                // One decision per card, final. A
                                // second submit (double click, a
                                // reject after a session grant, a
                                // session click after a reject)
                                // changes nothing and mints no
                                // grant.
                                state.log(
                                    "dashboard",
                                    &format!("approval {tool} {decision} ignored, already decided"),
                                    "error",
                                );
                            } else {
                                // A session grant comes from the template
                                // registered when the card was created,
                                // never from card text. Calls with no
                                // template (interpreters, term_send,
                                // destructive, batch, text entry) approve
                                // once even if the session button is hit.
                                let template = take_session_template(id)
                                    .filter(|(template_tool, _)| template_tool == &tool)
                                    .map(|(_, template)| template);
                                let mut log_decision = decision.clone();
                                let grant = if decision == "session" {
                                    match template {
                                        Some(template) => Some(encode_session_grant(
                                            &template,
                                            now_unix() + SESSION_APPROVAL_TTL_SECS,
                                        )),
                                        None => {
                                            log_decision = "session-unavailable-once".to_string();
                                            None
                                        }
                                    }
                                } else {
                                    None
                                };
                                // Decision and grant land together
                                // under this one lock hold: no
                                // observer can see the grant
                                // without the final decision, and
                                // a reject never leaves a grant.
                                if let Some(pending) = state.pending.iter_mut().find(|p| p.id == id)
                                {
                                    pending.decision =
                                        Some(matches!(decision.as_str(), "once" | "session"));
                                }
                                if let Some(grant) = grant {
                                    state
                                        .session_approvals
                                        .push((client_id, tool.clone(), grant));
                                }
                                state.log(
                                    "dashboard",
                                    &format!("approval {tool} {log_decision}"),
                                    "ok",
                                );
                            }
                        }
                    }
                }
            }
            "/dashboard/autostart" => {
                let enabled = form_value(&body_text, "enabled").as_deref() == Some("1");
                match set_autostart(enabled) {
                    Ok(()) => {
                        let mut config = state.config.clone();
                        config.autostart_asked = true;
                        match save_or_notice(&mut state, &config) {
                            Ok(()) => {
                                state.config = config;
                                state.log(
                                    "dashboard",
                                    &format!("autostart={}", if enabled { "on" } else { "off" }),
                                    "ok",
                                );
                            }
                            Err(e) => state.log(
                                "dashboard",
                                &format!(
                                    "autostart={} applied, config not saved: {e}",
                                    if enabled { "on" } else { "off" }
                                ),
                                "error",
                            ),
                        }
                    }
                    Err(message) => {
                        state.log("dashboard", "autostart", &format!("error {message}"));
                    }
                }
            }
            "/dashboard/sandbox" => {
                let level = form_value(&body_text, "level").unwrap_or_default();
                if ["level1", "level2", "level3", "off"].contains(&level.as_str()) {
                    let mut config = state.config.clone();
                    config.sandbox_level = level.clone();
                    if let Some(v) = form_value(&body_text, "level3_offline_user") {
                        config.sandbox_level3_offline_user = v.trim().to_string();
                    }
                    if let Some(v) = form_value(&body_text, "level3_online_user") {
                        config.sandbox_level3_online_user = v.trim().to_string();
                    }
                    if let Some(v) = form_value(&body_text, "level3_network") {
                        if ["offline", "online"].contains(&v.as_str()) {
                            config.sandbox_level3_network = v;
                        }
                    }
                    match save_or_notice(&mut state, &config) {
                        Ok(()) => {
                            state.config = config;
                            state.log("dashboard", &format!("sandbox={level}"), "ok");
                            invalidate_stale_term_sessions(&mut state, "sandbox level change");
                        }
                        Err(e) => state.log(
                            "dashboard",
                            &format!("sandbox={level} not applied, config not saved: {e}"),
                            "error",
                        ),
                    }
                }
            }
            "/dashboard/hooks" => {
                let text = form_value(&body_text, "hooks").unwrap_or_default();
                match hooks::HooksConfig::from_json_str(&text) {
                    Ok(hooks_config) => {
                        let mut config = state.config.clone();
                        config.hooks = hooks_config;
                        match save_or_notice(&mut state, &config) {
                            Ok(()) => {
                                state.config = config;
                                state.log("dashboard", "hooks updated", "ok");
                            }
                            Err(e) => state.log(
                                "dashboard",
                                &format!("hooks not applied, config not saved: {e}"),
                                "error",
                            ),
                        }
                    }
                    Err(message) => {
                        state.log("dashboard", "hooks rejected", &message);
                    }
                }
            }
            "/dashboard/plan" => {
                let id = form_value(&body_text, "id").and_then(|v| v.parse::<u64>().ok());
                let decision = form_value(&body_text, "decision").unwrap_or_default();
                if let Some(id) = id {
                    let now = now_unix();
                    let pin_locked = state
                        .owner_pin_locked_until
                        .map(|t| t > Instant::now())
                        .unwrap_or(false);
                    let pin_ok = decision != "approve"
                        || state.config.owner_pin_hash.is_empty()
                        || (!pin_locked && (pin_unlocked || presented_pin_valid));
                    if decision == "approve" && !pin_ok {
                        state.owner_pin_failures += 1;
                        if state.owner_pin_failures >= 5 {
                            state.owner_pin_locked_until =
                                Some(Instant::now() + Duration::from_secs(300));
                            state.owner_pin_failures = 0;
                        }
                    }
                    if decision == "approve" && pin_ok {
                        state.owner_pin_failures = 0;
                    }
                    let result = match decision.as_str() {
                        "approve" if !pin_ok => {
                            Err(plan::PlanError::Invalid("owner pin required".to_string()))
                        }
                        "approve" => state.plans.approve(id, now),
                        "reject" => state.plans.reject(id, now),
                        "revoke" => state.plans.revoke(id, now),
                        _ => Err(plan::PlanError::Invalid("unknown decision".to_string())),
                    };
                    match result {
                        Ok(()) => state.log("dashboard", &format!("plan #{id} {decision}"), "ok"),
                        Err(e) => state.log(
                            "dashboard",
                            &format!("plan #{id} {decision}"),
                            &format!("error {e:?}"),
                        ),
                    }
                }
            }
            "/dashboard/approval-rules" => {
                let text = form_value(&body_text, "rules").unwrap_or_default();
                let mut rules = Vec::new();
                for line in text.lines() {
                    let line = line.trim();
                    if line.is_empty() || line.starts_with('#') {
                        continue;
                    }
                    let mut parts = line.splitn(3, char::is_whitespace);
                    let decision = parts.next().unwrap_or("").to_lowercase();
                    let tool = parts.next().unwrap_or("").trim().to_string();
                    let pattern = parts.next().unwrap_or("").trim().to_string();
                    if (decision == "allow" || decision == "deny")
                        && !tool.is_empty()
                        && !pattern.is_empty()
                        && rules.len() < 100
                    {
                        rules.push(ApprovalRule {
                            decision,
                            tool,
                            pattern,
                        });
                    }
                }
                let mut config = state.config.clone();
                config.approval_rules = rules;
                match save_or_notice(&mut state, &config) {
                    Ok(()) => {
                        state.config = config;
                        state.log("dashboard", "approval-rules updated", "ok");
                    }
                    Err(e) => state.log(
                        "dashboard",
                        &format!("approval-rules not applied, config not saved: {e}"),
                        "error",
                    ),
                }
            }
            "/dashboard/allowlist-add" => {
                if let Some(folder) = form_value(&body_text, "folder") {
                    if !folder.trim().is_empty() && !state.config.allowlist.contains(&folder) {
                        let mut config = state.config.clone();
                        config.allowlist.push(folder.clone());
                        match save_or_notice(&mut state, &config) {
                            Ok(()) => {
                                state.config = config;
                                state.log("dashboard", &format!("allowlist-add {folder}"), "ok");
                            }
                            Err(e) => state.log(
                                "dashboard",
                                &format!(
                                    "allowlist-add {folder} not applied, config not saved: {e}"
                                ),
                                "error",
                            ),
                        }
                    }
                }
            }
            "/dashboard/allowlist-remove" => {
                if let Some(folder) = form_value(&body_text, "folder") {
                    // Removing access is the safe direction and
                    // applies in memory even if the save fails,
                    // with the failure logged as an error.
                    let mut config = state.config.clone();
                    config.allowlist.retain(|f| f != &folder);
                    match save_or_notice(&mut state, &config) {
                        Ok(()) => {
                            state.config = config;
                            state.log("dashboard", &format!("allowlist-remove {folder}"), "ok");
                        }
                        Err(e) => {
                            state.config = config;
                            state.log(
                                "dashboard",
                                &format!(
                                    "allowlist-remove {folder} in memory, config not saved: {e}"
                                ),
                                "error",
                            );
                        }
                    }
                }
            }
            "/dashboard/tunnel" => {
                let enabled = form_value(&body_text, "enabled").as_deref() == Some("1");
                let mut config = state.config.clone();
                config.tunnel_enabled = enabled;
                if !enabled {
                    // Off is the safe direction: stop the tunnel
                    // even if the save fails, error logged.
                    state.config = config.clone();
                    state.tunnel_url = None;
                    state.tunnel_status = "off".to_string();
                    let child_slot = state.tunnel_child.clone();
                    match save_or_notice(&mut state, &config) {
                        Ok(()) => state.log("dashboard", "tunnel=off", "ok"),
                        Err(e) => state.log(
                            "dashboard",
                            &format!("tunnel=off in memory, config not saved: {e}"),
                            "error",
                        ),
                    }
                    drop(state);
                    tunnel::stop(&child_slot);
                    return HttpResponse::redirect("/");
                }
                match save_or_notice(&mut state, &config) {
                    Ok(()) => {
                        state.config = config;
                        state.log("dashboard", "tunnel=on", "ok");
                    }
                    Err(e) => state.log(
                        "dashboard",
                        &format!("tunnel=on not applied, config not saved: {e}"),
                        "error",
                    ),
                }
            }
            "/dashboard/relay" => {
                let mut config = state.config.clone();
                let mut url_rejected = false;
                if let Some(url) = form_value(&body_text, "relay_url") {
                    let url = url.trim().trim_end_matches('/').to_string();
                    if url.is_empty() || relay_client::relay_url_allowed(&url) {
                        config.relay_url = url;
                    } else {
                        url_rejected = true;
                    }
                }
                if let Some(id) = form_value(&body_text, "relay_id") {
                    config.relay_id = id.trim().to_string();
                }
                if let Some(token) = form_value(&body_text, "relay_token") {
                    let token = token.trim().to_string();
                    if !token.is_empty() {
                        config.relay_token = token;
                    }
                }
                // Save-then-commit: a relay token that is not on
                // disk must not take effect in memory either.
                match save_or_notice(&mut state, &config) {
                    Ok(()) => {
                        state.config = config;
                        if url_rejected {
                            state.key_notice =
                                Some("Relay URL must be https (loopback http allowed).".into());
                            state.log("dashboard", "relay settings saved, url rejected", "error");
                        } else {
                            state.log("dashboard", "relay settings saved", "ok");
                        }
                    }
                    Err(e) => state.log(
                        "dashboard",
                        &format!("relay settings not applied, config not saved: {e}"),
                        "error",
                    ),
                }
            }
            "/dashboard/relay-sealed-generate" => match sealed::generate_private() {
                Ok(private) => {
                    let mut config = state.config.clone();
                    config.relay_sealed_private = relay_client::encode_sealed_private(&private);
                    match save_config(&state.config_path.clone(), &config) {
                        Ok(()) => {
                            state.config = config;
                            state.log("dashboard", "sealed relay key generated", "ok");
                        }
                        Err(e) => {
                            state.key_notice = Some(format!("Could not save config: {e}"));
                        }
                    }
                }
                Err(message) => {
                    state.key_notice = Some(message);
                }
            },
            "/dashboard/relay-sealed-only" => {
                let enabled = form_value(&body_text, "enabled").as_deref() == Some("1");
                if enabled
                    && relay_client::decode_sealed_private(&state.config.relay_sealed_private)
                        .is_none()
                {
                    state.key_notice =
                        Some("Generate a sealed key before enabling sealed only.".into());
                } else {
                    let mut config = state.config.clone();
                    config.relay_sealed_only = enabled;
                    match save_config(&state.config_path.clone(), &config) {
                        Ok(()) => {
                            state.config = config;
                            state.log(
                                "dashboard",
                                if enabled {
                                    "relay sealed-only on"
                                } else {
                                    "relay sealed-only off"
                                },
                                "ok",
                            );
                        }
                        Err(e) => {
                            state.key_notice = Some(format!("Could not save config: {e}"));
                        }
                    }
                }
            }
            "/dashboard/terminal-clear" => {
                // Display clear only: the live session keeps running.
                state.term_session.clear_display();
                state.terminal.lock().unwrap().sessions.clear();
                state.log("dashboard", "terminal cleared", "ok");
            }
            "/dashboard/update-check" => {
                state.update_status = "checking...".to_string();
                let agent_dir = state.agent_dir.clone();
                let state_mutex = state_mutex.clone();
                std::thread::spawn(move || {
                    let result = update::check_latest(&agent_dir);
                    let mut state = state_mutex.lock().unwrap();
                    match result {
                        Ok(release) => {
                            let current = update::parse_version(VERSION).unwrap_or((0, 0, 0));
                            if release.version > current {
                                state.update_status = format!(
                                    "update available: {} (current {VERSION})",
                                    release.tag
                                );
                                state.update_available = Some(release.tag);
                            } else {
                                state.update_status = format!("up to date ({VERSION})");
                                state.update_available = None;
                            }
                        }
                        Err(message) => {
                            state.update_status = format!("update check failed: {message}");
                        }
                    }
                });
                state.log("dashboard", "update check", "ok");
            }
            "/dashboard/update" => {
                // Single-flight, shared with the self_update
                // tool: a second click while one update runs
                // must not race it on the same files.
                match try_begin_update() {
                    Some(update_guard) => {
                        state.update_status = "downloading and verifying update...".to_string();
                        let agent_dir = state.agent_dir.clone();
                        let port = state.port;
                        let state_mutex = state_mutex.clone();
                        std::thread::spawn(move || {
                            let _update_guard = update_guard;
                            match update::perform_update(&agent_dir, port, VERSION, false) {
                                Ok(tag) => {
                                    {
                                        let mut state = state_mutex.lock().unwrap();
                                        state.update_status =
                                            format!("installed {tag}, restarting...");
                                        state.log("dashboard", &format!("self-update {tag}"), "ok");
                                    }
                                    std::thread::sleep(Duration::from_millis(700));
                                    std::process::exit(0);
                                }
                                Err(message) => {
                                    let mut state = state_mutex.lock().unwrap();
                                    state.update_status = format!("update failed: {message}");
                                    state.log("dashboard", "self-update", "error");
                                }
                            }
                        });
                    }
                    None => {
                        state.update_status = "update already in progress".to_string();
                        state.log("dashboard", "self-update already in progress", "error");
                    }
                }
            }
            "/dashboard/stop" => {
                // Intentional stop: flag first so the watchdog
                // exits instead of reviving the agent, then exit.
                // A failed flag write keeps the agent alive and
                // says so, instead of exiting into a respawn.
                match watchdog::request_stop(&state.agent_dir) {
                    Ok(()) => {
                        state.log("dashboard", "stop agent and watchdog", "ok");
                        std::thread::spawn(|| {
                            std::thread::sleep(Duration::from_millis(700));
                            std::process::exit(0);
                        });
                    }
                    Err(e) => {
                        state.log(
                            "dashboard",
                            &format!("stop not applied, stop flag write failed: {e}"),
                            "error",
                        );
                    }
                }
            }
            "/dashboard/timeline-thumbs" => {
                // Opt-in thumbnail capture, persisted in config
                // (timeline_thumbnails, default off).
                let enabled = form_value(&body_text, "enabled").as_deref() == Some("1");
                let mut config = state.config.clone();
                config.timeline_thumbnails = enabled;
                match save_or_notice(&mut state, &config) {
                    Ok(()) => {
                        state.config = config;
                        state.log(
                            "dashboard",
                            &format!("timeline-thumbs={}", if enabled { "on" } else { "off" }),
                            "ok",
                        );
                    }
                    Err(e) => state.log(
                        "dashboard",
                        &format!("timeline-thumbs not applied, config not saved: {e}"),
                        "error",
                    ),
                }
            }
            "/dashboard/client-keys-create" => {
                let name = form_value(&body_text, "name").unwrap_or_default();
                let scopes: Vec<String> = body_text
                    .split('&')
                    .filter_map(|pair| pair.split_once('='))
                    .filter(|(k, _)| *k == "scope")
                    .map(|(_, v)| v.to_string())
                    .collect();
                match keys::validate_new_key(&state.config.client_keys, &name, &scopes) {
                    Ok((name, scopes)) => match (
                        keys::unique_client_id(&state.config.client_keys, || random_hex(16)),
                        random_hex(32),
                    ) {
                        (Ok(id), Ok(secret)) => {
                            let key = format!("mpcu1_{id}_{secret}");
                            let mut config = state.config.clone();
                            config.client_keys.push(keys::ClientKey {
                                id: id.clone(),
                                name: name.clone(),
                                key_hash: sha256_hex(&key),
                                scopes,
                                created_unix: now_unix(),
                            });
                            // Save-then-commit: a key that is not
                            // on disk must never be shown or work.
                            match save_config(&state.config_path.clone(), &config) {
                                Ok(()) => {
                                    state.config = config;
                                    state.shown_client_key = Some((id, name, key));
                                    // Start the shown-key TTL now.
                                    expire_shown_keys(&mut state);
                                    state.key_notice = None;
                                    state.log("dashboard", "client key created", "ok");
                                }
                                Err(e) => {
                                    state.key_notice = Some(format!("Could not save config: {e}"));
                                }
                            }
                        }
                        _ => {
                            state.key_notice = Some("Key generation failed.".into());
                        }
                    },
                    Err(e) => state.key_notice = Some(e),
                }
            }
            "/dashboard/client-keys-revoke" => {
                let id = form_value(&body_text, "id").unwrap_or_default();
                let mut config = state.config.clone();
                config.client_keys.retain(|k| k.id != id);
                match save_config(&state.config_path.clone(), &config) {
                    Ok(()) => {
                        state.config = config;
                        state.pending.retain(|p| p.client_id != id);
                        state.session_approvals.retain(|(c, _, _)| c != &id);
                        state.plans.revoke_client(&id, now_unix());
                        if state
                            .shown_client_key
                            .as_ref()
                            .map(|(shown_id, _, _)| shown_id == &id)
                            .unwrap_or(false)
                        {
                            state.shown_client_key = None;
                        }
                        state.key_notice = None;
                        state.log("dashboard", "client key revoked", "ok");
                    }
                    Err(e) => {
                        state.key_notice = Some(format!("Could not save config: {e}"));
                    }
                }
            }
            "/dashboard/client-keys-dismiss" => {
                state.shown_client_key = None;
            }
            "/dashboard/dismiss-key" => {
                state.pairing_key = None;
            }
            "/dashboard/rotate-key" => {
                // Save-then-commit: the new key is shown and
                // takes effect only once its hash is on disk.
                // Otherwise a restart would resurrect the old
                // key while the user holds the new one.
                let mut config = state.config.clone();
                match rotate_pairing_key(&mut config) {
                    Ok(key) => match save_or_notice(&mut state, &config) {
                        Ok(()) => {
                            state.config = config;
                            state.pairing_key = Some(key);
                            // Start the shown-key TTL now.
                            expire_shown_keys(&mut state);
                            state.auth_failures = 0;
                            state.auth_locked_until = None;
                            // Log the event only, never key material.
                            state.log("dashboard", "pairing key rotated", "ok");
                        }
                        Err(e) => {
                            state.log(
                                "dashboard",
                                &format!("pairing key rotation not applied, config not saved: {e}"),
                                "error",
                            );
                        }
                    },
                    Err(message) => {
                        state.log(
                            "dashboard",
                            "pairing key rotation",
                            &format!("error {message}"),
                        );
                    }
                }
            }
            "/dashboard/timeline-undo" => {
                let checkpoint_id = undo_json
                    .as_ref()
                    .and_then(|value| {
                        value
                            .get("checkpoint_id")
                            .and_then(|v| v.as_str())
                            .map(str::to_string)
                    })
                    .or_else(|| form_value(&body_text, "checkpoint_id"))
                    .unwrap_or_default();
                // Same path checks as the undo_to tool: deny
                // rules over every restore target, then
                // check_path (allowlist and hard deny) per
                // target, so a tampered checkpoint cannot point
                // into a denied path. Turbo bypass matches the
                // tool path.
                let mode = state.effective_mode();
                let denied = undo_target_denied(
                    &state,
                    "undo_to",
                    &serde_json::json!({"id": checkpoint_id}),
                );
                let result = if denied {
                    Err("forbidden: a deny approval rule blocks this undo".to_string())
                } else {
                    match files::checkpoint_peek_paths_to(&state.agent_dir, &checkpoint_id) {
                        Ok(targets) => {
                            let mut checked = Ok(());
                            for target in &targets {
                                if let Err(e) = files::check_path(
                                    &state.config.allowlist,
                                    &state.agent_dir,
                                    target,
                                    true,
                                    mode == "turbo",
                                ) {
                                    checked = Err(e);
                                    break;
                                }
                            }
                            checked.and_then(|_| files::undo_to(&state.agent_dir, &checkpoint_id))
                        }
                        Err(e) => Err(e),
                    }
                };
                let summary = format!("checkpoint_id={checkpoint_id}");
                return match result {
                    Ok(value) => {
                        state.log("dashboard", &summary, "ok");
                        timeline::record(
                            &state.agent_dir,
                            "checkpoint",
                            Some("undo_to"),
                            &summary,
                            "ok",
                            Some(&checkpoint_id),
                            None,
                            None,
                        );
                        json_response(200, value.to_string())
                    }
                    Err(message) => {
                        state.log("dashboard", &summary, "error");
                        timeline::record(
                            &state.agent_dir,
                            "checkpoint",
                            Some("undo_to"),
                            &summary,
                            "error",
                            Some(&checkpoint_id),
                            None,
                            None,
                        );
                        let (status, code, text) = tool_error(&message);
                        json_response(status, error_json(code, text, status >= 500))
                    }
                };
            }
            _ => {}
        }
        return HttpResponse::redirect("/");
    }

    // API. Everything under /v1/ requires the bearer key.
    if path.starts_with("/v1/") {
        let mut state = state_mutex.lock().unwrap();
        let identity = match check_auth(&mut state, request) {
            Ok(identity) => identity,
            Err((status, body)) => {
                state.log("auth", &path, &format!("denied {status}"));
                drop(state);
                // Bad-key delay outside the State lock.
                auth_failure_delay(status);
                return json_response(status, body);
            }
        };

        if method == "GET" && path == "/v1/health" {
            drop(state);
            return match execute_tool(state_mutex, &identity, "health", &serde_json::json!({})) {
                Ok(body) => json_response(200, body.to_string()),
                Err(failure) => json_response(
                    failure.status,
                    error_json(failure.code, failure.message, failure.status >= 500),
                ),
            };
        }

        if method == "POST" {
            if let Some(tool) = path.strip_prefix("/v1/tools/") {
                let tool = tool.to_string();
                let Some(_is_read) = tool_is_read(&tool) else {
                    return json_response(
                        404,
                        error_json("unknown_tool", format!("unknown tool: {tool}"), false),
                    );
                };
                let body: serde_json::Value = if body_text.trim().is_empty() {
                    serde_json::json!({})
                } else {
                    match serde_json::from_str(&body_text) {
                        Ok(v) => v,
                        Err(e) => {
                            return json_response(
                                400,
                                error_json("bad_json", e.to_string(), false),
                            );
                        }
                    }
                };
                // A non-object body (array, string, number)
                // would run the tool on defaulted params.
                // Refuse it instead of executing a call the
                // client did not actually specify.
                if !body.is_object() {
                    return json_response(
                        400,
                        error_json("bad_json", "tool body must be a JSON object", false),
                    );
                }
                drop(state);
                match execute_tool(state_mutex, &identity, &tool, &body) {
                    Ok(value) => {
                        schedule_exit_if_updated(&tool, &value);
                        return json_response(200, value.to_string());
                    }
                    Err(failure) => {
                        return json_response(
                            failure.status,
                            error_json(failure.code, failure.message, failure.status >= 500),
                        );
                    }
                }
            }
        }

        return json_response(404, error_json("not_found", "no such route", false));
    }

    json_response(404, error_json("not_found", "no such route", false))
}

/// Best-effort Tailscale detection for the dashboard connection
/// section. Runs `tailscale status --json` once at startup; the
/// label says honestly whether the CLI is absent or erroring.
pub(crate) fn probe_tailscale(state_mutex: std::sync::Arc<Mutex<State>>) {
    // Shared with the tunnel supervisor re-probe: absolute
    // C:\Program Files\Tailscale\tailscale.exe fallback,
    // a probe deadline, and honest labels ("not detected"
    // only when the CLI is absent).
    tunnel::reprobe_tailscale(&state_mutex);
}

/// Rotate the pairing key in config: new hash in, old key invalid at
/// once. Returns the new key for one-time dashboard display.
pub(crate) fn rotate_pairing_key(config: &mut Config) -> Result<String, String> {
    let key = random_hex(32)?;
    config.key_hash = sha256_hex(&key);
    Ok(key)
}

/// Startup mode rule, pure for tests: persistent Turbo opt-in
/// re-applies Turbo with no expiry; otherwise a saved Turbo resets
/// to Approve. Kill switch keeps the flag but stays Observe for
/// the rest of the run; it re-applies only on the next start.
pub(crate) fn apply_startup_mode(config: &mut Config) {
    // Unknown mode fails closed to Observe and does not get
    // the persistent-Turbo re-apply: a config that does not
    // parse into a known mode is not trusted to raise privilege.
    if !is_known_mode(&config.mode) {
        config.mode = "observe".to_string();
        config.turbo_until = None;
    } else if config.turbo_persistent {
        config.mode = "turbo".to_string();
        config.turbo_until = None;
    } else if config.mode == "turbo" {
        config.mode = "approve".to_string();
        config.turbo_until = None;
    }
}

/// Async HTTP front end (axum/tokio). Synchronous dispatch runs
/// on spawn_blocking; bind stays 127.0.0.1 only.
pub(crate) async fn serve(state: std::sync::Arc<Mutex<State>>, listener: tokio::net::TcpListener) {
    let app = axum::Router::new().fallback(axum_handler).with_state(state);
    let _ = axum::serve(listener, app).await;
}

async fn axum_handler(
    axum::extract::State(state): axum::extract::State<std::sync::Arc<Mutex<State>>>,
    req: axum::extract::Request,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    let method = req.method().to_string();
    let url = req
        .uri()
        .path_and_query()
        .map(|p| p.to_string())
        .unwrap_or_else(|| "/".into());
    let headers: Vec<(String, String)> = req
        .headers()
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_str().unwrap_or("").to_string()))
        .collect();
    // Oversized or unreadable bodies are refused explicitly.
    // Falling back to an empty body would execute the call on
    // defaulted params, which is a different call than the
    // client sent.
    let bytes = match axum::body::to_bytes(req.into_body(), MAX_BODY_BYTES as usize).await {
        Ok(bytes) => bytes,
        Err(_) => {
            return (
                axum::http::StatusCode::PAYLOAD_TOO_LARGE,
                [("Content-Type", "application/json")],
                error_json(
                    "payload_too_large",
                    format!("request body exceeds {MAX_BODY_BYTES} bytes"),
                    false,
                ),
            )
                .into_response();
        }
    };
    let body = match String::from_utf8(bytes.to_vec()) {
        Ok(body) => body,
        Err(_) => {
            return (
                axum::http::StatusCode::BAD_REQUEST,
                [("Content-Type", "application/json")],
                error_json("bad_request", "request body is not valid UTF-8", false),
            )
                .into_response();
        }
    };
    let request = HttpRequest {
        method,
        url,
        headers,
        body,
    };
    let port = state.lock().unwrap().port;
    let origin = classify_listener_request(&request, port);
    if let Some(resp) = mcp_streaming(&state, &request, origin).await {
        return resp;
    }
    let state2 = state.clone();
    let resp = tokio::task::spawn_blocking(move || handle_with_origin(&state2, &request, origin))
        .await
        .unwrap_or_else(|_| json_response(500, error_json("internal", "handler panicked", true)));
    let mut builder = axum::http::Response::builder().status(resp.status);
    for (k, v) in &resp.headers {
        if k.eq_ignore_ascii_case("x-timeline-thumb-base64") {
            continue;
        }
        builder = builder.header(k, v);
    }
    // Timeline thumbnails cross the text HttpResponse as
    // base64; decode back to JPEG bytes here, the one place
    // that builds the real HTTP body.
    let body = if resp
        .headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("x-timeline-thumb-base64"))
    {
        use base64::Engine;
        axum::body::Body::from(
            base64::engine::general_purpose::STANDARD
                .decode(resp.body.as_bytes())
                .unwrap_or_default(),
        )
    } else {
        axum::body::Body::from(resp.body)
    };
    builder.body(body).unwrap().into_response()
}

/// MCP SSE progress: client accepts text/event-stream and sends
/// params._meta.progressToken on tools/call. Progress events
/// every 2s, final result last. notifications/cancelled sets flag.
async fn mcp_streaming(
    state: &std::sync::Arc<Mutex<State>>,
    request: &HttpRequest,
    origin: TransportOrigin,
) -> Option<axum::response::Response> {
    use axum::response::IntoResponse;
    if !origin.may_reach_path("/mcp") {
        return None;
    }
    if request.url.split('?').next() != Some("/mcp") || request.method != "POST" {
        return None;
    }
    if !header_value(request, "accept")
        .unwrap_or("")
        .contains("text/event-stream")
    {
        return None;
    }
    let message: serde_json::Value = serde_json::from_str(&request.body).ok()?;
    if message.get("method").and_then(|v| v.as_str()) != Some("tools/call") {
        return None;
    }
    let params = message.get("params").cloned().unwrap_or_default();
    let progress_token = params
        .get("_meta")
        .and_then(|m| m.get("progressToken"))
        .cloned()?;
    let id = message.get("id").cloned()?;
    let name = params
        .get("name")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    tool_is_read(&name)?;
    let arguments = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| serde_json::json!({}));
    let deny = |status: u16, code: i64, msg: &str| {
        axum::http::Response::builder()
            .status(status)
            .header("Content-Type", "application/json")
            .body(axum::body::Body::from(
                mcp::rpc_error(serde_json::Value::Null, code, msg).to_string(),
            ))
            .unwrap()
            .into_response()
    };
    if !mcp::origin_valid(
        header_value(request, "origin"),
        header_value(request, "host"),
    ) {
        return Some(deny(403, -32000, "invalid Origin"));
    }
    let identity = {
        let mut guard = state.lock().unwrap();
        match check_auth(&mut guard, request) {
            Ok(identity) => Ok(identity),
            Err((status, _)) => {
                guard.log("auth", "/mcp", &format!("denied {status}"));
                Err(status)
            }
        }
    };
    let identity = match identity {
        Ok(identity) => identity,
        Err(status) => {
            if status == 401 {
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            return Some(deny(status, -32001, "bad or missing API key"));
        }
    };
    let client_id = identity.id.clone();
    let cancel = register_cancel(&client_id, &id);
    let state2 = state.clone();
    let name2 = name.clone();
    let cancel2 = cancel.clone();
    let mut task = tokio::task::spawn_blocking(move || {
        execute_tool_cancellable(&state2, &identity, &name2, &arguments, Some(cancel2))
    });
    let (tx, rx) = tokio::sync::mpsc::channel::<
        Result<axum::response::sse::Event, std::convert::Infallible>,
    >(8);
    tokio::spawn(async move {
        let mut progress = 0u64;
        loop {
            tokio::select! {
                done = &mut task => {
                    let payload = match done {
                        Ok(Ok(value)) => { schedule_exit_if_updated(&name, &value);
                            mcp::rpc_result(id.clone(), mcp::tool_result_content(&name, value)) }
                        Ok(Err(f)) => mcp::rpc_result(id.clone(),
                            mcp::tool_error_content(&format!("{}: {}", f.code, f.message))),
                        Err(_) => mcp::rpc_error(id.clone(), -32603, "tool task panicked"),
                    };
                    let _ = tx.send(Ok(axum::response::sse::Event::default().data(payload.to_string()))).await;
                    break;
                }
                _ = tokio::time::sleep(Duration::from_secs(2)) => {
                    progress += 1;
                    let note = serde_json::json!({"jsonrpc":"2.0","method":"notifications/progress",
                        "params":{"progressToken":progress_token,"progress":progress,
                        "message":format!("{name} running")}});
                    if tx.send(Ok(axum::response::sse::Event::default().data(note.to_string()))).await.is_err() {
                        cancel.store(true, std::sync::atomic::Ordering::SeqCst);
                        break;
                    }
                }
            }
        }
        unregister_cancel(&client_id, &id);
    });
    Some(axum::response::Sse::new(tokio_stream::wrappers::ReceiverStream::new(rx)).into_response())
}

type CancelRegistry = std::sync::OnceLock<
    Mutex<
        std::collections::HashMap<(String, String), std::sync::Arc<std::sync::atomic::AtomicBool>>,
    >,
>;
pub(crate) static CANCEL_REGISTRY: CancelRegistry = std::sync::OnceLock::new();

fn cancel_registry() -> &'static Mutex<
    std::collections::HashMap<(String, String), std::sync::Arc<std::sync::atomic::AtomicBool>>,
> {
    CANCEL_REGISTRY.get_or_init(|| Mutex::new(std::collections::HashMap::new()))
}
pub(crate) fn register_cancel(
    client_id: &str,
    id: &serde_json::Value,
) -> std::sync::Arc<std::sync::atomic::AtomicBool> {
    let flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    cancel_registry()
        .lock()
        .unwrap()
        .insert((client_id.to_string(), id.to_string()), flag.clone());
    flag
}
pub(crate) fn unregister_cancel(client_id: &str, id: &serde_json::Value) {
    cancel_registry()
        .lock()
        .unwrap()
        .remove(&(client_id.to_string(), id.to_string()));
}
pub(crate) fn request_cancel(client_id: &str, id: &serde_json::Value) -> bool {
    if let Some(flag) = cancel_registry()
        .lock()
        .unwrap()
        .get(&(client_id.to_string(), id.to_string()))
    {
        flag.store(true, std::sync::atomic::Ordering::SeqCst);
        true
    } else {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_state(mode: &str, rules: Vec<ApprovalRule>) -> std::sync::Arc<Mutex<State>> {
        let config = Config {
            port: DEFAULT_PORT,
            mode: mode.to_string(),
            elevated_opt_in: false,
            paused: false,
            guide_mode: false,
            overlay_enabled: true,
            control_pill_never_show: false,
            turbo_until: None,
            turbo_persistent: false,
            key_hash: sha256_hex("test-key-0123456789abcdef0123456789"),
            allowlist: Vec::new(),
            autostart_asked: false,
            autostart_default_done: false,
            shortcut_version: String::new(),
            tunnel_enabled: false,
            crypto: CryptoConfig::default(),
            approval_rules: rules,
            timeline_thumbnails: false,
            relay_url: String::new(),
            relay_token: String::new(),
            relay_id: String::new(),
            relay_sealed_private: String::new(),
            relay_sealed_only: false,
            sandbox_level: String::new(),
            hooks: hooks::HooksConfig::default(),
            client_keys: Vec::new(),
            diagnostics: diagnostics::DiagnosticsConfig::default(),
            sandbox_level3_offline_user: String::new(),
            sandbox_level3_online_user: String::new(),
            sandbox_level3_network: String::new(),
            owner_pin_salt: String::new(),
            owner_pin_hash: String::new(),
        };
        std::sync::Arc::new(Mutex::new(State {
            config,
            port: DEFAULT_PORT,
            config_path: PathBuf::from("config.json"),
            log_path: std::env::temp_dir().join("muse-pc-use-server-test.log"),
            // Temp, not ".": tool execution now appends to
            // agent_dir/timeline.jsonl and must not dirty the repo.
            agent_dir: std::env::temp_dir().join("muse-pc-use-server-test-agent"),
            csrf_token: "test-csrf".to_string(),
            pairing_key: None,
            auth_failures: 0,
            auth_locked_until: None,
            recent_log: Vec::new(),
            pending: Vec::new(),
            frame_buffer: None,
            watch_until: None,
            watch_running: false,
            session_approvals: Vec::new(),
            shown_client_key: None,
            key_notice: None,
            client_last_used: std::collections::HashMap::new(),
            next_approval_id: 1,
            tunnel_url: None,
            tunnel_status: "off".to_string(),
            tunnel_child: std::sync::Arc::new(Mutex::new(None)),
            tailscale_dns: None,
            tailscale_state: "not detected".to_string(),
            tailscale_serve: None,
            tailscale_backend: "NotInstalled".to_string(),
            tailscale_serve_seen: false,
            tailscale_serve_conflict: None,
            tailscale_heal_status: String::new(),
            tailscale_last_heal_unix: None,
            relay_status: relay_client::RelayStatus::default(),
            terminal: std::sync::Arc::new(Mutex::new(Terminal::new())),
            term_session: std::sync::Arc::new(term::SessionManager::new()),
            jobs: std::sync::Arc::new(jobs::JobManager::new()),
            watchers: std::sync::Arc::new(watch::WatchManager::new()),
            update_available: None,
            update_status: "not checked yet".to_string(),
            started_at: Instant::now(),
            plans: plan::PlanBook::default(),
            sealed_replay: sealed::ReplayCache::default(),
            perf: perf::Perf::default(),
            owner_pin_failures: 0,
            owner_pin_locked_until: None,
            owner_pin_unlocked_until: None,
            paused: false,
            guide_mode: false,
            readiness_cache: String::new(),
        }))
    }

    fn rule(decision: &str, tool: &str, pattern: &str) -> ApprovalRule {
        ApprovalRule {
            decision: decision.to_string(),
            tool: tool.to_string(),
            pattern: pattern.to_string(),
        }
    }

    fn request(method: &str, url: &str, headers: Vec<(&str, &str)>, body: &str) -> HttpRequest {
        HttpRequest {
            method: method.to_string(),
            url: url.to_string(),
            headers: headers
                .into_iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            body: body.to_string(),
        }
    }

    #[test]
    fn relay_host_spoof_cannot_reach_dashboard() {
        let state = test_state("approve", Vec::new());
        // A relayed request spoofing every local-looking header
        // still cannot read the dashboard (which carries the
        // CSRF token) or write to it.
        let spoof = vec![
            ("host", "127.0.0.1:8765"),
            ("origin", "http://127.0.0.1:8765"),
            ("cookie", "session=spoof"),
        ];
        for origin in [TransportOrigin::Relay, TransportOrigin::RemoteApi] {
            let get = handle_with_origin(&state, &request("GET", "/", spoof.clone(), ""), origin);
            assert_eq!(get.status, 404, "{origin:?} dashboard read");
            assert!(!get.body.contains("test-csrf"));
            let post = handle_with_origin(
                &state,
                &request(
                    "POST",
                    "/dashboard/mode",
                    spoof.clone(),
                    "mode=turbo&csrf=test-csrf",
                ),
                origin,
            );
            assert_eq!(post.status, 404, "{origin:?} dashboard write");
        }
        assert_eq!(state.lock().unwrap().config.mode, "approve");
        // The same request on the local transport works, and the
        // listener classifier demotes proxied or hostless traffic.
        let local = request("GET", "/", spoof.clone(), "");
        assert_eq!(
            classify_listener_request(&local, DEFAULT_PORT),
            TransportOrigin::LocalDashboard
        );
        assert_eq!(handle(&state, &local).status, 200);
        let proxied = request(
            "GET",
            "/",
            vec![
                ("host", "127.0.0.1:8765"),
                ("x-forwarded-for", "203.0.113.9"),
            ],
            "",
        );
        assert_eq!(
            classify_listener_request(&proxied, DEFAULT_PORT),
            TransportOrigin::RemoteApi
        );
        assert_eq!(handle(&state, &proxied).status, 404);
        let hostless = request("GET", "/", Vec::new(), "");
        assert_eq!(
            classify_listener_request(&hostless, DEFAULT_PORT),
            TransportOrigin::RemoteApi
        );
    }

    #[test]
    fn timeline_endpoints_are_local_only_and_undo_restores() {
        // Not temp_dir: on Windows that lives under AppData,
        // which the hard-deny list correctly rejects.
        let base = std::env::var_os("CARGO_TARGET_TMPDIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                std::env::current_dir()
                    .unwrap()
                    .join("target")
                    .join("test-fixtures")
            });
        let root = base.join(format!("muse-pc-use-timeline-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let agent_dir = root.join("agent-config");
        std::fs::create_dir_all(&agent_dir).unwrap();
        let target = root.join("notes.txt");
        std::fs::write(&target, "before").unwrap();
        assert!(files::checkpoint_before(&agent_dir, &target, "write_file"));
        std::fs::write(&target, "after").unwrap();
        let checkpoint_id = checkpoint_ids(&agent_dir).into_iter().next().unwrap();
        timeline::record(
            &agent_dir,
            "tool",
            Some("write_file"),
            "path=notes.txt chars=5",
            "ok",
            Some(&checkpoint_id),
            None,
            None,
        )
        .unwrap();
        let thumb = timeline::store_thumb(&agent_dir, &[0xFF, 0xD8, 0xFF, 0xD9], "before").unwrap();

        let state = test_state("approve", Vec::new());
        {
            let mut guard = state.lock().unwrap();
            guard.agent_dir = agent_dir.clone();
            guard.config.allowlist = vec![root.to_string_lossy().to_string()];
            guard.log_path = agent_dir.join("actions.log");
        }
        let local = vec![
            ("host", "127.0.0.1:8765"),
            ("origin", "http://127.0.0.1:8765"),
        ];
        // Relay and remote origins 404 on every timeline route.
        for origin in [TransportOrigin::Relay, TransportOrigin::RemoteApi] {
            for (method, url, body) in [
                ("GET", "/dashboard/timeline.json".to_string(), String::new()),
                ("GET", format!("/dashboard/thumb/{thumb}"), String::new()),
                (
                    "POST",
                    "/dashboard/timeline-undo".to_string(),
                    format!("{{\"checkpoint_id\":\"{checkpoint_id}\",\"csrf\":\"test-csrf\"}}"),
                ),
            ] {
                let resp = handle_with_origin(
                    &state,
                    &request(method, &url, local.clone(), &body),
                    origin,
                );
                assert_eq!(resp.status, 404, "{origin:?} {method} {url}");
            }
        }
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "after");
        // Local read: newest first shape, degraded flag present.
        let resp = handle_with_origin(
            &state,
            &request(
                "GET",
                "/dashboard/timeline.json?limit=10",
                local.clone(),
                "",
            ),
            TransportOrigin::LocalDashboard,
        );
        assert_eq!(resp.status, 200);
        let value: serde_json::Value = serde_json::from_str(&resp.body).unwrap();
        assert_eq!(value["degraded"], false);
        assert_eq!(value["events"][0]["checkpoint_id"], checkpoint_id);
        // Thumbnail serves locally, traversal does not.
        let resp = handle_with_origin(
            &state,
            &request(
                "GET",
                &format!("/dashboard/thumb/{thumb}"),
                local.clone(),
                "",
            ),
            TransportOrigin::LocalDashboard,
        );
        assert_eq!(resp.status, 200);
        assert!(resp
            .headers
            .iter()
            .any(|(k, v)| k == "Content-Type" && v == "image/jpeg"));
        let resp = handle_with_origin(
            &state,
            &request(
                "GET",
                "/dashboard/thumb/..%2Fconfig.json",
                local.clone(),
                "",
            ),
            TransportOrigin::LocalDashboard,
        );
        assert_eq!(resp.status, 404);
        // Undo needs the CSRF token, then restores the file.
        let body = format!("{{\"checkpoint_id\":\"{checkpoint_id}\",\"csrf\":\"wrong\"}}");
        let resp = handle_with_origin(
            &state,
            &request("POST", "/dashboard/timeline-undo", local.clone(), &body),
            TransportOrigin::LocalDashboard,
        );
        assert_eq!(resp.status, 403);
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "after");
        let body = format!("{{\"checkpoint_id\":\"{checkpoint_id}\",\"csrf\":\"test-csrf\"}}");
        let resp = handle_with_origin(
            &state,
            &request("POST", "/dashboard/timeline-undo", local.clone(), &body),
            TransportOrigin::LocalDashboard,
        );
        assert_eq!(resp.status, 200, "{}", resp.body);
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "before");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn forwarded_header_allowlist_strips_spoofable() {
        let headers: Vec<(String, String)> = [
            ("Host", "127.0.0.1:8765"),
            ("Origin", "http://127.0.0.1:8765"),
            ("Cookie", "session=spoof"),
            ("X-Relay-Token", "relay-secret"),
            ("CF-Connecting-IP", "127.0.0.1"),
            ("X-Forwarded-Host", "localhost"),
            ("Authorization", "Bearer pairing"),
            ("Content-Type", "application/json"),
            ("Mcp-Method", "tools/call"),
        ]
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
        let kept: Vec<String> = sanitize_forwarded_headers(&headers)
            .into_iter()
            .map(|(k, _)| k.to_lowercase())
            .collect();
        assert_eq!(kept, ["authorization", "content-type", "mcp-method"]);
    }

    #[test]
    fn deny_rule_hard_blocks_every_mode() {
        let rules = vec![
            rule("allow", "run_command", "git *"),
            rule("deny", "run_command", "git *"),
        ];
        let body = serde_json::json!({"command": "git status", "cwd": "C:\\proj"});
        for mode in ["approve", "auto", "turbo", "observe"] {
            assert_eq!(
                approval_gate(mode, false, "run_command", &body, &rules, &[], 100),
                ApprovalGate::HardDeny,
                "{mode}"
            );
        }
        // Even a read tool and even with a session grant.
        let read_rules = vec![rule("deny", "read_file", "C:\\proj\\*")];
        let read_body = serde_json::json!({"path": "C:\\proj\\a.txt"});
        assert_eq!(
            approval_gate(
                "turbo",
                true,
                "read_file",
                &read_body,
                &read_rules,
                &[],
                100
            ),
            ApprovalGate::HardDeny
        );
        // End to end: Turbo does not run a denied command.
        let state = test_state("turbo", rules);
        let err = execute_tool(
            &state,
            &keys::AuthIdentity::master("x".into()),
            "run_command",
            &body,
        )
        .unwrap_err();
        assert_eq!((err.status, err.code), (403, "denied_by_rule"));
    }

    #[test]
    fn allow_cannot_override_destructive() {
        let rules = vec![
            rule("allow", "run_command", "*"),
            rule("allow", "delete_file", "*"),
        ];
        let destructive = serde_json::json!({"command": "rm -rf build", "cwd": "C:\\proj"});
        for mode in ["approve", "auto"] {
            assert_eq!(
                approval_gate(mode, false, "run_command", &destructive, &rules, &[], 100),
                ApprovalGate::NeedsCard,
                "{mode}"
            );
            assert_eq!(
                approval_gate(
                    mode,
                    false,
                    "delete_file",
                    &serde_json::json!({"path": "C:\\proj\\a.txt"}),
                    &rules,
                    &[],
                    100
                ),
                ApprovalGate::NeedsCard,
                "{mode}"
            );
        }
        // The same allow rule still covers a safe command.
        let safe = serde_json::json!({"command": "git status", "cwd": "C:\\proj"});
        assert_eq!(
            approval_gate("approve", false, "run_command", &safe, &rules, &[], 100),
            ApprovalGate::Allowed
        );
    }

    #[test]
    fn session_pattern_abuse_is_rejected() {
        let push = serde_json::json!({"command": "git push origin main", "cwd": "C:\\proj"});
        let template = session_grant_template("run_command", &push).unwrap();
        assert_eq!(template.pattern, "git push *");
        let grant = encode_session_grant(&template, 2_000);
        let covered = serde_json::json!({"command": "git push origin dev", "cwd": "c:/proj/"});
        assert!(session_grant_matches(
            "run_command",
            &covered,
            &grant,
            1_000
        ));
        for abuse in [
            "git push --force origin main",
            "git push --force-with-lease origin main",
            "git push -f origin main",
            "git -c core.sshCommand=evil status",
        ] {
            let body = serde_json::json!({"command": abuse, "cwd": "C:\\proj"});
            assert!(
                !session_grant_matches("run_command", &body, &grant, 1_000),
                "{abuse}"
            );
        }
        // Cwd binding and expiry both fail closed.
        let other_cwd = serde_json::json!({"command": "git push origin dev", "cwd": "C:\\other"});
        assert!(!session_grant_matches(
            "run_command",
            &other_cwd,
            &grant,
            1_000
        ));
        assert!(!session_grant_matches(
            "run_command",
            &covered,
            &grant,
            2_000
        ));
        // Minimum two tokens, no flag as second token, no chaining.
        for command in [
            "git",
            "git -c core.sshCommand=evil status",
            "git status; rm -rf build",
            "git status && cargo build",
            "git push --force",
        ] {
            let body = serde_json::json!({"command": command, "cwd": "C:\\proj"});
            assert!(
                session_grant_template("run_command", &body).is_none(),
                "{command}"
            );
        }
        // Two-token commands grant the exact command only.
        let status = serde_json::json!({"command": "git status", "cwd": "C:\\proj"});
        let template = session_grant_template("run_command", &status).unwrap();
        assert_eq!(template.pattern, "git status");
        let grant = encode_session_grant(&template, 2_000);
        assert!(session_grant_matches("run_command", &status, &grant, 1_000));
        let longer = serde_json::json!({"command": "git status --short", "cwd": "C:\\proj"});
        assert!(!session_grant_matches(
            "run_command",
            &longer,
            &grant,
            1_000
        ));
    }

    #[test]
    fn interpreter_and_term_send_get_no_session() {
        for (tool, body) in [
            (
                "run_command",
                serde_json::json!({"command": "python script.py", "cwd": "C:\\proj"}),
            ),
            (
                "run_command",
                serde_json::json!({"command": "C:\\Python312\\python.exe script.py", "cwd": "C:\\proj"}),
            ),
            (
                "run_command",
                serde_json::json!({"command": "powershell -Command Get-Date", "cwd": "C:\\proj"}),
            ),
            (
                "run_command",
                serde_json::json!({"command": "node app.js", "cwd": "C:\\proj"}),
            ),
            (
                "job_start",
                serde_json::json!({"command": "pwsh -File build.ps1", "cwd": "C:\\proj"}),
            ),
            ("term_send", serde_json::json!({"text": "git status\n"})),
            ("term_start", serde_json::json!({"cwd": "C:\\proj"})),
            (
                "batch",
                serde_json::json!({"actions": [{"tool": "click", "x": 1, "y": 2}]}),
            ),
            ("type_text", serde_json::json!({"text": "hello"})),
            ("clipboard_set", serde_json::json!({"text": "hello"})),
            ("key", serde_json::json!({"combo": "ctrl+s"})),
        ] {
            assert!(
                session_grant_template(tool, &body).is_none(),
                "{tool} {body}"
            );
            let card = approval_card_data(tool, &body, "summary", "approve");
            assert!(!card.session_eligible, "{tool}");
        }
    }

    #[test]
    fn gui_auto_policy_and_full_card_text() {
        let empty: Vec<ApprovalRule> = Vec::new();
        for (tool, body) in [
            ("click", serde_json::json!({"x": 1, "y": 2})),
            ("type_text", serde_json::json!({"text": "rm -rf build\n"})),
            ("key", serde_json::json!({"combo": "win+r"})),
            ("clipboard_set", serde_json::json!({"text": "secret"})),
            (
                "batch",
                serde_json::json!({"actions": [{"tool": "type_text", "text": "hi"}]}),
            ),
        ] {
            assert_eq!(
                approval_gate("auto", false, tool, &body, &empty, &[], 100),
                ApprovalGate::NeedsCard,
                "{tool}"
            );
        }
        for (tool, body) in [
            ("move_mouse", serde_json::json!({"x": 1, "y": 2})),
            ("scroll", serde_json::json!({"x": 1, "y": 2, "delta_y": -3})),
        ] {
            assert_eq!(
                approval_gate("auto", false, tool, &body, &empty, &[], 100),
                ApprovalGate::Allowed,
                "{tool}"
            );
        }
        // An allow rule may cover GUI input (not destructive).
        let rules = vec![rule("allow", "click", "*")];
        assert_eq!(
            approval_gate(
                "auto",
                false,
                "click",
                &serde_json::json!({"x": 1, "y": 2}),
                &rules,
                &[],
                100
            ),
            ApprovalGate::Allowed
        );
        // The card carries the full typed text, not a char count.
        let body = serde_json::json!({"text": "the full typed sentence"});
        let card = approval_card_data("type_text", &body, "chars=23", "auto");
        assert!(card.full_text.contains("the full typed sentence"));
        assert!(!card.session_eligible);
    }

    #[test]
    fn deny_rules_block_equivalent_tools() {
        // batch_edit is edit and write per path, and the reverse.
        let batch_edit = serde_json::json!({"edits": [
            {"path": "C:\\proj\\a.txt", "old": "x", "new": "y"},
            {"path": "C:\\other\\b.txt", "old": "x", "new": "y"}
        ]});
        for denied_tool in ["edit_file", "write_file", "batch_edit"] {
            let rules = vec![rule("deny", denied_tool, "C:\\proj\\*")];
            for mode in ["approve", "auto", "turbo"] {
                assert_eq!(
                    approval_gate(mode, false, "batch_edit", &batch_edit, &rules, &[], 100),
                    ApprovalGate::HardDeny,
                    "{denied_tool} {mode}"
                );
            }
        }
        let rules = vec![rule("deny", "batch_edit", "C:\\proj\\*")];
        assert_eq!(
            approval_gate(
                "turbo",
                false,
                "write_file",
                &serde_json::json!({"path": "C:\\proj\\a.txt", "text": "x"}),
                &rules,
                &[],
                100
            ),
            ApprovalGate::HardDeny
        );
        // Undo is write and delete (blanket form at the gate,
        // path-specific form in execute_tool).
        for denied_tool in ["write_file", "edit_file", "delete_file"] {
            let rules = vec![rule("deny", denied_tool, "*")];
            for undo in ["undo_last", "undo_to"] {
                assert_eq!(
                    approval_gate(
                        "turbo",
                        false,
                        undo,
                        &serde_json::json!({"id": "x"}),
                        &rules,
                        &[],
                        100
                    ),
                    ApprovalGate::HardDeny,
                    "{denied_tool} {undo}"
                );
            }
        }
        // job_start and term_send are run_command; term_start is
        // blocked by a blanket shell deny.
        let rules = vec![rule("deny", "run_command", "git *")];
        for (tool, body) in [
            (
                "job_start",
                serde_json::json!({"command": "git push", "cwd": "C:\\proj"}),
            ),
            ("term_send", serde_json::json!({"text": "git push"})),
        ] {
            assert_eq!(
                approval_gate("turbo", false, tool, &body, &rules, &[], 100),
                ApprovalGate::HardDeny,
                "{tool}"
            );
        }
        let blanket = vec![rule("deny", "run_command", "*")];
        assert_eq!(
            approval_gate(
                "turbo",
                false,
                "term_start",
                &serde_json::json!({"cwd": "C:\\proj"}),
                &blanket,
                &[],
                100
            ),
            ApprovalGate::HardDeny
        );
        // A batch is its inner actions.
        let batch = serde_json::json!({"actions": [
            {"tool": "move_mouse", "x": 1, "y": 2},
            {"tool": "type_text", "text": "hello"}
        ]});
        let rules = vec![rule("deny", "type_text", "*")];
        assert_eq!(
            approval_gate("turbo", false, "batch", &batch, &rules, &[], 100),
            ApprovalGate::HardDeny
        );
        let click_batch = serde_json::json!({"actions": [{"tool": "click_element", "id": "e1"}]});
        let rules = vec![rule("deny", "click", "*")];
        assert_eq!(
            approval_gate("turbo", false, "batch", &click_batch, &rules, &[], 100),
            ApprovalGate::HardDeny
        );
        // Health, job reads, path readers and screenshot twins.
        let cases: Vec<(&str, &str, serde_json::Value, bool)> = vec![
            ("health", "*", serde_json::json!({}), true),
            ("job_status", "*", serde_json::json!({}), true),
            (
                "read_file",
                "C:\\proj\\*",
                serde_json::json!({"path": "C:\\proj", "pattern": "secret"}),
                true,
            ),
            ("screenshot", "*", serde_json::json!({}), true),
        ];
        let tools = ["health", "job_list", "grep_files", "wait_for_visual_change"];
        for ((denied_tool, pattern, body, is_read), tool) in cases.into_iter().zip(tools) {
            let rules = vec![rule("deny", denied_tool, pattern)];
            assert_eq!(
                approval_gate("turbo", is_read, tool, &body, &rules, &[], 100),
                ApprovalGate::HardDeny,
                "{denied_tool} blocks {tool}"
            );
        }
        // Allow rules do not expand to equivalents.
        let rules = vec![rule("allow", "batch_edit", "*")];
        assert_eq!(
            approval_gate(
                "approve",
                false,
                "write_file",
                &serde_json::json!({"path": "C:\\proj\\a.txt", "text": "x"}),
                &rules,
                &[],
                100
            ),
            ApprovalGate::NeedsCard
        );
    }

    #[test]
    fn self_update_always_cards_and_auto_gates() {
        let allow = vec![
            rule("allow", "self_update", "*"),
            rule("allow", "term_start", "*"),
            rule("allow", "undo_last", "*"),
        ];
        for mode in ["approve", "auto"] {
            assert_eq!(
                approval_gate(
                    mode,
                    false,
                    "self_update",
                    &serde_json::json!({}),
                    &allow,
                    &[],
                    100
                ),
                ApprovalGate::NeedsCard,
                "{mode}"
            );
        }
        // Turbo stays the user's explicit bypass, deny aside.
        assert_eq!(
            approval_gate(
                "turbo",
                false,
                "self_update",
                &serde_json::json!({}),
                &allow,
                &[],
                100
            ),
            ApprovalGate::Allowed
        );
        assert!(is_destructive(
            "self_update",
            &serde_json::json!({"allow_downgrade": true})
        ));
        assert!(!is_destructive("self_update", &serde_json::json!({})));
        // term_start asks in Auto unless an allow rule covers it;
        // undo asks as destructive even with an allow rule;
        // batch_edit runs in Auto like edit_file.
        let empty: Vec<ApprovalRule> = Vec::new();
        assert_eq!(
            approval_gate(
                "auto",
                false,
                "term_start",
                &serde_json::json!({"cwd": "C:\\proj"}),
                &empty,
                &[],
                100
            ),
            ApprovalGate::NeedsCard
        );
        assert_eq!(
            approval_gate(
                "auto",
                false,
                "term_start",
                &serde_json::json!({"cwd": "C:\\proj"}),
                &allow,
                &[],
                100
            ),
            ApprovalGate::Allowed
        );
        assert_eq!(
            approval_gate(
                "auto",
                false,
                "undo_last",
                &serde_json::json!({}),
                &allow,
                &[],
                100
            ),
            ApprovalGate::NeedsCard
        );
        assert_eq!(
            approval_gate(
                "auto",
                false,
                "batch_edit",
                &serde_json::json!({"edits": [{"path": "C:\\proj\\a.txt", "old": "x", "new": "y"}]}),
                &empty,
                &[],
                100
            ),
            ApprovalGate::Allowed
        );
    }

    #[test]
    fn session_dangerous_git_forms_get_no_grant() {
        for command in [
            "git clean -fd",
            "git clean -n",
            "git checkout .",
            "git checkout ./src",
            "git restore .",
            "git restore src/main.rs",
            "git reset --soft HEAD~1",
            "git push origin +main:main",
            "git push origin :main",
            "git push -fv origin main",
            "git branch -D feature",
        ] {
            let body = serde_json::json!({"command": command, "cwd": "C:\\proj"});
            assert!(
                session_grant_template("run_command", &body).is_none(),
                "{command}"
            );
        }
        // A branch-switch grant cannot be ridden into a discard,
        // and a push grant cannot be ridden into a force refspec.
        let switch = serde_json::json!({"command": "git checkout feature", "cwd": "C:\\proj"});
        let grant = encode_session_grant(
            &session_grant_template("run_command", &switch).unwrap(),
            2_000,
        );
        assert!(session_grant_matches("run_command", &switch, &grant, 1_000));
        for abuse in ["git checkout .", "git checkout -f feature"] {
            let body = serde_json::json!({"command": abuse, "cwd": "C:\\proj"});
            assert!(
                !session_grant_matches("run_command", &body, &grant, 1_000),
                "{abuse}"
            );
        }
        let push = serde_json::json!({"command": "git push origin main", "cwd": "C:\\proj"});
        let grant = encode_session_grant(
            &session_grant_template("run_command", &push).unwrap(),
            2_000,
        );
        for abuse in ["git push origin +main:main", "git push origin :main"] {
            let body = serde_json::json!({"command": abuse, "cwd": "C:\\proj"});
            assert!(
                !session_grant_matches("run_command", &body, &grant, 1_000),
                "{abuse}"
            );
        }
    }

    #[test]
    fn click_session_is_coordinate_bound() {
        let click = serde_json::json!({"x": 10, "y": 20, "button": "left", "double": false});
        let template = session_grant_template("click", &click).unwrap();
        assert!(template.pattern.contains("x=10"), "{}", template.pattern);
        let grant = encode_session_grant(&template, 2_000);
        assert!(session_grant_matches("click", &click, &grant, 1_000));
        for other in [
            serde_json::json!({"x": 11, "y": 20, "button": "left", "double": false}),
            serde_json::json!({"x": 10, "y": 20, "button": "right", "double": false}),
            serde_json::json!({"x": 10, "y": 20, "button": "left", "double": true}),
        ] {
            assert!(
                !session_grant_matches("click", &other, &grant, 1_000),
                "{other}"
            );
        }
    }

    #[test]
    fn relay_form_values_are_url_decoded_once() {
        assert_eq!(
            form_value(
                "relay_url=https%3A%2F%2Frelay.example%2Fbase%3Fx%3D1%26y%3D2",
                "relay_url"
            )
            .as_deref(),
            Some("https://relay.example/base?x=1&y=2")
        );
        // A literal %20 in the value survives: decode happens once.
        assert_eq!(
            form_value("folder=C%3A%5Ca%2520b", "folder").as_deref(),
            Some("C:\\a%20b")
        );
        let state = test_state("approve", Vec::new());
        {
            let mut guard = state.lock().unwrap();
            guard.config_path = std::env::temp_dir().join(format!(
                "muse-pc-use-relay-test-{}.json",
                std::process::id()
            ));
        }
        let form = "csrf=test-csrf&relay_url=https%3A%2F%2Frelay.example%2Fbase%3Fx%3D1%26y%3D2\
                    &relay_id=pc%201&relay_token=a%2Bb%26c%3Dd%25e";
        let response = handle_with_origin(
            &state,
            &request(
                "POST",
                "/dashboard/relay",
                vec![("host", "127.0.0.1:8765")],
                form,
            ),
            TransportOrigin::LocalDashboard,
        );
        assert_eq!(response.status, 303);
        let guard = state.lock().unwrap();
        assert_eq!(guard.config.relay_url, "https://relay.example/base?x=1&y=2");
        assert_eq!(guard.config.relay_id, "pc 1");
        assert_eq!(guard.config.relay_token, "a+b&c=d%e");
        let _ = std::fs::remove_file(&guard.config_path);
    }

    #[test]
    fn health_and_mcp_jobs_go_through_the_gate() {
        let rules = vec![rule("deny", "health", "*"), rule("deny", "job_status", "*")];
        let state = test_state("turbo", rules);
        let err = execute_tool(
            &state,
            &keys::AuthIdentity::master("x".into()),
            "health",
            &serde_json::json!({}),
        )
        .unwrap_err();
        assert_eq!((err.status, err.code), (403, "denied_by_rule"));
        let err = execute_tool(
            &state,
            &keys::AuthIdentity::master("x".into()),
            "job_list",
            &serde_json::json!({}),
        )
        .unwrap_err();
        assert_eq!((err.status, err.code), (403, "denied_by_rule"));
        // REST /v1/health is gated too, not a side door.
        let response = handle_with_origin(
            &state,
            &request(
                "GET",
                "/v1/health",
                vec![(
                    "authorization",
                    "Bearer test-key-0123456789abcdef0123456789",
                )],
                "",
            ),
            TransportOrigin::RemoteApi,
        );
        assert_eq!(response.status, 403);
        // MCP jobs resource reads through execute_tool/job_list.
        let body = serde_json::json!({
            "jsonrpc": "2.0", "id": 1, "method": "resources/read",
            "params": {"uri": "muse://agent/jobs"}
        })
        .to_string();
        let response = handle_with_origin(
            &state,
            &request(
                "POST",
                "/mcp",
                vec![(
                    "authorization",
                    "Bearer test-key-0123456789abcdef0123456789",
                )],
                &body,
            ),
            TransportOrigin::RemoteApi,
        );
        assert!(
            response.body.contains("denied_by_rule"),
            "{}",
            response.body
        );
    }

    #[test]
    fn shell_command_summary_is_redacted() {
        let body = serde_json::json!({
            "command": "git push https://user:secret-token@host/repo.git",
            "cwd": "C:\\proj"
        });
        let summary = params_summary("run_command", &body);
        assert!(!summary.contains("secret-token"), "{summary}");
        assert!(summary.contains("cmd=git chars="), "{summary}");
        assert!(summary.contains("sha256="), "{summary}");
        let assignment = redacted_command("TOKEN=secret-value curl example.com");
        assert!(!assignment.contains("secret-value"), "{assignment}");
        assert!(assignment.starts_with("<redacted>"), "{assignment}");
        // Redaction is idempotent for journal entries loaded back.
        assert_eq!(
            redacted_command(&summary[summary.find("git").unwrap()..]),
            summary[summary.find("git").unwrap()..]
        );
    }

    #[test]
    fn dry_run_plans_without_executing_in_every_mode() {
        let master = keys::AuthIdentity::master("x".into());
        for mode in ["observe", "approve", "auto", "turbo"] {
            let state = test_state(mode, Vec::new());
            // Shell, file and GUI mutating tools all plan only.
            for (tool, body) in [
                (
                    "run_command",
                    serde_json::json!({"command": "echo hi", "dry_run": true}),
                ),
                (
                    "write_file",
                    serde_json::json!({"path": "C:\\x.txt", "text": "hi", "dry_run": true}),
                ),
                (
                    "click",
                    serde_json::json!({"x": 1, "y": 2, "dry_run": true}),
                ),
                (
                    "batch",
                    serde_json::json!({"actions": [{"tool": "click", "x": 1, "y": 2}], "dry_run": true}),
                ),
            ] {
                let value = execute_tool(&state, &master, tool, &body)
                    .unwrap_or_else(|e| panic!("{mode} {tool}: {}", e.message));
                assert_eq!(value["dry_run"], true, "{mode} {tool}");
                assert_eq!(value["executed"], false, "{mode} {tool}");
                assert_eq!(value["planned"]["tool"], tool);
            }
            let log = state.lock().unwrap().recent_log.join("\n");
            assert!(log.contains("dry-run planned, not executed"), "{log}");
            assert!(
                state.lock().unwrap().pending.is_empty(),
                "no approval card for a plan"
            );
        }
        // A deny rule is reported inside the plan, not hidden.
        let state = test_state("turbo", vec![rule("deny", "run_command", "*")]);
        let value = execute_tool(
            &state,
            &master,
            "run_command",
            &serde_json::json!({"command": "echo hi", "dry_run": true}),
        )
        .unwrap();
        assert_eq!(value["planned"]["blocked_by_rule"], true);
        // Non-boolean dry_run and inner-batch dry_run are bad requests.
        let state = test_state("turbo", Vec::new());
        let err = execute_tool(
            &state,
            &master,
            "click",
            &serde_json::json!({"x": 1, "y": 2, "dry_run": "yes"}),
        )
        .unwrap_err();
        assert_eq!(err.code, "bad_request");
        let err = execute_tool(
            &state,
            &master,
            "batch",
            &serde_json::json!({"actions": [{"tool": "click", "x": 1, "y": 2, "dry_run": true}]}),
        )
        .unwrap_err();
        assert_eq!(err.code, "bad_request");
        // Top-level null and inner non-boolean/null fail closed
        // too, including inside an otherwise dry batch: none of
        // these may execute or silently plan.
        for (tool, body) in [
            (
                "click",
                serde_json::json!({"x": 1, "y": 2, "dry_run": null}),
            ),
            (
                "batch",
                serde_json::json!({"actions": [{"tool": "click", "x": 1, "y": 2, "dry_run": "yes"}]}),
            ),
            (
                "batch",
                serde_json::json!({"actions": [{"tool": "click", "x": 1, "y": 2, "dry_run": null}]}),
            ),
            (
                "batch",
                serde_json::json!({"dry_run": true, "actions": [{"tool": "click", "x": 1, "y": 2, "dry_run": "yes"}]}),
            ),
        ] {
            let err = execute_tool(&state, &master, tool, &body).unwrap_err();
            assert_eq!(
                (err.status, err.code),
                (400, "bad_request"),
                "{tool} {body}"
            );
        }
    }

    #[test]
    fn guide_or_pause_during_card_wait_stops_call_and_hooks() {
        // Approve mode: the call waits on a card, the user turns
        // guide mode (then, in a second run, Pause) on and only
        // then approves. The call must not execute and the
        // PreToolUse hook, a shell command, must not run.
        for guide in [true, false] {
            let dir = std::env::temp_dir().join(format!(
                "muse-pc-use-card-wait-{}-{}",
                if guide { "guide" } else { "pause" },
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let marker = dir.join("hook-ran.txt");
            let state = test_state("approve", Vec::new());
            {
                let mut state = state.lock().unwrap();
                state.agent_dir = dir.clone();
                state.config_path = dir.join("config.json");
                state.log_path = dir.join("actions.log");
                #[cfg(windows)]
                let command = format!(
                    "New-Item -ItemType File -Path '{}' -Force | Out-Null",
                    marker.display()
                );
                #[cfg(not(windows))]
                let command = format!("touch '{}'", marker.display());
                state.config.hooks = hooks::HooksConfig {
                    hooks: vec![hooks::Hook {
                        event: hooks::HookEvent::PreToolUse,
                        matcher: "*".to_string(),
                        command,
                        timeout_secs: 5,
                        on_failure: hooks::HookFailureAction::Warn,
                        enabled: true,
                    }],
                };
            }
            let master =
                keys::AuthIdentity::master(sha256_hex("test-key-0123456789abcdef0123456789"));
            let (tool, body) = if guide {
                (
                    "run_command",
                    serde_json::json!({"command": "echo should-not-run"}),
                )
            } else {
                ("click", serde_json::json!({"x": 1, "y": 2}))
            };
            let worker_state = state.clone();
            let worker =
                std::thread::spawn(move || execute_tool(&worker_state, &master, tool, &body));
            // Wait for the card, toggle safety state, approve.
            let deadline = Instant::now() + Duration::from_secs(10);
            loop {
                {
                    let mut state = state.lock().unwrap();
                    if !state.pending.is_empty() {
                        if guide {
                            state.guide_mode = true;
                            state.config.guide_mode = true;
                        } else {
                            state.paused = true;
                            state.config.paused = true;
                        }
                        state.pending[0].decision = Some(true);
                        break;
                    }
                }
                assert!(Instant::now() < deadline, "approval card never appeared");
                std::thread::sleep(Duration::from_millis(20));
            }
            let result = worker.join().unwrap();
            if guide {
                let value = result.unwrap();
                assert_eq!(value["dry_run"], true);
                assert_eq!(value["executed"], false);
                assert_eq!(value["guide_mode"], true);
            } else {
                let err = result.unwrap_err();
                assert_eq!((err.status, err.code), (409, "paused"));
            }
            assert!(!marker.exists(), "PreToolUse hook ran despite the toggle");
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn guide_mode_forces_dry_run_and_pause_refuses_gui() {
        let master = keys::AuthIdentity::master("x".into());
        let state = test_state("turbo", Vec::new());
        state.lock().unwrap().guide_mode = true;
        // Even an explicit dry_run false cannot execute in guide mode.
        let value = execute_tool(
            &state,
            &master,
            "run_command",
            &serde_json::json!({"command": "echo hi", "dry_run": false}),
        )
        .unwrap();
        assert_eq!(value["executed"], false);
        assert_eq!(value["guide_mode"], true);
        // Pause refuses GUI and batch, dry-run planning still works.
        state.lock().unwrap().guide_mode = false;
        state.lock().unwrap().paused = true;
        for (tool, body) in [
            ("click", serde_json::json!({"x": 1, "y": 2})),
            (
                "batch",
                serde_json::json!({"actions": [{"tool": "click", "x": 1, "y": 2}]}),
            ),
            ("type_text", serde_json::json!({"text": "hi"})),
        ] {
            let err = execute_tool(&state, &master, tool, &body).unwrap_err();
            assert_eq!((err.status, err.code), (409, "paused"), "{tool}");
        }
        let value = execute_tool(
            &state,
            &master,
            "click",
            &serde_json::json!({"x": 1, "y": 2, "dry_run": true}),
        )
        .unwrap();
        assert_eq!(value["planned"]["blocked_by_pause"], true);
        // Health reports both flags and writes readiness.json.
        let dir = std::env::temp_dir().join(format!(
            "muse-pc-use-health-readiness-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        {
            let mut state = state.lock().unwrap();
            state.agent_dir = dir.clone();
            state.config_path = dir.join("config.json");
            std::fs::write(&state.config_path, "{}").unwrap();
            state.guide_mode = true;
        }
        let health = execute_tool(&state, &master, "health", &serde_json::json!({})).unwrap();
        assert_eq!(health["paused"], true);
        assert_eq!(health["guide_mode"], true);
        assert!(health["readiness"]["problems"].is_array());
        let readiness: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(dir.join("readiness.json")).unwrap())
                .unwrap();
        assert_eq!(readiness["paused"], true);
        assert_eq!(readiness["guide_mode"], true);
        let ids: Vec<&str> = readiness["problems"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|p| p["id"].as_str())
            .collect();
        assert!(
            ids.contains(&"paused") && ids.contains(&"guide_mode"),
            "{ids:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn dashboard_pause_guide_and_kill_clears_pause() {
        let state = test_state("approve", Vec::new());
        // Kill saves config: point every path at a temp dir so
        // the test never dirties the repo working tree.
        let dir = std::env::temp_dir().join(format!(
            "muse-pc-use-dashboard-safety-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        {
            let mut state = state.lock().unwrap();
            state.agent_dir = dir.clone();
            state.config_path = dir.join("config.json");
            state.log_path = dir.join("actions.log");
        }
        let local = vec![
            ("host", "127.0.0.1:8765"),
            ("origin", "http://127.0.0.1:8765"),
        ];
        let post = |path: &str, body: &str| {
            handle_with_origin(
                &state,
                &request("POST", path, local.clone(), body),
                TransportOrigin::LocalDashboard,
            )
        };
        // Origin: null with Sec-Fetch-Site same-origin (some
        // browsers on a local page) still works with CSRF.
        let null_origin = vec![
            ("host", "127.0.0.1:8765"),
            ("origin", "null"),
            ("sec-fetch-site", "same-origin"),
        ];
        assert_eq!(
            handle_with_origin(
                &state,
                &request(
                    "POST",
                    "/dashboard/control",
                    null_origin,
                    "csrf=test-csrf&action=take"
                ),
                TransportOrigin::LocalDashboard,
            )
            .status,
            303
        );
        // Cross-site fetch proof never passes, and a browser
        // form error redirects back instead of raw JSON.
        let cross = vec![
            ("host", "127.0.0.1:8765"),
            ("origin", "https://evil.example"),
            ("sec-fetch-site", "cross-site"),
        ];
        let denied = handle_with_origin(
            &state,
            &request(
                "POST",
                "/dashboard/control",
                cross,
                "csrf=test-csrf&action=allow",
            ),
            TransportOrigin::LocalDashboard,
        );
        assert_eq!(denied.status, 303);
        assert!(denied
            .headers
            .iter()
            .any(|(k, v)| k == "Location" && v == "/?dashboard_write=forbidden"));
        assert_eq!(
            post("/dashboard/pause", "csrf=test-csrf&enabled=1").status,
            303
        );
        assert!(state.lock().unwrap().paused);
        let epoch_before_guide = BATCH_EPOCH.load(std::sync::atomic::Ordering::SeqCst);
        assert_eq!(
            post("/dashboard/guide", "csrf=test-csrf&enabled=1").status,
            303
        );
        assert!(state.lock().unwrap().guide_mode);
        // Guide-on bumps the batch epoch, like Pause-on and kill,
        // so a running batch stops between actions.
        assert!(
            BATCH_EPOCH.load(std::sync::atomic::Ordering::SeqCst) > epoch_before_guide,
            "guide-on must bump BATCH_EPOCH"
        );
        // Pause and guide persist in config.json for a restart,
        // and readiness.json already reflects both toggles.
        let saved: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(dir.join("config.json")).unwrap())
                .unwrap();
        assert_eq!(saved["paused"], true);
        assert_eq!(saved["guide_mode"], true);
        let readiness: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(dir.join("readiness.json")).unwrap())
                .unwrap();
        assert_eq!(readiness["paused"], true);
        assert_eq!(readiness["guide_mode"], true);
        // Banner and controls render, double-Esc handler present.
        let html = dashboard_html(&mut state.lock().unwrap());
        assert!(html.contains("safety-banner"), "banner missing");
        assert!(html.contains("Resume GUI"));
        assert!(html.contains("Guide mode"));
        assert!(DASHBOARD_JS.contains("Double-Esc kill switch"));
        assert!(DASHBOARD_JS.contains("'/dashboard/kill'"));
        // Kill switch clears pause and lands in Observe.
        assert_eq!(post("/dashboard/kill", "csrf=test-csrf").status, 303);
        {
            let state = state.lock().unwrap();
            assert!(!state.paused);
            assert!(!state.config.paused, "kill clears persisted pause");
            assert!(state.guide_mode, "kill leaves guide mode as set");
            assert_eq!(state.config.mode, "observe");
        }
        // Readiness was refreshed by the kill itself, not left
        // reporting the pre-kill mode and pause until health.
        let readiness: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(dir.join("readiness.json")).unwrap())
                .unwrap();
        assert_eq!(readiness["mode"], "observe");
        assert_eq!(readiness["paused"], false);
        assert_eq!(readiness["guide_mode"], true);
        // Mode and persistent-Turbo changes refresh it too.
        assert_eq!(
            post("/dashboard/mode", "csrf=test-csrf&mode=approve").status,
            303
        );
        let readiness: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(dir.join("readiness.json")).unwrap())
                .unwrap();
        assert_eq!(readiness["mode"], "approve");
        assert_eq!(
            post("/dashboard/turbo-persistent", "csrf=test-csrf&enabled=1").status,
            303
        );
        let readiness: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(dir.join("readiness.json")).unwrap())
                .unwrap();
        assert_eq!(readiness["mode"], "turbo");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unknown_mode_needs_card_and_exact_host_only() {
        let body = serde_json::json!({"command": "git status", "cwd": "C:\\proj"});
        for mode in ["Approve", "TURBO", "", "observe", "approve"] {
            assert_eq!(
                approval_gate(mode, false, "run_command", &body, &[], &[], 100),
                ApprovalGate::NeedsCard,
                "mode {mode:?} must not bypass the card"
            );
        }
        for host in ["127.0.0.1:8765", "localhost:8765", "LOCALHOST:8765"] {
            let req = request("GET", "/", vec![("host", host)], "");
            assert_eq!(
                classify_listener_request(&req, DEFAULT_PORT),
                TransportOrigin::LocalDashboard,
                "{host}"
            );
        }
        for host in [
            "localhost",
            "127.0.0.1",
            "[::1]:8765",
            "localhost:9999",
            "127.0.0.1:8765.evil.example",
            "evil.example:8765",
        ] {
            let req = request("GET", "/", vec![("host", host)], "");
            assert_eq!(
                classify_listener_request(&req, DEFAULT_PORT),
                TransportOrigin::RemoteApi,
                "{host} must not reach the dashboard"
            );
        }
        // Startup: unknown mode plus persistent Turbo still
        // fails closed to Observe.
        let state = test_state("Approve", Vec::new());
        let mut config = state.lock().unwrap().config.clone();
        config.turbo_persistent = true;
        apply_startup_mode(&mut config);
        assert_eq!(config.mode, "observe");
    }

    #[test]
    fn dry_run_self_update_never_exits_and_update_is_single_flight() {
        let installed = serde_json::json!({
            "ok": true, "installed": "v1.0.0", "restarting": true,
        });
        assert!(update_installed("self_update", &installed));
        for plan in [
            serde_json::json!({"dry_run": true, "planned": {"tool": "self_update"}}),
            serde_json::json!({"ok": true}),
            serde_json::json!({"ok": true, "installed": "v1.0.0"}),
            serde_json::json!({"ok": true, "restarting": true}),
            serde_json::json!({
                "ok": true, "installed": "v1.0.0", "restarting": true, "dry_run": true,
            }),
        ] {
            assert!(
                !update_installed("self_update", &plan),
                "plan must not exit the agent: {plan}"
            );
        }
        assert!(!update_installed("run_command", &installed));
        let guard = try_begin_update().expect("first update begins");
        assert!(try_begin_update().is_none(), "second update refused");
        drop(guard);
        assert!(try_begin_update().is_some(), "guard release frees the slot");
    }

    fn pending_card(id: u64) -> PendingApproval {
        PendingApproval {
            id,
            tool: "run_command".to_string(),
            summary: "git status".to_string(),
            preview: None,
            pattern: "git *".to_string(),
            decision: None,
            created_unix: now_unix(),
            timeout_secs: 60,
            client_id: "master".to_string(),
            client_name: "master".to_string(),
        }
    }

    #[test]
    fn approval_decision_is_final_and_grant_is_atomic() {
        let state = test_state("approve", Vec::new());
        {
            let mut guard = state.lock().unwrap();
            guard.pending.push(pending_card(9101));
            guard.pending.push(pending_card(9102));
        }
        for id in [9101, 9102] {
            register_session_template(
                id,
                "run_command",
                Some(SessionGrantTemplate {
                    pattern: "git *".to_string(),
                    cwd: "C:\\proj".to_string(),
                }),
            );
        }
        let local = vec![
            ("host", "127.0.0.1:8765"),
            ("origin", "http://127.0.0.1:8765"),
        ];
        let decide = |id: u64, decision: &str| {
            handle_with_origin(
                &state,
                &request(
                    "POST",
                    "/dashboard/approve",
                    local.clone(),
                    &format!("csrf=test-csrf&id={id}&decision={decision}"),
                ),
                TransportOrigin::LocalDashboard,
            )
        };
        // Session first, then reject: the reject is ignored and
        // the grant matches the final (approved) decision.
        assert_eq!(decide(9101, "session").status, 303);
        assert_eq!(decide(9101, "reject").status, 303);
        {
            let guard = state.lock().unwrap();
            assert_eq!(guard.pending[0].decision, Some(true));
            assert_eq!(guard.session_approvals.len(), 1);
        }
        // Reject first, then session: no grant is minted.
        assert_eq!(decide(9102, "reject").status, 303);
        assert_eq!(decide(9102, "session").status, 303);
        let guard = state.lock().unwrap();
        assert_eq!(guard.pending[1].decision, Some(false));
        assert_eq!(guard.session_approvals.len(), 1, "reject leaves no grant");
    }

    #[test]
    fn pending_approvals_are_capped() {
        let state = test_state("approve", Vec::new());
        {
            let mut guard = state.lock().unwrap();
            for id in 1..=MAX_PENDING_APPROVALS as u64 {
                guard.pending.push(pending_card(id));
            }
            guard.next_approval_id = MAX_PENDING_APPROVALS as u64 + 1;
        }
        let err = execute_tool(
            &state,
            &keys::AuthIdentity::master("x".into()),
            "run_command",
            &serde_json::json!({"command": "git status", "cwd": "C:\\proj"}),
        )
        .unwrap_err();
        assert_eq!((err.status, err.code), (429, "approval_queue_full"));
        assert_eq!(
            state.lock().unwrap().pending.len(),
            MAX_PENDING_APPROVALS,
            "no card past the cap"
        );
    }

    #[test]
    fn save_failure_never_claims_ok() {
        let dir =
            std::env::temp_dir().join(format!("muse-pc-use-save-fail-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let state = test_state("approve", Vec::new());
        let old_hash = {
            let mut guard = state.lock().unwrap();
            guard.agent_dir = dir.clone();
            // Parent does not exist: every save fails.
            guard.config_path = dir.join("missing").join("config.json");
            guard.log_path = dir.join("actions.log");
            guard.config.key_hash.clone()
        };
        let local = vec![
            ("host", "127.0.0.1:8765"),
            ("origin", "http://127.0.0.1:8765"),
        ];
        let post = |path: &str, body: &str| {
            handle_with_origin(
                &state,
                &request("POST", path, local.clone(), body),
                TransportOrigin::LocalDashboard,
            )
        };
        // Raising the mode does not commit without a save.
        assert_eq!(
            post("/dashboard/mode", "csrf=test-csrf&mode=turbo").status,
            303
        );
        {
            let guard = state.lock().unwrap();
            assert_eq!(guard.config.mode, "approve", "unsaved Turbo must not run");
            assert!(guard.key_notice.is_some(), "failure surfaced in dashboard");
            assert!(
                guard.recent_log.iter().any(|l| l.contains("not applied")),
                "log is honest: {:?}",
                guard.recent_log
            );
        }
        // Pause-on is the safe direction: applies in memory,
        // still logged as an error, never ok.
        assert_eq!(
            post("/dashboard/pause", "csrf=test-csrf&enabled=1").status,
            303
        );
        {
            let guard = state.lock().unwrap();
            assert!(guard.paused);
            assert!(
                guard
                    .recent_log
                    .iter()
                    .any(|l| l.contains("paused in memory") && l.ends_with("error")),
                "log is honest: {:?}",
                guard.recent_log
            );
        }
        // Rotation does not commit or show a key without a save.
        assert_eq!(post("/dashboard/rotate-key", "csrf=test-csrf").status, 303);
        {
            let guard = state.lock().unwrap();
            assert_eq!(guard.config.key_hash, old_hash);
            assert!(guard.pairing_key.is_none());
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rest_non_object_body_is_400_not_defaults() {
        let state = test_state("turbo", Vec::new());
        for body in ["[1,2]", "\"git status\"", "42", "null"] {
            let response = handle(
                &state,
                &request(
                    "POST",
                    "/v1/tools/run_command",
                    vec![
                        ("host", "127.0.0.1:8765"),
                        (
                            "authorization",
                            "Bearer test-key-0123456789abcdef0123456789",
                        ),
                    ],
                    body,
                ),
            );
            assert_eq!(response.status, 400, "body {body}");
            assert!(response.body.contains("bad_json"), "{}", response.body);
        }
    }

    #[test]
    fn shown_keys_expire() {
        let state = test_state("approve", Vec::new());
        let mut guard = state.lock().unwrap();
        guard.pairing_key = Some("ttl-test-pairing-key-unique".to_string());
        guard.shown_client_key = Some((
            "phone".to_string(),
            "phone".to_string(),
            "ttl-test-client-key-unique".to_string(),
        ));
        let now = Instant::now();
        expire_shown_keys_at(&mut guard, now, Duration::from_secs(0));
        assert!(guard.pairing_key.is_some(), "first sight starts the TTL");
        expire_shown_keys_at(&mut guard, now, Duration::from_secs(0));
        assert!(guard.pairing_key.is_none(), "expired pairing key cleared");
        assert!(
            guard.shown_client_key.is_none(),
            "expired client key cleared"
        );
    }
}
