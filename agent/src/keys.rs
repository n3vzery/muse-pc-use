//! Scoped per-client keys. The master pairing key stays implicit
//! full access; client keys carry a composable scope set that is a
//! ceiling only: mode, deny rules, allowlist, hard deny, sandbox
//! and hooks still apply inside scope, and Turbo never widens it.
//! Only SHA-256 hashes are stored, same as the master key.

use serde::{Deserialize, Serialize};

pub const MAX_CLIENT_KEYS: usize = 32;
pub const SCOPES: &[&str] = &["read", "gui", "files", "shell", "admin", "full"];

#[derive(Serialize, Deserialize, Clone)]
pub(crate) struct ClientKey {
    pub(crate) id: String,
    pub(crate) name: String,
    pub(crate) key_hash: String,
    /// Raw strings, parsed fail-closed: an unknown future scope is
    /// dropped, never a config parse failure.
    #[serde(default)]
    pub(crate) scopes: Vec<String>,
    #[serde(default)]
    pub(crate) created_unix: u64,
}

#[derive(Clone, Debug)]
pub(crate) struct AuthIdentity {
    pub(crate) id: String,
    pub(crate) name: String,
    pub(crate) scopes: Vec<String>,
    pub(crate) key_hash: String,
}

impl AuthIdentity {
    pub(crate) fn master(key_hash: String) -> Self {
        AuthIdentity {
            id: "master".to_string(),
            name: "master".to_string(),
            scopes: vec!["full".to_string()],
            key_hash,
        }
    }
    pub(crate) fn is_master(&self) -> bool {
        self.id == "master"
    }
    fn has(&self, scope: &str) -> bool {
        self.scopes.iter().any(|s| s == "full" || s == scope)
    }
    /// Scope gate for one tool call. Health works for any valid
    /// key so setup probes never fail on scope. plan_submit is
    /// allowed only when every step tool is in scope.
    pub(crate) fn allows(&self, tool: &str, body: &serde_json::Value) -> bool {
        if self.has("full") || tool == "health" || tool == "plan_status" {
            return true;
        }
        if tool == "plan_submit" {
            let steps = body.get("steps").and_then(|v| v.as_array());
            return match steps {
                Some(steps) if !steps.is_empty() => steps.iter().all(|step| {
                    step.get("tool")
                        .and_then(|v| v.as_str())
                        .map(|t| self.allows(t, &serde_json::json!({})))
                        .unwrap_or(false)
                }),
                _ => false,
            };
        }
        if tool == "plan_revoke" {
            // Ownership is checked in execute_tool; any non-read
            // scope may attempt, read-only keys may not.
            return ["gui", "files", "shell", "admin"]
                .iter()
                .any(|s| self.has(s));
        }
        match required_scopes(tool) {
            Some(scopes) => scopes.iter().any(|s| self.has(s)),
            // Unclassified future tool: full/master only.
            None => false,
        }
    }
    pub(crate) fn allows_tool_name(&self, tool: &str) -> bool {
        if tool == "plan_submit" {
            return self.has("full")
                || ["gui", "files", "shell", "admin"]
                    .iter()
                    .any(|s| self.has(s));
        }
        self.allows(tool, &serde_json::json!({}))
    }
}

/// Any one of the listed scopes grants the tool. Domain scopes
/// include their own reads; `read` is safe reads only (no
/// clipboard, no other clients' output, no history).
fn required_scopes(tool: &str) -> Option<&'static [&'static str]> {
    Some(match tool {
        "screenshot"
        | "list_windows"
        | "list_monitors"
        | "ui_tree"
        | "find_element"
        | "wait_for_visual_change" => &["read", "gui"],
        "list_dir" | "read_file" | "stat" | "search_files" | "glob_files" | "grep_files"
        | "repo_map" => &["read", "files"],
        "update_check" | "list_processes" => &["read", "shell", "admin"],
        "clipboard_get" | "click" | "move_mouse" | "scroll" | "type_text" | "key"
        | "click_element" | "type_element" | "batch" | "clipboard_set" => &["gui"],
        "checkpoint_list" | "watch_poll" | "write_file" | "edit_file" | "batch_edit"
        | "apply_patch" | "create_dir" | "delete_file" | "undo_last" | "undo_to"
        | "watch_start" | "watch_stop" => &["files"],
        "command_output" | "term_read" | "term_status" | "job_list" | "job_status"
        | "job_output" | "run_command" | "term_start" | "term_send" | "term_interrupt"
        | "term_stop" | "job_start" | "job_cancel" | "kill_process" => &["shell"],
        "history" | "self_update" => &["admin"],
        _ => return None,
    })
}

pub(crate) fn normalize_scopes(raw: &[String]) -> Vec<String> {
    let mut scopes: Vec<String> = Vec::new();
    for scope in raw {
        let scope = scope.trim().to_lowercase();
        if SCOPES.contains(&scope.as_str()) && !scopes.contains(&scope) {
            scopes.push(scope);
        }
    }
    if scopes.iter().any(|s| s == "full") {
        return vec!["full".to_string()];
    }
    scopes
}

pub(crate) fn validate_new_key(
    existing: &[ClientKey],
    name: &str,
    scopes: &[String],
) -> Result<(String, Vec<String>), String> {
    let name = name.trim().to_string();
    if name.is_empty() || name.chars().count() > 64 || name.chars().any(|c| c.is_control()) {
        return Err("name must be 1 to 64 characters without control characters".into());
    }
    if existing.iter().any(|k| k.name.eq_ignore_ascii_case(&name)) {
        return Err("a client key with that name already exists".into());
    }
    if existing.len() >= MAX_CLIENT_KEYS {
        return Err(format!("at most {MAX_CLIENT_KEYS} client keys"));
    }
    let scopes = normalize_scopes(scopes);
    if scopes.is_empty() {
        return Err("pick at least one scope".into());
    }
    Ok((name, scopes))
}

/// Mint a client key id that collides with nothing: not an
/// existing client key and not the reserved master id. A
/// collision would make revoke, session approvals and plan
/// ownership hit both keys at once. Regenerates on collision;
/// the generator is injected so the loop is testable.
pub(crate) fn unique_client_id(
    existing: &[ClientKey],
    mut generate: impl FnMut() -> Result<String, String>,
) -> Result<String, String> {
    for _ in 0..16 {
        let id = generate()?;
        if id != "master" && !existing.iter().any(|k| k.id == id) {
            return Ok(id);
        }
    }
    Err("could not mint a unique client key id".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn identity(scopes: &[&str]) -> AuthIdentity {
        AuthIdentity {
            id: "abc".into(),
            name: "test".into(),
            scopes: scopes.iter().map(|s| s.to_string()).collect(),
            key_hash: "x".into(),
        }
    }

    #[test]
    fn scope_matrix() {
        let body = serde_json::json!({});
        let read = identity(&["read"]);
        assert!(read.allows("read_file", &body));
        assert!(read.allows("screenshot", &body));
        assert!(!read.allows("write_file", &body));
        assert!(!read.allows("clipboard_get", &body));
        assert!(!read.allows("history", &body));
        assert!(read.allows("health", &body));
        let files = identity(&["files"]);
        assert!(files.allows("edit_file", &body));
        assert!(!files.allows("run_command", &body));
        assert!(!files.allows("screenshot", &body));
        let shell = identity(&["shell"]);
        assert!(shell.allows("run_command", &body));
        assert!(!shell.allows("write_file", &body));
        assert!(identity(&["full"]).allows("anything_future", &body));
        assert!(!read.allows("anything_future", &body));
        // Every shipped tool is classified or a plan/health special.
        for tool in crate::mcp::tool_definitions() {
            let name = tool["name"].as_str().unwrap();
            assert!(
                required_scopes(name).is_some()
                    || matches!(
                        name,
                        "health" | "plan_submit" | "plan_status" | "plan_revoke"
                    ),
                "unclassified tool {name}"
            );
        }
    }

    #[test]
    fn plan_submit_needs_step_scopes() {
        let files = identity(&["files"]);
        let ok = serde_json::json!({"steps":[{"tool":"edit_file"}]});
        let bad = serde_json::json!({"steps":[{"tool":"run_command"}]});
        assert!(files.allows("plan_submit", &ok));
        assert!(!files.allows("plan_submit", &bad));
        assert!(!files.allows("plan_submit", &serde_json::json!({"steps":[]})));
    }

    #[test]
    fn client_id_regenerates_on_collision() {
        let existing = vec![ClientKey {
            id: "taken".into(),
            name: "a".into(),
            key_hash: "x".into(),
            scopes: vec!["read".into()],
            created_unix: 0,
        }];
        let mut calls = 0;
        let id = unique_client_id(&existing, || {
            calls += 1;
            Ok(if calls < 3 { "taken" } else { "fresh" }.to_string())
        })
        .unwrap();
        assert_eq!(id, "fresh");
        assert!(unique_client_id(&existing, || Ok("master".to_string())).is_err());
    }

    #[test]
    fn validation() {
        assert!(validate_new_key(&[], " friend ", &["read".into()]).is_ok());
        assert!(validate_new_key(&[], "", &["read".into()]).is_err());
        assert!(validate_new_key(&[], "x", &["bogus".into()]).is_err());
        let (_, scopes) = validate_new_key(&[], "x", &["full".into(), "read".into()]).unwrap();
        assert_eq!(scopes, ["full"]);
    }
}
