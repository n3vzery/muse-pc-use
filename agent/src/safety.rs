//! Safety gate patterns ported as ideas from freefall (MIT,
//! walidboulanouar/freefall; see docs/FREEFALL-PORT.md). Clean
//! reimplementation for this harness: dry-run planning, guide
//! mode, user-input pause, a readiness report and a fake-desktop
//! demo. No own LLM or voice loop lives here or anywhere in the
//! agent: the planner is the MCP client, this module only decides
//! whether a call may touch the real PC.

use std::path::Path;

/// Parse the optional per-call `dry_run` flag. Absent is false;
/// anything present must be a boolean. Null and other
/// non-booleans are a bad request, never silently false, so a
/// planner typo cannot turn a plan into an execution (v0.18.1:
/// null used to parse as false, fail closed now).
pub fn dry_run_requested(body: &serde_json::Value) -> Result<bool, String> {
    match body.get("dry_run") {
        None => Ok(false),
        Some(value) => value
            .as_bool()
            .ok_or_else(|| "bad_request: dry_run must be a boolean".to_string()),
    }
}

/// Validate dry_run inside batch actions. A non-boolean inner
/// value (null included) is a bad request even when the batch
/// itself is a dry run: silently ignoring it could execute an
/// action the planner meant to plan. Inner `dry_run: true`
/// while the batch runs for real is ambiguous, so the gate
/// refuses it and names the supported shape: dry_run on the
/// batch itself. Inner false is explicit and matches the batch.
pub fn batch_inner_dry_run_error(body: &serde_json::Value, batch_dry_run: bool) -> Option<String> {
    let actions = body.get("actions").and_then(|v| v.as_array())?;
    for action in actions {
        match dry_run_requested(action) {
            Err(message) => return Some(message),
            Ok(true) if !batch_dry_run => {
                return Some(
                    "dry_run inside a batch action is not supported; set dry_run on the batch itself"
                        .to_string(),
                );
            }
            Ok(_) => {}
        }
    }
    None
}

/// GUI input tools the dashboard Pause switch refuses. Reads
/// (screenshot, ui_tree, clipboard_get) stay available while
/// paused so the planner can see the PC it must not touch, and
/// file and shell tools are not paused: Pause is the user taking
/// the mouse and keyboard back, not a second Observe mode.
pub fn pausable(tool: &str, body: &serde_json::Value) -> bool {
    match tool {
        "click" | "type_text" | "key" | "move_mouse" | "scroll" | "click_element"
        | "type_element" | "clipboard_set" => true,
        "batch" => body
            .get("actions")
            .and_then(|v| v.as_array())
            .map(|actions| {
                actions.iter().any(|action| {
                    let inner = action.get("tool").and_then(|v| v.as_str()).unwrap_or("");
                    pausable(inner, action) || inner == "wait"
                })
            })
            .unwrap_or(true),
        _ => false,
    }
}

/// The planned-action answer for a dry run. Summaries are the
/// same redacted strings the log carries (typed and clipboard
/// text by length only, shell commands redacted), so a plan can
/// be shown to the user without leaking what would be typed.
#[allow(clippy::too_many_arguments)]
pub fn planned_action(
    tool: &str,
    body: &serde_json::Value,
    summary: &str,
    mode: &str,
    guide_mode: bool,
    paused: bool,
    blocked_by_rule: bool,
    would_require_approval: bool,
) -> serde_json::Value {
    let mut planned = serde_json::json!({
        "tool": tool,
        "summary": summary,
        "destructive": crate::is_destructive(tool, body),
        "would_require_approval": would_require_approval,
        "blocked_by_rule": blocked_by_rule,
        "blocked_by_observe": mode == "observe"
            && crate::tool_is_read(tool) == Some(false),
        "blocked_by_pause": paused && pausable(tool, body),
    });
    if tool == "batch" {
        let actions: Vec<serde_json::Value> = body
            .get("actions")
            .and_then(|v| v.as_array())
            .map(|items| {
                items
                    .iter()
                    .map(|action| {
                        let inner = action.get("tool").and_then(|v| v.as_str()).unwrap_or("?");
                        serde_json::json!({
                            "tool": inner,
                            "summary": crate::params_summary(inner, action),
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();
        planned["actions"] = serde_json::json!(actions);
    }
    serde_json::json!({
        "ok": true,
        "dry_run": true,
        "executed": false,
        "tool": tool,
        "mode": mode,
        "guide_mode": guide_mode,
        "paused": paused,
        "summary": summary,
        "planned": planned,
        "note": "dry run: nothing was executed; resend without dry_run (and with guide mode off) to run it",
    })
}

/// Facts the readiness report is built from. None means the
/// caller cannot know (doctor before start, agent without a
/// Tailscale probe yet) and the check is skipped, never guessed.
#[derive(Default)]
pub struct ReadinessFacts {
    pub version: String,
    pub mode: Option<String>,
    pub port: Option<u16>,
    pub paused: bool,
    pub guide_mode: bool,
    pub config_present: Option<bool>,
    pub config_parseable: Option<bool>,
    pub dashboard_answering: Option<bool>,
    pub watchdog_running: Option<bool>,
    pub stop_flag_active: Option<bool>,
    pub allowlist_empty: Option<bool>,
    pub tailscale_detected: Option<bool>,
    pub tailscale_serve: Option<bool>,
    pub tunnel_enabled_no_url: Option<bool>,
    pub jobs_degraded: Option<bool>,
    pub sandbox_level3_selected: Option<bool>,
    pub update_available: Option<String>,
}

fn problem(id: &str, severity: &str, message: &str, fix: &str) -> serde_json::Value {
    serde_json::json!({
        "id": id,
        "severity": severity,
        "message": message,
        "fix": fix,
    })
}

/// Build the readiness value shared by readiness.json and
/// health, and embedded in --doctor --json (doctor adds wider
/// local fields around it, see watchdog::doctor_value). Plain
/// fixes, no secrets: no key hash, no relay token, no
/// allowlist paths, no PC name.
pub fn readiness_value(facts: &ReadinessFacts, updated_unix: u64) -> serde_json::Value {
    let mut problems: Vec<serde_json::Value> = Vec::new();
    if facts.config_present == Some(false) {
        problems.push(problem(
            "config_missing",
            "error",
            "no config.json yet, the agent has not finished a first start",
            "start muse-host-agent.exe once and save the pairing key it shows in the dashboard",
        ));
    }
    if facts.config_parseable == Some(false) {
        problems.push(problem(
            "config_unparseable",
            "error",
            "config.json does not parse",
            "the agent restores config.json.bak on start; if it still fails, keep both files and check actions.log",
        ));
    }
    if facts.dashboard_answering == Some(false) {
        problems.push(problem(
            "dashboard_not_answering",
            "error",
            "the dashboard is not answering on 127.0.0.1",
            "start muse-host-agent.exe, or check watchdog.log in the agent folder for a crash loop",
        ));
    }
    if facts.stop_flag_active == Some(true) {
        problems.push(problem(
            "intentional_stop",
            "warning",
            "an intentional stop is recorded for this boot, the watchdog stays off",
            "start the agent by hand to re-arm supervision",
        ));
    } else if facts.watchdog_running == Some(false) {
        problems.push(problem(
            "watchdog_not_running",
            "warning",
            "the watchdog is not running, a crashed agent stays down",
            "restart the agent; it respawns the watchdog on start",
        ));
    }
    if facts.allowlist_empty == Some(true) && facts.mode.as_deref() != Some("turbo") {
        problems.push(problem(
            "allowlist_empty",
            "warning",
            "the allowlist is empty, file tools have nowhere to work outside Turbo",
            "add a folder in the dashboard Allowlist section",
        ));
    }
    if facts.tailscale_detected == Some(false) {
        problems.push(problem(
            "tailscale_not_detected",
            "warning",
            "Tailscale is not detected, remote clients cannot reach this PC yet",
            "install Tailscale, log in, then run: tailscale serve --bg http://127.0.0.1:8765",
        ));
    } else if facts.tailscale_serve == Some(false) {
        problems.push(problem(
            "tailscale_serve_off",
            "warning",
            "Tailscale is up but Serve does not publish this agent",
            "run: tailscale serve --bg http://127.0.0.1:8765",
        ));
    }
    if facts.tunnel_enabled_no_url == Some(true) {
        problems.push(problem(
            "tunnel_no_url",
            "warning",
            "the Cloudflare quick tunnel is on but has no URL yet",
            "wait for the tunnel, or turn it off in the dashboard and use Tailscale Serve",
        ));
    }
    if facts.jobs_degraded == Some(true) {
        problems.push(problem(
            "jobs_degraded",
            "warning",
            "the background job journal is degraded, job ids are preserved but history may be incomplete",
            "check actions.log in the agent folder and restart the agent",
        ));
    }
    if facts.sandbox_level3_selected == Some(true) {
        problems.push(problem(
            "sandbox_level3_gate",
            "warning",
            "sandbox level 3 is selected but its broker, firewall and ACL proof gate is not met, shell calls refuse",
            "pick level 1 or 2 in the dashboard, or finish the proof checklist in docs/SANDBOX-LEVEL3.md",
        ));
    }
    if facts.paused {
        problems.push(problem(
            "paused",
            "warning",
            "GUI input is paused by the user in the dashboard",
            "press Resume in the dashboard Mode panel, or use the kill switch",
        ));
    }
    if facts.guide_mode {
        problems.push(problem(
            "guide_mode",
            "warning",
            "guide mode is on, mutating calls return a dry-run plan and execute nothing",
            "turn guide mode off in the dashboard Mode panel to execute for real",
        ));
    }
    if let Some(tag) = &facts.update_available {
        problems.push(problem(
            "update_available",
            "info",
            &format!("update {tag} is available"),
            "update from the dashboard Agent update panel when ready",
        ));
    }
    let ready = !problems
        .iter()
        .any(|p| p.get("severity").and_then(|v| v.as_str()) == Some("error"));
    serde_json::json!({
        "ok": true,
        "ready": ready,
        "version": facts.version,
        "mode": facts.mode,
        "port": facts.port,
        "paused": facts.paused,
        "guide_mode": facts.guide_mode,
        "problems": problems,
        "updated_unix": updated_unix,
    })
}

pub fn readiness_path(dir: &Path) -> std::path::PathBuf {
    dir.join("readiness.json")
}

/// Write readiness.json atomically (same replace as config).
/// Best effort: a failed write never blocks the agent.
pub fn write_readiness(dir: &Path, value: &serde_json::Value) -> Result<(), String> {
    let text = serde_json::to_string_pretty(value).map_err(|e| e.to_string())?;
    crate::atomic_write(&readiness_path(dir), text.as_bytes())
}

/// The --demo fake desktop: a simulated screen and window list
/// for trying planner output shapes offline. No capture, no
/// network, no key, no config read, exits ok.
pub fn demo_value() -> serde_json::Value {
    serde_json::json!({
        "ok": true,
        "demo": true,
        "note": "fake desktop: no screen was captured, no network was used, no key was read",
        "screen": {"width": 1920, "height": 1080, "cursor": {"x": 960, "y": 540}},
        "monitors": [
            {"index": 0, "primary": true, "x": 0, "y": 0, "width": 1920, "height": 1080, "scale_percent": 100}
        ],
        "windows": [
            {"title": "Demo Editor - notes.txt", "process": "demo-editor.exe", "x": 120, "y": 80, "width": 1100, "height": 720, "foreground": true},
            {"title": "Demo Browser", "process": "demo-browser.exe", "x": 420, "y": 160, "width": 1200, "height": 760, "foreground": false},
            {"title": "Demo Terminal", "process": "demo-terminal.exe", "x": 80, "y": 520, "width": 900, "height": 420, "foreground": false}
        ],
        "example_plan": planned_action(
            "click",
            &serde_json::json!({"x": 640, "y": 360, "dry_run": true}),
            "x=640 y=360",
            "approve",
            false,
            false,
            false,
            true,
        ),
        "next": "run the real agent and call health, then screenshot with if_hash, then a mutating tool with dry_run true",
    })
}

pub fn demo_report() -> String {
    let value = demo_value();
    let mut lines = vec![
        format!("muse-host-agent {} --demo (fake desktop)", crate::VERSION),
        "No screen was captured, no network was used, no key was read.".to_string(),
        "Screen: 1920x1080, cursor at 960,540, one monitor at 100% scale.".to_string(),
        "Windows:".to_string(),
    ];
    if let Some(windows) = value.get("windows").and_then(|v| v.as_array()) {
        for window in windows {
            lines.push(format!(
                "  {} ({}) at {},{} {}x{}{}",
                window.get("title").and_then(|v| v.as_str()).unwrap_or("?"),
                window
                    .get("process")
                    .and_then(|v| v.as_str())
                    .unwrap_or("?"),
                window.get("x").and_then(|v| v.as_i64()).unwrap_or(0),
                window.get("y").and_then(|v| v.as_i64()).unwrap_or(0),
                window.get("width").and_then(|v| v.as_i64()).unwrap_or(0),
                window.get("height").and_then(|v| v.as_i64()).unwrap_or(0),
                if window.get("foreground").and_then(|v| v.as_bool()) == Some(true) {
                    " [foreground]"
                } else {
                    ""
                },
            ));
        }
    }
    lines.push(
        "Example dry-run plan for click x=640 y=360: planned, executed=false, would_require_approval=true in Approve mode."
            .to_string(),
    );
    lines.push(
        "Next: run the real agent, call health, screenshot with if_hash, then a mutating tool with dry_run true. See docs/COMMAND-GRAMMAR.md."
            .to_string(),
    );
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dry_run_flag_parsing_is_strict() {
        assert!(!dry_run_requested(&serde_json::json!({})).unwrap());
        assert!(!dry_run_requested(&serde_json::json!({"dry_run": false})).unwrap());
        assert!(dry_run_requested(&serde_json::json!({"dry_run": true})).unwrap());
        // Null and non-booleans fail closed, never silently false.
        for bad in [
            serde_json::json!({"dry_run": null}),
            serde_json::json!({"dry_run": "yes"}),
            serde_json::json!({"dry_run": 1}),
        ] {
            assert!(dry_run_requested(&bad).is_err(), "{bad}");
        }
        let inner_true = serde_json::json!({
            "actions": [{"tool": "click", "x": 1, "y": 2, "dry_run": true}]
        });
        assert!(batch_inner_dry_run_error(&inner_true, false).is_some());
        assert!(batch_inner_dry_run_error(&inner_true, true).is_none());
        // Inner non-boolean and null fail closed even in a dry
        // batch, where the old check silently ignored them.
        for bad in [
            serde_json::json!({"actions": [{"tool": "click", "dry_run": "yes"}]}),
            serde_json::json!({"actions": [{"tool": "click", "dry_run": null}]}),
            serde_json::json!({"actions": [{"tool": "click", "dry_run": 0}]}),
        ] {
            assert!(batch_inner_dry_run_error(&bad, false).is_some(), "{bad}");
            assert!(batch_inner_dry_run_error(&bad, true).is_some(), "{bad}");
        }
        assert!(batch_inner_dry_run_error(
            &serde_json::json!({"actions": [{"tool": "click", "x": 1, "y": 2}]}),
            false
        )
        .is_none());
        assert!(batch_inner_dry_run_error(
            &serde_json::json!({"actions": [{"tool": "click", "dry_run": false}]}),
            false
        )
        .is_none());
    }

    #[test]
    fn pause_covers_gui_input_not_reads_or_shell() {
        for tool in [
            "click",
            "type_text",
            "key",
            "move_mouse",
            "scroll",
            "click_element",
            "type_element",
            "clipboard_set",
        ] {
            assert!(pausable(tool, &serde_json::json!({})), "{tool}");
        }
        assert!(pausable(
            "batch",
            &serde_json::json!({"actions": [{"tool": "wait", "ms": 10}]})
        ));
        for tool in [
            "screenshot",
            "ui_tree",
            "clipboard_get",
            "run_command",
            "write_file",
            "health",
        ] {
            assert!(!pausable(tool, &serde_json::json!({})), "{tool}");
        }
    }

    #[test]
    fn planned_action_redacts_and_names_blocks() {
        let body = serde_json::json!({"text": "secret typed text", "dry_run": true});
        let summary = crate::params_summary("type_text", &body);
        let value = planned_action(
            "type_text",
            &body,
            &summary,
            "observe",
            true,
            true,
            false,
            false,
        );
        assert_eq!(value["dry_run"], true);
        assert_eq!(value["executed"], false);
        assert_eq!(value["planned"]["blocked_by_observe"], true);
        assert_eq!(value["planned"]["blocked_by_pause"], true);
        assert!(!value.to_string().contains("secret typed text"));
        let batch = serde_json::json!({"actions": [
            {"tool": "click", "x": 1, "y": 2},
            {"tool": "type_text", "text": "hidden"}
        ], "dry_run": true});
        let value = planned_action(
            "batch",
            &batch,
            "actions=2",
            "approve",
            false,
            false,
            false,
            true,
        );
        assert_eq!(value["planned"]["actions"].as_array().unwrap().len(), 2);
        assert!(!value.to_string().contains("hidden"));
    }

    #[test]
    fn readiness_problems_have_plain_fixes_and_no_secrets() {
        let facts = ReadinessFacts {
            version: "0.18.0".to_string(),
            mode: Some("approve".to_string()),
            port: Some(8765),
            paused: true,
            guide_mode: true,
            config_present: Some(true),
            config_parseable: Some(true),
            dashboard_answering: Some(true),
            watchdog_running: Some(false),
            allowlist_empty: Some(true),
            tailscale_detected: Some(false),
            ..Default::default()
        };
        let value = readiness_value(&facts, 123);
        assert_eq!(value["ready"], true, "warnings only: {value}");
        let problems = value["problems"].as_array().unwrap();
        assert!(problems.len() >= 5);
        for p in problems {
            assert!(!p["fix"].as_str().unwrap().is_empty());
        }
        let text = value.to_string();
        for secret in ["key_hash", "relay_token", "pairing"] {
            assert!(!text.contains(secret), "{secret} leaked");
        }
        let down = ReadinessFacts {
            dashboard_answering: Some(false),
            ..Default::default()
        };
        assert_eq!(readiness_value(&down, 1)["ready"], false);
        // Write and read back in a temp dir.
        let dir =
            std::env::temp_dir().join(format!("muse-pc-use-readiness-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        write_readiness(&dir, &value).unwrap();
        let back: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(readiness_path(&dir)).unwrap()).unwrap();
        assert_eq!(back["version"], "0.18.0");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn demo_is_fake_and_complete() {
        let value = demo_value();
        assert_eq!(value["demo"], true);
        assert_eq!(value["windows"].as_array().unwrap().len(), 3);
        assert_eq!(value["example_plan"]["executed"], false);
        let report = demo_report();
        assert!(report.contains("fake desktop"));
        assert!(report.contains("no key was read"));
    }
}
