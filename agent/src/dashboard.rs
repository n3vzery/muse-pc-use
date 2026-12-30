use crate::*;

pub(crate) fn icon(name: &str) -> String {
    let paths = match name {
        "monitor" => "<rect x=\"2\" y=\"3\" width=\"20\" height=\"14\" rx=\"2\"/><path d=\"M8 21h8\"/><path d=\"M12 17v4\"/>",
        "shield" => "<path d=\"M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z\"/>",
        "zap" => "<path d=\"M4 14a1 1 0 0 1-.78-1.63l9.9-10.2a.5.5 0 0 1 .86.46l-1.92 6.02A1 1 0 0 0 13 10h7a1 1 0 0 1 .78 1.63l-9.9 10.2a.5.5 0 0 1-.86-.46l1.92-6.02A1 1 0 0 0 11 14z\"/>",
        "key" => "<circle cx=\"7.5\" cy=\"15.5\" r=\"5.5\"/><path d=\"m21 2-9.6 9.6\"/><path d=\"m15.5 7.5 3 3L22 7l-3-3\"/>",
        "folder" => "<path d=\"M20 20a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-7.9a2 2 0 0 1-1.69-.9L9.6 3.9A2 2 0 0 0 7.93 3H4a2 2 0 0 0-2 2v13a2 2 0 0 0 2 2Z\"/>",
        "activity" => "<path d=\"M22 12h-2.48a2 2 0 0 0-1.93 1.46l-2.35 8.36a.25.25 0 0 1-.48 0L9.24 2.18a.25.25 0 0 0-.48 0l-2.35 8.36A2 2 0 0 1 4.49 12H2\"/>",
        "power" => "<path d=\"M12 2v10\"/><path d=\"M18.4 6.6a9 9 0 1 1-12.77.04\"/>",
        "copy" => "<rect x=\"8\" y=\"8\" width=\"14\" height=\"14\" rx=\"2\"/><path d=\"M4 16c-1.1 0-2-.9-2-2V4c0-1.1.9-2 2-2h10c1.1 0 2 .9 2 2\"/>",
        "refresh" => "<path d=\"M3 12a9 9 0 0 1 9-9 9.75 9.75 0 0 1 6.74 2.74L21 8\"/><path d=\"M21 3v5h-5\"/><path d=\"M21 12a9 9 0 0 1-9 9 9.75 9.75 0 0 1-6.74-2.74L3 16\"/><path d=\"M8 16H3v5\"/>",
        "eye" => "<path d=\"M2.062 12.348a1 1 0 0 1 0-.696 10.75 10.75 0 0 1 19.876 0 1 1 0 0 1 0 .696 10.75 10.75 0 0 1-19.876 0\"/><circle cx=\"12\" cy=\"12\" r=\"3\"/>",
        "check" => "<path d=\"M20 6 9 17l-5-5\"/>",
        "terminal" => "<path d=\"m4 17 6-6-6-6\"/><path d=\"M12 19h8\"/>",
        "trash" => "<path d=\"M3 6h18\"/><path d=\"M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6\"/><path d=\"M8 6V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2\"/>",
        "download" => "<path d=\"M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4\"/><path d=\"m7 10 5 5 5-5\"/><path d=\"M12 15V3\"/>",
        "plug" => "<path d=\"M12 22v-5\"/><path d=\"M9 8V2\"/><path d=\"M15 8V2\"/><path d=\"M18 8v5a4 4 0 0 1-4 4h-4a4 4 0 0 1-4-4V8Z\"/>",
        "list-checks" => "<path d=\"M3 17l2 2 4-4\"/><path d=\"M3 7l2 2 4-4\"/><path d=\"M13 6h8\"/><path d=\"M13 12h8\"/><path d=\"M13 18h8\"/>",
        "history" => "<path d=\"M3 12a9 9 0 1 0 9-9 9.75 9.75 0 0 0-6.74 2.74L3 8\"/><path d=\"M3 3v5h5\"/><path d=\"M12 7v5l4 2\"/>",
        "undo" => "<path d=\"M9 14 4 9l5-5\"/><path d=\"M4 9h10.5a5.5 5.5 0 0 1 5.5 5.5 5.5 5.5 0 0 1-5.5 5.5H11\"/>",
        "image" => "<rect x=\"3\" y=\"3\" width=\"18\" height=\"18\" rx=\"2\"/><circle cx=\"9\" cy=\"9\" r=\"2\"/><path d=\"m21 15-3.086-3.086a2 2 0 0 0-2.828 0L6 21\"/>",
        "flag" => "<path d=\"M4 15s1-1 4-1 5 2 8 2 4-1 4-1V3s-1 1-4 1-5-2-8-2-4 1-4 1z\"/><path d=\"M4 22v-7\"/>",
        "circle" => "<circle cx=\"12\" cy=\"12\" r=\"10\"/>",
        "pause" => "<rect x=\"6\" y=\"4\" width=\"4\" height=\"16\" rx=\"1\"/><rect x=\"14\" y=\"4\" width=\"4\" height=\"16\" rx=\"1\"/>",
        "play" => "<polygon points=\"6 3 20 12 6 21 6 3\"/>",
        _ => "",
    };
    format!(
        "<svg class=\"ic\" width=\"16\" height=\"16\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" \
         stroke-width=\"2\" stroke-linecap=\"round\" stroke-linejoin=\"round\" \
         aria-hidden=\"true\">{paths}</svg>"
    )
}

/// The Terminal panel body: scrollback of run_command sessions,
/// oldest first like a real terminal. Dashboard-only, escaped.
pub(crate) fn terminal_html(state: &State) -> String {
    let live_session = state.term_session.dashboard_snapshot().map(|(cwd, running, output)| {
        let (pill_class, pill_text) = if running {
            ("running", "session live")
        } else {
            ("fail", "session exited")
        };
        let cursor = if running {
            "<span class=\"term-cursor\" aria-hidden=\"true\"></span>"
        } else {
            ""
        };
        format!(
            "<div class=\"term-session\">\
             <div class=\"term-head\">\
             <span class=\"term-prompt\"><span class=\"term-ps\">PS</span> \
             <span class=\"term-cwd\">{}</span><span class=\"term-gt\">&gt;</span> \
             <span class=\"term-cmd\">persistent session (ConPTY)</span></span>\
             <span class=\"term-meta\"><span class=\"term-pill {pill_class}\">{pill_text}</span></span></div>\
             <div class=\"term-out\">{}{cursor}</div></div>",
            escape_html(&cwd),
            escape_html(&output),
        )
    });
    let terminal = state.terminal.lock().unwrap();
    if terminal.sessions.is_empty() && live_session.is_none() {
        return "<div class=\"term-empty\"><span class=\"term-prompt-sign\">PS&gt;</span>                 No commands yet. When your agent runs PowerShell, it streams here live,                 output and all. Kept in memory only, last 20 commands.</div>"
            .to_string();
    }
    let sessions_html: String = terminal
        .sessions
        .iter()
        .map(|session| {
            let (pill_class, pill_text) = if session.duration.is_none() {
                ("running", "running".to_string())
            } else if session.timed_out {
                ("timeout", "timeout".to_string())
            } else if session.spawn_error {
                ("fail", "failed to start".to_string())
            } else {
                match session.exit_code {
                    Some(0) => ("ok", "exit 0".to_string()),
                    Some(code) => ("fail", format!("exit {code}")),
                    None => ("fail", "killed".to_string()),
                }
            };
            let elapsed = session
                .duration
                .unwrap_or_else(|| session.started.elapsed());
            let output: String = session
                .chunks
                .iter()
                .map(|(is_stderr, bytes)| {
                    let text = escape_html(&clean_terminal_text(bytes));
                    if *is_stderr {
                        format!("<span class=\"term-err\">{text}</span>")
                    } else {
                        text
                    }
                })
                .collect();
            let truncated = if session.truncated {
                "<div class=\"term-note\">output truncated at 256 KB</div>"
            } else {
                ""
            };
            let running_cursor = if session.duration.is_none() {
                "<span class=\"term-cursor\" aria-hidden=\"true\"></span>"
            } else {
                ""
            };
            format!(
                "<div class=\"term-session\">                 <div class=\"term-head\">                 <span class=\"term-prompt\"><span class=\"term-ps\">PS</span>                  <span class=\"term-cwd\">{cwd}</span><span class=\"term-gt\">&gt;</span>                  <span class=\"term-cmd\">{command}</span></span>                 <span class=\"term-meta\">                 <span class=\"term-pill {pill_class}\">{pill_text}</span>                 <span class=\"term-dur\">{duration}</span>                 <button type=\"button\" class=\"term-copy\"                  onclick=\"copyText('term-out-{id}',this)\"                  aria-label=\"Copy terminal output {id}\">{copy_icon}</button></span></div>                 <div class=\"term-out\" id=\"term-out-{id}\">{output}{running_cursor}</div>                 {truncated}</div>",
                cwd = escape_html(&session.cwd),
                command = escape_html(&session.command),
                duration = format_duration(elapsed),
                id = session.id,
                copy_icon = icon("copy"),
            )
        })
        .collect();
    match live_session {
        Some(live) => format!("{live}{sessions_html}"),
        None => sessions_html,
    }
}

/// Default approval timeout in seconds, mirrors server.rs
/// (MUSE_PC_USE_APPROVAL_TIMEOUT_SECS overrides it there). Each
/// pending approval carries its server creation stamp and
/// timeout, so the card countdown is exact even when the
/// dashboard is opened halfway through the wait.
pub(crate) const APPROVAL_TIMEOUT_SECS_DEFAULT: u64 = 120;

pub(crate) fn approval_countdown_label(remaining_secs: u64) -> String {
    if remaining_secs == 0 {
        "auto-rejects now if not answered".to_string()
    } else {
        format!("auto-rejects in {remaining_secs} s if not answered")
    }
}

/// Human relative time for a unix stamp, minute granularity so
/// polling swaps do not churn every second. The dashboard never
/// shows a raw unix number: no date crate, and relative time
/// needs no timezone guess.
pub(crate) fn human_ago(unix: u64, now: u64) -> String {
    let secs = now.saturating_sub(unix);
    match secs {
        0..=59 => "just now".to_string(),
        60..=3599 => format!("{} min ago", secs / 60),
        3600..=86399 => format!("{} h ago", secs / 3600),
        _ => format!("{} d ago", secs / 86400),
    }
}

pub(crate) fn human_until(unix: u64, now: u64) -> String {
    if unix <= now {
        return human_ago(unix, now);
    }
    let secs = unix - now;
    match secs {
        0..=59 => "in under a minute".to_string(),
        60..=3599 => format!("in {} min", secs / 60),
        3600..=86399 => format!("in {} h", secs / 3600),
        _ => format!("in {} d", secs / 86400),
    }
}

/// Copy-paste setup prompt for the user's Muse: hostname, exact
/// connector values and the order of steps, never the pairing key
/// (the key goes into the connector card only, not chat). Pure,
/// unit tested.
pub(crate) fn setup_prompt(dns: Option<&str>, port: u16) -> String {
    match dns {
        Some(dns) => format!(
            "Set up muse-pc-use on my PC. The agent dashboard is at \
             http://127.0.0.1:{port}/ and Tailscale Serve publishes it at \
             https://{dns} . Connector card values: api_hosts is exactly \
             {dns} (bare hostname, no https://), auth is the pairing key \
             I paste into the card myself, never in chat. First call \
             health and report version, mode, autostart and watchdog \
             state. Do not change the mode; Approve is the default and \
             mutating calls wait for my click in the dashboard."
        ),
        None => format!(
            "Set up muse-pc-use on my PC. The agent dashboard is at \
             http://127.0.0.1:{port}/ . Tailscale is not detected yet: \
             walk me through installing Tailscale, logging in, approving \
             the Muse device in my tailnet and running \
             tailscale serve --bg http://127.0.0.1:{port} . The dashboard \
             Connection checklist re-checks every minute and will show \
             the exact hostname for the connector card api_hosts value. \
             The pairing key goes into the connector card only, never \
             in chat."
        ),
    }
}

/// Connection checklist for the dashboard: one screen, every setup
/// step with its live status, so the longest stage (Tailscale) is
/// never guesswork. The connector card needs the bare hostname,
/// so it gets its own copy button next to the full URL.
/// Relay link status line for the dashboard relay panel:
/// configured, last ok, last error. Escaped by the caller
/// through escape_html on the whole line is wrong (it carries
/// no markup), so escape the error text here.
pub(crate) fn relay_status_line(state: &State) -> String {
    let configured = crate::relay_client::relay_configured(
        &state.config.relay_url,
        !state.config.relay_token.is_empty(),
        &state.config.relay_id,
    );
    if !configured {
        return " Relay not configured.".to_string();
    }
    let last_ok = state
        .relay_status
        .last_ok_unix
        .map(|t| t.to_string())
        .unwrap_or_else(|| "never".to_string());
    match &state.relay_status.last_error {
        Some(error) => format!(
            " Relay configured. Last ok (unix): {last_ok}. Last error: {}",
            escape_html(error)
        ),
        None => format!(" Relay configured. Last ok (unix): {last_ok}. No error recorded."),
    }
}

pub(crate) fn connection_checklist_html(state: &State) -> String {
    let done = |label: &str| format!("<li>{} {label}</li>", icon("check"));
    let todo = |label: String| format!("<li>{} {label}</li>", icon("activity"));
    let mut items = String::new();
    items.push_str(&done(&format!(
        "Agent running, version {VERSION}, dashboard on 127.0.0.1:{}",
        state.port
    )));
    match &state.tailscale_dns {
        Some(dns) => {
            items.push_str(&done(&format!(
                "Tailscale logged in on this PC ({})",
                escape_html(&state.tailscale_state)
            )));
            match state.tailscale_serve {
                Some(true) => {
                    items.push_str(&done("Serve publishes this agent inside your tailnet"))
                }
                _ if state.tailscale_serve_conflict.is_some() => items.push_str(&todo(format!(
                    "Serve conflict: {}. The agent will not steal port 443; \
                         free it in Tailscale Serve or accept the other handler",
                    escape_html(state.tailscale_serve_conflict.as_deref().unwrap_or(""))
                ))),
                _ if state.tailscale_serve_seen => items.push_str(&todo(
                    "Serve mapping was publishing this agent and is gone: \
                         the agent re-publishes it by itself within a minute"
                        .to_string(),
                )),
                _ => items.push_str(&todo(format!(
                    "Publish the agent inside the tailnet, one command:<br>\
                     <code>tailscale serve --bg http://127.0.0.1:{}</code>",
                    state.port
                ))),
            }
            if !state.tailscale_heal_status.is_empty() {
                items.push_str(&todo(format!(
                    "Serve self-heal: {}",
                    escape_html(&state.tailscale_heal_status)
                )));
            }
            items.push_str(&todo(format!(
                "Connector card hostname, exact value for api_hosts:<br>\
                 <span class=\"code-row\"><code id=\"ts-host\">{}</code>\
                 <button type=\"button\" aria-label=\"Copy connector hostname\" onclick=\"copyText('ts-host',this)\">{} Copy hostname</button></span>\
                 <span class=\"code-row\"><code id=\"ts-url\">https://{}</code>\
                 <button type=\"button\" aria-label=\"Copy connector URL\" onclick=\"copyText('ts-url',this)\">{} Copy URL</button></span>",
                escape_html(dns),
                icon("copy"),
                escape_html(dns),
                icon("copy")
            )));
        }
        None => {
            let lead = match state.tailscale_backend.as_str() {
                "NeedsLogin" => "Tailscale is logged out on this PC",
                "Down" | "Stopped" => {
                    "tailscaled is not running on this PC (service down; \
                     starting it needs admin, the agent cannot do it)"
                }
                "NotInstalled" => "Install Tailscale and log in on this PC",
                _ => "Tailscale is not ready on this PC",
            };
            items.push_str(&todo(format!(
                "{lead} (status here: {}). \
                 This checklist re-checks every minute, no agent restart needed",
                escape_html(&state.tailscale_state)
            )));
            items.push_str(&todo(format!(
                "Publish the agent inside the tailnet, one command:<br>\
                 <code>tailscale serve --bg http://127.0.0.1:{}</code>",
                state.port
            )));
            items.push_str(&todo(format!(
                "Connector card hostname appears here once Tailscale is \
                 detected: the bare name.tailnet.ts.net, no https://\
                 <span class=\"code-row\"><button type=\"button\" aria-label=\"Copy setup prompt from Connection checklist\" onclick=\"copyText('setup-prompt',this)\">{} Copy setup prompt for Muse</button></span>\
                 <pre id=\"setup-prompt\" class=\"setup-prompt\">{}</pre>",
                icon("copy"),
                escape_html(&setup_prompt(None, state.port))
            )));
        }
    }
    items.push_str(&todo(
        "Pairing key into the connector card only, never chat. Shown \
         once at first start; lost or leaked means rotate in the \
         Pairing key section below"
            .to_string(),
    ));
    format!(
        "<p>Tailscale Serve is the working transport. Nothing is \
         exposed to the public internet.</p><ol class=\"steps\">{items}</ol>"
    )
}

/// One-command install and uninstall, the same lines README.md
/// gives. Shown in the wizard so setup and removal are one copy
/// each, never a hunt through docs.
pub(crate) const INSTALL_COMMAND: &str =
    "irm -UseBasicParsing https://raw.githubusercontent.com/n3vzery/muse-pc-use/main/install.ps1 | iex";
pub(crate) const UNINSTALL_COMMAND: &str =
    "irm -UseBasicParsing https://raw.githubusercontent.com/n3vzery/muse-pc-use/main/uninstall.ps1 | iex";

/// The six setup steps, derived only from live agent state. The
/// browser adds two local marks on top (mode explicitly kept as
/// Approve, explicit Finish), because the server cannot tell a
/// chosen Approve from the default, and Finish is a user word.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct SetupSteps {
    pub(crate) agent: bool,
    pub(crate) tailscale: bool,
    pub(crate) serve: bool,
    pub(crate) key_saved: bool,
    pub(crate) mode_chosen: bool,
    pub(crate) first_call: bool,
}

impl SetupSteps {
    pub(crate) fn done_count(&self) -> usize {
        [
            self.agent,
            self.tailscale,
            self.serve,
            self.key_saved,
            self.mode_chosen,
            self.first_call,
        ]
        .iter()
        .filter(|done| **done)
        .count()
    }
}

/// Pure step derivation, unit tested. key_saved means no plaintext
/// key is waiting in memory: either it was dismissed after saving,
/// or this install already had one saved in the connector card.
/// mode_chosen server-side means a non-default mode is active;
/// keeping Approve is marked in the browser. first_call means a
/// real tool or health call reached the agent, dashboard clicks
/// and auth denials do not count.
pub(crate) fn derive_setup_steps(
    tailscale_dns: Option<&str>,
    tailscale_serve: Option<bool>,
    pairing_key_waiting: bool,
    mode: &str,
    first_call_seen: bool,
) -> SetupSteps {
    SetupSteps {
        agent: true,
        tailscale: tailscale_dns.is_some(),
        serve: tailscale_dns.is_some() && tailscale_serve == Some(true),
        key_saved: !pairing_key_waiting,
        mode_chosen: mode != "approve",
        first_call: first_call_seen,
    }
}

/// Tool names that are the owner at the dashboard, not an agent
/// calling in. Everything else in the action log is a first call.
fn log_line_is_tool_call(line: &str) -> bool {
    let mut parts = line.split_whitespace();
    let _time = parts.next();
    match parts.next() {
        Some(tool) => !matches!(
            tool,
            "dashboard" | "auth" | "mode" | "watchdog" | "update" | "tunnel" | "relay"
        ),
        None => false,
    }
}

/// First health or tool call seen, this run or any earlier run:
/// the persisted action log tail is checked too, so a restart
/// does not un-finish setup. Bounded read, missing log is false.
pub(crate) fn first_call_seen(state: &State) -> bool {
    if state
        .recent_log
        .iter()
        .any(|line| log_line_is_tool_call(line))
    {
        return true;
    }
    use std::io::{Read, Seek, SeekFrom};
    let Ok(mut file) = std::fs::File::open(&state.log_path) else {
        return false;
    };
    let size = file.metadata().map(|m| m.len()).unwrap_or(0);
    let start = size.saturating_sub(64 * 1024);
    if file.seek(SeekFrom::Start(start)).is_err() {
        return false;
    }
    let mut text = String::new();
    if file.read_to_string(&mut text).is_err() {
        return false;
    }
    text.lines().any(log_line_is_tool_call)
}

/// Timeline thumbnails are opt-in (config timeline_thumbnails,
/// default off): screen frames are the most sensitive thing the
/// timeline can hold, so capture starts only on the owner's
/// explicit toggle in this dashboard.
pub(crate) fn timeline_thumbnails_enabled(state: &State) -> bool {
    state.config.timeline_thumbnails
}

/// GET /dashboard/setup.json body, local dashboard only. Carries
/// step state, hostname, mode and key_state, never the key
/// itself: the plaintext key is rendered once into the page and
/// wiped by dismiss, polling must not become a second copy.
pub(crate) fn setup_state_json(state: &mut State) -> serde_json::Value {
    let mode = state.effective_mode();
    let steps = derive_setup_steps(
        state.tailscale_dns.as_deref(),
        state.tailscale_serve,
        state.pairing_key.is_some(),
        &mode,
        first_call_seen(state),
    );
    serde_json::json!({
        "ok": true,
        "version": VERSION,
        "port": state.port,
        "hostname": state.tailscale_dns,
        "tailscale_state": state.tailscale_state,
        "serve": state.tailscale_serve,
        "mode": mode,
        "key_state": if state.pairing_key.is_some() { "shown" } else { "saved" },
        "key_available": state.pairing_key.is_some(),
        "timeline_thumbnails": timeline_thumbnails_enabled(state),
        "steps": {
            "agent": steps.agent,
            "tailscale": steps.tailscale,
            "serve": steps.serve,
            "key_saved": steps.key_saved,
            "mode_chosen": steps.mode_chosen,
            "first_call": steps.first_call,
        },
        "done_count": steps.done_count(),
        "done": steps.done_count() == 6,
    })
}

fn setup_step_html(n: usize, done: bool, label: &str, detail: &str) -> String {
    format!(
        "<li id=\"setup-step-{n}\" class=\"{cls}\">\
         <span class=\"step-ic\" aria-hidden=\"true\">{icon}</span>\
         <span class=\"step-text\"><strong>{n}. {label}</strong> \
         <span class=\"muted\" id=\"setup-step-{n}-detail\">{detail}</span></span></li>",
        cls = if done { "done" } else { "todo" },
        icon = if done { icon("check") } else { icon("circle") },
        detail = escape_html(detail),
    )
}

/// First-run Setup wizard. Exactly four physical actions for the
/// owner: run the install command, sign in to Tailscale, paste
/// the pairing key into the secure connector card, choose a mode.
/// Everything else is probed live: the page polls
/// /dashboard/setup.json every 5 seconds and updates this
/// checklist in place, no reload, no agent restart.
pub(crate) fn setup_wizard_html(state: &State, csrf: &str, mode: &str) -> String {
    let steps = derive_setup_steps(
        state.tailscale_dns.as_deref(),
        state.tailscale_serve,
        state.pairing_key.is_some(),
        mode,
        first_call_seen(state),
    );
    let hostname = state.tailscale_dns.as_deref().unwrap_or("");
    let step_items = [
        setup_step_html(
            1,
            steps.agent,
            "Agent running",
            &format!("version {VERSION}, dashboard on 127.0.0.1:{}", state.port),
        ),
        setup_step_html(
            2,
            steps.tailscale,
            "Tailscale detected",
            if steps.tailscale {
                "signed in on this PC"
            } else {
                "install Tailscale and sign in on this PC, this list re-checks itself"
            },
        ),
        setup_step_html(
            3,
            steps.serve,
            "Serve reachable",
            if steps.serve {
                hostname
            } else if steps.tailscale {
                "run the serve command in Connection below, hostname appears here"
            } else {
                "hostname appears here once Tailscale is detected"
            },
        ),
        setup_step_html(
            4,
            steps.key_saved,
            "Pairing key saved",
            if steps.key_saved {
                "paste it into the secure connector card only, never chat"
            } else {
                "copy the key below into the secure connector card, then mark it saved"
            },
        ),
        setup_step_html(
            5,
            steps.mode_chosen,
            "Mode chosen",
            if steps.mode_chosen {
                "switch any time in Mode below"
            } else {
                "start with the Observe trial, switch any time in Mode below"
            },
        ),
        setup_step_html(
            6,
            steps.first_call,
            "First call seen",
            if steps.first_call {
                "your agent reached this PC"
            } else {
                "waiting for the first health or tool call, or press Finish"
            },
        ),
    ]
    .join("");
    // The key block keeps the pairing-panel id and is never
    // swapped by polling, so a shown key survives every refresh.
    // Not shown-once-lost: while the plaintext is in memory it
    // stays here until "I saved it" wipes it; once gone, the
    // only way back is rotating in the Keys panel below, which
    // invalidates the old key at once and shows the new one here.
    let key_block = match &state.pairing_key {
        Some(key) => format!(
            "<div class=\"key-block\" id=\"pairing-panel\">\
             <p><strong>Pairing key.</strong> Copy it into your client's \
             connector card or MCP config. Only its hash is stored on disk. It stays here \
             until you mark it saved, then it is wiped from memory.</p>\
             <div class=\"code-row\"><code id=\"pairing-key\">{key}</code>\
             <button type=\"button\" aria-label=\"Copy pairing key\" onclick=\"copyText('pairing-key',this)\">{copy} Copy key</button></div>\
             <form method=\"post\" action=\"/dashboard/dismiss-key\" \
             onsubmit=\"return dismissKey(event,this)\">\
             <input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\
             <button type=\"submit\" class=\"primary\">{check} I saved it</button></form></div>",
            copy = icon("copy"),
            check = icon("check"),
        ),
        // No rotate form here: the Keys panel below owns
        // rotation, a second amber block only duplicates it.
        None => "<p class=\"muted\">Pairing key saved, only its hash is on \
             disk. Lost it? Rotate it in the Keys panel below; the old key \
             stops working at once and the new one is shown in Setup above.</p>"
            .to_string(),
    };
    let host_row = format!(
        "<div class=\"code-row\" id=\"wizard-host-row\"{hidden}>\
         <code id=\"wizard-host\">{host}</code>\
         <button type=\"button\" aria-label=\"Copy setup hostname\" onclick=\"copyText('wizard-host',this)\">{copy} Copy hostname</button></div>",
        hidden = if hostname.is_empty() { " hidden" } else { "" },
        host = escape_html(hostname),
        copy = icon("copy"),
    );
    // Server-side complete means all six steps probed done.
    // Kept-Approve and Finish are browser marks, so JS may
    // collapse a wizard the server still renders expanded;
    // the data attributes let it do so before the first poll.
    let complete = steps.done_count() == 6;
    let mode_label = match mode {
        "observe" => "Observe",
        "approve" => "Approve",
        "auto" => "Auto",
        _ => "Turbo",
    };
    format!(
        "<section class=\"panel wizard\" id=\"setup-wizard\" \
         data-setup-done=\"{count}\" data-mode-chosen=\"{mode_chosen}\" \
         data-first-call=\"{first_call}\">\
         <div class=\"panel-head\"><h2>{list} Setup</h2>\
         <span class=\"mode-pill\" id=\"setup-progress\">{progress}</span></div>\
         <p class=\"setup-summary\" id=\"setup-summary\" tabindex=\"-1\"{summary_hidden}>{check} \
         <span id=\"setup-summary-text\">Connected &middot; {mode_label} &middot; version {VERSION}</span> \
         <button type=\"button\" class=\"small\" id=\"setup-toggle\" aria-expanded=\"false\" \
         aria-controls=\"setup-body\" onclick=\"toggleSetup()\">Show setup</button></p>\
         <div id=\"setup-body\"{body_hidden}>\
         <p class=\"muted\">Four physical actions, nothing else: \
         1) run the install command, 2) sign in to Tailscale, \
         3) paste the pairing key into the secure connector card, \
         4) choose a mode. The checklist below re-checks itself every \
         5 seconds, no restart needed.</p>\
         <div class=\"code-row\"><code id=\"install-cmd\">{INSTALL_COMMAND}</code>\
         <button type=\"button\" onclick=\"copyText('install-cmd',this)\">{copy} Copy install command</button></div>\
         <ol class=\"steps wizard-steps\">{step_items}</ol>\
         {host_row}{key_block}\
         <div class=\"row\">\
         <button type=\"button\" class=\"primary\" id=\"setup-trial-btn\"{cta_hidden} onclick=\"startObserveTrial(this)\">{eye} Start Observe trial</button>\
         <button type=\"button\" id=\"setup-keep-btn\"{cta_hidden} onclick=\"keepApprove(this)\">{shield} Keep Approve</button>\
         <button type=\"button\" aria-label=\"Copy setup prompt from Setup wizard\" onclick=\"copyText('setup-prompt-wizard',this)\">{copy} Copy setup prompt</button>\
         <button type=\"button\" onclick=\"pollSetup()\">Re-check now</button>\
         <button type=\"button\" id=\"setup-finish-btn\"{cta_hidden} onclick=\"finishSetup(this)\">{flag} Finish</button>\
         <button type=\"button\" onclick=\"hideSetup()\">Hide setup</button></div>\
         <p class=\"ok-line\" id=\"setup-done\"{done_hidden}>{check} Setup complete. \
         Your agent can reach this PC. <button type=\"button\" class=\"small\" \
         onclick=\"resetSetupMarks()\">Reset wizard marks</button></p>\
         <pre id=\"setup-prompt-wizard\" class=\"setup-prompt\">{prompt}</pre>\
         <div class=\"wizard-foot\"><span class=\"muted\">Changed your mind? \
         Uninstall is one command in PowerShell:</span>\
         <div class=\"code-row\"><code id=\"uninstall-cmd\">{UNINSTALL_COMMAND}</code>\
         <button type=\"button\" onclick=\"copyText('uninstall-cmd',this)\">{copy} Copy uninstall command</button></div></div></div>\
         </section>\
         <p id=\"setup-show-row\" hidden><button type=\"button\" class=\"small\" \
         onclick=\"showSetup()\">Show setup wizard</button></p>",
        list = icon("list-checks"),
        count = steps.done_count(),
        progress = if complete {
            "Done".to_string()
        } else {
            format!("{}/6", steps.done_count())
        },
        mode_chosen = steps.mode_chosen,
        first_call = steps.first_call,
        summary_hidden = if complete { "" } else { " hidden" },
        body_hidden = if complete { " hidden" } else { "" },
        cta_hidden = if complete { " hidden" } else { "" },
        done_hidden = if complete { "" } else { " hidden" },
        copy = icon("copy"),
        eye = icon("eye"),
        shield = icon("shield"),
        flag = icon("flag"),
        check = icon("check"),
        prompt = escape_html(&setup_prompt(state.tailscale_dns.as_deref(), state.port)),
    )
}

/// Timeline panel shell. Events load from
/// GET /dashboard/timeline.json?limit=100 and render newest
/// first; the filter, undo buttons and thumbnails are wired in
/// DASHBOARD_JS. The shell renders even before the first fetch,
/// so a missing endpoint reads as a status line, not a hole.
pub(crate) fn timeline_panel_html(state: &State) -> String {
    format!(
        "<section class=\"panel\" id=\"timeline-panel\">\
         <div class=\"panel-head\"><h2>{history} Timeline</h2>\
         <span class=\"muted\" id=\"timeline-status\">loading</span></div>\
         <div class=\"row timeline-controls\">\
         <label class=\"muted\" for=\"timeline-filter\">Kind <select id=\"timeline-filter\" aria-label=\"Timeline kind filter\" \
         onchange=\"renderTimeline(true)\"><option value=\"\">all</option></select></label>\
         <label class=\"persist-label timeline-thumbs-label\">\
         <input type=\"checkbox\" id=\"timeline-thumbs\" aria-label=\"Timeline thumbnails\"{checked} \
         onchange=\"setTimelineThumbs(this)\"> {image} Thumbnails</label>\
         <button type=\"button\" class=\"small\" onclick=\"fetchTimeline()\">{refresh} Refresh</button></div>\
         <div id=\"timeline-list\" class=\"timeline-list\" tabindex=\"0\" role=\"region\" aria-label=\"Timeline events, scrollable\">\
         <div class=\"muted\">Loading recent actions.</div></div></section>",
        history = icon("history"),
        image = icon("image"),
        refresh = icon("refresh"),
        checked = if timeline_thumbnails_enabled(state) {
            " checked"
        } else {
            ""
        },
    )
}

/// Scoped client keys panel: list, create, revoke. The created
/// key is shown once here; the list never contains key or hash.
pub(crate) fn client_keys_html(state: &State, csrf: &str) -> String {
    let notice = state
        .key_notice
        .as_ref()
        .map(|n| format!("<p class=\"muted\">{}</p>", escape_html(n)))
        .unwrap_or_default();
    let shown = state
        .shown_client_key
        .as_ref()
        .map(|(_, name, key)| {
            format!(
                "<div class=\"key-block\"><p>Client key for <strong>{}</strong>, shown once. \
                 Paste it into that client's connector card or MCP config only.</p>\
                 <div class=\"code-row\"><code id=\"client-key\">{}</code>\
                 <button type=\"button\" aria-label=\"Copy client key for {}\" onclick=\"copyText('client-key',this)\">Copy key</button></div>\
                 <form method=\"post\" action=\"/dashboard/client-keys-dismiss\">\
                 <input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\
                 <button type=\"submit\">I saved it</button></form></div>",
                escape_html(name),
                escape_html(key),
                escape_html(name),
            )
        })
        .unwrap_or_default();
    let rows: String = if state.config.client_keys.is_empty() {
        "<p class=\"muted\">No client keys yet. Prefer one scoped key per client; \
         the master pairing key is full access.</p>"
            .to_string()
    } else {
        state
            .config
            .client_keys
            .iter()
            .map(|key| {
                let last = state
                    .client_last_used
                    .get(&key.id)
                    .map(|used| format!("used {}", human_ago(*used, now_unix())))
                    .unwrap_or_else(|| "not used this run".to_string());
                format!(
                    "<div class=\"row\"><span><strong>{}</strong> <span class=\"muted\">{} · {} · {last}</span></span>\
                     <form method=\"post\" action=\"/dashboard/client-keys-revoke\" \
                     onsubmit=\"return confirm('Revoke this client key? It stops working now.')\">\
                     <input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\
                     <input type=\"hidden\" name=\"id\" value=\"{}\">\
                     <button type=\"submit\" class=\"danger small\" aria-label=\"Revoke client key {} ({})\">Revoke</button></form></div>",
                    escape_html(&key.name),
                    escape_html(&key.scopes.join(", ")),
                    escape_html(&key.id),
                    escape_html(&key.id),
                    escape_html(&key.name),
                    escape_html(&key.id),
                )
            })
            .collect()
    };
    let scope_boxes: String = keys::SCOPES
        .iter()
        .map(|scope| {
            format!(
                "<label><input type=\"checkbox\" name=\"scope\" value=\"{scope}\"> {scope}</label> "
            )
        })
        .collect();
    format!(
        "{notice}{shown}{rows}\
         <form method=\"post\" action=\"/dashboard/client-keys-create\">\
         <input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\
         <div class=\"row\"><label for=\"client-key-name\">Client name</label>\
         <input type=\"text\" id=\"client-key-name\" name=\"name\" maxlength=\"64\" \
         placeholder=\"for example desktop-client\" required></div>\
         <div class=\"row\">{scope_boxes}</div>\
         <p class=\"muted\">Scopes are a ceiling, modes still apply. shell, gui, admin (self_update) and \
         files-write are near-full in effect; read is the only truly read-only scope.</p>\
         <button type=\"submit\" class=\"primary\">Create client key</button></form>"
    )
}

#[cfg(test)]
pub(crate) fn dashboard_html(state: &mut State) -> String {
    dashboard_html_notice(state, None)
}
pub(crate) fn dashboard_html_notice(state: &mut State, notice: Option<&str>) -> String {
    let csrf = state.csrf_token.clone();
    let mode = state.effective_mode();
    let mode_label = match mode.as_str() {
        "observe" => "Observe",
        "approve" => "Approve",
        "auto" => "Auto",
        _ => "Turbo",
    };
    let wizard_html = setup_wizard_html(state, &csrf, &mode);
    let timeline_html = timeline_panel_html(state);
    let mode_buttons: String = ["observe", "approve", "auto", "turbo"]
        .iter()
        .map(|name| {
            let (label, mode_icon) = match *name {
                "observe" => ("Observe", "eye"),
                "approve" => ("Approve", "shield"),
                "auto" => ("Auto", "activity"),
                _ => ("Turbo", "zap"),
            };
            let active = if *name == mode {
                format!(" class=\"active m-{name}\" aria-current=\"true\"")
            } else {
                String::new()
            };
            format!(
                "<form method=\"post\" action=\"/dashboard/mode\">\
                 <input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\
                 <input type=\"hidden\" name=\"mode\" value=\"{name}\">\
                 <button type=\"submit\"{active}>{mode_icon_html}{label}</button></form>",
                mode_icon_html = icon(mode_icon)
            )
        })
        .collect();
    let turbo_note = if mode == "turbo" {
        match state.config.turbo_until {
            Some(until) => format!(
                "<p class=\"turbo-note\">{} Turbo bypass is on, back to Approve \
                 {}. No approvals, whole disk except sensitive paths.</p>",
                icon("zap"),
                human_until(until, now_unix())
            ),
            None => format!(
                "<p class=\"turbo-note\">{} Turbo bypass is on: no approvals, whole \
                 disk except sensitive paths.</p>",
                icon("zap")
            ),
        }
    } else {
        String::new()
    };
    // Safety gate controls: Pause (user takes mouse and
    // keyboard back, GUI input and batch refuse), guide mode
    // (mutating calls return dry-run plans), and the banner
    // that makes either state impossible to miss. Inside the
    // mode panel so polling keeps it current.
    let safety_banner = match (state.paused, state.guide_mode) {
        (true, true) => format!(
            "<p class=\"safety-banner\" id=\"safety-banner\">{} Paused and guide mode on: GUI input refuses, mutating calls only plan (dry run), nothing executes.</p>",
            icon("pause")
        ),
        (true, false) => format!(
            "<p class=\"safety-banner\" id=\"safety-banner\">{} Paused: GUI input and batch refuse until Resume. Reads, files and shell still run.</p>",
            icon("pause")
        ),
        (false, true) => format!(
            "<p class=\"safety-banner guide\" id=\"safety-banner\">{} Guide mode on (dry run): mutating calls return a planned action and execute nothing.</p>",
            icon("eye")
        ),
        (false, false) => String::new(),
    };
    let overlay_session = crate::overlay::snapshot().1;
    let overlay_state = match overlay_session {
        crate::overlay::Session::Idle => "idle",
        crate::overlay::Session::Pending => "waiting for Allow",
        crate::overlay::Session::Active => "Muse agent is controlling",
        crate::overlay::Session::TakenOver => "you have control",
    };
    let control_buttons = match overlay_session {
        crate::overlay::Session::Pending => format!("<form method=\"post\" action=\"/dashboard/control\"><input type=\"hidden\" name=\"csrf\" value=\"{csrf}\"><input type=\"hidden\" name=\"action\" value=\"allow\"><button type=\"submit\">Allow control</button></form><form method=\"post\" action=\"/dashboard/control\"><input type=\"hidden\" name=\"csrf\" value=\"{csrf}\"><input type=\"hidden\" name=\"action\" value=\"deny\"><button type=\"submit\">Deny</button></form>"),
        crate::overlay::Session::Active => format!("<form method=\"post\" action=\"/dashboard/control\"><input type=\"hidden\" name=\"csrf\" value=\"{csrf}\"><input type=\"hidden\" name=\"action\" value=\"take\"><button type=\"submit\">Take control</button></form>"),
        crate::overlay::Session::TakenOver => format!("<form method=\"post\" action=\"/dashboard/control\"><input type=\"hidden\" name=\"csrf\" value=\"{csrf}\"><input type=\"hidden\" name=\"action\" value=\"return\"><button type=\"submit\">Return control</button></form>"),
        crate::overlay::Session::Idle => String::new(),
    };
    let notice_html = notice
        .map(|n| {
            format!(
                "<p class=\"safety-banner\" role=\"alert\">{}</p>",
                escape_html(n)
            )
        })
        .unwrap_or_default();
    let safety_html = format!(
        "{notice_html}{safety_banner}\
         <div class=\"row\">\
         <form method=\"post\" action=\"/dashboard/pause\">\
         <input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\
         <input type=\"hidden\" name=\"enabled\" value=\"{pause_value}\">\
         <button type=\"submit\">{pause_icon} {pause_label}</button></form>\
         <form method=\"post\" action=\"/dashboard/guide\" class=\"persist-row guide-row\">\
         <input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\
         <label class=\"persist-label\"><input type=\"checkbox\" name=\"enabled\" value=\"1\"{guide_checked} onchange=\"this.form.submit()\"><span>Guide mode: dry-run plans only, nothing executes</span></label></form></div>\
         <div class=\"row\"><span>Muse agent overlay: {overlay_state}</span>{control_buttons}\
         <form method=\"post\" action=\"/dashboard/control\" class=\"persist-row\"><input type=\"hidden\" name=\"csrf\" value=\"{csrf}\"><input type=\"hidden\" name=\"action\" value=\"overlay\"><label class=\"persist-label\"><input type=\"checkbox\" name=\"enabled\" value=\"1\"{overlay_checked} onchange=\"this.form.submit()\"><span>Show Muse agent cursor overlay</span></label></form>\
         <form method=\"post\" action=\"/dashboard/control\" class=\"persist-row\"><input type=\"hidden\" name=\"csrf\" value=\"{csrf}\"><input type=\"hidden\" name=\"action\" value=\"control_pill\"><label class=\"persist-label\"><input type=\"checkbox\" name=\"enabled\" value=\"1\"{pill_checked} onchange=\"this.form.submit()\"><span>Show control pill (You have control / Take control)</span></label></form></div>\
         <p class=\"muted\">First GUI action asks Allow unless Turbo with the persistent checkbox is on, then Muse agent acts at once and shows the overlay. Take control back any time here, in the overlay pill, or with Ctrl+Alt+M; GUI input waits until Return control. The pill hides itself after 20 seconds, its X dismisses it, and Never show turns it off until re-enabled above. Reads, files and shell keep running.</p>\
         <p class=\"muted\">Pause refuses GUI input and batch while you use the PC yourself. Guide mode turns every mutating call into a dry-run plan. Both survive an agent restart; the kill switch clears Pause. Press Esc twice in this dashboard for the kill switch to Observe.</p>",
        pause_value = if state.paused { "0" } else { "1" },
        pause_icon = icon(if state.paused { "play" } else { "pause" }),
        pause_label = if state.paused { "Resume GUI" } else { "Pause GUI" },
        guide_checked = if state.guide_mode { " checked" } else { "" },
        overlay_checked = if state.config.overlay_enabled { " checked" } else { "" },
        pill_checked = if state.config.control_pill_never_show { "" } else { " checked" },
    );
    let turbo_buttons = format!(
        "<form method=\"post\" action=\"/dashboard/mode\">\
         <input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\
         <input type=\"hidden\" name=\"mode\" value=\"turbo\">\
         <input type=\"hidden\" name=\"turbo_minutes\" value=\"15\">\
         <button type=\"submit\">Turbo 15 min</button></form>\
         <form method=\"post\" action=\"/dashboard/mode\">\
         <input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\
         <input type=\"hidden\" name=\"mode\" value=\"turbo\">\
         <input type=\"hidden\" name=\"turbo_minutes\" value=\"60\">\
         <button type=\"submit\">Turbo 1 hour</button></form>\
         <form method=\"post\" action=\"/dashboard/kill\">\
         <input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\
         <button type=\"submit\" class=\"danger\">{} Kill switch: Observe</button></form>",
        icon("power")
    );
    let turbo_persistent_html = format!(
        "<form method=\"post\" action=\"/dashboard/turbo-persistent\" class=\"persist-row\">\
         <input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\
         <label class=\"persist-label\"><input type=\"checkbox\" name=\"enabled\" value=\"1\"{checked} \
         onchange=\"this.form.submit()\"><span>I understand what I am doing: keep Turbo on \
         after restarts and updates</span></label>\
         <p class=\"muted\">Every start begins in Turbo. Kill switch still \
         drops to Observe for this run.</p>\
         <details class=\"fine\"><summary>Details</summary><p>Off by default: \
         Turbo resets to Approve when the agent restarts. On: no approvals, \
         whole disk except sensitive paths, and persistent Turbo re-applies \
         on the next start after a kill switch. Untick to return to the \
         default.</p></details></form>",
        checked = if state.config.turbo_persistent {
            " checked"
        } else {
            ""
        }
    );
    let elevated_html = format!(
        "<form method=\"post\" action=\"/dashboard/elevated\" class=\"persist-row\">\
         <input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\
         <label class=\"persist-label\"><input type=\"checkbox\" name=\"enabled\" value=\"1\"{checked} \
         onchange=\"this.form.submit()\"><span>I understand what I am doing: run elevated \
         so admin windows accept input</span></label>\
         <p class=\"muted\">Relaunches through the UAC prompt you approve. \
         Currently elevated: <strong>{}</strong>. Hard deny stays.</p>\
         <details class=\"fine\"><summary>Details</summary><p>Off by default. \
         Admin windows ignore input from a normal agent (Windows UIPI). On: \
         the agent then runs with admin rights, shell included. Unticking \
         relaunches without elevation. Startup never prompts by itself.</p></details></form>",
        if is_elevated() { "yes" } else { "no" },
        checked = if state.config.elevated_opt_in { " checked" } else { "" }
    );
    let owner_pin_input = if state.config.owner_pin_hash.is_empty() {
        String::new()
    } else {
        "<input type=\"password\" name=\"owner_pin\" placeholder=\"Owner PIN\" aria-label=\"Owner PIN\" autocomplete=\"current-password\">".to_string()
    };
    let pending_cards: String = state
        .pending
        .iter()
        .filter(|p| p.decision.is_none())
        .map(|p| {
            let preview_html = p
                .preview
                .as_ref()
                .map(|preview| {
                    format!(
                        "<pre class=\"block\" id=\"approval-preview-{}\">{}</pre>",
                        p.id,
                        escape_html(preview)
                    )
                })
                .unwrap_or_default();
            // Copy targets the full card text, not the redacted
            // one-line summary.
            let copy_target = if p.preview.is_some() {
                format!("approval-preview-{}", p.id)
            } else {
                format!("approval-text-{}", p.id)
            };
            let remaining = (p.created_unix + p.timeout_secs).saturating_sub(now_unix());
            let session_button = if p.pattern == "session approval not available for this call" {
                String::new()
            } else {
                format!(
                    "<button type=\"submit\" name=\"decision\" value=\"session\" aria-label=\"Approve {} for this session\">Approve for this session: {}</button>",
                    escape_html(&p.pattern),
                    escape_html(&p.pattern)
                )
            };
            format!(
                "<section class=\"panel approval\"><h2>{} Approval needed: {} (client: {})</h2>\
                 <pre class=\"block approval-text\" id=\"approval-text-{}\">{}</pre>\
                 <p class=\"muted\">Session approval would cover: <code>{}</code>. \
                 <span class=\"approval-countdown\" data-approval-id=\"{}\" data-remaining-secs=\"{}\">{}</span></p>\
                 {preview_html}\
                 <div class=\"row\">\
                 <button type=\"button\" aria-label=\"Copy full approval text for {tool_label}\" onclick=\"copyText('{copy_target}',this)\">{} Copy full text</button>\
                 <form method=\"post\" action=\"/dashboard/approve\">\
                 <input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\
                 <input type=\"hidden\" name=\"id\" value=\"{}\">\
                 {owner_pin_input}\
                 <button type=\"submit\" class=\"primary\" name=\"decision\" value=\"once\" aria-label=\"Approve {tool_label} once\">{} Approve once</button>\
                 {session_button}\
                 <button type=\"submit\" class=\"danger\" name=\"decision\" value=\"reject\" aria-label=\"Reject {tool_label}\">Reject</button>\
                 </form></div></section>",
                icon("shield"),
                escape_html(&p.tool),
                escape_html(&p.client_name),
                p.id,
                escape_html(&p.summary),
                escape_html(&p.pattern),
                p.id,
                remaining,
                approval_countdown_label(remaining),
                icon("copy"),
                p.id,
                icon("check"),
                tool_label = escape_html(&p.tool),
            )
        })
        .collect();
    let degraded_html = match state.jobs.degraded_reason() {
        Some(reason) => format!(
            "<section class=\"panel alert\"><h2>{} Degraded: job journal</h2>\
             <p>{}</p><p class=\"muted\">Job ids were preserved, not reset. \
             Health reports the same state under jobs.degraded.</p></section>",
            icon("activity"),
            escape_html(&reason)
        ),
        None => String::new(),
    };
    let autostart_html = if !state.config.autostart_asked {
        format!(
            "<p>Start muse-pc-use with Windows? Autostart launches the \
             watchdog, which starts the agent.</p><div class=\"row\">\
             <form method=\"post\" action=\"/dashboard/autostart\">\
             <input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\
             <button type=\"submit\" name=\"enabled\" value=\"1\">Enable autostart</button>\
             <button type=\"submit\" name=\"enabled\" value=\"0\">No thanks</button></form></div>"
        )
    } else {
        // Truthful state: Run entry path, --watchdog flag and the
        // StartupApproved switch Windows itself honors. "On" here
        // means Windows will really launch this exe at logon.
        #[cfg(windows)]
        let (state_label, detail, fix_label) = {
            let status = crate::win::autostart_status();
            let detail = match status.state {
                "on" => "Run entry points at this exe with --watchdog, Windows Startup has it enabled.".to_string(),
                "disabled_by_windows" => "Run entry exists but Windows Startup (Task Manager or Settings, Apps, Startup) has it disabled, so it never launches. Turn on rewrites both.".to_string(),
                "stale_path" => format!(
                    "Run entry points at another exe ({}), not this install, so logon starts the wrong copy or nothing. Turn on rewrites it.",
                    escape_html(status.run_command.as_deref().unwrap_or(""))
                ),
                "no_watchdog_flag" => "Run entry starts the agent without the watchdog first. It still works, the agent spawns a watchdog, but revival after a crash is weaker. Turn on rewrites it.".to_string(),
                _ => "No Run entry. The agent only runs when started by hand.".to_string(),
            };
            (
                status.state,
                detail,
                if status.is_on() {
                    "Turn off"
                } else {
                    "Turn on"
                },
            )
        };
        #[cfg(not(windows))]
        let (state_label, detail, fix_label) = (
            if autostart_enabled() { "on" } else { "off" },
            "Autostart is Windows only.".to_string(),
            if autostart_enabled() {
                "Turn off"
            } else {
                "Turn on"
            },
        );
        let enabled = state_label == "on";
        let rescue = crate::rescue::status_cached();
        format!(
            "<p>Autostart is <strong>{state_label}</strong> (per-user Run key, no admin; \
             it launches the watchdog, which starts the agent).</p>\
             <p class=\"muted\">{detail}</p>\
             <p>Rescue task is <strong>{}</strong> ({}). It starts the watchdog \
             at logon and every 5 minutes, so agent and watchdog both dead \
             still revives; it follows autostart on and off, and an \
             intentional stop is honored.</p>\
             <div class=\"row\"><form method=\"post\" action=\"/dashboard/autostart\">\
             <input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\
             <button type=\"submit\" name=\"enabled\" value=\"{}\">{fix_label}</button></form></div>",
            escape_html(rescue.state),
            escape_html(&rescue.detail),
            if enabled { "0" } else { "1" }
        )
    };
    let allowlist_items: String = state
        .config
        .allowlist
        .iter()
        .map(|folder| {
            format!(
                "<li><code>{}</code>\
                 <form method=\"post\" action=\"/dashboard/allowlist-remove\">\
                 <input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\
                 <input type=\"hidden\" name=\"folder\" value=\"{}\">\
                 <button type=\"submit\" class=\"small\" aria-label=\"Remove {} from allowlist\">Remove</button></form></li>",
                escape_html(folder),
                escape_html(folder),
                escape_html(folder)
            )
        })
        .collect();
    let allowlist_html = format!(
        "<ul class=\"folders\">{allowlist_items}</ul>\
         <form method=\"post\" action=\"/dashboard/allowlist-add\" class=\"add-row\">\
         <input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\
         <input type=\"text\" name=\"folder\" placeholder=\"C:\\Users\\you\\projects\" \
         aria-label=\"Folder to allow\">\
         <button type=\"submit\">Add folder</button></form>"
    );
    let approval_rules_text: String = state
        .config
        .approval_rules
        .iter()
        .map(|r| format!("{} {} {}", r.decision, r.tool, r.pattern))
        .collect::<Vec<_>>()
        .join("\n");
    let approval_rules_html = format!(
        "<form method=\"post\" action=\"/dashboard/approval-rules\">\
         <input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\
         <textarea name=\"rules\" rows=\"4\" style=\"width:100%\" \
         placeholder=\"allow run_command git status *\" aria-label=\"Approval rules\">{}</textarea>\
         <div class=\"row\"><button type=\"submit\">Save rules</button></div></form>\
         <p class=\"muted\">One per line: allow or deny, tool, glob pattern over \
         the command or path. Deny wins. Example: deny write_file C:\\Users\\you\\docs\\*</p>",
        escape_html(&approval_rules_text)
    );
    let sandbox_level = if state.config.sandbox_level.is_empty() {
        "level1"
    } else {
        state.config.sandbox_level.as_str()
    };
    let sandbox_html = format!(
        "<form method=\"post\" action=\"/dashboard/sandbox\">\
         <input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\
         <div class=\"row\"><select name=\"level\" aria-label=\"Sandbox level\">\
         <option value=\"level1\"{l1}>Level 1: job containment + clean env</option>\
         <option value=\"level2\"{l2}>Level 2: write-restricted token</option>\
         <option value=\"level3\"{l3}>Level 3: dedicated users (gate)</option>\
         <option value=\"off\"{off}>Off</option></select>\
         <button type=\"submit\">Save sandbox</button></div>\
         <div class=\"add-row\"><input name=\"level3_offline_user\" value=\"{offline}\" placeholder=\"Level3 offline user\" aria-label=\"Level3 offline user\"></div>\
         <div class=\"add-row\"><input name=\"level3_online_user\" value=\"{online}\" placeholder=\"Level3 online user\" aria-label=\"Level3 online user\"></div>\
         <div class=\"row\"><select name=\"level3_network\" aria-label=\"Level3 network\"><option value=\"offline\"{net_off}>Offline user</option><option value=\"online\"{net_on}>Online user</option></select></div></form>\
         <p class=\"muted\">Applies to shell in Approve and Auto. Turbo stays bypass. Level 2 blocks writes outside folders where the restricted SID has modify; reads and network are not blocked. Level 3 is an honest gate in v0.17: naming dedicated users does not enable spawn until broker, firewall and ACL proof pass on this PC; shell calls refuse instead of falling back. The agent never creates accounts.</p>",
        l1 = if sandbox_level == "level1" { " selected" } else { "" },
        l2 = if sandbox_level == "level2" { " selected" } else { "" },
        l3 = if sandbox_level == "level3" { " selected" } else { "" },
        off = if sandbox_level == "off" { " selected" } else { "" },
        offline = escape_html(&state.config.sandbox_level3_offline_user),
        online = escape_html(&state.config.sandbox_level3_online_user),
        net_off = if state.config.sandbox_level3_network != "online" { " selected" } else { "" },
        net_on = if state.config.sandbox_level3_network == "online" { " selected" } else { "" },
    );
    let owner_pin_html = format!(
        "<form method=\"post\" action=\"/dashboard/owner-pin\"><input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\
         <div class=\"add-row\"><input type=\"password\" name=\"current_pin\" placeholder=\"Current PIN\" aria-label=\"Current PIN\" autocomplete=\"current-password\"></div>\
         <div class=\"add-row\"><input type=\"password\" name=\"new_pin\" placeholder=\"New PIN, 6-64 chars\" aria-label=\"New PIN\" autocomplete=\"new-password\">\
         <button type=\"submit\" name=\"decision\" value=\"unlock\">Unlock 5 min</button><button type=\"submit\" name=\"decision\" value=\"set\">Save PIN</button><button type=\"submit\" name=\"decision\" value=\"remove\" aria-label=\"Remove owner PIN\">Remove</button></div></form>\
         <p class=\"muted\">Owner PIN is {pin_state}. When set, Approve, plan approval and privilege settings need it here on localhost: unlock once for 5 minutes. Reject, kill and Observe never need it. Dashboard is not exposed to phone or LAN; WebAuthn is design-only until an HTTPS relying party exists.</p>",
        pin_state = if state.config.owner_pin_hash.is_empty() { "off" } else { "on" },
    );
    let hooks_text = serde_json::to_string_pretty(&state.config.hooks)
        .unwrap_or_else(|_| "{\"hooks\":[]}".to_string());
    let hooks_html = format!(
        "<form method=\"post\" action=\"/dashboard/hooks\">\
         <input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\
         <textarea name=\"hooks\" rows=\"5\" style=\"width:100%\" \
         aria-label=\"Hooks JSON\">{}</textarea>\
         <div class=\"row\"><button type=\"submit\">Save hooks</button></div></form>\
         <p class=\"muted\">PreToolUse and PostToolUse, edited only here. Payload on stdin is redacted: tool, summary, mode, outcome.</p>",
        escape_html(&hooks_text)
    );
    let plan_cards: String = {
        let now = now_unix();
        let mut cards = String::new();
        for plan in state.plans.pending(now) {
            cards.push_str(&format!(
                "<section class=\"panel approval\"><h2>Plan approval #{}</h2>\
                 <pre class=\"block approval-text\">{}</pre>\
                 <form method=\"post\" action=\"/dashboard/plan\">\
                 <input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\
                 <input type=\"hidden\" name=\"id\" value=\"{}\">\
                 {owner_pin_input}\
                 <div class=\"row\"><button type=\"submit\" name=\"decision\" value=\"approve\" aria-label=\"Approve plan #{plan_id}\">Approve plan</button>\
                 <button type=\"submit\" name=\"decision\" value=\"reject\" aria-label=\"Reject plan #{plan_id}\">Reject</button></div></form></section>",
                plan.id,
                escape_html(&plan.card_text()),
                plan.id,
                plan_id = plan.id
            ));
        }
        for plan in state.plans.active(now) {
            cards.push_str(&format!(
                "<section class=\"panel\"><h2>Active plan #{}: {}</h2>\
                 <p class=\"muted\">Used {} of {} covered calls, expires {}.</p>\
                 <form method=\"post\" action=\"/dashboard/plan\">\
                 <input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\
                 <input type=\"hidden\" name=\"id\" value=\"{}\">\
                 <div class=\"row\"><button type=\"submit\" name=\"decision\" value=\"revoke\" aria-label=\"Revoke plan #{plan_id}: {plan_title}\">Revoke plan</button></div></form></section>",
                plan.id,
                escape_html(&plan.title),
                plan.used,
                plan.budget,
                human_until(now + plan.seconds_left(now).unwrap_or(0), now),
                plan.id,
                plan_id = plan.id,
                plan_title = escape_html(&plan.title)
            ));
        }
        cards
    };
    let tailscale_html = connection_checklist_html(state);
    // Self-host relay fields. The token is write-only here: the
    // saved value is never rendered back into the page.
    let relay_html = format!(
        "<details class=\"experimental\"><summary>Self-host relay (optional, your server)</summary>\
         <p class=\"muted\">The agent dials out to your relay, no inbound port. \
         Relay token is separate from the pairing key and is never shown after saving.\
         {}</p>\
         <form method=\"post\" action=\"/dashboard/relay\">\
         <input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\
         <div class=\"add-row\"><input name=\"relay_url\" placeholder=\"https://relay.example.com\" value=\"{}\" aria-label=\"Relay URL\"></div>\
         <div class=\"add-row\"><input name=\"relay_id\" placeholder=\"agent id, e.g. pc1\" value=\"{}\" aria-label=\"Relay agent id\"></div>\
         <div class=\"add-row\"><input type=\"password\" name=\"relay_token\" placeholder=\"{}\" aria-label=\"Relay token\" autocomplete=\"off\">\
         <button type=\"submit\">Save relay</button></div></form>{}</details>",
        relay_status_line(state),
        escape_html(&state.config.relay_url),
        escape_html(&state.config.relay_id),
        if state.config.relay_token.is_empty() { "relay token" } else { "token saved, blank keeps it" },
        sealed_relay_html(state, &csrf),
    );
    let tunnel_html = {
        let url_part = match &state.tunnel_url {
            Some(url) => format!(
                "<div class=\"code-row\"><code id=\"tunnel-url\">{}</code>\
                 <button type=\"button\" aria-label=\"Copy tunnel URL\" onclick=\"copyText('tunnel-url',this)\">{} Copy URL</button></div>",
                escape_html(url),
                icon("copy")
            ),
            None => String::new(),
        };
        let enabled = state.config.tunnel_enabled;
        format!(
            "<details class=\"experimental\" id=\"tunnel-details\">\
             <summary id=\"tunnel-summary\">Experimental: Cloudflare Quick Tunnel ({})</summary>\
             <div id=\"tunnel-body\">\
             <p class=\"muted\">Off by default. Verified 2026-12-15: Cloudflare blocks \
             Muse cloud requests to quick tunnels with 403, so Muse cannot reach \
             the agent this way. Kept for other clients. It exposes only the /v1/ \
             API, never this dashboard, and the URL changes on every restart.</p>\
             {url_part}<div class=\"row\">\
             <form method=\"post\" action=\"/dashboard/tunnel\">\
             <input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\
             <button type=\"submit\" name=\"enabled\" value=\"{}\">{}</button></form></div></div></details>",
            escape_html(&state.tunnel_status),
            if enabled { "0" } else { "1" },
            if enabled { "Turn tunnel off" } else { "Turn tunnel on" }
        )
    };
    let watchdog_html = {
        let status = watchdog::read_status(&state.agent_dir);
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let last = match status.last_restart {
            Some(unix) => format!("last restart {}", human_ago(unix, now)),
            None => "no restarts yet".to_string(),
        };
        let stop_note = if watchdog::stop_flag_active(&state.agent_dir, now) {
            " An intentional stop flag is active for this boot: supervision \
              stays off until the agent is started by hand or the PC reboots."
        } else {
            ""
        };
        let version_note = if status.running(now)
            && !status.version.is_empty()
            && status.version != VERSION
        {
            format!(" Watchdog runs version {}, agent is {VERSION}; it hands over to the new exe once the agent answers.", escape_html(&status.version))
        } else {
            String::new()
        };
        format!(
            "<p>Watchdog is <strong>{}</strong>{}. It polls this dashboard \
             every {} seconds (every {} seconds while the agent is down) and \
             restarts the agent if it dies or hangs, {} restarts so far, {last}. \
             The agent revives a dead watchdog in return. Log: \
             <code>watchdog.log</code> in the agent folder.{stop_note}{version_note}</p>\
             <div class=\"row\"><form method=\"post\" action=\"/dashboard/stop\" \
             onsubmit=\"return confirm('Stop the agent and the watchdog? Your agent loses access until you start it again.')\">\
             <input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\
             <button type=\"submit\" class=\"danger\">{} Stop agent and watchdog</button></form></div>",
            if status.running(now) { "running" } else { "not running" },
            if status.running(now) {
                format!(" (pid {})", status.pid)
            } else {
                String::new()
            },
            watchdog::POLL_SECS,
            watchdog::FAST_POLL_SECS,
            status.restart_count,
            icon("power")
        )
    };
    let client_keys_html = client_keys_html(state, &csrf);
    let rotate_html = format!(
        "<p class=\"muted\">Existing config: the current key cannot be \
         shown again, only its hash is on disk. If you lost it, rotate \
         here when you are ready to paste the new key into a fresh \
         connector card: the old key stops working immediately, the \
         new one is shown once in Setup above, and access returns as soon as \
         the new key is saved in the card. Nothing else is reset.</p>\
         <div class=\"row\"><form method=\"post\" action=\"/dashboard/rotate-key\" \
         onsubmit=\"return confirm('Rotate the pairing key? The old key stops working now.')\">\
         <input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\
         <button type=\"submit\" class=\"danger\">{} Rotate pairing key</button></form></div>",
        icon("refresh")
    );
    let update_button = if state.update_available.is_some() {
        format!(
            "<form method=\"post\" action=\"/dashboard/update\" \
             onsubmit=\"return confirm('Update the agent now? It restarts, Turbo resets to Approve and the terminal session ends.')\">\
             <input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\
             <button type=\"submit\" class=\"primary\">{} Update now</button></form>",
            icon("download")
        )
    } else {
        String::new()
    };
    let update_html = format!(
        "<section class=\"panel\"><h2>{} Agent update</h2>\
         <p>Current version <strong>{VERSION}</strong>. {}</p>\
         <p class=\"muted\">From GitHub releases, SHA-256 verified, nothing \
         installs by itself. Updating restarts the agent and ends the \
         terminal session; a failed update restores the old agent.</p>\
         <div class=\"row\"><form method=\"post\" action=\"/dashboard/update-check\">\
         <input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\
         <button type=\"submit\">{} Check for updates</button></form>{update_button}</div></section>",
        icon("download"),
        escape_html(&state.update_status),
        icon("refresh")
    );
    let log_lines: String = if state.recent_log.is_empty() {
        "<div class=\"muted\">No actions yet this run.</div>".to_string()
    } else {
        state
            .recent_log
            .iter()
            .rev()
            .map(|line| {
                // Log lines start with unix seconds; show
                // relative time, never the raw stamp.
                let display = match line.split_once(' ') {
                    Some((stamp, rest)) => match stamp.parse::<u64>() {
                        Ok(unix) if unix > 1_000_000_000 => {
                            format!("{} \u{b7} {}", human_ago(unix, now_unix()), rest)
                        }
                        _ => line.clone(),
                    },
                    None => line.clone(),
                };
                format!("<div>{}</div>", escape_html(&display))
            })
            .collect()
    };
    let resources_line =
        resources::dashboard_line(&resources::snapshot(state.started_at.elapsed().as_secs()));
    let terminal_body = terminal_html(state);
    let terminal_running =
        state.terminal.lock().unwrap().any_running() || state.term_session.is_running();
    let terminal_html_section = format!(
        "<section class=\"panel term-panel\">         <div class=\"term-title-row\"><h2>{} Terminal</h2>         <span class=\"term-live{live_class}\" id=\"term-live\">         <span class=\"term-dot\"></span>{live_text}</span>         <form method=\"post\" action=\"/dashboard/terminal-clear\"          onsubmit=\"return clearTerminal(event,this)\">         <input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">         <button type=\"submit\" class=\"small\">{} Clear</button></form></div>         <div class=\"term\" id=\"terminal\">{terminal_body}</div></section>",
        icon("terminal"),
        icon("trash"),
        live_class = if terminal_running { " on" } else { "" },
        live_text = if terminal_running { "live" } else { "idle" },
    );
    format!(
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
         <title>muse-pc-use dashboard</title>\
         <style>{DASHBOARD_CSS}</style></head><body>\
         <header class=\"top\">\
         <div class=\"brand\"><span class=\"brand-mark\">{}</span><div><h1>muse-pc-use</h1>\
         <p class=\"sub\" id=\"agent-sub\">Agent {VERSION} on 127.0.0.1:{} &middot; screen watch {}</p>\
         <p class=\"sub\" id=\"resources-line\">{resources_line}</p></div></div>\
         <span class=\"mode-pill m-{mode}\" id=\"mode-pill\">{mode_label}</span></header>\
         <main>\
         <p class=\"sr-only\" id=\"approval-announcer\" role=\"status\" aria-live=\"polite\"></p>\
         <div id=\"pending-approvals\">{pending_cards}</div>\
         <div id=\"plan-approvals\">{plan_cards}</div>{degraded_html}{wizard_html}\
         <div class=\"grid\"><div class=\"stack\">\
         <section class=\"panel\" id=\"mode-panel\"><h2>{} Mode</h2>\
         <div class=\"segmented\" role=\"group\" aria-label=\"Permission mode\">{mode_buttons}</div>\
         <div class=\"row\">{turbo_buttons}</div>{safety_html}{turbo_note}{turbo_persistent_html}{elevated_html}\
         <details class=\"fine\"><summary>How modes work</summary><p>Observe is \
         read only. Approve asks before every mutating call. Auto runs \
         inside the allowlist, deletes and dangerous shell commands still \
         ask. Turbo is bypass permissions: it never asks and the allowlist \
         does not confine it, the whole disk is reachable. Sensitive paths \
         (.ssh, .gnupg, AppData, credential and key files, the agent \
         config) stay denied in every mode, Turbo included. The mode \
         changes only here or in config.json, never through the API.</p></details>\
         <h2 class=\"sub-h\">Approval rules</h2>{approval_rules_html}<h2 class=\"sub-h\">Shell sandbox</h2>{sandbox_html}<h2 class=\"sub-h\">Owner approval PIN</h2>{owner_pin_html}<h2 class=\"sub-h\">Hooks</h2>{hooks_html}</section>\
         </div>\
         <div class=\"stack\">\
         <section class=\"panel\" id=\"conn-panel\"><h2>{} Connection</h2>\
         <div id=\"tailscale-status\">{tailscale_html}</div>{relay_html}{tunnel_html}</section>\
         <section class=\"panel\" id=\"pair-panel\"><h2>{} Keys</h2>{rotate_html}\n         <h2 class=\"sub-h\">Client keys</h2>{client_keys_html}\
         <h2 class=\"sub-h\">{} Autostart</h2>{autostart_html}\
         <h2 class=\"sub-h\">{} Watchdog</h2>{watchdog_html}</section>\
         <section class=\"panel\" id=\"allow-panel\"><h2>{} Allowlist folders</h2>{allowlist_html}\
         <p class=\"muted\">Confines Observe, Approve and Auto. Always denied, \
         Turbo included: .ssh, .gnupg, AppData, credential and key files, \
         the agent config.</p></section></div></div>\
         {terminal_html_section}{timeline_html}\
         <div class=\"grid\">{update_html}\
         <section class=\"panel\"><h2>{} Recent actions</h2>\
         <div class=\"log\" id=\"recent-log\">{log_lines}</div></section></div>\
         </main>\
         <input type=\"hidden\" id=\"dashboard-csrf\" value=\"{csrf}\">\
         <script>{DASHBOARD_JS}</script></body></html>",
        icon("monitor"),
        state.port,
        if state.watch_active() { "on" } else { "off" },
        icon("shield"),
        icon("plug"),
        icon("key"),
        icon("power"),
        icon("activity"),
        icon("folder"),
        icon("activity")
    )
}

/// Dashboard polling. Dynamic fragments are fetched and swapped in place
/// instead of reloading the page: a full reload closed open details
/// sections, wiped typed form input and could hide a freshly rotated
/// pairing key. Only changed fragments are swapped, and never the
/// pairing panel, the allowlist form or the details element itself, so
/// open sections, typed text and the shown-once key survive every cycle.
/// A fragment holding the focused element is left alone until blur.
pub(crate) const DASHBOARD_JS: &str = r#"
function copyText(id, btn) {
  var el = document.getElementById(id);
  if (!el) { return; }
  var t = el.textContent;
  var old = btn.innerHTML;
  function done(ok) {
    btn.textContent = ok ? 'Copied' : 'Copy failed';
    if (ok) { btn.classList.add('copied'); }
    setTimeout(function () {
      btn.innerHTML = old;
      btn.classList.remove('copied');
    }, 1400);
  }
  function fallback() {
    var ta = document.createElement('textarea');
    ta.value = t;
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    var ok = false;
    try { ok = document.execCommand('copy'); } catch (e) { ok = false; }
    document.body.removeChild(ta);
    if (btn.focus) { btn.focus(); }
    done(ok);
  }
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(t).then(function () { done(true); }, fallback);
  } else {
    fallback();
  }
}
var approvalDeadlines = {};
function tickApprovalCountdowns() {
  var now = Date.now();
  document.querySelectorAll('.approval-countdown').forEach(function (el) {
    var id = el.getAttribute('data-approval-id');
    if (!approvalDeadlines[id]) {
      var remaining = parseInt(el.getAttribute('data-remaining-secs'), 10);
      approvalDeadlines[id] = now + (isNaN(remaining) ? 120 : remaining) * 1000;
    }
    var left = Math.ceil((approvalDeadlines[id] - now) / 1000);
    el.textContent = left > 0
      ? 'auto-rejects in ' + left + ' s if not answered'
      : 'auto-rejects now if not answered';
  });
}
setInterval(tickApprovalCountdowns, 1000);
function approvalIds(root) {
  var ids = {};
  root.querySelectorAll('.approval-countdown').forEach(function (el) {
    ids[el.getAttribute('data-approval-id')] = true;
  });
  return ids;
}
function announceApprovals(doc, initial) {
  var announcer = document.getElementById('approval-announcer');
  if (!announcer) { return; }
  var current = initial ? {} : approvalIds(document);
  var fresh = [];
  doc.querySelectorAll('#pending-approvals .approval').forEach(function (card) {
    var cd = card.querySelector('.approval-countdown');
    var id = cd ? cd.getAttribute('data-approval-id') : null;
    if (id && !current[id]) {
      var head = card.querySelector('h2');
      fresh.push(head ? head.textContent.trim() : 'Approval needed');
    }
  });
  if (fresh.length) {
    announcer.textContent = '';
    var text = fresh.join('. ');
    setTimeout(function () { announcer.textContent = text; }, 50);
  }
}
announceApprovals(document, true);
function normalizeFragment(html) {
  return html.replace(/auto-rejects[^<]*/g, 'auto-rejects')
    .replace(/data-remaining-secs="\d+"/g, 'data-remaining-secs=""');
}
function swapFragment(id, doc) {
  var cur = document.getElementById(id);
  var nxt = doc.getElementById(id);
  if (!cur || !nxt) { return; }
  if (cur.contains(document.activeElement)) { return; }
  if (normalizeFragment(cur.innerHTML) !== normalizeFragment(nxt.innerHTML)) {
    var open = [];
    cur.querySelectorAll('details').forEach(function (d, i) { if (d.open) { open.push(i); } });
    cur.innerHTML = nxt.innerHTML;
    cur.querySelectorAll('details').forEach(function (d, i) { if (open.indexOf(i) >= 0) { d.open = true; } });
  }
}
function syncText(id, doc) {
  var cur = document.getElementById(id);
  var nxt = doc.getElementById(id);
  if (cur && nxt && cur.textContent !== nxt.textContent) {
    cur.textContent = nxt.textContent;
  }
}
function swapTerminal(doc) {
  var cur = document.getElementById('terminal');
  var nxt = doc.getElementById('terminal');
  if (!cur || !nxt || cur.innerHTML === nxt.innerHTML) { return; }
  if (cur.contains(document.activeElement)) { return; }
  // Never yank a text selection the user is making in the scrollback.
  var sel = window.getSelection();
  if (sel && !sel.isCollapsed && cur.contains(sel.anchorNode)) { return; }
  // Auto-scroll only when already at the bottom; scrolled up means
  // reading history, keep the exact position.
  var atBottom = cur.scrollHeight - cur.scrollTop - cur.clientHeight < 48;
  var top = cur.scrollTop;
  cur.innerHTML = nxt.innerHTML;
  cur.scrollTop = atBottom ? cur.scrollHeight : top;
  var live = document.getElementById('term-live');
  var nextLive = doc.getElementById('term-live');
  if (live && nextLive) {
    live.className = nextLive.className;
    live.innerHTML = nextLive.innerHTML;
  }
}
function clearTerminal(event, form) {
  event.preventDefault();
  var csrf = form.querySelector('input[name=csrf]').value;
  fetch('/dashboard/terminal-clear', {
    method: 'POST',
    credentials: 'same-origin',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: 'csrf=' + encodeURIComponent(csrf)
  }).then(function () { refreshDashboard(); }).catch(function () {});
  return false;
}
function refreshDashboard() {
  if (document.hidden) { scheduleRefresh(); return; }
  fetch(window.location.pathname, { cache: 'no-store', credentials: 'same-origin' })
    .then(function (r) { return r.ok ? r.text() : null; })
    .then(function (html) {
      if (!html) { return; }
      var doc = new DOMParser().parseFromString(html, 'text/html');
      swapFragment('agent-sub', doc);
      syncText('resources-line', doc);
      var pill = document.getElementById('mode-pill');
      var nextPill = doc.getElementById('mode-pill');
      if (pill && nextPill) {
        if (pill.className !== nextPill.className) { pill.className = nextPill.className; }
        if (pill.textContent !== nextPill.textContent) { pill.textContent = nextPill.textContent; }
      }
      announceApprovals(doc, false);
      swapFragment('pending-approvals', doc);
      tickApprovalCountdowns();
      swapFragment('mode-panel', doc);
      swapFragment('tailscale-status', doc);
      syncText('tunnel-summary', doc);
      swapFragment('tunnel-body', doc);
      swapFragment('recent-log', doc);
      swapTerminal(doc);
    })
    .catch(function () {})
    .then(scheduleRefresh);
}
function scheduleRefresh() {
  // One second while a command runs so the Terminal feels live,
  // three seconds otherwise.
  var running = document.querySelector('.term-pill.running');
  setTimeout(refreshDashboard, running ? 1000 : 3000);
}
scheduleRefresh();
// Setup wizard live re-probe: poll setup.json every 5 seconds and
// update the checklist in place. No reload, no agent restart, and
// the pairing key block is never swapped, so a shown key survives.
function csrfValue() {
  var el = document.getElementById('dashboard-csrf');
  return el ? el.value : '';
}
function postDashboard(path, params) {
  var body = 'csrf=' + encodeURIComponent(csrfValue());
  Object.keys(params || {}).forEach(function (k) {
    body += '&' + encodeURIComponent(k) + '=' + encodeURIComponent(params[k]);
  });
  return fetch(path, {
    method: 'POST',
    credentials: 'same-origin',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: body
  });
}
function setupMark(name) {
  try { return window.localStorage.getItem('muse_setup_' + name) === '1'; }
  catch (e) { return false; }
}
function setSetupMark(name, on) {
  try {
    if (on) { window.localStorage.setItem('muse_setup_' + name, '1'); }
    else { window.localStorage.removeItem('muse_setup_' + name); }
  } catch (e) {}
}
var CHECK_SVG = '<svg class="ic" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20 6 9 17l-5-5"/></svg>';
var CIRCLE_SVG = '<svg class="ic" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="10"/></svg>';
var UNDO_SVG = '<svg class="ic" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M9 14 4 9l5-5"/><path d="M4 9h10.5a5.5 5.5 0 0 1 5.5 5.5 5.5 5.5 0 0 1-5.5 5.5H11"/></svg>';
function setStep(n, done, detail) {
  var li = document.getElementById('setup-step-' + n);
  if (!li) { return done; }
  li.className = done ? 'done' : 'todo';
  var ic = li.querySelector('.step-ic');
  if (ic) { ic.innerHTML = done ? CHECK_SVG : CIRCLE_SVG; }
  var d = document.getElementById('setup-step-' + n + '-detail');
  if (d && detail) { d.textContent = detail; }
  return done;
}
function setupPromptText(hostname, port) {
  if (hostname) {
    return 'Set up muse-pc-use on my PC. The agent dashboard is at http://127.0.0.1:' + port +
      '/ and Tailscale Serve publishes it at https://' + hostname +
      ' . Connector card values: api_hosts is exactly ' + hostname +
      ' (bare hostname, no https://), auth is the pairing key I paste into the card myself, never in chat. ' +
      'First call health and report version, mode, autostart and watchdog state. ' +
      'Do not change the mode; Approve is the default and mutating calls wait for my click in the dashboard.';
  }
  return 'Set up muse-pc-use on my PC. The agent dashboard is at http://127.0.0.1:' + port +
    '/ . Tailscale is not detected yet: walk me through installing Tailscale, logging in, ' +
    'approving the Muse device in my tailnet and running tailscale serve --bg http://127.0.0.1:' + port +
    ' . The dashboard Setup checklist re-checks every 5 seconds and will show the exact hostname ' +
    'for the connector card api_hosts value. The pairing key goes into the connector card only, never in chat.';
}
var setupComplete = false;
var setupExpanded = false;
function applySetupCollapse() {
  var summary = document.getElementById('setup-summary');
  var body = document.getElementById('setup-body');
  var toggle = document.getElementById('setup-toggle');
  if (!summary || !body) { return; }
  if (!setupComplete) {
    summary.hidden = true;
    body.hidden = false;
    return;
  }
  summary.hidden = false;
  // Defer collapsing while focus is inside the body; the
  // focusout handler below collapses once focus leaves.
  var focusInside = body.contains(document.activeElement) &&
    document.activeElement !== document.body;
  body.hidden = !setupExpanded && !focusInside;
  if (toggle) {
    toggle.textContent = setupExpanded ? 'Hide setup' : 'Show setup';
    toggle.setAttribute('aria-expanded', setupExpanded ? 'true' : 'false');
  }
}
function toggleSetup() {
  setupExpanded = !setupExpanded;
  applySetupCollapse();
}
function applySetup(s) {
  if (!s || !s.steps) { return; }
  var host = s.hostname || '';
  var done = 0;
  if (setStep(1, !!s.steps.agent, 'version ' + (s.version || '') + ', dashboard on 127.0.0.1:' + s.port)) { done++; }
  if (setStep(2, !!s.steps.tailscale, s.steps.tailscale
      ? 'signed in on this PC (' + (s.tailscale_state || 'Running') + ')'
      : 'install Tailscale and sign in on this PC, this list re-checks itself')) { done++; }
  if (setStep(3, !!s.steps.serve, s.steps.serve ? host
      : (s.steps.tailscale ? 'run: tailscale serve --bg http://127.0.0.1:' + s.port
         : 'hostname appears here once Tailscale is detected'))) { done++; }
  if (setStep(4, !!s.steps.key_saved, s.steps.key_saved
      ? 'paste it into the secure connector card only, never chat'
      : 'copy the key below into the secure connector card, then mark it saved')) { done++; }
  var modeChosen = !!s.steps.mode_chosen || setupMark('mode_chosen');
  if (setStep(5, modeChosen, 'current mode: ' + (s.mode || 'approve') +
      (setupMark('trial') ? ', Observe trial' : '') +
      ', switch any time in Mode below')) { done++; }
  var firstCall = !!s.steps.first_call || setupMark('finished');
  if (setStep(6, firstCall, s.steps.first_call ? 'your agent reached this PC'
      : (setupMark('finished') ? 'finished by you'
         : 'waiting for the first health or tool call, or press Finish'))) { done++; }
  var pill = document.getElementById('setup-progress');
  if (pill) { pill.textContent = done >= 6 ? 'Done' : done + '/6'; }
  var banner = document.getElementById('setup-done');
  if (banner) { banner.hidden = done < 6; }
  setupComplete = done >= 6;
  // Once complete the trial is no longer the primary action.
  ['setup-trial-btn', 'setup-keep-btn', 'setup-finish-btn'].forEach(function (id) {
    var btn = document.getElementById(id);
    if (btn) { btn.hidden = setupComplete; }
  });
  var summaryText = document.getElementById('setup-summary-text');
  if (summaryText) {
    var modeName = (s.mode || 'approve');
    modeName = modeName.charAt(0).toUpperCase() + modeName.slice(1);
    summaryText.textContent = (s.steps.first_call ? 'Connected' : 'Setup complete') +
      ' \u00b7 ' + modeName + ' \u00b7 version ' + (s.version || '');
  }
  applySetupCollapse();
  var row = document.getElementById('wizard-host-row');
  var hostEl = document.getElementById('wizard-host');
  if (row && hostEl) { row.hidden = !host; if (host) { hostEl.textContent = host; } }
  var prompt = document.getElementById('setup-prompt-wizard');
  if (prompt) { prompt.textContent = setupPromptText(host, s.port); }
  // Key wiped elsewhere (or dismissed): drop the shown copy here.
  if (s.key_state === 'saved') {
    var panel = document.getElementById('pairing-panel');
    if (panel && !panel.contains(document.activeElement)) { panel.remove(); }
  }
  var thumbs = document.getElementById('timeline-thumbs');
  if (thumbs && typeof s.timeline_thumbnails === 'boolean' &&
      document.activeElement !== thumbs) {
    thumbs.checked = s.timeline_thumbnails;
  }
}
function pollSetup() {
  if (document.hidden) { return; }
  fetch('/dashboard/setup.json', { cache: 'no-store', credentials: 'same-origin' })
    .then(function (r) { return r.ok ? r.json() : null; })
    .then(applySetup)
    .catch(function () {});
}
function dismissKey(event, form) {
  event.preventDefault();
  var csrf = form.querySelector('input[name=csrf]').value;
  fetch('/dashboard/dismiss-key', {
    method: 'POST',
    credentials: 'same-origin',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: 'csrf=' + encodeURIComponent(csrf)
  }).then(function () {
    var panel = document.getElementById('pairing-panel');
    var hadFocus = panel && panel.contains(document.activeElement);
    if (panel) { panel.remove(); }
    if (hadFocus) {
      var summary = document.getElementById('setup-summary');
      var progress = document.getElementById('setup-progress');
      if (summary && !summary.hidden) { summary.focus(); }
      else if (progress) { progress.setAttribute('tabindex', '-1'); progress.focus(); }
    }
    pollSetup();
  }).catch(function () {});
  return false;
}
function startObserveTrial(btn) {
  postDashboard('/dashboard/mode', { mode: 'observe' }).then(function () {
    setSetupMark('mode_chosen', true);
    setSetupMark('trial', true);
    pollSetup();
    refreshDashboard();
  }).catch(function () {});
}
function keepApprove(btn) {
  postDashboard('/dashboard/mode', { mode: 'approve' }).then(function () {
    setSetupMark('mode_chosen', true);
    setSetupMark('trial', false);
    pollSetup();
    refreshDashboard();
  }).catch(function () {});
}
function finishSetup(btn) {
  setSetupMark('finished', true);
  pollSetup();
}
function applySetupHidden() {
  var hidden = setupMark('hidden');
  var panel = document.getElementById('setup-wizard');
  var row = document.getElementById('setup-show-row');
  if (panel) { panel.hidden = hidden; }
  if (row) { row.hidden = !hidden; }
}
function hideSetup() { setSetupMark('hidden', true); applySetupHidden(); }
function showSetup() { setSetupMark('hidden', false); applySetupHidden(); }
function resetSetupMarks() {
  setSetupMark('finished', false);
  setSetupMark('mode_chosen', false);
  setSetupMark('trial', false);
  setupExpanded = true;
  pollSetup();
}
var setupBodyEl = document.getElementById('setup-body');
if (setupBodyEl) {
  setupBodyEl.addEventListener('focusout', function () {
    setTimeout(applySetupCollapse, 0);
  });
}
// Collapse before the first poll when browser marks complete a
// wizard the server could not prove done (kept Approve, Finish).
(function () {
  var wizard = document.getElementById('setup-wizard');
  if (!wizard) { return; }
  var done = parseInt(wizard.getAttribute('data-setup-done'), 10) || 0;
  if (setupMark('mode_chosen') &&
      wizard.getAttribute('data-mode-chosen') !== 'true') { done++; }
  if (setupMark('finished') &&
      wizard.getAttribute('data-first-call') !== 'true') { done++; }
  if (done >= 6) {
    setupComplete = true;
    ['setup-trial-btn', 'setup-keep-btn', 'setup-finish-btn'].forEach(function (id) {
      var btn = document.getElementById(id);
      if (btn) { btn.hidden = true; }
    });
    applySetupCollapse();
  }
})();
applySetupHidden();
pollSetup();
setInterval(pollSetup, 5000);
// Timeline: newest first, filter by kind, undo per checkpoint,
// thumbnails when the event carries one and the toggle is on.
var timelineEvents = [];
function timelineField(ev, names) {
  for (var i = 0; i < names.length; i++) {
    if (ev && ev[names[i]] !== undefined && ev[names[i]] !== null && ev[names[i]] !== '') {
      return ev[names[i]];
    }
  }
  return '';
}
function timelineTime(ev) {
  var t = timelineField(ev, ['time_unix', 'ts', 'timestamp', 'time', 'at']);
  var n = Number(t);
  if (!isNaN(n) && n > 0) {
    return new Date(n > 1e12 ? n : n * 1000).toLocaleString();
  }
  return String(t || '');
}
function timelineSortKey(ev) {
  var n = Number(timelineField(ev, ['time_unix', 'ts', 'timestamp', 'time', 'at']));
  return isNaN(n) ? 0 : n;
}
function renderTimeline(force) {
  var list = document.getElementById('timeline-list');
  var filter = document.getElementById('timeline-filter');
  var thumbsOn = document.getElementById('timeline-thumbs');
  if (!list) { return; }
  // Polling re-render must not destroy a focused Undo button;
  // explicit control changes pass force and render at once.
  if (!force && list.contains(document.activeElement)) { return; }
  var kind = filter ? filter.value : '';
  var showThumbs = !thumbsOn || thumbsOn.checked;
  list.textContent = '';
  var shown = 0;
  timelineEvents.forEach(function (ev) {
    var evKind = String(timelineField(ev, ['kind', 'tool', 'name']) || 'event');
    if (kind && evKind !== kind) { return; }
    shown++;
    var row = document.createElement('div');
    row.className = 'timeline-row';
    if (showThumbs) {
      ['thumb_before', 'thumb_after', 'thumb'].forEach(function (field) {
        var thumb = String(ev[field] || '');
        if (!thumb) { return; }
        var img = document.createElement('img');
        img.className = 'timeline-thumb';
        img.alt = field === 'thumb_after' ? 'after' : 'before';
        img.title = img.alt;
        img.loading = 'lazy';
        img.src = '/dashboard/thumb/' + encodeURIComponent(thumb.split(/[\\/]/).pop());
        row.appendChild(img);
      });
    }
    var main = document.createElement('div');
    main.className = 'timeline-main';
    var head = document.createElement('div');
    head.className = 'timeline-head';
    var tool = document.createElement('strong');
    tool.textContent = String(timelineField(ev, ['tool', 'kind', 'name']) || 'event');
    var when = document.createElement('span');
    when.className = 'muted';
    when.textContent = timelineTime(ev);
    head.appendChild(tool);
    head.appendChild(when);
    var result = String(timelineField(ev, ['result', 'status', 'outcome']) || '');
    if (result) {
      var pill = document.createElement('span');
      pill.className = 'term-pill ' + (result === 'ok' ? 'ok' : (result === 'error' || result === 'fail' ? 'fail' : ''));
      pill.textContent = result;
      head.appendChild(pill);
    }
    main.appendChild(head);
    var summary = String(timelineField(ev, ['summary', 'detail', 'message', 'params']) || '');
    if (summary) {
      var sum = document.createElement('div');
      sum.className = 'muted timeline-summary';
      sum.textContent = summary;
      main.appendChild(sum);
    }
    row.appendChild(main);
    var checkpoint = String(timelineField(ev, ['checkpoint_id', 'checkpoint']) || '');
    if (checkpoint) {
      var undo = document.createElement('button');
      undo.type = 'button';
      undo.className = 'small';
      undo.innerHTML = UNDO_SVG + ' Undo';
      undo.setAttribute('aria-label', 'Undo to checkpoint ' + checkpoint +
        (summary ? ': ' + summary : ''));
      undo.onclick = function () { undoTimeline(checkpoint, undo); };
      row.appendChild(undo);
    }
    list.appendChild(row);
  });
  if (!shown) {
    var empty = document.createElement('div');
    empty.className = 'muted';
    empty.textContent = timelineEvents.length
      ? 'No events of this kind.'
      : 'No actions yet. When your agent acts, it lands here newest first.';
    list.appendChild(empty);
  }
}
function fetchTimeline() {
  var status = document.getElementById('timeline-status');
  fetch('/dashboard/timeline.json?limit=100', { cache: 'no-store', credentials: 'same-origin' })
    .then(function (r) {
      if (!r.ok) { throw new Error('timeline ' + r.status); }
      return r.json();
    })
    .then(function (data) {
      var events = Array.isArray(data) ? data
        : (data.events || data.entries || data.timeline || []);
      timelineEvents = events.slice().sort(function (a, b) {
        return timelineSortKey(b) - timelineSortKey(a);
      });
      var filter = document.getElementById('timeline-filter');
      if (filter && document.activeElement !== filter) {
        var current = filter.value;
        var kinds = [];
        timelineEvents.forEach(function (ev) {
          var k = String(timelineField(ev, ['kind', 'tool', 'name']) || 'event');
          if (kinds.indexOf(k) < 0) { kinds.push(k); }
        });
        kinds.sort();
        filter.textContent = '';
        var all = document.createElement('option');
        all.value = '';
        all.textContent = 'all';
        filter.appendChild(all);
        kinds.forEach(function (k) {
          var opt = document.createElement('option');
          opt.value = k;
          opt.textContent = k;
          filter.appendChild(opt);
        });
        filter.value = kinds.indexOf(current) >= 0 ? current : '';
      }
      var thumbs = document.getElementById('timeline-thumbs');
      var thumbsState = data && (typeof data.timeline_thumbnails === 'boolean'
        ? data.timeline_thumbnails
        : (typeof data.thumbnails_enabled === 'boolean' ? data.thumbnails_enabled : null));
      if (thumbs && thumbsState !== null && document.activeElement !== thumbs) {
        thumbs.checked = thumbsState;
      }
      if (status) { status.textContent = timelineEvents.length + ' events'; }
      renderTimeline();
    })
    .catch(function () {
      if (status) { status.textContent = 'timeline unavailable'; }
      var list = document.getElementById('timeline-list');
      if (list && !timelineEvents.length) {
        list.innerHTML = '<div class="muted">Timeline endpoint is not answering yet. Recent actions below still work.</div>';
      }
    });
}
function undoTimeline(checkpointId, btn) {
  if (!window.confirm('Undo back to this checkpoint? Files changed since then are restored.')) { return; }
  btn.disabled = true;
  postDashboard('/dashboard/timeline-undo', { checkpoint_id: checkpointId, id: checkpointId })
    .then(function (r) {
      var status = document.getElementById('timeline-status');
      if (status) { status.textContent = r.ok ? 'undo done' : 'undo failed (' + r.status + ')'; }
      if (btn.blur) { btn.blur(); }
      fetchTimeline();
    })
    .catch(function () { btn.disabled = false; });
}
function setTimelineThumbs(box) {
  renderTimeline(true);
  postDashboard('/dashboard/timeline-thumbs', { enabled: box.checked ? '1' : '0' })
    .catch(function () {});
}
fetchTimeline();
setInterval(function () { if (!document.hidden) { fetchTimeline(); } }, 10000);
// Double-Esc kill switch: two Escape presses within 800 ms in
// this dashboard drop to Observe, same as the Kill switch
// button. Safe direction only, no PIN. Ignored while typing in
// a field so Esc in a form never fires it by accident.
var lastEscapeAt = 0;
document.addEventListener('keydown', function (event) {
  if (event.key !== 'Escape') { return; }
  var target = event.target;
  var tag = target && target.tagName ? target.tagName.toLowerCase() : '';
  if (tag === 'input' || tag === 'textarea' || tag === 'select' ||
      (target && target.isContentEditable)) { return; }
  var now = Date.now();
  if (now - lastEscapeAt <= 800) {
    lastEscapeAt = 0;
    postDashboard('/dashboard/kill', {}).then(function () {
      refreshDashboard();
    }).catch(function () {});
  } else {
    lastEscapeAt = now;
  }
});
"#;

pub(crate) const DASHBOARD_CSS: &str = r#"
/* SL UI Matte adaptation, embedded vanilla, no external assets.
   Source components read via the sl-ui catalog: matte-views-navigation
   (variant views-navigation, segmented track), matte-glide-toggle
   (variant glide-toggle, switch), matte-status-display (variant
   status-display, dark card and badges), matte-copy (variant copy,
   soft press and confirmation). Matte tokens kept: panel #222222,
   radius 17px, inset top highlight, soft shadow, ease
   cubic-bezier(.22,1,.36,1). The bundled Instrument Sans font is
   deliberately not embedded: system-ui keeps the page self-contained
   with zero external requests. Icons stay Lucide inline SVG. */
:root{color-scheme:light dark;
--bg:#f5f4f2;--panel:#222222;--panel-2:#2b2b2b;--ink:#f6f6f6;
--muted:#bdbdbd;--line:rgba(255,255,255,.09);--code:#171717;
--control-line:rgba(255,255,255,.38);
--accent:#2dd4bf;--accent-ink:#04211d;--danger:#f87171;
--amber-bg:rgba(217,119,6,.14);--amber-line:#d97706;
--turbo:#fbbf24;--turbo-bg:rgba(251,191,36,.12);
--head-ink:#222222;--head-muted:#6b6b6b;
--radius:17px;--ease:cubic-bezier(.22,1,.36,1)}
@media (prefers-color-scheme:dark){:root{
--bg:#101010;--panel:#232323;--panel-2:#2e2e2e;--code:#161616;
--head-ink:#f6f6f6;--head-muted:#a3a3a3}}
*{box-sizing:border-box}
body{font-family:system-ui,"Segoe UI",sans-serif;background:var(--bg);
color:var(--ink);margin:0;padding:24px 16px 48px;font-size:15px;
line-height:1.5;-webkit-font-smoothing:antialiased}
::selection{background:var(--accent);color:var(--accent-ink)}
.top{max-width:1080px;margin:0 auto 18px;display:flex;align-items:center;
justify-content:space-between;gap:16px;color:var(--head-ink)}
.brand{display:flex;align-items:center;gap:14px;min-width:0}
.brand-mark{display:grid;place-items:center;width:44px;height:44px;flex:none;
border-radius:14px;background:#222222;color:var(--accent);
border:1px solid rgba(255,255,255,.08);
box-shadow:inset 0 1px rgba(255,255,255,.07),0 3px 7px rgba(0,0,0,.12)}
.brand-mark .ic{width:20px;height:20px}
.ic{width:16px;height:16px;flex:none;vertical-align:-3px}
h1{font-size:21px;margin:0;letter-spacing:-.02em;font-weight:650}
.sub{margin:2px 0 0;color:var(--head-muted);font-size:13px;
font-variant-numeric:tabular-nums}
main{min-width:0;max-width:1080px;margin:0 auto;display:flex;flex-direction:column;gap:14px}
#pending-approvals{display:flex;flex-direction:column;gap:14px}
#pending-approvals:empty{display:none}
.grid{min-width:0;display:grid;grid-template-columns:1.08fr .92fr;gap:14px;align-items:start}
.stack{display:flex;flex-direction:column;gap:14px;min-width:0}
@media (max-width:720px){.grid{display:flex;flex-direction:column;align-items:stretch}
.stack{display:contents}
#mode-panel{order:1}#conn-panel{order:2}#allow-panel{order:3}#pair-panel{order:4}}
.panel{min-width:0;background:var(--panel);border:1px solid var(--line);
border-radius:var(--radius);padding:20px 22px;
box-shadow:inset 0 1px rgba(255,255,255,.05),0 3px 7px rgba(0,0,0,.10)}
.panel h2{font-size:14px;font-weight:600;letter-spacing:-.01em;
margin:0 0 12px;display:flex;align-items:center;gap:9px}
.panel h2 .ic{width:16px;height:16px;color:var(--accent)}
.sub-h{margin-top:22px;padding-top:18px;border-top:1px solid var(--line)}
.panel p{margin:8px 0}
.muted{color:var(--muted);font-size:13px}
.approval,.alert{background:linear-gradient(155deg,rgba(217,119,6,.18),
rgba(217,119,6,.06)),var(--panel);border-color:var(--amber-line)}
.mode-pill{font-weight:600;font-size:13px;padding:7px 14px;border-radius:999px;
border:1px solid var(--line);background:#222222;color:#f6f6f6;white-space:nowrap;
box-shadow:inset 0 1px rgba(255,255,255,.06),0 2px 5px rgba(0,0,0,.10)}
.mode-pill.m-observe{color:var(--muted)}
.mode-pill.m-approve{color:var(--accent);border-color:rgba(45,212,191,.45)}
.mode-pill.m-auto{color:#93c5fd;border-color:rgba(147,197,253,.45)}
.mode-pill.m-turbo{color:#fcd34d;background:#3a2a05;
border-color:#f59e0b}
.segmented{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:4px;
margin-bottom:12px;background:var(--code);border:1px solid var(--control-line);
border-radius:14px;padding:4px;box-shadow:inset 0 1px 3px rgba(0,0,0,.45)}
.segmented form{display:contents}
.segmented button{border:0;background:transparent;color:var(--muted);
border-radius:10px;min-height:44px;font-weight:550}
.segmented button:hover{color:#ffffff;background:rgba(255,255,255,.05);
transform:none}
.segmented button.active{background:#f0f0f0;color:#222222;font-weight:650;
box-shadow:inset 0 1px rgba(255,255,255,.6),0 2px 5px rgba(0,0,0,.25)}
.segmented button.active.m-turbo{background:var(--turbo);color:#2b2108}
.row{display:flex;flex-wrap:wrap;gap:8px;margin:10px 0;align-items:center}
.row>*{min-width:0}
form{display:inline}
button{font:inherit;font-size:14px;min-height:42px;padding:9px 15px;cursor:pointer;
border-radius:13px;border:1px solid var(--control-line);background:var(--panel-2);
color:var(--ink);display:inline-flex;align-items:center;gap:7px;
justify-content:center;touch-action:manipulation;
box-shadow:inset 0 1px rgba(255,255,255,.05);
transition:transform 300ms var(--ease),background-color 200ms ease,
border-color 200ms ease,color 200ms ease}
button .ic{width:16px;height:16px}
@media (hover:hover){button:hover{background:#383838;border-color:rgba(255,255,255,.18);
transform:translateY(-1px)}}
button:active{transform:translateY(1px) scale(.98);transition-duration:120ms}
button:focus-visible,input:focus-visible,select:focus-visible,
textarea:focus-visible,summary:focus-visible,[tabindex]:focus-visible{
outline:2px solid #ffffff;outline-offset:1px;
box-shadow:0 0 0 5px #0f766e}
button.primary{background:var(--accent);border-color:transparent;
color:var(--accent-ink);font-weight:650}
@media (hover:hover){button.primary:hover{background:#5eead4}}
button.danger{color:var(--danger);background:transparent}
@media (hover:hover){button.danger:hover{background:rgba(248,113,113,.10);
border-color:rgba(248,113,113,.5)}}
button.small{min-height:32px;padding:4px 11px;font-size:13px;border-radius:10px}
button.copied{border-color:var(--accent);color:var(--accent)}
.turbo-note{color:var(--turbo);font-weight:600;display:flex;gap:8px;align-items:center}
.turbo-note .ic{width:16px;height:16px;flex:none}
.safety-banner{background:var(--amber-bg);border:1px solid var(--amber-line);
border-radius:13px;padding:11px 13px;font-weight:600;
display:flex;gap:8px;align-items:center}
.safety-banner .ic{width:16px;height:16px;flex:none}
.safety-banner.guide{background:rgba(56,189,248,.12);border-color:#38bdf8}
.persist-row.guide-row{border-color:rgba(56,189,248,.55);
background:rgba(56,189,248,.07)}
.persist-row{display:block;margin-top:10px;border:1px solid rgba(217,119,6,.55);
background:rgba(217,119,6,.07);border-radius:14px;padding:13px 14px}
.persist-row .muted{margin:6px 0 0 62px}
.fine{margin-top:6px}
.persist-row .fine{margin-left:62px}
.fine summary{cursor:pointer;font-size:12.5px;color:var(--muted);min-height:22px}
.fine p{font-size:12.5px;color:var(--muted);margin:4px 0 2px}
.persist-label{display:flex;gap:14px;align-items:center;min-width:0;font-weight:600;
font-size:14px;cursor:pointer}
input[type=checkbox]{appearance:none;-webkit-appearance:none;flex:none;
width:48px;height:28px;margin:0;border-radius:10px;cursor:pointer;position:relative;
background:var(--code);border:1px solid var(--control-line);
box-shadow:inset 0 1px 3px rgba(0,0,0,.55);
transition:background-color 300ms ease,border-color 300ms ease}
input[type=checkbox]::after{content:"";position:absolute;top:3px;left:3px;
width:20px;height:20px;border-radius:7px;background:#f0f0f0;
box-shadow:0 1px 3px rgba(0,0,0,.4);
transition:transform 320ms var(--ease)}
input[type=checkbox]:checked{background:#0f766e;border-color:rgba(45,212,191,.6)}
input[type=checkbox]:checked::after{transform:translateX(20px)}
.ok-line{color:var(--accent);font-weight:600;display:flex;gap:8px;align-items:center}
.ok-line .ic{width:16px;height:16px}
code{font-family:ui-monospace,"Cascadia Code",Consolas,monospace;font-size:13px}
code.block{display:block;background:var(--code);border:1px solid var(--line);
border-radius:13px;padding:11px 13px;word-break:break-all;margin:8px 0}
.code-row{display:flex;gap:8px;align-items:stretch;margin:8px 0}
.code-row code{flex:1;display:flex;align-items:center;background:var(--code);
border:1px solid var(--line);border-radius:13px;padding:10px 13px;
word-break:break-all;box-shadow:inset 0 1px 3px rgba(0,0,0,.35)}
.steps{list-style:none;margin:8px 0;padding:0}
.steps li{position:relative;margin:10px 0;padding-left:28px}
.steps li>.ic{position:absolute;left:0;top:3px;width:16px;height:16px;color:var(--accent)}
.experimental{margin-top:16px;border-top:1px solid var(--line);padding-top:12px}
.experimental summary{cursor:pointer;font-size:13.5px;color:var(--muted);min-height:28px}
.folders{list-style:none;margin:0 0 10px;padding:0}
.folders li{display:flex;align-items:center;justify-content:space-between;gap:10px;
padding:8px 0;border-bottom:1px solid var(--line)}
.folders li:last-child{border-bottom:0}
.add-row{display:flex;gap:8px;margin:8px 0}
input:not([type=checkbox]):not([type=hidden]),select,textarea{
font:inherit;font-size:14px;color:var(--ink);background:var(--code);
border:1px solid var(--control-line);border-radius:12px;
box-shadow:inset 0 1px 3px rgba(0,0,0,.35);
transition:border-color 200ms ease}
input:not([type=checkbox]):not([type=hidden]){min-height:42px;padding:9px 13px;max-width:100%}
.add-row input{flex:1;min-width:0}
.row>input{flex:1;min-width:180px}
input::placeholder,textarea::placeholder{color:#8a8a8a}
textarea{max-width:100%;padding:11px 13px;resize:vertical;
font-family:ui-monospace,"Cascadia Code",Consolas,monospace;font-size:13px}
select{min-height:42px;padding:8px 10px}
label:has(>input[name=scope]){display:inline-flex;align-items:center;gap:8px;
padding:6px 12px 6px 6px;border:1px solid var(--control-line);border-radius:999px;
background:var(--panel-2);font-size:13px;cursor:pointer;margin:0 4px 6px 0}
label:has(>input[name=scope]) input[type=checkbox]{width:36px;height:22px;border-radius:8px}
label:has(>input[name=scope]) input[type=checkbox]::after{width:14px;height:14px;top:3px;left:3px;border-radius:5px}
label:has(>input[name=scope]) input[type=checkbox]:checked::after{transform:translateX(14px)}
.setup-prompt{display:none}
pre.block{display:block;background:var(--code);border:1px solid var(--line);
border-radius:13px;padding:11px 13px;margin:8px 0;
white-space:pre-wrap;word-break:break-word;
font-family:ui-monospace,"Cascadia Code",Consolas,monospace;font-size:13px}
.approval-text{max-height:240px;overflow:auto}
.approval-countdown{font-weight:600;color:var(--turbo)}
.log{font-family:ui-monospace,"Cascadia Code",Consolas,monospace;font-size:12.5px;
white-space:pre-wrap;word-break:break-word;max-height:190px;overflow:auto;
scrollbar-width:thin}
.log div{padding:3px 0;border-bottom:1px solid var(--line)}
.log div:last-child{border-bottom:0}
.term-panel{padding-bottom:16px}
.term-title-row{display:flex;align-items:center;gap:12px;margin-bottom:12px}
.term-title-row h2{margin:0}
.term-title-row form{margin-left:auto}
.term-live{display:inline-flex;align-items:center;gap:6px;font-size:12.5px;
color:var(--muted);font-weight:600}
.term-dot{width:8px;height:8px;border-radius:50%;background:#4a4a4a}
.term-live.on{color:var(--accent)}
.term-live.on .term-dot{background:var(--accent);animation:term-pulse 1.2s ease-in-out infinite}
@keyframes term-pulse{50%{opacity:.35}}
.term{background:#141414;border:1px solid var(--line);border-radius:14px;
padding:12px 16px;max-height:360px;overflow:auto;scrollbar-width:thin;
scrollbar-color:#3f3f3f transparent;
font-family:ui-monospace,"Cascadia Code",Consolas,monospace;font-size:13px;
line-height:1.55;color:#e5e5e5;box-shadow:inset 0 1px 4px rgba(0,0,0,.5)}
.term::-webkit-scrollbar{width:10px}
.term::-webkit-scrollbar-thumb{background:#333333;border-radius:5px}
.term-empty{color:#9a9a9a}
.term-prompt-sign{color:#2dd4bf;font-weight:650}
.term-session{padding:10px 0;border-bottom:1px solid rgba(255,255,255,.06)}
.term-session:first-child{padding-top:2px}
.term-session:last-child{border-bottom:0;padding-bottom:2px}
.term-head{display:flex;align-items:flex-start;gap:10px}
.term-prompt{flex:1;min-width:0;word-break:break-word}
.term-ps{color:#2dd4bf;font-weight:700}
.term-cwd{color:#7dd3fc}
.term-gt{color:#9ca3af}
.term-cmd{color:#f6f6f6;font-weight:600}
.term-meta{display:inline-flex;align-items:center;gap:8px;flex:none}
.term-pill{font-size:11.5px;font-weight:600;padding:2px 9px;border-radius:999px;
border:1px solid rgba(255,255,255,.14);color:#bdbdbd;white-space:nowrap}
.term-pill.running{color:#2dd4bf;border-color:rgba(45,212,191,.4)}
.term-pill.ok{color:#4ade80;border-color:rgba(74,222,128,.4)}
.term-pill.fail{color:#f87171;border-color:rgba(248,113,113,.4)}
.term-pill.timeout{color:#fbbf24;border-color:rgba(251,191,36,.4)}
.term-dur{color:#8a8a8a;font-size:12px;white-space:nowrap}
.term-copy{min-height:26px;width:26px;padding:0;border-radius:8px;
background:transparent;border-color:var(--control-line);color:#bdbdbd;box-shadow:none}
.term-copy:hover{color:#f6f6f6;border-color:var(--line);background:var(--panel-2)}
.term-copy .ic{width:16px;height:16px}
.term-out{white-space:pre-wrap;word-break:break-word;margin-top:4px}
.term-out:empty{display:none}
.term-err{color:#fca5a5}
.term-note{color:#fbbf24;font-size:12px;margin-top:4px}
.term-cursor{display:inline-block;width:8px;height:15px;vertical-align:-2px;
background:#2dd4bf;animation:term-pulse 1s steps(2) infinite}
@media (max-width:720px){body{padding:16px 10px 36px;overflow-x:hidden}
.row button{max-width:100%}
.panel{padding:16px}.segmented button{padding:8px 4px;font-size:13px}
.segmented button .ic{display:none}
.term{max-height:300px;font-size:12.5px;padding:12px}
.code-row{flex-direction:column}.code-row button{align-self:flex-start}}
[hidden]{display:none!important}
.sr-only{position:absolute;width:1px;height:1px;padding:0;margin:-1px;
overflow:hidden;clip:rect(0,0,0,0);white-space:nowrap;border:0}
.setup-summary{display:flex;flex-wrap:wrap;gap:8px;align-items:center;
margin:10px 0 2px;font-weight:600}
.setup-summary .ic{color:var(--accent)}
.setup-summary button{margin-left:auto}
.panel-head{display:flex;align-items:center;justify-content:space-between;gap:12px}
.panel-head h2{margin:0}
.wizard{border-color:rgba(45,212,191,.4)}
.wizard-steps li{display:flex;gap:12px;align-items:flex-start;padding-left:0;margin:9px 0}
.wizard-steps .step-ic{display:grid;place-items:center;width:26px;height:26px;
flex:none;border-radius:9px;background:var(--panel-2);
border:1px solid var(--line);line-height:0}
.wizard-steps .step-ic .ic{width:14px;height:14px}
.wizard-steps li.done .step-ic{color:var(--accent);border-color:rgba(45,212,191,.4)}
.wizard-steps li.todo .step-ic{color:#8a8a8a}
.wizard-steps li.todo .step-text strong{color:var(--muted);font-weight:550}
.key-block{border:1px solid rgba(217,119,6,.55);background:var(--amber-bg);
border-radius:14px;padding:13px 14px;margin:10px 0}
.key-block p{margin:4px 0 8px}
.wizard-foot{border-top:1px solid var(--line);margin-top:14px;padding-top:12px}
.timeline-controls{align-items:center}
.timeline-thumbs-label{font-weight:600;font-size:14px}
.timeline-thumbs-label .ic{width:16px;height:16px}
.timeline-list{display:flex;flex-direction:column;max-height:480px;
overflow-y:auto;overscroll-behavior:contain;scrollbar-gutter:stable;
padding-right:8px;margin-right:-8px;scrollbar-width:thin;
scrollbar-color:var(--control-line) transparent}
.timeline-list::-webkit-scrollbar{width:10px}
.timeline-list::-webkit-scrollbar-track{background:transparent}
.timeline-list::-webkit-scrollbar-thumb{background:var(--control-line);
border-radius:8px;border:2px solid var(--panel)}
.timeline-list::-webkit-scrollbar-thumb:hover{background:var(--muted)}
.timeline-list:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
.timeline-row{display:flex;gap:12px;align-items:flex-start;padding:9px 0;
border-bottom:1px solid var(--line)}
.timeline-row:last-child{border-bottom:0}
.timeline-thumb{width:96px;height:54px;object-fit:cover;flex:none;
border:1px solid var(--line);border-radius:10px;background:var(--code)}
.timeline-main{flex:1;min-width:0}
.timeline-head{display:flex;flex-wrap:wrap;gap:8px;align-items:center}
.timeline-summary{word-break:break-word}
.timeline-head .term-pill{color:var(--muted);border-color:var(--line)}
.timeline-head .term-pill.ok{color:var(--accent);border-color:rgba(45,212,191,.4)}
.timeline-head .term-pill.fail{color:var(--danger);border-color:rgba(248,113,113,.4)}
@media (prefers-reduced-motion:reduce){*{transition:none!important;animation:none!important}
button:active{transform:none}}
"#;

pub(crate) fn escape_html(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// Blind relay sealed key panel. Only the public key and its
/// fingerprint render; the private key never leaves config.
fn sealed_relay_html(state: &State, csrf: &str) -> String {
    let private = relay_client::decode_sealed_private(&state.config.relay_sealed_private);
    match private {
        None => format!(
            "<p class=\"muted\">Blind relay (sealed envelopes): the relay then sees \
             ciphertext only, but only for clients using the muse-relay proxy. \
             Generate a key here and pin the public key in the proxy.</p>\
             <form method=\"post\" action=\"/dashboard/relay-sealed-generate\">\
             <input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\
             <button type=\"submit\">Generate sealed key</button></form>"
        ),
        Some(private) => {
            let public = sealed::public_from_private(&private);
            format!(
                "<p class=\"muted\">Blind relay public key, pin it in the muse-relay proxy. \
                 Fingerprint <code>{}</code>. Rotating is a hard cutover: update the proxy.</p>\
                 <div class=\"code-row\"><code id=\"sealed-pubkey\">{}</code>\
                 <button type=\"button\" onclick=\"copyText('sealed-pubkey',this)\">{} Copy public key</button></div>\
                 <form method=\"post\" action=\"/dashboard/relay-sealed-only\">\
                 <input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\
                 <label><input type=\"checkbox\" name=\"enabled\" value=\"1\"{}> \
                 Sealed only: refuse plaintext relay jobs</label>\
                 <button type=\"submit\">Save</button></form>\
                 <form method=\"post\" action=\"/dashboard/relay-sealed-generate\">\
                 <input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\
                 <button type=\"submit\">Rotate sealed key</button></form>",
                sealed::fingerprint(&public),
                escape_html(&sealed::format_public_key(&public)),
                icon("copy"),
                if state.config.relay_sealed_only { " checked" } else { "" },
            )
        }
    }
}

#[cfg(test)]
mod dashboard_tests {
    use super::{
        approval_countdown_label, derive_setup_steps, human_ago, human_until,
        log_line_is_tool_call, setup_prompt,
    };

    #[test]
    fn setup_prompt_carries_hostname_never_key() {
        let prompt = setup_prompt(Some("pc.tail1234.ts.net"), 8765);
        assert!(prompt.contains("pc.tail1234.ts.net"));
        assert!(prompt.contains("api_hosts is exactly pc.tail1234.ts.net"));
        assert!(prompt.contains("never in chat"));
        assert!(!prompt.contains("Bearer"));
        let no_dns = setup_prompt(None, 8765);
        assert!(no_dns.contains("tailscale serve --bg http://127.0.0.1:8765"));
        assert!(no_dns.contains("re-checks every minute"));
    }

    #[test]
    fn setup_steps_reach_done() {
        let fresh = derive_setup_steps(None, None, true, "approve", false);
        assert_eq!(fresh.done_count(), 1, "only the agent is done at first run");
        let mid = derive_setup_steps(
            Some("pc.tail1234.ts.net"),
            Some(false),
            true,
            "approve",
            false,
        );
        assert!(mid.tailscale && !mid.serve && !mid.key_saved);
        let done = derive_setup_steps(
            Some("pc.tail1234.ts.net"),
            Some(true),
            false,
            "observe",
            true,
        );
        assert_eq!(done.done_count(), 6, "wizard can reach the done state");
        // Serve without a hostname is never done, whatever the probe said.
        assert!(!derive_setup_steps(None, Some(true), false, "observe", true).serve);
    }

    #[test]
    fn first_call_ignores_dashboard_clicks() {
        assert!(log_line_is_tool_call("100 health ok"));
        assert!(log_line_is_tool_call("100 screenshot format=png ok"));
        assert!(!log_line_is_tool_call("100 dashboard mode=observe ok"));
        assert!(!log_line_is_tool_call("100 auth /v1/health denied 401"));
        assert!(!log_line_is_tool_call("garbage"));
    }

    #[test]
    fn countdown_label() {
        assert_eq!(
            approval_countdown_label(90),
            "auto-rejects in 90 s if not answered"
        );
        assert_eq!(
            approval_countdown_label(0),
            "auto-rejects now if not answered"
        );
    }

    #[test]
    fn human_times_never_raw_unix() {
        let now = 1_800_000_000;
        assert_eq!(human_ago(now - 30, now), "just now");
        assert_eq!(human_ago(now - 300, now), "5 min ago");
        assert_eq!(human_ago(now - 7200, now), "2 h ago");
        assert_eq!(human_ago(now - 172_800, now), "2 d ago");
        assert_eq!(human_until(now + 30, now), "in under a minute");
        assert_eq!(human_until(now + 900, now), "in 15 min");
        assert_eq!(human_until(now + 3600, now), "in 1 h");
        assert_eq!(human_until(now - 300, now), "5 min ago");
    }
}
