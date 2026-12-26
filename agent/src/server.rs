use crate::*;

pub(crate) fn check_dashboard_write(
    state: &State,
    request: &HttpRequest,
    form: &str,
) -> Result<(), (u16, String)> {
    if let Some(origin) = header_value(request, "origin") {
        let allowed = [
            format!("http://127.0.0.1:{}", state.port),
            format!("http://localhost:{}", state.port),
        ];
        if !allowed.iter().any(|a| a == origin) {
            return Err((
                403,
                error_json("forbidden", "cross-origin dashboard write", false),
            ));
        }
    }
    let csrf = form_value(form, "csrf").unwrap_or_default();
    if !constant_time_eq(csrf.as_bytes(), state.csrf_token.as_bytes()) {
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

pub(crate) fn form_value(form: &str, name: &str) -> Option<String> {
    form.split('&').find_map(|pair| {
        let (k, v) = pair.split_once('=')?;
        if k == name {
            Some(v.to_string())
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

/// True when the request arrived through the tunnel (or any proxy):
/// non-local Host, or Cloudflare forwarding headers. Such requests may
/// only reach /v1/*, the dashboard stays localhost-only even though
/// cloudflared proxies to the same port.
pub(crate) fn via_tunnel(request: &HttpRequest, port: u16) -> bool {
    if header_value(request, "cf-connecting-ip").is_some()
        || header_value(request, "cf-ray").is_some()
        || header_value(request, "x-forwarded-for").is_some()
    {
        return true;
    }
    match header_value(request, "host") {
        Some(host) => {
            let host = host.to_lowercase();
            host != format!("127.0.0.1:{port}")
                && host != format!("localhost:{port}")
                && host != "127.0.0.1"
                && host != "localhost"
        }
        None => false,
    }
}

/// After a successful self_update the watchdog owns the restart:
/// this process exits so the new agent can bind the port.
pub(crate) fn schedule_exit_if_updated(tool: &str) {
    if tool == "self_update" {
        std::thread::spawn(|| {
            std::thread::sleep(Duration::from_millis(700));
            std::process::exit(0);
        });
    }
}

/// One tool failure, shared by REST and MCP so both report the
/// same status, code and message for the same refusal.
pub(crate) struct ToolFailure {
    status: u16,
    code: &'static str,
    message: String,
}

pub(crate) fn health_value(state: &mut State) -> serde_json::Value {
    #[cfg(windows)]
    let pc = win::computer_name();
    #[cfg(not(windows))]
    let pc = "unknown".to_string();
    let watchdog_status = watchdog::read_status(&state.agent_dir);
    let watchdog_now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    serde_json::json!({
        "ok": true,
        "version": VERSION,
        "pc_name": pc,
        "mode": state.effective_mode(),
        "turbo_persistent": state.config.turbo_persistent,
        "elevated": is_elevated(),
        "elevated_opt_in": state.config.elevated_opt_in,
        "autostart": autostart_enabled(),
        "watchdog": {
            "running": watchdog_status.running(watchdog_now),
            "pid": watchdog_status.pid,
            "restart_count": watchdog_status.restart_count,
            "last_restart": watchdog_status.last_restart,
        },
        "tunnel_enabled": state.config.tunnel_enabled,
        "tunnel_url": state.tunnel_url,
        "resources": resources::snapshot(state.started_at.elapsed().as_secs()),
        "checkpoints": files::checkpoint_count(&state.agent_dir),
    })
}

/// The single tool execution path for REST and MCP: Observe
/// refusal, Approve cards, Auto destructive checks, Turbo bypass,
/// allowlist and hard deny inside run_tool, logging with the same
/// redacted summaries. Neither transport can widen access.
pub(crate) fn execute_tool(
    state_mutex: &std::sync::Arc<Mutex<State>>,
    tool: &str,
    body: &serde_json::Value,
) -> Result<serde_json::Value, ToolFailure> {
    execute_tool_cancellable(state_mutex, tool, body, None)
}

pub(crate) fn execute_tool_cancellable(
    state_mutex: &std::sync::Arc<Mutex<State>>,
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
    if tool == "health" {
        let mut state = state_mutex.lock().unwrap();
        return Ok(health_value(&mut state));
    }
    let summary = params_summary(tool, body);
    let mode = {
        let mut state = state_mutex.lock().unwrap();
        let mode = state.effective_mode();
        if mode == "observe" && !is_read {
            state.log(tool, "-", "denied observe mode");
            return Err(fail(
                403,
                "observe_mode",
                "Observe mode is read only, switch mode in the dashboard".to_string(),
            ));
        }
        mode
    };
    let subject = approval_subject(tool, body);
    let pattern = approval_pattern(tool, body);
    let needs_approval = {
        let state = state_mutex.lock().unwrap();
        if is_read || mode == "turbo" {
            false
        } else {
            // Deny rules win over allow rules and session approvals.
            let denied = state
                .config
                .approval_rules
                .iter()
                .any(|r| r.decision == "deny" && rule_matches(r, tool, &subject));
            let allowed = state
                .config
                .approval_rules
                .iter()
                .any(|r| r.decision == "allow" && rule_matches(r, tool, &subject))
                || state
                    .session_approvals
                    .iter()
                    .any(|(t, p)| t == tool && files::glob_match(p, &subject));
            if denied {
                true
            } else if allowed {
                false
            } else {
                match mode.as_str() {
                    "approve" => true,
                    "auto" => is_destructive(tool, body),
                    _ => false,
                }
            }
        }
    };
    if needs_approval {
        if tool == "batch" {
            if let Err(message) = gui::validate_batch(body) {
                let (status, code, text) = tool_error(&message);
                state_mutex
                    .lock()
                    .unwrap()
                    .log(tool, &summary, "invalid batch");
                return Err(fail(status, code, text));
            }
        }
        // edit_file shows a diff preview on the card only, validated
        // now so the user never approves a broken edit; it never
        // enters the log.
        let preview = if tool == "edit_file" {
            let (allowlist, agent_dir) = {
                let state = state_mutex.lock().unwrap();
                (state.config.allowlist.clone(), state.agent_dir.clone())
            };
            let raw_path = body.get("path").and_then(|v| v.as_str()).unwrap_or("");
            let old = body.get("old").and_then(|v| v.as_str()).unwrap_or("");
            let new = body.get("new").and_then(|v| v.as_str()).unwrap_or("");
            match files::check_path(&allowlist, &agent_dir, raw_path, false, mode == "turbo")
                .and_then(|path| files::edit_preview(&path, old, new))
            {
                Ok(preview) => Some(preview),
                Err(message) => {
                    let (status, code, text) = tool_error(&message);
                    state_mutex
                        .lock()
                        .unwrap()
                        .log(tool, &summary, "invalid edit");
                    return Err(fail(status, code, text));
                }
            }
        } else {
            None
        };
        let id = {
            let mut state = state_mutex.lock().unwrap();
            let id = state.next_approval_id;
            state.next_approval_id += 1;
            state.pending.push(PendingApproval {
                id,
                tool: tool.to_string(),
                summary: summary.clone(),
                preview,
                pattern: pattern.clone(),
                decision: None,
            });
            state.log(tool, &summary, "waiting approval");
            id
        };
        let timeout_secs: u64 = std::env::var("MUSE_PC_USE_APPROVAL_TIMEOUT_SECS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(120);
        let deadline = Instant::now() + Duration::from_secs(timeout_secs);
        let decision = loop {
            std::thread::sleep(Duration::from_millis(200));
            if cancel.as_ref().is_some_and(|f| f.load(std::sync::atomic::Ordering::SeqCst)) {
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
        let mut state = state_mutex.lock().unwrap();
        match decision {
            Some(true) => state.log(tool, &summary, "approved"),
            Some(false) => {
                state.log(tool, &summary, "rejected");
                return Err(fail(
                    403,
                    "rejected",
                    "the user rejected this call".to_string(),
                ));
            }
            None => {
                state.log(tool, &summary, "approval timeout");
                return Err(fail(
                    403,
                    "approval_timeout",
                    "no approval within the timeout".to_string(),
                ));
            }
        }
        drop(state);
        // The mode can change while the card waits; a kill switch to
        // Observe must not let an approved mutating call through.
        let mode_now = state_mutex.lock().unwrap().effective_mode();
        if mode_now == "observe" && !is_read {
            state_mutex
                .lock()
                .unwrap()
                .log(tool, &summary, "denied observe mode after approval");
            return Err(fail(
                403,
                "observe_mode",
                "Observe mode is read only, switch mode in the dashboard".to_string(),
            ));
        }
    }
    let (allowlist, agent_dir, terminal, term_session, jobs, watchers, port, mode_now) = {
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
        )
    };
    if tool == "screenshot" {
        touch_watch(state_mutex);
        // Answer from the frame buffer when it is fresh.
        let fresh = {
            let state = state_mutex.lock().unwrap();
            state.frame_buffer.as_ref().and_then(|frame| {
                if frame.captured_at.elapsed() < Duration::from_millis(500) {
                    #[cfg(windows)]
                    let value =
                        screenshot_value(&frame.raw, frame.cursor, body)
                            .ok()
                            .map(|mut v| {
                                v["from_buffer"] = serde_json::json!(true);
                                v
                            });
                    #[cfg(not(windows))]
                    let value: Option<serde_json::Value> = None;
                    value
                } else {
                    None
                }
            })
        };
        if let Some(value) = fresh {
            state_mutex.lock().unwrap().log(tool, &summary, "ok buffer");
            return Ok(value);
        }
    }
    if is_gui_tool(tool) {
        touch_watch(state_mutex);
    }
    let result = run_tool(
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
    );
    match result {
        Ok(value) => {
            state_mutex.lock().unwrap().log(tool, &summary, "ok");
            Ok(value)
        }
        Err(message) => {
            state_mutex.lock().unwrap().log(tool, &summary, "error");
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
    {
        let mut state = state_mutex.lock().unwrap();
        if let Err((status, _)) = check_auth(&mut state, request) {
            state.log("auth", "/mcp", &format!("denied {status}"));
            return respond(
                status,
                mcp::rpc_error(serde_json::Value::Null, -32001, "bad or missing API key")
                    .to_string(),
            );
        }
    }
    if request.method != "POST" {
        let mut resp = json_response(405, mcp::rpc_error(serde_json::Value::Null, -32000, "method not allowed, POST only").to_string());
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
                request_cancel(request_id);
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
            return respond(
                200,
                mcp::rpc_result(id, mcp::initialize_result(requested, VERSION)).to_string(),
            );
        }
        "server/discover" => {
            return respond(
                200,
                mcp::rpc_result(id, mcp::discover_result(VERSION)).to_string(),
            );
        }
        "ping" => {
            return respond(
                200,
                mcp::rpc_result(id, serde_json::json!({})).to_string(),
            );
        }
        "tools/list" => {
            return respond(
                200,
                mcp::rpc_result(id, serde_json::json!({"tools": mcp::tool_definitions()}))
                    .to_string(),
            );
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
            match execute_tool(state_mutex, name, &arguments) {
                Ok(value) => {
                    return respond(
                        200,
                        mcp::rpc_result(id, mcp::tool_result_content(name, value)).to_string(),
                    );
                    schedule_exit_if_updated(name);
                }
                Err(failure) => {
                    return respond(
                        200,
                        mcp::rpc_result(
                            id,
                            mcp::tool_error_content(&format!(
                                "{}: {}",
                                failure.code, failure.message
                            )),
                        )
                        .to_string(),
                    );
                }
            }
        }
        _ => {
            return respond(
                404,
                mcp::rpc_error(id, -32601, &format!("method not found: {rpc_method}")).to_string(),
            );
        }
    }
}

pub(crate) fn handle(state_mutex: &std::sync::Arc<Mutex<State>>, request: &HttpRequest) -> HttpResponse {
    let method = request.method.as_str();
    let path = request.url.split('?').next().unwrap_or("").to_string();
    let body_text = if method == "POST" { request.body.clone() } else { String::new() };

    // Tunnel requests may only reach the API, never the dashboard.
    {
        let port = state_mutex.lock().unwrap().port;
        if via_tunnel(request, port) && !path.starts_with("/v1/") && path != "/mcp" {
            return json_response(
                404,
                error_json("not_found", "no such route", false),
            );
        }
    }

    if path == "/mcp" {
        return handle_mcp(state_mutex, request, &body_text);
    }

    // Dashboard, local browser only by bind address and the guard above.
    if method == "GET" && path == "/" {
        let mut state = state_mutex.lock().unwrap();
        return HttpResponse::html(dashboard_html(&mut state));
    }
    if method == "POST" && path.starts_with("/dashboard/") {
        let mut state = state_mutex.lock().unwrap();
        if let Err((status, body)) = check_dashboard_write(&state, request, &body_text) {
            return json_response(status, body);
        }
        match path.as_str() {
            "/dashboard/mode" => {
                if let Some(mode) = form_value(&body_text, "mode")
                    .filter(|m| ["observe", "approve", "auto", "turbo"].contains(&m.as_str()))
                {
                    state.config.turbo_until = if mode == "turbo" {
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
                    state.config.mode = mode.clone();
                    if mode == "observe" {
                        bump_batch_epoch();
                        state.session_approvals.clear();
                        state.term_session.stop_all();
                        state.jobs.cancel_all();
                        state.watchers.stop_all();
                    }
                    let path = state.config_path.clone();
                    let config = state.config.clone();
                    let _ = save_config(&path, &config);
                    state.log("dashboard", &format!("mode={mode}"), "ok");
                }
            }
            "/dashboard/kill" => {
                bump_batch_epoch();
                state.term_session.stop_all();
                state.jobs.cancel_all();
                state.watchers.stop_all();
                state.config.mode = "observe".to_string();
                state.config.turbo_until = None;
                state.session_approvals.clear();
                for pending in state.pending.iter_mut() {
                    if pending.decision.is_none() {
                        pending.decision = Some(false);
                    }
                }
                let path = state.config_path.clone();
                let config = state.config.clone();
                let _ = save_config(&path, &config);
                state.log("dashboard", "kill switch to observe", "ok");
            }
            "/dashboard/turbo-persistent" => {
                let enabled = form_value(&body_text, "enabled").as_deref() == Some("1");
                state.config.turbo_persistent = enabled;
                if enabled {
                    state.config.mode = "turbo".to_string();
                    state.config.turbo_until = None;
                }
                let path = state.config_path.clone();
                let config = state.config.clone();
                let _ = save_config(&path, &config);
                state.log(
                    "dashboard",
                    &format!("turbo-persistent={}", if enabled { "on" } else { "off" }),
                    "ok",
                );
            }
            "/dashboard/elevated" => {
                let enabled = form_value(&body_text, "enabled").as_deref() == Some("1");
                state.config.elevated_opt_in = enabled;
                let path = state.config_path.clone();
                let config = state.config.clone();
                let _ = save_config(&path, &config);
                state.log(
                    "dashboard",
                    &format!("elevated-opt-in={}", if enabled { "on" } else { "off" }),
                    "ok",
                );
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
                                state.log("dashboard", "elevated relaunch started, exiting", "ok");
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
            "/dashboard/approve" => {
                let id = form_value(&body_text, "id").and_then(|v| v.parse::<u64>().ok());
                let decision = form_value(&body_text, "decision").unwrap_or_default();
                if let Some(id) = id {
                    if let Some(pending) = state.pending.iter_mut().find(|p| p.id == id) {
                        let tool = pending.tool.clone();
                        match decision.as_str() {
                            "once" => pending.decision = Some(true),
                            "session" => {
                                pending.decision = Some(true);
                                let pattern = pending.pattern.clone();
                                state.session_approvals.push((tool.clone(), pattern));
                            }
                            _ => pending.decision = Some(false),
                        }
                        state.log("dashboard", &format!("approval {tool} {decision}"), "ok");
                    }
                }
            }
            "/dashboard/autostart" => {
                let enabled = form_value(&body_text, "enabled").as_deref() == Some("1");
                match set_autostart(enabled) {
                    Ok(()) => {
                        state.config.autostart_asked = true;
                        let path = state.config_path.clone();
                        let config = state.config.clone();
                        let _ = save_config(&path, &config);
                        state.log(
                            "dashboard",
                            &format!("autostart={}", if enabled { "on" } else { "off" }),
                            "ok",
                        );
                    }
                    Err(message) => {
                        state.log("dashboard", "autostart", &format!("error {message}"));
                    }
                }
            }
            "/dashboard/approval-rules" => {
                let text = form_value(&body_text, "rules")
                    .map(|v| url_decode(&v))
                    .unwrap_or_default();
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
                state.config.approval_rules = rules;
                let path = state.config_path.clone();
                let config = state.config.clone();
                let _ = save_config(&path, &config);
                state.log("dashboard", "approval-rules updated", "ok");
            }
            "/dashboard/allowlist-add" => {
                if let Some(folder) = form_value(&body_text, "folder") {
                    let folder = url_decode(&folder);
                    if !folder.trim().is_empty() && !state.config.allowlist.contains(&folder) {
                        state.config.allowlist.push(folder.clone());
                        let path = state.config_path.clone();
                        let config = state.config.clone();
                        let _ = save_config(&path, &config);
                        state.log("dashboard", &format!("allowlist-add {folder}"), "ok");
                    }
                }
            }
            "/dashboard/allowlist-remove" => {
                if let Some(folder) = form_value(&body_text, "folder") {
                    let folder = url_decode(&folder);
                    state.config.allowlist.retain(|f| f != &folder);
                    let path = state.config_path.clone();
                    let config = state.config.clone();
                    let _ = save_config(&path, &config);
                    state.log("dashboard", &format!("allowlist-remove {folder}"), "ok");
                }
            }
            "/dashboard/tunnel" => {
                let enabled = form_value(&body_text, "enabled").as_deref() == Some("1");
                state.config.tunnel_enabled = enabled;
                if !enabled {
                    state.tunnel_url = None;
                    state.tunnel_status = "off".to_string();
                    let child_slot = state.tunnel_child.clone();
                    let path = state.config_path.clone();
                    let config = state.config.clone();
                    let _ = save_config(&path, &config);
                    state.log("dashboard", "tunnel=off", "ok");
                    drop(state);
                    tunnel::stop(&child_slot);
                    return HttpResponse::redirect("/");
                }
                let path = state.config_path.clone();
                let config = state.config.clone();
                let _ = save_config(&path, &config);
                state.log("dashboard", "tunnel=on", "ok");
            }
            "/dashboard/relay" => {
                if let Some(url) = form_value(&body_text, "relay_url") {
                    state.config.relay_url = url.trim().trim_end_matches('/').to_string();
                }
                if let Some(id) = form_value(&body_text, "relay_id") {
                    state.config.relay_id = id.trim().to_string();
                }
                if let Some(token) = form_value(&body_text, "relay_token") {
                    if !token.is_empty() {
                        state.config.relay_token = token;
                    }
                }
                let path = state.config_path.clone();
                let config = state.config.clone();
                let _ = save_config(&path, &config);
                state.log("dashboard", "relay settings saved", "ok");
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
                state.update_status = "downloading and verifying update...".to_string();
                let agent_dir = state.agent_dir.clone();
                let port = state.port;
                let state_mutex = state_mutex.clone();
                std::thread::spawn(move || {
                    match update::perform_update(&agent_dir, port, VERSION, false) {
                        Ok(tag) => {
                            {
                                let mut state = state_mutex.lock().unwrap();
                                state.update_status = format!("installed {tag}, restarting...");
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
            "/dashboard/stop" => {
                // Intentional stop: flag first so the watchdog
                // exits instead of reviving the agent, then exit.
                watchdog::request_stop(&state.agent_dir);
                state.log("dashboard", "stop agent and watchdog", "ok");
                std::thread::spawn(|| {
                    std::thread::sleep(Duration::from_millis(700));
                    std::process::exit(0);
                });
            }
            "/dashboard/dismiss-key" => {
                state.pairing_key = None;
            }
            "/dashboard/rotate-key" => {
                match rotate_pairing_key(&mut state.config) {
                    Ok(key) => {
                        state.pairing_key = Some(key);
                        state.auth_failures = 0;
                        state.auth_locked_until = None;
                        let path = state.config_path.clone();
                        let config = state.config.clone();
                        let _ = save_config(&path, &config);
                        // Log the event only, never key material.
                        state.log("dashboard", "pairing key rotated", "ok");
                    }
                    Err(message) => {
                        state.log(
                            "dashboard",
                            "pairing key rotation",
                            &format!("error {message}"),
                        );
                    }
                }
            }
            _ => {}
        }
        return HttpResponse::redirect("/");
    }

    // API. Everything under /v1/ requires the bearer key.
    if path.starts_with("/v1/") {
        let mut state = state_mutex.lock().unwrap();
        if let Err((status, body)) = check_auth(&mut state, request) {
            state.log("auth", &path, &format!("denied {status}"));
            return json_response(status, body);
        }

        if method == "GET" && path == "/v1/health" {
            let body = health_value(&mut state);
            return json_response(200, body.to_string());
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
                drop(state);
                match execute_tool(state_mutex, &tool, &body) {
                    Ok(value) => {
                        schedule_exit_if_updated(&tool);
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

        return json_response(
            404,
            error_json("not_found", "no such route", false),
        );
    }

    return json_response(
        404,
        error_json("not_found", "no such route", false),
    );
}

/// Best-effort Tailscale detection for the dashboard connection
/// section. Runs `tailscale status --json` once at startup; failure
/// just means the dashboard shows setup instructions.
pub(crate) fn probe_tailscale(state_mutex: std::sync::Arc<Mutex<State>>) {
    let output = std::process::Command::new("tailscale")
        .args(["status", "--json"])
        .output();
    let (dns, label) = match output {
        Ok(out) if out.status.success() => {
            let parsed: Option<serde_json::Value> = serde_json::from_slice(&out.stdout).ok();
            let dns = parsed
                .as_ref()
                .and_then(|v| v.get("Self"))
                .and_then(|v| v.get("DNSName"))
                .and_then(|v| v.as_str())
                .map(|d| d.trim_end_matches('.').to_string())
                .filter(|d| !d.is_empty());
            let backend = parsed
                .as_ref()
                .and_then(|v| v.get("BackendState"))
                .and_then(|v| v.as_str())
                .unwrap_or("unknown")
                .to_string();
            (dns, backend)
        }
        _ => (None, "not detected".to_string()),
    };
    let port = state_mutex.lock().unwrap().port;
    let serve = std::process::Command::new("tailscale")
        .args(["serve", "status"])
        .output()
        .ok()
        .filter(|out| out.status.success())
        .map(|out| {
            let text = String::from_utf8_lossy(&out.stdout);
            text.contains(&format!("127.0.0.1:{port}"))
        });
    let mut state = state_mutex.lock().unwrap();
    state.tailscale_dns = dns;
    state.tailscale_state = label;
    state.tailscale_serve = serve;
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
    if config.turbo_persistent {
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
    let url = req.uri().path_and_query().map(|p| p.to_string()).unwrap_or_else(|| "/".into());
    let headers: Vec<(String, String)> = req.headers().iter()
        .map(|(k, v)| (k.to_string(), v.to_str().unwrap_or("").to_string())).collect();
    let bytes = axum::body::to_bytes(req.into_body(), MAX_BODY_BYTES as usize).await.unwrap_or_default();
    let request = HttpRequest { method, url, headers, body: String::from_utf8_lossy(&bytes).into_owned() };
    if let Some(resp) = mcp_streaming(&state, &request).await {
        return resp;
    }
    let state2 = state.clone();
    let resp = tokio::task::spawn_blocking(move || handle(&state2, &request)).await
        .unwrap_or_else(|_| json_response(500, error_json("internal", "handler panicked", true)));
    let mut builder = axum::http::Response::builder().status(resp.status);
    for (k, v) in &resp.headers { builder = builder.header(k, v); }
    builder.body(axum::body::Body::from(resp.body)).unwrap().into_response()
}

/// MCP SSE progress: client accepts text/event-stream and sends
/// params._meta.progressToken on tools/call. Progress events
/// every 2s, final result last. notifications/cancelled sets flag.
async fn mcp_streaming(
    state: &std::sync::Arc<Mutex<State>>,
    request: &HttpRequest,
) -> Option<axum::response::Response> {
    use axum::response::IntoResponse;
    if request.url.split('?').next() != Some("/mcp") || request.method != "POST" { return None; }
    if !header_value(request, "accept").unwrap_or("").contains("text/event-stream") { return None; }
    let message: serde_json::Value = serde_json::from_str(&request.body).ok()?;
    if message.get("method").and_then(|v| v.as_str()) != Some("tools/call") { return None; }
    let params = message.get("params").cloned().unwrap_or_default();
    let progress_token = params.get("_meta").and_then(|m| m.get("progressToken")).cloned()?;
    let id = message.get("id").cloned()?;
    let name = params.get("name").and_then(|v| v.as_str()).unwrap_or("").to_string();
    if tool_is_read(&name).is_none() { return None; }
    let arguments = params.get("arguments").cloned().unwrap_or_else(|| serde_json::json!({}));
    let deny = |status: u16, code: i64, msg: &str| {
        axum::http::Response::builder().status(status).header("Content-Type", "application/json")
            .body(axum::body::Body::from(mcp::rpc_error(serde_json::Value::Null, code, msg).to_string()))
            .unwrap().into_response()
    };
    if !mcp::origin_valid(header_value(request, "origin"), header_value(request, "host")) {
        return Some(deny(403, -32000, "invalid Origin"));
    }
    {
        let mut guard = state.lock().unwrap();
        if let Err((status, _)) = check_auth(&mut guard, request) {
            guard.log("auth", "/mcp", &format!("denied {status}"));
            return Some(deny(status, -32001, "bad or missing API key"));
        }
    }
    let cancel = register_cancel(&id);
    let state2 = state.clone();
    let name2 = name.clone();
    let cancel2 = cancel.clone();
    let mut task = tokio::task::spawn_blocking(move || {
        execute_tool_cancellable(&state2, &name2, &arguments, Some(cancel2))
    });
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<axum::response::sse::Event, std::convert::Infallible>>(8);
    tokio::spawn(async move {
        let mut progress = 0u64;
        loop {
            tokio::select! {
                done = &mut task => {
                    let payload = match done {
                        Ok(Ok(value)) => { schedule_exit_if_updated(&name);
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
        unregister_cancel(&id);
    });
    Some(axum::response::Sse::new(tokio_stream::wrappers::ReceiverStream::new(rx)).into_response())
}

pub(crate) static CANCEL_REGISTRY: std::sync::OnceLock<
    Mutex<std::collections::HashMap<String, std::sync::Arc<std::sync::atomic::AtomicBool>>>,
> = std::sync::OnceLock::new();

fn cancel_registry() -> &'static Mutex<std::collections::HashMap<String, std::sync::Arc<std::sync::atomic::AtomicBool>>> {
    CANCEL_REGISTRY.get_or_init(|| Mutex::new(std::collections::HashMap::new()))
}
pub(crate) fn register_cancel(id: &serde_json::Value) -> std::sync::Arc<std::sync::atomic::AtomicBool> {
    let flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    cancel_registry().lock().unwrap().insert(id.to_string(), flag.clone());
    flag
}
pub(crate) fn unregister_cancel(id: &serde_json::Value) {
    cancel_registry().lock().unwrap().remove(&id.to_string());
}
pub(crate) fn request_cancel(id: &serde_json::Value) -> bool {
    if let Some(flag) = cancel_registry().lock().unwrap().get(&id.to_string()) {
        flag.store(true, std::sync::atomic::Ordering::SeqCst);
        true
    } else { false }
}
