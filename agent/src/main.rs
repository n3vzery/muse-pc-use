//! muse-host-agent: local host agent that gives Muse hands on a Windows PC.
//!
//! Security shape, see SPEC.md in the repo root:
//! - binds 127.0.0.1 only, never a LAN or public interface;
//! - every /v1/* call needs Authorization: Bearer <api key>;
//! - only the SHA-256 hash of the key is stored on disk;
//! - permission level 0 off, 1 observe, 2 GUI input, changed only locally
//!   through the dashboard or the config file, never through the API;
//! - dashboard changes need a per-run CSRF token and a same-origin check,
//!   and no CORS headers are ever sent.

#[cfg(windows)]
mod win;

use base64::Engine;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const VERSION: &str = env!("CARGO_PKG_VERSION");
const DEFAULT_PORT: u16 = 8765;
const MAX_BODY_BYTES: u64 = 1024 * 1024;
const AUTH_FAIL_LIMIT: u32 = 5;
const AUTH_LOCKOUT: Duration = Duration::from_secs(30);

#[derive(Serialize, Deserialize, Clone)]
struct Config {
    port: u16,
    level: u8,
    /// Hex SHA-256 of the API key. The key itself is never stored.
    key_hash: String,
}

struct State {
    config: Config,
    /// Effective bind port, may differ from config via env override.
    port: u16,
    config_path: PathBuf,
    log_path: PathBuf,
    /// Per-run dashboard CSRF token, embedded in the dashboard page only.
    csrf_token: String,
    /// Pairing key, present only in the run that generated it, cleared once
    /// the user dismisses it in the dashboard. Never logged or persisted.
    pairing_key: Option<String>,
    auth_failures: u32,
    auth_locked_until: Option<Instant>,
    recent_log: Vec<String>,
}

fn config_dir() -> PathBuf {
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        if !local.is_empty() {
            return PathBuf::from(local).join("muse-pc-use");
        }
    }
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn sha256_hex(text: &str) -> String {
    hex(&Sha256::digest(text.as_bytes()))
}

/// Constant-time compare so key checks do not leak prefix matches.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

fn random_hex(bytes: usize) -> Result<String, String> {
    let mut buf = vec![0u8; bytes];
    #[cfg(windows)]
    win::random_bytes(&mut buf)?;
    #[cfg(not(windows))]
    {
        // Development stub only. The shipped binary is Windows-only and uses
        // BCryptGenRandom above.
        let seed = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        for (i, b) in buf.iter_mut().enumerate() {
            *b = ((seed >> (i % 16 * 8)) & 0xff) as u8 ^ (i as u8).wrapping_mul(31);
        }
    }
    Ok(hex(&buf))
}

fn load_or_create_config(dir: &PathBuf) -> Result<(Config, PathBuf, Option<String>), String> {
    std::fs::create_dir_all(dir).map_err(|e| format!("create config dir: {e}"))?;
    let path = dir.join("config.json");
    if path.exists() {
        let text = std::fs::read_to_string(&path).map_err(|e| format!("read config: {e}"))?;
        let config: Config =
            serde_json::from_str(&text).map_err(|e| format!("parse config: {e}"))?;
        return Ok((config, path, None));
    }
    // First run: generate the pairing key, store only its hash.
    let key = random_hex(32)?;
    let config = Config {
        port: DEFAULT_PORT,
        level: 1,
        key_hash: sha256_hex(&key),
    };
    save_config(&path, &config)?;
    Ok((config, path, Some(key)))
}

fn save_config(path: &PathBuf, config: &Config) -> Result<(), String> {
    let text = serde_json::to_string_pretty(config).map_err(|e| e.to_string())?;
    std::fs::write(path, text).map_err(|e| format!("write config: {e}"))
}

fn timestamp() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    // Unix seconds are enough for a local log and avoid a date crate.
    format!("{secs}")
}

impl State {
    fn log(&mut self, tool: &str, params: &str, result: &str) {
        let line = format!("{} {} {} {}", timestamp(), tool, params, result);
        if let Ok(mut file) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.log_path)
        {
            use std::io::Write;
            let _ = writeln!(file, "{line}");
        }
        self.recent_log.push(line);
        if self.recent_log.len() > 50 {
            self.recent_log.remove(0);
        }
    }
}

#[derive(Serialize)]
struct ApiError {
    code: &'static str,
    message: String,
    retryable: bool,
}

fn error_json(code: &'static str, message: impl Into<String>, retryable: bool) -> String {
    serde_json::to_string(&ApiError {
        code,
        message: message.into(),
        retryable,
    })
    .unwrap_or_else(|_| "{\"code\":\"internal\"}".to_string())
}

fn json_response(status: u16, body: String) -> tiny_http::Response<std::io::Cursor<Vec<u8>>> {
    let header =
        tiny_http::Header::from_bytes(&b"Content-Type"[..], &b"application/json"[..]).unwrap();
    tiny_http::Response::from_string(body)
        .with_status_code(status)
        .with_header(header)
}

fn header_value<'a>(request: &'a tiny_http::Request, name: &str) -> Option<&'a str> {
    request
        .headers()
        .iter()
        .find(|h| h.field.as_str().as_str().eq_ignore_ascii_case(name))
        .map(|h| h.value.as_str())
}

/// Check the bearer key. Returns Err(status, body) on failure and applies
/// rate limiting after repeated failures.
fn check_auth(state: &mut State, request: &tiny_http::Request) -> Result<(), (u16, String)> {
    if let Some(until) = state.auth_locked_until {
        if Instant::now() < until {
            return Err((
                429,
                error_json("rate_limited", "too many failed attempts, wait", true),
            ));
        }
        state.auth_locked_until = None;
        state.auth_failures = 0;
    }
    let presented = header_value(request, "authorization")
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or("");
    let presented_hash = sha256_hex(presented);
    if !presented.is_empty()
        && constant_time_eq(presented_hash.as_bytes(), state.config.key_hash.as_bytes())
    {
        state.auth_failures = 0;
        return Ok(());
    }
    state.auth_failures += 1;
    if state.auth_failures >= AUTH_FAIL_LIMIT {
        state.auth_locked_until = Some(Instant::now() + AUTH_LOCKOUT);
    }
    std::thread::sleep(Duration::from_millis(200));
    Err((401, error_json("unauthorized", "bad or missing API key", false)))
}

#[derive(Deserialize, Default)]
struct ClickParams {
    x: i32,
    y: i32,
    #[serde(default = "default_button")]
    button: String,
    #[serde(default)]
    double: bool,
}
fn default_button() -> String {
    "left".to_string()
}

#[derive(Deserialize, Default)]
struct MoveParams {
    x: i32,
    y: i32,
}

#[derive(Deserialize, Default)]
struct ScrollParams {
    x: i32,
    y: i32,
    #[serde(default)]
    delta_y: i32,
    #[serde(default)]
    delta_x: i32,
}

#[derive(Deserialize, Default)]
struct TypeParams {
    text: String,
}

#[derive(Deserialize, Default)]
struct KeyParams {
    combo: String,
}

/// Required permission level per tool. None means the tool does not exist.
fn tool_level(tool: &str) -> Option<u8> {
    match tool {
        "screenshot" | "list_windows" => Some(1),
        "click" | "type_text" | "key" | "move_mouse" | "scroll" => Some(2),
        _ => None,
    }
}

/// Short parameter summary for the log. Typed text is logged by length only.
fn params_summary(tool: &str, body: &serde_json::Value) -> String {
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
        _ => "-".to_string(),
    }
}

#[cfg(windows)]
fn run_tool(tool: &str, body: &serde_json::Value) -> Result<serde_json::Value, String> {
    match tool {
        "screenshot" => {
            let (png, screen) = win::screenshot_png()?;
            let (cx, cy) = win::cursor_pos();
            Ok(serde_json::json!({
                "format": "png",
                "image_base64": base64::engine::general_purpose::STANDARD.encode(&png),
                "screen": screen,
                "cursor": {"x": cx, "y": cy},
            }))
        }
        "list_windows" => Ok(serde_json::json!({ "windows": win::list_windows() })),
        "click" => {
            let p: ClickParams =
                serde_json::from_value(body.clone()).map_err(|e| e.to_string())?;
            win::click(p.x, p.y, &p.button, p.double)?;
            Ok(serde_json::json!({"ok": true}))
        }
        "move_mouse" => {
            let p: MoveParams =
                serde_json::from_value(body.clone()).map_err(|e| e.to_string())?;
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
            let p: TypeParams =
                serde_json::from_value(body.clone()).map_err(|e| e.to_string())?;
            win::type_text(&p.text)?;
            Ok(serde_json::json!({"ok": true}))
        }
        "key" => {
            let p: KeyParams =
                serde_json::from_value(body.clone()).map_err(|e| e.to_string())?;
            win::key_combo(&p.combo)?;
            Ok(serde_json::json!({"ok": true}))
        }
        _ => Err(format!("unknown tool: {tool}")),
    }
}

#[cfg(not(windows))]
fn run_tool(_tool: &str, _body: &serde_json::Value) -> Result<serde_json::Value, String> {
    Err("muse-host-agent runs on Windows only".to_string())
}

fn dashboard_html(state: &State) -> String {
    let pairing = match &state.pairing_key {
        Some(key) => format!(
            "<section class=\"pairing\"><h2>Pairing key, shown once</h2>\
             <p>Copy it into the Muse custom connector card. It is not stored \
             on disk, only its hash is. If you lose it, delete config.json and \
             restart the agent to generate a new one.</p>\
             <code>{key}</code>\
             <form method=\"post\" action=\"/dashboard/dismiss-key\">\
             <input type=\"hidden\" name=\"csrf\" value=\"{}\">\
             <button type=\"submit\">I saved it, hide</button></form></section>",
            state.csrf_token
        ),
        None => String::new(),
    };
    let level_buttons: String = (0u8..=2)
        .map(|level| {
            let label = match level {
                0 => "0 off",
                1 => "1 observe",
                _ => "2 GUI input",
            };
            let active = if level == state.config.level {
                " class=\"active\""
            } else {
                ""
            };
            format!(
                "<form method=\"post\" action=\"/dashboard/level\">\
                 <input type=\"hidden\" name=\"csrf\" value=\"{}\">\
                 <input type=\"hidden\" name=\"level\" value=\"{level}\">\
                 <button type=\"submit\"{active}>{label}</button></form>",
                state.csrf_token
            )
        })
        .collect();
    let log_lines: String = state
        .recent_log
        .iter()
        .rev()
        .map(|line| format!("<div>{}</div>", escape_html(line)))
        .collect();
    format!(
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">\
         <title>muse-pc-use dashboard</title><style>\
         body{{font-family:system-ui,sans-serif;margin:2rem;max-width:44rem}}\
         button{{padding:.4rem .9rem;margin-right:.4rem;cursor:pointer}}\
         button.active{{font-weight:700;outline:2px solid currentColor}}\
         form{{display:inline}} code{{display:block;padding:1rem;word-break:break-all;\
         background:rgba(127,127,127,.15)}}\
         .log{{font-family:monospace;font-size:.85rem;white-space:pre-wrap}}\
         </style></head><body>\
         <h1>muse-pc-use</h1>\
         <p>Agent version {VERSION}, listening on 127.0.0.1:{}, \
         permission level {}.</p>\
         {pairing}\
         <h2>Permission level</h2><p>{level_buttons}</p>\
         <p>Level 1 lets Muse see the screen. Level 2 also lets it click and \
         type. Level 0 refuses every tool. The level can only be changed \
         here or in config.json, never through the API.</p>\
         <h2>Recent actions</h2><div class=\"log\">{log_lines}</div>\
         </body></html>",
        state.port, state.config.level
    )
}

fn escape_html(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// Dashboard writes: same-origin only plus the per-run CSRF token, so a
/// random website in the user's browser cannot flip the level.
fn check_dashboard_write(
    state: &State,
    request: &tiny_http::Request,
    form: &str,
) -> Result<(), (u16, String)> {
    if let Some(origin) = header_value(request, "origin") {
        let allowed = [
            format!("http://127.0.0.1:{}", state.port),
            format!("http://localhost:{}", state.port),
        ];
        if !allowed.iter().any(|a| a == origin) {
            return Err((403, error_json("forbidden", "cross-origin dashboard write", false)));
        }
    }
    let csrf = form_value(form, "csrf").unwrap_or_default();
    if !constant_time_eq(csrf.as_bytes(), state.csrf_token.as_bytes()) {
        return Err((403, error_json("forbidden", "bad CSRF token", false)));
    }
    Ok(())
}

fn form_value(form: &str, name: &str) -> Option<String> {
    form.split('&').find_map(|pair| {
        let (k, v) = pair.split_once('=')?;
        if k == name {
            Some(v.to_string())
        } else {
            None
        }
    })
}

fn handle(state_mutex: &Mutex<State>, mut request: tiny_http::Request) {
    let method = request.method().clone();
    let url = request.url().to_string();
    let path = url.split('?').next().unwrap_or("").to_string();

    let mut body_text = String::new();
    if method == tiny_http::Method::Post {
        let _ = request
            .as_reader()
            .take(MAX_BODY_BYTES)
            .read_to_string(&mut body_text);
    }

    // Dashboard, local browser only by bind address.
    if method == tiny_http::Method::Get && path == "/" {
        let state = state_mutex.lock().unwrap();
        let header =
            tiny_http::Header::from_bytes(&b"Content-Type"[..], &b"text/html; charset=utf-8"[..])
                .unwrap();
        let _ = request.respond(
            tiny_http::Response::from_string(dashboard_html(&state)).with_header(header),
        );
        return;
    }
    if method == tiny_http::Method::Post && path.starts_with("/dashboard/") {
        let mut state = state_mutex.lock().unwrap();
        if let Err((status, body)) = check_dashboard_write(&state, &request, &body_text) {
            let _ = request.respond(json_response(status, body));
            return;
        }
        match path.as_str() {
            "/dashboard/level" => {
                if let Some(level) = form_value(&body_text, "level")
                    .and_then(|v| v.parse::<u8>().ok())
                    .filter(|l| *l <= 2)
                {
                    state.config.level = level;
                    let path = state.config_path.clone();
                    let config = state.config.clone();
                    let _ = save_config(&path, &config);
                    state.log("dashboard", &format!("level={level}"), "ok");
                }
            }
            "/dashboard/dismiss-key" => {
                state.pairing_key = None;
            }
            _ => {}
        }
        let header = tiny_http::Header::from_bytes(&b"Location"[..], &b"/"[..]).unwrap();
        let _ = request.respond(
            tiny_http::Response::from_string("")
                .with_status_code(303)
                .with_header(header),
        );
        return;
    }

    // API. Everything under /v1/ requires the bearer key.
    if path.starts_with("/v1/") {
        let mut state = state_mutex.lock().unwrap();
        if let Err((status, body)) = check_auth(&mut state, &request) {
            state.log("auth", &path, &format!("denied {status}"));
            let _ = request.respond(json_response(status, body));
            return;
        }

        if method == tiny_http::Method::Get && path == "/v1/health" {
            #[cfg(windows)]
            let pc = win::computer_name();
            #[cfg(not(windows))]
            let pc = "unknown".to_string();
            let body = serde_json::json!({
                "ok": true,
                "version": VERSION,
                "pc_name": pc,
                "level": state.config.level,
            });
            let _ = request.respond(json_response(200, body.to_string()));
            return;
        }

        if method == tiny_http::Method::Post {
            if let Some(tool) = path.strip_prefix("/v1/tools/") {
                let tool = tool.to_string();
                let Some(required) = tool_level(&tool) else {
                    let _ = request.respond(json_response(
                        404,
                        error_json("unknown_tool", format!("unknown tool: {tool}"), false),
                    ));
                    return;
                };
                if state.config.level < required {
                    state.log(&tool, "-", "denied level");
                    let _ = request.respond(json_response(
                        403,
                        error_json(
                            "level_too_low",
                            format!(
                                "tool {tool} needs level {required}, current level is {}",
                                state.config.level
                            ),
                            false,
                        ),
                    ));
                    return;
                }
                let body: serde_json::Value = if body_text.trim().is_empty() {
                    serde_json::json!({})
                } else {
                    match serde_json::from_str(&body_text) {
                        Ok(v) => v,
                        Err(e) => {
                            let _ = request.respond(json_response(
                                400,
                                error_json("bad_json", e.to_string(), false),
                            ));
                            return;
                        }
                    }
                };
                let summary = params_summary(&tool, &body);
                // Release the lock while the tool runs so the dashboard and
                // health checks stay responsive during a screenshot.
                drop(state);
                let result = run_tool(&tool, &body);
                let mut state = state_mutex.lock().unwrap();
                match result {
                    Ok(value) => {
                        state.log(&tool, &summary, "ok");
                        let _ = request.respond(json_response(200, value.to_string()));
                    }
                    Err(message) => {
                        state.log(&tool, &summary, "error");
                        let _ = request.respond(json_response(
                            500,
                            error_json("tool_failed", message, true),
                        ));
                    }
                }
                return;
            }
        }

        let _ = request.respond(json_response(
            404,
            error_json("not_found", "no such route", false),
        ));
        return;
    }

    let _ = request.respond(json_response(
        404,
        error_json("not_found", "no such route", false),
    ));
}

fn main() {
    #[cfg(windows)]
    win::init_dpi();

    let dir = config_dir();
    let (config, config_path, pairing_key) = match load_or_create_config(&dir) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("muse-host-agent: {e}");
            std::process::exit(1);
        }
    };
    let port = std::env::var("MUSE_PC_USE_PORT")
        .ok()
        .and_then(|v| v.parse::<u16>().ok())
        .unwrap_or(config.port);

    if let Some(key) = &pairing_key {
        println!("Pairing key, shown once, copy it into the Muse connector card:");
        println!("{key}");
    }

    let state = std::sync::Arc::new(Mutex::new(State {
        config,
        port,
        config_path,
        log_path: dir.join("actions.log"),
        csrf_token: random_hex(16).unwrap_or_else(|_| "csrf-unavailable".to_string()),
        pairing_key,
        auth_failures: 0,
        auth_locked_until: None,
        recent_log: Vec::new(),
    }));

    // Loopback only. Remote access arrives through Tailscale Serve, which
    // proxies to this address from the same machine.
    let server = match tiny_http::Server::http(("127.0.0.1", port)) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("muse-host-agent: cannot bind 127.0.0.1:{port}: {e}");
            std::process::exit(1);
        }
    };
    let server = std::sync::Arc::new(server);
    println!("muse-host-agent {VERSION} on http://127.0.0.1:{port}/ (dashboard)");
    println!("API needs Authorization: Bearer <pairing key>");

    for request in server.incoming_requests() {
        let state = state.clone();
        std::thread::spawn(move || handle(&state, request));
    }
}
