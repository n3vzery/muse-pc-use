//! muse-host-agent: local host agent that gives Muse hands on a Windows PC.
//!
//! Security shape, see SPEC.md in the repo root:
//! - binds 127.0.0.1 only, never a LAN or public interface;
//! - every /v1/* call needs Authorization: Bearer <api key>;
//! - only the SHA-256 hash of the key is stored on disk;
//! - modes Observe, Approve, Auto, Turbo, changed only locally
//!   through the dashboard or the config file, never through the API;
//! - dashboard changes need a per-run CSRF token and a same-origin check,
//!   and no CORS headers are ever sent.

#[cfg(windows)]
mod win;
mod files;
mod tunnel;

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
    /// User-facing mode: observe, approve, auto or turbo.
    #[serde(default = "default_mode")]
    mode: String,
    /// Unix seconds when Turbo falls back to Approve, None means until off.
    #[serde(default)]
    turbo_until: Option<u64>,
    /// Hex SHA-256 of the API key. The key itself is never stored.
    key_hash: String,
    /// Folders Muse may access. Hard deny rules apply inside them too.
    #[serde(default = "files::default_allowlist")]
    allowlist: Vec<String>,
    /// Whether the first-launch autostart question was answered.
    #[serde(default)]
    autostart_asked: bool,
    /// Cloudflare Quick Tunnel on or off, dashboard toggle, on by default.
    #[serde(default = "default_true")]
    tunnel_enabled: bool,
    /// Named crypto choices in one place, so the next migration is a
    /// config change, not a hunt through the code. See SPEC.md.
    #[serde(default)]
    crypto: CryptoConfig,
}

#[derive(Serialize, Deserialize, Clone)]
struct CryptoConfig {
    /// Pairing key hash. SHA-256 of a 256-bit random key.
    #[serde(default = "default_key_hash_alg")]
    key_hash_alg: String,
    /// Payload encryption for the planned own relay. AES-256-GCM with a
    /// 256-bit key stays post-quantum safe (Grover only halves it).
    #[serde(default = "default_payload_alg")]
    payload_alg: String,
    /// Key exchange for the planned own relay pairing: hybrid classical
    /// plus ML-KEM (FIPS 203), as in TLS group X25519MLKEM768.
    #[serde(default = "default_kex_alg")]
    kex_alg: String,
}

impl Default for CryptoConfig {
    fn default() -> Self {
        CryptoConfig {
            key_hash_alg: default_key_hash_alg(),
            payload_alg: default_payload_alg(),
            kex_alg: default_kex_alg(),
        }
    }
}

fn default_true() -> bool {
    true
}
fn default_key_hash_alg() -> String {
    "sha-256".to_string()
}
fn default_payload_alg() -> String {
    "aes-256-gcm".to_string()
}
fn default_kex_alg() -> String {
    "x25519mlkem768".to_string()
}

struct State {
    config: Config,
    /// Effective bind port, may differ from config via env override.
    port: u16,
    config_path: PathBuf,
    log_path: PathBuf,
    agent_dir: PathBuf,
    /// Per-run dashboard CSRF token, embedded in the dashboard page only.
    csrf_token: String,
    /// Pairing key, present only in the run that generated it, cleared once
    /// the user dismisses it in the dashboard. Never logged or persisted.
    pairing_key: Option<String>,
    auth_failures: u32,
    auth_locked_until: Option<Instant>,
    recent_log: Vec<String>,
    pending: Vec<PendingApproval>,
    /// Latest captured frame for fast screenshot answers. Internal only,
    /// there is deliberately no streaming endpoint.
    frame_buffer: Option<Frame>,
    watch_until: Option<Instant>,
    watch_running: bool,
    session_approved_tools: std::collections::HashSet<String>,
    next_approval_id: u64,
    /// Current quick tunnel URL, None while starting, off or restarting.
    tunnel_url: Option<String>,
    tunnel_status: String,
    tunnel_child: std::sync::Arc<Mutex<Option<std::process::Child>>>,
}

struct Frame {
    captured_at: Instant,
    png_base64: String,
    screen: serde_json::Value,
    cursor: (i32, i32),
}

struct PendingApproval {
    id: u64,
    tool: String,
    summary: String,
    /// None while waiting, Some(true) approved, Some(false) rejected.
    decision: Option<bool>,
}

fn default_mode() -> String {
    "approve".to_string()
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

pub(crate) fn hex(bytes: &[u8]) -> String {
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
        mode: default_mode(),
        turbo_until: None,
        key_hash: sha256_hex(&key),
        allowlist: files::default_allowlist(),
        autostart_asked: false,
        tunnel_enabled: true,
        crypto: CryptoConfig::default(),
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
    fn effective_mode(&mut self) -> String {
        if self.config.mode == "turbo" {
            if let Some(until) = self.config.turbo_until {
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                if now >= until {
                    self.config.mode = "approve".to_string();
                    self.config.turbo_until = None;
                    let path = self.config_path.clone();
                    let config = self.config.clone();
                    let _ = save_config(&path, &config);
                    self.log("mode", "turbo expired, back to approve", "ok");
                }
            }
        }
        self.config.mode.clone()
    }

    fn watch_active(&self) -> bool {
        self.watch_until.map(|t| Instant::now() < t).unwrap_or(false)
    }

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
    let presented = header_value(request, "authorization")
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or("");
    let presented_hash = sha256_hex(presented);
    // The correct key always passes, even during a lockout: the tunnel
    // address is public, and a stranger spamming bad keys must not be
    // able to lock the real Muse out.
    if !presented.is_empty()
        && constant_time_eq(presented_hash.as_bytes(), state.config.key_hash.as_bytes())
    {
        state.auth_failures = 0;
        state.auth_locked_until = None;
        return Ok(());
    }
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

/// Read tools never wait for approval. Mutating tools follow the mode.
fn is_gui_tool(tool: &str) -> bool {
    matches!(
        tool,
        "screenshot" | "click" | "type_text" | "key" | "move_mouse" | "scroll"
    )
}

fn tool_is_read(tool: &str) -> Option<bool> {
    match tool {
        "screenshot" | "list_windows" | "list_dir" | "read_file" | "stat"
        | "search_files" => Some(true),
        "click" | "type_text" | "key" | "move_mouse" | "scroll" | "write_file"
        | "create_dir" | "delete_file" | "run_command" => Some(false),
        _ => None,
    }
}

/// Destructive calls that need approval even in Auto mode.
fn is_destructive(tool: &str, body: &serde_json::Value) -> bool {
    if tool == "delete_file" {
        return true;
    }
    if tool != "run_command" {
        return false;
    }
    let command = body
        .get("command")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_lowercase();
    const PATTERNS: &[&str] = &[
        "remove-item",
        "rm -rf",
        "rm -r ",
        "del /s",
        "rmdir /s",
        "format ",
        "format-volume",
        "shutdown",
        "restart-computer",
        "stop-computer",
        "reg add",
        "reg delete",
        "diskpart",
        "cipher /w",
        "clear-disk",
        "hklm:",
        "hkcu:",
    ];
    PATTERNS.iter().any(|p| command.contains(p))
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
        "run_command" => format!(
            "cwd={} cmd={}",
            body.get("cwd").and_then(|v| v.as_str()).unwrap_or(""),
            body.get("command").and_then(|v| v.as_str()).unwrap_or("")
        ),
        "write_file" => format!(
            "path={} chars={}",
            body.get("path").and_then(|v| v.as_str()).unwrap_or(""),
            body.get("text")
                .and_then(|v| v.as_str())
                .map(|t| t.chars().count())
                .unwrap_or(0)
        ),
        _ => body
            .get("path")
            .and_then(|v| v.as_str())
            .map(|p| format!("path={p}"))
            .unwrap_or_else(|| "-".to_string()),
    }
}

fn run_file_tool(
    tool: &str,
    body: &serde_json::Value,
    allowlist: &[String],
    agent_dir: &std::path::Path,
) -> Option<Result<serde_json::Value, String>> {
    let raw_path = body.get("path").and_then(|v| v.as_str()).unwrap_or("");
    let checked = |for_create: bool| files::check_path(allowlist, agent_dir, raw_path, for_create);
    let result = match tool {
        "list_dir" => checked(false)
            .and_then(|p| files::list_dir(&p))
            .map(|entries| serde_json::json!({"entries": entries})),
        "read_file" => checked(false).and_then(|p| files::read_file(&p)),
        "stat" => checked(false).and_then(|p| files::stat(&p)),
        "write_file" => {
            let text = body.get("text").and_then(|v| v.as_str()).unwrap_or("");
            checked(true)
                .and_then(|p| files::write_file(&p, text))
                .map(|_| serde_json::json!({"ok": true}))
        }
        "create_dir" => checked(true)
            .and_then(|p| files::create_dir(&p))
            .map(|_| serde_json::json!({"ok": true})),
        "delete_file" => checked(false)
            .and_then(|p| files::delete_file(&p))
            .map(|_| serde_json::json!({"ok": true})),
        "search_files" => {
            let query = body.get("query").and_then(|v| v.as_str()).unwrap_or("");
            if query.is_empty() {
                Err("empty query".to_string())
            } else {
                checked(false).map(|p| {
                    serde_json::json!({"entries": files::search_files(&p, query)})
                })
            }
        }
        "run_command" => {
            let command = body.get("command").and_then(|v| v.as_str()).unwrap_or("");
            let cwd_raw = body.get("cwd").and_then(|v| v.as_str()).unwrap_or("");
            let timeout = body
                .get("timeout_secs")
                .and_then(|v| v.as_u64())
                .unwrap_or(60);
            if command.trim().is_empty() {
                Err("empty command".to_string())
            } else {
                files::check_path(allowlist, agent_dir, cwd_raw, false)
                    .and_then(|cwd| files::run_command(command, &cwd, timeout))
            }
        }
        _ => return None,
    };
    Some(result)
}

fn run_tool(
    tool: &str,
    body: &serde_json::Value,
    allowlist: &[String],
    agent_dir: &std::path::Path,
) -> Result<serde_json::Value, String> {
    if let Some(result) = run_file_tool(tool, body, allowlist, agent_dir) {
        return result;
    }
    run_gui_tool(tool, body)
}

#[cfg(windows)]
fn run_gui_tool(tool: &str, body: &serde_json::Value) -> Result<serde_json::Value, String> {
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
fn run_gui_tool(_tool: &str, _body: &serde_json::Value) -> Result<serde_json::Value, String> {
    Err("muse-host-agent runs on Windows only".to_string())
}

#[cfg(windows)]
fn autostart_enabled() -> bool {
    win::autostart_enabled()
}
#[cfg(not(windows))]
fn autostart_enabled() -> bool {
    false
}
#[cfg(windows)]
fn set_autostart(enabled: bool) -> Result<(), String> {
    win::set_autostart(enabled)
}
#[cfg(not(windows))]
fn set_autostart(_enabled: bool) -> Result<(), String> {
    Err("autostart is Windows only".to_string())
}

fn dashboard_html(state: &mut State) -> String {
    let pairing = match &state.pairing_key {
        Some(key) => format!(
            "<section class=\"pairing\"><h2>Pairing key, shown once</h2>\
             <p>Copy it into the Muse custom connector card. It is not stored \
             on disk, only its hash is. If you lose it, delete config.json and \
             restart the agent to generate a new one.</p>\
             <code id=\"pairing-key\">{key}</code>\
             <button type=\"button\" onclick=\"copyText('pairing-key')\">Copy key</button>\
             <form method=\"post\" action=\"/dashboard/dismiss-key\">\
             <input type=\"hidden\" name=\"csrf\" value=\"{}\">\
             <button type=\"submit\">I saved it, hide</button></form></section>",
            state.csrf_token
        ),
        None => String::new(),
    };
    let mode = state.effective_mode();
    let mode_buttons: String = ["observe", "approve", "auto", "turbo"]
        .iter()
        .map(|name| {
            let label = match *name {
                "observe" => "Observe",
                "approve" => "Approve",
                "auto" => "Auto",
                _ => "Turbo",
            };
            let active = if *name == mode { " class=\"active\"" } else { "" };
            format!(
                "<form method=\"post\" action=\"/dashboard/mode\">\
                 <input type=\"hidden\" name=\"csrf\" value=\"{}\">\
                 <input type=\"hidden\" name=\"mode\" value=\"{name}\">\
                 <button type=\"submit\"{active}>{label}</button></form>",
                state.csrf_token
            )
        })
        .collect();
    let turbo_note = if mode == "turbo" {
        match state.config.turbo_until {
            Some(until) => format!(
                "<p><strong>Turbo is ON</strong> until unix time {until}, then it falls back to Approve.</p>"
            ),
            None => "<p><strong>Turbo is ON</strong> until you turn it off.</p>".to_string(),
        }
    } else {
        String::new()
    };
    let turbo_buttons = format!(
        "<form method=\"post\" action=\"/dashboard/mode\">\
         <input type=\"hidden\" name=\"csrf\" value=\"{0}\">\
         <input type=\"hidden\" name=\"mode\" value=\"turbo\">\
         <input type=\"hidden\" name=\"turbo_minutes\" value=\"15\">\
         <button type=\"submit\">Turbo 15 min</button></form>\
         <form method=\"post\" action=\"/dashboard/mode\">\
         <input type=\"hidden\" name=\"csrf\" value=\"{0}\">\
         <input type=\"hidden\" name=\"mode\" value=\"turbo\">\
         <input type=\"hidden\" name=\"turbo_minutes\" value=\"60\">\
         <button type=\"submit\">Turbo 1 hour</button></form>\
         <form method=\"post\" action=\"/dashboard/kill\">\
         <input type=\"hidden\" name=\"csrf\" value=\"{0}\">\
         <button type=\"submit\">Kill switch: back to Observe</button></form>",
        state.csrf_token
    );
    let pending_cards: String = state
        .pending
        .iter()
        .filter(|p| p.decision.is_none())
        .map(|p| {
            format!(
                "<section class=\"pairing\"><h2>Approval needed: {}</h2><p><code>{}</code></p>\
                 <form method=\"post\" action=\"/dashboard/approve\">\
                 <input type=\"hidden\" name=\"csrf\" value=\"{}\">\
                 <input type=\"hidden\" name=\"id\" value=\"{}\">\
                 <button type=\"submit\" name=\"decision\" value=\"once\">Approve once</button>\
                 <button type=\"submit\" name=\"decision\" value=\"session\">Approve for this session for this tool</button>\
                 <button type=\"submit\" name=\"decision\" value=\"reject\">Reject</button>\
                 </form></section>",
                escape_html(&p.tool),
                escape_html(&p.summary),
                state.csrf_token,
                p.id
            )
        })
        .collect();
    let autostart_html = if !state.config.autostart_asked {
        let mut html = String::from(
            "<p>Start muse-pc-use with Windows? It is off by default and the installer does not enable it.</p>",
        );
        html.push_str("<form method=\"post\" action=\"/dashboard/autostart\">");
        html.push_str(&format!(
            "<input type=\"hidden\" name=\"csrf\" value=\"{}\">",
            state.csrf_token
        ));
        html.push_str("<button type=\"submit\" name=\"enabled\" value=\"1\">Enable autostart</button>");
        html.push_str("<button type=\"submit\" name=\"enabled\" value=\"0\">No thanks</button></form>");
        html
    } else {
        let enabled = autostart_enabled();
        let mut html = format!(
            "<p>Autostart is <strong>{}</strong> (per-user Run key, no admin).</p>",
            if enabled { "on" } else { "off" }
        );
        html.push_str("<form method=\"post\" action=\"/dashboard/autostart\">");
        html.push_str(&format!(
            "<input type=\"hidden\" name=\"csrf\" value=\"{}\">",
            state.csrf_token
        ));
        html.push_str(&format!(
            "<button type=\"submit\" name=\"enabled\" value=\"{}\">{}</button></form>",
            if enabled { "0" } else { "1" },
            if enabled { "Turn off" } else { "Turn on" }
        ));
        html
    };
    let allowlist_items: String = state
        .config
        .allowlist
        .iter()
        .map(|folder| {
            format!(
                "<li><code>{}</code> <form method=\"post\" action=\"/dashboard/allowlist-remove\">\
                 <input type=\"hidden\" name=\"csrf\" value=\"{}\">\
                 <input type=\"hidden\" name=\"folder\" value=\"{}\">\
                 <button type=\"submit\">remove</button></form></li>",
                escape_html(folder),
                state.csrf_token,
                escape_html(folder)
            )
        })
        .collect();
    let allowlist_html = format!(
        "<ul>{allowlist_items}</ul>\
         <form method=\"post\" action=\"/dashboard/allowlist-add\">\
         <input type=\"hidden\" name=\"csrf\" value=\"{}\">\
         <input type=\"text\" name=\"folder\" size=\"48\" placeholder=\"C:\\Users\\you\\projects\">\
         <button type=\"submit\">add folder</button></form>",
        state.csrf_token
    );
    let tunnel_html = {
        let url_part = match &state.tunnel_url {
            Some(url) => format!(
                "<code id=\"tunnel-url\">{}</code>\
                 <button type=\"button\" onclick=\"copyText('tunnel-url')\">Copy URL</button>",
                escape_html(url)
            ),
            None => String::new(),
        };
        let enabled = state.config.tunnel_enabled;
        format!(
            "<p>Tunnel is <strong>{}</strong>. It exposes only the /v1/ API, \
             never this dashboard. The URL changes every time the tunnel \
             restarts. Give the URL and the pairing key to Muse through \
             the custom connector card, never in chat.</p>{url_part}\
             <form method=\"post\" action=\"/dashboard/tunnel\">\
             <input type=\"hidden\" name=\"csrf\" value=\"{}\">\
             <button type=\"submit\" name=\"enabled\" value=\"{}\">{}</button></form>",
            escape_html(&state.tunnel_status),
            state.csrf_token,
            if enabled { "0" } else { "1" },
            if enabled { "Turn tunnel off" } else { "Turn tunnel on" }
        )
    };
    let log_lines: String = state
        .recent_log
        .iter()
        .rev()
        .map(|line| format!("<div>{}</div>", escape_html(line)))
        .collect();
    format!(
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">\
         <title>muse-pc-use dashboard</title><meta http-equiv=\"refresh\" content=\"3\"><style>\
         body{{font-family:system-ui,sans-serif;margin:2rem;max-width:44rem}}\
         button{{padding:.4rem .9rem;margin-right:.4rem;cursor:pointer}}\
         button.active{{font-weight:700;outline:2px solid currentColor}}\
         form{{display:inline}} code{{display:block;padding:1rem;word-break:break-all;\
         background:rgba(127,127,127,.15)}}\
         .log{{font-family:monospace;font-size:.85rem;white-space:pre-wrap}}\
         </style></head><body>\
         <h1>muse-pc-use</h1>\
         <p>Agent version {VERSION}, listening on 127.0.0.1:{}, \
         mode <strong>{}</strong>.</p>\
         {pairing}{pending_cards}\
         <p>Screen watch: {} (internal frame buffer, no streaming; turns on \
         with GUI activity, stops after 60 seconds idle).</p>\
         <h2>Mode</h2><p>{mode_buttons}</p><p>{turbo_buttons}</p>{turbo_note}\
         <p>Observe is read only. Approve asks you before every mutating \
         call. Auto runs mutating calls inside the allowlist, but delete \
         and dangerous shell commands still ask. Turbo never asks. \
         Sensitive paths stay denied in every mode. The mode can only be \
         changed here or in config.json, never through the API.</p>\
         <h2>Connection (Cloudflare Quick Tunnel)</h2>{tunnel_html}\
         <h2>Autostart</h2>{autostart_html}\
         <h2>Allowlist folders</h2>{allowlist_html}\
         <p>Always denied, even inside the allowlist: .ssh, .gnupg, \
         AppData, browser credential files, key files and the agent \
         config directory.</p>\
         <h2>Recent actions</h2><div class=\"log\">{log_lines}</div>\
         <script>function copyText(id){{var t=document.getElementById(id).textContent;\
         if(navigator.clipboard){{navigator.clipboard.writeText(t);}}}}</script>\
         </body></html>",
        state.port,
        mode,
        if state.watch_active() { "on" } else { "off" }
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

fn url_decode(text: &str) -> String {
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

#[cfg(windows)]
fn capture_frame() -> Result<Frame, String> {
    let (png, screen) = win::screenshot_png()?;
    Ok(Frame {
        captured_at: Instant::now(),
        png_base64: base64::engine::general_purpose::STANDARD.encode(&png),
        screen: serde_json::to_value(screen).unwrap_or(serde_json::Value::Null),
        cursor: win::cursor_pos(),
    })
}

#[cfg(not(windows))]
fn capture_frame() -> Result<Frame, String> {
    Err("muse-host-agent runs on Windows only".to_string())
}

/// GUI activity turns screen watch on by itself. A background thread keeps
/// the latest frame fresh at a few frames per second and stops after
/// 60 seconds without GUI calls. No manual toggle, no streaming.
fn touch_watch(state_mutex: &std::sync::Arc<Mutex<State>>) {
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
fn via_tunnel(request: &tiny_http::Request, port: u16) -> bool {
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

fn handle(state_mutex: &std::sync::Arc<Mutex<State>>, mut request: tiny_http::Request) {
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

    // Tunnel requests may only reach the API, never the dashboard.
    {
        let port = state_mutex.lock().unwrap().port;
        if via_tunnel(&request, port) && !path.starts_with("/v1/") {
            let _ = request.respond(json_response(
                404,
                error_json("not_found", "no such route", false),
            ));
            return;
        }
    }

    // Dashboard, local browser only by bind address and the guard above.
    if method == tiny_http::Method::Get && path == "/" {
        let mut state = state_mutex.lock().unwrap();
        let header =
            tiny_http::Header::from_bytes(&b"Content-Type"[..], &b"text/html; charset=utf-8"[..])
                .unwrap();
        let _ = request.respond(
            tiny_http::Response::from_string(dashboard_html(&mut state)).with_header(header),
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
                        state.session_approved_tools.clear();
                    }
                    let path = state.config_path.clone();
                    let config = state.config.clone();
                    let _ = save_config(&path, &config);
                    state.log("dashboard", &format!("mode={mode}"), "ok");
                }
            }
            "/dashboard/kill" => {
                state.config.mode = "observe".to_string();
                state.config.turbo_until = None;
                state.session_approved_tools.clear();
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
                                state.session_approved_tools.insert(tool.clone());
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
            "/dashboard/allowlist-add" => {
                if let Some(folder) = form_value(&body_text, "folder") {
                    let folder = url_decode(&folder);
                    if !folder.trim().is_empty()
                        && !state.config.allowlist.contains(&folder)
                    {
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
                    let header =
                        tiny_http::Header::from_bytes(&b"Location"[..], &b"/"[..]).unwrap();
                    let _ = request.respond(
                        tiny_http::Response::from_string("")
                            .with_status_code(303)
                            .with_header(header),
                    );
                    return;
                }
                let path = state.config_path.clone();
                let config = state.config.clone();
                let _ = save_config(&path, &config);
                state.log("dashboard", "tunnel=on", "ok");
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
            let mode = state.effective_mode();
            let body = serde_json::json!({
                "ok": true,
                "version": VERSION,
                "pc_name": pc,
                "mode": mode,
                "tunnel_enabled": state.config.tunnel_enabled,
                "tunnel_url": state.tunnel_url,
            });
            let _ = request.respond(json_response(200, body.to_string()));
            return;
        }

        if method == tiny_http::Method::Post {
            if let Some(tool) = path.strip_prefix("/v1/tools/") {
                let tool = tool.to_string();
                let Some(is_read) = tool_is_read(&tool) else {
                    let _ = request.respond(json_response(
                        404,
                        error_json("unknown_tool", format!("unknown tool: {tool}"), false),
                    ));
                    return;
                };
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
                let mode = state.effective_mode();
                if mode == "observe" && !is_read {
                    state.log(&tool, "-", "denied observe mode");
                    let _ = request.respond(json_response(
                        403,
                        error_json(
                            "observe_mode",
                            "Observe mode is read only, switch mode in the dashboard",
                            false,
                        ),
                    ));
                    return;
                }
                let needs_approval = !is_read
                    && !state.session_approved_tools.contains(&tool)
                    && match mode.as_str() {
                        "approve" => true,
                        "auto" => is_destructive(&tool, &body),
                        _ => false, // turbo
                    };
                if needs_approval {
                    let summary = params_summary(&tool, &body);
                    let id = state.next_approval_id;
                    state.next_approval_id += 1;
                    state.pending.push(PendingApproval {
                        id,
                        tool: tool.clone(),
                        summary: summary.clone(),
                        decision: None,
                    });
                    state.log(&tool, &summary, "waiting approval");
                    let timeout_secs: u64 = std::env::var("MUSE_PC_USE_APPROVAL_TIMEOUT_SECS")
                        .ok()
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(120);
                    drop(state);
                    let deadline = Instant::now() + Duration::from_secs(timeout_secs);
                    let decision = loop {
                        std::thread::sleep(Duration::from_millis(200));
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
                        Some(true) => {
                            state.log(&tool, &summary, "approved");
                        }
                        Some(false) => {
                            state.log(&tool, &summary, "rejected");
                            let _ = request.respond(json_response(
                                403,
                                error_json("rejected", "the user rejected this call", false),
                            ));
                            return;
                        }
                        None => {
                            state.log(&tool, &summary, "approval timeout");
                            let _ = request.respond(json_response(
                                403,
                                error_json(
                                    "approval_timeout",
                                    "no approval within the timeout",
                                    true,
                                ),
                            ));
                            return;
                        }
                    }
                    // Fall through with the lock held again.
                    let summary2 = params_summary(&tool, &body);
                    let allowlist = state.config.allowlist.clone();
                    let agent_dir = state.agent_dir.clone();
                    drop(state);
                    if is_gui_tool(&tool) {
                        touch_watch(state_mutex);
                    }
                    if tool == "screenshot" {
                    touch_watch(state_mutex);
                    // Answer from the frame buffer when it is fresh.
                    let fresh = {
                        let state = state_mutex.lock().unwrap();
                        state.frame_buffer.as_ref().and_then(|frame| {
                            if frame.captured_at.elapsed() < Duration::from_millis(500) {
                                Some(serde_json::json!({
                                    "format": "png",
                                    "image_base64": frame.png_base64,
                                    "screen": frame.screen,
                                    "cursor": {"x": frame.cursor.0, "y": frame.cursor.1},
                                    "from_buffer": true,
                                }))
                            } else {
                                None
                            }
                        })
                    };
                    if let Some(value) = fresh {
                        let mut state = state_mutex.lock().unwrap();
                        state.log(&tool, &summary, "ok buffer");
                        let _ = request.respond(json_response(200, value.to_string()));
                        return;
                    }
                }
                if is_gui_tool(&tool) {
                    touch_watch(state_mutex);
                }
                let result = run_tool(&tool, &body, &allowlist, &agent_dir);
                    let mut state = state_mutex.lock().unwrap();
                    match result {
                        Ok(value) => {
                            state.log(&tool, &summary2, "ok");
                            let _ = request.respond(json_response(200, value.to_string()));
                        }
                        Err(message) => {
                            state.log(&tool, &summary2, "error");
                            let _ = request.respond(json_response(
                                500,
                                error_json("tool_failed", message, true),
                            ));
                        }
                    }
                    return;
                }
                let summary = params_summary(&tool, &body);
                // Release the lock while the tool runs so the dashboard and
                // health checks stay responsive during a screenshot.
                let allowlist = state.config.allowlist.clone();
                let agent_dir = state.agent_dir.clone();
                drop(state);
                if tool == "screenshot" {
                    touch_watch(state_mutex);
                    // Answer from the frame buffer when it is fresh.
                    let fresh = {
                        let state = state_mutex.lock().unwrap();
                        state.frame_buffer.as_ref().and_then(|frame| {
                            if frame.captured_at.elapsed() < Duration::from_millis(500) {
                                Some(serde_json::json!({
                                    "format": "png",
                                    "image_base64": frame.png_base64,
                                    "screen": frame.screen,
                                    "cursor": {"x": frame.cursor.0, "y": frame.cursor.1},
                                    "from_buffer": true,
                                }))
                            } else {
                                None
                            }
                        })
                    };
                    if let Some(value) = fresh {
                        let mut state = state_mutex.lock().unwrap();
                        state.log(&tool, &summary, "ok buffer");
                        let _ = request.respond(json_response(200, value.to_string()));
                        return;
                    }
                }
                if is_gui_tool(&tool) {
                    touch_watch(state_mutex);
                }
                let result = run_tool(&tool, &body, &allowlist, &agent_dir);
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
    // Turbo never survives a restart: it is a session grant only. A
    // persistent non-Turbo mode set by the user is kept as is.
    let (mut config, config_path, pairing_key) = (config, config_path, pairing_key);
    if config.mode == "turbo" {
        config.mode = "approve".to_string();
        config.turbo_until = None;
        let _ = save_config(&config_path, &config);
        println!("Turbo does not survive a restart, mode is back to Approve.");
    }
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
        agent_dir: dir.clone(),
        csrf_token: random_hex(16).unwrap_or_else(|_| "csrf-unavailable".to_string()),
        pairing_key,
        auth_failures: 0,
        auth_locked_until: None,
        recent_log: Vec::new(),
        pending: Vec::new(),
        frame_buffer: None,
        watch_until: None,
        watch_running: false,
        session_approved_tools: std::collections::HashSet::new(),
        next_approval_id: 1,
        tunnel_url: None,
        tunnel_status: "starting".to_string(),
        tunnel_child: std::sync::Arc::new(Mutex::new(None)),
    }));

    // Loopback only. Remote access arrives through the Cloudflare Quick
    // Tunnel, which proxies to this address from the same machine, and
    // the host guard keeps tunnel traffic on /v1/* only.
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
    {
        let state = state.clone();
        std::thread::spawn(move || tunnel::supervise(state));
    }

    for request in server.incoming_requests() {
        let state = state.clone();
        std::thread::spawn(move || handle(&state, request));
    }
}
