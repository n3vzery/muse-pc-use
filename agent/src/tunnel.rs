//! Cloudflare Quick Tunnel transport (v0.2.0).
//!
//! The agent runs cloudflared itself, outbound only, and gets a public
//! https://<random>.trycloudflare.com address that proxies to the local
//! API. No Cloudflare account, no open ports. The dashboard is never
//! exposed through the tunnel: main.rs rejects non-/v1/ paths for any
//! request that arrives with a non-local Host or Cloudflare headers.
//!
//! cloudflared is pinned to one official release and verified by SHA-256
//! before it is ever executed. The URL changes on every tunnel restart,
//! that is a Quick Tunnel property, not a bug. A stable own relay is the
//! planned replacement, see ROADMAP.md.

use sha2::{Digest, Sha256};
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::State;

pub const CLOUDFLARED_VERSION: &str = "2026.12.0";
pub const CLOUDFLARED_URL: &str = "https://github.com/cloudflare/cloudflared/releases/download/2026.12.0/cloudflared-windows-amd64.exe";
/// SHA-256 of the official 2026.12.0 cloudflared-windows-amd64.exe asset,
/// verified against the downloaded file before pinning.
pub const CLOUDFLARED_SHA256: &str =
    "d0e5ea55d46d0d28e5b55029f5a960b08751594634eb75e43652aeeb0082bcba";

fn sha256_file(path: &Path) -> Result<String, String> {
    let mut file =
        std::fs::File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf).map_err(|e| format!("read: {e}"))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(crate::hex(&hasher.finalize()))
}

/// Path to a verified cloudflared binary next to the agent config,
/// downloading the pinned release first when missing or mismatched.
fn ensure_cloudflared(agent_dir: &Path) -> Result<PathBuf, String> {
    let target = agent_dir.join("cloudflared.exe");
    if target.exists() {
        match sha256_file(&target) {
            Ok(hash) if hash == CLOUDFLARED_SHA256 => return Ok(target),
            _ => {
                // Wrong or corrupt binary: never execute it, replace it.
                let _ = std::fs::remove_file(&target);
            }
        }
    }
    download_cloudflared(agent_dir, &target)?;
    let hash = sha256_file(&target)?;
    if hash != CLOUDFLARED_SHA256 {
        let _ = std::fs::remove_file(&target);
        return Err(format!(
            "cloudflared SHA-256 mismatch, expected {CLOUDFLARED_SHA256}, got {hash}"
        ));
    }
    Ok(target)
}

#[cfg(windows)]
fn download_cloudflared(agent_dir: &Path, target: &Path) -> Result<(), String> {
    // No HTTP client crate in the agent; PowerShell is already a hard
    // dependency for run_command. The URL is a compile-time constant and
    // the result is hash-verified before execution.
    let temp = agent_dir.join("cloudflared-download.tmp");
    let script = format!(
        "Invoke-WebRequest -Uri '{}' -OutFile '{}'",
        CLOUDFLARED_URL,
        temp.display().to_string().replace('\'', "''")
    );
    let mut download = Command::new("powershell.exe");
    crate::console::no_window(&mut download);
    let mut child = download
        .args(["-WindowStyle", "Hidden", "-NoProfile", "-NonInteractive", "-Command", &script])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("start download: {e}"))?;
    let deadline = std::time::Instant::now() + Duration::from_secs(300);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                if !status.success() {
                    let _ = std::fs::remove_file(&temp);
                    return Err(format!("cloudflared download failed: {status}"));
                }
                break;
            }
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = std::fs::remove_file(&temp);
                    return Err("cloudflared download timed out".to_string());
                }
                std::thread::sleep(Duration::from_millis(250));
            }
            Err(e) => return Err(format!("download wait: {e}")),
        }
    }
    std::fs::rename(&temp, target).map_err(|e| format!("install cloudflared: {e}"))
}

#[cfg(not(windows))]
fn download_cloudflared(_agent_dir: &Path, _target: &Path) -> Result<(), String> {
    Err("tunnel is Windows only".to_string())
}

/// Extract a https://<name>.trycloudflare.com URL from a cloudflared
/// output line, if present.
pub fn parse_tunnel_url(line: &str) -> Option<String> {
    let start = line.find("https://")?;
    let rest = &line[start..];
    let end = rest
        .find(|c: char| c.is_whitespace() || c == '|' || c == '"' || c == '\'')
        .unwrap_or(rest.len());
    let url = &rest[..end];
    let host = url.strip_prefix("https://")?;
    if host.ends_with(".trycloudflare.com") && !host.contains('/') {
        Some(url.to_string())
    } else {
        None
    }
}

fn set_status(state_mutex: &Arc<Mutex<State>>, status: &str, url: Option<String>) {
    let mut state = state_mutex.lock().unwrap();
    state.tunnel_status = status.to_string();
    state.tunnel_url = url;
}

/// How often the dashboard Tailscale checklist re-checks. The
/// startup probe in server.rs runs once; without a re-probe a user
/// who installs or logs into Tailscale after starting the agent
/// saw "not detected, restart the agent" forever. The tunnel
/// supervisor thread already runs for the agent lifetime, so the
/// re-probe rides it: no new thread, no server.rs change.
pub const TAILSCALE_REPROBE_SECS: u64 = 60;

/// Parse `tailscale status --json` into (MagicDNS name, backend
/// state). Pure, unit tested.
pub fn parse_tailscale_status(json: &serde_json::Value) -> (Option<String>, String) {
    let dns = json
        .get("Self")
        .and_then(|v| v.get("DNSName"))
        .and_then(|v| v.as_str())
        .map(|d| d.trim_end_matches('.').to_string())
        .filter(|d| !d.is_empty());
    let backend = json
        .get("BackendState")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown")
        .to_string();
    (dns, backend)
}

/// Does `tailscale serve status` output publish this agent port?
/// Pure, unit tested.
pub fn serve_mentions_port(status_text: &str, port: u16) -> bool {
    status_text.contains(&format!("127.0.0.1:{port}"))
}

/// Tailscale CLI location. The Windows installer does not
/// always put tailscale.exe on PATH for the agent process, so
/// probe the absolute install path first and fall back to PATH.
fn tailscale_program() -> PathBuf {
    #[cfg(windows)]
    {
        let absolute = PathBuf::from(r"C:\Program Files\Tailscale\tailscale.exe");
        if absolute.exists() {
            return absolute;
        }
    }
    PathBuf::from("tailscale")
}

/// Run a tailscale probe with a deadline: a hung CLI must not
/// stall the tunnel supervisor loop that rides this thread.
fn run_tailscale(args: &[&str]) -> std::io::Result<std::process::Output> {
    run_tailscale_timeout(args, Duration::from_secs(5))
}

fn run_tailscale_timeout(args: &[&str], budget: Duration) -> std::io::Result<std::process::Output> {
    let mut probe = Command::new(tailscale_program());
    crate::console::no_window(&mut probe);
    let mut child = probe
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let deadline = Instant::now() + budget;
    loop {
        match child.try_wait()? {
            Some(_) => return child.wait_with_output(),
            None if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "tailscale probe timed out",
                ));
            }
            None => std::thread::sleep(Duration::from_millis(50)),
        }
    }
}

/// What `tailscale serve status` says about port 443.
#[derive(Debug, Clone, PartialEq)]
pub enum ServeClass {
    /// 443 proxies to this agent port.
    Ours,
    /// No 443 handler at all: the mapping is gone.
    Missing,
    /// 443 is taken by something else. Self-heal must never
    /// steal it; the owner decides.
    Conflict(String),
    /// Probe failed or output unparseable: do nothing.
    Unknown,
}

/// Minimum spacing between self-heal attempts.
pub const SERVE_HEAL_MIN_INTERVAL_SECS: u64 = 300;

/// Latch file: once Serve has published this agent, the fact is
/// remembered across agent restarts, so a mapping lost while
/// the agent was down still heals on the next start. Without
/// the latch the agent could not tell "never set up" (owner
/// has not run the serve command yet, do not surprise them)
/// from "was working, mapping vanished" (heal it).
pub fn serve_seen_flag(agent_dir: &Path) -> PathBuf {
    agent_dir.join("tailscale-serve-seen.flag")
}

/// Clear label for a backend state, for dashboard, health and
/// doctor. The raw BackendState alone ("NeedsLogin", "Stopped")
/// read as noise; the label says what is wrong and whose move
/// it is. Pure, unit tested.
pub fn backend_label(backend: &str) -> String {
    match backend {
        "Running" => "Running".to_string(),
        "NeedsLogin" => "logged out (NeedsLogin): log in to Tailscale on this PC".to_string(),
        "Stopped" => "tailscaled stopped (Stopped): start Tailscale on this PC; \
                      starting the service needs admin, the agent cannot do it"
            .to_string(),
        "NeedsMachineAuth" => {
            "waiting for machine approval in the Tailscale admin console".to_string()
        }
        "Starting" | "NoState" => format!("tailscaled starting ({backend})"),
        other => format!("tailscale state: {other}"),
    }
}

/// Is this CLI failure the tailscaled service being down, as
/// opposed to Tailscale not being installed at all? Pure.
pub fn tailscaled_down(stderr: &str) -> bool {
    let text = stderr.to_lowercase();
    text.contains("failed to connect to local tailscaled")
        || text.contains("tailscale is not running")
        || text.contains("tailscaled is not running")
}

pub const TAILSCALED_DOWN_LABEL: &str = "tailscaled not running (service down): \
    start the Tailscale service on this PC, that needs admin; \
    the agent cannot start it without admin rights";

/// Classify `tailscale serve status --json`. Pure, unit tested.
pub fn parse_serve_json(json: &serde_json::Value, port: u16) -> ServeClass {
    let ours = format!("http://127.0.0.1:{port}");
    let mut conflict: Option<String> = None;
    if let Some(web) = json.get("Web").and_then(|v| v.as_object()) {
        for (host, site) in web {
            if !host.ends_with(":443") {
                continue;
            }
            if let Some(handlers) = site.get("Handlers").and_then(|v| v.as_object()) {
                for (path, handler) in handlers {
                    let proxy = handler.get("Proxy").and_then(|v| v.as_str()).unwrap_or("");
                    if proxy.trim_end_matches('/') == ours {
                        return ServeClass::Ours;
                    }
                    conflict = Some(format!(
                        "443 {path} proxies to {}",
                        if proxy.is_empty() {
                            "a non-proxy handler"
                        } else {
                            proxy
                        }
                    ));
                }
            }
        }
    }
    if let Some(tcp) = json.get("TCP").and_then(|v| v.as_object()) {
        if let Some(entry) = tcp.get("443") {
            if let Some(forward) = entry.get("TCPForward").and_then(|v| v.as_str()) {
                if forward == format!("127.0.0.1:{port}") {
                    return ServeClass::Ours;
                }
                conflict = Some(format!("443 forwards TCP to {forward}"));
            } else if conflict.is_none()
                && entry.get("HTTPS").and_then(|v| v.as_bool()) != Some(true)
            {
                conflict = Some("443 is configured for a non-HTTPS handler".to_string());
            }
        }
    }
    match conflict {
        Some(detail) => ServeClass::Conflict(detail),
        None => ServeClass::Missing,
    }
}

/// Classify plain `tailscale serve status` text, the fallback
/// when --json is unavailable. Pure, unit tested.
pub fn parse_serve_text(text: &str, port: u16) -> ServeClass {
    if serve_mentions_port(text, port) {
        return ServeClass::Ours;
    }
    let lower = text.to_lowercase();
    if lower.contains("no serve config") || text.trim().is_empty() {
        return ServeClass::Missing;
    }
    if lower.contains("proxy") || lower.contains("https://") {
        return ServeClass::Conflict(
            "443 serves something else (see tailscale serve status)".to_string(),
        );
    }
    ServeClass::Unknown
}

#[derive(Debug, Clone, PartialEq)]
pub enum HealDecision {
    Heal,
    AlreadyOurs,
    Conflict(String),
    NeverSeen,
    NotRunning,
    RateLimited,
    Unknown,
}

/// Self-heal gate, pure and unit tested: heal only a mapping
/// that was seen working before, only while Tailscale is
/// Running, never over a 443 conflict, at most once per
/// SERVE_HEAL_MIN_INTERVAL_SECS.
pub fn heal_decision(
    backend: &str,
    serve: &ServeClass,
    serve_seen: bool,
    now: u64,
    last_attempt: Option<u64>,
) -> HealDecision {
    match serve {
        ServeClass::Ours => HealDecision::AlreadyOurs,
        ServeClass::Conflict(detail) => HealDecision::Conflict(detail.clone()),
        ServeClass::Unknown => HealDecision::Unknown,
        ServeClass::Missing => {
            if backend != "Running" {
                HealDecision::NotRunning
            } else if !serve_seen {
                HealDecision::NeverSeen
            } else if last_attempt
                .is_some_and(|last| now.saturating_sub(last) < SERVE_HEAL_MIN_INTERVAL_SECS)
            {
                HealDecision::RateLimited
            } else {
                HealDecision::Heal
            }
        }
    }
}

pub struct TailscaleProbe {
    pub dns: Option<String>,
    pub backend: String,
    pub label: String,
    pub serve: ServeClass,
}

/// One probe round: status plus serve classification. No state
/// lock held across CLI calls, every call deadline-bounded.
pub fn probe_once(port: u16) -> TailscaleProbe {
    let (dns, backend, label) = match run_tailscale(&["status", "--json"]) {
        Ok(out) => match serde_json::from_slice::<serde_json::Value>(&out.stdout) {
            Ok(parsed) => {
                let (dns, backend) = parse_tailscale_status(&parsed);
                let label = backend_label(&backend);
                (dns, backend, label)
            }
            Err(_) => {
                let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
                if tailscaled_down(&stderr) {
                    (None, "Down".to_string(), TAILSCALED_DOWN_LABEL.to_string())
                } else if out.status.success() {
                    (
                        None,
                        "Unknown".to_string(),
                        "probe error: bad status output".to_string(),
                    )
                } else {
                    (
                        None,
                        "Unknown".to_string(),
                        format!(
                            "probe error: tailscale exited {}: {}",
                            out.status,
                            stderr.trim().chars().take(160).collect::<String>()
                        ),
                    )
                }
            }
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            (None, "NotInstalled".to_string(), "not detected".to_string())
        }
        Err(e) => (None, "Unknown".to_string(), format!("probe error: {e}")),
    };
    let serve = if backend == "Running" {
        match run_tailscale(&["serve", "status", "--json"]) {
            Ok(out) if out.status.success() => {
                match serde_json::from_slice::<serde_json::Value>(&out.stdout) {
                    Ok(parsed) => parse_serve_json(&parsed, port),
                    Err(_) => parse_serve_text(&String::from_utf8_lossy(&out.stdout), port),
                }
            }
            Ok(out) => {
                let stderr = String::from_utf8_lossy(&out.stderr);
                if tailscaled_down(&stderr) {
                    ServeClass::Unknown
                } else {
                    // Older CLI without serve --json: text form.
                    match run_tailscale(&["serve", "status"]) {
                        Ok(text_out) if text_out.status.success() => {
                            parse_serve_text(&String::from_utf8_lossy(&text_out.stdout), port)
                        }
                        _ => ServeClass::Unknown,
                    }
                }
            }
            Err(_) => ServeClass::Unknown,
        }
    } else {
        ServeClass::Unknown
    };
    TailscaleProbe {
        dns,
        backend,
        label,
        serve,
    }
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub(crate) fn reprobe_tailscale(state_mutex: &Arc<Mutex<State>>) {
    let (port, agent_dir, seen_before, last_heal) = {
        let state = state_mutex.lock().unwrap();
        (
            state.port,
            state.agent_dir.clone(),
            state.tailscale_serve_seen || serve_seen_flag(&state.agent_dir).exists(),
            state.tailscale_last_heal_unix.or_else(|| {
                // Rate limit survives agent restarts: last
                // attempt time is persisted next to the latch.
                std::fs::read_to_string(state.agent_dir.join("tailscale-heal.flag"))
                    .ok()
                    .and_then(|text| text.trim().parse::<u64>().ok())
            }),
        )
    };
    let probe = probe_once(port);
    // Latch first: seeing our mapping once arms self-heal for
    // every later disappearance, across restarts via the flag.
    let mut serve_seen = seen_before;
    if probe.serve == ServeClass::Ours && !serve_seen {
        serve_seen = true;
        let _ = crate::watchdog::write_flag_atomic(
            &serve_seen_flag(&agent_dir),
            &format!("{}\n", now_unix()),
        );
    }
    let now = now_unix();
    let decision = heal_decision(&probe.backend, &probe.serve, serve_seen, now, last_heal);
    let mut serve_class = probe.serve.clone();
    let mut heal_status: Option<String> = None;
    match &decision {
        HealDecision::Heal => {
            // Fixed argv, no shell, the one command the owner
            // ran by hand at setup. Rate-limited above.
            let _ = crate::watchdog::write_flag_atomic(
                &agent_dir.join("tailscale-heal.flag"),
                &format!("{now}\n"),
            );
            {
                let mut state = state_mutex.lock().unwrap();
                state.tailscale_last_heal_unix = Some(now);
                state.tailscale_heal_status = "serve mapping gone, re-publishing".to_string();
            }
            let origin = format!("http://127.0.0.1:{port}");
            let result =
                run_tailscale_timeout(&["serve", "--bg", &origin], Duration::from_secs(15));
            match result {
                Ok(out) if out.status.success() => {
                    let verify = probe_once(port);
                    serve_class = verify.serve;
                    heal_status = Some(if serve_class == ServeClass::Ours {
                        format!("serve mapping was gone, self-healed at {now}")
                    } else {
                        "serve self-heal ran but mapping still missing, will retry".to_string()
                    });
                }
                Ok(out) => {
                    heal_status = Some(format!(
                        "serve self-heal failed: tailscale exited {} {}",
                        out.status,
                        String::from_utf8_lossy(&out.stderr).trim()
                    ));
                }
                Err(e) => {
                    heal_status = Some(format!("serve self-heal failed: {e}"));
                }
            }
        }
        HealDecision::Conflict(detail) => {
            heal_status = Some(format!(
                "serve conflict: {detail}; left alone, owner decides"
            ));
        }
        _ => {}
    }
    let mut state = state_mutex.lock().unwrap();
    state.tailscale_dns = probe.dns;
    state.tailscale_state = probe.label;
    state.tailscale_backend = probe.backend;
    state.tailscale_serve = match &serve_class {
        ServeClass::Ours => Some(true),
        ServeClass::Missing | ServeClass::Conflict(_) => Some(false),
        ServeClass::Unknown => None,
    };
    state.tailscale_serve_seen = serve_seen;
    state.tailscale_serve_conflict = match &serve_class {
        ServeClass::Conflict(detail) => Some(detail.clone()),
        _ => None,
    };
    if let Some(status) = heal_status {
        // A standing conflict re-reports every minute; log the
        // transition, not the repetition.
        if state.tailscale_heal_status != status {
            state.log("tailscale", "serve self-heal", &status);
        }
        state.tailscale_heal_status = status;
    } else if !matches!(serve_class, ServeClass::Conflict(_))
        && state.tailscale_heal_status.starts_with("serve conflict")
    {
        state.tailscale_heal_status = String::new();
    }
}

/// Doctor view: same probe, no heal attempt (doctor reports,
/// the running agent heals), latch read from disk.
pub fn doctor_tailscale(port: u16, agent_dir: &Path) -> serde_json::Value {
    let probe = probe_once(port);
    let serve_seen = serve_seen_flag(agent_dir).exists();
    let (serve, conflict) = match &probe.serve {
        ServeClass::Ours => (serde_json::json!(true), serde_json::Value::Null),
        ServeClass::Missing => (serde_json::json!(false), serde_json::Value::Null),
        ServeClass::Conflict(detail) => (serde_json::json!(false), serde_json::json!(detail)),
        ServeClass::Unknown => (serde_json::Value::Null, serde_json::Value::Null),
    };
    let fix = match probe.backend.as_str() {
        "Running" => match &probe.serve {
            ServeClass::Ours => "none, Serve publishes this agent",
            ServeClass::Missing if serve_seen => {
                "mapping was seen before and is gone: the running agent self-heals within a minute, or run tailscale serve --bg http://127.0.0.1:PORT by hand"
            }
            ServeClass::Missing => {
                "run tailscale serve --bg http://127.0.0.1:PORT once on this PC"
            }
            ServeClass::Conflict(_) => {
                "443 is taken by another handler; the agent will not steal it, free it or accept the other handler"
            }
            ServeClass::Unknown => "check tailscale serve status on this PC",
        },
        "NeedsLogin" => "log in to Tailscale on this PC",
        "Down" | "Stopped" => {
            "start the Tailscale service on this PC (needs admin); the agent cannot start it without admin rights"
        }
        "NotInstalled" => "install Tailscale and log in on this PC",
        _ => "check Tailscale on this PC",
    };
    serde_json::json!({
        "state": probe.label,
        "backend": probe.backend,
        "dns": probe.dns,
        "serve": serve,
        "serve_seen": serve_seen,
        "serve_conflict": conflict,
        "fix": fix.replace("PORT", &port.to_string()),
    })
}

fn maybe_reprobe_tailscale(state_mutex: &Arc<Mutex<State>>, last: &mut Instant) {
    if last.elapsed() >= Duration::from_secs(TAILSCALE_REPROBE_SECS) {
        *last = Instant::now();
        reprobe_tailscale(state_mutex);
    }
}

/// Supervisor thread: keeps the quick tunnel up while it is enabled in
/// config, restarts it with backoff when cloudflared exits, and kills it
/// when the dashboard toggle turns it off.
pub fn supervise(state_mutex: Arc<Mutex<State>>) {
    let backoffs = [2u64, 5, 10, 30, 60];
    let mut attempt = 0usize;
    // Startup probe already ran in server.rs; first re-probe one
    // interval in, then every interval for the agent lifetime.
    let mut last_tailscale_probe = Instant::now();
    loop {
        let (enabled, port, agent_dir, child_slot) = {
            let state = state_mutex.lock().unwrap();
            (
                state.config.tunnel_enabled,
                state.port,
                state.agent_dir.clone(),
                state.tunnel_child.clone(),
            )
        };
        if !enabled {
            set_status(&state_mutex, "off", None);
            maybe_reprobe_tailscale(&state_mutex, &mut last_tailscale_probe);
            std::thread::sleep(Duration::from_secs(1));
            continue;
        }
        set_status(
            &state_mutex,
            &format!("starting cloudflared {CLOUDFLARED_VERSION}"),
            None,
        );
        let binary = match ensure_cloudflared(&agent_dir) {
            Ok(path) => path,
            Err(message) => {
                set_status(&state_mutex, &format!("error: {message}"), None);
                std::thread::sleep(Duration::from_secs(backoffs[attempt.min(4)]));
                attempt += 1;
                continue;
            }
        };
        let origin = format!("http://127.0.0.1:{port}");
        let mut tunnel_cmd = Command::new(&binary);
        crate::console::no_window(&mut tunnel_cmd);
        let spawned = tunnel_cmd
            .args(["tunnel", "--url", &origin, "--no-autoupdate"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn();
        let mut child = match spawned {
            Ok(child) => child,
            Err(e) => {
                set_status(
                    &state_mutex,
                    &format!("error: start cloudflared: {e}"),
                    None,
                );
                std::thread::sleep(Duration::from_secs(backoffs[attempt.min(4)]));
                attempt += 1;
                continue;
            }
        };
        #[cfg(windows)]
        crate::win::assign_kill_on_close(child.id());
        // cloudflared prints the URL to stderr; stdout is drained too so
        // neither pipe can block the child.
        let stderr = child.stderr.take();
        let stdout = child.stdout.take();
        if let Some(out) = stdout {
            std::thread::spawn(move || for _ in BufReader::new(out).lines() {});
        }
        {
            let mut slot = child_slot.lock().unwrap();
            *slot = Some(child);
        }
        if let Some(err) = stderr {
            let state_mutex = state_mutex.clone();
            std::thread::spawn(move || {
                for line in BufReader::new(err).lines().map_while(Result::ok) {
                    if let Some(url) = parse_tunnel_url(&line) {
                        println!("Tunnel URL: {url}");
                        set_status(&state_mutex, "on", Some(url));
                    }
                }
            });
        }
        // Wait for exit, or for the toggle to kill the child.
        loop {
            let exited = {
                let mut slot = child_slot.lock().unwrap();
                match slot.as_mut() {
                    Some(child) => match child.try_wait() {
                        Ok(Some(_)) => {
                            *slot = None;
                            true
                        }
                        Ok(None) => false,
                        Err(_) => {
                            *slot = None;
                            true
                        }
                    },
                    None => true,
                }
            };
            if exited {
                break;
            }
            maybe_reprobe_tailscale(&state_mutex, &mut last_tailscale_probe);
            std::thread::sleep(Duration::from_millis(500));
        }
        let still_enabled = state_mutex.lock().unwrap().config.tunnel_enabled;
        if still_enabled {
            set_status(&state_mutex, "restarting", None);
            std::thread::sleep(Duration::from_secs(backoffs[attempt.min(4)]));
            attempt += 1;
        } else {
            attempt = 0;
        }
    }
}

/// Kill the running cloudflared, if any. Used by the dashboard toggle.
pub fn stop(child_slot: &Arc<Mutex<Option<Child>>>) {
    let mut slot = child_slot.lock().unwrap();
    if let Some(mut child) = slot.take() {
        let _ = child.kill();
        let _ = child.wait();
    }
}

#[cfg(test)]
mod tests {
    use super::{
        backend_label, heal_decision, parse_serve_json, parse_serve_text, parse_tailscale_status,
        parse_tunnel_url, serve_mentions_port, tailscaled_down, HealDecision, ServeClass,
    };

    #[test]
    fn parses_quick_tunnel_url() {
        let line = "2026-12-15T00:00:00Z INF |  https://quiet-marble-otter.trycloudflare.com  |";
        assert_eq!(
            parse_tunnel_url(line).as_deref(),
            Some("https://quiet-marble-otter.trycloudflare.com")
        );
    }

    #[test]
    fn tailscale_status_parsing() {
        let json = serde_json::json!({
            "BackendState": "Running",
            "Self": {"DNSName": "pc.tail1234.ts.net."}
        });
        assert_eq!(
            parse_tailscale_status(&json),
            (
                Some("pc.tail1234.ts.net".to_string()),
                "Running".to_string()
            )
        );
        let empty = serde_json::json!({"BackendState": "NeedsLogin", "Self": {}});
        assert_eq!(
            parse_tailscale_status(&empty),
            (None, "NeedsLogin".to_string())
        );
        assert!(serve_mentions_port(
            "https://pc.ts.net -> http://127.0.0.1:8765",
            8765
        ));
        assert!(!serve_mentions_port(
            "https://pc.ts.net -> http://127.0.0.1:9999",
            8765
        ));
    }

    #[test]
    fn serve_classification_json_and_text() {
        let ours = serde_json::json!({
            "TCP": {"443": {"HTTPS": true}},
            "Web": {"pc.tail.ts.net:443": {"Handlers": {"/": {"Proxy": "http://127.0.0.1:8765"}}}}
        });
        assert_eq!(parse_serve_json(&ours, 8765), ServeClass::Ours);
        assert_eq!(
            parse_serve_json(&serde_json::json!({}), 8765),
            ServeClass::Missing
        );
        let other = serde_json::json!({
            "Web": {"pc.tail.ts.net:443": {"Handlers": {"/": {"Proxy": "http://127.0.0.1:9999"}}}}
        });
        match parse_serve_json(&other, 8765) {
            ServeClass::Conflict(detail) => assert!(detail.contains("9999"), "{detail}"),
            other => panic!("expected conflict, got {other:?}"),
        }
        // A handler on another port is not a 443 conflict.
        let other_port = serde_json::json!({
            "Web": {"pc.tail.ts.net:8443": {"Handlers": {"/": {"Proxy": "http://127.0.0.1:9999"}}}}
        });
        assert_eq!(parse_serve_json(&other_port, 8765), ServeClass::Missing);
        assert_eq!(
            parse_serve_text("https://pc.ts.net -> http://127.0.0.1:8765", 8765),
            ServeClass::Ours
        );
        assert_eq!(
            parse_serve_text("No serve config", 8765),
            ServeClass::Missing
        );
        assert!(matches!(
            parse_serve_text("https://pc.ts.net -> http://127.0.0.1:9999", 8765),
            ServeClass::Conflict(_)
        ));
    }

    #[test]
    fn heal_gate_latch_conflict_and_rate_limit() {
        let missing = ServeClass::Missing;
        // Never seen: first setup stays the owner's command.
        assert_eq!(
            heal_decision("Running", &missing, false, 1000, None),
            HealDecision::NeverSeen
        );
        // Seen and gone while Running: heal.
        assert_eq!(
            heal_decision("Running", &missing, true, 1000, None),
            HealDecision::Heal
        );
        // Rate limit: one attempt per five minutes.
        assert_eq!(
            heal_decision("Running", &missing, true, 1100, Some(1000)),
            HealDecision::RateLimited
        );
        assert_eq!(
            heal_decision("Running", &missing, true, 1300, Some(1000)),
            HealDecision::Heal
        );
        // Logged out or down: no heal attempt into a dead CLI.
        assert_eq!(
            heal_decision("NeedsLogin", &missing, true, 1000, None),
            HealDecision::NotRunning
        );
        // Conflict is never stolen, latch or not.
        let conflict = ServeClass::Conflict("443 proxies elsewhere".to_string());
        assert!(matches!(
            heal_decision("Running", &conflict, true, 1000, None),
            HealDecision::Conflict(_)
        ));
        assert_eq!(
            heal_decision("Running", &ServeClass::Ours, true, 1000, None),
            HealDecision::AlreadyOurs
        );
    }

    #[test]
    fn down_and_logged_out_labels_are_clear() {
        assert!(backend_label("NeedsLogin").contains("logged out"));
        assert!(backend_label("Stopped").contains("needs admin"));
        assert_eq!(backend_label("Running"), "Running");
        assert!(tailscaled_down(
            "failed to connect to local tailscaled; is Tailscale running?"
        ));
        assert!(!tailscaled_down("some other error"));
    }

    #[test]
    fn rejects_other_urls() {
        assert_eq!(parse_tunnel_url("see https://example.com/x"), None);
        assert_eq!(parse_tunnel_url("no url here"), None);
    }
}
