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
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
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
    let mut probe = Command::new(tailscale_program());
    crate::console::no_window(&mut probe);
    let mut child = probe
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let deadline = Instant::now() + Duration::from_secs(5);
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

pub(crate) fn reprobe_tailscale(state_mutex: &Arc<Mutex<State>>) {
    // Honest labels: "not detected" only when the CLI is absent.
    // A present CLI that errors or needs login says so, instead
    // of looking identical to a missing install. Status JSON is
    // parsed even on a nonzero exit: NeedsLogin prints it.
    let (dns, label) = match run_tailscale(&["status", "--json"]) {
        Ok(out) => match serde_json::from_slice::<serde_json::Value>(&out.stdout) {
            Ok(parsed) => parse_tailscale_status(&parsed),
            Err(_) if out.status.success() => (None, "probe error: bad status output".to_string()),
            Err(_) => (
                None,
                format!("probe error: tailscale exited {}", out.status),
            ),
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (None, "not detected".to_string()),
        Err(e) => (None, format!("probe error: {e}")),
    };
    let port = state_mutex.lock().unwrap().port;
    let serve = run_tailscale(&["serve", "status"])
        .ok()
        .filter(|out| out.status.success())
        .map(|out| serve_mentions_port(&String::from_utf8_lossy(&out.stdout), port));
    let mut state = state_mutex.lock().unwrap();
    state.tailscale_dns = dns;
    state.tailscale_state = label;
    state.tailscale_serve = serve;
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
    use super::{parse_tailscale_status, parse_tunnel_url, serve_mentions_port};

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
    fn rejects_other_urls() {
        assert_eq!(parse_tunnel_url("see https://example.com/x"), None);
        assert_eq!(parse_tunnel_url("no url here"), None);
    }
}
