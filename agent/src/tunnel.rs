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
use std::time::Duration;

use crate::State;

pub const CLOUDFLARED_VERSION: &str = "2026.12.0";
pub const CLOUDFLARED_URL: &str = "https://github.com/cloudflare/cloudflared/releases/download/2026.12.0/cloudflared-windows-amd64.exe";
/// SHA-256 of the official 2026.12.0 cloudflared-windows-amd64.exe asset,
/// verified against the downloaded file before pinning.
pub const CLOUDFLARED_SHA256: &str =
    "d0e5ea55d46d0d28e5b55029f5a960b08751594634eb75e43652aeeb0082bcba";

fn sha256_file(path: &Path) -> Result<String, String> {
    let mut file = std::fs::File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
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
    let mut child = Command::new("powershell.exe")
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

/// Supervisor thread: keeps the quick tunnel up while it is enabled in
/// config, restarts it with backoff when cloudflared exits, and kills it
/// when the dashboard toggle turns it off.
pub fn supervise(state_mutex: Arc<Mutex<State>>) {
    let backoffs = [2u64, 5, 10, 30, 60];
    let mut attempt = 0usize;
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
            std::thread::sleep(Duration::from_secs(1));
            continue;
        }
        set_status(&state_mutex, &format!("starting cloudflared {CLOUDFLARED_VERSION}"), None);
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
        let spawned = Command::new(&binary)
            .args(["tunnel", "--url", &origin, "--no-autoupdate"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn();
        let mut child = match spawned {
            Ok(child) => child,
            Err(e) => {
                set_status(&state_mutex, &format!("error: start cloudflared: {e}"), None);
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
            std::thread::spawn(move || {
                for _ in BufReader::new(out).lines() {}
            });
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
    use super::parse_tunnel_url;

    #[test]
    fn parses_quick_tunnel_url() {
        let line = "2026-12-15T00:00:00Z INF |  https://quiet-marble-otter.trycloudflare.com  |";
        assert_eq!(
            parse_tunnel_url(line).as_deref(),
            Some("https://quiet-marble-otter.trycloudflare.com")
        );
    }

    #[test]
    fn rejects_other_urls() {
        assert_eq!(parse_tunnel_url("see https://example.com/x"), None);
        assert_eq!(parse_tunnel_url("no url here"), None);
    }
}
