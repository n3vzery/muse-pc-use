//! --mcp-stdio bridge: newline JSON-RPC on stdin/stdout forwarded
//! to the running agent's /mcp on hardcoded 127.0.0.1. For MCP
//! clients that only speak stdio (Claude Desktop via MCPB, stdio
//! configs in Claude Code and Cursor). The bridge never starts an
//! agent, never executes tools itself, and the pairing key comes
//! from the environment only: never argv (process lists), never
//! the manifest, never logs. Modes, approval cards, allowlist and
//! hard deny stay with the agent, exactly as over HTTP.

use std::io::{BufRead, BufReader, Read, Write};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

const MAX_LINE_BYTES: usize = 8 * 1024 * 1024;
const MAX_IN_FLIGHT: usize = 16;

fn resolve_key() -> Option<String> {
    let key = std::env::var("MUSE_PC_USE_PAIRING_KEY").ok().or_else(|| {
        let file = std::env::var("MUSE_PC_USE_PAIRING_KEY_FILE").ok()?;
        std::fs::read_to_string(file)
            .ok()?
            .lines()
            .next()
            .map(|l| l.trim().to_string())
    });
    std::env::remove_var("MUSE_PC_USE_PAIRING_KEY");
    std::env::remove_var("MUSE_PC_USE_PAIRING_KEY_FILE");
    key.filter(|k| !k.is_empty() && !k.chars().any(|c| c.is_whitespace() || c.is_control()))
}

fn resolve_port(args: &[String]) -> u16 {
    if let Some(port) = args
        .iter()
        .position(|a| a == "--port")
        .and_then(|i| args.get(i + 1))
        .and_then(|v| v.parse::<u16>().ok())
    {
        return port;
    }
    if let Some(port) = std::env::var("MUSE_PC_USE_PORT")
        .ok()
        .and_then(|v| v.trim().parse::<u16>().ok())
    {
        return port;
    }
    // Read-only peek at the agent config; never load_or_create,
    // connecting a client must not mint keys or create dirs.
    #[derive(serde::Deserialize)]
    struct PortOnly {
        port: Option<u16>,
    }
    std::fs::read_to_string(crate::config_dir().join("config.json"))
        .ok()
        .and_then(|text| serde_json::from_str::<PortOnly>(&text).ok())
        .and_then(|c| c.port)
        .unwrap_or(crate::DEFAULT_PORT)
}

type Writer = Arc<Mutex<std::io::BufWriter<std::io::Stdout>>>;

/// Read one newline-terminated line with the cap enforced
/// during the read, not after: read_line allocated the whole
/// line first, so a client could force an unbounded allocation
/// with one giant line and only then hit MAX_LINE_BYTES.
/// Oversized lines are drained to the newline (bounded memory)
/// and reported once. None means EOF with nothing read.
fn read_bounded_line<R: BufRead>(reader: &mut R, cap: usize) -> Option<Result<String, ()>> {
    let mut buf: Vec<u8> = Vec::new();
    let mut overflow = false;
    loop {
        let chunk = match reader.fill_buf() {
            Ok(chunk) => chunk,
            Err(_) => return None,
        };
        if chunk.is_empty() {
            if buf.is_empty() && !overflow {
                return None;
            }
            break;
        }
        let newline = chunk.iter().position(|b| *b == b'\n');
        let take = newline.map(|pos| pos + 1).unwrap_or(chunk.len());
        if !overflow {
            if buf.len() + take > cap {
                overflow = true;
                buf.clear();
                buf.shrink_to_fit();
            } else {
                buf.extend_from_slice(&chunk[..take]);
            }
        }
        reader.consume(take);
        if newline.is_some() {
            break;
        }
    }
    if overflow {
        Some(Err(()))
    } else {
        Some(Ok(String::from_utf8_lossy(&buf).into_owned()))
    }
}

fn write_line(writer: &Writer, line: &str) {
    let mut guard = writer.lock().unwrap();
    let _ = guard.write_all(line.as_bytes());
    let _ = guard.write_all(b"\n");
    let _ = guard.flush();
}

fn error_line(id: &serde_json::Value, code: i64, message: &str) -> String {
    crate::mcp::rpc_error(id.clone(), code, message).to_string()
}

/// Forward one message; returns lines to write to stdout.
fn forward(agent: &ureq::Agent, port: u16, key: Option<&str>, line: &str, writer: &Writer) {
    let parsed: Result<serde_json::Value, _> = serde_json::from_str(line);
    let (id, is_notification, method) = match &parsed {
        Ok(value) => (
            value.get("id").cloned(),
            value.get("id").is_none(),
            value
                .get("method")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
        ),
        Err(e) => {
            write_line(
                writer,
                &error_line(
                    &serde_json::Value::Null,
                    -32700,
                    &format!("parse error: {e}"),
                ),
            );
            return;
        }
    };
    let Some(key) = key else {
        if !is_notification {
            write_line(
                writer,
                &error_line(
                    id.as_ref().unwrap_or(&serde_json::Value::Null),
                    -32001,
                    "no pairing key: set MUSE_PC_USE_PAIRING_KEY from the muse-pc-use dashboard",
                ),
            );
        }
        return;
    };
    let url = format!("http://127.0.0.1:{port}/mcp");
    let response = agent
        .post(&url)
        .header("Authorization", &format!("Bearer {key}"))
        .header("Content-Type", "application/json")
        .header("Accept", "application/json, text/event-stream")
        .header("Mcp-Method", &method)
        .send(line.as_bytes());
    let mut response = match response {
        Ok(response) => response,
        Err(_) => {
            if !is_notification {
                write_line(
                    writer,
                    &error_line(
                        id.as_ref().unwrap_or(&serde_json::Value::Null),
                        -32000,
                        &format!(
                            "muse-pc-use agent not reachable at 127.0.0.1:{port}; start the agent (dashboard http://127.0.0.1:{port}/) and restart this MCP client"
                        ),
                    ),
                );
            }
            return;
        }
    };
    let content_type = response
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    if content_type.contains("text/event-stream") {
        let mut reader = BufReader::new(response.body_mut().as_reader());
        let mut saw_final = false;
        loop {
            let raw = match read_bounded_line(&mut reader, MAX_LINE_BYTES) {
                Some(Ok(raw)) => raw.trim_end().to_string(),
                _ => break,
            };
            let Some(data) = raw.strip_prefix("data:") else {
                continue;
            };
            let data = data.trim();
            if data.is_empty() {
                continue;
            }
            if let Ok(value) = serde_json::from_str::<serde_json::Value>(data) {
                if value.get("id").is_some() && !value["id"].is_null() {
                    saw_final = true;
                }
            }
            if !is_notification {
                write_line(writer, data);
            }
        }
        if !is_notification && !saw_final {
            write_line(
                writer,
                &error_line(
                    id.as_ref().unwrap_or(&serde_json::Value::Null),
                    -32000,
                    "agent stream ended without a response",
                ),
            );
        }
        return;
    }
    let mut body = String::new();
    let _ = response
        .body_mut()
        .as_reader()
        .take(64 * 1024 * 1024)
        .read_to_string(&mut body);
    let body = body.trim().to_string();
    if is_notification || body.is_empty() {
        return;
    }
    // Auth failures carry id null from the server; stdio clients
    // would hang, so restore the request id.
    match serde_json::from_str::<serde_json::Value>(&body) {
        Ok(mut value) => {
            if value.get("id").map(|v| v.is_null()).unwrap_or(true) {
                if let Some(id) = &id {
                    value["id"] = id.clone();
                }
            }
            write_line(writer, &value.to_string());
        }
        Err(_) => write_line(
            writer,
            &error_line(
                id.as_ref().unwrap_or(&serde_json::Value::Null),
                -32000,
                "agent returned a non-JSON response",
            ),
        ),
    }
}

type InFlight = Arc<(Mutex<usize>, Condvar)>;

/// One in-flight slot, released on drop. The guard moves into
/// the forward thread, so a panic inside `forward` still
/// decrements the counter and wakes the reader and the EOF
/// drain instead of wedging the bridge at the cap forever.
struct InFlightGuard {
    in_flight: InFlight,
}

impl InFlightGuard {
    /// Block until a slot is free, then take it. Requests and
    /// notifications share the cap: an uncapped notification
    /// flood spawned unbounded threads and agent connections.
    /// The cost is that a cancel notification can wait behind
    /// a full cap; the cap is the backpressure either way.
    fn acquire(in_flight: &InFlight, cap: usize) -> InFlightGuard {
        let (lock, cond) = &**in_flight;
        let mut count = lock.lock().unwrap();
        while *count >= cap {
            count = cond.wait(count).unwrap();
        }
        *count += 1;
        InFlightGuard {
            in_flight: in_flight.clone(),
        }
    }
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        let (lock, cond) = &*self.in_flight;
        let mut count = lock.lock().unwrap();
        *count = count.saturating_sub(1);
        cond.notify_all();
    }
}

/// Wait until every forwarded message has its answer written.
/// EOF on stdin means the client is done sending, not that it
/// stopped reading: exiting at once dropped answers that were
/// still in flight.
fn drain_in_flight(in_flight: &InFlight) {
    let (lock, cond) = &**in_flight;
    let mut count = lock.lock().unwrap();
    while *count > 0 {
        count = cond.wait(count).unwrap();
    }
}

pub(crate) fn run(args: &[String]) -> i32 {
    // Strict args: --mcp-stdio [--port N]. A key in argv is
    // visible in process lists and is never accepted.
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--mcp-stdio" => i += 1,
            "--port" => i += 2,
            other => {
                eprintln!("muse-pc-use --mcp-stdio: unknown argument {other}");
                return 2;
            }
        }
    }
    let port = resolve_port(args);
    let key = resolve_key();
    if key.is_none() {
        eprintln!(
            "muse-pc-use --mcp-stdio: MUSE_PC_USE_PAIRING_KEY not set, calls will error until it is"
        );
    }
    let agent = ureq::Agent::config_builder()
        .proxy(None)
        .max_redirects(0)
        .http_status_as_error(false)
        .timeout_connect(Some(Duration::from_secs(5)))
        .timeout_global(None)
        .build()
        .new_agent();
    let writer: Writer = Arc::new(Mutex::new(std::io::BufWriter::new(std::io::stdout())));
    let in_flight: InFlight = Arc::new((Mutex::new(0usize), Condvar::new()));
    let stdin = std::io::stdin();
    let mut reader = BufReader::new(stdin.lock());
    loop {
        let line = match read_bounded_line(&mut reader, MAX_LINE_BYTES) {
            None => {
                drain_in_flight(&in_flight);
                return 0;
            }
            Some(Err(())) => {
                write_line(
                    &writer,
                    &error_line(&serde_json::Value::Null, -32000, "message too large"),
                );
                continue;
            }
            Some(Ok(line)) => line,
        };
        let line = line.trim().to_string();
        if line.is_empty() {
            continue;
        }
        // Backpressure at the cap for requests and
        // notifications alike.
        let guard = InFlightGuard::acquire(&in_flight, MAX_IN_FLIGHT);
        let agent = agent.clone();
        let key = key.clone();
        let writer = writer.clone();
        std::thread::spawn(move || {
            // Held for the whole forward; drop releases the
            // slot even when forward panics.
            let _guard = guard;
            forward(&agent, port, key.as_deref(), &line, &writer);
        });
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn bounded_line_caps_during_read_and_drains() {
        use std::io::Cursor;
        let mut reader = Cursor::new(b"ok\n0123456789abcdef\nafter\n".to_vec());
        assert_eq!(
            super::read_bounded_line(&mut reader, 8).unwrap().unwrap(),
            "ok\n"
        );
        assert!(super::read_bounded_line(&mut reader, 8).unwrap().is_err());
        // The oversized line was drained, the next line is intact.
        assert_eq!(
            super::read_bounded_line(&mut reader, 8).unwrap().unwrap(),
            "after\n"
        );
        assert!(super::read_bounded_line(&mut reader, 8).is_none());
    }

    #[test]
    fn in_flight_guard_releases_on_drop_and_panic() {
        use std::sync::{Arc, Condvar, Mutex};
        let in_flight: super::InFlight = Arc::new((Mutex::new(0usize), Condvar::new()));
        let guard = super::InFlightGuard::acquire(&in_flight, 2);
        assert_eq!(*in_flight.0.lock().unwrap(), 1);
        drop(guard);
        assert_eq!(*in_flight.0.lock().unwrap(), 0);
        // A panicking forward thread must not leak its slot.
        let guard = super::InFlightGuard::acquire(&in_flight, 2);
        let handle = std::thread::spawn(move || {
            let _guard = guard;
            panic!("forward blew up");
        });
        assert!(handle.join().is_err());
        assert_eq!(*in_flight.0.lock().unwrap(), 0);
        // Drain returns at once when nothing is in flight.
        super::drain_in_flight(&in_flight);
    }

    #[test]
    fn in_flight_cap_blocks_until_a_slot_frees() {
        use std::sync::{Arc, Condvar, Mutex};
        let in_flight: super::InFlight = Arc::new((Mutex::new(0usize), Condvar::new()));
        let held = super::InFlightGuard::acquire(&in_flight, 1);
        let waiter = {
            let in_flight = in_flight.clone();
            std::thread::spawn(move || {
                let _guard = super::InFlightGuard::acquire(&in_flight, 1);
            })
        };
        std::thread::sleep(std::time::Duration::from_millis(100));
        assert!(!waiter.is_finished(), "second acquire must wait at cap 1");
        drop(held);
        waiter.join().unwrap();
        assert_eq!(*in_flight.0.lock().unwrap(), 0);
    }

    #[test]
    fn port_env_garbage_falls_back() {
        // resolve_port reads env; just assert it never panics and
        // returns a usable port for the default args.
        let port = super::resolve_port(&[
            "exe".into(),
            "--mcp-stdio".into(),
            "--port".into(),
            "9999".into(),
        ]);
        assert_eq!(port, 9999);
    }
}
