use crate::*;

/// Self-host relay client: the agent dials OUT to the owner's own
/// relay and long-polls for queued requests, so no inbound port
/// opens on the PC. The token in the agent config is the
/// per-agent relay token, bound to this agent id on the relay;
/// the client token is a different secret and never lives here.
/// The pairing key still travels end to end in Authorization
/// and is checked by this agent, so the relay alone cannot call
/// tools. Relayed requests dispatch with TransportOrigin::Relay
/// and an allowlisted header set, so spoofed Host, Origin or
/// forwarding headers cannot reach the dashboard.
// Relay jobs dispatching at once. A relay (or a client with the
// relay token) must not spawn unbounded threads and tool calls
// in the agent; excess jobs get an honest 503 busy answer and
// the client can retry, instead of queueing stale work here.
const MAX_IN_FLIGHT_JOBS: usize = 8;
static IN_FLIGHT_JOBS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

struct InFlightGuard;

impl InFlightGuard {
    fn acquire() -> Option<Self> {
        use std::sync::atomic::Ordering;
        let mut current = IN_FLIGHT_JOBS.load(Ordering::SeqCst);
        loop {
            if current >= MAX_IN_FLIGHT_JOBS {
                return None;
            }
            match IN_FLIGHT_JOBS.compare_exchange_weak(
                current,
                current + 1,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => return Some(InFlightGuard),
                Err(actual) => current = actual,
            }
        }
    }
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        IN_FLIGHT_JOBS.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// Percent-encode a relay-supplied request id before it goes
/// into the respond URL path: a compromised relay must not be
/// able to reshape the URL with slashes or dot segments.
fn escape_path_segment(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(byte as char)
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

/// Relay link status for health, dashboard and doctor:
/// configured or not, last successful poll, last error. Before
/// this, a dead relay was silent: the poll loop swallowed every
/// error and nothing anywhere said the link was down. Persisted
/// to relay-status.json so --doctor can report it with the
/// agent stopped. Never carries the token or the URL query.
#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct RelayStatus {
    pub(crate) last_ok_unix: Option<u64>,
    pub(crate) last_error: Option<String>,
    pub(crate) last_error_unix: Option<u64>,
}

impl RelayStatus {
    pub(crate) fn record_ok(&mut self, now: u64) {
        self.last_ok_unix = Some(now);
        self.last_error = None;
        self.last_error_unix = None;
    }

    /// Returns true when the error text changed, so callers log
    /// and persist transitions instead of every retry.
    pub(crate) fn record_error(&mut self, now: u64, message: &str) -> bool {
        let message: String = message.chars().take(300).collect();
        let changed = self.last_error.as_deref() != Some(message.as_str());
        self.last_error = Some(message);
        self.last_error_unix = Some(now);
        changed
    }

    pub(crate) fn health_value(&self, configured: bool, sealed_only: bool) -> serde_json::Value {
        serde_json::json!({
            "configured": configured,
            "sealed_only": sealed_only,
            "last_ok_unix": self.last_ok_unix,
            "last_error": self.last_error,
            "last_error_unix": self.last_error_unix,
        })
    }

    fn save(&self, agent_dir: &std::path::Path) {
        let value = serde_json::json!({
            "last_ok_unix": self.last_ok_unix,
            "last_error": self.last_error,
            "last_error_unix": self.last_error_unix,
        });
        let _ = crate::watchdog::write_flag_atomic(
            &agent_dir.join("relay-status.json"),
            &value.to_string(),
        );
    }

    pub(crate) fn load(agent_dir: &std::path::Path) -> RelayStatus {
        let Ok(text) = std::fs::read_to_string(agent_dir.join("relay-status.json")) else {
            return RelayStatus::default();
        };
        let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) else {
            return RelayStatus::default();
        };
        RelayStatus {
            last_ok_unix: value.get("last_ok_unix").and_then(|v| v.as_u64()),
            last_error: value
                .get("last_error")
                .and_then(|v| v.as_str())
                .map(str::to_string),
            last_error_unix: value.get("last_error_unix").and_then(|v| v.as_u64()),
        }
    }
}

/// Is the relay configured enough to poll? Pure, unit tested.
/// The token value itself is never reported, only presence.
pub(crate) fn relay_configured(url: &str, token_present: bool, id: &str) -> bool {
    !url.trim().is_empty()
        && token_present
        && !id.trim().is_empty()
        && relay_url_allowed(url.trim())
}

fn note_relay_ok(state: &std::sync::Arc<Mutex<State>>) {
    let mut state = state.lock().unwrap();
    state.relay_status.record_ok(now_unix());
    let status = state.relay_status.clone();
    let dir = state.agent_dir.clone();
    status.save(&dir);
}

fn note_relay_error(state: &std::sync::Arc<Mutex<State>>, message: &str) {
    let mut state = state.lock().unwrap();
    if state.relay_status.record_error(now_unix(), message) {
        state.log("relay", "poll", &format!("error {message}"));
        let status = state.relay_status.clone();
        let dir = state.agent_dir.clone();
        status.save(&dir);
    }
}

pub(crate) fn supervise(state: std::sync::Arc<Mutex<State>>) {
    loop {
        let (url, token, id) = {
            let state = state.lock().unwrap();
            (
                state
                    .config
                    .relay_url
                    .trim()
                    .trim_end_matches('/')
                    .to_string(),
                state.config.relay_token.clone(),
                state.config.relay_id.clone(),
            )
        };
        if url.is_empty() || token.is_empty() || id.is_empty() {
            std::thread::sleep(Duration::from_secs(10));
            continue;
        }
        if !relay_url_allowed(&url) {
            note_relay_error(
                &state,
                "relay URL refused: https required (http only for loopback)",
            );
            std::thread::sleep(Duration::from_secs(10));
            continue;
        }
        match poll_once(&state, &url, &token, &id) {
            Ok(()) => note_relay_ok(&state),
            Err(message) => {
                note_relay_error(&state, &message);
                std::thread::sleep(Duration::from_secs(5));
            }
        }
    }
}

fn poll_once(
    state: &std::sync::Arc<Mutex<State>>,
    url: &str,
    token: &str,
    id: &str,
) -> Result<(), String> {
    let agent = ureq::Agent::config_builder()
        .proxy(None)
        .max_redirects(0)
        .timeout_global(Some(Duration::from_secs(40)))
        .build()
        .new_agent();
    let mut resp = agent
        .get(&format!("{url}/agent/poll"))
        .header("X-Relay-Token", token)
        .header("X-Agent-Id", id)
        .call()
        .map_err(|e| e.to_string())?;
    if resp.status() == 204 {
        return Ok(());
    }
    // A compromised relay must not memory-pressure the agent:
    // a job is at most a 2 MB sealed envelope plus JSON framing.
    let text = resp
        .body_mut()
        .with_config()
        .limit(4 * 1024 * 1024)
        .read_to_string()
        .map_err(|e| e.to_string())?;
    let job: serde_json::Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
    let request_id = job["request_id"].as_str().unwrap_or("").to_string();
    let headers: Vec<(String, String)> = job["headers"]
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(|h| Some((h[0].as_str()?.to_string(), h[1].as_str()?.to_string())))
                .collect()
        })
        .unwrap_or_default();
    // Strip everything outside the forwarded-header allowlist
    // again here: the relay already filters, but the agent does
    // not trust it to keep Host or Origin spoofing out.
    let request = HttpRequest {
        method: job["method"].as_str().unwrap_or("GET").to_string(),
        url: job["path"].as_str().unwrap_or("/").to_string(),
        headers: sanitize_forwarded_headers(&headers),
        body: job["body"].as_str().unwrap_or("").to_string(),
    };
    // Dispatch on a fresh thread so a long tool or approval wait
    // does not block the next poll, but bounded: at the cap the
    // job is refused with 503 here, on the poll thread, so a
    // flood cannot spawn unbounded dispatch threads.
    let respond_url = format!("{url}/agent/respond/{}", escape_path_segment(&request_id));
    let Some(guard) = InFlightGuard::acquire() else {
        let payload = serde_json::json!({
            "status": 503,
            "headers": [["Content-Type", "application/json"]],
            "body": "{\"error\":\"relay_busy\",\"message\":\"too many relay jobs in flight, retry\"}",
        });
        let agent = ureq::Agent::config_builder()
            .proxy(None)
            .max_redirects(0)
            .timeout_global(Some(Duration::from_secs(30)))
            .build()
            .new_agent();
        if let Err(e) = agent
            .post(&respond_url)
            .header("X-Relay-Token", token)
            .header("X-Agent-Id", id)
            .send_json(payload)
        {
            note_relay_error(state, &format!("relay busy respond failed: {e}"));
        }
        return Ok(());
    };
    let state = state.clone();
    let token = token.to_string();
    let id = id.to_string();
    std::thread::spawn(move || {
        let _guard = guard;
        let resp = dispatch_relay_job(&state, &request, &id);
        let payload = serde_json::json!({
            "status": resp.status,
            "headers": resp.headers,
            "body": resp.body,
        });
        let agent = ureq::Agent::config_builder()
            .proxy(None)
            .max_redirects(0)
            .timeout_global(Some(Duration::from_secs(30)))
            .build()
            .new_agent();
        if let Err(e) = agent
            .post(&respond_url)
            .header("X-Relay-Token", &token)
            .header("X-Agent-Id", &id)
            .send_json(payload)
        {
            note_relay_error(&state, &format!("relay respond failed: {e}"));
        }
    });
    Ok(())
}

/// Relay URL must be https, except loopback for local testing.
/// Plain http would send the per-agent token and every pairing
/// key in cleartext.
pub(crate) fn relay_url_allowed(url: &str) -> bool {
    let url = url.trim();
    let (scheme, rest) = match url.split_once("://") {
        Some(pair) => pair,
        None => return false,
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    // Userinfo is never legitimate here and hides the real host.
    if authority.contains('@') {
        return false;
    }
    let host = if let Some(stripped) = authority.strip_prefix('[') {
        stripped.split(']').next().unwrap_or("")
    } else {
        authority.split(':').next().unwrap_or("")
    };
    if scheme == "https" {
        return !host.is_empty();
    }
    scheme == "http" && matches!(host, "127.0.0.1" | "localhost" | "::1")
}

/// One relay job: sealed envelope, sealed-only refusal, or the
/// plaintext path. Sealed inner requests dispatch with the same
/// Relay origin and header sanitization, so the dashboard stays
/// unreachable and spoofed Host/Origin inside the envelope is
/// stripped exactly as on the plaintext path.
fn dispatch_relay_job(
    state: &std::sync::Arc<Mutex<State>>,
    request: &HttpRequest,
    agent_id: &str,
) -> HttpResponse {
    let sealed_only = state.lock().unwrap().config.relay_sealed_only;
    if request.url != "/sealed" {
        if sealed_only {
            return HttpResponse::json(
                403,
                serde_json::json!({"error": "sealed_only", "message": "this agent accepts sealed relay envelopes only"}),
            );
        }
        return handle_with_origin(state, request, TransportOrigin::Relay);
    }
    if request.body.len() > sealed::MAX_SEALED_BYTES {
        return HttpResponse::json(413, serde_json::json!({"error": "sealed_too_large"}));
    }
    let envelope: sealed::Envelope = match serde_json::from_str(&request.body) {
        Ok(envelope) => envelope,
        Err(_) => {
            return HttpResponse::json(400, serde_json::json!({"error": "bad_sealed_envelope"}))
        }
    };
    let private = {
        let state = state.lock().unwrap();
        decode_sealed_private(&state.config.relay_sealed_private)
    };
    let Some(private) = private else {
        return HttpResponse::json(
            400,
            serde_json::json!({"error": "sealed_not_configured", "message": "generate a sealed key in the dashboard relay panel"}),
        );
    };
    let (inner, opened) = match sealed::open_request(&private, agent_id, &envelope) {
        Ok(pair) => pair,
        Err(message) => {
            return HttpResponse::json(
                400,
                serde_json::json!({"error": "sealed_open_failed", "message": message}),
            )
        }
    };
    if inner.body.len() > 1024 * 1024 {
        return HttpResponse::json(413, serde_json::json!({"error": "sealed_inner_too_large"}));
    }
    let inner_request = HttpRequest {
        method: inner.method.clone(),
        url: inner.path.clone(),
        headers: sanitize_forwarded_headers(&inner.headers),
        body: inner.body.clone(),
    };
    // Authenticate before touching the replay cache: anyone with
    // the public key can seal, and inserting unauthenticated
    // nonces would let a relay operator fill the cache and block
    // legitimate sealed calls. Unauthenticated envelopes still
    // dispatch and get their sealed 401, they just do not burn
    // replay slots. Timestamp window is checked for everyone.
    let authenticated = {
        let mut state = state.lock().unwrap();
        match crate::check_auth(&mut state, &inner_request) {
            Ok(_) => true,
            Err((status, _)) => {
                // Bad-key delay after the State lock drops, same
                // as the listener paths; the sealed dispatch
                // below still answers its own 401.
                drop(state);
                crate::auth_failure_delay(status);
                false
            }
        }
    };
    if authenticated {
        // Fail closed: a corrupt cache at load, or a cache that
        // cannot be persisted after inserting the nonce, must
        // refuse the dispatch. Running the tool anyway would let
        // a captured envelope replay after an agent restart.
        if replay_cache_degraded() {
            return HttpResponse::json(
                503,
                serde_json::json!({"error": "sealed_replay_unavailable", "message": "replay cache is corrupt or unreadable, sealed dispatch refused until it is repaired and the agent restarts"}),
            );
        }
        let mut state = state.lock().unwrap();
        if let Err(message) =
            state
                .sealed_replay
                .check_and_insert(&inner.nonce, inner.ts, now_unix())
        {
            return HttpResponse::json(
                409,
                serde_json::json!({"error": "sealed_replay", "message": message}),
            );
        }
        if let Err(message) = save_replay_cache(&state) {
            return HttpResponse::json(
                503,
                serde_json::json!({"error": "sealed_replay_unavailable", "message": message}),
            );
        }
    } else if inner.ts > now_unix() + 120 || now_unix().saturating_sub(inner.ts) > 600 {
        return HttpResponse::json(
            409,
            serde_json::json!({"error": "sealed_replay", "message": "sealed request outside timestamp window"}),
        );
    }
    let resp = handle_with_origin(state, &inner_request, TransportOrigin::Relay);
    let inner_response = sealed::InnerResponse {
        status: resp.status,
        headers: resp.headers.clone(),
        body: resp.body.clone(),
    };
    match opened.seal_response(agent_id, &inner_response) {
        Ok(sealed_response) => HttpResponse {
            status: 200,
            headers: vec![("Content-Type".into(), "application/json".into())],
            body: serde_json::to_string(&sealed_response).unwrap_or_default(),
        },
        Err(message) => HttpResponse::json(
            500,
            serde_json::json!({"error": "sealed_response_failed", "message": message}),
        ),
    }
}

pub(crate) fn decode_sealed_private(text: &str) -> Option<[u8; 32]> {
    use base64::Engine;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(text.trim())
        .ok()?;
    bytes.try_into().ok()
}

pub(crate) fn encode_sealed_private(private: &[u8; 32]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(private)
}

fn replay_cache_path(agent_dir: &std::path::Path) -> std::path::PathBuf {
    agent_dir.join("sealed-replay.json")
}

/// Set when the persisted replay cache exists but cannot be
/// trusted. Sealed dispatch then refuses (fail closed) instead
/// of starting from an empty cache that would accept replays
/// of envelopes captured before the restart. Cleared only by
/// repairing the file and restarting the agent.
static REPLAY_CACHE_DEGRADED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

fn replay_cache_degraded() -> bool {
    REPLAY_CACHE_DEGRADED.load(std::sync::atomic::Ordering::SeqCst)
}

pub(crate) fn load_replay_cache(agent_dir: &std::path::Path) -> sealed::ReplayCache {
    match std::fs::read_to_string(replay_cache_path(agent_dir)) {
        Ok(text) => {
            // ReplayCache::from_json silently defaults on bad
            // input, so validate the shape here first: a corrupt
            // cache is degraded, never an empty one.
            let valid = serde_json::from_str::<std::collections::HashMap<String, u64>>(&text)
                .map(|seen| seen.len() <= 100_000)
                .unwrap_or(false);
            if valid {
                sealed::ReplayCache::from_json(&text)
            } else {
                REPLAY_CACHE_DEGRADED.store(true, std::sync::atomic::Ordering::SeqCst);
                eprintln!(
                    "muse-host-agent: sealed replay cache is corrupt; sealed relay dispatch refused until it is repaired and the agent restarts"
                );
                sealed::ReplayCache::default()
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => sealed::ReplayCache::default(),
        Err(e) => {
            REPLAY_CACHE_DEGRADED.store(true, std::sync::atomic::Ordering::SeqCst);
            eprintln!(
                "muse-host-agent: sealed replay cache unreadable ({e}); sealed relay dispatch refused until it is repaired and the agent restarts"
            );
            sealed::ReplayCache::default()
        }
    }
}

fn save_replay_cache(state: &State) -> Result<(), String> {
    let path = replay_cache_path(&state.agent_dir);
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, state.sealed_replay.to_json())
        .map_err(|e| format!("replay cache could not be persisted: {e}"))?;
    std::fs::rename(&tmp, &path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("replay cache could not be persisted: {e}")
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn relay_status_records_ok_error_and_persists() {
        let mut status = super::RelayStatus::default();
        assert!(status.record_error(100, "connect refused"));
        assert!(
            !status.record_error(105, "connect refused"),
            "same error, no re-log"
        );
        assert_eq!(status.last_error_unix, Some(105));
        status.record_ok(200);
        assert_eq!(status.last_ok_unix, Some(200));
        assert_eq!(status.last_error, None, "ok clears the standing error");
        let dir = std::env::temp_dir().join(format!(
            "muse-pc-use-relay-status-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        status.record_error(300, "relay respond failed: timeout");
        status.save(&dir);
        assert_eq!(super::RelayStatus::load(&dir), status);
        let text = std::fs::read_to_string(dir.join("relay-status.json")).unwrap();
        assert!(!text.contains("token"), "no secret material: {text}");
        let _ = std::fs::remove_dir_all(&dir);
        assert!(super::relay_configured(
            "https://relay.example.com",
            true,
            "pc1"
        ));
        assert!(!super::relay_configured(
            "https://relay.example.com",
            false,
            "pc1"
        ));
        assert!(!super::relay_configured(
            "http://relay.example.com",
            true,
            "pc1"
        ));
        assert!(!super::relay_configured("", true, "pc1"));
    }

    #[test]
    fn relay_url_https_only() {
        assert!(super::relay_url_allowed("https://relay.example.com"));
        assert!(super::relay_url_allowed("http://127.0.0.1:9000"));
        assert!(!super::relay_url_allowed("http://relay.example.com"));
        assert!(!super::relay_url_allowed("ftp://relay.example.com"));
        assert!(!super::relay_url_allowed("http://127.0.0.1@evil.example"));
        assert!(!super::relay_url_allowed("http://localhost.evil.example"));
        assert!(!super::relay_url_allowed("https://user@relay.example.com"));
    }

    #[test]
    fn request_id_is_url_escaped() {
        assert_eq!(super::escape_path_segment("42"), "42");
        assert_eq!(
            super::escape_path_segment("../respond/1?x=2"),
            "..%2Frespond%2F1%3Fx%3D2"
        );
        assert_eq!(super::escape_path_segment("a b#c"), "a%20b%23c");
    }

    #[test]
    fn in_flight_dispatch_is_bounded() {
        let mut guards = Vec::new();
        for _ in 0..super::MAX_IN_FLIGHT_JOBS {
            guards.push(super::InFlightGuard::acquire().expect("slot under cap"));
        }
        assert!(super::InFlightGuard::acquire().is_none());
        guards.pop();
        assert!(super::InFlightGuard::acquire().is_some());
    }
}
