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
        if url.is_empty() || token.is_empty() || id.is_empty() || !relay_url_allowed(&url) {
            std::thread::sleep(Duration::from_secs(10));
            continue;
        }
        match poll_once(&state, &url, &token, &id) {
            Ok(()) => {}
            Err(_) => std::thread::sleep(Duration::from_secs(5)),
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
    // does not block the next poll.
    let state = state.clone();
    let url = url.to_string();
    let token = token.to_string();
    let id = id.to_string();
    std::thread::spawn(move || {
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
        let _ = agent
            .post(&format!("{url}/agent/respond/{request_id}"))
            .header("X-Relay-Token", &token)
            .header("X-Agent-Id", &id)
            .send_json(payload);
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

#[cfg(test)]
mod tests {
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
        crate::check_auth(&mut state, &inner_request).is_ok()
    };
    if authenticated {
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
        save_replay_cache(&state);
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

pub(crate) fn load_replay_cache(agent_dir: &std::path::Path) -> sealed::ReplayCache {
    std::fs::read_to_string(replay_cache_path(agent_dir))
        .map(|text| sealed::ReplayCache::from_json(&text))
        .unwrap_or_default()
}

fn save_replay_cache(state: &State) {
    let path = replay_cache_path(&state.agent_dir);
    let tmp = path.with_extension("json.tmp");
    if std::fs::write(&tmp, state.sealed_replay.to_json()).is_ok() {
        let _ = std::fs::rename(&tmp, &path);
    }
}
