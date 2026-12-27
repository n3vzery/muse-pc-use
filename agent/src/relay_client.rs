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
    let text = resp
        .body_mut()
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
        let resp = handle_with_origin(&state, &request, TransportOrigin::Relay);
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
