use crate::*;

/// Self-host relay client: the agent dials OUT to the owner's own
/// relay and long-polls for queued requests, so no inbound port
/// opens on the PC. The relay token authenticates agent and
/// client to the relay; the pairing key still travels end to end
/// in Authorization and is checked by this agent, so the relay
/// alone cannot call tools.
pub(crate) fn supervise(state: std::sync::Arc<Mutex<State>>) {
    loop {
        let (url, token, id) = {
            let state = state.lock().unwrap();
            (
                state.config.relay_url.trim().trim_end_matches('/').to_string(),
                state.config.relay_token.clone(),
                state.config.relay_id.clone(),
            )
        };
        if url.is_empty() || token.is_empty() || id.is_empty() {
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
    let text = resp.body_mut().read_to_string().map_err(|e| e.to_string())?;
    let job: serde_json::Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
    let request_id = job["request_id"].as_str().unwrap_or("").to_string();
    let headers: Vec<(String, String)> = job["headers"]
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(|h| {
                    Some((
                        h[0].as_str()?.to_string(),
                        h[1].as_str()?.to_string(),
                    ))
                })
                .filter(|(k, _)| !k.eq_ignore_ascii_case("x-relay-token"))
                .collect()
        })
        .unwrap_or_default();
    let request = HttpRequest {
        method: job["method"].as_str().unwrap_or("GET").to_string(),
        url: job["path"].as_str().unwrap_or("/").to_string(),
        headers,
        body: job["body"].as_str().unwrap_or("").to_string(),
    };
    // Dispatch on a fresh thread so a long tool or approval wait
    // does not block the next poll.
    let state = state.clone();
    let url = url.to_string();
    let token = token.to_string();
    std::thread::spawn(move || {
        let resp = handle(&state, &request);
        let payload = serde_json::json!({
            "status": resp.status,
            "headers": resp.headers,
            "body": resp.body,
        });
        let agent = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(30)))
            .build()
            .new_agent();
        let _ = agent
            .post(&format!("{url}/agent/respond/{request_id}"))
            .header("X-Relay-Token", &token)
            .send_json(payload);
    });
    Ok(())
}
