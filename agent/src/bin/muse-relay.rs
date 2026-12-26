//! muse-relay: self-host relay for muse-pc-use. The agent dials
//! out and long-polls; clients call /a/<agent-id>/v1/... or
//! /a/<agent-id>/mcp. Relay token (X-Relay-Token) gates both
//! sides; the pairing key still travels end to end in
//! Authorization and is checked by the agent, so this relay
//! alone cannot call tools. It does see request metadata and,
//! when TLS terminates here or at a reverse proxy in front,
//! the traffic itself. No blind E2E encryption yet: run it
//! behind TLS you control. See docs/RELAY.md and SECURITY.md.
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct Job {
    request_id: String,
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    body: String,
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct JobResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: String,
}

#[derive(Default)]
struct Relay {
    queues: HashMap<String, VecDeque<Job>>,
    waiting: HashMap<String, tokio::sync::oneshot::Sender<JobResponse>>,
    next_id: u64,
}

type Shared = Arc<Mutex<Relay>>;

fn token_ok(expected: &str, presented: Option<&str>) -> bool {
    let presented = presented.unwrap_or("");
    if expected.is_empty() || presented.len() != expected.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in expected.bytes().zip(presented.bytes()) {
        diff |= a ^ b;
    }
    diff == 0
}

fn authorized(headers: &axum::http::HeaderMap, expected: &str) -> bool {
    token_ok(
        expected,
        headers.get("x-relay-token").and_then(|v| v.to_str().ok()),
    )
}

async fn client_call(
    axum::extract::State((relay, token)): axum::extract::State<(Shared, String)>,
    axum::extract::Path((agent_id, path)): axum::extract::Path<(String, String)>,
    req: axum::extract::Request,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    if !authorized(req.headers(), &token) {
        return (axum::http::StatusCode::UNAUTHORIZED, "bad relay token").into_response();
    }
    if agent_id.is_empty() || agent_id.len() > 64 || !agent_id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
        return (axum::http::StatusCode::BAD_REQUEST, "bad agent id").into_response();
    }
    let method = req.method().to_string();
    let query = req.uri().query().map(|q| format!("?{q}")).unwrap_or_default();
    let headers: Vec<(String, String)> = req
        .headers()
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_str().unwrap_or("").to_string()))
        .collect();
    let bytes = axum::body::to_bytes(req.into_body(), 1024 * 1024)
        .await
        .unwrap_or_default();
    let (tx, rx) = tokio::sync::oneshot::channel();
    let request_id = {
        let mut relay = relay.lock().unwrap();
        relay.next_id += 1;
        let request_id = relay.next_id.to_string();
        relay.waiting.insert(request_id.clone(), tx);
        relay.queues.entry(agent_id).or_default().push_back(Job {
            request_id: request_id.clone(),
            method,
            path: format!("/{path}{query}"),
            headers,
            body: String::from_utf8_lossy(&bytes).into_owned(),
        });
        request_id
    };
    match tokio::time::timeout(Duration::from_secs(660), rx).await {
        Ok(Ok(resp)) => {
            let mut builder = axum::http::Response::builder().status(resp.status);
            for (k, v) in &resp.headers {
                builder = builder.header(k, v);
            }
            builder.body(axum::body::Body::from(resp.body)).unwrap().into_response()
        }
        _ => {
            relay.lock().unwrap().waiting.remove(&request_id);
            (axum::http::StatusCode::GATEWAY_TIMEOUT, "agent did not answer").into_response()
        }
    }
}

async fn agent_poll(
    axum::extract::State((relay, token)): axum::extract::State<(Shared, String)>,
    headers: axum::http::HeaderMap,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    if !authorized(&headers, &token) {
        return (axum::http::StatusCode::UNAUTHORIZED, "bad relay token").into_response();
    }
    let agent_id = headers
        .get("x-agent-id")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    if agent_id.is_empty() {
        return (axum::http::StatusCode::BAD_REQUEST, "missing X-Agent-Id").into_response();
    }
    for _ in 0..60 {
        {
            let mut relay = relay.lock().unwrap();
            if let Some(queue) = relay.queues.get_mut(&agent_id) {
                if let Some(job) = queue.pop_front() {
                    return axum::Json(job).into_response();
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    axum::http::StatusCode::NO_CONTENT.into_response()
}

async fn agent_respond(
    axum::extract::State((relay, token)): axum::extract::State<(Shared, String)>,
    axum::extract::Path(request_id): axum::extract::Path<String>,
    headers: axum::http::HeaderMap,
    axum::Json(resp): axum::Json<JobResponse>,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    if !authorized(&headers, &token) {
        return (axum::http::StatusCode::UNAUTHORIZED, "bad relay token").into_response();
    }
    if let Some(tx) = relay.lock().unwrap().waiting.remove(&request_id) {
        let _ = tx.send(resp);
        axum::http::StatusCode::NO_CONTENT.into_response()
    } else {
        (axum::http::StatusCode::NOT_FOUND, "unknown request").into_response()
    }
}

fn router(token: String) -> axum::Router {
    let state: (Shared, String) = (Arc::new(Mutex::new(Relay::default())), token);
    axum::Router::new()
        .route("/a/{agent_id}/{*path}", axum::routing::any(client_call))
        .route("/agent/poll", axum::routing::get(agent_poll))
        .route("/agent/respond/{request_id}", axum::routing::post(agent_respond))
        .route("/healthz", axum::routing::get(|| async { "ok" }))
        .with_state(state)
}

#[tokio::main]
async fn main() {
    let token = std::env::var("RELAY_TOKEN").unwrap_or_default();
    if token.len() < 16 {
        eprintln!("muse-relay: set RELAY_TOKEN to at least 16 characters");
        std::process::exit(1);
    }
    let bind = std::env::var("RELAY_BIND").unwrap_or_else(|_| "127.0.0.1:8790".to_string());
    let listener = tokio::net::TcpListener::bind(&bind).await.expect("bind");
    println!("muse-relay on {bind}");
    axum::serve(listener, router(token)).await.expect("serve");
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    #[test]
    fn token_check() {
        assert!(token_ok("secret-token-123", Some("secret-token-123")));
        assert!(!token_ok("secret-token-123", Some("secret-token-124")));
        assert!(!token_ok("secret-token-123", None));
        assert!(!token_ok("", Some("")));
    }

    fn raw(port: u16, request: &str) -> String {
        let mut stream = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        stream.write_all(request.as_bytes()).unwrap();
        let mut out = String::new();
        let _ = stream.read_to_string(&mut out);
        out
    }

    #[tokio::test]
    async fn routing_and_auth() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move { axum::serve(listener, router("test-token-123456".into())).await.unwrap() });
        // Bad token rejected on client and agent sides.
        let bad = tokio::task::spawn_blocking(move || {
            raw(port, "GET /a/pc1/v1/health HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        })
        .await
        .unwrap();
        assert!(bad.contains("401"), "{bad}");
        // Client call queued, agent polls it, responds, client gets it.
        let client = tokio::task::spawn_blocking(move || {
            raw(port, "POST /a/pc1/v1/tools/health HTTP/1.1\r\nHost: x\r\nX-Relay-Token: test-token-123456\r\nAuthorization: Bearer pairing\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
        });
        tokio::time::sleep(Duration::from_millis(200)).await;
        let poll = tokio::task::spawn_blocking(move || {
            raw(port, "GET /agent/poll HTTP/1.1\r\nHost: x\r\nX-Relay-Token: test-token-123456\r\nX-Agent-Id: pc1\r\nConnection: close\r\n\r\n")
        })
        .await
        .unwrap();
        assert!(poll.contains("/v1/tools/health"), "{poll}");
        assert!(poll.contains("Bearer pairing"), "pairing key forwarded end to end: {poll}");
        let job: Job = serde_json::from_str(poll.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        let body = serde_json::json!({"status":200,"headers":[["Content-Type","application/json"]],"body":"{\"ok\":true}"}).to_string();
        let respond = tokio::task::spawn_blocking(move || {
            raw(port, &format!("POST /agent/respond/{} HTTP/1.1\r\nHost: x\r\nX-Relay-Token: test-token-123456\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", job.request_id, body.len(), body))
        })
        .await
        .unwrap();
        assert!(respond.contains("204"), "{respond}");
        let client = client.await.unwrap();
        assert!(client.contains("200") && client.contains("{\"ok\":true}"), "{client}");
    }
}
