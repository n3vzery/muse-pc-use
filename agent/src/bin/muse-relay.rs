//! muse-relay: self-host relay for muse-pc-use. The agent dials
//! out and long-polls; clients call /a/<agent-id>/v1/... or
//! /a/<agent-id>/mcp. Dashboard routes are never queued.
//!
//! Split relay tokens, all at least 16 characters:
//! - RELAY_CLIENT_TOKEN gates clients, or RELAY_CLIENT_TOKENS
//!   ("pc1=token,pc2=token") binds a client token to one agent.
//! - RELAY_AGENT_TOKENS ("pc1=token,pc2=token") binds each agent
//!   token to one agent id: a token for pc2 cannot poll pc1's
//!   queue or answer pc1's requests.
//! - RELAY_TOKEN is the legacy single token for both sides and
//!   every agent. It still works as a migration fallback and is
//!   only used for a side that has no split token configured;
//!   remove it once both split sides are set. See docs/RELAY.md.
//!
//! Plaintext jobs carry the pairing key end to end in
//! Authorization, checked by the agent, so this relay alone
//! cannot call tools, but it sees metadata and, when TLS
//! terminates here or at a reverse proxy in front, the traffic
//! itself. Sealed jobs (the `proxy` subcommand below) cross as
//! ciphertext only: the relay sees timing, sizes and agent id,
//! never the pairing key or tool payload. Run it behind TLS
//! you control either way. See docs/RELAY-BLIND.md.
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;

// Shared with the agent: each bin uses half the module.
#[allow(dead_code)]
#[path = "../sealed.rs"]
mod sealed;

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

/// How long a client call waits for the agent answer.
const CLIENT_TIMEOUT: Duration = Duration::from_secs(660);
/// A queued job older than this is dropped, never handed to the
/// agent: it must not start executing after the client gave up.
/// The margin below CLIENT_TIMEOUT covers poll-to-dispatch time.
const JOB_TTL: Duration = Duration::from_secs(600);
/// Queued jobs per agent. Beyond this the client gets 503 at
/// once instead of an unbounded queue of stale work.
const MAX_QUEUED_PER_AGENT: usize = 32;
/// Distinct agent queues. A global client token must not let a
/// caller mint unbounded queues with arbitrary agent ids.
const MAX_AGENT_QUEUES: usize = 64;

struct QueuedJob {
    job: Job,
    enqueued: std::time::Instant,
}

#[derive(Default)]
struct Relay {
    queues: HashMap<String, VecDeque<QueuedJob>>,
    /// request_id -> (owning agent id, client waiter). The owner
    /// binding stops one agent answering another agent's call.
    waiting: HashMap<String, (String, tokio::sync::oneshot::Sender<JobResponse>)>,
    next_id: u64,
}

impl Relay {
    /// Drop expired jobs from one queue, releasing their client
    /// waiters (the client then fails fast instead of hanging
    /// until its own timeout), and prune the queue if empty.
    fn expire_queue(&mut self, agent_id: &str, now: std::time::Instant) {
        let mut expired_ids = Vec::new();
        if let Some(queue) = self.queues.get_mut(agent_id) {
            queue.retain(|queued| {
                let fresh = now.duration_since(queued.enqueued) < JOB_TTL;
                if !fresh {
                    expired_ids.push(queued.job.request_id.clone());
                }
                fresh
            });
            if queue.is_empty() {
                self.queues.remove(agent_id);
            }
        }
        for request_id in expired_ids {
            self.waiting.remove(&request_id);
        }
    }

    /// Remove one queued job (client timed out or disconnected
    /// its wait): a job nobody waits for must never execute.
    fn remove_queued(&mut self, agent_id: &str, request_id: &str) {
        if let Some(queue) = self.queues.get_mut(agent_id) {
            queue.retain(|queued| queued.job.request_id != request_id);
            if queue.is_empty() {
                self.queues.remove(agent_id);
            }
        }
    }
}

type Shared = Arc<Mutex<Relay>>;

/// Relay credentials. A side with split tokens configured never
/// falls back to the legacy token for that side.
#[derive(Clone, Default)]
struct RelayAuth {
    legacy: Option<String>,
    client: Option<String>,
    client_by_agent: HashMap<String, String>,
    agent_by_id: HashMap<String, String>,
}

fn valid_agent_id(agent_id: &str) -> bool {
    !agent_id.is_empty()
        && agent_id.len() <= 64
        && agent_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

fn parse_token_map(spec: &str, var_name: &str) -> Result<HashMap<String, String>, String> {
    let mut map = HashMap::new();
    for entry in spec.split(',') {
        let entry = entry.trim();
        if entry.is_empty() {
            continue;
        }
        // Never echo the entry or its left side in an error: a
        // malformed entry can be a bare token, and this message
        // lands in service logs.
        let (agent_id, token) = entry
            .split_once('=')
            .ok_or_else(|| format!("{var_name}: an entry is not agent-id=token"))?;
        let agent_id = agent_id.trim();
        let token = token.trim();
        if !valid_agent_id(agent_id) {
            return Err(format!("{var_name}: an entry has a bad agent id"));
        }
        if token.len() < 16 {
            return Err(format!(
                "{var_name}: token for {agent_id} is under 16 characters"
            ));
        }
        if map.contains_key(agent_id) {
            return Err(format!("{var_name}: duplicate agent id {agent_id}"));
        }
        if map.values().any(|existing| existing == token) {
            return Err(format!(
                "{var_name}: token for {agent_id} is shared with another agent"
            ));
        }
        map.insert(agent_id.to_string(), token.to_string());
    }
    Ok(map)
}

fn single_token(var_name: &str) -> Result<Option<String>, String> {
    match std::env::var(var_name) {
        Ok(token) if !token.is_empty() => {
            if token.len() < 16 {
                return Err(format!("{var_name} is under 16 characters"));
            }
            Ok(Some(token))
        }
        _ => Ok(None),
    }
}

impl RelayAuth {
    fn from_env() -> Result<Self, String> {
        let auth = RelayAuth {
            legacy: single_token("RELAY_TOKEN")?,
            client: single_token("RELAY_CLIENT_TOKEN")?,
            client_by_agent: parse_token_map(
                &std::env::var("RELAY_CLIENT_TOKENS").unwrap_or_default(),
                "RELAY_CLIENT_TOKENS",
            )?,
            agent_by_id: parse_token_map(
                &std::env::var("RELAY_AGENT_TOKENS").unwrap_or_default(),
                "RELAY_AGENT_TOKENS",
            )?,
        };
        if auth.legacy.is_none()
            && auth.client.is_none()
            && auth.client_by_agent.is_empty()
            && auth.agent_by_id.is_empty()
        {
            return Err(
                "set RELAY_CLIENT_TOKEN and RELAY_AGENT_TOKENS (or legacy RELAY_TOKEN)".to_string(),
            );
        }
        if auth.legacy.is_none() && (auth.client.is_none() && auth.client_by_agent.is_empty()) {
            return Err("no client token: set RELAY_CLIENT_TOKEN or RELAY_CLIENT_TOKENS".into());
        }
        if auth.legacy.is_none() && auth.agent_by_id.is_empty() {
            return Err("no agent tokens: set RELAY_AGENT_TOKENS".into());
        }
        auth.validate_distinct_tokens()?;
        Ok(auth)
    }

    #[cfg(test)]
    fn legacy(token: &str) -> Self {
        RelayAuth {
            legacy: Some(token.to_string()),
            ..Default::default()
        }
    }

    /// Split tokens only split anything if they differ. A client
    /// token equal to an agent token (or to the legacy token)
    /// silently collapses the two sides into one credential, so
    /// refuse to start instead of running with a false boundary.
    /// The legacy token alone is exempt: being both sides is its
    /// documented migration behavior.
    fn validate_distinct_tokens(&self) -> Result<(), String> {
        let mut client_tokens: Vec<&str> = Vec::new();
        if let Some(token) = &self.client {
            client_tokens.push(token);
        }
        client_tokens.extend(self.client_by_agent.values().map(|t| t.as_str()));
        for client_token in &client_tokens {
            if self.agent_by_id.values().any(|t| t == client_token) {
                return Err(
                    "a client token equals an agent token; use distinct split tokens".into(),
                );
            }
            if self.legacy.as_deref() == Some(client_token) {
                return Err("a client token equals RELAY_TOKEN; use distinct split tokens".into());
            }
        }
        if let Some(legacy) = &self.legacy {
            if self.agent_by_id.values().any(|t| t == legacy) {
                return Err("an agent token equals RELAY_TOKEN; use distinct split tokens".into());
            }
        }
        // One token bound to two agents in the client map would
        // let one client credential reach both agents.
        let mut seen: Vec<&str> = Vec::new();
        for token in self.client_by_agent.values() {
            if seen.contains(&token.as_str()) {
                return Err("RELAY_CLIENT_TOKENS: one token is bound to two agents".into());
            }
            seen.push(token);
        }
        Ok(())
    }

    fn uses_legacy(&self) -> bool {
        self.legacy.is_some()
            && ((self.client.is_none() && self.client_by_agent.is_empty())
                || self.agent_by_id.is_empty())
    }

    fn client_authorized(&self, headers: &axum::http::HeaderMap, agent_id: &str) -> bool {
        let presented = headers.get("x-relay-token").and_then(|v| v.to_str().ok());
        if !self.client_by_agent.is_empty() {
            return match self.client_by_agent.get(agent_id) {
                Some(expected) => token_ok(expected, presented),
                None => false,
            };
        }
        if let Some(expected) = &self.client {
            return token_ok(expected, presented);
        }
        match &self.legacy {
            Some(expected) => token_ok(expected, presented),
            None => false,
        }
    }

    fn agent_authorized(&self, headers: &axum::http::HeaderMap, agent_id: &str) -> bool {
        let presented = headers.get("x-relay-token").and_then(|v| v.to_str().ok());
        if !self.agent_by_id.is_empty() {
            return match self.agent_by_id.get(agent_id) {
                Some(expected) => token_ok(expected, presented),
                None => false,
            };
        }
        match &self.legacy {
            Some(expected) => token_ok(expected, presented),
            None => false,
        }
    }
}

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

/// Headers allowed to cross the relay into the agent, mirrored
/// in the agent (server.rs sanitize_forwarded_headers). Host,
/// Origin, Cookie and forwarding headers are stripped so a
/// client cannot spoof the local dashboard transport.
const FORWARDED_HEADER_ALLOWLIST: &[&str] = &[
    "accept",
    "authorization",
    "content-type",
    "mcp-method",
    "mcp-protocol-version",
];

fn sanitize_forwarded_headers(headers: &axum::http::HeaderMap) -> Vec<(String, String)> {
    headers
        .iter()
        .filter(|(name, _)| {
            FORWARDED_HEADER_ALLOWLIST
                .iter()
                .any(|allowed| name.as_str().eq_ignore_ascii_case(allowed))
        })
        .map(|(k, v)| (k.to_string(), v.to_str().unwrap_or("").to_string()))
        .collect()
}

/// Only the API surface may be queued for an agent. The
/// dashboard (empty path, dashboard/...) is rejected here and
/// again in the agent by transport origin.
fn relay_path_allowed(path: &str) -> bool {
    if path.contains('\\') || path.split('/').any(|segment| segment == "..") {
        return false;
    }
    path == "mcp" || path == "sealed" || path.starts_with("v1/")
}

async fn client_call(
    axum::extract::State((relay, auth)): axum::extract::State<(Shared, RelayAuth)>,
    axum::extract::Path((agent_id, path)): axum::extract::Path<(String, String)>,
    req: axum::extract::Request,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    if !valid_agent_id(&agent_id) {
        return (axum::http::StatusCode::BAD_REQUEST, "bad agent id").into_response();
    }
    if !auth.client_authorized(req.headers(), &agent_id) {
        return (axum::http::StatusCode::UNAUTHORIZED, "bad relay token").into_response();
    }
    if !relay_path_allowed(&path) {
        return (axum::http::StatusCode::NOT_FOUND, "no such route").into_response();
    }
    let method = req.method().to_string();
    let query = req
        .uri()
        .query()
        .map(|q| format!("?{q}"))
        .unwrap_or_default();
    // Sealed jobs carry no forwarded headers at all: the inner
    // Authorization lives inside the envelope, and anything a
    // client put on the outer request must not cross in clear.
    let headers = if path == "sealed" {
        Vec::new()
    } else {
        sanitize_forwarded_headers(req.headers())
    };
    let body_cap = if path == "sealed" {
        sealed::MAX_SEALED_BYTES
    } else {
        1024 * 1024
    };
    let bytes = match axum::body::to_bytes(req.into_body(), body_cap).await {
        Ok(bytes) => bytes,
        Err(_) => {
            return (
                axum::http::StatusCode::PAYLOAD_TOO_LARGE,
                "request body too large",
            )
                .into_response()
        }
    };
    let (tx, rx) = tokio::sync::oneshot::channel();
    let request_id = {
        let mut relay = relay.lock().unwrap();
        relay.expire_queue(&agent_id, std::time::Instant::now());
        let queue_len = relay.queues.get(&agent_id).map_or(0, |q| q.len());
        if queue_len >= MAX_QUEUED_PER_AGENT {
            return (
                axum::http::StatusCode::SERVICE_UNAVAILABLE,
                "agent queue full, retry later",
            )
                .into_response();
        }
        if queue_len == 0 && relay.queues.len() >= MAX_AGENT_QUEUES {
            return (
                axum::http::StatusCode::SERVICE_UNAVAILABLE,
                "too many agent queues",
            )
                .into_response();
        }
        relay.next_id += 1;
        let request_id = relay.next_id.to_string();
        relay
            .waiting
            .insert(request_id.clone(), (agent_id.clone(), tx));
        relay
            .queues
            .entry(agent_id.clone())
            .or_default()
            .push_back(QueuedJob {
                job: Job {
                    request_id: request_id.clone(),
                    method,
                    path: format!("/{path}{query}"),
                    headers,
                    body: String::from_utf8_lossy(&bytes).into_owned(),
                },
                enqueued: std::time::Instant::now(),
            });
        request_id
    };
    match tokio::time::timeout(CLIENT_TIMEOUT, rx).await {
        Ok(Ok(resp)) => {
            let mut builder = axum::http::Response::builder().status(resp.status);
            for (k, v) in &resp.headers {
                // Only content type crosses back; an agent must
                // not set cookies or redirects on the client.
                if k.eq_ignore_ascii_case("content-type") {
                    builder = builder.header(k, v);
                }
            }
            builder
                .body(axum::body::Body::from(resp.body))
                .unwrap()
                .into_response()
        }
        _ => {
            // Client gave up: pull the job out of the queue too,
            // so it can never execute stale after this timeout.
            let mut relay = relay.lock().unwrap();
            relay.waiting.remove(&request_id);
            relay.remove_queued(&agent_id, &request_id);
            (
                axum::http::StatusCode::GATEWAY_TIMEOUT,
                "agent did not answer",
            )
                .into_response()
        }
    }
}

fn agent_id_header(headers: &axum::http::HeaderMap) -> String {
    headers
        .get("x-agent-id")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string()
}

async fn agent_poll(
    axum::extract::State((relay, auth)): axum::extract::State<(Shared, RelayAuth)>,
    headers: axum::http::HeaderMap,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    let agent_id = agent_id_header(&headers);
    if !valid_agent_id(&agent_id) {
        return (
            axum::http::StatusCode::BAD_REQUEST,
            "missing or bad X-Agent-Id",
        )
            .into_response();
    }
    if !auth.agent_authorized(&headers, &agent_id) {
        return (axum::http::StatusCode::UNAUTHORIZED, "bad relay token").into_response();
    }
    for _ in 0..60 {
        {
            let mut relay = relay.lock().unwrap();
            // Expired jobs are dropped here, never handed out:
            // the client already timed out on them.
            relay.expire_queue(&agent_id, std::time::Instant::now());
            let popped = relay
                .queues
                .get_mut(&agent_id)
                .and_then(|queue| queue.pop_front());
            if relay
                .queues
                .get(&agent_id)
                .is_some_and(|queue| queue.is_empty())
            {
                relay.queues.remove(&agent_id);
            }
            if let Some(queued) = popped {
                return axum::Json(queued.job).into_response();
            }
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    axum::http::StatusCode::NO_CONTENT.into_response()
}

async fn agent_respond(
    axum::extract::State((relay, auth)): axum::extract::State<(Shared, RelayAuth)>,
    axum::extract::Path(request_id): axum::extract::Path<String>,
    headers: axum::http::HeaderMap,
    axum::Json(resp): axum::Json<JobResponse>,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    let agent_id = agent_id_header(&headers);
    // Migration fallback: an old agent does not send X-Agent-Id
    // on respond. Accept that only while the legacy token is the
    // agent credential; split per-agent tokens always bind.
    let legacy_unbound =
        agent_id.is_empty() && auth.agent_by_id.is_empty() && auth.agent_authorized(&headers, "");
    if !legacy_unbound {
        if !valid_agent_id(&agent_id) {
            return (
                axum::http::StatusCode::BAD_REQUEST,
                "missing or bad X-Agent-Id",
            )
                .into_response();
        }
        if !auth.agent_authorized(&headers, &agent_id) {
            return (axum::http::StatusCode::UNAUTHORIZED, "bad relay token").into_response();
        }
    }
    let mut relay = relay.lock().unwrap();
    match relay.waiting.get(&request_id) {
        Some((owner, _)) if legacy_unbound || owner == &agent_id => {
            let (_, tx) = relay.waiting.remove(&request_id).unwrap();
            let _ = tx.send(resp);
            axum::http::StatusCode::NO_CONTENT.into_response()
        }
        Some(_) => (
            axum::http::StatusCode::FORBIDDEN,
            "request belongs to another agent",
        )
            .into_response(),
        None => (axum::http::StatusCode::NOT_FOUND, "unknown request").into_response(),
    }
}

/// True only for an explicit loopback bind. Hostnames and
/// wildcard binds count as exposed: the warning is the safe side.
fn bind_is_loopback(bind: &str) -> bool {
    match bind.parse::<std::net::SocketAddr>() {
        Ok(addr) => addr.ip().is_loopback(),
        Err(_) => false,
    }
}

fn router(auth: RelayAuth) -> axum::Router {
    let state: (Shared, RelayAuth) = (Arc::new(Mutex::new(Relay::default())), auth);
    axum::Router::new()
        .route("/a/{agent_id}/{*path}", axum::routing::any(client_call))
        .route("/agent/poll", axum::routing::get(agent_poll))
        .route(
            "/agent/respond/{request_id}",
            axum::routing::post(agent_respond)
                .layer(axum::extract::DefaultBodyLimit::max(16 * 1024 * 1024)),
        )
        .route("/healthz", axum::routing::get(|| async { "ok" }))
        .with_state(state)
}

#[tokio::main]
async fn main() {
    if std::env::args().nth(1).as_deref() == Some("proxy") {
        proxy_main().await;
        return;
    }
    let auth = match RelayAuth::from_env() {
        Ok(auth) => auth,
        Err(message) => {
            eprintln!("muse-relay: {message}");
            std::process::exit(1);
        }
    };
    if auth.uses_legacy() {
        eprintln!(
            "muse-relay: legacy RELAY_TOKEN in use for at least one side; \
             migrate to RELAY_CLIENT_TOKEN and RELAY_AGENT_TOKENS, see docs/RELAY.md"
        );
    }
    let bind = std::env::var("RELAY_BIND").unwrap_or_else(|_| "127.0.0.1:8790".to_string());
    if !bind_is_loopback(&bind) {
        eprintln!(
            "muse-relay: WARNING: RELAY_BIND {bind} is not loopback and this relay \
             speaks plain HTTP: relay tokens and plaintext jobs are visible on the \
             network. Bind loopback behind a TLS reverse proxy you control."
        );
    }
    let listener = tokio::net::TcpListener::bind(&bind).await.expect("bind");
    println!("muse-relay on {bind}");
    axum::serve(listener, router(auth)).await.expect("serve");
}

/// Client-side sealed encryptor: `muse-relay proxy`. Local MCP
/// clients talk plaintext HTTP to loopback; the proxy seals each
/// request to the pinned agent public key and posts the envelope
/// through the relay, so the relay queues ciphertext only. The
/// proxy stores no pairing key: it transits inside the envelope.
/// Secrets come from the environment only, never argv.
/// Env: RELAY_URL, RELAY_AGENT_ID, RELAY_CLIENT_TOKEN,
/// MUSE_SEALED_PUBLIC_KEY, optional RELAY_PROXY_BIND.
#[derive(Clone)]
struct ProxyConfig {
    relay_url: String,
    agent_id: String,
    client_token: String,
    agent_public: [u8; 32],
}

fn relay_url_allowed(url: &str) -> bool {
    let url = url.trim();
    let Some((scheme, rest)) = url.split_once("://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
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

async fn proxy_call(
    axum::extract::State(config): axum::extract::State<ProxyConfig>,
    axum::extract::Path(path): axum::extract::Path<String>,
    req: axum::extract::Request,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    if !(path == "mcp" || path.starts_with("v1/")) {
        return (axum::http::StatusCode::NOT_FOUND, "no such route").into_response();
    }
    // Browser-shaped requests are refused: this proxy is for
    // local MCP clients, and an Origin means a web page is
    // trying to reach it through the owner's browser.
    if req.headers().contains_key("origin") {
        return (axum::http::StatusCode::FORBIDDEN, "origin not allowed").into_response();
    }
    let host = req
        .headers()
        .get("host")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let host_name = host.split(':').next().unwrap_or("");
    if !matches!(host_name, "127.0.0.1" | "localhost" | "[::1]") {
        return (axum::http::StatusCode::FORBIDDEN, "loopback host only").into_response();
    }
    let method = req.method().to_string();
    let query = req
        .uri()
        .query()
        .map(|q| format!("?{q}"))
        .unwrap_or_default();
    let headers = sanitize_forwarded_headers(req.headers());
    let bytes = match axum::body::to_bytes(req.into_body(), 1024 * 1024).await {
        Ok(bytes) => bytes,
        Err(_) => {
            return (
                axum::http::StatusCode::PAYLOAD_TOO_LARGE,
                "request body too large",
            )
                .into_response()
        }
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let (envelope, call) = match sealed::seal_request(
        &config.agent_public,
        &config.agent_id,
        &method,
        &format!("/{path}{query}"),
        headers,
        String::from_utf8_lossy(&bytes).into_owned(),
        now,
    ) {
        Ok(pair) => pair,
        Err(message) => {
            return (axum::http::StatusCode::INTERNAL_SERVER_ERROR, message).into_response()
        }
    };
    let upstream = format!("{}/a/{}/sealed", config.relay_url, config.agent_id);
    let token = config.client_token.clone();
    let agent_id = config.agent_id.clone();
    let result = tokio::task::spawn_blocking(move || {
        let agent = ureq::Agent::config_builder()
            .proxy(None)
            .max_redirects(0)
            .http_status_as_error(false)
            .timeout_global(Some(Duration::from_secs(700)))
            .build()
            .new_agent();
        let mut resp = agent
            .post(&upstream)
            .header("X-Relay-Token", &token)
            .header("Content-Type", "application/json")
            .send_json(serde_json::to_value(&envelope).unwrap_or_default())
            .map_err(|e| e.to_string())?;
        let status = resp.status().as_u16();
        let text = resp
            .body_mut()
            .with_config()
            .limit(16 * 1024 * 1024)
            .read_to_string()
            .map_err(|e| e.to_string())?;
        Ok::<(u16, String), String>((status, text))
    })
    .await;
    let (status, text) = match result {
        Ok(Ok(pair)) => pair,
        _ => {
            return (
                axum::http::StatusCode::BAD_GATEWAY,
                "relay unreachable; sealed call not retried in plaintext",
            )
                .into_response()
        }
    };
    if status != 200 {
        // Plaintext relay/agent error (bad token, stale, replay).
        // Surface it; never fall back to a plaintext call.
        return axum::http::Response::builder()
            .status(status)
            .header("content-type", "application/json")
            .body(axum::body::Body::from(text))
            .unwrap()
            .into_response();
    }
    let sealed_response: sealed::Envelope = match serde_json::from_str(&text) {
        Ok(envelope) => envelope,
        Err(_) => {
            return (
                axum::http::StatusCode::BAD_GATEWAY,
                "agent response was not a sealed envelope",
            )
                .into_response()
        }
    };
    match call.open_response(&agent_id, &sealed_response) {
        Ok(inner) => {
            let mut builder = axum::http::Response::builder().status(inner.status);
            for (k, v) in &inner.headers {
                if k.eq_ignore_ascii_case("content-type") {
                    builder = builder.header(k, v);
                }
            }
            builder
                .body(axum::body::Body::from(inner.body))
                .unwrap()
                .into_response()
        }
        Err(message) => (axum::http::StatusCode::BAD_GATEWAY, message).into_response(),
    }
}

async fn proxy_main() {
    let relay_url = std::env::var("RELAY_URL").unwrap_or_default();
    let relay_url = relay_url.trim().trim_end_matches('/').to_string();
    let agent_id = std::env::var("RELAY_AGENT_ID").unwrap_or_default();
    let client_token = std::env::var("RELAY_CLIENT_TOKEN").unwrap_or_default();
    let public_text = std::env::var("MUSE_SEALED_PUBLIC_KEY").unwrap_or_default();
    let agent_public = match sealed::parse_public_key(&public_text) {
        Ok(public) => public,
        Err(message) => {
            eprintln!("muse-relay proxy: MUSE_SEALED_PUBLIC_KEY: {message}");
            std::process::exit(1);
        }
    };
    if !relay_url_allowed(&relay_url) || !valid_agent_id(&agent_id) || client_token.len() < 16 {
        eprintln!(
            "muse-relay proxy: set RELAY_URL (https), RELAY_AGENT_ID, RELAY_CLIENT_TOKEN (16+ chars)"
        );
        std::process::exit(1);
    }
    let bind = std::env::var("RELAY_PROXY_BIND").unwrap_or_else(|_| "127.0.0.1:8791".to_string());
    let addr: std::net::SocketAddr = match bind.parse::<std::net::SocketAddr>() {
        Ok(addr) if addr.ip().is_loopback() => addr,
        _ => {
            eprintln!("muse-relay proxy: RELAY_PROXY_BIND must be a loopback address");
            std::process::exit(1);
        }
    };
    println!(
        "muse-relay proxy on {addr} -> {relay_url}/a/{agent_id}/sealed, agent key fingerprint {}",
        sealed::fingerprint(&agent_public)
    );
    let config = ProxyConfig {
        relay_url,
        agent_id,
        client_token,
        agent_public,
    };
    let app = axum::Router::new()
        .route("/{*path}", axum::routing::any(proxy_call))
        .with_state(config);
    let listener = tokio::net::TcpListener::bind(addr).await.expect("bind");
    axum::serve(listener, app).await.expect("serve");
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

    #[test]
    fn token_map_parsing() {
        let map = parse_token_map("pc1=agent-token-pc1-123, pc2=agent-token-pc2-123", "X").unwrap();
        assert_eq!(map["pc1"], "agent-token-pc1-123");
        assert!(parse_token_map("pc1=short", "X").is_err());
        assert!(parse_token_map("bad id=agent-token-123456", "X").is_err());
        assert!(parse_token_map("noequals", "X").is_err());
    }

    #[test]
    fn token_map_rejects_duplicates_and_never_echoes_tokens() {
        assert!(parse_token_map("pc1=agent-token-pc1-123,pc1=agent-token-pc1-456", "X").is_err());
        assert!(parse_token_map("pc1=shared-token-123456,pc2=shared-token-123456", "X").is_err());
        // A malformed entry that is a bare token must not be
        // echoed into the error (it lands in service logs).
        let err = parse_token_map("bare-secret-token-123456", "X").unwrap_err();
        assert!(!err.contains("bare-secret"), "{err}");
        let err = parse_token_map("bad id!=agent-token-123456", "X").unwrap_err();
        assert!(!err.contains("agent-token"), "{err}");
    }

    #[test]
    fn identical_client_and_agent_tokens_refused() {
        let auth = RelayAuth {
            legacy: None,
            client: Some("same-token-123456789".into()),
            client_by_agent: HashMap::new(),
            agent_by_id: parse_token_map("pc1=same-token-123456789", "X").unwrap(),
        };
        assert!(auth.validate_distinct_tokens().is_err());
        let auth = RelayAuth {
            legacy: Some("legacy-token-123456".into()),
            client: None,
            client_by_agent: parse_token_map("pc1=legacy-token-123456", "X").unwrap(),
            agent_by_id: HashMap::new(),
        };
        assert!(auth.validate_distinct_tokens().is_err());
        // Legacy alone stays legal: both sides is its migration job.
        assert!(RelayAuth::legacy("legacy-token-123456")
            .validate_distinct_tokens()
            .is_ok());
    }

    #[test]
    fn bind_loopback_detection() {
        assert!(bind_is_loopback("127.0.0.1:8790"));
        assert!(bind_is_loopback("[::1]:8790"));
        assert!(!bind_is_loopback("0.0.0.0:8790"));
        assert!(!bind_is_loopback("192.168.1.5:8790"));
        assert!(!bind_is_loopback("localhost:8790"));
    }

    #[test]
    fn expired_and_timed_out_jobs_leave_the_queue() {
        let mut relay = Relay::default();
        let job = |id: &str| Job {
            request_id: id.to_string(),
            method: "POST".into(),
            path: "/v1/tools/health".into(),
            headers: Vec::new(),
            body: "{}".into(),
        };
        let now = std::time::Instant::now();
        relay.queues.insert(
            "pc1".into(),
            VecDeque::from([
                QueuedJob {
                    job: job("1"),
                    enqueued: now - JOB_TTL - Duration::from_secs(1),
                },
                QueuedJob {
                    job: job("2"),
                    enqueued: now,
                },
            ]),
        );
        let (tx, _rx) = tokio::sync::oneshot::channel();
        relay.waiting.insert("1".into(), ("pc1".into(), tx));
        relay.expire_queue("pc1", now);
        let queue = &relay.queues["pc1"];
        assert_eq!(queue.len(), 1);
        assert_eq!(queue[0].job.request_id, "2");
        assert!(!relay.waiting.contains_key("1"));
        // Client timeout path: the queued job is pulled too.
        relay.remove_queued("pc1", "2");
        assert!(!relay.queues.contains_key("pc1"));
        assert!(JOB_TTL < CLIENT_TIMEOUT);
    }

    #[test]
    fn relay_paths() {
        assert!(relay_path_allowed("v1/health"));
        assert!(relay_path_allowed("v1/tools/health"));
        assert!(relay_path_allowed("mcp"));
        assert!(!relay_path_allowed(""));
        assert!(!relay_path_allowed("dashboard/mode"));
        assert!(!relay_path_allowed("v1/../dashboard/mode"));
        assert!(!relay_path_allowed("v1\\..\\dashboard"));
    }

    fn raw(port: u16, request: &str) -> String {
        let mut stream = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        // A stuck relay must fail the test, not hang CI forever.
        stream
            .set_read_timeout(Some(Duration::from_secs(35)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        stream.write_all(request.as_bytes()).unwrap();
        let mut out = String::new();
        let _ = stream.read_to_string(&mut out);
        out
    }

    async fn serve(auth: RelayAuth) -> u16 {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move { axum::serve(listener, router(auth)).await.unwrap() });
        port
    }

    async fn raw_async(port: u16, request: String) -> String {
        tokio::task::spawn_blocking(move || raw(port, &request))
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn routing_and_auth() {
        let port = serve(RelayAuth::legacy("test-token-123456")).await;
        // Bad token rejected on client and agent sides.
        let bad = raw_async(
            port,
            "GET /a/pc1/v1/health HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n".into(),
        )
        .await;
        assert!(bad.contains("401"), "{bad}");
        // Client call queued, agent polls it, responds, client gets it.
        // Spoofed dashboard headers must not cross the relay.
        let client = tokio::task::spawn_blocking(move || {
            raw(port, "POST /a/pc1/v1/tools/health HTTP/1.1\r\nHost: 127.0.0.1:8765\r\nOrigin: http://127.0.0.1:8765\r\nX-Forwarded-For: 127.0.0.1\r\nCookie: session=spoof\r\nX-Relay-Token: test-token-123456\r\nAuthorization: Bearer pairing\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
        });
        tokio::time::sleep(Duration::from_millis(200)).await;
        let poll = raw_async(
            port,
            "GET /agent/poll HTTP/1.1\r\nHost: x\r\nX-Relay-Token: test-token-123456\r\nX-Agent-Id: pc1\r\nConnection: close\r\n\r\n".into(),
        )
        .await;
        assert!(poll.contains("/v1/tools/health"), "{poll}");
        assert!(
            poll.contains("Bearer pairing"),
            "pairing key forwarded end to end: {poll}"
        );
        for spoofed in [
            "127.0.0.1:8765",
            "session=spoof",
            "x-forwarded-for",
            "origin",
        ] {
            assert!(
                !poll.to_lowercase().contains(spoofed),
                "spoofed header {spoofed} crossed the relay: {poll}"
            );
        }
        let job: Job = serde_json::from_str(poll.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        let body = serde_json::json!({"status":200,"headers":[["Content-Type","application/json"]],"body":"{\"ok\":true}"}).to_string();
        let respond = raw_async(
            port,
            format!("POST /agent/respond/{} HTTP/1.1\r\nHost: x\r\nX-Relay-Token: test-token-123456\r\nX-Agent-Id: pc1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", job.request_id, body.len(), body),
        )
        .await;
        assert!(respond.contains("204"), "{respond}");
        let client = client.await.unwrap();
        assert!(
            client.contains("200") && client.contains("{\"ok\":true}"),
            "{client}"
        );
    }

    #[tokio::test]
    async fn split_tokens_are_bound_to_agent() {
        let auth = RelayAuth {
            legacy: None,
            client: Some("client-token-123456".into()),
            client_by_agent: HashMap::new(),
            agent_by_id: parse_token_map("pc1=agent-token-pc1-123,pc2=agent-token-pc2-123", "X")
                .unwrap(),
        };
        let port = serve(auth).await;
        // Client token cannot poll as an agent.
        let poll = raw_async(
            port,
            "GET /agent/poll HTTP/1.1\r\nHost: x\r\nX-Relay-Token: client-token-123456\r\nX-Agent-Id: pc1\r\nConnection: close\r\n\r\n".into(),
        )
        .await;
        assert!(poll.contains("401"), "{poll}");
        // Agent token for pc2 cannot poll pc1's queue.
        let poll = raw_async(
            port,
            "GET /agent/poll HTTP/1.1\r\nHost: x\r\nX-Relay-Token: agent-token-pc2-123\r\nX-Agent-Id: pc1\r\nConnection: close\r\n\r\n".into(),
        )
        .await;
        assert!(poll.contains("401"), "{poll}");
        // Agent token cannot make client calls.
        let call = raw_async(
            port,
            "GET /a/pc1/v1/health HTTP/1.1\r\nHost: x\r\nX-Relay-Token: agent-token-pc1-123\r\nConnection: close\r\n\r\n".into(),
        )
        .await;
        assert!(call.contains("401"), "{call}");
        // Dashboard paths are never queued, even with a local Host.
        let dash = raw_async(
            port,
            "POST /a/pc1/dashboard/mode HTTP/1.1\r\nHost: 127.0.0.1:8765\r\nX-Relay-Token: client-token-123456\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".into(),
        )
        .await;
        assert!(dash.contains("404"), "{dash}");
        // Queue a call for pc1; pc2 cannot answer it, pc1 can.
        let client = tokio::task::spawn_blocking(move || {
            raw(port, "POST /a/pc1/v1/tools/health HTTP/1.1\r\nHost: x\r\nX-Relay-Token: client-token-123456\r\nAuthorization: Bearer pairing\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
        });
        tokio::time::sleep(Duration::from_millis(200)).await;
        let poll = raw_async(
            port,
            "GET /agent/poll HTTP/1.1\r\nHost: x\r\nX-Relay-Token: agent-token-pc1-123\r\nX-Agent-Id: pc1\r\nConnection: close\r\n\r\n".into(),
        )
        .await;
        let job: Job = serde_json::from_str(poll.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        let body = serde_json::json!({"status":200,"headers":[],"body":"ok"}).to_string();
        let wrong = raw_async(
            port,
            format!("POST /agent/respond/{} HTTP/1.1\r\nHost: x\r\nX-Relay-Token: agent-token-pc2-123\r\nX-Agent-Id: pc2\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", job.request_id, body.len(), body),
        )
        .await;
        assert!(wrong.contains("403"), "{wrong}");
        let right = raw_async(
            port,
            format!("POST /agent/respond/{} HTTP/1.1\r\nHost: x\r\nX-Relay-Token: agent-token-pc1-123\r\nX-Agent-Id: pc1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", job.request_id, body.len(), body),
        )
        .await;
        assert!(right.contains("204"), "{right}");
        let client = client.await.unwrap();
        assert!(client.contains("200"), "{client}");
    }

    #[tokio::test]
    async fn sealed_job_crosses_relay_as_ciphertext_only() {
        let port = serve(RelayAuth::legacy("test-token-123456")).await;
        let private = sealed::generate_private().unwrap();
        let public = sealed::public_from_private(&private);
        let (envelope, call) = sealed::seal_request(
            &public,
            "pc1",
            "POST",
            "/v1/tools/health",
            vec![("authorization".into(), "Bearer pairing-secret".into())],
            "{}".into(),
            1_700_000_000,
        )
        .unwrap();
        let body = serde_json::to_string(&envelope).unwrap();
        let client = tokio::task::spawn_blocking(move || {
            raw(port, &format!("POST /a/pc1/sealed HTTP/1.1\r\nHost: x\r\nX-Relay-Token: test-token-123456\r\nAuthorization: Bearer outer-secret\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body))
        });
        tokio::time::sleep(Duration::from_millis(200)).await;
        let poll = raw_async(
            port,
            "GET /agent/poll HTTP/1.1\r\nHost: x\r\nX-Relay-Token: test-token-123456\r\nX-Agent-Id: pc1\r\nConnection: close\r\n\r\n".into(),
        )
        .await;
        // Never substring-search the raw poll for plaintext words:
        // base64 ciphertext can randomly spell "health" or "ok",
        // which made this test flaky in CI. Markers with a hyphen
        // cannot appear in standard base64; the rest is checked
        // on the parsed job fields.
        for leaked in ["pairing-secret", "outer-secret"] {
            assert!(!poll.contains(leaked), "{leaked} leaked to relay: {poll}");
        }
        let job: Job = serde_json::from_str(poll.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        assert_eq!(job.path, "/sealed");
        assert!(
            job.headers
                .iter()
                .all(|(name, _)| !name.eq_ignore_ascii_case("authorization")),
            "authorization header crossed in clear: {:?}",
            job.headers
        );
        let queued: sealed::Envelope = serde_json::from_str(&job.body).unwrap();
        let (inner, opened) = sealed::open_request(&private, "pc1", &queued).unwrap();
        assert_eq!(inner.path, "/v1/tools/health");
        let sealed_response = opened
            .seal_response(
                "pc1",
                &sealed::InnerResponse {
                    status: 200,
                    headers: vec![("content-type".into(), "application/json".into())],
                    body: "{\"ok\":true}".into(),
                },
            )
            .unwrap();
        let resp_body = serde_json::json!({"status":200,"headers":[["Content-Type","application/json"]],"body":serde_json::to_string(&sealed_response).unwrap()}).to_string();
        let respond = raw_async(
            port,
            format!("POST /agent/respond/{} HTTP/1.1\r\nHost: x\r\nX-Relay-Token: test-token-123456\r\nX-Agent-Id: pc1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", job.request_id, resp_body.len(), resp_body),
        )
        .await;
        assert!(respond.contains("204"), "{respond}");
        let client = client.await.unwrap();
        assert!(
            !client.contains("{\"ok\":true}"),
            "response plaintext leaked: {client}"
        );
        let envelope: sealed::Envelope =
            serde_json::from_str(client.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        let inner = call.open_response("pc1", &envelope).unwrap();
        assert_eq!(inner.status, 200);
        assert!(inner.body.contains("ok"));
    }
}
