//! Sealed envelope for blind relay (v0.16). HPKE-base-mode shape,
//! hand-assembled from audited primitives because the hpke crate
//! is not vendored here: ephemeral X25519 (curve25519-dalek
//! Montgomery ladder, clamped scalar), HKDF-SHA256 key schedule,
//! AES-256-GCM. This is a custom protocol in HPKE's shape, not
//! RFC 9180 wire format, and docs say so. Shared by the agent
//! (decrypt) and the muse-relay binary (client proxy encryptor)
//! via #[path] include, so it must stay self-contained: no
//! crate::* imports.
//!
//! Honest limits: static agent key means no forward secrecy for
//! requests; recorded ciphertext plus a later private-key
//! compromise decrypts past requests including the pairing key
//! inside. Anyone with the public key can seal; the pairing key
//! inside the envelope is still the client authentication.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use base64::Engine;
use curve25519_dalek::montgomery::MontgomeryPoint;
use hkdf::Hkdf;
use sha2::{Digest, Sha256};

pub const SEALED_VERSION: u64 = 1;
pub const MAX_SEALED_BYTES: usize = 2 * 1024 * 1024;
const REPLAY_WINDOW_SECS: u64 = 600;
const FUTURE_SKEW_SECS: u64 = 120;
const REPLAY_CACHE_CAP: usize = 4096;

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}
fn unb64(text: &str) -> Result<Vec<u8>, String> {
    base64::engine::general_purpose::STANDARD
        .decode(text)
        .map_err(|_| "bad base64 in sealed envelope".to_string())
}

pub fn random_bytes(buf: &mut [u8]) -> Result<(), String> {
    getrandom::fill(buf).map_err(|e| format!("CSPRNG failed: {e}"))
}

fn x25519(private: &[u8; 32], peer_public: &[u8; 32]) -> Result<[u8; 32], String> {
    let shared = MontgomeryPoint(*peer_public)
        .mul_clamped(*private)
        .to_bytes();
    if shared.iter().all(|b| *b == 0) {
        return Err("degenerate X25519 shared secret".into());
    }
    Ok(shared)
}

pub fn public_from_private(private: &[u8; 32]) -> [u8; 32] {
    let mut base = [0u8; 32];
    base[0] = 9;
    MontgomeryPoint(base).mul_clamped(*private).to_bytes()
}

pub fn generate_private() -> Result<[u8; 32], String> {
    let mut private = [0u8; 32];
    random_bytes(&mut private)?;
    Ok(private)
}

/// Dashboard/proxy copy format, prefixed so it cannot be confused
/// with the pairing key or relay tokens.
pub fn format_public_key(public: &[u8; 32]) -> String {
    format!("mpcu-sealed1_{}", b64(public))
}

pub fn parse_public_key(text: &str) -> Result<[u8; 32], String> {
    let raw = text
        .trim()
        .strip_prefix("mpcu-sealed1_")
        .ok_or("public key must start with mpcu-sealed1_")?;
    let bytes = unb64(raw)?;
    bytes
        .try_into()
        .map_err(|_| "public key must be 32 bytes".to_string())
}

pub fn fingerprint(public: &[u8; 32]) -> String {
    let digest = Sha256::digest(public);
    digest[..8]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

fn derive(
    shared: &[u8; 32],
    enc: &[u8; 32],
    agent_public: &[u8; 32],
    info: &str,
) -> ([u8; 32], [u8; 12]) {
    let mut salt = Vec::with_capacity(64);
    salt.extend_from_slice(enc);
    salt.extend_from_slice(agent_public);
    let hkdf = Hkdf::<Sha256>::new(Some(&salt), shared);
    let mut okm = [0u8; 44];
    hkdf.expand(info.as_bytes(), &mut okm)
        .expect("44 bytes is within HKDF-SHA256 limits");
    let mut key = [0u8; 32];
    let mut nonce = [0u8; 12];
    key.copy_from_slice(&okm[..32]);
    nonce.copy_from_slice(&okm[32..]);
    (key, nonce)
}

fn aad(agent_id: &str, direction: &str) -> Vec<u8> {
    format!("muse-pc-use sealed v{SEALED_VERSION} {direction} {agent_id}").into_bytes()
}

#[derive(serde::Serialize, serde::Deserialize)]
pub struct Envelope {
    pub v: u64,
    pub enc: String,
    pub ct: String,
}

#[derive(serde::Serialize, serde::Deserialize, Clone)]
pub struct InnerRequest {
    pub v: u64,
    pub ts: u64,
    pub nonce: String,
    pub method: String,
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub body: String,
}

#[derive(serde::Serialize, serde::Deserialize, Clone)]
pub struct InnerResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: String,
}

/// Client side state for one sealed call: keeps the ephemeral
/// private key so the response can be opened.
pub struct SealedCall {
    ephemeral_private: [u8; 32],
    enc: [u8; 32],
    agent_public: [u8; 32],
    request_nonce: [u8; 16],
}

pub fn seal_request(
    agent_public: &[u8; 32],
    agent_id: &str,
    method: &str,
    path: &str,
    headers: Vec<(String, String)>,
    body: String,
    now_unix: u64,
) -> Result<(Envelope, SealedCall), String> {
    let ephemeral_private = generate_private()?;
    let enc = public_from_private(&ephemeral_private);
    let shared = x25519(&ephemeral_private, agent_public)?;
    let mut request_nonce = [0u8; 16];
    random_bytes(&mut request_nonce)?;
    let inner = InnerRequest {
        v: SEALED_VERSION,
        ts: now_unix,
        nonce: b64(&request_nonce),
        method: method.to_string(),
        path: path.to_string(),
        headers,
        body,
    };
    let plaintext = serde_json::to_vec(&inner).map_err(|e| e.to_string())?;
    let (key, nonce) = derive(
        &shared,
        &enc,
        agent_public,
        &format!("muse-pc-use sealed v{SEALED_VERSION} request {agent_id}"),
    );
    let cipher = Aes256Gcm::new(&Key::<Aes256Gcm>::try_from(key.as_slice()).expect("32 byte key"));
    let ct = cipher
        .encrypt(
            &Nonce::try_from(nonce.as_slice()).expect("12 byte nonce"),
            Payload {
                msg: &plaintext,
                aad: &aad(agent_id, "request"),
            },
        )
        .map_err(|_| "seal failed".to_string())?;
    Ok((
        Envelope {
            v: SEALED_VERSION,
            enc: b64(&enc),
            ct: b64(&ct),
        },
        SealedCall {
            ephemeral_private,
            enc,
            agent_public: *agent_public,
            request_nonce,
        },
    ))
}

impl SealedCall {
    pub fn open_response(
        &self,
        agent_id: &str,
        envelope: &Envelope,
    ) -> Result<InnerResponse, String> {
        if envelope.v != SEALED_VERSION {
            return Err("unsupported sealed version".into());
        }
        let enc: [u8; 32] = unb64(&envelope.enc)?
            .try_into()
            .map_err(|_| "bad enc length".to_string())?;
        if enc != self.enc {
            return Err("sealed response does not match this call".into());
        }
        let shared = x25519(&self.ephemeral_private, &self.agent_public)?;
        let (key, nonce) = derive(
            &shared,
            &self.enc,
            &self.agent_public,
            &format!(
                "muse-pc-use sealed v{SEALED_VERSION} response {agent_id} {}",
                b64(&self.request_nonce)
            ),
        );
        let cipher = Aes256Gcm::new(&Key::<Aes256Gcm>::try_from(key.as_slice()).expect("32 byte key"));
        let plaintext = cipher
            .decrypt(
                &Nonce::try_from(nonce.as_slice()).expect("12 byte nonce"),
                Payload {
                    msg: &unb64(&envelope.ct)?,
                    aad: &aad(agent_id, "response"),
                },
            )
            .map_err(|_| "sealed response failed authentication".to_string())?;
        serde_json::from_slice(&plaintext).map_err(|e| e.to_string())
    }
}

/// Agent side: open one envelope, returning the inner request and
/// a responder that seals the reply under the response key.
pub struct OpenedCall {
    shared: [u8; 32],
    enc: [u8; 32],
    agent_public: [u8; 32],
    request_nonce: [u8; 16],
}

pub fn open_request(
    agent_private: &[u8; 32],
    agent_id: &str,
    envelope: &Envelope,
) -> Result<(InnerRequest, OpenedCall), String> {
    if envelope.v != SEALED_VERSION {
        return Err("unsupported sealed version".into());
    }
    let enc: [u8; 32] = unb64(&envelope.enc)?
        .try_into()
        .map_err(|_| "bad enc length".to_string())?;
    let agent_public = public_from_private(agent_private);
    let shared = x25519(agent_private, &enc)?;
    let (key, nonce) = derive(
        &shared,
        &enc,
        &agent_public,
        &format!("muse-pc-use sealed v{SEALED_VERSION} request {agent_id}"),
    );
    let cipher = Aes256Gcm::new(&Key::<Aes256Gcm>::try_from(key.as_slice()).expect("32 byte key"));
    let plaintext = cipher
        .decrypt(
            &Nonce::try_from(nonce.as_slice()).expect("12 byte nonce"),
            Payload {
                msg: &unb64(&envelope.ct)?,
                aad: &aad(agent_id, "request"),
            },
        )
        .map_err(|_| "sealed request failed authentication".to_string())?;
    let inner: InnerRequest = serde_json::from_slice(&plaintext).map_err(|e| e.to_string())?;
    if inner.v != SEALED_VERSION {
        return Err("unsupported inner sealed version".into());
    }
    let request_nonce: [u8; 16] = unb64(&inner.nonce)?
        .try_into()
        .map_err(|_| "bad inner nonce length".to_string())?;
    Ok((
        inner,
        OpenedCall {
            shared,
            enc,
            agent_public,
            request_nonce,
        },
    ))
}

impl OpenedCall {
    pub fn seal_response(
        &self,
        agent_id: &str,
        response: &InnerResponse,
    ) -> Result<Envelope, String> {
        let plaintext = serde_json::to_vec(response).map_err(|e| e.to_string())?;
        let (key, nonce) = derive(
            &self.shared,
            &self.enc,
            &self.agent_public,
            &format!(
                "muse-pc-use sealed v{SEALED_VERSION} response {agent_id} {}",
                b64(&self.request_nonce)
            ),
        );
        let cipher = Aes256Gcm::new(&Key::<Aes256Gcm>::try_from(key.as_slice()).expect("32 byte key"));
        let ct = cipher
            .encrypt(
                &Nonce::try_from(nonce.as_slice()).expect("12 byte nonce"),
                Payload {
                    msg: &plaintext,
                    aad: &aad(agent_id, "response"),
                },
            )
            .map_err(|_| "seal response failed".to_string())?;
        Ok(Envelope {
            v: SEALED_VERSION,
            enc: b64(&self.enc),
            ct: b64(&ct),
        })
    }
}

/// Replay guard: timestamp window plus nonce cache, checked and
/// inserted atomically by the caller holding the mutex, before
/// dispatch, so one envelope can never execute twice.
#[derive(Default, serde::Serialize, serde::Deserialize)]
pub struct ReplayCache {
    seen: std::collections::HashMap<String, u64>,
}

impl ReplayCache {
    pub fn check_and_insert(
        &mut self,
        nonce_b64: &str,
        ts: u64,
        now_unix: u64,
    ) -> Result<(), String> {
        if ts > now_unix + FUTURE_SKEW_SECS {
            return Err("sealed request timestamp is in the future".into());
        }
        if now_unix.saturating_sub(ts) > REPLAY_WINDOW_SECS {
            return Err("sealed request is stale".into());
        }
        self.seen.retain(|_, seen_ts| {
            now_unix.saturating_sub(*seen_ts) <= REPLAY_WINDOW_SECS + FUTURE_SKEW_SECS
        });
        if self.seen.contains_key(nonce_b64) {
            return Err("sealed request replay".into());
        }
        if self.seen.len() >= REPLAY_CACHE_CAP {
            return Err("sealed replay cache full".into());
        }
        self.seen.insert(nonce_b64.to_string(), ts);
        Ok(())
    }

    /// Persisted form: the cache must survive an agent restart,
    /// or a relay operator could replay a captured envelope
    /// inside the timestamp window after bouncing the agent.
    pub fn to_json(&self) -> String {
        serde_json::to_string(&self.seen).unwrap_or_default()
    }
    pub fn from_json(text: &str) -> Self {
        ReplayCache {
            seen: serde_json::from_str(text).unwrap_or_default(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_tamper() {
        let private = generate_private().unwrap();
        let public = public_from_private(&private);
        let (envelope, call) = seal_request(
            &public,
            "pc1",
            "POST",
            "/v1/tools/health",
            vec![("authorization".into(), "Bearer secret".into())],
            "{}".into(),
            1_700_000_000,
        )
        .unwrap();
        let wire = serde_json::to_string(&envelope).unwrap();
        assert!(!wire.contains("secret") && !wire.contains("health"));
        let (inner, opened) = open_request(&private, "pc1", &envelope).unwrap();
        assert_eq!(inner.path, "/v1/tools/health");
        // Wrong agent id: AAD and info binding refuse.
        assert!(open_request(&private, "pc2", &envelope).is_err());
        // Tampered ciphertext refuses.
        let mut bad = Envelope {
            v: 1,
            enc: envelope.enc.clone(),
            ct: envelope.ct.clone(),
        };
        let mut ct = unb64(&bad.ct).unwrap();
        ct[0] ^= 1;
        bad.ct = b64(&ct);
        assert!(open_request(&private, "pc1", &bad).is_err());
        // Response roundtrip.
        let response = InnerResponse {
            status: 200,
            headers: vec![("content-type".into(), "application/json".into())],
            body: "{\"ok\":true}".into(),
        };
        let sealed = opened.seal_response("pc1", &response).unwrap();
        let opened_response = call.open_response("pc1", &sealed).unwrap();
        assert_eq!(opened_response.status, 200);
        assert!(call.open_response("pc2", &sealed).is_err());
    }

    #[test]
    fn public_key_format_and_fingerprint() {
        let private = [7u8; 32];
        let public = public_from_private(&private);
        let text = format_public_key(&public);
        assert_eq!(parse_public_key(&text).unwrap(), public);
        assert!(parse_public_key("nope").is_err());
        assert_eq!(fingerprint(&public).split(':').count(), 8);
    }

    #[test]
    fn replay_window_and_duplicate() {
        let mut cache = ReplayCache::default();
        assert!(cache.check_and_insert("n1", 1000, 1000).is_ok());
        assert!(cache.check_and_insert("n1", 1000, 1001).is_err());
        assert!(cache.check_and_insert("n2", 100, 1000).is_err());
        assert!(cache.check_and_insert("n3", 2000, 1000).is_err());
    }
}
