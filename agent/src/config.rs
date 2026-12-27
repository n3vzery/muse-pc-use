use crate::*;
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Clone)]
pub(crate) struct Config {
    pub(crate) port: u16,
    /// User-facing mode: observe, approve, auto or turbo.
    #[serde(default = "default_mode")]
    pub(crate) mode: String,
    /// Unix seconds when Turbo falls back to Approve, None means until off.
    #[serde(default)]
    pub(crate) turbo_until: Option<u64>,
    /// Explicit dashboard opt-in: keep Turbo across restarts and
    /// updates. Default off, Turbo is a session grant that resets
    /// to Approve on restart. Dashboard only, never via the API.
    #[serde(default)]
    pub(crate) turbo_persistent: bool,
    /// Explicit dashboard opt-in: run elevated so admin windows
    /// accept input (UIPI). Default off. Ticking relaunches via
    /// the UAC prompt; the flag alone never elevates silently and
    /// startup does not prompt. Dashboard only, never via API.
    #[serde(default)]
    pub(crate) elevated_opt_in: bool,
    /// Hex SHA-256 of the API key. The key itself is never stored.
    pub(crate) key_hash: String,
    /// Folders Muse may access. Hard deny rules apply inside them too.
    #[serde(default = "files::default_allowlist")]
    pub(crate) allowlist: Vec<String>,
    /// Whether the first-launch autostart question was answered.
    #[serde(default)]
    pub(crate) autostart_asked: bool,
    /// Autostart was enabled once by default (v0.8.3+). After that
    /// the dashboard toggle owns the choice, never re-enabled here.
    #[serde(default)]
    pub(crate) autostart_default_done: bool,
    /// Agent version that last created the desktop shortcut. A new
    /// version refreshes it once; deleting it is respected until
    /// the next update instead of recreating every launch.
    #[serde(default)]
    pub(crate) shortcut_version: String,
    /// Cloudflare Quick Tunnel on or off, dashboard toggle. Off by
    /// default since v0.2.1: Muse cloud egress is blocked by Cloudflare
    /// on quick tunnels, Tailscale Serve is the working transport.
    /// Existing configs keep their saved choice.
    #[serde(default)]
    pub(crate) tunnel_enabled: bool,
    /// Named crypto choices in one place, so the next migration is a
    /// config change, not a hunt through the code. See SPEC.md.
    #[serde(default)]
    pub(crate) crypto: CryptoConfig,
    /// Persisted approval rules, dashboard-edited only. A deny
    /// rule is a hard block in every mode, Turbo included, with
    /// no approval card. An allow rule skips the card only for
    /// non-destructive calls; it never overrides a deny rule or
    /// a destructive call.
    #[serde(default)]
    pub(crate) approval_rules: Vec<ApprovalRule>,
    /// Self-host relay (optional): outbound long-poll to the
    /// owner's own relay. relay_token is the per-agent relay
    /// token, bound to relay_id on the relay (RELAY_AGENT_TOKENS
    /// there). The relay client token is a different secret held
    /// by the relay and the client only; it is never stored in
    /// this config. Neither token is the pairing key, and the
    /// agent token is never logged or rendered back.
    #[serde(default)]
    pub(crate) relay_url: String,
    #[serde(default)]
    pub(crate) relay_token: String,
    #[serde(default)]
    pub(crate) relay_id: String,
}

#[derive(Serialize, Deserialize, Clone)]
pub(crate) struct ApprovalRule {
    /// allow or deny.
    pub(crate) decision: String,
    /// Tool name, or * for every tool.
    pub(crate) tool: String,
    /// Glob over the call subject: command text for shell tools,
    /// path for file tools.
    pub(crate) pattern: String,
}

#[derive(Serialize, Deserialize, Clone)]
pub(crate) struct CryptoConfig {
    /// Pairing key hash. SHA-256 of a 256-bit random key.
    #[serde(default = "default_key_hash_alg")]
    pub(crate) key_hash_alg: String,
    /// Payload encryption for the planned own relay. AES-256-GCM with a
    /// 256-bit key stays post-quantum safe (Grover only halves it).
    #[serde(default = "default_payload_alg")]
    pub(crate) payload_alg: String,
    /// Key exchange for the planned own relay pairing: hybrid classical
    /// plus ML-KEM (FIPS 203), as in TLS group X25519MLKEM768.
    #[serde(default = "default_kex_alg")]
    pub(crate) kex_alg: String,
}

impl Default for CryptoConfig {
    fn default() -> Self {
        CryptoConfig {
            key_hash_alg: default_key_hash_alg(),
            payload_alg: default_payload_alg(),
            kex_alg: default_kex_alg(),
        }
    }
}

pub(crate) fn default_key_hash_alg() -> String {
    "sha-256".to_string()
}
pub(crate) fn default_payload_alg() -> String {
    "aes-256-gcm".to_string()
}
pub(crate) fn default_kex_alg() -> String {
    "x25519mlkem768".to_string()
}

pub(crate) fn default_mode() -> String {
    "approve".to_string()
}

pub(crate) fn config_dir() -> PathBuf {
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        if !local.is_empty() {
            return PathBuf::from(local).join("muse-pc-use");
        }
    }
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."))
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub(crate) fn sha256_hex(text: &str) -> String {
    hex(&Sha256::digest(text.as_bytes()))
}

/// Constant-time compare so key checks do not leak prefix matches.
pub(crate) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

pub(crate) fn random_hex(bytes: usize) -> Result<String, String> {
    let mut buf = vec![0u8; bytes];
    #[cfg(windows)]
    win::random_bytes(&mut buf)?;
    #[cfg(not(windows))]
    {
        // Development stub only. The shipped binary is Windows-only and uses
        // BCryptGenRandom above.
        let seed = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        for (i, b) in buf.iter_mut().enumerate() {
            *b = ((seed >> (i % 16 * 8)) & 0xff) as u8 ^ (i as u8).wrapping_mul(31);
        }
    }
    Ok(hex(&buf))
}

pub(crate) fn load_or_create_config(dir: &PathBuf) -> Result<(Config, PathBuf, Option<String>), String> {
    std::fs::create_dir_all(dir).map_err(|e| format!("create config dir: {e}"))?;
    let path = dir.join("config.json");
    if path.exists() {
        let text = std::fs::read_to_string(&path).map_err(|e| format!("read config: {e}"))?;
        let config: Config =
            serde_json::from_str(&text).map_err(|e| format!("parse config: {e}"))?;
        return Ok((config, path, None));
    }
    // First run: generate the pairing key, store only its hash.
    let key = random_hex(32)?;
    let config = Config {
        port: DEFAULT_PORT,
        mode: default_mode(),
        turbo_until: None,
        turbo_persistent: false,
        elevated_opt_in: false,
        key_hash: sha256_hex(&key),
        allowlist: files::default_allowlist(),
        autostart_asked: false,
        autostart_default_done: false,
        shortcut_version: String::new(),
        tunnel_enabled: false,
        crypto: CryptoConfig::default(),
        approval_rules: Vec::new(),
        relay_url: String::new(),
        relay_token: String::new(),
        relay_id: String::new(),
    };
    save_config(&path, &config)?;
    Ok((config, path, Some(key)))
}

pub(crate) fn save_config(path: &PathBuf, config: &Config) -> Result<(), String> {
    let text = serde_json::to_string_pretty(config).map_err(|e| e.to_string())?;
    std::fs::write(path, text).map_err(|e| format!("write config: {e}"))
}

pub(crate) fn timestamp() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    // Unix seconds are enough for a local log and avoid a date crate.
    format!("{secs}")
}

