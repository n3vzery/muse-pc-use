use crate::*;
use serde::{Deserialize, Serialize};
use std::path::Path;

fn default_true() -> bool {
    true
}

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
    /// Dashboard Pause state, persisted (v0.18.1): a restart or
    /// self-update restores the pause instead of silently
    /// re-enabling GUI input. Dashboard only, never via the API.
    /// The kill switch clears it, in memory and here.
    #[serde(default)]
    pub(crate) paused: bool,
    /// Dashboard guide mode, persisted (v0.18.1) for the same
    /// reason: a restart must not silently turn dry-run plans
    /// back into executions. Dashboard only, never via the API.
    #[serde(default)]
    pub(crate) guide_mode: bool,
    /// Agent cursor overlay (v1.1.0), default on for GUI actions.
    #[serde(default = "default_true")]
    pub(crate) overlay_enabled: bool,
    /// Control pill "Never show" (v1.1.8): set from the pill
    /// itself, cleared only in the dashboard. The cursor label
    /// and the control session are unaffected; Allow/Return then
    /// live in the dashboard and on Ctrl+Alt+M.
    #[serde(default)]
    pub(crate) control_pill_never_show: bool,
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
    /// Timeline thumbnails in the dashboard (v0.13 timeline).
    /// Default off: capturing/storing thumbnails is opt-in.
    #[serde(default)]
    pub(crate) timeline_thumbnails: bool,
    #[serde(default)]
    pub(crate) relay_url: String,
    #[serde(default)]
    pub(crate) relay_token: String,
    #[serde(default)]
    pub(crate) relay_id: String,
    /// Blind relay sealed-envelope private key, base64 32 bytes,
    /// generated only from the dashboard. Same sensitivity class
    /// as relay_token; never rendered back, only the public key
    /// and fingerprint are shown for pinning in the client proxy.
    #[serde(default)]
    pub(crate) relay_sealed_private: String,
    /// When on, plaintext relay jobs are refused: only sealed
    /// envelopes dispatch. Dashboard only, needs a sealed key.
    #[serde(default)]
    pub(crate) relay_sealed_only: bool,
    /// Shell sandbox level for Approve/Auto/Observe: empty or
    /// "level1" (default, job containment + clean env), "level2"
    /// (write-restricted token, opt-in), "off" only by dashboard.
    /// Turbo ignores this and stays bypass. Dashboard only.
    #[serde(default)]
    pub(crate) sandbox_level: String,
    /// PreToolUse/PostToolUse hooks, dashboard-edited only.
    /// Never accepted from the API or tool params.
    #[serde(default)]
    pub(crate) hooks: hooks::HooksConfig,
    /// Scoped per-client keys, dashboard-created only. Hashes
    /// only, same as the master key. Empty on old configs.
    #[serde(default)]
    pub(crate) client_keys: Vec<keys::ClientKey>,
    /// Post-edit syntax diagnostics, config/dashboard only.
    #[serde(default)]
    pub(crate) diagnostics: diagnostics::DiagnosticsConfig,
    /// Sandbox level 3 spike gate (v0.17): dedicated local users
    /// provisioned by the owner as admin. The agent never creates
    /// accounts, passwords, firewall rules or ACLs. Empty means
    /// not provisioned and level3 shell calls refuse honestly.
    #[serde(default)]
    pub(crate) sandbox_level3_offline_user: String,
    #[serde(default)]
    pub(crate) sandbox_level3_online_user: String,
    /// offline (default) or online: which dedicated user a
    /// level3 shell would use once the broker gate is met.
    #[serde(default)]
    pub(crate) sandbox_level3_network: String,
    /// Owner approval PIN, salted SHA-256 only. Dashboard only,
    /// never via API. Empty means PIN factor off.
    #[serde(default)]
    pub(crate) owner_pin_salt: String,
    #[serde(default)]
    pub(crate) owner_pin_hash: String,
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
    "x25519-hkdf-sha256 sealed-v1 (mlkem deferred)".to_string()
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

pub(crate) fn owner_pin_hash(salt: &str, pin: &str) -> String {
    let mut value = format!("{salt}:{pin}");
    for _ in 0..100_000 {
        value = sha256_hex(&value);
    }
    value
}
// The dashboard handler precomputes this check outside the
// State lock (100k SHA-256 rounds); this stays as the plain
// config-taking form for tests and future callers.
#[allow(dead_code)]
pub(crate) fn owner_pin_valid(config: &Config, pin: &str) -> bool {
    !config.owner_pin_hash.is_empty()
        && constant_time_eq(
            owner_pin_hash(&config.owner_pin_salt, pin).as_bytes(),
            config.owner_pin_hash.as_bytes(),
        )
}
pub(crate) fn valid_owner_pin(pin: &str) -> bool {
    (6..=64).contains(&pin.chars().count()) && !pin.chars().any(char::is_whitespace)
}

pub(crate) fn random_hex(bytes: usize) -> Result<String, String> {
    let mut buf = vec![0u8; bytes];
    #[cfg(windows)]
    win::random_bytes(&mut buf)?;
    #[cfg(not(windows))]
    getrandom::fill(&mut buf).map_err(|e| format!("getrandom: {e}"))?;
    Ok(hex(&buf))
}

/// The only modes the agent will ever run in. Anything else in
/// the config file (a typo, a hand edit, corruption that still
/// parses) is not a mode and must never fall through the
/// approval gate as if it were Auto or Turbo.
pub(crate) const KNOWN_MODES: [&str; 4] = ["observe", "approve", "auto", "turbo"];

pub(crate) fn is_known_mode(mode: &str) -> bool {
    KNOWN_MODES.contains(&mode)
}

/// Fail-closed validation of a config that came from disk.
/// Returns one message per repair so the caller can log loudly.
/// An unknown mode becomes Observe (read only), never a mode
/// that skips approval cards. A scoped client key whose id is
/// "master" (it would shadow the master identity) or that
/// duplicates an earlier id (ambiguous identity, session grants
/// and revocation would hit the wrong key) is dropped; the
/// master key and the remaining scoped keys keep working.
pub(crate) fn validate_loaded_config(config: &mut Config) -> Vec<String> {
    let mut repairs = Vec::new();
    if !is_known_mode(&config.mode) {
        repairs.push(format!(
            "unknown mode {:?} in config, failing closed to observe",
            config.mode
        ));
        config.mode = "observe".to_string();
        config.turbo_until = None;
    }
    let mut seen: Vec<String> = Vec::new();
    config.client_keys.retain(|key| {
        if key.id == "master" {
            repairs.push("dropped scoped client key with reserved id master".to_string());
            return false;
        }
        if seen.contains(&key.id) {
            repairs.push(format!(
                "dropped scoped client key with duplicate id {:?}",
                key.id
            ));
            return false;
        }
        seen.push(key.id.clone());
        true
    });
    repairs
}

/// Atomic file replace: write a temp file in the same directory,
/// flush it to disk, then rename over the target. A crash or power
/// loss mid-write leaves either the old file or the new file,
/// never a torn one. Rename within one directory is atomic on
/// NTFS and POSIX; Rust std rename replaces an existing target
/// file on Windows too (MoveFileEx with REPLACE_EXISTING).
/// Shared by config save and the update journal.
pub(crate) fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "file".to_string());
    let tmp = dir.join(format!("{name}.tmp-{}", std::process::id()));
    let write_tmp = || -> Result<(), String> {
        let mut file = std::fs::File::create(&tmp).map_err(|e| format!("create {tmp:?}: {e}"))?;
        file.write_all(bytes)
            .map_err(|e| format!("write {tmp:?}: {e}"))?;
        // fsync-ish: push the temp file contents to disk before the
        // rename, so the renamed file cannot be an empty shell
        // after a power loss. Directory fsync is not portable to
        // Windows and is skipped.
        file.sync_all().map_err(|e| format!("sync {tmp:?}: {e}"))?;
        Ok(())
    };
    if let Err(e) = write_tmp() {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    std::fs::rename(&tmp, path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("rename {tmp:?} to {path:?}: {e}")
    })
}

pub(crate) fn config_bak_path(path: &Path) -> PathBuf {
    let mut bak = path.as_os_str().to_os_string();
    bak.push(".bak");
    PathBuf::from(bak)
}

/// Degraded-config report: no State exists yet at load time, so
/// this goes to stderr (same shape as the job-journal degraded
/// line in main) and to actions.log, the persisted agent log the
/// dashboard history reads. Never includes config contents: the
/// file holds the key hash and the relay token.
fn report_config_degraded(dir: &Path, message: &str) {
    eprintln!("muse-host-agent: config degraded: {message}");
    let log_path = dir.join("actions.log");
    crate::watchdog::rotate_log_if_needed(
        &log_path,
        crate::watchdog::LOG_ROTATE_CAP_BYTES,
        crate::watchdog::LOG_ROTATIONS,
    );
    use std::io::Write;
    if let Ok(mut file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)
    {
        let _ = writeln!(file, "{} config - degraded: {message}", timestamp());
    }
}

pub(crate) fn load_or_create_config(
    dir: &PathBuf,
) -> Result<(Config, PathBuf, Option<String>), String> {
    std::fs::create_dir_all(dir).map_err(|e| format!("create config dir: {e}"))?;
    let path = dir.join("config.json");
    let bak = config_bak_path(&path);
    if path.exists() || bak.exists() {
        // Main first; on a read or parse failure fall back to the
        // last-good .bak instead of refusing to start. A missing
        // main with a present .bak (crash between renames) takes
        // the same path. Creating a fresh config here would mint
        // a new pairing key and lock the owner out, so that only
        // happens when neither file exists.
        let main_result = std::fs::read_to_string(&path)
            .map_err(|e| format!("read config: {e}"))
            .and_then(|text| {
                serde_json::from_str::<Config>(&text)
                    .map_err(|e| format!("parse config: {e}"))
                    .map(|config| (config, text))
            });
        match main_result {
            Ok((mut config, _)) => {
                for repair in validate_loaded_config(&mut config) {
                    report_config_degraded(dir, &repair);
                }
                return Ok((config, path, None));
            }
            Err(main_err) => {
                let bak_text = std::fs::read_to_string(&bak)
                    .map_err(|e| format!("{main_err}; read config backup: {e}"))?;
                let mut config: Config = serde_json::from_str(&bak_text)
                    .map_err(|e| format!("{main_err}; parse config backup: {e}"))?;
                for repair in validate_loaded_config(&mut config) {
                    report_config_degraded(dir, &repair);
                }
                // Preserve the corrupt main for inspection, then
                // restore main from the backup so the next save
                // starts from a good file.
                if path.exists() {
                    let _ = std::fs::rename(
                        &path,
                        dir.join(format!("config.json.corrupt-{}", timestamp())),
                    );
                }
                let _ = atomic_write(&path, bak_text.as_bytes());
                report_config_degraded(
                    dir,
                    &format!("{main_err}; restored last good config from config.json.bak"),
                );
                return Ok((config, path, None));
            }
        }
    }
    // First run: generate the pairing key, store only its hash.
    let key = random_hex(32)?;
    let config = Config {
        port: DEFAULT_PORT,
        mode: default_mode(),
        turbo_until: None,
        turbo_persistent: false,
        elevated_opt_in: false,
        paused: false,
        guide_mode: false,
        overlay_enabled: true,
        control_pill_never_show: false,
        key_hash: sha256_hex(&key),
        allowlist: files::default_allowlist(),
        autostart_asked: false,
        autostart_default_done: false,
        shortcut_version: String::new(),
        tunnel_enabled: false,
        crypto: CryptoConfig::default(),
        approval_rules: Vec::new(),
        timeline_thumbnails: false,
        relay_url: String::new(),
        relay_token: String::new(),
        relay_id: String::new(),
        relay_sealed_private: String::new(),
        relay_sealed_only: false,
        sandbox_level: String::new(),
        hooks: hooks::HooksConfig::default(),
        client_keys: Vec::new(),
        diagnostics: diagnostics::DiagnosticsConfig::default(),
        sandbox_level3_offline_user: String::new(),
        sandbox_level3_online_user: String::new(),
        sandbox_level3_network: String::new(),
        owner_pin_salt: String::new(),
        owner_pin_hash: String::new(),
    };
    save_config(&path, &config)?;
    Ok((config, path, Some(key)))
}

pub(crate) fn save_config(path: &Path, config: &Config) -> Result<(), String> {
    let text = serde_json::to_string_pretty(config).map_err(|e| e.to_string())?;
    atomic_write(path, text.as_bytes()).map_err(|e| format!("write config: {e}"))?;
    // config.json.bak mirrors the config just saved, never the
    // previous one: a backup of the previous config would
    // resurrect a rotated-away pairing key (and old deny rules)
    // if main later corrupts and load falls back to the backup.
    // Backup failure does not block the save itself.
    let _ = atomic_write(&config_bak_path(path), text.as_bytes());
    Ok(())
}

pub(crate) fn timestamp() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    // Unix seconds are enough for a local log and avoid a date crate.
    format!("{secs}")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "muse-pc-use-config-test-{name}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn sample_config(port: u16) -> Config {
        Config {
            port,
            mode: default_mode(),
            turbo_until: None,
            turbo_persistent: false,
            elevated_opt_in: false,
            paused: false,
            guide_mode: false,
            overlay_enabled: true,
            control_pill_never_show: false,
            key_hash: sha256_hex("test-key"),
            allowlist: Vec::new(),
            autostart_asked: false,
            autostart_default_done: false,
            shortcut_version: String::new(),
            tunnel_enabled: false,
            crypto: CryptoConfig::default(),
            approval_rules: Vec::new(),
            timeline_thumbnails: false,
            relay_url: String::new(),
            relay_token: String::new(),
            relay_id: String::new(),
            relay_sealed_private: String::new(),
            relay_sealed_only: false,
            sandbox_level: String::new(),
            hooks: hooks::HooksConfig::default(),
            client_keys: Vec::new(),
            diagnostics: diagnostics::DiagnosticsConfig::default(),
            sandbox_level3_offline_user: String::new(),
            sandbox_level3_online_user: String::new(),
            sandbox_level3_network: String::new(),
            owner_pin_salt: String::new(),
            owner_pin_hash: String::new(),
        }
    }

    #[test]
    fn pause_and_guide_default_off_and_persist() {
        // Old configs have no paused/guide_mode fields.
        let old = serde_json::json!({"port": 8765, "key_hash": "abc"});
        let config: Config = serde_json::from_value(old).unwrap();
        assert!(!config.paused);
        assert!(!config.guide_mode);
        // Set values survive a save and load round trip, so a
        // restart restores the restrictive state.
        let dir = temp_dir("pause-guide");
        let path = dir.join("config.json");
        let mut config = sample_config(8765);
        config.paused = true;
        config.guide_mode = true;
        save_config(&path, &config).unwrap();
        let (loaded, _, _) = load_or_create_config(&dir).unwrap();
        assert!(loaded.paused);
        assert!(loaded.guide_mode);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn timeline_thumbnails_defaults_off_for_old_configs() {
        // A v0.12 config has no timeline_thumbnails field.
        let old = serde_json::json!({"port": 8765, "key_hash": "abc"});
        let config: Config = serde_json::from_value(old).unwrap();
        assert!(!config.timeline_thumbnails);
    }

    #[test]
    fn atomic_save_keeps_last_good_backup() {
        let dir = temp_dir("atomic");
        let path = dir.join("config.json");
        save_config(&path, &sample_config(1111)).unwrap();
        save_config(&path, &sample_config(2222)).unwrap();
        let main: Config = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        let bak: Config =
            serde_json::from_str(&std::fs::read_to_string(config_bak_path(&path)).unwrap())
                .unwrap();
        assert_eq!(main.port, 2222);
        assert_eq!(bak.port, 2222, "bak mirrors current config, never previous");
        // No temp file is left behind by a successful save.
        let leftovers: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp-"))
            .collect();
        assert!(leftovers.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupt_main_falls_back_to_backup_and_restores() {
        let dir = temp_dir("fallback");
        let path = dir.join("config.json");
        save_config(&path, &sample_config(1111)).unwrap();
        save_config(&path, &sample_config(2222)).unwrap();
        std::fs::write(&path, "{ torn write").unwrap();
        let (config, loaded_path, key) = load_or_create_config(&dir).unwrap();
        assert_eq!(config.port, 2222, "fell back to current-config backup");
        assert_eq!(loaded_path, path);
        assert!(key.is_none(), "fallback must not mint a new pairing key");
        // Main restored from backup, corrupt copy preserved, and
        // the degraded state landed in actions.log.
        let restored: Config =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(restored.port, 2222);
        assert!(std::fs::read_dir(&dir).unwrap().flatten().any(|e| e
            .file_name()
            .to_string_lossy()
            .starts_with("config.json.corrupt-")));
        let log = std::fs::read_to_string(dir.join("actions.log")).unwrap();
        assert!(log.contains("config - degraded"), "got: {log}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_main_with_backup_loads_backup_not_fresh_key() {
        let dir = temp_dir("missing-main");
        let path = dir.join("config.json");
        save_config(&path, &sample_config(1111)).unwrap();
        save_config(&path, &sample_config(2222)).unwrap();
        std::fs::remove_file(&path).unwrap();
        let (config, _, key) = load_or_create_config(&dir).unwrap();
        assert_eq!(config.port, 2222, "backup mirrors latest saved config");
        assert!(key.is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupt_main_and_backup_refuses_instead_of_new_key() {
        let dir = temp_dir("both-corrupt");
        std::fs::write(dir.join("config.json"), "nope").unwrap();
        std::fs::write(dir.join("config.json.bak"), "also nope").unwrap();
        assert!(load_or_create_config(&dir).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupt_main_never_overwrites_good_backup_on_save() {
        let dir = temp_dir("bak-guard");
        let path = dir.join("config.json");
        save_config(&path, &sample_config(1111)).unwrap();
        save_config(&path, &sample_config(2222)).unwrap();
        std::fs::write(&path, "{ torn").unwrap();
        save_config(&path, &sample_config(3333)).unwrap();
        let bak: Config =
            serde_json::from_str(&std::fs::read_to_string(config_bak_path(&path)).unwrap())
                .unwrap();
        assert_eq!(
            bak.port, 3333,
            "backup mirrors the config just saved over corrupt main"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unknown_mode_and_bad_client_keys_fail_closed_at_load() {
        let dir = temp_dir("validate");
        let path = dir.join("config.json");
        let mut config = sample_config(8765);
        config.mode = "Approve".to_string();
        config.turbo_until = Some(9_999_999_999);
        let key = |id: &str| keys::ClientKey {
            id: id.to_string(),
            name: id.to_string(),
            key_hash: sha256_hex(id),
            scopes: Vec::new(),
            created_unix: 0,
        };
        config.client_keys = vec![key("master"), key("phone"), key("phone"), key("laptop")];
        save_config(&path, &config).unwrap();
        let (loaded, _, _) = load_or_create_config(&dir).unwrap();
        assert_eq!(loaded.mode, "observe", "unknown mode must not bypass cards");
        assert_eq!(loaded.turbo_until, None);
        let ids: Vec<&str> = loaded.client_keys.iter().map(|k| k.id.as_str()).collect();
        assert_eq!(ids, ["phone", "laptop"], "master and duplicate ids dropped");
        let log = std::fs::read_to_string(dir.join("actions.log")).unwrap();
        assert!(log.contains("unknown mode"), "repair logged loudly: {log}");
        assert!(log.contains("duplicate id"), "repair logged loudly: {log}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn random_hex_is_full_length_and_varies() {
        let a = random_hex(32).unwrap();
        let b = random_hex(32).unwrap();
        assert_eq!(a.len(), 64);
        assert!(a.chars().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(a, b);
    }

    #[test]
    fn owner_pin_hash_and_validation() {
        let mut config = sample_config(8765);
        config.owner_pin_salt = "salt".into();
        config.owner_pin_hash = owner_pin_hash("salt", "123456");
        assert!(owner_pin_valid(&config, "123456"));
        assert!(!owner_pin_valid(&config, "123457"));
        assert!(valid_owner_pin("123456"));
        assert!(!valid_owner_pin("12345"));
        assert!(!valid_owner_pin("12 3456"));
    }
}
