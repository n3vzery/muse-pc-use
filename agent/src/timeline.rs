//! Timeline replay store: append-only JSON lines in
//! agent_dir/timeline.jsonl, read back newest first by the local
//! dashboard only. Summaries arrive already redacted by
//! params_summary (tools.rs) and are scrubbed again here, so
//! command text, typed text, clipboard content, file content,
//! key combos and secrets never reach this file: tool name,
//! path, counts and result only.
//!
//! Caps: 2000 events and 8 MiB, pruned oldest first. Corrupt
//! lines are skipped on read and surfaced through the degraded
//! flag; a prune rewrite drops them. Thumbnails are opt-in
//! (config key timeline_thumbnails, default off), small JPEGs in
//! agent_dir/timeline-thumbs/, capped at 100 files and 16 MiB.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

pub(crate) const MAX_EVENTS: usize = 2000;
pub(crate) const MAX_BYTES: u64 = 8 * 1024 * 1024;
pub(crate) const THUMB_MAX_FILES: usize = 100;
pub(crate) const THUMB_MAX_BYTES: u64 = 16 * 1024 * 1024;
pub(crate) const THUMB_MAX_DIM: u32 = 320;
const SUMMARY_MAX_CHARS: usize = 300;
const RESULT_MAX_CHARS: usize = 80;
const KINDS: &[&str] = &["tool", "approval", "mode", "checkpoint", "system"];

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct Event {
    pub(crate) ts: u64,
    pub(crate) id: String,
    pub(crate) kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) tool: Option<String>,
    pub(crate) summary: String,
    pub(crate) result: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) checkpoint_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) thumb_before: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) thumb_after: Option<String>,
}

/// One lock for append, prune and read: tool threads and the
/// dashboard must never interleave a prune rewrite with an
/// append. Line counts are cached per agent dir so the event
/// cap is enforced without reading the whole file per call; the
/// cache is seeded by counting once and reset by every prune.
static STORE_LOCK: Mutex<()> = Mutex::new(());
static LINE_COUNTS: Mutex<Option<HashMap<PathBuf, usize>>> = Mutex::new(None);
static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn lock_store() -> std::sync::MutexGuard<'static, ()> {
    STORE_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

pub(crate) fn timeline_path(agent_dir: &Path) -> PathBuf {
    agent_dir.join("timeline.jsonl")
}

pub(crate) fn thumbs_dir(agent_dir: &Path) -> PathBuf {
    agent_dir.join("timeline-thumbs")
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn next_id() -> String {
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    format!("{:020}-{}-{:06}", now_millis(), std::process::id(), seq)
}

fn clean(text: &str, max_chars: usize) -> String {
    text.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(max_chars)
        .collect::<String>()
        .trim()
        .to_string()
}

/// Second redaction pass over an already redacted summary.
/// params_summary keeps element labels, key combos and process
/// filters, which can carry screen or secret text, so those
/// fields are dropped here; secret-looking assignments are
/// masked wherever they appear.
pub(crate) fn scrub_summary(tool: Option<&str>, summary: &str) -> String {
    // Values can contain spaces (element labels, filters, key
    // combos), so redacting only the first token leaks the tail.
    // Once a sensitive key opens, following tokens are dropped
    // until a known-safe key=value field starts; unknown fields
    // stay dropped, privacy over completeness.
    const SAFE_KEYS: &[&str] = &[
        "path",
        "cwd",
        "chars",
        "sha256",
        "count",
        "bytes",
        "offset",
        "limit",
        "depth",
        "recursive",
        "format",
        "scale",
        "quality",
        "monitor",
        "pid",
        "mode",
        "result",
        "exit",
        "ms",
        "wait_ms",
        "max_results",
        "case_sensitive",
        "regex",
        "append",
        "encoding",
        "tool",
        "kind",
        "checkpoint_id",
        "watch_id",
        "job_id",
        "session",
    ];
    let sensitive = |key_lc: &str| {
        matches!(
            key_lc,
            "element" | "combo" | "filter" | "id" | "name" | "query" | "title"
        ) || key_lc.contains("token")
            || key_lc.contains("password")
            || key_lc.contains("passwd")
            || key_lc.contains("secret")
            || key_lc.contains("api_key")
            || key_lc.contains("apikey")
            || key_lc == "key"
            || key_lc == "auth"
            || key_lc == "authorization"
    };
    let mut out: Vec<String> = Vec::new();
    let mut dropping = false;
    let mut mask_next = false;
    for token in summary.split_whitespace() {
        if mask_next {
            out.push("<redacted>".to_string());
            mask_next = false;
            continue;
        }
        let key = token.split_once('=').map(|(k, _)| k.to_ascii_lowercase());
        if let Some(key_lc) = &key {
            if sensitive(key_lc) {
                if key_lc == "combo" {
                    let value = token.split_once('=').map(|(_, v)| v).unwrap_or("");
                    let keys = value.split('+').filter(|k| !k.is_empty()).count();
                    out.push(format!("keys={keys}"));
                } else {
                    out.push(format!("{}=<redacted>", token.split_once('=').unwrap().0));
                }
                dropping = true;
                continue;
            }
            if SAFE_KEYS.contains(&key_lc.as_str()) {
                dropping = false;
            }
        }
        if dropping {
            continue;
        }
        if token.eq_ignore_ascii_case("bearer") {
            out.push("bearer".to_string());
            mask_next = true;
            continue;
        }
        out.push(token.to_string());
    }
    let _ = tool;
    clean(&out.join(" "), SUMMARY_MAX_CHARS)
}

fn valid_kind(kind: &str) -> bool {
    KINDS.contains(&kind)
}

/// Append one event. Best effort: a timeline failure never
/// blocks or fails the action it describes. Returns the event
/// id on success.
#[allow(clippy::too_many_arguments)]
pub(crate) fn record(
    agent_dir: &Path,
    kind: &str,
    tool: Option<&str>,
    summary: &str,
    result: &str,
    checkpoint_id: Option<&str>,
    thumb_before: Option<&str>,
    thumb_after: Option<&str>,
) -> Option<String> {
    if !valid_kind(kind) {
        return None;
    }
    let event = Event {
        ts: now_unix(),
        id: next_id(),
        kind: kind.to_string(),
        tool: tool.map(|t| clean(t, 64)).filter(|t| !t.is_empty()),
        summary: scrub_summary(tool, summary),
        result: clean(result, RESULT_MAX_CHARS),
        checkpoint_id: checkpoint_id
            .map(|id| clean(id, 128))
            .filter(|id| !id.is_empty()),
        thumb_before: thumb_before
            .filter(|n| valid_thumb_name(n))
            .map(str::to_string),
        thumb_after: thumb_after
            .filter(|n| valid_thumb_name(n))
            .map(str::to_string),
    };
    let line = serde_json::to_string(&event).ok()?;
    let _guard = lock_store();
    if std::fs::create_dir_all(agent_dir).is_err() {
        return None;
    }
    let path = timeline_path(agent_dir);
    let count = {
        let mut counts = LINE_COUNTS.lock().unwrap_or_else(|e| e.into_inner());
        let map = counts.get_or_insert_with(HashMap::new);
        *map.entry(path.clone())
            .or_insert_with(|| count_lines(&path))
    };
    {
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .ok()?;
        writeln!(file, "{line}").ok()?;
    }
    let new_count = count + 1;
    let bytes = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
    if new_count > MAX_EVENTS || bytes > MAX_BYTES {
        prune_locked(agent_dir);
    } else {
        let mut counts = LINE_COUNTS.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(map) = counts.as_mut() {
            map.insert(path, new_count);
        }
    }
    Some(event.id)
}

fn count_lines(path: &Path) -> usize {
    match std::fs::read(path) {
        Ok(bytes) => bytes.iter().filter(|b| **b == b'\n').count(),
        Err(_) => 0,
    }
}

/// Rewrite the store keeping the newest events that fit both
/// caps. Corrupt lines are dropped by the rewrite. Caller holds
/// the store lock.
fn prune_locked(agent_dir: &Path) {
    let path = timeline_path(agent_dir);
    let Ok(text) = std::fs::read_to_string(&path) else {
        return;
    };
    let mut kept: Vec<&str> = Vec::new();
    let mut kept_bytes: u64 = 0;
    for line in text.lines().rev() {
        let line = line.trim();
        if line.is_empty() || serde_json::from_str::<Event>(line).is_err() {
            continue;
        }
        let cost = line.len() as u64 + 1;
        if kept.len() >= MAX_EVENTS || kept_bytes + cost > MAX_BYTES {
            break;
        }
        kept_bytes += cost;
        kept.push(line);
    }
    kept.reverse();
    let mut body = kept.join("\n");
    if !body.is_empty() {
        body.push('\n');
    }
    let tmp = agent_dir.join(format!("timeline.jsonl.tmp-{}", std::process::id()));
    let written = std::fs::write(&tmp, &body).is_ok() && std::fs::rename(&tmp, &path).is_ok();
    if !written {
        let _ = std::fs::remove_file(&tmp);
        let _ = std::fs::write(&path, &body);
    }
    let mut counts = LINE_COUNTS.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(map) = counts.as_mut() {
        map.insert(path, kept.len());
    }
}

/// Read events newest first. `since` keeps events with
/// ts >= since (unix seconds); the dashboard dedupes by id.
/// Corrupt or unknown-kind lines are skipped and set degraded.
/// A missing file is an empty, healthy timeline.
pub(crate) fn read(agent_dir: &Path, limit: usize, since: Option<u64>) -> (Vec<Event>, bool) {
    let limit = limit.clamp(1, MAX_EVENTS);
    let path = timeline_path(agent_dir);
    let _guard = lock_store();
    let bytes = match read_tail(&path, MAX_BYTES * 2) {
        Ok(Some(bytes)) => bytes,
        Ok(None) => return (Vec::new(), false),
        Err(()) => return (Vec::new(), true),
    };
    let text = String::from_utf8_lossy(&bytes);
    let mut degraded = false;
    let mut events: Vec<Event> = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        match serde_json::from_str::<Event>(line) {
            Ok(mut event) if valid_kind(&event.kind) => {
                // Re-redact on read: entries written before a
                // scrub rule existed get the current rules too.
                event.summary = scrub_summary(event.tool.as_deref(), &event.summary);
                events.push(event);
            }
            _ => degraded = true,
        }
    }
    events.reverse();
    if let Some(since) = since {
        events.retain(|event| event.ts >= since);
    }
    events.truncate(limit);
    (events, degraded)
}

/// Read at most the last `max` bytes so a tampered or bloated
/// store cannot make the dashboard read unbounded data. The
/// first partial line of a tail read is dropped by the caller
/// through the corrupt-line path only when it fails to parse;
/// here it is cut explicitly.
fn read_tail(path: &Path, max: u64) -> Result<Option<Vec<u8>>, ()> {
    let mut file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(()),
    };
    let len = file.metadata().map(|m| m.len()).unwrap_or(0);
    let start = len.saturating_sub(max);
    if start > 0 && file.seek(SeekFrom::Start(start)).is_err() {
        return Err(());
    }
    let mut bytes = Vec::new();
    if file.read_to_end(&mut bytes).is_err() {
        return Err(());
    }
    if start > 0 {
        if let Some(pos) = bytes.iter().position(|b| *b == b'\n') {
            bytes.drain(..=pos);
        } else {
            bytes.clear();
        }
    }
    Ok(Some(bytes))
}

/// Thumbnail opt-in. The config struct field is owned by
/// another change; reading the raw config.json key works both
/// before and after that field lands, because save_config
/// serializes the whole struct. Default off, fail closed.
pub(crate) fn thumbnails_enabled(agent_dir: &Path) -> bool {
    let Ok(text) = std::fs::read_to_string(agent_dir.join("config.json")) else {
        return false;
    };
    serde_json::from_str::<serde_json::Value>(&text)
        .ok()
        .and_then(|value| {
            value
                .get("timeline_thumbnails")
                .and_then(|flag| flag.as_bool())
        })
        .unwrap_or(false)
}

/// Strict thumbnail name shape: thumb-<id parts>-<tag>.jpg with
/// only [A-Za-z0-9_-] inside. No separators, no dots besides
/// the suffix, no percent escapes, so traversal is impossible
/// by construction.
pub(crate) fn valid_thumb_name(name: &str) -> bool {
    if name.len() > 80 || !name.starts_with("thumb-") || !name.ends_with(".jpg") {
        return false;
    }
    let inner = &name["thumb-".len()..name.len() - ".jpg".len()];
    !inner.is_empty()
        && inner
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

/// Store one JPEG thumbnail and prune to the caps. `tag` is
/// before or after. Best effort, returns the file name.
pub(crate) fn store_thumb(agent_dir: &Path, jpeg: &[u8], tag: &str) -> Option<String> {
    if jpeg.len() < 2 || jpeg[0] != 0xFF || jpeg[1] != 0xD8 {
        return None;
    }
    let tag = if tag == "before" { "before" } else { "after" };
    let name = format!("thumb-{}-{tag}.jpg", next_id());
    if !valid_thumb_name(&name) {
        return None;
    }
    let dir = thumbs_dir(agent_dir);
    std::fs::create_dir_all(&dir).ok()?;
    std::fs::write(dir.join(&name), jpeg).ok()?;
    prune_thumbs(agent_dir);
    Some(name)
}

pub(crate) fn read_thumb(agent_dir: &Path, name: &str) -> Option<Vec<u8>> {
    if !valid_thumb_name(name) {
        return None;
    }
    std::fs::read(thumbs_dir(agent_dir).join(name)).ok()
}

/// Delete oldest thumbnails (by mtime, name as tiebreak) until
/// both caps fit. Only files matching the strict name shape
/// are touched; foreign files in the folder are left alone and
/// do not count.
pub(crate) fn prune_thumbs(agent_dir: &Path) {
    let dir = thumbs_dir(agent_dir);
    let Ok(read) = std::fs::read_dir(&dir) else {
        return;
    };
    let mut files: Vec<(SystemTime, String, u64)> = Vec::new();
    for entry in read.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if !valid_thumb_name(&name) {
            continue;
        }
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        let modified = meta.modified().unwrap_or(UNIX_EPOCH);
        files.push((modified, name, meta.len()));
    }
    files.sort();
    let mut total: u64 = files.iter().map(|(_, _, size)| size).sum();
    while files.len() > THUMB_MAX_FILES || total > THUMB_MAX_BYTES {
        let (_, name, size) = files.remove(0);
        total = total.saturating_sub(size);
        let _ = std::fs::remove_file(dir.join(name));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "muse-pc-use-timeline-{tag}-{}-{}",
            std::process::id(),
            next_id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn timeline_append_and_read_newest_first() {
        let dir = temp_dir("append");
        record(
            &dir,
            "tool",
            Some("click"),
            "x=1 y=2",
            "ok",
            None,
            None,
            None,
        )
        .unwrap();
        record(&dir, "mode", None, "mode=turbo", "ok", None, None, None).unwrap();
        record(
            &dir,
            "tool",
            Some("write_file"),
            "path=C:/a.txt chars=3",
            "ok",
            Some("cp-1"),
            None,
            None,
        )
        .unwrap();
        let (events, degraded) = read(&dir, 10, None);
        assert!(!degraded);
        assert_eq!(events.len(), 3);
        assert_eq!(events[0].tool.as_deref(), Some("write_file"));
        assert_eq!(events[0].checkpoint_id.as_deref(), Some("cp-1"));
        assert_eq!(events[1].kind, "mode");
        assert_eq!(events[2].tool.as_deref(), Some("click"));
        let (one, _) = read(&dir, 1, None);
        assert_eq!(one.len(), 1);
        let (none, _) = read(&dir, 10, Some(u64::MAX));
        assert!(none.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn timeline_prune_keeps_newest_within_caps() {
        let dir = temp_dir("prune");
        // Seed past the event cap directly, then one record
        // triggers the prune rewrite.
        let path = timeline_path(&dir);
        let mut body = String::new();
        for i in 0..(MAX_EVENTS + 25) {
            let event = Event {
                ts: 1_700_000_000 + i as u64,
                id: format!("seed-{i:06}"),
                kind: "tool".to_string(),
                tool: Some("click".to_string()),
                summary: format!("x={i}"),
                result: "ok".to_string(),
                checkpoint_id: None,
                thumb_before: None,
                thumb_after: None,
            };
            body.push_str(&serde_json::to_string(&event).unwrap());
            body.push('\n');
        }
        std::fs::write(&path, body).unwrap();
        record(
            &dir,
            "system",
            None,
            "prune trigger",
            "ok",
            None,
            None,
            None,
        )
        .unwrap();
        let (events, degraded) = read(&dir, MAX_EVENTS, None);
        assert!(!degraded);
        assert_eq!(events.len(), MAX_EVENTS);
        assert_eq!(events[0].kind, "system");
        // Oldest seeds are gone, the newest seed survives.
        assert!(events.iter().all(|e| e.id != "seed-000000"));
        assert!(events
            .iter()
            .any(|e| e.id == format!("seed-{:06}", MAX_EVENTS + 24)));
        let bytes = std::fs::metadata(&path).unwrap().len();
        assert!(bytes <= MAX_BYTES, "{bytes}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn timeline_corrupt_lines_skipped_and_degraded() {
        let dir = temp_dir("corrupt");
        record(
            &dir,
            "tool",
            Some("click"),
            "x=1 y=1",
            "ok",
            None,
            None,
            None,
        )
        .unwrap();
        let path = timeline_path(&dir);
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap();
        writeln!(file, "not json at all").unwrap();
        writeln!(
            file,
            "{{\"ts\":1,\"id\":\"x\",\"kind\":\"bogus\",\"summary\":\"s\",\"result\":\"ok\"}}"
        )
        .unwrap();
        drop(file);
        record(
            &dir,
            "tool",
            Some("scroll"),
            "x=2 y=2",
            "ok",
            None,
            None,
            None,
        )
        .unwrap();
        let (events, degraded) = read(&dir, 10, None);
        assert!(degraded);
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].tool.as_deref(), Some("scroll"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn timeline_summary_redaction() {
        let dir = temp_dir("redact");
        record(
            &dir,
            "tool",
            Some("click_element"),
            "element=SecretWindowTitle id=e123 token=abc123 combo=ctrl+shift+p filter=private",
            "ok",
            None,
            None,
            None,
        )
        .unwrap();
        record(
            &dir,
            "tool",
            Some("run_command"),
            "cwd=C:/proj cmd=git chars=42 sha256=0123456789ab",
            "ok",
            None,
            None,
            None,
        )
        .unwrap();
        let text = std::fs::read_to_string(timeline_path(&dir)).unwrap();
        for leaked in ["SecretWindowTitle", "abc123", "ctrl", "private"] {
            assert!(!text.contains(leaked), "leaked {leaked}: {text}");
        }
        assert!(!text.contains("e123"), "element id redacted: {text}");
        assert!(text.contains("keys=3"), "{text}");
        assert!(text.contains("cmd=git"), "{text}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn timeline_scrub_drops_multiword_value_tails() {
        let scrubbed = scrub_summary(
            Some("list_processes"),
            "filter=SECRET FILTER WORDS here count=3",
        );
        assert!(!scrubbed.contains("SECRET"), "{scrubbed}");
        assert!(!scrubbed.contains("WORDS"), "{scrubbed}");
        assert!(scrubbed.contains("count=3"), "{scrubbed}");
        let scrubbed = scrub_summary(
            Some("click_element"),
            "element=Bank Account Balance id=SECRETID",
        );
        assert!(!scrubbed.contains("Bank"), "{scrubbed}");
        assert!(!scrubbed.contains("SECRETID"), "{scrubbed}");
    }

    #[test]
    fn timeline_thumb_name_validation_and_prune() {
        for good in ["thumb-1-before.jpg", "thumb-0001-2-000003-after.jpg"] {
            assert!(valid_thumb_name(good), "{good}");
        }
        for bad in [
            "../thumb-1-before.jpg",
            "thumb-../config.jpg",
            "thumb-1-before.jpg/..",
            "thumb-1-before.png",
            "thumb-.jpg",
            "thumb-1 before.jpg",
            "thumb-%2e%2e.jpg",
            "config.json",
            "thumb-1-before.jpg ",
            "/thumb-1-before.jpg",
            "thumb-1-before.JPG",
        ] {
            assert!(!valid_thumb_name(bad), "{bad}");
        }
        let dir = temp_dir("thumbs");
        let jpeg = [0xFF, 0xD8, 0xFF, 0xD9];
        assert!(store_thumb(&dir, b"not a jpeg", "before").is_none());
        let name = store_thumb(&dir, &jpeg, "before").unwrap();
        assert_eq!(read_thumb(&dir, &name).unwrap(), jpeg);
        assert!(read_thumb(&dir, "../config.json").is_none());
        // Foreign files survive pruning and do not count.
        std::fs::write(thumbs_dir(&dir).join("keep.txt"), b"x").unwrap();
        for _ in 0..(THUMB_MAX_FILES + 5) {
            store_thumb(&dir, &jpeg, "after").unwrap();
        }
        let count = std::fs::read_dir(thumbs_dir(&dir))
            .unwrap()
            .flatten()
            .filter(|e| valid_thumb_name(&e.file_name().to_string_lossy()))
            .count();
        assert_eq!(count, THUMB_MAX_FILES);
        assert!(thumbs_dir(&dir).join("keep.txt").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn timeline_thumbnails_flag_defaults_off() {
        let dir = temp_dir("flag");
        assert!(!thumbnails_enabled(&dir));
        std::fs::write(dir.join("config.json"), "{\"timeline_thumbnails\": true}").unwrap();
        assert!(thumbnails_enabled(&dir));
        std::fs::write(
            dir.join("config.json"),
            "{\"timeline_thumbnails\": \"yes\"}",
        )
        .unwrap();
        assert!(!thumbnails_enabled(&dir));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
