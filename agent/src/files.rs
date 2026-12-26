//! File and shell tools, the harness core: Muse sees and changes files on
//! the PC and runs builds there. Every path is canonicalized and checked
//! before any access: against the allowlist in Observe, Approve and
//! Auto, and against the hard deny list in every mode. Turbo is bypass
//! permissions, so it skips the allowlist, never the hard deny list.

use serde::Serialize;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

pub const READ_CAP_BYTES: usize = 1024 * 1024;
pub const WRITE_CAP_BYTES: usize = 8 * 1024 * 1024;
pub const SEARCH_CAP: usize = 500;
pub const OUTPUT_CAP_BYTES: usize = 256 * 1024;
/// run_command retains this much per stream so output_offset paging can
/// reach past the first returned page. Totals are always reported.
pub const OUTPUT_RETAIN_BYTES: usize = 4 * 1024 * 1024;
pub const GREP_DEFAULT_RESULTS: usize = 100;
pub const GREP_MAX_RESULTS: usize = 500;
pub const GREP_FILE_CAP_BYTES: u64 = 8 * 1024 * 1024;
pub const GREP_SCAN_FILE_CAP: usize = 20_000;
pub const COMMAND_TIMEOUT_CAP_SECS: u64 = 600;

/// Directory names denied anywhere, in every mode including Turbo.
const DENY_DIRS: &[&str] = &[".ssh", ".gnupg", "appdata"];
/// File names denied anywhere, browser and credential stores.
const DENY_FILES: &[&str] = &[
    "login data",
    "cookies",
    "key4.db",
    "logins.json",
    "web data",
    "config.json", // only the agent one is special, handled by agent dir check
];

pub fn default_allowlist() -> Vec<String> {
    let home = std::env::var("USERPROFILE")
        .or_else(|_| std::env::var("HOME"))
        .unwrap_or_default();
    if home.is_empty() {
        Vec::new()
    } else {
        vec![home]
    }
}

/// Strip the Windows verbatim prefix so paths compare in one form.
fn normalize(path: &Path) -> PathBuf {
    #[cfg(windows)]
    let text = path.to_string_lossy().replace('/', "\\");
    #[cfg(not(windows))]
    let text = path.to_string_lossy().to_string();
    let stripped = text
        .strip_prefix("\\\\?\\UNC\\")
        .map(|rest| format!("\\\\{rest}"))
        .or_else(|| text.strip_prefix("\\\\?\\").map(|rest| rest.to_string()))
        .unwrap_or(text);
    PathBuf::from(stripped)
}

/// Reject alternate data streams, trailing dot or space tricks and empty
/// components before the path ever reaches the filesystem.
fn reject_tricky_components(path: &Path) -> Result<(), String> {
    for component in path.components() {
        if let Component::Normal(name) = component {
            let name = name.to_string_lossy();
            if name.contains(':') {
                return Err("forbidden: alternate data streams are not allowed".to_string());
            }
            if name.ends_with('.') || name.ends_with(' ') {
                return Err(
                    "forbidden: path components must not end with a dot or space".to_string(),
                );
            }
        }
    }
    Ok(())
}

/// Canonicalize a path that exists. Canonicalization resolves `..`,
/// symlinks and 8.3 short names, so escapes show up in the final form.
fn canonical_existing(path: &Path) -> Result<PathBuf, String> {
    reject_tricky_components(path)?;
    let canon = std::fs::canonicalize(path)
        .map_err(|e| format!("bad_request: path does not exist or cannot be resolved: {e}"))?;
    Ok(normalize(&canon))
}

/// Canonicalize a path that may not exist yet, through its parent. The
/// final component must be a plain file name.
fn canonical_for_create(path: &Path) -> Result<PathBuf, String> {
    reject_tricky_components(path)?;
    if path.exists() {
        return canonical_existing(path);
    }
    let parent = path
        .parent()
        .ok_or_else(|| "path has no parent".to_string())?;
    let name = path
        .file_name()
        .ok_or_else(|| "path has no file name".to_string())?;
    let parent = canonical_existing(parent)?;
    Ok(parent.join(name))
}

fn is_under(path: &Path, root: &Path) -> bool {
    // Component-wise, case-insensitive: correct on Windows and in tests.
    let path_parts: Vec<String> = normalize(path)
        .components()
        .map(|c| c.as_os_str().to_string_lossy().to_lowercase())
        .collect();
    let root_parts: Vec<String> = normalize(root)
        .components()
        .map(|c| c.as_os_str().to_string_lossy().to_lowercase())
        .collect();
    path_parts.len() >= root_parts.len() && path_parts[..root_parts.len()] == root_parts[..]
}

/// Deny check on the raw path components, before canonicalization.
/// A denied path that does not exist (for example a profile with no
/// .ssh folder) must still answer forbidden, not a resolve error:
/// live on v0.2.4 list_dir on a missing .ssh returned HTTP 500
/// because canonicalize failed before the deny list ever ran.
fn lexical_deny(path: &Path, agent_dir: &Path) -> Option<String> {
    if is_under(path, agent_dir) {
        return Some("forbidden: the agent config directory is denied".to_string());
    }
    for component in path.components() {
        if let Component::Normal(name) = component {
            let name = name.to_string_lossy().to_lowercase();
            if DENY_DIRS.contains(&name.as_str()) {
                return Some(format!("forbidden: denied directory in path: {name}"));
            }
        }
    }
    if let Some(name) = path.file_name() {
        let name = name.to_string_lossy().to_lowercase();
        if name != "config.json" && DENY_FILES.contains(&name.as_str()) {
            return Some(format!("forbidden: denied credential file: {name}"));
        }
        if name.starts_with("id_rsa") || name.starts_with("id_ed25519") || name.ends_with(".pem") {
            return Some(format!("forbidden: denied key file: {name}"));
        }
    }
    None
}

/// The one gate every file and shell operation passes through.
/// `bypass` is Turbo mode: the allowlist confinement is skipped and
/// the whole disk is reachable, but the hard deny list below still
/// applies. Canonicalization runs first either way, so symlink, `..`
/// and ADS escapes land in the deny check in their final form.
pub fn check_path(
    allowlist: &[String],
    agent_dir: &Path,
    raw: &str,
    for_create: bool,
    bypass: bool,
) -> Result<PathBuf, String> {
    if raw.trim().is_empty() {
        return Err("bad_request: empty path".to_string());
    }
    let path = PathBuf::from(raw);
    if let Some(denied) = lexical_deny(&path, agent_dir) {
        return Err(denied);
    }
    let canon = if for_create {
        canonical_for_create(&path)?
    } else {
        canonical_existing(&path)?
    };

    let allowed = bypass
        || allowlist.iter().any(|root| {
            std::fs::canonicalize(root)
                .map(|r| is_under(&canon, &normalize(&r)))
                .unwrap_or(false)
        });
    if !allowed {
        return Err(format!(
            "forbidden: path is outside the allowlist: {}",
            canon.display()
        ));
    }

    // Hard deny list, applies in every mode, Turbo included.
    if is_under(&canon, agent_dir) {
        return Err("forbidden: the agent config directory is denied".to_string());
    }
    for component in canon.components() {
        if let Component::Normal(name) = component {
            let name = name.to_string_lossy().to_lowercase();
            if DENY_DIRS.contains(&name.as_str()) {
                return Err(format!("forbidden: denied directory in path: {name}"));
            }
        }
    }
    if let Some(name) = canon.file_name() {
        let name = name.to_string_lossy().to_lowercase();
        // config.json is denied only in the agent dir, checked above, so
        // project config files stay readable.
        if name != "config.json" && DENY_FILES.contains(&name.as_str()) {
            return Err(format!("forbidden: denied credential file: {name}"));
        }
        if name.starts_with("id_rsa") || name.starts_with("id_ed25519") || name.ends_with(".pem") {
            return Err(format!("forbidden: denied key file: {name}"));
        }
    }
    Ok(canon)
}

#[derive(Serialize)]
pub struct DirEntry {
    pub name: String,
    pub path: String,
    pub is_dir: bool,
    pub size: u64,
    #[serde(default)]
    pub depth: usize,
}

/// List with optional recursion depth (1 = flat, cap 5) and a name
/// substring filter, so one call can map a small tree instead of
/// many flat calls. Deny dirs are never descended into.
pub fn list_dir_opts(
    path: &Path,
    depth: usize,
    filter: Option<&str>,
) -> Result<Vec<DirEntry>, String> {
    let depth = depth.clamp(1, 5);
    let needle = filter.map(|f| f.to_lowercase());
    let mut entries = Vec::new();
    let mut stack: Vec<(PathBuf, usize)> = vec![(path.to_path_buf(), 1)];
    while let Some((dir, level)) = stack.pop() {
        let read = std::fs::read_dir(&dir).map_err(|e| e.to_string())?;
        for entry in read.flatten() {
            if entries.len() >= SEARCH_CAP {
                break;
            }
            let name = entry.file_name().to_string_lossy().to_string();
            let meta = entry.metadata().ok();
            let is_dir = meta.as_ref().map(|m| m.is_dir()).unwrap_or(false);
            if needle
                .as_ref()
                .map(|n| name.to_lowercase().contains(n))
                .unwrap_or(true)
            {
                entries.push(DirEntry {
                    name: name.clone(),
                    path: entry.path().to_string_lossy().to_string(),
                    is_dir,
                    size: meta.map(|m| m.len()).unwrap_or(0),
                    depth: level,
                });
            }
            if is_dir
                && level < depth
                && !DENY_DIRS.contains(&name.to_lowercase().as_str())
                && !entry.file_type().map(|t| t.is_symlink()).unwrap_or(false)
            {
                stack.push((entry.path(), level + 1));
            }
        }
    }
    entries.sort_by(|a, b| {
        a.depth
            .cmp(&b.depth)
            .then(b.is_dir.cmp(&a.is_dir))
            .then(a.path.cmp(&b.path))
    });
    Ok(entries)
}

pub fn stat(path: &Path) -> Result<serde_json::Value, String> {
    let meta = std::fs::metadata(path).map_err(|e| e.to_string())?;
    let modified = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs());
    Ok(serde_json::json!({
        "path": path.to_string_lossy(),
        "is_dir": meta.is_dir(),
        "size": meta.len(),
        "modified_unix": modified,
        "readonly": meta.permissions().readonly(),
    }))
}

/// Read a text file, optionally one chunk of it. Defaults keep the
/// original behavior (first 1 MB); offset and length page through
/// bigger files. total_size and next_offset always say where the
/// caller stands, so truncation is never silent.
pub fn read_file_chunk(
    path: &Path,
    offset: u64,
    length: Option<usize>,
    base64: bool,
) -> Result<serde_json::Value, String> {
    read_file_chunk_opts(path, offset, length, base64, false)
}

pub fn read_file_chunk_opts(
    path: &Path,
    offset: u64,
    length: Option<usize>,
    base64: bool,
    line_numbers: bool,
) -> Result<serde_json::Value, String> {
    let meta = std::fs::metadata(path).map_err(|e| e.to_string())?;
    if meta.is_dir() {
        return Err("bad_request: path is a directory, use list_dir".to_string());
    }
    let size = meta.len();
    let length = length.unwrap_or(READ_CAP_BYTES).clamp(1, READ_CAP_BYTES);
    let mut file = std::fs::File::open(path).map_err(|e| e.to_string())?;
    file.seek(SeekFrom::Start(offset.min(size)))
        .map_err(|e| e.to_string())?;
    let mut buf = Vec::new();
    file.by_ref()
        .take(length as u64)
        .read_to_end(&mut buf)
        .map_err(|e| e.to_string())?;
    let next = offset.saturating_add(buf.len() as u64);
    let more = next < size;
    if base64 {
        // Binary transfer: offset and length are raw bytes, the
        // chunk comes back base64-encoded so zip and DLL files move
        // in pages exactly like text. Same 1 MB raw cap per call.
        use base64::Engine;
        return Ok(serde_json::json!({
            "binary": buf.contains(&0),
            "size": size,
            "total_size": size,
            "offset": offset,
            "next_offset": if more { Some(next) } else { None },
            "encoding": "base64",
            "truncated": more,
            "content_base64": base64::engine::general_purpose::STANDARD.encode(&buf),
        }));
    }
    if buf.contains(&0) {
        return Ok(serde_json::json!({
            "binary": true,
            "size": size,
            "total_size": size,
            "offset": offset,
            "next_offset": if more { Some(next) } else { None },
            "truncated": more,
            "message": "binary file, content not returned",
        }));
    }
    // UTF-8 first, then Windows-1251 for legacy Russian text files.
    // A chunk can split a UTF-8 character at the end; that is lossy
    // UTF-8, not cp1251, or every paged non-ASCII file would garble.
    let (text, encoding) = match std::str::from_utf8(&buf) {
        Ok(s) => (s.to_string(), "utf-8"),
        Err(e) if e.error_len().is_none() && e.valid_up_to() > 0 => {
            (String::from_utf8_lossy(&buf).into_owned(), "utf-8")
        }
        Err(_) => (decode_windows1251(&buf), "windows-1251"),
    };
    let text = if line_numbers {
        // Starting line from newlines before the offset, streamed.
        let mut start_line = 1u64;
        if offset > 0 {
            if let Ok(mut prefix) = std::fs::File::open(path) {
                let mut remaining = offset.min(size);
                let mut buf = [0u8; 8192];
                while remaining > 0 {
                    let want = remaining.min(buf.len() as u64) as usize;
                    match prefix.read(&mut buf[..want]) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            start_line += buf[..n].iter().filter(|&&c| c == b'\n').count() as u64;
                            remaining -= n as u64;
                        }
                    }
                }
            }
        }
        let mut numbered = String::new();
        for (i, line) in text.split_inclusive('\n').enumerate() {
            numbered.push_str(&format!("{:>6}\t{}", start_line + i as u64, line));
        }
        numbered
    } else {
        text
    };
    Ok(serde_json::json!({
        "binary": false,
        "size": size,
        "total_size": size,
        "offset": offset,
        "next_offset": if more { Some(next) } else { None },
        "encoding": encoding,
        "truncated": more,
        "text": text,
    }))
}

fn decode_windows1251(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|&b| match b {
            0x00..=0x7F => b as char,
            0xC0..=0xFF => char::from_u32(0x0410 + (b as u32 - 0xC0)).unwrap_or('\u{fffd}'),
            0xA8 => 'Ё',
            0xB8 => 'ё',
            _ => '\u{fffd}',
        })
        .collect()
}

/// Decode a base64 write chunk. The cap applies to the decoded
/// size; an oversized payload is refused before decoding allocates.
pub fn decode_base64_chunk(text: &str) -> Result<Vec<u8>, String> {
    if text.len() > WRITE_CAP_BYTES / 3 * 4 + 4 {
        return Err(format!("content over {WRITE_CAP_BYTES} byte cap"));
    }
    use base64::Engine;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(text.trim())
        .map_err(|e| format!("bad_request: invalid base64 content: {e}"))?;
    if bytes.len() > WRITE_CAP_BYTES {
        return Err(format!("content over {WRITE_CAP_BYTES} byte cap"));
    }
    Ok(bytes)
}

/// Atomic write: temp file in the same directory, fsync, rename over target.
pub fn write_file(path: &Path, text: &str) -> Result<(), String> {
    write_file_bytes(path, text.as_bytes())
}

pub fn write_file_bytes(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if bytes.len() > WRITE_CAP_BYTES {
        return Err(format!("content over {WRITE_CAP_BYTES} byte cap"));
    }
    let parent = path.parent().ok_or("path has no parent")?;
    let temp = parent.join(format!(".muse-pc-use-tmp-{}", std::process::id()));
    {
        use std::io::Write;
        let mut file = std::fs::File::create(&temp).map_err(|e| e.to_string())?;
        file.write_all(bytes).map_err(|e| e.to_string())?;
        file.sync_all().map_err(|e| e.to_string())?;
    }
    std::fs::rename(&temp, path).map_err(|e| {
        let _ = std::fs::remove_file(&temp);
        e.to_string()
    })
}

/// Append one chunk (same per-call cap as write_file), so files over
/// the write cap are built in pieces. Creates the file if missing.
/// Returns the new total size.
pub fn append_file(path: &Path, text: &str) -> Result<u64, String> {
    append_file_bytes(path, text.as_bytes())
}

pub fn append_file_bytes(path: &Path, bytes: &[u8]) -> Result<u64, String> {
    if bytes.len() > WRITE_CAP_BYTES {
        return Err(format!("content over {WRITE_CAP_BYTES} byte cap"));
    }
    use std::io::Write;
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| e.to_string())?;
    file.write_all(bytes).map_err(|e| e.to_string())?;
    file.sync_all().map_err(|e| e.to_string())?;
    Ok(file.metadata().map(|m| m.len()).unwrap_or(0))
}

fn read_for_edit(path: &Path) -> Result<String, String> {
    let meta = std::fs::metadata(path).map_err(|e| e.to_string())?;
    if meta.is_dir() {
        return Err("bad_request: path is a directory".to_string());
    }
    if meta.len() > WRITE_CAP_BYTES as u64 {
        return Err(format!(
            "bad_request: file over {WRITE_CAP_BYTES} byte edit cap, use chunked write"
        ));
    }
    let bytes = std::fs::read(path).map_err(|e| e.to_string())?;
    String::from_utf8(bytes)
        .map_err(|_| "bad_request: edit_file needs a UTF-8 text file".to_string())
}

/// Validate an exact-string edit and render a small diff preview for
/// the Approve card. The preview is dashboard-only; it must never be
/// written to the persisted log (file contents stay out of the log).
pub fn edit_preview(path: &Path, old: &str, new: &str) -> Result<String, String> {
    if old.is_empty() {
        return Err("bad_request: edit_file needs a non-empty old string".to_string());
    }
    let content = read_for_edit(path)?;
    let count = content.matches(old).count();
    if count != 1 {
        return Err(format!(
            "bad_request: old string occurs {count} times, edit_file needs exactly 1"
        ));
    }
    let start = content.find(old).unwrap_or(0);
    let first_line = content[..start].matches('\n').count() + 1;
    let mut preview = format!("@@ line {first_line} @@\n");
    for line in old.lines().take(20) {
        preview.push_str(&format!("- {}\n", truncate_chars(line, 200)));
    }
    for line in new.lines().take(20) {
        preview.push_str(&format!("+ {}\n", truncate_chars(line, 200)));
    }
    Ok(truncate_chars(&preview, 4000))
}

/// Exact string replace, exactly one occurrence, atomic write.
pub fn edit_file(path: &Path, old: &str, new: &str) -> Result<serde_json::Value, String> {
    // Reuse preview validation so Approve and execution agree.
    edit_preview(path, old, new)?;
    let content = read_for_edit(path)?;
    let updated = content.replacen(old, new, 1);
    write_file(path, &updated)?;
    Ok(serde_json::json!({
        "ok": true,
        "replaced": 1,
        "size": updated.len(),
    }))
}

fn truncate_chars(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        text.to_string()
    } else {
        text.chars().take(max).collect::<String>() + "..."
    }
}

pub fn create_dir(path: &Path) -> Result<(), String> {
    std::fs::create_dir_all(path).map_err(|e| e.to_string())
}

pub fn delete_file(path: &Path) -> Result<(), String> {
    let meta = std::fs::metadata(path).map_err(|e| e.to_string())?;
    if meta.is_dir() {
        // Only empty directories, recursive delete is too destructive for v1.
        std::fs::remove_dir(path).map_err(|e| e.to_string())
    } else {
        std::fs::remove_file(path).map_err(|e| e.to_string())
    }
}

/// Name search under a checked root, capped, deny dirs skipped.
pub fn search_files(root: &Path, query: &str) -> Vec<DirEntry> {
    let query = query.to_lowercase();
    let mut found = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        if found.len() >= SEARCH_CAP {
            break;
        }
        let Ok(read) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in read.flatten() {
            if found.len() >= SEARCH_CAP {
                break;
            }
            let name = entry.file_name().to_string_lossy().to_string();
            let is_dir = entry.file_type().map(|t| t.is_dir()).unwrap_or(false);
            if is_dir && DENY_DIRS.contains(&name.to_lowercase().as_str()) {
                continue;
            }
            if name.to_lowercase().contains(&query) {
                found.push(DirEntry {
                    path: entry.path().to_string_lossy().to_string(),
                    name: name.clone(),
                    is_dir,
                    size: entry.metadata().map(|m| m.len()).unwrap_or(0),
                    depth: 1,
                });
            }
            if is_dir {
                stack.push(entry.path());
            }
        }
    }
    found
}

/// Content search under a checked root. Literal substring, capped
/// results and snippet length. Every candidate file passes the same
/// check_path gate as a direct read, so hard deny and allowlist hold
/// per file, symlinks are not followed, binary and oversized files
/// are skipped and counted.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub fn grep_files(
    root: &Path,
    pattern: &str,
    max_results: usize,
    case_sensitive: bool,
    allowlist: &[String],
    agent_dir: &Path,
    bypass: bool,
) -> Result<serde_json::Value, String> {
    grep_files_opts(
        root,
        pattern,
        max_results,
        case_sensitive,
        allowlist,
        agent_dir,
        bypass,
        false,
        0,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn grep_files_opts(
    root: &Path,
    pattern: &str,
    max_results: usize,
    case_sensitive: bool,
    allowlist: &[String],
    agent_dir: &Path,
    bypass: bool,
    use_regex: bool,
    context_lines: usize,
) -> Result<serde_json::Value, String> {
    if pattern.is_empty() {
        return Err("bad_request: empty pattern".to_string());
    }
    let max_results = max_results.clamp(1, GREP_MAX_RESULTS);
    let context_lines = context_lines.min(5);
    let compiled = if use_regex {
        Some(
            regex::RegexBuilder::new(pattern)
                .case_insensitive(!case_sensitive)
                .size_limit(1 << 20)
                .build()
                .map_err(|e| format!("bad_request: invalid regex: {e}"))?,
        )
    } else {
        None
    };
    let needle = if case_sensitive {
        pattern.to_string()
    } else {
        pattern.to_lowercase()
    };
    let mut matches = Vec::new();
    let mut files_scanned = 0usize;
    let mut files_skipped = 0usize;
    let mut truncated = false;
    let mut stack = vec![root.to_path_buf()];
    'walk: while let Some(dir) = stack.pop() {
        let Ok(read) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in read.flatten() {
            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            if file_type.is_symlink() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().to_string();
            if file_type.is_dir() {
                if !DENY_DIRS.contains(&name.to_lowercase().as_str()) {
                    stack.push(entry.path());
                }
                continue;
            }
            if !file_type.is_file() {
                continue;
            }
            if files_scanned >= GREP_SCAN_FILE_CAP {
                truncated = true;
                break 'walk;
            }
            // Same gate as read_file: deny list and allowlist per file.
            let path_text = entry.path().to_string_lossy().to_string();
            let Ok(path) = check_path(allowlist, agent_dir, &path_text, false, bypass) else {
                files_skipped += 1;
                continue;
            };
            let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
            if size > GREP_FILE_CAP_BYTES {
                files_skipped += 1;
                continue;
            }
            files_scanned += 1;
            let Ok(file) = std::fs::File::open(&path) else {
                files_skipped += 1;
                continue;
            };
            let mut reader = BufReader::new(file);
            let mut lines: Vec<String> = Vec::new();
            let mut raw = Vec::new();
            let mut binary = false;
            loop {
                raw.clear();
                match reader.read_until(b'\n', &mut raw) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
                if raw.contains(&0) {
                    binary = true;
                    break;
                }
                lines.push(String::from_utf8_lossy(&raw).trim_end().to_string());
            }
            if binary {
                files_skipped += 1;
                continue;
            }
            for (idx, line) in lines.iter().enumerate() {
                let hit = match &compiled {
                    Some(re) => re.is_match(line),
                    None => {
                        let haystack = if case_sensitive {
                            line.clone()
                        } else {
                            line.to_lowercase()
                        };
                        haystack.contains(&needle)
                    }
                };
                if hit {
                    let mut entry = serde_json::json!({
                        "path": path.to_string_lossy(),
                        "line": idx as u64 + 1,
                        "snippet": truncate_chars(line, 300),
                    });
                    if context_lines > 0 {
                        let before: Vec<String> = lines[idx.saturating_sub(context_lines)..idx]
                            .iter()
                            .map(|l| truncate_chars(l, 300))
                            .collect();
                        let after: Vec<String> = lines
                            [(idx + 1)..(idx + 1 + context_lines).min(lines.len())]
                            .iter()
                            .map(|l| truncate_chars(l, 300))
                            .collect();
                        entry["context_before"] = serde_json::json!(before);
                        entry["context_after"] = serde_json::json!(after);
                    }
                    matches.push(entry);
                    if matches.len() >= max_results {
                        truncated = true;
                        break 'walk;
                    }
                }
            }
        }
    }
    Ok(serde_json::json!({
        "matches": matches,
        "truncated": truncated,
        "files_scanned": files_scanned,
        "files_skipped": files_skipped,
    }))
}

/// Live output sink for the dashboard Terminal: called with
/// (is_stderr, chunk) as bytes arrive, before the command finishes.
pub type OutputSink = std::sync::Arc<dyn Fn(bool, &[u8]) + Send + Sync>;

/// Drain a pipe, retain up to OUTPUT_RETAIN_BYTES for paging and
/// count the true total. Returns (retained, total_bytes).
fn read_capped(
    mut pipe: impl Read + Send + 'static,
    is_stderr: bool,
    sink: Option<OutputSink>,
) -> std::thread::JoinHandle<(Vec<u8>, u64)> {
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        let mut total: u64 = 0;
        let mut chunk = [0u8; 8192];
        loop {
            match pipe.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    total += n as u64;
                    if let Some(sink) = &sink {
                        sink(is_stderr, &chunk[..n]);
                    }
                    if buf.len() < OUTPUT_RETAIN_BYTES {
                        let take = (OUTPUT_RETAIN_BYTES - buf.len()).min(n);
                        buf.extend_from_slice(&chunk[..take]);
                    }
                    // Keep draining past the cap so the child never blocks.
                }
            }
        }
        (buf, total)
    })
}

fn output_page(buf: &[u8], offset: usize, length: usize) -> String {
    let start = offset.min(buf.len());
    let end = start.saturating_add(length).min(buf.len());
    String::from_utf8_lossy(&buf[start..end]).into_owned()
}

/// Run a PowerShell command in a checked cwd with timeout, an output
/// page, and the retained stdout and stderr buffers so the caller can
/// keep the last command pageable through command_output. Memory
/// only, never persisted.
#[allow(clippy::too_many_arguments)]
pub fn run_command_full(
    command: &str,
    cwd: &Path,
    timeout_secs: u64,
    sink: Option<OutputSink>,
    output_offset: usize,
    output_length: Option<usize>,
) -> Result<(serde_json::Value, Vec<u8>, Vec<u8>), String> {
    let timeout = Duration::from_secs(timeout_secs.clamp(1, COMMAND_TIMEOUT_CAP_SECS));
    #[cfg(windows)]
    let mut cmd = {
        let mut c = Command::new(shell_program());
        c.args(["-NoProfile", "-NonInteractive", "-Command", command]);
        c
    };
    #[cfg(not(windows))]
    let mut cmd = {
        let mut c = Command::new("sh");
        c.args(["-c", command]);
        c
    };
    let mut child = cmd
        .current_dir(cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("spawn failed: {e}"))?;

    let out_thread = child
        .stdout
        .take()
        .map(|pipe| read_capped(pipe, false, sink.clone()));
    let err_thread = child
        .stderr
        .take()
        .map(|pipe| read_capped(pipe, true, sink));
    let start = Instant::now();
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) => {
                if crate::cancel_requested() {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err("cancelled: client cancelled the call".to_string());
                }
                if start.elapsed() > timeout {
                    timed_out = true;
                    let _ = child.kill();
                    break child.wait().ok();
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(e) => return Err(e.to_string()),
        }
    };
    let (stdout, stdout_total) = out_thread.and_then(|t| t.join().ok()).unwrap_or_default();
    let (stderr, stderr_total) = err_thread.and_then(|t| t.join().ok()).unwrap_or_default();
    let length = output_length
        .unwrap_or(OUTPUT_CAP_BYTES)
        .clamp(1, OUTPUT_CAP_BYTES);
    let page_end = output_offset.saturating_add(length);
    let retained = stdout.len().max(stderr.len());
    let more_retained = page_end < retained;
    let value = serde_json::json!({
        "exit_code": status.and_then(|s| s.code()),
        "timed_out": timed_out,
        "stdout": output_page(&stdout, output_offset, length),
        "stderr": output_page(&stderr, output_offset, length),
        "stdout_truncated": stdout_total > page_end as u64,
        "stderr_truncated": stderr_total > page_end as u64,
        "stdout_total_bytes": stdout_total,
        "stderr_total_bytes": stderr_total,
        "output_offset": output_offset,
        "next_output_offset": if more_retained { Some(page_end) } else { None },
    });
    Ok((value, stdout, stderr))
}

/// One page of retained command output, for command_output.
pub fn command_output_page(
    stdout: &[u8],
    stderr: &[u8],
    stdout_total: u64,
    stderr_total: u64,
    offset: usize,
    length: Option<usize>,
) -> serde_json::Value {
    let length = length
        .unwrap_or(OUTPUT_CAP_BYTES)
        .clamp(1, OUTPUT_CAP_BYTES);
    let page_end = offset.saturating_add(length);
    let retained = stdout.len().max(stderr.len());
    serde_json::json!({
        "stdout": output_page(stdout, offset, length),
        "stderr": output_page(stderr, offset, length),
        "stdout_total_bytes": stdout_total,
        "stderr_total_bytes": stderr_total,
        "output_offset": offset,
        "next_output_offset": if page_end < retained { Some(page_end) } else { None },
        "stdout_truncated": stdout_total > page_end as u64,
        "stderr_truncated": stderr_total > page_end as u64,
    })
}

/// Simple glob match: `*` matches any run, `?` one char.
/// Case-insensitive, for approval rule patterns.
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.to_lowercase().chars().collect();
    let t: Vec<char> = text.to_lowercase().chars().collect();
    fn go(p: &[char], t: &[char]) -> bool {
        if p.is_empty() {
            return t.is_empty();
        }
        match p[0] {
            '*' => (0..=t.len()).any(|i| go(&p[1..], &t[i..])),
            '?' => !t.is_empty() && go(&p[1..], &t[1..]),
            c => !t.is_empty() && t[0] == c && go(&p[1..], &t[1..]),
        }
    }
    go(&p, &t)
}

pub const CHECKPOINT_MAX_COUNT: usize = 50;
pub const CHECKPOINT_MAX_BYTES: u64 = 64 * 1024 * 1024;
pub const CHECKPOINT_FILE_CAP: u64 = 16 * 1024 * 1024;

fn checkpoints_dir(agent_dir: &Path) -> PathBuf {
    agent_dir.join("checkpoints")
}

#[derive(serde::Serialize, serde::Deserialize)]
struct CheckpointMeta {
    path: String,
    tool: String,
    time_unix: u64,
    existed: bool,
    size: u64,
}

fn checkpoint_entries(agent_dir: &Path) -> Vec<(String, CheckpointMeta)> {
    let dir = checkpoints_dir(agent_dir);
    let mut out = Vec::new();
    if let Ok(read) = std::fs::read_dir(&dir) {
        for entry in read.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if let Some(stem) = name.strip_suffix(".json") {
                if let Ok(text) = std::fs::read_to_string(entry.path()) {
                    if let Ok(meta) = serde_json::from_str::<CheckpointMeta>(&text) {
                        out.push((stem.to_string(), meta));
                    }
                }
            }
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

pub fn checkpoint_count(agent_dir: &Path) -> usize {
    checkpoint_entries(agent_dir).len()
}

/// Snapshot a file before a mutation so undo_last can restore it.
/// Target must already have passed check_path (hard deny included),
/// so secret paths are never copied here. Best effort: a failed
/// checkpoint never blocks the mutation, it is reported in the
/// return value. Rotation keeps the newest 50 and 64 MB total.
pub fn checkpoint_before(agent_dir: &Path, target: &Path, tool: &str) -> bool {
    let dir = checkpoints_dir(agent_dir);
    if std::fs::create_dir_all(&dir).is_err() {
        return false;
    }
    let meta_fs = std::fs::metadata(target).ok();
    let existed = meta_fs.as_ref().map(|m| m.is_file()).unwrap_or(false);
    let size = if existed {
        meta_fs.map(|m| m.len()).unwrap_or(0)
    } else {
        0
    };
    if size > CHECKPOINT_FILE_CAP {
        return false;
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    // Millis plus pid plus a counter keeps names unique and sortable.
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let stem = format!("{now:020}-{}-{seq:06}", std::process::id());
    if existed && std::fs::copy(target, dir.join(format!("{stem}.bin"))).is_err() {
        return false;
    }
    let meta = CheckpointMeta {
        path: target.to_string_lossy().to_string(),
        tool: tool.to_string(),
        time_unix: now / 1000,
        existed,
        size,
    };
    let Ok(text) = serde_json::to_string(&meta) else {
        return false;
    };
    if std::fs::write(dir.join(format!("{stem}.json")), text).is_err() {
        let _ = std::fs::remove_file(dir.join(format!("{stem}.bin")));
        return false;
    }
    // Rotation: oldest first until count and bytes fit.
    let mut entries = checkpoint_entries(agent_dir);
    let mut total: u64 = entries.iter().map(|(_, m)| m.size).sum();
    while entries.len() > CHECKPOINT_MAX_COUNT || total > CHECKPOINT_MAX_BYTES {
        let (old_stem, old_meta) = entries.remove(0);
        total = total.saturating_sub(old_meta.size);
        let _ = std::fs::remove_file(dir.join(format!("{old_stem}.json")));
        let _ = std::fs::remove_file(dir.join(format!("{old_stem}.bin")));
    }
    true
}

/// Path the newest checkpoint would restore, so the caller can run
/// it through check_path before undo touches anything.
pub fn checkpoint_peek_path(agent_dir: &Path) -> Option<String> {
    checkpoint_entries(agent_dir)
        .last()
        .map(|(_, meta)| meta.path.clone())
}

/// Restore the newest checkpoint and consume it. The caller must
/// have checked the peeked path against allowlist and hard deny.
pub fn undo_last(agent_dir: &Path) -> Result<serde_json::Value, String> {
    let entries = checkpoint_entries(agent_dir);
    let Some((stem, meta)) = entries.last() else {
        return Err("bad_request: no checkpoint to undo".to_string());
    };
    let dir = checkpoints_dir(agent_dir);
    let target = PathBuf::from(&meta.path);
    if meta.existed {
        let bytes = std::fs::read(dir.join(format!("{stem}.bin")))
            .map_err(|e| format!("checkpoint data missing: {e}"))?;
        // Bypass the write cap: restoring a checkpoint is not a
        // fresh write, the cap already applied at snapshot time.
        let parent = target.parent().ok_or("path has no parent")?;
        let temp = parent.join(format!(".muse-pc-use-tmp-{}", std::process::id()));
        std::fs::write(&temp, &bytes).map_err(|e| e.to_string())?;
        std::fs::rename(&temp, &target).map_err(|e| {
            let _ = std::fs::remove_file(&temp);
            e.to_string()
        })?;
    } else if target.exists() {
        std::fs::remove_file(&target).map_err(|e| e.to_string())?;
    }
    let _ = std::fs::remove_file(dir.join(format!("{stem}.json")));
    let _ = std::fs::remove_file(dir.join(format!("{stem}.bin")));
    Ok(serde_json::json!({
        "ok": true,
        "restored_path": meta.path,
        "tool": meta.tool,
        "existed_before": meta.existed,
        "size": meta.size,
        "checkpoints_left": entries.len() - 1,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_root(tag: &str) -> PathBuf {
        // Not std::env::temp_dir: on Windows that lives under AppData,
        // which the hard-deny list correctly rejects.
        let base = std::env::var_os("CARGO_TARGET_TMPDIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                std::env::current_dir()
                    .unwrap()
                    .join("target")
                    .join("test-fixtures")
            });
        let dir = base.join(format!("muse-pc-use-test-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join(".ssh")).unwrap();
        std::fs::write(dir.join(".ssh").join("id_ed25519"), "secret").unwrap();
        std::fs::write(dir.join("notes.txt"), "hello").unwrap();
        dir
    }

    #[test]
    fn hard_deny_ssh_is_forbidden() {
        let root = temp_root("deny");
        let allowlist = vec![root.to_string_lossy().to_string()];
        let agent_dir = root.join("agent-config");
        let ssh = root.join(".ssh").to_string_lossy().to_string();
        let err = check_path(&allowlist, &agent_dir, &ssh, false, false).unwrap_err();
        assert!(err.starts_with("forbidden: "), "got: {err}");
        let key = root
            .join(".ssh")
            .join("id_ed25519")
            .to_string_lossy()
            .to_string();
        let err = check_path(&allowlist, &agent_dir, &key, false, false).unwrap_err();
        assert!(err.starts_with("forbidden: "), "got: {err}");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn denied_root_that_does_not_exist_is_forbidden() {
        // Regression, live v0.2.4: list_dir on C:\Users\Administrator\.ssh
        // returned HTTP 500 when the folder did not exist, because
        // canonicalize failed before the deny check. Deny must win
        // over existence, in Turbo bypass too.
        let root = temp_root("deny-missing");
        let missing_ssh = root.join("profile").join(".ssh");
        assert!(!missing_ssh.exists());
        let raw = missing_ssh.to_string_lossy().to_string();
        let agent_dir = root.join("agent-config");
        for bypass in [false, true] {
            let err = check_path(&[], &agent_dir, &raw, false, bypass).unwrap_err();
            assert!(err.starts_with("forbidden: "), "bypass={bypass} got: {err}");
        }
        let missing_key = root.join("nope").join("id_ed25519");
        let err =
            check_path(&[], &agent_dir, &missing_key.to_string_lossy(), false, true).unwrap_err();
        assert!(err.starts_with("forbidden: "), "got: {err}");
        // A plain missing path is a caller error, never a 500 either.
        let missing = root.join("nope.txt").to_string_lossy().to_string();
        let err = check_path(&[], &agent_dir, &missing, false, true).unwrap_err();
        assert!(err.starts_with("bad_request: "), "got: {err}");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn allowed_file_passes_and_outside_is_forbidden() {
        let root = temp_root("allow");
        let allowlist = vec![root.to_string_lossy().to_string()];
        let agent_dir = root.join("agent-config");
        let notes = root.join("notes.txt").to_string_lossy().to_string();
        assert!(check_path(&allowlist, &agent_dir, &notes, false, false).is_ok());
        let outside = root.parent().unwrap().to_string_lossy().to_string();
        let err = check_path(&allowlist, &agent_dir, &outside, false, false).unwrap_err();
        assert!(err.starts_with("forbidden: "), "got: {err}");
        let _ = std::fs::remove_dir_all(&root);
    }
    #[test]
    fn turbo_bypass_reaches_outside_allowlist_but_not_deny_list() {
        let root = temp_root("bypass");
        // Allowlist points elsewhere: only bypass can reach root.
        let elsewhere = root.join("AppData");
        let allowlist = vec![elsewhere.to_string_lossy().to_string()];
        let agent_dir = root.join("agent-config");
        std::fs::create_dir_all(&agent_dir).unwrap();
        std::fs::write(agent_dir.join("config.json"), "{}").unwrap();
        std::fs::create_dir_all(root.join("AppData")).unwrap();
        std::fs::write(root.join("AppData").join("x.txt"), "x").unwrap();
        std::fs::write(root.join("server.pem"), "key").unwrap();

        // Outside the allowlist: denied without bypass, allowed with.
        let notes = root.join("notes.txt").to_string_lossy().to_string();
        let err = check_path(&allowlist, &agent_dir, &notes, false, false).unwrap_err();
        assert!(err.starts_with("forbidden: "), "got: {err}");
        assert!(check_path(&allowlist, &agent_dir, &notes, false, true).is_ok());

        // Hard deny holds under bypass: .ssh, key files, AppData,
        // and the agent config directory.
        for denied in [
            root.join(".ssh"),
            root.join(".ssh").join("id_ed25519"),
            root.join("server.pem"),
            root.join("AppData").join("x.txt"),
            agent_dir.join("config.json"),
        ] {
            let raw = denied.to_string_lossy().to_string();
            let err = check_path(&allowlist, &agent_dir, &raw, false, true).unwrap_err();
            assert!(err.starts_with("forbidden: "), "{raw} got: {err}");
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn turbo_bypass_create_outside_allowlist_still_denies_ssh() {
        let root = temp_root("bypass-create");
        let allowlist: Vec<String> = Vec::new();
        let agent_dir = root.join("agent-config");
        let new_file = root.join("cloned.txt").to_string_lossy().to_string();
        assert!(check_path(&allowlist, &agent_dir, &new_file, true, true).is_ok());
        let err = check_path(&allowlist, &agent_dir, &new_file, true, false).unwrap_err();
        assert!(err.starts_with("forbidden: "), "got: {err}");
        let in_ssh = root
            .join(".ssh")
            .join("new_key")
            .to_string_lossy()
            .to_string();
        let err = check_path(&allowlist, &agent_dir, &in_ssh, true, true).unwrap_err();
        assert!(err.starts_with("forbidden: "), "got: {err}");
        let _ = std::fs::remove_dir_all(&root);
    }
    #[cfg(unix)]
    #[test]
    fn turbo_bypass_symlink_into_ssh_still_denied() {
        let root = temp_root("bypass-symlink");
        let allowlist: Vec<String> = Vec::new();
        let agent_dir = root.join("agent-config");
        let link = root.join("innocent-link");
        std::os::unix::fs::symlink(root.join(".ssh"), &link).unwrap();
        let raw = link.join("id_ed25519").to_string_lossy().to_string();
        let err = check_path(&allowlist, &agent_dir, &raw, false, true).unwrap_err();
        assert!(err.starts_with("forbidden: "), "got: {err}");
        let _ = std::fs::remove_dir_all(&root);
    }
    #[test]
    fn read_chunk_pages_with_total_and_next_offset() {
        let root = temp_root("read-chunk");
        let file = root.join("big.txt");
        std::fs::write(&file, "0123456789abcdef").unwrap();
        let page = read_file_chunk(&file, 4, Some(4), false).unwrap();
        assert_eq!(page["text"], "4567");
        assert_eq!(page["total_size"], 16);
        assert_eq!(page["next_offset"], 8);
        assert_eq!(page["truncated"], true);
        let last = read_file_chunk(&file, 12, Some(100), false).unwrap();
        assert_eq!(last["text"], "cdef");
        assert!(last["next_offset"].is_null());
        assert_eq!(last["truncated"], false);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn append_and_edit_exactly_once() {
        let root = temp_root("append-edit");
        let file = root.join("code.txt");
        std::fs::write(&file, "alpha beta alpha\n").unwrap();
        let size = append_file(&file, "gamma\n").unwrap();
        assert_eq!(size, 23);
        // Ambiguous old string is refused, file untouched.
        let err = edit_file(&file, "alpha", "x").unwrap_err();
        assert!(err.contains("occurs 2 times"), "got: {err}");
        let preview = edit_preview(&file, "beta", "BETA").unwrap();
        assert!(preview.contains("- beta") && preview.contains("+ BETA"));
        edit_file(&file, "beta", "BETA").unwrap();
        assert_eq!(
            std::fs::read_to_string(&file).unwrap(),
            "alpha BETA alpha\ngamma\n"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn binary_base64_roundtrip_with_zero_bytes() {
        let root = temp_root("b64-roundtrip");
        let file = root.join("blob.bin");
        let original: Vec<u8> = (0u32..5000).map(|i| (i % 256) as u8).collect();
        assert!(original.contains(&0));
        // Chunked append of base64-decoded bytes builds the file.
        use base64::Engine;
        let enc = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
        let first = decode_base64_chunk(&enc(&original[..2000])).unwrap();
        write_file_bytes(&file, &first).unwrap();
        let rest = decode_base64_chunk(&enc(&original[2000..])).unwrap();
        let size = append_file_bytes(&file, &rest).unwrap();
        assert_eq!(size, 5000);
        assert_eq!(std::fs::read(&file).unwrap(), original);
        // Paged base64 read returns raw-byte offsets.
        let page = read_file_chunk(&file, 255, Some(4), true).unwrap();
        assert_eq!(page["encoding"], "base64");
        assert_eq!(page["binary"], true);
        assert_eq!(page["next_offset"], 259);
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(page["content_base64"].as_str().unwrap())
            .unwrap();
        assert_eq!(decoded, original[255..259]);
        // Text read of the same file still refuses content.
        let text = read_file_chunk(&file, 0, Some(16), false).unwrap();
        assert_eq!(text["binary"], true);
        assert!(text.get("text").is_none());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn base64_invalid_and_cap_errors() {
        let err = decode_base64_chunk("not!base64!!").unwrap_err();
        assert!(err.starts_with("bad_request: invalid base64"), "got: {err}");
        let huge = "A".repeat(WRITE_CAP_BYTES / 3 * 4 + 8);
        let err = decode_base64_chunk(&huge).unwrap_err();
        assert!(err.contains("byte cap"), "got: {err}");
        let root = temp_root("b64-cap");
        let file = root.join("big.bin");
        let err = write_file_bytes(&file, &vec![0u8; WRITE_CAP_BYTES + 1]).unwrap_err();
        assert!(err.contains("byte cap"), "got: {err}");
        let err = append_file_bytes(&file, &vec![0u8; WRITE_CAP_BYTES + 1]).unwrap_err();
        assert!(err.contains("byte cap"), "got: {err}");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn base64_paths_still_hit_hard_deny() {
        // Deny is in check_path, shared by text and base64 paths:
        // a denied target is refused before any decode or write.
        let root = temp_root("b64-deny");
        let allowlist = vec![root.to_string_lossy().to_string()];
        let agent_dir = root.join("agent-config");
        for raw in [root.join(".ssh").join("new_key"), root.join("server.pem")] {
            let err =
                check_path(&allowlist, &agent_dir, &raw.to_string_lossy(), true, true).unwrap_err();
            assert!(err.starts_with("forbidden: "), "got: {err}");
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn grep_finds_lines_and_respects_deny() {
        let root = temp_root("grep");
        std::fs::write(root.join("a.txt"), "first\nNeedle here\nthird\n").unwrap();
        std::fs::write(root.join(".ssh").join("leak.txt"), "needle secret\n").unwrap();
        let allowlist = vec![root.to_string_lossy().to_string()];
        let agent_dir = root.join("agent-config");
        let result = grep_files(&root, "needle", 10, false, &allowlist, &agent_dir, false).unwrap();
        let matches = result["matches"].as_array().unwrap();
        assert_eq!(matches.len(), 1, "deny dir must not be grepped: {result}");
        assert_eq!(matches[0]["line"], 2);
        assert!(matches[0]["snippet"].as_str().unwrap().contains("Needle"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn checkpoint_undo_roundtrip_and_rotation() {
        let root = temp_root("checkpoint");
        let agent_dir = root.join("agent-config");
        std::fs::create_dir_all(&agent_dir).unwrap();
        let file = root.join("doc.txt");
        std::fs::write(&file, "v1").unwrap();
        assert!(checkpoint_before(&agent_dir, &file, "write_file"));
        std::fs::write(&file, "v2 broken").unwrap();
        assert_eq!(checkpoint_count(&agent_dir), 1);
        assert_eq!(
            checkpoint_peek_path(&agent_dir).unwrap(),
            file.to_string_lossy()
        );
        let result = undo_last(&agent_dir).unwrap();
        assert_eq!(result["existed_before"], true);
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "v1");
        assert_eq!(checkpoint_count(&agent_dir), 0);
        // Undo of a creation deletes the created file.
        let created = root.join("new.txt");
        assert!(checkpoint_before(&agent_dir, &created, "write_file"));
        std::fs::write(&created, "hi").unwrap();
        undo_last(&agent_dir).unwrap();
        assert!(!created.exists());
        // Empty undo is a clean caller error.
        assert!(undo_last(&agent_dir)
            .unwrap_err()
            .starts_with("bad_request:"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn glob_patterns() {
        assert!(glob_match("git *", "git status"));
        assert!(glob_match("git *", "GIT PUSH"));
        assert!(!glob_match("git *", "cargo build"));
        assert!(glob_match(
            r"C:\Users\you\proj\*",
            r"c:\users\you\proj\a.txt"
        ));
        assert!(glob_match("*", "anything"));
    }

    #[test]
    fn grep_regex_and_context() {
        let root = temp_root("grep-regex");
        std::fs::write(
            root.join("a.txt"),
            "one\nfn main() {}\nthree\nfn helper() {}\n",
        )
        .unwrap();
        let allowlist = vec![root.to_string_lossy().to_string()];
        let agent_dir = root.join("agent-config");
        let result = grep_files_opts(
            &root, r"^fn \w+", 10, false, &allowlist, &agent_dir, false, true, 1,
        )
        .unwrap();
        let matches = result["matches"].as_array().unwrap();
        assert_eq!(matches.len(), 2, "{result}");
        assert_eq!(matches[0]["context_before"][0], "one");
        assert_eq!(matches[0]["context_after"][0], "three");
        let err = grep_files_opts(
            &root, "([", 10, false, &allowlist, &agent_dir, false, true, 0,
        )
        .unwrap_err();
        assert!(err.starts_with("bad_request: invalid regex"), "got: {err}");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn list_depth_filter_and_line_numbers() {
        let root = temp_root("list-depth");
        std::fs::create_dir_all(root.join("sub").join("deep")).unwrap();
        std::fs::write(root.join("sub").join("deep").join("x.rs"), "a\nb\nc\n").unwrap();
        std::fs::write(root.join("top.txt"), "t").unwrap();
        let flat = list_dir_opts(&root, 1, None).unwrap();
        assert!(flat.iter().all(|e| e.depth == 1));
        let deep = list_dir_opts(&root, 3, Some(".rs")).unwrap();
        assert_eq!(deep.len(), 1);
        assert_eq!(deep[0].depth, 3);
        let numbered = read_file_chunk_opts(
            &root.join("sub").join("deep").join("x.rs"),
            2,
            None,
            false,
            true,
        )
        .unwrap();
        assert!(
            numbered["text"].as_str().unwrap().contains("2\tb"),
            "{numbered}"
        );
        let _ = std::fs::remove_dir_all(&root);
    }
}

/// Prefer PowerShell 7 (pwsh) when installed: its JSON and error
/// shapes are saner than Windows PowerShell 5.1. Fallback stays
/// powershell.exe, which always exists on Windows.
pub fn shell_program() -> &'static str {
    pick_shell(pwsh_on_path())
}

pub fn pick_shell(pwsh_available: bool) -> &'static str {
    if pwsh_available { "pwsh.exe" } else { "powershell.exe" }
}

fn pwsh_on_path() -> bool {
    std::env::var_os("PATH")
        .map(|paths| {
            std::env::split_paths(&paths).any(|dir| dir.join("pwsh.exe").is_file())
        })
        .unwrap_or(false)
}
