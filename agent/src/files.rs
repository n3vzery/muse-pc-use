//! File and shell tools, the harness core: Muse sees and changes files on
//! the PC and runs builds there. Every path is canonicalized and checked
//! before any access: against the allowlist in Observe, Approve and
//! Auto, and against the hard deny list in every mode. Turbo is bypass
//! permissions, so it skips the allowlist, never the hard deny list.

use serde::Serialize;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant};

pub const READ_CAP_BYTES: usize = 1024 * 1024;
pub const WRITE_CAP_BYTES: usize = 8 * 1024 * 1024;
pub const SEARCH_CAP: usize = 500;
/// Traversal work cap for list_dir, search_files and grep_files:
/// entries examined, not only results kept, so a filter that
/// matches nothing cannot scan a huge tree without bound.
pub const SCAN_ENTRY_CAP: usize = 20_000;
/// Wall-clock bound for one traversal, checked as entries scan.
pub const SCAN_DEADLINE_SECS: u64 = 10;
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
const DENY_DIRS: &[&str] = &[".ssh", ".gnupg", "appdata", ".aws", ".kube", ".docker"];
/// File names denied as any path component, browser and
/// credential stores included. config.json is not here: only the
/// agent one is denied, by the agent dir check.
const DENY_FILES: &[&str] = &[
    "login data",
    "cookies",
    "key4.db",
    "logins.json",
    "web data",
    ".env",
    ".npmrc",
    "local state",
    "cert9.db",
];
/// Key and credential-container extensions denied as any component.
const DENY_EXTENSIONS: &[&str] = &[".pem", ".key", ".pfx", ".p12", ".kdbx", ".ppk"];
/// Private key file name prefixes denied as any component.
const DENY_KEY_PREFIXES: &[&str] = &["id_rsa", "id_ed25519", "id_ecdsa", "id_dsa"];

/// Hard-deny verdict for one lowercased path component. Every
/// component is checked, not only the last, so a directory named
/// id_rsa or server.pem is denied exactly like the file.
fn denied_component(name: &str) -> Option<String> {
    if DENY_DIRS.contains(&name) {
        return Some(format!("forbidden: denied directory in path: {name}"));
    }
    // .env variants hold secrets too; the shareable templates do not.
    let env_variant = name.starts_with(".env.")
        && !matches!(name, ".env.example" | ".env.sample" | ".env.template");
    if DENY_FILES.contains(&name) || env_variant {
        return Some(format!("forbidden: denied credential file: {name}"));
    }
    if DENY_KEY_PREFIXES.iter().any(|p| name.starts_with(p))
        || DENY_EXTENSIONS.iter().any(|e| name.ends_with(e))
    {
        return Some(format!("forbidden: denied key file: {name}"));
    }
    None
}

fn denied_in_path(path: &Path) -> Option<String> {
    for component in path.components() {
        if let Component::Normal(name) = component {
            if let Some(denied) = denied_component(&name.to_string_lossy().to_lowercase()) {
                return Some(denied);
            }
        }
    }
    None
}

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

/// True when the path itself is a symlink or a Windows reparse
/// point (junction, mount point) whose target can be read. A
/// reparse point read_link cannot resolve (a cloud-file
/// placeholder) is not a link for this purpose.
fn link_target(path: &Path) -> Option<PathBuf> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    let mut link_like = meta.file_type().is_symlink();
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        link_like = link_like || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0;
    }
    if !link_like {
        return None;
    }
    std::fs::read_link(path).ok()
}

/// Canonicalize a path that may not exist yet. Components are
/// walked one by one and every symlink or junction is substituted
/// with its target, including a dangling final link whose target
/// does not exist: append, write and create_dir through such a
/// link land on the target, so the target is what the deny and
/// allowlist checks must judge. Existing components are
/// canonicalized (8.3 names and case resolved); missing tail
/// components are appended lexically, with `..` popping the
/// resolved prefix, which is how the OS would resolve it.
fn canonical_for_create(path: &Path) -> Result<PathBuf, String> {
    reject_tricky_components(path)?;
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|e| format!("bad_request: cannot resolve relative path: {e}"))?
            .join(path)
    };
    resolve_components(&absolute, 0)
}

fn resolve_components(path: &Path, depth: usize) -> Result<PathBuf, String> {
    if depth > 40 {
        return Err("forbidden: too many symlink levels in path".to_string());
    }
    let mut resolved = PathBuf::new();
    let mut components = path.components().peekable();
    while let Some(component) = components.next() {
        match component {
            Component::Prefix(_) | Component::RootDir => {
                resolved.push(component.as_os_str());
            }
            Component::CurDir => {}
            Component::ParentDir => {
                resolved.pop();
            }
            Component::Normal(name) => {
                let candidate = resolved.join(name);
                if let Some(target) = link_target(&candidate) {
                    reject_tricky_components(&target)?;
                    let mut substituted = if target.is_absolute() {
                        target
                    } else {
                        resolved.join(target)
                    };
                    for rest in components.by_ref() {
                        substituted.push(rest.as_os_str());
                    }
                    return resolve_components(&substituted, depth + 1);
                }
                if candidate.exists() {
                    // Resolve 8.3 aliases and case for the part
                    // that exists, so a denied name cannot hide
                    // behind a short name in the missing tail.
                    resolved = canonical_existing(&candidate)?;
                } else {
                    resolved = candidate;
                }
            }
        }
    }
    if resolved.as_os_str().is_empty() {
        return Err("bad_request: path has no file name".to_string());
    }
    Ok(normalize(&resolved))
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
    denied_in_path(path)
}

/// Make a caller path absolute. Relative paths resolve from the
/// home directory, never from the agent process working
/// directory, and a leading `~` means home too.
fn absolutize_raw(raw: &str, home: Option<&str>) -> PathBuf {
    let path = PathBuf::from(raw);
    if path.is_absolute() {
        return path;
    }
    let Some(home) = home.filter(|h| !h.trim().is_empty()) else {
        return path;
    };
    let home = PathBuf::from(home);
    let mut components = path.components();
    match components.next() {
        Some(Component::Normal(name)) if name.to_string_lossy() == "~" => {
            let mut joined = home;
            for rest in components {
                joined.push(rest.as_os_str());
            }
            joined
        }
        _ => home.join(path),
    }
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
    let home = default_allowlist().into_iter().next();
    let path = absolutize_raw(raw, home.as_deref());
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
    // Every component is judged, so a denied name in the middle
    // of the resolved path refuses the whole path. config.json
    // is denied only in the agent dir, checked here, so project
    // config files stay readable.
    if is_under(&canon, agent_dir) {
        return Err("forbidden: the agent config directory is denied".to_string());
    }
    if let Some(denied) = denied_in_path(&canon) {
        return Err(denied);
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

/// Symlink or Windows reparse point (junction, mount point).
/// DirEntry::file_type reports is_symlink for junctions on some
/// Windows builds and plain dir on others, so check the reparse
/// attribute explicitly: a junction must never be descended into,
/// it can point at a denied tree or outside the allowlist.
pub(crate) fn is_link_like(entry: &std::fs::DirEntry) -> bool {
    if entry.file_type().map(|t| t.is_symlink()).unwrap_or(false) {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        if let Ok(meta) = entry.metadata() {
            return meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0;
        }
    }
    false
}

/// Collect at most `cap` children of a directory. The unbounded
/// collect this replaces let one huge directory allocate without
/// limit before any scan cap was consulted. Returns the children
/// and whether more existed (truncation is reported, not silent).
fn bounded_children(dir: &Path, cap: usize) -> Option<(Vec<std::fs::DirEntry>, bool)> {
    let read = std::fs::read_dir(dir).ok()?;
    let mut children = Vec::new();
    let mut overflow = false;
    for entry in read.flatten() {
        if children.len() >= cap {
            overflow = true;
            break;
        }
        children.push(entry);
    }
    Some((children, overflow))
}

/// List with optional recursion depth (1 = flat, cap 5) and a name
/// substring filter, so one call can map a small tree instead of
/// many flat calls. Deny dirs are never descended into.
pub fn list_dir_opts(
    path: &Path,
    depth: usize,
    filter: Option<&str>,
) -> Result<Vec<DirEntry>, String> {
    Ok(list_dir_opts_report(path, depth, filter)?.0)
}

/// list_dir with the truncation facts: (entries, truncated,
/// scanned). Scanned counts every entry examined, so the scan
/// cap and deadline bound the work even when the filter matches
/// nothing. Denied names are omitted and never descended into.
pub fn list_dir_opts_report(
    path: &Path,
    depth: usize,
    filter: Option<&str>,
) -> Result<(Vec<DirEntry>, bool, usize), String> {
    list_dir_capped(path, depth, filter, SCAN_ENTRY_CAP, SEARCH_CAP)
}

fn list_dir_capped(
    path: &Path,
    depth: usize,
    filter: Option<&str>,
    scan_cap: usize,
    result_cap: usize,
) -> Result<(Vec<DirEntry>, bool, usize), String> {
    let depth = depth.clamp(1, 5);
    let needle = filter.map(|f| f.to_lowercase());
    let deadline = Instant::now() + Duration::from_secs(SCAN_DEADLINE_SECS);
    let mut entries = Vec::new();
    let mut scanned = 0usize;
    let mut truncated = false;
    let mut stack: Vec<(PathBuf, usize)> = vec![(path.to_path_buf(), 1)];
    'walk: while let Some((dir, level)) = stack.pop() {
        let remaining = scan_cap.saturating_sub(scanned);
        if remaining == 0 {
            truncated = true;
            break;
        }
        let Some((children, overflow)) = bounded_children(&dir, remaining) else {
            if stack.is_empty() && scanned == 0 {
                // The root itself is unreadable: a real error,
                // not an empty listing.
                let read = std::fs::read_dir(&dir).map_err(|e| e.to_string())?;
                drop(read);
            }
            continue;
        };
        if overflow {
            truncated = true;
        }
        let total = children.len();
        for (index, entry) in children.into_iter().enumerate() {
            if scanned >= scan_cap
                || (scanned % 1024 == 0 && scanned > 0 && Instant::now() > deadline)
            {
                truncated = true;
                break 'walk;
            }
            scanned += 1;
            let name = entry.file_name().to_string_lossy().to_string();
            if denied_component(&name.to_lowercase()).is_some() {
                continue;
            }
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
                if entries.len() >= result_cap {
                    // Honest truncation: more children here, more
                    // directories queued, or a bounded read that
                    // already overflowed all mean entries remain.
                    truncated = truncated || index + 1 < total || !stack.is_empty();
                    break 'walk;
                }
            }
            if is_dir && level < depth && !is_link_like(&entry) {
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
    Ok((entries, truncated, scanned))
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
    atomic_write_bytes(path, bytes)
}

/// Create a fresh temp file next to the target: random suffix,
/// create_new, so a pre-planted symlink at a guessed name is
/// never followed and two writers never share one temp file.
fn create_unique_temp(parent: &Path) -> Result<(PathBuf, std::fs::File), String> {
    for _ in 0..32 {
        let mut random = [0u8; 16];
        getrandom::fill(&mut random).map_err(|e| format!("random temp name failed: {e}"))?;
        let suffix: String = random.iter().map(|b| format!("{b:02x}")).collect();
        let temp = parent.join(format!(".muse-pc-use-tmp-{}-{suffix}", std::process::id()));
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp)
        {
            Ok(file) => return Ok((temp, file)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e.to_string()),
        }
    }
    Err("could not create a unique temp file".to_string())
}

/// Atomic write without the write cap, for checkpoint restore:
/// unique temp in the same directory, fsync, rename over the
/// target, temp removed on every failure path.
fn atomic_write_bytes(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;
    let parent = path.parent().ok_or("path has no parent")?;
    let (temp, mut file) = create_unique_temp(parent)?;
    let written = file
        .write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|e| e.to_string());
    drop(file);
    if let Err(e) = written {
        let _ = std::fs::remove_file(&temp);
        return Err(e);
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

/// Result size of replacing `count` occurrences, computed
/// before the result string is allocated. A replace_all that
/// would grow the file over the write cap is refused here, so
/// the oversized allocation never happens. Checked arithmetic:
/// count times new length can overflow on hostile inputs.
fn checked_edit_result_len(
    content_len: usize,
    count: usize,
    old_len: usize,
    new_len: usize,
) -> Result<usize, String> {
    let removed = count.checked_mul(old_len).ok_or_else(|| {
        format!("bad_request: edit result is over the {WRITE_CAP_BYTES} byte cap")
    })?;
    let added = count.checked_mul(new_len).ok_or_else(|| {
        format!("bad_request: edit result is over the {WRITE_CAP_BYTES} byte cap")
    })?;
    let result = content_len
        .checked_sub(removed)
        .and_then(|base| base.checked_add(added))
        .ok_or_else(|| {
            format!("bad_request: edit result is over the {WRITE_CAP_BYTES} byte cap")
        })?;
    if result > WRITE_CAP_BYTES {
        return Err(format!(
            "bad_request: edit result of {result} bytes is over the {WRITE_CAP_BYTES} byte cap"
        ));
    }
    Ok(result)
}

/// Validate an exact-string edit and render a small diff preview for
/// the Approve card. The preview is dashboard-only; it must never be
/// written to the persisted log (file contents stay out of the log).
pub fn edit_preview(path: &Path, old: &str, new: &str) -> Result<String, String> {
    edit_preview_opts(path, old, new, false)
}

/// edit_preview with replace_all: every occurrence is replaced, so
/// at least one must exist instead of exactly one.
pub fn edit_preview_opts(
    path: &Path,
    old: &str,
    new: &str,
    replace_all: bool,
) -> Result<String, String> {
    if old.is_empty() {
        return Err("bad_request: edit_file needs a non-empty old string".to_string());
    }
    let content = read_for_edit(path)?;
    let count = content.matches(old).count();
    if replace_all {
        if count == 0 {
            return Err(
                "bad_request: old string occurs 0 times, edit_file needs at least 1".to_string(),
            );
        }
    } else if count != 1 {
        return Err(format!(
            "bad_request: old string occurs {count} times, edit_file needs exactly 1 (or replace_all=true)"
        ));
    }
    // Cap validation belongs to the preview, so the Approve card
    // and the checkpoint order in the caller see the refusal
    // before anything is snapshot or written.
    checked_edit_result_len(content.len(), count, old.len(), new.len())?;
    Ok(edit_diff_preview(&content, old, new, count))
}

fn edit_diff_preview(content: &str, old: &str, new: &str, count: usize) -> String {
    let start = content.find(old).unwrap_or(0);
    let first_line = content[..start].matches('\n').count() + 1;
    let mut preview = if count > 1 {
        format!("@@ line {first_line}, {count} occurrences @@\n")
    } else {
        format!("@@ line {first_line} @@\n")
    };
    for line in old.lines().take(20) {
        preview.push_str(&format!("- {}\n", truncate_chars(line, 200)));
    }
    for line in new.lines().take(20) {
        preview.push_str(&format!("+ {}\n", truncate_chars(line, 200)));
    }
    truncate_chars(&preview, 4000)
}

/// Exact string replace, exactly one occurrence, atomic write.
pub fn edit_file(path: &Path, old: &str, new: &str) -> Result<serde_json::Value, String> {
    edit_file_opts(path, old, new, false)
}

/// edit_file with replace_all. Result "replaced" is the real count.
pub fn edit_file_opts(
    path: &Path,
    old: &str,
    new: &str,
    replace_all: bool,
) -> Result<serde_json::Value, String> {
    // Reuse preview validation so Approve and execution agree.
    edit_preview_opts(path, old, new, replace_all)?;
    let content = read_for_edit(path)?;
    let count = content.matches(old).count();
    checked_edit_result_len(content.len(), count, old.len(), new.len())?;
    let updated = if replace_all {
        content.replace(old, new)
    } else {
        content.replacen(old, new, 1)
    };
    write_file(path, &updated)?;
    Ok(serde_json::json!({
        "ok": true,
        "replaced": count,
        "size": updated.len(),
    }))
}

/// One edit inside a batch_edit call. The caller must already have
/// run every path through check_path (allowlist and hard deny),
/// exactly like edit_file.
#[derive(Clone, Debug)]
pub struct BatchEdit {
    pub path: PathBuf,
    pub old: String,
    pub new: String,
    pub replace_all: bool,
}

pub const BATCH_EDIT_MAX: usize = 50;

struct PlannedFile {
    path: PathBuf,
    original: String,
    updated: String,
    replaced: usize,
}

/// Simulate a whole batch in memory: edits apply in order, several
/// edits may touch one file, and any invalid edit fails the batch
/// before a single byte is written.
fn plan_batch_edit(edits: &[BatchEdit]) -> Result<Vec<PlannedFile>, String> {
    if edits.is_empty() {
        return Err("bad_request: batch_edit needs at least one edit".to_string());
    }
    if edits.len() > BATCH_EDIT_MAX {
        return Err(format!(
            "bad_request: batch_edit is capped at {BATCH_EDIT_MAX} edits"
        ));
    }
    let mut planned: Vec<PlannedFile> = Vec::new();
    for (i, edit) in edits.iter().enumerate() {
        if edit.old.is_empty() {
            return Err(format!(
                "bad_request: batch_edit edit {i} needs a non-empty old string"
            ));
        }
        let slot = match planned.iter().position(|f| f.path == edit.path) {
            Some(slot) => slot,
            None => {
                let original =
                    read_for_edit(&edit.path).map_err(|e| format!("batch_edit edit {i}: {e}"))?;
                planned.push(PlannedFile {
                    path: edit.path.clone(),
                    updated: original.clone(),
                    original,
                    replaced: 0,
                });
                planned.len() - 1
            }
        };
        let file = &mut planned[slot];
        let count = file.updated.matches(&edit.old).count();
        // Size first: a batch edit that grows the simulated file
        // over the cap is refused before the replace allocates.
        if count > 0 {
            checked_edit_result_len(
                file.updated.len(),
                if edit.replace_all { count } else { 1 },
                edit.old.len(),
                edit.new.len(),
            )
            .map_err(|e| format!("batch_edit edit {i}: {e}"))?;
        }
        if edit.replace_all {
            if count == 0 {
                return Err(format!(
                    "bad_request: batch_edit edit {i} old string occurs 0 times in {}",
                    edit.path.display()
                ));
            }
            file.updated = file.updated.replace(&edit.old, &edit.new);
        } else {
            if count != 1 {
                return Err(format!(
                    "bad_request: batch_edit edit {i} old string occurs {count} times in {}, needs exactly 1 (or replace_all=true)",
                    edit.path.display()
                ));
            }
            file.updated = file.updated.replacen(&edit.old, &edit.new, 1);
        }
        if file.updated.len() > WRITE_CAP_BYTES {
            return Err(format!(
                "bad_request: batch_edit edit {i} grows {} over the {WRITE_CAP_BYTES} byte cap",
                edit.path.display()
            ));
        }
        file.replaced += count;
    }
    Ok(planned)
}

/// Unique paths a batch touches, in first-use order. The caller
/// checkpoints these (or uses batch_edit_checkpointed) and shows
/// batch_edit_preview on the Approve card.
pub fn batch_edit_paths(edits: &[BatchEdit]) -> Vec<PathBuf> {
    let mut paths: Vec<PathBuf> = Vec::new();
    for edit in edits {
        if !paths.contains(&edit.path) {
            paths.push(edit.path.clone());
        }
    }
    paths
}

/// One diff for the whole batch, for the Approve card. Dashboard
/// only, never persisted to the log, same rule as edit_preview.
pub fn batch_edit_preview(edits: &[BatchEdit]) -> Result<String, String> {
    // Validate against the simulated contents, not the disk state,
    // so chained edits on one file preview what will really run.
    plan_batch_edit(edits)?;
    let mut preview = String::new();
    let mut simulated: Vec<(PathBuf, String)> = Vec::new();
    for edit in edits {
        let content = match simulated.iter().position(|(p, _)| *p == edit.path) {
            Some(slot) => simulated[slot].1.clone(),
            None => {
                let content = read_for_edit(&edit.path)?;
                simulated.push((edit.path.clone(), content.clone()));
                content
            }
        };
        let count = content.matches(&edit.old).count();
        preview.push_str(&format!("--- {}\n", edit.path.display()));
        preview.push_str(&edit_diff_preview(&content, &edit.old, &edit.new, count));
        let next = if edit.replace_all {
            content.replace(&edit.old, &edit.new)
        } else {
            content.replacen(&edit.old, &edit.new, 1)
        };
        if let Some(slot) = simulated.iter().position(|(p, _)| *p == edit.path) {
            simulated[slot].1 = next;
        }
    }
    Ok(truncate_chars(&preview, 16_000))
}

/// Apply a batch transaction-style: simulate everything first, then
/// write each touched file once (atomic per file). A write failure
/// rolls already-written files back to their original bytes and
/// reports whether rollback fully succeeded. This is not a true
/// multi-file transaction (a crash mid-write can still split it),
/// which is why batch_edit_checkpointed exists.
pub fn batch_edit(edits: &[BatchEdit]) -> Result<serde_json::Value, String> {
    let planned = plan_batch_edit(edits)?;
    let mut written: Vec<&PlannedFile> = Vec::new();
    for file in &planned {
        if let Err(e) = write_file(&file.path, &file.updated) {
            let mut rollback_failed = Vec::new();
            for done in written.iter().rev() {
                if write_file(&done.path, &done.original).is_err() {
                    rollback_failed.push(done.path.display().to_string());
                }
            }
            return Err(if rollback_failed.is_empty() {
                format!(
                    "batch_edit failed writing {}: {e}; {} file(s) rolled back",
                    file.path.display(),
                    written.len()
                )
            } else {
                format!(
                    "batch_edit failed writing {}: {e}; rollback failed for: {}",
                    file.path.display(),
                    rollback_failed.join(", ")
                )
            });
        }
        written.push(file);
    }
    Ok(serde_json::json!({
        "ok": true,
        "edits": edits.len(),
        "replaced": planned.iter().map(|f| f.replaced).sum::<usize>(),
        "files": planned.iter().map(|f| serde_json::json!({
            "path": f.path.to_string_lossy(),
            "replaced": f.replaced,
            "size": f.updated.len(),
        })).collect::<Vec<_>>(),
    }))
}

/// batch_edit plus one checkpoint per touched file, taken after
/// validation and before the first write, so undo can walk the
/// batch back. A checkpoint failure refuses the whole batch
/// before any file changes, the same policy as apply_patch.
pub fn batch_edit_checkpointed(
    agent_dir: &Path,
    edits: &[BatchEdit],
) -> Result<serde_json::Value, String> {
    plan_batch_edit(edits)?;
    let paths = batch_edit_paths(edits);
    let mut checkpointed = 0usize;
    for path in &paths {
        if !checkpoint_before(agent_dir, path, "batch_edit") {
            return Err(format!(
                "batch_edit refused: checkpoint failed for {}, nothing was changed",
                path.display()
            ));
        }
        checkpointed += 1;
    }
    let mut result = batch_edit(edits)?;
    if let Some(obj) = result.as_object_mut() {
        obj.insert(
            "checkpointed_files".to_string(),
            serde_json::json!(checkpointed),
        );
        obj.insert("checkpointed".to_string(), serde_json::json!(true));
    }
    Ok(result)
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
    search_files_report(root, query).0
}

/// search_files with the truncation facts: (entries, truncated,
/// scanned). The scan cap and deadline count entries examined,
/// so a query matching nothing in a huge tree still stops.
pub fn search_files_report(root: &Path, query: &str) -> (Vec<DirEntry>, bool, usize) {
    search_files_capped(root, query, SCAN_ENTRY_CAP, SEARCH_CAP)
}

fn search_files_capped(
    root: &Path,
    query: &str,
    scan_cap: usize,
    result_cap: usize,
) -> (Vec<DirEntry>, bool, usize) {
    let query = query.to_lowercase();
    let deadline = Instant::now() + Duration::from_secs(SCAN_DEADLINE_SECS);
    let mut found = Vec::new();
    let mut scanned = 0usize;
    let mut truncated = false;
    let mut stack = vec![root.to_path_buf()];
    'walk: while let Some(dir) = stack.pop() {
        let remaining = scan_cap.saturating_sub(scanned);
        if remaining == 0 {
            truncated = true;
            break;
        }
        let Some((children, overflow)) = bounded_children(&dir, remaining) else {
            continue;
        };
        if overflow {
            truncated = true;
        }
        let total = children.len();
        for (index, entry) in children.into_iter().enumerate() {
            if scanned >= scan_cap
                || (scanned % 1024 == 0 && scanned > 0 && Instant::now() > deadline)
            {
                truncated = true;
                break 'walk;
            }
            scanned += 1;
            let name = entry.file_name().to_string_lossy().to_string();
            if denied_component(&name.to_lowercase()).is_some() {
                continue;
            }
            let is_dir = entry.file_type().map(|t| t.is_dir()).unwrap_or(false);
            if name.to_lowercase().contains(&query) {
                found.push(DirEntry {
                    path: entry.path().to_string_lossy().to_string(),
                    name: name.clone(),
                    is_dir,
                    size: entry.metadata().map(|m| m.len()).unwrap_or(0),
                    depth: 1,
                });
                if found.len() >= result_cap {
                    truncated = truncated || index + 1 < total || !stack.is_empty();
                    break 'walk;
                }
            }
            if is_dir && !is_link_like(&entry) {
                stack.push(entry.path());
            }
        }
    }
    (found, truncated, scanned)
}

pub const GLOB_DEFAULT_RESULTS: usize = 200;
pub const GLOB_MAX_RESULTS: usize = 500;
pub const GLOB_SCAN_CAP: usize = 20_000;

/// Validate and split a glob pattern into path segments. Patterns
/// are relative to the search root; absolute paths and `..` are
/// refused so a pattern can never widen the checked root.
fn glob_segments(pattern: &str) -> Result<Vec<String>, String> {
    let pattern = pattern.trim();
    if pattern.is_empty() {
        return Err("bad_request: empty glob pattern".to_string());
    }
    if pattern.chars().count() > 512 {
        return Err("bad_request: glob pattern is too long".to_string());
    }
    let normalized = pattern.replace('\\', "/");
    if normalized.starts_with('/')
        || normalized
            .as_bytes()
            .get(1)
            .map(|b| *b == b':')
            .unwrap_or(false)
    {
        return Err("bad_request: glob pattern must be relative to the root".to_string());
    }
    let mut segments = Vec::new();
    for segment in normalized.split('/') {
        if segment.is_empty() || segment == "." {
            continue;
        }
        if segment == ".." {
            return Err("bad_request: glob pattern must not contain ..".to_string());
        }
        // Reject an unclosed character class early, as a caller error.
        let mut chars = segment.chars().peekable();
        while let Some(c) = chars.next() {
            if c == '[' {
                let mut closed = false;
                if matches!(chars.peek(), Some('!') | Some('^')) {
                    chars.next();
                }
                if chars.peek() == Some(&']') {
                    chars.next();
                }
                for inner in chars.by_ref() {
                    if inner == ']' {
                        closed = true;
                        break;
                    }
                }
                if !closed {
                    return Err("bad_request: glob pattern has an unclosed [ class".to_string());
                }
            }
        }
        segments.push(segment.to_lowercase());
    }
    if segments.is_empty() {
        return Err("bad_request: empty glob pattern".to_string());
    }
    Ok(segments)
}

/// One path segment against one pattern segment: `*`, `?` and
/// `[...]` classes with ranges and `!` negation. Case-insensitive,
/// both sides arrive lowercased. Iterative DP, no exponential
/// backtracking on hostile patterns.
fn glob_segment_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    // Tokenize the pattern once: Star, Any, Char, Class.
    #[derive(Clone)]
    enum Tok {
        Star,
        Any,
        Char(char),
        Class(bool, Vec<(char, char)>),
    }
    let mut toks: Vec<Tok> = Vec::new();
    let mut i = 0;
    while i < p.len() {
        match p[i] {
            '*' => {
                toks.push(Tok::Star);
                i += 1;
            }
            '?' => {
                toks.push(Tok::Any);
                i += 1;
            }
            '[' => {
                let mut j = i + 1;
                let negated = j < p.len() && (p[j] == '!' || p[j] == '^');
                if negated {
                    j += 1;
                }
                let mut ranges = Vec::new();
                if j < p.len() && p[j] == ']' {
                    ranges.push((']', ']'));
                    j += 1;
                }
                while j < p.len() && p[j] != ']' {
                    if j + 2 < p.len() && p[j + 1] == '-' && p[j + 2] != ']' {
                        ranges.push((p[j], p[j + 2]));
                        j += 3;
                    } else {
                        ranges.push((p[j], p[j]));
                        j += 1;
                    }
                }
                if j >= p.len() {
                    toks.push(Tok::Char('['));
                    i += 1;
                } else {
                    toks.push(Tok::Class(negated, ranges));
                    i = j + 1;
                }
            }
            c => {
                toks.push(Tok::Char(c));
                i += 1;
            }
        }
    }
    // dp[ti] = pattern prefix matches text[..ti].
    let mut dp = vec![false; t.len() + 1];
    dp[0] = true;
    for tok in &toks {
        let mut next = vec![false; t.len() + 1];
        match tok {
            Tok::Star => {
                let mut seen = false;
                for (ti, cell) in next.iter_mut().enumerate() {
                    seen = seen || dp[ti];
                    *cell = seen;
                }
            }
            Tok::Any => {
                next[1..].copy_from_slice(&dp[..t.len()]);
            }
            Tok::Char(c) => {
                for ti in 1..=t.len() {
                    next[ti] = dp[ti - 1] && t[ti - 1] == *c;
                }
            }
            Tok::Class(negated, ranges) => {
                for ti in 1..=t.len() {
                    let inside = ranges
                        .iter()
                        .any(|(lo, hi)| *lo <= t[ti - 1] && t[ti - 1] <= *hi);
                    next[ti] = dp[ti - 1] && (inside != *negated);
                }
            }
        }
        dp = next;
    }
    dp[t.len()]
}

/// Match relative path segments against pattern segments. `**`
/// spans zero or more segments. A single-segment pattern matches
/// the file name at any depth, so "*.rs" finds Rust files in the
/// whole tree; anything with a slash anchors at the root.
fn glob_path_match(pattern: &[String], path: &[String]) -> bool {
    if pattern.len() == 1 && pattern[0] != "**" {
        return path
            .last()
            .map(|name| glob_segment_match(&pattern[0], name))
            .unwrap_or(false);
    }
    // Dynamic programming over (pattern index, path index):
    // a run of ** segments against a deep path is polynomial,
    // where the recursive form re-tried every split for every
    // ** and blew up exponentially. Segment matches are
    // precomputed once per cell.
    let seg_match: Vec<Vec<bool>> = pattern
        .iter()
        .map(|seg| {
            path.iter()
                .map(|name| seg != "**" && glob_segment_match(seg, name))
                .collect()
        })
        .collect();
    // dp[j] for the pattern suffix starting at i: path[j..]
    // matches pattern[i..]. Filled back to front.
    let mut dp = vec![false; path.len() + 1];
    dp[path.len()] = true;
    for i in (0..pattern.len()).rev() {
        let mut next = vec![false; path.len() + 1];
        if pattern[i] == "**" {
            // Skip zero or more path segments.
            let mut seen = false;
            for j in (0..=path.len()).rev() {
                seen = seen || dp[j];
                next[j] = seen;
            }
        } else {
            for j in 0..path.len() {
                next[j] = seg_match[i][j] && dp[j + 1];
            }
        }
        dp = next;
    }
    dp[0]
}

/// Glob search under a checked root: `*`, `?`, `[...]` per segment
/// and `**` across segments, case-insensitive. Deny directories are
/// never descended into, symlinks are not followed, and every match
/// passes the same check_path gate as a direct read, so hard deny
/// and allowlist hold per entry. Results sort by path.
#[allow(clippy::too_many_arguments)]
pub fn glob_files(
    root: &Path,
    pattern: &str,
    max_results: usize,
    allowlist: &[String],
    agent_dir: &Path,
    bypass: bool,
) -> Result<serde_json::Value, String> {
    let segments = glob_segments(pattern)?;
    let max_results = max_results.clamp(1, GLOB_MAX_RESULTS);
    let mut entries: Vec<DirEntry> = Vec::new();
    let mut scanned = 0usize;
    let mut skipped = 0usize;
    let mut truncated = false;
    let mut stack: Vec<(PathBuf, Vec<String>)> = vec![(root.to_path_buf(), Vec::new())];
    'walk: while let Some((dir, rel)) = stack.pop() {
        let Some((mut children, overflow)) =
            bounded_children(&dir, GLOB_SCAN_CAP.saturating_sub(scanned).max(1))
        else {
            continue;
        };
        if overflow {
            truncated = true;
        }
        children.sort_by_key(|e| e.file_name());
        for entry in children {
            if scanned >= GLOB_SCAN_CAP {
                truncated = true;
                break 'walk;
            }
            scanned += 1;
            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            if is_link_like(&entry) {
                continue;
            }
            let name = entry.file_name().to_string_lossy().to_string();
            let is_dir = file_type.is_dir();
            if is_dir && DENY_DIRS.contains(&name.to_lowercase().as_str()) {
                continue;
            }
            let mut child_rel = rel.clone();
            child_rel.push(name.to_lowercase());
            if glob_path_match(&segments, &child_rel) {
                let path_text = entry.path().to_string_lossy().to_string();
                match check_path(allowlist, agent_dir, &path_text, false, bypass) {
                    Ok(path) => entries.push(DirEntry {
                        name: name.clone(),
                        path: path.to_string_lossy().to_string(),
                        is_dir,
                        size: entry.metadata().map(|m| m.len()).unwrap_or(0),
                        depth: child_rel.len(),
                    }),
                    Err(_) => skipped += 1,
                }
                if entries.len() >= max_results {
                    truncated = true;
                    break 'walk;
                }
            }
            if is_dir {
                stack.push((entry.path(), child_rel));
            }
        }
    }
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(serde_json::json!({
        "entries": entries,
        "truncated": truncated,
        "scanned": scanned,
        "skipped": skipped,
    }))
}

pub const HISTORY_MAX_LIMIT: usize = 200;
const HISTORY_TAIL_BYTES: u64 = 1024 * 1024;

/// Parse persisted action-log lines ("<unix> <tool> <summary>
/// <result>") into history entries, newest first. The summary is
/// the already-redacted log text: typed text, clipboard and edit
/// contents were logged by length only, and shell commands by
/// first token, length and hash. Entries written before command
/// redaction existed are re-redacted here on read, so history
/// never re-exposes a full old command. `tool` filters exactly.
fn history_detail(tool: &str, rest: &str) -> String {
    if !matches!(tool, "run_command" | "job_start") {
        return rest.to_string();
    }
    let Some(cmd_pos) = rest.find("cmd=") else {
        return rest.to_string();
    };
    let (prefix, after) = rest.split_at(cmd_pos + 4);
    let parts: Vec<&str> = after.split_whitespace().collect();
    let already_redacted =
        parts.len() >= 3 && parts[1].starts_with("chars=") && parts[2].starts_with("sha256=");
    if already_redacted {
        return rest.to_string();
    }
    // The trailing result word is not part of the command.
    let command = match after.rsplit_once(' ') {
        Some((head, last))
            if matches!(last, "ok" | "error" | "approved" | "rejected" | "timeout") =>
        {
            head
        }
        _ => after,
    };
    format!("{prefix}{}", crate::redacted_command(command))
}
pub fn history_from_lines(lines: &[String], limit: usize, tool: Option<&str>) -> serde_json::Value {
    let limit = limit.clamp(1, HISTORY_MAX_LIMIT);
    let mut entries = Vec::new();
    for line in lines.iter().rev() {
        if entries.len() >= limit {
            break;
        }
        let mut parts = line.splitn(3, ' ');
        let (Some(time), Some(name), Some(rest)) = (parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        let Ok(time_unix) = time.parse::<u64>() else {
            continue;
        };
        if tool.map(|t| t != name).unwrap_or(false) {
            continue;
        }
        entries.push(serde_json::json!({
            "time_unix": time_unix,
            "tool": name,
            "detail": history_detail(name, rest),
        }));
    }
    serde_json::json!({
        "entries": entries,
        "count": entries.len(),
    })
}

/// History from the persisted actions.log in the agent directory,
/// reading only a bounded tail so a long-lived log stays cheap.
/// A missing log is an empty history, not an error.
pub fn history(
    agent_dir: &Path,
    limit: usize,
    tool: Option<&str>,
) -> Result<serde_json::Value, String> {
    let path = agent_dir.join("actions.log");
    let mut file = match std::fs::File::open(&path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(serde_json::json!({"entries": [], "count": 0}));
        }
        Err(e) => return Err(format!("history read failed: {e}")),
    };
    let size = file.metadata().map(|m| m.len()).unwrap_or(0);
    let start = size.saturating_sub(HISTORY_TAIL_BYTES);
    file.seek(SeekFrom::Start(start))
        .map_err(|e| format!("history read failed: {e}"))?;
    let mut text = String::new();
    file.read_to_string(&mut text)
        .map_err(|e| format!("history read failed: {e}"))?;
    let mut lines: Vec<String> = text.lines().map(|l| l.to_string()).collect();
    if start > 0 && !lines.is_empty() {
        // The tail window can start mid-line; that partial line
        // would parse as garbage, drop it.
        lines.remove(0);
    }
    Ok(history_from_lines(&lines, limit, tool))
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
    // Entries examined, not only files scanned: a tree of
    // directories and denied names must not walk without bound.
    let mut entries_scanned = 0usize;
    let deadline = Instant::now() + Duration::from_secs(SCAN_DEADLINE_SECS);
    let mut truncated = false;
    let mut stack = vec![root.to_path_buf()];
    'walk: while let Some(dir) = stack.pop() {
        let remaining = SCAN_ENTRY_CAP.saturating_sub(entries_scanned);
        if remaining == 0 {
            truncated = true;
            break;
        }
        let Some((children, overflow)) = bounded_children(&dir, remaining) else {
            continue;
        };
        if overflow {
            truncated = true;
        }
        for entry in children {
            if entries_scanned >= SCAN_ENTRY_CAP
                || (entries_scanned % 1024 == 0 && entries_scanned > 0 && Instant::now() > deadline)
            {
                truncated = true;
                break 'walk;
            }
            entries_scanned += 1;
            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            if is_link_like(&entry) {
                continue;
            }
            let name = entry.file_name().to_string_lossy().to_string();
            if file_type.is_dir() {
                if denied_component(&name.to_lowercase()).is_none() {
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
        "entries_scanned": entries_scanned,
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
    sandbox_policy: &crate::sandbox::SandboxPolicy,
) -> Result<(serde_json::Value, Vec<u8>, Vec<u8>), String> {
    let timeout = Duration::from_secs(timeout_secs.clamp(1, COMMAND_TIMEOUT_CAP_SECS));
    // Sandbox spawn: job containment and clean env in
    // Approve/Auto, write-restricted token at level2, plain
    // spawn only when the policy is Off (Turbo). A sandbox
    // failure is an error, never a silent unsandboxed retry.
    let spec = crate::sandbox::shell_spec(shell_program(), command, cwd);
    let mut child = crate::sandbox::spawn_sandboxed(sandbox_policy.clone(), &spec)
        .map_err(|e| format!("spawn failed: {e}"))?;
    let sandbox_summary = child.report().summary();

    let out_thread = child
        .take_stdout()
        .map(|pipe| read_capped(pipe, false, sink.clone()));
    let err_thread = child
        .take_stderr()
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
        "sandbox": sandbox_summary,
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
    // Collapse consecutive stars first, then two-row DP:
    // polynomial in pattern times text, where the recursive
    // form re-tried every split for every star.
    let mut p: Vec<char> = Vec::new();
    for c in pattern.to_lowercase().chars() {
        if c == '*' && p.last() == Some(&'*') {
            continue;
        }
        p.push(c);
    }
    let t: Vec<char> = text.to_lowercase().chars().collect();
    let mut dp = vec![false; t.len() + 1];
    dp[0] = true;
    for token in &p {
        let mut next = vec![false; t.len() + 1];
        match token {
            '*' => {
                let mut seen = false;
                for (j, cell) in next.iter_mut().enumerate() {
                    seen = seen || dp[j];
                    *cell = seen;
                }
            }
            '?' => {
                next[1..].copy_from_slice(&dp[..t.len()]);
            }
            c => {
                for j in 1..=t.len() {
                    next[j] = dp[j - 1] && t[j - 1] == *c;
                }
            }
        }
        dp = next;
    }
    dp[t.len()]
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
    /// The target was a directory (delete_file of an empty dir):
    /// restore recreates it, there is no .bin snapshot.
    #[serde(default)]
    is_dir: bool,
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
/// so secret paths are never copied here. The return value is
/// the verdict: callers refuse the mutation when it is false,
/// so a mutation never runs without its undo snapshot.
/// Rotation keeps the newest 50 and 64 MB total.
/// Whether a checkpoint snapshot can be taken at all: a file
/// over the checkpoint cap has no snapshot by design, which is
/// not a checkpoint failure. Callers refuse the mutation on a
/// failed checkpoint, but a large append or delete still runs
/// and reports checkpointed=false honestly.
pub fn checkpoint_possible(target: &Path) -> bool {
    match std::fs::metadata(target) {
        Ok(meta) => !meta.is_file() || meta.len() <= CHECKPOINT_FILE_CAP,
        Err(_) => true,
    }
}

pub fn checkpoint_before(agent_dir: &Path, target: &Path, tool: &str) -> bool {
    let dir = checkpoints_dir(agent_dir);
    if std::fs::create_dir_all(&dir).is_err() {
        return false;
    }
    let meta_fs = std::fs::metadata(target).ok();
    let is_dir = meta_fs.as_ref().map(|m| m.is_dir()).unwrap_or(false);
    let existed = meta_fs.is_some();
    let size = if existed && !is_dir {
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
    // create_new for both snapshot files: a pre-planted symlink
    // at the predicted stem is never written through.
    if existed && !is_dir {
        let snapshot = std::fs::File::open(target).and_then(|mut source| {
            let mut dest = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(dir.join(format!("{stem}.bin")))?;
            std::io::copy(&mut source, &mut dest)?;
            dest.sync_all()
        });
        if snapshot.is_err() {
            let _ = std::fs::remove_file(dir.join(format!("{stem}.bin")));
            return false;
        }
    }
    let meta = CheckpointMeta {
        path: target.to_string_lossy().to_string(),
        tool: tool.to_string(),
        time_unix: now / 1000,
        existed,
        size,
        is_dir,
    };
    let Ok(text) = serde_json::to_string(&meta) else {
        let _ = std::fs::remove_file(dir.join(format!("{stem}.bin")));
        return false;
    };
    let meta_write = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(dir.join(format!("{stem}.json")))
        .and_then(|mut file| {
            use std::io::Write;
            file.write_all(text.as_bytes())
        });
    if meta_write.is_err() {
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

/// All checkpoints, newest first, with the id undo_to takes. The
/// id is the checkpoint file stem: sortable, opaque to callers.
pub fn checkpoint_list(agent_dir: &Path) -> serde_json::Value {
    let entries = checkpoint_entries(agent_dir);
    let total_bytes: u64 = entries.iter().map(|(_, m)| m.size).sum();
    let checkpoints: Vec<serde_json::Value> = entries
        .iter()
        .rev()
        .map(|(stem, meta)| {
            serde_json::json!({
                "id": stem,
                "path": meta.path,
                "tool": meta.tool,
                "time_unix": meta.time_unix,
                "existed_before": meta.existed,
                "is_dir": meta.is_dir,
                "size": meta.size,
            })
        })
        .collect();
    serde_json::json!({
        "checkpoints": checkpoints,
        "count": entries.len(),
        "total_bytes": total_bytes,
    })
}

/// Restore targets undo_to(id) would touch, newest first: the
/// named checkpoint plus every newer one, since undoing to a point
/// walks back through all later mutations. The caller runs each
/// through check_path before undo_to touches anything, so a
/// tampered checkpoint cannot point into a denied path.
pub fn checkpoint_peek_paths_to(agent_dir: &Path, id: &str) -> Result<Vec<String>, String> {
    let entries = checkpoint_entries(agent_dir);
    let Some(pos) = entries.iter().position(|(stem, _)| stem == id) else {
        return Err(format!("bad_request: no checkpoint {id}"));
    };
    Ok(entries[pos..]
        .iter()
        .rev()
        .map(|(_, meta)| meta.path.clone())
        .collect())
}

/// Restore one checkpoint and consume it. Caller checked the path.
fn restore_checkpoint(agent_dir: &Path, stem: &str, meta: &CheckpointMeta) -> Result<(), String> {
    let dir = checkpoints_dir(agent_dir);
    let target = PathBuf::from(&meta.path);
    if meta.is_dir {
        std::fs::create_dir_all(&target).map_err(|e| e.to_string())?;
    } else if meta.existed {
        let bytes = std::fs::read(dir.join(format!("{stem}.bin")))
            .map_err(|e| format!("checkpoint data missing: {e}"))?;
        // Bypass the write cap: restoring a checkpoint is not a
        // fresh write, the cap already applied at snapshot time.
        // Same unique create_new temp as write_file, so a planted
        // symlink at a guessed temp name is never followed.
        atomic_write_bytes(&target, &bytes)?;
    } else if target.is_dir() {
        // The checkpoint recorded a creation and a directory now
        // sits there: only an empty one is removed, matching
        // delete_file.
        std::fs::remove_dir(&target).map_err(|e| e.to_string())?;
    } else if target.exists() {
        std::fs::remove_file(&target).map_err(|e| e.to_string())?;
    }
    let _ = std::fs::remove_file(dir.join(format!("{stem}.json")));
    let _ = std::fs::remove_file(dir.join(format!("{stem}.bin")));
    Ok(())
}

/// Restore the newest checkpoint and consume it. The caller must
/// have checked the peeked path against allowlist and hard deny.
pub fn undo_last(agent_dir: &Path) -> Result<serde_json::Value, String> {
    let entries = checkpoint_entries(agent_dir);
    let Some((stem, meta)) = entries.last() else {
        return Err("bad_request: no checkpoint to undo".to_string());
    };
    restore_checkpoint(agent_dir, stem, meta)?;
    Ok(serde_json::json!({
        "ok": true,
        "id": stem,
        "restored_path": meta.path,
        "tool": meta.tool,
        "existed_before": meta.existed,
        "size": meta.size,
        "checkpoints_left": entries.len() - 1,
    }))
}

/// Undo back to a checkpoint from checkpoint_list: restores the
/// named checkpoint and every newer one, newest first, consuming
/// them all, so the tree returns to the state before that
/// checkpoint was taken. Older checkpoints stay. The caller must
/// have checked every path from checkpoint_peek_paths_to against
/// allowlist and hard deny first. Snapshot data is verified before
/// the first restore, so a missing .bin fails before any mutation;
/// a failure mid-walk reports how many were already restored.
pub fn undo_to(agent_dir: &Path, id: &str) -> Result<serde_json::Value, String> {
    let entries = checkpoint_entries(agent_dir);
    let Some(pos) = entries.iter().position(|(stem, _)| stem == id) else {
        return Err(format!("bad_request: no checkpoint {id}"));
    };
    let dir = checkpoints_dir(agent_dir);
    for (stem, meta) in &entries[pos..] {
        if meta.existed && !meta.is_dir && !dir.join(format!("{stem}.bin")).is_file() {
            return Err(format!(
                "checkpoint data missing for {stem}, nothing restored"
            ));
        }
    }
    let mut restored = Vec::new();
    for (stem, meta) in entries[pos..].iter().rev() {
        if let Err(e) = restore_checkpoint(agent_dir, stem, meta) {
            return Err(format!(
                "undo_to failed at checkpoint {stem} after restoring {}: {e}",
                restored.len()
            ));
        }
        restored.push(serde_json::json!({
            "id": stem,
            "restored_path": meta.path,
            "tool": meta.tool,
            "existed_before": meta.existed,
            "size": meta.size,
        }));
    }
    Ok(serde_json::json!({
        "ok": true,
        "undone_to": id,
        "restored": restored,
        "checkpoints_left": pos,
    }))
}

/// Repo map: deterministic tree plus heuristic symbols per file,
/// one call instead of list_dir + grep rounds. Hard deny per
/// entry exactly like grep: denied names are omitted entirely,
/// only the skipped counter moves. Symlinks not followed, build
/// and VCS directories skipped by name (mapping one directly as
/// root still works).
pub fn repo_map(
    root: &Path,
    max_depth: usize,
    max_entries: usize,
    symbols: bool,
    exclude: &[String],
    allowlist: &[String],
    agent_dir: &Path,
    bypass: bool,
) -> Result<serde_json::Value, String> {
    if !root.is_dir() {
        return Err("bad_request: repo_map path must be a directory".into());
    }
    let max_depth = max_depth.clamp(1, 12);
    let max_entries = max_entries.clamp(1, 2000);
    const SKIP_DIRS: &[&str] = &[
        ".git",
        ".hg",
        ".svn",
        "node_modules",
        "target",
        "__pycache__",
        ".venv",
        "venv",
        ".next",
        ".cache",
    ];
    let mut entries: Vec<serde_json::Value> = Vec::new();
    let mut scanned = 0usize;
    let mut skipped = 0usize;
    let mut truncated = false;
    let mut depth_limited = 0usize;
    let mut files = 0usize;
    let mut dirs = 0usize;
    let mut symbols_total = 0usize;
    // Pre-order DFS with an explicit stack of iterators simulated
    // by (dir, rel, depth) pushed in reverse sorted order.
    let mut stack: Vec<(PathBuf, String, usize)> = vec![(root.to_path_buf(), String::new(), 0)];
    'walk: while let Some((dir, rel, depth)) = stack.pop() {
        let Some((mut children, overflow)) =
            bounded_children(&dir, 20_000usize.saturating_sub(scanned).max(1))
        else {
            continue;
        };
        if overflow {
            truncated = true;
        }
        children.sort_by(|a, b| {
            let ad = a.file_type().map(|t| t.is_dir()).unwrap_or(false);
            let bd = b.file_type().map(|t| t.is_dir()).unwrap_or(false);
            bd.cmp(&ad).then(a.file_name().cmp(&b.file_name()))
        });
        let mut subdirs: Vec<(PathBuf, String, usize)> = Vec::new();
        for entry in children {
            if scanned >= 20_000 || entries.len() >= max_entries {
                truncated = true;
                break 'walk;
            }
            scanned += 1;
            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            if is_link_like(&entry) {
                skipped += 1;
                continue;
            }
            let name = entry.file_name().to_string_lossy().to_string();
            let lower = name.to_lowercase();
            let child_rel = if rel.is_empty() {
                name.clone()
            } else {
                format!("{rel}/{name}")
            };
            if file_type.is_dir() {
                if DENY_DIRS.contains(&lower.as_str())
                    || SKIP_DIRS.contains(&lower.as_str())
                    || exclude.iter().any(|e| e.eq_ignore_ascii_case(&name))
                    || is_under(&entry.path(), agent_dir)
                    || check_path(
                        allowlist,
                        agent_dir,
                        &entry.path().to_string_lossy(),
                        false,
                        bypass,
                    )
                    .is_err()
                {
                    skipped += 1;
                    continue;
                }
                dirs += 1;
                entries.push(serde_json::json!({
                    "path": child_rel, "type": "dir", "depth": depth + 1,
                }));
                if depth + 1 >= max_depth {
                    depth_limited += 1;
                } else {
                    subdirs.push((entry.path(), child_rel, depth + 1));
                }
            } else if file_type.is_file() {
                let path_text = entry.path().to_string_lossy().to_string();
                let Ok(path) = check_path(allowlist, agent_dir, &path_text, false, bypass) else {
                    skipped += 1;
                    continue;
                };
                files += 1;
                let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
                let mut item = serde_json::json!({
                    "path": child_rel, "type": "file", "depth": depth + 1, "size": size,
                });
                if symbols {
                    if let Some((language, lines, syms, sym_trunc)) = extract_symbols(&path, size) {
                        symbols_total += syms.len();
                        item["language"] = serde_json::json!(language);
                        item["lines"] = serde_json::json!(lines);
                        item["symbols"] = serde_json::json!(syms);
                        item["symbols_truncated"] = serde_json::json!(sym_trunc);
                    }
                }
                entries.push(item);
            }
        }
        for sub in subdirs.into_iter().rev() {
            stack.push(sub);
        }
    }
    Ok(serde_json::json!({
        "root": root.to_string_lossy(),
        "entries": entries,
        "truncated": truncated,
        "scanned": scanned,
        "skipped": skipped,
        "depth_limited_dirs": depth_limited,
        "files": files,
        "dirs": dirs,
        "symbols_total": symbols_total,
    }))
}

fn language_of(path: &Path) -> Option<&'static str> {
    Some(
        match path.extension()?.to_string_lossy().to_lowercase().as_str() {
            "rs" => "rust",
            "py" => "python",
            "js" | "jsx" | "mjs" | "cjs" => "javascript",
            "ts" | "tsx" => "typescript",
            "go" => "go",
            "c" | "h" => "c",
            "cpp" | "hpp" | "cc" | "cxx" => "cpp",
            "cs" => "csharp",
            "java" => "java",
            "ps1" | "psm1" => "powershell",
            _ => return None,
        },
    )
}

/// Heuristic symbol extraction, documented as such: regex per
/// language over lines, comment lines skipped, strings and block
/// comments can false-positive.
fn extract_symbols(
    path: &Path,
    size: u64,
) -> Option<(&'static str, usize, Vec<serde_json::Value>, bool)> {
    let language = language_of(path)?;
    if size > 256 * 1024 {
        return Some((language, 0, Vec::new(), true));
    }
    let bytes = std::fs::read(path).ok()?;
    if bytes.contains(&0) {
        return None;
    }
    let text = String::from_utf8_lossy(&bytes);
    let patterns: &[(&str, &str)] = match language {
        "rust" => &[
            (
                r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:unsafe\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)",
                "function",
            ),
            (
                r"^\s*(?:pub(?:\([^)]*\))?\s+)?struct\s+([A-Za-z_][A-Za-z0-9_]*)",
                "struct",
            ),
            (
                r"^\s*(?:pub(?:\([^)]*\))?\s+)?enum\s+([A-Za-z_][A-Za-z0-9_]*)",
                "enum",
            ),
            (
                r"^\s*(?:pub(?:\([^)]*\))?\s+)?trait\s+([A-Za-z_][A-Za-z0-9_]*)",
                "trait",
            ),
            (
                r"^\s*impl(?:<[^>]*>)?\s+(?:[A-Za-z_][A-Za-z0-9_:]*\s+for\s+)?([A-Za-z_][A-Za-z0-9_]*)",
                "impl",
            ),
            (
                r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:const|static)\s+([A-Za-z_][A-Za-z0-9_]*)",
                "const",
            ),
            (
                r"^\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+([A-Za-z_][A-Za-z0-9_]*)",
                "mod",
            ),
        ],
        "python" => &[
            (
                r"^(\s*)(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)",
                "function",
            ),
            (r"^\s*class\s+([A-Za-z_][A-Za-z0-9_]*)", "class"),
        ],
        "javascript" | "typescript" => &[
            (
                r"^\s*(?:export\s+)?(?:async\s+)?function\s+([A-Za-z_$][A-Za-z0-9_$]*)",
                "function",
            ),
            (
                r"^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:async\s*)?(?:\([^)]*\)|[A-Za-z_$][A-Za-z0-9_$]*)\s*=>",
                "function",
            ),
            (
                r"^\s*(?:export\s+)?class\s+([A-Za-z_$][A-Za-z0-9_$]*)",
                "class",
            ),
            (
                r"^\s*(?:export\s+)?interface\s+([A-Za-z_$][A-Za-z0-9_$]*)",
                "interface",
            ),
            (
                r"^\s*(?:export\s+)?enum\s+([A-Za-z_$][A-Za-z0-9_$]*)",
                "enum",
            ),
        ],
        "go" => &[
            (
                r"^func\s+(?:\([^)]*\)\s*)?([A-Za-z_][A-Za-z0-9_]*)",
                "function",
            ),
            (
                r"^type\s+([A-Za-z_][A-Za-z0-9_]*)\s+(struct|interface)",
                "type",
            ),
        ],
        "powershell" => &[(r"^\s*function\s+([A-Za-z_][A-Za-z0-9_-]*)", "function")],
        _ => &[(
            r"^\s*(?:public\s+|private\s+|protected\s+|internal\s+|static\s+|final\s+|abstract\s+|sealed\s+)*(?:class|interface|enum|record|struct|namespace)\s+([A-Za-z_][A-Za-z0-9_]*)",
            "class",
        )],
    };
    let compiled: Vec<(regex::Regex, &str)> = patterns
        .iter()
        .filter_map(|(pat, kind)| regex::Regex::new(pat).ok().map(|re| (re, *kind)))
        .collect();
    let mut symbols = Vec::new();
    let mut truncated = false;
    let lines: Vec<&str> = text.lines().collect();
    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("//")
            || trimmed.starts_with('#')
            || trimmed.starts_with('*')
            || trimmed.starts_with("/*")
        {
            continue;
        }
        for (re, kind) in &compiled {
            if let Some(caps) = re.captures(line) {
                let name = caps
                    .get(caps.len() - 1)
                    .map(|m| m.as_str().to_string())
                    .unwrap_or_default();
                if name.is_empty() {
                    continue;
                }
                if symbols.len() >= 50 {
                    truncated = true;
                    break;
                }
                symbols.push(serde_json::json!({
                    "name": name,
                    "kind": kind,
                    "line": idx + 1,
                    "signature": trimmed.chars().take(120).collect::<String>(),
                }));
                break;
            }
        }
        if truncated {
            break;
        }
    }
    Some((language, lines.len(), symbols, truncated))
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
    #[test]
    fn edit_replace_all_counts_and_still_needs_a_hit() {
        let root = temp_root("replace-all");
        let file = root.join("code.txt");
        std::fs::write(&file, "alpha beta alpha alpha\n").unwrap();
        let preview = edit_preview_opts(&file, "alpha", "x", true).unwrap();
        assert!(preview.contains("3 occurrences"), "got: {preview}");
        let result = edit_file_opts(&file, "alpha", "x", true).unwrap();
        assert_eq!(result["replaced"], 3);
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "x beta x x\n");
        let err = edit_file_opts(&file, "alpha", "y", true).unwrap_err();
        assert!(err.contains("occurs 0 times"), "got: {err}");
        // Default path still refuses ambiguity.
        std::fs::write(&file, "a a\n").unwrap();
        assert!(edit_file(&file, "a", "b").is_err());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn batch_edit_chains_one_file_and_rolls_back_on_bad_edit() {
        let root = temp_root("batch-edit");
        let a = root.join("a.txt");
        let b = root.join("b.txt");
        std::fs::write(&a, "one two\n").unwrap();
        std::fs::write(&b, "red red\n").unwrap();
        let edits = vec![
            BatchEdit {
                path: a.clone(),
                old: "one".into(),
                new: "1".into(),
                replace_all: false,
            },
            // Chained: sees the simulated result of the first edit.
            BatchEdit {
                path: a.clone(),
                old: "1 two".into(),
                new: "1 2".into(),
                replace_all: false,
            },
            BatchEdit {
                path: b.clone(),
                old: "red".into(),
                new: "blue".into(),
                replace_all: true,
            },
        ];
        let preview = batch_edit_preview(&edits).unwrap();
        assert!(
            preview.contains("a.txt") && preview.contains("b.txt"),
            "{preview}"
        );
        assert_eq!(batch_edit_paths(&edits), vec![a.clone(), b.clone()]);
        let result = batch_edit(&edits).unwrap();
        assert_eq!(result["replaced"], 4);
        assert_eq!(std::fs::read_to_string(&a).unwrap(), "1 2\n");
        assert_eq!(std::fs::read_to_string(&b).unwrap(), "blue blue\n");
        // A bad edit anywhere fails the batch before any write.
        let bad = vec![
            BatchEdit {
                path: a.clone(),
                old: "1".into(),
                new: "x".into(),
                replace_all: false,
            },
            BatchEdit {
                path: b.clone(),
                old: "missing".into(),
                new: "y".into(),
                replace_all: false,
            },
        ];
        assert!(batch_edit(&bad).is_err());
        assert_eq!(std::fs::read_to_string(&a).unwrap(), "1 2\n");
        assert!(batch_edit(&[]).is_err());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn batch_edit_checkpointed_undoes_via_checkpoints() {
        let root = temp_root("batch-ckpt");
        let agent_dir = root.join("agent-config");
        let a = root.join("a.txt");
        std::fs::write(&a, "before\n").unwrap();
        let edits = vec![BatchEdit {
            path: a.clone(),
            old: "before".into(),
            new: "after".into(),
            replace_all: false,
        }];
        let result = batch_edit_checkpointed(&agent_dir, &edits).unwrap();
        assert_eq!(result["checkpointed"], true);
        assert_eq!(std::fs::read_to_string(&a).unwrap(), "after\n");
        undo_last(&agent_dir).unwrap();
        assert_eq!(std::fs::read_to_string(&a).unwrap(), "before\n");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn checkpoint_list_and_undo_to_walks_back() {
        let root = temp_root("undo-to");
        let agent_dir = root.join("agent-config");
        let a = root.join("a.txt");
        let b = root.join("b.txt");
        std::fs::write(&a, "a1").unwrap();
        std::fs::write(&b, "b1").unwrap();
        assert!(checkpoint_before(&agent_dir, &a, "write_file"));
        std::fs::write(&a, "a2").unwrap();
        assert!(checkpoint_before(&agent_dir, &b, "write_file"));
        std::fs::write(&b, "b2").unwrap();
        assert!(checkpoint_before(&agent_dir, &a, "edit_file"));
        std::fs::write(&a, "a3").unwrap();

        let list = checkpoint_list(&agent_dir);
        assert_eq!(list["count"], 3);
        let items = list["checkpoints"].as_array().unwrap();
        // Newest first; undo to the oldest restores everything.
        let oldest = items[2]["id"].as_str().unwrap().to_string();
        let targets = checkpoint_peek_paths_to(&agent_dir, &oldest).unwrap();
        assert_eq!(targets.len(), 3);
        let result = undo_to(&agent_dir, &oldest).unwrap();
        assert_eq!(result["restored"].as_array().unwrap().len(), 3);
        assert_eq!(result["checkpoints_left"], 0);
        assert_eq!(std::fs::read_to_string(&a).unwrap(), "a1");
        assert_eq!(std::fs::read_to_string(&b).unwrap(), "b1");
        assert!(undo_to(&agent_dir, &oldest).is_err());
        assert!(undo_to(&agent_dir, "../escape").is_err());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn glob_files_patterns_and_deny() {
        let root = temp_root("glob");
        std::fs::create_dir_all(root.join("src").join("deep")).unwrap();
        std::fs::write(root.join("src").join("main.rs"), "fn main() {}").unwrap();
        std::fs::write(root.join("src").join("deep").join("lib.rs"), "").unwrap();
        std::fs::write(root.join("src").join("notes.md"), "").unwrap();
        std::fs::write(root.join("top.rs"), "").unwrap();
        std::fs::write(root.join("server.pem"), "key").unwrap();
        std::fs::write(root.join(".ssh").join("hidden.rs"), "").unwrap();
        let allowlist = vec![root.to_string_lossy().to_string()];
        let agent_dir = root.join("agent-config");
        let names = |v: &serde_json::Value| -> Vec<String> {
            v["entries"]
                .as_array()
                .unwrap()
                .iter()
                .map(|e| e["name"].as_str().unwrap().to_string())
                .collect()
        };
        // Bare pattern matches the name at any depth, deny dir skipped.
        let all_rs = glob_files(&root, "*.rs", 100, &allowlist, &agent_dir, false).unwrap();
        assert_eq!(
            names(&all_rs),
            vec!["lib.rs", "main.rs", "top.rs"],
            "{all_rs}"
        );
        // Anchored segment does not descend.
        let anchored = glob_files(&root, "src/*.rs", 100, &allowlist, &agent_dir, false).unwrap();
        assert_eq!(names(&anchored), vec!["main.rs"]);
        // ** spans segments, classes and ? work.
        let deep = glob_files(&root, "src/**/*.rs", 100, &allowlist, &agent_dir, false).unwrap();
        assert_eq!(names(&deep), vec!["lib.rs", "main.rs"]);
        let class =
            glob_files(&root, "src/*.[rm][sd]", 100, &allowlist, &agent_dir, false).unwrap();
        assert_eq!(names(&class), vec!["main.rs", "notes.md"]);
        // Denied file matched by pattern is skipped, never returned.
        let pem = glob_files(&root, "*.pem", 100, &allowlist, &agent_dir, true).unwrap();
        assert_eq!(names(&pem).len(), 0);
        assert_eq!(pem["skipped"], 1);
        // Escapes and malformed patterns are caller errors.
        for bad in ["../*.rs", "/etc/*", "C:\\Windows\\*", "*.rs[", ""] {
            let err = glob_files(&root, bad, 10, &allowlist, &agent_dir, false).unwrap_err();
            assert!(err.starts_with("bad_request: "), "{bad} got: {err}");
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn history_parses_filters_and_bounds() {
        let root = temp_root("history");
        let agent_dir = root.join("agent-config");
        std::fs::create_dir_all(&agent_dir).unwrap();
        // Missing log is empty history.
        assert_eq!(history(&agent_dir, 10, None).unwrap()["count"], 0);
        std::fs::write(
            agent_dir.join("actions.log"),
            "100 screenshot format=png scale=1 ok\n\
             101 type_text chars=6 ok\n\
             garbage line here\n\
             102 screenshot format=jpeg scale=0.5 ok\n\
             103 run_command cwd=C:\\proj cmd=git push https://user:secret-token@host/r.git ok\n",
        )
        .unwrap();
        let all = history(&agent_dir, 10, None).unwrap();
        assert_eq!(all["count"], 4);
        assert_eq!(all["entries"][0]["time_unix"], 103);
        let detail = all["entries"][0]["detail"].as_str().unwrap();
        assert!(!detail.contains("secret-token"), "{detail}");
        assert!(detail.contains("cmd=git chars="), "{detail}");
        assert_eq!(all["entries"][0]["tool"], "run_command");
        assert_eq!(all["entries"][1]["tool"], "screenshot");
        let shots = history(&agent_dir, 10, Some("screenshot")).unwrap();
        assert_eq!(shots["count"], 2);
        let one = history(&agent_dir, 1, None).unwrap();
        assert_eq!(one["count"], 1);
        assert_eq!(one["entries"][0]["time_unix"], 103);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn hard_deny_expansion_every_component() {
        let root = temp_root("deny-expand");
        let allowlist = vec![root.to_string_lossy().to_string()];
        let agent_dir = root.join("agent-config");
        for rel in [
            ".env",
            ".env.local",
            "sub/.npmrc",
            ".aws/credentials",
            ".kube/config",
            ".docker/config.json",
            "certs/server.key",
            "certs/client.pfx",
            "certs/client.p12",
            "vault.kdbx",
            "putty.ppk",
            "id_ecdsa",
            "id_ecdsa.pub",
            "Chrome/Local State",
            "profile/cert9.db",
            // A denied name as a middle component denies the path,
            // even when the final name is innocent.
            "id_rsa/notes.txt",
            "server.pem/notes.txt",
            ".env/notes.txt",
            "cookies/notes.txt",
        ] {
            let raw = root.join(rel).to_string_lossy().to_string();
            for bypass in [false, true] {
                let err = check_path(&allowlist, &agent_dir, &raw, true, bypass).unwrap_err();
                assert!(
                    err.starts_with("forbidden: "),
                    "{rel} bypass={bypass} got: {err}"
                );
            }
        }
        // Shareable templates and ordinary names stay allowed.
        for rel in [".env.example", "notes.txt", "monkey.txt", "keyboard.txt"] {
            let raw = root.join(rel).to_string_lossy().to_string();
            assert!(
                check_path(&allowlist, &agent_dir, &raw, true, false).is_ok(),
                "{rel}"
            );
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn dangling_symlink_into_denied_area_is_refused() {
        let root = temp_root("dangling-deny");
        let allowlist = vec![root.to_string_lossy().to_string()];
        let agent_dir = root.join("agent-config");
        // Dangling final link: the target does not exist yet, so
        // canonicalize alone would never see the denied name.
        let link = root.join("innocent.txt");
        std::os::unix::fs::symlink(root.join(".ssh").join("planted"), &link).unwrap();
        assert!(!link.exists());
        for bypass in [false, true] {
            let err = check_path(
                &allowlist,
                &agent_dir,
                &link.to_string_lossy(),
                true,
                bypass,
            )
            .unwrap_err();
            assert!(err.starts_with("forbidden: "), "bypass={bypass} got: {err}");
        }
        // Dangling link as an intermediate component, and a chain.
        let dir_link = root.join("innocent-dir");
        std::os::unix::fs::symlink(root.join(".aws").join("missing"), &dir_link).unwrap();
        let through = dir_link.join("credentials");
        let err = check_path(
            &allowlist,
            &agent_dir,
            &through.to_string_lossy(),
            true,
            true,
        )
        .unwrap_err();
        assert!(err.starts_with("forbidden: "), "got: {err}");
        let chain = root.join("chain.txt");
        std::os::unix::fs::symlink(&link, &chain).unwrap();
        let err =
            check_path(&allowlist, &agent_dir, &chain.to_string_lossy(), true, true).unwrap_err();
        assert!(err.starts_with("forbidden: "), "got: {err}");
        // A dangling link to an allowed missing file resolves to
        // its target, so append and write create the target.
        let ok_link = root.join("ok-link.txt");
        let ok_target = root.join("sub").join("made.txt");
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::os::unix::fs::symlink(&ok_target, &ok_link).unwrap();
        let resolved = check_path(
            &allowlist,
            &agent_dir,
            &ok_link.to_string_lossy(),
            true,
            false,
        )
        .unwrap();
        assert_eq!(resolved.file_name().unwrap(), "made.txt");
        append_file(&resolved, "hi").unwrap();
        assert_eq!(std::fs::read_to_string(&ok_target).unwrap(), "hi");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn atomic_write_uses_unique_temp_and_cleans_up() {
        let root = temp_root("unique-temp");
        let file = root.join("doc.txt");
        // A planted file at the old predictable temp name is
        // never touched, and no temp remains after the write.
        let planted = root.join(format!(".muse-pc-use-tmp-{}", std::process::id()));
        std::fs::write(&planted, "planted").unwrap();
        write_file(&file, "real").unwrap();
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "real");
        assert_eq!(std::fs::read_to_string(&planted).unwrap(), "planted");
        let leftovers: Vec<String> = std::fs::read_dir(&root)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().to_string())
            .filter(|n| {
                n.starts_with(".muse-pc-use-tmp-") && !n.ends_with(&std::process::id().to_string())
            })
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
        // Checkpoint restore goes through the same temp path.
        let agent_dir = root.join("agent-config");
        assert!(checkpoint_before(&agent_dir, &file, "write_file"));
        std::fs::write(&file, "broken").unwrap();
        undo_last(&agent_dir).unwrap();
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "real");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn edit_result_over_cap_refused_before_allocation() {
        let root = temp_root("edit-cap");
        let file = root.join("code.txt");
        std::fs::write(&file, "a".repeat(100_000)).unwrap();
        let big_new = "b".repeat(1_000);
        // 100_000 occurrences times 1_000 bytes is far over the
        // cap; preview and edit both refuse, file untouched.
        let err = edit_preview_opts(&file, "a", &big_new, true).unwrap_err();
        assert!(err.contains("byte cap"), "got: {err}");
        let err = edit_file_opts(&file, "a", &big_new, true).unwrap_err();
        assert!(err.contains("byte cap"), "got: {err}");
        assert_eq!(std::fs::metadata(&file).unwrap().len(), 100_000);
        // Checked arithmetic: the product itself would overflow.
        assert!(checked_edit_result_len(10, usize::MAX / 2, 1, 4).is_err());
        assert_eq!(checked_edit_result_len(10, 2, 1, 3).unwrap(), 14);
        // Batch planning refuses the same growth.
        let edits = vec![BatchEdit {
            path: file.clone(),
            old: "a".into(),
            new: big_new,
            replace_all: true,
        }];
        assert!(batch_edit(&edits).is_err());
        assert_eq!(std::fs::metadata(&file).unwrap().len(), 100_000);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn glob_matchers_many_stars_stay_polynomial() {
        // Regression: recursive matching re-tried every split
        // for every star and hung on patterns like these.
        let pattern = "*a".repeat(60) + "*b";
        assert!(!glob_match(&pattern, &"a".repeat(300)));
        assert!(glob_match(&pattern, &("a".repeat(300) + "b")));
        assert!(glob_match(&"*".repeat(200), "anything"));
        assert!(!glob_match(&("*?".repeat(60) + "z"), &"a".repeat(300)));
        let mut segments: Vec<String> = vec!["**".to_string(); 60];
        segments.push("*.rs".to_string());
        let deep: Vec<String> = (0..80).map(|i| format!("dir{i}")).collect();
        let mut hit = deep.clone();
        hit.push("main.rs".to_string());
        assert!(glob_path_match(&segments, &hit));
        let mut miss = deep;
        miss.push("main.txt".to_string());
        assert!(!glob_path_match(&segments, &miss));
        // Semantics kept: ** spans zero segments, anchored
        // patterns do not float to the file name.
        let anchored: Vec<String> = vec!["src".into(), "**".into(), "*.rs".into()];
        assert!(glob_path_match(
            &anchored,
            &["src".into(), "main.rs".into()]
        ));
        assert!(!glob_path_match(
            &anchored,
            &["other".into(), "src".into(), "main.rs".into()]
        ));
    }

    #[test]
    fn scan_caps_bound_work_and_report_truncation() {
        let root = temp_root("scan-caps");
        for i in 0..30 {
            std::fs::write(root.join(format!("file{i:02}.txt")), "x").unwrap();
        }
        std::fs::write(root.join(".env"), "secret").unwrap();
        // Filter matches nothing: the scan cap still stops the
        // walk and truncation is reported, not silent.
        let (entries, truncated, scanned) =
            list_dir_capped(&root, 1, Some("no-such-name"), 10, 500).unwrap();
        assert!(entries.is_empty());
        assert!(truncated);
        assert_eq!(scanned, 10);
        // Result cap with entries remaining is truncated too.
        let (entries, truncated, _) = list_dir_capped(&root, 1, None, 20_000, 5).unwrap();
        assert_eq!(entries.len(), 5);
        assert!(truncated);
        // Denied names are omitted from a full listing.
        let (entries, truncated, _) = list_dir_capped(&root, 1, None, 20_000, 500).unwrap();
        assert!(!truncated);
        assert!(entries.iter().all(|e| e.name != ".env" && e.name != ".ssh"));
        // search_files: same caps, denied names never returned.
        let (found, truncated, scanned) = search_files_capped(&root, "file", 10, 500);
        assert!(truncated);
        assert_eq!(scanned, 10);
        assert!(found.len() <= 10);
        let (found, truncated, _) = search_files_capped(&root, "env", 20_000, 500);
        assert!(!truncated);
        assert!(found.iter().all(|e| e.name != ".env"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn batch_checkpoint_failure_refuses_mutation() {
        let root = temp_root("batch-ckpt-fail");
        // agent_dir is a file, so the checkpoints directory
        // cannot be created and every checkpoint fails.
        let agent_dir = root.join("agent-config-file");
        std::fs::write(&agent_dir, "not a dir").unwrap();
        let file = root.join("a.txt");
        std::fs::write(
            &file, "before
",
        )
        .unwrap();
        let edits = vec![BatchEdit {
            path: file.clone(),
            old: "before".into(),
            new: "after".into(),
            replace_all: false,
        }];
        let err = batch_edit_checkpointed(&agent_dir, &edits).unwrap_err();
        assert!(err.contains("checkpoint failed"), "got: {err}");
        assert_eq!(
            std::fs::read_to_string(&file).unwrap(),
            "before
"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn relative_paths_resolve_from_home() {
        let home = Some("/home/example");
        assert_eq!(
            absolutize_raw("proj/a.txt", home),
            PathBuf::from("/home/example/proj/a.txt")
        );
        assert_eq!(
            absolutize_raw("~/proj/a.txt", home),
            PathBuf::from("/home/example/proj/a.txt")
        );
        assert_eq!(
            absolutize_raw("/etc/hosts", home),
            PathBuf::from("/etc/hosts")
        );
        assert_eq!(
            absolutize_raw("proj/a.txt", None),
            PathBuf::from("proj/a.txt")
        );
    }
}

/// Prefer PowerShell 7 (pwsh) when installed: its JSON and error
/// shapes are saner than Windows PowerShell 5.1. Fallback stays
/// powershell.exe, which always exists on Windows.
pub fn shell_program() -> &'static str {
    pick_shell(pwsh_on_path())
}

pub fn pick_shell(pwsh_available: bool) -> &'static str {
    if pwsh_available {
        "pwsh.exe"
    } else {
        "powershell.exe"
    }
}

fn pwsh_on_path() -> bool {
    std::env::var_os("PATH")
        .map(|paths| std::env::split_paths(&paths).any(|dir| dir.join("pwsh.exe").is_file()))
        .unwrap_or(false)
}
