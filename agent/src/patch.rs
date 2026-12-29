//! apply_patch DSL, Codex style: one text block describes file
//! creations, updates and deletions, and this module parses it and
//! plans it against an in-memory view of the current files.
//!
//! ```text
//! *** Begin Patch
//! *** Add File: src/new.rs
//! +fn main() {}
//! *** Update File: src/lib.rs
//! @@ fn main
//!  fn main() {
//! -    old();
//! +    new();
//!  }
//! *** Delete File: src/old.rs
//! *** End Patch
//! ```
//!
//! The module never touches the filesystem. `plan_patch` reads
//! current contents through a `FileSource` (a closure or a map) and
//! returns a `PatchPlan`: the full new content of every written
//! file, every deletion, and a unified-diff preview for the
//! Approve card. Validation is all-or-nothing: any bad operation
//! fails the whole patch and no plan is produced, so the caller
//! writes nothing. The caller must still run every planned path
//! through the usual check_path gate (allowlist and hard deny)
//! before writing, and write only after the whole plan validates;
//! `PlannedWrite::original` and `PlannedDelete::original` carry the
//! previous bytes for checkpointing and rollback.
//!
//! Paths may be relative or absolute; the only path rule here is
//! that no component may be `..`, so a patch can never climb out of
//! wherever the caller resolves it. Confinement is check_path's
//! job, not this module's.
//!
//! Update hunks match by context: an exact match anywhere in the
//! file wins first, then a match that ignores trailing whitespace
//! on context and removed lines. Within one pass the search starts
//! after the previous hunk and wraps to the top, so repeated
//! context blocks are edited in order. A hunk with only `+` lines
//! appends at the end of the file. The file's line ending (LF or
//! CRLF) and trailing-newline presence are preserved on update;
//! added files use LF and end with a newline unless empty.

use std::collections::HashSet;

/// Most files one patch may touch.
pub const MAX_PATCH_FILES: usize = 100;
/// Most lines one patch text (or built patch) may carry.
pub const MAX_PATCH_LINES: usize = 200_000;
/// Largest planned file content, mirroring the write_file cap.
pub const MAX_PLANNED_BYTES: usize = 8 * 1024 * 1024;
/// Preview cap for the Approve card, same as batch_edit_preview.
const PREVIEW_CAP_CHARS: usize = 16_000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Patch {
    pub ops: Vec<FileOp>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileOp {
    /// Path exactly as written in the patch, trimmed.
    pub path: String,
    /// 1-based line of the directive in the patch text, 0 when the
    /// patch was built by hand.
    pub line: usize,
    pub kind: FileOpKind,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FileOpKind {
    /// Create a new file; `lines` are content lines without the
    /// leading `+`. Empty means an empty file.
    Add { lines: Vec<String> },
    /// Edit an existing file hunk by hunk, in order.
    Update { hunks: Vec<Hunk> },
    /// Delete an existing file.
    Delete,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hunk {
    /// Text after `@@`, a context hint such as a function name.
    /// Unified-diff counts (`@@ -1,3 +1,3 @@`) are dropped: hunks
    /// are located by context, not by line number.
    pub header: String,
    /// 1-based line of the `@@` in the patch text.
    pub line: usize,
    pub lines: Vec<HunkLine>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HunkLine {
    Context(String),
    Remove(String),
    Add(String),
}

/// Read side of planning: current content by patch path.
/// `Ok(None)` means the file does not exist; `Err` aborts planning
/// and is propagated with the path as context.
pub trait FileSource {
    fn read(&self, path: &str) -> Result<Option<String>, String>;
}

impl<F> FileSource for F
where
    F: Fn(&str) -> Result<Option<String>, String>,
{
    fn read(&self, path: &str) -> Result<Option<String>, String> {
        self(path)
    }
}

/// A plain map works as a source; keys must match patch paths
/// exactly, separators included.
impl FileSource for std::collections::HashMap<String, String> {
    fn read(&self, path: &str) -> Result<Option<String>, String> {
        Ok(self.get(path).cloned())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlannedWrite {
    pub path: String,
    /// Full new content, ready for an atomic write.
    pub content: String,
    /// Previous content, `None` when the file is being created.
    pub original: Option<String>,
    pub added_lines: usize,
    pub removed_lines: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlannedDelete {
    pub path: String,
    /// Content being deleted, for checkpointing and rollback.
    pub original: String,
    pub removed_lines: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PatchPlan {
    pub writes: Vec<PlannedWrite>,
    pub deletes: Vec<PlannedDelete>,
    /// Unified diff of the whole patch, capped for display.
    /// Dashboard only, never persisted to the log: it carries file
    /// contents, same rule as edit_preview.
    pub preview: String,
}

impl PatchPlan {
    /// Every path the plan touches, writes first then deletes, so
    /// the caller can gate and checkpoint them all before writing.
    #[cfg(test)]
    pub fn paths(&self) -> Vec<&str> {
        self.writes
            .iter()
            .map(|w| w.path.as_str())
            .chain(self.deletes.iter().map(|d| d.path.as_str()))
            .collect()
    }
}

fn bad(message: String) -> String {
    format!("bad_request: {message}")
}

fn truncate(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        text.to_string()
    } else {
        text.chars().take(max_chars).collect::<String>() + "..."
    }
}

/// A bare `*** ...` line is always a directive; content lines carry
/// a `+`, `-` or space prefix, so they never collide.
fn is_directive(line: &str) -> bool {
    line.trim_end().starts_with("***")
}

fn next_non_empty(lines: &[&str], from: usize) -> Option<usize> {
    (from..lines.len()).find(|&i| !lines[i].is_empty())
}

/// Parse patch text into a `Patch`. Structural errors and shared
/// validation (duplicate files, `..` paths, empty hunks) fail here
/// with the patch line number; existence and context checks need
/// file contents and happen in `plan_patch`.
pub fn parse_patch(text: &str) -> Result<Patch, String> {
    let lines: Vec<&str> = text.lines().collect();
    if lines.len() > MAX_PATCH_LINES {
        return Err(bad(format!("patch is over the {MAX_PATCH_LINES} line cap")));
    }
    let mut i = 0;
    while i < lines.len() && lines[i].trim().is_empty() {
        i += 1;
    }
    if i >= lines.len() || lines[i].trim_end() != "*** Begin Patch" {
        let at = if i < lines.len() { i + 1 } else { 1 };
        return Err(bad(format!(
            "patch line {at}: expected '*** Begin Patch' as the first line"
        )));
    }
    i += 1;

    let mut ops: Vec<FileOp> = Vec::new();
    loop {
        while i < lines.len() && lines[i].trim().is_empty() {
            i += 1;
        }
        if i >= lines.len() {
            return Err(bad("patch ends without '*** End Patch'".to_string()));
        }
        let directive = lines[i].trim_end();
        if directive == "*** End Patch" {
            i += 1;
            break;
        }
        let (kind_name, path) = if let Some(rest) = directive.strip_prefix("*** Add File:") {
            ("add", rest.trim())
        } else if let Some(rest) = directive.strip_prefix("*** Update File:") {
            ("update", rest.trim())
        } else if let Some(rest) = directive.strip_prefix("*** Delete File:") {
            ("delete", rest.trim())
        } else if directive.starts_with("*** Move") {
            return Err(bad(format!(
                "patch line {}: '*** Move to:' is not supported; use Delete File plus Add File",
                i + 1
            )));
        } else if directive.starts_with("***") {
            return Err(bad(format!(
                "patch line {}: unknown directive '{}'; supported: *** Add File:, *** Update File:, *** Delete File:, *** End Patch",
                i + 1,
                truncate(directive, 60)
            )));
        } else {
            return Err(bad(format!(
                "patch line {}: expected a file directive or '*** End Patch', found '{}'",
                i + 1,
                truncate(directive, 60)
            )));
        };
        let op_line = i + 1;
        let path = path.to_string();
        i += 1;
        let kind = match kind_name {
            "add" => {
                let mut content: Vec<String> = Vec::new();
                while i < lines.len() {
                    let raw = lines[i];
                    if let Some(rest) = raw.strip_prefix('+') {
                        content.push(rest.to_string());
                        i += 1;
                    } else if raw.trim().is_empty() {
                        // Blank lines separate operations, but a
                        // blank line followed by more '+' content
                        // is an empty content line missing its '+'.
                        match next_non_empty(&lines, i) {
                            Some(j) if lines[j].starts_with('+') => {
                                return Err(bad(format!(
                                    "patch line {}: empty line inside Add File '{path}'; use a bare '+' for an empty content line",
                                    i + 1
                                )));
                            }
                            Some(j) => {
                                i = j;
                                break;
                            }
                            None => {
                                i = lines.len();
                                break;
                            }
                        }
                    } else {
                        break;
                    }
                }
                FileOpKind::Add { lines: content }
            }
            "update" => {
                let mut hunks: Vec<Hunk> = Vec::new();
                while i < lines.len() {
                    let raw = lines[i];
                    if raw.starts_with("@@") {
                        let hunk_line = i + 1;
                        let header = parse_hunk_header(raw);
                        i += 1;
                        let mut hunk_lines: Vec<HunkLine> = Vec::new();
                        while i < lines.len() {
                            let line = lines[i];
                            if line.starts_with("@@") || is_directive(line) {
                                break;
                            }
                            if line == "\\ No newline at end of file" {
                                // Tolerated and ignored: trailing
                                // newline presence follows the file.
                                i += 1;
                                continue;
                            }
                            if line.is_empty() {
                                // An empty line is empty context
                                // when more hunk content follows,
                                // and a separator before the next
                                // directive or hunk otherwise.
                                match next_non_empty(&lines, i) {
                                    Some(j)
                                        if !lines[j].starts_with("@@")
                                            && !is_directive(lines[j]) =>
                                    {
                                        hunk_lines.push(HunkLine::Context(String::new()));
                                        i += 1;
                                        continue;
                                    }
                                    Some(j) => {
                                        i = j;
                                        break;
                                    }
                                    None => {
                                        i = lines.len();
                                        break;
                                    }
                                }
                            }
                            match line.as_bytes()[0] {
                                b' ' => hunk_lines.push(HunkLine::Context(line[1..].to_string())),
                                b'-' => hunk_lines.push(HunkLine::Remove(line[1..].to_string())),
                                b'+' => hunk_lines.push(HunkLine::Add(line[1..].to_string())),
                                _ => {
                                    return Err(bad(format!(
                                        "patch line {}: hunk lines must start with ' ', '-' or '+', found '{}'",
                                        i + 1,
                                        truncate(line, 60)
                                    )));
                                }
                            }
                            i += 1;
                        }
                        hunks.push(Hunk {
                            header,
                            line: hunk_line,
                            lines: hunk_lines,
                        });
                    } else if raw.trim().is_empty() {
                        i += 1;
                    } else {
                        break;
                    }
                }
                FileOpKind::Update { hunks }
            }
            _ => FileOpKind::Delete,
        };
        ops.push(FileOp {
            path,
            line: op_line,
            kind,
        });
        if ops.len() > MAX_PATCH_FILES {
            return Err(bad(format!("patch touches over {MAX_PATCH_FILES} files")));
        }
    }
    while i < lines.len() && lines[i].trim().is_empty() {
        i += 1;
    }
    if i < lines.len() {
        return Err(bad(format!(
            "patch line {}: content after '*** End Patch'",
            i + 1
        )));
    }
    let patch = Patch { ops };
    validate_patch(&patch)?;
    Ok(patch)
}

fn parse_hunk_header(line: &str) -> String {
    let rest = line[2..].trim();
    // Unified counts carry no information here; context locates
    // the hunk. A named header keeps its text for the preview.
    if rest.starts_with('-') && rest.ends_with("@@") {
        return String::new();
    }
    rest.strip_suffix("@@").unwrap_or(rest).trim().to_string()
}

/// Reject `..` components and other unusable paths. Absolute paths
/// are allowed; confinement belongs to the caller's check_path.
fn validate_path(path: &str, line: usize) -> Result<(), String> {
    let shown = truncate(path, 120);
    if path.is_empty() {
        return Err(bad(format!("patch line {line}: empty file path")));
    }
    if path.chars().any(|c| c.is_control()) {
        return Err(bad(format!(
            "patch line {line}: path '{shown}' contains control characters"
        )));
    }
    if path.ends_with('/') || path.ends_with('\\') {
        return Err(bad(format!(
            "patch line {line}: path '{shown}' is a directory, not a file"
        )));
    }
    let mut last = "";
    for component in path.split(['/', '\\']) {
        if component == ".." {
            return Err(bad(format!(
                "patch line {line}: path '{shown}' must not contain '..' components"
            )));
        }
        if !component.is_empty() {
            last = component;
        }
    }
    if last.is_empty() || last == "." {
        return Err(bad(format!(
            "patch line {line}: path '{shown}' does not name a file"
        )));
    }
    Ok(())
}

/// Duplicate detection key: separators unified, `.` and empty
/// components dropped, case folded (Windows paths), leading slash
/// kept so `/a.txt` and `a.txt` stay distinct.
fn normalized_key(path: &str) -> String {
    let unified = path.replace('\\', "/");
    let leading = if unified.starts_with('/') { "/" } else { "" };
    let parts: Vec<&str> = unified
        .split('/')
        .filter(|c| !c.is_empty() && *c != ".")
        .collect();
    format!("{leading}{}", parts.join("/")).to_lowercase()
}

/// Shared validation for parsed and hand-built patches: path
/// rules, one operation per file, hunk shape, size caps.
fn validate_patch(patch: &Patch) -> Result<(), String> {
    if patch.ops.is_empty() {
        return Err(bad("patch contains no file operations".to_string()));
    }
    if patch.ops.len() > MAX_PATCH_FILES {
        return Err(bad(format!("patch touches over {MAX_PATCH_FILES} files")));
    }
    let mut seen: HashSet<String> = HashSet::new();
    let mut first_line: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    let mut total_lines = 0usize;
    for op in &patch.ops {
        validate_path(&op.path, op.line)?;
        let key = normalized_key(&op.path);
        if !seen.insert(key.clone()) {
            return Err(bad(format!(
                "patch line {}: duplicate operation for '{}' (first at line {}); combine hunks into one Update File or split the patch",
                op.line,
                truncate(&op.path, 120),
                first_line.get(&key).copied().unwrap_or(0)
            )));
        }
        first_line.insert(key, op.line);
        match &op.kind {
            FileOpKind::Add { lines } => total_lines += lines.len(),
            FileOpKind::Update { hunks } => {
                if hunks.is_empty() {
                    return Err(bad(format!(
                        "patch line {}: Update File '{}' needs at least one '@@' hunk",
                        op.line,
                        truncate(&op.path, 120)
                    )));
                }
                for hunk in hunks {
                    total_lines += hunk.lines.len();
                    if hunk.lines.is_empty() {
                        return Err(bad(format!(
                            "patch line {}: empty hunk in Update File '{}'",
                            hunk.line,
                            truncate(&op.path, 120)
                        )));
                    }
                    if !hunk
                        .lines
                        .iter()
                        .any(|l| matches!(l, HunkLine::Add(_) | HunkLine::Remove(_)))
                    {
                        return Err(bad(format!(
                            "patch line {}: hunk in Update File '{}' has only context lines, nothing to change",
                            hunk.line,
                            truncate(&op.path, 120)
                        )));
                    }
                }
            }
            FileOpKind::Delete => {}
        }
    }
    if total_lines > MAX_PATCH_LINES {
        return Err(bad(format!("patch is over the {MAX_PATCH_LINES} line cap")));
    }
    Ok(())
}

/// Parse and plan in one call. Writes nothing; see module docs.
#[cfg(test)]
pub fn plan_patch_text<S: FileSource + ?Sized>(
    text: &str,
    source: &S,
) -> Result<PatchPlan, String> {
    plan_patch(&parse_patch(text)?, source)
}

/// Validate a patch against current contents and produce the plan.
/// All-or-nothing: the first invalid operation fails the whole
/// patch, and since nothing is written here, the caller simply
/// discards the error and no file changes.
pub fn plan_patch<S: FileSource + ?Sized>(patch: &Patch, source: &S) -> Result<PatchPlan, String> {
    validate_patch(patch)?;
    let mut writes: Vec<PlannedWrite> = Vec::new();
    let mut deletes: Vec<PlannedDelete> = Vec::new();
    let mut preview = String::new();
    for op in &patch.ops {
        let current = source
            .read(&op.path)
            .map_err(|e| format!("patch '{}': {e}", truncate(&op.path, 120)))?;
        match &op.kind {
            FileOpKind::Add { lines } => {
                if current.is_some() {
                    return Err(bad(format!(
                        "patch line {}: Add File '{}' already exists; use Update File",
                        op.line,
                        truncate(&op.path, 120)
                    )));
                }
                let content = if lines.is_empty() {
                    String::new()
                } else {
                    lines.join("\n") + "\n"
                };
                check_planned_size(op, &content)?;
                preview.push_str(&preview_add(&op.path, lines));
                writes.push(PlannedWrite {
                    path: op.path.clone(),
                    content,
                    original: None,
                    added_lines: lines.len(),
                    removed_lines: 0,
                });
            }
            FileOpKind::Delete => {
                let Some(original) = current else {
                    return Err(bad(format!(
                        "patch line {}: Delete File '{}' does not exist",
                        op.line,
                        truncate(&op.path, 120)
                    )));
                };
                let (original_lines, _, _) = split_lines(&original);
                preview.push_str(&preview_delete(&op.path, &original_lines));
                deletes.push(PlannedDelete {
                    path: op.path.clone(),
                    removed_lines: original_lines.len(),
                    original,
                });
            }
            FileOpKind::Update { hunks } => {
                let Some(original) = current else {
                    return Err(bad(format!(
                        "patch line {}: Update File '{}' does not exist; use Add File",
                        op.line,
                        truncate(&op.path, 120)
                    )));
                };
                let applied = apply_update(op, &original, hunks)?;
                if applied.content == original {
                    return Err(bad(format!(
                        "patch line {}: Update File '{}' produces no change",
                        op.line,
                        truncate(&op.path, 120)
                    )));
                }
                check_planned_size(op, &applied.content)?;
                preview.push_str(&preview_update(&op.path, &applied.hunks));
                writes.push(PlannedWrite {
                    path: op.path.clone(),
                    content: applied.content,
                    original: Some(original),
                    added_lines: applied.added_lines,
                    removed_lines: applied.removed_lines,
                });
            }
        }
    }
    Ok(PatchPlan {
        writes,
        deletes,
        preview: cap_preview(preview),
    })
}

fn check_planned_size(op: &FileOp, content: &str) -> Result<(), String> {
    if content.len() > MAX_PLANNED_BYTES {
        return Err(bad(format!(
            "patch line {}: planned content for '{}' is over the {MAX_PLANNED_BYTES} byte cap",
            op.line,
            truncate(&op.path, 120)
        )));
    }
    Ok(())
}

/// Split content into lines without endings. Returns the lines,
/// the line ending to write back (CRLF when the file uses it), and
/// whether the file ends with a newline. An empty file reports a
/// trailing newline, so appending to it ends the result cleanly.
fn split_lines(content: &str) -> (Vec<String>, &'static str, bool) {
    if content.is_empty() {
        return (Vec::new(), "\n", true);
    }
    let ending = if content.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    let trailing = content.ends_with('\n');
    let mut lines: Vec<String> = content
        .split('\n')
        .map(|line| line.strip_suffix('\r').unwrap_or(line).to_string())
        .collect();
    if trailing {
        lines.pop();
    }
    (lines, ending, trailing)
}

fn join_lines(lines: &[String], ending: &str, trailing: bool) -> String {
    if lines.is_empty() {
        return String::new();
    }
    let mut out = lines.join(ending);
    if trailing {
        out.push_str(ending);
    }
    out
}

/// One applied hunk, positioned for the unified-diff preview.
/// `old_start` is in original-file coordinates (the running delta
/// of earlier hunks is removed), `new_start` in updated-file
/// coordinates; both follow unified-diff rules for zero counts.
struct AppliedHunk {
    header: String,
    old_start: usize,
    old_count: usize,
    new_start: usize,
    new_count: usize,
    body: Vec<String>,
}

struct AppliedUpdate {
    content: String,
    hunks: Vec<AppliedHunk>,
    added_lines: usize,
    removed_lines: usize,
}

fn apply_update(op: &FileOp, original: &str, hunks: &[Hunk]) -> Result<AppliedUpdate, String> {
    let (mut lines, ending, trailing) = split_lines(original);
    let mut applied: Vec<AppliedHunk> = Vec::new();
    let mut added_lines = 0usize;
    let mut removed_lines = 0usize;
    // Search for each hunk starts after the previous hunk's
    // replacement, so identical context blocks edit in order.
    let mut cursor = 0usize;
    // Net line shift from earlier hunks, for preview coordinates.
    let mut delta: i64 = 0;
    for (index, hunk) in hunks.iter().enumerate() {
        let old: Vec<&str> = hunk
            .lines
            .iter()
            .filter_map(|line| match line {
                HunkLine::Context(text) | HunkLine::Remove(text) => Some(text.as_str()),
                HunkLine::Add(_) => None,
            })
            .collect();
        let hunk_added = hunk
            .lines
            .iter()
            .filter(|line| matches!(line, HunkLine::Add(_)))
            .count();
        let hunk_removed = hunk
            .lines
            .iter()
            .filter(|line| matches!(line, HunkLine::Remove(_)))
            .count();
        added_lines += hunk_added;
        removed_lines += hunk_removed;

        // A hunk with no context or removals appends at the end.
        let pos = if old.is_empty() {
            lines.len()
        } else {
            match find_match(&lines, &old, cursor, false)
                .or_else(|| find_match(&lines, &old, cursor, true))
            {
                Some(pos) => pos,
                None => return Err(context_mismatch(op, hunk, index)),
            }
        };

        // Context lines keep the file's own text, so a fuzzy match
        // does not rewrite trailing whitespace it merely tolerated.
        let mut replacement: Vec<String> = Vec::new();
        let mut body: Vec<String> = Vec::new();
        let mut old_index = 0usize;
        for line in &hunk.lines {
            match line {
                HunkLine::Context(_) => {
                    let file_line = &lines[pos + old_index];
                    body.push(format!(" {file_line}"));
                    replacement.push(file_line.clone());
                    old_index += 1;
                }
                HunkLine::Remove(_) => {
                    body.push(format!("-{}", lines[pos + old_index]));
                    old_index += 1;
                }
                HunkLine::Add(text) => {
                    body.push(format!("+{text}"));
                    replacement.push(text.clone());
                }
            }
        }
        let new_count = replacement.len();
        let old_start = if old.is_empty() {
            (pos as i64 - delta).max(0) as usize
        } else {
            (pos as i64 - delta + 1).max(1) as usize
        };
        let new_start = if new_count == 0 { pos } else { pos + 1 };
        applied.push(AppliedHunk {
            header: hunk.header.clone(),
            old_start,
            old_count: old.len(),
            new_start,
            new_count,
            body,
        });
        lines.splice(pos..pos + old.len(), replacement);
        cursor = pos + new_count;
        delta += new_count as i64 - old.len() as i64;
    }
    Ok(AppliedUpdate {
        content: join_lines(&lines, ending, trailing),
        hunks: applied,
        added_lines,
        removed_lines,
    })
}

/// Find where the hunk's old lines (context plus removals) occur.
/// Positions are tried from `cursor` to the end first, then from
/// the top, so hunks apply in order but an out-of-order hunk still
/// finds its place. `fuzzy` ignores trailing whitespace on both
/// sides; callers try exact first, so a fuzzy hit never shadows an
/// exact one elsewhere in the file.
fn find_match(lines: &[String], old: &[&str], cursor: usize, fuzzy: bool) -> Option<usize> {
    if old.len() > lines.len() {
        return None;
    }
    let max = lines.len() - old.len();
    let first = cursor.min(max + 1);
    for pos in (first..=max).chain(0..first) {
        let hit = old.iter().enumerate().all(|(offset, expected)| {
            let actual = &lines[pos + offset];
            if fuzzy {
                actual.trim_end() == expected.trim_end()
            } else {
                actual == expected
            }
        });
        if hit {
            return Some(pos);
        }
    }
    None
}

fn context_mismatch(op: &FileOp, hunk: &Hunk, index: usize) -> String {
    let mut expected = String::new();
    let mut shown = 0usize;
    for line in &hunk.lines {
        let (prefix, text) = match line {
            HunkLine::Context(text) => (' ', text),
            HunkLine::Remove(text) => ('-', text),
            HunkLine::Add(_) => continue,
        };
        if shown == 6 {
            expected.push_str("\n  ...");
            break;
        }
        expected.push_str(&format!("\n  {prefix}{}", truncate(text, 120)));
        shown += 1;
    }
    bad(format!(
        "patch '{}' hunk {} (patch line {}): context not found, searched exact then ignoring trailing whitespace; the file may have changed since the patch was written; expected:{expected}",
        truncate(&op.path, 120),
        index + 1,
        hunk.line
    ))
}

fn preview_add(path: &str, lines: &[String]) -> String {
    let mut out = format!("--- /dev/null\n+++ b/{path}\n");
    if !lines.is_empty() {
        out.push_str(&format!("@@ -0,0 +1,{} @@\n", lines.len()));
        for line in lines {
            out.push_str(&format!("+{line}\n"));
        }
    }
    out
}

fn preview_delete(path: &str, lines: &[String]) -> String {
    let mut out = format!("--- a/{path}\n+++ /dev/null\n");
    if !lines.is_empty() {
        out.push_str(&format!("@@ -1,{} +0,0 @@\n", lines.len()));
        for line in lines {
            out.push_str(&format!("-{line}\n"));
        }
    }
    out
}

fn preview_update(path: &str, hunks: &[AppliedHunk]) -> String {
    let mut out = format!("--- a/{path}\n+++ b/{path}\n");
    for hunk in hunks {
        out.push_str(&format!(
            "@@ -{},{} +{},{} @@",
            hunk.old_start, hunk.old_count, hunk.new_start, hunk.new_count
        ));
        if !hunk.header.is_empty() {
            out.push_str(&format!(" {}", hunk.header));
        }
        out.push('\n');
        for line in &hunk.body {
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

fn cap_preview(preview: String) -> String {
    if preview.chars().count() <= PREVIEW_CAP_CHARS {
        preview
    } else {
        let mut capped: String = preview.chars().take(PREVIEW_CAP_CHARS).collect();
        capped.push_str("\n... preview truncated\n");
        capped
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn source(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(path, content)| (path.to_string(), content.to_string()))
            .collect()
    }

    #[test]
    fn add_file() {
        let files = source(&[]);
        let plan = plan_patch_text(
            "*** Begin Patch\n*** Add File: src/new.rs\n+fn main() {}\n+\n+// done\n*** End Patch\n",
            &files,
        )
        .unwrap();
        assert_eq!(plan.writes.len(), 1);
        assert!(plan.deletes.is_empty());
        let write = &plan.writes[0];
        assert_eq!(write.path, "src/new.rs");
        assert_eq!(write.content, "fn main() {}\n\n// done\n");
        assert_eq!(write.original, None);
        assert_eq!(write.added_lines, 3);
        assert!(plan.preview.contains("--- /dev/null\n+++ b/src/new.rs\n"));
        assert!(plan.preview.contains("@@ -0,0 +1,3 @@"));
        assert_eq!(plan.paths(), vec!["src/new.rs"]);
    }

    #[test]
    fn add_empty_file() {
        let files = source(&[]);
        let plan = plan_patch_text(
            "*** Begin Patch\n*** Add File: empty.txt\n*** End Patch\n",
            &files,
        )
        .unwrap();
        assert_eq!(plan.writes[0].content, "");
        assert_eq!(plan.writes[0].added_lines, 0);
    }

    #[test]
    fn update_file_exact_context() {
        let files = source(&[("src/lib.rs", "fn main() {\n    old();\n}\n")]);
        let plan = plan_patch_text(
            "*** Begin Patch\n*** Update File: src/lib.rs\n@@ fn main\n fn main() {\n-    old();\n+    new();\n }\n*** End Patch\n",
            &files,
        )
        .unwrap();
        let write = &plan.writes[0];
        assert_eq!(write.content, "fn main() {\n    new();\n}\n");
        assert_eq!(
            write.original.as_deref(),
            Some("fn main() {\n    old();\n}\n")
        );
        assert_eq!((write.added_lines, write.removed_lines), (1, 1));
        assert!(plan
            .preview
            .contains("--- a/src/lib.rs\n+++ b/src/lib.rs\n"));
        assert!(plan.preview.contains("@@ -1,3 +1,3 @@ fn main\n"));
        assert!(plan.preview.contains("-    old();\n+    new();\n"));
    }

    #[test]
    fn update_multiple_hunks_in_order() {
        // Identical context blocks: the cursor makes each hunk
        // land on its own block instead of both on the first.
        let files = source(&[("a.txt", "x\n1\ny\nx\n2\ny\n")]);
        let plan = plan_patch_text(
            "*** Begin Patch\n*** Update File: a.txt\n@@\n x\n-1\n+one\n y\n@@\n x\n-2\n+two\n y\n*** End Patch\n",
            &files,
        )
        .unwrap();
        assert_eq!(plan.writes[0].content, "x\none\ny\nx\ntwo\ny\n");
        assert!(plan.preview.contains("@@ -1,3 +1,3 @@"));
        assert!(plan.preview.contains("@@ -4,3 +4,3 @@"));
    }

    #[test]
    fn delete_file() {
        let files = source(&[("old.txt", "gone\nsoon\n")]);
        let plan = plan_patch_text(
            "*** Begin Patch\n*** Delete File: old.txt\n*** End Patch\n",
            &files,
        )
        .unwrap();
        assert!(plan.writes.is_empty());
        assert_eq!(plan.deletes.len(), 1);
        assert_eq!(plan.deletes[0].original, "gone\nsoon\n");
        assert_eq!(plan.deletes[0].removed_lines, 2);
        assert!(plan.preview.contains("--- a/old.txt\n+++ /dev/null\n"));
        assert!(plan.preview.contains("@@ -1,2 +0,0 @@\n-gone\n-soon\n"));
    }

    #[test]
    fn context_mismatch_names_file_and_hunk() {
        let files = source(&[("a.txt", "alpha\nbeta\n")]);
        let err = plan_patch_text(
            "*** Begin Patch\n*** Update File: a.txt\n@@\n alpha\n-gamma\n+delta\n*** End Patch\n",
            &files,
        )
        .unwrap_err();
        assert!(err.starts_with("bad_request: "), "got: {err}");
        assert!(err.contains("'a.txt' hunk 1"), "got: {err}");
        assert!(err.contains("context not found"), "got: {err}");
        assert!(err.contains("-gamma"), "got: {err}");
    }

    #[test]
    fn multi_file_patch_is_all_or_nothing() {
        let files = source(&[("keep.txt", "one\n"), ("gone.txt", "bye\n")]);
        let plan = plan_patch_text(
            "*** Begin Patch\n*** Add File: new.txt\n+fresh\n*** Update File: keep.txt\n@@\n-one\n+two\n*** Delete File: gone.txt\n*** End Patch\n",
            &files,
        )
        .unwrap();
        assert_eq!(plan.writes.len(), 2);
        assert_eq!(plan.deletes.len(), 1);
        assert_eq!(plan.paths(), vec!["new.txt", "keep.txt", "gone.txt"]);
        assert!(plan.preview.contains("+++ b/new.txt"));
        assert!(plan.preview.contains("--- a/keep.txt"));
        assert!(plan.preview.contains("+++ /dev/null"));

        // The second operation is invalid, so no plan comes back
        // at all: the caller has nothing partial to write.
        let err = plan_patch_text(
            "*** Begin Patch\n*** Add File: new.txt\n+fresh\n*** Update File: keep.txt\n@@\n-missing\n+two\n*** End Patch\n",
            &files,
        )
        .unwrap_err();
        assert!(err.contains("context not found"), "got: {err}");
    }

    #[test]
    fn duplicate_file_ops_rejected() {
        let files = source(&[("a.txt", "one\n")]);
        let err = plan_patch_text(
            "*** Begin Patch\n*** Update File: a.txt\n@@\n-one\n+two\n*** Update File: a.txt\n@@\n-two\n+three\n*** End Patch\n",
            &files,
        )
        .unwrap_err();
        assert!(
            err.contains("duplicate operation for 'a.txt'"),
            "got: {err}"
        );
        // Separator and case variants are the same file on Windows.
        let err = parse_patch(
            "*** Begin Patch\n*** Add File: Src\\A.txt\n+x\n*** Delete File: src/a.txt\n*** End Patch\n",
        )
        .unwrap_err();
        assert!(err.contains("duplicate operation"), "got: {err}");
    }

    #[test]
    fn path_traversal_rejected_absolute_allowed() {
        for path in ["../evil.txt", "a/../../evil.txt", "a\\..\\evil.txt", ".."] {
            let text = format!("*** Begin Patch\n*** Add File: {path}\n+x\n*** End Patch\n");
            let err = parse_patch(&text).unwrap_err();
            assert!(err.contains("'..' components"), "{path}: {err}");
        }
        // Absolute paths are the caller's check_path concern.
        let files = source(&[]);
        let plan = plan_patch_text(
            "*** Begin Patch\n*** Add File: C:/proj/a.txt\n+x\n*** End Patch\n",
            &files,
        )
        .unwrap();
        assert_eq!(plan.writes[0].path, "C:/proj/a.txt");
        let err = parse_patch("*** Begin Patch\n*** Add File: \n+x\n*** End Patch\n").unwrap_err();
        assert!(err.contains("empty file path"), "got: {err}");
    }

    #[test]
    fn fuzzy_trailing_whitespace_match() {
        let files = source(&[("a.txt", "head   \nold\t\ntail\n")]);
        let plan = plan_patch_text(
            "*** Begin Patch\n*** Update File: a.txt\n@@\n head\n-old\n+new\n tail\n*** End Patch\n",
            &files,
        )
        .unwrap();
        // Context keeps the file's trailing whitespace; only the
        // changed line is rewritten.
        assert_eq!(plan.writes[0].content, "head   \nnew\ntail\n");
    }

    #[test]
    fn exact_match_preferred_over_fuzzy() {
        // The first block matches only fuzzily (trailing space),
        // the second exactly: the exact block is the one edited.
        let files = source(&[("a.txt", "a \nX\nb\na\nX\nb\n")]);
        let plan = plan_patch_text(
            "*** Begin Patch\n*** Update File: a.txt\n@@\n a\n-X\n+Y\n b\n*** End Patch\n",
            &files,
        )
        .unwrap();
        assert_eq!(plan.writes[0].content, "a \nX\nb\na\nY\nb\n");
    }

    #[test]
    fn existence_rules() {
        let files = source(&[("here.txt", "x\n")]);
        let err = plan_patch_text(
            "*** Begin Patch\n*** Add File: here.txt\n+y\n*** End Patch\n",
            &files,
        )
        .unwrap_err();
        assert!(err.contains("already exists"), "got: {err}");
        let err = plan_patch_text(
            "*** Begin Patch\n*** Update File: missing.txt\n@@\n-x\n+y\n*** End Patch\n",
            &files,
        )
        .unwrap_err();
        assert!(err.contains("does not exist; use Add File"), "got: {err}");
        let err = plan_patch_text(
            "*** Begin Patch\n*** Delete File: missing.txt\n*** End Patch\n",
            &files,
        )
        .unwrap_err();
        assert!(err.contains("does not exist"), "got: {err}");
    }

    #[test]
    fn append_hunk_and_empty_file_update() {
        let files = source(&[("a.txt", "one\n"), ("empty.txt", "")]);
        let plan = plan_patch_text(
            "*** Begin Patch\n*** Update File: a.txt\n@@\n+two\n*** Update File: empty.txt\n@@\n+first\n*** End Patch\n",
            &files,
        )
        .unwrap();
        assert_eq!(plan.writes[0].content, "one\ntwo\n");
        assert!(plan.preview.contains("@@ -1,0 +2,1 @@"), "{}", plan.preview);
        assert_eq!(plan.writes[1].content, "first\n");
    }

    #[test]
    fn crlf_and_trailing_newline_preserved() {
        let files = source(&[("win.txt", "one\r\ntwo\r\n"), ("bare.txt", "one\ntwo")]);
        let plan = plan_patch_text(
            "*** Begin Patch\n*** Update File: win.txt\n@@\n one\n-two\n+TWO\n*** Update File: bare.txt\n@@\n one\n-two\n+TWO\n*** End Patch\n",
            &files,
        )
        .unwrap();
        assert_eq!(plan.writes[0].content, "one\r\nTWO\r\n");
        assert_eq!(plan.writes[1].content, "one\nTWO");
    }

    #[test]
    fn blank_line_is_empty_context() {
        let files = source(&[("a.txt", "one\n\ntwo\n")]);
        let plan = plan_patch_text(
            "*** Begin Patch\n*** Update File: a.txt\n@@\n one\n\n-two\n+TWO\n*** End Patch\n",
            &files,
        )
        .unwrap();
        assert_eq!(plan.writes[0].content, "one\n\nTWO\n");
    }

    #[test]
    fn no_change_update_rejected() {
        let files = source(&[("a.txt", "same\n")]);
        let err = plan_patch_text(
            "*** Begin Patch\n*** Update File: a.txt\n@@\n-same\n+same\n*** End Patch\n",
            &files,
        )
        .unwrap_err();
        assert!(err.contains("produces no change"), "got: {err}");
    }

    #[test]
    fn parse_errors_carry_line_numbers() {
        let err = parse_patch("*** Add File: a.txt\n+x\n").unwrap_err();
        assert!(err.contains("patch line 1"), "got: {err}");
        assert!(err.contains("*** Begin Patch"), "got: {err}");

        let err = parse_patch("*** Begin Patch\n*** Add File: a.txt\n+x\n").unwrap_err();
        assert!(err.contains("without '*** End Patch'"), "got: {err}");

        let err = parse_patch("*** Begin Patch\n*** Move to: b.txt\n*** End Patch\n").unwrap_err();
        assert!(err.contains("patch line 2"), "got: {err}");
        assert!(err.contains("not supported"), "got: {err}");

        let err =
            parse_patch("*** Begin Patch\n*** Update File: a.txt\n@@\n?bogus\n*** End Patch\n")
                .unwrap_err();
        assert!(err.contains("patch line 4"), "got: {err}");
        assert!(err.contains("must start with"), "got: {err}");

        let err =
            parse_patch("*** Begin Patch\n*** Add File: a.txt\n+x\n*** End Patch\ntrailing\n")
                .unwrap_err();
        assert!(err.contains("content after '*** End Patch'"), "got: {err}");

        let err = parse_patch("*** Begin Patch\n*** End Patch\n").unwrap_err();
        assert!(err.contains("no file operations"), "got: {err}");

        let err =
            parse_patch("*** Begin Patch\n*** Update File: a.txt\n*** End Patch\n").unwrap_err();
        assert!(err.contains("at least one '@@' hunk"), "got: {err}");

        let err = parse_patch("*** Begin Patch\n*** Add File: a.txt\n+x\n\n+y\n*** End Patch\n")
            .unwrap_err();
        assert!(err.contains("bare '+'"), "got: {err}");
    }

    #[test]
    fn source_read_error_propagated_with_path() {
        let read = |path: &str| -> Result<Option<String>, String> {
            Err(format!("permission denied reading {path}"))
        };
        let err = plan_patch_text(
            "*** Begin Patch\n*** Delete File: a.txt\n*** End Patch\n",
            &read,
        )
        .unwrap_err();
        assert!(err.contains("patch 'a.txt'"), "got: {err}");
        assert!(err.contains("permission denied"), "got: {err}");
    }

    #[test]
    fn preview_is_capped() {
        let mut text = String::from("*** Begin Patch\n*** Add File: big.txt\n");
        for i in 0..3000 {
            text.push_str(&format!("+line {i} padding\n"));
        }
        text.push_str("*** End Patch\n");
        let files = source(&[]);
        let plan = plan_patch_text(&text, &files).unwrap();
        assert!(plan.preview.contains("preview truncated"));
        assert!(plan.preview.chars().count() <= PREVIEW_CAP_CHARS + 32);
        // The planned content itself is never truncated.
        assert_eq!(plan.writes[0].added_lines, 3000);
    }

    #[test]
    fn unified_count_header_accepted() {
        let files = source(&[("a.txt", "one\ntwo\n")]);
        let plan = plan_patch_text(
            "*** Begin Patch\n*** Update File: a.txt\n@@ -1,2 +1,2 @@\n one\n-two\n+TWO\n*** End Patch\n",
            &files,
        )
        .unwrap();
        assert_eq!(plan.writes[0].content, "one\nTWO\n");
        assert!(
            plan.preview.contains("@@ -1,2 +1,2 @@\n"),
            "{}",
            plan.preview
        );
    }
}
