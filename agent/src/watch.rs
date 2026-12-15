//! File change watching by snapshot polling: watch_start records
//! (size, mtime) for a file or folder tree, watch_poll rescans and
//! reports created, modified and deleted paths since the last poll.
//! Polling instead of ReadDirectoryChangesW keeps one code path for
//! Windows and the dev build, at a bounded rescan cost: at most
//! MAX_ENTRIES paths per watcher, at most MAX_WATCHERS watchers.
//! Every scanned path passes the same check_path hard-deny as the
//! file tools, symlinks are never followed, and watchers die with
//! the agent and on the kill switch.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant, UNIX_EPOCH};

pub const MAX_WATCHERS: usize = 8;
pub const MAX_ENTRIES: usize = 5000;
pub const MAX_EVENTS: usize = 500;

#[derive(Clone, PartialEq)]
struct Entry {
    size: u64,
    mtime_nanos: u128,
    is_dir: bool,
}

struct Watcher {
    root: PathBuf,
    recursive: bool,
    snapshot: HashMap<PathBuf, Entry>,
    truncated: bool,
}

pub struct WatchManager {
    watchers: Mutex<HashMap<u64, Watcher>>,
    next_id: Mutex<u64>,
}

fn entry_of(path: &Path) -> Option<Entry> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    let mtime_nanos = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    Some(Entry {
        size: meta.len(),
        mtime_nanos,
        is_dir: meta.is_dir(),
    })
}

/// Scan root into a snapshot. `allowed` is the hard-deny gate from
/// the caller (check_path with the current mode); denied paths are
/// skipped silently, exactly like grep_files skips deny folders.
fn scan(
    root: &Path,
    recursive: bool,
    allowed: &dyn Fn(&Path) -> bool,
) -> (HashMap<PathBuf, Entry>, bool) {
    let mut snapshot = HashMap::new();
    let mut truncated = false;
    let mut stack = vec![root.to_path_buf()];
    while let Some(path) = stack.pop() {
        if snapshot.len() >= MAX_ENTRIES {
            truncated = true;
            break;
        }
        if !allowed(&path) {
            continue;
        }
        let Some(entry) = entry_of(&path) else {
            continue;
        };
        let is_dir = entry.is_dir;
        snapshot.insert(path.clone(), entry);
        if is_dir && (recursive || path == root) {
            if let Ok(read) = std::fs::read_dir(&path) {
                for child in read.flatten() {
                    // Never follow symlinks out of the watched tree.
                    if child
                        .file_type()
                        .map(|t| t.is_symlink())
                        .unwrap_or(false)
                    {
                        continue;
                    }
                    stack.push(child.path());
                }
            }
        }
    }
    (snapshot, truncated)
}

fn diff(
    before: &HashMap<PathBuf, Entry>,
    after: &HashMap<PathBuf, Entry>,
) -> Vec<serde_json::Value> {
    let mut events = Vec::new();
    let mut paths: Vec<&PathBuf> = before.keys().chain(after.keys()).collect();
    paths.sort();
    paths.dedup();
    for path in paths {
        let kind = match (before.get(path), after.get(path)) {
            (None, Some(_)) => "created",
            (Some(_), None) => "deleted",
            (Some(old), Some(new)) if old != new => "modified",
            _ => continue,
        };
        events.push(serde_json::json!({
            "path": path.to_string_lossy(),
            "kind": kind,
            "size": after.get(path).map(|e| e.size),
            "is_dir": after.get(path).or_else(|| before.get(path)).map(|e| e.is_dir),
        }));
        if events.len() >= MAX_EVENTS {
            break;
        }
    }
    events
}

impl WatchManager {
    pub fn new() -> Self {
        WatchManager {
            watchers: Mutex::new(HashMap::new()),
            next_id: Mutex::new(1),
        }
    }

    pub fn start(
        &self,
        root: &Path,
        recursive: bool,
        allowed: &dyn Fn(&Path) -> bool,
    ) -> Result<serde_json::Value, String> {
        let (snapshot, truncated) = scan(root, recursive, allowed);
        if snapshot.is_empty() {
            return Err(
                "bad_request: nothing watchable at that path (missing or denied)".to_string(),
            );
        }
        let mut watchers = self.watchers.lock().unwrap();
        if watchers.len() >= MAX_WATCHERS {
            return Err(format!(
                "bad_request: at most {MAX_WATCHERS} watchers, stop one first"
            ));
        }
        let mut next = self.next_id.lock().unwrap();
        let id = *next;
        *next += 1;
        let entries = snapshot.len();
        watchers.insert(
            id,
            Watcher {
                root: root.to_path_buf(),
                recursive,
                snapshot,
                truncated,
            },
        );
        Ok(serde_json::json!({
            "watch_id": id,
            "path": root.to_string_lossy(),
            "recursive": recursive,
            "entries": entries,
            "truncated": truncated,
        }))
    }

    /// Rescan and report changes since the last poll. wait_ms waits
    /// for the first change instead of busy polling, like term_read.
    pub fn poll(
        &self,
        id: u64,
        wait_ms: u64,
        allowed: &dyn Fn(&Path) -> bool,
    ) -> Result<serde_json::Value, String> {
        let deadline = Instant::now() + Duration::from_millis(wait_ms.min(10_000));
        loop {
            let (root, recursive) = {
                let watchers = self.watchers.lock().unwrap();
                let watcher = watchers
                    .get(&id)
                    .ok_or_else(|| format!("bad_request: no watcher {id}"))?;
                (watcher.root.clone(), watcher.recursive)
            };
            let (after, truncated) = scan(&root, recursive, allowed);
            let (events, entries) = {
                let mut watchers = self.watchers.lock().unwrap();
                let watcher = watchers
                    .get_mut(&id)
                    .ok_or_else(|| format!("bad_request: no watcher {id}"))?;
                let events = diff(&watcher.snapshot, &after);
                if !events.is_empty() || Instant::now() >= deadline {
                    watcher.snapshot = after;
                    watcher.truncated = truncated;
                }
                (events, watcher.snapshot.len())
            };
            if !events.is_empty() || Instant::now() >= deadline {
                return Ok(serde_json::json!({
                    "watch_id": id,
                    "path": root.to_string_lossy(),
                    "events": events,
                    "entries": entries,
                    "truncated": truncated,
                }));
            }
            std::thread::sleep(Duration::from_millis(400));
        }
    }

    pub fn stop(&self, id: u64) -> serde_json::Value {
        let removed = self.watchers.lock().unwrap().remove(&id).is_some();
        serde_json::json!({"ok": true, "watch_id": id, "was_watching": removed})
    }

    /// Kill switch and Observe transition.
    pub fn stop_all(&self) {
        self.watchers.lock().unwrap().clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_root(name: &str) -> PathBuf {
        // Under target/, not the OS temp dir: on Windows temp is in
        // AppData and the hard deny would refuse the fixtures.
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join(format!("watch-test-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn watch_reports_create_modify_delete() {
        let root = temp_root("diff");
        std::fs::write(root.join("a.txt"), "one").unwrap();
        let manager = WatchManager::new();
        let allowed = |_: &Path| true;
        let started = manager.start(&root, true, &allowed).unwrap();
        let id = started["watch_id"].as_u64().unwrap();
        let quiet = manager.poll(id, 0, &allowed).unwrap();
        assert!(quiet["events"].as_array().unwrap().is_empty());

        std::fs::write(root.join("b.txt"), "new").unwrap();
        std::fs::write(root.join("a.txt"), "one, longer").unwrap();
        let changed = manager.poll(id, 0, &allowed).unwrap();
        let kinds: Vec<&str> = changed["events"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["kind"].as_str().unwrap())
            .collect();
        assert!(kinds.contains(&"created"), "events: {changed}");
        assert!(kinds.contains(&"modified"), "events: {changed}");

        std::fs::remove_file(root.join("b.txt")).unwrap();
        let deleted = manager.poll(id, 0, &allowed).unwrap();
        assert!(
            deleted["events"]
                .as_array()
                .unwrap()
                .iter()
                .any(|e| e["kind"] == "deleted"),
            "events: {deleted}"
        );
        manager.stop(id);
        assert!(manager.poll(id, 0, &allowed).is_err());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn watch_respects_allowed_gate() {
        let root = temp_root("gate");
        std::fs::create_dir_all(root.join(".ssh")).unwrap();
        std::fs::write(root.join(".ssh").join("id_rsa"), "secret").unwrap();
        std::fs::write(root.join("ok.txt"), "fine").unwrap();
        let manager = WatchManager::new();
        let allowed = |path: &Path| !path.to_string_lossy().contains(".ssh");
        let started = manager.start(&root, true, &allowed).unwrap();
        // root + ok.txt only, the denied folder never enters.
        assert_eq!(started["entries"].as_u64().unwrap(), 2);
        let _ = std::fs::remove_dir_all(&root);
    }
}
