//! Background jobs and the process list.
//!
//! A job is a PowerShell command (sh on dev builds) started detached
//! from the request: job_start returns at once, output is retained in
//! memory with the same paging as command_output, job_status and
//! job_output poll it, job_cancel kills the process tree. There is
//! no lifetime cap; cancel is the stop. Output is memory only,
//! never persisted. With a journal directory the job metadata
//! (id, pid, redacted command summary, cwd, state, exit code,
//! output totals, never output content and never the full
//! command, which can carry secrets) is persisted to jobs.json
//! in the agent dir, with the next id mirrored to jobs-meta.json
//! before every snapshot: ids stay monotonic across restarts,
//! and a job that was running when the agent died comes back
//! honestly marked interrupted, never as still running or
//! silently gone. A corrupt journal is quarantined aside, the
//! highest id in it is recovered by scanning the raw text, and
//! the manager reports degraded in health and the dashboard
//! instead of silently resetting ids. Without a journal
//! (JobManager::new, tests) jobs die with the agent as before.

use crate::files;
use std::collections::HashMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Running jobs at once. A build plus a test plus a server fits;
/// a runaway loop of job_start does not.
const MAX_RUNNING_JOBS: usize = 8;
/// Finished jobs kept for polling before the oldest is dropped.
const MAX_RETAINED_JOBS: usize = 20;

struct JobState {
    running: bool,
    exit_code: Option<i32>,
    cancelled: bool,
    /// Loaded from the journal as running when the agent died.
    interrupted: bool,
    duration: Option<Duration>,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    stdout_total: u64,
    stderr_total: u64,
}

struct Job {
    id: u64,
    pid: u32,
    command: String,
    cwd: String,
    started: Instant,
    started_unix: u64,
    state: Mutex<JobState>,
    /// Sandbox job guard: dropping or terminating it kills
    /// the whole tree. None for journal-restored jobs.
    guard: Option<crate::sandbox::JobGuard>,
}

/// One journaled job. Metadata only: output content is never
/// persisted, same rule as the action log.
#[derive(serde::Serialize, serde::Deserialize)]
struct JournalEntry {
    id: u64,
    pid: u32,
    command: String,
    cwd: String,
    started_unix: u64,
    state: String,
    exit_code: Option<i32>,
    cancelled: bool,
    duration_secs: Option<f64>,
    stdout_total_bytes: u64,
    stderr_total_bytes: u64,
}

/// Journal duration, validated: a corrupt or hostile journal
/// value (negative, NaN, infinite, absurd) must degrade the
/// entry, never panic startup in Duration::from_secs_f64.
/// Ten years is past any real job and far from overflow.
fn valid_duration(secs: Option<f64>) -> Option<Duration> {
    const MAX_DURATION_SECS: f64 = 10.0 * 365.25 * 24.0 * 60.0 * 60.0;
    match secs {
        Some(value) if value.is_finite() && (0.0..=MAX_DURATION_SECS).contains(&value) => {
            Some(Duration::from_secs_f64(value))
        }
        _ => None,
    }
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn job_state_name(state: &JobState) -> &'static str {
    if state.running {
        "running"
    } else if state.interrupted {
        "interrupted"
    } else if state.cancelled {
        "cancelled"
    } else {
        "finished"
    }
}

/// Shared journal handle: the manager writes full snapshots, a
/// job waiter thread updates only its own entry on finish. One
/// lock serializes both, and snapshots read live state, so the
/// last write on disk always carries the newest known states.
struct Journal {
    path: PathBuf,
    meta_path: PathBuf,
    lock: Mutex<()>,
}

/// Highest `"id": N` value in raw journal text, for recovering
/// next_id from a corrupt journal that no longer parses. Also
/// reads `"next_id": N` from a corrupt meta file.
fn scan_highest_id(text: &str, key: &str) -> Option<u64> {
    let needle = format!("\"{key}\"");
    let mut highest: Option<u64> = None;
    let mut rest = text;
    while let Some(pos) = rest.find(&needle) {
        rest = &rest[pos + needle.len()..];
        let rest_trimmed = rest.trim_start();
        let Some(after_colon) = rest_trimmed.strip_prefix(':') else {
            continue;
        };
        let digits: String = after_colon
            .trim_start()
            .chars()
            .take_while(|c| c.is_ascii_digit())
            .collect();
        if let Ok(value) = digits.parse::<u64>() {
            highest = Some(highest.map_or(value, |h: u64| h.max(value)));
        }
    }
    highest
}

impl Journal {
    fn write_entries(&self, entries: &[JournalEntry]) -> Result<(), String> {
        let text =
            serde_json::to_string(entries).map_err(|e| format!("job journal encode: {e}"))?;
        let parent = self.path.parent().ok_or("job journal path has no parent")?;
        let temp = parent.join(format!(".jobs-tmp-{}", std::process::id()));
        std::fs::write(&temp, text).map_err(|e| format!("job journal write: {e}"))?;
        std::fs::rename(&temp, &self.path).map_err(|e| {
            let _ = std::fs::remove_file(&temp);
            format!("job journal write: {e}")
        })
    }

    /// Mirror next_id to the meta file. Written before the
    /// journal snapshot in persist(), so a crash between the two
    /// still cannot reuse an id: the meta alone preserves it.
    fn write_meta(&self, next_id: u64) -> Result<(), String> {
        let parent = self
            .meta_path
            .parent()
            .ok_or("job journal meta path has no parent")?;
        let temp = parent.join(format!(".jobs-meta-tmp-{}", std::process::id()));
        let text = serde_json::json!({"next_id": next_id}).to_string();
        std::fs::write(&temp, text).map_err(|e| format!("job journal meta write: {e}"))?;
        std::fs::rename(&temp, &self.meta_path).map_err(|e| {
            let _ = std::fs::remove_file(&temp);
            format!("job journal meta write: {e}")
        })
    }

    /// Update one entry in place. An absent entry is left absent:
    /// either the start snapshot has not landed yet (it reads live
    /// state and will carry the finish) or the job was pruned.
    /// Best effort: a failed finish write leaves the entry running,
    /// which the next start honestly reports as interrupted.
    fn persist_job(&self, job: &Job) {
        let _guard = self.lock.lock().unwrap();
        let Ok(text) = std::fs::read_to_string(&self.path) else {
            return;
        };
        let Ok(mut entries) = serde_json::from_str::<Vec<JournalEntry>>(&text) else {
            return;
        };
        if let Some(slot) = entries.iter().position(|e| e.id == job.id) {
            entries[slot] = journal_entry(job);
            let _ = self.write_entries(&entries);
        }
    }
}

fn journal_entry(job: &Job) -> JournalEntry {
    let state = job.state.lock().unwrap();
    JournalEntry {
        id: job.id,
        pid: job.pid,
        command: job.command.clone(),
        cwd: job.cwd.clone(),
        started_unix: job.started_unix,
        state: job_state_name(&state).to_string(),
        exit_code: state.exit_code,
        cancelled: state.cancelled,
        duration_secs: state.duration.map(|d| d.as_secs_f64()),
        stdout_total_bytes: state.stdout_total,
        stderr_total_bytes: state.stderr_total,
    }
}

pub struct JobManager {
    jobs: Mutex<HashMap<u64, Arc<Job>>>,
    /// Slots reserved by starts that have not inserted their job
    /// yet, so parallel job_start calls cannot race past
    /// MAX_RUNNING_JOBS between the count check and the insert.
    starting: Mutex<usize>,
    next_id: Mutex<u64>,
    journal: Option<Arc<Journal>>,
    /// Visible degraded state: a corrupt journal was quarantined
    /// at startup, or the journal is unavailable entirely. Shown
    /// in health and the dashboard, never silent.
    degraded: Option<String>,
    /// True when jobs cannot be journaled at all: job_start is
    /// refused rather than running untracked with reused ids.
    journal_blocked: bool,
}

impl JobManager {
    #[cfg(test)]
    pub fn new() -> Self {
        JobManager {
            jobs: Mutex::new(HashMap::new()),
            starting: Mutex::new(0),
            next_id: Mutex::new(1),
            journal: None,
            degraded: None,
            journal_blocked: false,
        }
    }

    /// Fallback when the journal cannot be opened at all: health
    /// and the dashboard show degraded, and job_start is refused
    /// instead of silently resetting ids to 1 in memory.
    pub fn degraded(reason: String) -> Self {
        JobManager {
            jobs: Mutex::new(HashMap::new()),
            starting: Mutex::new(0),
            next_id: Mutex::new(1),
            journal: None,
            degraded: Some(reason),
            journal_blocked: true,
        }
    }

    pub fn degraded_reason(&self) -> Option<String> {
        self.degraded.clone()
    }

    pub fn next_id_value(&self) -> u64 {
        *self.next_id.lock().unwrap()
    }

    /// Manager with a persisted journal at agent_dir/jobs.json.
    /// Existing entries load back: finished and cancelled jobs keep
    /// their state, a job journaled as running becomes interrupted
    /// (the agent died under it; its process may or may not still
    /// exist, the journal does not claim either), and next_id
    /// continues past the highest journaled id and the meta
    /// mirror. A corrupt journal or meta file is quarantined
    /// aside with its ids recovered by scanning the raw text, and
    /// the manager starts degraded (visible in health and the
    /// dashboard) with next_id preserved: never a silent reset
    /// that would reuse ids, and never a dead agent over it.
    /// Loaded commands are re-redacted, so a journal written by
    /// an older version with full commands is rewritten clean.
    pub fn with_journal(agent_dir: &Path) -> Result<Self, String> {
        std::fs::create_dir_all(agent_dir).map_err(|e| format!("job journal dir: {e}"))?;
        let journal_path = agent_dir.join("jobs.json");
        let meta_path = agent_dir.join("jobs-meta.json");
        let mut jobs: HashMap<u64, Arc<Job>> = HashMap::new();
        let mut next_id = 1u64;
        let mut degraded: Option<String> = None;
        // Meta mirror first: it preserves next_id even when the
        // journal snapshot itself is empty or was pruned.
        match std::fs::read_to_string(&meta_path) {
            Ok(text) => {
                match serde_json::from_str::<serde_json::Value>(&text)
                    .ok()
                    .and_then(|v| v.get("next_id").and_then(|n| n.as_u64()))
                {
                    Some(stored) => next_id = next_id.max(stored),
                    None => {
                        if let Some(scanned) = scan_highest_id(&text, "next_id") {
                            next_id = next_id.max(scanned);
                        }
                        degraded =
                            Some("job journal meta corrupt, next_id recovered by scan".to_string());
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                degraded = Some(format!("job journal meta unreadable: {e}"));
            }
        }
        match std::fs::read_to_string(&journal_path) {
            Ok(text) => match serde_json::from_str::<Vec<JournalEntry>>(&text) {
                Ok(entries) => {
                    for entry in entries {
                        next_id = next_id.max(entry.id.saturating_add(1));
                        if jobs.contains_key(&entry.id) {
                            // Duplicate id: keep the first entry,
                            // never silently overwrite it, and say
                            // the journal is degraded.
                            let note = format!(
                                "job journal has duplicate id {}, later entry dropped",
                                entry.id
                            );
                            degraded = Some(match degraded {
                                Some(existing) => format!("{existing}; {note}"),
                                None => note,
                            });
                            continue;
                        }
                        if entry.duration_secs.is_some()
                            && valid_duration(entry.duration_secs).is_none()
                        {
                            let note = format!(
                                "job journal id {} has an invalid duration, dropped it",
                                entry.id
                            );
                            degraded = Some(match degraded {
                                Some(existing) => format!("{existing}; {note}"),
                                None => note,
                            });
                        }
                        let interrupted = entry.state == "running";
                        jobs.insert(
                            entry.id,
                            Arc::new(Job {
                                id: entry.id,
                                pid: entry.pid,
                                command: crate::redacted_command(&entry.command),
                                cwd: entry.cwd,
                                started: Instant::now(),
                                started_unix: entry.started_unix,
                                guard: None,
                                state: Mutex::new(JobState {
                                    running: false,
                                    exit_code: if interrupted { None } else { entry.exit_code },
                                    cancelled: entry.cancelled,
                                    interrupted,
                                    duration: valid_duration(entry.duration_secs),
                                    stdout: Vec::new(),
                                    stderr: Vec::new(),
                                    stdout_total: entry.stdout_total_bytes,
                                    stderr_total: entry.stderr_total_bytes,
                                }),
                            }),
                        );
                    }
                }
                Err(e) => {
                    if let Some(scanned) = scan_highest_id(&text, "id") {
                        next_id = next_id.max(scanned.saturating_add(1));
                    }
                    // Quarantine the corrupt file instead of
                    // overwriting it: the evidence stays on disk
                    // and the fresh journal starts clean.
                    let quarantine = agent_dir.join(format!("jobs-corrupt-{}.json", now_unix()));
                    let quarantined = std::fs::rename(&journal_path, &quarantine).is_ok();
                    degraded = Some(format!(
                        "job journal corrupt ({e}), {} next_id preserved at {next_id}",
                        if quarantined {
                            format!("quarantined to {}", quarantine.display())
                        } else {
                            "quarantine failed,".to_string()
                        }
                    ));
                }
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                degraded = Some(format!("job journal unreadable: {e}"));
            }
        }
        // Retention cap applies to the loaded history too.
        while jobs.len() > MAX_RETAINED_JOBS {
            let Some(oldest) = jobs.keys().min().copied() else {
                break;
            };
            jobs.remove(&oldest);
        }
        let manager = JobManager {
            jobs: Mutex::new(jobs),
            starting: Mutex::new(0),
            next_id: Mutex::new(next_id),
            journal: Some(Arc::new(Journal {
                path: journal_path,
                meta_path,
                lock: Mutex::new(()),
            })),
            degraded,
            journal_blocked: false,
        };
        // Persist the interrupted transitions, pruning, redaction
        // and recovered next_id at once, so a second crash does
        // not resurrect running entries or lose the recovery.
        manager.persist()?;
        Ok(manager)
    }

    /// Snapshot every job to the journal, atomically. No-op without
    /// a journal. Reads live state under the journal lock, so the
    /// last write always reflects the newest known states.
    fn persist(&self) -> Result<(), String> {
        let Some(journal) = &self.journal else {
            return Ok(());
        };
        let _guard = journal.lock.lock().unwrap();
        journal.write_meta(self.next_id_value())?;
        let mut jobs: Vec<Arc<Job>> = self.jobs.lock().unwrap().values().cloned().collect();
        jobs.sort_by_key(|j| j.id);
        let entries: Vec<JournalEntry> = jobs.iter().map(|job| journal_entry(job)).collect();
        journal.write_entries(&entries)
    }

    fn journal_handle(&self) -> Option<Arc<Journal>> {
        self.journal.clone()
    }

    /// Start a job. The caller has already allowlist-checked cwd and
    /// applied mode gating, exactly like run_command. The sink feeds
    /// the dashboard Terminal; on_finish fires once with the exit
    /// code so the dashboard session can close.
    pub fn start(
        &self,
        command: &str,
        cwd: &Path,
        sink: Option<files::OutputSink>,
        on_finish: Option<Arc<dyn Fn(Option<i32>) + Send + Sync>>,
        sandbox_policy: &crate::sandbox::SandboxPolicy,
    ) -> Result<serde_json::Value, String> {
        if self.journal_blocked {
            return Err(format!(
                "job journal unavailable, refusing to start untracked jobs: {}",
                self.degraded.as_deref().unwrap_or("unknown")
            ));
        }
        // Reserve the slot before spawning: counting running jobs
        // alone races, parallel starts all pass the check before
        // any of them inserts. The guard releases on every exit
        // path; after the insert the job itself holds the slot.
        struct SlotGuard<'a>(&'a Mutex<usize>);
        impl Drop for SlotGuard<'_> {
            fn drop(&mut self) {
                *self.0.lock().unwrap() -= 1;
            }
        }
        let slot = {
            let jobs = self.jobs.lock().unwrap();
            let running = jobs
                .values()
                .filter(|j| j.state.lock().unwrap().running)
                .count();
            let mut starting = self.starting.lock().unwrap();
            if running + *starting >= MAX_RUNNING_JOBS {
                return Err(format!(
                    "bad_request: {MAX_RUNNING_JOBS} jobs already running, cancel one first"
                ));
            }
            *starting += 1;
            SlotGuard(&self.starting)
        };
        let spec = crate::sandbox::shell_spec(crate::files::shell_program(), command, cwd);
        let mut child = crate::sandbox::spawn_sandboxed(sandbox_policy.clone(), &spec)
            .map_err(|e| format!("spawn failed: {e}"))?;
        let pid = child.id();
        let guard = child.job_guard();
        let id = {
            let mut next = self.next_id.lock().unwrap();
            let id = *next;
            *next += 1;
            id
        };
        let job = Arc::new(Job {
            id,
            pid,
            // Redacted from birth: the full command lives only
            // in the spawned process and the local dashboard
            // Terminal, never in the journal or job status.
            command: crate::redacted_command(command),
            cwd: cwd.to_string_lossy().to_string(),
            started: Instant::now(),
            started_unix: now_unix(),
            guard,
            state: Mutex::new(JobState {
                running: true,
                exit_code: None,
                cancelled: false,
                interrupted: false,
                duration: None,
                stdout: Vec::new(),
                stderr: Vec::new(),
                stdout_total: 0,
                stderr_total: 0,
            }),
        });
        // Insert before the waiter can finish, so every journal
        // snapshot from here on includes this job.
        {
            let mut jobs = self.jobs.lock().unwrap();
            jobs.insert(id, job.clone());
            // Drop oldest finished jobs past the retention cap.
            while jobs.len() > MAX_RETAINED_JOBS {
                let oldest_finished = jobs
                    .values()
                    .filter(|j| !j.state.lock().unwrap().running)
                    .min_by_key(|j| j.id)
                    .map(|j| j.id);
                match oldest_finished {
                    Some(old) => {
                        jobs.remove(&old);
                    }
                    None => break,
                }
            }
        }
        // Inserted: the running job now holds the slot itself.
        drop(slot);
        if let Some(pipe) = child.take_stdout() {
            drain(pipe, false, job.clone(), sink.clone());
        }
        if let Some(pipe) = child.take_stderr() {
            drain(pipe, true, job.clone(), sink);
        }
        {
            // The waiter needs the manager to journal the finish;
            // a weak self-reference is not available, so the finish
            // persist goes through a shared journal handle instead.
            let job = job.clone();
            let journal = self.journal_handle();
            std::thread::spawn(move || {
                let status = child.wait().ok();
                let exit_code = status.and_then(|s| s.code());
                {
                    let mut state = job.state.lock().unwrap();
                    state.running = false;
                    state.exit_code = exit_code;
                    state.duration = Some(job.started.elapsed());
                }
                if let Some(journal) = journal {
                    journal.persist_job(&job);
                }
                if let Some(on_finish) = on_finish {
                    on_finish(exit_code);
                }
            });
        }
        // Journal the start before answering: an id the caller
        // holds must survive an agent crash. If the journal write
        // fails, kill the job rather than run it untracked. If
        // the kill also fails, keep the job tracked in memory and
        // name its id, never drop a running process silently.
        if let Err(e) = self.persist() {
            let guard_killed = job.guard.as_ref().is_some_and(|g| g.terminate(1));
            let killed = guard_killed || kill_tree(pid);
            let finished = wait_finished(&job, Duration::from_millis(500));
            if killed || finished {
                job.state.lock().unwrap().cancelled = killed && !finished;
                self.jobs.lock().unwrap().remove(&id);
                return Err(e);
            }
            return Err(format!(
                "{e}; job {id} (pid {pid}) could not be killed and stays tracked, cancel it"
            ));
        }
        Ok(serde_json::json!({
            "job_id": id,
            "pid": pid,
            "running": true,
            "sandbox": sandbox_policy.level.as_str(),
        }))
    }

    fn get(&self, id: u64) -> Result<Arc<Job>, String> {
        self.jobs.lock().unwrap().get(&id).cloned().ok_or_else(|| {
            format!("bad_request: no job {id} (unknown id or pruned from the journal)")
        })
    }

    /// Every known job, newest first, including interrupted and
    /// finished jobs loaded from the journal.
    pub fn list(&self) -> serde_json::Value {
        let mut jobs: Vec<Arc<Job>> = self.jobs.lock().unwrap().values().cloned().collect();
        jobs.sort_by_key(|j| std::cmp::Reverse(j.id));
        serde_json::json!({
            "jobs": jobs.iter().map(|job| status_json(job)).collect::<Vec<_>>(),
            "count": jobs.len(),
            "degraded": self.degraded.is_some(),
            "degraded_reason": self.degraded,
            "next_id": self.next_id_value(),
        })
    }

    pub fn status(&self, id: u64) -> Result<serde_json::Value, String> {
        let job = self.get(id)?;
        Ok(status_json(&job))
    }

    pub fn output(
        &self,
        id: u64,
        offset: usize,
        length: Option<usize>,
    ) -> Result<serde_json::Value, String> {
        let job = self.get(id)?;
        let state = job.state.lock().unwrap();
        let mut page = files::command_output_page(
            &state.stdout,
            &state.stderr,
            state.stdout_total,
            state.stderr_total,
            offset,
            length,
        );
        if let Some(obj) = page.as_object_mut() {
            obj.insert("job_id".to_string(), serde_json::json!(job.id));
            obj.insert("running".to_string(), serde_json::json!(state.running));
            obj.insert("exit_code".to_string(), serde_json::json!(state.exit_code));
            obj.insert("cancelled".to_string(), serde_json::json!(state.cancelled));
            obj.insert(
                "interrupted".to_string(),
                serde_json::json!(state.interrupted),
            );
            obj.insert(
                "state".to_string(),
                serde_json::json!(job_state_name(&state)),
            );
        }
        Ok(page)
    }

    /// Cancel kills the process tree of a job this agent started.
    /// There is no way to name a foreign pid here; kill_process is
    /// the separate, approval-gated tool for that.
    pub fn cancel(&self, id: u64) -> Result<serde_json::Value, String> {
        let job = self.get(id)?;
        let running = job.state.lock().unwrap().running;
        if !running {
            // Already finished: report its real state, do not
            // claim a cancel that never happened.
            return Ok(status_json(&job));
        }
        let guard_killed = job.guard.as_ref().is_some_and(|g| g.terminate(1));
        let killed = guard_killed || kill_tree(job.pid);
        // Honest result: cancelled only when the kill landed or
        // the job finished on its own in the meantime. A failed
        // kill can also mean the process just exited and the
        // waiter has not recorded it yet, so recheck briefly.
        let finished = !killed && wait_finished(&job, Duration::from_millis(500));
        if !killed && !finished {
            return Err(format!(
                "job {id} (pid {}) could not be killed and is still running",
                job.pid
            ));
        }
        // Finished during the kill attempt counts as cancelled:
        // the tree kill can end the shell before the direct pid
        // kill runs, so kill_tree alone reports false.
        let cancelled = killed || finished;
        if cancelled {
            job.state.lock().unwrap().cancelled = true;
        }
        let _ = self.persist();
        Ok(serde_json::json!({
            "job_id": job.id,
            "pid": job.pid,
            "cancelled": cancelled,
        }))
    }

    /// Kill switch and Observe: every running job stops.
    pub fn cancel_all(&self) {
        let jobs: Vec<Arc<Job>> = self.jobs.lock().unwrap().values().cloned().collect();
        for job in jobs {
            let running = job.state.lock().unwrap().running;
            if running {
                let guard_killed = job.guard.as_ref().is_some_and(|g| g.terminate(1));
                if guard_killed || kill_tree(job.pid) {
                    job.state.lock().unwrap().cancelled = true;
                }
            }
        }
        let _ = self.persist();
    }
}

fn status_json(job: &Job) -> serde_json::Value {
    let state = job.state.lock().unwrap();
    let duration = state.duration.unwrap_or_else(|| job.started.elapsed());
    serde_json::json!({
        "job_id": job.id,
        "pid": job.pid,
        "command": job.command,
        "cwd": job.cwd,
        "running": state.running,
        "state": job_state_name(&state),
        "started_unix": job.started_unix,
        "exit_code": state.exit_code,
        "cancelled": state.cancelled,
        "interrupted": state.interrupted,
        "timed_out": false,
        "duration_secs": duration.as_secs_f64(),
        "stdout_total_bytes": state.stdout_total,
        "stderr_total_bytes": state.stderr_total,
    })
}

/// Drain a job pipe into the retained buffers, same cap and
/// keep-draining-past-the-cap rule as run_command.
fn drain(
    mut pipe: impl Read + Send + 'static,
    is_stderr: bool,
    job: Arc<Job>,
    sink: Option<files::OutputSink>,
) {
    std::thread::spawn(move || {
        let mut chunk = [0u8; 8192];
        loop {
            match pipe.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if let Some(sink) = &sink {
                        sink(is_stderr, &chunk[..n]);
                    }
                    let mut state = job.state.lock().unwrap();
                    let JobState {
                        stdout,
                        stderr,
                        stdout_total,
                        stderr_total,
                        ..
                    } = &mut *state;
                    let (buf, total) = if is_stderr {
                        (stderr, stderr_total)
                    } else {
                        (stdout, stdout_total)
                    };
                    *total += n as u64;
                    if buf.len() < files::OUTPUT_RETAIN_BYTES {
                        let take = (files::OUTPUT_RETAIN_BYTES - buf.len()).min(n);
                        buf.extend_from_slice(&chunk[..take]);
                    }
                }
            }
        }
    });
}

/// True when the job waiter recorded the finish within `wait`.
fn wait_finished(job: &Job, wait: Duration) -> bool {
    let deadline = Instant::now() + wait;
    loop {
        if !job.state.lock().unwrap().running {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

/// Kill a process tree, reporting whether the kill command
/// actually succeeded. Callers must not claim a cancel on false.
fn kill_tree(pid: u32) -> bool {
    #[cfg(windows)]
    {
        {
            let mut kill = Command::new("taskkill.exe");
            crate::console::no_window(&mut kill);
            kill
        }
            .args(["/PID", &pid.to_string(), "/T", "/F"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|status| status.success())
            .unwrap_or(false)
    }
    #[cfg(not(windows))]
    {
        // Children first, then the process itself. No negative-pid
        // group kill: procps kill signal parsing makes it unsafe.
        // No children is not a failure; the process kill decides.
        let _ = Command::new("pkill")
            .args(["-TERM", "-P", &pid.to_string()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        Command::new("kill")
            .args(["-TERM", &pid.to_string()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|status| status.success())
            .unwrap_or(false)
    }
}

/// Read-only process list. Filter is a case-insensitive substring on
/// the name; results sort by memory descending and cap at limit.
pub fn list_processes(filter: &str, limit: usize) -> Result<serde_json::Value, String> {
    let limit = limit.clamp(1, 500);
    let mut processes = collect_processes()?;
    let needle = filter.to_lowercase();
    if !needle.is_empty() {
        processes.retain(|p| {
            p.get("name")
                .and_then(|n| n.as_str())
                .map(|n| n.to_lowercase().contains(&needle))
                .unwrap_or(false)
        });
    }
    processes.sort_by(|a, b| {
        let mem =
            |p: &serde_json::Value| p.get("memory_bytes").and_then(|m| m.as_u64()).unwrap_or(0);
        mem(b).cmp(&mem(a))
    });
    let total = processes.len();
    processes.truncate(limit);
    Ok(serde_json::json!({
        "processes": processes,
        "total": total,
        "truncated": total > limit,
    }))
}

#[cfg(windows)]
fn collect_processes() -> Result<Vec<serde_json::Value>, String> {
    // Assignment first, then ForEach-Object: the PS5.1 enumeration
    // trap from update_check applies here too. CPU can be null for
    // system processes; WorkingSet64 is bytes.
    let script = "$p = Get-Process; $p | ForEach-Object { \
        [pscustomobject]@{pid=$_.Id; name=$_.ProcessName; \
        memory_bytes=$_.WorkingSet64; cpu_secs=$_.CPU} } | ConvertTo-Json";
    let mut list_cmd = Command::new(crate::files::shell_program());
    crate::console::no_window(&mut list_cmd);
    let output = list_cmd
        .args(["-WindowStyle", "Hidden", "-NoProfile", "-NonInteractive", "-Command", script])
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("process list failed: {e}"))?;
    if !output.status.success() {
        return Err("process list failed: PowerShell error".to_string());
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let value: serde_json::Value =
        serde_json::from_str(text.trim()).map_err(|e| format!("process list parse: {e}"))?;
    // One process unwraps to a bare object, many stay an array.
    let items = if value.is_array() {
        value.as_array().cloned().unwrap_or_default()
    } else if value.is_object() {
        vec![value]
    } else {
        Vec::new()
    };
    Ok(items
        .into_iter()
        .filter_map(|p| {
            let pid = p.get("pid")?.as_u64()?;
            Some(serde_json::json!({
                "pid": pid,
                "name": p.get("name").and_then(|n| n.as_str()).unwrap_or(""),
                "memory_bytes": p.get("memory_bytes").and_then(|m| m.as_u64()).unwrap_or(0),
                "cpu_secs": p.get("cpu_secs").and_then(|c| c.as_f64()),
            }))
        })
        .collect())
}

#[cfg(not(windows))]
fn collect_processes() -> Result<Vec<serde_json::Value>, String> {
    let output = Command::new("ps")
        .args(["-eo", "pid=,rss=,times=,comm="])
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("process list failed: {e}"))?;
    if !output.status.success() {
        return Err("process list failed: ps error".to_string());
    }
    let text = String::from_utf8_lossy(&output.stdout);
    Ok(text
        .lines()
        .filter_map(|line| {
            let mut parts = line.split_whitespace();
            let pid: u64 = parts.next()?.parse().ok()?;
            let rss_kb: u64 = parts.next()?.parse().ok()?;
            let cpu_secs: f64 = parts.next()?.parse().ok()?;
            let name = parts.next().unwrap_or("").to_string();
            Some(serde_json::json!({
                "pid": pid,
                "name": name,
                "memory_bytes": rss_kb * 1024,
                "cpu_secs": cpu_secs,
            }))
        })
        .collect())
}

/// Kill one process by pid. Mutating and approval-gated by the
/// caller; refuses the agent itself and the system pids.
pub fn kill_process(pid: u32) -> Result<serde_json::Value, String> {
    if pid <= 4 || pid == std::process::id() {
        return Err(format!(
            "bad_request: refusing to kill pid {pid} (system or the agent itself)"
        ));
    }
    if !kill_tree(pid) {
        return Err(format!(
            "kill_process: pid {pid} could not be killed (already gone or access denied)"
        ));
    }
    Ok(serde_json::json!({"ok": true, "pid": pid}))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wait_done(manager: &JobManager, id: u64) -> serde_json::Value {
        for _ in 0..600 {
            let status = manager.status(id).unwrap();
            if !status["running"].as_bool().unwrap() {
                return status;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!("job {id} never finished");
    }

    #[test]
    fn job_lifecycle_output_paging() {
        let _guard = crate::SHELL_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let manager = JobManager::new();
        let cwd = std::env::current_dir().unwrap();
        #[cfg(windows)]
        let command = "Write-Output hello-job; Write-Output second";
        #[cfg(not(windows))]
        let command = "echo hello-job; echo second";
        let started = manager
            .start(
                command,
                &cwd,
                None,
                None,
                &crate::sandbox::SandboxPolicy::new(crate::sandbox::SandboxLevel::Off),
            )
            .unwrap();
        let id = started["job_id"].as_u64().unwrap();
        assert!(started["pid"].as_u64().unwrap() > 0);
        let status = wait_done(&manager, id);
        assert_eq!(status["exit_code"].as_i64(), Some(0));
        assert_eq!(status["cancelled"].as_bool(), Some(false));
        let page = manager.output(id, 0, Some(5)).unwrap();
        assert_eq!(page["stdout"].as_str(), Some("hello"));
        assert!(page["next_output_offset"].as_u64().is_some());
        let rest = manager
            .output(
                id,
                page["next_output_offset"].as_u64().unwrap() as usize,
                None,
            )
            .unwrap();
        assert!(rest["stdout"].as_str().unwrap().contains("second"));
        assert!(manager.status(9999).is_err());
    }

    #[test]
    fn job_cancel_kills_tree() {
        let _guard = crate::SHELL_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let manager = JobManager::new();
        let cwd = std::env::current_dir().unwrap();
        #[cfg(windows)]
        let command = "Start-Sleep -Seconds 60";
        #[cfg(not(windows))]
        let command = "sleep 60";
        let started = manager
            .start(
                command,
                &cwd,
                None,
                None,
                &crate::sandbox::SandboxPolicy::new(crate::sandbox::SandboxLevel::Off),
            )
            .unwrap();
        let id = started["job_id"].as_u64().unwrap();
        std::thread::sleep(Duration::from_millis(300));
        let cancelled = manager.cancel(id).unwrap();
        assert_eq!(cancelled["cancelled"].as_bool(), Some(true));
        let status = wait_done(&manager, id);
        assert_eq!(status["cancelled"].as_bool(), Some(true));
    }

    #[test]
    fn process_list_shape_and_filter() {
        let _guard = crate::SHELL_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let all = list_processes("", 5).unwrap();
        assert!(all["total"].as_u64().unwrap() > 0);
        let first = &all["processes"][0];
        assert!(first["pid"].as_u64().unwrap() > 0);
        assert!(first["name"].is_string());
        assert!(first["memory_bytes"].is_u64());
        let none = list_processes("no-such-process-xyzzy", 5).unwrap();
        assert_eq!(none["total"].as_u64(), Some(0));
    }

    fn journal_dir(tag: &str) -> std::path::PathBuf {
        let base = std::env::var_os("CARGO_TARGET_TMPDIR")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| {
                std::env::current_dir()
                    .unwrap()
                    .join("target")
                    .join("test-fixtures")
            });
        let dir = base.join(format!("muse-pc-use-jobs-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn journal_restart_marks_running_interrupted_and_ids_stay_monotonic() {
        let _guard = crate::SHELL_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let dir = journal_dir("restart");
        let cwd = std::env::current_dir().unwrap();
        #[cfg(windows)]
        let (quick, slow) = ("Write-Output done-job", "Start-Sleep -Seconds 60");
        #[cfg(not(windows))]
        let (quick, slow) = ("echo done-job", "sleep 60");
        let (done_id, running_id) = {
            let manager = JobManager::with_journal(&dir).unwrap();
            let done = manager
                .start(
                    quick,
                    &cwd,
                    None,
                    None,
                    &crate::sandbox::SandboxPolicy::new(crate::sandbox::SandboxLevel::Off),
                )
                .unwrap();
            let done_id = done["job_id"].as_u64().unwrap();
            assert_eq!(wait_done(&manager, done_id)["state"], "finished");
            let running = manager
                .start(
                    slow,
                    &cwd,
                    None,
                    None,
                    &crate::sandbox::SandboxPolicy::new(crate::sandbox::SandboxLevel::Off),
                )
                .unwrap();
            let running_id = running["job_id"].as_u64().unwrap();
            assert!(running_id > done_id);
            // Simulate the agent dying: drop without cancelling.
            // The slow job keeps running as an orphan; cancel it
            // through the reloaded manager is not possible (it is
            // interrupted, not ours), so kill the pid directly.
            let pid = running["pid"].as_u64().unwrap() as u32;
            kill_tree(pid);
            (done_id, running_id)
        };
        // Give the waiter a moment; even if it journaled the kill
        // as finished, the reload assertions below use a hand-made
        // running entry for determinism.
        std::thread::sleep(Duration::from_millis(200));
        let journal_text = std::fs::read_to_string(dir.join("jobs.json")).unwrap();
        assert!(
            !journal_text.contains("done-job"),
            "neither output nor the full command may persist: {journal_text}"
        );
        assert!(journal_text.contains("chars="), "{journal_text}");
        assert!(journal_text.contains("sha256="), "{journal_text}");
        let mut entries: Vec<serde_json::Value> = serde_json::from_str(&journal_text).unwrap();
        for entry in entries.iter_mut() {
            if entry["id"].as_u64() == Some(running_id) {
                entry["state"] = serde_json::json!("running");
                entry["exit_code"] = serde_json::Value::Null;
            }
        }
        std::fs::write(
            dir.join("jobs.json"),
            serde_json::to_string(&entries).unwrap(),
        )
        .unwrap();

        let manager = JobManager::with_journal(&dir).unwrap();
        let interrupted = manager.status(running_id).unwrap();
        assert_eq!(interrupted["state"], "interrupted");
        assert_eq!(interrupted["interrupted"], true);
        assert_eq!(interrupted["running"], false);
        assert!(interrupted["exit_code"].is_null());
        let done = manager.status(done_id).unwrap();
        assert_eq!(done["state"], "finished");
        assert_eq!(done["exit_code"].as_i64(), Some(0));
        assert_eq!(manager.list()["count"], 2);
        // Output of a journaled job is gone with the process, and
        // the totals say what it had produced.
        let page = manager.output(done_id, 0, None).unwrap();
        assert_eq!(page["state"], "finished");
        // Next id continues past the journal, never reuses.
        let next = manager
            .start(
                quick,
                &cwd,
                None,
                None,
                &crate::sandbox::SandboxPolicy::new(crate::sandbox::SandboxLevel::Off),
            )
            .unwrap();
        assert_eq!(next["job_id"].as_u64(), Some(running_id + 1));
        wait_done(&manager, running_id + 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn journal_corrupt_quarantines_and_preserves_ids() {
        let _guard = crate::SHELL_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let dir = journal_dir("corrupt");
        // Truncated mid-entry: ids 7 and 41 are recoverable by
        // scanning the raw text even though JSON parsing fails.
        std::fs::write(
            dir.join("jobs.json"),
            "[{\"id\": 7, \"command\": \"echo secret-token\"}, {\"id\":41, \"comm",
        )
        .unwrap();
        let manager = JobManager::with_journal(&dir).unwrap();
        let reason = manager.degraded_reason().expect("degraded must be visible");
        assert!(reason.contains("corrupt"), "{reason}");
        assert_eq!(manager.next_id_value(), 42);
        assert_eq!(manager.list()["degraded"], true);
        // The corrupt file is quarantined, not overwritten, and
        // the fresh journal carries no command text.
        let quarantined: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().starts_with("jobs-corrupt-"))
            .collect();
        assert_eq!(quarantined.len(), 1);
        let journal_text = std::fs::read_to_string(dir.join("jobs.json")).unwrap();
        assert!(!journal_text.contains("secret-token"), "{journal_text}");
        // The next job continues at 42, never reuses an id, and
        // its secret-bearing command stays out of the journal
        // and the status payload.
        let cwd = std::env::current_dir().unwrap();
        #[cfg(windows)]
        let command = "Write-Output secret-token";
        #[cfg(not(windows))]
        let command = "echo secret-token";
        let started = manager
            .start(
                command,
                &cwd,
                None,
                None,
                &crate::sandbox::SandboxPolicy::new(crate::sandbox::SandboxLevel::Off),
            )
            .unwrap();
        assert_eq!(started["job_id"].as_u64(), Some(42));
        let status = wait_done(&manager, 42);
        assert!(
            !status["command"].as_str().unwrap().contains("secret-token"),
            "{status}"
        );
        let journal_text = std::fs::read_to_string(dir.join("jobs.json")).unwrap();
        assert!(!journal_text.contains("secret-token"), "{journal_text}");
        drop(manager);
        // Reload: journal is clean again, degraded clears, and
        // next_id survived through the meta mirror and entries.
        let manager = JobManager::with_journal(&dir).unwrap();
        assert!(manager.degraded_reason().is_none());
        assert_eq!(manager.next_id_value(), 43);
        assert_eq!(manager.status(42).unwrap()["state"], "finished");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn degraded_manager_refuses_untracked_jobs() {
        let manager = JobManager::degraded("journal gone".to_string());
        assert_eq!(manager.degraded_reason().as_deref(), Some("journal gone"));
        let cwd = std::env::current_dir().unwrap();
        let err = manager
            .start(
                "echo hi",
                &cwd,
                None,
                None,
                &crate::sandbox::SandboxPolicy::new(crate::sandbox::SandboxLevel::Off),
            )
            .unwrap_err();
        assert!(err.contains("refusing"), "{err}");
    }

    #[test]
    fn journal_duration_validation_never_panics() {
        assert_eq!(valid_duration(Some(1.5)), Some(Duration::from_millis(1500)));
        assert_eq!(valid_duration(Some(0.0)), Some(Duration::ZERO));
        assert_eq!(valid_duration(None), None);
        assert_eq!(valid_duration(Some(-1.0)), None);
        assert_eq!(valid_duration(Some(f64::NAN)), None);
        assert_eq!(valid_duration(Some(f64::INFINITY)), None);
        assert_eq!(valid_duration(Some(1e30)), None);
    }

    #[test]
    fn journal_duplicate_ids_and_bad_duration_degrade() {
        let dir = journal_dir("duplicate");
        let entry = |state: &str, duration: serde_json::Value| {
            serde_json::json!({
                "id": 5, "pid": 4242, "command": "chars=4 sha256=abcd",
                "cwd": ".", "started_unix": 100, "state": state,
                "exit_code": 0, "cancelled": false,
                "duration_secs": duration,
                "stdout_total_bytes": 0, "stderr_total_bytes": 0
            })
        };
        // First entry has a hostile duration, second reuses the id.
        // Neither may panic startup or silently overwrite.
        let entries = serde_json::json!([
            entry("finished", serde_json::json!(-3.0)),
            entry("cancelled", serde_json::json!(2.0))
        ]);
        std::fs::write(dir.join("jobs.json"), entries.to_string()).unwrap();
        let manager = JobManager::with_journal(&dir).unwrap();
        let reason = manager.degraded_reason().expect("degraded must be visible");
        assert!(reason.contains("duplicate id 5"), "{reason}");
        assert!(reason.contains("invalid duration"), "{reason}");
        assert_eq!(manager.list()["count"], 1);
        let status = manager.status(5).unwrap();
        assert_eq!(status["state"], "finished");
        assert_eq!(manager.next_id_value(), 6);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn kill_process_refuses_self_and_system() {
        assert!(kill_process(0).is_err());
        assert!(kill_process(4).is_err());
        assert!(kill_process(std::process::id()).is_err());
    }
}
