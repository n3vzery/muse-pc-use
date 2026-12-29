//! Persistent terminal sessions: named long-lived PowerShells
//! over Windows ConPTY, so cwd and environment variables survive
//! between calls and interactive prompts can be answered, like a
//! native harness PTY. Output is a capped in-memory ring buffer with
//! absolute byte offsets; Muse reads only what is new. The session
//! dies with the agent and never survives a restart. Sent input text
//! is never logged by callers (char count only).
//!
//! On non-Windows (development and local tests only; the shipped
//! binary is Windows) the same tool surface is backed by a plain
//! pipe session running `sh`, so buffer, offset and approval logic
//! is testable locally. ConPTY itself is exercised by the
//! Windows-only integration test in CI.

use std::collections::{HashMap, VecDeque};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Scrollback kept for the session. Older bytes fall off the front;
/// reads behind the base offset report truncation honestly.
pub const SESSION_BUFFER_CAP: usize = 1024 * 1024;
/// One term_send call may not paste more than this.
pub const SEND_CAP_BYTES: usize = 64 * 1024;
/// Default term_read page: at most this many raw bytes per
/// call, however much the ring holds.
pub const READ_PAGE_BYTES: usize = 64 * 1024;
/// Hard ceiling for a caller-requested term_read page.
pub const READ_PAGE_MAX_BYTES: usize = 256 * 1024;

#[derive(Default)]
pub struct OutputBuffer {
    data: VecDeque<u8>,
    /// Absolute offset of data[0].
    base: u64,
    /// Absolute offset one past the last byte ever appended.
    total: u64,
    cap: usize,
    /// Reader thread saw EOF: the shell exited or was stopped.
    eof: bool,
}

impl OutputBuffer {
    fn new(cap: usize) -> Self {
        OutputBuffer {
            cap,
            ..Default::default()
        }
    }

    fn append(&mut self, bytes: &[u8]) {
        self.total += bytes.len() as u64;
        self.data.extend(bytes.iter().copied());
        while self.data.len() > self.cap {
            let drop = self.data.len() - self.cap;
            self.data.drain(..drop);
            self.base += drop as u64;
        }
    }

    /// One page of bytes from `offset`, at most `limit` of
    /// them. Returns (bytes, next_offset, truncated, has_more):
    /// truncated means offset had already fallen off the ring,
    /// so the page starts at the oldest byte still kept;
    /// next_offset is the cursor for the following page and
    /// has_more says bytes remain past it.
    fn read_page(&self, offset: u64, limit: usize) -> (Vec<u8>, u64, bool, bool) {
        if offset >= self.total {
            return (Vec::new(), self.total, false, false);
        }
        let truncated = offset < self.base;
        let start = offset.max(self.base);
        let skip = (start - self.base) as usize;
        let bytes: Vec<u8> = self.data.iter().skip(skip).take(limit).copied().collect();
        let next = start + bytes.len() as u64;
        (bytes, next, truncated, next < self.total)
    }

    /// Bytes from `offset` to the end, unpaged. Test helper;
    /// the tool surface reads through read_page.
    #[cfg(test)]
    fn read(&self, offset: u64) -> (Vec<u8>, u64, bool) {
        let (bytes, next, truncated, _) = self.read_page(offset, usize::MAX);
        (bytes, next, truncated)
    }

    /// Display clear: drop kept bytes, keep absolute offsets moving.
    fn clear(&mut self) {
        self.data.clear();
        self.base = self.total;
    }
}

struct Session {
    buffer: Arc<Mutex<OutputBuffer>>,
    backend: Arc<Backend>,
    cwd: String,
    started: Instant,
    pid: Option<u32>,
    /// Sandbox policy the shell was spawned under. A live
    /// session keeps that policy until it stops; the manager
    /// compares it against the current policy in
    /// `invalidate_stale_sessions` so a mode or sandbox change
    /// can retire sessions spawned under the old rules.
    policy_fingerprint: String,
    sandbox_level: &'static str,
}

/// Identity of the spawn-relevant policy fields. Two policies
/// with the same fingerprint confine a shell the same way.
fn policy_fingerprint(policy: &crate::sandbox::SandboxPolicy) -> String {
    format!(
        "{}|{}|{:?}|{}|{}|{}|{}|{}",
        policy.level.as_str(),
        policy.max_processes,
        policy.memory_limit_bytes,
        policy.ui_restrictions,
        policy.extra_env_allow.join(","),
        policy.level3_offline_user,
        policy.level3_online_user,
        policy.level3_network,
    )
}

pub const MAX_SESSIONS: usize = 4;
pub const DEFAULT_SESSION: &str = "default";

/// Session names are short labels, never paths or shell text.
pub fn valid_session_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 32
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
}

pub struct SessionManager {
    sessions: Mutex<HashMap<String, Session>>,
}

impl SessionManager {
    pub fn new() -> Self {
        SessionManager {
            sessions: Mutex::new(HashMap::new()),
        }
    }

    pub fn is_running(&self) -> bool {
        let backends: Vec<Arc<Backend>> = self
            .sessions
            .lock()
            .unwrap()
            .values()
            .map(|s| s.backend.clone())
            .collect();
        backends.iter().any(|b| b.is_running())
    }

    pub fn start(
        &self,
        name: &str,
        cwd: &Path,
        sandbox_policy: &crate::sandbox::SandboxPolicy,
    ) -> Result<serde_json::Value, String> {
        if !valid_session_name(name) {
            return Err(
                "bad_request: session name must be 1-32 chars of a-z, 0-9, - or _".to_string(),
            );
        }
        // Phase 1 under the lock: refuse a running same-name
        // session, and collect dead sessions that stand in the
        // way (the same name, or any dead session when the cap
        // would otherwise reject the start). Dead sessions are
        // removed from the map here and stopped outside the
        // lock, so their handles and buffers are freed and the
        // slot is reusable.
        let mut retired: Vec<Arc<Backend>> = Vec::new();
        {
            let mut sessions = self.sessions.lock().unwrap();
            if let Some(existing) = sessions.get(name) {
                if existing.backend.is_running() {
                    return Err(format!(
                        "bad_request: terminal session '{name}' already running, use term_stop first"
                    ));
                }
            }
            if let Some(dead) = sessions.remove(name) {
                retired.push(dead.backend);
            }
            if sessions.len() >= MAX_SESSIONS {
                let mut dead_names: Vec<(Instant, String)> = sessions
                    .iter()
                    .filter(|(_, s)| !s.backend.is_running())
                    .map(|(n, s)| (s.started, n.clone()))
                    .collect();
                dead_names.sort();
                for (_, dead_name) in dead_names {
                    if sessions.len() < MAX_SESSIONS {
                        break;
                    }
                    if let Some(dead) = sessions.remove(&dead_name) {
                        retired.push(dead.backend);
                    }
                }
            }
            if sessions.len() >= MAX_SESSIONS {
                drop(sessions);
                stop_backends(retired);
                return Err(format!(
                    "bad_request: at most {MAX_SESSIONS} terminal sessions, stop one first"
                ));
            }
        }
        stop_backends(retired);
        // Phase 2: spawn without holding the sessions lock, so
        // a slow shell start cannot stall reads and sends on
        // other sessions.
        let buffer = Arc::new(Mutex::new(OutputBuffer::new(SESSION_BUFFER_CAP)));
        let (backend, pid) = Backend::spawn(cwd, buffer.clone(), sandbox_policy)?;
        let backend = Arc::new(backend);
        // Phase 3: insert, rechecking the races phase 1 could
        // not see. A loser stops its fresh shell instead of
        // leaking it or evicting the winner.
        let mut sessions = self.sessions.lock().unwrap();
        if sessions
            .get(name)
            .map(|s| s.backend.is_running())
            .unwrap_or(false)
        {
            drop(sessions);
            backend.stop();
            return Err(format!(
                "bad_request: terminal session '{name}' already running, use term_stop first"
            ));
        }
        if !sessions.contains_key(name) && sessions.len() >= MAX_SESSIONS {
            drop(sessions);
            backend.stop();
            return Err(format!(
                "bad_request: at most {MAX_SESSIONS} terminal sessions, stop one first"
            ));
        }
        let replaced = sessions.insert(
            name.to_string(),
            Session {
                buffer,
                backend,
                cwd: cwd.to_string_lossy().to_string(),
                started: Instant::now(),
                pid,
                policy_fingerprint: policy_fingerprint(sandbox_policy),
                sandbox_level: sandbox_policy.level.as_str(),
            },
        );
        drop(sessions);
        if let Some(dead) = replaced {
            // A same-name session that died during the spawn
            // race: stop it so its handles are not leaked by
            // the overwrite.
            dead.backend.stop();
        }
        Ok(serde_json::json!({
            "running": true,
            "name": name,
            "cwd": cwd.to_string_lossy(),
            "pid": pid,
            "next_offset": 0,
            "sandbox": sandbox_policy.level.as_str(),
        }))
    }

    pub fn send(&self, name: &str, text: &str, enter: bool) -> Result<serde_json::Value, String> {
        if text.len() > SEND_CAP_BYTES {
            return Err(format!(
                "bad_request: term_send text over {SEND_CAP_BYTES} bytes"
            ));
        }
        // Clone the backend handle and write outside the
        // sessions lock: a shell that stops reading its input
        // pipe blocks this call, not every other session.
        let backend = {
            let sessions = self.sessions.lock().unwrap();
            let Some(session) = sessions.get(name) else {
                return Err(format!(
                    "bad_request: no terminal session '{name}', call term_start first"
                ));
            };
            session.backend.clone()
        };
        if !backend.is_running() {
            return Err("bad_request: terminal session exited, call term_start".to_string());
        }
        backend.write_input(text, enter)?;
        Ok(serde_json::json!({"ok": true, "name": name, "chars": text.chars().count()}))
    }

    #[cfg(test)]
    pub fn read(&self, name: &str, offset: u64, wait_ms: u64) -> Result<serde_json::Value, String> {
        self.read_page(name, offset, wait_ms, None)
    }

    /// One page of output from `offset`. The page is capped
    /// (default READ_PAGE_BYTES, at most READ_PAGE_MAX_BYTES)
    /// so a session with a full 1 MiB ring never serializes
    /// the whole buffer per call; `next_offset` is the cursor
    /// for the next page and `has_more` says whether bytes
    /// remain past it. Existing fields keep their meaning.
    pub fn read_page(
        &self,
        name: &str,
        offset: u64,
        wait_ms: u64,
        limit: Option<usize>,
    ) -> Result<serde_json::Value, String> {
        let page_limit = limit
            .unwrap_or(READ_PAGE_BYTES)
            .clamp(1, READ_PAGE_MAX_BYTES);
        let (buffer, backend) = {
            let sessions = self.sessions.lock().unwrap();
            let Some(session) = sessions.get(name) else {
                return Err(format!(
                    "bad_request: no terminal session '{name}', call term_start first"
                ));
            };
            (session.buffer.clone(), session.backend.clone())
        };
        let deadline = Instant::now() + Duration::from_millis(wait_ms.min(10_000));
        loop {
            // Copy the page under the buffer lock, then clean
            // and serialize outside every lock.
            let (bytes, next, truncated, has_more, base) = {
                let buffer = buffer.lock().unwrap();
                let (bytes, next, truncated, has_more) = buffer.read_page(offset, page_limit);
                (bytes, next, truncated, has_more, buffer.base)
            };
            let running = backend.is_running();
            if !bytes.is_empty() || !running || Instant::now() >= deadline {
                return Ok(serde_json::json!({
                    "name": name,
                    // ANSI stripped consistently, same as the dashboard.
                    // Offsets count raw stream bytes, so the cursor is
                    // stable even though the text is cleaned.
                    "output": crate::clean_terminal_text(&bytes),
                    "next_offset": next,
                    "base_offset": base,
                    "truncated": truncated,
                    "has_more": has_more,
                    "page_limit": page_limit,
                    "running": running,
                    "exit_code": backend.exit_code(),
                }));
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    pub fn interrupt(&self, name: &str) -> Result<serde_json::Value, String> {
        let backend = {
            let sessions = self.sessions.lock().unwrap();
            let Some(session) = sessions.get(name) else {
                return Err(format!("bad_request: no terminal session '{name}'"));
            };
            session.backend.clone()
        };
        backend.interrupt()?;
        Ok(serde_json::json!({"ok": true, "name": name}))
    }

    /// Stop one session and free its slot and buffer at once.
    /// The backend stop (terminate plus a brief exit wait)
    /// runs outside the sessions lock. Final unread output is
    /// gone with the buffer; read before stopping to keep it.
    pub fn stop(&self, name: &str) -> serde_json::Value {
        let removed = self.sessions.lock().unwrap().remove(name);
        if let Some(session) = removed {
            session.backend.stop();
        }
        serde_json::json!({"ok": true, "name": name, "running": false})
    }

    /// Kill switch and Observe transition: every session stops
    /// and the map is emptied.
    pub fn stop_all(&self) {
        let drained: Vec<Session> = {
            let mut sessions = self.sessions.lock().unwrap();
            sessions.drain().map(|(_, s)| s).collect()
        };
        stop_backends(drained.into_iter().map(|s| s.backend).collect());
    }

    /// Retire live sessions spawned under a different sandbox
    /// policy than `current`, for example after a mode change
    /// away from Turbo or a dashboard sandbox level change.
    /// Sessions already matching the current policy keep
    /// running. Returns how many sessions were stopped. The
    /// caller owns mode and config state, so the caller must
    /// invoke this with the policy it would spawn under now.
    pub fn invalidate_stale_sessions(&self, current: &crate::sandbox::SandboxPolicy) -> usize {
        let fingerprint = policy_fingerprint(current);
        let stale: Vec<Arc<Backend>> = {
            let mut sessions = self.sessions.lock().unwrap();
            let names: Vec<String> = sessions
                .iter()
                .filter(|(_, s)| s.policy_fingerprint != fingerprint)
                .map(|(n, _)| n.clone())
                .collect();
            names
                .into_iter()
                .filter_map(|n| sessions.remove(&n))
                .map(|s| s.backend)
                .collect()
        };
        let count = stale.len();
        stop_backends(stale);
        count
    }

    fn session_status(
        name: &str,
        cwd: &str,
        pid: Option<u32>,
        started: Instant,
        sandbox_level: &str,
        buffer: &Arc<Mutex<OutputBuffer>>,
        backend: &Arc<Backend>,
    ) -> serde_json::Value {
        let running = backend.is_running();
        let (total, base) = {
            let buffer = buffer.lock().unwrap();
            (buffer.total, buffer.base)
        };
        serde_json::json!({
            "name": name,
            "running": running,
            "state": if running { "running" } else { "exited" },
            "cwd": cwd,
            "pid": pid,
            "sandbox": sandbox_level,
            "exit_code": backend.exit_code(),
            "next_offset": total,
            "base_offset": base,
            "uptime_secs": started.elapsed().as_secs(),
        })
    }

    pub fn status(&self, name: &str) -> serde_json::Value {
        // Snapshot the session handles under the lock, build
        // the answer outside it.
        type Snapshot = (
            String,
            String,
            Option<u32>,
            Instant,
            &'static str,
            Arc<Mutex<OutputBuffer>>,
            Arc<Backend>,
        );
        let snapshots: Vec<Snapshot> = {
            let sessions = self.sessions.lock().unwrap();
            let mut names: Vec<&String> = sessions.keys().collect();
            names.sort();
            names
                .into_iter()
                .map(|n| {
                    let s = &sessions[n];
                    (
                        n.clone(),
                        s.cwd.clone(),
                        s.pid,
                        s.started,
                        s.sandbox_level,
                        s.buffer.clone(),
                        s.backend.clone(),
                    )
                })
                .collect()
        };
        let list: Vec<serde_json::Value> = snapshots
            .iter()
            .map(|(n, cwd, pid, started, level, buffer, backend)| {
                Self::session_status(n, cwd, *pid, *started, level, buffer, backend)
            })
            .collect();
        match snapshots.iter().find(|(n, ..)| n == name) {
            None => serde_json::json!({
                "name": name, "running": false, "state": "none", "sessions": list
            }),
            Some((_, cwd, pid, started, level, buffer, backend)) => {
                let mut value =
                    Self::session_status(name, cwd, *pid, *started, level, buffer, backend);
                value["sessions"] = serde_json::json!(list);
                value
            }
        }
    }

    /// Snapshot for the dashboard Terminal panel: (cwd, running,
    /// cleaned output tail) of the default session, else any
    /// running one. Display only, never leaves localhost.
    pub fn dashboard_snapshot(&self) -> Option<(String, bool, String)> {
        let (cwd, buffer, backend) = {
            let sessions = self.sessions.lock().unwrap();
            let session = sessions
                .get(DEFAULT_SESSION)
                .or_else(|| sessions.values().find(|s| s.backend.is_running()))
                .or_else(|| sessions.values().next())?;
            (
                session.cwd.clone(),
                session.buffer.clone(),
                session.backend.clone(),
            )
        };
        let running = backend.is_running();
        let bytes = {
            let buffer = buffer.lock().unwrap();
            let tail_start = buffer.total.saturating_sub(64 * 1024);
            buffer.read_page(tail_start, 64 * 1024).0
        };
        Some((cwd, running, crate::clean_terminal_text(&bytes)))
    }

    /// Clear display scrollback without killing sessions.
    pub fn clear_display(&self) {
        let buffers: Vec<Arc<Mutex<OutputBuffer>>> = self
            .sessions
            .lock()
            .unwrap()
            .values()
            .map(|s| s.buffer.clone())
            .collect();
        for buffer in buffers {
            buffer.lock().unwrap().clear();
        }
    }
}

/// Stop backends in parallel: each stop waits briefly for its
/// shell to exit, and four sequential waits would stall the
/// kill switch path that calls this.
fn stop_backends(backends: Vec<Arc<Backend>>) {
    if backends.len() <= 1 {
        for backend in backends {
            backend.stop();
        }
        return;
    }
    let handles: Vec<_> = backends
        .into_iter()
        .map(|backend| std::thread::spawn(move || backend.stop()))
        .collect();
    for handle in handles {
        let _ = handle.join();
    }
}

// ---------------------------------------------------------------------
// Backends
// ---------------------------------------------------------------------

#[cfg(windows)]
struct WinHandles {
    hpcon: isize,
    input_write: isize,
    process: isize,
    guard: Option<crate::sandbox::JobGuard>,
}

/// Shared ConPTY backend. Handles sit behind an RwLock so a
/// writer can hold a read lock across its blocking WriteFile
/// while stop terminates the shell first and only closes the
/// handles once no writer can still be using them; closing a
/// handle under a blocked writer would risk the value being
/// reused by an unrelated handle. Writes serialize on
/// `write_lock` so two sends cannot interleave, except
/// interrupt, which must not queue behind a blocked send.
#[cfg(windows)]
struct Backend {
    handles: std::sync::RwLock<WinHandles>,
    write_lock: Mutex<()>,
    stopped: std::sync::atomic::AtomicBool,
}

#[cfg(windows)]
unsafe impl Send for Backend {}
#[cfg(windows)]
unsafe impl Sync for Backend {}

#[cfg(windows)]
impl Backend {
    fn spawn(
        cwd: &Path,
        buffer: Arc<Mutex<OutputBuffer>>,
        sandbox_policy: &crate::sandbox::SandboxPolicy,
    ) -> Result<(Backend, Option<u32>), String> {
        use windows::Win32::Foundation::{CloseHandle, HANDLE};
        use windows::Win32::Storage::FileSystem::ReadFile;
        use windows::Win32::System::Console::{ClosePseudoConsole, CreatePseudoConsole, COORD};
        use windows::Win32::System::Pipes::CreatePipe;
        use windows::Win32::System::Threading::{
            DeleteProcThreadAttributeList, InitializeProcThreadAttributeList,
            UpdateProcThreadAttribute, EXTENDED_STARTUPINFO_PRESENT, LPPROC_THREAD_ATTRIBUTE_LIST,
            PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, STARTUPINFOEXW,
        };

        unsafe {
            let mut input_read = HANDLE::default();
            let mut input_write = HANDLE::default();
            CreatePipe(&mut input_read, &mut input_write, None, 0)
                .map_err(|e| format!("CreatePipe input: {e}"))?;
            let mut output_read = HANDLE::default();
            let mut output_write = HANDLE::default();
            CreatePipe(&mut output_read, &mut output_write, None, 0)
                .map_err(|e| format!("CreatePipe output: {e}"))?;

            let hpcon = CreatePseudoConsole(COORD { X: 120, Y: 30 }, input_read, output_write, 0)
                .map_err(|e| format!("CreatePseudoConsole: {e}"))?;
            // The pseudo console duplicates the pipe ends it needs.
            let _ = CloseHandle(input_read);
            let _ = CloseHandle(output_write);

            // Attribute list carrying the pseudo console handle.
            let mut attr_size: usize = 0;
            let _ = InitializeProcThreadAttributeList(None, 1, None, &mut attr_size);
            let mut attr_storage = vec![0u8; attr_size];
            let attr_list =
                LPPROC_THREAD_ATTRIBUTE_LIST(attr_storage.as_mut_ptr() as *mut core::ffi::c_void);
            InitializeProcThreadAttributeList(Some(attr_list), 1, None, &mut attr_size)
                .map_err(|e| format!("InitializeProcThreadAttributeList: {e}"))?;
            UpdateProcThreadAttribute(
                attr_list,
                0,
                PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE as usize,
                Some(hpcon.0 as *const core::ffi::c_void),
                std::mem::size_of::<isize>(),
                None,
                None,
            )
            .map_err(|e| format!("UpdateProcThreadAttribute: {e}"))?;

            let mut startup = STARTUPINFOEXW::default();
            startup.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
            startup.lpAttributeList = attr_list;
            // Force the pseudo console as the child's console: without
            // invalid std handles the shell inherits the agent's
            // handles instead and exits immediately with no output
            // (seen in Windows CI, exit before first prompt).
            startup.StartupInfo.dwFlags = windows::Win32::System::Threading::STARTF_USESTDHANDLES;
            startup.StartupInfo.hStdInput = HANDLE(-1isize as *mut core::ffi::c_void);
            startup.StartupInfo.hStdOutput = HANDLE(-1isize as *mut core::ffi::c_void);
            startup.StartupInfo.hStdError = HANDLE(-1isize as *mut core::ffi::c_void);

            // Sandbox spawn with the ConPTY startup info: job
            // containment and clean env in Approve/Auto, plain
            // only in Turbo. Failure never retries unsandboxed.
            let prepared = match crate::sandbox::PreparedSandbox::prepare(sandbox_policy.clone()) {
                Ok(p) => p,
                Err(e) => {
                    DeleteProcThreadAttributeList(attr_list);
                    ClosePseudoConsole(hpcon);
                    let _ = CloseHandle(input_write);
                    let _ = CloseHandle(output_read);
                    return Err(format!("sandbox prepare: {e}"));
                }
            };
            let mut spec = crate::sandbox::SpawnSpec::new("powershell.exe")
                .args(["-NoLogo", "-NoProfile"])
                .cwd(cwd.to_path_buf());
            // CREATE_NO_WINDOW breaks the pseudoconsole: the
            // ConPTY attribute is the child's console and no
            // window is created for it.
            spec.extra_creation_flags = 0;
            let spawned = prepared.spawn_with_startup(
                &spec,
                &mut startup.StartupInfo,
                EXTENDED_STARTUPINFO_PRESENT.0,
                // ConPTY sample and pre-sandbox code: no handle
                // inheritance, the pseudoconsole attribute is the
                // child's console. Inheriting broke the prompt.
                false,
            );
            DeleteProcThreadAttributeList(attr_list);
            let spawned = match spawned {
                Ok(s) => s,
                Err(e) => {
                    ClosePseudoConsole(hpcon);
                    let _ = CloseHandle(input_write);
                    let _ = CloseHandle(output_read);
                    return Err(format!("CreateProcessW powershell: {e}"));
                }
            };
            let (pid, process_handle, guard, _report) = spawned.into_parts();

            // Reader thread: ConPTY output into the ring buffer.
            let output_handle = output_read.0 as isize;
            std::thread::spawn(move || {
                let handle = HANDLE(output_handle as *mut core::ffi::c_void);
                let mut chunk = [0u8; 8192];
                loop {
                    let mut read: u32 = 0;
                    match ReadFile(handle, Some(&mut chunk), Some(&mut read), None) {
                        Ok(()) if read > 0 => {
                            buffer.lock().unwrap().append(&chunk[..read as usize]);
                        }
                        _ => break,
                    }
                }
                buffer.lock().unwrap().eof = true;
                let _ = CloseHandle(handle);
            });

            Ok((
                Backend {
                    handles: std::sync::RwLock::new(WinHandles {
                        hpcon: hpcon.0,
                        input_write: input_write.0 as isize,
                        process: process_handle,
                        guard,
                    }),
                    write_lock: Mutex::new(()),
                    stopped: std::sync::atomic::AtomicBool::new(false),
                },
                Some(pid),
            ))
        }
    }

    fn write_raw(&self, bytes: &[u8], serialize: bool) -> Result<(), String> {
        use std::sync::atomic::Ordering;
        use windows::Win32::Foundation::HANDLE;
        use windows::Win32::Storage::FileSystem::WriteFile;
        if self.stopped.load(Ordering::SeqCst) {
            return Err("bad_request: terminal session stopped, call term_start".to_string());
        }
        // Interrupt passes serialize=false: if a send is
        // blocked on a full input pipe, Ctrl+C goes around it
        // instead of queueing behind the very input it is
        // meant to interrupt. One byte cannot interleave
        // halfway.
        let _write_guard = if serialize {
            Some(self.write_lock.lock().unwrap())
        } else {
            self.write_lock.try_lock().ok()
        };
        let handles = self.handles.read().unwrap();
        if handles.input_write == 0 || self.stopped.load(Ordering::SeqCst) {
            return Err("bad_request: terminal session stopped, call term_start".to_string());
        }
        unsafe {
            let handle = HANDLE(handles.input_write as *mut core::ffi::c_void);
            // WriteFile may accept part of the buffer; loop
            // until everything is in or the pipe breaks. The
            // read lock is held across the blocking write so
            // stop cannot close the handle underneath it; stop
            // terminates the shell first, which breaks the
            // pipe and ends the write with an error.
            let mut offset = 0;
            while offset < bytes.len() {
                let mut written: u32 = 0;
                WriteFile(handle, Some(&bytes[offset..]), Some(&mut written), None)
                    .map_err(|e| format!("terminal write: {e}"))?;
                if written == 0 {
                    return Err("terminal write: pipe closed".to_string());
                }
                offset += written as usize;
            }
            Ok(())
        }
    }

    fn write_input(&self, text: &str, enter: bool) -> Result<(), String> {
        // One serialized write for text plus Enter, so a
        // concurrent send cannot slip between them.
        if enter {
            let mut bytes = Vec::with_capacity(text.len() + 1);
            bytes.extend_from_slice(text.as_bytes());
            // ConPTY input expects carriage return for Enter.
            bytes.push(b'\r');
            self.write_raw(&bytes, true)
        } else {
            self.write_raw(text.as_bytes(), true)
        }
    }

    fn interrupt(&self) -> Result<(), String> {
        // Ctrl+C as a console input byte; ConPTY turns it into the
        // control event for the foreground command.
        self.write_raw(&[0x03], false)
    }

    fn is_running(&self) -> bool {
        !self.stopped.load(std::sync::atomic::Ordering::SeqCst) && self.exit_code().is_none()
    }

    fn exit_code(&self) -> Option<i32> {
        use windows::Win32::Foundation::HANDLE;
        use windows::Win32::System::Threading::GetExitCodeProcess;
        let handles = self.handles.read().unwrap();
        if handles.process == 0 {
            return Some(-1);
        }
        unsafe {
            let mut code: u32 = 0;
            let handle = HANDLE(handles.process as *mut core::ffi::c_void);
            if GetExitCodeProcess(handle, &mut code).is_err() {
                return Some(-1);
            }
            // STILL_ACTIVE is 259; a shell exiting with exactly 259
            // would look alive, acceptable and standard.
            if code == 259 {
                None
            } else {
                Some(code as i32)
            }
        }
    }

    /// Idempotent. Terminates the shell, waits briefly for it
    /// to exit, then closes handles once no writer holds them.
    /// If a writer is still blocked after the wait, the
    /// handles are leaked on purpose: closing them could let
    /// the values be reused while the writer still targets
    /// them, which is worse than two leaked handles.
    fn stop(&self) {
        use std::sync::atomic::Ordering;
        use windows::Win32::Foundation::{CloseHandle, HANDLE};
        use windows::Win32::System::Console::{ClosePseudoConsole, HPCON};
        use windows::Win32::System::Threading::{TerminateProcess, WaitForSingleObject};
        if self.stopped.swap(true, Ordering::SeqCst) {
            return;
        }
        let (hpcon, process, guard) = {
            let handles = self.handles.read().unwrap();
            (handles.hpcon, handles.process, handles.guard.clone())
        };
        unsafe {
            if let Some(guard) = &guard {
                guard.terminate(1);
            }
            let process_handle = HANDLE(process as *mut core::ffi::c_void);
            if process != 0 {
                let _ = TerminateProcess(process_handle, 1);
            }
            if hpcon != 0 {
                ClosePseudoConsole(HPCON(hpcon));
            }
            if process != 0 {
                // Brief wait so the slot is really free and
                // the exit is observed, not assumed.
                let _ = WaitForSingleObject(process_handle, 2000);
            }
        }
        // Writers blocked on the input pipe error out once
        // the shell and pseudo console are gone; give them a
        // short window to release the read lock.
        let deadline = Instant::now() + Duration::from_millis(500);
        loop {
            match self.handles.try_write() {
                Ok(mut handles) => {
                    unsafe {
                        if handles.input_write != 0 {
                            let _ =
                                CloseHandle(HANDLE(handles.input_write as *mut core::ffi::c_void));
                            handles.input_write = 0;
                        }
                        if handles.process != 0 {
                            let _ = CloseHandle(HANDLE(handles.process as *mut core::ffi::c_void));
                            handles.process = 0;
                        }
                        handles.hpcon = 0;
                        handles.guard = None;
                    }
                    return;
                }
                Err(_) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(_) => return,
            }
        }
    }
}

/// Shared pipe backend (development only). The stdin file is
/// cloned per write so the write itself holds no lock except
/// the per-session write serializer; interrupt skips that
/// serializer when a send is blocked.
#[cfg(not(windows))]
struct Backend {
    child: Mutex<crate::sandbox::SandboxedChild>,
    stdin: Mutex<Option<std::fs::File>>,
    write_lock: Mutex<()>,
    stopped: std::sync::atomic::AtomicBool,
}

#[cfg(not(windows))]
impl Backend {
    fn spawn(
        cwd: &Path,
        buffer: Arc<Mutex<OutputBuffer>>,
        sandbox_policy: &crate::sandbox::SandboxPolicy,
    ) -> Result<(Backend, Option<u32>), String> {
        use std::io::Read;
        let spec = crate::sandbox::SpawnSpec::new("sh")
            .cwd(cwd.to_path_buf())
            .stdin(crate::sandbox::StdioKind::Piped);
        let mut child = crate::sandbox::spawn_sandboxed(sandbox_policy.clone(), &spec)
            .map_err(|e| format!("spawn sh: {e}"))?;
        let pid = child.id();
        let stdin = child.take_stdin().ok_or("no stdin")?;
        for pipe in [
            child
                .take_stdout()
                .map(|p| Box::new(p) as Box<dyn Read + Send>),
            child
                .take_stderr()
                .map(|p| Box::new(p) as Box<dyn Read + Send>),
        ]
        .into_iter()
        .flatten()
        {
            let buffer = buffer.clone();
            std::thread::spawn(move || {
                let mut pipe = pipe;
                let mut chunk = [0u8; 8192];
                loop {
                    match pipe.read(&mut chunk) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => buffer.lock().unwrap().append(&chunk[..n]),
                    }
                }
                buffer.lock().unwrap().eof = true;
            });
        }
        Ok((
            Backend {
                child: Mutex::new(child),
                stdin: Mutex::new(Some(stdin)),
                write_lock: Mutex::new(()),
                stopped: std::sync::atomic::AtomicBool::new(false),
            },
            Some(pid),
        ))
    }

    fn stdin_clone(&self) -> Result<std::fs::File, String> {
        if self.stopped.load(std::sync::atomic::Ordering::SeqCst) {
            return Err("bad_request: terminal session stopped, call term_start".to_string());
        }
        let stdin = self.stdin.lock().unwrap();
        match stdin.as_ref() {
            Some(file) => file.try_clone().map_err(|e| format!("terminal write: {e}")),
            None => Err("bad_request: terminal session stopped, call term_start".to_string()),
        }
    }

    fn write_input(&self, text: &str, enter: bool) -> Result<(), String> {
        use std::io::Write;
        let _write_guard = self.write_lock.lock().unwrap();
        let mut stdin = self.stdin_clone()?;
        stdin
            .write_all(text.as_bytes())
            .map_err(|e| format!("terminal write: {e}"))?;
        if enter {
            stdin
                .write_all(b"\n")
                .map_err(|e| format!("terminal write: {e}"))?;
        }
        stdin.flush().map_err(|e| e.to_string())
    }

    fn interrupt(&self) -> Result<(), String> {
        // Development backend only: SIGINT to the shell process.
        if self.stopped.load(std::sync::atomic::Ordering::SeqCst) {
            return Err("bad_request: terminal session stopped".to_string());
        }
        let pid = self.child.lock().unwrap().id();
        let _ = std::process::Command::new("kill")
            .args(["-INT", &pid.to_string()])
            .status();
        Ok(())
    }

    fn is_running(&self) -> bool {
        !self.stopped.load(std::sync::atomic::Ordering::SeqCst)
            && matches!(self.child.lock().unwrap().try_wait(), Ok(None))
    }

    fn exit_code(&self) -> Option<i32> {
        match self.child.lock().unwrap().try_wait() {
            Ok(Some(status)) => status.code().or(Some(-1)),
            _ => None,
        }
    }

    /// Idempotent. Closes stdin, kills the shell and waits
    /// briefly for the exit, releasing the child lock between
    /// polls so status calls are not stalled by the wait.
    fn stop(&self) {
        if self.stopped.swap(true, std::sync::atomic::Ordering::SeqCst) {
            return;
        }
        drop(self.stdin.lock().unwrap().take());
        {
            let mut child = self.child.lock().unwrap();
            let _ = child.kill();
        }
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            {
                let mut child = self.child.lock().unwrap();
                match child.try_wait() {
                    Ok(Some(_)) | Err(_) => return,
                    Ok(None) => {}
                }
            }
            if Instant::now() >= deadline {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn buffer_offsets_and_truncation() {
        let mut buffer = OutputBuffer::new(8);
        buffer.append(b"hello ");
        let (bytes, next, truncated) = buffer.read(0);
        assert_eq!(bytes, b"hello ");
        assert_eq!(next, 6);
        assert!(!truncated);
        buffer.append(b"world!!");
        // Cap 8: oldest bytes fell off, base moved.
        let (bytes, next, truncated) = buffer.read(0);
        assert!(truncated);
        assert_eq!(next, 13);
        assert_eq!(bytes.len(), 8);
        let (bytes, _, truncated) = buffer.read(13);
        assert!(bytes.is_empty());
        assert!(!truncated);
        buffer.clear();
        let (bytes, next, _) = buffer.read(13);
        assert!(bytes.is_empty());
        assert_eq!(next, 13);
    }

    fn wait_for(manager: &SessionManager, offset: u64, needle: &str) -> (u64, String) {
        wait_for_polls(manager, offset, needle, 150)
    }

    fn wait_for_polls(
        manager: &SessionManager,
        mut offset: u64,
        needle: &str,
        polls: usize,
    ) -> (u64, String) {
        let mut seen = String::new();
        for _ in 0..polls {
            let value = manager.read(DEFAULT_SESSION, offset, 200).unwrap();
            offset = value["next_offset"].as_u64().unwrap();
            seen.push_str(value["output"].as_str().unwrap());
            if seen.contains(needle) {
                break;
            }
        }
        (offset, seen)
    }

    #[test]
    fn session_persists_state_and_answers_prompt() {
        // Runs on the dev pipe backend locally and on ConPTY in
        // Windows CI: same assertions, shell syntax differs.
        let _guard = crate::SHELL_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let manager = SessionManager::new();
        let cwd = std::env::current_dir().unwrap();
        manager
            .start(
                DEFAULT_SESSION,
                &cwd,
                &crate::sandbox::SandboxPolicy::new(crate::sandbox::SandboxLevel::Off),
            )
            .unwrap();
        // Wait for the shell to be ready before typing: input sent
        // during PowerShell startup can be dropped by ConPTY.
        #[cfg(windows)]
        let (mut offset, _) = wait_for(&manager, 0, "PS ");
        #[cfg(not(windows))]
        let mut offset = 0;
        #[cfg(windows)]
        {
            manager.send(DEFAULT_SESSION, "$x = 41", true).unwrap();
            let (next, _) = wait_for(&manager, offset, "PS ");
            offset = next;
            manager
                .send(DEFAULT_SESSION, "Write-Output ($x + 1)", true)
                .unwrap();
        }
        #[cfg(not(windows))]
        {
            manager.send(DEFAULT_SESSION, "x=41", true).unwrap();
            manager
                .send(DEFAULT_SESSION, "echo $((x + 1))", true)
                .unwrap();
        }
        let (_, seen) = wait_for(&manager, offset, "42");
        assert!(seen.contains("42"), "session output: {seen}");
        manager.stop(DEFAULT_SESSION);
        assert!(!manager.is_running());
    }

    #[cfg(windows)]
    #[test]
    fn conpty_prompt_and_interrupt() {
        let _guard = crate::SHELL_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let manager = SessionManager::new();
        let cwd = std::env::current_dir().unwrap();
        manager
            .start(
                DEFAULT_SESSION,
                &cwd,
                &crate::sandbox::SandboxPolicy::new(crate::sandbox::SandboxLevel::Off),
            )
            .unwrap();
        let (offset, _) = wait_for(&manager, 0, "PS ");
        // Interactive prompt answered through term_send. The marker
        // is computed, so the echoed input line cannot fake success.
        manager
            .send(
                DEFAULT_SESSION,
                "$a = Read-Host 'answer'; Write-Output ('got:' + $a)",
                true,
            )
            .unwrap();
        let (offset, seen) = wait_for(&manager, offset, "answer");
        assert!(seen.contains("answer"), "prompt output: {seen}");
        // The answer can land before Read-Host is actually reading
        // on a loaded runner; resend until the marker appears.
        let mut offset = offset;
        let mut seen = String::new();
        for _ in 0..4 {
            manager.send(DEFAULT_SESSION, "yes", true).unwrap();
            let (next, chunk) = wait_for_polls(&manager, offset, "got:yes", 50);
            offset = next;
            seen.push_str(&chunk);
            if seen.contains("got:yes") {
                break;
            }
        }
        assert!(seen.contains("got:yes"), "prompt answer output: {seen}");
        // Interrupt a sleep, then the shell must answer again.
        manager
            .send(DEFAULT_SESSION, "Start-Sleep -Seconds 30", true)
            .unwrap();
        std::thread::sleep(Duration::from_millis(1000));
        // Ctrl+C can land before the sleep starts on a slow runner;
        // retry until the prompt comes back.
        for _ in 0..12 {
            manager.interrupt(DEFAULT_SESSION).unwrap();
            let (next, seen) = wait_for_polls(&manager, offset, "PS ", 25);
            offset = next;
            if seen.contains("PS ") {
                break;
            }
        }
        // The shell can still be settling after Ctrl+C on a loaded
        // runner; resend until it answers.
        let mut seen = String::new();
        for _ in 0..4 {
            manager
                .send(DEFAULT_SESSION, "Write-Output ('al' + 'ive')", true)
                .unwrap();
            let (next, chunk) = wait_for_polls(&manager, offset, "alive", 50);
            offset = next;
            seen.push_str(&chunk);
            if seen.contains("alive") {
                break;
            }
        }
        assert!(seen.contains("alive"), "after interrupt: {seen}");
        manager.stop(DEFAULT_SESSION);
    }

    #[test]
    fn buffer_read_pages_with_cursor() {
        let mut buffer = OutputBuffer::new(1024);
        buffer.append(b"0123456789");
        let (bytes, next, truncated, has_more) = buffer.read_page(0, 4);
        assert_eq!(bytes, b"0123");
        assert_eq!(next, 4);
        assert!(!truncated);
        assert!(has_more);
        let (bytes, next, _, has_more) = buffer.read_page(next, 4);
        assert_eq!(bytes, b"4567");
        assert_eq!(next, 8);
        assert!(has_more);
        let (bytes, next, _, has_more) = buffer.read_page(next, 4);
        assert_eq!(bytes, b"89");
        assert_eq!(next, 10);
        assert!(!has_more);
        // A page behind the ring base starts at the base and
        // still pages from there.
        let mut buffer = OutputBuffer::new(4);
        buffer.append(b"abcdefgh");
        let (bytes, next, truncated, has_more) = buffer.read_page(0, 2);
        assert!(truncated);
        assert_eq!(bytes, b"ef");
        assert_eq!(next, 6);
        assert!(has_more);
    }

    #[test]
    fn stop_frees_the_slot_and_restart_works() {
        let _guard = crate::SHELL_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let manager = SessionManager::new();
        let cwd = std::env::current_dir().unwrap();
        let policy = crate::sandbox::SandboxPolicy::new(crate::sandbox::SandboxLevel::Off);
        manager.start(DEFAULT_SESSION, &cwd, &policy).unwrap();
        manager.stop(DEFAULT_SESSION);
        // Freed from the map, not just marked stopped.
        let status = manager.status(DEFAULT_SESSION);
        assert_eq!(status["state"], "none");
        assert_eq!(status["sessions"].as_array().unwrap().len(), 0);
        assert!(manager.read(DEFAULT_SESSION, 0, 0).is_err());
        // The slot is reusable at once.
        manager.start(DEFAULT_SESSION, &cwd, &policy).unwrap();
        assert!(manager.status(DEFAULT_SESSION)["running"]
            .as_bool()
            .unwrap());
        manager.stop_all();
        assert_eq!(
            manager.status(DEFAULT_SESSION)["sessions"]
                .as_array()
                .unwrap()
                .len(),
            0
        );
    }

    #[test]
    fn invalidate_stale_sessions_stops_only_mismatched_policy() {
        let _guard = crate::SHELL_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let manager = SessionManager::new();
        let cwd = std::env::current_dir().unwrap();
        let off = crate::sandbox::SandboxPolicy::new(crate::sandbox::SandboxLevel::Off);
        manager.start(DEFAULT_SESSION, &cwd, &off).unwrap();
        // Same policy: session keeps running.
        assert_eq!(manager.invalidate_stale_sessions(&off), 0);
        assert!(manager.is_running());
        // A stricter policy retires the shell spawned under
        // the old one.
        let level1 = crate::sandbox::SandboxPolicy::new(crate::sandbox::SandboxLevel::Level1);
        assert_eq!(manager.invalidate_stale_sessions(&level1), 1);
        assert!(!manager.is_running());
        assert_eq!(manager.status(DEFAULT_SESSION)["state"], "none");
    }

    #[test]
    fn named_sessions_are_independent() {
        assert!(valid_session_name("build-1"));
        assert!(!valid_session_name(""));
        assert!(!valid_session_name("../evil"));
        assert!(!valid_session_name("a b"));
        let _guard = crate::SHELL_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let manager = SessionManager::new();
        let cwd = std::env::current_dir().unwrap();
        manager
            .start(
                "one",
                &cwd,
                &crate::sandbox::SandboxPolicy::new(crate::sandbox::SandboxLevel::Off),
            )
            .unwrap();
        manager
            .start(
                "two",
                &cwd,
                &crate::sandbox::SandboxPolicy::new(crate::sandbox::SandboxLevel::Off),
            )
            .unwrap();
        assert!(manager
            .start(
                "one",
                &cwd,
                &crate::sandbox::SandboxPolicy::new(crate::sandbox::SandboxLevel::Off)
            )
            .is_err());
        let status = manager.status("one");
        assert_eq!(status["sessions"].as_array().unwrap().len(), 2);
        manager.stop("one");
        assert!(manager.status("two")["running"].as_bool().unwrap());
        manager.stop_all();
        assert!(!manager.is_running());
    }
}
