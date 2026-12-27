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

    /// Bytes from `offset` to the end. Returns (bytes, next_offset,
    /// truncated): truncated means offset had already fallen off the
    /// ring, so the answer starts at the oldest byte still kept.
    fn read(&self, offset: u64) -> (Vec<u8>, u64, bool) {
        if offset >= self.total {
            return (Vec::new(), self.total, false);
        }
        let truncated = offset < self.base;
        let start = offset.max(self.base);
        let skip = (start - self.base) as usize;
        let bytes: Vec<u8> = self.data.iter().skip(skip).copied().collect();
        (bytes, self.total, truncated)
    }

    /// Display clear: drop kept bytes, keep absolute offsets moving.
    fn clear(&mut self) {
        self.data.clear();
        self.base = self.total;
    }
}

struct Session {
    buffer: Arc<Mutex<OutputBuffer>>,
    backend: Option<Backend>,
    cwd: String,
    started: Instant,
    pid: Option<u32>,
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

    fn session_running(session: &Session) -> bool {
        session
            .backend
            .as_ref()
            .map(|b| b.is_running())
            .unwrap_or(false)
    }

    pub fn is_running(&self) -> bool {
        self.sessions
            .lock()
            .unwrap()
            .values()
            .any(Self::session_running)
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
        let mut sessions = self.sessions.lock().unwrap();
        if let Some(existing) = sessions.get(name) {
            if Self::session_running(existing) {
                return Err(format!(
                    "bad_request: terminal session '{name}' already running, use term_stop first"
                ));
            }
        } else if sessions.len() >= MAX_SESSIONS {
            return Err(format!(
                "bad_request: at most {MAX_SESSIONS} terminal sessions, stop one first"
            ));
        }
        let buffer = Arc::new(Mutex::new(OutputBuffer::new(SESSION_BUFFER_CAP)));
        let (backend, pid) = Backend::spawn(cwd, buffer.clone(), sandbox_policy)?;
        sessions.insert(
            name.to_string(),
            Session {
                buffer,
                backend: Some(backend),
                cwd: cwd.to_string_lossy().to_string(),
                started: Instant::now(),
                pid,
            },
        );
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
        let mut sessions = self.sessions.lock().unwrap();
        let Some(session) = sessions.get_mut(name) else {
            return Err(format!(
                "bad_request: no terminal session '{name}', call term_start first"
            ));
        };
        let Some(backend) = session.backend.as_mut() else {
            return Err("bad_request: terminal session stopped, call term_start".to_string());
        };
        if !backend.is_running() {
            return Err("bad_request: terminal session exited, call term_start".to_string());
        }
        backend.write_input(text, enter)?;
        Ok(serde_json::json!({"ok": true, "name": name, "chars": text.chars().count()}))
    }

    pub fn read(&self, name: &str, offset: u64, wait_ms: u64) -> Result<serde_json::Value, String> {
        let deadline = Instant::now() + Duration::from_millis(wait_ms.min(10_000));
        loop {
            let (value, has_new, running) = {
                let sessions = self.sessions.lock().unwrap();
                let Some(session) = sessions.get(name) else {
                    return Err(format!(
                        "bad_request: no terminal session '{name}', call term_start first"
                    ));
                };
                let buffer = session.buffer.lock().unwrap();
                let (bytes, next, truncated) = buffer.read(offset);
                let running = Self::session_running(session);
                let exit_code = session.backend.as_ref().and_then(|b| b.exit_code());
                let value = serde_json::json!({
                    "name": name,
                    // ANSI stripped consistently, same as the dashboard.
                    // Offsets count raw stream bytes, so the cursor is
                    // stable even though the text is cleaned.
                    "output": crate::clean_terminal_text(&bytes),
                    "next_offset": next,
                    "base_offset": buffer.base,
                    "truncated": truncated,
                    "running": running,
                    "exit_code": exit_code,
                });
                (value, !bytes.is_empty(), running)
            };
            if has_new || !running || Instant::now() >= deadline {
                return Ok(value);
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    pub fn interrupt(&self, name: &str) -> Result<serde_json::Value, String> {
        let mut sessions = self.sessions.lock().unwrap();
        let Some(session) = sessions.get_mut(name) else {
            return Err(format!("bad_request: no terminal session '{name}'"));
        };
        let Some(backend) = session.backend.as_mut() else {
            return Err("bad_request: terminal session stopped".to_string());
        };
        backend.interrupt()?;
        Ok(serde_json::json!({"ok": true, "name": name}))
    }

    pub fn stop(&self, name: &str) -> serde_json::Value {
        let mut sessions = self.sessions.lock().unwrap();
        if let Some(session) = sessions.get_mut(name) {
            if let Some(backend) = session.backend.take() {
                backend.stop();
            }
        }
        serde_json::json!({"ok": true, "name": name, "running": false})
    }

    /// Kill switch and Observe transition: every session stops.
    pub fn stop_all(&self) {
        let mut sessions = self.sessions.lock().unwrap();
        for session in sessions.values_mut() {
            if let Some(backend) = session.backend.take() {
                backend.stop();
            }
        }
    }

    fn session_status(name: &str, session: &Session) -> serde_json::Value {
        let running = Self::session_running(session);
        let buffer = session.buffer.lock().unwrap();
        serde_json::json!({
            "name": name,
            "running": running,
            "state": if running { "running" } else { "exited" },
            "cwd": session.cwd,
            "pid": session.pid,
            "exit_code": session.backend.as_ref().and_then(|b| b.exit_code()),
            "next_offset": buffer.total,
            "base_offset": buffer.base,
            "uptime_secs": session.started.elapsed().as_secs(),
        })
    }

    pub fn status(&self, name: &str) -> serde_json::Value {
        let sessions = self.sessions.lock().unwrap();
        let mut names: Vec<&String> = sessions.keys().collect();
        names.sort();
        let list: Vec<serde_json::Value> = names
            .iter()
            .map(|n| Self::session_status(n, &sessions[*n]))
            .collect();
        match sessions.get(name) {
            None => serde_json::json!({
                "name": name, "running": false, "state": "none", "sessions": list
            }),
            Some(session) => {
                let mut value = Self::session_status(name, session);
                value["sessions"] = serde_json::json!(list);
                value
            }
        }
    }

    /// Snapshot for the dashboard Terminal panel: (cwd, running,
    /// cleaned output tail) of the default session, else any
    /// running one. Display only, never leaves localhost.
    pub fn dashboard_snapshot(&self) -> Option<(String, bool, String)> {
        let sessions = self.sessions.lock().unwrap();
        let session = sessions
            .get(DEFAULT_SESSION)
            .or_else(|| sessions.values().find(|s| Self::session_running(s)))
            .or_else(|| sessions.values().next())?;
        let running = Self::session_running(session);
        let buffer = session.buffer.lock().unwrap();
        let tail_start = buffer.total.saturating_sub(64 * 1024);
        let (bytes, _, _) = buffer.read(tail_start);
        Some((
            session.cwd.clone(),
            running,
            crate::clean_terminal_text(&bytes),
        ))
    }

    /// Clear display scrollback without killing sessions.
    pub fn clear_display(&self) {
        for session in self.sessions.lock().unwrap().values() {
            session.buffer.lock().unwrap().clear();
        }
    }
}

// ---------------------------------------------------------------------
// Backends
// ---------------------------------------------------------------------

#[cfg(windows)]
struct Backend {
    hpcon: isize,
    input_write: isize,
    process: isize,
    guard: Option<crate::sandbox::JobGuard>,
}

#[cfg(windows)]
unsafe impl Send for Backend {}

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
            let spec = crate::sandbox::SpawnSpec::new("powershell.exe")
                .args(["-NoLogo", "-NoProfile"])
                .cwd(cwd.to_path_buf());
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
                    hpcon: hpcon.0,
                    input_write: input_write.0 as isize,
                    process: process_handle,
                    guard,
                },
                Some(pid),
            ))
        }
    }

    fn write_raw(&mut self, bytes: &[u8]) -> Result<(), String> {
        use windows::Win32::Foundation::HANDLE;
        use windows::Win32::Storage::FileSystem::WriteFile;
        unsafe {
            let handle = HANDLE(self.input_write as *mut core::ffi::c_void);
            let mut written: u32 = 0;
            WriteFile(handle, Some(bytes), Some(&mut written), None)
                .map_err(|e| format!("terminal write: {e}"))
        }
    }

    fn write_input(&mut self, text: &str, enter: bool) -> Result<(), String> {
        self.write_raw(text.as_bytes())?;
        if enter {
            // ConPTY input expects carriage return for Enter.
            self.write_raw(b"\r")?;
        }
        Ok(())
    }

    fn interrupt(&mut self) -> Result<(), String> {
        // Ctrl+C as a console input byte; ConPTY turns it into the
        // control event for the foreground command.
        self.write_raw(&[0x03])
    }

    fn is_running(&self) -> bool {
        self.exit_code().is_none()
    }

    fn exit_code(&self) -> Option<i32> {
        use windows::Win32::Foundation::HANDLE;
        use windows::Win32::System::Threading::GetExitCodeProcess;
        unsafe {
            let mut code: u32 = 0;
            let handle = HANDLE(self.process as *mut core::ffi::c_void);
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

    fn stop(self) {
        use windows::Win32::Foundation::HANDLE;
        use windows::Win32::System::Console::{ClosePseudoConsole, HPCON};
        use windows::Win32::System::Threading::TerminateProcess;
        unsafe {
            if let Some(guard) = &self.guard {
                guard.terminate(1);
            }
            let process = HANDLE(self.process as *mut core::ffi::c_void);
            let _ = TerminateProcess(process, 1);
            ClosePseudoConsole(HPCON(self.hpcon));
            let _ = windows::Win32::Foundation::CloseHandle(HANDLE(
                self.input_write as *mut core::ffi::c_void,
            ));
            let _ = windows::Win32::Foundation::CloseHandle(process);
        }
    }
}

#[cfg(not(windows))]
struct Backend {
    child: Mutex<crate::sandbox::SandboxedChild>,
    stdin: std::fs::File,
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
                stdin,
            },
            Some(pid),
        ))
    }

    fn write_input(&mut self, text: &str, enter: bool) -> Result<(), String> {
        use std::io::Write;
        self.stdin
            .write_all(text.as_bytes())
            .map_err(|e| format!("terminal write: {e}"))?;
        if enter {
            self.stdin
                .write_all(b"\n")
                .map_err(|e| format!("terminal write: {e}"))?;
        }
        self.stdin.flush().map_err(|e| e.to_string())
    }

    fn interrupt(&mut self) -> Result<(), String> {
        // Development backend only: SIGINT to the shell process.
        let _ = std::process::Command::new("kill")
            .args(["-INT", &self.child.lock().unwrap().id().to_string()])
            .status();
        Ok(())
    }

    fn is_running(&self) -> bool {
        matches!(self.child.lock().unwrap().try_wait(), Ok(None))
    }

    fn exit_code(&self) -> Option<i32> {
        match self.child.lock().unwrap().try_wait() {
            Ok(Some(status)) => status.code().or(Some(-1)),
            _ => None,
        }
    }

    fn stop(self) {
        let mut child = self.child.lock().unwrap();
        let _ = child.kill();
        let _ = child.wait();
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
        let mut offset = offset;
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
