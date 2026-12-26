//! Background jobs and the process list.
//!
//! A job is a PowerShell command (sh on dev builds) started detached
//! from the request: job_start returns at once, output is retained in
//! memory with the same paging as command_output, job_status and
//! job_output poll it, job_cancel kills the process tree. There is
//! no lifetime cap; cancel is the stop. Jobs die with the agent and
//! never survive a restart. Output is memory only, never persisted,
//! and the persisted log carries the command line like run_command,
//! never output content.

use crate::files;
use std::collections::HashMap;
use std::io::Read;
use std::path::Path;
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
    state: Mutex<JobState>,
}

pub struct JobManager {
    jobs: Mutex<HashMap<u64, Arc<Job>>>,
    next_id: Mutex<u64>,
}

impl JobManager {
    pub fn new() -> Self {
        JobManager {
            jobs: Mutex::new(HashMap::new()),
            next_id: Mutex::new(1),
        }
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
    ) -> Result<serde_json::Value, String> {
        {
            let jobs = self.jobs.lock().unwrap();
            let running = jobs
                .values()
                .filter(|j| j.state.lock().unwrap().running)
                .count();
            if running >= MAX_RUNNING_JOBS {
                return Err(format!(
                    "bad_request: {MAX_RUNNING_JOBS} jobs already running, cancel one first"
                ));
            }
        }
        #[cfg(windows)]
        let mut cmd = {
            let mut c = Command::new(crate::files::shell_program());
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
        let pid = child.id();
        let id = {
            let mut next = self.next_id.lock().unwrap();
            let id = *next;
            *next += 1;
            id
        };
        let job = Arc::new(Job {
            id,
            pid,
            command: command.to_string(),
            cwd: cwd.to_string_lossy().to_string(),
            started: Instant::now(),
            state: Mutex::new(JobState {
                running: true,
                exit_code: None,
                cancelled: false,
                duration: None,
                stdout: Vec::new(),
                stderr: Vec::new(),
                stdout_total: 0,
                stderr_total: 0,
            }),
        });
        if let Some(pipe) = child.stdout.take() {
            drain(pipe, false, job.clone(), sink.clone());
        }
        if let Some(pipe) = child.stderr.take() {
            drain(pipe, true, job.clone(), sink);
        }
        {
            let job = job.clone();
            std::thread::spawn(move || {
                let status = child.wait().ok();
                let exit_code = status.and_then(|s| s.code());
                {
                    let mut state = job.state.lock().unwrap();
                    state.running = false;
                    state.exit_code = exit_code;
                    state.duration = Some(job.started.elapsed());
                }
                if let Some(on_finish) = on_finish {
                    on_finish(exit_code);
                }
            });
        }
        let mut jobs = self.jobs.lock().unwrap();
        jobs.insert(id, job);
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
        Ok(serde_json::json!({
            "job_id": id,
            "pid": pid,
            "running": true,
        }))
    }

    fn get(&self, id: u64) -> Result<Arc<Job>, String> {
        self.jobs
            .lock()
            .unwrap()
            .get(&id)
            .cloned()
            .ok_or_else(|| format!("bad_request: no job {id} (jobs die with the agent)"))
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
        }
        Ok(page)
    }

    /// Cancel kills the process tree of a job this agent started.
    /// There is no way to name a foreign pid here; kill_process is
    /// the separate, approval-gated tool for that.
    pub fn cancel(&self, id: u64) -> Result<serde_json::Value, String> {
        let job = self.get(id)?;
        {
            let mut state = job.state.lock().unwrap();
            if !state.running {
                return Ok(status_json(&job));
            }
            state.cancelled = true;
        }
        kill_tree(job.pid);
        Ok(serde_json::json!({
            "job_id": job.id,
            "pid": job.pid,
            "cancelled": true,
        }))
    }

    /// Kill switch and Observe: every running job stops.
    pub fn cancel_all(&self) {
        let jobs: Vec<Arc<Job>> = self.jobs.lock().unwrap().values().cloned().collect();
        for job in jobs {
            let running = {
                let mut state = job.state.lock().unwrap();
                if state.running {
                    state.cancelled = true;
                }
                state.running
            };
            if running {
                kill_tree(job.pid);
            }
        }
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
        "exit_code": state.exit_code,
        "cancelled": state.cancelled,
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

fn kill_tree(pid: u32) {
    #[cfg(windows)]
    {
        let _ = Command::new("taskkill.exe")
            .args(["/PID", &pid.to_string(), "/T", "/F"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    #[cfg(not(windows))]
    {
        // Children first, then the process itself. No negative-pid
        // group kill: procps kill signal parsing makes it unsafe.
        let _ = Command::new("pkill")
            .args(["-TERM", "-P", &pid.to_string()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        let _ = Command::new("kill")
            .args(["-TERM", &pid.to_string()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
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
        let mem = |p: &serde_json::Value| p.get("memory_bytes").and_then(|m| m.as_u64()).unwrap_or(0);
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
    let output = Command::new(crate::files::shell_program())
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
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
    kill_tree(pid);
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
        let _guard = crate::SHELL_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let manager = JobManager::new();
        let cwd = std::env::current_dir().unwrap();
        #[cfg(windows)]
        let command = "Write-Output hello-job; Write-Output second";
        #[cfg(not(windows))]
        let command = "echo hello-job; echo second";
        let started = manager.start(command, &cwd, None, None).unwrap();
        let id = started["job_id"].as_u64().unwrap();
        assert!(started["pid"].as_u64().unwrap() > 0);
        let status = wait_done(&manager, id);
        assert_eq!(status["exit_code"].as_i64(), Some(0));
        assert_eq!(status["cancelled"].as_bool(), Some(false));
        let page = manager.output(id, 0, Some(5)).unwrap();
        assert_eq!(page["stdout"].as_str(), Some("hello"));
        assert!(page["next_output_offset"].as_u64().is_some());
        let rest = manager
            .output(id, page["next_output_offset"].as_u64().unwrap() as usize, None)
            .unwrap();
        assert!(rest["stdout"].as_str().unwrap().contains("second"));
        assert!(manager.status(9999).is_err());
    }

    #[test]
    fn job_cancel_kills_tree() {
        let _guard = crate::SHELL_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let manager = JobManager::new();
        let cwd = std::env::current_dir().unwrap();
        #[cfg(windows)]
        let command = "Start-Sleep -Seconds 60";
        #[cfg(not(windows))]
        let command = "sleep 60";
        let started = manager.start(command, &cwd, None, None).unwrap();
        let id = started["job_id"].as_u64().unwrap();
        std::thread::sleep(Duration::from_millis(300));
        let cancelled = manager.cancel(id).unwrap();
        assert_eq!(cancelled["cancelled"].as_bool(), Some(true));
        let status = wait_done(&manager, id);
        assert_eq!(status["cancelled"].as_bool(), Some(true));
    }

    #[test]
    fn process_list_shape_and_filter() {
        let _guard = crate::SHELL_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let all = list_processes("", 5).unwrap();
        assert!(all["total"].as_u64().unwrap() > 0);
        let first = &all["processes"][0];
        assert!(first["pid"].as_u64().unwrap() > 0);
        assert!(first["name"].is_string());
        assert!(first["memory_bytes"].is_u64());
        let none = list_processes("no-such-process-xyzzy", 5).unwrap();
        assert_eq!(none["total"].as_u64(), Some(0));
    }

    #[test]
    fn kill_process_refuses_self_and_system() {
        assert!(kill_process(0).is_err());
        assert!(kill_process(4).is_err());
        assert!(kill_process(std::process::id()).is_err());
    }
}
