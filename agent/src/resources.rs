//! Cheap host resource snapshot for health and the dashboard:
//! CPU percent from two GetSystemTimes samples, physical memory
//! from GlobalMemoryStatusEx, free space on the system drive from
//! GetDiskFreeSpaceExW, and agent uptime. Read-only counters, no
//! process or file content, nothing that widens access. Fields
//! are null when the OS call fails or off Windows, never guessed.

use serde::Serialize;

#[derive(Serialize, Clone, Copy)]
pub struct Resources {
    /// Whole-machine CPU load since the previous sample. Null on
    /// the first sample after start: one reading has no delta.
    pub cpu_percent: Option<f64>,
    pub memory_used_bytes: Option<u64>,
    pub memory_total_bytes: Option<u64>,
    pub disk_free_bytes: Option<u64>,
    pub disk_total_bytes: Option<u64>,
    pub agent_uptime_secs: u64,
}

pub fn snapshot(agent_uptime_secs: u64) -> Resources {
    #[cfg(windows)]
    {
        windows_snapshot(agent_uptime_secs)
    }
    #[cfg(not(windows))]
    {
        Resources {
            cpu_percent: None,
            memory_used_bytes: None,
            memory_total_bytes: None,
            disk_free_bytes: None,
            disk_total_bytes: None,
            agent_uptime_secs,
        }
    }
}

/// One line for the dashboard header, same numbers as health.
pub fn dashboard_line(r: &Resources) -> String {
    fn gb(bytes: Option<u64>) -> String {
        match bytes {
            Some(b) => format!("{:.1} GB", b as f64 / 1_073_741_824.0),
            None => "?".to_string(),
        }
    }
    let cpu = match r.cpu_percent {
        Some(p) => format!("{p:.0}%"),
        None => "sampling".to_string(),
    };
    let uptime = if r.agent_uptime_secs >= 3600 {
        format!(
            "{}h {}m",
            r.agent_uptime_secs / 3600,
            (r.agent_uptime_secs % 3600) / 60
        )
    } else if r.agent_uptime_secs >= 60 {
        format!("{}m", r.agent_uptime_secs / 60)
    } else {
        format!("{}s", r.agent_uptime_secs)
    };
    format!(
        "CPU {cpu} - RAM {} / {} - disk free {} - agent up {uptime}",
        gb(r.memory_used_bytes),
        gb(r.memory_total_bytes),
        gb(r.disk_free_bytes)
    )
}

/// CPU percent from idle and total tick deltas. Kernel time
/// includes idle, so total is kernel plus user.
#[cfg(any(windows, test))]
pub fn cpu_percent(idle_delta: u64, kernel_delta: u64, user_delta: u64) -> Option<f64> {
    let total = kernel_delta.saturating_add(user_delta);
    if total == 0 {
        return None;
    }
    let busy = total.saturating_sub(idle_delta.min(total));
    Some((busy as f64 * 100.0 / total as f64).clamp(0.0, 100.0))
}

#[cfg(windows)]
fn windows_snapshot(agent_uptime_secs: u64) -> Resources {
    use std::sync::Mutex;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::FILETIME;
    use windows::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;
    use windows::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
    use windows::Win32::System::Threading::GetSystemTimes;

    fn ticks(t: FILETIME) -> u64 {
        ((t.dwHighDateTime as u64) << 32) | t.dwLowDateTime as u64
    }

    // Previous (idle, kernel, user, last computed percent). The
    // dashboard polls every few seconds, health whenever the
    // agent asks; deltas under 100 ms of ticks reuse the last
    // value instead of dividing noise.
    type CpuSample = (u64, u64, u64, Option<f64>);
    static PREV: Mutex<Option<CpuSample>> = Mutex::new(None);
    let cpu = unsafe {
        let (mut idle, mut kernel, mut user) = (
            FILETIME::default(),
            FILETIME::default(),
            FILETIME::default(),
        );
        if GetSystemTimes(Some(&mut idle), Some(&mut kernel), Some(&mut user)).is_ok() {
            let now = (ticks(idle), ticks(kernel), ticks(user));
            let mut prev = PREV.lock().unwrap();
            let value = match *prev {
                Some((pi, pk, pu, last)) => {
                    let total_delta = now.1.saturating_sub(pk) + now.2.saturating_sub(pu);
                    // FILETIME ticks are 100 ns; 1_000_000 ticks is 100 ms.
                    if total_delta < 1_000_000 {
                        last
                    } else {
                        cpu_percent(
                            now.0.saturating_sub(pi),
                            now.1.saturating_sub(pk),
                            now.2.saturating_sub(pu),
                        )
                    }
                }
                None => None,
            };
            *prev = Some((now.0, now.1, now.2, value));
            value
        } else {
            None
        }
    };

    let (memory_used_bytes, memory_total_bytes) = unsafe {
        let mut status = MEMORYSTATUSEX {
            dwLength: std::mem::size_of::<MEMORYSTATUSEX>() as u32,
            ..Default::default()
        };
        if GlobalMemoryStatusEx(&mut status).is_ok() && status.ullTotalPhys > 0 {
            (
                Some(status.ullTotalPhys.saturating_sub(status.ullAvailPhys)),
                Some(status.ullTotalPhys),
            )
        } else {
            (None, None)
        }
    };

    // System drive root, for example C:\ from SystemDrive=C:.
    let drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_string());
    let root: Vec<u16> = format!("{drive}\\").encode_utf16().chain([0]).collect();
    let (disk_free_bytes, disk_total_bytes) = unsafe {
        let (mut free, mut total) = (0u64, 0u64);
        if GetDiskFreeSpaceExW(
            PCWSTR(root.as_ptr()),
            Some(&mut free),
            Some(&mut total),
            None,
        )
        .is_ok()
        {
            (Some(free), Some(total))
        } else {
            (None, None)
        }
    };

    Resources {
        cpu_percent: cpu,
        memory_used_bytes,
        memory_total_bytes,
        disk_free_bytes,
        disk_total_bytes,
        agent_uptime_secs,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpu_percent_math() {
        assert_eq!(cpu_percent(50, 60, 40), Some(50.0));
        assert_eq!(cpu_percent(0, 60, 40), Some(100.0));
        assert_eq!(cpu_percent(100, 60, 40), Some(0.0));
        assert_eq!(cpu_percent(0, 0, 0), None);
        // Idle can never exceed total in the answer.
        assert_eq!(cpu_percent(500, 60, 40), Some(0.0));
    }

    #[test]
    fn dashboard_line_formats() {
        let r = Resources {
            cpu_percent: Some(37.4),
            memory_used_bytes: Some(8 * 1_073_741_824),
            memory_total_bytes: Some(16 * 1_073_741_824),
            disk_free_bytes: Some(100 * 1_073_741_824),
            disk_total_bytes: Some(256 * 1_073_741_824),
            agent_uptime_secs: 3725,
        };
        assert_eq!(
            dashboard_line(&r),
            "CPU 37% - RAM 8.0 GB / 16.0 GB - disk free 100.0 GB - agent up 1h 2m"
        );
        let empty = Resources {
            cpu_percent: None,
            memory_used_bytes: None,
            memory_total_bytes: None,
            disk_free_bytes: None,
            disk_total_bytes: None,
            agent_uptime_secs: 5,
        };
        assert!(dashboard_line(&empty).contains("CPU sampling"));
        assert!(dashboard_line(&empty).contains("agent up 5s"));
    }
}
