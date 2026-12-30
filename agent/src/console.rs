//! Tray console: the REAL agent console window, hidden to
//! the tray. Start, autostart and self-update allocate no
//! console at all (AllocConsole shows a window before it can
//! be hidden, and under Windows Terminal as the default
//! terminal that window is not ours to hide reliably), so
//! agent output goes to `agent-console.log` in the config
//! directory. Tray Open terminal allocates the real console,
//! replays the log tail into it and shows it; Hide terminal
//! and the window X detach back to the log file, so no flash
//! and no Windows Terminal fight either way. Tray Exit stops
//! fully. Ctrl+C and Ctrl+Break in the shown console are
//! swallowed: they must not kill the agent, Exit is the way
//! out. The pairing key is never printed here or anywhere;
//! the dashboard shows it once with a TTL.
//!
//! Close handling: X on a console sends CTRL_CLOSE_EVENT and
//! Windows terminates attached processes when the handler
//! returns. The handler therefore detaches (FreeConsole),
//! redirects std handles to the log file and exits its own
//! thread without returning (the QEMU pattern), so the agent
//! survives and the next Open terminal allocates a fresh
//! console. If the hack ever fails on a future Windows, the
//! watchdog revives the agent hidden, since no stop flag was
//! written.
//!
//! `--console` keeps the console visible for debugging. CLI
//! modes never reach here and keep their terminal.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

static ACTIVE: AtomicBool = AtomicBool::new(false);
static VISIBLE: AtomicBool = AtomicBool::new(false);
static LOG_PATH: Mutex<Option<PathBuf>> = Mutex::new(None);

pub fn is_active() -> bool {
    ACTIVE.load(Ordering::SeqCst)
}

pub fn is_visible() -> bool {
    #[cfg(windows)]
    {
        win_impl::visible()
    }
    #[cfg(not(windows))]
    {
        VISIBLE.load(Ordering::SeqCst)
    }
}

pub fn health_value() -> serde_json::Value {
    serde_json::json!({
        "tray_console": is_active(),
        "console_visible": is_visible(),
        "console_kind": if is_active() { "real" } else { "none" },
    })
}

/// CREATE_NO_WINDOW for child spawns: agent commands must
/// never flash a terminal window on screen.
pub fn no_window(cmd: &mut std::process::Command) {
    // Inherited stdin can be a dead console handle after
    // detach and CreateProcess fails with os error 50.
    // Callers that need stdin set it after this call.
    cmd.stdin(std::process::Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    #[cfg(not(windows))]
    let _ = cmd;
}

#[cfg(not(windows))]
pub fn init(_dir: &std::path::Path) {}
#[cfg(not(windows))]
pub fn show() {}
#[cfg(not(windows))]
pub fn hide() {}
#[cfg(not(windows))]
pub fn attach_parent_for_cli(_allow_alloc: bool) {}

/// CLI modes under the windows subsystem: no console exists
/// unless we attach to the parent terminal. Per handle: only
/// invalid std handles are replaced, so --mcp-stdio pipes and
/// redirected --doctor output are never hijacked. Human CLI
/// modes may AllocConsole when the parent has no console;
/// --mcp-stdio must not. Must run before the first print,
/// Rust caches the std handles.
#[cfg(windows)]
pub fn attach_parent_for_cli(allow_alloc: bool) {
    win_impl::attach_parent(allow_alloc);
}

#[cfg(windows)]
pub fn init(dir: &std::path::Path) {
    if std::env::args().any(|a| a == "--console") {
        // Debug console: attach to the launching terminal, or
        // allocate one when launched from a shortcut. The GUI
        // subsystem allocated nothing for us.
        win_impl::attach_parent_or_alloc();
        return;
    }
    *LOG_PATH.lock().unwrap() = Some(dir.join("agent-console.log"));
    win_impl::init();
}

#[cfg(windows)]
pub fn show() {
    win_impl::show();
}

#[cfg(windows)]
pub fn hide() {
    win_impl::hide();
}

#[cfg(windows)]
mod win_impl {
    use super::{ACTIVE, LOG_PATH, VISIBLE};
    use std::sync::atomic::Ordering;
    use windows::core::BOOL;
    use windows::Win32::Foundation::HWND;
    use windows::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows::Win32::System::Console::{
        AllocConsole, AttachConsole, FreeConsole, GetConsoleProcessList, GetConsoleWindow,
        GetStdHandle, SetConsoleCtrlHandler, SetConsoleTitleW, SetStdHandle, ATTACH_PARENT_PROCESS,
        CTRL_BREAK_EVENT, CTRL_CLOSE_EVENT, CTRL_C_EVENT, STD_ERROR_HANDLE, STD_INPUT_HANDLE,
        STD_OUTPUT_HANDLE,
    };
    use windows::Win32::UI::WindowsAndMessaging::{
        IsWindowVisible, SetForegroundWindow, ShowWindow, SW_HIDE, SW_SHOW,
    };

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn attach_std() {
        attach_std_filtered(false);
    }

    /// Point std handles at the attached or allocated console.
    /// With only_invalid, handles the parent already set up
    /// (pipes, file redirects) are left exactly as they are.
    fn attach_std_filtered(only_invalid: bool) {
        use windows::Win32::Storage::FileSystem::{
            CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_GENERIC_READ, FILE_GENERIC_WRITE,
            FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
        };
        unsafe {
            for (name, handle, access) in [
                ("CONIN$", STD_INPUT_HANDLE, FILE_GENERIC_READ.0),
                ("CONOUT$", STD_OUTPUT_HANDLE, FILE_GENERIC_WRITE.0),
                ("CONOUT$", STD_ERROR_HANDLE, FILE_GENERIC_WRITE.0),
            ] {
                if only_invalid && handle_is_real(handle) {
                    continue;
                }
                if let Ok(file) = CreateFileW(
                    windows::core::PCWSTR(wide(name).as_ptr()),
                    access,
                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                    None,
                    OPEN_EXISTING,
                    FILE_ATTRIBUTE_NORMAL,
                    None,
                ) {
                    let _ = SetStdHandle(handle, file);
                }
            }
        }
    }

    /// True when a std handle already points somewhere real: a
    /// pipe or file the parent set up. Null or invalid means
    /// the GUI subsystem left us handle-less in a terminal.
    fn handle_is_real(which: windows::Win32::System::Console::STD_HANDLE) -> bool {
        unsafe {
            match GetStdHandle(which) {
                Ok(handle) => !handle.0.is_null() && handle != INVALID_HANDLE_VALUE,
                Err(_) => false,
            }
        }
    }

    fn any_std_invalid() -> bool {
        !handle_is_real(STD_INPUT_HANDLE)
            || !handle_is_real(STD_OUTPUT_HANDLE)
            || !handle_is_real(STD_ERROR_HANDLE)
    }

    pub fn attach_parent(allow_alloc: bool) {
        if !any_std_invalid() {
            return;
        }
        unsafe {
            if AttachConsole(ATTACH_PARENT_PROCESS).is_ok() {
                attach_std_filtered(true);
            } else if allow_alloc && AllocConsole().is_ok() {
                attach_std_filtered(true);
                setup_console();
            }
        }
    }

    pub fn attach_parent_or_alloc() {
        attach_parent(true);
    }

    /// Point stdout/stderr at the log file (append) and stdin
    /// at NUL, so agent output survives with no console
    /// allocated and Open terminal can replay it.
    fn redirect_to_log() {
        use windows::Win32::Storage::FileSystem::{
            CreateFileW, FILE_APPEND_DATA, FILE_ATTRIBUTE_NORMAL, FILE_GENERIC_READ,
            FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_ALWAYS, OPEN_EXISTING,
        };
        unsafe {
            if let Ok(nul) = CreateFileW(
                windows::core::PCWSTR(wide("NUL").as_ptr()),
                FILE_GENERIC_READ.0,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                None,
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                None,
            ) {
                let _ = SetStdHandle(STD_INPUT_HANDLE, nul);
            }
            let path = LOG_PATH.lock().unwrap().clone();
            if let Some(path) = path {
                if let Some(parent) = path.parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                // Keep the log bounded: rotate past 1 MB.
                if std::fs::metadata(&path).is_ok_and(|m| m.len() > 1024 * 1024) {
                    let _ = std::fs::rename(&path, path.with_extension("log.1"));
                }
                if let Ok(file) = CreateFileW(
                    windows::core::PCWSTR(wide(&path.to_string_lossy()).as_ptr()),
                    FILE_APPEND_DATA.0,
                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                    None,
                    OPEN_ALWAYS,
                    FILE_ATTRIBUTE_NORMAL,
                    None,
                ) {
                    let _ = SetStdHandle(STD_OUTPUT_HANDLE, file);
                    let _ = SetStdHandle(STD_ERROR_HANDLE, file);
                }
            }
        }
    }

    fn setup_console() {
        unsafe {
            let title = wide("muse-pc-use terminal");
            let _ = SetConsoleTitleW(windows::core::PCWSTR(title.as_ptr()));
            let _ = SetConsoleCtrlHandler(Some(ctrl_handler), true);
        }
    }

    extern "system" fn ctrl_handler(event: u32) -> BOOL {
        if event == CTRL_C_EVENT || event == CTRL_BREAK_EVENT {
            // Shown console is a log view, not a shell: Ctrl+C
            // must not kill the agent. Tray Exit stops it.
            return BOOL(1);
        }
        if event == CTRL_CLOSE_EVENT {
            unsafe {
                // Detach from the closing console back to the
                // log file, never return: returning lets
                // Windows terminate the process. No AllocConsole
                // here, so no flash and no Windows Terminal
                // window to fight; Open terminal allocates.
                let _ = FreeConsole();
                redirect_to_log();
                VISIBLE.store(false, Ordering::SeqCst);
                windows::Win32::System::Threading::ExitThread(0);
            }
        }
        BOOL(0)
    }

    pub fn init() {
        unsafe {
            let hwnd = GetConsoleWindow();
            if !hwnd.0.is_null() {
                let mut pids = [0u32; 8];
                let count = GetConsoleProcessList(&mut pids);
                if count > 1 {
                    // Shared with a launching terminal: leave
                    // theirs alone, detach to the log file.
                    let _ = FreeConsole();
                    redirect_to_log();
                } else {
                    // Our own console from a shortcut launch:
                    // keep it allocated, just hide it.
                    setup_console();
                    let _ = ShowWindow(hwnd, SW_HIDE);
                }
            } else {
                // Spawned CREATE_NO_WINDOW: allocate nothing,
                // output goes to the log file until the user
                // opens the terminal from the tray.
                redirect_to_log();
            }
        }
        VISIBLE.store(false, Ordering::SeqCst);
        ACTIVE.store(true, Ordering::SeqCst);
    }

    pub fn visible() -> bool {
        unsafe {
            let hwnd: HWND = GetConsoleWindow();
            !hwnd.0.is_null() && IsWindowVisible(hwnd).as_bool()
        }
    }

    pub fn show() {
        unsafe {
            let mut hwnd = GetConsoleWindow();
            if hwnd.0.is_null() {
                if AllocConsole().is_err() {
                    return;
                }
                attach_std();
                setup_console();
                hwnd = GetConsoleWindow();
                // Replay the log tail so the terminal opens
                // with history, not a blank window.
                let path = LOG_PATH.lock().unwrap().clone();
                if let Some(path) = path {
                    if let Ok(text) = std::fs::read_to_string(&path) {
                        let tail: String = text
                            .chars()
                            .skip(text.chars().count().saturating_sub(16_000))
                            .collect();
                        print!("{tail}");
                        use std::io::Write;
                        let _ = std::io::stdout().flush();
                    }
                }
            }
            if !hwnd.0.is_null() {
                let _ = ShowWindow(hwnd, SW_SHOW);
                let _ = SetForegroundWindow(hwnd);
            }
        }
        VISIBLE.store(true, Ordering::SeqCst);
    }

    pub fn hide() {
        unsafe {
            let hwnd = GetConsoleWindow();
            if !hwnd.0.is_null() {
                // Detach instead of ShowWindow(SW_HIDE): under
                // Windows Terminal the visible window is not
                // the console window, so hiding ours can leave
                // theirs on screen. Detach closes both, output
                // continues into the log file.
                let _ = FreeConsole();
                redirect_to_log();
            }
        }
        VISIBLE.store(false, Ordering::SeqCst);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn health_shape() {
        let v = health_value();
        assert!(v.get("tray_console").is_some());
        assert!(v.get("console_visible").is_some());
    }
}
