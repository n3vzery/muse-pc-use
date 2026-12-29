//! Tray console (v1.1.4): the REAL agent console window,
//! hidden to the tray. Start, autostart and self-update show
//! no console; tray Open terminal shows the actual console
//! with its logs, close hides it back, tray Exit stops fully.
//!
//! Close handling: X on a console sends CTRL_CLOSE_EVENT and
//! Windows terminates attached processes when the handler
//! returns. The handler therefore detaches (FreeConsole),
//! allocates a fresh hidden console, reattaches std handles
//! and exits its own thread without returning (the QEMU
//! pattern), so the agent survives and the next Open terminal
//! shows the new console. Logs before the close are gone with
//! the old console, same as closing any terminal. If the hack
//! ever fails on a future Windows, the watchdog revives the
//! agent hidden, since no stop flag was written.
//!
//! `--console` keeps the console visible for debugging. CLI
//! modes never reach here and keep their terminal.

use std::sync::atomic::{AtomicBool, Ordering};

static ACTIVE: AtomicBool = AtomicBool::new(false);
static VISIBLE: AtomicBool = AtomicBool::new(false);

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
pub fn init() {}
#[cfg(not(windows))]
pub fn show() {}
#[cfg(not(windows))]
pub fn hide() {}

#[cfg(windows)]
pub fn init() {
    if std::env::args().any(|a| a == "--console") {
        return;
    }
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
    use super::{ACTIVE, VISIBLE};
    use std::sync::atomic::Ordering;
    use windows::core::BOOL;
    use windows::Win32::Foundation::HWND;
    use windows::Win32::System::Console::{
        AllocConsole, FreeConsole, GetConsoleProcessList, GetConsoleWindow, SetConsoleCtrlHandler,
        SetConsoleTitleW, SetStdHandle, CTRL_CLOSE_EVENT, STD_ERROR_HANDLE, STD_INPUT_HANDLE,
        STD_OUTPUT_HANDLE,
    };
    use windows::Win32::UI::WindowsAndMessaging::{
        IsWindowVisible, SetForegroundWindow, ShowWindow, SW_HIDE, SW_SHOW,
    };

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn attach_std() {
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

    fn setup_console() {
        unsafe {
            let title = wide("muse-pc-use terminal");
            let _ = SetConsoleTitleW(windows::core::PCWSTR(title.as_ptr()));
            let _ = SetConsoleCtrlHandler(Some(ctrl_handler), true);
            let hwnd = GetConsoleWindow();
            if !hwnd.0.is_null() {
                let _ = ShowWindow(hwnd, SW_HIDE);
            }
        }
        VISIBLE.store(false, Ordering::SeqCst);
    }

    extern "system" fn ctrl_handler(event: u32) -> BOOL {
        if event == CTRL_CLOSE_EVENT {
            unsafe {
                // Detach from the closing console, allocate a
                // fresh hidden one, never return: returning
                // lets Windows terminate the process.
                let _ = FreeConsole();
                let _ = AllocConsole();
                attach_std();
                setup_console();
                windows::Win32::System::Threading::ExitThread(0);
            }
        }
        BOOL(0)
    }

    pub fn init() {
        unsafe {
            let hwnd = GetConsoleWindow();
            if hwnd.0.is_null() {
                // Spawned CREATE_NO_WINDOW: no console yet.
                if AllocConsole().is_err() {
                    return;
                }
                attach_std();
            } else {
                // Shared with a launching terminal: take our
                // own console instead of hiding theirs.
                let mut pids = [0u32; 8];
                let count = GetConsoleProcessList(&mut pids);
                if count > 1 {
                    let _ = FreeConsole();
                    if AllocConsole().is_err() {
                        return;
                    }
                    attach_std();
                }
            }
            setup_console();
        }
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
            let hwnd = GetConsoleWindow();
            if hwnd.0.is_null() {
                return;
            }
            let _ = ShowWindow(hwnd, SW_SHOW);
            let _ = SetForegroundWindow(hwnd);
        }
        VISIBLE.store(true, Ordering::SeqCst);
    }

    pub fn hide() {
        unsafe {
            let hwnd = GetConsoleWindow();
            if !hwnd.0.is_null() {
                let _ = ShowWindow(hwnd, SW_HIDE);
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
