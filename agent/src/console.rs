//! Tray console (v1.1.3): the agent starts with no console
//! window hanging on the desktop. stdout/stderr go to a pipe,
//! a hidden log window collects them, the tray menu opens it,
//! and its close button hides it back to the tray instead of
//! exiting. Tray Exit is the only full stop.
//!
//! Why not the real console window: closing a console sends
//! CTRL_CLOSE_EVENT and the process terminates no matter what
//! the handler returns, so X can never mean hide there. An
//! owned window can. The exe stays console-subsystem so the
//! CLI modes (--version, --doctor, --mcp-stdio) keep working
//! in a real terminal; only agent mode detaches, and only
//! after the log window exists. If window creation fails the
//! console stays as before, logs are never silently dropped.
//! `--console` keeps the old visible console for debugging.

use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
use std::sync::Mutex;

const LOG_CAP: usize = 256 * 1024;

static LOG: Mutex<String> = Mutex::new(String::new());
static WINDOW: AtomicIsize = AtomicIsize::new(0);
static VISIBLE: AtomicBool = AtomicBool::new(false);
static ACTIVE: AtomicBool = AtomicBool::new(false);
static REFRESH_PENDING: AtomicBool = AtomicBool::new(false);

/// Append to the capped log buffer. Pure trim logic is tested.
/// Redact long hex runs (the pairing key is 64 hex chars) so
/// the log window never retains a secret. Defense in depth:
/// agent mode also stops printing the key when active.
pub fn redact(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut run = String::new();
    let flush = |run: &mut String, out: &mut String| {
        if run.len() >= 40 {
            out.push_str("<redacted>");
        } else {
            out.push_str(run);
        }
        run.clear();
    };
    for ch in text.chars() {
        if ch.is_ascii_hexdigit() {
            run.push(ch);
        } else {
            flush(&mut run, &mut out);
            out.push(ch);
        }
    }
    flush(&mut run, &mut out);
    out
}

pub fn trim_log(log: &mut String) {
    if log.len() > LOG_CAP {
        let mut cut = log.len() - LOG_CAP;
        while cut < log.len() && !log.is_char_boundary(cut) {
            cut += 1;
        }
        if let Some(nl) = log[cut..].find('\n') {
            cut += nl + 1;
        }
        log.drain(..cut);
    }
}

pub fn push_log(text: &str) {
    let text = redact(text);
    let mut log = LOG.lock().unwrap_or_else(|e| e.into_inner());
    log.push_str(&text);
    trim_log(&mut log);
}

pub fn log_snapshot() -> String {
    LOG.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

pub fn is_active() -> bool {
    ACTIVE.load(Ordering::SeqCst)
}

pub fn is_visible() -> bool {
    VISIBLE.load(Ordering::SeqCst)
}

pub fn health_value() -> serde_json::Value {
    serde_json::json!({
        "tray_console": is_active(),
        "console_visible": is_visible(),
    })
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
    use super::{is_visible, log_snapshot, push_log, ACTIVE, REFRESH_PENDING, VISIBLE, WINDOW};
    use std::sync::atomic::Ordering;
    use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
    use windows::Win32::UI::WindowsAndMessaging::{
        DefWindowProcW, GetClientRect, IsWindowVisible, MoveWindow, PostMessageW, SendMessageW,
        SetForegroundWindow, ShowWindow, SW_HIDE, SW_SHOW, WM_APP, WM_CLOSE, WM_CREATE, WM_DESTROY,
        WM_SETFONT, WM_SIZE,
    };

    const WM_LOG_REFRESH: u32 = WM_APP + 10;
    const WM_LOG_SHOW: u32 = WM_APP + 11;
    const WM_LOG_HIDE: u32 = WM_APP + 12;
    const EDIT_ID: isize = 1;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn refresh_edit(hwnd: HWND) {
        unsafe {
            let edit =
                windows::Win32::UI::WindowsAndMessaging::GetDlgItem(Some(hwnd), EDIT_ID as i32)
                    .unwrap_or_default();
            if edit.0.is_null() {
                return;
            }
            let text = log_snapshot().replace('\n', "\r\n");
            let wide_text = wide(&text);
            let _ = windows::Win32::UI::WindowsAndMessaging::SetWindowTextW(
                edit,
                windows::core::PCWSTR(wide_text.as_ptr()),
            );
            // Scroll to the bottom: select end, scroll caret.
            let len = text.encode_utf16().count() as isize;
            SendMessageW(edit, 0x00B1, Some(WPARAM(len as usize)), Some(LPARAM(len)));
            SendMessageW(edit, 0x00B7, None, None);
        }
    }

    extern "system" fn wndproc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
        unsafe {
            match msg {
                WM_CREATE => {
                    let class = wide("EDIT");
                    let empty = wide("");
                    let style = windows::Win32::UI::WindowsAndMessaging::WINDOW_STYLE(
                        0x4000_0000 | 0x1000_0000 | 0x0020_0000 | 0x0004 | 0x0800 | 0x0002,
                    );
                    // WS_CHILD | WS_VISIBLE | WS_VSCROLL |
                    // ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL
                    if let Ok(edit) = windows::Win32::UI::WindowsAndMessaging::CreateWindowExW(
                        windows::Win32::UI::WindowsAndMessaging::WINDOW_EX_STYLE(0),
                        windows::core::PCWSTR(class.as_ptr()),
                        windows::core::PCWSTR(empty.as_ptr()),
                        style,
                        0,
                        0,
                        100,
                        100,
                        Some(hwnd),
                        Some(windows::Win32::UI::WindowsAndMessaging::HMENU(
                            EDIT_ID as *mut _,
                        )),
                        None,
                        None,
                    ) {
                        let font = windows::Win32::Graphics::Gdi::GetStockObject(
                            windows::Win32::Graphics::Gdi::DEFAULT_GUI_FONT,
                        );
                        SendMessageW(
                            edit,
                            WM_SETFONT,
                            Some(WPARAM(font.0 as usize)),
                            Some(LPARAM(1)),
                        );
                    }
                    LRESULT(0)
                }
                WM_SIZE => {
                    let mut rect = windows::Win32::Foundation::RECT::default();
                    let _ = GetClientRect(hwnd, &mut rect);
                    if let Ok(edit) = windows::Win32::UI::WindowsAndMessaging::GetDlgItem(
                        Some(hwnd),
                        EDIT_ID as i32,
                    ) {
                        let _ = MoveWindow(edit, 0, 0, rect.right, rect.bottom, true);
                    }
                    LRESULT(0)
                }
                WM_CLOSE => {
                    // X hides back to the tray, never exits.
                    let _ = ShowWindow(hwnd, SW_HIDE);
                    VISIBLE.store(false, Ordering::SeqCst);
                    LRESULT(0)
                }
                WM_LOG_REFRESH => {
                    REFRESH_PENDING.store(false, Ordering::SeqCst);
                    if is_visible() {
                        refresh_edit(hwnd);
                    }
                    LRESULT(0)
                }
                WM_LOG_SHOW => {
                    refresh_edit(hwnd);
                    let _ = ShowWindow(hwnd, SW_SHOW);
                    let _ = SetForegroundWindow(hwnd);
                    VISIBLE.store(true, Ordering::SeqCst);
                    LRESULT(0)
                }
                WM_LOG_HIDE => {
                    let _ = ShowWindow(hwnd, SW_HIDE);
                    VISIBLE.store(false, Ordering::SeqCst);
                    LRESULT(0)
                }
                WM_DESTROY => LRESULT(0),
                _ => DefWindowProcW(hwnd, msg, wparam, lparam),
            }
        }
    }

    pub fn show() {
        let raw = WINDOW.load(Ordering::SeqCst);
        if raw == 0 {
            return;
        }
        unsafe {
            let _ = PostMessageW(Some(HWND(raw as *mut _)), WM_LOG_SHOW, WPARAM(0), LPARAM(0));
        }
    }

    pub fn hide() {
        let raw = WINDOW.load(Ordering::SeqCst);
        if raw == 0 {
            return;
        }
        unsafe {
            let _ = PostMessageW(Some(HWND(raw as *mut _)), WM_LOG_HIDE, WPARAM(0), LPARAM(0));
        }
    }

    fn notify_refresh() {
        if REFRESH_PENDING.swap(true, Ordering::SeqCst) {
            return;
        }
        let raw = WINDOW.load(Ordering::SeqCst);
        if raw != 0 {
            unsafe {
                let _ = PostMessageW(
                    Some(HWND(raw as *mut _)),
                    WM_LOG_REFRESH,
                    WPARAM(0),
                    LPARAM(0),
                );
            }
        }
    }

    pub fn init() {
        use windows::Win32::Foundation::HANDLE;
        use windows::Win32::System::Console::{
            FreeConsole, SetStdHandle, STD_ERROR_HANDLE, STD_OUTPUT_HANDLE,
        };
        use windows::Win32::System::Pipes::CreatePipe;

        // Window thread first; detach only once it exists.
        let (tx, rx) = std::sync::mpsc::channel::<bool>();
        std::thread::spawn(move || unsafe {
            use windows::Win32::System::LibraryLoader::GetModuleHandleW;
            use windows::Win32::UI::WindowsAndMessaging::{
                CreateWindowExW, DispatchMessageW, GetMessageW, RegisterClassW, TranslateMessage,
                MSG, WINDOW_EX_STYLE, WINDOW_STYLE, WNDCLASSW, WS_OVERLAPPEDWINDOW,
            };
            let class_name = wide("muse-pc-use-console");
            let instance = GetModuleHandleW(None).unwrap_or_default();
            let class = WNDCLASSW {
                lpfnWndProc: Some(wndproc),
                hInstance: instance.into(),
                lpszClassName: windows::core::PCWSTR(class_name.as_ptr()),
                ..Default::default()
            };
            if RegisterClassW(&class) == 0 {
                let _ = tx.send(false);
                return;
            }
            let title = wide("muse-pc-use terminal");
            let hwnd = match CreateWindowExW(
                WINDOW_EX_STYLE(0),
                windows::core::PCWSTR(class_name.as_ptr()),
                windows::core::PCWSTR(title.as_ptr()),
                WS_OVERLAPPEDWINDOW,
                100,
                100,
                900,
                560,
                None,
                None,
                Some(instance.into()),
                None,
            ) {
                Ok(hwnd) => hwnd,
                Err(_) => {
                    let _ = tx.send(false);
                    return;
                }
            };
            WINDOW.store(hwnd.0 as isize, Ordering::SeqCst);
            let _ = IsWindowVisible(hwnd);
            let _ = tx.send(true);
            let mut msg = MSG::default();
            while GetMessageW(&mut msg, None, 0, 0).as_bool() {
                let _ = TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
            let _ = WINDOW_STYLE(0);
        });
        let ready = rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .unwrap_or(false);
        if !ready {
            return;
        }
        // Pipe for stdout and stderr, reader feeds the log.
        unsafe {
            let mut read = HANDLE::default();
            let mut write = HANDLE::default();
            if CreatePipe(&mut read, &mut write, None, 0).is_err() {
                return;
            }
            let _ = SetStdHandle(STD_OUTPUT_HANDLE, write);
            let _ = SetStdHandle(STD_ERROR_HANDLE, write);
            let read_raw = read.0 as isize;
            std::thread::spawn(move || {
                use windows::Win32::Storage::FileSystem::ReadFile;
                let handle = HANDLE(read_raw as *mut _);
                let mut buf = [0u8; 4096];
                loop {
                    let mut got = 0u32;
                    let ok = ReadFile(handle, Some(&mut buf), Some(&mut got), None);
                    if ok.is_err() || got == 0 {
                        ACTIVE.store(false, Ordering::SeqCst);
                        break;
                    }
                    push_log(&String::from_utf8_lossy(&buf[..got as usize]));
                    notify_refresh();
                }
            });
            // Detach from the real console: its window closes,
            // the agent lives in the tray. Children that inherit
            // std handles inherit the pipe, never a console.
            let _ = FreeConsole();
        }
        ACTIVE.store(true, Ordering::SeqCst);
        push_log("muse-pc-use terminal: close hides to tray, tray Exit stops the agent.\n");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_buffer_caps_and_trims_whole_lines() {
        // Isolated logic check on the cap math via a local copy
        // of the trim rule, the static buffer is shared.
        let mut log = String::new();
        for i in 0..40000 {
            log.push_str(&format!("line {i}\n"));
        }
        assert!(log.len() > LOG_CAP);
        trim_log(&mut log);
        assert!(log.len() <= LOG_CAP);
        assert!(log.starts_with("line "));
    }

    #[test]
    fn redact_hides_long_hex_only() {
        let key = "a".repeat(64);
        assert_eq!(redact(&format!("key {key} end")), "key <redacted> end");
        assert_eq!(redact("port 8765 ok"), "port 8765 ok");
    }

    #[test]
    fn health_shape() {
        let v = health_value();
        assert!(v.get("tray_console").is_some());
        assert!(v.get("console_visible").is_some());
    }
}
