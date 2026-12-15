//! Windows platform layer: screen capture, window listing and input injection.
//! Everything here runs with normal user rights. Elevated windows and the
//! secure desktop (UAC, sign-in) are unreachable by design and reported as
//! errors by callers, never bypassed.

use serde::Serialize;
use std::ffi::c_void;

use windows::core::{BOOL, PWSTR};
use windows::Win32::Foundation::{CloseHandle, HWND, LPARAM, RECT};
use windows::Win32::Graphics::Gdi::{
    BitBlt, CreateCompatibleBitmap, CreateCompatibleDC, DeleteDC, DeleteObject, GetDC, GetDIBits,
    ReleaseDC, SelectObject, BITMAPINFO, BITMAPINFOHEADER, BI_RGB, CAPTUREBLT, DIB_RGB_COLORS,
    SRCCOPY,
};
use windows::Win32::Security::Cryptography::{BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG};
use windows::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows::Win32::UI::HiDpi::{
    SetProcessDpiAwarenessContext, DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2,
};
use windows::Win32::UI::Input::KeyboardAndMouse::{
    SendInput, INPUT, INPUT_0, INPUT_KEYBOARD, INPUT_MOUSE, KEYBDINPUT, KEYEVENTF_KEYUP,
    KEYEVENTF_UNICODE, MOUSEEVENTF_ABSOLUTE, MOUSEEVENTF_HWHEEL, MOUSEEVENTF_LEFTDOWN,
    MOUSEEVENTF_LEFTUP, MOUSEEVENTF_MIDDLEDOWN, MOUSEEVENTF_MIDDLEUP, MOUSEEVENTF_MOVE,
    MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP, MOUSEEVENTF_VIRTUALDESK, MOUSEEVENTF_WHEEL,
    MOUSEINPUT, VIRTUAL_KEY,
};
use windows::Win32::UI::WindowsAndMessaging::{
    EnumWindows, GetCursorPos, GetForegroundWindow, GetSystemMetrics, GetWindowRect,
    GetWindowTextLengthW, GetWindowTextW, GetWindowThreadProcessId, IsIconic, IsWindowVisible,
    SM_CXVIRTUALSCREEN, SM_CYVIRTUALSCREEN, SM_XVIRTUALSCREEN, SM_YVIRTUALSCREEN,
};

pub fn init_dpi() {
    // Physical pixels everywhere, so coordinates match the screenshot even
    // on monitors with 125 or 150 percent scaling.
    unsafe {
        let _ = SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    }
}

pub fn random_bytes(buf: &mut [u8]) -> Result<(), String> {
    let status = unsafe { BCryptGenRandom(None, buf, BCRYPT_USE_SYSTEM_PREFERRED_RNG) };
    if status.0 >= 0 {
        Ok(())
    } else {
        Err(format!("BCryptGenRandom failed: {:#x}", status.0))
    }
}

pub fn computer_name() -> String {
    std::env::var("COMPUTERNAME").unwrap_or_else(|_| "unknown".to_string())
}

#[derive(Serialize, Clone, Copy)]
pub struct ScreenInfo {
    pub x: i32,
    pub y: i32,
    pub width: i32,
    pub height: i32,
}

pub fn virtual_screen() -> ScreenInfo {
    unsafe {
        ScreenInfo {
            x: GetSystemMetrics(SM_XVIRTUALSCREEN),
            y: GetSystemMetrics(SM_YVIRTUALSCREEN),
            width: GetSystemMetrics(SM_CXVIRTUALSCREEN),
            height: GetSystemMetrics(SM_CYVIRTUALSCREEN),
        }
    }
}

/// Capture the whole virtual screen as PNG bytes.
/// Prototype uses GDI BitBlt. TODO: DXGI Desktop Duplication per monitor,
/// which is faster and handles hardware overlays better.
pub fn screenshot_png() -> Result<(Vec<u8>, ScreenInfo), String> {
    let screen = virtual_screen();
    if screen.width <= 0 || screen.height <= 0 {
        return Err("virtual screen has no size".to_string());
    }
    let (w, h) = (screen.width, screen.height);

    let rgba = unsafe {
        let screen_dc = GetDC(None);
        if screen_dc.is_invalid() {
            return Err("GetDC failed".to_string());
        }
        let mem_dc = CreateCompatibleDC(Some(screen_dc));
        let bitmap = CreateCompatibleBitmap(screen_dc, w, h);
        let old = SelectObject(mem_dc, bitmap.into());
        let blit = BitBlt(
            mem_dc,
            0,
            0,
            w,
            h,
            Some(screen_dc),
            screen.x,
            screen.y,
            SRCCOPY | CAPTUREBLT,
        );

        let mut pixels = vec![0u8; (w * h * 4) as usize];
        let mut info = BITMAPINFO {
            bmiHeader: BITMAPINFOHEADER {
                biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: w,
                biHeight: -h, // top-down rows
                biPlanes: 1,
                biBitCount: 32,
                biCompression: BI_RGB.0,
                ..Default::default()
            },
            ..Default::default()
        };
        let lines = if blit.is_ok() {
            GetDIBits(
                mem_dc,
                bitmap,
                0,
                h as u32,
                Some(pixels.as_mut_ptr() as *mut c_void),
                &mut info,
                DIB_RGB_COLORS,
            )
        } else {
            0
        };

        SelectObject(mem_dc, old);
        let _ = DeleteObject(bitmap.into());
        let _ = DeleteDC(mem_dc);
        ReleaseDC(None, screen_dc);

        if lines == 0 {
            return Err("screen capture failed".to_string());
        }
        // GDI gives BGRA, PNG wants RGBA.
        for px in pixels.chunks_exact_mut(4) {
            px.swap(0, 2);
            px[3] = 255;
        }
        pixels
    };

    let mut png_bytes = Vec::new();
    {
        let mut encoder = png::Encoder::new(&mut png_bytes, w as u32, h as u32);
        encoder.set_color(png::ColorType::Rgba);
        encoder.set_depth(png::BitDepth::Eight);
        let mut writer = encoder
            .write_header()
            .map_err(|e| format!("png header: {e}"))?;
        writer
            .write_image_data(&rgba)
            .map_err(|e| format!("png data: {e}"))?;
    }
    Ok((png_bytes, screen))
}

#[derive(Serialize)]
pub struct WindowInfo {
    pub title: String,
    pub process: String,
    pub pid: u32,
    pub x: i32,
    pub y: i32,
    pub width: i32,
    pub height: i32,
    pub focused: bool,
    pub minimized: bool,
}

struct EnumState {
    windows: Vec<WindowInfo>,
    foreground: HWND,
}

extern "system" fn enum_callback(hwnd: HWND, lparam: LPARAM) -> BOOL {
    let state = unsafe { &mut *(lparam.0 as *mut EnumState) };
    unsafe {
        if !IsWindowVisible(hwnd).as_bool() {
            return BOOL(1);
        }
        let title_len = GetWindowTextLengthW(hwnd);
        if title_len <= 0 {
            return BOOL(1);
        }
        let mut title_buf = vec![0u16; title_len as usize + 1];
        let copied = GetWindowTextW(hwnd, &mut title_buf);
        if copied <= 0 {
            return BOOL(1);
        }
        let title = String::from_utf16_lossy(&title_buf[..copied as usize]);

        let mut rect = RECT::default();
        if GetWindowRect(hwnd, &mut rect).is_err() {
            return BOOL(1);
        }
        let mut pid = 0u32;
        GetWindowThreadProcessId(hwnd, Some(&mut pid));

        state.windows.push(WindowInfo {
            title,
            process: process_name(pid),
            pid,
            x: rect.left,
            y: rect.top,
            width: rect.right - rect.left,
            height: rect.bottom - rect.top,
            focused: hwnd == state.foreground,
            minimized: IsIconic(hwnd).as_bool(),
        });
    }
    BOOL(1)
}

fn process_name(pid: u32) -> String {
    unsafe {
        let Ok(handle) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) else {
            return String::new();
        };
        let mut buf = [0u16; 512];
        let mut len = buf.len() as u32;
        let result = QueryFullProcessImageNameW(
            handle,
            PROCESS_NAME_WIN32,
            PWSTR(buf.as_mut_ptr()),
            &mut len,
        );
        let _ = CloseHandle(handle);
        if result.is_err() {
            return String::new();
        }
        let path = String::from_utf16_lossy(&buf[..len as usize]);
        path.rsplit('\\').next().unwrap_or(&path).to_string()
    }
}

pub fn list_windows() -> Vec<WindowInfo> {
    let mut state = EnumState {
        windows: Vec::new(),
        foreground: unsafe { GetForegroundWindow() },
    };
    unsafe {
        let _ = EnumWindows(
            Some(enum_callback),
            LPARAM(&mut state as *mut EnumState as isize),
        );
    }
    state.windows
}

pub fn cursor_pos() -> (i32, i32) {
    let mut point = windows::Win32::Foundation::POINT::default();
    unsafe {
        let _ = GetCursorPos(&mut point);
    }
    (point.x, point.y)
}

fn send(inputs: &[INPUT]) -> Result<(), String> {
    let sent = unsafe { SendInput(inputs, std::mem::size_of::<INPUT>() as i32) };
    if sent as usize == inputs.len() {
        Ok(())
    } else {
        Err(format!(
            "SendInput sent {sent} of {} events, the target window may be elevated",
            inputs.len()
        ))
    }
}

fn mouse_input(x: i32, y: i32, flags: windows::Win32::UI::Input::KeyboardAndMouse::MOUSE_EVENT_FLAGS, data: i32) -> INPUT {
    let screen = virtual_screen();
    // Absolute coordinates are normalized to 0..65535 across the virtual desk.
    let nx = if screen.width > 1 {
        ((x - screen.x) as i64 * 65535 / (screen.width as i64 - 1)) as i32
    } else {
        0
    };
    let ny = if screen.height > 1 {
        ((y - screen.y) as i64 * 65535 / (screen.height as i64 - 1)) as i32
    } else {
        0
    };
    INPUT {
        r#type: INPUT_MOUSE,
        Anonymous: INPUT_0 {
            mi: MOUSEINPUT {
                dx: nx,
                dy: ny,
                mouseData: data as u32,
                dwFlags: flags,
                time: 0,
                dwExtraInfo: 0,
            },
        },
    }
}

pub fn move_mouse(x: i32, y: i32) -> Result<(), String> {
    send(&[mouse_input(
        x,
        y,
        MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK,
        0,
    )])
}

pub fn click(x: i32, y: i32, button: &str, double: bool) -> Result<(), String> {
    let (down, up) = match button {
        "left" => (MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP),
        "right" => (MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP),
        "middle" => (MOUSEEVENTF_MIDDLEDOWN, MOUSEEVENTF_MIDDLEUP),
        other => return Err(format!("unknown button: {other}")),
    };
    let abs = MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK;
    let mut inputs = vec![
        mouse_input(x, y, MOUSEEVENTF_MOVE | abs, 0),
        mouse_input(x, y, down | abs, 0),
        mouse_input(x, y, up | abs, 0),
    ];
    if double {
        inputs.push(mouse_input(x, y, down | abs, 0));
        inputs.push(mouse_input(x, y, up | abs, 0));
    }
    send(&inputs)
}

pub fn scroll(x: i32, y: i32, delta_y: i32, delta_x: i32) -> Result<(), String> {
    let abs = MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK;
    let mut inputs = vec![mouse_input(x, y, MOUSEEVENTF_MOVE | abs, 0)];
    if delta_y != 0 {
        inputs.push(mouse_input(x, y, MOUSEEVENTF_WHEEL | abs, delta_y * 120));
    }
    if delta_x != 0 {
        inputs.push(mouse_input(x, y, MOUSEEVENTF_HWHEEL | abs, delta_x * 120));
    }
    send(&inputs)
}

fn key_input(vk: u16, scan: u16, unicode: bool, up: bool) -> INPUT {
    let mut flags = if unicode {
        KEYEVENTF_UNICODE
    } else {
        Default::default()
    };
    if up {
        flags |= KEYEVENTF_KEYUP;
    }
    INPUT {
        r#type: INPUT_KEYBOARD,
        Anonymous: INPUT_0 {
            ki: KEYBDINPUT {
                wVk: VIRTUAL_KEY(vk),
                wScan: scan,
                dwFlags: flags,
                time: 0,
                dwExtraInfo: 0,
            },
        },
    }
}

const VK_RETURN: u16 = 0x0D;
const VK_TAB: u16 = 0x09;

pub fn type_text(text: &str) -> Result<(), String> {
    let mut inputs = Vec::new();
    for ch in text.chars() {
        match ch {
            '\n' => {
                inputs.push(key_input(VK_RETURN, 0, false, false));
                inputs.push(key_input(VK_RETURN, 0, false, true));
            }
            '\r' => {}
            '\t' => {
                inputs.push(key_input(VK_TAB, 0, false, false));
                inputs.push(key_input(VK_TAB, 0, false, true));
            }
            _ => {
                let mut units = [0u16; 2];
                for unit in ch.encode_utf16(&mut units) {
                    inputs.push(key_input(0, *unit, true, false));
                    inputs.push(key_input(0, *unit, true, true));
                }
            }
        }
    }
    // Send in chunks so a long text does not build one huge event array.
    for chunk in inputs.chunks(256) {
        send(chunk)?;
    }
    Ok(())
}

fn vk_for_name(name: &str) -> Option<u16> {
    let lower = name.to_ascii_lowercase();
    let vk = match lower.as_str() {
        "ctrl" | "control" => 0x11,
        "alt" => 0x12,
        "shift" => 0x10,
        "win" | "meta" | "super" => 0x5B,
        "enter" | "return" => VK_RETURN,
        "esc" | "escape" => 0x1B,
        "tab" => VK_TAB,
        "space" => 0x20,
        "backspace" => 0x08,
        "delete" | "del" => 0x2E,
        "insert" => 0x2D,
        "home" => 0x24,
        "end" => 0x23,
        "pageup" | "pgup" => 0x21,
        "pagedown" | "pgdn" => 0x22,
        "left" => 0x25,
        "up" => 0x26,
        "right" => 0x27,
        "down" => 0x28,
        _ => {
            if lower.len() == 1 {
                let c = lower.chars().next().unwrap();
                if c.is_ascii_alphanumeric() {
                    return Some(c.to_ascii_uppercase() as u16);
                }
                return None;
            }
            if let Some(rest) = lower.strip_prefix('f') {
                if let Ok(n) = rest.parse::<u16>() {
                    if (1..=12).contains(&n) {
                        return Some(0x70 + n - 1);
                    }
                }
            }
            return None;
        }
    };
    Some(vk)
}

/// Press a combo like "ctrl+s" or a single key like "enter".
pub fn key_combo(combo: &str) -> Result<(), String> {
    let parts: Vec<&str> = combo.split('+').map(|p| p.trim()).collect();
    if parts.is_empty() || parts.iter().any(|p| p.is_empty()) {
        return Err(format!("bad key combo: {combo}"));
    }
    let mut vks = Vec::new();
    for part in &parts {
        match vk_for_name(part) {
            Some(vk) => vks.push(vk),
            None => return Err(format!("unknown key: {part}")),
        }
    }
    let mut inputs: Vec<INPUT> = vks.iter().map(|vk| key_input(*vk, 0, false, false)).collect();
    inputs.extend(vks.iter().rev().map(|vk| key_input(*vk, 0, false, true)));
    send(&inputs)
}

const RUN_KEY: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Run";
const RUN_VALUE: &str = "muse-pc-use";

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Autostart is a per-user HKCU Run entry, no admin rights involved.
/// Off by default, toggled only from the dashboard.
pub fn autostart_enabled() -> bool {
    use windows::core::PCWSTR;
    use windows::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER, KEY_READ,
    };
    unsafe {
        let mut key = HKEY::default();
        if RegOpenKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR(wide(RUN_KEY).as_ptr()),
            Some(0),
            KEY_READ,
            &mut key,
        )
        .is_err()
        {
            return false;
        }
        let mut size = 0u32;
        let found = RegQueryValueExW(
            key,
            PCWSTR(wide(RUN_VALUE).as_ptr()),
            None,
            None,
            None,
            Some(&mut size),
        )
        .is_ok();
        let _ = RegCloseKey(key);
        found
    }
}

pub fn set_autostart(enabled: bool) -> Result<(), String> {
    use windows::core::PCWSTR;
    use windows::Win32::System::Registry::{
        RegCloseKey, RegDeleteValueW, RegOpenKeyExW, RegSetValueExW, HKEY, HKEY_CURRENT_USER,
        KEY_SET_VALUE, REG_SZ,
    };
    unsafe {
        let mut key = HKEY::default();
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR(wide(RUN_KEY).as_ptr()),
            Some(0),
            KEY_SET_VALUE,
            &mut key,
        )
        .ok().map_err(|e| format!("open Run key: {e}"))?;
        let result = if enabled {
            let exe = std::env::current_exe().map_err(|e| e.to_string())?;
            let value = wide(&format!("\"{}\"", exe.display()));
            let bytes: &[u8] = std::slice::from_raw_parts(
                value.as_ptr() as *const u8,
                value.len() * 2,
            );
            RegSetValueExW(
                key,
                PCWSTR(wide(RUN_VALUE).as_ptr()),
                Some(0),
                REG_SZ,
                Some(bytes),
            )
            .ok().map_err(|e| format!("set Run value: {e}"))
        } else {
            // Already absent counts as off.
            let _ = RegDeleteValueW(key, PCWSTR(wide(RUN_VALUE).as_ptr()));
            Ok(())
        };
        let _ = RegCloseKey(key);
        result
    }
}

/// Put a child process in a job object that kills it when this process
/// exits, so cloudflared never outlives the agent. The job handle is
/// deliberately leaked: closing it early would kill the child, and the
/// OS closes it when the agent process ends, which is the point.
pub fn assign_kill_on_close(pid: u32) {
    use windows::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
        SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    };
    unsafe {
        let job = match CreateJobObjectW(None, None) {
            Ok(job) => job,
            Err(_) => return,
        };
        let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        let _ = SetInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            &info as *const _ as *const c_void,
            std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        );
        if let Ok(process) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) {
            // AssignProcessToJobObject needs PROCESS_SET_QUOTA and
            // PROCESS_TERMINATE; query-limited may be refused, so retry
            // with full access for our own child.
            if AssignProcessToJobObject(job, process).is_err() {
                let _ = CloseHandle(process);
                if let Ok(process) =
                    OpenProcess(windows::Win32::System::Threading::PROCESS_ALL_ACCESS, false, pid)
                {
                    let _ = AssignProcessToJobObject(job, process);
                    let _ = CloseHandle(process);
                }
            } else {
                let _ = CloseHandle(process);
            }
        }
        // The job handle is deliberately never closed, see doc comment.
        let _ = job;
    }
}
