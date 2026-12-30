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

/// GDI BitBlt capture of the virtual screen as a raw RGBA frame.
/// Fallback when DXGI Desktop Duplication is unavailable.
pub fn capture_gdi() -> Result<crate::gui::RawFrame, String> {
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
        for px in pixels.as_chunks_mut::<4>().0 {
            px.swap(0, 2);
            px[3] = 255;
        }
        pixels
    };

    Ok(crate::gui::RawFrame {
        rgba,
        width: w as u32,
        height: h as u32,
        x: screen.x,
        y: screen.y,
        method: "gdi",
        fallback_reason: None,
    })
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

fn mouse_input(
    x: i32,
    y: i32,
    flags: windows::Win32::UI::Input::KeyboardAndMouse::MOUSE_EVENT_FLAGS,
    data: i32,
) -> INPUT {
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
    let mut inputs: Vec<INPUT> = vks
        .iter()
        .map(|vk| key_input(*vk, 0, false, false))
        .collect();
    inputs.extend(vks.iter().rev().map(|vk| key_input(*vk, 0, false, true)));
    send(&inputs)
}

const RUN_KEY: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Run";
const RUN_VALUE: &str = "muse-pc-use";
/// Task Manager and Settings, Apps, Startup write the on/off state
/// here, not in the Run key: a present Run entry with a disabled
/// StartupApproved value never launches, so reading only the Run
/// key reported autostart on while Windows had it off.
const STARTUP_APPROVED_KEY: &str =
    "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\Run";

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Split a Run command into exe path and argument tail. Handles the
/// quoted form this agent writes and the bare form older installers
/// and hand edits leave behind. Pure, unit tested.
pub fn parse_run_command(command: &str) -> (String, String) {
    let command = command.trim();
    if let Some(rest) = command.strip_prefix('"') {
        if let Some(end) = rest.find('"') {
            return (rest[..end].to_string(), rest[end + 1..].trim().to_string());
        }
    }
    match command.find(".exe") {
        Some(end) => (
            command[..end + 4].to_string(),
            command[end + 4..].trim().to_string(),
        ),
        None => (command.to_string(), String::new()),
    }
}

/// StartupApproved payload: 12 bytes, first byte 0x02 means enabled,
/// 0x03 means disabled by the user in Task Manager or Settings,
/// the rest is a FILETIME of the change. Missing or short values
/// count as enabled, matching Windows. Pure, unit tested.
pub fn startup_approved_disabled(bytes: Option<&[u8]>) -> bool {
    matches!(bytes, Some([first, ..]) if *first == 0x03)
}

/// Truthful autostart state for dashboard, health and --doctor.
/// `state` is one of: "off" (no Run entry), "on" (Run entry points
/// at this exe with --watchdog and Windows has not disabled it),
/// "disabled_by_windows", "stale_path" (Run entry points at another
/// exe, typically a moved or old install), "no_watchdog_flag"
/// (this exe, but the agent starts without the watchdog first).
#[derive(Debug, Clone, PartialEq)]
pub struct AutostartStatus {
    pub state: &'static str,
    pub run_command: Option<String>,
    pub exe_matches: bool,
    pub watchdog_flag: bool,
    pub disabled_by_windows: bool,
}

impl AutostartStatus {
    pub fn is_on(&self) -> bool {
        self.state == "on"
    }
}

/// Pure classification so every truthful state is unit tested
/// without touching the registry.
pub fn classify_autostart(
    run_command: Option<&str>,
    approved: Option<&[u8]>,
    current_exe: &str,
) -> AutostartStatus {
    let disabled_by_windows = startup_approved_disabled(approved);
    let Some(command) = run_command.filter(|c| !c.trim().is_empty()) else {
        return AutostartStatus {
            state: "off",
            run_command: None,
            exe_matches: false,
            watchdog_flag: false,
            disabled_by_windows,
        };
    };
    let (exe, args) = parse_run_command(command);
    let exe_matches = exe.eq_ignore_ascii_case(current_exe);
    let watchdog_flag = args.split_whitespace().any(|a| a == "--watchdog");
    let state = if disabled_by_windows {
        "disabled_by_windows"
    } else if !exe_matches {
        "stale_path"
    } else if !watchdog_flag {
        "no_watchdog_flag"
    } else {
        "on"
    };
    AutostartStatus {
        state,
        run_command: Some(command.to_string()),
        exe_matches,
        watchdog_flag,
        disabled_by_windows,
    }
}

fn reg_read_value(key_path: &str, value_name: &str) -> Option<Vec<u8>> {
    use windows::core::PCWSTR;
    use windows::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER, KEY_READ,
    };
    unsafe {
        let mut key = HKEY::default();
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR(wide(key_path).as_ptr()),
            Some(0),
            KEY_READ,
            &mut key,
        )
        .ok()
        .ok()?;
        let name = wide(value_name);
        let mut size = 0u32;
        let sized = RegQueryValueExW(
            key,
            PCWSTR(name.as_ptr()),
            None,
            None,
            None,
            Some(&mut size),
        )
        .is_ok();
        let mut buf = vec![0u8; size as usize];
        let read = sized
            && RegQueryValueExW(
                key,
                PCWSTR(name.as_ptr()),
                None,
                None,
                Some(buf.as_mut_ptr()),
                Some(&mut size),
            )
            .is_ok();
        let _ = RegCloseKey(key);
        if read {
            buf.truncate(size as usize);
            Some(buf)
        } else {
            None
        }
    }
}

fn reg_write_value(
    key_path: &str,
    value_name: &str,
    value_type: windows::Win32::System::Registry::REG_VALUE_TYPE,
    bytes: &[u8],
) -> Result<(), String> {
    use windows::core::PCWSTR;
    use windows::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegSetValueExW, HKEY, HKEY_CURRENT_USER, KEY_SET_VALUE,
        REG_OPTION_NON_VOLATILE,
    };
    unsafe {
        let mut key = HKEY::default();
        RegCreateKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR(wide(key_path).as_ptr()),
            Some(0),
            None,
            REG_OPTION_NON_VOLATILE,
            KEY_SET_VALUE,
            None,
            &mut key,
            None,
        )
        .ok()
        .map_err(|e| format!("open {key_path}: {e}"))?;
        let result = RegSetValueExW(
            key,
            PCWSTR(wide(value_name).as_ptr()),
            Some(0),
            value_type,
            Some(bytes),
        )
        .ok()
        .map_err(|e| format!("set {value_name}: {e}"));
        let _ = RegCloseKey(key);
        result
    }
}

fn reg_delete_value(key_path: &str, value_name: &str) {
    use windows::core::PCWSTR;
    use windows::Win32::System::Registry::{
        RegCloseKey, RegDeleteValueW, RegOpenKeyExW, HKEY, HKEY_CURRENT_USER, KEY_SET_VALUE,
    };
    unsafe {
        let mut key = HKEY::default();
        if RegOpenKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR(wide(key_path).as_ptr()),
            Some(0),
            KEY_SET_VALUE,
            &mut key,
        )
        .is_ok()
        {
            // Already absent counts as removed.
            let _ = RegDeleteValueW(key, PCWSTR(wide(value_name).as_ptr()));
            let _ = RegCloseKey(key);
        }
    }
}

/// Read the real autostart state: Run command plus the
/// StartupApproved flag Windows itself honors.
pub fn autostart_status() -> AutostartStatus {
    let run = reg_read_value(RUN_KEY, RUN_VALUE).map(|bytes| {
        let units: Vec<u16> = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_le_bytes(*pair))
            .take_while(|unit| *unit != 0)
            .collect();
        String::from_utf16_lossy(&units)
    });
    let approved = reg_read_value(STARTUP_APPROVED_KEY, RUN_VALUE);
    let current = std::env::current_exe()
        .map(|exe| exe.to_string_lossy().into_owned())
        .unwrap_or_default();
    classify_autostart(run.as_deref(), approved.as_deref(), &current)
}

/// Autostart is a per-user HKCU Run entry, no admin rights involved.
/// Enabled once by default on first run of v0.8.3+, dashboard toggle
/// turns it off and that choice is respected. True only when the
/// entry points at this exe, launches the watchdog and Windows has
/// not disabled it in Startup settings.
pub fn autostart_enabled() -> bool {
    autostart_status().is_on()
}

pub fn set_autostart(enabled: bool) -> Result<(), String> {
    use windows::Win32::System::Registry::{REG_BINARY, REG_SZ};
    if enabled {
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        // Autostart launches the watchdog, which starts the agent
        // and revives it if it dies. Older entries without the flag
        // still work: the agent spawns a watchdog at startup either
        // way, but classify_autostart reports them honestly.
        let value = wide(&format!("\"{}\" --watchdog", exe.display()));
        let bytes: &[u8] =
            unsafe { std::slice::from_raw_parts(value.as_ptr() as *const u8, value.len() * 2) };
        reg_write_value(RUN_KEY, RUN_VALUE, REG_SZ, bytes)?;
        // Clear a StartupApproved disable left by Task Manager, or
        // the fresh Run entry would still never launch.
        let approved = [0x02u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        reg_write_value(STARTUP_APPROVED_KEY, RUN_VALUE, REG_BINARY, &approved)?;
        // Rescue task rides autostart: logon plus every five
        // minutes, so agent and watchdog both dead still
        // revives. A failure here is reported, not swallowed:
        // autostart on without the rescue layer is exactly the
        // silent gap this closes.
        crate::rescue::ensure_task(&crate::config_dir())
            .map_err(|e| format!("autostart Run entry set, rescue task failed: {e}"))
    } else {
        reg_delete_value(RUN_KEY, RUN_VALUE);
        reg_delete_value(STARTUP_APPROVED_KEY, RUN_VALUE);
        // Autostart off removes the rescue task too, or the
        // five-minute trigger would keep reviving an agent the
        // owner turned off.
        crate::rescue::remove_task()
            .map_err(|e| format!("autostart Run entry removed, rescue task removal failed: {e}"))
    }
}

/// Milliseconds since boot, monotonic. GetTickCount64 wraps after
/// about 49 days of uptime in its 32-bit form; the 64-bit call
/// does not in practice.
pub fn uptime_ms() -> u64 {
    use windows::Win32::System::SystemInformation::GetTickCount64;
    unsafe { GetTickCount64() }
}

/// Stable id of the current Windows boot: boot wall-clock time in
/// unix seconds, derived as now minus uptime. Two calls in one
/// boot agree within a second; a reboot changes it. Used to tell
/// a same-boot intentional stop from a stale stop flag left over
/// from before a reboot. Pure core, unit tested.
pub fn boot_id_from(now_unix: u64, uptime_ms: u64) -> String {
    format!("boot-{}", now_unix.saturating_sub(uptime_ms / 1000))
}

pub fn boot_id() -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    boot_id_from(now, uptime_ms())
}

/// Desktop shortcut file name, exact, no trailing spaces.
pub const SHORTCUT_NAME: &str = "muse-pc-use.lnk";

/// Pure path join so tests can pin the exact shortcut location.
pub fn shortcut_path(desktop: &std::path::Path) -> std::path::PathBuf {
    desktop.join(SHORTCUT_NAME)
}

/// Create or refresh the desktop shortcut. Target is this exe with
/// --open-dashboard: double-click starts the agent when it is down
/// and just opens the dashboard when it is already running.
pub fn create_desktop_shortcut() -> Result<std::path::PathBuf, String> {
    use windows::core::{Interface, PCWSTR};
    use windows::Win32::System::Com::{
        CoCreateInstance, CoInitializeEx, CoTaskMemFree, IPersistFile, CLSCTX_INPROC_SERVER,
        COINIT_APARTMENTTHREADED,
    };
    use windows::Win32::UI::Shell::{
        FOLDERID_Desktop, IShellLinkW, SHGetKnownFolderPath, ShellLink, KF_FLAG_DEFAULT,
    };
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let workdir = exe
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| std::path::PathBuf::from("."));
    unsafe {
        let _ = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
        let desktop_ptr = SHGetKnownFolderPath(&FOLDERID_Desktop, KF_FLAG_DEFAULT, None)
            .map_err(|e| format!("desktop folder: {e}"))?;
        let desktop = desktop_ptr.to_string().map_err(|e| e.to_string())?;
        CoTaskMemFree(Some(desktop_ptr.as_ptr() as *const c_void));
        let link_path = shortcut_path(std::path::Path::new(&desktop));
        let link: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER)
            .map_err(|e| format!("ShellLink: {e}"))?;
        link.SetPath(PCWSTR(wide(&exe.to_string_lossy()).as_ptr()))
            .map_err(|e| format!("shortcut target: {e}"))?;
        link.SetArguments(PCWSTR(wide("--open-dashboard").as_ptr()))
            .map_err(|e| format!("shortcut args: {e}"))?;
        link.SetWorkingDirectory(PCWSTR(wide(&workdir.to_string_lossy()).as_ptr()))
            .map_err(|e| format!("shortcut workdir: {e}"))?;
        link.SetIconLocation(PCWSTR(wide(&exe.to_string_lossy()).as_ptr()), 0)
            .map_err(|e| format!("shortcut icon: {e}"))?;
        let _ = link.SetShowCmd(windows::Win32::UI::WindowsAndMessaging::SW_SHOWMINNOACTIVE);
        link.SetDescription(PCWSTR(wide("muse-pc-use agent dashboard").as_ptr()))
            .map_err(|e| format!("shortcut description: {e}"))?;
        let persist: IPersistFile = link.cast().map_err(|e| format!("IPersistFile: {e}"))?;
        persist
            .Save(PCWSTR(wide(&link_path.to_string_lossy()).as_ptr()), true)
            .map_err(|e| format!("save shortcut: {e}"))?;
        Ok(link_path)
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
                if let Ok(process) = OpenProcess(
                    windows::Win32::System::Threading::PROCESS_ALL_ACCESS,
                    false,
                    pid,
                ) {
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

// ---- Tray icon with mode indicator (v0.6.0) ----

/// Mode colors for the tray dot: Observe slate, Approve teal,
/// Auto blue, Turbo amber. Pure, so the mapping is testable.
pub fn tray_mode_color(mode: &str) -> (u8, u8, u8) {
    match mode {
        "observe" => (100, 116, 139),
        "approve" => (20, 184, 166),
        "auto" => (59, 130, 246),
        "turbo" => (245, 158, 11),
        _ => (100, 116, 139),
    }
}

pub fn tray_tooltip(mode: &str, elevated: bool) -> String {
    let label = match mode {
        "observe" => "Observe",
        "approve" => "Approve",
        "auto" => "Auto",
        "turbo" => "Turbo",
        other => other,
    };
    if elevated {
        format!("muse-pc-use: {label} (elevated)")
    } else {
        format!("muse-pc-use: {label}")
    }
}

struct TrayCallbacks {
    mode: Box<dyn Fn() -> String + Send>,
    pending: Box<dyn Fn() -> Option<(u64, String)> + Send>,
    last_balloon: std::cell::Cell<u64>,
    blink: std::cell::Cell<bool>,
    kill: Box<dyn Fn() + Send>,
    quit: Box<dyn Fn() -> bool + Send>,
    port: u16,
}

const TRAY_MSG: u32 = 0x8000 + 1; // WM_APP + 1
const TRAY_TIMER: usize = 1;
const MENU_OPEN: usize = 101;
const MENU_KILL: usize = 102;
const MENU_QUIT: usize = 103;
const MENU_CONSOLE: usize = 104;

fn make_dot_icon(mode: &str) -> windows::Win32::UI::WindowsAndMessaging::HICON {
    use windows::Win32::Foundation::COLORREF;
    use windows::Win32::Graphics::Gdi::{
        CreateBitmap, CreateCompatibleBitmap, CreateCompatibleDC, DeleteDC, DeleteObject, GetDC,
        ReleaseDC, SelectObject, SetPixel,
    };
    use windows::Win32::UI::WindowsAndMessaging::{CreateIconIndirect, ICONINFO};
    let (r, g, b) = tray_mode_color(mode);
    unsafe {
        let screen_dc = GetDC(None);
        let mem_dc = CreateCompatibleDC(Some(screen_dc));
        let color_bmp = CreateCompatibleBitmap(screen_dc, 32, 32);
        let old = SelectObject(mem_dc, color_bmp.into());
        // Transparent corners via mask; filled circle in mode color.
        for y in 0..32 {
            for x in 0..32 {
                let dx = x as f32 - 15.5;
                let dy = y as f32 - 15.5;
                let inside = dx * dx + dy * dy <= 15.0 * 15.0;
                let color = if inside {
                    COLORREF((r as u32) | ((g as u32) << 8) | ((b as u32) << 16))
                } else {
                    COLORREF(0)
                };
                let _ = SetPixel(mem_dc, x, y, color);
            }
        }
        SelectObject(mem_dc, old);
        // Mask: 1 = transparent. Build monochrome bitmap rows.
        let mut mask_bits = [0u8; 32 * 4];
        for y in 0..32usize {
            for x in 0..32usize {
                let dx = x as f32 - 15.5;
                let dy = y as f32 - 15.5;
                if dx * dx + dy * dy > 15.0 * 15.0 {
                    mask_bits[y * 4 + x / 8] |= 0x80 >> (x % 8);
                }
            }
        }
        let mask_bmp = CreateBitmap(32, 32, 1, 1, Some(mask_bits.as_ptr() as *const c_void));
        let info = ICONINFO {
            fIcon: BOOL(1),
            xHotspot: 0,
            yHotspot: 0,
            hbmMask: mask_bmp,
            hbmColor: color_bmp,
        };
        let icon = CreateIconIndirect(&info).unwrap_or_default();
        let _ = DeleteObject(color_bmp.into());
        let _ = DeleteObject(mask_bmp.into());
        let _ = DeleteDC(mem_dc);
        ReleaseDC(None, screen_dc);
        icon
    }
}

/// Balloon for a pending approval: tool name only, never the
/// command, path or summary. Click opens the dashboard.
fn tray_balloon(hwnd: HWND, tool: &str) {
    use windows::Win32::UI::Shell::{
        Shell_NotifyIconW, NIF_INFO, NIIF_INFO, NIM_MODIFY, NOTIFYICONDATAW,
    };
    let mut data = NOTIFYICONDATAW {
        cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
        hWnd: hwnd,
        uID: 1,
        uFlags: NIF_INFO,
        dwInfoFlags: NIIF_INFO,
        ..Default::default()
    };
    let title = format!("muse-pc-use: approval needed ({tool})");
    for (i, unit) in title.encode_utf16().take(63).enumerate() {
        data.szInfoTitle[i] = unit;
    }
    let text = "Click to open the dashboard and approve or reject.";
    for (i, unit) in text.encode_utf16().take(255).enumerate() {
        data.szInfo[i] = unit;
    }
    unsafe {
        let _ = Shell_NotifyIconW(NIM_MODIFY, &data);
    }
}

fn tray_notify(hwnd: HWND, message: windows::Win32::UI::Shell::NOTIFY_ICON_MESSAGE, mode: &str) {
    use windows::Win32::UI::Shell::{
        Shell_NotifyIconW, NIF_ICON, NIF_MESSAGE, NIF_TIP, NOTIFYICONDATAW,
    };
    let mut data = NOTIFYICONDATAW {
        cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
        hWnd: hwnd,
        uID: 1,
        uFlags: NIF_MESSAGE | NIF_ICON | NIF_TIP,
        uCallbackMessage: TRAY_MSG,
        hIcon: make_dot_icon(mode),
        ..Default::default()
    };
    let tip = tray_tooltip(mode, is_elevated());
    for (i, unit) in tip.encode_utf16().take(127).enumerate() {
        data.szTip[i] = unit;
    }
    unsafe {
        let _ = Shell_NotifyIconW(message, &data);
        if !data.hIcon.is_invalid() {
            let _ = windows::Win32::UI::WindowsAndMessaging::DestroyIcon(data.hIcon);
        }
    }
}

extern "system" fn tray_wndproc(
    hwnd: HWND,
    msg: u32,
    wparam: windows::Win32::Foundation::WPARAM,
    lparam: LPARAM,
) -> windows::Win32::Foundation::LRESULT {
    use windows::Win32::Foundation::{LRESULT, POINT};
    use windows::Win32::UI::Shell::{NIM_DELETE, NIM_MODIFY};
    use windows::Win32::UI::WindowsAndMessaging::{
        AppendMenuW, CreatePopupMenu, DefWindowProcW, DestroyMenu, GetCursorPos, PostQuitMessage,
        SetForegroundWindow, TrackPopupMenu, MF_STRING, TPM_BOTTOMALIGN, TPM_LEFTALIGN, WM_COMMAND,
        WM_DESTROY, WM_LBUTTONDBLCLK, WM_RBUTTONUP, WM_TIMER,
    };
    unsafe {
        let ptr = windows::Win32::UI::WindowsAndMessaging::GetWindowLongPtrW(
            hwnd,
            windows::Win32::UI::WindowsAndMessaging::GWLP_USERDATA,
        ) as *mut TrayCallbacks;
        if ptr.is_null() {
            return DefWindowProcW(hwnd, msg, wparam, lparam);
        }
        let cb = &*ptr;
        match msg {
            WM_TIMER => {
                match (cb.pending)() {
                    Some((id, tool)) => {
                        if cb.last_balloon.get() != id {
                            cb.last_balloon.set(id);
                            tray_balloon(hwnd, &tool);
                        }
                        cb.blink.set(!cb.blink.get());
                        let mode = if cb.blink.get() { "turbo" } else { "approve" };
                        tray_notify(hwnd, NIM_MODIFY, mode);
                    }
                    None => {
                        cb.last_balloon.set(0);
                        tray_notify(hwnd, NIM_MODIFY, &(cb.mode)());
                    }
                }
                LRESULT(0)
            }
            TRAY_MSG => {
                let event = (lparam.0 & 0xffff) as u32;
                if event == WM_RBUTTONUP {
                    let menu = CreatePopupMenu().unwrap_or_default();
                    let mode = (cb.mode)();
                    let header = wide(&tray_tooltip(&mode, is_elevated()));
                    let _ = AppendMenuW(
                        menu,
                        MF_STRING | windows::Win32::UI::WindowsAndMessaging::MF_GRAYED,
                        100,
                        windows::core::PCWSTR(header.as_ptr()),
                    );
                    let console_label = wide(if crate::console::is_visible() {
                        "Hide terminal"
                    } else {
                        "Open terminal"
                    });
                    let _ = AppendMenuW(
                        menu,
                        MF_STRING,
                        MENU_CONSOLE,
                        windows::core::PCWSTR(console_label.as_ptr()),
                    );
                    let open = wide("Open dashboard");
                    let _ = AppendMenuW(
                        menu,
                        MF_STRING,
                        MENU_OPEN,
                        windows::core::PCWSTR(open.as_ptr()),
                    );
                    let kill = wide("Kill switch: Observe");
                    let _ = AppendMenuW(
                        menu,
                        MF_STRING,
                        MENU_KILL,
                        windows::core::PCWSTR(kill.as_ptr()),
                    );
                    let quit = wide("Exit muse-pc-use");
                    let _ = AppendMenuW(
                        menu,
                        MF_STRING,
                        MENU_QUIT,
                        windows::core::PCWSTR(quit.as_ptr()),
                    );
                    let mut pt = POINT::default();
                    let _ = GetCursorPos(&mut pt);
                    let _ = SetForegroundWindow(hwnd);
                    let _ = TrackPopupMenu(
                        menu,
                        TPM_LEFTALIGN | TPM_BOTTOMALIGN,
                        pt.x,
                        pt.y,
                        Some(0),
                        hwnd,
                        None,
                    );
                    let _ = DestroyMenu(menu);
                } else if event == WM_LBUTTONDBLCLK
                    || event == 0x0405
                    || event == windows::Win32::UI::WindowsAndMessaging::WM_LBUTTONUP
                {
                    open_dashboard(cb.port);
                }
                LRESULT(0)
            }
            WM_COMMAND => {
                match wparam.0 & 0xffff {
                    MENU_OPEN => open_dashboard(cb.port),
                    MENU_CONSOLE => {
                        if crate::console::is_visible() {
                            crate::console::hide();
                        } else {
                            crate::console::show();
                        }
                    }
                    MENU_KILL => {
                        (cb.kill)();
                        tray_notify(hwnd, NIM_MODIFY, &(cb.mode)());
                    }
                    MENU_QUIT => {
                        // Intentional stop: let the watchdog know
                        // before exiting, or it would revive us.
                        // A failed stop flag keeps the agent alive
                        // instead of exiting into a respawn.
                        if (cb.quit)() {
                            tray_notify(hwnd, NIM_DELETE, &(cb.mode)());
                            PostQuitMessage(0);
                            std::process::exit(0);
                        }
                    }
                    _ => {}
                }
                LRESULT(0)
            }
            WM_DESTROY => {
                PostQuitMessage(0);
                LRESULT(0)
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }
}

pub fn open_dashboard(port: u16) {
    let url = wide(&format!("http://127.0.0.1:{port}/"));
    let verb = wide("open");
    unsafe {
        let _ = windows::Win32::UI::Shell::ShellExecuteW(
            None,
            windows::core::PCWSTR(verb.as_ptr()),
            windows::core::PCWSTR(url.as_ptr()),
            None,
            None,
            windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL,
        );
    }
}

/// Spawn the tray thread: hidden window, Shell_NotifyIcon, mode
/// polled every 2 seconds so dashboard changes recolor the dot.
/// Menu: open terminal, open dashboard, kill switch to Observe, exit. The tray
/// is local UI only; it never touches the API surface.
pub fn spawn_tray(
    port: u16,
    mode: impl Fn() -> String + Send + 'static,
    pending: impl Fn() -> Option<(u64, String)> + Send + 'static,
    kill: impl Fn() + Send + 'static,
    quit: impl Fn() -> bool + Send + 'static,
) {
    std::thread::spawn(move || unsafe {
        use windows::Win32::System::LibraryLoader::GetModuleHandleW;
        use windows::Win32::UI::Shell::NIM_ADD;
        use windows::Win32::UI::WindowsAndMessaging::{
            CreateWindowExW, DispatchMessageW, GetMessageW, RegisterClassW, SetTimer,
            SetWindowLongPtrW, TranslateMessage, GWLP_USERDATA, HWND_MESSAGE, MSG, WINDOW_EX_STYLE,
            WINDOW_STYLE, WNDCLASSW,
        };
        let class_name = wide("muse-pc-use-tray");
        let instance = GetModuleHandleW(None).unwrap_or_default();
        let class = WNDCLASSW {
            lpfnWndProc: Some(tray_wndproc),
            hInstance: instance.into(),
            lpszClassName: windows::core::PCWSTR(class_name.as_ptr()),
            ..Default::default()
        };
        if RegisterClassW(&class) == 0 {
            return;
        }
        let hwnd = match CreateWindowExW(
            WINDOW_EX_STYLE(0),
            windows::core::PCWSTR(class_name.as_ptr()),
            windows::core::PCWSTR(class_name.as_ptr()),
            WINDOW_STYLE(0),
            0,
            0,
            0,
            0,
            Some(HWND_MESSAGE),
            None,
            Some(instance.into()),
            None,
        ) {
            Ok(hwnd) => hwnd,
            Err(_) => return,
        };
        let callbacks = Box::into_raw(Box::new(TrayCallbacks {
            mode: Box::new(mode),
            pending: Box::new(pending),
            last_balloon: std::cell::Cell::new(0),
            blink: std::cell::Cell::new(false),
            kill: Box::new(kill),
            quit: Box::new(quit),
            port,
        }));
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, callbacks as isize);
        tray_notify(hwnd, NIM_ADD, &((*callbacks).mode)());
        let _ = SetTimer(Some(hwnd), TRAY_TIMER, 700, None);
        let mut msg = MSG::default();
        while GetMessageW(&mut msg, None, 0, 0).as_bool() {
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    });
}

// ---- Elevated mode (v0.6.0, opt-in) ----

/// True when this process token is elevated (admin). Read-only.
pub fn is_elevated() -> bool {
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::Security::{
        GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION::default();
        let mut size = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            Some(&mut elevation as *mut _ as *mut c_void),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut size,
        )
        .is_ok();
        let _ = CloseHandle(token);
        ok && elevation.TokenIsElevated != 0
    }
}

/// Relaunch this exe elevated through the UAC prompt (verb runas).
/// The user approves or cancels in the prompt; cancel returns Err
/// and the current agent keeps running. The child gets
/// --wait-port so it binds after this process exits.
pub fn relaunch_elevated() -> Result<(), String> {
    relaunch(true)
}

/// Relaunch this exe without elevation (opt-out from elevated).
pub fn relaunch_normal() -> Result<(), String> {
    relaunch(false)
}

fn relaunch(elevated: bool) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let verb = wide(if elevated { "runas" } else { "open" });
    let file = wide(&exe.to_string_lossy());
    let params = wide("--wait-port");
    let result = unsafe {
        windows::Win32::UI::Shell::ShellExecuteW(
            None,
            windows::core::PCWSTR(verb.as_ptr()),
            windows::core::PCWSTR(file.as_ptr()),
            windows::core::PCWSTR(params.as_ptr()),
            None,
            windows::Win32::UI::WindowsAndMessaging::SW_HIDE,
        )
    };
    // ShellExecuteW returns > 32 on success, an error code otherwise
    // (1223 when the user cancels the UAC prompt).
    if result.0 as isize > 32 {
        Ok(())
    } else {
        Err(format!(
            "relaunch refused or cancelled (ShellExecute {})",
            result.0 as isize
        ))
    }
}

#[cfg(test)]
mod tray_tests {
    use super::{
        boot_id_from, classify_autostart, parse_run_command, shortcut_path,
        startup_approved_disabled, tray_mode_color, tray_tooltip, SHORTCUT_NAME,
    };

    #[test]
    fn tray_colors_and_tooltip_per_mode() {
        assert_ne!(tray_mode_color("turbo"), tray_mode_color("observe"));
        assert_ne!(tray_mode_color("approve"), tray_mode_color("auto"));
        assert_eq!(tray_tooltip("turbo", false), "muse-pc-use: Turbo");
        assert_eq!(
            tray_tooltip("observe", true),
            "muse-pc-use: Observe (elevated)"
        );
    }

    #[test]
    fn shortcut_path_is_exact() {
        // No trailing spaces or NBSP in the file name: a past
        // shortcut bug shipped a target with a trailing NBSP.
        assert_eq!(SHORTCUT_NAME, "muse-pc-use.lnk");
        assert_eq!(
            shortcut_path(std::path::Path::new(r"C:\Users\x\Desktop")),
            std::path::PathBuf::from(r"C:\Users\x\Desktop\muse-pc-use.lnk")
        );
    }
    #[test]
    fn run_command_parsing_quoted_and_bare() {
        assert_eq!(
            parse_run_command(r#""C:\Users\x\muse-host-agent.exe" --watchdog"#),
            (
                r"C:\Users\x\muse-host-agent.exe".to_string(),
                "--watchdog".to_string()
            )
        );
        assert_eq!(
            parse_run_command(r"C:\old\muse-host-agent.exe --watchdog"),
            (
                r"C:\old\muse-host-agent.exe".to_string(),
                "--watchdog".to_string()
            )
        );
        assert_eq!(parse_run_command(""), (String::new(), String::new()));
    }

    #[test]
    fn autostart_classification_is_truthful() {
        let exe = r"C:\Users\x\AppData\Local\muse-pc-use\muse-host-agent.exe";
        let on = format!("\"{exe}\" --watchdog");
        assert_eq!(classify_autostart(Some(&on), None, exe).state, "on");
        assert!(classify_autostart(Some(&on), Some(&[0x02, 0, 0, 0]), exe).is_on());
        // Task Manager disable wins over a perfect Run entry.
        let disabled = classify_autostart(Some(&on), Some(&[0x03, 0, 0, 0]), exe);
        assert_eq!(disabled.state, "disabled_by_windows");
        assert!(!disabled.is_on());
        assert!(startup_approved_disabled(Some(&[0x03])));
        assert!(!startup_approved_disabled(Some(&[0x02])));
        assert!(!startup_approved_disabled(None));
        // Moved install: entry points at the old copy.
        let stale = r#""C:\old\muse-host-agent.exe" --watchdog"#;
        assert_eq!(
            classify_autostart(Some(stale), None, exe).state,
            "stale_path"
        );
        // This exe without the watchdog flag.
        let bare = format!("\"{exe}\"");
        assert_eq!(
            classify_autostart(Some(&bare), None, exe).state,
            "no_watchdog_flag"
        );
        assert_eq!(classify_autostart(None, None, exe).state, "off");
        assert_eq!(classify_autostart(Some("  "), None, exe).state, "off");
        // Case-insensitive path match, as Windows paths are.
        let upper = format!("\"{}\" --watchdog", exe.to_uppercase());
        assert_eq!(classify_autostart(Some(&upper), None, exe).state, "on");
    }

    #[test]
    fn boot_id_stable_within_boot_changes_after_reboot() {
        // Same boot sampled 60 s apart: identical id.
        assert_eq!(
            boot_id_from(1_000_000, 3_600_000),
            boot_id_from(1_000_060, 3_660_000)
        );
        // After a reboot uptime resets, id moves to the new boot.
        assert_ne!(
            boot_id_from(1_000_000, 3_600_000),
            boot_id_from(1_100_000, 60_000)
        );
    }
}
