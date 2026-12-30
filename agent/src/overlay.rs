//! AnyDesk-style agent cursor overlay and control session (v1.1.0).
//! Label is exactly "Muse agent". First GUI action starts a
//! control session: outside Turbo+persistent the user must Allow
//! (overlay pill, dashboard, 120 s wait); Turbo+persistent acts
//! immediately with no prompt. The user can take control back at
//! any time (pill button or Ctrl+Alt+M); GUI input then refuses
//! with paused_by_user until Return control. Reads, files and
//! shell are never gated by the session.
//!
//! The pill is a notice, not a permanent fixture (v1.1.8): it
//! auto-hides 20 s after a takeover or after the last GUI
//! action, an Active session with no GUI action for 120 s
//! expires back to Idle, the X dismisses the pill for the
//! current session state, and "Never show" persists in config
//! until re-enabled in the dashboard. Before this the pill
//! showed whenever the session was not Idle and no transition
//! ever returned it to Idle, so "You have control" stayed on
//! screen forever.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub const LABEL: &str = "Muse agent";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Session {
    Idle,
    Pending,
    Active,
    TakenOver,
}

/// Pill stays up this long after a takeover, and after the
/// last GUI action while Active, then hides on its own.
pub const PILL_SHOW_SECS: u64 = 20;
/// An Active session with no GUI action for this long expires
/// to Idle, so the next GUI call starts a fresh session.
pub const ACTIVE_IDLE_SECS: u64 = 120;

pub struct Control {
    pub enabled: bool,
    pub never_show: bool,
    pub dismissed: bool,
    pub session_since: Option<Instant>,
    pub last_action: Option<Instant>,
    pub session: Session,
    pub decision: Option<bool>,
    pub status: String,
    pub x: i32,
    pub y: i32,
    pub visible_until: Option<Instant>,
    pub thread_started: bool,
    pub granted: bool,
}

static CONTROL: Mutex<Control> = Mutex::new(Control {
    enabled: true,
    never_show: false,
    dismissed: false,
    session_since: None,
    last_action: None,
    session: Session::Idle,
    decision: None,
    status: String::new(),
    x: 0,
    y: 0,
    visible_until: None,
    thread_started: false,
    granted: false,
});

type PersistHandler = Arc<dyn Fn(bool) + Send + Sync>;
static PERSIST: Mutex<Option<PersistHandler>> = Mutex::new(None);

/// The server registers how a pill "Never show" click is
/// written to config (it owns State and the config path).
pub fn set_persist_handler(handler: PersistHandler) {
    *PERSIST.lock().unwrap() = Some(handler);
}

pub fn set_never_show(never_show: bool) {
    let mut c = CONTROL.lock().unwrap();
    c.never_show = never_show;
    if !never_show {
        c.dismissed = false;
    }
    ensure_thread(&mut c);
}

/// X on the pill: hide it for the current session state. A
/// state change (take, return, new Allow request) shows it
/// again unless "Never show" is on.
pub fn dismiss_pill() {
    CONTROL.lock().unwrap().dismissed = true;
}

/// "Never show" on the pill: hide it for good, persisted via
/// the registered handler; the dashboard re-enables it.
pub fn never_show_pill() {
    {
        let mut c = CONTROL.lock().unwrap();
        c.never_show = true;
        c.dismissed = true;
    }
    if let Some(handler) = PERSIST.lock().unwrap().clone() {
        handler(true);
    }
}

fn transition(c: &mut Control, session: Session, status: &str) {
    c.session = session;
    c.status = status.to_string();
    c.session_since = Some(Instant::now());
    c.dismissed = false;
}

/// Expire an idle Active session. Called from the overlay
/// loop, health, snapshot and the GUI gate so no path can
/// observe a session that should already be gone.
pub fn tick() {
    let mut c = CONTROL.lock().unwrap();
    if c.session == Session::Active {
        let idle = c
            .last_action
            .or(c.session_since)
            .map(|t| t.elapsed() >= Duration::from_secs(ACTIVE_IDLE_SECS))
            .unwrap_or(true);
        if idle {
            c.granted = false;
            transition(&mut c, Session::Idle, "idle");
        }
    }
}

/// Pure pill visibility: Pending waits for a decision, Active
/// and TakenOver are notices that fade after PILL_SHOW_SECS.
pub fn pill_visible(
    enabled: bool,
    never_show: bool,
    dismissed: bool,
    session: Session,
    session_age_secs: u64,
    action_age_secs: u64,
) -> bool {
    if !enabled || never_show || dismissed {
        return false;
    }
    match session {
        Session::Idle => false,
        Session::Pending => true,
        Session::Active => action_age_secs.min(session_age_secs) < PILL_SHOW_SECS,
        Session::TakenOver => session_age_secs < PILL_SHOW_SECS,
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PillAction {
    Allow,
    Deny,
    Take,
    Return,
    Dismiss,
    NeverShow,
    None,
}

/// Pill is 560 px wide: main button left, then [Never show],
/// then [X] at the right edge. Pure so the zones are tested
/// without a window.
pub fn pill_click(session: Session, x: i32) -> PillAction {
    if session == Session::Idle {
        return PillAction::None;
    }
    if x >= 516 {
        return PillAction::Dismiss;
    }
    if x >= 400 {
        return PillAction::NeverShow;
    }
    match session {
        Session::Pending if x > 300 => PillAction::Deny,
        Session::Pending if x > 230 => PillAction::Allow,
        Session::Pending => PillAction::None,
        Session::Active => PillAction::Take,
        Session::TakenOver => PillAction::Return,
        Session::Idle => PillAction::None,
    }
}

pub fn set_enabled(enabled: bool) {
    let mut c = CONTROL.lock().unwrap();
    c.enabled = enabled;
    if enabled {
        ensure_thread(&mut c);
    }
}

pub fn snapshot() -> (bool, Session, String) {
    tick();
    let c = CONTROL.lock().unwrap();
    (c.enabled, c.session, c.status.clone())
}

pub fn health_value() -> serde_json::Value {
    tick();
    let c = CONTROL.lock().unwrap();
    serde_json::json!({
        "overlay_enabled": c.enabled,
        "control_pill_never_show": c.never_show,
        "overlay_label": LABEL,
        "control_session": match c.session {
            Session::Idle => "idle",
            Session::Pending => "pending_allow",
            Session::Active => "agent_controlling",
            Session::TakenOver => "user_took_control",
        },
        "control_status": c.status,
        "takeover_hotkey": "Ctrl+Alt+M",
    })
}

/// Pure decision: prompt unless Turbo with the persistent
/// checkbox, exactly as the user specified.
pub fn prompt_required(mode: &str, turbo_persistent: bool) -> bool {
    !(mode == "turbo" && turbo_persistent)
}

/// Gate one GUI call. Ok = may run. Err(code, message).
pub fn ensure_session(mode: &str, turbo_persistent: bool) -> Result<(), (&'static str, String)> {
    tick();
    {
        let mut c = CONTROL.lock().unwrap();
        match c.session {
            Session::Active => return Ok(()),
            Session::TakenOver => {
                return Err((
                    "paused_by_user",
                    "the user took control back; GUI input waits until Return control in the dashboard or Ctrl+Alt+M".to_string(),
                ));
            }
            Session::Pending => {}
            Session::Idle => {
                if !prompt_required(mode, turbo_persistent) {
                    c.granted = true;
                    transition(&mut c, Session::Active, "controlling");
                    ensure_thread(&mut c);
                    return Ok(());
                }
                transition(&mut c, Session::Pending, "waiting for Allow");
                c.decision = None;
                ensure_thread(&mut c);
            }
        }
    }
    // Wait up to 120 s for Allow/Deny (pill or dashboard).
    let deadline = Instant::now() + Duration::from_secs(120);
    loop {
        std::thread::sleep(Duration::from_millis(200));
        let mut c = CONTROL.lock().unwrap();
        match c.session {
            Session::Active => return Ok(()),
            Session::TakenOver => {
                return Err((
                    "paused_by_user",
                    "the user took control back; GUI input waits until Return control".to_string(),
                ));
            }
            _ => {}
        }
        if let Some(allowed) = c.decision.take() {
            if allowed {
                c.granted = true;
                transition(&mut c, Session::Active, "controlling");
                return Ok(());
            }
            c.granted = false;
            transition(&mut c, Session::Idle, "denied by user");
            return Err((
                "control_denied",
                "the user denied agent control; ask again with the next GUI call".to_string(),
            ));
        }
        if Instant::now() >= deadline {
            transition(&mut c, Session::Idle, "allow request timed out");
            return Err((
                "control_timeout",
                "no Allow within 120 seconds; GUI input did not run".to_string(),
            ));
        }
    }
}

pub fn allow() {
    let mut c = CONTROL.lock().unwrap();
    if c.session == Session::Pending {
        c.decision = Some(true);
    }
}
pub fn deny() {
    let mut c = CONTROL.lock().unwrap();
    if c.session == Session::Pending {
        c.decision = Some(false);
    }
}
pub fn take_control() {
    let mut c = CONTROL.lock().unwrap();
    if c.session == Session::Active || c.session == Session::Pending {
        transition(&mut c, Session::TakenOver, "user has control");
        c.decision = None;
        ensure_thread(&mut c);
    }
}
pub fn return_control() {
    let mut c = CONTROL.lock().unwrap();
    if c.session == Session::TakenOver {
        if c.granted {
            transition(&mut c, Session::Active, "controlling");
        } else {
            transition(&mut c, Session::Idle, "waiting for Allow");
        }
        ensure_thread(&mut c);
    }
}
/// Record a GUI action for the cursor overlay.
pub fn note_action(tool: &str, body: &serde_json::Value) {
    let status = match tool {
        "click" | "click_element" => "click",
        "type_text" | "type_element" | "key" => "typing",
        "scroll" => "scroll",
        "move_mouse" => "move",
        "batch" => "batch",
        "clipboard_set" => "clipboard",
        _ => return,
    };
    let mut c = CONTROL.lock().unwrap();
    if !c.enabled {
        return;
    }
    if let (Some(x), Some(y)) = (
        body.get("x").and_then(|v| v.as_i64()),
        body.get("y").and_then(|v| v.as_i64()),
    ) {
        c.x = x as i32;
        c.y = y as i32;
    } else {
        #[cfg(windows)]
        {
            use windows::Win32::Foundation::POINT;
            use windows::Win32::UI::WindowsAndMessaging::GetCursorPos;
            let mut pt = POINT::default();
            unsafe {
                let _ = GetCursorPos(&mut pt);
            }
            c.x = pt.x;
            c.y = pt.y;
        }
    }
    c.status = status.to_string();
    c.last_action = Some(Instant::now());
    c.visible_until = Some(Instant::now() + Duration::from_millis(1500));
    ensure_thread(&mut c);
}

fn ensure_thread(c: &mut Control) {
    if c.thread_started {
        return;
    }
    c.thread_started = true;
    #[cfg(windows)]
    std::thread::spawn(win_overlay::run);
}

#[cfg(windows)]
mod win_overlay {
    use super::{
        allow, deny, dismiss_pill, never_show_pill, pill_click, pill_visible, return_control,
        snapshot, take_control, tick, PillAction, Session, CONTROL, LABEL,
    };
    use std::time::Instant;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{COLORREF, HWND, LPARAM, LRESULT, RECT, WPARAM};
    use windows::Win32::Graphics::Gdi::{
        BeginPaint, CreateFontW, CreateSolidBrush, DeleteObject, EndPaint, FillRect,
        InvalidateRect, SelectObject, SetBkMode, SetTextColor, TextOutW, PAINTSTRUCT, TRANSPARENT,
    };
    use windows::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows::Win32::UI::Input::KeyboardAndMouse::{RegisterHotKey, MOD_ALT, MOD_CONTROL};
    use windows::Win32::UI::WindowsAndMessaging::*;

    const WM_HOTKEY_MSG: u32 = 0x0312;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    unsafe fn draw(hwnd: HWND, text: &str, accent: bool) {
        let mut ps = PAINTSTRUCT::default();
        let hdc = BeginPaint(hwnd, &mut ps);
        let mut rect = RECT::default();
        let _ = GetClientRect(hwnd, &mut rect);
        let brush = CreateSolidBrush(COLORREF(0x00241f1c));
        FillRect(hdc, &rect, brush);
        let _ = DeleteObject(brush.into());
        // Accent bar on the left.
        let bar = CreateSolidBrush(COLORREF(if accent { 0x00c8a24d } else { 0x00808080 }));
        let bar_rect = RECT {
            left: 0,
            top: 0,
            right: 4,
            bottom: rect.bottom,
        };
        FillRect(hdc, &bar_rect, bar);
        let _ = DeleteObject(bar.into());
        let font = CreateFontW(
            15,
            0,
            0,
            0,
            600,
            0,
            0,
            0,
            windows::Win32::Graphics::Gdi::FONT_CHARSET(0),
            windows::Win32::Graphics::Gdi::FONT_OUTPUT_PRECISION(0),
            windows::Win32::Graphics::Gdi::FONT_CLIP_PRECISION(0),
            windows::Win32::Graphics::Gdi::FONT_QUALITY(0),
            0,
            PCWSTR(wide("Segoe UI").as_ptr()),
        );
        let old = SelectObject(hdc, font.into());
        SetBkMode(hdc, TRANSPARENT);
        SetTextColor(hdc, COLORREF(0x00f2f2f2));
        let w = wide(text);
        let _ = TextOutW(hdc, 12, 8, &w[..w.len() - 1]);
        SelectObject(hdc, old);
        let _ = DeleteObject(font.into());
        let _ = EndPaint(hwnd, &ps);
    }

    extern "system" fn cursor_proc(hwnd: HWND, msg: u32, w: WPARAM, l: LPARAM) -> LRESULT {
        unsafe {
            if msg == WM_PAINT {
                let (_, _, status) = snapshot();
                draw(hwnd, &format!("{LABEL} - {status}"), true);
                return LRESULT(0);
            }
            DefWindowProcW(hwnd, msg, w, l)
        }
    }

    extern "system" fn pill_proc(hwnd: HWND, msg: u32, w: WPARAM, l: LPARAM) -> LRESULT {
        unsafe {
            match msg {
                WM_PAINT => {
                    let (_, session, _) = snapshot();
                    let text = match session {
                        Session::Pending => format!(
                            "{LABEL} wants control   [Allow]  [Deny]      [Never show]  [X]"
                        ),
                        Session::Active => format!(
                            "{LABEL} is controlling   [Take control]      [Never show]  [X]"
                        ),
                        Session::TakenOver => {
                            "You have control   [Return control]      [Never show]  [X]".to_string()
                        }
                        Session::Idle => String::new(),
                    };
                    draw(hwnd, &text, session == Session::Active);
                    LRESULT(0)
                }
                WM_LBUTTONDOWN => {
                    let x = (l.0 & 0xffff) as i16 as i32;
                    let (_, session, _) = snapshot();
                    match pill_click(session, x) {
                        PillAction::Allow => allow(),
                        PillAction::Deny => deny(),
                        PillAction::Take => take_control(),
                        PillAction::Return => return_control(),
                        PillAction::Dismiss => dismiss_pill(),
                        PillAction::NeverShow => never_show_pill(),
                        PillAction::None => {}
                    }
                    LRESULT(0)
                }
                WM_HOTKEY_MSG => {
                    let (_, session, _) = snapshot();
                    match session {
                        Session::Active | Session::Pending => take_control(),
                        Session::TakenOver => return_control(),
                        Session::Idle => {}
                    }
                    LRESULT(0)
                }
                _ => DefWindowProcW(hwnd, msg, w, l),
            }
        }
    }

    pub fn run() {
        unsafe {
            let instance = GetModuleHandleW(None).unwrap_or_default();
            for (name, proc) in [
                (
                    "MuseAgentCursor",
                    cursor_proc as extern "system" fn(HWND, u32, WPARAM, LPARAM) -> LRESULT,
                ),
                (
                    "MuseAgentPill",
                    pill_proc as extern "system" fn(HWND, u32, WPARAM, LPARAM) -> LRESULT,
                ),
            ] {
                let class = WNDCLASSW {
                    lpfnWndProc: Some(proc),
                    hInstance: instance.into(),
                    lpszClassName: PCWSTR(wide(name).as_ptr()),
                    ..Default::default()
                };
                RegisterClassW(&class);
            }
            let cursor = CreateWindowExW(
                WS_EX_TOPMOST
                    | WS_EX_LAYERED
                    | WS_EX_TRANSPARENT
                    | WS_EX_NOACTIVATE
                    | WS_EX_TOOLWINDOW,
                PCWSTR(wide("MuseAgentCursor").as_ptr()),
                PCWSTR(wide(LABEL).as_ptr()),
                WS_POPUP,
                0,
                0,
                230,
                36,
                None,
                None,
                Some(instance.into()),
                None,
            )
            .unwrap_or_default();
            let pill = CreateWindowExW(
                WS_EX_TOPMOST | WS_EX_LAYERED | WS_EX_NOACTIVATE | WS_EX_TOOLWINDOW,
                PCWSTR(wide("MuseAgentPill").as_ptr()),
                PCWSTR(wide(LABEL).as_ptr()),
                WS_POPUP,
                0,
                0,
                560,
                36,
                None,
                None,
                Some(instance.into()),
                None,
            )
            .unwrap_or_default();
            for hwnd in [cursor, pill] {
                let _ = SetLayeredWindowAttributes(hwnd, COLORREF(0), 238, LWA_ALPHA);
                // Exclude from screenshots where the OS allows it.
                let _ = SetWindowDisplayAffinity(hwnd, WINDOW_DISPLAY_AFFINITY(0x11));
            }
            let _ = RegisterHotKey(Some(pill), 1, MOD_CONTROL | MOD_ALT, 'M' as u32);
            let mut msg = MSG::default();
            loop {
                while PeekMessageW(&mut msg, None, 0, 0, PM_REMOVE).as_bool() {
                    let _ = TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
                tick();
                let (enabled, session, x, y, visible, show_pill) = {
                    let c = CONTROL.lock().unwrap();
                    let age =
                        |t: Option<Instant>| t.map(|t| t.elapsed().as_secs()).unwrap_or(u64::MAX);
                    (
                        c.enabled,
                        c.session,
                        c.x,
                        c.y,
                        c.visible_until.map(|u| Instant::now() < u).unwrap_or(false),
                        pill_visible(
                            c.enabled,
                            c.never_show,
                            c.dismissed,
                            c.session,
                            age(c.session_since),
                            age(c.last_action),
                        ),
                    )
                };
                if enabled && visible && session == Session::Active {
                    let _ = SetWindowPos(
                        cursor,
                        Some(HWND_TOPMOST),
                        x + 14,
                        y + 18,
                        230,
                        36,
                        SWP_NOACTIVATE | SWP_SHOWWINDOW,
                    );
                    let _ = InvalidateRect(Some(cursor), None, true);
                } else {
                    let _ = ShowWindow(cursor, SW_HIDE);
                }
                if show_pill {
                    let sw = GetSystemMetrics(SM_CXSCREEN);
                    let sh = GetSystemMetrics(SM_CYSCREEN);
                    let _ = SetWindowPos(
                        pill,
                        Some(HWND_TOPMOST),
                        sw - 576,
                        sh - 84,
                        560,
                        36,
                        SWP_NOACTIVATE | SWP_SHOWWINDOW,
                    );
                    let _ = InvalidateRect(Some(pill), None, true);
                } else {
                    let _ = ShowWindow(pill, SW_HIDE);
                }
                std::thread::sleep(std::time::Duration::from_millis(120));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prompt_only_outside_turbo_persistent() {
        assert!(!prompt_required("turbo", true));
        assert!(prompt_required("turbo", false));
        assert!(prompt_required("auto", true));
        assert!(prompt_required("approve", false));
        assert!(prompt_required("observe", true));
    }

    #[test]
    fn pill_fades_and_never_sticks() {
        // TakenOver: notice for 20 s, then gone for good.
        assert!(pill_visible(true, false, false, Session::TakenOver, 0, 0));
        assert!(pill_visible(true, false, false, Session::TakenOver, 19, 0));
        assert!(!pill_visible(true, false, false, Session::TakenOver, 20, 0));
        assert!(!pill_visible(
            true,
            false,
            false,
            Session::TakenOver,
            3600,
            0
        ));
        // Active: follows the last GUI action.
        assert!(pill_visible(true, false, false, Session::Active, 3600, 5));
        assert!(!pill_visible(true, false, false, Session::Active, 3600, 20));
        // Pending waits for the decision; Idle never shows.
        assert!(pill_visible(true, false, false, Session::Pending, 119, 119));
        assert!(!pill_visible(true, false, false, Session::Idle, 0, 0));
        // X and Never show hide every state.
        assert!(!pill_visible(true, false, true, Session::TakenOver, 0, 0));
        assert!(!pill_visible(true, true, false, Session::Pending, 0, 0));
        assert!(!pill_visible(false, false, false, Session::Active, 0, 0));
    }

    #[test]
    fn pill_click_zones() {
        assert_eq!(pill_click(Session::TakenOver, 100), PillAction::Return);
        assert_eq!(pill_click(Session::Active, 100), PillAction::Take);
        assert_eq!(pill_click(Session::Pending, 260), PillAction::Allow);
        assert_eq!(pill_click(Session::Pending, 350), PillAction::Deny);
        assert_eq!(pill_click(Session::TakenOver, 450), PillAction::NeverShow);
        assert_eq!(pill_click(Session::TakenOver, 540), PillAction::Dismiss);
        assert_eq!(pill_click(Session::Idle, 540), PillAction::None);
    }

    #[test]
    fn label_is_muse_agent() {
        assert_eq!(LABEL, "Muse agent");
    }
}
