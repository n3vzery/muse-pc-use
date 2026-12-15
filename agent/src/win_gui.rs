//! Windows GUI reliability layer (v0.5.0): DXGI Desktop Duplication
//! capture with GDI fallback, monitor and DPI listing, clipboard,
//! and the UI Automation tree with click/type by element id.
//! Normal user rights only, same boundaries as win.rs: elevated
//! windows and the secure desktop stay unreachable.

use serde::Serialize;
use std::ffi::c_void;

use windows::core::{Interface, BOOL, BSTR, GUID, PCWSTR, PWSTR};
use windows::Win32::Foundation::{GlobalFree, HANDLE, HGLOBAL, HWND, LPARAM, POINT, RECT};
use windows::Win32::Graphics::Direct3D::D3D_DRIVER_TYPE_UNKNOWN;
use windows::Win32::Graphics::Direct3D11::{
    D3D11CreateDevice, ID3D11Device, ID3D11DeviceContext, ID3D11Texture2D, D3D11_CPU_ACCESS_READ,
    D3D11_CREATE_DEVICE_BGRA_SUPPORT, D3D11_MAPPED_SUBRESOURCE, D3D11_MAP_READ, D3D11_SDK_VERSION,
    D3D11_TEXTURE2D_DESC, D3D11_USAGE_STAGING,
};
use windows::Win32::Graphics::Dxgi::Common::{
    DXGI_FORMAT_B8G8R8A8_UNORM, DXGI_MODE_ROTATION_IDENTITY, DXGI_SAMPLE_DESC,
};
use windows::Win32::Graphics::Dxgi::{
    CreateDXGIFactory1, IDXGIFactory1, IDXGIOutput1, IDXGIResource, DXGI_OUTDUPL_FRAME_INFO,
};
use windows::Win32::Graphics::Gdi::{
    EnumDisplayMonitors, GetMonitorInfoW, HDC, HMONITOR, MONITORINFOEXW,
};
use windows::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CoUninitialize, CLSCTX_INPROC_SERVER,
    COINIT_APARTMENTTHREADED,
};
use windows::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, GetClipboardData, IsClipboardFormatAvailable, OpenClipboard,
    SetClipboardData,
};
use windows::Win32::System::Memory::{
    GlobalAlloc, GlobalLock, GlobalSize, GlobalUnlock, GMEM_MOVEABLE,
};
use windows::Win32::System::Ole::CF_UNICODETEXT;
use windows::Win32::UI::Accessibility::{
    CUIAutomation, IUIAutomation, IUIAutomationElement, IUIAutomationInvokePattern,
    IUIAutomationTreeWalker, IUIAutomationValuePattern, UIA_InvokePatternId, UIA_ValuePatternId,
};
use windows::Win32::UI::HiDpi::{GetDpiForMonitor, MDT_EFFECTIVE_DPI};
use windows::Win32::UI::WindowsAndMessaging::GetForegroundWindow;

use crate::gui::{element_id, RawFrame};
use crate::win;

// ---------------------------------------------------------------------
// Capture: DXGI Desktop Duplication, GDI fallback
// ---------------------------------------------------------------------

/// Capture the virtual screen. DXGI first (faster, sees hardware
/// overlays and most fullscreen apps), GDI BitBlt when DXGI is
/// unavailable, a monitor is rotated, or no frame arrives. The
/// frame records which backend produced it.
pub fn capture() -> Result<RawFrame, String> {
    match capture_dxgi() {
        Ok(frame) => Ok(frame),
        Err(reason) => {
            // Never silent: the screenshot answer carries why DXGI
            // was skipped, so a fallback is diagnosable live.
            let mut frame = win::capture_gdi()?;
            frame.fallback_reason = Some(reason);
            Ok(frame)
        }
    }
}

fn capture_dxgi() -> Result<RawFrame, String> {
    let screen = win::virtual_screen();
    if screen.width <= 0 || screen.height <= 0 {
        return Err("virtual screen has no size".to_string());
    }
    let mut canvas = vec![0u8; (screen.width * screen.height * 4) as usize];
    // Alpha opaque everywhere; uncovered areas stay black.
    for px in canvas.as_chunks_mut::<4>().0 {
        px[3] = 255;
    }
    let mut covered = 0usize;
    let mut last_reason = "dxgi: no outputs captured".to_string();

    unsafe {
        let factory: IDXGIFactory1 =
            CreateDXGIFactory1().map_err(|e| format!("dxgi factory: {e}"))?;
        let mut adapter_index = 0u32;
        loop {
            let adapter = match factory.EnumAdapters1(adapter_index) {
                Ok(a) => a,
                Err(_) => break,
            };
            adapter_index += 1;

            // One D3D11 device per adapter; outputs duplicate on it.
            // With an explicit adapter the driver type must be
            // UNKNOWN: HARDWARE or WARP next to an adapter is
            // E_INVALIDARG (proven live 2026-12-15, Intel UHD:
            // both refused, UNKNOWN created and duplicated fine).
            let mut device: Option<ID3D11Device> = None;
            let mut context: Option<ID3D11DeviceContext> = None;
            let created = D3D11CreateDevice(
                &adapter,
                D3D_DRIVER_TYPE_UNKNOWN,
                windows::Win32::Foundation::HMODULE::default(),
                D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                None,
                D3D11_SDK_VERSION,
                Some(&mut device),
                None,
                Some(&mut context),
            );
            if let Err(e) = created {
                last_reason = format!("dxgi device on adapter {}: {e}", adapter_index - 1);
                continue;
            }
            let (Some(device), Some(context)) = (device, context) else {
                last_reason = format!("dxgi device on adapter {}: no device", adapter_index - 1);
                continue;
            };

            let mut output_index = 0u32;
            loop {
                let output = match adapter.EnumOutputs(output_index) {
                    Ok(o) => o,
                    Err(_) => break,
                };
                output_index += 1;
                let desc = output
                    .GetDesc()
                    .map_err(|e| format!("dxgi output desc: {e}"))?;
                if !desc.AttachedToDesktop.as_bool() {
                    continue;
                }
                if desc.Rotation != DXGI_MODE_ROTATION_IDENTITY {
                    // Rotated panels need a transpose pass; GDI
                    // handles them today, so bail to the fallback.
                    return Err("dxgi: rotated monitor, using gdi".to_string());
                }
                let output1: IDXGIOutput1 =
                    output.cast().map_err(|e| format!("dxgi output1: {e}"))?;
                let duplication = output1
                    .DuplicateOutput(&device)
                    .map_err(|e| format!("dxgi duplicate: {e}"))?;

                let mut frame_info = DXGI_OUTDUPL_FRAME_INFO::default();
                let mut resource: Option<IDXGIResource> = None;
                // First frame after DuplicateOutput is normally
                // ready at once; 500 ms covers a static desktop.
                // A static desktop can time out the first acquire;
                // one longer retry before giving up to GDI.
                if duplication
                    .AcquireNextFrame(500, &mut frame_info, &mut resource)
                    .is_err()
                {
                    duplication
                        .AcquireNextFrame(1500, &mut frame_info, &mut resource)
                        .map_err(|e| format!("dxgi acquire: {e}"))?;
                }
                let result = (|| -> Result<(), String> {
                    let resource = resource.ok_or("dxgi: no frame resource")?;
                    let texture: ID3D11Texture2D =
                        resource.cast().map_err(|e| format!("dxgi texture: {e}"))?;
                    let mut tex_desc = D3D11_TEXTURE2D_DESC::default();
                    texture.GetDesc(&mut tex_desc);
                    let staging_desc = D3D11_TEXTURE2D_DESC {
                        Width: tex_desc.Width,
                        Height: tex_desc.Height,
                        MipLevels: 1,
                        ArraySize: 1,
                        Format: DXGI_FORMAT_B8G8R8A8_UNORM,
                        SampleDesc: DXGI_SAMPLE_DESC {
                            Count: 1,
                            Quality: 0,
                        },
                        Usage: D3D11_USAGE_STAGING,
                        BindFlags: 0,
                        CPUAccessFlags: D3D11_CPU_ACCESS_READ.0 as u32,
                        MiscFlags: 0,
                    };
                    let mut staging: Option<ID3D11Texture2D> = None;
                    device
                        .CreateTexture2D(&staging_desc, None, Some(&mut staging))
                        .map_err(|e| format!("dxgi staging: {e}"))?;
                    let staging = staging.ok_or("dxgi: no staging texture")?;
                    context.CopyResource(&staging, &texture);
                    let mut mapped = D3D11_MAPPED_SUBRESOURCE::default();
                    context
                        .Map(&staging, 0, D3D11_MAP_READ, 0, Some(&mut mapped))
                        .map_err(|e| format!("dxgi map: {e}"))?;
                    let origin_x = desc.DesktopCoordinates.left - screen.x;
                    let origin_y = desc.DesktopCoordinates.top - screen.y;
                    for row in 0..tex_desc.Height as i32 {
                        let cy = origin_y + row;
                        if cy < 0 || cy >= screen.height {
                            continue;
                        }
                        let src = (mapped.pData as *const u8)
                            .add(row as usize * mapped.RowPitch as usize);
                        for col in 0..tex_desc.Width as i32 {
                            let cx = origin_x + col;
                            if cx < 0 || cx >= screen.width {
                                continue;
                            }
                            let s = src.add(col as usize * 4);
                            let d = ((cy * screen.width + cx) * 4) as usize;
                            canvas[d] = *s.add(2);
                            canvas[d + 1] = *s.add(1);
                            canvas[d + 2] = *s;
                            canvas[d + 3] = 255;
                        }
                    }
                    context.Unmap(&staging, 0);
                    covered += 1;
                    Ok(())
                })();
                let _ = duplication.ReleaseFrame();
                result?;
            }
        }
    }
    if covered == 0 {
        return Err(last_reason);
    }
    Ok(RawFrame {
        rgba: canvas,
        width: screen.width as u32,
        height: screen.height as u32,
        x: screen.x,
        y: screen.y,
        method: "dxgi",
        fallback_reason: None,
    })
}

// ---------------------------------------------------------------------
// Monitors and DPI
// ---------------------------------------------------------------------

#[derive(Serialize, Clone)]
pub struct MonitorInfo {
    pub index: usize,
    pub name: String,
    pub x: i32,
    pub y: i32,
    pub width: i32,
    pub height: i32,
    pub primary: bool,
    /// Effective DPI and the matching Windows scaling percent
    /// (96 dpi = 100, 120 = 125, 144 = 150).
    pub dpi: u32,
    pub scale_percent: u32,
}

struct MonitorState {
    monitors: Vec<MonitorInfo>,
}

extern "system" fn monitor_callback(
    monitor: HMONITOR,
    _hdc: HDC,
    _rect: *mut RECT,
    lparam: LPARAM,
) -> BOOL {
    let state = unsafe { &mut *(lparam.0 as *mut MonitorState) };
    unsafe {
        let mut info = MONITORINFOEXW::default();
        info.monitorInfo.cbSize = std::mem::size_of::<MONITORINFOEXW>() as u32;
        if GetMonitorInfoW(monitor, &mut info.monitorInfo as *mut _ as *mut _).as_bool() {
            let rc = info.monitorInfo.rcMonitor;
            let name = String::from_utf16_lossy(
                &info
                    .szDevice
                    .iter()
                    .take_while(|c| **c != 0)
                    .copied()
                    .collect::<Vec<u16>>(),
            );
            let (mut dpi_x, mut dpi_y) = (96u32, 96u32);
            let _ = GetDpiForMonitor(monitor, MDT_EFFECTIVE_DPI, &mut dpi_x, &mut dpi_y);
            state.monitors.push(MonitorInfo {
                index: state.monitors.len(),
                name,
                x: rc.left,
                y: rc.top,
                width: rc.right - rc.left,
                height: rc.bottom - rc.top,
                primary: info.monitorInfo.dwFlags & 1 != 0,
                dpi: dpi_x,
                scale_percent: (dpi_x as f64 / 96.0 * 100.0).round() as u32,
            });
        }
    }
    BOOL(1)
}

pub fn list_monitors() -> Vec<MonitorInfo> {
    let mut state = MonitorState {
        monitors: Vec::new(),
    };
    unsafe {
        let _ = EnumDisplayMonitors(
            None,
            None,
            Some(monitor_callback),
            LPARAM(&mut state as *mut MonitorState as isize),
        );
    }
    state.monitors
}

// ---------------------------------------------------------------------
// Clipboard (text only)
// ---------------------------------------------------------------------

const CLIPBOARD_MAX_CHARS: usize = 1_000_000;

pub fn clipboard_get() -> Result<String, String> {
    unsafe {
        if IsClipboardFormatAvailable(CF_UNICODETEXT.0 as u32).is_err() {
            return Ok(String::new());
        }
        OpenClipboard(None).map_err(|e| format!("open clipboard: {e}"))?;
        let result = (|| -> Result<String, String> {
            let handle = GetClipboardData(CF_UNICODETEXT.0 as u32)
                .map_err(|e| format!("get clipboard: {e}"))?;
            let global = HGLOBAL(handle.0);
            let ptr = GlobalLock(global);
            if ptr.is_null() {
                return Err("clipboard lock failed".to_string());
            }
            let bytes = GlobalSize(global);
            let units = (bytes / 2).min(CLIPBOARD_MAX_CHARS + 1);
            let slice = std::slice::from_raw_parts(ptr as *const u16, units);
            let end = slice.iter().position(|c| *c == 0).unwrap_or(units);
            let text = String::from_utf16_lossy(&slice[..end]);
            let _ = GlobalUnlock(global);
            Ok(text)
        })();
        let _ = CloseClipboard();
        result
    }
}

pub fn clipboard_set(text: &str) -> Result<(), String> {
    if text.chars().count() > CLIPBOARD_MAX_CHARS {
        return Err("bad_request: clipboard text is capped at 1000000 chars".to_string());
    }
    let wide: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
    unsafe {
        OpenClipboard(None).map_err(|e| format!("open clipboard: {e}"))?;
        let result = (|| -> Result<(), String> {
            EmptyClipboard().map_err(|e| format!("empty clipboard: {e}"))?;
            let global = GlobalAlloc(GMEM_MOVEABLE, wide.len() * 2)
                .map_err(|e| format!("clipboard alloc: {e}"))?;
            let ptr = GlobalLock(global);
            if ptr.is_null() {
                let _ = GlobalFree(Some(global));
                return Err("clipboard lock failed".to_string());
            }
            std::ptr::copy_nonoverlapping(wide.as_ptr(), ptr as *mut u16, wide.len());
            let _ = GlobalUnlock(global);
            // On success the system owns the memory; on failure we do.
            if let Err(e) = SetClipboardData(CF_UNICODETEXT.0 as u32, Some(HANDLE(global.0))) {
                let _ = GlobalFree(Some(global));
                return Err(format!("set clipboard: {e}"));
            }
            Ok(())
        })();
        let _ = CloseClipboard();
        result
    }
}

// ---------------------------------------------------------------------
// UI Automation tree and element actions
// ---------------------------------------------------------------------

#[derive(Serialize, Clone)]
pub struct UiElement {
    pub id: String,
    pub name: String,
    pub control_type: String,
    pub automation_id: String,
    pub class_name: String,
    pub x: i32,
    pub y: i32,
    pub width: i32,
    pub height: i32,
    pub enabled: bool,
    pub offscreen: bool,
    pub depth: u32,
    pub patterns: Vec<&'static str>,
    /// Value pattern text, omitted for password fields. Capped.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
}

struct ComGuard;
impl ComGuard {
    fn init() -> Result<Self, String> {
        unsafe {
            // S_FALSE (already initialized on this thread) is fine.
            let hr = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
            if hr.is_err() && hr.0 != 1 {
                return Err(format!("com init: {hr:?}"));
            }
        }
        Ok(ComGuard)
    }
}
impl Drop for ComGuard {
    fn drop(&mut self) {
        unsafe { CoUninitialize() }
    }
}

fn automation() -> Result<IUIAutomation, String> {
    unsafe {
        CoCreateInstance(&CUIAutomation, None, CLSCTX_INPROC_SERVER)
            .map_err(|e| format!("ui automation unavailable: {e}"))
    }
}

fn runtime_id(element: &IUIAutomationElement) -> Vec<i32> {
    unsafe {
        let Ok(array) = element.GetRuntimeId() else {
            return Vec::new();
        };
        if array.is_null() {
            return Vec::new();
        }
        let mut data: *mut c_void = std::ptr::null_mut();
        let mut ids = Vec::new();
        if windows::Win32::System::Ole::SafeArrayAccessData(array, &mut data).is_ok() {
            let count = windows::Win32::System::Ole::SafeArrayGetDim(array);
            if count >= 1 {
                let upper = windows::Win32::System::Ole::SafeArrayGetUBound(array, 1).unwrap_or(-1);
                let lower = windows::Win32::System::Ole::SafeArrayGetLBound(array, 1).unwrap_or(0);
                let n = (upper - lower + 1).max(0) as usize;
                ids = std::slice::from_raw_parts(data as *const i32, n).to_vec();
            }
            let _ = windows::Win32::System::Ole::SafeArrayUnaccessData(array);
        }
        let _ = windows::Win32::System::Ole::SafeArrayDestroy(array);
        ids
    }
}

fn bstr_text(value: windows::core::Result<BSTR>) -> String {
    value.map(|b| b.to_string()).unwrap_or_default()
}

fn describe(element: &IUIAutomationElement, depth: u32) -> UiElement {
    unsafe {
        let name = bstr_text(element.CurrentName());
        let automation_id = bstr_text(element.CurrentAutomationId());
        let rect = element.CurrentBoundingRectangle().unwrap_or_default();
        let is_password = element
            .CurrentIsPassword()
            .map(|b| b.as_bool())
            .unwrap_or(false);
        let mut patterns = Vec::new();
        if element
            .GetCurrentPatternAs::<IUIAutomationInvokePattern>(UIA_InvokePatternId)
            .is_ok()
        {
            patterns.push("invoke");
        }
        let mut value = None;
        if let Ok(pattern) =
            element.GetCurrentPatternAs::<IUIAutomationValuePattern>(UIA_ValuePatternId)
        {
            patterns.push("value");
            if !is_password {
                if let Ok(v) = pattern.CurrentValue() {
                    let text = v.to_string();
                    value = Some(text.chars().take(500).collect());
                }
            }
        }
        UiElement {
            id: element_id(
                &runtime_id(element),
                &name,
                &automation_id,
                (
                    rect.left,
                    rect.top,
                    rect.right - rect.left,
                    rect.bottom - rect.top,
                ),
            ),
            name: name.chars().take(200).collect(),
            control_type: bstr_text(element.CurrentLocalizedControlType()),
            automation_id,
            class_name: bstr_text(element.CurrentClassName()),
            x: rect.left,
            y: rect.top,
            width: rect.right - rect.left,
            height: rect.bottom - rect.top,
            enabled: element
                .CurrentIsEnabled()
                .map(|b| b.as_bool())
                .unwrap_or(false),
            offscreen: element
                .CurrentIsOffscreen()
                .map(|b| b.as_bool())
                .unwrap_or(false),
            depth,
            patterns,
            value,
        }
    }
}

/// Walk the control-view tree from the foreground window (default)
/// or the desktop root. Caps keep one call bounded; `truncated`
/// says the cap cut the walk, never silently.
pub fn ui_tree(
    root: &str,
    max_depth: u32,
    max_nodes: usize,
) -> Result<(Vec<UiElement>, bool), String> {
    let _com = ComGuard::init()?;
    let automation = automation()?;
    unsafe {
        let start = if root == "desktop" {
            automation
                .GetRootElement()
                .map_err(|e| format!("uia root: {e}"))?
        } else {
            let hwnd = GetForegroundWindow();
            if hwnd.0.is_null() {
                automation
                    .GetRootElement()
                    .map_err(|e| format!("uia root: {e}"))?
            } else {
                automation
                    .ElementFromHandle(hwnd)
                    .map_err(|e| format!("uia foreground: {e}"))?
            }
        };
        let walker: IUIAutomationTreeWalker = automation
            .ControlViewWalker()
            .map_err(|e| format!("uia walker: {e}"))?;
        let mut out = Vec::new();
        let mut truncated = false;
        // Iterative DFS so depth caps and node caps are exact.
        let mut stack: Vec<(IUIAutomationElement, u32)> = vec![(start, 0)];
        while let Some((element, depth)) = stack.pop() {
            if out.len() >= max_nodes {
                truncated = true;
                break;
            }
            out.push(describe(&element, depth));
            if depth >= max_depth {
                continue;
            }
            let mut children = Vec::new();
            if let Ok(mut child) = walker.GetFirstChildElement(&element) {
                loop {
                    let next = walker.GetNextSiblingElement(&child);
                    children.push(child);
                    match next {
                        Ok(sibling) => child = sibling,
                        Err(_) => break,
                    }
                    if children.len() > max_nodes {
                        break;
                    }
                }
            }
            for child in children.into_iter().rev() {
                stack.push((child, depth + 1));
            }
        }
        Ok((out, truncated))
    }
}

/// Re-find an element by the id a previous ui_tree issued. The walk
/// is the same foreground/desktop scope, deeper and wider, because
/// the element may sit below the snapshot caps.
fn find_element(
    automation: &IUIAutomation,
    wanted_id: &str,
) -> Result<(IUIAutomationElement, UiElement), String> {
    unsafe {
        let walker: IUIAutomationTreeWalker = automation
            .ControlViewWalker()
            .map_err(|e| format!("uia walker: {e}"))?;
        let mut starts = Vec::new();
        let hwnd = GetForegroundWindow();
        if !hwnd.0.is_null() {
            if let Ok(el) = automation.ElementFromHandle(hwnd) {
                starts.push(el);
            }
        }
        if let Ok(root) = automation.GetRootElement() {
            starts.push(root);
        }
        for start in starts {
            let mut stack: Vec<(IUIAutomationElement, u32)> = vec![(start, 0)];
            let mut visited = 0usize;
            while let Some((element, depth)) = stack.pop() {
                visited += 1;
                if visited > 5000 {
                    break;
                }
                let info = describe(&element, depth);
                if info.id == wanted_id {
                    return Ok((element, info));
                }
                if depth >= 12 {
                    continue;
                }
                let mut children = Vec::new();
                if let Ok(mut child) = walker.GetFirstChildElement(&element) {
                    loop {
                        let next = walker.GetNextSiblingElement(&child);
                        children.push(child);
                        match next {
                            Ok(sibling) => child = sibling,
                            Err(_) => break,
                        }
                        if children.len() > 5000 {
                            break;
                        }
                    }
                }
                for child in children.into_iter().rev() {
                    stack.push((child, depth + 1));
                }
            }
        }
        Err(format!(
            "bad_request: element {wanted_id} not found, take a fresh ui_tree"
        ))
    }
}

/// Click by element id. Left single click prefers the Invoke
/// pattern (exact, no coordinates); anything else clicks the
/// element center. Returns the method and element summary.
pub fn click_element(id: &str, button: &str, double: bool) -> Result<serde_json::Value, String> {
    let _com = ComGuard::init()?;
    let automation = automation()?;
    let (element, info) = find_element(&automation, id)?;
    if button == "left" && !double {
        unsafe {
            if let Ok(pattern) =
                element.GetCurrentPatternAs::<IUIAutomationInvokePattern>(UIA_InvokePatternId)
            {
                if pattern.Invoke().is_ok() {
                    return Ok(serde_json::json!({
                        "ok": true, "method": "invoke",
                        "element": {"id": info.id, "name": info.name, "control_type": info.control_type},
                    }));
                }
            }
        }
    }
    if info.width <= 0 || info.height <= 0 {
        return Err(format!(
            "bad_request: element {} has no clickable rectangle",
            info.name
        ));
    }
    let (cx, cy) = (info.x + info.width / 2, info.y + info.height / 2);
    win::click(cx, cy, button, double)?;
    Ok(serde_json::json!({
        "ok": true, "method": "coordinates", "x": cx, "y": cy,
        "element": {"id": info.id, "name": info.name, "control_type": info.control_type},
    }))
}

/// Type into an element by id. Value pattern SetValue when the
/// element accepts it and is not a password field; otherwise click
/// the center and type. Password fields always take the typing
/// path, so the text goes through the same input channel a human
/// uses and never through a value API.
pub fn type_element(id: &str, text: &str) -> Result<serde_json::Value, String> {
    let _com = ComGuard::init()?;
    let automation = automation()?;
    let (element, info) = find_element(&automation, id)?;
    unsafe {
        let is_password = element
            .CurrentIsPassword()
            .map(|b| b.as_bool())
            .unwrap_or(false);
        if !is_password {
            if let Ok(pattern) =
                element.GetCurrentPatternAs::<IUIAutomationValuePattern>(UIA_ValuePatternId)
            {
                let read_only = pattern
                    .CurrentIsReadOnly()
                    .map(|b| b.as_bool())
                    .unwrap_or(true);
                if !read_only && pattern.SetValue(&BSTR::from(text)).is_ok() {
                    return Ok(serde_json::json!({
                        "ok": true, "method": "value_pattern",
                        "element": {"id": info.id, "name": info.name, "control_type": info.control_type},
                    }));
                }
            }
        }
        let _ = element.SetFocus();
    }
    if info.width > 0 && info.height > 0 {
        win::click(
            info.x + info.width / 2,
            info.y + info.height / 2,
            "left",
            false,
        )?;
    }
    win::type_text(text)?;
    Ok(serde_json::json!({
        "ok": true, "method": "typed",
        "element": {"id": info.id, "name": info.name, "control_type": info.control_type},
    }))
}

/// Element name for approval cards, resolved from a fresh walk.
/// Best effort: an unknown id still shows on the card as the id.
pub fn element_label(id: &str) -> String {
    let Ok(_com) = ComGuard::init() else {
        return id.to_string();
    };
    let Ok(automation) = automation() else {
        return id.to_string();
    };
    match find_element(&automation, id) {
        Ok((_, info)) if !info.name.is_empty() => {
            format!("{} ({})", info.name, info.control_type)
        }
        _ => id.to_string(),
    }
}

// Keep POINT/GUID/PWSTR referenced for future UIA point lookup
// without dead-import warnings on this target.
#[allow(dead_code)]
fn _unused(_p: POINT, _g: GUID, _w: PWSTR, _h: HWND, _c: PCWSTR) {}
