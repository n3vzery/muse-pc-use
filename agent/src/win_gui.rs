//! Windows GUI reliability layer: Windows Graphics Capture with
//! DXGI Desktop Duplication and GDI fallbacks, monitor and DPI
//! listing, clipboard,
//! and the UI Automation tree with click/type by element id.
//! Normal user rights only, same boundaries as win.rs: elevated
//! windows and the secure desktop stay unreachable.

use serde::Serialize;
use std::ffi::c_void;

use windows::core::{Interface, BOOL, BSTR, GUID, PCWSTR, PWSTR};
use windows::Graphics::Capture::{Direct3D11CaptureFramePool, GraphicsCaptureItem};
use windows::Graphics::DirectX::Direct3D11::IDirect3DDevice;
use windows::Graphics::DirectX::DirectXPixelFormat;
use windows::Graphics::SizeInt32;
use windows::Win32::Foundation::{GlobalFree, HANDLE, HGLOBAL, HWND, LPARAM, POINT, RECT};
use windows::Win32::Graphics::Direct3D::D3D_DRIVER_TYPE_HARDWARE;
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
    CreateDXGIFactory1, IDXGIDevice, IDXGIFactory1, IDXGIOutput1, IDXGIResource,
    DXGI_OUTDUPL_FRAME_INFO,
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
use windows::Win32::System::WinRT::Direct3D11::{
    CreateDirect3D11DeviceFromDXGIDevice, IDirect3DDxgiInterfaceAccess,
};
use windows::Win32::System::WinRT::Graphics::Capture::IGraphicsCaptureItemInterop;
use windows::Win32::System::WinRT::{RoInitialize, RO_INIT_MULTITHREADED};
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

/// Capture the virtual screen. Windows Graphics Capture first
/// (sees fullscreen and borderless games DXGI duplication can
/// miss), then DXGI Desktop Duplication, then GDI BitBlt. The
/// frame records which backend produced it, and a fallback frame
/// carries why the earlier backends were skipped, never silently.
pub fn capture() -> Result<RawFrame, String> {
    match capture_wgc() {
        Ok(frame) => Ok(frame),
        Err(wgc_reason) => match capture_dxgi() {
            Ok(mut frame) => {
                frame.fallback_reason = Some(wgc_reason);
                Ok(frame)
            }
            Err(dxgi_reason) => {
                let mut frame = win::capture_gdi()?;
                frame.fallback_reason = Some(format!("{wgc_reason}; {dxgi_reason}"));
                Ok(frame)
            }
        },
    }
}

/// Blit one BGRA texture row block into the RGBA canvas at a
/// screen origin, clipping to the canvas. Shared by WGC and DXGI.
#[allow(clippy::too_many_arguments)]
unsafe fn blit_bgra(
    canvas: &mut [u8],
    screen: &win::ScreenInfo,
    origin_x: i32,
    origin_y: i32,
    width: u32,
    height: u32,
    data: *const u8,
    row_pitch: usize,
) {
    for row in 0..height as i32 {
        let cy = origin_y + row;
        if cy < 0 || cy >= screen.height {
            continue;
        }
        let src = data.add(row as usize * row_pitch);
        for col in 0..width as i32 {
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
}

fn new_canvas(screen: &win::ScreenInfo) -> Vec<u8> {
    let mut canvas = vec![0u8; (screen.width * screen.height * 4) as usize];
    // Alpha opaque everywhere; uncovered areas stay black.
    for px in canvas.as_chunks_mut::<4>().0 {
        px[3] = 255;
    }
    canvas
}

/// One WGC frame per monitor, composed into the virtual screen
/// exactly like the DXGI path, so monitor crop, scaling and the
/// frame buffer see the same shape from every backend. Cursor is
/// not baked in (coordinates travel separately, as with DXGI and
/// GDI) and the capture border is switched off where the OS
/// supports it (Windows 11); on older builds the setter fails and
/// capture still proceeds.
fn capture_wgc() -> Result<RawFrame, String> {
    let screen = win::virtual_screen();
    if screen.width <= 0 || screen.height <= 0 {
        return Err("wgc: virtual screen has no size".to_string());
    }
    let monitors = monitor_handles();
    if monitors.is_empty() {
        return Err("wgc: no monitors".to_string());
    }
    let mut canvas = new_canvas(&screen);
    let mut covered = 0usize;
    let mut last_reason = "wgc: no monitors captured".to_string();

    unsafe {
        // WinRT activation needs an apartment; request threads are
        // reused, so initialize MTA once per thread and never
        // uninitialize. Already-initialized is fine.
        let _ = RoInitialize(RO_INIT_MULTITHREADED);

        // One D3D11 device for every monitor item.
        let mut device: Option<ID3D11Device> = None;
        let mut context: Option<ID3D11DeviceContext> = None;
        D3D11CreateDevice(
            None,
            D3D_DRIVER_TYPE_HARDWARE,
            windows::Win32::Foundation::HMODULE::default(),
            D3D11_CREATE_DEVICE_BGRA_SUPPORT,
            None,
            D3D11_SDK_VERSION,
            Some(&mut device),
            None,
            Some(&mut context),
        )
        .map_err(|e| format!("wgc device: {e}"))?;
        let (Some(device), Some(context)) = (device, context) else {
            return Err("wgc device: no device".to_string());
        };
        let dxgi_device: IDXGIDevice =
            device.cast().map_err(|e| format!("wgc dxgi device: {e}"))?;
        let winrt_device: IDirect3DDevice = CreateDirect3D11DeviceFromDXGIDevice(&dxgi_device)
            .and_then(|inspectable| inspectable.cast())
            .map_err(|e| format!("wgc winrt device: {e}"))?;
        let interop: IGraphicsCaptureItemInterop =
            windows::core::factory::<GraphicsCaptureItem, IGraphicsCaptureItemInterop>()
                .map_err(|e| format!("wgc interop factory: {e}"))?;

        for (handle, info) in &monitors {
            let result = (|| -> Result<(), String> {
                let item: GraphicsCaptureItem = interop
                    .CreateForMonitor(*handle)
                    .map_err(|e| format!("wgc item {}: {e}", info.index))?;
                let size = item.Size().map_err(|e| format!("wgc item size: {e}"))?;
                if size.Width <= 0 || size.Height <= 0 {
                    return Err(format!("wgc item {}: empty size", info.index));
                }
                let pool = Direct3D11CaptureFramePool::CreateFreeThreaded(
                    &winrt_device,
                    DirectXPixelFormat::B8G8R8A8UIntNormalized,
                    2,
                    SizeInt32 {
                        Width: size.Width,
                        Height: size.Height,
                    },
                )
                .map_err(|e| format!("wgc frame pool: {e}"))?;
                let session = pool
                    .CreateCaptureSession(&item)
                    .map_err(|e| format!("wgc session: {e}"))?;
                // Match the other backends: no baked cursor.
                let _ = session.SetIsCursorCaptureEnabled(false);
                // No yellow border where supported (Windows 11+).
                let _ = session.SetIsBorderRequired(false);
                session
                    .StartCapture()
                    .map_err(|e| format!("wgc start: {e}"))?;
                // Free-threaded pool: poll for the first frame. A
                // static desktop still delivers one initial frame.
                let mut frame = None;
                for _ in 0..200 {
                    match pool.TryGetNextFrame() {
                        Ok(f) => {
                            frame = Some(f);
                            break;
                        }
                        Err(_) => std::thread::sleep(std::time::Duration::from_millis(10)),
                    }
                }
                let frame = frame
                    .ok_or_else(|| format!("wgc: no frame from monitor {} in 2s", info.index))?;
                let surface = frame.Surface().map_err(|e| format!("wgc surface: {e}"))?;
                let access: IDirect3DDxgiInterfaceAccess = surface
                    .cast()
                    .map_err(|e| format!("wgc surface access: {e}"))?;
                let texture: ID3D11Texture2D = access
                    .GetInterface()
                    .map_err(|e| format!("wgc texture: {e}"))?;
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
                    .map_err(|e| format!("wgc staging: {e}"))?;
                let staging = staging.ok_or("wgc: no staging texture")?;
                context.CopyResource(&staging, &texture);
                let mut mapped = D3D11_MAPPED_SUBRESOURCE::default();
                context
                    .Map(&staging, 0, D3D11_MAP_READ, 0, Some(&mut mapped))
                    .map_err(|e| format!("wgc map: {e}"))?;
                blit_bgra(
                    &mut canvas,
                    &screen,
                    info.x - screen.x,
                    info.y - screen.y,
                    tex_desc.Width,
                    tex_desc.Height,
                    mapped.pData as *const u8,
                    mapped.RowPitch as usize,
                );
                context.Unmap(&staging, 0);
                let _ = frame.Close();
                let _ = session.Close();
                let _ = pool.Close();
                Ok(())
            })();
            match result {
                Ok(()) => covered += 1,
                Err(reason) => last_reason = reason,
            }
        }
    }
    if covered == 0 {
        return Err(last_reason);
    }
    if covered < monitors.len() {
        // Partial coverage would ship a half-black screenshot
        // labeled wgc; fall through to DXGI for the whole screen.
        return Err(format!(
            "wgc: covered {covered} of {} monitors ({last_reason})",
            monitors.len()
        ));
    }
    Ok(RawFrame {
        rgba: canvas,
        width: screen.width as u32,
        height: screen.height as u32,
        x: screen.x,
        y: screen.y,
        method: "wgc",
        fallback_reason: None,
    })
}

fn capture_dxgi() -> Result<RawFrame, String> {
    let screen = win::virtual_screen();
    if screen.width <= 0 || screen.height <= 0 {
        return Err("virtual screen has no size".to_string());
    }
    let mut canvas = new_canvas(&screen);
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
                    blit_bgra(
                        &mut canvas,
                        &screen,
                        desc.DesktopCoordinates.left - screen.x,
                        desc.DesktopCoordinates.top - screen.y,
                        tex_desc.Width,
                        tex_desc.Height,
                        mapped.pData as *const u8,
                        mapped.RowPitch as usize,
                    );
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
    handles: Vec<HMONITOR>,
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
            state.handles.push(monitor);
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

fn enumerate_monitors() -> MonitorState {
    let mut state = MonitorState {
        monitors: Vec::new(),
        handles: Vec::new(),
    };
    unsafe {
        let _ = EnumDisplayMonitors(
            None,
            None,
            Some(monitor_callback),
            LPARAM(&mut state as *mut MonitorState as isize),
        );
    }
    state
}

pub fn list_monitors() -> Vec<MonitorInfo> {
    enumerate_monitors().monitors
}

/// Monitor handles paired with their info, same order and index
/// as list_monitors. WGC items are created per HMONITOR.
fn monitor_handles() -> Vec<(HMONITOR, MonitorInfo)> {
    let state = enumerate_monitors();
    state.handles.into_iter().zip(state.monitors).collect()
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
/// or the desktop root. With a query, only matching elements are
/// described and returned, so the caller pays tokens for matches
/// only; the walk itself visits up to `visit_cap` nodes either
/// way. `truncated` says a cap cut the walk or the result list,
/// never silently. Password values stay omitted in describe().
fn walk_elements(
    root: &str,
    max_depth: u32,
    visit_cap: usize,
    result_cap: usize,
    query: Option<&crate::gui::ElementQuery>,
) -> Result<(Vec<UiElement>, bool, usize), String> {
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
        let mut visited = 0usize;
        // Iterative DFS so depth caps and node caps are exact.
        let mut stack: Vec<(IUIAutomationElement, u32)> = vec![(start, 0)];
        while let Some((element, depth)) = stack.pop() {
            if visited >= visit_cap {
                truncated = true;
                break;
            }
            visited += 1;
            let matches = match query {
                None => true,
                Some(q) => q.matches(
                    &bstr_text(element.CurrentName()),
                    &bstr_text(element.CurrentLocalizedControlType()),
                    &bstr_text(element.CurrentAutomationId()),
                ),
            };
            if matches {
                if out.len() >= result_cap {
                    truncated = true;
                    break;
                }
                out.push(describe(&element, depth));
            }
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
                    if children.len() > visit_cap {
                        break;
                    }
                }
            }
            for child in children.into_iter().rev() {
                stack.push((child, depth + 1));
            }
        }
        Ok((out, truncated, visited))
    }
}

/// ui_tree: unfiltered keeps the old shape exactly (max_nodes caps
/// both the walk and the answer). Filtered, the walk may visit up
/// to 5000 nodes to find matches, max_nodes caps the answer.
pub fn ui_tree(
    root: &str,
    max_depth: u32,
    max_nodes: usize,
    query: Option<&crate::gui::ElementQuery>,
) -> Result<(Vec<UiElement>, bool, usize), String> {
    let visit_cap = if query.is_some() { 5000 } else { max_nodes };
    walk_elements(root, max_depth, visit_cap, max_nodes, query)
}

/// find_element: server-side search, capped results. The ids are
/// the same stable ids ui_tree issues, so click_element and
/// type_element take them directly.
pub fn find_elements(
    root: &str,
    max_depth: u32,
    max_results: usize,
    query: &crate::gui::ElementQuery,
) -> Result<(Vec<UiElement>, bool, usize), String> {
    walk_elements(root, max_depth, 5000, max_results, Some(query))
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
