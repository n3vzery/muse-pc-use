//! Cross-platform GUI helpers: frame scaling and encoding, batch
//! action validation, element id hashing. Windows capture, UI
//! Automation and clipboard live in win.rs; everything here is
//! testable on Linux.

/// One captured frame, RGBA rows top-down, physical pixels.
#[derive(Clone)]
pub struct RawFrame {
    pub rgba: Vec<u8>,
    pub width: u32,
    pub height: u32,
    /// Virtual screen origin, so frame pixel (0,0) is screen (x, y).
    pub x: i32,
    pub y: i32,
    /// Capture backend that produced it: "wgc", "dxgi" or "gdi".
    pub method: &'static str,
    /// Why earlier backends were skipped, on a fallback frame.
    pub fallback_reason: Option<String>,
}

/// Box-average downscale. Scale 1.0 returns a clone. Output size is
/// at least 1x1. Averaging keeps text legible at 0.5 better than
/// nearest-neighbour sampling.
pub fn scale_rgba(frame: &RawFrame, scale: f64) -> RawFrame {
    if (scale - 1.0).abs() < f64::EPSILON {
        return frame.clone();
    }
    let out_w = ((frame.width as f64 * scale).round() as u32).max(1);
    let out_h = ((frame.height as f64 * scale).round() as u32).max(1);
    let mut out = vec![0u8; (out_w * out_h * 4) as usize];
    for oy in 0..out_h {
        let y0 = (oy as f64 / scale) as u32;
        let y1 = (((oy + 1) as f64 / scale).ceil() as u32)
            .min(frame.height)
            .max(y0 + 1);
        for ox in 0..out_w {
            let x0 = (ox as f64 / scale) as u32;
            let x1 = (((ox + 1) as f64 / scale).ceil() as u32)
                .min(frame.width)
                .max(x0 + 1);
            let mut sum = [0u64; 4];
            let mut count = 0u64;
            for y in y0..y1 {
                let row = (y * frame.width * 4) as usize;
                for x in x0..x1 {
                    let i = row + (x * 4) as usize;
                    for c in 0..4 {
                        sum[c] += frame.rgba[i + c] as u64;
                    }
                    count += 1;
                }
            }
            let o = ((oy * out_w + ox) * 4) as usize;
            for c in 0..4 {
                out[o + c] = (sum[c] / count.max(1)) as u8;
            }
        }
    }
    RawFrame {
        rgba: out,
        width: out_w,
        height: out_h,
        x: frame.x,
        y: frame.y,
        method: frame.method,
        fallback_reason: frame.fallback_reason.clone(),
    }
}

/// Crop to a rectangle in screen coordinates. The rectangle is
/// clamped to the frame; an empty intersection is an error.
pub fn crop_rgba(
    frame: &RawFrame,
    x: i32,
    y: i32,
    width: i32,
    height: i32,
) -> Result<RawFrame, String> {
    let fx0 = (x - frame.x).max(0);
    let fy0 = (y - frame.y).max(0);
    let fx1 = (x - frame.x + width).min(frame.width as i32);
    let fy1 = (y - frame.y + height).min(frame.height as i32);
    if fx1 <= fx0 || fy1 <= fy0 {
        return Err("bad_request: crop rectangle is outside the screen".to_string());
    }
    let (w, h) = ((fx1 - fx0) as u32, (fy1 - fy0) as u32);
    let mut out = Vec::with_capacity((w * h * 4) as usize);
    for row in fy0..fy1 {
        let start = ((row as u32 * frame.width + fx0 as u32) * 4) as usize;
        out.extend_from_slice(&frame.rgba[start..start + (w * 4) as usize]);
    }
    Ok(RawFrame {
        rgba: out,
        width: w,
        height: h,
        x: frame.x + fx0,
        y: frame.y + fy0,
        method: frame.method,
        fallback_reason: frame.fallback_reason.clone(),
    })
}

/// Parse an optional screenshot region {x, y, width, height} in
/// physical screen pixels, the same coordinate space as clicks and
/// monitor rects. Cropping itself clamps to the captured frame in
/// crop_rgba; here only shape and positivity are validated, so a
/// malformed region is a clean caller error, never a panic.
pub fn parse_region(body: &serde_json::Value) -> Result<Option<(i32, i32, i32, i32)>, String> {
    let Some(region) = body.get("region") else {
        return Ok(None);
    };
    if region.is_null() {
        return Ok(None);
    }
    let field = |name: &str| -> Result<i32, String> {
        region
            .get(name)
            .and_then(|v| v.as_i64())
            .and_then(|n| i32::try_from(n).ok())
            .ok_or_else(|| {
                format!("bad_request: screenshot region needs integer x, y, width, height (missing {name})")
            })
    };
    let (x, y, width, height) = (field("x")?, field("y")?, field("width")?, field("height")?);
    if width <= 0 || height <= 0 {
        return Err("bad_request: screenshot region width and height must be positive".to_string());
    }
    Ok(Some((x, y, width, height)))
}

pub fn encode_png(frame: &RawFrame) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    let mut encoder = png::Encoder::new(&mut bytes, frame.width, frame.height);
    encoder.set_color(png::ColorType::Rgba);
    encoder.set_depth(png::BitDepth::Eight);
    let mut writer = encoder
        .write_header()
        .map_err(|e| format!("png header: {e}"))?;
    writer
        .write_image_data(&frame.rgba)
        .map_err(|e| format!("png data: {e}"))?;
    drop(writer);
    Ok(bytes)
}

/// JPEG via the pure-Rust jpeg-encoder crate. Quality 1..=100.
pub fn encode_jpeg(frame: &RawFrame, quality: u8) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    let encoder = jpeg_encoder::Encoder::new(&mut bytes, quality);
    encoder
        .encode(
            &frame.rgba,
            frame.width as u16,
            frame.height as u16,
            jpeg_encoder::ColorType::Rgba,
        )
        .map_err(|e| format!("jpeg encode: {e}"))?;
    Ok(bytes)
}

/// Stable element id from the UIA runtime id plus identifying
/// fields. The same element re-found in a later tree walk gets the
/// same id, so click_element can resolve it without holding COM
/// pointers across request threads.
pub fn element_id(
    runtime_id: &[i32],
    name: &str,
    automation_id: &str,
    rect: (i32, i32, i32, i32),
) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    for part in runtime_id {
        hasher.update(part.to_le_bytes());
    }
    hasher.update(name.as_bytes());
    hasher.update([0u8]);
    hasher.update(automation_id.as_bytes());
    hasher.update(rect.0.to_le_bytes());
    hasher.update(rect.1.to_le_bytes());
    let digest = hasher.finalize();
    let hex: String = digest[..6].iter().map(|b| format!("{b:02x}")).collect();
    format!("e{hex}")
}

/// Server-side UI element filter for find_element and the ui_tree
/// query parameter. Every set field must match (AND); name and
/// automation_id are case-insensitive substrings, control_type is
/// a case-insensitive substring of the localized type ("button"
/// matches "button"). Matching runs in the agent so the caller
/// pays tokens only for the elements it asked for.
#[derive(Clone, Default, Debug, PartialEq)]
pub struct ElementQuery {
    pub name: Option<String>,
    pub control_type: Option<String>,
    pub automation_id: Option<String>,
}

impl ElementQuery {
    pub fn is_empty(&self) -> bool {
        self.name.is_none() && self.control_type.is_none() && self.automation_id.is_none()
    }

    pub fn matches(&self, name: &str, control_type: &str, automation_id: &str) -> bool {
        let hit = |needle: &Option<String>, haystack: &str| match needle {
            None => true,
            Some(n) => haystack.to_lowercase().contains(&n.to_lowercase()),
        };
        hit(&self.name, name)
            && hit(&self.control_type, control_type)
            && hit(&self.automation_id, automation_id)
    }

    /// Short log summary: which fields were set, never the values,
    /// a searched name can be screen content the caller typed.
    pub fn summary(&self) -> String {
        let mut fields = Vec::new();
        if self.name.is_some() {
            fields.push("name");
        }
        if self.control_type.is_some() {
            fields.push("control_type");
        }
        if self.automation_id.is_some() {
            fields.push("automation_id");
        }
        if fields.is_empty() {
            "none".to_string()
        } else {
            fields.join("+")
        }
    }
}

/// Parse the optional query filter. Accepted shapes, backward
/// compatible with callers that send none of them: "query" as a
/// name substring string, "query" as an object with name,
/// control_type and automation_id fields, or those fields at
/// top level (find_element style, merged over the query object).
/// Empty strings count as unset. A present but empty filter is
/// a caller error for find_element (require=true) and means no
/// filtering for ui_tree (require=false).
pub fn parse_element_query(
    body: &serde_json::Value,
    require: bool,
) -> Result<Option<ElementQuery>, String> {
    fn field(v: Option<&serde_json::Value>, name: &str) -> Result<Option<String>, String> {
        match v {
            None | Some(serde_json::Value::Null) => Ok(None),
            Some(serde_json::Value::String(text)) => {
                let text = text.trim();
                if text.is_empty() {
                    Ok(None)
                } else if text.chars().count() > 200 {
                    Err(format!("bad_request: element query {name} is too long"))
                } else {
                    Ok(Some(text.to_string()))
                }
            }
            Some(_) => Err(format!(
                "bad_request: element query {name} must be a string"
            )),
        }
    }
    let mut query = ElementQuery::default();
    match body.get("query") {
        None | Some(serde_json::Value::Null) => {}
        Some(serde_json::Value::String(_)) => {
            query.name = field(body.get("query"), "query")?;
        }
        Some(obj @ serde_json::Value::Object(_)) => {
            query.name = field(obj.get("name"), "name")?;
            query.control_type = field(obj.get("control_type"), "control_type")?;
            query.automation_id = field(obj.get("automation_id"), "automation_id")?;
        }
        Some(_) => {
            return Err(
                "bad_request: query must be a string or an object with name, control_type, automation_id"
                    .to_string(),
            )
        }
    }
    if let Some(v) = field(body.get("name"), "name")? {
        query.name = Some(v);
    }
    if let Some(v) = field(body.get("control_type"), "control_type")? {
        query.control_type = Some(v);
    }
    if let Some(v) = field(body.get("automation_id"), "automation_id")? {
        query.automation_id = Some(v);
    }
    if query.is_empty() {
        if require {
            return Err(
                "bad_request: find_element needs a query, name, control_type or automation_id"
                    .to_string(),
            );
        }
        return Ok(None);
    }
    Ok(Some(query))
}

/// GUI actions allowed inside a batch. Deliberately no file, shell
/// or update tools: a batch is one GUI gesture sequence, approved
/// as a whole, and must not smuggle a command past the card.
pub const BATCH_ACTIONS: &[&str] = &[
    "click",
    "move_mouse",
    "scroll",
    "type_text",
    "key",
    "click_element",
    "type_element",
    "wait",
];

pub const BATCH_MAX_ACTIONS: usize = 50;
pub const BATCH_MAX_WAIT_MS: u64 = 10_000;

/// Validate a batch body before approval, so the user never approves
/// a sequence that cannot run. Returns the action list.
pub fn validate_batch(body: &serde_json::Value) -> Result<Vec<serde_json::Value>, String> {
    let actions = body
        .get("actions")
        .and_then(|v| v.as_array())
        .ok_or_else(|| "bad_request: batch needs an actions array".to_string())?;
    if actions.is_empty() {
        return Err("bad_request: batch actions must not be empty".to_string());
    }
    if actions.len() > BATCH_MAX_ACTIONS {
        return Err(format!(
            "bad_request: batch is capped at {BATCH_MAX_ACTIONS} actions"
        ));
    }
    for (i, action) in actions.iter().enumerate() {
        let tool = action
            .get("tool")
            .and_then(|v| v.as_str())
            .ok_or_else(|| format!("bad_request: batch action {i} needs a tool field"))?;
        if !BATCH_ACTIONS.contains(&tool) {
            return Err(format!(
                "bad_request: batch action {i} tool {tool} is not a GUI action"
            ));
        }
        if tool == "wait" {
            let ms = action.get("ms").and_then(|v| v.as_u64()).unwrap_or(0);
            if ms > BATCH_MAX_WAIT_MS {
                return Err(format!(
                    "bad_request: batch wait is capped at {BATCH_MAX_WAIT_MS} ms"
                ));
            }
        }
        if (tool == "click_element" || tool == "type_element")
            && action
                .get("id")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .is_empty()
        {
            return Err(format!("bad_request: batch action {i} needs an element id"));
        }
        if tool == "type_text" || tool == "type_element" {
            let chars = action
                .get("text")
                .and_then(|v| v.as_str())
                .map(|t| t.chars().count())
                .unwrap_or(0);
            if chars > 100_000 {
                return Err(format!("bad_request: batch action {i} text is too long"));
            }
        }
    }
    Ok(actions.clone())
}

/// Approval-card and log summary for a batch: action names and
/// counts only, never typed text.
pub fn batch_summary(body: &serde_json::Value) -> String {
    let Some(actions) = body.get("actions").and_then(|v| v.as_array()) else {
        return "actions=0".to_string();
    };
    let names: Vec<String> = actions
        .iter()
        .map(|a| {
            let tool = a.get("tool").and_then(|v| v.as_str()).unwrap_or("?");
            if tool == "type_text" || tool == "type_element" {
                let chars = a
                    .get("text")
                    .and_then(|v| v.as_str())
                    .map(|t| t.chars().count())
                    .unwrap_or(0);
                format!("{tool}({chars} chars)")
            } else if tool == "click_element" {
                format!(
                    "click_element({})",
                    a.get("id").and_then(|v| v.as_str()).unwrap_or("?")
                )
            } else {
                tool.to_string()
            }
        })
        .collect();
    format!("actions={} [{}]", actions.len(), names.join(", "))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(w: u32, h: u32, px: [u8; 4]) -> RawFrame {
        RawFrame {
            rgba: px.repeat((w * h) as usize),
            width: w,
            height: h,
            x: -10,
            y: 20,
            method: "gdi",
            fallback_reason: None,
        }
    }

    #[test]
    fn scale_half_averages_and_keeps_origin() {
        let mut f = frame(4, 2, [0, 0, 0, 255]);
        // Left half white, right half black.
        for y in 0..2 {
            for x in 0..2 {
                let i = ((y * 4 + x) * 4) as usize;
                f.rgba[i] = 255;
                f.rgba[i + 1] = 255;
                f.rgba[i + 2] = 255;
            }
        }
        let s = scale_rgba(&f, 0.5);
        assert_eq!((s.width, s.height), (2, 1));
        assert_eq!((s.x, s.y), (-10, 20));
        assert_eq!(s.rgba[0], 255);
        assert_eq!(s.rgba[4], 0);
    }

    #[test]
    fn crop_clamps_and_rejects_outside() {
        let f = frame(100, 50, [9, 9, 9, 255]);
        let c = crop_rgba(&f, -20, 20, 50, 10).unwrap();
        assert_eq!((c.width, c.height, c.x, c.y), (40, 10, -10, 20));
        assert!(crop_rgba(&f, 500, 500, 10, 10).is_err());
    }

    #[test]
    fn region_parse_valid_invalid_and_clamp() {
        let ok = serde_json::json!({"region": {"x": -20, "y": 20, "width": 50, "height": 10}});
        assert_eq!(parse_region(&ok).unwrap(), Some((-20, 20, 50, 10)));
        assert_eq!(parse_region(&serde_json::json!({})).unwrap(), None);
        assert_eq!(
            parse_region(&serde_json::json!({"region": null})).unwrap(),
            None
        );
        for bad in [
            serde_json::json!({"region": {"x": 0, "y": 0, "width": 0, "height": 10}}),
            serde_json::json!({"region": {"x": 0, "y": 0, "width": 10, "height": -5}}),
            serde_json::json!({"region": {"x": 0, "y": 0, "width": 10}}),
            serde_json::json!({"region": {"x": 0.5, "y": 0, "width": 10, "height": 10}}),
            serde_json::json!({"region": "top-left"}),
        ] {
            let err = parse_region(&bad).unwrap_err();
            assert!(err.starts_with("bad_request: "), "got: {err}");
        }
        // A region partly off-screen clamps to the frame, and a
        // region fully off-screen is a clean error.
        let f = frame(100, 50, [9, 9, 9, 255]);
        let (x, y, w, h) = parse_region(&ok).unwrap().unwrap();
        let c = crop_rgba(&f, x, y, w, h).unwrap();
        assert_eq!((c.width, c.height, c.x, c.y), (40, 10, -10, 20));
        assert!(crop_rgba(&f, 5000, 5000, 10, 10).is_err());
    }

    #[test]
    fn jpeg_is_far_smaller_than_png_on_photo_like_noise() {
        // Gradient plus noise, closer to a real desktop than flat fill.
        let (w, h) = (640u32, 360u32);
        let mut rgba = vec![0u8; (w * h * 4) as usize];
        let mut seed = 0x12345678u32;
        for y in 0..h {
            for x in 0..w {
                seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
                let i = ((y * w + x) * 4) as usize;
                rgba[i] = ((x * 255 / w) as u8).wrapping_add((seed >> 24) as u8 % 17);
                rgba[i + 1] = (y * 255 / h) as u8;
                rgba[i + 2] = 128;
                rgba[i + 3] = 255;
            }
        }
        let f = RawFrame {
            rgba,
            width: w,
            height: h,
            x: 0,
            y: 0,
            method: "dxgi",
            fallback_reason: None,
        };
        let png = encode_png(&f).unwrap();
        let jpeg = encode_jpeg(&f, 80).unwrap();
        assert_eq!(&jpeg[..2], &[0xFF, 0xD8]);
        assert!(
            jpeg.len() * 3 < png.len(),
            "jpeg {} png {}",
            jpeg.len(),
            png.len()
        );
        let half = scale_rgba(&f, 0.5);
        assert!(encode_jpeg(&half, 80).unwrap().len() < jpeg.len());
    }

    #[test]
    fn element_id_is_stable_and_distinct() {
        let a = element_id(&[42, 1, 7], "Save", "saveBtn", (10, 10, 80, 30));
        let b = element_id(&[42, 1, 7], "Save", "saveBtn", (10, 10, 80, 30));
        let c = element_id(&[42, 1, 8], "Save", "saveBtn", (10, 10, 80, 30));
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert!(a.starts_with('e'));
    }

    #[test]
    fn element_query_parse_and_match() {
        let by_string = parse_element_query(&serde_json::json!({"query": "Save"}), true)
            .unwrap()
            .unwrap();
        assert!(by_string.matches("Save file", "button", "saveBtn"));
        assert!(!by_string.matches("Open", "button", "openBtn"));
        let by_object = parse_element_query(
            &serde_json::json!({"query": {"control_type": "button", "automation_id": "save"}}),
            true,
        )
        .unwrap()
        .unwrap();
        assert!(by_object.matches("anything", "Button", "saveBtn"));
        assert!(!by_object.matches("anything", "edit", "saveBtn"));
        // Top-level fields merge over the query object.
        let merged = parse_element_query(
            &serde_json::json!({"query": "open", "name": "save", "control_type": "button"}),
            true,
        )
        .unwrap()
        .unwrap();
        assert!(merged.matches("Save", "button", ""));
        assert!(!merged.matches("Open", "button", ""));
        // Empty filter: fine for ui_tree, an error for find_element.
        assert_eq!(
            parse_element_query(&serde_json::json!({}), false).unwrap(),
            None
        );
        assert!(parse_element_query(&serde_json::json!({}), true).is_err());
        assert!(parse_element_query(&serde_json::json!({"query": 42}), false).is_err());
        assert!(parse_element_query(&serde_json::json!({"name": 42}), false).is_err());
        assert_eq!(by_object.summary(), "control_type+automation_id");
    }

    #[test]
    fn batch_validation_rejects_non_gui_and_oversize() {
        let ok = serde_json::json!({"actions": [
            {"tool": "click", "x": 1, "y": 2},
            {"tool": "type_text", "text": "secret"},
            {"tool": "wait", "ms": 100}
        ]});
        assert_eq!(validate_batch(&ok).unwrap().len(), 3);
        let summary = batch_summary(&ok);
        assert!(summary.contains("type_text(6 chars)"));
        assert!(!summary.contains("secret"));
        let shell = serde_json::json!({"actions": [{"tool": "run_command", "command": "x"}]});
        assert!(validate_batch(&shell).is_err());
        let big =
            serde_json::json!({"actions": vec![serde_json::json!({"tool": "wait", "ms": 1}); 51]});
        assert!(validate_batch(&big).is_err());
        let long_wait = serde_json::json!({"actions": [{"tool": "wait", "ms": 99999}]});
        assert!(validate_batch(&long_wait).is_err());
    }
}
