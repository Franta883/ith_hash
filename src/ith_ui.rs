//! Interactive terminal UI for "ith_hash /ui".
//!
//! Everything happens inside the console that is already running: a full-screen form
//! with selectable fields, a filesystem browser, an output-length picker and a colour
//! picker (16 console colours, #RRGGBB, or rgb(r,g,b)). No window is created and no
//! process is spawned. When the console cannot host the full-screen form (redirected
//! stdin/stdout, or no VT support) the same choices are offered as a plain line menu.
#![cfg_attr(not(windows), allow(dead_code))]

use core::sync::atomic::{compiler_fence, Ordering};
use std::env;
use std::ffi::OsString;
use std::fs;
use std::io::{self, Write};

#[cfg(windows)]
use std::io::Read;

use std::path::{Path, PathBuf};
#[cfg(windows)]
use std::sync::mpsc;
use std::time::{Duration, Instant};

use super::{
    DirStats, INTERNAL_HASH_HEX_LEN, MAX_OUTPUT_HEX_LEN, MIN_CHECK_HEX_LEN, Profile,
    ZeroizingString, get_internal_tools_xof, sanitize_display, validate_output_hex_len,
};

// -- Colour -------------------------------------------------------------------

/// The 16 colours of the classic console palette.
const PALETTE: [(&str, Rgb); 16] = [
    ("black", Rgb::new(0, 0, 0)),
    ("navy", Rgb::new(0, 0, 128)),
    ("green", Rgb::new(0, 128, 0)),
    ("teal", Rgb::new(0, 128, 128)),
    ("maroon", Rgb::new(128, 0, 0)),
    ("purple", Rgb::new(128, 0, 128)),
    ("olive", Rgb::new(128, 128, 0)),
    ("silver", Rgb::new(192, 192, 192)),
    ("gray", Rgb::new(128, 128, 128)),
    ("blue", Rgb::new(0, 0, 255)),
    ("lime", Rgb::new(0, 255, 0)),
    ("aqua", Rgb::new(0, 255, 255)),
    ("red", Rgb::new(255, 0, 0)),
    ("fuchsia", Rgb::new(255, 0, 255)),
    ("yellow", Rgb::new(255, 255, 0)),
    ("white", Rgb::new(255, 255, 255)),
];

const DEFAULT_ACCENT: usize = 11; // Aqua

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Rgb {
    r: u8,
    g: u8,
    b: u8,
}

impl Rgb {
    const fn new(r: u8, g: u8, b: u8) -> Self {
        Self { r, g, b }
    }

    /// Mix toward "other"; "other_weight" is in percent (0..=100).
    fn blend(self, other: Rgb, other_weight: u8) -> Rgb {
        let w = u32::from(other_weight.min(100));
        let mix = |a: u8, b: u8| ((u32::from(a) * (100 - w) + u32::from(b) * w) / 100) as u8;
        Rgb::new(mix(self.r, other.r), mix(self.g, other.g), mix(self.b, other.b))
    }

    fn luminance(self) -> f32 {
        fn linear(channel: u8) -> f32 {
            let c = f32::from(channel) / 255.0;
            if c <= 0.039_28 {
                c / 12.92
            } else {
                ((c + 0.055) / 1.055).powf(2.4)
            }
        }
        0.2126 * linear(self.r) + 0.7152 * linear(self.g) + 0.0722 * linear(self.b)
    }

    /// WCAG relative contrast ratio, between 1.0 and 21.0.
    fn contrast(self, other: Rgb) -> f32 {
        let (a, b) = (self.luminance(), other.luminance());
        let (hi, lo) = if a >= b { (a, b) } else { (b, a) };
        (hi + 0.05) / (lo + 0.05)
    }

    /// Black or white, whichever reads better on top of "self".
    fn text_on(self) -> Rgb {
        let black = Rgb::new(0, 0, 0);
        let white = Rgb::new(255, 255, 255);
        if black.contrast(self) >= white.contrast(self) {
            black
        } else {
            white
        }
    }

    fn to_hex(self) -> String {
        format!("#{:02x}{:02x}{:02x}", self.r, self.g, self.b)
    }
}

/// Lift "color" towards white until it stands out from "bg" by at least "target".
fn ensure_contrast(color: Rgb, bg: Rgb, target: f32) -> Rgb {
    let mut color = color;
    for _ in 0..16 {
        if color.contrast(bg) >= target {
            break;
        }
        color = color.blend(Rgb::new(255, 255, 255), 12);
    }
    color
}

fn named_color(name: &str) -> Option<Rgb> {
    let mut key = name.trim().to_ascii_lowercase();
    key = match key.as_str() {
        "grey" => "gray".to_string(),
        "cyan" => "aqua".to_string(),
        "magenta" => "fuchsia".to_string(),
        _ => key,
    };
    PALETTE.iter().find(|(n, _)| *n == key).map(|(_, rgb)| *rgb)
}

fn parse_hex_color(hex: &str) -> Result<Rgb, String> {
    let digits = hex.trim();
    if !digits.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(format!(
            "'{}' contains non-hex characters; expected #RRGGBB or #RGB",
            sanitize_display(hex)
        ));
    }
    match digits.len() {
        3 => {
            let mut it = digits.chars();
            let expand = |c: char| c.to_digit(16).map(|v| (v * 17) as u8).unwrap_or(0);
            Ok(Rgb::new(
                expand(it.next().unwrap_or('0')),
                expand(it.next().unwrap_or('0')),
                expand(it.next().unwrap_or('0')),
            ))
        }
        6 => {
            let parse = |i: usize| {
                u8::from_str_radix(&digits[i..i + 2], 16)
                    .map_err(|_| format!("invalid hex colour '{}'", sanitize_display(hex)))
            };
            Ok(Rgb::new(parse(0)?, parse(2)?, parse(4)?))
        }
        n => Err(format!(
            "hex colour needs 3 or 6 digits, got {n}; try #RRGGBB"
        )),
    }
}

fn parse_color_components(text: &str) -> Result<Rgb, String> {
    let inner = text.trim();
    let inner = inner
        .strip_prefix('(')
        .and_then(|s| s.strip_suffix(')'))
        .unwrap_or(inner);
    let mut parts: Vec<&str> = Vec::new();
    for part in inner.split(|c: char| c == ',' || c.is_ascii_whitespace()) {
        if !part.is_empty() {
            parts.push(part);
        }
    }
    if parts.len() != 3 {
        return Err(format!(
            "expected three numbers like rgb(0, 255, 255), got '{}'",
            sanitize_display(text)
        ));
    }
    let mut out = [0u8; 3];
    for (slot, part) in out.iter_mut().zip(&parts) {
        let value: u32 = part
            .parse()
            .map_err(|_| format!("'{}' is not a whole number 0-255", sanitize_display(part)))?;
        if value > 255 {
            return Err(format!(
                "'{}' is out of range; each channel is 0-255",
                sanitize_display(part)
            ));
        }
        *slot = value as u8;
    }
    Ok(Rgb::new(out[0], out[1], out[2]))
}

/// Accept a palette name, #RRGGBB/#RGB, rgb(r,g,b), or r,g,b.
fn parse_color(input: &str) -> Result<Rgb, String> {
    let raw = input.trim();
    if raw.is_empty() {
        return Err("enter a colour name, hex value, or rgb(r,g,b)".to_string());
    }
    if let Some(rgb) = named_color(raw) {
        return Ok(rgb);
    }
    let lower = raw.to_ascii_lowercase();
    if let Some(hex) = lower.strip_prefix('#') {
        return parse_hex_color(hex);
    }
    if let Some(inner) = lower
        .strip_prefix("rgb")
        .map(str::trim)
        .filter(|rest| rest.starts_with('(') && rest.ends_with(')'))
    {
        return parse_color_components(inner);
    }
    if lower.contains(',') || lower.split_ascii_whitespace().count() == 3 {
        return parse_color_components(&lower);
    }
    if lower.chars().all(|c| c.is_ascii_hexdigit()) {
        return parse_hex_color(&lower);
    }
    Err(format!(
        "unknown colour '{}'; use a name, #RRGGBB, or rgb(r,g,b)",
        sanitize_display(raw)
    ))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ColorChoice {
    Preset(u8),
    Custom(Rgb),
}

impl ColorChoice {
    const fn default_choice() -> Self {
        ColorChoice::Preset(DEFAULT_ACCENT as u8)
    }

    fn rgb(self) -> Rgb {
        match self {
            ColorChoice::Preset(i) => PALETTE[usize::from(i).min(15)].1,
            ColorChoice::Custom(rgb) => rgb,
        }
    }

    fn label(self) -> String {
        match self {
            ColorChoice::Preset(i) => PALETTE[usize::from(i).min(15)].0.to_string(),
            ColorChoice::Custom(rgb) => rgb.to_hex(),
        }
    }
}

/// Name of the palette entry closest to `rgb`, if it is an exact palette colour.
fn palette_name(rgb: Rgb) -> Option<&'static str> {
    PALETTE.iter().find(|(_, c)| *c == rgb).map(|(name, _)| *name)
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct Style {
    fg: Option<Rgb>,
    bg: Option<Rgb>,
    bold: bool,
}

impl Style {
    const NONE: Style = Style { fg: None, bg: None, bold: false };

    fn fg(color: Rgb) -> Self {
        Style { fg: Some(color), ..Style::NONE }
    }

    fn bold(mut self) -> Self {
        self.bold = true;
        self
    }

    fn on(mut self, bg: Rgb) -> Self {
        self.bg = Some(bg);
        self
    }
}

struct Theme {
    enabled: bool,
    bg: Rgb,
    panel: Rgb,
    border: Rgb,
    text: Rgb,
    muted: Rgb,
    accent: Rgb,
    accent_fg: Rgb,
    ok: Rgb,
    warn: Rgb,
    error: Rgb,
}

impl Theme {
    fn new(accent: Rgb, enabled: bool) -> Self {
        let bg = Rgb::new(13, 17, 23);
        let panel = Rgb::new(22, 27, 34);
        let accent = ensure_contrast(accent, panel, 4.5);
        Self {
            enabled,
            bg,
            panel,
            border: Rgb::new(48, 54, 61),
            text: Rgb::new(230, 237, 243),
            muted: Rgb::new(139, 148, 158),
            accent,
            accent_fg: accent.text_on(),
            ok: Rgb::new(63, 185, 80),
            warn: Rgb::new(210, 153, 34),
            error: Rgb::new(248, 81, 73),
        }
    }

    fn sgr(&self, style: Style) -> String {
        if !self.enabled {
            return String::new();
        }
        let fg = style.fg.unwrap_or(self.text);
        let bg = style.bg.unwrap_or(self.bg);
        let bold = if style.bold { "1;" } else { "" };
        format!(
            "\x1b[0m\x1b[{}38;2;{};{};{};48;2;{};{};{}m",
            bold, fg.r, fg.g, fg.b, bg.r, bg.g, bg.b
        )
    }

    fn paint_bg(&self) -> String {
        if !self.enabled {
            return String::new();
        }
        format!("\x1b[48;2;{};{};{}m", self.bg.r, self.bg.g, self.bg.b)
    }
}

// -- Styled lines -------------------------------------------------------------

#[derive(Clone)]
struct Span {
    text: String,
    style: Style,
}

#[derive(Clone, Default)]
struct Line {
    spans: Vec<Span>,
}

impl Line {
    fn new() -> Self {
        Self::default()
    }

    fn from_text(text: impl Into<String>, style: Style) -> Self {
        let mut line = Self::new();
        line.push(text, style);
        line
    }

    fn push(&mut self, text: impl Into<String>, style: Style) -> Self {
        let text = text.into();
        if !text.is_empty() {
            self.spans.push(Span { text, style });
        }
        self.clone()
    }

    #[cfg(test)]
    #[allow(dead_code)]
    fn width(&self) -> usize {
        self.spans.iter().map(|s| s.text.chars().count()).sum()
    }

    #[cfg(test)]
    #[allow(dead_code)]
    fn is_empty(&self) -> bool {
        self.spans.is_empty()
    }

    #[cfg(test)]
    #[allow(dead_code)]
    fn truncate(&mut self, width: usize) {
        let mut used = 0;
        let mut kept = Vec::with_capacity(self.spans.len());
        for span in self.spans.drain(..) {
            let len = span.text.chars().count();
            if used + len <= width {
                used += len;
                kept.push(span);
                continue;
            }
            let take = width - used;
            if take > 0 {
                let text: String = span.text.chars().take(take).collect();
                kept.push(Span { text, style: span.style });
            }
            break;
        }
        self.spans = kept;
    }

    #[cfg(test)]
    #[allow(dead_code)]
    fn pad(&mut self, width: usize, style: Style) -> &mut Self {
        let used = self.width();
        if used < width {
            self.push(" ".repeat(width - used), style);
        }
        self
    }

    #[cfg(test)]
fn plain(&self) -> String {
        self.spans.iter().map(|s| s.text.as_str()).collect()
    }
}

/// Elide the start of a long string, keeping the informative tail.
fn elide_left(text: &str, max: usize) -> String {
    let count = text.chars().count();
    if count <= max {
        return text.to_string();
    }
    if max <= 3 {
        return text.chars().take(max).collect();
    }
    let keep = max - 3;
    let tail: String = text.chars().skip(count - keep).collect();
    format!("...{tail}")
}

/// Wrap a long token (a digest) into lines of at most "width" characters.
fn wrap_text(text: &str, width: usize) -> Vec<String> {
    if width == 0 {
        return Vec::new();
    }
    let chars: Vec<char> = text.chars().collect();
    if chars.is_empty() {
        return vec![String::new()];
    }
    chars
        .chunks(width)
        .map(|chunk| chunk.iter().collect::<String>())
        .collect()
}

fn format_size(bytes: u64) -> String {
    const UNITS: [&str; 6] = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    format!("{value:.1} {}", UNITS[unit])
}

/// Turn styled lines into one ANSI string per screen row, padded to the full width.
fn render_view(lines: &[Line], width: usize, theme: &Theme) -> Vec<String> {
    lines
        .iter()
        .map(|line| {
            let mut out = String::new();
            out.push_str(&theme.paint_bg());
            let mut used = 0;
            for span in &line.spans {
                if used >= width {
                    break;
                }
                let room = width - used;
                let len = span.text.chars().count();
                out.push_str(&theme.sgr(span.style));
                if len <= room {
                    out.push_str(&span.text);
                    used += len;
                } else {
                    out.extend(span.text.chars().take(room));
                    used += room;
                }
                // Reset before the next span so styles never leak into the gutter.
                if theme.enabled {
                    out.push_str("\x1b[0m");
                    out.push_str(&theme.paint_bg());
                }
            }
            if used < width {
                out.push_str(&theme.sgr(Style::NONE));
                out.push_str(&" ".repeat(width - used));
            }
            if theme.enabled {
                out.push_str("\x1b[0m");
            }
            out
        })
        .collect()
}


// -- Keys and mouse -----------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Key {
    Char(char),
    Enter,
    Esc,
    Backspace,
    Delete,
    Tab,
    BackTab,
    Up,
    Down,
    Left,
    Right,
    Home,
    End,
    PageUp,
    PageDown,
    CtrlC,
    Paste,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MouseKind {
    Press,
    RightPress,
    WheelUp,
    WheelDown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct MouseEvent {
    x: usize,
    y: usize,
    kind: MouseKind,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Event {
    Key(Key),
    Mouse(MouseEvent),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Parse {
    /// One event plus the number of bytes consumed.
    Event(Event, usize),
    /// The buffer holds the start of a sequence; read more bytes.
    Incomplete,
    /// The bytes are not a sequence we understand; skip the first byte.
    Invalid,
}

fn parse_event(bytes: &[u8]) -> Parse {
    let Some(&first) = bytes.first() else {
        return Parse::Incomplete;
    };
    match first {
        0x03 => Parse::Event(Event::Key(Key::CtrlC), 1),
        0x16 => Parse::Event(Event::Key(Key::Paste), 1),
        b'\r' | b'\n' => Parse::Event(Event::Key(Key::Enter), 1),
        0x7f | 0x08 => Parse::Event(Event::Key(Key::Backspace), 1),
        b'\t' => Parse::Event(Event::Key(Key::Tab), 1),
        0x1b => parse_escape(bytes),
        b if b < 0x20 => Parse::Event(Event::Key(Key::Unknown), 1),
        _ => parse_utf8(bytes),
    }
}

fn parse_utf8(bytes: &[u8]) -> Parse {
    let need = match bytes[0] {
        0x00..=0x7f => 1,
        0xc2..=0xdf => 2,
        0xe0..=0xef => 3,
        0xf0..=0xf4 => 4,
        _ => return Parse::Event(Event::Key(Key::Unknown), 1),
    };
    if bytes.len() < need {
        return Parse::Incomplete;
    }
    match std::str::from_utf8(&bytes[..need]) {
        Ok(text) => match text.chars().next() {
            Some(ch) => Parse::Event(Event::Key(Key::Char(ch)), need),
            None => Parse::Invalid,
        },
        Err(_) => Parse::Invalid,
    }
}

fn parse_escape(bytes: &[u8]) -> Parse {
    if bytes.len() == 1 {
        return Parse::Incomplete;
    }
    match bytes[1] {
        b'[' => {
            // CSI: find the final byte (0x40..=0x7e) that ends the sequence.
            let Some(end) = bytes
                .iter()
                .enumerate()
                .skip(2)
                .find(|(_, b)| (0x40..=0x7e).contains(*b))
                .map(|(i, _)| i)
            else {
                return if bytes.len() > 32 {
                    Parse::Invalid
                } else {
                    Parse::Incomplete
                };
            };
            let params = &bytes[2..end];
            let consumed = end + 1;
            let event = csi_event(params, bytes[end]);
            match event {
                Some(event) => Parse::Event(event, consumed),
                None => Parse::Invalid,
            }
        }
        b'O' => {
            if bytes.len() < 3 {
                return Parse::Incomplete;
            }
            let key = match bytes[2] {
                b'H' => Key::Home,
                b'F' => Key::End,
                _ => Key::Unknown,
            };
            Parse::Event(Event::Key(key), 3)
        }
        _ => Parse::Event(Event::Key(Key::Esc), 1),
    }
}

fn csi_event(params: &[u8], final_byte: u8) -> Option<Event> {
    if final_byte == b'Z' {
        return Some(Event::Key(Key::BackTab));
    }
    match final_byte {
        b'A' => Some(Event::Key(Key::Up)),
        b'B' => Some(Event::Key(Key::Down)),
        b'C' => Some(Event::Key(Key::Right)),
        b'D' => Some(Event::Key(Key::Left)),
        b'H' => Some(Event::Key(Key::Home)),
        b'F' => Some(Event::Key(Key::End)),
        b'~' => {
            let code: u32 = std::str::from_utf8(params)
                .ok()?
                .split(';')
                .next()?
                .parse()
                .ok()?;
            let key = match code {
                1 | 7 => Key::Home,
                4 | 8 => Key::End,
                3 => Key::Delete,
                5 => Key::PageUp,
                6 => Key::PageDown,
                _ => Key::Unknown,
            };
            Some(Event::Key(key))
        }
        b'M' | b'm' => parse_mouse(params, final_byte == b'M'),
        _ => None,
    }
}

fn parse_mouse(params: &[u8], pressed: bool) -> Option<Event> {
    let body = params.strip_prefix(b"<")?;
    let text = std::str::from_utf8(body).ok()?;
    let mut fields = text.split(';');
    let code: u32 = fields.next()?.parse().ok()?;
    let x: usize = fields.next()?.parse().ok()?;
    let y: usize = fields.next()?.parse().ok()?;
    if x == 0 || y == 0 {
        return None;
    }
    let kind = if code >= 64 {
        match (code - 64) & 3 {
            0 => MouseKind::WheelUp,
            1 => MouseKind::WheelDown,
            _ => return None,
        }
    } else if !pressed {
        return None;
    } else {
        match code & 3 {
            0 => MouseKind::Press,
            2 => MouseKind::RightPress,
            _ => return None,
        }
    };
    Some(Event::Mouse(MouseEvent { x: x - 1, y: y - 1, kind }))
}

// -- Windows console back end -------------------------------------------------

#[cfg(windows)]
mod win {
    #![allow(unsafe_code)]

    use std::ffi::c_void;

    type Handle = *mut c_void;

    const STD_INPUT_HANDLE: u32 = 0xFFFF_FFF6;
    const STD_OUTPUT_HANDLE: u32 = 0xFFFF_FFF5;
    const ENABLE_PROCESSED_INPUT: u32 = 0x0001;
    const ENABLE_LINE_INPUT: u32 = 0x0002;
    const ENABLE_ECHO_INPUT: u32 = 0x0004;
    const ENABLE_VIRTUAL_TERMINAL_PROCESSING: u32 = 0x0004;
    const ENABLE_VIRTUAL_TERMINAL_INPUT: u32 = 0x0200;
    const CF_UNICODETEXT: u32 = 13;
    const GMEM_MOVEABLE: u32 = 0x0002;
    const UTF8_CP: u32 = 65001;

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct Coord {
        x: i16,
        y: i16,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct SmallRect {
        left: i16,
        top: i16,
        right: i16,
        bottom: i16,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct ScreenBufferInfo {
        size: Coord,
        cursor: Coord,
        attributes: u16,
        window: SmallRect,
        max_window: Coord,
    }

    #[link(name = "kernel32.dll", kind = "raw-dylib", modifiers = "+verbatim")]
    unsafe extern "system" {
        fn GetStdHandle(kind: u32) -> Handle;
        fn GetConsoleMode(handle: Handle, mode: *mut u32) -> i32;
        fn SetConsoleMode(handle: Handle, mode: u32) -> i32;
        fn GetConsoleScreenBufferInfo(handle: Handle, info: *mut ScreenBufferInfo) -> i32;
        fn GetConsoleCP() -> u32;
        fn GetConsoleOutputCP() -> u32;
        fn SetConsoleCP(cp: u32) -> i32;
        fn SetConsoleOutputCP(cp: u32) -> i32;
        fn GlobalAlloc(flags: u32, bytes: usize) -> Handle;
        fn GlobalFree(mem: Handle) -> Handle;
        fn GlobalLock(mem: Handle) -> *mut c_void;
        fn GlobalUnlock(mem: Handle) -> i32;
        fn GlobalSize(mem: Handle) -> usize;
    }

    #[link(name = "user32.dll", kind = "raw-dylib", modifiers = "+verbatim")]
    unsafe extern "system" {
        fn OpenClipboard(owner: Handle) -> i32;
        fn CloseClipboard() -> i32;
        fn EmptyClipboard() -> i32;
        fn GetClipboardData(format: u32) -> Handle;
        fn SetClipboardData(format: u32, mem: Handle) -> Handle;
    }

    pub struct Console {
        input: Handle,
        output: Handle,
        old_input_mode: u32,
        old_output_mode: u32,
        old_input_cp: u32,
        old_output_cp: u32,
    }

impl Console {
/// Put the attached console into full-screen VT mode. Returns None when
/// either standard handle is not a console handle (the caller is redirected,
/// piped or detached) or when the console cannot do VT input/output; the UI
/// then falls back to line mode and leaves the terminal alone.
pub fn open() -> Option<Self> {
    unsafe {
        let input = GetStdHandle(STD_INPUT_HANDLE);
        let output = GetStdHandle(STD_OUTPUT_HANDLE);
        let mut old_input_mode = 0;
        let mut old_output_mode = 0;
        if input.is_null() || GetConsoleMode(input, &mut old_input_mode) == 0 {
            return None;
        }
        if output.is_null() || GetConsoleMode(output, &mut old_output_mode) == 0 {
            return None;
        }
        let output_mode = old_output_mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING;
        if SetConsoleMode(output, output_mode) == 0 {
            return None;
        }
        let input_mode = (old_input_mode
            & !(ENABLE_LINE_INPUT | ENABLE_ECHO_INPUT | ENABLE_PROCESSED_INPUT))
            | ENABLE_VIRTUAL_TERMINAL_INPUT;
        if SetConsoleMode(input, input_mode) == 0 {
            SetConsoleMode(output, old_output_mode);
            return None;
        }
        let old_input_cp = GetConsoleCP();
        let old_output_cp = GetConsoleOutputCP();
        SetConsoleCP(UTF8_CP);
        SetConsoleOutputCP(UTF8_CP);
        Some(Console {
            input,
            output,
            old_input_mode,
            old_output_mode,
            old_input_cp,
            old_output_cp,
        })
    }
}

/// Console input handle the keyboard reader should use; it is stdin's own
/// console handle, so the reader never closes it.
pub fn input_handle(&self) -> Handle {
    self.input
}
    pub fn size(&self) -> Option<(usize, usize)> {
            unsafe {
                let mut info = ScreenBufferInfo::default();
                if GetConsoleScreenBufferInfo(self.output, &mut info) == 0 {
                    return None;
                }
                let width = (info.window.right - info.window.left + 1).max(1) as usize;
                let height = (info.window.bottom - info.window.top + 1).max(1) as usize;
                Some((width, height))
            }
        }
    }

    impl Drop for Console {
        fn drop(&mut self) {
            unsafe {
                SetConsoleMode(self.input, self.old_input_mode);
                SetConsoleMode(self.output, self.old_output_mode);
                SetConsoleCP(self.old_input_cp);
                SetConsoleOutputCP(self.old_output_cp);
            }
        }
    }

    pub fn clipboard_text() -> Option<String> {
        unsafe {
            let mut opened = false;
            for _ in 0..5 {
                if OpenClipboard(std::ptr::null_mut()) != 0 {
                    opened = true;
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(8));
            }
            if !opened {
                return None;
            }

            let handle = GetClipboardData(CF_UNICODETEXT);
            let mut text = None;
            if !handle.is_null() {
                let raw = GlobalLock(handle) as *const u16;
                if !raw.is_null() {
                    let units = GlobalSize(handle) / 2;
                    let mut buf = Vec::with_capacity(units.min(8192));
                    for i in 0..units.min(8192) {
                        let unit = *raw.add(i);
                        if unit == 0 {
                            break;
                        }
                        buf.push(unit);
                    }
                    text = String::from_utf16(&buf).ok();
                    GlobalUnlock(handle);
                }
            }
            CloseClipboard();
            text
        }
    }

    pub fn set_clipboard_text(text: &str) -> bool {
        unsafe {
            let mut opened = false;
            for _ in 0..5 {
                if OpenClipboard(std::ptr::null_mut()) != 0 {
                    opened = true;
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(8));
            }
            if !opened {
                return false;
            }

            let units: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
            let bytes = units.len() * 2;
            let mem = GlobalAlloc(GMEM_MOVEABLE, bytes);
            let mut ok = false;
            if !mem.is_null() {
                let dst = GlobalLock(mem) as *mut u16;
                if !dst.is_null() {
                    std::ptr::copy_nonoverlapping(units.as_ptr(), dst, units.len());
                    GlobalUnlock(mem);
                    if EmptyClipboard() != 0 && !SetClipboardData(CF_UNICODETEXT, mem).is_null() {
                        ok = true;
                    }
                }
                if !ok {
                    GlobalFree(mem);
                }
            }
            CloseClipboard();
            ok
        }
    }
}


#[cfg(not(windows))]
fn paste_text() -> Option<String> {
    None
}

#[cfg(windows)]
fn paste_text() -> Option<String> {
    win::clipboard_text()
}

#[cfg(not(windows))]
fn copy_text(_text: &str) -> bool {
    false
}

#[cfg(windows)]
fn copy_text(text: &str) -> bool {
    win::set_clipboard_text(text)
}

// -- Terminal ----------------------------------------------------------------

#[cfg(windows)]
struct Terminal {
    console: win::Console,
    width: usize,
    height: usize,
    previous: Vec<String>,
    keys: mpsc::Receiver<Vec<u8>>,
    pending: Vec<u8>,
}

#[cfg(windows)]
impl Terminal {
    fn open() -> Option<Self> {
        #[cfg(not(windows))]
        {
            return None;
        }
        #[cfg(windows)]
        {
            let console = win::Console::open()?;
            let keysource = console.input_handle();
            let (tx, rx) = mpsc::channel();
            let keysource = keysource as usize;
            std::thread::spawn(move || {
                let keysource = keysource as *mut std::ffi::c_void;
                let mut buf = [0u8; 256];
                let mut input = std::mem::ManuallyDrop::new(unsafe {
                    use std::os::windows::io::FromRawHandle;
                    std::fs::File::from_raw_handle(keysource)
                });
                let file: &mut std::fs::File = &mut input;
                loop {
                    match file.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if tx.send(buf[..n].to_vec()).is_err() {
                                break;
                            }
                        }
                    }
                }
            });
            let mut terminal = Terminal {
                console,
                width: 0,
                height: 0,
                previous: Vec::new(),
                keys: rx,
                pending: Vec::new(),
            };
            let (width, height) = terminal.console.size()?;
            terminal.width = width;
            terminal.height = height;
            let mut out = io::stdout();
            let _ = out.write_all(b"\x1b[?1049h\x1b[?25l\x1b[2J\x1b[H");
            // Mouse reporting (SGR 1006) so the buttons and rows are clickable; the
            // keyboard stays fully usable when mouse reporting is unavailable.
            let _ = out.write_all(b"\x1b[?1000h\x1b[?1006h");
            let _ = out.flush();
            Some(terminal)
        }
    }

    fn size(&mut self) -> (usize, usize) {
        if let Some((width, height)) = self.console.size()
            && (width, height) != (self.width, self.height)
        {
                self.width = width;
                self.height = height;
                self.previous.clear();
            }
        (self.width, self.height)
    }

    fn draw(&mut self, lines: &[Line], theme: &Theme) {
        let width = self.width;
        let height = self.height;
        let shown = lines.len().min(height);
        let rendered = render_view(&lines[..shown], width, theme);
        let mut out = String::new();
        for (row, text) in rendered.iter().enumerate() {
            if self.previous.get(row) != Some(text) {
                out.push_str(&format!("\x1b[{};1H", row + 1));
                out.push_str(text);
                out.push_str("\x1b[0K");
            }
        }
        for row in rendered.len()..self.previous.len() {
            out.push_str(&format!("\x1b[{};1H\x1b[2K", row + 1));
        }
        self.previous = rendered;
        out.push_str("\x1b[?25l");
        let mut stdout = io::stdout();
        let _ = stdout.write_all(out.as_bytes());
        let _ = stdout.flush();
    }

    fn next_event(&mut self, timeout: Duration) -> Option<Event> {
        loop {
            match parse_event(&self.pending) {
                Parse::Event(event, used) => {
                    self.pending.drain(..used);
                    return Some(event);
                }
                Parse::Invalid => {
                    self.pending.remove(0);
                }
                Parse::Incomplete => {
                    let wait = if self.pending.is_empty() {
                        timeout
                    } else {
                        Duration::from_millis(30)
                    };
                    match self.keys.recv_timeout(wait) {
                        Ok(chunk) => self.pending.extend_from_slice(&chunk),
                        Err(mpsc::RecvTimeoutError::Timeout) => {
                            if self.pending == [0x1b] {
                                self.pending.clear();
                                return Some(Event::Key(Key::Esc));
                            }
                            self.pending.clear();
                            return None;
                        }
                        Err(mpsc::RecvTimeoutError::Disconnected) => return None,
                    }
                }
            }
        }
    }
}

#[cfg(windows)]
impl Drop for Terminal {
    fn drop(&mut self) {
        let mut stdout = io::stdout();
        let _ = stdout.write_all(b"\x1b[?1000l\x1b[?1006l\x1b[0m\x1b[?25h\x1b[?1049l");
        let _ = stdout.flush();
    }
}


// -- Settings -----------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HashMode {
    File,
    Folder,
    Merkle,
    Entropy,
    Kdf,
}

impl HashMode {
    const ALL: [HashMode; 5] = [
        HashMode::File,
        HashMode::Folder,
        HashMode::Merkle,
        HashMode::Entropy,
        HashMode::Kdf,
    ];

    fn label(self) -> &'static str {
        match self {
            HashMode::File => "File",
            HashMode::Folder => "Folder manifest",
            HashMode::Merkle => "Folder Merkle root",
            HashMode::Entropy => "Entropy report",
            HashMode::Kdf => "CM-KDFv2",
        }
    }

    fn wants_directory(self) -> bool {
        matches!(self, HashMode::Folder | HashMode::Merkle)
    }

    fn cycle(self, delta: i32) -> Self {
        let index = HashMode::ALL.iter().position(|m| *m == self).unwrap_or(0) as i32;
        let len = HashMode::ALL.len() as i32;
        HashMode::ALL[((index + delta).rem_euclid(len)) as usize]
    }
}

const LENGTH_CHOICES: [Option<usize>; 6] = [
    None,
    Some(64),
    Some(128),
    Some(256),
    Some(512),
    Some(1024),
];

fn length_label(choice: Option<usize>) -> String {
    match choice {
        None => format!("auto ({INTERNAL_HASH_HEX_LEN} hex / {} bit)", INTERNAL_HASH_HEX_LEN * 4),
        Some(n) => format!("{n} hex / {} bit", n * 4),
    }
}

fn length_choice_index(choice: Option<usize>) -> usize {
    LENGTH_CHOICES
        .iter()
        .position(|c| *c == choice)
        .unwrap_or(LENGTH_CHOICES.len())
}

/// Format a CM-KDFv2 memory size; one block is 1024 bytes.
fn kdf_memory_label(blocks: usize) -> String {
    super::kdf::memory_label(blocks)
}

#[derive(Clone)]
struct Settings {
    mode: HashMode,
    profile: Profile,
    path: Option<PathBuf>,
    hex_len: Option<usize>,
    color: ColorChoice,
    kdf_password: ZeroizingString,
    kdf_salt: String,
    kdf_context: String,
    kdf_passes: usize,
    kdf_memory_blocks: usize,
    kdf_lanes: usize,
    kdf_out_bytes: usize,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            mode: HashMode::File,
            profile: Profile::Paranoid,
            path: None,
            hex_len: None,
            color: ColorChoice::default_choice(),
            kdf_password: ZeroizingString::new(String::new()),
            kdf_salt: String::new(),
            kdf_context: String::new(),
            kdf_passes: super::kdf::DEFAULT_PASSES,
            kdf_memory_blocks: super::kdf::DEFAULT_MEMORY_BLOCKS,
            kdf_lanes: super::kdf::DEFAULT_LANES,
            kdf_out_bytes: super::kdf::DEFAULT_OUT_BYTES,
        }
    }
}

impl Settings {
    fn length_chars(&self) -> usize {
        self.hex_len.unwrap_or(INTERNAL_HASH_HEX_LEN)
    }

    fn profile_label(&self) -> &'static str {
        match self.profile {
            Profile::Paranoid => "Paranoid",
            Profile::Standard => "Standard",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum StatusKind {
    Info,
    Ok,
    Warn,
    Error,
}

struct Status {
    kind: StatusKind,
    text: String,
}

#[derive(Clone, Copy)]
struct DirSummary {
    files: usize,
    dirs: usize,
    symlinks: usize,
    special: usize,
    total: u64,
}

impl DirSummary {
    fn from_stats(stats: &DirStats) -> Self {
        Self {
            files: stats.file_count,
            dirs: stats.dir_count,
            symlinks: stats.symlink_count,
            special: stats.special_count,
            total: stats.total_size,
        }
    }
}

struct Outcome {
    mode: HashMode,
    profile: Profile,
    hex_len: usize,
    digest: ZeroizingString,
    bytes: Option<u64>,
    summary: Option<DirSummary>,
    elapsed: Duration,
    path: PathBuf,
    kdf: Option<super::kdf::KdfParams>,
    entropy: Option<super::entropy::EntropyReport>,
}

// -- Filesystem browser -------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EntryKind {
    Dir,
    File,
    Symlink,
    Other,
}

#[derive(Clone, Debug)]
struct Entry {
    path: PathBuf,
    name: String,
    kind: EntryKind,
    size: u64,
    // Filled in lazily by the idle folder indexer (folders only).
    dir_size: Option<u64>,
    dir_files: Option<usize>,
}

impl Entry {
    fn is_dir(&self) -> bool {
        self.kind == EntryKind::Dir
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Location {
    Places,
    Dir(PathBuf),
}

fn is_hidden(name: &std::ffi::OsStr, meta: &fs::Metadata) -> bool {
    if name.to_string_lossy().starts_with('.') {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        meta.file_attributes() & 0x2 != 0
    }
    #[cfg(not(windows))]
    {
        let _ = meta;
        false
    }
}

fn sort_entries(entries: &mut [Entry]) {
    fn rank(kind: EntryKind) -> u8 {
        match kind {
            EntryKind::Dir => 0,
            EntryKind::File => 1,
            EntryKind::Symlink => 2,
            EntryKind::Other => 3,
        }
    }
    entries.sort_by(|a, b| {
        rank(a.kind)
            .cmp(&rank(b.kind))
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
            .then_with(|| a.name.cmp(&b.name))
    });
}

fn drive_roots() -> Vec<PathBuf> {
    #[cfg(windows)]
    {
        (b'A'..=b'Z')
            .filter_map(|letter| {
                let path = PathBuf::from(format!("{}:\\", letter as char));
                fs::metadata(&path).ok().map(|_| path)
            })
            .collect()
    }
    #[cfg(not(windows))]
    {
        vec![PathBuf::from("/")]
    }
}

fn home_dir() -> Option<PathBuf> {
    env::var_os("USERPROFILE")
        .or_else(|| env::var_os("HOME"))
        .map(PathBuf::from)
        .filter(|path| path.is_dir())
}

fn working_dir() -> Option<PathBuf> {
    env::current_dir().ok().filter(|path| path.is_dir())
}

fn read_dir_entries(path: &Path, show_hidden: bool) -> io::Result<Vec<Entry>> {
    let mut entries = Vec::new();
    for item in fs::read_dir(path)? {
        let Ok(item) = item else {
            continue;
        };
        let name_os = item.file_name();
        let name = name_os.to_string_lossy().into_owned();
        if name.is_empty() {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(item.path()) else {
            continue;
        };
        if !show_hidden && is_hidden(&name_os, &meta) {
            continue;
        }
        let file_type = meta.file_type();
        let kind = if file_type.is_symlink() {
            EntryKind::Symlink
        } else if meta.is_dir() {
            EntryKind::Dir
        } else if meta.is_file() {
            EntryKind::File
        } else {
            EntryKind::Other
        };
        let size = if kind == EntryKind::Dir { 0 } else { meta.len() };
        entries.push(Entry {
            path: item.path(),
            name,
            kind,
            size,
            dir_size: None,
            dir_files: None,
        });
    }
    sort_entries(&mut entries);
    Ok(entries)
}

fn places_entries() -> Vec<Entry> {
    let mut entries = Vec::new();
    for drive in drive_roots() {
        entries.push(Entry {
            name: drive.to_string_lossy().into_owned(),
            path: drive,
            kind: EntryKind::Dir,
            size: 0,
            dir_size: None,
            dir_files: None,
        });
    }
    if let Some(home) = home_dir() {
        entries.push(Entry {
            name: format!("Home ({})", home.display()),
            path: home,
            kind: EntryKind::Dir,
            size: 0,
            dir_size: None,
            dir_files: None,
        });
    }
    if let Some(cwd) = working_dir() {
        entries.push(Entry {
            name: format!("Working directory ({})", cwd.display()),
            path: cwd,
            kind: EntryKind::Dir,
            size: 0,
            dir_size: None,
            dir_files: None,
        });
    }
    entries
}

fn read_location(location: &Location, show_hidden: bool) -> io::Result<Vec<Entry>> {
    match location {
        Location::Places => Ok(places_entries()),
        Location::Dir(path) => read_dir_entries(path, show_hidden),
    }
}

fn filter_matches(name: &str, filter: &str) -> bool {
    if filter.is_empty() {
        return true;
    }
    name.to_lowercase().contains(&filter.to_lowercase())
}

struct Browser {
    location: Location,
    entries: Vec<Entry>,
    view: Vec<usize>,
    selected: usize,
    offset: usize,
    show_hidden: bool,
    filter: String,
    error: Option<String>,
}

impl Browser {
    fn new(location: Location) -> Self {
        let mut browser = Self {
            location,
            entries: Vec::new(),
            view: Vec::new(),
            selected: 0,
            offset: 0,
            show_hidden: false,
            filter: String::new(),
            error: None,
        };
        browser.refresh();
        browser
    }

    fn refresh(&mut self) {
        match read_location(&self.location, self.show_hidden) {
            Ok(entries) => {
                self.entries = entries;
                self.error = None;
            }
            Err(err) => {
                self.entries.clear();
                self.error = Some(err.to_string());
            }
        }
        self.apply_filter();
    }

    fn set_location(&mut self, location: Location) {
        self.location = location;
        self.selected = 0;
        self.offset = 0;
        self.filter.clear();
        self.refresh();
    }

    #[cfg(test)]
    #[allow(dead_code)]
    fn set_entries(&mut self, location: Location, entries: Vec<Entry>) {
        self.location = location;
        self.entries = entries;
        self.selected = 0;
        self.offset = 0;
        self.apply_filter();
    }

    fn apply_filter(&mut self) {
        self.view = self
            .entries
            .iter()
            .enumerate()
            .filter(|(_, entry)| filter_matches(&entry.name, &self.filter))
            .map(|(index, _)| index)
            .collect();
        if self.selected >= self.view.len() {
            self.selected = self.view.len().saturating_sub(1);
        }
    }

    fn current(&self) -> Option<&Entry> {
        self.view.get(self.selected).map(|index| &self.entries[*index])
    }

    fn move_by(&mut self, delta: isize) {
        if self.view.is_empty() {
            self.selected = 0;
            return;
        }
        let max = self.view.len() as isize - 1;
        self.selected = (self.selected as isize + delta).clamp(0, max) as usize;
    }

    fn select_first(&mut self) {
        self.selected = 0;
        self.offset = 0;
    }

    fn select_last(&mut self) {
        self.selected = self.view.len().saturating_sub(1);
    }

    fn go_up(&mut self) {
        let Location::Dir(path) = &self.location else {
            return;
        };
        match path.parent().filter(|parent| *parent != path) {
            Some(parent) if !parent.as_os_str().is_empty() => {
                let parent = parent.to_path_buf();
                self.set_location(Location::Dir(parent));
            }
            _ => self.set_location(Location::Places),
        }
    }

    fn shown_path(&self) -> String {
        match &self.location {
            Location::Places => "Places".to_string(),
            Location::Dir(path) => path.display().to_string(),
        }
    }
}

fn start_directory(path: Option<&Path>) -> PathBuf {
    let Some(path) = path else {
        return home_dir().or_else(working_dir).unwrap_or_else(|| PathBuf::from("."));
    };
    match fs::metadata(path) {
        Ok(meta) if meta.is_dir() => path.to_path_buf(),
        _ => path
            .parent()
            .map(Path::to_path_buf)
            .filter(|parent| parent.is_dir())
            .or_else(home_dir)
            .or_else(working_dir)
            .unwrap_or_else(|| PathBuf::from(".")),
    }
}

// -- Text input ---------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum InputKind {
    Path,
    Goto,
    Color,
    Length,
    Filter,
    KdfPassword,
    KdfSalt,
    KdfContext,
    KdfPasses,
    KdfMemory,
    KdfLanes,
    KdfLength,
}

impl InputKind {
    fn prompt(self) -> &'static str {
        match self {
            InputKind::Path => "Target path",
            InputKind::Goto => "Go to folder",
            InputKind::Color => "Custom colour",
            InputKind::Length => "Output length in hex characters (64-1048576, even)",
            InputKind::Filter => "Filter this folder",
            InputKind::KdfPassword => "CM-KDFv2 passphrase",
            InputKind::KdfSalt => "CM-KDFv2 salt",
            InputKind::KdfContext => "CM-KDFv2 context (optional)",
            InputKind::KdfPasses => "Mixing passes t (1-1000000)",
            InputKind::KdfMemory => "Memory m in 1024-byte blocks (multiple of 4p)",
            InputKind::KdfLanes => "Lanes p (1-64)",
            InputKind::KdfLength => "OKM length l in bytes (1-1048576)",
        }
    }

    fn placeholder(self) -> &'static str {
        match self {
            InputKind::Path | InputKind::Goto => "C:\\Users\\you\\file.bin",
            InputKind::Color => "#RRGGBB or rgb(r,g,b)",
            InputKind::Length => "e.g. 128 (blank = auto)",
            InputKind::Filter => "substring of the file name",
            InputKind::KdfPassword => "secret passphrase (masked)",
            InputKind::KdfSalt => "public salt bytes / text",
            InputKind::KdfContext => "optional context (blank = none)",
            InputKind::KdfPasses => "3",
            InputKind::KdfMemory => "65536 (64 MiB)",
            InputKind::KdfLanes => "4",
            InputKind::KdfLength => "32",
        }
    }

    fn is_secret(self) -> bool {
        matches!(self, InputKind::KdfPassword)
    }

    fn preserves_whitespace(self) -> bool {
        matches!(
            self,
            InputKind::KdfPassword | InputKind::KdfSalt | InputKind::KdfContext
        )
    }
}

#[derive(Clone)]
struct TextInput {
    kind: InputKind,
    chars: Vec<char>,
    cursor: usize,
    error: Option<String>,
}

impl Drop for TextInput {
    fn drop(&mut self) {
        if self.kind.is_secret() {
            for ch in &mut self.chars {
                #[allow(unsafe_code)]
                unsafe {
                    core::ptr::write_volatile(ch, '\0');
                }
            }
            compiler_fence(Ordering::SeqCst);
        }
    }
}

impl TextInput {
    fn new(kind: InputKind, seed: &str) -> Self {
        let chars: Vec<char> = seed.chars().collect();
        let cursor = chars.len();
        Self {
            kind,
            chars,
            cursor,
            error: None,
        }
    }

    fn value(&self) -> String {
        self.chars.iter().collect()
    }

    fn insert(&mut self, ch: char) {
        if ch.is_control() {
            return;
        }
        self.chars.insert(self.cursor, ch);
        self.cursor += 1;
    }

    fn paste(&mut self, text: &str) {
        for ch in text.chars() {
            if ch.is_control() {
                continue;
            }
            self.insert(ch);
        }
    }

    fn backspace(&mut self) {
        if self.cursor > 0 {
            self.cursor -= 1;
            self.chars.remove(self.cursor);
        }
    }

    fn delete(&mut self) {
        if self.cursor < self.chars.len() {
            self.chars.remove(self.cursor);
        }
    }

    fn move_left(&mut self) {
        self.cursor = self.cursor.saturating_sub(1);
    }

    fn move_right(&mut self) {
        self.cursor = (self.cursor + 1).min(self.chars.len());
    }

    fn home(&mut self) {
        self.cursor = 0;
    }

    fn end(&mut self) {
        self.cursor = self.chars.len();
    }
}

// -- App state ----------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Screen {
    Form,
    Browse,
    Color,
    Length,
    Result,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FormRow {
    Mode,
    Profile,
    Path,
    Length,
    Color,
    Browse,
    Run,
    Reset,
    Quit,
    KdfPassword,
    KdfSalt,
    KdfContext,
    KdfPasses,
    KdfMemory,
    KdfLanes,
    KdfLength,
}

const FILE_FORM_ROWS: [FormRow; 9] = [
    FormRow::Mode,
    FormRow::Profile,
    FormRow::Path,
    FormRow::Length,
    FormRow::Color,
    FormRow::Browse,
    FormRow::Run,
    FormRow::Reset,
    FormRow::Quit,
];

const KDF_FORM_ROWS: [FormRow; 12] = [
    FormRow::Mode,
    FormRow::KdfPassword,
    FormRow::KdfSalt,
    FormRow::KdfContext,
    FormRow::KdfPasses,
    FormRow::KdfMemory,
    FormRow::KdfLanes,
    FormRow::KdfLength,
    FormRow::Color,
    FormRow::Run,
    FormRow::Reset,
    FormRow::Quit,
];

const ENTROPY_FORM_ROWS: [FormRow; 7] = [
    FormRow::Mode,
    FormRow::Path,
    FormRow::Color,
    FormRow::Browse,
    FormRow::Run,
    FormRow::Reset,
    FormRow::Quit,
];

fn form_rows(mode: HashMode) -> &'static [FormRow] {
    match mode {
        HashMode::Kdf => &KDF_FORM_ROWS,
        HashMode::Entropy => &ENTROPY_FORM_ROWS,
        _ => &FILE_FORM_ROWS,
    }
}

impl FormRow {
    fn label(self) -> &'static str {
        match self {
            FormRow::Mode => "Mode",
            FormRow::Profile => "Profile",
            FormRow::Path => "Target path",
            FormRow::Length => "Output length",
            FormRow::Color => "Accent colour",
            FormRow::Browse => "Browse files",
            FormRow::Run => "Run hash",
            FormRow::Reset => "Reset",
            FormRow::Quit => "Quit",
            FormRow::KdfPassword => "Passphrase",
            FormRow::KdfSalt => "Salt",
            FormRow::KdfContext => "Context",
            FormRow::KdfPasses => "Passes (t)",
            FormRow::KdfMemory => "Memory (m)",
            FormRow::KdfLanes => "Lanes (p)",
            FormRow::KdfLength => "OKM bytes",
        }
    }

    fn is_action(self) -> bool {
        matches!(
            self,
            FormRow::Browse | FormRow::Run | FormRow::Reset | FormRow::Quit
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Target {
    Form(FormRow),
    Entry(usize),
    ColorTile(usize),
    ColorCustom,
    LengthRow(usize),
}

#[derive(Clone, Copy)]
struct Hit {
    y: usize,
    x0: usize,
    x1: usize,
    target: Target,
}

struct App {
    settings: Settings,
    focus: FormRow,
    screen: Screen,
    browser: Browser,
    theme: Theme,
    status: Option<Status>,
    input: Option<TextInput>,
    color_cursor: usize,
    color_before: ColorChoice,
    length_cursor: usize,
    length_before: Option<usize>,
    outcome: Option<Outcome>,
    hits: Vec<Hit>,
    quit: bool,
    color_supported: bool,
}

impl App {
    fn new(initial: Option<PathBuf>, color_supported: bool) -> Self {
        let mut settings = Settings::default();
        let mut status = None;
        if let Some(path) = initial {
            let path = path.canonicalize().unwrap_or(path);
            if path.is_dir() {
                settings.mode = HashMode::Folder;
            }
            status = Some(Status {
                kind: StatusKind::Info,
                text: format!("target loaded from the command line: {}", path.display()),
            });
            settings.path = Some(path);
        }
        let browser = Browser::new(Location::Dir(start_directory(
            settings.path.as_deref(),
        )));
        let theme = Theme::new(settings.color.rgb(), color_supported);
        Self {
            focus: FormRow::Mode,
            screen: Screen::Form,
            browser,
            theme,
            status,
            input: None,
            color_cursor: DEFAULT_ACCENT,
            color_before: settings.color,
            length_cursor: 0,
            length_before: settings.hex_len,
            outcome: None,
            hits: Vec::new(),
            quit: false,
            settings,
            color_supported,
        }
    }

    fn sync_theme(&mut self) {
        self.theme = Theme::new(self.settings.color.rgb(), self.color_supported);
    }

    fn status(&mut self, kind: StatusKind, text: impl Into<String>) {
        self.status = Some(Status {
            kind,
            text: text.into(),
        });
    }

    fn set_mode(&mut self, mode: HashMode) {
        self.settings.mode = mode;
        let rows = form_rows(mode);
        if !rows.contains(&self.focus) {
            self.focus = rows[0];
        }
    }

    fn cycle_form(&mut self, delta: i32) {
        let rows = form_rows(self.settings.mode);
        let index = rows.iter().position(|row| *row == self.focus).unwrap_or(0) as i32;
        let len = rows.len() as i32;
        self.focus = rows[((index + delta).rem_euclid(len)) as usize];
    }

    fn activate_form(&mut self, row: FormRow) {
        match row {
            FormRow::Mode => {
                let mode = self.settings.mode.cycle(1);
                self.set_mode(mode);
            }
            FormRow::Profile => {
                self.settings.profile = match self.settings.profile {
                    Profile::Paranoid => Profile::Standard,
                    Profile::Standard => Profile::Paranoid,
                };
            }
            FormRow::Path => self.open_input(InputKind::Path),
            FormRow::Length => self.open_length_picker(),
            FormRow::Color => self.open_color_picker(),
            FormRow::Browse => self.open_browser(),
            FormRow::KdfPassword => self.open_input(InputKind::KdfPassword),
            FormRow::KdfSalt => self.open_input(InputKind::KdfSalt),
            FormRow::KdfContext => self.open_input(InputKind::KdfContext),
            FormRow::KdfPasses => self.open_input(InputKind::KdfPasses),
            FormRow::KdfMemory => self.open_input(InputKind::KdfMemory),
            FormRow::KdfLanes => self.open_input(InputKind::KdfLanes),
            FormRow::KdfLength => self.open_input(InputKind::KdfLength),
            FormRow::Run => self.run_hash_now(),
            FormRow::Reset => {
                let color = self.settings.color;
                self.settings = Settings::default();
                self.settings.color = color;
                self.focus = FormRow::Mode;
                self.sync_theme();
                self.status(StatusKind::Info, "settings reset");
            }
            FormRow::Quit => self.quit = true,
        }
    }

    fn adjust_form(&mut self, delta: i32) {
        match self.focus {
            FormRow::Mode => {
                let mode = self.settings.mode.cycle(delta);
                self.set_mode(mode);
            }
            FormRow::Profile => {
                self.settings.profile = match self.settings.profile {
                    Profile::Paranoid => Profile::Standard,
                    Profile::Standard => Profile::Paranoid,
                };
            }
            FormRow::Length => {
                let index = length_choice_index(self.settings.hex_len);
                let index = (index as i32 + delta).rem_euclid(LENGTH_CHOICES.len() as i32 + 1);
                if (index as usize) < LENGTH_CHOICES.len() {
                    self.settings.hex_len = LENGTH_CHOICES[index as usize];
                } else {
                    self.open_input(InputKind::Length);
                }
            }
            FormRow::Color => {
                let index = match self.settings.color {
                    ColorChoice::Preset(i) => i as i32,
                    ColorChoice::Custom(_) => PALETTE.len() as i32,
                };
                let index = (index + delta).rem_euclid(PALETTE.len() as i32 + 1);
                if index as usize == PALETTE.len() {
                    self.open_color_picker();
                } else {
                    self.settings.color = ColorChoice::Preset(index as u8);
                    self.sync_theme();
                }
            }
            FormRow::Path => self.open_browser(),
            FormRow::KdfPassword => self.open_input(InputKind::KdfPassword),
            FormRow::KdfSalt => self.open_input(InputKind::KdfSalt),
            FormRow::KdfContext => self.open_input(InputKind::KdfContext),
            FormRow::KdfPasses => self.open_input(InputKind::KdfPasses),
            FormRow::KdfMemory => self.open_input(InputKind::KdfMemory),
            FormRow::KdfLanes => self.open_input(InputKind::KdfLanes),
            FormRow::KdfLength => self.open_input(InputKind::KdfLength),
            FormRow::Browse | FormRow::Run | FormRow::Reset | FormRow::Quit => {}
        }
    }

    fn open_input(&mut self, kind: InputKind) {
        if kind.is_secret() {
            self.input = Some(TextInput::new(kind, self.settings.kdf_password.as_str()));
            return;
        }
        let seed = match kind {
            InputKind::Path => self
                .settings
                .path
                .as_ref()
                .map(|path| path.display().to_string())
                .unwrap_or_default(),
            InputKind::Goto => match &self.browser.location {
                Location::Dir(path) => path.display().to_string(),
                Location::Places => String::new(),
            },
            InputKind::Color => self.settings.color.rgb().to_hex(),
            InputKind::Length => self.settings.hex_len.map(|n| n.to_string()).unwrap_or_default(),
            InputKind::Filter => self.browser.filter.clone(),
            InputKind::KdfPassword => self.settings.kdf_password.as_str().to_string(),
            InputKind::KdfSalt => self.settings.kdf_salt.clone(),
            InputKind::KdfContext => self.settings.kdf_context.clone(),
            InputKind::KdfPasses => self.settings.kdf_passes.to_string(),
            InputKind::KdfMemory => self.settings.kdf_memory_blocks.to_string(),
            InputKind::KdfLanes => self.settings.kdf_lanes.to_string(),
            InputKind::KdfLength => self.settings.kdf_out_bytes.to_string(),
        };
        self.input = Some(TextInput::new(kind, &seed));
    }

    fn open_browser(&mut self) {
        let start = start_directory(self.settings.path.as_deref());
        if start.is_dir() {
            self.browser.set_location(Location::Dir(start));
        }
        self.screen = Screen::Browse;
    }

    fn open_color_picker(&mut self) {
        self.color_before = self.settings.color;
        self.color_cursor = match self.settings.color {
            ColorChoice::Preset(i) => usize::from(i).min(PALETTE.len() - 1),
            ColorChoice::Custom(_) => PALETTE.len(),
        };
        self.screen = Screen::Color;
    }

    fn open_length_picker(&mut self) {
        self.length_before = self.settings.hex_len;
        self.length_cursor = length_choice_index(self.settings.hex_len);
        self.screen = Screen::Length;
    }

    fn choose_folder_here(&mut self) {
        let Location::Dir(path) = &self.browser.location else {
            self.status(StatusKind::Warn, "open a drive or folder first");
            return;
        };
        self.settings.path = Some(path.clone());
        self.screen = Screen::Form;
        self.status(
            StatusKind::Ok,
            format!("folder chosen: {}", path.display()),
        );
    }

    fn activate_entry(&mut self) {
        let Some(entry) = self.browser.current().cloned() else {
            self.status(StatusKind::Warn, "this folder is empty");
            return;
        };
        if entry.is_dir() {
            self.browser.set_location(Location::Dir(entry.path));
            return;
        }
        if self.settings.mode.wants_directory() {
            self.status(
                StatusKind::Warn,
                format!(
                    "{} is not a folder; press s to choose the open folder instead",
                    entry.name
                ),
            );
            return;
        }
        let name = entry.name.clone();
        self.settings.path = Some(entry.path);
        self.screen = Screen::Form;
        self.status(StatusKind::Ok, format!("file chosen: {name}"));
    }

    fn submit_input(&mut self) {
        let Some(input) = self.input.take() else {
            return;
        };
        let raw = input.value();
        let text = if input.kind.preserves_whitespace() {
            String::new()
        } else {
            raw.trim().to_string()
        };
        let retry = |app: &mut App, mut input: TextInput, message: String| {
            input.error = Some(message);
            app.input = Some(input);
        };

        match input.kind {
            InputKind::Path => {
                if text.is_empty() {
                    retry(self, input, "enter a path".to_string());
                    return;
                }
                match fs::metadata(&text) {
                    Ok(meta) => {
                        let path = PathBuf::from(&text);
                        self.settings.path = Some(path.clone());
                        self.screen = Screen::Form;
                        if meta.is_dir() {
                            if self.settings.mode == HashMode::File {
                                self.status(
                                    StatusKind::Info,
                                    "that is a folder; browse it or switch to a folder mode",
                                );
                                self.browser.set_location(Location::Dir(path));
                                self.screen = Screen::Browse;
                            } else {
                                self.settings.mode = if self.settings.mode == HashMode::File {
                                    HashMode::Folder
                                } else {
                                    self.settings.mode
                                };
                                self.status(StatusKind::Ok, "folder target set");
                            }
                        } else {
                            if self.settings.mode.wants_directory() {
                                self.status(
                                    StatusKind::Warn,
                                    "the target is a file; folder modes need a folder",
                                );
                            } else {
                                self.status(StatusKind::Ok, "file target set");
                            }
                        }
                    }
                    Err(err) => {
                        retry(
                            self,
                            input,
                            format!(
                                "cannot use that path: {}",
                                sanitize_display(&err.to_string())
                            ),
                        );
                    }
                }
            }
            InputKind::Goto => {
                if text.is_empty() {
                    retry(self, input, "enter a folder".to_string());
                    return;
                }
                match fs::metadata(&text) {
                    Ok(meta) if meta.is_dir() => {
                        self.browser.set_location(Location::Dir(PathBuf::from(&text)));
                        self.screen = Screen::Browse;
                        if let Some(error) = self.browser.error.clone() {
                            self.status(
                                StatusKind::Error,
                                format!("cannot open folder: {}", sanitize_display(&error)),
                            );
                        }
                    }
                    Ok(_) => retry(self, input, "that path is a file, not a folder".to_string()),
                    Err(err) => retry(
                        self,
                        input,
                        format!("cannot open folder: {}", sanitize_display(&err.to_string())),
                    ),
                }
            }
            InputKind::Color => match parse_color(&text) {
                Ok(rgb) => {
                    self.settings.color = ColorChoice::Custom(rgb);
                    self.color_cursor = PALETTE.len();
                    self.sync_theme();
                    self.screen = Screen::Color;
                    self.status(StatusKind::Ok, format!("accent colour set to {}", rgb.to_hex()));
                }
                Err(err) => retry(self, input, err),
            },
            InputKind::Length => {
                if text.is_empty() || text.eq_ignore_ascii_case("auto") {
                    self.settings.hex_len = None;
                    self.screen = Screen::Form;
                    self.status(StatusKind::Ok, "output length set to auto");
                    return;
                }
                match text.parse::<usize>() {
                    Ok(value) => match validate_output_hex_len(value) {
                        Ok(()) => {
                            self.settings.hex_len = Some(value);
                            self.screen = Screen::Form;
                            self.status(
                                StatusKind::Ok,
                                format!("output length set to {value} hex characters"),
                            );
                        }
                        Err(err) => retry(self, input, sanitize_display(&err)),
                    },
                    Err(_) => retry(
                        self,
                        input,
                        format!(
                            "enter a whole number of hex characters ({MIN_CHECK_HEX_LEN}-{MAX_OUTPUT_HEX_LEN}), or leave blank for auto"
                        ),
                    ),
                }
            }
            InputKind::Filter => {
                self.browser.filter = text;
                self.browser.apply_filter();
                self.screen = Screen::Browse;
            }
            InputKind::KdfPassword => {
                self.settings.kdf_password = ZeroizingString::new(raw);
                self.screen = Screen::Form;
                self.status(
                    StatusKind::Ok,
                    if self.settings.kdf_password.is_empty() {
                        "passphrase cleared"
                    } else {
                        "passphrase set"
                    },
                );
            }
            InputKind::KdfSalt => {
                self.settings.kdf_salt = raw;
                self.screen = Screen::Form;
                self.status(
                    StatusKind::Ok,
                    if self.settings.kdf_salt.is_empty() {
                        "salt cleared"
                    } else {
                        "salt set"
                    },
                );
            }
            InputKind::KdfContext => {
                self.settings.kdf_context = raw;
                self.screen = Screen::Form;
                self.status(StatusKind::Ok, "KDF context set");
            }
            InputKind::KdfPasses
            | InputKind::KdfMemory
            | InputKind::KdfLanes
            | InputKind::KdfLength => {
                let (name, max) = match input.kind {
                    InputKind::KdfPasses => ("passes t", super::kdf::MAX_PASSES),
                    InputKind::KdfMemory => ("memory m", super::kdf::MAX_MEMORY_BLOCKS),
                    InputKind::KdfLanes => ("lanes p", super::kdf::MAX_LANES),
                    _ => ("OKM length l", super::kdf::MAX_OUT_BYTES),
                };
                let value = match text.parse::<usize>() {
                    Ok(value) if value >= 1 && value <= max => value,
                    _ => {
                        retry(
                            self,
                            input,
                            format!("{name} must be a whole number in 1..={max}"),
                        );
                        return;
                    }
                };
                match input.kind {
                    InputKind::KdfPasses => self.settings.kdf_passes = value,
                    InputKind::KdfMemory => self.settings.kdf_memory_blocks = value,
                    InputKind::KdfLanes => self.settings.kdf_lanes = value,
                    _ => self.settings.kdf_out_bytes = value,
                }
                self.screen = Screen::Form;
                self.status(StatusKind::Ok, format!("{name} set to {value}"));
            }
        }
    }

    fn run_hash_now(&mut self) {
        match self.settings.mode {
            HashMode::Kdf => {
                self.run_kdf_now();
                return;
            }
            HashMode::Entropy => {
                self.run_entropy_now();
                return;
            }
            _ => {}
        }
        let Some(path) = self.settings.path.clone() else {
            self.status(StatusKind::Warn, "choose a target path first (Browse files)");
            return;
        };
        let hex_len = self.settings.length_chars();
        if let Err(err) = validate_output_hex_len(hex_len) {
            self.status(StatusKind::Error, sanitize_display(&err));
            return;
        }
        let meta = match fs::metadata(&path) {
            Ok(meta) => meta,
            Err(err) => {
                self.status(
                    StatusKind::Error,
                    format!(
                        "cannot read '{}': {}",
                        sanitize_display(&path.display().to_string()),
                        sanitize_display(&err.to_string())
                    ),
                );
                return;
            }
        };
        match (self.settings.mode, meta.is_dir()) {
            (HashMode::File, true) => {
                self.status(
                    StatusKind::Error,
                    "the target is a folder; choose a file or a folder mode",
                );
                return;
            }
            (HashMode::Folder | HashMode::Merkle, false) => {
                self.status(
                    StatusKind::Error,
                    "the target is a file; switch to File mode or pick a folder",
                );
                return;
            }
            _ => {}
        }

        let profile = self.settings.profile;
        let mode = self.settings.mode;
        let started = Instant::now();
        let result = match mode {
            HashMode::File => super::get_internal_tools_xof(profile, &path, hex_len)
                .map(|(digest, bytes)| (digest, Some(bytes), None)),
            HashMode::Folder | HashMode::Merkle => super::hash_directory(
                profile,
                &path,
                hex_len,
                mode == HashMode::Merkle,
                super::DEFAULT_MAX_DEPTH,
            )
            .map(|(digest, stats)| (digest, None, Some(DirSummary::from_stats(&stats)))),
            HashMode::Kdf => unreachable!("KDF is handled before path validation"),
            HashMode::Entropy => unreachable!("entropy is handled before path validation"),
        };
        let elapsed = started.elapsed();
        match result {
            Ok((digest, bytes, summary)) => {
                self.outcome = Some(Outcome {
                    mode,
                    profile,
                    hex_len,
                    digest,
                    bytes,
                    summary,
                    elapsed,
                    path,
                    kdf: None,
                    entropy: None,
                });
                self.screen = Screen::Result;
                self.status = None;
            }
            Err(err) => {
                self.status(
                    StatusKind::Error,
                    format!("hash failed: {}", sanitize_display(&err.to_string())),
                );
            }
        }
    }

    fn run_entropy_now(&mut self) {
        let Some(path) = self.settings.path.clone() else {
            self.status(StatusKind::Warn, "choose a file first (Browse files)");
            return;
        };
        match fs::metadata(&path) {
            Ok(meta) if meta.is_dir() => {
                self.status(
                    StatusKind::Error,
                    "entropy mode analyzes a single file; choose a file target",
                );
                return;
            }
            Ok(_) => {}
            Err(err) => {
                self.status(
                    StatusKind::Error,
                    format!(
                        "cannot read '{}': {}",
                        sanitize_display(&path.display().to_string()),
                        sanitize_display(&err.to_string())
                    ),
                );
                return;
            }
        }

        let started = Instant::now();
        match super::entropy::analyze_file(&path) {
            Ok(report) => {
                self.outcome = Some(Outcome {
                    mode: HashMode::Entropy,
                    profile: Profile::Standard,
                    hex_len: 0,
                    digest: ZeroizingString::new(String::new()),
                    bytes: Some(report.bytes),
                    summary: None,
                    elapsed: started.elapsed(),
                    path,
                    kdf: None,
                    entropy: Some(report),
                });
                self.screen = Screen::Result;
                self.status = None;
            }
            Err(err) => {
                self.status(
                    StatusKind::Error,
                    format!(
                        "entropy analysis failed: {}",
                        sanitize_display(&err.to_string())
                    ),
                );
            }
        }
    }

    fn run_kdf_now(&mut self) {
        let params = super::kdf::KdfParams {
            passes: self.settings.kdf_passes,
            memory_blocks: self.settings.kdf_memory_blocks,
            lanes: self.settings.kdf_lanes,
            out_bytes: self.settings.kdf_out_bytes,
        };
        let started = Instant::now();
        match super::kdf::derive(
            self.settings.kdf_password.as_bytes(),
            self.settings.kdf_salt.as_bytes(),
            self.settings.kdf_context.as_bytes(),
            params,
        ) {
            Ok(okm) => {
                let digest = super::kdf::to_hex(&okm.0);
                self.outcome = Some(Outcome {
                    mode: HashMode::Kdf,
                    profile: Profile::Standard,
                    hex_len: params.out_bytes * 2,
                    digest,
                    bytes: None,
                    summary: None,
                    elapsed: started.elapsed(),
                    path: PathBuf::from("CM-KDFv2"),
                    kdf: Some(params),
                    entropy: None,
                });
                self.screen = Screen::Result;
                self.status = None;
            }
            Err(err) => {
                self.status(
                    StatusKind::Error,
                    format!("KDF failed: {}", sanitize_display(&err)),
                );
            }
        }
    }
}

// -- Rendering ---------------------------------------------------------------

const FOOTER_HINT: &str =
    "Up/Down move   Left/Right change   Enter open   Tab next   m mouse   Esc back   q quit";

fn panel_style(theme: &Theme) -> Style {
    Style::NONE.on(theme.panel)
}

fn render_form(app: &mut App, width: usize, height: usize, hits: &mut Vec<Hit>) -> Vec<Line> {
    let theme = &app.theme;
    let panel = panel_style(theme);
    let mut lines: Vec<Line> = Vec::with_capacity(height);
    let palette = ensure_contrast(app.settings.color.rgb(), theme.panel, 4.5);

    let badge = Style::fg(theme.accent_fg).on(palette).bold();
    lines.push(
        Line::new()
            .push(" ith_hash ", badge)
            .push("  interactive", Style::fg(theme.muted)),
    );
    lines.push(Line::from_text("", Style::NONE));

    let inner = width.saturating_sub(4).max(1);
    for row in form_rows(app.settings.mode).iter().copied() {
        let focused = app.focus == row;
        let mut line = Line::from_text(if focused { " > " } else { "   " }, Style::NONE);
        let x0 = 3;
        let mut used = 0;
        // Clip a chunk against the panel width; returns the visible text.
        let put = |line: &mut Line, text: String, style: Style, used: &mut usize| {
            let trimmed = elide_left(&text, inner.saturating_sub(*used));
            *used += trimmed.chars().count();
            line.push(trimmed, style);
        };

        if row.is_action() {
            let style = if focused {
                badge
            } else {
                Style::fg(theme.text).on(theme.border)
            };
            put(&mut line, format!(" {:<13}", row.label()), style, &mut used);
        } else {
            let label_style = if focused { Style::fg(theme.accent).bold() } else { Style::fg(theme.text) };
            put(&mut line, format!("{:<15}", row.label()), label_style, &mut used);
            let (value, style) = match row {
                FormRow::Mode => (
                    app.settings.mode.label().to_string(),
                    if app.settings.mode == HashMode::File {
                        Style::fg(theme.text)
                    } else {
                        Style::fg(theme.accent)
                    },
                ),
                FormRow::Profile => {
                    let label = app.settings.profile_label();
                    let style = if app.settings.profile == Profile::Paranoid {
                        Style::fg(theme.warn)
                    } else {
                        Style::fg(theme.ok)
                    };
                    (format!("< {label} >"), style)
                }
                FormRow::Path => {
                    let (text, style) = match &app.settings.path {
                        Some(path) => (path.display().to_string(), Style::fg(theme.text)),
                        None => ("(none - choose a file or folder)".to_string(), Style::fg(theme.error)),
                    };
                    (text, style)
                }
                FormRow::Length => {
                    let text = format!("{:<30} (Left/Right to change)", length_label(app.settings.hex_len));
                    (text, Style::fg(theme.text))
                }
                FormRow::KdfPassword => {
                    if app.settings.kdf_password.is_empty() {
                        ("(empty)".to_string(), Style::fg(theme.warn))
                    } else {
                        ("********".to_string(), Style::fg(theme.text))
                    }
                }
                FormRow::KdfSalt => {
                    if app.settings.kdf_salt.is_empty() {
                        ("(empty)".to_string(), Style::fg(theme.warn))
                    } else {
                        (app.settings.kdf_salt.clone(), Style::fg(theme.text))
                    }
                }
                FormRow::KdfContext => {
                    if app.settings.kdf_context.is_empty() {
                        ("(none)".to_string(), Style::fg(theme.muted))
                    } else {
                        (app.settings.kdf_context.clone(), Style::fg(theme.text))
                    }
                }
                FormRow::KdfPasses => (app.settings.kdf_passes.to_string(), Style::fg(theme.text)),
                FormRow::KdfMemory => (
                    format!(
                        "{} blocks ({})",
                        app.settings.kdf_memory_blocks,
                        kdf_memory_label(app.settings.kdf_memory_blocks)
                    ),
                    Style::fg(theme.text),
                ),
                FormRow::KdfLanes => (app.settings.kdf_lanes.to_string(), Style::fg(theme.text)),
                FormRow::KdfLength => (
                    format!("{} bytes", app.settings.kdf_out_bytes),
                    Style::fg(theme.text),
                ),
                FormRow::Color => {
                    let rgb = app.settings.color.rgb();
                    // -- the palette swatch raised above the background
                    line.push("  ", panel);
                    line.push("    ", Style::NONE.on(rgb));
                    line.push(" ", panel);
                    used += 7;
                    (
                        format!("{}  ({})", rgb.to_hex(), palette_name(rgb).unwrap_or("custom")),
                        Style::fg(theme.text),
                    )
                }
                _ => (String::new(), Style::fg(theme.text)),
            };
            let room = inner.saturating_sub(used);
            put(&mut line, elide_left(&value, room), style, &mut used);
        }

        let y = lines.len();
        let x1 = if row.is_action() { x0 + 15 } else { width.saturating_sub(1).max(x0 + 1) };
        hits.push(Hit { y, x0, x1, target: Target::Form(row) });
        lines.push(line);
    }

    let roomy = height >= form_rows(app.settings.mode).len() + 8;
    if roomy {
        lines.push(Line::from_text("", Style::NONE));
        lines.push(Line::from_text(
            "Mouse: click a row to move there, click it again to open it.",
            Style::fg(theme.muted),
        ));
        lines.push(Line::from_text(
            match app.settings.mode {
                HashMode::Kdf => {
                    "The passphrase is never displayed. Enter edits a value; CM-KDFv2 runs entirely in memory."
                }
                HashMode::Entropy => {
                    "Entropy mode streams one file: Shannon entropy, a 256-bin histogram, and chi-square."
                }
                _ => {
                    "Ctrl+V pastes into a path. Output length is optional; blank means the 128-hex default."
                }
            },
            Style::fg(theme.muted),
        ));
    }
    let footer_rows = if roomy { 2 } else { 0 };
    while lines.len() + footer_rows < height {
        lines.push(Line::new());
    }
    if footer_rows == 2 {
        push_status(&mut lines, app, width);
        lines.push(Line::from_text(FOOTER_HINT, Style::fg(theme.muted)));
    }
    lines
}

fn push_status(lines: &mut Vec<Line>, app: &App, width: usize) {
    let theme = &app.theme;
    let line = match &app.status {
        Some(status) => {
            let (tag, color) = match status.kind {
                StatusKind::Info => ("info", theme.muted),
                StatusKind::Ok => (" ok ", theme.ok),
                StatusKind::Warn => ("warn", theme.warn),
                StatusKind::Error => ("err ", theme.error),
            };
            let room = width.saturating_sub(12).max(1);
            let mut line = Line::new();
            line.push(format!("[{tag}] "), Style::fg(color).bold());
            line.push(elide_left(&status.text, room), Style::fg(color));
            line
        }
        None => Line::from_text("", Style::NONE),
    };
    lines.push(line);
}

fn render_browser(app: &mut App, width: usize, height: usize, hits: &mut Vec<Hit>) -> Vec<Line> {
    let theme = &app.theme;
    let panel = panel_style(theme);
    let accent = Style::fg(theme.accent).bold();
    let _ = panel;
    let mut lines: Vec<Line> = Vec::with_capacity(height);
    let _panel = panel_style(theme);
    let inner = width.saturating_sub(4).max(1);

    lines.push(
        Line::new()
            .push(" Browse files ", Style::fg(theme.accent_fg).on(theme.accent).bold())
            .push(
                format!("  {}  ({} visible)", app.browser.shown_path(), app.browser.view.len()),
                Style::fg(theme.muted),
            ),
    );

    let mut line = Line::new();
    line.push(format!("{:<15}", "Filter"), Style::fg(theme.text));
    if app.browser.filter.is_empty() {
        line.push("(none)  press / to filter", Style::fg(theme.muted));
    } else {
        line.push(elide_left(&app.browser.filter, inner), accent);
    }
    lines.push(line);

    let mut line = Line::new();
    line.push(format!("{:<15}", "Hidden files"), Style::fg(theme.text));
    line.push(
        if app.browser.show_hidden { "shown" } else { "hidden  (press . to toggle)" },
        Style::fg(theme.muted),
    );
    lines.push(line);
    lines.push(Line::from_text("", Style::NONE));

    let footer_rows = usize::from(app.status.is_some()) + 3;
    let visible = height.saturating_sub(lines.len() + footer_rows).max(1);
    let count = app.browser.view.len();
    if app.browser.selected < app.browser.offset {
        app.browser.offset = app.browser.selected;
    }
    if app.browser.selected >= app.browser.offset + visible {
        app.browser.offset = app.browser.selected + 1 - visible;
    }
    if app.browser.offset + visible > count {
        app.browser.offset = count.saturating_sub(visible);
    }

    let mut drawn = 0;
    if count == 0 {
        let message = match &app.browser.error {
            Some(err) => format!("cannot list this folder: {}", sanitize_display(err)),
            None if app.browser.filter.is_empty() => "this folder is empty".to_string(),
            None => "no entry matches the filter".to_string(),
        };
        lines.push(Line::from_text(message, Style::fg(theme.muted)));
        drawn = 1;
    }
    for position in app.browser.offset..count.min(app.browser.offset + visible) {
        let Some(entry) = app.browser.view.get(position).map(|i| &app.browser.entries[*i]) else {
            break;
        };
        let selected = position == app.browser.selected;
        let style = if selected {
            Style::fg(theme.text).on(theme.border)
        } else {
            Style::NONE
        };
        let (glyph, glyph_color) = match entry.kind {
            EntryKind::Dir => ("[+] ", Style::fg(theme.accent)),
            EntryKind::File => ("    ", Style::fg(theme.muted)),
            EntryKind::Symlink => (" -> ", Style::fg(theme.warn)),
            EntryKind::Other => (" [!] ", Style::fg(theme.warn)),
        };
        let size = match entry.kind {
            EntryKind::Dir => match (entry.dir_size, entry.dir_files) {
                (Some(bytes), Some(files)) => format!("{} / {files} f", format_size(bytes)),
                _ => String::new(),
            },
            _ => format_size(entry.size),
        };
        let name_room = inner.saturating_sub(3 + size.chars().count().max(20));
        let mut line = Line::new();
        line.push(glyph, glyph_color.on(style.bg.unwrap_or(theme.bg)));
        line.push(
            format!("{:<name_room$}", elide_left(&entry.name, name_room)),
            style,
        );
        line.push(format!("{size:>20}"), Style::fg(theme.muted).on(style.bg.unwrap_or(theme.bg)));
        let y = lines.len();
        hits.push(Hit { y, x0: 1, x1: width.saturating_sub(1), target: Target::Entry(position) });
        lines.push(line);
        drawn += 1;
    }
    let _ = drawn;

    while lines.len() + footer_rows < height {
        lines.push(Line::new());
    }
    if height > 12 {
        lines.push(Line::from_text(
            "Up/Down move   Enter open   s use this folder   . hidden   / filter   g go to path   Backspace up   q quit",
            Style::fg(theme.muted),
        ));
    }
    push_status(&mut lines, app, width);
    lines
}

fn render_color(app: &mut App, width: usize, height: usize, hits: &mut Vec<Hit>) -> Vec<Line> {
    let theme = &app.theme;
    let mut lines: Vec<Line> = Vec::with_capacity(height);
    lines.push(
        Line::new()
            .push(" Accent colour ", Style::fg(theme.accent_fg).on(theme.accent).bold())
            .push("  pick one of the 16 console colours, type a hex value, or enter rgb(r,g,b)", Style::fg(theme.muted)),
    );
    lines.push(Line::from_text("", Style::NONE));

    let cols = ((width.saturating_sub(2)) / 16).clamp(1, 4);
    let tile_width = ((width.saturating_sub(2)) / cols).max(4);
    for row_start in (0..PALETTE.len()).step_by(cols) {
        let mut line = Line::new();
        let mut used = 0;
            for (index, (name, rgb)) in PALETTE
                .iter()
                .copied()
                .enumerate()
                .take((row_start + cols).min(PALETTE.len()))
                .skip(row_start)
            {
            let chosen = app.color_cursor == index;
            let mut style = Style::fg(rgb.text_on()).on(rgb);
            if chosen {
                style = style.bold().on(rgb.blend(theme.bg, 55));
            }
            let marker = if chosen { ">" } else { " " };
            let text = format!("{marker}{:<12}", name);
            line.push(" ", Style::NONE);
            line.push(text, style);
            used += 1 + 13;
            let _ = used;
            let y = lines.len();
            let x0 = 2 + (index - row_start) * tile_width;
            hits.push(Hit { y, x0, x1: x0 + 13, target: Target::ColorTile(index) });
        }
        lines.push(line);
    }

    lines.push(Line::from_text("", Style::NONE));
    let chosen = app.color_cursor == PALETTE.len();
    let mut line = Line::new();
    line.push("  ", Style::NONE);
    line.push(if chosen { "> " } else { "  " }, Style::NONE);
    let dummy = Style::fg(theme.accent_fg).on(app.settings.color.rgb()).bold();
    line.push(format!("{:<22}", "Custom hex or rgb"), dummy);
    line.push(
        format!("  {}  (press c to type)", app.settings.color.rgb().to_hex()),
        Style::fg(theme.muted),
    );
    let y = lines.len();
    hits.push(Hit { y, x0: 2, x1: width.saturating_sub(1), target: Target::ColorCustom });
    lines.push(line);

    lines.push(Line::from_text("", Style::NONE));
    let mut demo = Line::new();
    demo.push(" Preview  ", Style::fg(theme.muted));
    demo.push(" primary button ", Style::fg(theme.accent_fg).on(app.settings.color.rgb()).bold());
    demo.push("  ", Style::NONE);
    demo.push(" digest a1b2c3... ", Style::fg(theme.accent).bold());
    demo.push("  ", Style::NONE);
    demo.push(" muted note ", Style::fg(theme.muted));
    lines.push(demo);

    lines.push(Line::from_text("", Style::NONE));
    if app.settings.color.rgb().contrast(theme.panel) < 4.5 {
        lines.push(Line::from_text(
            " This colour is too dark to read on the panel, so it is lightened for text.",
            Style::fg(theme.warn),
        ));
    }

    while lines.len() + 3 < height {
        lines.push(Line::new());
    }
    if height > 12 {
        lines.push(Line::from_text(
            "Arrows move   Enter select   c type a hex/rgb value   Esc cancel",
            Style::fg(theme.muted),
        ));
    }
    push_status(&mut lines, app, width);
    lines
}

fn render_length(app: &mut App, width: usize, height: usize, hits: &mut Vec<Hit>) -> Vec<Line> {
    let theme = &app.theme;
    let mut lines: Vec<Line> = Vec::with_capacity(height);
    lines.push(
        Line::new()
            .push(" Output length ", Style::fg(theme.accent_fg).on(theme.accent).bold())
            .push("  hex characters (each 4 bits); 2 per digested byte boundary", Style::fg(theme.muted)),
    );
    lines.push(Line::from_text("", Style::NONE));
    for (index, choice) in LENGTH_CHOICES.iter().enumerate() {
        let chosen = app.length_cursor == index;
        let style = if chosen {
            Style::fg(theme.accent_fg).on(theme.accent).bold()
        } else {
            Style::NONE
        };
        let mut line = Line::from_text("  ", Style::NONE);
        line.push(format!("{:<32}", length_label(*choice)), style);
        let y = lines.len();
        hits.push(Hit { y, x0: 2, x1: width.saturating_sub(1), target: Target::LengthRow(index) });
        lines.push(line);
    }
    let chosen = app.length_cursor == LENGTH_CHOICES.len();
    let mut line = Line::from_text("  ", Style::NONE);
    let style = if chosen {
        Style::fg(theme.accent_fg).on(theme.accent).bold()
    } else {
        Style::NONE
    };
    line.push(format!("{:<32}", "Custom length (press c)"), style);
    let y = lines.len();
    hits.push(Hit { y, x0: 2, x1: width.saturating_sub(1), target: Target::LengthRow(LENGTH_CHOICES.len()) });
    lines.push(line);
    lines.push(Line::from_text("", Style::NONE));
    lines.push(Line::from_text(
        format!(
            "Allowed range: {MIN_CHECK_HEX_LEN}..{MAX_OUTPUT_HEX_LEN} hex characters, even counts only."
        ),
        Style::fg(theme.muted),
    ));

    while lines.len() + 3 < height {
        lines.push(Line::new());
    }
    if height > 12 {
        lines.push(Line::from_text(
            "Arrows move   Enter select   c type a length   Esc cancel",
            Style::fg(theme.muted),
        ));
    }
    push_status(&mut lines, app, width);
    lines
}

fn render_entropy_result(app: &App, width: usize, height: usize) -> Vec<Line> {
    let theme = &app.theme;
    let mut lines: Vec<Line> = Vec::with_capacity(height);
    lines.push(
        Line::new()
            .push(" Entropy ", Style::fg(theme.accent_fg).on(theme.accent).bold())
            .push("  raw byte statistics (no hash is computed)", Style::fg(theme.muted)),
    );
    lines.push(Line::from_text("", Style::NONE));

    let Some(outcome) = &app.outcome else {
        lines.push(Line::from_text("no result yet", Style::fg(theme.muted)));
        return lines;
    };
    let Some(report) = &outcome.entropy else {
        lines.push(Line::from_text("no entropy report", Style::fg(theme.muted)));
        return lines;
    };

    let field = |lines: &mut Vec<Line>, label: &str, value: String, style: Style| {
        let mut line = Line::new();
        line.push(format!("{label:<12}"), Style::fg(theme.muted));
        line.push(elide_left(&value, width.saturating_sub(14).max(1)), style);
        lines.push(line);
    };

    field(
        &mut lines,
        "target",
        sanitize_display(&outcome.path.display().to_string()),
        Style::fg(theme.text),
    );
    field(
        &mut lines,
        "size",
        format!(
            "{} ({} bytes, {} distinct values)",
            format_size(report.bytes),
            super::entropy::format_count(report.bytes),
            report.distinct_bytes
        ),
        Style::fg(theme.text),
    );
    field(
        &mut lines,
        "entropy",
        format!(
            "{:.4} bits/byte ({:.2}% of the 8-bit maximum)",
            report.entropy,
            report.normalized_entropy * 100.0
        ),
        Style::fg(theme.text),
    );

    if report.bytes == 0 {
        field(
            &mut lines,
            "chi-square",
            "n/a (empty input)".to_string(),
            Style::fg(theme.muted),
        );
        field(
            &mut lines,
            "randomness",
            "0.0/100 [empty]".to_string(),
            Style::fg(theme.muted),
        );
    } else {
        let p_value = if report.chi_square_reliable() {
            report
                .p_value
                .map(super::entropy::format_p_value)
                .unwrap_or_else(|| "n/a".to_string())
        } else {
            "n/a (small sample)".to_string()
        };
        field(
            &mut lines,
            "chi-square",
            format!(
                "{:.2} (df=255, reduced {:.3}, p {})",
                report.chi_square, report.reduced_chi_square, p_value
            ),
            Style::fg(theme.text),
        );
        if report.chi_square_reliable() {
            let score_style = match report.verdict() {
                "random-like" => Style::fg(theme.ok).bold(),
                "structured" => Style::fg(theme.warn),
                _ => Style::fg(theme.text),
            };
            field(
                &mut lines,
                "randomness",
                format!(
                    "{:.1}/100 [{}] (entropy x uniformity; V {:.3})",
                    report.randomness_score,
                    report.verdict(),
                    report.chi_square_effect_size
                ),
                score_style,
            );
        } else {
            field(
                &mut lines,
                "randomness",
                "n/a [small sample]".to_string(),
                Style::fg(theme.warn),
            );
            field(
                &mut lines,
                "note",
                format!(
                    "chi-square needs at least {} bytes (5 expected per bin); only {} present",
                    super::entropy::format_count(super::entropy::CHI_SQUARE_MIN_SAMPLE),
                    super::entropy::format_count(report.bytes)
                ),
                Style::fg(theme.warn),
            );
        }
    }

    lines.push(Line::from_text("", Style::NONE));
    if report.bytes == 0 {
        lines.push(Line::from_text(
            "byte histogram: empty input",
            Style::fg(theme.muted),
        ));
    } else {
        lines.push(Line::from_text(
            format!(
                "byte histogram: 8 rows x 32 columns, row 0 = 0x00-0x1F, scale to peak {}",
                super::entropy::format_count(report.peak_count())
            ),
            Style::fg(theme.muted),
        ));
        let peak = report.peak_count();
        for row in 0..8usize {
            let first = row * 32;
            let last = first + 31;
            let mut line = Line::new();
            line.push(format!("0x{first:02X}-{last:02X}  "), Style::fg(theme.muted));
            for column in 0..32usize {
                let count = report.counts[first + column];
                let style = if count == 0 {
                    Style::fg(theme.muted)
                } else if count.saturating_mul(2) >= peak {
                    Style::fg(theme.accent).bold()
                } else {
                    Style::fg(theme.text)
                };
                line.push(
                    format!("{} ", super::entropy::heat_char(count, peak)),
                    style,
                );
            }
            lines.push(line);
        }
    }

    while lines.len() + 2 < height {
        lines.push(Line::new());
    }
    push_status(&mut lines, app, width);
    if height > 12 {
        lines.push(Line::from_text(
            "c copy summary   r run again   Esc back to the form   q quit",
            Style::fg(theme.muted),
        ));
    }
    lines
}

fn render_result(app: &mut App, width: usize, height: usize) -> Vec<Line> {
    if app
        .outcome
        .as_ref()
        .is_some_and(|outcome| outcome.entropy.is_some())
    {
        return render_entropy_result(app, width, height);
    }
    let theme = &app.theme;
    let mut lines: Vec<Line> = Vec::with_capacity(height);
    lines.push(
        Line::new()
            .push(" Result ", Style::fg(theme.accent_fg).on(theme.accent).bold())
            .push("  copy with c, run again with r, go back with Esc", Style::fg(theme.muted)),
    );
    let Some(outcome) = &app.outcome else {
        lines.push(Line::from_text("no result yet", Style::fg(theme.muted)));
        return lines;
    };
    lines.push(Line::from_text("", Style::NONE));

    let field = |lines: &mut Vec<Line>, label: &str, value: String, style: Style| {
        let mut line = Line::new();
        line.push(format!("{label:<12}"), Style::fg(theme.muted));
        line.push(elide_left(&value, width.saturating_sub(14).max(1)), style);
        lines.push(line);
    };
    field(&mut lines, "target", outcome.path.display().to_string(), Style::fg(theme.text));
    field(&mut lines, "mode", outcome.mode.label().to_string(), Style::fg(theme.text));
    let profile_label = match outcome.profile {
        Profile::Paranoid => "Paranoid",
        Profile::Standard => "Standard",
    };
    field(
        &mut lines,
        "profile",
        if outcome.mode == HashMode::Kdf {
            format!("{profile_label} (KDF-H)")
        } else {
            profile_label.to_string()
        },
        Style::fg(theme.text),
    );
    if let Some(kdf) = outcome.kdf {
        field(
            &mut lines,
            "KDF params",
            format!(
                "t={} m={} blocks p={} (H = standard sponge)",
                kdf.passes, kdf.memory_blocks, kdf.lanes
            ),
            Style::fg(theme.text),
        );
    }
    field(
        &mut lines,
        "length",
        if outcome.mode == HashMode::Kdf {
            format!("{} bytes ({} hex)", outcome.hex_len / 2, outcome.hex_len)
        } else {
            length_label(Some(outcome.hex_len))
        },
        Style::fg(theme.text),
    );
    if let Some(bytes) = outcome.bytes {
        field(&mut lines, "input size", format_size(bytes), Style::fg(theme.text));
    }
    if let Some(summary) = outcome.summary {
        field(
            &mut lines,
            "contents",
            format!(
                "{} files, {} folders, {} symlinks, {} special, {}",
                summary.files,
                summary.dirs,
                summary.symlinks,
                summary.special,
                format_size(summary.total)
            ),
            Style::fg(theme.text),
        );
    }
    field(
        &mut lines,
        "elapsed",
        format!("{:.2?}", outcome.elapsed),
        Style::fg(theme.muted),
    );

    lines.push(Line::from_text("", Style::NONE));
    let digest_label = if outcome.mode == HashMode::Kdf { "OKM" } else { "digest" };
    lines.push(Line::from_text(digest_label, Style::fg(theme.accent).bold()));
    let room = width.saturating_sub(2).max(8);
    for chunk in wrap_text(&outcome.digest, room) {
        let mut line = Line::new();
        line.push(" ", Style::NONE);
        line.push(chunk, Style::fg(theme.text));
        lines.push(line);
    }

    while lines.len() + 2 < height {
        lines.push(Line::new());
    }
    push_status(&mut lines, app, width);
    if height > 12 {
        lines.push(Line::from_text("c copy   r run again   Esc back to the form   q quit", Style::fg(theme.muted)));
    }
    lines
}

fn render_input(
    app: &mut App,
    width: usize,
    height: usize,
    input: &TextInput,
) -> (Vec<Line>, (usize, usize)) {
    let theme = &app.theme;
    let mut lines: Vec<Line> = Vec::with_capacity(height);
    lines.push(
        Line::new()
            .push(" Text input ", Style::fg(theme.accent_fg).on(theme.accent).bold())
            .push(format!("  {}", input.kind.prompt()), Style::fg(theme.muted)),
    );
    lines.push(Line::from_text("", Style::NONE));

    let field_width = width.saturating_sub(4).max(8);
    let scroll = input.cursor.saturating_sub(field_width.saturating_sub(1));
    let shown: String = input
        .chars
        .iter()
        .skip(scroll)
        .take(field_width)
        .map(|ch| if input.kind.is_secret() { '*' } else { *ch })
        .collect();
    let mut field = Line::new();
    field.push("  ", Style::NONE);
    field.push(format!("{shown:<field_width$}"), Style::fg(theme.text).on(theme.border));
    let cursor_row = lines.len();
    let cursor_col = 2 + input.cursor.saturating_sub(scroll);
    lines.push(field);

    if input.chars.is_empty() {
        let mut hint = Line::from_text("  ", Style::NONE);
        hint.push(input.kind.placeholder(), Style::fg(theme.muted));
        lines.push(hint);
    }
    lines.push(Line::from_text("", Style::NONE));
    if let Some(error) = &input.error {
        lines.push(Line::from_text(format!("  {error}"), Style::fg(theme.error)));
    }

    while lines.len() + 3 < height {
        lines.push(Line::new());
    }
    let message = match input.kind {
        InputKind::Path | InputKind::Goto => "Enter accept   Ctrl+V paste   Esc cancel",
        _ => "Enter accept   Esc cancel",
    };
    if height > 10 {
        lines.push(Line::from_text(message, Style::fg(theme.muted)));
    }
    push_status(&mut lines, app, width);
    (lines, (cursor_row, cursor_col))
}

impl App {
    fn view(&mut self, width: usize, height: usize) -> (Vec<Line>, Option<(usize, usize)>) {
        let mut hits: Vec<Hit> = Vec::new();
        let input_owned = self.input.clone();
        let (lines, cursor) = if let Some(input) = &input_owned {
            let (lines, cursor) = render_input(self, width, height, input);
            (lines, Some(cursor))
        } else {
            let lines = match self.screen {
                Screen::Form => render_form(self, width, height, &mut hits),
                Screen::Browse => render_browser(self, width, height, &mut hits),
                Screen::Color => render_color(self, width, height, &mut hits),
                Screen::Length => render_length(self, width, height, &mut hits),
                Screen::Result => render_result(self, width, height),
            };
            (lines, None)
        };
        self.hits = hits;
        let mut lines = lines;
        lines.truncate(height.max(1));
        (lines, cursor)
    }

    fn click(&mut self, mouse: MouseEvent) {
        if mouse.kind == MouseKind::WheelUp || mouse.kind == MouseKind::WheelDown {
            let step = if mouse.kind == MouseKind::WheelUp { -3 } else { 3 };
            match self.screen {
                Screen::Browse if self.input.is_none() => self.browser.move_by(step),
                _ => {}
            }
            return;
        }
        if self.input.is_some() {
            return;
        }
        let Some(hit) = self
            .hits
            .iter()
            .rev()
            .find(|hit| hit.y == mouse.y && mouse.x >= hit.x0 && mouse.x <= hit.x1)
            .copied()
        else {
            return;
        };
        match hit.target {
            Target::Form(row) => {
                self.focus = row;
                self.activate_form(row);
            }
            Target::Entry(position) => {
                let already = position == self.browser.selected;
                self.browser.selected = position;
                if already {
                    self.activate_entry();
                }
            }
            Target::ColorTile(index) => {
                let already = self.color_cursor == index;
                self.color_cursor = index;
                self.settings.color = ColorChoice::Preset(index as u8);
                self.sync_theme();
                if already {
                    self.screen = Screen::Form;
                }
            }
            Target::ColorCustom => {
                self.color_cursor = PALETTE.len();
                self.open_input(InputKind::Color);
            }
            Target::LengthRow(index) => {
                let already = self.length_cursor == index;
                self.length_cursor = index;
                if index < LENGTH_CHOICES.len() {
                    self.settings.hex_len = LENGTH_CHOICES[index];
                    if already {
                        self.screen = Screen::Form;
                    }
                } else {
                    self.open_input(InputKind::Length);
                }
            }
        }
    }
}

// -- Key handling -------------------------------------------------------------

impl App {
    /// Returns true when the terminal must draw again.
    fn handle_event(&mut self, event: Event) -> bool {
        if let Event::Mouse(mouse) = event {
            self.click(mouse);
            return true;
        }
        let Event::Key(key) = event else {
            return false;
        };
        if key == Key::CtrlC {
            self.quit = true;
            return true;
        }
        if self.input.is_some() {
            self.handle_input_key(key);
            return true;
        }
        match self.screen {
            Screen::Form => self.handle_form_key(key),
            Screen::Browse => self.handle_browser_key(key),
            Screen::Color => self.handle_color_key(key),
            Screen::Length => self.handle_length_key(key),
            Screen::Result => self.handle_result_key(key),
        }
        true
    }

    fn handle_input_key(&mut self, key: Key) {
        let Some(input) = self.input.as_mut() else {
            return;
        };
        input.error = None;
        match key {
            Key::Char(ch) => input.insert(ch),
            Key::Paste => {
                if let Some(text) = paste_text() {
                    let text = text.replace(['\r', '\n', '\t'], " ");
                    if input.kind.preserves_whitespace() {
                        input.paste(&text);
                    } else {
                        input.paste(text.trim());
                    }
                }
            }
            Key::Backspace => input.backspace(),
            Key::Delete => input.delete(),
            Key::Left => input.move_left(),
            Key::Right => input.move_right(),
            Key::Home => input.home(),
            Key::End => input.end(),
            Key::Enter => self.submit_input(),
            Key::Esc => self.input = None,
            _ => {}
        }
    }

    fn leave_to_form(&mut self) {
        self.screen = Screen::Form;
    }

    fn handle_form_key(&mut self, key: Key) {
        match key {
            Key::Up => self.cycle_form(-1),
            Key::Down | Key::Tab => self.cycle_form(1),
            Key::BackTab => self.cycle_form(-1),
            Key::Home => self.focus = form_rows(self.settings.mode)[0],
            Key::End => {
                let rows = form_rows(self.settings.mode);
                self.focus = rows[rows.len() - 1];
            }
            Key::Left => self.adjust_form(-1),
            Key::Right => self.adjust_form(1),
            Key::Enter => self.activate_form(self.focus),
            Key::Esc => self.quit = true,
            Key::Char(ch) => match ch.to_ascii_lowercase() {
                'q' => self.quit = true,
                'm' => {
                    let mode = self.settings.mode.cycle(1);
                    self.set_mode(mode);
                }
                'p' if !matches!(
                    self.settings.mode,
                    HashMode::Kdf | HashMode::Entropy
                ) =>
                {
                    self.activate_form(FormRow::Profile)
                }
                'b' if self.settings.mode != HashMode::Kdf => self.open_browser(),
                'c' => self.open_color_picker(),
                'l' if self.settings.mode == HashMode::Kdf => {
                    self.open_input(InputKind::KdfLength)
                }
                'l' if self.settings.mode == HashMode::Entropy => {}
                'l' => self.open_length_picker(),
                'r' => self.run_hash_now(),
                's' => self.settings.path = None,
                _ => {}
            },
            _ => {}
        }
    }

    fn handle_browser_key(&mut self, key: Key) {
        match key {
            Key::Up => self.browser.move_by(-1),
            Key::Down => self.browser.move_by(1),
            Key::PageUp => self.browser.move_by(-10),
            Key::PageDown => self.browser.move_by(10),
            Key::Home => self.browser.select_first(),
            Key::End => self.browser.select_last(),
            Key::Enter | Key::Right => self.activate_entry(),
            Key::Backspace | Key::Left => self.browser.go_up(),
            Key::Esc => self.leave_to_form(),
            Key::Char(ch) => match ch.to_ascii_lowercase() {
                'q' => self.quit = true,
                's' => self.choose_folder_here(),
                '.' => {
                    self.browser.show_hidden = !self.browser.show_hidden;
                    self.browser.refresh();
                }
                '/' => self.open_input(InputKind::Filter),
                'g' => self.open_input(InputKind::Goto),
                'p' => self.browser.set_location(Location::Places),
                _ => {}
            },
            _ => {}
        }
    }

    fn handle_color_key(&mut self, key: Key) {
        let tiles = PALETTE.len();
        match key {
            Key::Left => self.color_cursor = self.color_cursor.saturating_sub(1),
            Key::Right => self.color_cursor = (self.color_cursor + 1).min(tiles),
            Key::Up => self.color_cursor = self.color_cursor.saturating_sub(4),
            Key::Down => self.color_cursor = (self.color_cursor + 4).min(tiles),
            Key::Home => self.color_cursor = 0,
            Key::End => self.color_cursor = tiles,
            Key::Enter => {
                if self.color_cursor < tiles {
                    self.settings.color = ColorChoice::Preset(self.color_cursor as u8);
                    self.sync_theme();
                    self.leave_to_form();
                } else {
                    self.open_input(InputKind::Color);
                }
            }
            Key::Char('c') | Key::Char('C') => self.open_input(InputKind::Color),
            Key::Esc => {
                self.settings.color = self.color_before;
                self.sync_theme();
                self.leave_to_form();
            }
            Key::Char('q') | Key::Char('Q') => self.quit = true,
            _ => {}
        }
        if self.color_cursor < tiles && self.screen == Screen::Color {
            self.settings.color = ColorChoice::Preset(self.color_cursor as u8);
            self.sync_theme();
        }
    }

    fn handle_length_key(&mut self, key: Key) {
        let last = LENGTH_CHOICES.len();
        match key {
            Key::Up => self.length_cursor = self.length_cursor.saturating_sub(1),
            Key::Down => self.length_cursor = (self.length_cursor + 1).min(last),
            Key::Home => self.length_cursor = 0,
            Key::End => self.length_cursor = last,
            Key::Enter => {
                if self.length_cursor < LENGTH_CHOICES.len() {
                    self.settings.hex_len = LENGTH_CHOICES[self.length_cursor];
                    self.leave_to_form();
                } else {
                    self.open_input(InputKind::Length);
                }
            }
            Key::Char('c') | Key::Char('C') => self.open_input(InputKind::Length),
            Key::Esc => {
                self.settings.hex_len = self.length_before;
                self.leave_to_form();
            }
            Key::Char('q') | Key::Char('Q') => self.quit = true,
            _ => {}
        }
    }

    fn handle_result_key(&mut self, key: Key) {
        match key {
            Key::Esc | Key::Left => self.leave_to_form(),
            Key::Enter => self.run_hash_now(),
            Key::Char('q') | Key::Char('Q') => self.quit = true,
            Key::Char('r') | Key::Char('R') => self.run_hash_now(),
            Key::Char('c') | Key::Char('C') => {
                let entropy_summary = self
                    .outcome
                    .as_ref()
                    .and_then(|outcome| outcome.entropy.as_ref())
                    .map(|report| report.clipboard_summary());
                let copied_entropy = entropy_summary.is_some();
                let payload = entropy_summary.or_else(|| {
                    self.outcome
                        .as_ref()
                        .map(|outcome| outcome.digest.as_str().to_string())
                });
                match payload {
                    Some(text) if copy_text(&text) => self.status(
                        StatusKind::Ok,
                        if copied_entropy {
                            "entropy summary copied to the clipboard"
                        } else {
                            "digest copied to the clipboard"
                        },
                    ),
                    Some(_) => self.status(StatusKind::Warn, "could not open the clipboard"),
                    None => {}
                }
            }
            _ => {}
        }
    }
}

/// Size a folder cheaply for the browser without hashing anything: a bounded
/// walk that gives up on very large trees instead of stalling the UI.
fn quick_folder_scan(path: &Path) -> Option<(usize, u64)> {
    let mut stack = vec![(path.to_path_buf(), 0usize)];
    let mut files = 0usize;
    let mut total = 0u64;
    while let Some((dir, depth)) = stack.pop() {
        if depth > 16 {
            return None;
        }
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            if file_type.is_dir() {
                stack.push((entry.path(), depth + 1));
            } else if file_type.is_file() {
                let Ok(meta) = entry.metadata() else {
                    continue;
                };
                files += 1;
                total = total.saturating_add(meta.len());
                if files > 5000 {
                    return None;
                }
            }
        }
    }
    Some((files, total))
}

/// After a quiet tick, size the highlighted folder so the browser shows what is
/// about to be hashed.
/// Fill in the selected folder's size line lazily, so the browser stays
/// responsive on big trees.
#[allow(dead_code)]
fn index_selected_folder(app: &mut App) {
    if app.screen != Screen::Browse {
        return;
    }
    let selected = app.browser.selected;
    let Some(entry) = app.browser.entries.get(selected) else {
        return;
    };
    if entry.kind != EntryKind::Dir || entry.dir_size.is_some() {
        return;
    }
    let path = entry.path.clone();
    let Some((files, total)) = quick_folder_scan(&path) else {
        return;
    };
    if let Some(entry) = app.browser.entries.get_mut(selected) {
        entry.dir_size = Some(total);
        entry.dir_files = Some(files);
    }
}

#[cfg(windows)]
fn run_fullscreen(initial: Option<PathBuf>) -> io::Result<()> {
    let Some(mut terminal) = Terminal::open() else {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "the console does not support full-screen mode",
        ));
    };
    let mut app = App::new(initial, env::var_os("NO_COLOR").is_none());
    loop {
        let (width, height) = terminal.size();
        let (lines, _) = app.view(width, height);
        terminal.draw(&lines, &app.theme);
        if let Some(event) = terminal.next_event(Duration::from_millis(250)) {
            app.handle_event(event);
        }
        if app.quit {
            return Ok(());
        }
    }
}


#[cfg(test)]
mod tests {
    use super::*;

    #[allow(dead_code)]
    fn test_theme() -> Theme {
        Theme::new(Rgb { r: 0, g: 255, b: 255 }, true)
    }

    #[allow(dead_code)]
    fn strip_ansi(text: &str) -> String {
        let mut out = String::new();
        let mut chars = text.chars().peekable();
        while let Some(ch) = chars.next() {
            if ch != '\u{1b}' {
                out.push(ch);
                continue;
            }
            while let Some(&next) = chars.peek() {
                chars.next();
                if ('\u{40}'..='\u{7e}').contains(&next) && next != '[' {
                    break;
                }
            }
        }
        out
    }

    #[allow(dead_code)]
    fn rendered_is_sized(lines: &[Line], width: usize, height: usize) {
        let theme = test_theme();
        for text in render_view(lines, width, &theme) {
            assert_eq!(strip_ansi(&text).chars().count(), width);
        }
        assert!(lines.len() <= height);
    }

#[test]
    fn tiny_windows_do_not_panic() {
        let mut app = App::new(None, false);
        for width in 8..40usize {
            for screen in [Screen::Form, Screen::Browse, Screen::Color, Screen::Length, Screen::Result] {
                app.screen = screen;
                let (lines, _) = app.view(width, 6);
                // The frame is clipped to the window and must still render.
                assert!(lines.len() <= 6, "{screen:?} at width {width} produced {} rows", lines.len());
                let rendered = render_view(&lines, width, &test_theme());
                assert_eq!(rendered.len(), lines.len());
            }
        }
    }

    #[test]
    fn typed_path_that_does_not_exist_is_rejected() {
        let mut app = App::new(None, false);
        app.handle_event(Event::Key(Key::Char('b')));
        app.handle_event(Event::Key(Key::Char('g')));
        assert!(app.input.is_some());
        for ch in "Z:\\definitely\\not\\here".chars() {
            app.handle_event(Event::Key(Key::Char(ch)));
        }
        app.handle_event(Event::Key(Key::Enter));
        assert!(app.input.is_some());
        assert!(app.settings.path.is_none());
    }

    #[test]
    fn palette_offers_sixteen_distinct_colours() {
        assert_eq!(PALETTE.len(), 16);
        let mut names: Vec<&str> = PALETTE.iter().map(|(name, _)| *name).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), 16);
        let mut rgbs: Vec<(u8, u8, u8)> = PALETTE.iter().map(|(_, rgb)| (rgb.r, rgb.g, rgb.b)).collect();
        rgbs.sort_unstable();
        rgbs.dedup();
        assert_eq!(rgbs.len(), 16);
    }

    #[test]
    fn custom_colours_parse_from_hex_and_rgb() {
        assert_eq!(parse_color("#0f0").unwrap(), Rgb::new(0x00, 0xff, 0x00));
        assert_eq!(parse_color("#00FF88").unwrap(), Rgb::new(0, 255, 136));
        assert_eq!(parse_color("00ff88").unwrap(), Rgb::new(0, 255, 136));
        assert_eq!(parse_color("rgb(1, 2, 3)").unwrap(), Rgb::new(1, 2, 3));
        assert_eq!(parse_color("4,5,6").unwrap(), Rgb::new(4, 5, 6));
        assert_eq!(parse_color("aqua").unwrap(), Rgb::new(0, 255, 255));
        assert!(parse_color("#12345").is_err());
        assert!(parse_color("rgb(1,2)").is_err());
        assert!(parse_color("not-a-colour").is_err());
        assert!(parse_color("rgb(300,0,0)").is_err());
    }

    #[test]
    fn kdf_form_runs_without_a_path() {
        let mut app = App::new(None, false);
        app.set_mode(HashMode::Kdf);
        app.settings.kdf_password = ZeroizingString::new("correct horse".to_string());
        app.settings.kdf_salt = "salt".to_string();
        app.settings.kdf_passes = 1;
        app.settings.kdf_memory_blocks = 16;
        app.settings.kdf_lanes = 4;
        app.settings.kdf_out_bytes = 32;
        app.run_hash_now();
        let outcome = app.outcome.as_ref().expect("KDF outcome");
        assert_eq!(outcome.mode, HashMode::Kdf);
        assert_eq!(outcome.hex_len, 64);
        assert_eq!(outcome.digest.len(), 64);
        assert_eq!(outcome.kdf, Some(crate::kdf::KdfParams {
            passes: 1,
            memory_blocks: 16,
            lanes: 4,
            out_bytes: 32,
        }));
        assert_eq!(app.screen, Screen::Result);
        let (lines, _) = app.view(100, 40);
        let joined = lines.iter().map(|line| line.plain()).collect::<Vec<_>>().join("\n");
        assert!(joined.contains("KDF params"), "{joined}");
        assert!(joined.contains("t=1 m=16 blocks p=4"), "{joined}");
    }

    #[test]
    fn kdf_form_masks_the_passphrase_and_fits_small_windows() {
        let mut app = App::new(None, false);
        app.set_mode(HashMode::Kdf);
        app.settings.kdf_password = ZeroizingString::new("super secret".to_string());
        app.settings.kdf_salt = "public salt".to_string();
        app.focus = FormRow::KdfPassword;
        for width in 8..40usize {
            let (lines, _) = app.view(width, 24);
            let joined: String = lines.iter().map(|line| line.plain()).collect::<Vec<_>>().join("\n");
            assert!(!joined.contains("super secret"), "passphrase leaked at width {width}");
            assert!(lines.len() <= 24);
        }
    }

    #[test]
    fn result_screen_formats_long_digests() {
        let mut app = App::new(None, false);
        app.outcome = Some(Outcome {
            mode: HashMode::Merkle,
            profile: Profile::Paranoid,
            hex_len: 1024,
            digest: ZeroizingString::new("ab".repeat(512)),
            bytes: None,
            summary: Some(DirSummary { files: 3, dirs: 1, symlinks: 0, special: 0, total: 4096 }),
            elapsed: Duration::from_millis(12),
            path: PathBuf::from("C:\\temp"),
            kdf: None,
            entropy: None,
        });
        app.screen = Screen::Result;
        let (lines, _) = app.view(80, 60);
        let joined: String = lines.iter().map(|l| l.plain()).collect::<Vec<_>>().join("\n");
        assert!(joined.contains("C:\\temp"));
        assert!(joined.contains("Merkle root"));
        assert!(joined.contains("1024 hex"), "length field missing: {joined}");

        assert!(joined.contains("Paranoid"));
    }

    #[test]
    fn entropy_mode_analyzes_a_file_and_renders_histogram() {
        let mut app = App::new(None, false);
        assert!(HashMode::ALL.contains(&HashMode::Entropy));
        let rows = form_rows(HashMode::Entropy);
        assert!(rows.contains(&FormRow::Path));
        assert!(rows.contains(&FormRow::Run));
        assert!(!rows.contains(&FormRow::Profile));
        assert!(!rows.contains(&FormRow::Length));

        app.set_mode(HashMode::Entropy);
        app.settings.path = Some(
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("src")
                .join("ith_ui.rs"),
        );
        app.run_hash_now();
        assert_eq!(app.screen, Screen::Result);
        let report = app
            .outcome
            .as_ref()
            .and_then(|outcome| outcome.entropy.as_ref())
            .expect("entropy report");
        assert!(report.bytes > 0);
        assert_eq!(report.counts.iter().sum::<u64>(), report.bytes);
        assert!(report.entropy > 0.0);

        let (lines, _) = app.view(100, 40);
        let joined = lines
            .iter()
            .map(|line| line.plain())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(joined.contains("Entropy"), "{joined}");
        assert!(joined.contains("bits/byte"), "{joined}");
        assert!(joined.contains("chi-square"), "{joined}");
        assert!(joined.contains("byte histogram"), "{joined}");
        assert!(joined.contains("0x00-1F"), "{joined}");
        assert!(joined.contains("ith_ui.rs"), "{joined}");
    }

    #[test]
    fn entropy_small_sample_hides_the_chi_square_score() {
        let mut counts = [0u64; 256];
        counts[usize::from(b'a')] = 1;
        counts[usize::from(b'b')] = 1;
        counts[usize::from(b'c')] = 1;
        let report = crate::entropy::EntropyReport {
            bytes: 3,
            counts,
            entropy: 1.585,
            normalized_entropy: 0.198_125,
            chi_square: 253.0,
            reduced_chi_square: 253.0 / 255.0,
            p_value: Some(0.25),
            chi_square_effect_size: 0.575,
            randomness_score: 8.4,
            distinct_bytes: 3,
        };
        let mut app = App::new(None, false);
        app.outcome = Some(Outcome {
            mode: HashMode::Entropy,
            profile: Profile::Standard,
            hex_len: 0,
            digest: ZeroizingString::new(String::new()),
            bytes: Some(3),
            summary: None,
            elapsed: Duration::ZERO,
            path: PathBuf::from("tiny.bin"),
            kdf: None,
            entropy: Some(report),
        });
        app.screen = Screen::Result;

        let (lines, _) = app.view(100, 40);
        let joined = lines
            .iter()
            .map(|line| line.plain())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(joined.contains("n/a [small sample]"), "{joined}");
        assert!(joined.contains("needs at least 1,280 bytes"), "{joined}");
        assert!(joined.contains("p n/a (small sample)"), "{joined}");
        assert!(!joined.contains("99.2/100"), "{joined}");
    }
}

// -- Line mode fallback -------------------------------------------------------

/// Ask for one line. Returns None once stdin is exhausted (end of input), so a
/// redirected or closed stdin ends the session instead of spinning on empty
/// commands.
fn ask(prompt: &str) -> io::Result<Option<String>> {
    let mut out = io::stdout();
    write!(out, "{prompt}")?;
    out.flush()?;
    let mut line = String::new();
    if io::stdin().read_line(&mut line)? == 0 {
        return Ok(None);
    }
    Ok(Some(line.trim().to_string()))
}

fn run_line_mode(mut settings: Settings) -> io::Result<()> {
    let mut out = io::stdout();
    writeln!(out, "ith_hash interactive console (line mode)")?;
    writeln!(out, "The console cannot host the full-screen form, so commands are typed.")?;
    writeln!(out, "Type a command, or 'help' for the list. 'run' starts the hash.")?;
    loop {
        writeln!(out)?;
        writeln!(out, "mode     : \"{}\"", settings.mode.label())?;
        if settings.mode == HashMode::Kdf {
            writeln!(out, "profile  : standard (fixed KDF-H)")?;
        } else if settings.mode == HashMode::Entropy {
            writeln!(out, "profile  : (not used by entropy mode)")?;
        } else {
            writeln!(out, "profile  : \"{}\"", settings.profile_label())?;
        }
        if settings.mode == HashMode::Kdf {
            writeln!(out, "pass     : {}", if settings.kdf_password.is_empty() { "(empty)" } else { "(set)" })?;
            writeln!(out, "salt     : \"{}\"", sanitize_display(&settings.kdf_salt))?;
            writeln!(out, "context  : \"{}\"", sanitize_display(&settings.kdf_context))?;
            writeln!(
                out,
                "params   : t={} m={} p={} l={} bytes",
                settings.kdf_passes,
                settings.kdf_memory_blocks,
                settings.kdf_lanes,
                settings.kdf_out_bytes
            )?;
        } else {
            writeln!(
                out,
                "path     : \"{}\"",
                settings
                    .path
                    .as_ref()
                    .map(|path| path.display().to_string())
                    .unwrap_or_else(|| "(none)".to_string())
            )?;
            if settings.mode == HashMode::Entropy {
                writeln!(out, "metrics  : Shannon entropy, byte histogram, chi-square")?;
            } else {
                writeln!(out, "length   : \"{}\"", length_label(settings.hex_len))?;
            }
        }
        writeln!(
            out,
            "color    : \"{}\" ({})",
            settings.color.label(),
            settings.color.rgb().to_hex()
        )?;
        let Some(command) = ask("command> ")? else {
            break;
        };
        let (name, argument) = match command.split_once(char::is_whitespace) {
            Some((name, rest)) => (name.to_ascii_lowercase(), rest.trim().to_string()),
            None => (command.to_ascii_lowercase(), String::new()),
        };
        match name.as_str() {
            "" => {}
            "help" | "?" => {
                writeln!(out, "mode <file|folder|merkle|entropy|kdf>  profile <paranoid|standard>")?;
                writeln!(out, "path <target>               len <n|auto>")?;
                writeln!(out, "KDF: pass <text>  salt <text>  context <text>")?;
                writeln!(out, "     t <passes>  m <blocks>  p <lanes>  len <bytes>")?;
                writeln!(out, "color <name|#rrggbb|rgb(r,g,b)>")?;
                writeln!(out, "ls [folder]                 run")?;
                writeln!(out, "quit")?;
            }
            "mode" => match argument.to_ascii_lowercase().as_str() {
                "file" => settings.mode = HashMode::File,
                "folder" => settings.mode = HashMode::Folder,
                "merkle" => settings.mode = HashMode::Merkle,
                "entropy" => settings.mode = HashMode::Entropy,
                "kdf" => settings.mode = HashMode::Kdf,
                _ => writeln!(out, "mode expects file, folder, merkle, entropy, or kdf")?,
            },
            "profile" => {
                if settings.mode == HashMode::Entropy {
                    writeln!(out, "profile is not used by entropy mode")?;
                } else {
                    match Profile::from_str(&argument) {
                        Ok(profile) => settings.profile = profile,
                        Err(err) => writeln!(out, "{}", sanitize_display(&err))?,
                    }
                }
            }
            "path" => {
                if argument.is_empty() {
                    settings.path = None;
                    writeln!(out, "path cleared")?;
                } else if fs::metadata(&argument).is_ok() {
                    settings.path = Some(PathBuf::from(&argument));
                    writeln!(out, "path set")?;
                } else {
                    writeln!(
                        out,
                        "cannot use '{}'",
                        sanitize_display(&argument)
                    )?;
                }
            }
            "len" | "length" => {
                if settings.mode == HashMode::Entropy {
                    writeln!(out, "length is not used by entropy mode")?;
                } else if settings.mode == HashMode::Kdf {
                    match argument.parse::<usize>() {
                        Ok(value) if value >= 1 && value <= super::kdf::MAX_OUT_BYTES => {
                            settings.kdf_out_bytes = value;
                            writeln!(out, "OKM length set to {value} bytes")?;
                        }
                        _ => writeln!(
                            out,
                            "KDF len expects whole bytes in 1..={}",
                            super::kdf::MAX_OUT_BYTES
                        )?,
                    }
                } else if argument.is_empty() || argument.eq_ignore_ascii_case("auto") {
                    settings.hex_len = None;
                    writeln!(out, "length set to auto")?;
                } else {
                    match argument.parse::<usize>() {
                        Ok(value) => match validate_output_hex_len(value) {
                            Ok(()) => settings.hex_len = Some(value),
                            Err(err) => writeln!(out, "{}", sanitize_display(&err))?,
                        },
                        Err(_) => writeln!(out, "len expects a whole number or 'auto'")?,
                    }
                }
            }
            "pass" | "password" => {
                settings.kdf_password = ZeroizingString::new(argument);
                writeln!(out, "passphrase set")?;
            }
            "salt" => {
                settings.kdf_salt = argument;
                writeln!(out, "salt set")?;
            }
            "context" => {
                settings.kdf_context = argument;
                writeln!(out, "context set")?;
            }
            "t" => match argument.parse::<usize>() {
                Ok(value) if value >= 1 && value <= super::kdf::MAX_PASSES => {
                    settings.kdf_passes = value;
                    writeln!(out, "passes set to {value}")?;
                }
                _ => writeln!(out, "t expects 1..={}", super::kdf::MAX_PASSES)?,
            },
            "m" => match argument.parse::<usize>() {
                Ok(value) if value >= 1 && value <= super::kdf::MAX_MEMORY_BLOCKS => {
                    settings.kdf_memory_blocks = value;
                    writeln!(out, "memory set to {value} blocks")?;
                }
                _ => writeln!(out, "m expects 1..={} blocks", super::kdf::MAX_MEMORY_BLOCKS)?,
            },
            "p" => match argument.parse::<usize>() {
                Ok(value) if value >= 1 && value <= super::kdf::MAX_LANES => {
                    settings.kdf_lanes = value;
                    writeln!(out, "lanes set to {value}")?;
                }
                _ => writeln!(out, "p expects 1..={}", super::kdf::MAX_LANES)?,
            },
            "color" => match parse_color(&argument) {
                Ok(rgb) => {
                    settings.color = ColorChoice::Custom(rgb);
                    writeln!(out, "color set to {}", rgb.to_hex())?;
                }
                Err(err) => writeln!(out, "{err}")?,
            },
            "ls" => {
                let current = if argument.is_empty() {
                    settings.path.clone().or_current()
                } else {
                    Some(PathBuf::from(&argument))
                };
                match current {
                    Some(path) => match read_dir_entries(&path, true) {
                        Ok(entries) => {
                            for entry in entries {
                                let tag = if entry.is_dir() { "<DIR>" } else { "     " };
                                writeln!(
                                    out,
                                    "{tag} {:>9}  {}",
                                    if entry.is_dir() { String::new() } else { format_size(entry.size) },
                                    sanitize_display(&entry.name)
                                )?;
                            }
                        }
                        Err(err) => writeln!(out, "cannot list folder: {}", sanitize_display(&err.to_string()))?,
                    },
                    None => writeln!(out, "set a path first, or give a folder to ls")?,
                }
            }
            "run" => {
                if settings.mode == HashMode::Kdf {
                    let params = super::kdf::KdfParams {
                        passes: settings.kdf_passes,
                        memory_blocks: settings.kdf_memory_blocks,
                        lanes: settings.kdf_lanes,
                        out_bytes: settings.kdf_out_bytes,
                    };
                    let started = Instant::now();
                    match super::kdf::derive(
                        settings.kdf_password.as_bytes(),
                        settings.kdf_salt.as_bytes(),
                        settings.kdf_context.as_bytes(),
                        params,
                    ) {
                        Ok(okm) => {
                            writeln!(out, "KDF      : CM-KDFv2 (H = Keccak sponge, standard)")?;
                            writeln!(
                                out,
                                "params   : t={} m={} blocks p={} l={} bytes",
                                params.passes, params.memory_blocks, params.lanes, params.out_bytes
                            )?;
                            writeln!(out, "elapsed  : {:.2?}", started.elapsed())?;
                            writeln!(out, "OKM      : {}", super::kdf::to_hex(&okm.0))?;
                        }
                        Err(err) => writeln!(out, "KDF failed: {}", sanitize_display(&err))?,
                    }
                    continue;
                }
                if settings.mode == HashMode::Entropy {
                    let Some(path) = settings.path.clone() else {
                        writeln!(out, "set a file path first (path <target>)")?;
                        continue;
                    };
                    if fs::metadata(&path).map(|meta| meta.is_dir()).unwrap_or(false) {
                        writeln!(out, "entropy mode needs a file, not a folder")?;
                        continue;
                    }
                    let started = Instant::now();
                    match super::entropy::analyze_file(&path) {
                        Ok(report) => {
                            super::entropy::write_report(&mut out, &path, &report)?;
                            writeln!(out, "elapsed  : {:.2?}", started.elapsed())?;
                        }
                        Err(err) => writeln!(
                            out,
                            "entropy failed: {}",
                            sanitize_display(&err.to_string())
                        )?,
                    }
                    continue;
                }
                let Some(path) = settings.path.clone() else {
                    writeln!(out, "set a path first (path <target>)")?;
                    continue;
                };
                let hex_len = settings.length_chars();
                let is_dir = fs::metadata(&path).map(|meta| meta.is_dir()).unwrap_or(false);
                let started = Instant::now();
                let result = match (settings.mode, is_dir) {
                    (HashMode::File, true) => Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "target is a folder; pick file mode or a folder mode",
                    )),
                    (HashMode::Folder | HashMode::Merkle, false) => Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "target is a file; switch to file mode",
                    )),
                    (HashMode::File, false) => {
                        get_internal_tools_xof(settings.profile, &path, hex_len)
                            .map(|(digest, bytes)| (digest, Some(bytes), None))
                    }
                    (mode, true) => super::hash_directory(
                        settings.profile,
                        &path,
                        hex_len,
                        mode == HashMode::Merkle,
                        super::DEFAULT_MAX_DEPTH,
                    )
                    .map(|(digest, stats)| {
                        (digest, None, Some(DirSummary::from_stats(&stats)))
                    }),
                    (HashMode::Kdf, _) => unreachable!("KDF handled above"),
                    (HashMode::Entropy, _) => unreachable!("entropy handled above"),
                };
                match result {
                    Ok((digest, bytes, summary)) => {
                        if let Some(bytes) = bytes {
                            writeln!(out, "input    : {}", format_size(bytes))?;
                        }
                        if let Some(summary) = summary {
                            writeln!(
                                out,
                                "contents : {} files, {} folders, {} symlinks, {} special",
                                summary.files, summary.dirs, summary.symlinks, summary.special
                            )?;
                        }
                        writeln!(out, "elapsed  : {:.2?}", started.elapsed())?;
                        writeln!(out, "digest   : {digest}")?;
                    }
                    Err(err) => writeln!(out, "hash failed: {}", sanitize_display(&err.to_string()))?,
                }
            }
            "quit" | "exit" | "q" => break,
            other => writeln!(out, "unknown command '{}' (try help)", sanitize_display(other))?,
        }
    }
    Ok(())
}

trait OrCurrent {
    fn or_current(self) -> Option<PathBuf>;
}

impl OrCurrent for Option<PathBuf> {
    fn or_current(self) -> Option<PathBuf> {
        self.or_else(|| home_dir().or_else(working_dir))
    }
}

// -- Entry point --------------------------------------------------------------

/// First non-flag argument after /ui, if any.
fn initial_path(args: &[OsString]) -> Option<PathBuf> {
    let mut skipped = false;
    for arg in args.iter().skip(1) {
        let text = arg.to_string_lossy();
        let lower = text.to_ascii_lowercase();
        if !skipped && matches!(lower.as_str(), "/ui" | "--ui" | "-ui") {
            skipped = true;
            continue;
        }
        if text.starts_with('/') || text.starts_with('-') {
            continue;
        }
        return Some(PathBuf::from(text.into_owned()));
    }
    None
}


/// Interactive console UI, started by "ith_hash /ui [path]".
pub(crate) fn run(args: &[OsString]) -> io::Result<()> {
    let initial = initial_path(args).map(|path| path.canonicalize().unwrap_or(path));
        let fullscreen = {
        #[cfg(windows)]
        {
            run_fullscreen(initial.clone())
        }
        #[cfg(not(windows))]
        {
            let _ = &initial;
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "the full-screen form needs a Windows console",
            ))
        }
    };
    match fullscreen {
        Ok(()) => Ok(()),
        Err(_) => {
            let mut settings = Settings::default();
            if let Some(path) = &initial {
                settings.path = Some(path.clone());
                if path.is_dir() {
                    settings.mode = HashMode::Folder;
                }
            }
            run_line_mode(settings)
        }
    }
}





