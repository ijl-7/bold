//! Curated Lucide icon font mapping (lucide.ttf, codepoints from lucide-static).
//!
//! Icons are line glyphs from the bundled Lucide font, painted through egui's
//! FontFamily::Name("icons") family so they stay crisp at any DPI and follow
//! the active theme's ink colour.

use eframe::egui::{Color32, FontFamily, FontId, RichText};

/// Font family name registered in [crate::theme::install_fonts].
pub const ICON_FAMILY: &str = "icons";
pub const ARROW_LEFT: &str = "\u{e048}";
pub const ARROW_RIGHT: &str = "\u{e049}";
pub const ARROW_UP: &str = "\u{e04a}";
pub const ARROW_DOWN: &str = "\u{e042}";
pub const ROTATE_CW: &str = "\u{e149}";
pub const REFRESH_CW: &str = "\u{e145}";
pub const HOUSE: &str = "\u{e0f5}";
pub const PLUS: &str = "\u{e13d}";
pub const X: &str = "\u{e1b2}";
pub const SEARCH: &str = "\u{e151}";
pub const STAR: &str = "\u{e176}";
pub const SHIELD: &str = "\u{e158}";
pub const SHIELD_CHECK: &str = "\u{e1ff}";
pub const SHIELD_OFF: &str = "\u{e15a}";
pub const SHIELD_ALERT: &str = "\u{e1fe}";
pub const DOWNLOAD: &str = "\u{e0b2}";
pub const BOOKMARK: &str = "\u{e060}";
pub const HISTORY: &str = "\u{e1f5}";
pub const SETTINGS: &str = "\u{e154}";
pub const CODE: &str = "\u{e093}";
pub const TERMINAL: &str = "\u{e181}";
pub const SQUARE_TERMINAL: &str = "\u{e20a}";
pub const LOCK: &str = "\u{e10b}";
pub const GLOBE: &str = "\u{e0e8}";
pub const ELLIPSIS: &str = "\u{e0b6}";
pub const ELLIPSIS_VERTICAL: &str = "\u{e0b7}";
pub const PIN: &str = "\u{e259}";
pub const VOLUME_2: &str = "\u{e1ab}";
pub const VOLUME_X: &str = "\u{e1ac}";
pub const COPY: &str = "\u{e09e}";
pub const TRASH_2: &str = "\u{e18e}";
pub const EXTERNAL_LINK: &str = "\u{e0b9}";
pub const PALETTE: &str = "\u{e1dd}";
pub const SUN: &str = "\u{e178}";
pub const MOON: &str = "\u{e11e}";
pub const CHECK: &str = "\u{e06c}";
pub const CHEVRON_RIGHT: &str = "\u{e06f}";
pub const CHEVRON_DOWN: &str = "\u{e06d}";
pub const CHEVRON_LEFT: &str = "\u{e06e}";
pub const FILE_TEXT: &str = "\u{e0cc}";
pub const CLOCK: &str = "\u{e087}";
pub const FOLDER: &str = "\u{e0d7}";
pub const FOLDER_OPEN: &str = "\u{e247}";
pub const FOLDER_PLUS: &str = "\u{e0d9}";
pub const FILE_UP: &str = "\u{e32a}";
pub const FILE_DOWN: &str = "\u{e318}";
pub const IMAGE: &str = "\u{e0f6}";
pub const INFO: &str = "\u{e0f9}";
pub const TRIANGLE_ALERT: &str = "\u{e193}";
pub const CIRCLE_CHECK: &str = "\u{e226}";
pub const CIRCLE_X: &str = "\u{e084}";
pub const CIRCLE_ALERT: &str = "\u{e077}";
pub const MONITOR: &str = "\u{e11d}";
pub const ZAP: &str = "\u{e1b4}";
pub const EYE: &str = "\u{e0ba}";
pub const EYE_OFF: &str = "\u{e0bb}";
pub const PLAY: &str = "\u{e13c}";
pub const PAUSE: &str = "\u{e12e}";
pub const SQUARE: &str = "\u{e167}";
pub const CORNER_DOWN_LEFT: &str = "\u{e0a1}";
pub const SLIDERS_HORIZONTAL: &str = "\u{e29a}";
pub const APP_WINDOW: &str = "\u{e426}";
pub const GHOST: &str = "\u{e20e}";
pub const LIST_FILTER: &str = "\u{e460}";
pub const PENCIL: &str = "\u{e1f9}";
pub const WIFI_OFF: &str = "\u{e1af}";
pub const LOADER_CIRCLE: &str = "\u{e10a}";
pub const BAN: &str = "\u{e051}";
pub const TIMER: &str = "\u{e1e0}";
pub const DATABASE: &str = "\u{e0ad}";
pub const KEYBOARD: &str = "\u{e322}";
pub const KEY_ROUND: &str = "\u{e4a3}";
pub const LAYERS: &str = "\u{e529}";
pub const WRENCH: &str = "\u{e1b1}";
pub const SCROLL_TEXT: &str = "\u{e45f}";
pub const HIGHLIGHTER: &str = "\u{e0f4}";
pub const GRIP_VERTICAL: &str = "\u{e0eb}";
pub const MENU: &str = "\u{e115}";
pub const CIRCLE_STOP: &str = "\u{e083}";
pub const BUG: &str = "\u{e20c}";
pub const SPARKLES: &str = "\u{e412}";
pub const GEM: &str = "\u{e242}";
pub const CROWN: &str = "\u{e1d6}";
pub const FEATHER: &str = "\u{e0be}";
pub const SHAPES: &str = "\u{e4b3}";
pub const CIRCLE_USER: &str = "\u{e461}";
pub const PANEL_RIGHT: &str = "\u{e431}";
pub const PANEL_LEFT: &str = "\u{e12a}";
pub const MAXIMIZE_2: &str = "\u{e113}";
pub const MINIMIZE_2: &str = "\u{e11b}";
pub const MOVE_LEFT: &str = "\u{e48f}";
pub const MOVE_RIGHT: &str = "\u{e490}";
pub const ARROW_UP_RIGHT: &str = "\u{e04d}";
pub const MINUS: &str = "\u{e11c}";
pub const CIRCLE: &str = "\u{e076}";
pub const DOT: &str = "\u{e44f}";
pub const TYPE: &str = "\u{e198}";
pub const PAINTBRUSH: &str = "\u{e2e7}";
pub const LAYOUT_GRID: &str = "\u{e0ff}";
pub const LAYOUT_DASHBOARD: &str = "\u{e1c1}";

/// Returns the Lucide font family.
pub fn family() -> FontFamily {
    FontFamily::Name(ICON_FAMILY.into())
}

/// A [FontId] for an icon of the given size.
pub fn font(size: f32) -> FontId {
    FontId::new(size, family())
}

/// Rich text containing one icon glyph.
pub fn text(glyph: &str, size: f32, color: Color32) -> RichText {
    RichText::new(glyph).font(font(size)).color(color)
}
