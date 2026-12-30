//! CSS: parsing, selector matching and the cascade.
//!
//! Rules are tokenised with `cssparser` and interpreted by a small, explicit
//! engine that covers the properties Bold paints: the box model, colours,
//! typography, flexbox, simple positioning and visibility. Unsupported
//! properties are ignored without disturbing the rest of the declaration
//! block.

pub mod parser;
pub mod selector;
pub mod style;
pub mod ua;

pub use parser::{parse_declarations, tokenize, Declaration, Rule, Stylesheet, Tk};
pub use selector::{parse_selector_list, selector_matches, Selector};
pub use style::{compute_styles, parse_style_attribute, StyleInputs};
pub use ua::user_agent_stylesheet;

use serde::{Deserialize, Serialize};

/// The viewport used for layout, relative units and media queries.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct Viewport {
    pub width: f32,
    pub height: f32,
    pub prefers_dark: bool,
}

impl Default for Viewport {
    fn default() -> Self {
        Self {
            width: 1280.0,
            height: 800.0,
            prefers_dark: false,
        }
    }
}

impl Viewport {
    pub fn new(width: f32, height: f32) -> Self {
        Self {
            width: width.max(1.0),
            height: height.max(1.0),
            prefers_dark: false,
        }
    }
}

/// A CSS length after relative units have been resolved, optionally still a
/// percentage or `auto`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Dim {
    Auto,
    Px(f32),
    Percent(f32),
}

impl Dim {
    pub const ZERO: Dim = Dim::Px(0.0);

    pub fn is_auto(self) -> bool {
        matches!(self, Dim::Auto)
    }

    /// Resolves to pixels against a base. `auto` resolves to `auto_value`
    /// (usually zero for spacing, the available size for sizes).
    pub fn resolve(self, base: f32, auto_value: f32) -> f32 {
        match self {
            Dim::Auto => auto_value,
            Dim::Px(value) => value,
            Dim::Percent(percent) => base * percent / 100.0,
        }
    }
}

/// Four sides of a box property, clockwise from the top.
#[derive(Clone, Copy, Debug, PartialEq, Default)]
pub struct Sides<T> {
    pub top: T,
    pub right: T,
    pub bottom: T,
    pub left: T,
}

impl<T: Copy> Sides<T> {
    pub fn uniform(value: T) -> Self {
        Self {
            top: value,
            right: value,
            bottom: value,
            left: value,
        }
    }

    pub fn map<U>(self, mut f: impl FnMut(T) -> U) -> Sides<U> {
        Sides {
            top: f(self.top),
            right: f(self.right),
            bottom: f(self.bottom),
            left: f(self.left),
        }
    }
}

/// The outer display type of an element.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Display {
    Block,
    Inline,
    InlineBlock,
    Flex,
    ListItem,
    None,
}

/// Positioning scheme.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Position {
    Static,
    Relative,
    Absolute,
    Fixed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TextAlign {
    Left,
    Center,
    Right,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WhiteSpace {
    Normal,
    NoWrap,
    Pre,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Visibility {
    Visible,
    Hidden,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FlexDirection {
    Row,
    RowReverse,
    Column,
    ColumnReverse,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Justify {
    Start,
    Center,
    End,
    SpaceBetween,
    SpaceAround,
    SpaceEvenly,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Align {
    Start,
    Center,
    End,
    Stretch,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BorderStyle {
    None,
    Solid,
    Dashed,
    Dotted,
}

/// Fully computed style for one element. Relative units are already resolved
/// to pixels at the element's font size.
#[derive(Clone, Debug, PartialEq)]
pub struct ComputedStyle {
    pub display: Display,
    pub position: Position,
    pub color: crate::color::Color,
    pub background_color: crate::color::Color,

    pub font_size: f32,
    pub font_weight: u16,
    pub font_family: String,
    pub italic: bool,
    pub line_height: f32,
    pub text_align: TextAlign,
    pub underline: bool,
    pub line_through: bool,
    pub letter_spacing: f32,

    pub white_space: WhiteSpace,
    pub visibility: Visibility,
    pub opacity: f32,
    pub overflow_hidden: bool,

    pub margin: Sides<Dim>,
    pub padding: Sides<Dim>,
    pub border_width: Sides<f32>,
    pub border_color: crate::color::Color,
    pub border_style: BorderStyle,
    pub border_radius: f32,

    pub width: Dim,
    pub height: Dim,
    pub min_width: Dim,
    pub min_height: Dim,
    pub max_width: Dim,
    pub max_height: Dim,

    pub top: Dim,
    pub right: Dim,
    pub bottom: Dim,
    pub left: Dim,

    pub flex_direction: FlexDirection,
    pub flex_wrap: bool,
    pub justify_content: Justify,
    pub align_items: Align,
    pub align_self: Option<Align>,
    pub gap: f32,
    pub flex_grow: f32,
    pub flex_shrink: f32,

    pub box_sizing_border: bool,

    /// Computed CSS custom properties (`--name` → value) inherited by
    /// descendants. Values are resolved before being stored.
    pub custom_properties: std::collections::HashMap<String, String>,
}

impl Default for ComputedStyle {
    fn default() -> Self {
        Self {
            display: Display::Block,
            position: Position::Static,
            color: crate::color::Color::INK,
            background_color: crate::color::Color::TRANSPARENT,
            font_size: 16.0,
            font_weight: 400,
            font_family: "sans-serif".to_string(),
            italic: false,
            line_height: 1.4,
            text_align: TextAlign::Left,
            underline: false,
            line_through: false,
            letter_spacing: 0.0,
            white_space: WhiteSpace::Normal,
            visibility: Visibility::Visible,
            opacity: 1.0,
            overflow_hidden: false,
            margin: Sides::uniform(Dim::Px(0.0)),
            padding: Sides::uniform(Dim::Px(0.0)),
            border_width: Sides::uniform(0.0),
            border_color: crate::color::Color::INK,
            border_style: BorderStyle::None,
            border_radius: 0.0,
            width: Dim::Auto,
            height: Dim::Auto,
            min_width: Dim::Auto,
            min_height: Dim::Auto,
            max_width: Dim::Auto,
            max_height: Dim::Auto,
            top: Dim::Auto,
            right: Dim::Auto,
            bottom: Dim::Auto,
            left: Dim::Auto,
            flex_direction: FlexDirection::Row,
            flex_wrap: false,
            justify_content: Justify::Start,
            align_items: Align::Stretch,
            align_self: None,
            gap: 0.0,
            flex_grow: 0.0,
            flex_shrink: 1.0,
            box_sizing_border: false,
            custom_properties: std::collections::HashMap::new(),
        }
    }
}

impl ComputedStyle {
    /// The style an element starts from before its own declarations apply:
    /// inherited properties come from the parent, the rest reset to initial
    /// values.
    pub fn inherited_from(parent: &ComputedStyle) -> Self {
        Self {
            color: parent.color,
            font_size: parent.font_size,
            font_weight: parent.font_weight,
            font_family: parent.font_family.clone(),
            italic: parent.italic,
            line_height: parent.line_height,
            text_align: parent.text_align,
            underline: parent.underline,
            line_through: parent.line_through,
            letter_spacing: parent.letter_spacing,
            white_space: parent.white_space,
            visibility: parent.visibility,
            custom_properties: parent.custom_properties.clone(),
            ..Self::default()
        }
    }

    /// True when the font family should be measured and painted with a
    /// monospace face.
    pub fn is_monospace(&self) -> bool {
        let family = self.font_family.to_ascii_lowercase();
        ["mono", "courier", "consolas", "menlo", "monaco"]
            .iter()
            .any(|needle| family.contains(needle))
    }

    pub fn is_bold(&self) -> bool {
        self.font_weight >= 600
    }
}

/// Evaluates a media query list against the viewport. Comma-separated queries
/// are alternatives; features inside one query must all match.
pub fn media_matches(query: &str, viewport: &Viewport) -> bool {
    let query = query.trim();
    if query.is_empty() {
        return true;
    }
    query.split(',').any(|part| media_query_matches(part, viewport))
}

fn media_query_matches(query: &str, viewport: &Viewport) -> bool {
    let lower = query.trim().to_ascii_lowercase();
    let (negate, rest) = match lower.strip_prefix("not ") {
        Some(rest) => (true, rest.trim()),
        None => (false, lower.as_str()),
    };
    let mut matched = true;
    // Media type before the first feature or `and`.
    let head = rest.split(" and ").next().unwrap_or("").trim();
    let head = head.split('(').next().unwrap_or("").trim();
    if !head.is_empty() {
        match head {
            "all" | "screen" => {}
            _ => matched = false,
        }
    }
    // Every parenthesised feature in the query.
    let mut rest = rest;
    while let Some(open) = rest.find('(') {
        let Some(close_rel) = rest[open..].find(')') else {
            break;
        };
        let feature = &rest[open + 1..open + close_rel];
        if !media_feature_matches(feature, viewport) {
            matched = false;
        }
        rest = &rest[open + close_rel + 1..];
    }
    if negate {
        !matched
    } else {
        matched
    }
}

fn media_feature_matches(feature: &str, viewport: &Viewport) -> bool {
    let feature = feature.trim();
    let (name, value) = match feature.split_once(':') {
        Some((name, value)) => (name.trim(), Some(value.trim())),
        None => (feature, None),
    };
    let length = |raw: &str| -> Option<f32> {
        let raw = raw.trim();
        if let Some(px) = raw.strip_suffix("px") {
            px.trim().parse::<f32>().ok()
        } else if let Some(em) = raw.strip_suffix("em") {
            em.trim().parse::<f32>().ok().map(|value| value * 16.0)
        } else if let Some(rem) = raw.strip_suffix("rem") {
            rem.trim().parse::<f32>().ok().map(|value| value * 16.0)
        } else {
            raw.parse::<f32>().ok()
        }
    };
    match name {
        "min-width" => value.and_then(length).is_some_and(|min| viewport.width >= min),
        "max-width" => value.and_then(length).is_some_and(|max| viewport.width <= max),
        "width" => value.and_then(length).is_some_and(|width| (viewport.width - width).abs() < 0.5),
        "min-height" => value.and_then(length).is_some_and(|min| viewport.height >= min),
        "max-height" => value.and_then(length).is_some_and(|max| viewport.height <= max),
        "height" => value.and_then(length).is_some_and(|height| (viewport.height - height).abs() < 0.5),
        "orientation" => match value {
            Some("portrait") => viewport.height >= viewport.width,
            Some("landscape") => viewport.width > viewport.height,
            _ => false,
        },
        "prefers-color-scheme" => match value {
            Some("dark") => viewport.prefers_dark,
            Some("light") => !viewport.prefers_dark,
            _ => false,
        },
        "prefers-reduced-motion" => !matches!(value, Some("no-preference")),
        "hover" | "any-hover" => value != Some("none"),
        "pointer" | "any-pointer" => value == Some("fine"),
        "color" => value.and_then(length).is_some(),
        "min-resolution" | "max-resolution" => false,
        "aspect-ratio" => match value.and_then(|raw| raw.split_once('/')) {
            Some((w, h)) => {
                let (w, h) = (w.trim().parse::<f32>(), h.trim().parse::<f32>());
                matches!((w, h), (Ok(w), Ok(h)) if h > 0.0 && (viewport.width / viewport.height - w / h).abs() < 0.01)
            }
            None => false,
        },
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn media_queries_use_viewport() {
        let viewport = Viewport::new(1000.0, 700.0);
        assert!(media_matches("screen", &viewport));
        assert!(media_matches("all", &viewport));
        assert!(!media_matches("print", &viewport));
        assert!(media_matches("(min-width: 800px)", &viewport));
        assert!(!media_matches("(min-width: 1200px)", &viewport));
        // 60em resolves against the 16px initial font size (960px).
        assert!(media_matches("screen and (min-width: 60em)", &viewport));
        assert!(!media_matches("screen and (max-width: 60em)", &viewport));
        assert!(media_matches("screen and (min-width: 700px) and (max-width: 1100px)", &viewport));
        assert!(!media_matches("screen and (min-width: 700px) and (max-width: 900px)", &viewport));
        assert!(media_matches("(orientation: landscape)", &viewport));
        assert!(!media_matches("(orientation: portrait)", &viewport));
        assert!(media_matches("print, screen and (min-width: 500px)", &viewport));
        assert!(!media_matches("not screen", &viewport));
    }

    #[test]
    fn colour_scheme_media_query() {
        let mut viewport = Viewport::new(800.0, 600.0);
        assert!(media_matches("(prefers-color-scheme: light)", &viewport));
        assert!(!media_matches("(prefers-color-scheme: dark)", &viewport));
        viewport.prefers_dark = true;
        assert!(media_matches("(prefers-color-scheme: dark)", &viewport));
        assert!(!media_matches("(prefers-color-scheme: light)", &viewport));
    }

    #[test]
    fn dimensions_resolve() {
        assert_eq!(Dim::Px(12.0).resolve(100.0, 0.0), 12.0);
        assert_eq!(Dim::Percent(50.0).resolve(100.0, 0.0), 50.0);
        assert_eq!(Dim::Auto.resolve(100.0, 7.0), 7.0);
        let sides = Sides::uniform(2.0).map(|value| value * 3.0);
        assert_eq!((sides.top, sides.right, sides.bottom, sides.left), (6.0, 6.0, 6.0, 6.0));
    }

    #[test]
    fn inherited_style_copies_text_properties_only() {
        let mut parent = ComputedStyle::default();
        parent.color = crate::color::Color::rgb(1, 2, 3);
        parent.font_size = 20.0;
        parent.background_color = crate::color::Color::WHITE;
        parent.border_radius = 5.0;
        let child = ComputedStyle::inherited_from(&parent);
        assert_eq!(child.color, crate::color::Color::rgb(1, 2, 3));
        assert_eq!(child.font_size, 20.0);
        assert_eq!(child.background_color, crate::color::Color::TRANSPARENT);
        assert_eq!(child.border_radius, 0.0);
    }
}
