//! The cascade and property application.

use std::collections::HashMap;

use crate::color::Color;
use crate::css::parser::{parse_declarations, tokenize, Declaration, Stylesheet};
use crate::css::selector::{matches_any, selector_matches, Selector};
use crate::css::ua::user_agent_stylesheet;
use crate::css::{
    media_matches, Align, BorderStyle, ComputedStyle, Dim, Display, FlexDirection, Justify,
    Position, Sides, TextAlign, Viewport, Visibility, WhiteSpace,
};
use crate::dom::Dom;

/// Inputs to style resolution for one document.
pub struct StyleInputs<'a> {
    pub sheets: &'a [Stylesheet],
    /// Cosmetic-filter selectors whose matching elements are hidden.
    pub hide_selectors: &'a [Selector],
    pub viewport: Viewport,
}

/// Parses an inline `style` attribute.
pub fn parse_style_attribute(text: &str) -> Vec<Declaration> {
    parse_declarations(&tokenize(text))
}

#[derive(Clone)]
struct Candidate {
    level: u8,
    spec: (u32, u32, u32),
    order: usize,
    declaration: Declaration,
}

struct ApplyContext {
    parent_font_size: f32,
    root_font_size: f32,
    viewport: Viewport,
    em_base: f32,
}

/// Computes the style of every node. Non-element nodes receive the default
/// style and are ignored by layout.
pub fn compute_styles(dom: &Dom, inputs: &StyleInputs<'_>) -> Vec<ComputedStyle> {
    let mut styles = vec![ComputedStyle::default(); dom.nodes.len()];
    let ua = user_agent_stylesheet();
    let html = dom.root_element();
    let mut root_font_size = 16.0f32;

    for node in 0..dom.nodes.len() {
        if !dom.is_element(node) {
            continue;
        }
        let is_root = Some(node) == html;
        // Walk twice over the root: the first pass learns the root font size so
        // `rem` units in the rest of the document resolve against it.
        if is_root {
            let (first, _) = compute_one(dom, node, ua, inputs, &ComputedStyle::default(), 16.0);
            root_font_size = first.font_size.max(1.0);
        }
        let parent_style = match dom.parent_element(node) {
            Some(parent) => styles[parent].clone(),
            None => ComputedStyle::default(),
        };
        let default_style = ComputedStyle::default();
        let parent = if is_root { &default_style } else { &parent_style };
        let (style, _) = compute_one(
            dom,
            node,
            ua,
            inputs,
            parent,
            if is_root { 16.0 } else { root_font_size },
        );
        styles[node] = style;
    }
    styles
}

fn collect_candidates(
    dom: &Dom,
    node: usize,
    ua: &Stylesheet,
    inputs: &StyleInputs<'_>,
) -> Vec<Candidate> {
    let mut candidates: Vec<Candidate> = Vec::new();
    for rule in &ua.rules {
        if rule.media.is_some() {
            continue;
        }
        if rule
            .selectors
            .iter()
            .any(|selector| selector_matches(selector, dom, node))
        {
            let spec = rule
                .selectors
                .iter()
                .filter(|selector| selector_matches(selector, dom, node))
                .map(Selector::specificity)
                .max()
                .unwrap_or((0, 0, 0));
            for declaration in &rule.declarations {
                candidates.push(Candidate {
                    level: if declaration.important { 5 } else { 0 },
                    spec,
                    order: rule.order,
                    declaration: declaration.clone(),
                });
            }
        }
    }
    for (sheet_index, sheet) in inputs.sheets.iter().enumerate() {
        for rule in &sheet.rules {
            if let Some(media) = &rule.media {
                if !media_matches(media, &inputs.viewport) {
                    continue;
                }
            }
            let spec = rule
                .selectors
                .iter()
                .filter(|selector| selector_matches(selector, dom, node))
                .map(Selector::specificity)
                .max();
            let Some(spec) = spec else {
                continue;
            };
            let order = sheet_index * 1_000_000 + rule.order;
            for declaration in &rule.declarations {
                candidates.push(Candidate {
                    level: if declaration.important { 3 } else { 1 },
                    spec,
                    order,
                    declaration: declaration.clone(),
                });
            }
        }
    }
    if let Some(inline) = dom.attr(node, "style") {
        for (index, declaration) in parse_style_attribute(inline).into_iter().enumerate() {
            candidates.push(Candidate {
                // Inline styles beat every stylesheet selector of the same
                // importance.
                level: if declaration.important { 4 } else { 2 },
                spec: (0, 0, 0),
                order: 100_000_000 + index,
                declaration,
            });
        }
    }
    candidates.sort_by(|a, b| {
        (a.level, a.spec, a.order)
            .cmp(&(b.level, b.spec, b.order))
    });
    candidates
}

fn compute_one(
    dom: &Dom,
    node: usize,
    ua: &Stylesheet,
    inputs: &StyleInputs<'_>,
    parent_style: &ComputedStyle,
    root_font_size: f32,
) -> (ComputedStyle, bool) {
    let mut style = ComputedStyle::inherited_from(parent_style);
    let candidates = collect_candidates(dom, node, ua, inputs);

    // Custom properties are inherited. Collect this element's declarations on
    // top of the parent's computed map, then resolve `var()` references inside
    // custom property values so descendants inherit final values.
    let mut custom: HashMap<String, String> = parent_style.custom_properties.clone();
    for candidate in &candidates {
        if candidate.declaration.name.starts_with("--") {
            custom.insert(
                candidate.declaration.name.clone(),
                candidate.declaration.value.clone(),
            );
        }
    }
    let custom_keys: Vec<String> = custom.keys().cloned().collect();
    for key in custom_keys {
        if let Some(raw) = custom.get(&key).cloned() {
            if let Some(resolved) = substitute_vars(&raw, &custom, 0) {
                custom.insert(key, resolved);
            }
        }
    }

    // Learn the element's own font size first so `em` values anywhere in the
    // block resolve against it, regardless of declaration order.
    let mut em_base = parent_style.font_size.max(1.0);
    let font_ctx = ApplyContext {
        parent_font_size: parent_style.font_size.max(1.0),
        root_font_size,
        viewport: inputs.viewport,
        em_base: parent_style.font_size.max(1.0),
    };
    for candidate in &candidates {
        let name = candidate.declaration.name.as_str();
        if name.starts_with("--") {
            continue;
        }
        let Some(value) = substitute_vars(&candidate.declaration.value, &custom, 0) else {
            continue;
        };
        match name {
            "font-size" => {
                if let Some(size) = parse_font_size(&value, parent_style.font_size.max(1.0), &font_ctx) {
                    em_base = size;
                }
            }
            "font" => {
                if let Some(parsed) = parse_font_shorthand(&value, parent_style.font_size.max(1.0), &font_ctx) {
                    em_base = parsed.size;
                }
            }
            _ => {}
        }
    }

    let ctx = ApplyContext {
        parent_font_size: parent_style.font_size.max(1.0),
        root_font_size,
        viewport: inputs.viewport,
        em_base,
    };

    for candidate in &candidates {
        let name = candidate.declaration.name.as_str();
        if name.starts_with("--") {
            continue;
        }
        let Some(value) = substitute_vars(&candidate.declaration.value, &custom, 0) else {
            continue;
        };
        apply_property(&mut style, name, &value, &ctx);
    }
    style.custom_properties = custom;

    // Percentages in font-size are relative to the parent; every other relative
    // unit has already been converted using `em_base`.
    style.font_size = style.font_size.clamp(1.0, 400.0);
    if style.border_style == BorderStyle::None {
        style.border_width = Sides::uniform(0.0);
    }
    style.border_radius = style.border_radius.clamp(0.0, 400.0);
    style.opacity = style.opacity.clamp(0.0, 1.0);

    let hidden = dom.attr(node, "hidden").is_some()
        || matches_any(inputs.hide_selectors, dom, node);
    if hidden {
        style.display = Display::None;
    }
    (style, hidden)
}

// ------------------------------------------------------------------ var()

/// Substitutes `var(--name, fallback)` references. Returns `None` when a
/// reference has no value, in which case the declaration is invalid.
fn substitute_vars(input: &str, custom: &HashMap<String, String>, depth: usize) -> Option<String> {
    if depth > 8 {
        return None;
    }
    let Some(start) = find_var(input) else {
        return Some(input.to_string());
    };
    let after = &input[start + 4..];
    let mut level = 1usize;
    let mut end = None;
    for (index, ch) in after.char_indices() {
        match ch {
            '(' => level += 1,
            ')' => {
                level -= 1;
                if level == 0 {
                    end = Some(index);
                    break;
                }
            }
            _ => {}
        }
    }
    let end = end?;
    let inner = &after[..end];
    let (name, fallback) = match inner.split_once(',') {
        Some((name, fallback)) => (name.trim(), Some(fallback.trim())),
        None => (inner.trim(), None),
    };
    let replacement = match custom.get(name) {
        Some(raw) => substitute_vars(raw, custom, depth + 1)?,
        None => match fallback {
            Some(fallback) => substitute_vars(fallback, custom, depth + 1)?,
            None => return None,
        },
    };
    let mut out = String::with_capacity(input.len());
    out.push_str(&input[..start]);
    out.push_str(&replacement);
    out.push_str(&after[end + 1..]);
    substitute_vars(&out, custom, depth + 1)
}

fn find_var(input: &str) -> Option<usize> {
    let bytes = input.as_bytes();
    if bytes.len() < 4 {
        return None;
    }
    (0..=bytes.len() - 4).find(|&index| input[index..index + 4].eq_ignore_ascii_case("var("))
}

// ------------------------------------------------------------------ units

fn split_number_unit(token: &str) -> Option<(f32, &str)> {
    let token = token.trim();
    let split = token
        .find(|ch: char| !(ch.is_ascii_digit() || matches!(ch, '.' | '+' | '-')))
        .unwrap_or(token.len());
    let number = token[..split].parse::<f32>().ok()?;
    if !number.is_finite() {
        return None;
    }
    Some((number, &token[split..]))
}

fn parse_dim(token: &str, em_base: f32, root: f32, viewport: &Viewport) -> Option<Dim> {
    let token = token.trim();
    if token.eq_ignore_ascii_case("auto") {
        return Some(Dim::Auto);
    }
    let (value, unit) = split_number_unit(token)?;
    let unit = unit.to_ascii_lowercase();
    let px = match unit.as_str() {
        "" => {
            if value == 0.0 {
                0.0
            } else {
                return None;
            }
        }
        "px" => value,
        "pt" => value * 96.0 / 72.0,
        "pc" => value * 16.0,
        "in" => value * 96.0,
        "cm" => value * 96.0 / 2.54,
        "mm" => value * 96.0 / 25.4,
        "q" => value * 96.0 / 101.6,
        "em" => value * em_base,
        "rem" => value * root,
        "ex" | "ch" => value * em_base * 0.5,
        "vw" => value * viewport.width / 100.0,
        "vh" => value * viewport.height / 100.0,
        "vmin" => value * viewport.width.min(viewport.height) / 100.0,
        "vmax" => value * viewport.width.max(viewport.height) / 100.0,
        "%" => return Some(Dim::Percent(value)),
        _ => return None,
    };
    Some(Dim::Px(px))
}

fn parse_px(token: &str, em_base: f32, ctx: &ApplyContext) -> Option<f32> {
    match parse_dim(token, em_base, ctx.root_font_size, &ctx.viewport)? {
        Dim::Px(value) => Some(value),
        Dim::Percent(percent) => Some(ctx.viewport.width * percent / 100.0),
        Dim::Auto => None,
    }
}

fn tokens_of(value: &str) -> Vec<&str> {
    value.split_whitespace().collect()
}

fn parse_sides<T: Copy>(
    tokens: &[&str],
    parse: impl Fn(&str) -> Option<T>,
) -> Option<Sides<T>> {
    match tokens {
        [a] => {
            let value = parse(a)?;
            Some(Sides::uniform(value))
        }
        [v, h] => Some(Sides {
            top: parse(v)?,
            right: parse(h)?,
            bottom: parse(v)?,
            left: parse(h)?,
        }),
        [t, h, b] => Some(Sides {
            top: parse(t)?,
            right: parse(h)?,
            bottom: parse(b)?,
            left: parse(h)?,
        }),
        [t, r, b, l] => Some(Sides {
            top: parse(t)?,
            right: parse(r)?,
            bottom: parse(b)?,
            left: parse(l)?,
        }),
        _ => None,
    }
}

fn parse_color_token(token: &str, current: Color) -> Option<Color> {
    if token.trim().eq_ignore_ascii_case("currentcolor") {
        Some(current)
    } else {
        Color::parse(token)
    }
}

fn parse_font_size(value: &str, parent_size: f32, ctx: &ApplyContext) -> Option<f32> {
    let token = value.trim();
    let keyword = match token.to_ascii_lowercase().as_str() {
        "xx-small" => Some(9.0),
        "x-small" => Some(10.0),
        "small" => Some(13.0),
        "medium" => Some(16.0),
        "large" => Some(18.0),
        "x-large" => Some(24.0),
        "xx-large" => Some(32.0),
        "xxx-large" => Some(48.0),
        "smaller" => Some(parent_size * 0.83),
        "larger" => Some(parent_size * 1.2),
        _ => None,
    };
    if let Some(size) = keyword {
        return Some(size);
    }
    let (number, unit) = split_number_unit(token)?;
    let size = match unit.to_ascii_lowercase().as_str() {
        "%" => parent_size * number / 100.0,
        "em" => parent_size * number,
        "rem" => ctx.root_font_size * number,
        "ex" | "ch" => parent_size * number * 0.5,
        "px" => number,
        "pt" => number * 96.0 / 72.0,
        "vw" => ctx.viewport.width * number / 100.0,
        "vh" => ctx.viewport.height * number / 100.0,
        _ => return None,
    };
    (size > 0.0).then_some(size)
}

struct FontShorthand {
    size: f32,
    weight: Option<u16>,
    italic: Option<bool>,
    family: Option<String>,
    line_height: Option<f32>,
}

fn parse_font_shorthand(value: &str, parent_size: f32, ctx: &ApplyContext) -> Option<FontShorthand> {
    let tokens = tokens_of(value);
    let mut italic = None;
    let mut weight = None;
    let mut index = 0usize;
    let mut size = None;
    let mut line_height = None;
    while index < tokens.len() {
        let token = tokens[index];
        let lower = token.to_ascii_lowercase();
        let (size_token, line_token) = match token.split_once('/') {
            Some((size_part, line_part)) => (size_part, Some(line_part)),
            None => (token, None),
        };
        if let Some(parsed) = parse_font_size(size_token, parent_size, ctx) {
            size = Some(parsed);
            if let Some(line_token) = line_token {
                line_height = parse_line_height_value(line_token, parsed);
            }
            index += 1;
            break;
        }
        match lower.as_str() {
            "italic" | "oblique" => italic = Some(true),
            "normal" => {}
            "bold" => weight = Some(700),
            "bolder" => weight = Some(700),
            "lighter" => weight = Some(300),
            _ => {
                if let Ok(number) = lower.parse::<f32>() {
                    if (100.0..=900.0).contains(&number) {
                        weight = Some(number as u16);
                    }
                }
            }
        }
        index += 1;
    }
    let size = size?;
    // An optional `/line-height` can also arrive as a separate token after the
    // size (for example `16px / 1.5 serif`).
    if index < tokens.len() && tokens[index] == "/" {
        index += 1;
    }
    if line_height.is_none() && index < tokens.len() {
        if let Some(parsed) = parse_line_height_value(tokens[index], size) {
            line_height = Some(parsed);
            index += 1;
        }
    }
    let family = if index < tokens.len() {
        Some(tokens[index..].join(" "))
    } else {
        None
    };
    Some(FontShorthand {
        size,
        weight,
        italic,
        family,
        line_height,
    })
}

fn parse_line_height_value(token: &str, font_size: f32) -> Option<f32> {
    let lower = token.trim().to_ascii_lowercase();
    if lower == "normal" {
        return Some(1.4);
    }
    if let Ok(number) = lower.parse::<f32>() {
        return (number > 0.0).then_some(number);
    }
    let (number, unit) = split_number_unit(&lower)?;
    match unit {
        "%" => Some(number / 100.0),
        "em" => Some(number),
        "rem" => Some(number),
        "px" => (font_size > 0.0).then_some(number / font_size),
        "pt" => (font_size > 0.0).then_some(number * 96.0 / 72.0 / font_size),
        _ => None,
    }
}

fn border_width_keyword(token: &str) -> Option<f32> {
    match token.to_ascii_lowercase().as_str() {
        "thin" => Some(1.0),
        "medium" => Some(2.0),
        "thick" => Some(4.0),
        _ => None,
    }
}

fn parse_border_style(token: &str) -> Option<BorderStyle> {
    match token.to_ascii_lowercase().as_str() {
        "none" | "hidden" => Some(BorderStyle::None),
        "solid" | "double" | "groove" | "ridge" | "inset" | "outset" => Some(BorderStyle::Solid),
        "dashed" => Some(BorderStyle::Dashed),
        "dotted" => Some(BorderStyle::Dotted),
        _ => None,
    }
}

fn apply_border_shorthand(
    tokens: &[&str],
    ctx: &ApplyContext,
    current: Color,
) -> Option<(f32, BorderStyle, Color)> {
    let mut width: Option<f32> = None;
    let mut style: Option<BorderStyle> = None;
    let mut color: Option<Color> = None;
    for token in tokens {
        if let Some(value) = border_width_keyword(token) {
            width = Some(value);
        } else if let Some(parsed_style) = parse_border_style(token) {
            style = Some(parsed_style);
        } else if let Some(parsed_color) = parse_color_token(token, current) {
            color = Some(parsed_color);
        } else if let Some(px) = parse_px(token, ctx.em_base, ctx) {
            width = Some(px.max(0.0));
        } else {
            return None;
        }
    }
    let style = style?;
    let width = if style == BorderStyle::None { 0.0 } else { width.unwrap_or(1.0) };
    Some((width, style, color.unwrap_or(current)))
}

fn parse_flex_numbers(tokens: &[&str]) -> (Option<f32>, Option<f32>) {
    // `none` and `auto` are only flex keywords when they are the entire value;
    // inside `flex: 1 0 auto` the trailing `auto` is the flex-basis.
    if tokens.len() == 1 {
        match tokens[0].to_ascii_lowercase().as_str() {
            "none" => return (Some(0.0), Some(0.0)),
            "auto" => return (Some(1.0), Some(1.0)),
            _ => {}
        }
    }
    let mut grow = None;
    let mut shrink = None;
    for token in tokens {
        let lower = token.to_ascii_lowercase();
        if let Ok(number) = lower.parse::<f32>() {
            if number >= 0.0 {
                if grow.is_none() {
                    grow = Some(number);
                } else if shrink.is_none() {
                    shrink = Some(number);
                }
            }
        }
    }
    (grow, shrink)
}

fn apply_property(style: &mut ComputedStyle, name: &str, value: &str, ctx: &ApplyContext) {
    let value = value.trim();
    if value.is_empty() {
        return;
    }
    let tokens = tokens_of(value);
    let first = tokens.first().copied().unwrap_or("");
    let dim = |token: &str| parse_dim(token, ctx.em_base, ctx.root_font_size, &ctx.viewport);
    match name {
        "display" => {
            style.display = match first.to_ascii_lowercase().as_str() {
                "none" => Display::None,
                "inline" | "contents" => Display::Inline,
                "inline-block" | "inline-flex" | "inline-grid" | "inline-table" => Display::InlineBlock,
                "flex" => Display::Flex,
                "list-item" => Display::ListItem,
                _ => Display::Block,
            };
        }
        "position" => {
            style.position = match first.to_ascii_lowercase().as_str() {
                "relative" => Position::Relative,
                "absolute" => Position::Absolute,
                "fixed" | "sticky" => Position::Fixed,
                _ => Position::Static,
            };
        }
        "color" => {
            if let Some(color) = parse_color_token(value, style.color) {
                style.color = color;
            }
        }
        "background-color" => {
            if let Some(color) = parse_color_token(value, style.color) {
                style.background_color = color;
            }
        }
        "background" => {
            // Only replace the background when the shorthand contains a colour
            // this engine understands. An unsupported colour function such as
            // `light-dark(...)` must leave the previous (e.g. UA) background
            // intact instead of resetting it to transparent.
            if let Some(color) = tokens
                .iter()
                .find_map(|token| parse_color_token(token, style.color))
            {
                style.background_color = color;
            }
        }
        "font-size" => {
            if let Some(size) = parse_font_size(value, ctx.parent_font_size, ctx) {
                style.font_size = size;
            }
        }
        "font-weight" => {
            let lower = first.to_ascii_lowercase();
            let weight = match lower.as_str() {
                "normal" => Some(400),
                "bold" | "bolder" => Some(700),
                "lighter" => Some(300),
                _ => lower.parse::<f32>().ok().map(|number| number.clamp(100.0, 900.0) as u16),
            };
            if let Some(weight) = weight {
                style.font_weight = weight;
            }
        }
        "font-family" => {
            style.font_family = value.to_string();
        }
        "font-style" => {
            style.italic = matches!(first.to_ascii_lowercase().as_str(), "italic" | "oblique");
        }
        "line-height" => {
            if let Some(multiplier) = parse_line_height_value(first, style.font_size.max(1.0)) {
                style.line_height = multiplier.clamp(0.5, 4.0);
            }
        }
        "font" => {
            if let Some(parsed) = parse_font_shorthand(value, ctx.parent_font_size, ctx) {
                style.font_size = parsed.size;
                if let Some(weight) = parsed.weight {
                    style.font_weight = weight;
                }
                if let Some(italic) = parsed.italic {
                    style.italic = italic;
                }
                if let Some(family) = parsed.family {
                    style.font_family = family;
                }
                style.line_height = parsed
                    .line_height
                    .map(|lh| lh.clamp(0.5, 4.0))
                    .unwrap_or(1.2);
            }
        }
        "text-align" => {
            style.text_align = match first.to_ascii_lowercase().as_str() {
                "center" => TextAlign::Center,
                "right" | "end" => TextAlign::Right,
                _ => TextAlign::Left,
            };
        }
        "text-decoration" | "text-decoration-line" => {
            let lower = value.to_ascii_lowercase();
            if lower == "none" {
                style.underline = false;
                style.line_through = false;
            } else {
                if lower.contains("underline") {
                    style.underline = true;
                }
                if lower.contains("line-through") {
                    style.line_through = true;
                }
            }
        }
        "letter-spacing" => {
            if first.eq_ignore_ascii_case("normal") {
                style.letter_spacing = 0.0;
            } else if let Some(px) = parse_px(first, ctx.em_base, ctx) {
                style.letter_spacing = px.clamp(-8.0, 40.0);
            }
        }
        "white-space" => {
            style.white_space = match first.to_ascii_lowercase().as_str() {
                "nowrap" => WhiteSpace::NoWrap,
                "pre" | "pre-wrap" | "pre-line" | "break-spaces" => WhiteSpace::Pre,
                _ => WhiteSpace::Normal,
            };
        }
        "visibility" => {
            style.visibility = match first.to_ascii_lowercase().as_str() {
                "hidden" | "collapse" => Visibility::Hidden,
                _ => Visibility::Visible,
            };
        }
        "opacity" => {
            if let Ok(number) = first.parse::<f32>() {
                style.opacity = number.clamp(0.0, 1.0);
            }
        }
        "overflow" | "overflow-x" | "overflow-y" => {
            style.overflow_hidden = tokens.iter().any(|token| {
                matches!(
                    token.to_ascii_lowercase().as_str(),
                    "hidden" | "clip" | "auto" | "scroll"
                )
            });
        }
        "margin" => {
            if let Some(sides) = parse_sides(&tokens, |token| dim(token).filter(|d| !d.is_auto())) {
                style.margin = sides;
            } else if let Some(sides) = parse_sides(&tokens, |token| dim(token)) {
                style.margin = sides;
            }
        }
        "margin-top" => {
            if let Some(value) = dim(first) {
                style.margin.top = value;
            }
        }
        "margin-right" => {
            if let Some(value) = dim(first) {
                style.margin.right = value;
            }
        }
        "margin-bottom" => {
            if let Some(value) = dim(first) {
                style.margin.bottom = value;
            }
        }
        "margin-left" => {
            if let Some(value) = dim(first) {
                style.margin.left = value;
            }
        }
        "padding" => {
            if let Some(sides) = parse_sides(&tokens, |token| dim(token)) {
                style.padding = sides.map(|value| if value.is_auto() { Dim::ZERO } else { value });
            }
        }
        "padding-top" => {
            if let Some(value) = dim(first) {
                style.padding.top = if value.is_auto() { Dim::ZERO } else { value };
            }
        }
        "padding-right" => {
            if let Some(value) = dim(first) {
                style.padding.right = if value.is_auto() { Dim::ZERO } else { value };
            }
        }
        "padding-bottom" => {
            if let Some(value) = dim(first) {
                style.padding.bottom = if value.is_auto() { Dim::ZERO } else { value };
            }
        }
        "padding-left" => {
            if let Some(value) = dim(first) {
                style.padding.left = if value.is_auto() { Dim::ZERO } else { value };
            }
        }
        "width" => {
            if let Some(value) = dim(first) {
                style.width = value;
            }
        }
        "height" => {
            if let Some(value) = dim(first) {
                style.height = value;
            }
        }
        "min-width" => {
            if let Some(value) = dim(first) {
                style.min_width = value;
            }
        }
        "min-height" => {
            if let Some(value) = dim(first) {
                style.min_height = value;
            }
        }
        "max-width" => {
            if let Some(value) = dim(first) {
                style.max_width = value;
            }
        }
        "max-height" => {
            if let Some(value) = dim(first) {
                style.max_height = value;
            }
        }
        "top" => {
            if let Some(value) = dim(first) {
                style.top = value;
            }
        }
        "right" => {
            if let Some(value) = dim(first) {
                style.right = value;
            }
        }
        "bottom" => {
            if let Some(value) = dim(first) {
                style.bottom = value;
            }
        }
        "left" => {
            if let Some(value) = dim(first) {
                style.left = value;
            }
        }
        "inset" => {
            if let Some(sides) = parse_sides(&tokens, |token| dim(token)) {
                style.top = sides.top;
                style.right = sides.right;
                style.bottom = sides.bottom;
                style.left = sides.left;
            }
        }
        "border" => {
            if let Some((width, border_style, color)) = apply_border_shorthand(&tokens, ctx, style.color) {
                style.border_width = Sides::uniform(width);
                style.border_style = border_style;
                style.border_color = color;
            }
        }
        "border-top" | "border-right" | "border-bottom" | "border-left" => {
            if let Some((width, border_style, color)) = apply_border_shorthand(&tokens, ctx, style.color) {
                match name {
                    "border-top" => style.border_width.top = width,
                    "border-right" => style.border_width.right = width,
                    "border-bottom" => style.border_width.bottom = width,
                    _ => style.border_width.left = width,
                }
                style.border_style = border_style;
                style.border_color = color;
            }
        }
        "border-width" => {
            let parse_width = |token: &str| -> Option<f32> {
                border_width_keyword(token).or_else(|| parse_px(token, ctx.em_base, ctx).map(|px| px.max(0.0)))
            };
            if let Some(sides) = parse_sides(&tokens, parse_width) {
                style.border_width = sides;
            }
        }
        "border-top-width" | "border-right-width" | "border-bottom-width" | "border-left-width" => {
            let width = border_width_keyword(first)
                .or_else(|| parse_px(first, ctx.em_base, ctx).map(|px| px.max(0.0)));
            if let Some(width) = width {
                match name {
                    "border-top-width" => style.border_width.top = width,
                    "border-right-width" => style.border_width.right = width,
                    "border-bottom-width" => style.border_width.bottom = width,
                    _ => style.border_width.left = width,
                }
            }
        }
        "border-style" => {
            if let Some(sides) = parse_sides(&tokens, parse_border_style) {
                let first_style = sides.top;
                style.border_style = first_style;
            }
        }
        "border-color" => {
            if let Some(sides) = parse_sides(&tokens, |token| parse_color_token(token, style.color)) {
                style.border_color = sides.top;
            }
        }
        "border-radius" => {
            if let Some(px) = parse_px(first, ctx.em_base, ctx) {
                style.border_radius = px.max(0.0);
            }
        }
        "flex-direction" => {
            style.flex_direction = match first.to_ascii_lowercase().as_str() {
                "row-reverse" => FlexDirection::RowReverse,
                "column" => FlexDirection::Column,
                "column-reverse" => FlexDirection::ColumnReverse,
                _ => FlexDirection::Row,
            };
        }
        "flex-wrap" => {
            style.flex_wrap = !matches!(first.to_ascii_lowercase().as_str(), "nowrap" | "none");
        }
        "justify-content" => {
            style.justify_content = match first.to_ascii_lowercase().as_str() {
                "center" => Justify::Center,
                "flex-end" | "end" | "right" => Justify::End,
                "space-between" => Justify::SpaceBetween,
                "space-around" => Justify::SpaceAround,
                "space-evenly" => Justify::SpaceEvenly,
                _ => Justify::Start,
            };
        }
        "align-items" => {
            style.align_items = match first.to_ascii_lowercase().as_str() {
                "center" => Align::Center,
                "flex-end" | "end" => Align::End,
                "flex-start" | "start" => Align::Start,
                _ => Align::Stretch,
            };
        }
        "align-self" => {
            style.align_self = Some(match first.to_ascii_lowercase().as_str() {
                "center" => Align::Center,
                "flex-end" | "end" => Align::End,
                "flex-start" | "start" => Align::Start,
                "auto" | "stretch" => Align::Stretch,
                _ => Align::Stretch,
            });
        }
        "gap" | "row-gap" | "column-gap" => {
            if let Some(px) = parse_px(first, ctx.em_base, ctx) {
                style.gap = px.max(0.0);
            }
        }
        "flex-grow" => {
            if let Ok(number) = first.parse::<f32>() {
                style.flex_grow = number.max(0.0);
            }
        }
        "flex-shrink" => {
            if let Ok(number) = first.parse::<f32>() {
                style.flex_shrink = number.max(0.0);
            }
        }
        "flex" => {
            let (grow, shrink) = parse_flex_numbers(&tokens);
            if let Some(grow) = grow {
                style.flex_grow = grow;
            }
            if let Some(shrink) = shrink {
                style.flex_shrink = shrink;
            }
        }
        "box-sizing" => {
            style.box_sizing_border = first.eq_ignore_ascii_case("border-box");
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::css::{parse_selector_list, Display};
    use crate::dom::Dom;

    fn styled(html: &str, css: &str, width: f32) -> (Dom, Vec<ComputedStyle>) {
        let dom = Dom::parse(html);
        let sheets = vec![Stylesheet::parse(css)];
        let inputs = StyleInputs {
            sheets: &sheets,
            hide_selectors: &[],
            viewport: Viewport::new(width, 800.0),
        };
        let styles = compute_styles(&dom, &inputs);
        (dom, styles)
    }

    #[test]
    fn user_agent_defaults_apply() {
        let (dom, styles) = styled("<h1>Title</h1><p>Body <a href='/x'>link</a></p>", "", 1000.0);
        let h1 = dom.find_first("h1").unwrap();
        let p = dom.find_first("p").unwrap();
        let a = dom.find_first("a").unwrap();
        let body = dom.body().unwrap();
        assert_eq!(styles[h1].font_size, 32.0);
        assert_eq!(styles[h1].font_weight, 700);
        assert_eq!(styles[h1].margin.top, Dim::Px(0.67 * 32.0));
        assert_eq!(styles[p].margin.top, Dim::Px(16.0));
        assert_eq!(styles[p].font_size, 16.0);
        assert_eq!(styles[a].color, Color::LINK);
        assert!(styles[a].underline);
        assert_eq!(styles[body].margin.top, Dim::Px(8.0));
        assert_eq!(styles[dom.find_first("head").unwrap()].display, Display::None);
    }

    #[test]
    fn cascade_prefers_specificity_then_order_then_important() {
        let css = "p { color: #111111; } .lead { color: #222222; } p.lead { color: #333333; } #intro { color: #444444; } p { color: #555555; }";
        let (dom, styles) = styled("<p id='intro' class='lead'>x</p><p class='lead'>y</p><p>z</p>", css, 800.0);
        let paragraphs = dom.find_all("p");
        assert_eq!(styles[paragraphs[0]].color, Color::rgb(0x44, 0x44, 0x44));
        assert_eq!(styles[paragraphs[1]].color, Color::rgb(0x33, 0x33, 0x33));
        assert_eq!(styles[paragraphs[2]].color, Color::rgb(0x55, 0x55, 0x55));

        let (dom, styles) = styled("<p id='x' class='a b'>text</p>", ".a { color: red !important; } #x { color: blue; } p { color: green !important; }", 800.0);
        let p = dom.find_first("p").unwrap();
        // `.a !important` (0,1,0) beats `p !important` (0,0,1).
        assert_eq!(styles[p].color, Color::rgb(255, 0, 0));
    }

    #[test]
    fn inline_styles_override_stylesheets_unless_important() {
        let html = "<p id='a' style='color: red'>a</p><p id='b' style='color: red'>b</p><p id='c' style='color: red !important'>c</p>";
        let css = "#a { color: blue; } #b { color: green !important; } #c { color: yellow !important; }";
        let (dom, styles) = styled(html, css, 800.0);
        let ids: Vec<usize> = ["a", "b", "c"]
            .iter()
            .map(|id| {
                dom.nodes
                    .iter()
                    .position(|node| matches!(&node.data, crate::dom::NodeData::Element(e) if e.id.as_deref() == Some(*id)))
                    .unwrap()
            })
            .collect();
        assert_eq!(styles[ids[0]].color, Color::rgb(255, 0, 0));
        assert_eq!(styles[ids[1]].color, Color::rgb(0, 128, 0));
        assert_eq!(styles[ids[2]].color, Color::rgb(255, 0, 0));
    }

    #[test]
    fn box_model_shorthands_expand() {
        let (dom, styles) = styled(
            "<div id='a'>x</div><div id='b'>y</div>",
            "#a { margin: 10px 20px 30px; padding: 1px 2px 3px 4px; border: 2px dashed #ff0000; border-radius: 6px; width: 50%; } #b { margin: 0 auto; padding: 5%; border-width: 3px; border-style: solid; border-color: #00ff00; }",
            1000.0,
        );
        let find = |id: &str| {
            dom.nodes
                .iter()
                .position(|node| matches!(&node.data, crate::dom::NodeData::Element(e) if e.id.as_deref() == Some(id)))
                .unwrap()
        };
        let a = &styles[find("a")];
        assert_eq!(a.margin.top, Dim::Px(10.0));
        assert_eq!(a.margin.right, Dim::Px(20.0));
        assert_eq!(a.margin.bottom, Dim::Px(30.0));
        assert_eq!(a.margin.left, Dim::Px(20.0));
        assert_eq!(a.padding.left, Dim::Px(4.0));
        assert_eq!(a.border_style, BorderStyle::Dashed);
        assert_eq!(a.border_width.top, 2.0);
        assert_eq!(a.border_color, Color::rgb(255, 0, 0));
        assert_eq!(a.border_radius, 6.0);
        assert_eq!(a.width, Dim::Percent(50.0));
        let b = &styles[find("b")];
        assert_eq!(b.margin.top, Dim::Px(0.0));
        assert_eq!(b.margin.left, Dim::Auto);
        assert_eq!(b.padding.top, Dim::Percent(5.0));
        assert_eq!(b.border_width.bottom, 3.0);
        assert_eq!(b.border_style, BorderStyle::Solid);
        assert_eq!(b.border_color, Color::rgb(0, 255, 0));
    }

    #[test]
    fn relative_units_and_inheritance() {
        let html = "<div id='outer'><p id='inner'>text <span>span</span></p></div>";
        let css = "html { font-size: 20px; } #outer { font-size: 1.5em; color: #336699; } #inner { font-size: 50%; padding: 1em 2rem; margin-left: 10%; } span { font-size: 0.8em; }";
        let (dom, styles) = styled(html, css, 1000.0);
        let node = |id: &str| {
            dom.nodes
                .iter()
                .position(|node| matches!(&node.data, crate::dom::NodeData::Element(e) if e.id.as_deref() == Some(id)))
                .unwrap()
        };
        let outer = &styles[node("outer")];
        let inner = &styles[node("inner")];
        let span = &styles[dom.find_first("span").unwrap()];
        assert_eq!(outer.font_size, 30.0);
        assert_eq!(inner.font_size, 15.0);
        assert_eq!(span.font_size, 12.0);
        assert_eq!(inner.padding.top, Dim::Px(15.0));
        assert_eq!(inner.padding.right, Dim::Px(40.0));
        assert_eq!(inner.margin.left, Dim::Percent(10.0));
        assert_eq!(inner.color, Color::rgb(0x33, 0x66, 0x99));
        assert_eq!(inner.background_color, Color::TRANSPARENT);
    }

    #[test]
    fn custom_properties_resolve_with_fallback() {
        let css = ":root { --ink: #102030; --accent: var(--ink); --space: 12px; } .card { color: var(--accent, red); background-color: var(--missing, rgb(1, 2, 3)); padding: var(--space); margin-top: var(--nope); } .plain { color: var(--undefined); }";
        let (dom, styles) = styled("<div class='card'>x</div><p class='plain'>y</p>", css, 800.0);
        let card = dom.find_first("div").unwrap();
        let plain = dom.find_first("p").unwrap();
        assert_eq!(styles[card].color, Color::rgb(0x10, 0x20, 0x30));
        assert_eq!(styles[card].background_color, Color::rgb(1, 2, 3));
        assert_eq!(styles[card].padding.top, Dim::Px(12.0));
        assert_eq!(styles[card].margin.top, Dim::Px(0.0));
        // Invalid at computed-value time: the declaration is dropped and the
        // inherited colour remains.
        assert_eq!(styles[plain].color, Color::INK);
    }

    #[test]
    fn media_queries_gate_rules() {
        let css = "p { color: red; } @media (min-width: 800px) { p { color: green; } } @media print { p { color: blue; } } @media (max-width: 500px) { p { font-size: 10px; } }";
        let (dom, wide) = styled("<p>x</p>", css, 1000.0);
        let p = dom.find_first("p").unwrap();
        assert_eq!(wide[p].color, Color::rgb(0, 128, 0));
        let (_, narrow) = styled("<p>x</p>", css, 400.0);
        assert_eq!(narrow[p].color, Color::rgb(255, 0, 0));
        assert_eq!(narrow[p].font_size, 10.0);
    }

    #[test]
    fn display_flex_and_position_properties() {
        let css = ".row { display: flex; flex-direction: column; justify-content: space-between; align-items: center; gap: 8px; } .item { flex: 1 0 auto; align-self: flex-end; } .hidden { display: none; } .abs { position: absolute; top: 10px; left: 20px; }";
        let (dom, styles) = styled(
            "<div class='row'><span class='item'>a</span><b class='hidden'>b</b><i class='abs'>c</i></div><p hidden>gone</p>",
            css,
            800.0,
        );
        let row = dom.find_first("div").unwrap();
        let item = dom.find_first("span").unwrap();
        let hidden = dom.find_first("b").unwrap();
        let abs = dom.find_first("i").unwrap();
        assert_eq!(styles[row].display, Display::Flex);
        assert_eq!(styles[row].flex_direction, FlexDirection::Column);
        assert_eq!(styles[row].justify_content, Justify::SpaceBetween);
        assert_eq!(styles[row].align_items, Align::Center);
        assert_eq!(styles[row].gap, 8.0);
        assert_eq!(styles[item].flex_grow, 1.0);
        assert_eq!(styles[item].flex_shrink, 0.0);
        assert_eq!(styles[item].align_self, Some(Align::End));
        assert_eq!(styles[hidden].display, Display::None);
        assert_eq!(styles[abs].position, Position::Absolute);
        assert_eq!(styles[abs].top, Dim::Px(10.0));
        assert_eq!(styles[abs].left, Dim::Px(20.0));
        let p = dom.find_first("p").unwrap();
        assert_eq!(styles[p].display, Display::None);
    }

    #[test]
    fn typography_properties_and_shorthand() {
        let css = "p { font: italic 700 18px/1.5 'Geist', sans-serif; text-align: center; text-decoration: underline line-through; white-space: pre; letter-spacing: 0.5px; } .mono { font-family: 'Geist Mono', monospace; font-weight: 500; }";
        let (dom, styles) = styled("<p>x</p><code class='mono'>y</code>", css, 800.0);
        let p = dom.find_first("p").unwrap();
        let code = dom.find_first("code").unwrap();
        assert_eq!(styles[p].font_size, 18.0);
        assert_eq!(styles[p].font_weight, 700);
        assert!(styles[p].italic);
        assert_eq!(styles[p].line_height, 1.5);
        assert!(styles[p].font_family.contains("Geist"));
        assert_eq!(styles[p].text_align, TextAlign::Center);
        assert!(styles[p].underline && styles[p].line_through);
        assert_eq!(styles[p].white_space, WhiteSpace::Pre);
        assert_eq!(styles[p].letter_spacing, 0.5);
        assert!(styles[code].is_monospace());
        assert_eq!(styles[code].font_size, 16.0 * 0.92);
        assert_eq!(styles[code].font_weight, 500);
    }

    #[test]
    fn hide_selectors_override_author_styles() {
        let dom = Dom::parse("<div class='ad-slot'>ad</div><div class='content'>ok</div>");
        let hide = parse_selector_list(".ad-slot, #missing");
        let sheets = vec![Stylesheet::parse(".ad-slot { display: flex; }")];
        let inputs = StyleInputs {
            sheets: &sheets,
            hide_selectors: &hide,
            viewport: Viewport::new(800.0, 600.0),
        };
        let styles = compute_styles(&dom, &inputs);
        let ad = dom.find_first("div").unwrap();
        let divs = dom.find_all("div");
        assert_eq!(styles[ad].display, Display::None);
        assert_ne!(styles[divs[1]].display, Display::None);
    }

    #[test]
    fn important_author_beats_ua_and_unknown_values_are_ignored() {
        let (dom, styles) = styled(
            "<p>x</p>",
            "p { color: not-a-colour; width: banana; margin: 3px banana; background: #abcdef; }",
            800.0,
        );
        let p = dom.find_first("p").unwrap();
        assert_eq!(styles[p].color, Color::INK);
        assert_eq!(styles[p].width, Dim::Auto);
        assert_eq!(styles[p].margin.top, Dim::Px(16.0));
        assert_eq!(styles[p].background_color, Color::rgb(0xab, 0xcd, 0xef));
    }

    #[test]
    fn unsupported_background_function_keeps_previous_background() {
        let (dom, styles) = styled(
            "<p>x</p>",
            "html { background: light-dark(#eee, #222); } p { background: notacolor(1); }",
            800.0,
        );
        let html = dom.root_element().unwrap();
        let p = dom.find_first("p").unwrap();
        assert_eq!(styles[html].background_color, Color::WHITE);
        assert!(styles[p].background_color.is_transparent());
    }
}
