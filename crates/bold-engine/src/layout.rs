//! Pure-Rust layout and display-list generation for Bold.
//!
//! Walks the parsed [`Dom`] together with its [`ComputedStyle`] table and
//! emits flat, viewport-positioned paint commands that `bold-ui` renders with
//! `egui::Painter`. Every coordinate is in logical CSS pixels.

use serde::{Deserialize, Serialize};
use url::Url;

use crate::color::Color;
use crate::css::{
    BorderStyle, ComputedStyle, Display, FlexDirection, TextAlign, Viewport, Visibility, WhiteSpace,
};
use crate::dom::{collapse_whitespace, Dom, NodeData};

/// Maximum number of paint items emitted for a single document.
pub const MAX_PAINT_ITEMS: usize = 25_000;

/// A single positioned paint primitive produced by layout.
#[derive(Clone, Debug, PartialEq)]
pub enum PaintItem {
    /// Filled or bordered rectangle (backgrounds, cards, borders, code blocks).
    Box(BoxPaint),
    /// A wrapped run of text, optionally clickable as a hyperlink.
    Text(TextRun),
    /// Placeholder or resolved image region.
    Image(ImageBox),
    /// Horizontal rule (`<hr>`).
    Rule(RuleLine),
}

/// Filled/bordered rectangle geometry.
#[derive(Clone, Debug, PartialEq)]
pub struct BoxPaint {
    pub x: f32,
    pub y: f32,
    pub width: f32,
    pub height: f32,
    pub background: Color,
    pub border_color: Color,
    pub border_width: f32,
    pub border_radius: f32,
    pub opacity: f32,
}

/// A single positioned line of text.
#[derive(Clone, Debug, PartialEq)]
pub struct TextRun {
    pub x: f32,
    pub y: f32,
    pub max_width: f32,
    pub text: String,
    pub color: Color,
    pub font_size: f32,
    pub bold: bool,
    pub italic: bool,
    pub monospace: bool,
    pub underline: bool,
    pub line_through: bool,
    pub href: Option<String>,
    pub node_id: usize,
}

/// A positioned image box with its resolved URL and alt text.
#[derive(Clone, Debug, PartialEq)]
pub struct ImageBox {
    pub x: f32,
    pub y: f32,
    pub width: f32,
    pub height: f32,
    pub url: String,
    pub alt: String,
    pub node_id: usize,
}

/// A horizontal divider line.
#[derive(Clone, Debug, PartialEq)]
pub struct RuleLine {
    pub x: f32,
    pub y: f32,
    pub width: f32,
    pub color: Color,
}

/// Summary statistics for a laid-out page.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct PageMetrics {
    pub content_width: f32,
    pub content_height: f32,
    pub box_count: usize,
    pub text_run_count: usize,
    pub link_count: usize,
    pub image_count: usize,
}

/// Complete display list for rendering a document in a viewport.
#[derive(Clone, Debug, Default)]
pub struct DisplayList {
    pub background: Color,
    pub items: Vec<PaintItem>,
    pub metrics: PageMetrics,
}

impl DisplayList {
    /// Finds the hyperlink target at the given document coordinate, if any.
    pub fn hit_test_link(&self, x: f32, y: f32) -> Option<&str> {
        for item in self.items.iter().rev() {
            if let PaintItem::Text(run) = item {
                if let Some(href) = run.href.as_deref() {
                    let approx_w = approx_text_width(&run.text, run.font_size, run.monospace)
                        .max(24.0)
                        .min(run.max_width.max(24.0));
                    let h = (run.font_size * 1.45).max(16.0);
                    if x >= run.x && x <= run.x + approx_w && y >= run.y && y <= run.y + h {
                        return Some(href);
                    }
                }
            }
        }
        None
    }
}

struct LayoutBuilder<'a> {
    dom: &'a Dom,
    styles: &'a [ComputedStyle],
    viewport: Viewport,
    base_url: Option<&'a Url>,
    items: Vec<PaintItem>,
    metrics: PageMetrics,
    max_y: f32,
}

/// Computes a flat display list for `dom` using `styles` and `viewport`.
pub fn layout_document(
    dom: &Dom,
    styles: &[ComputedStyle],
    viewport: Viewport,
    base_url: Option<&Url>,
) -> DisplayList {
    // Canvas background propagation (CSS Backgrounds §2.11.2): the root
    // element's background paints the canvas; only when it is transparent does
    // the body's background propagate. Falling back to the body first made
    // unstyled pages render dark-on-dark under a dark UI theme.
    let opaque_bg = |id: Option<usize>| {
        id.and_then(|id| styles.get(id))
            .map(|s| s.background_color)
            .filter(|c| !c.is_transparent())
    };
    let background = opaque_bg(dom.root_element())
        .or_else(|| opaque_bg(dom.body()))
        .unwrap_or_else(|| {
            if viewport.prefers_dark {
                Color::rgb(20, 20, 21)
            } else {
                Color::WHITE
            }
        });

    let mut builder = LayoutBuilder {
        dom,
        styles,
        viewport,
        base_url,
        items: Vec::new(),
        metrics: PageMetrics {
            content_width: viewport.width,
            ..PageMetrics::default()
        },
        max_y: 0.0,
    };

    let content_x = 0.0;
    let content_w = viewport.width.max(120.0);
    if let Some(body) = dom.body().or_else(|| dom.root_element()) {
        let mut y = 0.0;
        builder.layout_block(body, content_x, content_w, &mut y, None, 0);
        builder.max_y = builder.max_y.max(y);
    }

    // The canvas always fills at least the whole viewport so the page
    // background extends below short documents.
    builder.metrics.content_height = builder.max_y.max(viewport.height);
    DisplayList {
        background,
        items: builder.items,
        metrics: builder.metrics,
    }
}

impl<'a> LayoutBuilder<'a> {
    fn style(&self, id: usize) -> &ComputedStyle {
        self.styles.get(id).unwrap_or_else(|| &self.styles[0])
    }

    fn resolve_url(&self, raw: &str) -> String {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return String::new();
        }
        if let Some(base) = self.base_url {
            if let Ok(joined) = base.join(trimmed) {
                return joined.to_string();
            }
        }
        trimmed.to_string()
    }

    fn can_emit(&self) -> bool {
        self.items.len() < MAX_PAINT_ITEMS
    }

    fn layout_block(
        &mut self,
        node_id: usize,
        avail_x: f32,
        avail_w: f32,
        cursor_y: &mut f32,
        active_href: Option<&str>,
        list_depth: usize,
    ) {
        if !self.can_emit() || avail_w <= 4.0 {
            return;
        }
        let Some(node) = self.dom.node(node_id) else {
            return;
        };
        let style = self.style(node_id).clone();

        if matches!(style.display, Display::None) || matches!(style.visibility, Visibility::Hidden) {
            return;
        }

        let tag = match &node.data {
            NodeData::Element(el) => el.tag.as_str(),
            NodeData::Document => {
                for child in &node.children {
                    self.layout_block(*child, avail_x, avail_w, cursor_y, active_href, list_depth);
                }
                return;
            }
            NodeData::Text(text) => {
                self.emit_text_block(
                    text,
                    avail_x,
                    avail_w,
                    cursor_y,
                    &style,
                    active_href,
                    node_id,
                );
                return;
            }
            NodeData::Comment(_) | NodeData::Doctype(_) => return,
        };

        if matches!(
            tag,
            "head" | "script" | "style" | "meta" | "link" | "title" | "noscript" | "template" | "svg"
        ) {
            return;
        }

        let link_owned: Option<String> = if tag == "a" {
            self.dom
                .attr(node_id, "href")
                .map(|raw_href| self.resolve_url(raw_href))
                .filter(|resolved| !resolved.is_empty())
        } else {
            None
        };
        if link_owned.is_some() {
            self.metrics.link_count += 1;
        }
        let next_href = link_owned.as_deref().or(active_href);

        if tag == "hr" {
            *cursor_y += 10.0;
            self.items.push(PaintItem::Rule(RuleLine {
                x: avail_x,
                y: *cursor_y,
                width: avail_w,
                color: if style.background_color.is_transparent() {
                    Color::rgb(120, 120, 128)
                } else {
                    style.background_color
                },
            }));
            *cursor_y += 10.0;
            self.max_y = self.max_y.max(*cursor_y);
            return;
        }

        if tag == "br" {
            *cursor_y += style.font_size * style.line_height.max(1.2);
            return;
        }

        if tag == "img" {
            let src = self.dom.attr(node_id, "src").unwrap_or("");
            let alt = self.dom.attr(node_id, "alt").unwrap_or("").to_string();
            let resolved = self.resolve_url(src);
            let w = self
                .dom
                .attr(node_id, "width")
                .and_then(|v| v.trim_end_matches("px").parse::<f32>().ok())
                .unwrap_or_else(|| avail_w.min(320.0))
                .clamp(16.0, avail_w.max(16.0));
            let h = self
                .dom
                .attr(node_id, "height")
                .and_then(|v| v.trim_end_matches("px").parse::<f32>().ok())
                .unwrap_or(180.0)
                .clamp(16.0, 600.0);
            self.items.push(PaintItem::Image(ImageBox {
                x: avail_x,
                y: *cursor_y + 4.0,
                width: w,
                height: h,
                url: resolved,
                alt,
                node_id,
            }));
            self.metrics.image_count += 1;
            *cursor_y += h + 10.0;
            self.max_y = self.max_y.max(*cursor_y);
            return;
        }

        let mt = style.margin.top.resolve(avail_w, 0.0).clamp(0.0, 96.0);
        let mr_explicit = style.margin.right.resolve(avail_w, 0.0).clamp(0.0, 120.0);
        let mb = style.margin.bottom.resolve(avail_w, 0.0).clamp(0.0, 96.0);
        let ml_explicit = style.margin.left.resolve(avail_w, 0.0).clamp(0.0, 120.0);

        let pt = style.padding.top.resolve(avail_w, 0.0).clamp(0.0, 64.0);
        let pr = style.padding.right.resolve(avail_w, 0.0).clamp(0.0, 64.0);
        let pb = style.padding.bottom.resolve(avail_w, 0.0).clamp(0.0, 64.0);
        let pl = style.padding.left.resolve(avail_w, 0.0).clamp(0.0, 64.0);

        let max_w_resolved = style
            .max_width
            .resolve(avail_w, avail_w)
            .clamp(40.0, avail_w);
        let width_resolved = style
            .width
            .resolve(avail_w, (avail_w - ml_explicit - mr_explicit).max(40.0))
            .min(max_w_resolved)
            .max(40.0);

        // `margin-left/right: auto` on a block with a constrained width
        // absorbs the leftover horizontal space (e.g. `max-width: 26em;
        // margin: auto` centers the body).
        let leftover = (avail_w - width_resolved - ml_explicit - mr_explicit).max(0.0);
        let (ml, mr) = match (
            style.margin.left.is_auto(),
            style.margin.right.is_auto(),
        ) {
            (true, true) => (
                ml_explicit + leftover * 0.5,
                mr_explicit + leftover * 0.5,
            ),
            (true, false) => (ml_explicit + leftover, mr_explicit),
            (false, true) => (ml_explicit, mr_explicit + leftover),
            (false, false) => (ml_explicit, mr_explicit),
        };

        let box_x = avail_x + ml;
        let box_w = width_resolved.min((avail_w - ml - mr).max(40.0));
        let box_top = *cursor_y + mt;
        let box_index = if !style.background_color.is_transparent()
            || (style.border_style != BorderStyle::None && style.border_width.top > 0.0)
        {
            let idx = self.items.len();
            self.items.push(PaintItem::Box(BoxPaint {
                x: box_x,
                y: box_top,
                width: box_w,
                height: 0.0,
                background: style.background_color,
                border_color: style.border_color,
                border_width: style.border_width.top.max(0.0),
                border_radius: style.border_radius.clamp(0.0, 32.0),
                opacity: style.opacity,
            }));
            self.metrics.box_count += 1;
            Some(idx)
        } else {
            None
        };

        let bullet_offset = if tag == "li" { 18.0 } else { 0.0 };
        let inner_x = box_x + pl + bullet_offset;
        let inner_w = (box_w - pl - pr - bullet_offset).max(32.0);
        let mut inner_y = box_top + pt;

        if tag == "li" && self.can_emit() {
            self.items.push(PaintItem::Text(TextRun {
                x: box_x + pl + 4.0,
                y: inner_y,
                max_width: 14.0,
                text: "•".to_string(),
                color: style.color,
                font_size: style.font_size,
                bold: true,
                italic: false,
                monospace: false,
                underline: false,
                line_through: false,
                href: None,
                node_id,
            }));
            self.metrics.text_run_count += 1;
        }

        let next_list_depth = if matches!(tag, "ul" | "ol") {
            list_depth + 1
        } else {
            list_depth
        };

        // Horizontal flex row support.
        if style.display == Display::Flex
            && matches!(style.flex_direction, FlexDirection::Row | FlexDirection::RowReverse)
        {
            let children: Vec<usize> = node
                .children
                .iter()
                .copied()
                .filter(|&cid| {
                    self.dom.is_element(cid)
                        && !matches!(self.style(cid).display, Display::None)
                })
                .collect();
            if !children.is_empty() {
                let gap = style.gap.clamp(0.0, 48.0);
                let count = children.len() as f32;
                let cell_w = ((inner_w - gap * (count - 1.0)) / count).max(40.0);
                let mut row_max_y = inner_y;
                for (i, cid) in children.iter().enumerate() {
                    let mut child_y = inner_y;
                    let child_x = inner_x + i as f32 * (cell_w + gap);
                    self.layout_block(*cid, child_x, cell_w, &mut child_y, next_href, next_list_depth);
                    row_max_y = row_max_y.max(child_y);
                }
                inner_y = row_max_y;
            }
        } else {
            // Collect consecutive inline/text children into one paragraph flow so
            // text alongside <a>/<b>/<code> stays on readable lines.
            let mut inline_buf: Vec<InlinePiece> = Vec::new();
            let children = node.children.clone();
            for child_id in children {
                let Some(child_node) = self.dom.node(child_id) else {
                    continue;
                };
                match &child_node.data {
                    NodeData::Text(text) => {
                        let rendered = if style.white_space == WhiteSpace::Pre {
                            text.clone()
                        } else {
                            collapse_whitespace(text)
                        };
                        if !rendered.is_empty() {
                            inline_buf.push(InlinePiece {
                                text: rendered,
                                style: style.clone(),
                                href: next_href.map(str::to_string),
                                node_id: child_id,
                            });
                        }
                    }
                    NodeData::Element(el) => {
                        let child_style = self.style(child_id).clone();
                        if matches!(child_style.display, Display::None)
                            || matches!(
                                el.tag.as_str(),
                                "head" | "script" | "style" | "meta" | "link" | "title" | "noscript" | "template" | "svg"
                            )
                        {
                            continue;
                        }
                        if matches!(child_style.display, Display::Inline | Display::InlineBlock)
                            && !matches!(el.tag.as_str(), "img" | "br" | "hr")
                        {
                            let href = if el.tag == "a" {
                                let raw = self.dom.attr(child_id, "href").map(str::to_string);
                                let resolved = raw
                                    .map(|h| self.resolve_url(&h))
                                    .filter(|h| !h.is_empty());
                                if resolved.is_some() {
                                    self.metrics.link_count += 1;
                                }
                                resolved.or_else(|| next_href.map(str::to_string))
                            } else {
                                next_href.map(str::to_string)
                            };
                            let text = self.dom.text_content(child_id);
                            let rendered = if child_style.white_space == WhiteSpace::Pre {
                                text
                            } else {
                                collapse_whitespace(&text)
                            };
                            if !rendered.is_empty() {
                                inline_buf.push(InlinePiece {
                                    text: rendered,
                                    style: child_style,
                                    href,
                                    node_id: child_id,
                                });
                            }
                        } else {
                            self.flush_inline(&mut inline_buf, inner_x, inner_w, &mut inner_y, style.text_align);
                            self.layout_block(
                                child_id,
                                inner_x,
                                inner_w,
                                &mut inner_y,
                                next_href,
                                next_list_depth,
                            );
                        }
                    }
                    NodeData::Comment(_) | NodeData::Doctype(_) | NodeData::Document => {}
                }
            }
            self.flush_inline(&mut inline_buf, inner_x, inner_w, &mut inner_y, style.text_align);
        }

        let content_h = (inner_y - box_top) + pb;
        let min_h = style.height.resolve(self.viewport.height, 0.0).max(0.0);
        let box_h = content_h.max(min_h);

        if let Some(idx) = box_index {
            if let PaintItem::Box(ref mut paint) = self.items[idx] {
                paint.height = box_h;
            }
        }

        *cursor_y = box_top + box_h + mb;
        self.max_y = self.max_y.max(*cursor_y);
    }

    fn emit_text_block(
        &mut self,
        raw: &str,
        x: f32,
        max_w: f32,
        cursor_y: &mut f32,
        style: &ComputedStyle,
        href: Option<&str>,
        node_id: usize,
    ) {
        let text = if style.white_space == WhiteSpace::Pre {
            raw.to_string()
        } else {
            collapse_whitespace(raw)
        };
        if text.is_empty() {
            return;
        }
        let line_h = (style.font_size * style.line_height.max(1.2)).max(14.0);
        for line in wrap_text(&text, max_w, style.font_size, style.is_monospace(), style.white_space == WhiteSpace::Pre) {
            if !self.can_emit() {
                break;
            }
            let draw_x = match style.text_align {
                TextAlign::Left => x,
                TextAlign::Center => {
                    let w = approx_text_width(&line, style.font_size, style.is_monospace());
                    x + ((max_w - w) * 0.5).max(0.0)
                }
                TextAlign::Right => {
                    let w = approx_text_width(&line, style.font_size, style.is_monospace());
                    x + (max_w - w).max(0.0)
                }
            };
            self.items.push(PaintItem::Text(TextRun {
                x: draw_x,
                y: *cursor_y,
                max_width: max_w,
                text: line,
                color: style.color,
                font_size: style.font_size,
                bold: style.is_bold(),
                italic: style.italic,
                monospace: style.is_monospace(),
                underline: style.underline,
                line_through: style.line_through,
                href: href.map(str::to_string),
                node_id,
            }));
            self.metrics.text_run_count += 1;
            *cursor_y += line_h;
        }
        self.max_y = self.max_y.max(*cursor_y);
    }

    fn flush_inline(
        &mut self,
        buf: &mut Vec<InlinePiece>,
        x: f32,
        max_w: f32,
        cursor_y: &mut f32,
        align: TextAlign,
    ) {
        if buf.is_empty() {
            return;
        }
        let pieces = std::mem::take(buf);
        let mut line_x = x;
        let mut line_h = 0.0f32;
        let mut line_start_idx = self.items.len();

        for piece in pieces {
            let piece_lh = (piece.style.font_size * piece.style.line_height.max(1.2)).max(14.0);
            let is_pre = piece.style.white_space == WhiteSpace::Pre;
            let mono = piece.style.is_monospace();

            if is_pre {
                for raw_line in piece.text.split('\n') {
                    if line_x > x {
                        *cursor_y += line_h.max(piece_lh);
                        line_x = x;
                        line_h = 0.0;
                    }
                    if self.can_emit() {
                        self.items.push(PaintItem::Text(TextRun {
                            x: line_x,
                            y: *cursor_y,
                            max_width: max_w,
                            text: raw_line.to_string(),
                            color: piece.style.color,
                            font_size: piece.style.font_size,
                            bold: piece.style.is_bold(),
                            italic: piece.style.italic,
                            monospace: mono,
                            underline: piece.style.underline,
                            line_through: piece.style.line_through,
                            href: piece.href.clone(),
                            node_id: piece.node_id,
                        }));
                        self.metrics.text_run_count += 1;
                    }
                    *cursor_y += piece_lh;
                    line_start_idx = self.items.len();
                }
                continue;
            }

            let words: Vec<&str> = piece.text.split_whitespace().collect();
            let mut current = String::new();
            for word in words {
                let candidate = if current.is_empty() {
                    word.to_string()
                } else {
                    format!("{current} {word}")
                };
                let cand_w = approx_text_width(&candidate, piece.style.font_size, mono);
                let rem_w = (x + max_w - line_x).max(24.0);

                if !current.is_empty() && cand_w > rem_w {
                    let flush_w = approx_text_width(&current, piece.style.font_size, mono);
                    if self.can_emit() {
                        self.items.push(PaintItem::Text(TextRun {
                            x: line_x,
                            y: *cursor_y,
                            max_width: rem_w,
                            text: std::mem::take(&mut current),
                            color: piece.style.color,
                            font_size: piece.style.font_size,
                            bold: piece.style.is_bold(),
                            italic: piece.style.italic,
                            monospace: mono,
                            underline: piece.style.underline,
                            line_through: piece.style.line_through,
                            href: piece.href.clone(),
                            node_id: piece.node_id,
                        }));
                        self.metrics.text_run_count += 1;
                    }
                    line_h = line_h.max(piece_lh);
                    apply_line_align(&mut self.items[line_start_idx..], x, max_w, line_x + flush_w - x, align);
                    *cursor_y += line_h;
                    line_x = x;
                    line_h = 0.0;
                    line_start_idx = self.items.len();
                    current.push_str(word);
                } else {
                    current = candidate;
                }
            }
            if !current.is_empty() {
                let w = approx_text_width(&current, piece.style.font_size, mono);
                if self.can_emit() {
                    self.items.push(PaintItem::Text(TextRun {
                        x: line_x,
                        y: *cursor_y,
                        max_width: (x + max_w - line_x).max(24.0),
                        text: current,
                        color: piece.style.color,
                        font_size: piece.style.font_size,
                        bold: piece.style.is_bold(),
                        italic: piece.style.italic,
                        monospace: mono,
                        underline: piece.style.underline,
                        line_through: piece.style.line_through,
                        href: piece.href.clone(),
                        node_id: piece.node_id,
                    }));
                    self.metrics.text_run_count += 1;
                }
                line_x += w + piece.style.font_size * 0.28;
                line_h = line_h.max(piece_lh);
            }
        }

        if line_h > 0.0 {
            apply_line_align(&mut self.items[line_start_idx..], x, max_w, (line_x - x).min(max_w), align);
            *cursor_y += line_h;
        }
        self.max_y = self.max_y.max(*cursor_y);
    }
}

struct InlinePiece {
    text: String,
    style: ComputedStyle,
    href: Option<String>,
    node_id: usize,
}

fn apply_line_align(slice: &mut [PaintItem], x: f32, max_w: f32, used_w: f32, align: TextAlign) {
    let shift = match align {
        TextAlign::Left => 0.0,
        TextAlign::Center => ((max_w - used_w) * 0.5).max(0.0),
        TextAlign::Right => (max_w - used_w).max(0.0),
    };
    if shift <= 0.5 {
        return;
    }
    let _ = x;
    for item in slice {
        if let PaintItem::Text(run) = item {
            run.x += shift;
        }
    }
}

/// Conservative character-width estimate used by layout before GPU shaping.
pub fn approx_text_width(text: &str, font_size: f32, monospace: bool) -> f32 {
    let factor = if monospace { 0.60 } else { 0.51 };
    text.chars().count() as f32 * font_size * factor
}

/// Word-wraps `text` into lines fitting inside `max_width` logical pixels.
pub fn wrap_text(text: &str, max_width: f32, font_size: f32, monospace: bool, preserve_newlines: bool) -> Vec<String> {
    if preserve_newlines {
        return text.split('\n').map(str::to_string).collect();
    }
    let mut lines = Vec::new();
    let mut current = String::new();
    for word in text.split_whitespace() {
        let next = if current.is_empty() {
            word.to_string()
        } else {
            format!("{current} {word}")
        };
        if !current.is_empty() && approx_text_width(&next, font_size, monospace) > max_width {
            lines.push(std::mem::take(&mut current));
            current.push_str(word);
        } else {
            current = next;
        }
    }
    if !current.is_empty() {
        lines.push(current);
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::css::{compute_styles, StyleInputs};

    #[test]
    fn lays_out_headings_paragraphs_and_links() {
        let dom = Dom::parse(
            "<html><body><h1>Bold</h1><p>Read <a href=\"/docs\">docs</a> now.</p></body></html>",
        );
        let viewport = Viewport::new(800.0, 600.0);
        let styles = compute_styles(
            &dom,
            &StyleInputs {
                sheets: &[],
                hide_selectors: &[],
                viewport,
            },
        );
        let base = Url::parse("https://example.com/start/").unwrap();
        let list = layout_document(&dom, &styles, viewport, Some(&base));
        assert!(list.metrics.text_run_count >= 2);
        assert_eq!(list.metrics.link_count, 1);
        assert!(list.metrics.content_height > 0.0);
        let has_resolved = list.items.iter().any(|item| match item {
            PaintItem::Text(run) => run.href.as_deref() == Some("https://example.com/docs"),
            _ => false,
        });
        assert!(has_resolved, "relative href should resolve against base URL");
    }

    #[test]
    fn canvas_background_follows_root_then_body() {
        let viewport = Viewport {
            prefers_dark: true,
            ..Viewport::new(800.0, 600.0)
        };
        let dom = Dom::parse("<html><body><p>Hello</p></body></html>");
        let styles = compute_styles(
            &dom,
            &StyleInputs {
                sheets: &[],
                hide_selectors: &[],
                viewport,
            },
        );
        let list = layout_document(&dom, &styles, viewport, None);
        assert_eq!(list.background, Color::WHITE);
        let text_dark = list.items.iter().any(|item| match item {
            PaintItem::Text(run) => run.text.contains("Hello") && run.color.r < 80 && run.color.g < 80,
            _ => false,
        });
        assert!(text_dark, "unstyled body text should stay dark on the white canvas");

        // With a transparent root background the body background reaches the canvas.
        let dom = Dom::parse(
            "<html><head><style>html{background:transparent}body{background:#102030}</style></head><body>x</body></html>",
        );
        let sheets = crate::css::parser::Stylesheet::parse(
            "html{background:transparent}body{background:#102030}",
        );
        let styles = compute_styles(
            &dom,
            &StyleInputs {
                sheets: &[sheets],
                hide_selectors: &[],
                viewport,
            },
        );
        let list = layout_document(&dom, &styles, viewport, None);
        assert_eq!(list.background, Color::rgb(0x10, 0x20, 0x30));
    }

    #[test]
    fn auto_margins_center_a_max_width_block() {
        let dom = Dom::parse(
            "<html><body><p id='x'>Centered</p></body></html>",
        );
        let viewport = Viewport::new(800.0, 600.0);
        let sheet = crate::css::parser::Stylesheet::parse(
            "body { max-width: 400px; margin: auto; background: #123456; }",
        );
        let styles = compute_styles(
            &dom,
            &StyleInputs {
                sheets: &[sheet],
                hide_selectors: &[],
                viewport,
            },
        );
        let list = layout_document(&dom, &styles, viewport, None);
        let body_box = list.items.iter().find_map(|item| match item {
            PaintItem::Box(b) if b.background == Color::rgb(0x12, 0x34, 0x56) => Some(b.clone()),
            _ => None,
        });
        let body_box = body_box.expect("body background box");
        assert!((body_box.x - 200.0).abs() < 0.5, "x was {}", body_box.x);
        assert!((body_box.width - 400.0).abs() < 0.5, "width was {}", body_box.width);
        assert!(list.metrics.content_height >= 600.0);
    }

    #[test]
    fn hit_test_finds_link() {
        let list = DisplayList {
            background: Color::WHITE,
            items: vec![PaintItem::Text(TextRun {
                x: 10.0,
                y: 20.0,
                max_width: 200.0,
                text: "Click me".to_string(),
                color: Color::LINK,
                font_size: 16.0,
                bold: false,
                italic: false,
                monospace: false,
                underline: true,
                line_through: false,
                href: Some("https://example.org/".to_string()),
                node_id: 1,
            })],
            metrics: PageMetrics::default(),
        };
        assert_eq!(list.hit_test_link(20.0, 26.0), Some("https://example.org/"));
        assert_eq!(list.hit_test_link(400.0, 400.0), None);
    }
}
