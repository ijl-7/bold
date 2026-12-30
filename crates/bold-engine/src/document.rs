//! High-level document pipeline combining parsing, CSS cascade, cosmetic
//! filtering, layout, and DevTools inspection data.

use url::Url;

use crate::css::parser::Stylesheet;
use crate::css::selector::{parse_selector_list, Selector};
use crate::css::{compute_styles, ComputedStyle, StyleInputs, Viewport};
use crate::dom::{Dom, NodeData};
use crate::layout::{layout_document, DisplayList};

/// One row of the DOM inspector tree in DevTools.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DomOutlineRow {
    pub node_id: usize,
    pub depth: usize,
    pub label: String,
    pub summary: String,
}

/// Complete processed page state ready for painting and inspection.
#[derive(Clone, Debug)]
pub struct RenderedDocument {
    pub title: String,
    pub dom: Dom,
    pub styles: Vec<ComputedStyle>,
    pub display_list: DisplayList,
    pub external_stylesheets: Vec<String>,
    pub inline_scripts: Vec<String>,
    pub external_scripts: Vec<String>,
    pub classes: Vec<String>,
    pub ids: Vec<String>,
    pub node_count: usize,
}

impl RenderedDocument {
    /// Parses HTML, extracts inline `<style>` rules and cosmetic selectors,
    /// computes the cascade, and lays out the page for `viewport`.
    pub fn build(
        html: &str,
        base_url: Option<&Url>,
        viewport: Viewport,
        extra_css: &[String],
        hide_selectors_raw: &[String],
    ) -> Self {
        let dom = Dom::parse(html);
        let title = dom.title();
        let node_count = dom.nodes.len();

        let mut sheets: Vec<Stylesheet> = Vec::new();
        for style_id in dom.find_all("style") {
            let css = dom.text_content(style_id);
            if !css.trim().is_empty() {
                sheets.push(Stylesheet::parse(&css));
            }
        }
        for css in extra_css {
            if !css.trim().is_empty() {
                sheets.push(Stylesheet::parse(css));
            }
        }

        let mut hide_selectors: Vec<Selector> = Vec::new();
        for raw in hide_selectors_raw {
            hide_selectors.extend(parse_selector_list(raw));
        }

        let styles = compute_styles(
            &dom,
            &StyleInputs {
                sheets: &sheets,
                hide_selectors: &hide_selectors,
                viewport,
            },
        );

        let display_list = layout_document(&dom, &styles, viewport, base_url);

        let mut external_stylesheets = Vec::new();
        for link_id in dom.find_all("link") {
            let rel = dom.attr(link_id, "rel").unwrap_or("").to_ascii_lowercase();
            if rel.contains("stylesheet") {
                if let Some(href) = dom.attr(link_id, "href") {
                    external_stylesheets.push(resolve_href(base_url, href));
                }
            }
        }

        let mut inline_scripts = Vec::new();
        let mut external_scripts = Vec::new();
        for script_id in dom.find_all("script") {
            if let Some(src) = dom.attr(script_id, "src") {
                external_scripts.push(resolve_href(base_url, src));
            } else {
                let code = dom.text_content(script_id);
                if !code.trim().is_empty() {
                    inline_scripts.push(code);
                }
            }
        }

        let mut classes = Vec::new();
        let mut ids = Vec::new();
        for node in &dom.nodes {
            if let NodeData::Element(el) = &node.data {
                if let Some(id) = &el.id {
                    ids.push(id.clone());
                }
                for cls in &el.classes {
                    classes.push(cls.clone());
                }
            }
        }
        classes.sort();
        classes.dedup();
        ids.sort();
        ids.dedup();

        Self {
            title,
            dom,
            styles,
            display_list,
            external_stylesheets,
            inline_scripts,
            external_scripts,
            classes,
            ids,
            node_count,
        }
    }

    /// Re-runs layout for a new viewport size without re-parsing HTML.
    pub fn relayout(&mut self, viewport: Viewport, base_url: Option<&Url>) {
        self.display_list = layout_document(&self.dom, &self.styles, viewport, base_url);
    }

    /// Builds a bounded outline of the DOM tree for the DevTools inspector.
    pub fn dom_outline(&self, max_rows: usize) -> Vec<DomOutlineRow> {
        let mut rows = Vec::new();
        self.collect_outline(0, 0, max_rows, &mut rows);
        rows
    }

    fn collect_outline(
        &self,
        node_id: usize,
        depth: usize,
        max_rows: usize,
        rows: &mut Vec<DomOutlineRow>,
    ) {
        if rows.len() >= max_rows {
            return;
        }
        let Some(node) = self.dom.node(node_id) else {
            return;
        };
        match &node.data {
            NodeData::Document => {
                for child in &node.children {
                    self.collect_outline(*child, depth, max_rows, rows);
                }
            }
            NodeData::Element(el) => {
                let mut label = format!("<{}", el.tag);
                if let Some(id) = &el.id {
                    label.push_str(&format!(" id=\"{id}\""));
                }
                if !el.classes.is_empty() {
                    label.push_str(&format!(" class=\"{}\"", el.classes.join(" ")));
                }
                label.push('>');
                let summary = self
                    .styles
                    .get(node_id)
                    .map(|s| format!("{:?} {:.0}px", s.display, s.font_size))
                    .unwrap_or_default();
                rows.push(DomOutlineRow {
                    node_id,
                    depth,
                    label,
                    summary,
                });
                for child in &node.children {
                    self.collect_outline(*child, depth + 1, max_rows, rows);
                }
            }
            NodeData::Text(text) => {
                let trimmed = text.trim();
                if !trimmed.is_empty() {
                    let preview: String = trimmed.chars().take(60).collect();
                    rows.push(DomOutlineRow {
                        node_id,
                        depth,
                        label: format!("\"{preview}\""),
                        summary: "text".to_string(),
                    });
                }
            }
            NodeData::Comment(_) | NodeData::Doctype(_) => {}
        }
    }

    /// Formats computed style properties for a selected DOM node in DevTools.
    pub fn computed_style_pairs(&self, node_id: usize) -> Vec<(String, String)> {
        let Some(s) = self.styles.get(node_id) else {
            return Vec::new();
        };
        vec![
            ("display".to_string(), format!("{:?}", s.display)),
            ("position".to_string(), format!("{:?}", s.position)),
            ("color".to_string(), format!("rgba({},{},{},{})", s.color.r, s.color.g, s.color.b, s.color.a)),
            (
                "background-color".to_string(),
                format!(
                    "rgba({},{},{},{})",
                    s.background_color.r, s.background_color.g, s.background_color.b, s.background_color.a
                ),
            ),
            ("font-size".to_string(), format!("{:.1}px", s.font_size)),
            ("font-weight".to_string(), s.font_weight.to_string()),
            ("font-family".to_string(), s.font_family.clone()),
            ("line-height".to_string(), format!("{:.2}", s.line_height)),
            ("opacity".to_string(), format!("{:.2}", s.opacity)),
            ("border-radius".to_string(), format!("{:.1}px", s.border_radius)),
            ("text-align".to_string(), format!("{:?}", s.text_align)),
            ("visibility".to_string(), format!("{:?}", s.visibility)),
        ]
    }
}

fn resolve_href(base: Option<&Url>, raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some(base) = base {
        if let Ok(joined) = base.join(trimmed) {
            return joined.to_string();
        }
    }
    trimmed.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_outline_and_extracts_resources() {
        let html = r#"<!doctype html>
            <html>
              <head>
                <title>Test Page</title>
                <link rel="stylesheet" href="/app.css">
                <style>.hidden-ad { display: none; }</style>
                <script src="https://tracker.example/x.js"></script>
              </head>
              <body>
                <h1 id="hero" class="title">Hello Bold</h1>
                <div class="hidden-ad">Ad</div>
              </body>
            </html>"#;
        let base = Url::parse("https://example.com/").unwrap();
        let doc = RenderedDocument::build(html, Some(&base), Viewport::default(), &[], &[]);
        assert_eq!(doc.title, "Test Page");
        assert_eq!(doc.external_stylesheets, vec!["https://example.com/app.css"]);
        assert_eq!(doc.external_scripts, vec!["https://tracker.example/x.js"]);
        assert!(doc.classes.contains(&"title".to_string()));
        assert!(doc.ids.contains(&"hero".to_string()));
        assert!(!doc.dom_outline(50).is_empty());
    }
}
