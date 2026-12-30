//! Bold engine: pure-Rust web engine for HTML parsing, CSS cascade, layout, and sandboxed JavaScript.
//!
//! ## Crate modules
//! - `color` — RGBA colour representation and CSS colour parsing.
//! - `css` — CSS parsing, selector matching, the cascade, and user-agent stylesheet.
//! - `document` — High-level HTML/CSS/cosmetic/layout pipeline and DevTools outline.
//! - `dom` — Compact DOM built from html5ever's parse tree.
//! - `error` — Engine errors.
//! - `js` — Sandboxed `boa_engine` JavaScript runtime.
//! - `layout` — Pure-Rust display-list layout engine.

#![allow(missing_docs)]

pub mod color;
pub mod css;
pub mod document;
pub mod dom;
pub mod error;
pub mod js;
pub mod layout;

pub use color::Color;
pub use css::{compute_styles, media_matches, ComputedStyle, StyleInputs, Viewport};
pub use document::{DomOutlineRow, RenderedDocument};
pub use dom::Dom;
pub use js::{ConsoleEntry, ConsoleLevel, JsSandbox};
pub use layout::{layout_document, BoxPaint, DisplayList, ImageBox, PageMetrics, PaintItem, RuleLine, TextRun};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn module_loading_works() {
        let _color = Color::BLACK;
        let _viewport = Viewport::default();
        let _dom = Dom::parse("<html><body>test</body></html>");
        let _doc = RenderedDocument::build("<html><body><p>Bold</p></body></html>", None, Viewport::default(), &[], &[]);
    }
}
