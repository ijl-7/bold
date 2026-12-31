#![no_main]

use bold_engine::{RenderedDocument, Viewport};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(css) = std::str::from_utf8(data) {
        let html = format!("<html><head><style>{css}</style></head><body><div class=\"a\" id=\"b\"><p>Bold</p></div></body></html>");
        let _ = RenderedDocument::build(&html, None, Viewport::default(), &[], &[]);
    }
});
