#![no_main]

use bold_engine::{Dom, RenderedDocument, Viewport};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(html) = std::str::from_utf8(data) {
        let _ = Dom::parse(html);
        let _ = RenderedDocument::build(html, None, Viewport::default(), &[], &[]);
    }
});
