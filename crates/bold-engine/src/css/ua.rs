//! The user-agent stylesheet: sensible defaults for unstyled HTML.

use std::sync::OnceLock;

use crate::css::parser::Stylesheet;

const UA_CSS: &str = r#"
html { display: block; color: #1a1a1c; background-color: #ffffff; font-family: sans-serif; font-size: 16px; line-height: 1.45; }
head, title, meta, link, style, script, template, noscript, base, param, source, track, datalist { display: none; }
body { display: block; margin: 8px; }
div, section, article, main, header, footer, nav, aside, figure, figcaption, address, details, summary, form, fieldset, legend, dl, dt, dd, center, dialog, search { display: block; }
h1 { display: block; font-size: 2em; font-weight: 700; margin: 0.67em 0; line-height: 1.2; }
h2 { display: block; font-size: 1.5em; font-weight: 700; margin: 0.83em 0; line-height: 1.25; }
h3 { display: block; font-size: 1.17em; font-weight: 700; margin: 1em 0; line-height: 1.3; }
h4 { display: block; font-size: 1em; font-weight: 700; margin: 1.33em 0; }
h5 { display: block; font-size: 0.83em; font-weight: 700; margin: 1.67em 0; }
h6 { display: block; font-size: 0.67em; font-weight: 700; margin: 2.33em 0; }
p { display: block; margin: 1em 0; }
blockquote { display: block; margin: 1em 40px; }
pre { display: block; font-family: monospace; white-space: pre; margin: 1em 0; overflow: hidden; }
code, kbd, samp, tt { font-family: monospace; font-size: 0.92em; }
ul, ol { display: block; margin: 1em 0; padding-left: 40px; }
li { display: list-item; margin: 0.25em 0; }
dd { margin-left: 40px; }
a { color: #1854c4; text-decoration: underline; }
strong, b { font-weight: 700; }
em, i, cite, var, dfn { font-style: italic; }
u, ins { text-decoration: underline; }
s, strike, del { text-decoration: line-through; }
small { font-size: 0.83em; }
big { font-size: 1.17em; }
sub, sup { font-size: 0.75em; }
mark { background-color: #fff2a8; }
hr { display: block; height: 1px; margin: 8px 0; border: 0; background-color: #d4d4d8; }
figure { margin: 1em 40px; }
table { display: block; }
thead, tbody, tfoot, tr, caption { display: block; }
td, th { display: inline-block; padding: 4px 10px; }
th { font-weight: 700; }
fieldset { border: 1px solid #c8c8cc; padding: 8px 12px; margin: 0 2px; }
legend { font-weight: 700; padding: 0 4px; }
label, span, small, code, kbd, samp, mark, sub, sup, u, s, del, ins, cite, q, abbr, time, var, font, bdi, bdo { display: inline; }
input, textarea, select, button { display: inline-block; font-family: sans-serif; font-size: 14px; line-height: 1.3; letter-spacing: 0px; color: #1a1a1c; background-color: #ffffff; border: 1px solid #b8b8be; border-radius: 4px; padding: 6px 8px; box-sizing: border-box; }
button, input[type="submit"], input[type="button"], input[type="reset"] { background-color: #ececef; text-align: center; font-weight: 500; }
textarea { min-height: 80px; }
input[type="checkbox"], input[type="radio"] { padding: 0; width: 16px; height: 16px; }
input[type="hidden"] { display: none; }
[hidden] { display: none; }
"#;

/// The shared user-agent stylesheet.
pub fn user_agent_stylesheet() -> &'static Stylesheet {
    static STYLESHEET: OnceLock<Stylesheet> = OnceLock::new();
    STYLESHEET.get_or_init(|| Stylesheet::parse(UA_CSS))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::css::{Display, FlexDirection, TextAlign, WhiteSpace};

    #[test]
    fn user_agent_sheet_parses_rules() {
        let sheet = user_agent_stylesheet();
        assert!(sheet.rules.len() > 30);
        assert!(sheet.rules.iter().all(|rule| rule.media.is_none()));
        assert!(sheet
            .rules
            .iter()
            .any(|rule| rule.declarations.iter().any(|d| d.name == "display" && d.value == "none")));
    }

    #[test]
    fn shared_instance_is_reused() {
        let first = user_agent_stylesheet() as *const Stylesheet;
        let second = user_agent_stylesheet() as *const Stylesheet;
        assert_eq!(first, second);
        // Keep the unused-import lint quiet for types used only in other tests.
        let _ = (Display::Flex, FlexDirection::Row, TextAlign::Left, WhiteSpace::Pre);
    }
}
