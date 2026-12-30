//! CSS tokenising and rule/declaration parsing on top of `cssparser`.

use cssparser::{ParseError, Parser, Token};

use crate::css::selector::{parse_selector, Selector};

/// An owned token. `cssparser::Token` borrows from the input, so tokens are
/// copied into this small enum before structural parsing.
#[derive(Clone, Debug, PartialEq)]
pub enum Tk {
    Ident(String),
    AtKeyword(String),
    Hash(String),
    IdHash(String),
    Str(String),
    Url(String),
    Delim(char),
    Number(f32),
    Percent(f32),
    Dimension(f32, String),
    Ws,
    Colon,
    Semicolon,
    Comma,
    Func(String),
    OpenParen,
    CloseParen,
    OpenSquare,
    CloseSquare,
    OpenCurly,
    CloseCurly,
    Match(char),
    Other,
}

impl Tk {
    pub fn is_ws(&self) -> bool {
        matches!(self, Tk::Ws)
    }
}

/// Tokenises a stylesheet or declaration block with `cssparser`.
pub fn tokenize(css: &str) -> Vec<Tk> {
    let mut parser = Parser::new(css);
    let mut out = Vec::new();
    collect_tokens(&mut parser, &mut out);
    out
}

fn collect_tokens(parser: &mut Parser<'_>, out: &mut Vec<Tk>) {
    enum Step {
        Push(Tk),
        Block(Tk, Tk),
        Skip,
    }
    loop {
        let step = match parser.next_including_whitespace() {
            Ok(token) => match token {
                Token::Ident(value) => Step::Push(Tk::Ident(value.to_string())),
                Token::AtKeyword(value) => Step::Push(Tk::AtKeyword(value.to_string())),
                Token::Hash(value) => Step::Push(Tk::Hash(value.to_string())),
                Token::IDHash(value) => Step::Push(Tk::IdHash(value.to_string())),
                Token::QuotedString(value) => Step::Push(Tk::Str(value.to_string())),
                Token::UnquotedUrl(value) => Step::Push(Tk::Url(value.to_string())),
                Token::Delim(ch) => Step::Push(Tk::Delim(*ch)),
                Token::Number { value, .. } => Step::Push(Tk::Number(*value)),
                Token::Percentage { unit_value, .. } => Step::Push(Tk::Percent(*unit_value * 100.0)),
                Token::Dimension { value, unit, .. } => {
                    Step::Push(Tk::Dimension(*value, unit.to_string()))
                }
                Token::WhiteSpace(_) => Step::Push(Tk::Ws),
                Token::Comment(_) | Token::CDO | Token::CDC => Step::Skip,
                Token::Colon => Step::Push(Tk::Colon),
                Token::Semicolon => Step::Push(Tk::Semicolon),
                Token::Comma => Step::Push(Tk::Comma),
                Token::IncludeMatch => Step::Push(Tk::Match('~')),
                Token::DashMatch => Step::Push(Tk::Match('|')),
                Token::PrefixMatch => Step::Push(Tk::Match('^')),
                Token::SuffixMatch => Step::Push(Tk::Match('$')),
                Token::SubstringMatch => Step::Push(Tk::Match('*')),
                Token::Function(value) => Step::Block(Tk::Func(value.to_string()), Tk::CloseParen),
                Token::ParenthesisBlock => Step::Block(Tk::OpenParen, Tk::CloseParen),
                Token::SquareBracketBlock => Step::Block(Tk::OpenSquare, Tk::CloseSquare),
                Token::CurlyBracketBlock => Step::Block(Tk::OpenCurly, Tk::CloseCurly),
                Token::CloseParenthesis => Step::Push(Tk::CloseParen),
                Token::CloseSquareBracket => Step::Push(Tk::CloseSquare),
                Token::CloseCurlyBracket => Step::Push(Tk::CloseCurly),
                Token::BadUrl(_) | Token::BadString(_) => Step::Push(Tk::Other),
            },
            Err(_) => break,
        };
        match step {
            Step::Push(tk) => out.push(tk),
            Step::Block(open, close) => {
                out.push(open);
                let _ = parser.parse_nested_block(|nested| {
                    collect_tokens(nested, out);
                    Ok::<(), ParseError<()>>(())
                });
                out.push(close);
            }
            Step::Skip => {}
        }
    }
}

/// A single `property: value` pair.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Declaration {
    pub name: String,
    pub value: String,
    pub important: bool,
}

/// A style rule with one or more selectors.
#[derive(Clone, Debug)]
pub struct Rule {
    pub selectors: Vec<Selector>,
    pub declarations: Vec<Declaration>,
    /// Raw `@media` condition this rule sits inside, if any.
    pub media: Option<String>,
    /// Document order, used as the final cascade tie-breaker.
    pub order: usize,
}

/// A parsed stylesheet.
#[derive(Clone, Debug, Default)]
pub struct Stylesheet {
    pub rules: Vec<Rule>,
}

impl Stylesheet {
    pub fn parse(css: &str) -> Self {
        let tokens = tokenize(css);
        let mut rules = Vec::new();
        let mut order = 0usize;
        parse_rule_list(&tokens, None, &mut rules, &mut order);
        Self { rules }
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }
}

/// Renders tokens back to text, used for property values, media queries and
/// selectors kept as strings.
pub fn stringify_tokens(tokens: &[Tk]) -> String {
    let mut out = String::new();
    let mut last_was_space = true;
    for token in tokens {
        match token {
            Tk::Ws => {
                if !last_was_space {
                    out.push(' ');
                    last_was_space = true;
                }
            }
            Tk::Ident(value) => {
                out.push_str(value);
                last_was_space = false;
            }
            Tk::AtKeyword(value) => {
                out.push('@');
                out.push_str(value);
                last_was_space = false;
            }
            Tk::Hash(value) => {
                out.push('#');
                out.push_str(value);
                last_was_space = false;
            }
            Tk::IdHash(value) => {
                out.push('#');
                out.push_str(value);
                last_was_space = false;
            }
            Tk::Str(value) => {
                out.push('"');
                out.push_str(value);
                out.push('"');
                last_was_space = false;
            }
            Tk::Url(value) => {
                out.push_str("url(");
                out.push_str(value);
                out.push(')');
                last_was_space = false;
            }
            Tk::Delim(ch) => {
                out.push(*ch);
                last_was_space = false;
            }
            Tk::Number(value) => {
                out.push_str(&format_number(*value));
                last_was_space = false;
            }
            Tk::Percent(value) => {
                out.push_str(&format_number(*value));
                out.push('%');
                last_was_space = false;
            }
            Tk::Dimension(value, unit) => {
                out.push_str(&format_number(*value));
                out.push_str(unit);
                last_was_space = false;
            }
            Tk::Colon => {
                out.push(':');
                last_was_space = false;
            }
            Tk::Semicolon => {
                out.push(';');
                last_was_space = false;
            }
            Tk::Comma => {
                out.push_str(", ");
                last_was_space = true;
            }
            Tk::Func(name) => {
                out.push_str(name);
                out.push('(');
                last_was_space = true;
            }
            Tk::OpenParen => {
                out.push('(');
                last_was_space = true;
            }
            Tk::CloseParen => {
                out.push(')');
                last_was_space = false;
            }
            Tk::OpenSquare => {
                out.push('[');
                last_was_space = true;
            }
            Tk::CloseSquare => {
                out.push(']');
                last_was_space = false;
            }
            Tk::OpenCurly => {
                out.push('{');
                last_was_space = false;
            }
            Tk::CloseCurly => {
                out.push('}');
                last_was_space = false;
            }
            Tk::Match(ch) => {
                out.push(*ch);
                out.push('=');
                last_was_space = false;
            }
            Tk::Other => {
                out.push('\u{FFFD}');
                last_was_space = false;
            }
        }
    }
    out.trim().to_string()
}

fn format_number(value: f32) -> String {
    if (value - value.round()).abs() < 0.0005 {
        format!("{}", value.round() as i64)
    } else {
        let mut text = format!("{value:.4}");
        while text.ends_with('0') {
            text.pop();
        }
        if text.ends_with('.') {
            text.pop();
        }
        text
    }
}

/// Finds the index of the `}` matching the `{` at `open`.
fn matching_curly(tokens: &[Tk], open: usize) -> Option<usize> {
    let mut depth = 0usize;
    for (index, token) in tokens.iter().enumerate().skip(open) {
        match token {
            Tk::OpenCurly => depth += 1,
            Tk::CloseCurly => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(index);
                }
            }
            _ => {}
        }
    }
    None
}

fn parse_rule_list(tokens: &[Tk], media: Option<String>, rules: &mut Vec<Rule>, order: &mut usize) {
    let mut index = 0usize;
    while index < tokens.len() {
        match &tokens[index] {
            Tk::Ws | Tk::Semicolon | Tk::CloseCurly | Tk::Other => {
                index += 1;
            }
            Tk::AtKeyword(name) => {
                let name = name.to_ascii_lowercase();
                let prelude_start = index + 1;
                let mut cursor = prelude_start;
                while cursor < tokens.len() && !matches!(tokens[cursor], Tk::OpenCurly | Tk::Semicolon) {
                    cursor += 1;
                }
                if cursor >= tokens.len() || tokens[cursor] == Tk::Semicolon {
                    index = cursor + 1;
                    continue;
                }
                let Some(close) = matching_curly(tokens, cursor) else {
                    break;
                };
                let inner = &tokens[cursor + 1..close];
                match name.as_str() {
                    "media" => {
                        let query = stringify_tokens(&tokens[prelude_start..cursor]);
                        parse_rule_list(inner, combine_media(media.as_deref(), &query), rules, order);
                    }
                    "supports" | "layer" | "document" => {
                        parse_rule_list(inner, media.clone(), rules, order);
                    }
                    // @font-face, @keyframes, @page and unknown at-rules do not
                    // contribute element styles.
                    _ => {}
                }
                index = close + 1;
            }
            _ => {
                let prelude_start = index;
                let mut cursor = index;
                while cursor < tokens.len() && tokens[cursor] != Tk::OpenCurly {
                    cursor += 1;
                }
                if cursor >= tokens.len() {
                    break;
                }
                let Some(close) = matching_curly(tokens, cursor) else {
                    break;
                };
                let prelude = &tokens[prelude_start..cursor];
                let declarations = parse_declarations(&tokens[cursor + 1..close]);
                let selectors = parse_selector_prelude(prelude);
                if !selectors.is_empty() && !declarations.is_empty() {
                    rules.push(Rule {
                        selectors,
                        declarations,
                        media: media.clone(),
                        order: *order,
                    });
                    *order += 1;
                }
                index = close + 1;
            }
        }
    }
}

fn combine_media(existing: Option<&str>, query: &str) -> Option<String> {
    let query = query.trim();
    if query.is_empty() {
        return existing.map(str::to_string);
    }
    let Some(existing) = existing.map(str::trim).filter(|value| !value.is_empty()) else {
        return Some(query.to_string());
    };
    // For each alternative of the outer media and each alternative of the inner
    // media, both must hold. Distributing keeps `media_matches` simple.
    let mut alternatives = Vec::new();
    for outer in existing.split(',') {
        for inner in query.split(',') {
            alternatives.push(format!("{} and {}", outer.trim(), inner.trim()));
        }
    }
    Some(alternatives.join(", "))
}

fn parse_selector_prelude(tokens: &[Tk]) -> Vec<Selector> {
    let mut selectors = Vec::new();
    let mut start = 0usize;
    let mut depth = 0i32;
    for index in 0..=tokens.len() {
        let boundary = index == tokens.len();
        if !boundary {
            match tokens[index] {
                Tk::OpenParen | Tk::Func(_) | Tk::OpenSquare => depth += 1,
                Tk::CloseParen | Tk::CloseSquare => depth -= 1,
                Tk::Comma if depth <= 0 => {
                    if let Some(selector) = parse_selector(&tokens[start..index]) {
                        selectors.push(selector);
                    }
                    start = index + 1;
                    continue;
                }
                _ => {}
            }
        }
        if boundary {
            if let Some(selector) = parse_selector(&tokens[start..index]) {
                selectors.push(selector);
            }
        }
    }
    selectors
}

/// Parses a declaration block (or a `style` attribute value).
pub fn parse_declarations(tokens: &[Tk]) -> Vec<Declaration> {
    let mut out = Vec::new();
    let mut index = 0usize;
    while index < tokens.len() {
        while index < tokens.len() && matches!(tokens[index], Tk::Ws | Tk::Semicolon | Tk::CloseCurly) {
            index += 1;
        }
        if index >= tokens.len() {
            break;
        }
        let name = match &tokens[index] {
            Tk::Ident(name) => name.clone(),
            _ => {
                // Skip to the next top-level semicolon.
                let mut depth = 0i32;
                while index < tokens.len() {
                    match tokens[index] {
                        Tk::OpenParen | Tk::Func(_) | Tk::OpenSquare | Tk::OpenCurly => depth += 1,
                        Tk::CloseParen | Tk::CloseSquare | Tk::CloseCurly => depth -= 1,
                        Tk::Semicolon if depth <= 0 => {
                            index += 1;
                            break;
                        }
                        _ => {}
                    }
                    index += 1;
                }
                continue;
            }
        };
        index += 1;
        while index < tokens.len() && tokens[index].is_ws() {
            index += 1;
        }
        if index >= tokens.len() || tokens[index] != Tk::Colon {
            // Invalid declaration: skip to the next semicolon.
            while index < tokens.len() && tokens[index] != Tk::Semicolon {
                index += 1;
            }
            continue;
        }
        index += 1;
        let value_start = index;
        let mut depth = 0i32;
        while index < tokens.len() {
            match tokens[index] {
                Tk::OpenParen | Tk::Func(_) | Tk::OpenSquare | Tk::OpenCurly => depth += 1,
                Tk::CloseParen | Tk::CloseSquare | Tk::CloseCurly => depth -= 1,
                Tk::Semicolon if depth <= 0 => break,
                _ => {}
            }
            index += 1;
        }
        let value_tokens = &tokens[value_start..index];
        if index < tokens.len() && tokens[index] == Tk::Semicolon {
            index += 1;
        }
        let mut end = value_tokens.len();
        while end > 0 && value_tokens[end - 1].is_ws() {
            end -= 1;
        }
        let mut important = false;
        if end >= 2 {
            if let Tk::Ident(word) = &value_tokens[end - 1] {
                if word.eq_ignore_ascii_case("important") {
                    let mut bang = end - 2;
                    while bang > 0 && value_tokens[bang].is_ws() {
                        bang -= 1;
                    }
                    if value_tokens[bang] == Tk::Delim('!') {
                        important = true;
                        end = bang;
                    }
                }
            }
        }
        let value = stringify_tokens(&value_tokens[..end]);
        if !name.is_empty() && !value.is_empty() {
            out.push(Declaration {
                name: name.to_ascii_lowercase(),
                value,
                important,
            });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(declarations: &[Declaration]) -> Vec<(&str, &str, bool)> {
        declarations
            .iter()
            .map(|declaration| (declaration.name.as_str(), declaration.value.as_str(), declaration.important))
            .collect()
    }

    #[test]
    fn tokenizer_keeps_nested_function_content() {
        let tokens = tokenize("background: rgb(10, 20, 30); width: calc(100% - 2em)");
        assert!(tokens.contains(&Tk::Func("rgb".to_string())));
        assert!(tokens.contains(&Tk::Func("calc".to_string())));
        let declarations = parse_declarations(&tokens);
        assert_eq!(declarations.len(), 2);
        assert_eq!(declarations[0].value, "rgb(10, 20, 30)");
        assert_eq!(declarations[1].value, "calc(100% - 2em)");
    }

    #[test]
    fn declarations_handle_important_and_garbage() {
        let declarations = parse_declarations(&tokenize(
            "color: red !important; bad-token; width: 10px; : 4px; height: 20px;; margin: 0",
        ));
        assert_eq!(
            names(&declarations),
            vec![
                ("color", "red", true),
                ("width", "10px", false),
                ("height", "20px", false),
                ("margin", "0", false),
            ]
        );
    }

    #[test]
    fn parses_rules_media_and_inline_blocks() {
        let sheet = Stylesheet::parse(
            "/* comment */ body, html { margin: 0; color: #111 }\n\
             .card > h2 { font-size: 20px; background: rgb(240, 240, 244) }\n\
             @media screen and (min-width: 700px) { .card { padding: 16px } }\n\
             @media print { .card { padding: 0 } }\n\
             @font-face { font-family: X; src: url(x.woff2) }\n\
             a:hover::after { color: red }",
        );
        assert_eq!(sheet.rules.len(), 4);
        assert_eq!(sheet.rules[0].selectors.len(), 2);
        assert!(sheet.rules[0].media.is_none());
        assert_eq!(sheet.rules[1].selectors.len(), 1);
        assert_eq!(sheet.rules[2].media.as_deref(), Some("screen and (min-width: 700px)"));
        assert_eq!(sheet.rules[2].declarations[0].value, "16px");
        assert_eq!(sheet.rules[3].media.as_deref(), Some("print"));
    }

    #[test]
    fn nested_media_combines_by_distribution() {
        let sheet = Stylesheet::parse(
            "@media screen { @media (min-width: 500px) { p { color: blue } } }",
        );
        assert_eq!(sheet.rules.len(), 1);
        assert_eq!(sheet.rules[0].media.as_deref(), Some("screen and (min-width: 500px)"));
    }

    #[test]
    fn stringify_round_trips_values() {
        let tokens = tokenize("'Geist', \"Times New Roman\", sans-serif");
        assert_eq!(stringify_tokens(&tokens), "\"Geist\", \"Times New Roman\", sans-serif");
        let tokens = tokenize("0.5em 12px 50%");
        assert_eq!(stringify_tokens(&tokens), "0.5em 12px 50%");
    }
}
