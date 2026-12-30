//! Selector parsing and matching.
//!
//! Supports type, universal, class, id and attribute selectors, the four
//! combinators, `:not()`, `:is()`, `:where()`, `:nth-child()` and the common
//! structural and link pseudo-classes. Dynamic pseudo-classes such as
//! `:hover` parse but never match static content. Pseudo-elements are dropped
//! with their selector.

use crate::css::parser::{stringify_tokens, tokenize, Tk};
use crate::dom::Dom;

/// How a compound selector relates to the compound on its left.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Combinator {
    /// `a b`
    Descendant,
    /// `a > b`
    Child,
    /// `a + b`
    Adjacent,
    /// `a ~ b`
    General,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttrOp {
    Equals,
    Includes,
    Dash,
    Prefix,
    Suffix,
    Substring,
}

#[derive(Clone, Debug, PartialEq)]
pub struct AttrSelector {
    pub name: String,
    pub op: Option<AttrOp>,
    pub value: String,
    pub case_insensitive: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Pseudo {
    Root,
    FirstChild,
    LastChild,
    OnlyChild,
    Empty,
    Link,
    Checked,
    Disabled,
    Enabled,
    /// Index matches `an + b` for a one-based child position.
    NthChild(i32, i32),
    NthLastChild(i32, i32),
    Not(Box<Selector>),
    Is(Vec<Selector>),
    Where(Vec<Selector>),
    /// Dynamic or unsupported pseudo-class: never matches a static document.
    Never,
}

/// One compound selector such as `a#home.card[href^="https"]:first-child`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Compound {
    /// `None` means universal or omitted.
    pub tag: Option<String>,
    pub id: Option<String>,
    pub classes: Vec<String>,
    pub attrs: Vec<AttrSelector>,
    pub pseudos: Vec<Pseudo>,
}

/// A complex selector: compounds left to right with combinators between them.
#[derive(Clone, Debug, PartialEq)]
pub struct Selector {
    pub compounds: Vec<Compound>,
    pub combinators: Vec<Combinator>,
}

impl Selector {
    /// CSS specificity as `(ids, classes, types)`.
    pub fn specificity(&self) -> (u32, u32, u32) {
        let mut ids = 0;
        let mut classes = 0;
        let mut types = 0;
        for compound in &self.compounds {
            if compound.id.is_some() {
                ids += 1;
            }
            if compound.tag.is_some() {
                types += 1;
            }
            classes += compound.classes.len() as u32 + compound.attrs.len() as u32;
            for pseudo in &compound.pseudos {
                match pseudo {
                    Pseudo::Not(inner) => {
                        let (a, b, c) = inner.specificity();
                        ids += a;
                        classes += b;
                        types += c;
                    }
                    Pseudo::Is(inner) | Pseudo::Where(inner) => {
                        // :where() contributes nothing; :is() takes its most
                        // specific argument.
                        if matches!(pseudo, Pseudo::Is(_)) {
                            let best = inner
                                .iter()
                                .map(Selector::specificity)
                                .max()
                                .unwrap_or((0, 0, 0));
                            ids += best.0;
                            classes += best.1;
                            types += best.2;
                        }
                    }
                    _ => classes += 1,
                }
            }
        }
        (ids, classes, types)
    }
}

/// Checks that brackets, parentheses and quoted strings are balanced.
///
/// `cssparser` silently closes blocks that reach end-of-input (turning
/// `[unclosed` into `[unclosed]`). Selector lists must reject such input
/// instead of guessing a closing delimiter.
fn delimiters_balanced(input: &str) -> bool {
    let mut parens = 0i32;
    let mut squares = 0i32;
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for ch in input.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        if let Some(open) = quote {
            if ch == open {
                quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' => quote = Some(ch),
            '(' => parens += 1,
            ')' => {
                parens -= 1;
                if parens < 0 {
                    return false;
                }
            }
            '[' => squares += 1,
            ']' => {
                squares -= 1;
                if squares < 0 {
                    return false;
                }
            }
            _ => {}
        }
    }
    quote.is_none() && parens == 0 && squares == 0
}

/// Parses a comma-separated selector list. Invalid selectors are dropped.
pub fn parse_selector_list(input: &str) -> Vec<Selector> {
    if !delimiters_balanced(input) {
        return Vec::new();
    }
    let tokens = tokenize(input);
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

/// Parses a single selector from tokens.
pub fn parse_selector(tokens: &[Tk]) -> Option<Selector> {
    parse_selector_depth(tokens, 0)
}

fn parse_selector_depth(tokens: &[Tk], depth: usize) -> Option<Selector> {
    if depth > 12 {
        return None;
    }
    let mut start = 0;
    let mut end = tokens.len();
    while start < end && tokens[start].is_ws() {
        start += 1;
    }
    while end > start && tokens[end - 1].is_ws() {
        end -= 1;
    }
    let tokens = &tokens[start..end];
    if tokens.is_empty() {
        return None;
    }

    let mut compounds: Vec<Compound> = Vec::new();
    let mut combinators: Vec<Combinator> = Vec::new();
    let mut pending_combinator: Option<Combinator> = None;
    let mut saw_space = false;
    let mut index = 0usize;

    while index < tokens.len() {
        if tokens[index].is_ws() {
            saw_space = true;
            index += 1;
            continue;
        }
        if let Tk::Delim(ch) = tokens[index] {
            if matches!(ch, '>' | '+' | '~') {
                if compounds.is_empty() || pending_combinator.is_some() {
                    return None;
                }
                pending_combinator = Some(match ch {
                    '>' => Combinator::Child,
                    '+' => Combinator::Adjacent,
                    _ => Combinator::General,
                });
                saw_space = false;
                index += 1;
                continue;
            }
        }
        if !compounds.is_empty() {
            let combinator = match pending_combinator.take() {
                Some(explicit) => explicit,
                None if saw_space => Combinator::Descendant,
                None => return None,
            };
            combinators.push(combinator);
        } else if pending_combinator.is_some() {
            return None;
        }
        pending_combinator = None;
        saw_space = false;
        let (compound, next) = parse_compound(tokens, index, depth)?;
        compounds.push(compound);
        index = next;
    }

    if compounds.is_empty() || pending_combinator.is_some() {
        return None;
    }
    Some(Selector {
        compounds,
        combinators,
    })
}

fn parse_compound(tokens: &[Tk], mut index: usize, depth: usize) -> Option<(Compound, usize)> {
    let mut compound = Compound::default();
    let mut consumed = false;
    let mut saw_any = false;

    while index < tokens.len() {
        match &tokens[index] {
            Tk::Ws => break,
            Tk::Delim('>') | Tk::Delim('+') | Tk::Delim('~') => break,
            Tk::Ident(name) if !saw_any => {
                compound.tag = Some(name.to_ascii_lowercase());
                saw_any = true;
                consumed = true;
                index += 1;
            }
            Tk::Delim('*') if !saw_any => {
                saw_any = true;
                consumed = true;
                index += 1;
            }
            Tk::Delim('.') => {
                let Some(Tk::Ident(name)) = tokens.get(index + 1) else {
                    return None;
                };
                compound.classes.push(name.clone());
                saw_any = true;
                consumed = true;
                index += 2;
            }
            Tk::IdHash(id) | Tk::Hash(id) => {
                compound.id = Some(id.clone());
                saw_any = true;
                consumed = true;
                index += 1;
            }
            Tk::OpenSquare => {
                let close = find_close(tokens, index, Tk::OpenSquare, Tk::CloseSquare)?;
                let attr = parse_attribute(&tokens[index + 1..close])?;
                compound.attrs.push(attr);
                saw_any = true;
                consumed = true;
                index = close + 1;
            }
            Tk::Colon => {
                // Pseudo-element (`::before`): the whole selector is dropped.
                if matches!(tokens.get(index + 1), Some(Tk::Colon)) {
                    return None;
                }
                match tokens.get(index + 1)? {
                    Tk::Ident(name) => {
                        compound.pseudos.push(simple_pseudo(&name.to_ascii_lowercase()));
                        saw_any = true;
                        consumed = true;
                        index += 2;
                    }
                    Tk::Func(name) => {
                        let close = find_close(tokens, index + 1, Tk::Func(String::new()), Tk::CloseParen)?;
                        let inner = &tokens[index + 2..close];
                        compound
                            .pseudos
                            .push(function_pseudo(&name.to_ascii_lowercase(), inner, depth)?);
                        saw_any = true;
                        consumed = true;
                        index = close + 1;
                    }
                    _ => return None,
                }
            }
            _ => return None,
        }
    }

    if !consumed {
        return None;
    }
    Some((compound, index))
}

/// Finds the closing bracket matching the opener at `open`. Function tokens
/// open a parenthesis; nested blocks of the same kind are counted.
fn find_close(tokens: &[Tk], open: usize, opener: Tk, closer: Tk) -> Option<usize> {
    let is_open = |token: &Tk| match (&opener, token) {
        (Tk::OpenSquare, Tk::OpenSquare) => true,
        (Tk::Func(_), Tk::Func(_)) => true,
        (Tk::Func(_), Tk::OpenParen) => false,
        _ => false,
    };
    let mut depth = 0usize;
    for (index, token) in tokens.iter().enumerate().skip(open) {
        if is_open(token) {
            depth += 1;
        } else if *token == closer {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                return Some(index);
            }
        }
    }
    None
}

fn parse_attribute(tokens: &[Tk]) -> Option<AttrSelector> {
    let mut index = 0usize;
    while index < tokens.len() && tokens[index].is_ws() {
        index += 1;
    }
    let name = match tokens.get(index)? {
        Tk::Ident(name) => name.to_ascii_lowercase(),
        _ => return None,
    };
    index += 1;
    while index < tokens.len() && tokens[index].is_ws() {
        index += 1;
    }
    if index >= tokens.len() {
        return Some(AttrSelector {
            name,
            op: None,
            value: String::new(),
            case_insensitive: false,
        });
    }
    let op = match &tokens[index] {
        Tk::Match('~') => AttrOp::Includes,
        Tk::Match('|') => AttrOp::Dash,
        Tk::Match('^') => AttrOp::Prefix,
        Tk::Match('$') => AttrOp::Suffix,
        Tk::Match('*') => AttrOp::Substring,
        Tk::Delim('=') => AttrOp::Equals,
        _ => return None,
    };
    index += 1;
    while index < tokens.len() && tokens[index].is_ws() {
        index += 1;
    }
    let value = match tokens.get(index)? {
        Tk::Ident(value) | Tk::Str(value) | Tk::Hash(value) | Tk::IdHash(value) => value.clone(),
        Tk::Number(value) => format!("{value}"),
        _ => return None,
    };
    index += 1;
    let mut case_insensitive = false;
    while index < tokens.len() {
        match &tokens[index] {
            Tk::Ws => index += 1,
            Tk::Ident(flag) if flag.eq_ignore_ascii_case("i") => {
                case_insensitive = true;
                index += 1;
            }
            _ => return None,
        }
    }
    Some(AttrSelector {
        name,
        op: Some(op),
        value,
        case_insensitive,
    })
}

fn simple_pseudo(name: &str) -> Pseudo {
    match name {
        "root" => Pseudo::Root,
        "first-child" => Pseudo::FirstChild,
        "last-child" => Pseudo::LastChild,
        "only-child" => Pseudo::OnlyChild,
        "empty" => Pseudo::Empty,
        "link" | "any-link" => Pseudo::Link,
        "checked" => Pseudo::Checked,
        "disabled" => Pseudo::Disabled,
        "enabled" => Pseudo::Enabled,
        _ => Pseudo::Never,
    }
}

fn function_pseudo(name: &str, inner: &[Tk], depth: usize) -> Option<Pseudo> {
    let text = stringify_tokens(inner);
    match name {
        "not" => match parse_selector_depth(inner, depth + 1) {
            Some(selector) => Some(Pseudo::Not(Box::new(selector))),
            None => Some(Pseudo::Never),
        },
        "is" | "matches" | "any" => {
            let selectors = parse_selector_sublist(inner, depth + 1);
            if selectors.is_empty() {
                Some(Pseudo::Never)
            } else {
                Some(Pseudo::Is(selectors))
            }
        }
        "where" => {
            let selectors = parse_selector_sublist(inner, depth + 1);
            if selectors.is_empty() {
                Some(Pseudo::Never)
            } else {
                Some(Pseudo::Where(selectors))
            }
        }
        "nth-child" => Some(parse_nth(&text).map_or(Pseudo::Never, |(a, b)| Pseudo::NthChild(a, b))),
        "nth-last-child" => Some(parse_nth(&text).map_or(Pseudo::Never, |(a, b)| Pseudo::NthLastChild(a, b))),
        _ => Some(Pseudo::Never),
    }
}

fn parse_selector_sublist(tokens: &[Tk], depth: usize) -> Vec<Selector> {
    let mut selectors = Vec::new();
    let mut start = 0usize;
    let mut level = 0i32;
    for index in 0..=tokens.len() {
        let boundary = index == tokens.len();
        if !boundary {
            match tokens[index] {
                Tk::OpenParen | Tk::Func(_) | Tk::OpenSquare => level += 1,
                Tk::CloseParen | Tk::CloseSquare => level -= 1,
                Tk::Comma if level <= 0 => {
                    if let Some(selector) = parse_selector_depth(&tokens[start..index], depth) {
                        selectors.push(selector);
                    }
                    start = index + 1;
                    continue;
                }
                _ => {}
            }
        }
        if boundary {
            if let Some(selector) = parse_selector_depth(&tokens[start..index], depth) {
                selectors.push(selector);
            }
        }
    }
    selectors
}

/// Parses `odd`, `even` and `an+b` forms into `(a, b)`.
fn parse_nth(input: &str) -> Option<(i32, i32)> {
    let compact: String = input
        .chars()
        .filter(|ch| !ch.is_whitespace())
        .map(|ch| ch.to_ascii_lowercase())
        .collect();
    if compact == "odd" {
        return Some((2, 1));
    }
    if compact == "even" {
        return Some((2, 0));
    }
    if let Some((a_part, b_part)) = compact.split_once('n') {
        let a = match a_part {
            "" | "+" => 1,
            "-" => -1,
            other => other.parse::<i32>().ok()?,
        };
        let b = if b_part.is_empty() {
            0
        } else {
            b_part.parse::<i32>().ok()?
        };
        Some((a, b))
    } else {
        Some((0, compact.parse::<i32>().ok()?))
    }
}

fn nth_matches(a: i32, b: i32, position: i32) -> bool {
    if a == 0 {
        position == b
    } else {
        let difference = position - b;
        difference % a == 0 && difference / a >= 0
    }
}

/// True when any selector in the list matches the element.
pub fn matches_any(selectors: &[Selector], dom: &Dom, node: usize) -> bool {
    selectors.iter().any(|selector| selector_matches(selector, dom, node))
}

/// True when `selector` matches the element at `node`.
pub fn selector_matches(selector: &Selector, dom: &Dom, node: usize) -> bool {
    if !dom.is_element(node) || selector.compounds.is_empty() {
        return false;
    }
    match_from(selector, selector.compounds.len() - 1, dom, node)
}

fn match_from(selector: &Selector, index: usize, dom: &Dom, node: usize) -> bool {
    if !dom.is_element(node) || !matches_compound(&selector.compounds[index], dom, node) {
        return false;
    }
    if index == 0 {
        return true;
    }
    match selector.combinators[index - 1] {
        Combinator::Child => dom
            .parent_element(node)
            .is_some_and(|parent| match_from(selector, index - 1, dom, parent)),
        Combinator::Descendant => {
            let mut current = dom.parent_element(node);
            while let Some(ancestor) = current {
                if match_from(selector, index - 1, dom, ancestor) {
                    return true;
                }
                current = dom.parent_element(ancestor);
            }
            false
        }
        Combinator::Adjacent => dom
            .prev_element_sibling(node)
            .is_some_and(|sibling| match_from(selector, index - 1, dom, sibling)),
        Combinator::General => {
            let mut current = dom.prev_element_sibling(node);
            while let Some(sibling) = current {
                if match_from(selector, index - 1, dom, sibling) {
                    return true;
                }
                current = dom.prev_element_sibling(sibling);
            }
            false
        }
    }
}

fn matches_compound(compound: &Compound, dom: &Dom, node: usize) -> bool {
    let Some(element) = dom.element(node) else {
        return false;
    };
    if let Some(tag) = &compound.tag {
        if element.tag != *tag {
            return false;
        }
    }
    if let Some(id) = &compound.id {
        if element.id.as_deref() != Some(id.as_str()) {
            return false;
        }
    }
    if !compound.classes.iter().all(|class| element.has_class(class)) {
        return false;
    }
    if !compound.attrs.iter().all(|attr| matches_attribute(attr, dom, node)) {
        return false;
    }
    if !compound.pseudos.iter().all(|pseudo| matches_pseudo(pseudo, dom, node)) {
        return false;
    }
    true
}

fn eq_case(actual: &str, expected: &str, case_insensitive: bool) -> bool {
    if case_insensitive {
        actual.eq_ignore_ascii_case(expected)
    } else {
        actual == expected
    }
}

/// HTML attributes whose values are matched ASCII case-insensitively by
/// default in attribute selectors (HTML Living Standard §4.16.2).
fn is_html_case_insensitive_attr(name: &str) -> bool {
    matches!(
        name,
        "accept"
            | "accept-charset"
            | "align"
            | "alink"
            | "axis"
            | "bgcolor"
            | "charset"
            | "checked"
            | "clear"
            | "codetype"
            | "color"
            | "compact"
            | "declare"
            | "defer"
            | "dir"
            | "disabled"
            | "enctype"
            | "face"
            | "frame"
            | "hreflang"
            | "http-equiv"
            | "lang"
            | "language"
            | "link"
            | "media"
            | "method"
            | "multiple"
            | "nohref"
            | "noresize"
            | "noshade"
            | "nowrap"
            | "readonly"
            | "rel"
            | "rev"
            | "rules"
            | "scope"
            | "scrolling"
            | "selected"
            | "shape"
            | "target"
            | "text"
            | "type"
            | "valign"
            | "valuetype"
            | "vlink"
    )
}

fn matches_attribute(attr: &AttrSelector, dom: &Dom, node: usize) -> bool {
    let Some(actual) = dom.attr(node, &attr.name) else {
        return false;
    };
    let Some(op) = attr.op else {
        return true;
    };
    let ci = attr.case_insensitive || is_html_case_insensitive_attr(&attr.name);
    let expected = attr.value.as_str();
    match op {
        AttrOp::Equals => eq_case(actual, expected, ci),
        AttrOp::Includes => actual.split_whitespace().any(|word| eq_case(word, expected, ci)),
        AttrOp::Dash => {
            eq_case(actual, expected, ci)
                || (actual.len() > expected.len()
                    && actual.as_bytes().get(expected.len()) == Some(&b'-')
                    && eq_case(&actual[..expected.len()], expected, ci))
        }
        AttrOp::Prefix => {
            !expected.is_empty()
                && actual.len() >= expected.len()
                && eq_case(&actual[..expected.len()], expected, ci)
        }
        AttrOp::Suffix => {
            !expected.is_empty()
                && actual.len() >= expected.len()
                && eq_case(&actual[actual.len() - expected.len()..], expected, ci)
        }
        AttrOp::Substring => {
            if expected.is_empty() {
                false
            } else if ci {
                actual.to_ascii_lowercase().contains(&expected.to_ascii_lowercase())
            } else {
                actual.contains(expected)
            }
        }
    }
}

fn matches_pseudo(pseudo: &Pseudo, dom: &Dom, node: usize) -> bool {
    let tag = dom.tag(node).unwrap_or_default();
    match pseudo {
        Pseudo::Root => dom.parent(node).is_some_and(|parent| matches!(dom.node(parent).map(|n| &n.data), Some(crate::dom::NodeData::Document))),
        Pseudo::FirstChild => dom.element_index(node) == 1,
        Pseudo::LastChild => dom.element_index(node) == dom.element_sibling_count(node),
        Pseudo::OnlyChild => dom.element_sibling_count(node) == 1,
        Pseudo::Empty => dom.node(node).is_some_and(|parent| {
            parent.children.iter().all(|child| match &dom.node(*child).map(|n| &n.data) {
                Some(crate::dom::NodeData::Text(text)) => text.trim().is_empty(),
                Some(crate::dom::NodeData::Comment(_)) => true,
                _ => false,
            })
        }),
        Pseudo::Link => matches!(tag, "a" | "area") && dom.attr(node, "href").is_some(),
        Pseudo::Checked => dom.attr(node, "checked").is_some() || dom.attr(node, "selected").is_some(),
        Pseudo::Disabled => dom.attr(node, "disabled").is_some(),
        Pseudo::Enabled => matches!(tag, "button" | "input" | "select" | "textarea" | "option" | "fieldset")
            && dom.attr(node, "disabled").is_none(),
        Pseudo::NthChild(a, b) => nth_matches(*a, *b, dom.element_index(node) as i32),
        Pseudo::NthLastChild(a, b) => {
            let count = dom.element_sibling_count(node) as i32;
            let position = dom.element_index(node) as i32;
            nth_matches(*a, *b, count - position + 1)
        }
        Pseudo::Not(inner) => !selector_matches(inner, dom, node),
        Pseudo::Is(inner) | Pseudo::Where(inner) => inner.iter().any(|selector| selector_matches(selector, dom, node)),
        Pseudo::Never => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn matches(selector: &str, html: &str, tag: &str, index: usize) -> bool {
        let dom = Dom::parse(html);
        let selectors = parse_selector_list(selector);
        assert!(!selectors.is_empty(), "selector failed to parse: {selector}");
        let nodes = dom.find_all(tag);
        let node = nodes[index];
        selectors.iter().any(|parsed| selector_matches(parsed, &dom, node))
    }

    #[test]
    fn simple_selectors_match() {
        let html = "<div id='main' class='card featured'><p class='lead'>x</p><p>y</p><span data-role='note'>z</span></div>";
        assert!(matches("#main", html, "div", 0));
        assert!(matches("div.card.featured", html, "div", 0));
        assert!(matches("div#main.card", html, "div", 0));
        assert!(!matches("div.card.missing", html, "div", 0));
        assert!(!matches("span", html, "div", 0));
        assert!(matches("*", html, "span", 0));
        assert!(matches("p.lead", html, "p", 0));
        assert!(!matches("p.lead", html, "p", 1));
    }

    #[test]
    fn attribute_operators_match() {
        let html = "<a href='https://example.com/docs/intro' hreflang='en-US' rel='noopener noreferrer' data-tags='alpha beta'>link</a>";
        assert!(matches("a[href]", html, "a", 0));
        assert!(matches("a[href^='https://']", html, "a", 0));
        assert!(matches("a[href$='/intro']", html, "a", 0));
        assert!(matches("a[href*='docs']", html, "a", 0));
        assert!(matches("a[rel~='noreferrer']", html, "a", 0));
        assert!(matches("a[hreflang|='en']", html, "a", 0));
        assert!(matches("a[hreflang|='en-us']", html, "a", 0));
        assert!(!matches("a[hreflang|='e']", html, "a", 0));
        assert!(!matches("a[rel~='norefer']", html, "a", 0));
        assert!(matches("a[data-tags='ALPHA BETA' i]", html, "a", 0));
        assert!(!matches("a[data-tags='ALPHA BETA']", html, "a", 0));
        assert!(!matches("a[missing]", html, "a", 0));
    }

    #[test]
    fn combinators_walk_the_tree() {
        let html = "<main><section class='a'><h2>Title</h2><p class='one'>p1</p><p class='two'>p2</p><span>s</span></section></main>";
        assert!(matches("main h2", html, "h2", 0));
        assert!(matches("main > section > h2", html, "h2", 0));
        assert!(matches("section.a h2", html, "h2", 0));
        assert!(!matches("main > h2", html, "h2", 0));
        // `+` selects the immediately following element sibling only.
        assert!(matches("h2 + p.one", html, "p", 0));
        assert!(!matches("h2 + p.two", html, "p", 1));
        assert!(!matches("h2 + p.two", html, "p", 0));
        assert!(matches("h2 ~ span", html, "span", 0));
        assert!(matches("p.one ~ p.two", html, "p", 1));
        assert!(!matches("span ~ p", html, "p", 1));
    }

    #[test]
    fn structural_pseudo_classes() {
        let html = "<ul><li>1</li><li>2</li><li>3</li><li>4</li><li>5</li></ul><div><i></i></div>";
        assert!(matches("li:first-child", html, "li", 0));
        assert!(!matches("li:first-child", html, "li", 1));
        assert!(matches("li:last-child", html, "li", 4));
        assert!(matches("li:nth-child(odd)", html, "li", 0));
        assert!(matches("li:nth-child(odd)", html, "li", 2));
        assert!(!matches("li:nth-child(odd)", html, "li", 1));
        assert!(matches("li:nth-child(even)", html, "li", 1));
        assert!(matches("li:nth-child(2n + 1)", html, "li", 4));
        assert!(matches("li:nth-child(3)", html, "li", 2));
        assert!(matches("li:nth-child(-n+2)", html, "li", 0));
        assert!(!matches("li:nth-child(-n+2)", html, "li", 2));
        assert!(matches("li:nth-last-child(2)", html, "li", 3));
        assert!(matches("i:only-child", html, "i", 0));
        assert!(matches("i:empty", html, "i", 0));
        assert!(!matches("li:empty", html, "li", 0));
        assert!(matches("html:root", html, "html", 0));
        assert!(!matches("body:root", html, "body", 0));
    }

    #[test]
    fn functional_pseudo_classes() {
        let html = "<div><p class='lead intro'>a</p><p>b</p><a href='/x'>x</a><input checked disabled></div>";
        assert!(matches("p:not(.lead)", html, "p", 1));
        assert!(!matches("p:not(.lead)", html, "p", 0));
        assert!(matches("p:is(.lead, .other)", html, "p", 0));
        assert!(!matches("p:is(.lead, .other)", html, "p", 1));
        assert!(matches("p:where(.intro)", html, "p", 0));
        assert!(matches("a:link", html, "a", 0));
        assert!(matches("input:checked", html, "input", 0));
        assert!(matches("input:disabled", html, "input", 0));
        assert!(!matches("input:enabled", html, "input", 0));
        assert!(!matches("a:hover", html, "a", 0));
    }

    #[test]
    fn pseudo_elements_and_invalid_selectors_are_dropped() {
        assert!(parse_selector_list("p::before").is_empty());
        assert!(parse_selector_list("p::first-line, a::after").is_empty());
        assert!(parse_selector_list("div > > p").is_empty());
        assert!(parse_selector_list("div +").is_empty());
        assert!(parse_selector_list("..bad").is_empty());
        assert!(parse_selector_list("").is_empty());
        assert!(parse_selector_list("[unclosed").is_empty());
        let list = parse_selector_list("p::before, p.lead, p:hover");
        assert_eq!(list.len(), 2);
        assert_eq!(parse_selector_list("h2.title, h2 .sub").len(), 2);
    }

    #[test]
    fn specificity_is_computed() {
        let list = parse_selector_list("#main .card > a:hover::before, div p, a:is(.x, #y)");
        // First selector has a pseudo-element and is dropped.
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].specificity(), (0, 0, 2));
        assert_eq!(list[1].specificity(), (1, 0, 1));
        let list = parse_selector_list("ul li:first-child, .a.b, #x .y[href]");
        assert_eq!(list[0].specificity(), (0, 1, 2));
        assert_eq!(list[1].specificity(), (0, 2, 0));
        assert_eq!(list[2].specificity(), (1, 2, 0));
        let list = parse_selector_list(":where(#a .b) p, :not(.x) p");
        assert_eq!(list[0].specificity(), (0, 0, 1));
        assert_eq!(list[1].specificity(), (0, 1, 1));
    }
}
