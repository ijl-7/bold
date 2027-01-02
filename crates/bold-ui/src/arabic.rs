//! RTL word-order reordering for `egui 0.38` (`epaint` + `harfrust`).
//!
//! `epaint 0.38` already shapes every individual Arabic word natively using
//! `harfrust` (full OpenType GSUB/GPOS contextual ligatures and joining),
//! because `harfrust` auto-detects RTL direction per font run. However, because
//! `Geist` handles ASCII spaces and punctuation while `Tajawal` handles Arabic
//! letters, `epaint` splits sentences into separate font runs and places those
//! runs left-to-right.
//!
//! Therefore, we MUST keep every Arabic word in its original Unicode characters
//! (so `harfrust` shapes it natively) and ONLY reverse the visual order of
//! words/tokens on each line (mirroring ASCII brackets).

fn is_arabic(c: char) -> bool {
    matches!(
        c as u32,
        0x0600..=0x06FF | 0x0750..=0x077F | 0xFB50..=0xFDFF | 0xFE70..=0xFEFF
    )
}

/// Returns true when the string contains any Arabic script characters.
pub fn contains_arabic(s: &str) -> bool {
    s.chars().any(is_arabic)
}

/// Returns the right `FontId` for a `TextEdit`: when `text` contains Arabic,
/// uses the `arabic_input` family (Tajawal first) so `epaint`/`harfrust` shapes
/// the entire Arabic phrase—including spaces—in one single RTL run without
/// reversing word order while typing.
pub fn input_font(text: &str, size: f32) -> eframe::egui::FontId {
    if contains_arabic(text) {
        eframe::egui::FontId::new(size, eframe::egui::FontFamily::Name("arabic_input".into()))
    } else {
        eframe::egui::FontId::new(size, eframe::egui::FontFamily::Proportional)
    }
}

fn mirror_bracket(c: char) -> char {
    match c {
        '(' => ')',
        ')' => '(',
        '[' => ']',
        ']' => '[',
        '{' => '}',
        '}' => '{',
        _ => c,
    }
}

fn is_split_punct(c: char) -> bool {
    matches!(c, '(' | ')' | '[' | ']' | '{' | '}' | ':' | '.' | ',' | '!' | '?')
}

/// Reorders words on a single Arabic line so that when `epaint` lays out
/// font runs left-to-right, the sentence reads naturally right-to-left while
/// `harfrust` shapes every Arabic word natively.
pub fn shape_line(input: &str) -> String {
    if !contains_arabic(input) {
        return input.to_string();
    }

    // Tokenize into words and boundary ASCII punctuation so punctuation that
    // falls into the Latin font (`Geist`) lands on the visually correct side.
    let mut tokens: Vec<String> = Vec::new();
    for raw_word in input.split_whitespace() {
        let mut chars: Vec<char> = raw_word.chars().collect();
        let mut leading = Vec::new();
        while let Some(&c) = chars.first() {
            if is_split_punct(c) {
                leading.push(mirror_bracket(c).to_string());
                chars.remove(0);
            } else {
                break;
            }
        }
        let mut trailing = Vec::new();
        while let Some(&c) = chars.last() {
            if is_split_punct(c) {
                trailing.push(mirror_bracket(c).to_string());
                chars.pop();
            } else {
                break;
            }
        }
        trailing.reverse();
        let core: String = chars.into_iter().collect();

        // Keep leading/core/trailing as ordered tokens so reversing puts
        // trailing punctuation to the visual left and leading to the visual right.
        for l in leading {
            tokens.push(l);
        }
        if !core.is_empty() {
            tokens.push(core);
        }
        for t in trailing {
            tokens.push(t);
        }
    }

    // Keep consecutive pure-Latin/digit words in LTR order relative to each other
    // (e.g. "Bold Browser" stays "Bold Browser", not "Browser Bold").
    let is_pure_ltr = |tok: &str| {
        !tok.is_empty()
            && !contains_arabic(tok)
            && tok.chars().any(|c| c.is_ascii_alphanumeric())
    };
    let mut grouped: Vec<String> = Vec::new();
    let mut i = 0;
    while i < tokens.len() {
        if is_pure_ltr(&tokens[i]) {
            let mut run = tokens[i].clone();
            i += 1;
            while i < tokens.len() && is_pure_ltr(&tokens[i]) {
                run.push(' ');
                run.push_str(&tokens[i]);
                i += 1;
            }
            grouped.push(run);
        } else {
            grouped.push(tokens[i].clone());
            i += 1;
        }
    }

    grouped.reverse();

    // Join tokens with spaces, avoiding extra spaces next to attached punctuation.
    let mut out = String::with_capacity(input.len() + 8);
    for (idx, tok) in grouped.iter().enumerate() {
        if idx > 0 {
            let prev = &grouped[idx - 1];
            let no_space = matches!(prev.as_str(), "(" | "[" | "{")
                || matches!(tok.as_str(), ")" | "]" | "}" | ":" | "." | "," | "!" | "?");
            if !no_space {
                out.push(' ');
            }
        }
        out.push_str(tok);
    }
    out
}

/// Reorders each line of a string (splitting on explicit `\n`).
pub fn shape(input: &str) -> String {
    if !contains_arabic(input) {
        return input.to_string();
    }
    input
        .split('\n')
        .map(shape_line)
        .collect::<Vec<_>>()
        .join("\n")
}

/// Word-wraps an Arabic paragraph in logical reading order (line 1 at top,
/// line 2 below it, ...), then reorders each line's words for RTL display
/// while preserving native `harfrust` shaping inside every word.
pub fn shape_wrapped(input: &str, max_chars: usize) -> String {
    if !contains_arabic(input) {
        return input.to_string();
    }
    let limit = max_chars.max(16);
    let mut lines: Vec<String> = Vec::new();
    for para in input.split('\n') {
        let mut current = String::new();
        let mut cur_len = 0usize;
        for word in para.split_whitespace() {
            let wlen = word.chars().count();
            if cur_len > 0 && cur_len + 1 + wlen > limit {
                lines.push(shape_line(&current));
                current.clear();
                cur_len = 0;
            }
            if cur_len > 0 {
                current.push(' ');
                cur_len += 1;
            }
            current.push_str(word);
            cur_len += wlen;
        }
        if !current.is_empty() || para.is_empty() {
            lines.push(shape_line(&current));
        }
    }
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn english_passes_through_unchanged() {
        assert_eq!(shape("Bold Browser v0.1.0"), "Bold Browser v0.1.0");
    }

    #[test]
    fn reorders_arabic_words_without_reversing_letters() {
        let s = shape_line("متصفح Bold Browser سريع");
        assert_eq!(s, "سريع Bold Browser متصفح");
    }

    #[test]
    fn wraps_lines_in_logical_top_to_bottom_order() {
        let s = shape_wrapped("قال الله تعالى إن السمع والبصر والفؤاد", 22);
        let lines: Vec<&str> = s.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].ends_with("قال"));
        assert!(lines[1].starts_with("والفؤاد"));
    }
}
