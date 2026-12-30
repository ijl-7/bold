//! Netscape bookmark file import and export.
//!
//! Most browsers export bookmarks as the Netscape bookmark format: nested
//! `<DL>` lists with `<H3>` folder names and `<A HREF>` links. Bold reads and
//! writes that format so bookmarks can move in and out without a conversion
//! tool.

use std::collections::BTreeMap;

use crate::models::{Bookmark, DEFAULT_FOLDER};

/// A bookmark parsed from an HTML bookmark file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportedBookmark {
    pub title: String,
    pub url: String,
    pub folder: String,
    pub created_at: Option<u64>,
}

/// Escapes text for HTML element content and double-quoted attributes.
fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 8);
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Decodes named and numeric HTML character references.
fn decode_entities(input: &str) -> String {
    if !input.contains('&') {
        return input.to_string();
    }
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(index) = rest.find('&') {
        out.push_str(&rest[..index]);
        let after = &rest[index..];
        let Some(end) = after.find(';').filter(|end| *end <= 10) else {
            out.push('&');
            rest = &rest[index + 1..];
            continue;
        };
        let entity = &after[1..end];
        let decoded = match entity {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            "nbsp" => Some(' '),
            _ => {
                let code = if let Some(hex) = entity.strip_prefix("#x").or_else(|| entity.strip_prefix("#X")) {
                    u32::from_str_radix(hex, 16).ok()
                } else if let Some(dec) = entity.strip_prefix('#') {
                    dec.parse::<u32>().ok()
                } else {
                    None
                };
                code.and_then(char::from_u32)
            }
        };
        match decoded {
            Some(ch) => {
                out.push(ch);
                rest = &after[end + 1..];
            }
            None => {
                out.push('&');
                rest = &rest[index + 1..];
            }
        }
    }
    out.push_str(rest);
    out
}

struct FolderNode<'a> {
    children: BTreeMap<String, FolderNode<'a>>,
    bookmarks: Vec<&'a Bookmark>,
}

impl<'a> FolderNode<'a> {
    fn new() -> Self {
        Self {
            children: BTreeMap::new(),
            bookmarks: Vec::new(),
        }
    }

    fn insert(&mut self, path: &[String], bookmark: &'a Bookmark) {
        match path.split_first() {
            Some((head, tail)) => self
                .children
                .entry(head.clone())
                .or_insert_with(Self::new)
                .insert(tail, bookmark),
            None => self.bookmarks.push(bookmark),
        }
    }

    fn render(&self, name: Option<&str>, depth: usize, out: &mut String) {
        let indent = "    ".repeat(depth);
        if let Some(name) = name {
            out.push_str(&format!("{indent}<DT><H3>{}</H3>\n", escape_html(name)));
            out.push_str(&format!("{indent}<DL><p>\n"));
        }
        let inner_indent = if name.is_some() { "    ".repeat(depth + 1) } else { indent.clone() };
        let mut bookmarks = self.bookmarks.clone();
        bookmarks.sort_by_key(|bookmark| (bookmark.position, bookmark.id));
        for bookmark in bookmarks {
            out.push_str(&format!(
                "{inner_indent}<DT><A HREF=\"{}\" ADD_DATE=\"{}\">{}</A>\n",
                escape_html(&bookmark.url),
                bookmark.created_at,
                escape_html(&bookmark.title)
            ));
        }
        for (child_name, child) in &self.children {
            child.render(Some(child_name), depth + 1, out);
        }
        if name.is_some() {
            out.push_str(&format!("{indent}</DL><p>\n"));
        }
    }
}

/// Splits a folder path such as `Work/Rust` into clean segments. Empty
/// segments are dropped; a path with no segments becomes the default folder.
fn folder_segments(folder: &str) -> Vec<String> {
    let segments: Vec<String> = folder
        .split('/')
        .map(str::trim)
        .filter(|segment| !segment.is_empty())
        .map(str::to_string)
        .collect();
    if segments.is_empty() {
        vec![DEFAULT_FOLDER.to_string()]
    } else {
        segments
    }
}

/// Serialises bookmarks as a Netscape bookmark file.
pub fn bookmarks_to_html(bookmarks: &[Bookmark]) -> String {
    let mut root: FolderNode<'_> = FolderNode::new();
    // Folders are shown in a stable order: the bookmarks bar first, then the
    // remaining folders alphabetically.
    let mut folders: BTreeMap<String, Vec<&Bookmark>> = BTreeMap::new();
    for bookmark in bookmarks {
        let segments = folder_segments(&bookmark.folder);
        let key = segments.join("/");
        folders.entry(key).or_default().push(bookmark);
    }
    let mut ordered: Vec<(Vec<String>, Vec<&Bookmark>)> = folders
        .into_iter()
        .map(|(key, items)| (key.split('/').map(str::to_string).collect(), items))
        .collect();
    ordered.sort_by(|(a, _), (b, _)| {
        let a_default = a.first().map(String::as_str) == Some(DEFAULT_FOLDER);
        let b_default = b.first().map(String::as_str) == Some(DEFAULT_FOLDER);
        b_default.cmp(&a_default).then_with(|| a.cmp(b))
    });
    for (segments, items) in ordered {
        // Stash the bookmarks by inserting each one under its folder path.
        for bookmark in items {
            root.insert(&segments, bookmark);
        }
    }

    let mut out = String::new();
    out.push_str("<!DOCTYPE NETSCAPE-Bookmark-file-1>\n");
    out.push_str("<!-- This is an automatically generated file. It will be read and overwritten. DO NOT EDIT. -->\n");
    out.push_str("<META HTTP-EQUIV=\"Content-Type\" CONTENT=\"text/html; charset=UTF-8\">\n");
    out.push_str("<TITLE>Bookmarks</TITLE>\n<H1>Bookmarks</H1>\n<DL><p>\n");
    root.render(None, 1, &mut out);
    out.push_str("</DL><p>\n");
    out
}

/// Returns the byte offset of the `>` that closes the tag starting at
/// `tag[0] == '<'`, ignoring `>` inside quoted attribute values.
fn tag_end(tag: &str) -> Option<usize> {
    let mut quote: Option<char> = None;
    for (index, ch) in tag.char_indices().skip(1) {
        match quote {
            Some(active) if ch == active => quote = None,
            Some(_) => {}
            None if ch == '"' || ch == '\'' => quote = Some(ch),
            None if ch == '>' => return Some(index),
            None => {}
        }
    }
    None
}

/// Parses the attributes of a tag body (the text after the tag name).
fn parse_attributes(input: &str) -> Vec<(String, String)> {
    let mut attributes = Vec::new();
    let chars: Vec<char> = input.chars().collect();
    let mut index = 0;
    while index < chars.len() {
        while index < chars.len() && (chars[index].is_whitespace() || chars[index] == '/') {
            index += 1;
        }
        let start = index;
        while index < chars.len() && !chars[index].is_whitespace() && chars[index] != '=' && chars[index] != '/' {
            index += 1;
        }
        if start == index {
            index += 1;
            continue;
        }
        let name: String = chars[start..index].iter().collect::<String>().to_ascii_lowercase();
        while index < chars.len() && chars[index].is_whitespace() {
            index += 1;
        }
        if index >= chars.len() || chars[index] != '=' {
            attributes.push((name, String::new()));
            continue;
        }
        index += 1;
        while index < chars.len() && chars[index].is_whitespace() {
            index += 1;
        }
        if index >= chars.len() {
            attributes.push((name, String::new()));
            break;
        }
        let value = if chars[index] == '"' || chars[index] == '\'' {
            let quote = chars[index];
            index += 1;
            let start = index;
            while index < chars.len() && chars[index] != quote {
                index += 1;
            }
            let value: String = chars[start..index].iter().collect();
            if index < chars.len() {
                index += 1;
            }
            value
        } else {
            let start = index;
            while index < chars.len() && !chars[index].is_whitespace() {
                index += 1;
            }
            chars[start..index].iter().collect()
        };
        attributes.push((name, decode_entities(&value)));
    }
    attributes
}

fn attribute(attributes: &[(String, String)], name: &str) -> Option<String> {
    attributes
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.clone())
}

fn is_web_url(url: &str) -> bool {
    let lower = url.trim().to_ascii_lowercase();
    (lower.starts_with("http://") && lower.len() > 7) || (lower.starts_with("https://") && lower.len() > 8)
}

/// Extracts bookmarks from a Netscape bookmark file. Non-web links such as
/// `javascript:` bookmarklets are skipped, nested folders become `/` separated
/// paths, and malformed markup is tolerated.
pub fn parse_bookmarks_html(html: &str) -> Vec<ImportedBookmark> {
    let mut out = Vec::new();
    // Each `<DL>` pushes the folder it opens; the root list pushes `None`.
    let mut folder_stack: Vec<Option<String>> = Vec::new();
    let mut pending_folder: Option<String> = None;
    let mut capture_anchor = false;
    let mut capture_folder = false;
    let mut buffer = String::new();
    let mut current: Option<ImportedBookmark> = None;
    let mut cursor = 0usize;

    while let Some(relative) = html[cursor..].find('<') {
        let lt = cursor + relative;
        if capture_anchor || capture_folder {
            buffer.push_str(&html[cursor..lt]);
        }
        let Some(gt) = tag_end(&html[lt..]) else {
            break;
        };
        let tag = &html[lt + 1..lt + gt];
        cursor = lt + gt + 1;

        if tag.starts_with('!') || tag.starts_with('?') {
            continue;
        }
        let closing = tag.starts_with('/');
        let body = tag.trim_start_matches('/').trim_start();
        let name_end = body
            .find(|c: char| c.is_whitespace() || c == '/')
            .unwrap_or(body.len());
        let name = body[..name_end].to_ascii_lowercase();

        if closing {
            match name.as_str() {
                "a" => {
                    if let Some(mut bookmark) = current.take() {
                        let title = decode_entities(buffer.trim());
                        bookmark.title = if title.is_empty() { bookmark.url.clone() } else { title };
                        if is_web_url(&bookmark.url) {
                            out.push(bookmark);
                        }
                    }
                    capture_anchor = false;
                    buffer.clear();
                }
                "h3" => {
                    let title = decode_entities(buffer.trim());
                    pending_folder = (!title.is_empty()).then_some(title);
                    capture_folder = false;
                    buffer.clear();
                }
                "dl" => {
                    folder_stack.pop();
                }
                _ => {}
            }
            continue;
        }

        match name.as_str() {
            "a" => {
                let attributes = parse_attributes(&body[name_end..]);
                let href = attribute(&attributes, "href").unwrap_or_default().trim().to_string();
                let created_at = attribute(&attributes, "add_date")
                    .or_else(|| attribute(&attributes, "last_modified"))
                    .and_then(|raw| raw.trim().parse::<u64>().ok());
                let folder = {
                    let parts: Vec<&str> = folder_stack.iter().flatten().map(String::as_str).collect();
                    if parts.is_empty() {
                        DEFAULT_FOLDER.to_string()
                    } else {
                        parts.join("/")
                    }
                };
                current = Some(ImportedBookmark {
                    title: String::new(),
                    url: decode_entities(&href),
                    folder,
                    created_at,
                });
                capture_anchor = true;
                buffer.clear();
            }
            "h3" => {
                capture_folder = true;
                buffer.clear();
            }
            "dl" => {
                // An `<H3>` directly before the list names this folder. An
                // interleaved `<DT>` does not clear `pending_folder`.
                folder_stack.push(pending_folder.take());
            }
            _ => {}
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bookmark(id: i64, title: &str, url: &str, folder: &str, position: i64) -> Bookmark {
        Bookmark {
            id,
            title: title.to_string(),
            url: url.to_string(),
            folder: folder.to_string(),
            position,
            created_at: 1_700_000_000 + id as u64,
        }
    }

    #[test]
    fn export_contains_netscape_header_and_links() {
        let items = vec![
            bookmark(1, "Rust & Cargo", "https://www.rust-lang.org/?a=1&b=2", DEFAULT_FOLDER, 0),
            bookmark(2, "Docs", "https://doc.rust-lang.org/", DEFAULT_FOLDER, 1),
        ];
        let html = bookmarks_to_html(&items);
        assert!(html.starts_with("<!DOCTYPE NETSCAPE-Bookmark-file-1>\n"));
        assert!(html.contains("<H3>Bookmarks bar</H3>"));
        assert!(html.contains("HREF=\"https://www.rust-lang.org/?a=1&amp;b=2\" ADD_DATE=\"1700000001\">Rust &amp; Cargo</A>"));
        assert!(html.contains(">Docs</A>"));
        assert!(!html.contains("<H3>Docs</H3>"));
    }

    #[test]
    fn round_trip_preserves_titles_urls_folders_and_dates() {
        let items = vec![
            bookmark(1, "Home", "https://example.com/", DEFAULT_FOLDER, 0),
            bookmark(2, "Ownership", "https://doc.rust-lang.org/book/ch04-00-understanding-ownership.html", "Work/Rust", 0),
            bookmark(3, "Search", "https://duckduckgo.com/", "Work", 0),
            bookmark(4, "Quote \" and <tag>", "https://example.org/?q=a%20b&x=1", "Other bookmarks", 0),
        ];
        let html = bookmarks_to_html(&items);
        let parsed = parse_bookmarks_html(&html);
        assert_eq!(parsed.len(), 4);
        let ownership = parsed.iter().find(|item| item.url.contains("ownership")).unwrap();
        assert_eq!(ownership.title, "Ownership");
        assert_eq!(ownership.folder, "Work/Rust");
        assert_eq!(ownership.created_at, Some(1_700_000_002));
        let search = parsed.iter().find(|item| item.url == "https://duckduckgo.com/").unwrap();
        assert_eq!(search.folder, "Work");
        let quoted = parsed.iter().find(|item| item.url.starts_with("https://example.org/")).unwrap();
        assert_eq!(quoted.title, "Quote \" and <tag>");
        assert_eq!(quoted.url, "https://example.org/?q=a%20b&x=1");
        assert_eq!(quoted.folder, "Other bookmarks");
        let home = parsed.iter().find(|item| item.url == "https://example.com/").unwrap();
        assert_eq!(home.folder, DEFAULT_FOLDER);
    }

    #[test]
    fn parses_typical_browser_export() {
        let html = r#"<!DOCTYPE NETSCAPE-Bookmark-file-1>
<META HTTP-EQUIV="Content-Type" CONTENT="text/html; charset=UTF-8">
<TITLE>Bookmarks</TITLE>
<H1>Bookmarks</H1>
<DL><p>
    <DT><H3 ADD_DATE="1600000000" LAST_MODIFIED="1600000100" PERSONAL_TOOLBAR_FOLDER="true">Bookmarks bar</H3>
    <DD>Links shown on the bar
    <DL><p>
        <DT><A HREF="https://news.ycombinator.com/" ADD_DATE="1600000200" ICON="data:image/png;base64,AAAA">Hacker News</A>
        <DT><H3 ADD_DATE="1600000300">Reading</H3>
        <DL><p>
            <DT><A HREF='https://longreads.example/essay?utm_source=share' ADD_DATE="1600000400">A &amp; B &#8212; essay</A>
            <DT><A HREF="javascript:alert(1)">Bookmarklet</A>
        </DL><p>
        <DT><A HREF="https://example.com/" ADD_DATE="1600000500"></A>
    </DL><p>
    <DT><H3>Other bookmarks</H3>
    <DL><p>
        <DT><A HREF="http://legacy.example/path">Legacy site</A>
        <DD>Old notes
    </DL><p>
</DL><p>
"#;
        let parsed = parse_bookmarks_html(html);
        let urls: Vec<&str> = parsed.iter().map(|item| item.url.as_str()).collect();
        assert_eq!(
            urls,
            vec![
                "https://news.ycombinator.com/",
                "https://longreads.example/essay?utm_source=share",
                "https://example.com/",
                "http://legacy.example/path",
            ]
        );
        assert_eq!(parsed[0].folder, "Bookmarks bar");
        assert_eq!(parsed[0].title, "Hacker News");
        assert_eq!(parsed[0].created_at, Some(1_600_000_200));
        assert_eq!(parsed[1].folder, "Bookmarks bar/Reading");
        assert_eq!(parsed[1].title, "A & B \u{2014} essay");
        assert!(parsed.iter().all(|item| !item.url.starts_with("javascript:")));
        // An anchor without text falls back to its URL.
        assert_eq!(parsed[2].title, "https://example.com/");
        assert_eq!(parsed[3].folder, "Other bookmarks");
        assert_eq!(parsed[3].created_at, None);
    }

    #[test]
    fn empty_input_is_empty_output() {
        assert!(parse_bookmarks_html("").is_empty());
        assert!(parse_bookmarks_html("<html><body>No bookmarks here</body></html>").is_empty());
    }

    #[test]
    fn malformed_markup_does_not_panic() {
        let inputs = [
            "<DL><DT><A HREF=\"https://example.com/\"",
            "<A HREF=https://example.com/>Unquoted</A>",
            "<a href=\"https://example.com/\" add_date=\"not-a-number\">Bad date</a>",
            "<<<<>>>>",
            "<DL><H3>Unclosed <DL><A HREF='https://example.com/'>Link</A>",
            "<A HREF=\"https://example.com/a&amp;b\">Broken &amp entity</A>",
        ];
        for input in inputs {
            let parsed = parse_bookmarks_html(input);
            assert!(parsed.len() <= 1, "{input:?} produced {parsed:?}");
        }
    }

    #[test]
    fn entity_decoding_handles_named_and_numeric_forms() {
        assert_eq!(decode_entities("A &amp; B &lt;3&gt; &quot;x&quot; &#39;y&#39;"), "A & B <3> \"x\" 'y'");
        assert_eq!(decode_entities("&#x27;hex&#x27; and &#65;"), "'hex' and A");
        assert_eq!(decode_entities("Tom & Jerry &unknown; &"), "Tom & Jerry &unknown; &");
        assert_eq!(decode_entities("plain text"), "plain text");
    }

    #[test]
    fn export_of_empty_list_is_valid() {
        let html = bookmarks_to_html(&[]);
        assert!(html.contains("<DL><p>\n</DL><p>"));
        assert!(parse_bookmarks_html(&html).is_empty());
    }

    #[test]
    fn folders_are_nested_in_export() {
        let items = vec![
            bookmark(1, "A", "https://a.example/", "Work/Rust/Async", 0),
            bookmark(2, "B", "https://b.example/", "Work", 1),
        ];
        let html = bookmarks_to_html(&items);
        let work = html.find("<H3>Work</H3>").unwrap();
        let rust = html.find("<H3>Rust</H3>").unwrap();
        let r#async = html.find("<H3>Async</H3>").unwrap();
        assert!(work < rust && rust < r#async, "{html}");
        // "B" is directly in Work, so it appears before the nested Rust folder.
        let b_pos = html.find("https://b.example/").unwrap();
        assert!(work < b_pos && b_pos < rust, "{html}");
    }
}
