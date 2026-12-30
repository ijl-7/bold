//! A compact DOM built from html5ever's parse tree.
//!
//! html5ever produces a reference-counted tree. Bold copies it into a flat
//! arena so nodes can be addressed by index during style resolution, layout and
//! JavaScript bridging without fighting borrows or reference cycles. The arena
//! is bounded: a hostile document cannot make the parser allocate without
//! limit.

use html5ever::tendril::TendrilSink;
use html5ever::{parse_document, ParseOpts};
use markup5ever_rcdom::{Handle, NodeData as RcNodeData, RcDom};

use crate::error::EngineError;

/// Default maximum number of nodes kept for one document.
pub const DEFAULT_MAX_NODES: usize = 60_000;

/// Attributes of an element, normalised to lower-case names.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ElementData {
    pub tag: String,
    pub id: Option<String>,
    pub classes: Vec<String>,
    pub attrs: Vec<(String, String)>,
}

impl ElementData {
    pub fn attr(&self, name: &str) -> Option<&str> {
        self.attrs
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    pub fn has_class(&self, class: &str) -> bool {
        self.classes.iter().any(|existing| existing == class)
    }
}

/// The payload of a DOM node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NodeData {
    Document,
    Element(ElementData),
    Text(String),
    Comment(String),
    Doctype(String),
}

/// One node in the arena.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Node {
    pub parent: Option<usize>,
    pub children: Vec<usize>,
    pub data: NodeData,
}

/// A parsed document. Node `0` is always the document root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dom {
    pub nodes: Vec<Node>,
}

impl Dom {
    /// Parses an HTML document, stopping with an error once `max_nodes` is
    /// exceeded.
    pub fn parse_with_limit(input: &str, max_nodes: usize) -> Result<Self, EngineError> {
        let rc_dom: RcDom = parse_document(RcDom::default(), ParseOpts::default()).one(input);
        let mut dom = Dom { nodes: Vec::new() };
        dom.copy_from_rc(&rc_dom.document, None, max_nodes)?;
        Ok(dom)
    }

    /// Parses an HTML document with the default node limit. A document over
    /// the limit yields an empty document rather than partial output; use
    /// [`Dom::parse_with_limit`] when the error matters.
    pub fn parse(input: &str) -> Self {
        Self::parse_with_limit(input, DEFAULT_MAX_NODES).unwrap_or_else(|_| Self {
            nodes: vec![Node {
                parent: None,
                children: Vec::new(),
                data: NodeData::Document,
            }],
        })
    }

    fn copy_from_rc(&mut self, handle: &Handle, parent: Option<usize>, max_nodes: usize) -> Result<usize, EngineError> {
        if self.nodes.len() >= max_nodes {
            return Err(EngineError::NodeLimit { limit: max_nodes });
        }
        let data = match &handle.data {
            RcNodeData::Document => NodeData::Document,
            RcNodeData::Doctype { name, .. } => NodeData::Doctype(name.to_string()),
            RcNodeData::Text { contents } => NodeData::Text(contents.borrow().to_string()),
            RcNodeData::Comment { contents } => NodeData::Comment(contents.to_string()),
            RcNodeData::ProcessingInstruction { .. } => NodeData::Comment(String::new()),
            RcNodeData::Element { name, attrs, .. } => {
                let tag = name.local.to_string();
                let attrs: Vec<(String, String)> = attrs
                    .borrow()
                    .iter()
                    .map(|attr| {
                        (
                            attr.name.local.to_string(),
                            attr.value.to_string(),
                        )
                    })
                    .collect();
                let id = attrs
                    .iter()
                    .find(|(key, _)| key == "id")
                    .map(|(_, value)| value.clone())
                    .filter(|value| !value.is_empty());
                let classes = attrs
                    .iter()
                    .find(|(key, _)| key == "class")
                    .map(|(_, value)| value.split_whitespace().map(str::to_string).collect())
                    .unwrap_or_default();
                NodeData::Element(ElementData {
                    tag,
                    id,
                    classes,
                    attrs,
                })
            }
        };
        let index = self.nodes.len();
        self.nodes.push(Node {
            parent,
            children: Vec::new(),
            data,
        });
        let children = handle.children.borrow().clone();
        for child in children {
            let child_index = self.copy_from_rc(&child, Some(index), max_nodes)?;
            self.nodes[index].children.push(child_index);
        }
        Ok(index)
    }

    pub fn node(&self, id: usize) -> Option<&Node> {
        self.nodes.get(id)
    }

    /// Element data for a node, or `None` for text, comments and the document.
    pub fn element(&self, id: usize) -> Option<&ElementData> {
        match &self.node(id)?.data {
            NodeData::Element(element) => Some(element),
            _ => None,
        }
    }

    pub fn tag(&self, id: usize) -> Option<&str> {
        self.element(id).map(|element| element.tag.as_str())
    }

    pub fn is_element(&self, id: usize) -> bool {
        self.element(id).is_some()
    }

    pub fn attr(&self, id: usize, name: &str) -> Option<&str> {
        self.element(id)?.attr(name)
    }

    pub fn parent(&self, id: usize) -> Option<usize> {
        self.node(id)?.parent
    }

    /// Nearest ancestor that is an element.
    pub fn parent_element(&self, id: usize) -> Option<usize> {
        let mut current = self.parent(id);
        while let Some(node) = current {
            if self.is_element(node) {
                return Some(node);
            }
            current = self.parent(node);
        }
        None
    }

    /// The element children of a node.
    pub fn element_children(&self, id: usize) -> Vec<usize> {
        self.node(id)
            .map(|node| {
                node.children
                    .iter()
                    .copied()
                    .filter(|child| self.is_element(*child))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Previous element sibling.
    pub fn prev_element_sibling(&self, id: usize) -> Option<usize> {
        let parent = self.parent(id)?;
        let siblings = &self.node(parent)?.children;
        let position = siblings.iter().position(|sibling| *sibling == id)?;
        siblings[..position]
            .iter()
            .rev()
            .copied()
            .find(|sibling| self.is_element(*sibling))
    }

    /// Index of this element among its element siblings, starting at one.
    pub fn element_index(&self, id: usize) -> usize {
        let Some(parent) = self.parent(id) else {
            return 1;
        };
        let Some(siblings) = self.node(parent).map(|node| &node.children) else {
            return 1;
        };
        siblings
            .iter()
            .take_while(|sibling| **sibling != id)
            .filter(|sibling| self.is_element(**sibling))
            .count()
            + 1
    }

    /// Number of element siblings including this element.
    pub fn element_sibling_count(&self, id: usize) -> usize {
        let Some(parent) = self.parent(id) else {
            return 1;
        };
        self.node(parent)
            .map(|node| node.children.iter().filter(|sibling| self.is_element(**sibling)).count())
            .unwrap_or(1)
    }

    /// Concatenated text of this node and its descendants.
    pub fn text_content(&self, id: usize) -> String {
        let mut out = String::new();
        self.collect_text(id, &mut out);
        out
    }

    fn collect_text(&self, id: usize, out: &mut String) {
        let Some(node) = self.node(id) else {
            return;
        };
        match &node.data {
            NodeData::Text(text) => out.push_str(text),
            NodeData::Element(_) | NodeData::Document => {
                for child in &node.children {
                    self.collect_text(*child, out);
                }
            }
            NodeData::Comment(_) | NodeData::Doctype(_) => {}
        }
    }

    /// The first element with the given tag in document order.
    pub fn find_first(&self, tag: &str) -> Option<usize> {
        self.nodes.iter().position(|node| match &node.data {
            NodeData::Element(element) => element.tag == tag,
            _ => false,
        })
    }

    /// Every element with the given tag in document order.
    pub fn find_all(&self, tag: &str) -> Vec<usize> {
        self.nodes
            .iter()
            .enumerate()
            .filter_map(|(id, node)| match &node.data {
                NodeData::Element(element) if element.tag == tag => Some(id),
                _ => None,
            })
            .collect()
    }

    /// The `<html>` element.
    pub fn root_element(&self) -> Option<usize> {
        self.find_first("html")
    }

    pub fn body(&self) -> Option<usize> {
        self.find_first("body")
    }

    pub fn head(&self) -> Option<usize> {
        self.find_first("head")
    }

    pub fn title(&self) -> String {
        self.find_first("title")
            .map(|title| collapse_whitespace(&self.text_content(title)))
            .unwrap_or_default()
    }

    /// True when the node is a descendant of an ancestor with one of the given
    /// tags (used to keep inert content out of text extraction).
    pub fn has_ancestor_tag(&self, mut id: usize, tags: &[&str]) -> bool {
        while let Some(parent) = self.parent(id) {
            if let Some(tag) = self.tag(parent) {
                if tags.contains(&tag) {
                    return true;
                }
            }
            id = parent;
        }
        false
    }
}

/// Collapses runs of ASCII whitespace to single spaces and trims the ends.
pub fn collapse_whitespace(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut pending_space = false;
    for ch in input.chars() {
        if ch.is_whitespace() {
            if !out.is_empty() {
                pending_space = true;
            }
        } else {
            if pending_space {
                out.push(' ');
                pending_space = false;
            }
            out.push(ch);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_document_structure_and_implicit_elements() {
        let dom = Dom::parse("<!doctype html><title>Bold &amp; Rust</title><p id='intro' class='lead big'>Hello <b>world</b>");
        assert!(matches!(dom.nodes[0].data, NodeData::Document));
        let html = dom.root_element().unwrap();
        assert_eq!(dom.tag(html), Some("html"));
        let head = dom.head().unwrap();
        assert_eq!(dom.tag(head), Some("head"));
        let body = dom.body().unwrap();
        assert_eq!(dom.tag(body), Some("body"));
        assert_eq!(dom.title(), "Bold & Rust");
        let paragraph = dom.find_first("p").unwrap();
        let element = dom.element(paragraph).unwrap();
        assert_eq!(element.id.as_deref(), Some("intro"));
        assert_eq!(element.classes, vec!["lead", "big"]);
        assert!(element.has_class("lead"));
        assert!(!element.has_class("missing"));
        assert_eq!(dom.text_content(body), "Hello world");
        let bold = dom.find_first("b").unwrap();
        assert_eq!(dom.parent_element(bold), Some(paragraph));
    }

    #[test]
    fn closes_unclosed_tags_and_builds_siblings() {
        let dom = Dom::parse("<ul><li>One<li>Two<li>Three</ul>");
        let items = dom.find_all("li");
        assert_eq!(items.len(), 3);
        assert_eq!(dom.text_content(items[0]), "One");
        assert_eq!(dom.text_content(items[2]), "Three");
        assert_eq!(dom.element_index(items[1]), 2);
        assert_eq!(dom.element_sibling_count(items[1]), 3);
        assert_eq!(dom.prev_element_sibling(items[2]), Some(items[1]));
        assert_eq!(dom.prev_element_sibling(items[0]), None);
    }

    #[test]
    fn node_limit_is_enforced() {
        let html = "<div>".repeat(50) + "deep" + &"</div>".repeat(50);
        let err = Dom::parse_with_limit(&html, 20).unwrap_err();
        assert_eq!(err, EngineError::NodeLimit { limit: 20 });
        let dom = Dom::parse(&html);
        assert!(dom.find_first("div").is_some());
    }

    #[test]
    fn entities_and_raw_text_elements_are_decoded() {
        let dom = Dom::parse("<p>&lt;tag&gt; &amp; &#x1F980; &#65;</p><script>if (a < b) { x = \"</p>\"; }</script><style>.a > .b { color: red }</style>");
        let paragraph = dom.find_first("p").unwrap();
        assert_eq!(dom.text_content(paragraph), "<tag> & \u{1F980} A");
        let script = dom.find_first("script").unwrap();
        assert!(dom.text_content(script).contains("a < b"));
        assert_eq!(dom.find_all("p").len(), 1);
        let style = dom.find_first("style").unwrap();
        assert!(dom.text_content(style).contains(".a > .b"));
    }

    #[test]
    fn comments_do_not_leak_into_text() {
        let dom = Dom::parse("<div>before<!-- hidden -->after</div>");
        let div = dom.find_first("div").unwrap();
        assert_eq!(dom.text_content(div), "beforeafter");
        assert!(dom.nodes.iter().any(|node| matches!(&node.data, NodeData::Comment(text) if text == " hidden ")));
    }

    #[test]
    fn whitespace_collapses_for_titles() {
        assert_eq!(collapse_whitespace("  Hello \n\t  world  "), "Hello world");
        assert_eq!(collapse_whitespace("   "), "");
        assert_eq!(collapse_whitespace("one"), "one");
    }

    #[test]
    fn ancestor_checks_walk_up() {
        let dom = Dom::parse("<div><p><span>x</span></p></div>");
        let span = dom.find_first("span").unwrap();
        assert!(dom.has_ancestor_tag(span, &["div"]));
        assert!(!dom.has_ancestor_tag(span, &["table"]));
    }
}
