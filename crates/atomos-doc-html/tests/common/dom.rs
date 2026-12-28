// SPDX-License-Identifier: Apache-2.0

//! The page as a browser parses it: html5ever's tokenizer and tree builder
//! -- the HTML standard's parsing algorithm -- building a tree of the
//! test's own, with every parse error the algorithm reports kept. It is
//! the oracle of "the page parses without error", and the tree the other
//! tests read the page by.

use std::borrow::Cow;
use std::cell::RefCell;
use std::rc::Rc;

use html5ever::interface::{ElementFlags, NodeOrText, QuirksMode, TreeSink};
use html5ever::tendril::{StrTendril, TendrilSink};
use html5ever::tree_builder::TreeBuilderOpts;
use html5ever::{Attribute, ParseOpts, QualName, parse_document};

/// A node of the tree.
#[derive(Debug)]
pub(crate) struct Node {
    /// Its element's name; none for the document, text and comments.
    pub(crate) name: Option<QualName>,
    /// Its attributes, in the order the page writes them.
    pub(crate) attributes: RefCell<Vec<(String, String)>>,
    /// Its text, for a text node.
    pub(crate) text: RefCell<String>,
    /// What it holds.
    pub(crate) children: RefCell<Vec<Rc<Node>>>,
}

impl Node {
    /// A node of `name`.
    fn new(name: Option<QualName>) -> Rc<Self> {
        Rc::new(Self {
            name,
            attributes: RefCell::new(Vec::new()),
            text: RefCell::new(String::new()),
            children: RefCell::new(Vec::new()),
        })
    }

    /// Its element's local name, "" for any other node.
    pub(crate) fn tag(&self) -> String {
        self.name
            .as_ref()
            .map_or_else(String::new, |name| name.local.to_string())
    }

    /// The value of its attribute `name`.
    pub(crate) fn attribute(&self, name: &str) -> Option<String> {
        self.attributes
            .borrow()
            .iter()
            .find(|(given, _)| given == name)
            .map(|(_, value)| value.clone())
    }

    /// Every node below it, itself first, in document order.
    pub(crate) fn all(self: &Rc<Self>) -> Vec<Rc<Self>> {
        let mut out = vec![Rc::clone(self)];
        for child in self.children.borrow().iter() {
            out.extend(child.all());
        }
        out
    }

    /// Every element below it of the local name `tag`.
    pub(crate) fn elements(self: &Rc<Self>, tag: &str) -> Vec<Rc<Self>> {
        self.all()
            .into_iter()
            .filter(|node| node.tag() == tag)
            .collect()
    }

    /// Its text and every text below it, joined.
    pub(crate) fn content(&self) -> String {
        let mut out = self.text.borrow().clone();
        for child in self.children.borrow().iter() {
            out.push_str(&child.content());
        }
        out
    }
}

/// The tree builder's sink: the document and the errors reported.
struct Sink {
    document: Rc<Node>,
    errors: RefCell<Vec<String>>,
}

impl TreeSink for Sink {
    type Handle = Rc<Node>;
    type Output = (Rc<Node>, Vec<String>);
    type ElemName<'a> = &'a QualName;

    fn finish(self) -> Self::Output {
        (self.document, self.errors.into_inner())
    }

    fn parse_error(&self, message: Cow<'static, str>) {
        self.errors.borrow_mut().push(message.into_owned());
    }

    fn get_document(&self) -> Self::Handle {
        Rc::clone(&self.document)
    }

    fn elem_name<'a>(&'a self, target: &'a Self::Handle) -> Self::ElemName<'a> {
        target.name.as_ref().expect("an element")
    }

    fn create_element(
        &self,
        name: QualName,
        attributes: Vec<Attribute>,
        _: ElementFlags,
    ) -> Self::Handle {
        let node = Node::new(Some(name));
        node.attributes
            .borrow_mut()
            .extend(attributes.into_iter().map(|attribute| {
                (
                    attribute.name.local.to_string(),
                    attribute.value.to_string(),
                )
            }));
        node
    }

    fn create_comment(&self, _: StrTendril) -> Self::Handle {
        Node::new(None)
    }

    fn create_pi(&self, _: StrTendril, _: StrTendril) -> Self::Handle {
        Node::new(None)
    }

    fn append(&self, parent: &Self::Handle, child: NodeOrText<Self::Handle>) {
        match child {
            NodeOrText::AppendNode(node) => parent.children.borrow_mut().push(node),
            NodeOrText::AppendText(text) => {
                let node = Node::new(None);
                node.text.borrow_mut().push_str(&text);
                parent.children.borrow_mut().push(node);
            }
        }
    }

    fn append_based_on_parent_node(
        &self,
        element: &Self::Handle,
        _: &Self::Handle,
        child: NodeOrText<Self::Handle>,
    ) {
        self.append(element, child);
    }

    fn append_doctype_to_document(&self, _: StrTendril, _: StrTendril, _: StrTendril) {}

    fn get_template_contents(&self, target: &Self::Handle) -> Self::Handle {
        Rc::clone(target)
    }

    fn same_node(&self, one: &Self::Handle, two: &Self::Handle) -> bool {
        Rc::ptr_eq(one, two)
    }

    fn set_quirks_mode(&self, mode: QuirksMode) {
        if mode != QuirksMode::NoQuirks {
            self.errors
                .borrow_mut()
                .push(format!("the page is in {mode:?}"));
        }
    }

    fn append_before_sibling(&self, _: &Self::Handle, _: NodeOrText<Self::Handle>) {
        self.errors
            .borrow_mut()
            .push("content was moved before a sibling (foster parenting)".to_owned());
    }

    fn add_attrs_if_missing(&self, _: &Self::Handle, _: Vec<Attribute>) {
        self.errors
            .borrow_mut()
            .push("a second html or body start tag".to_owned());
    }

    fn remove_from_parent(&self, _: &Self::Handle) {
        self.errors
            .borrow_mut()
            .push("a node was removed from its parent".to_owned());
    }

    fn reparent_children(&self, _: &Self::Handle, _: &Self::Handle) {
        self.errors
            .borrow_mut()
            .push("children were moved to another parent (adoption agency)".to_owned());
    }
}

/// `page` parsed by HTML's algorithm: its document node, and every parse
/// error reported, the tree builder's exact messages.
pub(crate) fn parse(page: &str) -> (Rc<Node>, Vec<String>) {
    let options = ParseOpts {
        tree_builder: TreeBuilderOpts {
            exact_errors: true,
            scripting_enabled: false,
            ..TreeBuilderOpts::default()
        },
        ..ParseOpts::default()
    };
    parse_document(
        Sink {
            document: Node::new(None),
            errors: RefCell::new(Vec::new()),
        },
        options,
    )
    .one(StrTendril::from(page))
}
