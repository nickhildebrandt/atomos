// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! A document as it was written: every element with the prefix it was
//! written under, the namespace declarations it made, its place and the
//! comment before it, its attributes in the order written, its text, the
//! elements and the processing instructions inside it in the order they
//! stand -- what canonicalisation ([`crate::canonical`]) renders, and what
//! [`crate::resolved`] resolves into the caller's namespaces.
//!
//! It is read under the bounds and refusals [`crate::read()`] says, by the
//! one walk through the tokeniser both share: the reader's tree and this
//! one are two builds of the same walk. A namespace's URI is kept once in
//! the document, and an element or an attribute holds its index
//! ([`Namespace`]): a document of many elements in a long namespace costs
//! no more than its bytes. An element's and an attribute's namespace is
//! the one the reader resolves, from the declarations as the reader binds
//! them, their values' references resolved: what canonicalisation renders
//! and what a reader is given are one namespace, however its URI was
//! spelled. Processing instructions count against [`Bounds::elements`] as
//! elements do. A comment is kept as the comment of the element it stands
//! before, as [`crate::Element::comment`] says, and nowhere else: canonical
//! XML without comments, the only form atomos renders, omits it.

use std::borrow::Cow;
use std::collections::BTreeMap;

use atomos_text_location::Location;

use crate::read::{Build, Start, walk};
use crate::{Bounds, Error};

/// A namespace of the document's, by its place in [`Document::uri`]'s
/// table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Namespace(usize);

/// A document: the processing instructions before its root element, the
/// root element, and those after it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Document {
    /// The namespaces' URIs, each once, in the order first met: what a
    /// [`Namespace`] is the place of.
    pub namespaces: Vec<String>,
    /// The processing instructions before the root element.
    pub before: Vec<Instruction>,
    /// The root element.
    pub root: ElementNode,
    /// The processing instructions after the root element.
    pub after: Vec<Instruction>,
}

/// An element as written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElementNode {
    /// Its place in document order: the root element is 0, and each
    /// element after it one more than the one before.
    pub ordinal: usize,
    /// Where it is in the document: the place of its start tag's `<`.
    pub at: Location,
    /// The prefix it was written under; `None` for none.
    pub prefix: Option<String>,
    /// Its namespace; `None` for none.
    pub namespace: Option<Namespace>,
    /// Its local name.
    pub name: String,
    /// The namespace declarations it makes, in the order written.
    pub declarations: Vec<Declaration>,
    /// Its attributes, in the order written; its declarations are none of
    /// them.
    pub attributes: Vec<AttributeNode>,
    /// What stands inside it, in order.
    pub content: Vec<Content>,
    /// The comment just before it, as [`crate::Element::comment`] says.
    pub comment: Option<String>,
}

/// A namespace declaration: `xmlns="..."` or `xmlns:<prefix>="..."`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Declaration {
    /// The prefix it binds; `None` for the default namespace.
    pub prefix: Option<String>,
    /// The namespace it binds it to; `None` where it undeclares the
    /// default namespace (`xmlns=""`).
    pub namespace: Option<Namespace>,
}

/// An attribute as written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttributeNode {
    /// The prefix it was written under; `None` for none.
    pub prefix: Option<String>,
    /// Its namespace; `None` for none, which an attribute without a prefix
    /// is in.
    pub namespace: Option<Namespace>,
    /// Its local name.
    pub name: String,
    /// Its value, normalised as XML 1.0 normalises an attribute's value of
    /// no declared type: its references resolved, a tab, a line feed and a
    /// carriage return written literally made a space.
    pub value: String,
}

/// A processing instruction: its target, and its data with the space
/// before it taken away and its line ends normalised.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Instruction {
    /// Its target.
    pub target: String,
    /// Its data.
    pub data: String,
}

/// What stands inside an element.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Content {
    /// An element.
    Element(ElementNode),
    /// Text: character data, character sections and references, as
    /// characters, the text between two other pieces of content put
    /// together.
    Text(String),
    /// A processing instruction.
    Instruction(Instruction),
}

impl Document {
    /// The URI of `namespace`.
    #[must_use]
    pub fn uri(&self, namespace: Namespace) -> &str {
        // A namespace is only ever made by the document that holds it.
        self.namespaces.get(namespace.0).map_or("", String::as_str)
    }

    /// The URI of `namespace`, the empty one for none.
    #[must_use]
    pub fn uri_of(&self, namespace: Option<Namespace>) -> &str {
        namespace.map_or("", |namespace| self.uri(namespace))
    }

    /// The element whose [`ElementNode::ordinal`] is `ordinal`.
    #[must_use]
    pub fn element(&self, ordinal: usize) -> Option<&ElementNode> {
        self.root.find(&|node| node.ordinal == ordinal)
    }
}

impl ElementNode {
    /// The first element at or below it, in document order, of which
    /// `wanted` holds.
    #[must_use]
    pub fn find(&self, wanted: &dyn Fn(&Self) -> bool) -> Option<&Self> {
        if wanted(self) {
            return Some(self);
        }
        self.elements().find_map(|child| child.find(wanted))
    }

    /// The elements directly inside it, in order.
    pub fn elements(&self) -> impl Iterator<Item = &Self> {
        self.content.iter().filter_map(|content| match content {
            Content::Element(element) => Some(element),
            Content::Text(_) | Content::Instruction(_) => None,
        })
    }

    /// Its text: every piece of text directly inside it, put together.
    #[must_use]
    pub fn text(&self) -> String {
        self.content
            .iter()
            .filter_map(|content| match content {
                Content::Text(text) => Some(text.as_str()),
                Content::Element(_) | Content::Instruction(_) => None,
            })
            .collect()
    }

    /// The value of its attribute `name` in no namespace.
    #[must_use]
    pub fn attribute(&self, name: &str) -> Option<&str> {
        self.attributes
            .iter()
            .find(|attribute| attribute.namespace.is_none() && attribute.name == name)
            .map(|attribute| attribute.value.as_str())
    }
}

/// The document as the walk builds it: the namespaces met, each once, the
/// elements counted in document order, and the processing instructions
/// outside the root element.
#[derive(Default)]
struct Written {
    /// The namespaces met, each once.
    namespaces: Vec<String>,
    /// Each namespace's place in `namespaces`.
    known: BTreeMap<String, Namespace>,
    /// The elements met so far.
    elements: usize,
    /// The processing instructions before the root element.
    before: Vec<Instruction>,
    /// The processing instructions after the root element.
    after: Vec<Instruction>,
}

impl Written {
    /// The namespace `uri`, taken into the table where it is new.
    fn namespace(&mut self, uri: &str) -> Namespace {
        if let Some(known) = self.known.get(uri) {
            return *known;
        }
        let namespace = Namespace(self.namespaces.len());
        self.namespaces.push(uri.to_owned());
        self.known.insert(uri.to_owned(), namespace);
        namespace
    }
}

impl<'a> Build<'a> for Written {
    type Node = ElementNode;

    const INSTRUCTIONS: bool = true;

    fn element(&mut self, start: Start<'_, 'a>) -> ElementNode {
        let declarations = start
            .declarations()
            .map(|(prefix, uri)| Declaration {
                prefix: prefix.map(str::to_owned),
                namespace: (!uri.is_empty()).then(|| self.namespace(uri)),
            })
            .collect();
        let ordinal = self.elements;
        self.elements += 1;
        ElementNode {
            ordinal,
            at: start.at,
            prefix: start.prefix.map(str::to_owned),
            namespace: start.namespace.map(|uri| self.namespace(uri)),
            name: start.local.to_owned(),
            declarations,
            attributes: Vec::with_capacity(start.attributes),
            content: Vec::new(),
            comment: start.comment,
        }
    }

    fn attribute(
        &mut self,
        node: &mut ElementNode,
        prefix: Option<&'a str>,
        local: &'a str,
        namespace: Option<&str>,
        value: Cow<'a, str>,
    ) {
        let namespace = namespace.map(|uri| self.namespace(uri));
        node.attributes.push(AttributeNode {
            prefix: prefix.map(str::to_owned),
            namespace,
            name: local.to_owned(),
            value: value.into_owned(),
        });
    }

    fn text(node: &mut ElementNode, text: &str) {
        match node.content.last_mut() {
            Some(Content::Text(before)) => before.push_str(text),
            _ => node.content.push(Content::Text(text.to_owned())),
        }
    }

    fn child(parent: &mut ElementNode, child: ElementNode) {
        parent.content.push(Content::Element(child));
    }

    fn instruction(
        &mut self,
        innermost: Option<&mut ElementNode>,
        after: bool,
        target: &'a str,
        data: String,
    ) {
        let instruction = Instruction {
            target: target.to_owned(),
            data,
        };
        match (innermost, after) {
            (Some(innermost), _) => innermost.content.push(Content::Instruction(instruction)),
            (None, false) => self.before.push(instruction),
            (None, true) => self.after.push(instruction),
        }
    }
}

/// The document `input` is, read within `bounds`.
///
/// # Errors
///
/// [`Error`], naming the bound exceeded or what is malformed, and the
/// place in `input` where the reader met it, as [`crate::read()`] refuses
/// it.
pub fn read(input: &[u8], bounds: &Bounds) -> Result<Document, Error> {
    let (root, written) = walk(input, bounds, None, Written::default())?;
    Ok(Document {
        namespaces: written.namespaces,
        before: written.before,
        root,
        after: written.after,
    })
}
