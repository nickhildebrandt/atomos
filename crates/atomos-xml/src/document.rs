// SPDX-License-Identifier: Apache-2.0

//! A document as it was written: every element with the prefix it was
//! written under and the namespace declarations it made, its attributes in
//! the order written, its text, the elements and the processing
//! instructions inside it in the order they stand -- what canonicalisation
//! ([`crate::canonical`]) renders, and what [`crate::read`] resolves into
//! the caller's namespaces.
//!
//! It is read under the same bounds and refusals as [`crate::read`] says,
//! by the one walk through the tokeniser both share. A namespace's URI is
//! kept once in the document, and an element or an attribute holds its
//! index ([`Namespace`]): a document of many elements in a long namespace
//! costs no more than its bytes. An element's and an attribute's namespace
//! is resolved from the declarations as this module records them, their
//! values' references resolved: what canonicalisation renders and what a
//! reader is given are one namespace, however its URI was spelled.
//! A comment is kept only as the comment of the element it stands before
//! ([`ElementNode::comment`]): canonical XML without comments, the only form
//! atomos renders, omits them.

use std::collections::{HashMap, HashSet};

use quick_xml::NsReader;
use quick_xml::XmlVersion;
use quick_xml::events::{BytesStart, Event};
use quick_xml::name::PrefixDeclaration;

use crate::{
    Bounds, Error, Failed, abridged, counted, held_at, is_whitespace, named, predefined, refusal,
};

/// The namespace the prefix `xml` is bound to, by Namespaces in XML,
/// declared or not.
const XML: &str = "http://www.w3.org/XML/1998/namespace";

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
/// before it taken away.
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

/// An element open while the reader goes through it.
struct Open {
    /// The element, its content so far.
    node: ElementNode,
    /// The bytes of text it holds so far.
    text: usize,
    /// How many namespace declarations it made.
    declarations: usize,
    /// How many bindings were in scope before it.
    scope: usize,
}

/// An attribute as the reader met it, before its prefix is resolved.
struct Written {
    /// Its prefix, held to what a name can hold.
    prefix: Option<String>,
    /// Its local name.
    name: String,
    /// Its value, normalised.
    value: String,
}

/// The document as the reader builds it.
struct Tree {
    /// The namespaces met, each once.
    namespaces: Vec<String>,
    /// Each namespace's place in `namespaces`.
    known: HashMap<String, Namespace>,
    /// The bindings in scope, innermost last: a prefix, `None` for the
    /// default namespace, and the namespace it is bound to, `None` where a
    /// declaration undeclares it.
    scope: Vec<(Option<String>, Option<Namespace>)>,
    /// The elements open, innermost last.
    open: Vec<Open>,
    /// The processing instructions before the root element.
    before: Vec<Instruction>,
    /// The root element, once closed.
    root: Option<ElementNode>,
    /// The processing instructions after the root element.
    after: Vec<Instruction>,
    /// The elements met so far.
    elements: usize,
    /// The elements and processing instructions met so far.
    nodes: usize,
    /// The namespace declarations in scope.
    in_scope: usize,
    /// The comment met since the last element's start or end, and since
    /// text that is not whitespace.
    comment: Option<String>,
}

impl Tree {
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

    /// The prefix as written and the namespace `prefix` is bound to in the
    /// scope: for none, the default namespace or none; `xml`'s own; any
    /// other bound to nothing, an error.
    fn bound(
        &mut self,
        prefix: Option<&str>,
    ) -> Result<(Option<String>, Option<Namespace>), Error> {
        match prefix {
            None => Ok((None, self.innermost(None))),
            Some("xml") => Ok((Some("xml".to_owned()), Some(self.namespace(XML)))),
            Some(prefix) => match self.innermost(Some(prefix)) {
                Some(namespace) => Ok((Some(prefix.to_owned()), Some(namespace))),
                None => Err(Error::Unbound(abridged(prefix.as_bytes()))),
            },
        }
    }

    /// What the innermost binding of `prefix` in scope binds it to; `None`
    /// where none binds it, or the innermost undeclares it.
    fn innermost(&self, prefix: Option<&str>) -> Option<Namespace> {
        self.scope
            .iter()
            .rev()
            .find(|(bound, _)| bound.as_deref() == prefix)
            .and_then(|(_, namespace)| *namespace)
    }

    /// The element `start`, read at `at`, opened inside the innermost one,
    /// within `bounds`.
    fn opened(&mut self, start: &BytesStart<'_>, at: u64, bounds: &Bounds) -> Result<(), Error> {
        let comment = self.comment.take();
        let refused = |failed: Failed| match failed {
            Failed::Read(error) => refusal(error, at, bounds),
            Failed::Refused(error) => error,
        };
        if self.root.is_some() {
            return Err(Error::Roots);
        }
        if self.open.len() == bounds.depth {
            return Err(Error::Deep {
                limit: bounds.depth,
            });
        }
        let ordinal = self.elements;
        self.elements += 1;
        self.met(bounds)?;
        let declarations = counted(start, bounds).map_err(refused)?;
        self.in_scope += declarations;
        if self.in_scope > bounds.declarations {
            return Err(Error::Declarations {
                limit: bounds.declarations,
            });
        }
        let (declarations_made, written) = self.attributes(start, at).map_err(refused)?;
        let scope = self.scope.len();
        self.scope.extend(
            declarations_made
                .iter()
                .map(|declaration| (declaration.prefix.clone(), declaration.namespace)),
        );
        let name = start.name();
        let element_prefix = name
            .prefix()
            .map(|prefix| named(prefix.into_inner(), at))
            .transpose()?;
        let (prefix, namespace) = self.bound(element_prefix.as_deref())?;
        let mut names = HashSet::new();
        let mut attributes = Vec::with_capacity(written.len());
        for attribute in written {
            let (prefix, namespace) = match attribute.prefix.as_deref() {
                None => (None, None),
                Some(prefix) => self.bound(Some(prefix))?,
            };
            if !names.insert((namespace, attribute.name.clone())) {
                return Err(Error::Repeated(abridged(attribute.name.as_bytes())));
            }
            attributes.push(AttributeNode {
                prefix,
                namespace,
                name: attribute.name,
                value: attribute.value,
            });
        }
        self.open.push(Open {
            node: ElementNode {
                ordinal,
                prefix,
                namespace,
                name: named(start.local_name().as_ref(), at)?,
                declarations: declarations_made,
                attributes,
                content: Vec::new(),
                comment,
            },
            text: 0,
            declarations,
            scope,
        });
        Ok(())
    }

    /// One more node met: an element or a processing instruction, held to
    /// [`Bounds::elements`].
    fn met(&mut self, bounds: &Bounds) -> Result<(), Error> {
        self.nodes += 1;
        if self.nodes > bounds.elements {
            return Err(Error::Crowded {
                limit: bounds.elements,
            });
        }
        Ok(())
    }

    /// The declarations of `start`, read at `at`, each value normalised and
    /// its namespace taken into the table, and its attributes as written; a
    /// prefix declared twice refused.
    fn attributes(
        &mut self,
        start: &BytesStart<'_>,
        at: u64,
    ) -> Result<(Vec<Declaration>, Vec<Written>), Failed> {
        let mut declarations: Vec<Declaration> = Vec::new();
        let mut written = Vec::new();
        for attribute in start.attributes().with_checks(false) {
            let attribute = attribute.map_err(|error| Failed::Read(error.into()))?;
            let key = attribute.key;
            let value = attribute
                .normalized_value(XmlVersion::Implicit1_0)
                .map_err(Failed::Read)?;
            held_at(&value, at).map_err(Failed::Refused)?;
            let Some(binding) = key.as_namespace_binding() else {
                written.push(Written {
                    prefix: key
                        .prefix()
                        .map(|prefix| named(prefix.into_inner(), at))
                        .transpose()
                        .map_err(Failed::Refused)?,
                    name: named(key.local_name().into_inner(), at).map_err(Failed::Refused)?,
                    value: value.into_owned(),
                });
                continue;
            };
            let prefix = match binding {
                PrefixDeclaration::Default => None,
                PrefixDeclaration::Named(prefix) => {
                    Some(named(prefix, at).map_err(Failed::Refused)?)
                }
            };
            if declarations
                .iter()
                .any(|declaration| declaration.prefix == prefix)
            {
                return Err(Failed::Refused(Error::Repeated(abridged(key.into_inner()))));
            }
            let namespace = (!value.is_empty()).then(|| self.namespace(&value));
            declarations.push(Declaration { prefix, namespace });
        }
        Ok((declarations, written))
    }

    /// The innermost element closed, and its declarations out of scope.
    fn closed(&mut self) {
        self.comment = None;
        // The reader holds every end to its start, so an end always closes
        // an element that is open.
        let closed = self.open.pop();
        self.in_scope -= closed.as_ref().map_or(0, |closed| closed.declarations);
        self.scope
            .truncate(closed.as_ref().map_or(0, |closed| closed.scope));
        let node = closed.map(|closed| closed.node);
        match self.open.last_mut() {
            Some(parent) => parent.node.content.extend(node.map(Content::Element)),
            None => self.root = node,
        }
    }

    /// `text`, read at `at`, added to the innermost element, held to the
    /// bound of an element's text; outside the root element, only
    /// whitespace, passed over.
    fn appended(&mut self, text: &str, at: u64, bounds: &Bounds) -> Result<(), Error> {
        let text = held_at(text, at)?;
        if !text.chars().all(is_whitespace) {
            self.comment = None;
        }
        match self.open.last_mut() {
            Some(innermost) => {
                if innermost.text + text.len() > bounds.text {
                    return Err(Error::Long { limit: bounds.text });
                }
                innermost.text += text.len();
                match innermost.node.content.last_mut() {
                    Some(Content::Text(before)) => before.push_str(text),
                    _ => innermost.node.content.push(Content::Text(text.to_owned())),
                }
            }
            None if !text.chars().all(is_whitespace) => return Err(Error::Outside { at }),
            None => {}
        }
        Ok(())
    }

    /// The comment `written`, read at `at`, kept for the element that
    /// begins next, held to the bound of an element's text.
    fn commented(&mut self, written: &str, at: u64, bounds: &Bounds) -> Result<(), Error> {
        let written = held_at(written, at)?;
        if written.len() > bounds.text {
            return Err(Error::Long { limit: bounds.text });
        }
        self.comment = Some(written.to_owned());
        Ok(())
    }

    /// Nothing, where an element is open to hold what the reader met at
    /// `at`: character data and references belong inside the root element.
    fn inside(&self, at: u64) -> Result<(), Error> {
        if self.open.is_empty() {
            Err(Error::Outside { at })
        } else {
            Ok(())
        }
    }

    /// The processing instruction `instruction`, where it stands, held to
    /// [`Bounds::elements`] as an element is.
    fn instructed(&mut self, instruction: Instruction, bounds: &Bounds) -> Result<(), Error> {
        self.met(bounds)?;
        match (self.open.last_mut(), self.root.is_some()) {
            (Some(innermost), _) => innermost
                .node
                .content
                .push(Content::Instruction(instruction)),
            (None, false) => self.before.push(instruction),
            (None, true) => self.after.push(instruction),
        }
        Ok(())
    }
}

/// The document `input` is, read within `bounds`.
///
/// # Errors
///
/// [`Error`], naming the bound exceeded or what is malformed.
pub fn read(input: &[u8], bounds: &Bounds) -> Result<Document, Error> {
    if input.len() > bounds.bytes {
        return Err(Error::Large {
            limit: bounds.bytes,
        });
    }
    let mut reader = NsReader::from_reader(input);
    reader.config_mut().expand_empty_elements = true;
    reader
        .resolver_mut()
        .set_max_declarations_per_element(bounds.declarations);
    let mut tree = Tree {
        namespaces: Vec::new(),
        known: HashMap::new(),
        scope: Vec::new(),
        open: Vec::new(),
        before: Vec::new(),
        root: None,
        after: Vec::new(),
        elements: 0,
        nodes: 0,
        in_scope: 0,
        comment: None,
    };
    loop {
        let event = match reader.read_event() {
            Ok(event) => event,
            Err(error) => return Err(refusal(error, reader.error_position(), bounds)),
        };
        let at = reader.buffer_position();
        let syntax = |source: quick_xml::Error| Error::Syntax { at, source };
        match event {
            Event::Start(start) => tree.opened(&start, at, bounds)?,
            Event::End(_) => tree.closed(),
            Event::Text(text) => {
                let text = text.xml10_content().map_err(|error| syntax(error.into()))?;
                tree.appended(&text, at, bounds)?;
            }
            Event::CData(data) => {
                let text = data.xml10_content().map_err(|error| syntax(error.into()))?;
                tree.inside(at)?;
                tree.appended(&text, at, bounds)?;
            }
            Event::GeneralRef(reference) => {
                let character = match reference.resolve_char_ref().map_err(syntax)? {
                    Some(character) => character,
                    None => {
                        predefined(&reference).ok_or_else(|| Error::Entity(abridged(&reference)))?
                    }
                };
                tree.inside(at)?;
                tree.appended(character.encode_utf8(&mut [0; 4]), at, bounds)?;
            }
            Event::Decl(declaration) => {
                if let Some(encoding) = declaration.encoding() {
                    let encoding = encoding.map_err(|error| syntax(error.into()))?;
                    if !encoding.eq_ignore_ascii_case(b"utf-8") {
                        return Err(Error::Encoding(abridged(&encoding)));
                    }
                }
            }
            Event::PI(instruction) => {
                let target = named(instruction.target(), at)?;
                let data = std::str::from_utf8(instruction.content())
                    .map_err(|_| Error::Character { at })?;
                let data = held_at(data, at)?.trim_start_matches(is_whitespace);
                tree.instructed(
                    Instruction {
                        target,
                        data: lines(data),
                    },
                    bounds,
                )?;
            }
            Event::DocType(_) => return Err(Error::Declared),
            Event::Eof => break,
            Event::Comment(written) => {
                let written = written
                    .xml10_content()
                    .map_err(|error| syntax(error.into()))?;
                tree.commented(&written, at, bounds)?;
            }
            Event::Empty(_) => {}
        }
    }
    match (tree.open.is_empty(), tree.root) {
        (true, Some(root)) => Ok(Document {
            namespaces: tree.namespaces,
            before: tree.before,
            root,
            after: tree.after,
        }),
        _ => Err(Error::Unended),
    }
}

/// `data` with its line ends as XML 1.0 normalises them before it reads a
/// document (section 2.11): a carriage return and a line feed, and a
/// carriage return alone, each one line feed.
fn lines(data: &str) -> String {
    data.replace("\r\n", "\n").replace('\r', "\n")
}
