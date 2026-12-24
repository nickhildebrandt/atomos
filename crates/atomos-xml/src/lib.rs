// SPDX-License-Identifier: Apache-2.0

//! The one XML reader of atomos: a document read into a tree of elements,
//! each holding its attributes, its text and its children, every name
//! resolved by its namespace -- by the namespace's URI, never by the
//! prefix a writer chose -- into the namespaces the caller tells apart
//! ([`Spaces`]); the document as it was written ([`document`]), which that
//! tree is resolved from, and its Exclusive XML Canonicalization 1.0
//! ([`canonical`]), what an XML signature is computed over (decision
//! 0321); and the escaping a document is written with.
//!
//! A document comes from anyone: a scanner on the network, a project file
//! from a message. So the reader is bounded before it is anything else,
//! each bound the caller's ([`Bounds`]): the bytes, how deep elements
//! nest and how many there are, an element's attributes and its text, and
//! the namespace declarations in scope -- each a lookup's cost, since a
//! prefix is resolved by going through them. A namespace's URI is at most
//! [`LONGEST_NAMESPACE`] bytes, and an element or an attribute holds the
//! caller's namespace, never a copy of the URI: a document of many
//! elements in a long namespace costs its reader no more than its bytes.
//!
//! A document type declaration is refused: it is how a document declares
//! entities of its own, an entity that expands into others the oldest way
//! to make a small document large (the "billion laughs"). Every reference
//! but XML's five predefined entities and a character's is refused, and so
//! is an encoding other than UTF-8, a character XML 1.0 cannot hold, a
//! prefix no declaration binds, an attribute given twice under one
//! expanded name (Namespaces in XML, section 6.3) and text outside the
//! root element. Processing instructions are passed over in the resolved
//! tree; the document as written keeps them. A comment is kept only as the
//! comment of the element it stands before ([`Element::comment`]), the one
//! place a format gives a comment a meaning -- `xgettext`'s translator
//! notes in a source -- and every other reader passes over it.

#![forbid(unsafe_code)]

pub mod canonical;
pub mod document;

use std::borrow::Cow;
use std::fmt::Debug;

use quick_xml::escape::EscapeError;
use quick_xml::events::BytesStart;
use quick_xml::name::NamespaceError;

use crate::document::{Document, ElementNode, Namespace};

/// The longest a namespace's name, its URI, may be: 256 bytes. The
/// longest any format atomos reads uses is under a hundred; bounding it
/// bounds what telling two attributes' namespaces apart costs.
pub const LONGEST_NAMESPACE: usize = 256;

/// The most characters of a name a refusal shows.
const ABRIDGED: usize = 64;

/// What a document may make its reader hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bounds {
    /// The most bytes it may have.
    pub bytes: usize,
    /// The deepest its elements may nest: the root element is at depth 1.
    pub depth: usize,
    /// The most elements it may hold, its processing instructions counted
    /// among them.
    pub elements: usize,
    /// The most attributes an element may have, its namespace
    /// declarations among them.
    pub attributes: usize,
    /// The most namespace declarations in scope at once.
    pub declarations: usize,
    /// The most bytes an element's text may have, and its comment.
    pub text: usize,
}

/// The namespaces a reader tells apart: what an element's or an
/// attribute's name is resolved into.
pub trait Spaces: Copy + Eq + Debug {
    /// The namespace whose URI is `namespace`; `None` for a name in no
    /// namespace.
    fn named(namespace: Option<&[u8]>) -> Self;
}

/// An element: its namespace and local name, its attributes, its text --
/// every piece of text directly inside it, put together -- and its
/// children in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Element<S> {
    /// Its namespace.
    pub space: S,
    /// Its local name.
    pub name: String,
    /// Its attributes, in the order written; namespace declarations are
    /// none of them.
    pub attributes: Vec<Attribute<S>>,
    /// Its text, as written: a reader trims it where it means to.
    pub text: String,
    /// The elements directly inside it.
    pub children: Vec<Element<S>>,
    /// The comment just before it, its text as written between `<!--` and
    /// `-->`: the last one met with nothing but whitespace between it and
    /// the element's start. Text that is not whitespace, or the start or
    /// the end of another element, between the two leaves the comment no
    /// element's.
    pub comment: Option<String>,
}

/// An attribute: its namespace, its local name and its value, the
/// references in it resolved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attribute<S> {
    /// Its namespace: an attribute without a prefix is in none, whatever
    /// its element's is.
    pub space: S,
    /// Its local name.
    pub name: String,
    /// Its value.
    pub value: String,
}

impl<S: Spaces> Element<S> {
    /// Whether it is named `name` in `space`.
    #[must_use]
    pub fn is(&self, space: S, name: &str) -> bool {
        self.space == space && self.name == name
    }

    /// The value of its attribute `name` in no namespace.
    #[must_use]
    pub fn attribute(&self, name: &str) -> Option<&str> {
        let none = S::named(None);
        self.attributes
            .iter()
            .find(|attribute| attribute.space == none && attribute.name == name)
            .map(|attribute| attribute.value.as_str())
    }

    /// Its children named `name` in `space`, in order.
    pub fn all<'a>(&'a self, space: S, name: &'a str) -> impl Iterator<Item = &'a Self> + 'a {
        self.children
            .iter()
            .filter(move |child| child.is(space, name))
    }

    /// Its first child named `name` in `space`.
    #[must_use]
    pub fn child(&self, space: S, name: &str) -> Option<&Self> {
        self.children.iter().find(|child| child.is(space, name))
    }

    /// The text of its first child named `name` in `space`, trimmed.
    #[must_use]
    pub fn text_of(&self, space: S, name: &str) -> Option<&str> {
        self.child(space, name).map(|child| child.text.trim())
    }
}

/// Why a document could not be read.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// More bytes than [`Bounds::bytes`].
    #[error("the document is larger than the {limit} bytes it may be")]
    Large {
        /// The bound.
        limit: usize,
    },
    /// Elements nested deeper than [`Bounds::depth`].
    #[error("the document nests its elements deeper than the {limit} levels it may")]
    Deep {
        /// The bound.
        limit: usize,
    },
    /// More elements than [`Bounds::elements`].
    #[error("the document holds more than the {limit} elements it may")]
    Crowded {
        /// The bound.
        limit: usize,
    },
    /// An element of more attributes than [`Bounds::attributes`].
    #[error("the document gives an element more than the {limit} attributes it may have")]
    Attributes {
        /// The bound.
        limit: usize,
    },
    /// More namespace declarations in scope than [`Bounds::declarations`].
    #[error("the document has more than the {limit} namespace declarations in scope it may")]
    Declarations {
        /// The bound.
        limit: usize,
    },
    /// A namespace's URI longer than [`LONGEST_NAMESPACE`].
    #[error("the document declares a namespace longer than the {limit} bytes one may be")]
    Namespace {
        /// The bound.
        limit: usize,
    },
    /// An element's text, or a comment, longer than [`Bounds::text`].
    #[error("the document gives an element more than the {limit} bytes of text it may have")]
    Long {
        /// The bound.
        limit: usize,
    },
    /// A document type declaration.
    #[error(
        "the document declares a document type, and so entities of its own, which are not read"
    )]
    Declared,
    /// A reference to an entity of the document's own.
    #[error("the document refers to `&{0};`, an entity of its own, which is not read")]
    Entity(String),
    /// An encoding other than UTF-8.
    #[error("the document says it is in `{0}`, and it must be in UTF-8")]
    Encoding(String),
    /// A character XML 1.0 cannot hold.
    #[error("the document holds a character XML cannot hold, near byte {at}")]
    Character {
        /// Where the reader stood.
        at: u64,
    },
    /// A prefix no declaration binds.
    #[error("the document names `{0}:`, a prefix no namespace declaration binds")]
    Unbound(String),
    /// An attribute given twice under one expanded name.
    #[error("the document gives an element its attribute `{0}` twice")]
    Repeated(String),
    /// Text, a reference or character data outside the root element.
    #[error("the document holds text outside its root element, near byte {at}")]
    Outside {
        /// Where the reader stood.
        at: u64,
    },
    /// No well-formed XML.
    #[error("the document is no well-formed XML at byte {at}")]
    Syntax {
        /// Where the reader stopped.
        at: u64,
        /// What the reader found.
        #[source]
        source: quick_xml::Error,
    },
    /// No root element, or one left open.
    #[error("the document has no root element, or leaves one open")]
    Unended,
    /// A second root element.
    #[error("the document has a second root element")]
    Roots,
}

/// `name` abridged to its first characters, as a refusal names it.
pub(crate) fn abridged(name: &[u8]) -> String {
    String::from_utf8_lossy(name)
        .chars()
        .take(ABRIDGED)
        .collect()
}

/// The name `name`, read at `at`: UTF-8 of characters XML holds.
pub(crate) fn named(name: &[u8], at: u64) -> Result<String, Error> {
    std::str::from_utf8(name)
        .ok()
        .filter(|name| name.chars().all(holds))
        .map(str::to_owned)
        .ok_or(Error::Character { at })
}

/// The refusal the tokeniser's `error`, met at `at`, is: a bound or a
/// refusal of this crate's where the tokeniser met one first, else its
/// own syntax error.
pub(crate) fn refusal(error: quick_xml::Error, at: u64, bounds: &Bounds) -> Error {
    match error {
        quick_xml::Error::Namespace(NamespaceError::TooManyDeclarations(_)) => {
            Error::Declarations {
                limit: bounds.declarations,
            }
        }
        quick_xml::Error::Escape(EscapeError::UnrecognizedEntity(_, name)) => {
            Error::Entity(abridged(name.as_bytes()))
        }
        error => Error::Syntax { at, source: error },
    }
}

/// The root element of `input`, its whole tree read within `bounds`, its
/// names resolved into `S`.
///
/// # Errors
///
/// [`Error`], naming the bound exceeded or what is malformed.
pub fn read<S: Spaces>(input: &[u8], bounds: &Bounds) -> Result<Element<S>, Error> {
    document::read(input, bounds).map(|document| resolved(&document))
}

/// The root element of `document`, its names resolved into `S`.
#[must_use]
pub fn resolved<S: Spaces>(document: &Document) -> Element<S> {
    let space = |namespace: Option<Namespace>| {
        S::named(namespace.map(|namespace| document.uri(namespace).as_bytes()))
    };
    resolve(&document.root, &space)
}

/// `node` and everything inside it, its names resolved by `space`.
fn resolve<S: Spaces>(node: &ElementNode, space: &dyn Fn(Option<Namespace>) -> S) -> Element<S> {
    Element {
        space: space(node.namespace),
        name: node.name.clone(),
        attributes: node
            .attributes
            .iter()
            .map(|attribute| Attribute {
                space: space(attribute.namespace),
                name: attribute.name.clone(),
                value: attribute.value.clone(),
            })
            .collect(),
        text: node.text(),
        children: node.elements().map(|child| resolve(child, space)).collect(),
        comment: node.comment.clone(),
    }
}

/// Why an element's attributes could not be read: the reader's own
/// failure, which knows no position, or a refusal of this crate's.
pub(crate) enum Failed {
    /// The reader's.
    Read(quick_xml::Error),
    /// This crate's.
    Refused(Error),
}

/// How many namespace declarations `start` makes; its attributes held to
/// their bound and each declared namespace to [`LONGEST_NAMESPACE`],
/// before any of them is resolved.
pub(crate) fn counted(start: &BytesStart<'_>, bounds: &Bounds) -> Result<usize, Failed> {
    let mut attributes = 0;
    let mut declarations = 0;
    for attribute in start.attributes().with_checks(false) {
        let attribute = attribute.map_err(|error| Failed::Read(error.into()))?;
        attributes += 1;
        if attributes > bounds.attributes {
            return Err(Failed::Refused(Error::Attributes {
                limit: bounds.attributes,
            }));
        }
        if attribute.key.as_namespace_binding().is_some() {
            declarations += 1;
            if attribute.value.len() > LONGEST_NAMESPACE {
                return Err(Failed::Refused(Error::Namespace {
                    limit: LONGEST_NAMESPACE,
                }));
            }
        }
    }
    Ok(declarations)
}

/// Whether `character` is whitespace as XML says it: a space, a tab, a
/// line feed or a carriage return.
pub(crate) fn is_whitespace(character: char) -> bool {
    matches!(character, ' ' | '\t' | '\n' | '\r')
}

/// `text`, where XML [`holds`] every character of it; read at `at`.
pub(crate) fn held_at(text: &str, at: u64) -> Result<&str, Error> {
    if text.chars().all(holds) {
        Ok(text)
    } else {
        Err(Error::Character { at })
    }
}

/// The character one of XML's five predefined entities stands for.
pub(crate) fn predefined(name: &[u8]) -> Option<char> {
    match name {
        b"lt" => Some('<'),
        b"gt" => Some('>'),
        b"amp" => Some('&'),
        b"apos" => Some('\''),
        b"quot" => Some('"'),
        _ => None,
    }
}

/// Whether XML 1.0 can hold `character` at all: a tab, a line feed, a
/// carriage return and everything from the space on but the surrogates
/// and U+FFFE and U+FFFF (XML 1.0, production 2).
#[must_use]
pub fn holds(character: char) -> bool {
    matches!(character, '\t' | '\n' | '\r' | ' '..='\u{d7ff}' | '\u{e000}'..='\u{fffd}' | '\u{10000}'..)
}

/// `text` escaped for an attribute's value or an element's text, so that
/// it reads back as itself: markup's five characters as their entities,
/// and a tab, a line feed and a carriage return as their characters'
/// references, since a reader turns them into spaces in a value and a
/// carriage return into a line feed in text. The caller has made sure XML
/// [`holds`] every character.
#[must_use]
pub fn escaped(text: &str) -> Cow<'_, str> {
    if !text
        .chars()
        .any(|character| matches!(character, '<' | '>' | '&' | '"' | '\'' | '\t' | '\n' | '\r'))
    {
        return Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len() + 16);
    for character in text.chars() {
        match character {
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '&' => out.push_str("&amp;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            '\t' => out.push_str("&#9;"),
            '\n' => out.push_str("&#10;"),
            '\r' => out.push_str("&#13;"),
            other => out.push(other),
        }
    }
    Cow::Owned(out)
}

#[cfg(test)]
mod tests {
    use super::{abridged, is_whitespace, predefined};

    #[test]
    fn xml_s_whitespace_is_its_four_characters_and_no_other() {
        for whitespace in [' ', '\t', '\n', '\r'] {
            assert!(is_whitespace(whitespace), "{whitespace:?}");
        }
        for other in ['a', '\u{a0}', '\u{2003}', '\u{b}', '\u{c}'] {
            assert!(!is_whitespace(other), "{other:?}");
        }
    }

    #[test]
    fn the_five_predefined_entities_stand_for_their_characters() {
        assert_eq!(
            [b"lt" as &[u8], b"gt", b"amp", b"apos", b"quot"].map(predefined),
            [Some('<'), Some('>'), Some('&'), Some('\''), Some('"')]
        );
        assert_eq!(predefined(b"nbsp"), None);
    }

    #[test]
    fn a_name_is_abridged_to_its_first_characters() {
        assert_eq!(abridged(b"short"), "short");
        assert_eq!(
            abridged("\u{fc}".repeat(100).as_bytes()).chars().count(),
            64
        );
        assert_eq!(abridged(b"\xff"), "\u{fffd}");
    }
}
