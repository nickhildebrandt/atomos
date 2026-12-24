// SPDX-License-Identifier: Apache-2.0

//! The one XML reader of atomos: a document read into a tree of elements,
//! each holding its attributes, its text and its children, every name
//! resolved by its namespace -- by the namespace's URI, never by the
//! prefix a writer chose -- into the namespaces the caller tells apart
//! ([`Spaces`]); and the escaping a document is written with.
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
//! to make a small document large (the "billion laughs"). A format whose
//! documents declare their type by convention -- polkit's actions name
//! `policyconfig` and its DTD in every file -- is read by
//! [`read_declared`], which takes a declaration of that one type with no
//! internal subset, by its external identifier or by its name alone:
//! entities are declared in a document's internal subset, which is
//! refused, or in the external DTD, which is never fetched, so that no
//! entity of its own reaches the reader either way. Every reference
//! but XML's five predefined entities and a character's is refused, and so
//! is an encoding other than UTF-8, a character XML 1.0 cannot hold, a
//! prefix no declaration binds, an attribute given twice under one
//! expanded name (Namespaces in XML, section 6.3) and text outside the
//! root element. Processing instructions are passed over. A comment is
//! kept only as the comment of the element it stands before
//! ([`Element::comment`]), the one place a format gives a comment a
//! meaning -- `xgettext`'s translator notes in a source -- and every other
//! reader passes over it.

#![forbid(unsafe_code)]

use std::borrow::Cow;
use std::collections::HashSet;
use std::fmt::Debug;

use quick_xml::NsReader;
use quick_xml::XmlVersion;
use quick_xml::escape::EscapeError;
use quick_xml::events::{BytesStart, Event};
use quick_xml::name::{NamespaceError, ResolveResult};

/// The longest a namespace's name, its URI, may be: 256 bytes. The
/// longest any format atomos reads uses is under a hundred; bounding it
/// bounds what telling two attributes' namespaces apart costs.
pub const LONGEST_NAMESPACE: usize = 256;

/// The namespace of a declaration, `xmlns` and `xmlns:<prefix>`, as
/// Namespaces in XML names it: what tells a declaration given twice.
const DECLARATIONS: &[u8] = b"http://www.w3.org/2000/xmlns/";

/// The most characters of a name a refusal shows.
const ABRIDGED: usize = 64;

/// What a document may make its reader hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bounds {
    /// The most bytes it may have.
    pub bytes: usize,
    /// The deepest its elements may nest: the root element is at depth 1.
    pub depth: usize,
    /// The most elements it may hold.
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
    /// A document type declaration, where none is read, or one with an
    /// internal subset.
    #[error(
        "the document declares a document type, and so entities of its own, which are not read"
    )]
    Declared,
    /// A document type declaration of another type than the one its
    /// reader takes ([`read_declared`]).
    #[error("the document declares the document type `{found}`, where `{taken}` is read")]
    Typed {
        /// The type its reader takes.
        taken: String,
        /// The type it declares, its first characters.
        found: String,
    },
    /// A root element of another name than the document type declares.
    #[error(
        "the document declares the document type `{declared}` and its root element is `{found}`"
    )]
    Rooted {
        /// The type it declares.
        declared: String,
        /// Its root element's name, its first characters.
        found: String,
    },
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
fn abridged(name: &[u8]) -> String {
    String::from_utf8_lossy(name)
        .chars()
        .take(ABRIDGED)
        .collect()
}

/// The name `name`, read at `at`: UTF-8 of characters XML holds.
fn named(name: &[u8], at: u64) -> Result<String, Error> {
    std::str::from_utf8(name)
        .ok()
        .filter(|name| name.chars().all(holds))
        .map(str::to_owned)
        .ok_or(Error::Character { at })
}

/// The refusal the tokeniser's `error`, met at `at`, is: a bound or a
/// refusal of this crate's where the tokeniser met one first, else its
/// own syntax error.
fn refusal(error: quick_xml::Error, at: u64, bounds: &Bounds) -> Error {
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

/// The URI `resolved` names, none for none; a prefix bound to nothing is
/// an error.
fn namespace<'r>(resolved: &ResolveResult<'r>) -> Result<Option<&'r [u8]>, Error> {
    match resolved {
        ResolveResult::Bound(namespace) => Ok(Some(namespace.0)),
        ResolveResult::Unbound => Ok(None),
        ResolveResult::Unknown(prefix) => Err(Error::Unbound(abridged(prefix))),
    }
}

/// An element open while the reader goes through it: the element, and
/// how many namespace declarations it made.
struct Open<S> {
    /// The element, its children so far.
    element: Element<S>,
    /// Its namespace declarations.
    declarations: usize,
}

/// The tree as the reader builds it: the elements open, innermost last,
/// the root once closed, and what the bounds count.
struct Tree<S> {
    /// The elements open.
    open: Vec<Open<S>>,
    /// The root element, once closed.
    root: Option<Element<S>>,
    /// The elements met so far.
    elements: usize,
    /// The namespace declarations in scope.
    in_scope: usize,
    /// The comment met since the last element's start or end, and since
    /// text that is not whitespace.
    comment: Option<String>,
}

impl<S: Spaces> Tree<S> {
    /// The element `start`, in `space`, read at `at`, opened inside the
    /// innermost one, within `bounds`.
    fn opened(
        &mut self,
        reader: &NsReader<&[u8]>,
        start: &BytesStart<'_>,
        space: S,
        at: u64,
        bounds: &Bounds,
    ) -> Result<(), Error> {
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
        self.elements += 1;
        if self.elements > bounds.elements {
            return Err(Error::Crowded {
                limit: bounds.elements,
            });
        }
        let declarations = counted(start, bounds).map_err(refused)?;
        self.in_scope += declarations;
        if self.in_scope > bounds.declarations {
            return Err(Error::Declarations {
                limit: bounds.declarations,
            });
        }
        let attributes = attributes(reader, start, at).map_err(refused)?;
        self.open.push(Open {
            element: Element {
                space,
                name: named(start.local_name().as_ref(), at)?,
                attributes,
                text: String::new(),
                children: Vec::new(),
                comment,
            },
            declarations,
        });
        Ok(())
    }

    /// The innermost element closed, and its declarations out of scope.
    fn closed(&mut self) {
        self.comment = None;
        // The reader holds every end to its start, so an end always closes
        // an element that is open.
        let closed = self.open.pop();
        self.in_scope -= closed.as_ref().map_or(0, |closed| closed.declarations);
        let element = closed.map(|closed| closed.element);
        match self.open.last_mut() {
            Some(parent) => parent.element.children.extend(element),
            None => self.root = element,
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
                let element = &mut innermost.element;
                if element.text.len() + text.len() > bounds.text {
                    return Err(Error::Long { limit: bounds.text });
                }
                element.text.push_str(text);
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
}

/// The root element of `input`, its whole tree read within `bounds`, its
/// names resolved into `S`.
///
/// # Errors
///
/// [`Error`], naming the bound exceeded or what is malformed.
pub fn read<S: Spaces>(input: &[u8], bounds: &Bounds) -> Result<Element<S>, Error> {
    document(input, bounds, None)
}

/// The root element of `input`, as [`read`] reads it, where the document
/// may declare that its type is `root` with no internal subset --
/// `<!DOCTYPE policyconfig PUBLIC "..." "...">`, or with no external
/// identifier either -- or declare none: the
/// external DTD is never fetched, and a declaration with an internal
/// subset is refused as [`read`] refuses every one. A document that
/// declares its type has a root element of that name.
///
/// # Errors
///
/// [`Error`], naming the bound exceeded or what is malformed;
/// [`Error::Typed`] for a declaration of another type, [`Error::Rooted`]
/// for a root element the declaration does not name.
pub fn read_declared<S: Spaces>(
    input: &[u8],
    bounds: &Bounds,
    root: &str,
) -> Result<Element<S>, Error> {
    document(input, bounds, Some(root))
}

/// [`read`] where `taken` is none, [`read_declared`] of `taken` where it is
/// one.
fn document<S: Spaces>(
    input: &[u8],
    bounds: &Bounds,
    taken: Option<&str>,
) -> Result<Element<S>, Error> {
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
        open: Vec::new(),
        root: None,
        elements: 0,
        in_scope: 0,
        comment: None,
    };
    let mut declared = None;
    loop {
        let (resolved, event) = match reader.read_resolved_event() {
            Ok((resolved, event)) => (namespace(&resolved).map(S::named), event),
            Err(error) => return Err(refusal(error, reader.error_position(), bounds)),
        };
        let at = reader.buffer_position();
        let syntax = |source: quick_xml::Error| Error::Syntax { at, source };
        match event {
            Event::Start(start) => tree.opened(&reader, &start, resolved?, at, bounds)?,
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
            Event::DocType(declaration) => {
                // A document declares its type once, before its root element.
                if declared.is_some() || !tree.open.is_empty() || tree.root.is_some() {
                    return Err(Error::Declared);
                }
                declared = Some(typed(&declaration, taken)?);
            }
            Event::Eof => break,
            Event::Comment(written) => {
                let written = written
                    .xml10_content()
                    .map_err(|error| syntax(error.into()))?;
                tree.commented(&written, at, bounds)?;
            }
            Event::Empty(_) | Event::PI(_) => {}
        }
    }
    match (tree.open.is_empty(), tree.root) {
        (true, Some(root)) => match declared {
            Some(declared) if root.name != declared => Err(Error::Rooted {
                declared: declared.to_owned(),
                found: abridged(root.name.as_bytes()),
            }),
            _ => Ok(root),
        },
        _ => Err(Error::Unended),
    }
}

/// The type a document type declaration, the text between `<!DOCTYPE` and
/// its `>`, declares, where it is `taken` given by its name and an external
/// identifier alone: a declaration where none is taken, or one with an
/// internal subset, is [`Error::Declared`], and one of another type
/// [`Error::Typed`].
fn typed<'t>(declaration: &[u8], taken: Option<&'t str>) -> Result<&'t str, Error> {
    let taken = taken.ok_or(Error::Declared)?;
    if declaration.contains(&b'[') {
        return Err(Error::Declared);
    }
    let found = declaration
        .split(u8::is_ascii_whitespace)
        .find(|word| !word.is_empty())
        .unwrap_or_default();
    if found == taken.as_bytes() {
        Ok(taken)
    } else {
        Err(Error::Typed {
            taken: taken.to_owned(),
            found: abridged(found),
        })
    }
}

/// Why an element's attributes could not be read: the reader's own
/// failure, which knows no position, or a refusal of this crate's.
enum Failed {
    /// The reader's.
    Read(quick_xml::Error),
    /// This crate's.
    Refused(Error),
}

/// How many namespace declarations `start` makes; its attributes held to
/// their bound and each declared namespace to [`LONGEST_NAMESPACE`],
/// before any of them is resolved.
fn counted(start: &BytesStart<'_>, bounds: &Bounds) -> Result<usize, Failed> {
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

/// The attributes of `start`, read at `at`, each resolved by `reader`;
/// namespace declarations passed over, and an expanded name given twice
/// refused.
fn attributes<S: Spaces>(
    reader: &NsReader<&[u8]>,
    start: &BytesStart<'_>,
    at: u64,
) -> Result<Vec<Attribute<S>>, Failed> {
    let mut out = Vec::new();
    let mut names = HashSet::new();
    for attribute in start.attributes().with_checks(false) {
        let attribute = attribute.map_err(|error| Failed::Read(error.into()))?;
        let key = attribute.key;
        let (space, local) = if key.as_namespace_binding().is_some() {
            (Some(DECLARATIONS), key.into_inner())
        } else {
            let (resolved, local) = reader.resolver().resolve_attribute(key);
            (
                namespace(&resolved).map_err(Failed::Refused)?,
                local.into_inner(),
            )
        };
        if !names.insert((space, local)) {
            return Err(Failed::Refused(Error::Repeated(abridged(local))));
        }
        if space == Some(DECLARATIONS) {
            continue;
        }
        let value = attribute
            .normalized_value(XmlVersion::Implicit1_0)
            .map_err(Failed::Read)?;
        held_at(&value, at).map_err(Failed::Refused)?;
        out.push(Attribute {
            space: S::named(space),
            name: named(local, at).map_err(Failed::Refused)?,
            value: value.into_owned(),
        });
    }
    Ok(out)
}

/// Whether `character` is whitespace as XML says it: a space, a tab, a
/// line feed or a carriage return.
fn is_whitespace(character: char) -> bool {
    matches!(character, ' ' | '\t' | '\n' | '\r')
}

/// `text`, where XML [`holds`] every character of it; read at `at`.
fn held_at(text: &str, at: u64) -> Result<&str, Error> {
    if text.chars().all(holds) {
        Ok(text)
    } else {
        Err(Error::Character { at })
    }
}

/// The character one of XML's five predefined entities stands for.
fn predefined(name: &[u8]) -> Option<char> {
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
