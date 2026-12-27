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
//! A format that keeps every namespace a document uses, those it does not
//! know among them -- XMP, whose packets carry any schema anyone wrote --
//! reads a document with its namespaces open ([`read_open`]): each name
//! is resolved into a [`Namespace`], an index into the document's own
//! table of namespaces ([`Opened`]), which holds each distinct URI once
//! with the first prefix the document bound to it. Every entry comes from
//! a declaration of the document's, at most [`LONGEST_NAMESPACE`] bytes
//! and written in its bytes, or is XML's own namespace, which needs none:
//! so the table, too, costs no more than the document's bytes.
//!
//! A document type declaration is refused: it is how a document declares
//! entities of its own, an entity that expands into others the oldest way
//! to make a small document large (the "billion laughs"). A format whose
//! documents declare their type by convention -- polkit's actions name
//! `policyconfig` and its DTD in every file -- is read by
//! [`read_declared`], which takes a declaration of that one type, by its
//! external identifier or by its name alone, and an internal subset only
//! where it declares element types and attribute lists and nothing else --
//! shared-mime-info's definitions carry their DTD so: entities are
//! declared in a document's internal subset, where one is refused with the
//! whole document, or in the external DTD, which is never fetched, so that
//! no entity of its own reaches the reader either way. The defaults an
//! attribute-list declaration gives are not applied: a format whose
//! documents declare them states its own defaults. Every reference
//! but XML's five predefined entities and a character's is refused, and so
//! is an encoding other than UTF-8, a byte that is no UTF-8 wherever it
//! stands, a character XML 1.0 cannot hold, a
//! prefix no declaration binds, an attribute given twice under one
//! expanded name (Namespaces in XML, section 6.3) and text outside the
//! root element. So is what XML 1.0 itself calls a fatal error and the
//! tokeniser lets through unless asked: a comment holding `--` (section
//! 2.5), and an XML declaration anywhere but at the document's start or of
//! a version other than 1.0 (section 2.8). Processing instructions are
//! passed over. A comment is kept only as the comment of the element it
//! stands before ([`Element::comment`]), the one place a format gives a
//! comment a meaning -- `xgettext`'s translator notes in a source -- and
//! every other reader passes over it.
//!
//! Every refusal says where in the document it was met, by its line and
//! its column ([`Location`], the one place type of every text format atomos
//! reads), and so does every element read ([`Element::at`]): a reader
//! above this one names the place of what it refuses in a document's
//! terms, never by a byte.

#![forbid(unsafe_code)]

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::fmt::Debug;
use std::marker::PhantomData;

use atomos_text_location::{Lines, Location};
use quick_xml::NsReader;
use quick_xml::XmlVersion;
use quick_xml::errors::IllFormedError;
use quick_xml::escape::EscapeError;
use quick_xml::events::{BytesDecl, BytesStart, Event};
use quick_xml::name::{NamespaceError, PrefixDeclaration, ResolveResult};

/// The longest a namespace's name, its URI, may be: 256 bytes. The
/// longest any format atomos reads uses is under a hundred; bounding it
/// bounds what telling two attributes' namespaces apart costs.
pub const LONGEST_NAMESPACE: usize = 256;

/// The namespace of a declaration, `xmlns` and `xmlns:<prefix>`, as
/// Namespaces in XML names it: what tells a declaration given twice.
const DECLARATIONS: &[u8] = b"http://www.w3.org/2000/xmlns/";

/// XML's own namespace, of `xml:lang`, which the prefix `xml` is bound to
/// without a declaration (Namespaces in XML, section 3).
const XML: &str = "http://www.w3.org/XML/1998/namespace";

/// The most characters of a name a refusal shows.
const ABRIDGED: usize = 64;

/// The one version of XML a document may declare.
const VERSION: &[u8] = b"1.0";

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

/// A namespace of a document read with its namespaces open
/// ([`read_open`]): an index into the document's table, or none, for a
/// name in no namespace. Its URI and its prefix are the document's
/// ([`Opened::uri`], [`Opened::prefix`]); two names are in one namespace
/// exactly when their URIs are one, whatever prefixes they were written
/// with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Namespace(Option<usize>);

/// A document read with its namespaces open: its root element, each name
/// in it resolved into a [`Namespace`], and the table of the namespaces
/// it uses and declares.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Opened {
    /// The root element.
    root: Element<Namespace>,
    /// The namespaces, by their index: each distinct URI once.
    namespaces: Vec<Declared>,
}

/// A namespace of a document's table: its URI and the first prefix the
/// document bound to it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Declared {
    /// Its URI.
    uri: String,
    /// The first prefix bound to it; none where only a default
    /// declaration (`xmlns="..."`) named it.
    prefix: Option<String>,
}

impl Opened {
    /// The root element.
    #[must_use]
    pub fn root(&self) -> &Element<Namespace> {
        &self.root
    }

    /// The URI of `namespace`; none for no namespace.
    #[must_use]
    pub fn uri(&self, namespace: Namespace) -> Option<&str> {
        self.declared(namespace)
            .map(|declared| declared.uri.as_str())
    }

    /// The first prefix the document bound to the URI of `namespace`,
    /// which a writer may write it with again: `xml` for XML's own; none
    /// for no namespace, and for one only a default declaration
    /// (`xmlns="..."`) named.
    #[must_use]
    pub fn prefix(&self, namespace: Namespace) -> Option<&str> {
        self.declared(namespace)
            .and_then(|declared| declared.prefix.as_deref())
    }

    /// The namespace whose URI is `uri`, where the document uses or
    /// declares it; looked for through the table, one comparison per
    /// namespace, so a reader looks up the few it means once.
    #[must_use]
    pub fn namespace(&self, uri: &str) -> Option<Namespace> {
        self.namespaces
            .iter()
            .position(|declared| declared.uri == uri)
            .map(|index| Namespace(Some(index)))
    }

    /// The entry of `namespace` in the table.
    fn declared(&self, namespace: Namespace) -> Option<&Declared> {
        namespace.0.and_then(|index| self.namespaces.get(index))
    }
}

/// How the reader resolves a name's namespace: into the caller's closed
/// set ([`Spaces`]), or into the document's own table ([`Table`]).
trait Resolver {
    /// What a name's namespace is resolved into.
    type Space: Copy;

    /// The space of the URI `namespace`, none for no namespace.
    fn space(&mut self, namespace: Option<&[u8]>) -> Result<Self::Space, Invalid>;

    /// The declaration binding `prefix` -- none for the default
    /// namespace -- to the URI `namespace`, as written, noted.
    fn declared(&mut self, prefix: Option<&[u8]>, namespace: &[u8]) -> Result<(), Invalid>;

    /// The space of the namespace `resolved` names; a prefix bound to
    /// nothing is an error.
    fn resolved(&mut self, resolved: &ResolveResult<'_>) -> Result<Self::Space, Invalid> {
        namespace(resolved).and_then(|namespace| self.space(namespace))
    }
}

/// The resolver into a caller's closed set of namespaces.
struct Closed<S>(PhantomData<S>);

impl<S: Spaces> Resolver for Closed<S> {
    type Space = S;

    fn space(&mut self, namespace: Option<&[u8]>) -> Result<S, Invalid> {
        Ok(S::named(namespace))
    }

    fn declared(&mut self, _prefix: Option<&[u8]>, _namespace: &[u8]) -> Result<(), Invalid> {
        Ok(())
    }
}

/// The resolver into the document's own table: each URI kept once, by
/// its index, with the first prefix bound to it.
#[derive(Default)]
struct Table {
    /// The index of each URI met.
    indices: HashMap<String, usize>,
    /// The first prefix bound to each, by its index.
    prefixes: Vec<Option<String>>,
}

impl Table {
    /// The index of `uri`, entered where it is new.
    fn entered(&mut self, uri: &[u8]) -> Result<usize, Invalid> {
        let uri = std::str::from_utf8(uri).map_err(|_| Invalid::Character)?;
        if let Some(index) = self.indices.get(uri) {
            return Ok(*index);
        }
        let index = self.prefixes.len();
        self.indices.insert(uri.to_owned(), index);
        self.prefixes.push((uri == XML).then(|| "xml".to_owned()));
        Ok(index)
    }

    /// The table, each URI moved to its index: the indices are the
    /// numbers from nought, one each, so the URIs in their order stand
    /// beside the prefixes.
    fn namespaces(self) -> Vec<Declared> {
        let mut uris: Vec<(usize, String)> = self
            .indices
            .into_iter()
            .map(|(uri, index)| (index, uri))
            .collect();
        uris.sort_unstable_by_key(|(index, _)| *index);
        uris.into_iter()
            .zip(self.prefixes)
            .map(|((_, uri), prefix)| Declared { uri, prefix })
            .collect()
    }
}

impl Resolver for Table {
    type Space = Namespace;

    fn space(&mut self, namespace: Option<&[u8]>) -> Result<Namespace, Invalid> {
        Ok(Namespace(match namespace {
            Some(uri) => Some(self.entered(uri)?),
            None => None,
        }))
    }

    fn declared(&mut self, prefix: Option<&[u8]>, namespace: &[u8]) -> Result<(), Invalid> {
        // `xmlns=""` takes the default namespace away, and binds nothing.
        if namespace.is_empty() {
            return Ok(());
        }
        let index = self.entered(namespace)?;
        if let (Some(prefix), Some(slot)) = (prefix, self.prefixes.get_mut(index))
            && slot.is_none()
        {
            *slot = Some(named(prefix)?);
        }
        Ok(())
    }
}

/// An element: its namespace and local name, its place, its attributes,
/// its text -- every piece of text directly inside it, put together -- and
/// its children in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Element<S> {
    /// Its namespace.
    pub space: S,
    /// Its local name.
    pub name: String,
    /// Where it is in the document: the place of its start tag's `<`, by
    /// which a reader above this one names what it refuses of it.
    pub at: Location,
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
    /// The value of its attribute `name` in no namespace.
    #[must_use]
    pub fn attribute(&self, name: &str) -> Option<&str> {
        let none = S::named(None);
        self.attributes
            .iter()
            .find(|attribute| attribute.space == none && attribute.name == name)
            .map(|attribute| attribute.value.as_str())
    }
}

/// What tells names apart alone: a caller's set ([`Spaces`]) or a
/// document's own table ([`Namespace`]).
impl<S: Copy + Eq> Element<S> {
    /// Whether it is named `name` in `space`.
    #[must_use]
    pub fn is(&self, space: S, name: &str) -> bool {
        self.space == space && self.name == name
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

/// Why a document could not be read, and where in it: the place the
/// reader stood when it refused it.
#[derive(Debug, thiserror::Error)]
#[error("the XML document, at {at}")]
pub struct Error {
    /// Where the reader refused the document.
    pub at: Location,
    /// What it refused.
    #[source]
    pub why: Invalid,
}

/// What a document was refused for.
#[derive(Debug, thiserror::Error)]
pub enum Invalid {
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
    /// A document type declaration, where none is read, or one whose
    /// internal subset declares more than element types and attribute
    /// lists.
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
    /// An XML declaration after the document's start (XML 1.0, section
    /// 2.8: a declaration is the first thing a document holds).
    #[error("the document declares itself XML other than at its start")]
    Placed,
    /// An XML declaration of a version other than 1.0.
    #[error("the document declares XML version `{0}`, and only 1.0 is read")]
    Version(String),
    /// A comment holding `--` (XML 1.0, section 2.5).
    #[error("the document holds a comment with `--` inside it, which XML forbids")]
    Comment,
    /// A byte that is no part of a UTF-8 character, wherever it stands
    /// -- in a comment or a processing instruction too (XML 1.0, section
    /// 4.3.3: an entity that is not in the encoding it is read in is a
    /// fatal error).
    #[error("the document holds a byte that is no UTF-8")]
    Unicode,
    /// A character XML 1.0 cannot hold.
    #[error("the document holds a character XML cannot hold")]
    Character,
    /// A prefix no declaration binds.
    #[error("the document names `{0}:`, a prefix no namespace declaration binds")]
    Unbound(String),
    /// An attribute given twice under one expanded name.
    #[error("the document gives an element its attribute `{0}` twice")]
    Repeated(String),
    /// Text, a reference or character data outside the root element.
    #[error("the document holds text outside its root element")]
    Outside,
    /// No well-formed XML.
    #[error("the document is no well-formed XML")]
    Syntax(#[source] quick_xml::Error),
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

/// The name `name`: UTF-8 of characters XML holds.
fn named(name: &[u8]) -> Result<String, Invalid> {
    std::str::from_utf8(name)
        .ok()
        .filter(|name| name.chars().all(holds))
        .map(str::to_owned)
        .ok_or(Invalid::Character)
}

/// The refusal the tokeniser's `error` is: a bound or a refusal of this
/// crate's where the tokeniser met one first, else its own syntax error.
fn refusal(error: quick_xml::Error, bounds: &Bounds) -> Invalid {
    match error {
        quick_xml::Error::Namespace(NamespaceError::TooManyDeclarations(_)) => {
            Invalid::Declarations {
                limit: bounds.declarations,
            }
        }
        quick_xml::Error::Escape(EscapeError::UnrecognizedEntity(_, name)) => {
            Invalid::Entity(abridged(name.as_bytes()))
        }
        quick_xml::Error::IllFormed(IllFormedError::DoubleHyphenInComment) => Invalid::Comment,
        error => Invalid::Syntax(error),
    }
}

/// The URI `resolved` names, none for none; a prefix bound to nothing is
/// an error.
fn namespace<'r>(resolved: &ResolveResult<'r>) -> Result<Option<&'r [u8]>, Invalid> {
    match resolved {
        ResolveResult::Bound(namespace) => Ok(Some(namespace.0)),
        ResolveResult::Unbound => Ok(None),
        ResolveResult::Unknown(prefix) => Err(Invalid::Unbound(abridged(prefix))),
    }
}

/// The places of a document's text, as lines and columns: its lines
/// counted once.
struct Places<'a> {
    /// The lines of the document.
    lines: Lines<'a>,
}

impl<'a> Places<'a> {
    /// The places of `text`.
    fn of(text: &'a str) -> Self {
        Self {
            lines: Lines::of(text),
        }
    }

    /// The place of the byte at `offset`.
    fn at(&self, offset: u64) -> Location {
        self.lines
            .location(usize::try_from(offset).unwrap_or(usize::MAX))
    }

    /// `why`, refused at the byte at `offset`.
    fn refused(&self, offset: u64, why: Invalid) -> Error {
        Error {
            at: self.at(offset),
            why,
        }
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

impl<S> Tree<S> {
    /// The element `start`, in `space`, at `at`, opened inside the
    /// innermost one, within `bounds`, its attributes' names resolved by
    /// `naming`.
    fn opened<R: Resolver<Space = S>>(
        &mut self,
        reader: &NsReader<&[u8]>,
        start: &BytesStart<'_>,
        space: S,
        at: Location,
        bounds: &Bounds,
        naming: &mut R,
    ) -> Result<(), Invalid> {
        let comment = self.comment.take();
        let refused = |failed: Failed| match failed {
            Failed::Read(error) => refusal(error, bounds),
            Failed::Refused(error) => error,
        };
        if self.root.is_some() {
            return Err(Invalid::Roots);
        }
        if self.open.len() == bounds.depth {
            return Err(Invalid::Deep {
                limit: bounds.depth,
            });
        }
        self.elements += 1;
        if self.elements > bounds.elements {
            return Err(Invalid::Crowded {
                limit: bounds.elements,
            });
        }
        let declarations = counted(start, bounds).map_err(refused)?;
        self.in_scope += declarations;
        if self.in_scope > bounds.declarations {
            return Err(Invalid::Declarations {
                limit: bounds.declarations,
            });
        }
        let attributes = attributes(reader, start, naming).map_err(refused)?;
        self.open.push(Open {
            element: Element {
                space,
                name: named(start.local_name().as_ref())?,
                at,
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

    /// `text` added to the innermost element, held to the bound of an
    /// element's text; outside the root element, only whitespace, passed
    /// over.
    fn appended(&mut self, text: &str, bounds: &Bounds) -> Result<(), Invalid> {
        let text = held(text)?;
        if !text.chars().all(is_whitespace) {
            self.comment = None;
        }
        match self.open.last_mut() {
            Some(innermost) => {
                let element = &mut innermost.element;
                if element.text.len() + text.len() > bounds.text {
                    return Err(Invalid::Long { limit: bounds.text });
                }
                element.text.push_str(text);
            }
            None if !text.chars().all(is_whitespace) => return Err(Invalid::Outside),
            None => {}
        }
        Ok(())
    }

    /// The comment `written`, its characters held already, kept for the
    /// element that begins next, held to the bound of an element's text.
    fn commented(&mut self, written: &str, bounds: &Bounds) -> Result<(), Invalid> {
        if written.len() > bounds.text {
            return Err(Invalid::Long { limit: bounds.text });
        }
        self.comment = Some(written.to_owned());
        Ok(())
    }

    /// Nothing, where an element is open to hold what the reader met:
    /// character data and references belong inside the root element.
    fn inside(&self) -> Result<(), Invalid> {
        if self.open.is_empty() {
            Err(Invalid::Outside)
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
/// [`Error`], naming the bound exceeded or what is malformed, and the
/// place in `input` where the reader met it.
pub fn read<S: Spaces>(input: &[u8], bounds: &Bounds) -> Result<Element<S>, Error> {
    document(input, bounds, None, &mut Closed(PhantomData))
}

/// `input` read as [`read`] reads it, with its namespaces open: every
/// name resolved into the document's own table of namespaces, each URI it
/// uses or declares kept -- those no caller knows among them -- with the
/// first prefix bound to it.
///
/// # Errors
///
/// [`Error`], as [`read`] refuses the document.
pub fn read_open(input: &[u8], bounds: &Bounds) -> Result<Opened, Error> {
    let mut table = Table::default();
    let root = document(input, bounds, None, &mut table)?;
    Ok(Opened {
        root,
        namespaces: table.namespaces(),
    })
}

/// The root element of `input`, as [`read`] reads it, where the document
/// may declare that its type is `root` --
/// `<!DOCTYPE policyconfig PUBLIC "..." "...">`, or with no external
/// identifier either, and with an internal subset only where it declares
/// element types and attribute lists and holds comments between them,
/// nothing else -- or declare none: the external DTD is never fetched, an
/// internal subset that declares an entity, a notation or anything but
/// those two is refused as [`read`] refuses every declaration, and the
/// defaults an attribute-list declaration gives are not applied, so that
/// the caller states its own. A document that declares its type has a
/// root element of that name.
///
/// # Errors
///
/// [`Error`], naming the bound exceeded or what is malformed, and the
/// place in `input` where the reader met it; [`Invalid::Typed`] for a
/// declaration of another type, [`Invalid::Rooted`] for a root element
/// the declaration does not name.
pub fn read_declared<S: Spaces>(
    input: &[u8],
    bounds: &Bounds,
    root: &str,
) -> Result<Element<S>, Error> {
    document(input, bounds, Some(root), &mut Closed(PhantomData))
}

/// [`read`] where `taken` is none, [`read_declared`] of `taken` where it is
/// one, each name resolved by `naming`.
fn document<R: Resolver>(
    input: &[u8],
    bounds: &Bounds,
    taken: Option<&str>,
    naming: &mut R,
) -> Result<Element<R::Space>, Error> {
    if input.len() > bounds.bytes {
        // Refused before a byte is looked at: its start is its place.
        return Err(Error {
            at: Location::new(1, 1, 0),
            why: Invalid::Large {
                limit: bounds.bytes,
            },
        });
    }
    // The whole document is UTF-8 before it is read: so the tokeniser
    // meets no byte that is not in a comment or a processing instruction,
    // which it passes over, and every place is counted over the text.
    let text = match std::str::from_utf8(input) {
        Ok(text) => text,
        Err(error) => {
            // The prefix up to the first byte that is no UTF-8 is UTF-8.
            let read = std::str::from_utf8(&input[..error.valid_up_to()]).unwrap_or_default();
            return Err(Places::of(read).refused(
                u64::try_from(error.valid_up_to()).unwrap_or(u64::MAX),
                Invalid::Unicode,
            ));
        }
    };
    let places = Places::of(text);
    let mut reader = NsReader::from_reader(input);
    reader.config_mut().expand_empty_elements = true;
    reader.config_mut().check_comments = true;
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
    let mut declared_type = None;
    loop {
        let before = reader.buffer_position();
        let (resolved, event) = match reader.read_resolved_event() {
            Ok((resolved, event)) => (naming.resolved(&resolved), event),
            Err(error) => {
                return Err(places.refused(reader.error_position(), refusal(error, bounds)));
            }
        };
        let refused = |why| places.refused(before, why);
        match event {
            Event::Start(start) => {
                let space = resolved.map_err(refused)?;
                tree.opened(&reader, &start, space, places.at(before), bounds, naming)
                    .map_err(refused)?;
            }
            Event::End(_) => tree.closed(),
            Event::Text(text) => {
                let text = character_data(&text).map_err(refused)?;
                tree.appended(&text, bounds).map_err(refused)?;
            }
            Event::CData(data) => {
                let text = character_data(&data).map_err(refused)?;
                tree.inside().map_err(refused)?;
                tree.appended(&text, bounds).map_err(refused)?;
            }
            Event::GeneralRef(reference) => {
                let character = match reference
                    .resolve_char_ref()
                    .map_err(|error| refused(Invalid::Syntax(error)))?
                {
                    Some(character) => character,
                    None => predefined(&reference)
                        .ok_or_else(|| refused(Invalid::Entity(abridged(&reference))))?,
                };
                tree.inside().map_err(refused)?;
                tree.appended(character.encode_utf8(&mut [0; 4]), bounds)
                    .map_err(refused)?;
            }
            Event::Decl(declaration) => declared(&declaration, before).map_err(refused)?,
            Event::DocType(declaration) => {
                // A document declares its type once, before its root element.
                if declared_type.is_some() || !tree.open.is_empty() || tree.root.is_some() {
                    return Err(refused(Invalid::Declared));
                }
                declared_type = Some(typed(&declaration, taken).map_err(refused)?);
            }
            Event::Eof => break,
            Event::Comment(written) => {
                let written = character_data(&written).map_err(refused)?;
                tree.commented(&written, bounds).map_err(refused)?;
            }
            Event::Empty(_) | Event::PI(_) => {}
        }
    }
    match (tree.open.is_empty(), tree.root) {
        (true, Some(root)) => match declared_type {
            Some(declared) if root.name != declared => Err(Error {
                at: root.at,
                why: Invalid::Rooted {
                    declared: declared.to_owned(),
                    found: abridged(root.name.as_bytes()),
                },
            }),
            _ => Ok(root),
        },
        _ => Err(places.refused(reader.buffer_position(), Invalid::Unended)),
    }
}

/// Nothing, where `declaration`, read at the offset `before`, is one XML
/// 1.0 allows: first, of version 1.0, and of no encoding but UTF-8. It
/// stands first as the tokeniser's first event, read from the document's
/// first byte -- a byte order mark before it, which is no character of the
/// document (XML 1.0, section 4.3.3) and which an editor may write, is
/// passed over within that first event.
fn declared(declaration: &BytesDecl<'_>, before: u64) -> Result<(), Invalid> {
    if before != 0 {
        return Err(Invalid::Placed);
    }
    let version = declaration.version().map_err(Invalid::Syntax)?;
    if *version != *VERSION {
        return Err(Invalid::Version(abridged(&version)));
    }
    if let Some(encoding) = declaration.encoding() {
        let encoding = encoding.map_err(|error| Invalid::Syntax(error.into()))?;
        if !encoding.eq_ignore_ascii_case(b"utf-8") {
            return Err(Invalid::Encoding(abridged(&encoding)));
        }
    }
    Ok(())
}

/// The type a document type declaration, the text between `<!DOCTYPE` and
/// its `>`, declares, where it is `taken` given by its name, an external
/// identifier and an internal subset of element types and attribute lists
/// ([`markup_only`]): a declaration where none is taken, or one whose
/// internal subset declares more, is [`Invalid::Declared`], and one of
/// another type [`Invalid::Typed`].
fn typed<'t>(declaration: &[u8], taken: Option<&'t str>) -> Result<&'t str, Invalid> {
    let taken = taken.ok_or(Invalid::Declared)?;
    let named = match declaration.iter().position(|byte| *byte == b'[') {
        Some(start) => {
            let subset = &declaration[start + 1..];
            let end = subset
                .iter()
                .rposition(|byte| *byte == b']')
                .ok_or(Invalid::Declared)?;
            if !subset[end + 1..].iter().all(u8::is_ascii_whitespace)
                || !markup_only(&subset[..end])
            {
                return Err(Invalid::Declared);
            }
            &declaration[..start]
        }
        None => declaration,
    };
    let found = named
        .split(u8::is_ascii_whitespace)
        .find(|word| !word.is_empty())
        .unwrap_or_default();
    if found == taken.as_bytes() {
        Ok(taken)
    } else {
        Err(Invalid::Typed {
            taken: taken.to_owned(),
            found: abridged(found),
        })
    }
}

/// Whether `subset`, a document type declaration's internal subset
/// without its brackets, holds nothing but element type and attribute-list
/// declarations, comments and whitespace (XML 1.0, sections 3.2 and 3.3):
/// no entity or notation is declared, no processing instruction stands in
/// it, and no parameter entity is referred to outside a quoted literal.
fn markup_only(subset: &[u8]) -> bool {
    let mut rest = subset;
    loop {
        rest = rest.trim_ascii_start();
        if rest.is_empty() {
            return true;
        }
        let ended = if let Some(after) = rest.strip_prefix(b"<!--") {
            after
                .windows(3)
                .position(|window| window == b"-->")
                .map(|end| &after[end + 3..])
        } else if rest.starts_with(b"<!ELEMENT") || rest.starts_with(b"<!ATTLIST") {
            declaration_end(rest).map(|end| &rest[end + 1..])
        } else {
            None
        };
        match ended {
            Some(after) => rest = after,
            None => return false,
        }
    }
}

/// The index of the `>` that ends `declaration`, a markup declaration from
/// its `<!`: the first outside a quoted literal; none where a parameter
/// entity is referred to before it, outside a literal, or where nothing
/// ends it.
fn declaration_end(declaration: &[u8]) -> Option<usize> {
    let mut quote = None;
    for (index, byte) in declaration.iter().enumerate() {
        match (quote, *byte) {
            (Some(open), byte) if byte == open => quote = None,
            (None, b'"' | b'\'') => quote = Some(*byte),
            (None, b'%') => return None,
            (None, b'>') => return Some(index),
            _ => {}
        }
    }
    None
}

/// Why an element's attributes could not be read: the reader's own
/// failure, or a refusal of this crate's.
enum Failed {
    /// The reader's.
    Read(quick_xml::Error),
    /// This crate's.
    Refused(Invalid),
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
            return Err(Failed::Refused(Invalid::Attributes {
                limit: bounds.attributes,
            }));
        }
        if attribute.key.as_namespace_binding().is_some() {
            declarations += 1;
            if attribute.value.len() > LONGEST_NAMESPACE {
                return Err(Failed::Refused(Invalid::Namespace {
                    limit: LONGEST_NAMESPACE,
                }));
            }
        }
    }
    Ok(declarations)
}

/// The attributes of `start`, each resolved by `reader` into `naming`'s
/// spaces; namespace declarations told to `naming` and passed over, and
/// an expanded name given twice refused.
fn attributes<R: Resolver>(
    reader: &NsReader<&[u8]>,
    start: &BytesStart<'_>,
    naming: &mut R,
) -> Result<Vec<Attribute<R::Space>>, Failed> {
    let mut out = Vec::new();
    let mut names = HashSet::new();
    for attribute in start.attributes().with_checks(false) {
        let attribute = attribute.map_err(|error| Failed::Read(error.into()))?;
        let key = attribute.key;
        let binding = key.as_namespace_binding();
        let (space, local) = if binding.is_some() {
            (Some(DECLARATIONS), key.into_inner())
        } else {
            let (resolved, local) = reader.resolver().resolve_attribute(key);
            (
                namespace(&resolved).map_err(Failed::Refused)?,
                local.into_inner(),
            )
        };
        if !names.insert((space, local)) {
            return Err(Failed::Refused(Invalid::Repeated(abridged(local))));
        }
        if let Some(binding) = binding {
            let prefix = match binding {
                PrefixDeclaration::Default => None,
                PrefixDeclaration::Named(prefix) => Some(prefix),
            };
            naming
                .declared(prefix, &attribute.value)
                .map_err(Failed::Refused)?;
            continue;
        }
        let value = attribute
            .normalized_value(XmlVersion::Implicit1_0)
            .map_err(Failed::Read)?;
        held(&value).map_err(Failed::Refused)?;
        out.push(Attribute {
            space: naming.space(space).map_err(Failed::Refused)?,
            name: named(local).map_err(Failed::Refused)?,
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

/// `text`, where XML [`holds`] every character of it.
fn held(text: &str) -> Result<&str, Invalid> {
    if text.chars().all(holds) {
        Ok(text)
    } else {
        Err(Invalid::Character)
    }
}

/// `text` as character data: UTF-8 -- which the whole document is, read
/// so before a byte of it is tokenised -- of characters XML holds, each
/// line end, a carriage return and a line feed or a carriage return
/// alone, one line feed (XML 1.0, section 2.11).
fn character_data(text: &[u8]) -> Result<Cow<'_, str>, Invalid> {
    let text = std::str::from_utf8(text)
        .ok()
        .filter(|text| text.chars().all(holds))
        .ok_or(Invalid::Character)?;
    Ok(if text.contains('\r') {
        Cow::Owned(text.replace("\r\n", "\n").replace('\r', "\n"))
    } else {
        Cow::Borrowed(text)
    })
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
    use super::{
        Bounds, Invalid, Opened, abridged, declaration_end, is_whitespace, markup_only, predefined,
        read_open, typed,
    };

    /// Bounds no document of these tests comes near.
    const OPEN: Bounds = Bounds {
        bytes: 1024,
        depth: 8,
        elements: 16,
        attributes: 8,
        declarations: 8,
        text: 64,
    };

    /// `text` read with its namespaces open.
    fn opened(text: &str) -> Opened {
        read_open(text.as_bytes(), &OPEN)
            .unwrap_or_else(|error| panic!("{text}: {}", atomos_error::said(&error)))
    }

    /// Verifies: REQ-METADATA-11. Technique: partition. Oracle: specification.
    /// A namespace no caller names is kept with its URI and the first
    /// prefix the document bound to it (Namespaces in XML, sections 3 and
    /// 6), the element's and the attribute's alike.
    #[test]
    fn an_unknown_namespace_is_kept_with_its_uri_and_first_prefix() {
        let read =
            opened("<u:a xmlns:u=\"urn:unknown\" xmlns:v=\"urn:other\" v:b=\"1\"><u:c/></u:a>");
        let root = read.root();
        assert_eq!(read.uri(root.space), Some("urn:unknown"));
        assert_eq!(read.prefix(root.space), Some("u"));
        let attribute = &root.attributes[0];
        assert_eq!(
            (read.uri(attribute.space), read.prefix(attribute.space)),
            (Some("urn:other"), Some("v"))
        );
        assert!(root.children[0].is(root.space, "c"));
        assert_eq!(read.namespace("urn:other"), Some(attribute.space));
        assert_eq!(read.namespace("urn:absent"), None);
    }

    /// Verifies: REQ-METADATA-11. Technique: partition. Oracle: specification.
    /// One URI is one namespace whatever prefixes bind it (Namespaces in
    /// XML, section 2.3: names are compared by their URIs); its prefix is
    /// the first bound to it, a default declaration binding none.
    #[test]
    fn one_uri_under_two_prefixes_is_one_namespace() {
        let read =
            opened("<a xmlns=\"urn:d\"><p:b xmlns:p=\"urn:d\"><q:c xmlns:q=\"urn:d\"/></p:b></a>");
        let root = read.root();
        let inner = &root.children[0];
        assert_eq!(inner.space, root.space);
        assert_eq!(inner.children[0].space, root.space);
        assert_eq!(read.uri(root.space), Some("urn:d"));
        assert_eq!(read.prefix(root.space), Some("p"));
        let unprefixed = opened("<a xmlns=\"urn:d\"/>");
        assert_eq!(unprefixed.prefix(unprefixed.root().space), None);
    }

    /// Verifies: REQ-METADATA-11. Technique: partition. Oracle: specification.
    /// A name in no namespace has no URI and no prefix, an element's and
    /// an attribute's alike, and a default namespace taken away by
    /// `xmlns=""` leaves its elements in none.
    #[test]
    fn a_name_in_no_namespace_has_no_uri_and_no_prefix() {
        let read = opened("<a b=\"1\"><c xmlns=\"\"/></a>");
        let root = read.root();
        assert_eq!(
            (read.uri(root.space), read.prefix(root.space)),
            (None, None)
        );
        assert_eq!(root.attributes[0].space, root.space);
        let taken = opened("<a xmlns=\"urn:d\"><c xmlns=\"\"/></a>");
        let child = &taken.root().children[0];
        assert_eq!(taken.uri(child.space), None);
        assert_ne!(child.space, taken.root().space);
    }

    /// Verifies: REQ-METADATA-11. Technique: partition. Oracle: specification.
    /// The prefix `xml` is bound to XML's namespace without a declaration
    /// (Namespaces in XML, section 3), so `xml:lang` resolves.
    #[test]
    fn the_xml_prefix_resolves_without_a_declaration() {
        let read = opened("<a xml:lang=\"de\"/>");
        let attribute = &read.root().attributes[0];
        assert_eq!(
            (
                read.uri(attribute.space),
                read.prefix(attribute.space),
                attribute.name.as_str(),
                attribute.value.as_str()
            ),
            (
                Some("http://www.w3.org/XML/1998/namespace"),
                Some("xml"),
                "lang",
                "de"
            )
        );
    }

    /// Verifies: REQ-METADATA-11. Technique: partition. Oracle: specification.
    /// A document read open is refused as a closed one is: a prefix no
    /// declaration binds.
    #[test]
    fn a_document_read_open_is_refused_as_a_closed_one_is() {
        let error = read_open(b"<a><p:b/></a>", &OPEN).expect_err("refused");
        assert!(matches!(error.why, Invalid::Unbound(ref prefix) if prefix == "p"));
    }

    /// Verifies: XML 1.0 section 2.8 (production 28b, the internal subset),
    /// read where it holds element types' and attribute lists' declarations
    /// and comments alone, and refused otherwise. Technique: equivalence
    /// classes of each declaration's kind, quotes and comments holding `>`
    /// and `]`, a parameter entity, and what follows the subset. Oracle:
    /// the specification's grammar.
    #[test]
    fn an_internal_subset_reads_where_it_declares_element_types_and_attribute_lists_alone() {
        for subset in [
            &b""[..],
            b" \n",
            b"<!ELEMENT a (b)*><!-- c --><!ATTLIST a v CDATA '>' w CDATA \"%\">",
        ] {
            assert!(markup_only(subset), "{}", String::from_utf8_lossy(subset));
        }
        for subset in [
            &b"<!ENTITY x \"y\">"[..],
            b"<!-- unended -",
            b"<!ELEMENT a ANY",
            b"<!ATTLIST a v CDATA \"unended>",
            b"text",
        ] {
            assert!(!markup_only(subset), "{}", String::from_utf8_lossy(subset));
        }
        assert_eq!(declaration_end(b"<!ELEMENT a ANY>"), Some(15));
        assert_eq!(declaration_end(b"<!ELEMENT a %b;>"), None);
        // What follows the subset's end is whitespace, or the declaration is refused.
        assert_eq!(typed(b"a [] ", Some("a")).ok(), Some("a"));
        assert!(matches!(
            typed(b"a [] x", Some("a")),
            Err(Invalid::Declared)
        ));
        assert!(matches!(typed(b"a [", Some("a")), Err(Invalid::Declared)));
    }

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
