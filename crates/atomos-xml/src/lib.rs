// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The one XML reader of atomos: a document read into a tree of elements,
//! each holding its attributes, its text and its children, every name
//! resolved by its namespace -- by the namespace's URI, never by the
//! prefix a writer chose -- into the namespaces the caller tells apart
//! ([`Spaces`]); the document as it was written ([`document`]), read by
//! the same walk, and its Exclusive XML Canonicalization 1.0
//! ([`canonical`]), what an XML signature is computed over (decision
//! 0321); and the escaping a document is written with.
//!
//! A document comes from anyone: a scanner on the network, a project file
//! from a message. So the reader is bounded before it is anything else,
//! each bound the caller's ([`Bounds`]): the bytes, how deep elements
//! nest and how many there are, an element's attributes and its text, the
//! namespace declarations in scope -- each a lookup's cost, since a prefix
//! is resolved by going through them -- and the distinct namespaces the
//! whole document declares. A namespace's URI is at most
//! [`LONGEST_NAMESPACE`] bytes, and an element or an attribute holds the
//! caller's namespace, never a copy of the URI: a document of many
//! elements in a long namespace costs its reader no more than its bytes.
//! Telling an element's attributes apart costs comparisons in proportion
//! to `n log n` of its `n` names, whatever bound its caller sets.
//!
//! A format that keeps every namespace a document uses, those it does not
//! know among them -- XMP, whose packets carry any schema anyone wrote --
//! reads a document with its namespaces open ([`read_open`]): each name
//! is resolved into a [`Namespace`], an index into the document's own
//! table of namespaces ([`Opened`]), which holds each distinct URI once
//! with the first prefix the document bound to it. Every entry comes from
//! a declaration of the document's, at most [`LONGEST_NAMESPACE`] bytes
//! and written in its bytes, or is XML's own namespace, which needs none:
//! so the table holds no more than the distinct namespaces
//! [`Bounds::namespaces`] allows, and XML's own.
//!
//! A document type declaration is refused: it is how a document declares
//! entities of its own, an entity that expands into others the oldest way
//! to make a small document large (the "billion laughs"). A format whose
//! documents declare their type by convention -- polkit's actions name
//! `policyconfig` and its DTD in every file -- is read by
//! [`read_declared`], which takes a declaration of that one type, by its
//! external identifier or by its name alone, and an internal subset only
//! where it declares element types and attribute lists, with comments
//! between them, and nothing else -- shared-mime-info's definitions carry
//! their DTD so: entities are declared in a document's internal subset,
//! where one is refused with the whole document, or in the external DTD,
//! which is never fetched, so that no entity of its own reaches the reader
//! either way. The declarations of an internal subset are held to their
//! productions, their attribute definitions to [`Bounds::definitions`],
//! and their defaults are not applied: a format whose documents declare
//! them states its own defaults. An element that leaves a namespace
//! declaration to a default the subset gives it is refused, since the
//! namespace it would declare is one the reader would not see; one that
//! makes the declaration itself -- shared-mime-info's root under its
//! `#FIXED` `xmlns` -- is read as every reader reads it. An attribute's
//! type is applied: the value of one declared of a type other than CDATA
//! loses its outer spaces and its runs of them (XML 1.0, section 3.3.3), a
//! namespace's too.
//!
//! What the reader refuses is of two kinds, as XML 1.0 draws the line
//! between a fatal error and what a processor need not read (sections 1.2
//! and 5.1). A document that is no well-formed XML is [`Malformed`]: every
//! fatal error XML 1.0 names and every constraint of Namespaces in XML 1.0
//! a document without a document type can break -- a byte that is no
//! UTF-8 and a character XML 1.0 cannot hold wherever they stand, a name
//! its production does not allow, an attribute not set apart by whitespace
//! or with a `<` in its value, an attribute given twice under one name or
//! one expanded name (Namespaces in XML, section 6.3), `]]>` in text, an
//! end tag of another element, a comment holding `--` (section 2.5), an
//! XML declaration anywhere but at the document's start or not written as
//! its production says (section 2.8) -- a version that is no `1.` and
//! digits among it --, a processing instruction's target `xml` in another
//! case, text outside the root element, a reserved prefix or namespace
//! declared, a prefix bound to no namespace or bound by no declaration. A
//! well-formed document this reader does not read is [`Unread`]: one past
//! a bound, a document type where none is read or of another type than
//! the one taken, what an internal subset declares but element types and
//! attribute lists, a reference to an entity but XML's five predefined
//! ones and a character's, an encoding other than UTF-8. A document of a
//! version 1.x is read as one of 1.0, as XML 1.0's fifth edition reads it.
//! The tokeniser that cuts a document into its constructs is adopted from
//! quick-xml (`ATTRIBUTION.md`). Processing instructions are passed over in
//! the resolved tree, and kept in the document as written, counted among
//! the elements its bounds allow. A comment is kept only as the comment of
//! the element it stands before ([`Element::comment`]), the one place a
//! format gives a comment a meaning -- `xgettext`'s translator notes in a
//! source -- and every other reader passes over it.
//!
//! Every refusal says where in the document it was met, by its line and
//! its column ([`Location`], the one place type of every text format atomos
//! reads), and so does every element read ([`Element::at`]): a reader
//! above this one names the place of what it refuses in a document's
//! terms, never by a byte. An [`Error`] holds the place and the reason
//! apart, so that a caller says the place once -- beside the file it knows,
//! or as it is -- and adds only whose document it was, never that it is no
//! XML again. Every name or text of the document a refusal shows is shown
//! as another's text, escaped and between double quotes
//! ([`atomos_terminal_text::Foreign::quoted`]): what a scanner wrote into
//! its answer never reaches a journal's line as its bytes.
//!
//! A feed's title, read in the namespace the caller tells apart:
//!
//! ```
//! use atomos_xml::{Bounds, Spaces, read};
//!
//! #[derive(Debug, Clone, Copy, PartialEq, Eq)]
//! enum Space {
//!     Atom,
//!     Other,
//! }
//!
//! impl Spaces for Space {
//!     fn named(namespace: Option<&[u8]>) -> Self {
//!         match namespace {
//!             Some(b"http://www.w3.org/2005/Atom") => Self::Atom,
//!             _ => Self::Other,
//!         }
//!     }
//! }
//!
//! const BOUNDS: Bounds = Bounds {
//!     bytes: 4096,
//!     depth: 8,
//!     elements: 64,
//!     attributes: 8,
//!     declarations: 4,
//!     text: 256,
//!     namespaces: 4,
//!     definitions: 0,
//! };
//!
//! let feed = read::<Space>(
//!     b"<a:feed xmlns:a=\"http://www.w3.org/2005/Atom\"><a:title>News &amp; notes</a:title></a:feed>",
//!     &BOUNDS,
//! )?;
//! assert!(feed.is(Space::Atom, "feed"));
//! assert_eq!(feed.text_of(Space::Atom, "title"), Some("News & notes"));
//! # Ok::<(), atomos_xml::Error>(())
//! ```
//!
//! The reader is the module `read`, the characters of XML's productions
//! and the escaping the module `characters`, which a writer of XML shares
//! with it, and the refusals the module `error`.

#![forbid(unsafe_code)]

pub mod canonical;
mod characters;
pub mod document;
mod error;
mod read;

use std::fmt::Debug;

use atomos_text_location::Location;

pub use characters::{escaped, escaped_spaces, holds};
pub use error::{Construct, Error, Malformed, Refused, Unread};
pub use read::{read, read_declared, read_open, reference};

/// The longest a namespace's name, its URI, may be: 256 bytes. The
/// longest any format atomos reads uses is under a hundred; bounding it
/// bounds what telling two attributes' namespaces apart costs.
pub const LONGEST_NAMESPACE: usize = 256;

/// What a document may make its reader hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bounds {
    /// The most bytes it may have.
    pub bytes: usize,
    /// The deepest its elements may nest: the root element is at depth 1.
    pub depth: usize,
    /// The most elements it may hold; a document as written
    /// ([`document`]) counts its processing instructions among them.
    pub elements: usize,
    /// The most attributes an element may have, its namespace
    /// declarations among them.
    pub attributes: usize,
    /// The most namespace declarations in scope at once.
    pub declarations: usize,
    /// The most bytes an element's text may have, and its comment.
    pub text: usize,
    /// The most distinct namespaces the document's declarations may bind,
    /// counted over the whole document: what the table of a document read
    /// with its namespaces open ([`read_open`]) or as written
    /// ([`document`]) holds, with XML's own beside them.
    pub namespaces: usize,
    /// The most attributes a document type's internal subset may define,
    /// each by its element's name and its own, as [`read_declared`] keeps
    /// their types; 0 for a reader that takes no document type.
    pub definitions: usize,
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

/// The root element of `document`, its names resolved into `S`: the tree
/// [`read()`] gives of the document's text, without reading it again.
#[must_use]
pub fn resolved<S: Spaces>(document: &document::Document) -> Element<S> {
    let space = |namespace: Option<document::Namespace>| {
        S::named(namespace.map(|namespace| document.uri(namespace).as_bytes()))
    };
    resolve(&document.root, &space)
}

/// `node` and everything inside it, its names resolved by `space`.
fn resolve<S: Spaces>(
    node: &document::ElementNode,
    space: &dyn Fn(Option<document::Namespace>) -> S,
) -> Element<S> {
    Element {
        space: space(node.namespace),
        name: node.name.clone(),
        at: node.at,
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
