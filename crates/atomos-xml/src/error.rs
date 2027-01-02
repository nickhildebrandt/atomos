// SPDX-License-Identifier: Apache-2.0

//! Follows `quick-xml`: `src/errors.rs`; the refusals of what is well-formed
//! and not read, by bound and by design, and by Namespaces in XML, are
//! atomos's own.
//!
//! Why a document was refused, and where, in two kinds by condition, as XML
//! 1.0 draws the line (section 1.2, "fatal error", and section 5.1): what
//! makes it no well-formed XML ([`Malformed`]) -- each production and each
//! constraint of XML 1.0 and of Namespaces in XML 1.0 it breaks -- and what
//! is well-formed and not read here ([`Unread`]): each bound it went past,
//! a document type's entities, notations and instructions, an encoding but
//! UTF-8. Every name or text of the document a refusal shows is shown as
//! another's text ([`Foreign::quoted`]): escaped, between double quotes.

use atomos_terminal_text::Foreign;
use atomos_text_location::Location;

atomos_error::error! {
    /// Why a document could not be read, and where in it: the place and the
    /// reason, two parts, so that a caller says the place once -- beside the
    /// file it knows, or as it is -- and the reason after it.
    ///
    /// Its message is the place alone, and its reason its source: said whole
    /// (`atomos_error::said`), it reads `line 1, column 22: the end tag of
    /// "body" stands where that of "br" is expected`.
    #[error("{at}")]
    #[derive(Debug)]
    pub struct Error {
        /// Where the reader refused the document.
        pub at: Location,
        /// What it refused.
        #[source]
        pub why: Refused,
    }
}

atomos_error::error! {
    /// What a document was refused for: no well-formed XML, or well-formed XML
    /// this reader does not read.
    #[derive(Debug)]
    pub enum Refused {
        /// No well-formed XML.
        #[error(transparent)]
        Malformed(#[from] Malformed),
        /// Well-formed, and not read here.
        #[error(transparent)]
        Unread(#[from] Unread),
    }
}

/// `name`, a name or a text of the document's, as a refusal shows it: as
/// another's text, escaped and between double quotes, whatever it holds.
fn quoted(name: &str) -> String {
    Foreign::from(name).quoted()
}

atomos_error::error! {
    /// What makes a document no well-formed XML, by the production or the
    /// constraint of XML 1.0 or of Namespaces in XML 1.0 it breaks.
    #[derive(Debug)]
    pub enum Malformed {
        /// A byte that is no part of a UTF-8 character, wherever it stands
        /// -- in a comment or a processing instruction too (XML 1.0, section
        /// 4.3.3: an entity that is not in the encoding it is read in is a
        /// fatal error).
        #[error("a byte is no part of a UTF-8 character")]
        Undecodable,
        /// A character XML 1.0 cannot hold (production 2), written or referred
        /// to.
        #[error("a character stands here that XML cannot hold")]
        Character,
        /// A construct the document ends inside.
        #[error("{0} is not closed before the document ends")]
        Unclosed(Construct),
        /// A construct that is not written as its production says.
        #[error("{0} is not written as XML writes one")]
        Written(Construct),
        /// An end tag that closes another element than the one open
        /// (production 39, the constraint "Element Type Match").
        #[error(
            "the end tag of {} stands where that of {} is expected",
            quoted(found),
            quoted(expected)
        )]
        Mismatched {
            /// The name of the element open, its first characters.
            expected: String,
            /// The name the end tag gives, its first characters.
            found: String,
        },
        /// An end tag where no element is open.
        #[error("the end tag of {} closes no element", quoted(.0))]
        Unopened(String),
        /// A `<` in an attribute's value (the constraint "No < in Attribute
        /// Values").
        #[error("an attribute's value holds a `<`")]
        Angle,
        /// `]]>` in text, which only ends a CDATA section (production 14).
        #[error("the text holds `]]>`, which only ends a CDATA section")]
        SectionEnd,
        /// A `<!` that begins no comment, CDATA section or document type
        /// declaration.
        #[error("a `<!` begins no comment, CDATA section or document type declaration")]
        Markup,
        /// A comment holding `--` (production 15).
        #[error("a comment holds `--` inside it, which XML forbids")]
        DoubleHyphen,
        /// A processing instruction whose target is `xml` in other letters'
        /// case than the declaration's (production 17), or a name with a colon
        /// (Namespaces in XML 1.0, section 7).
        #[error(
            "a processing instruction's target is {}, which XML reserves or forbids", quoted(.0)
        )]
        Target(String),
        /// An XML declaration after the document's start (productions 1 and
        /// 22: the declaration is the first thing a document holds).
        #[error("the XML declaration stands other than at the document's start")]
        Placed,
        /// A name that is no qualified name (Namespaces in XML 1.0, production
        /// 7): a colon at its start or its end, more than one, or a prefix or
        /// local name that is no name without a colon -- one beginning with a
        /// digit, say.
        #[error(
            "{} is no qualified name: a prefix and a local name, each a name without a colon, joined by one colon", quoted(.0)
        )]
        Qualified(String),
        /// A prefix no declaration binds (Namespaces in XML 1.0, the
        /// constraint "Prefix Declared").
        #[error("the prefix {} is bound by no namespace declaration", quoted(.0))]
        Unbound(String),
        /// A use of a reserved prefix or namespace, or a declaration,
        /// Namespaces in XML 1.0 forbids (section 3, its constraints "Reserved
        /// Prefixes and Namespace Names" and "No Prefix Undeclaring"): the
        /// prefix `xmlns` declared or an element named with it, `xml` bound to
        /// another namespace or its namespace to another prefix, a prefix
        /// bound to no namespace. It holds the declaration's name, or `xmlns:`
        /// for an element's prefix.
        #[error("{} is used as Namespaces in XML forbids", quoted(.0))]
        Reserved(String),
        /// An attribute given twice under one name (XML 1.0, the constraint
        /// "Unique Att Spec") or one expanded name (Namespaces in XML 1.0,
        /// section 6.3).
        #[error("an element is given its attribute {} twice", quoted(.0))]
        Repeated(String),
        /// Text, a reference or character data outside the root element
        /// (productions 1, 22 and 27).
        #[error("text stands outside the root element")]
        Outside,
        /// No root element, or one left open (production 1).
        #[error("the document has no root element, or leaves one open")]
        Unended,
        /// A second root element (production 1).
        #[error("a second root element stands here")]
        Roots,
    }
}

/// The construct of a document the reader met unclosed, or malformed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Construct {
    /// An element's start tag, `<name ...>`.
    StartTag,
    /// An element's end tag, `</name>`.
    EndTag,
    /// A comment, `<!-- ... -->`.
    Comment,
    /// A CDATA section, `<![CDATA[ ... ]]>`.
    Section,
    /// A processing instruction, `<?target ...?>`.
    Instruction,
    /// The XML declaration, `<?xml version="1.0" ...?>`.
    Declaration,
    /// A document type declaration, `<!DOCTYPE ...>`.
    DocumentType,
    /// An element type declaration in a document type's internal subset,
    /// `<!ELEMENT ...>` (production 45).
    ElementType,
    /// An attribute-list declaration in a document type's internal subset,
    /// `<!ATTLIST ...>` (production 52).
    AttributeList,
    /// A reference, `&name;` or `&#...;`.
    Reference,
}

impl std::fmt::Display for Construct {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::StartTag => "a start tag",
            Self::EndTag => "an end tag",
            Self::Comment => "a comment",
            Self::Section => "a CDATA section",
            Self::Instruction => "a processing instruction",
            Self::Declaration => "the XML declaration",
            Self::DocumentType => "a document type declaration",
            Self::ElementType => "an element type declaration",
            Self::AttributeList => "an attribute-list declaration",
            Self::Reference => "a reference",
        })
    }
}

atomos_error::error! {
    /// What makes a well-formed document one this reader does not read: a
    /// bound of the caller's it goes past, each named as [`Bounds`] names it,
    /// the reader's own bound of a namespace's URI, or what the reader never
    /// reads by design.
    ///
    /// [`Bounds`]: crate::Bounds
    #[derive(Debug)]
    pub enum Unread {
        /// More bytes than [`Bounds::bytes`](crate::Bounds::bytes).
        #[error("the document is larger than the {limit} bytes it may be")]
        Bytes {
            /// The bound.
            limit: usize,
        },
        /// Elements nested deeper than [`Bounds::depth`](crate::Bounds::depth).
        #[error("the document nests its elements deeper than the {limit} levels it may")]
        Depth {
            /// The bound.
            limit: usize,
        },
        /// More elements than [`Bounds::elements`](crate::Bounds::elements).
        #[error("the document holds more than the {limit} elements it may")]
        Elements {
            /// The bound.
            limit: usize,
        },
        /// An element of more attributes than
        /// [`Bounds::attributes`](crate::Bounds::attributes).
        #[error("the document gives an element more than the {limit} attributes it may have")]
        Attributes {
            /// The bound.
            limit: usize,
        },
        /// More namespace declarations in scope than
        /// [`Bounds::declarations`](crate::Bounds::declarations).
        #[error("the document has more than the {limit} namespace declarations in scope it may")]
        Declarations {
            /// The bound.
            limit: usize,
        },
        /// An element's text, or a comment, longer than
        /// [`Bounds::text`](crate::Bounds::text).
        #[error(
            "the document gives an element's text, or a comment, more than the {limit} bytes it may have"
        )]
        Text {
            /// The bound.
            limit: usize,
        },
        /// More distinct namespaces than
        /// [`Bounds::namespaces`](crate::Bounds::namespaces).
        #[error("the document declares more than the {limit} distinct namespaces it may")]
        Namespaces {
            /// The bound.
            limit: usize,
        },
        /// More attributes defined in a document type's internal subset than
        /// [`Bounds::definitions`](crate::Bounds::definitions).
        #[error("the document type defines more than the {limit} attributes it may")]
        Definitions {
            /// The bound.
            limit: usize,
        },
        /// A namespace's URI longer than
        /// [`LONGEST_NAMESPACE`](crate::LONGEST_NAMESPACE).
        #[error(
            "the document declares a namespace whose URI is longer than the {limit} bytes one may be"
        )]
        Uri {
            /// The bound.
            limit: usize,
        },
        /// A document type declaration, where none is read: the way a
        /// document declares entities of its own.
        #[error(
            "the document declares a document type, and so entities of its own, which are not read"
        )]
        DocumentType,
        /// An entity declared in a document type's internal subset.
        #[error("the document type declares an entity of the document's own, which is not read")]
        EntityDeclaration,
        /// A notation declared in a document type's internal subset.
        #[error("the document type declares a notation, which is not read")]
        NotationDeclaration,
        /// A processing instruction in a document type's internal subset.
        #[error("the document type holds a processing instruction, which is not read there")]
        SubsetInstruction,
        /// A reference to a parameter entity in a document type's internal
        /// subset: an entity of the document's own.
        #[error("the document type refers to a parameter entity, which is not read")]
        ParameterEntity,
        /// An element that leaves a namespace declaration -- `xmlns`, or
        /// `xmlns:` and a prefix -- to the default or the fixed value a
        /// document type's internal subset gives it: a default is not applied,
        /// and the namespace it would declare is one every other reader sees
        /// and this one would not. An element that makes the declaration
        /// itself is read as every reader reads it.
        #[error(
            "the element {} leaves its namespace declaration {} to the document type's default, which is not applied",
            quoted(element),
            quoted(declaration)
        )]
        Defaulted {
            /// The element's name as written, its first characters.
            element: String,
            /// The declaration's name, its first characters.
            declaration: String,
        },
        /// A document type declaration of another type than the one its
        /// reader takes ([`read_declared`](crate::read_declared)).
        #[error(
            "the document declares the document type {}, where {} is read",
            quoted(found),
            quoted(taken)
        )]
        Typed {
            /// The type its reader takes.
            taken: String,
            /// The type it declares, its first characters.
            found: String,
        },
        /// A root element of another name than the document type declares.
        #[error(
            "the document declares the document type {} and its root element is {}",
            quoted(declared),
            quoted(found)
        )]
        Rooted {
            /// The type it declares.
            declared: String,
            /// Its root element's name, its first characters.
            found: String,
        },
        /// A reference to an entity of the document's own.
        #[error(
            "the document refers to the entity {}, one of its own, which is not read", quoted(.0)
        )]
        Entity(String),
        /// An encoding other than UTF-8.
        #[error("the document says it is in {}, and it must be in UTF-8", quoted(.0))]
        Encoding(String),
    }
}
