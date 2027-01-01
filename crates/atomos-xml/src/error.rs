// SPDX-License-Identifier: Apache-2.0

//! Follows `quick-xml`: `src/errors.rs`; the refusals by bound, by design and
//! by Namespaces in XML are atomos's own.
//!
//! Why a document was refused, and where: each bound it went past, each
//! construct XML 1.0 or Namespaces in XML 1.0 forbids, and what the reader
//! does not read by design -- a document type's entities, an encoding but
//! UTF-8.

use atomos_text_location::Location;

atomos_error::error! {
    /// Why a document could not be read, and where in it: the place the
    /// reader stood when it refused it.
    #[error("the XML document, at {at}")]
    #[derive(Debug)]
    pub struct Error {
        /// Where the reader refused the document.
        pub at: Location,
        /// What it refused.
        #[source]
        pub why: Invalid,
    }
}

atomos_error::error! {
    /// What a document was refused for.
    #[derive(Debug)]
    pub enum Invalid {
        /// More bytes than [`Bounds::bytes`](crate::Bounds::bytes).
        #[error("the document is larger than the {limit} bytes it may be")]
        Large {
            /// The bound.
            limit: usize,
        },
        /// Elements nested deeper than [`Bounds::depth`](crate::Bounds::depth).
        #[error("the document nests its elements deeper than the {limit} levels it may")]
        Deep {
            /// The bound.
            limit: usize,
        },
        /// More elements than [`Bounds::elements`](crate::Bounds::elements).
        #[error("the document holds more than the {limit} elements it may")]
        Crowded {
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
        /// A namespace's URI longer than [`LONGEST_NAMESPACE`](crate::LONGEST_NAMESPACE).
        #[error("the document declares a namespace longer than the {limit} bytes one may be")]
        Namespace {
            /// The bound.
            limit: usize,
        },
        /// An element's text, or a comment, longer than
        /// [`Bounds::text`](crate::Bounds::text).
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
        /// reader takes ([`read_declared`](crate::read_declared)).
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
        /// A character XML 1.0 cannot hold, written or referred to.
        #[error("the document holds a character XML cannot hold")]
        Character,
        /// A prefix no declaration binds.
        #[error("the document names `{0}:`, a prefix no namespace declaration binds")]
        Unbound(String),
        /// A use of a reserved prefix or namespace, or a declaration,
        /// Namespaces in XML 1.0 forbids (section 3, its constraints "Reserved
        /// Prefixes and Namespace Names" and "No Prefix Undeclaring"): the
        /// prefix `xmlns` declared or an element named with it, `xml` bound to
        /// another namespace or its namespace to another prefix, a prefix
        /// bound to no namespace. It holds the declaration's name, or `xmlns:`
        /// for an element's prefix.
        #[error("the document uses `{0}` as Namespaces in XML forbids")]
        Reserved(String),
        /// An attribute given twice under one expanded name.
        #[error("the document gives an element its attribute `{0}` twice")]
        Repeated(String),
        /// Text, a reference or character data outside the root element.
        #[error("the document holds text outside its root element")]
        Outside,
        /// No well-formed XML.
        #[error("the document is no well-formed XML")]
        Syntax(#[source] Malformed),
        /// No root element, or one left open.
        #[error("the document has no root element, or leaves one open")]
        Unended,
        /// A second root element.
        #[error("the document has a second root element")]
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
            Self::Reference => "a reference",
        })
    }
}

atomos_error::error! {
    /// What makes a document no well-formed XML, by the production or the
    /// constraint of XML 1.0 or of Namespaces in XML 1.0 it breaks.
    #[derive(Debug)]
    pub enum Malformed {
        /// A construct the document ends inside.
        #[error("{0} is not closed before the document ends")]
        Unclosed(Construct),
        /// A construct that is not written as its production says.
        #[error("{0} is not written as XML writes one")]
        Written(Construct),
        /// An end tag that closes another element than the one open
        /// (production 39, the constraint "Element Type Match").
        #[error("the end tag `</{found}>` stands where `</{expected}>` is expected")]
        Mismatched {
            /// The name of the element open, its first characters.
            expected: String,
            /// The name the end tag gives, its first characters.
            found: String,
        },
        /// An end tag where no element is open.
        #[error("the end tag `</{0}>` closes no element")]
        Unopened(String),
        /// A `<` in an attribute's value (the constraint "No < in Attribute
        /// Values").
        #[error("an attribute's value holds a `<`")]
        Angle,
        /// `]]>` in text, which only ends a CDATA section (production 14).
        #[error("the text holds `]]>`, which only ends a CDATA section")]
        Section,
        /// A `<!` that begins no comment, CDATA section or document type
        /// declaration.
        #[error("a `<!` begins no comment, CDATA section or document type declaration")]
        Markup,
        /// A processing instruction whose target is `xml` in other letters'
        /// case than the declaration's (production 17), or a name with a colon
        /// (Namespaces in XML 1.0, section 7).
        #[error("a processing instruction's target is `{0}`, which XML reserves or forbids")]
        Target(String),
        /// A name that is no qualified name (Namespaces in XML 1.0, production
        /// 7): a colon at its start or its end, more than one, or a prefix or
        /// local name that is no name without a colon -- one beginning with a
        /// digit, say.
        #[error(
            "`{0}` is no qualified name: a prefix and a local name, each a name without a colon, joined by one colon"
        )]
        Qualified(String),
    }
}
