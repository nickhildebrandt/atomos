// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! Where an item of a page's list comes from (decision 0254 section 3).
//!
//! `atomos-paint`'s [`Provenance`] is three numbers its producer defines;
//! this crate defines them so:
//!
//! - **`source`**: the place of a [`Source`] among the interpretation's
//!   [`Interpretation::sources`](crate::Interpretation::sources): the
//!   page's content -- its content streams decoded and joined, as section
//!   7.8.2 reads them --, a form, a Type 3 glyph, a tiling pattern's cell
//!   or an annotation's appearance, each with the object it was read
//!   from.
//! - **`bytes`**: the bytes of that source's decoded data the operation
//!   that made the item was read from, its first operand to its operator
//!   (`atomos_pdf_syntax::content::Operation::bytes`). A form, a glyph or
//!   a cell drawn is itself an item made by the operation that drew it,
//!   so a reader finds both the operator that drew a form and, within it,
//!   the operator that drew each of its items.
//! - **`tag`**: nought outside marked content; within it, one more than
//!   the place of the innermost sequence's [`Tag`] among
//!   [`Interpretation::tags`](crate::Interpretation::tags), whose
//!   [`Tag::parent`] leads out through the sequences around it: its
//!   marked-content identifier, its `ActualText`, its `Alt`, its optional
//!   content (sections 14.6, 14.9.3, 14.9.4, 8.11.3.2).

use std::ops::Range;
use std::sync::Arc;

use atomos_paint::list::Provenance;
use atomos_pdf_syntax::object::ObjectIdentifier;

/// What a source of a page's items is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SourceKind {
    /// The page's content streams, decoded and joined by a white space
    /// each: each stream's object and the bytes of the joined data it
    /// holds, in their order.
    Page {
        /// The streams, each with its bytes in the joined data.
        streams: Vec<(Option<ObjectIdentifier>, Range<u64>)>,
    },
    /// A form `XObject`'s content (section 8.10).
    Form,
    /// A Type 3 glyph's procedure (section 9.6.4).
    Glyph,
    /// A tiling pattern's cell (section 8.7.3.1).
    Pattern,
    /// An annotation's appearance stream (section 12.5.5).
    Appearance,
}

/// A source of a page's items: what it is and the object it was read
/// from, where it has one. A record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Source {
    /// What it is.
    pub kind: SourceKind,
    /// The stream's object; `None` for the page's joined content and for
    /// a direct stream.
    pub object: Option<ObjectIdentifier>,
}

/// A marked-content sequence (section 14.6): its tag, what its property
/// list says of it, and the sequence around it. A record.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Tag {
    /// The sequence around it, as its tag's number (one more than its
    /// place), nought at the outermost.
    pub parent: u64,
    /// Its tag, the name `BMC` or `BDC` gives (`/Span`, `/P`, `/OC`, an
    /// artifact's `/Artifact`).
    pub name: Arc<str>,
    /// Its marked-content identifier (`/MCID`), which the structure tree's
    /// marked-content references name (section 14.7.5.2).
    pub mcid: Option<i64>,
    /// The text it stands for (`/ActualText`, section 14.9.4).
    pub actual_text: Option<Arc<str>>,
    /// Its alternate description (`/Alt`, section 14.9.3).
    pub alternate: Option<Arc<str>>,
    /// The optional content group or membership dictionary it belongs to
    /// (`/OC` with its properties, section 8.11.3.2).
    pub optional_content: Option<ObjectIdentifier>,
}

/// The sources and tags of one interpretation, as they are met.
#[derive(Debug, Default)]
pub(crate) struct Provenances {
    pub(crate) sources: Vec<Source>,
    pub(crate) tags: Vec<Tag>,
}

impl Provenances {
    /// Adds `source`, and gives its number.
    pub(crate) fn source(&mut self, source: Source) -> u64 {
        self.sources.push(source);
        (self.sources.len() - 1) as u64
    }

    /// Adds `tag`, and gives its number, one more than its place.
    pub(crate) fn tag(&mut self, tag: Tag) -> u64 {
        self.tags.push(tag);
        self.tags.len() as u64
    }
}

/// The provenance of an item made by the operation that read `bytes` of
/// `source`, within the marked content `tag`.
pub(crate) fn provenance(source: u64, bytes: Range<usize>, tag: u64) -> Provenance {
    Provenance {
        source,
        bytes: bytes.start as u64..bytes.end as u64,
        tag,
    }
}
