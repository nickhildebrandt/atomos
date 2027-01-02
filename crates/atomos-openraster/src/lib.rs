// SPDX-License-Identifier: Apache-2.0

//! OpenRaster, the image editor's project file (roadmap M22.119, the
//! research's E9): the OpenRaster specification 0.0.6 -- a ZIP archive of a
//! layer stack, a PNG a layer and the composite -- read strictly and
//! written byte for byte the same from the same project, with what makes a
//! layer editable again in atomos's own namespace ([`NAMESPACE`]).
//!
//! What a project file holds, as [`write()`] writes it:
//!
//! ```text
//! mimetype                   stored, first, no extra field: "image/openraster"
//! stack.xml                  deflated: the layer stack (stack)
//! mergedimage.png            stored: the composite
//! Thumbnails/thumbnail.png   stored: at most 256 pixels a side, 8-bit
//! data/<n>.png               stored: a layer's rendered pixels, every layer
//! data/<n>.original.<ext>    stored: the picture it was rendered from, as opened
//! data/<n>.mask.png          stored: its mask, 8-bit grey
//! data/<n>.svg               deflated: its drawing, in a subset of SVG (svg)
//! ```
//!
//! Every layer has its rendered pixels, so every other program -- Krita,
//! GIMP, MyPaint, Pinta, Drawpile -- shows what atomos showed, and loses only
//! what makes it editable: atomos's attributes, the original, the mask and
//! the drawing, which it passes over. A digest of the rendered pixels tells
//! a layer another program repainted, whose edits atomos must not render
//! over; such a layer is read as plain pixels, and said ([`Notice`]).
//!
//! **Reading is strict and bounded** ([`limits::Limits`]): the ZIP is
//! atomos's one reader's (decision 0135) -- overlapping entries, names
//! twice and a local header that says otherwise than its directory
//! refused, and an encrypted entry where it is read -- the `mimetype` must
//! come first, stored, and say what it must; only the names the stack
//! refers to are read, each a name of a file inside the archive, and each
//! once; every PNG's header is read from its first bytes and the picture
//! held to the most atomos reads a picture of that header to -- a bound
//! of atomos's, not of PNG's -- before the rest is expanded,
//! and its framing checked before any picture is decoded ([`png`]); what
//! the reading holds -- the file, every entry expanded, every picture
//! decoded -- is charged to one figure its caller sets before it is held;
//! the documents are read by atomos's one XML reader (`atomos-xml`),
//! without a document type, each held to its size and its depth and all
//! of them to a budget of bytes.
//!
//! **Writing reads back**: [`write()`] hands over only a file [`read`] takes
//! under the same limits, so that no project is saved that cannot be
//! opened again.

#![forbid(unsafe_code)]

pub mod limits;
pub mod png;
pub mod stack;
pub mod svg;

mod container;
mod document;
mod numbers;

use std::borrow::Cow;
use std::collections::BTreeMap;

use atomos_archive_read::limits::Spent;

pub use container::{read, write};

/// atomos's namespace in a project's documents: its attributes on a layer
/// and in a drawing. It carries no version: nothing is versioned before
/// atomos 1.0, and the version of OpenRaster is the file's own.
pub const NAMESPACE: &str = atomos_namespace::website!("/ns/openraster");

/// A project: its layer stack, each layer with its content, the composite
/// and the thumbnail. What is not stored is borrowed from the bytes it was
/// read from.
#[derive(Debug, Clone, PartialEq)]
pub struct Project<'a> {
    /// The canvas, its resolution and its layers and groups.
    pub stack: stack::Stack<Content<'a>>,
    /// The composite of the visible layers: a PNG, which a viewer shows in
    /// place of the layers.
    pub merged: Cow<'a, [u8]>,
    /// The thumbnail: a PNG of 8-bit samples, at most 256 pixels a side,
    /// not interlaced.
    pub thumbnail: Cow<'a, [u8]>,
}

/// What a layer holds.
#[derive(Debug, Clone, PartialEq)]
pub struct Content<'a> {
    /// Its rendered pixels: a PNG.
    pub pixels: Cow<'a, [u8]>,
    /// What makes it editable again, where atomos wrote it and no other
    /// program repainted it.
    pub editable: Option<Editable<'a>>,
}

/// What makes a layer editable again.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Editable<'a> {
    /// The picture it was rendered from, as it was opened.
    pub original: Option<Original<'a>>,
    /// Its mask: a PNG of 8-bit grey, the size of its pixels.
    pub mask: Option<Cow<'a, [u8]>>,
    /// Its text, shapes and strokes.
    pub drawing: Option<svg::Drawing>,
    /// The editor's parameters, by name: carried, not read, here.
    pub parameters: BTreeMap<String, String>,
}

/// A picture as it was opened, byte for byte.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Original<'a> {
    /// Its file name's extension, which says its format: one to eight
    /// lower-case letters and digits.
    pub extension: String,
    /// Its bytes.
    pub bytes: Cow<'a, [u8]>,
}

/// A project read, and what its reading passed over.
#[derive(Debug, Clone, PartialEq)]
pub struct Loaded<'a> {
    /// The project.
    pub project: Project<'a>,
    /// What was passed over: what the image holds beside its stack, then
    /// what the stack holds, in the order of the document, then the
    /// attributes passed over, counted; then each repainted layer, in the
    /// order of the document; and last the entries no name refers to.
    pub notices: Vec<Notice>,
}

/// What a reading passed over: what another program wrote that atomos
/// does not keep, said so that the editor can say what a save loses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Notice {
    /// A blend mode the specification does not name, read as normal
    /// blending.
    Composite {
        /// The layer's or group's name.
        name: String,
        /// The word it said.
        word: String,
    },
    /// An element that is no layer and no stack.
    Element {
        /// Its name.
        name: String,
    },
    /// Attributes passed over: of other programs' namespaces, the root
    /// stack's own, which the specification forbids, and a group's `x`
    /// and `y`, which it lets a reader discard.
    Attributes {
        /// How many.
        count: usize,
    },
    /// A layer whose pixels are not those atomos rendered: another program
    /// repainted it, or wrote its attributes without their digest. Its
    /// original, mask, drawing and parameters are not read.
    Repainted {
        /// The layer's name.
        name: String,
    },
    /// Entries no name of the stack refers to, which are not read.
    Unreferenced {
        /// How many.
        entries: usize,
    },
}

/// Why a project was refused.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The ZIP archive.
    #[error("the project's archive is refused")]
    Archive(#[from] atomos_archive_read::zip::Error),
    /// No `mimetype` first, stored, saying `image/openraster`.
    #[error("the project's first entry is no stored `mimetype` that says image/openraster")]
    Mimetype,
    /// A name the stack refers to that is no file inside the archive.
    #[error("the project refers to {0:?}, which is no name of a file inside it")]
    Name(String),
    /// A name the stack refers to that the archive does not hold.
    #[error("the project refers to `{0}`, which it does not hold")]
    Missing(String),
    /// A name the stack refers to twice.
    #[error("the project refers to `{0}` twice, and each of its files has one place")]
    Shared(String),
    /// A name the stack refers to that is a directory's or a link's.
    #[error("the project's entry `{0}` is a directory or a link, and no file")]
    Special(String),
    /// An entry compressed by a method OpenRaster does not allow.
    #[error("the project's entry `{0}` is compressed by another method than stored or deflated")]
    Method(String),
    /// A document larger than the limit.
    #[error("the project's document `{name}` is larger than the {limit} bytes it may be")]
    Document {
        /// The entry.
        name: String,
        /// The bound.
        limit: usize,
    },
    /// Documents larger together than the limit.
    #[error("the project's documents are larger together than the {limit} bytes they may be")]
    Documents {
        /// The bound.
        limit: usize,
    },
    /// The layer stack.
    #[error("the project's layer stack is refused")]
    Stack(#[from] stack::Error),
    /// A drawing.
    #[error("the project's drawing `{name}` is refused")]
    Drawing {
        /// The entry.
        name: String,
        /// Why.
        #[source]
        source: svg::Error,
    },
    /// A PNG's framing.
    #[error("the project's picture `{name}` is refused")]
    Png {
        /// The entry.
        name: String,
        /// Why.
        #[source]
        source: png::Error,
    },
    /// A picture of a side larger than the limit.
    #[error(
        "the project's picture `{name}` is {width} by {height} pixels, and a side may have {limit} at the most"
    )]
    Side {
        /// The entry.
        name: String,
        /// Its width.
        width: u32,
        /// Its height.
        height: u32,
        /// The bound.
        limit: u32,
    },
    /// A file larger than its reading may hold.
    #[error("the project's file is more than its reading may hold")]
    Large(#[source] Spent),
    /// An entry expanded, or a picture decoded, past what the reading may
    /// still hold: refused before it is.
    #[error("the project's entry `{name}` is more than its reading may still hold, {what}")]
    Memory {
        /// The entry.
        name: String,
        /// What of it was charged: its data expanded, or its pixels decoded.
        what: &'static str,
        /// The charge the reading's budget refused.
        #[source]
        spent: Spent,
    },
    /// A picture larger than atomos reads a picture of its header to
    /// ([`png::Header::file_bytes`]): a bound of atomos's, which a PNG
    /// valid by its specification may pass.
    #[error(
        "the project's picture `{name}` is {size} bytes, where a picture of its header may be {most} at the most"
    )]
    Overlong {
        /// The entry.
        name: String,
        /// Its size.
        size: u64,
        /// The most atomos reads a picture of its header to.
        most: u64,
    },
    /// A picture that is not what its place requires.
    #[error("the project's picture `{name}` {why}")]
    Picture {
        /// The entry.
        name: String,
        /// What it must be.
        why: &'static str,
    },
    /// A drawing not the size of its layer.
    #[error("the project's drawing `{0}` is not the size of its layer")]
    Size(String),
    /// What could not be written.
    #[error("the project could not be written")]
    Unwritable(#[from] Unwritable),
    /// The archive it is written into.
    #[error("the project could not be written into its archive")]
    Write(#[source] atomos_archive::zip::Error),
    /// A file written that its reader refuses under the same limits.
    #[error("the project written would not be opened again")]
    Unreadable(#[source] Box<Error>),
}

/// Why a project, or a part of it, could not be written.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{what} {why}")]
pub struct Unwritable {
    /// What could not be written.
    pub what: String,
    /// Why.
    pub why: &'static str,
}

/// The refusal of `what`, cut to a hundred characters, which `why`.
pub(crate) fn unwritable(what: &str, why: &'static str) -> Unwritable {
    Unwritable {
        what: what.chars().take(100).collect(),
        why,
    }
}
