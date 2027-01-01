// SPDX-License-Identifier: Apache-2.0

//! An incremental update (ISO 32000-2 section 7.5.6): the objects a save
//! changed, appended after the file's bytes, which stay as they are, with
//! a cross-reference section of the same kind as the file's last -- a
//! table after a table (a hybrid file's included), a stream after a
//! stream -- and a trailer that carries the file's own, `/Prev` naming its
//! newest section, `/ID`'s first string kept and its second a digest of
//! what the update holds (section 14.4).
//!
//! The update names each object it writes and each it deletes, and no
//! other: every entry not named stays as the earlier sections say. A
//! deleted object's entry is free, its generation one more than the
//! deleted one's, its number never given again (REQ-PDF-227).

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::{self, Write as _};
use std::sync::Arc;

use atomos_pdf_syntax::document::Document;

use crate::flate::deflated;
use crate::object::{Dictionary, Indirect, Object, Reference, Stream, String, write_indirect};
use crate::overlay::{Exhausted, Numbers};

/// One entry of the section a save appends: an object written, or one
/// deleted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Entry {
    /// The object's number and generation.
    pub(crate) reference: Reference,
    /// The object written, or none for a deleted one.
    pub(crate) object: Option<Arc<Indirect>>,
}

/// What a save appends to a file.
#[derive(Debug, Clone)]
pub(crate) struct Appended {
    /// The bytes after the file's.
    pub(crate) bytes: Vec<u8>,
    /// The entries, by number; a cross-reference stream's own is not
    /// among them.
    pub(crate) entries: Vec<Entry>,
    /// The trailer's `/ID`.
    pub(crate) identifier: [String; 2],
}

atomos_error::error! {
    /// Why no update can be appended to a file.
    #[derive(Debug)]
    pub enum Unappendable {
        /// The file's cross-reference data was rebuilt by a scan: an update
        /// whose `/Prev` names a section that cannot be read would be read by
        /// every reader's own repair, each its own way. A clean copy is
        /// written instead.
        #[error(
            "the file's cross-reference data is damaged and was rebuilt; save a clean copy instead"
        )]
        Damaged,
        /// No number is left for the cross-reference stream.
        #[error(transparent)]
        Exhausted(#[from] Exhausted),
        /// The cross-reference stream could not be compressed.
        #[error("the cross-reference stream could not be compressed")]
        Compressed(#[source] io::Error),
    }
}

/// The kinds of cross-reference section (section 7.5.4 and 7.5.8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// `xref` and its entries, a `trailer` dictionary after them.
    Table,
    /// A cross-reference stream.
    Stream,
}

/// The trailer's keys a section writes for itself, and the keys of a
/// cross-reference stream's dictionary, which the trailer it carries over
/// leaves out.
const SECTION_KEYS: [&[u8]; 14] = [
    b"Prev",
    b"Size",
    b"ID",
    b"XRefStm",
    b"Type",
    b"W",
    b"Index",
    b"Length",
    b"Filter",
    b"DecodeParms",
    b"F",
    b"FFilter",
    b"FDecodeParms",
    b"DL",
];

/// The update of `document` that writes `entries` -- sorted by number,
/// one for each -- with the trailer's `/Info` the object `info` names, or
/// none where it names none, numbering
/// a cross-reference stream from `numbers`.
pub(crate) fn append(
    document: &Document,
    entries: Vec<Entry>,
    info: Option<Reference>,
    numbers: &mut Numbers,
) -> Result<Appended, Unappendable> {
    let cross_reference = document.cross_reference();
    let data = cross_reference.data();
    // The update follows the section the last `startxref` names, the head
    // of the chain every reader walks: in a linearised file that is the
    // first-page section (Annex F), which the reader counts as no revision
    // of its own, so the newest revision's section is not it.
    let previous = cross_reference
        .startxref()
        .filter(|_| !cross_reference.is_repaired())
        .ok_or(Unappendable::Damaged)?;
    let section = past_white_space(data.get(previous..).unwrap_or_default());
    let kind = if section.starts_with(b"xref") {
        Kind::Table
    } else {
        Kind::Stream
    };
    let mut trailer = cross_reference
        .trailer()
        .and_then(|trailer| crate::object::read_dictionary(&trailer).ok())
        .unwrap_or_default();
    let first = trailer_identifier(&trailer);
    for key in SECTION_KEYS {
        trailer.remove(key);
    }
    match info {
        Some(info) => trailer.set("Info", info),
        None => {
            trailer.remove(b"Info");
        }
    }
    let start = data.len();
    let mut bytes = Vec::new();
    if !ends_a_line(data) {
        bytes.push(b'\n');
    }
    let mut offsets = BTreeMap::new();
    for entry in &entries {
        match &entry.object {
            Some(object) => {
                offsets.insert(
                    entry.reference.number,
                    Slot::Used(start + bytes.len(), entry.reference.generation),
                );
                write_indirect(entry.reference, object, &mut bytes);
            }
            None => {
                offsets.insert(
                    entry.reference.number,
                    Slot::Free(entry.reference.generation.saturating_add(1)),
                );
            }
        }
    }
    // The second string: a digest of what this update holds.
    let digest = atomos_cryptography::digest::content(&bytes);
    let second = String::new(digest.get(..16).unwrap_or(&digest));
    let identifier = [first.unwrap_or_else(|| second.clone()), second];
    trailer.set(
        "ID",
        vec![
            Object::String(identifier[0].clone()),
            Object::String(identifier[1].clone()),
        ],
    );
    trailer.set("Prev", i64::try_from(previous).unwrap_or(i64::MAX));
    match kind {
        Kind::Table => {
            // A table holds one subsection at least (section 7.5.4): an
            // update that writes no object -- its trailer's `/Info` alone
            // changed -- names object 0, the free list's head, as every
            // table does.
            if offsets.is_empty() {
                offsets.insert(0, Slot::Free(u16::MAX));
            }
            trailer.set("Size", i64::from(numbers.next()));
            write_table(&offsets, &trailer, start, &mut bytes);
        }
        Kind::Stream => {
            let own = numbers.take()?;
            trailer.set("Size", i64::from(numbers.next()));
            write_stream(own, offsets, trailer, start, &mut bytes)?;
        }
    }
    Ok(Appended {
        bytes,
        entries,
        identifier,
    })
}

/// `bytes` past the white space and comments they begin with (sections
/// 7.2.3 and 7.2.4), as the reader skips them before a section.
fn past_white_space(mut bytes: &[u8]) -> &[u8] {
    loop {
        match bytes.split_first() {
            Some((b'\0' | b'\t' | b'\n' | b'\x0c' | b'\r' | b' ', rest)) => bytes = rest,
            Some((b'%', rest)) => {
                let end = rest
                    .iter()
                    .position(|byte| matches!(byte, b'\n' | b'\r'))
                    .unwrap_or(rest.len());
                bytes = rest.get(end..).unwrap_or_default();
            }
            _ => return bytes,
        }
    }
}

/// Whether `data` ends a line, so that what follows starts one.
fn ends_a_line(data: &[u8]) -> bool {
    matches!(data.last(), Some(b'\n' | b'\r'))
}

/// The first string of a trailer's `/ID`, where it has one.
fn trailer_identifier(trailer: &Dictionary) -> Option<String> {
    if let Some(Object::Array(strings)) = trailer.get(b"ID")
        && let Some(Object::String(first)) = strings.first()
    {
        Some(first.clone())
    } else {
        None
    }
}

/// What a section says of an object number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Slot {
    /// The object of this generation is at this byte offset.
    Used(usize, u16),
    /// The number is free; its next generation is this.
    Free(u16),
}

/// The runs of consecutive numbers among `numbers`: each its first number
/// and its slots.
fn runs(offsets: &BTreeMap<u32, Slot>) -> Vec<(u32, Vec<Slot>)> {
    let mut runs: Vec<(u32, Vec<Slot>)> = Vec::new();
    for (&number, &slot) in offsets {
        match runs.last_mut() {
            Some((first, slots))
                if u32::try_from(slots.len())
                    .is_ok_and(|length| first.checked_add(length) == Some(number)) =>
            {
                slots.push(slot);
            }
            _ => runs.push((number, vec![slot])),
        }
    }
    runs
}

/// A cross-reference table (section 7.5.4), its trailer, `startxref` and
/// the end marker.
fn write_table(
    offsets: &BTreeMap<u32, Slot>,
    trailer: &Dictionary,
    start: usize,
    out: &mut Vec<u8>,
) {
    let section = start + out.len();
    let mut text = std::string::String::from("xref\n");
    for (first, slots) in runs(offsets) {
        let _ = writeln!(text, "{first} {}", slots.len());
        for slot in slots {
            // Each entry is twenty bytes: its end of line is two.
            let _ = match slot {
                Slot::Used(offset, generation) => {
                    write!(text, "{offset:010} {generation:05} n\r\n")
                }
                Slot::Free(generation) => write!(text, "{:010} {generation:05} f\r\n", 0),
            };
        }
    }
    text.push_str("trailer\n");
    out.extend_from_slice(text.as_bytes());
    crate::object::write_object(&Object::Dictionary(trailer.clone()), out);
    let _ = write!(out, "\nstartxref\n{section}\n%%EOF\n");
}

/// A cross-reference stream (section 7.5.8) numbered `own`, its own entry
/// among its entries, its data compressed; `startxref` and the end
/// marker after it.
fn write_stream(
    own: Reference,
    mut offsets: BTreeMap<u32, Slot>,
    mut trailer: Dictionary,
    start: usize,
    out: &mut Vec<u8>,
) -> Result<(), Unappendable> {
    let section = start + out.len();
    offsets.insert(own.number, Slot::Used(section, own.generation));
    let widest = offsets
        .values()
        .map(|slot| match slot {
            Slot::Used(offset, _) => *offset,
            Slot::Free(_) => 0,
        })
        .max()
        .unwrap_or(0);
    let width = widest.bit_width().div_ceil(8).max(1) as usize;
    let mut data = Vec::new();
    let mut index = Vec::new();
    for (first, slots) in runs(&offsets) {
        index.push(Object::Integer(i64::from(first)));
        index.push(Object::Integer(
            i64::try_from(slots.len()).unwrap_or(i64::MAX),
        ));
        for slot in slots {
            let (kind, field, generation) = match slot {
                Slot::Used(offset, generation) => (1_u8, offset, generation),
                Slot::Free(generation) => (0, 0, generation),
            };
            data.push(kind);
            let field = (field as u64).to_be_bytes();
            data.extend_from_slice(field.get(field.len() - width..).unwrap_or(&field));
            data.extend_from_slice(&generation.to_be_bytes());
        }
    }
    trailer.set("Type", "XRef");
    trailer.set("Index", index);
    trailer.set(
        "W",
        vec![
            Object::Integer(1),
            Object::Integer(i64::try_from(width).unwrap_or(8)),
            Object::Integer(2),
        ],
    );
    trailer.set("Filter", "FlateDecode");
    let data = deflated(&data).map_err(Unappendable::Compressed)?;
    write_indirect(own, &Indirect::Stream(Stream::new(trailer, data)), out);
    let _ = write!(out, "startxref\n{section}\n%%EOF\n");
    Ok(())
}
