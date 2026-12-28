// SPDX-License-Identifier: Apache-2.0

//! A whole file written from nothing -- a clean copy, the pages taken out
//! of or merged from documents, a document of image pages: its objects
//! numbered from 1 without a gap, every one that may be (no stream, no
//! object of a generation other than 0) in object streams of at most
//! [`MEMBERS`] objects (section 7.5.7), compressed, and one compressed
//! cross-reference stream (section 7.5.8); the header's comment of four
//! bytes above 127 marks it binary (section 7.5.2), and both strings of
//! `/ID` are a digest of the objects (section 14.4).
//!
//! PDF/A-2 allows both kinds of stream (ISO 19005-2 section 6.1.4, on PDF
//! 1.7); only a metadata stream must not be compressed, which is the
//! caller's to write so.

use std::collections::BTreeMap;
use std::io::{self, Write as _};

use crate::flate::deflated;
use crate::object::{
    Dictionary, Indirect, Object, Reference, Stream, String, write_indirect, write_object,
};

/// The most objects an object stream holds: small enough that a reader
/// decodes little to reach one, large enough that the streams' own
/// dictionaries cost little.
pub(crate) const MEMBERS: usize = 100;

/// The comment after the header that marks the file binary.
const BINARY: &[u8] = b"%\xe2\xe3\xcf\xd3\n";

/// Where a whole file puts an object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Place {
    /// At a byte offset.
    At(usize),
    /// The `index`th member of object stream `stream`.
    In { stream: u32, index: u32 },
}

/// The file of PDF `version` (as `1.7`) of `objects` -- the first object
/// 1, each the next number, each of generation 0, so that no number is
/// left free -- whose trailer is `trailer` (its `/Root`, its `/Info`),
/// with `/ID` and the cross-reference stream's own keys added.
///
/// # Errors
///
/// What zlib answers where it cannot compress.
pub(crate) fn whole(
    version: &str,
    objects: &[Indirect],
    mut trailer: Dictionary,
) -> Result<Vec<u8>, io::Error> {
    let mut out = format!("%PDF-{version}\n").into_bytes();
    out.extend_from_slice(BINARY);
    let mut places: BTreeMap<u32, Place> = BTreeMap::new();
    let numbered = (1_u32..).zip(objects);
    let mut next = u32::try_from(objects.len()).map_or(u32::MAX, |count| count + 1);
    let members: Vec<(u32, &Object)> = numbered
        .clone()
        .filter_map(|(number, indirect)| match indirect {
            Indirect::Object(object) => Some((number, object)),
            Indirect::Stream(_) => None,
        })
        .collect();
    for (number, indirect) in numbered {
        if let Indirect::Stream(_) = indirect {
            places.insert(number, Place::At(out.len()));
            write_indirect(Reference::new(number), indirect, &mut out);
        }
    }
    for group in members.chunks(MEMBERS) {
        let stream = next;
        next += 1;
        let mut offsets = Vec::new();
        let mut bodies = Vec::new();
        for (index, (number, object)) in group.iter().enumerate() {
            offsets.extend_from_slice(format!("{number} {} ", bodies.len()).as_bytes());
            write_object(object, &mut bodies);
            bodies.push(b'\n');
            places.insert(
                *number,
                Place::In {
                    stream,
                    index: u32::try_from(index).unwrap_or(u32::MAX),
                },
            );
        }
        let first = offsets.len();
        offsets.extend_from_slice(&bodies);
        let dictionary = Dictionary::new()
            .with("Type", "ObjStm")
            .with("N", i64::try_from(group.len()).unwrap_or(i64::MAX))
            .with("First", i64::try_from(first).unwrap_or(i64::MAX))
            .with("Filter", "FlateDecode");
        places.insert(stream, Place::At(out.len()));
        write_indirect(
            Reference::new(stream),
            &Indirect::Stream(Stream::new(dictionary, deflated(&offsets)?)),
            &mut out,
        );
    }
    let own = next;
    let section = out.len();
    places.insert(own, Place::At(section));
    let digest = atomos_cryptography::digest::content(&out);
    let identifier = String::new(digest.get(..16).unwrap_or(&digest));
    let (width, data) = entries(&places);
    trailer.set("Type", "XRef");
    trailer.set("Size", i64::from(own + 1));
    trailer.set(
        "W",
        vec![
            Object::Integer(1),
            Object::Integer(i64::try_from(width).unwrap_or(8)),
            Object::Integer(2),
        ],
    );
    trailer.set(
        "ID",
        vec![
            Object::String(identifier.clone()),
            Object::String(identifier),
        ],
    );
    trailer.set("Filter", "FlateDecode");
    write_indirect(
        Reference::new(own),
        &Indirect::Stream(Stream::new(trailer, deflated(&data)?)),
        &mut out,
    );
    let _ = write!(out, "startxref\n{section}\n%%EOF\n");
    Ok(out)
}

/// The cross-reference stream's entries of the objects at `places`
/// (object 0 the head of the free list), and the width of their second
/// field: as many bytes as the widest offset or stream number needs.
fn entries(places: &BTreeMap<u32, Place>) -> (usize, Vec<u8>) {
    let widest = places
        .values()
        .map(|place| match place {
            Place::At(offset) => *offset,
            Place::In { stream, .. } => *stream as usize,
        })
        .max()
        .unwrap_or(0);
    let width = widest.bit_width().div_ceil(8).max(1) as usize;
    let mut data = vec![0_u8; 1 + width];
    data.extend_from_slice(&u16::MAX.to_be_bytes());
    for place in places.values() {
        let (kind, field, generation) = match place {
            Place::At(offset) => (1_u8, *offset as u64, 0_u16),
            Place::In { stream, index } => {
                (2, u64::from(*stream), u16::try_from(*index).unwrap_or(0))
            }
        };
        data.push(kind);
        let field = field.to_be_bytes();
        data.extend_from_slice(field.get(field.len() - width..).unwrap_or(&field));
        data.extend_from_slice(&generation.to_be_bytes());
    }
    (width, data)
}
