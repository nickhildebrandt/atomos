// SPDX-License-Identifier: Apache-2.0

//! The one reader of a PNG's framing (decision 0251; W3C PNG
//! Specification, third edition, section 5).
//!
//! A PNG is an eight-byte signature and then chunks. A chunk is:
//!
//! - a big-endian length, at most 2^31 - 1 bytes (section 5.3);
//! - a type of four ASCII letters;
//! - the data;
//! - a CRC-32 of the type and the data.
//!
//! The stream ends with the chunk `IEND`.
//!
//! [`read`] walks that framing and nothing else, a chunk at a time
//! ([`Chunks`]). Each chunk is held to its length bound, its letters and
//! its CRC-32 before it is handed on, so a reader can refuse a file on
//! what the chunks it has seen say -- a header too large for its budget,
//! an animation -- before it reads further or allocates for any of it.
//! The header is the format's, one type for every reader and writer
//! ([`Header`], section 11.2.1; decision 0251 as amended 2026-12-31); what
//! the chunks mean -- their order, the palette, an animation, what a
//! picture costs -- is each reader's own.
//!
//! The walk stops at `IEND`. What follows it is handed over apart
//! ([`Chunks::after_end`]): bytes after the end are how a cropped
//! screenshot kept what it was cropped from (aCropalypse,
//! CVE-2023-21036), and each reader decides whether to refuse them.
//!
//! [`framed`] makes a chunk for writing. No chunk's data is copied when
//! one is read: a chunk is slices of the bytes read.
//!
//! [`profile`] finds a PNG's ICC profile, its `iCCP` chunk, and hands it
//! over as a stream the one bounded decoder inflates as it is read, so
//! that its reader takes no more of it than a profile may be.
//!
//! [`picture`] reads and writes the pixels of the pictures atomos makes
//! itself on that framing -- eight bits of RGB, with opacity or without --
//! its rows inflated by the one bounded decoder and deflated by zlib
//! (decision 0251 as amended 2026-12-27); a picture from anyone else is the
//! decode helper's (decision 0247).

#![forbid(unsafe_code)]

mod header;
pub mod picture;
pub mod profile;

pub use header::{ColourType, Header, Interlace, Malformed};

/// The signature every PNG begins with (section 5.2).
pub const SIGNATURE: [u8; 8] = [0x89, b'P', b'N', b'G', b'\r', b'\n', 0x1a, b'\n'];

/// The longest a chunk's data may be: 2^31 - 1 bytes (section 5.3).
pub const LONGEST_CHUNK: usize = 0x7fff_ffff;

/// The bytes a chunk has besides its data: its length, its type and its
/// CRC-32.
const FRAMING: usize = 12;

/// A chunk of a PNG read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Chunk<'a> {
    /// Where the chunk begins in the PNG: the first byte of its length.
    pub at: usize,
    /// Its type.
    pub kind: [u8; 4],
    /// Its data.
    pub data: &'a [u8],
    /// The whole chunk as it was read: its length, type, data and CRC-32.
    pub framed: &'a [u8],
}

atomos_error::error! {
    /// Why a PNG's framing was refused.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Error {
        /// No signature.
        #[error("is no PNG: it does not begin with PNG's signature")]
        Signature,
        /// A chunk cut short -- or, where `at` is the length of the bytes, the
        /// bytes ended before `IEND`.
        #[error("is cut short in the chunk at byte {at}")]
        Cut {
            /// Where the chunk begins.
            at: usize,
        },
        /// A length past what a chunk may hold.
        #[error("has a chunk at byte {at} that says it is longer than a chunk may be")]
        Length {
            /// Where the chunk begins.
            at: usize,
        },
        /// A type that is not four ASCII letters.
        #[error("has a chunk at byte {at} whose type is not four letters")]
        Kind {
            /// Where the chunk begins.
            at: usize,
        },
        /// A CRC-32 that does not sum.
        #[error(
            "has a chunk `{}` at byte {at} that is not the CRC-32 it carries",
            kind.escape_ascii()
        )]
        Sum {
            /// The chunk's type.
            kind: [u8; 4],
            /// Where the chunk begins.
            at: usize,
        },
    }
}

/// The chunks of a PNG, read one at a time ([`read`]): each a
/// [`Chunk`], up to and including `IEND`, or the [`Error`] that ends the
/// walk, after which there are none.
#[derive(Debug, Clone)]
pub struct Chunks<'a> {
    png: &'a [u8],
    at: usize,
    walk: Walk,
}

/// Where a walk is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Walk {
    /// Before the chunk at `at`.
    Going,
    /// Past `IEND`, which ended at `at`.
    Ended,
    /// Stopped at a broken chunk.
    Broken,
}

/// The chunks of `png`, read as they are asked for.
///
/// # Errors
///
/// [`Error::Signature`] for bytes that do not begin as a PNG does. Every
/// other refusal is the walk's, at the chunk that breaks the framing.
pub fn read(png: &[u8]) -> Result<Chunks<'_>, Error> {
    if png.starts_with(&SIGNATURE) {
        Ok(Chunks {
            png,
            at: SIGNATURE.len(),
            walk: Walk::Going,
        })
    } else {
        Err(Error::Signature)
    }
}

impl<'a> Chunks<'a> {
    /// What follows `IEND`, once the walk has read it; nothing before.
    #[must_use]
    pub fn after_end(&self) -> Option<&'a [u8]> {
        (self.walk == Walk::Ended).then(|| &self.png[self.at..])
    }

    /// The chunk at `at` of the rest of the PNG, `rest`.
    fn chunk(at: usize, rest: &'a [u8]) -> Result<Chunk<'a>, Error> {
        let (length, after) = rest.split_first_chunk::<4>().ok_or(Error::Cut { at })?;
        let length = usize::try_from(u32::from_be_bytes(*length))
            .ok()
            .filter(|length| *length <= LONGEST_CHUNK)
            .ok_or(Error::Length { at })?;
        let (kind, after) = after.split_first_chunk::<4>().ok_or(Error::Cut { at })?;
        if !kind.iter().all(u8::is_ascii_alphabetic) {
            return Err(Error::Kind { at });
        }
        let data = after.get(..length).ok_or(Error::Cut { at })?;
        let (sum, _) = after[length..]
            .split_first_chunk::<4>()
            .ok_or(Error::Cut { at })?;
        if atomos_checksum::IEEE.checksum(&rest[4..8 + length]) != u32::from_be_bytes(*sum) {
            return Err(Error::Sum { kind: *kind, at });
        }
        Ok(Chunk {
            at,
            kind: *kind,
            data,
            framed: &rest[..length + FRAMING],
        })
    }
}

impl<'a> Iterator for Chunks<'a> {
    type Item = Result<Chunk<'a>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.walk != Walk::Going {
            return None;
        }
        let chunk = Self::chunk(self.at, &self.png[self.at..]);
        match &chunk {
            Ok(read) => {
                self.at += read.framed.len();
                if &read.kind == b"IEND" {
                    self.walk = Walk::Ended;
                }
            }
            Err(_) => self.walk = Walk::Broken,
        }
        Some(chunk)
    }
}

/// The chunk of type `kind` holding `data`, framed for writing: its
/// length, its type, the data and their CRC-32; none for a type that is
/// not four ASCII letters, or data longer than [`LONGEST_CHUNK`].
#[must_use]
pub fn framed(kind: [u8; 4], data: &[u8]) -> Option<Vec<u8>> {
    if !kind.iter().all(u8::is_ascii_alphabetic) || data.len() > LONGEST_CHUNK {
        return None;
    }
    let mut chunk = Vec::with_capacity(data.len() + FRAMING);
    frame(&mut chunk, kind, data);
    Some(chunk)
}

/// The chunk of type `kind` holding `data` written at the end of `into`:
/// its length, its type, the data and their CRC-32. Its caller holds the
/// type to four ASCII letters and the data to [`LONGEST_CHUNK`] bytes.
fn frame(into: &mut Vec<u8>, kind: [u8; 4], data: &[u8]) {
    let start = into.len();
    #[expect(
        clippy::cast_possible_truncation,
        reason = "at most LONGEST_CHUNK, 2^31 - 1, by every caller"
    )]
    let length = data.len() as u32;
    into.extend_from_slice(&length.to_be_bytes());
    into.extend_from_slice(&kind);
    into.extend_from_slice(data);
    let sum = atomos_checksum::IEEE.checksum(&into[start + 4..]);
    into.extend_from_slice(&sum.to_be_bytes());
}

#[cfg(test)]
mod tests {
    use super::{Chunk, ColourType, Error, Header, Interlace, SIGNATURE, framed, read};

    /// A PNG of a header, `middle`, some image data and the end.
    fn png(middle: &[Vec<u8>]) -> Vec<u8> {
        let mut png = SIGNATURE.to_vec();
        let header = Header::new(1, 1, 8, ColourType::Grey, Interlace::None).expect("a header");
        png.extend(header.framed());
        for chunk in middle {
            png.extend_from_slice(chunk);
        }
        png.extend(framed(*b"IDAT", &[1, 2, 3]).expect("image data"));
        png.extend(framed(*b"IEND", &[]).expect("the end"));
        png
    }

    /// The chunks of `png`, or the first refusal.
    fn all(png: &[u8]) -> Result<Vec<Chunk<'_>>, Error> {
        read(png)?.collect()
    }

    #[test]
    fn a_png_is_read_chunk_by_chunk_up_to_its_end() {
        let text = framed(*b"tEXt", b"Comment\0hello").expect("a text");
        let whole = [png(std::slice::from_ref(&text)), b"cropped away".to_vec()].concat();
        let mut chunks = read(&whole).expect("a PNG");
        assert_eq!(chunks.after_end(), None, "not before the end is read");
        let read: Vec<Chunk<'_>> = chunks
            .by_ref()
            .map(|chunk| chunk.expect("a chunk"))
            .collect();
        let kinds: Vec<&[u8; 4]> = read.iter().map(|chunk| &chunk.kind).collect();
        assert_eq!(kinds, [b"IHDR", b"tEXt", b"IDAT", b"IEND"]);
        assert_eq!(read[1].at, 8 + 25);
        assert_eq!(read[1].data, b"Comment\0hello");
        assert_eq!(read[1].framed, &text[..]);
        assert_eq!(chunks.after_end(), Some(&b"cropped away"[..]));
        assert_eq!(chunks.next(), None, "nothing past the end");
    }

    #[test]
    fn a_broken_framing_is_refused_where_it_breaks() {
        let good = png(&[]);
        assert!(matches!(read(b"GIF89a"), Err(Error::Signature)));
        assert_eq!(all(&SIGNATURE), Err(Error::Cut { at: 8 }));
        // The length, the type, the data and the sum each cut short.
        for end in [10, 14, 20, 32] {
            assert_eq!(all(&good[..end]), Err(Error::Cut { at: 8 }), "{end}");
        }
        // No end: the bytes stop where the next chunk would begin.
        let unended = &good[..good.len() - 12];
        assert_eq!(all(unended), Err(Error::Cut { at: unended.len() }));
        let mut summed = good.clone();
        summed[30] ^= 1;
        let refused = all(&summed);
        assert_eq!(
            refused,
            Err(Error::Sum {
                kind: *b"IHDR",
                at: 8
            })
        );
        assert_eq!(
            refused.map_err(|error| error.to_string()),
            Err("has a chunk `IHDR` at byte 8 that is not the CRC-32 it carries".to_owned())
        );
        let mut lettered = good.clone();
        lettered[13] = b'4';
        assert_eq!(all(&lettered), Err(Error::Kind { at: 8 }));
        let mut long = SIGNATURE.to_vec();
        long.extend_from_slice(&[0x80, 0, 0, 0, b'I', b'H', b'D', b'R']);
        assert_eq!(all(&long), Err(Error::Length { at: 8 }));
        long[8] = 0x7f;
        assert_eq!(all(&long), Err(Error::Cut { at: 8 }));
        // A walk that broke reads nothing further and has no end.
        let mut broken = read(&summed).expect("a signature");
        assert!(broken.next().is_some_and(|chunk| chunk.is_err()));
        assert_eq!(broken.next(), None);
        assert_eq!(broken.after_end(), None);
    }

    #[test]
    fn a_chunk_is_framed_only_with_four_letters() {
        assert_eq!(framed(*b"eX1f", b""), None);
        assert_eq!(
            framed(*b"IEND", &[]),
            Some(vec![
                0, 0, 0, 0, b'I', b'E', b'N', b'D', 0xae, 0x42, 0x60, 0x82
            ])
        );
    }
}
