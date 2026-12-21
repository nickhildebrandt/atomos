// SPDX-License-Identifier: GPL-3.0-or-later

//! A PNG's chunks: the EXIF read from its `eXIf` chunk, and written into
//! an encoder's output.
//!
//! A PNG is its signature and chunks, each a big-endian length, a
//! four-letter type, the data and a CRC-32 of the type and data (ISO/IEC
//! 15948, W3C PNG third edition, which defines `eXIf`). The file ends
//! with `IEND`.

use super::{Error, Found};

/// The signature every PNG begins with.
pub const SIGNATURE: [u8; 8] = [0x89, b'P', b'N', b'G', b'\r', b'\n', 0x1a, b'\n'];

/// A chunk: its type, and where its data begins and ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Chunk {
    kind: [u8; 4],
    start: usize,
    end: usize,
}

/// The chunks of `png` up to and including `IEND`, each checked against
/// its CRC.
fn chunks(png: &[u8]) -> Result<Vec<Chunk>, Error> {
    if !png.starts_with(&SIGNATURE) {
        return Err(Error::Container);
    }
    let mut chunks = Vec::new();
    let mut at = SIGNATURE.len();
    loop {
        let header = png.get(at..at + 8).ok_or(Error::Structure(at))?;
        let length = crate::picture::index(u32::from_be_bytes([
            header[0], header[1], header[2], header[3],
        ]));
        let kind = [header[4], header[5], header[6], header[7]];
        let start = at + 8;
        let end = start.checked_add(length).ok_or(Error::Structure(at))?;
        let stored = png
            .get(end..end + 4)
            .map(|bytes| u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
            .ok_or(Error::Structure(at))?;
        if atomos_crc::IEEE.checksum(&png[at + 4..end]) != stored {
            return Err(Error::Structure(at));
        }
        chunks.push(Chunk { kind, start, end });
        if &kind == b"IEND" {
            return Ok(chunks);
        }
        at = end + 4;
    }
}

/// The EXIF block of `png`'s `eXIf` chunk, `None` where it has none; and
/// whether it is animated (an `acTL` chunk), holding frames beside the
/// photo.
///
/// # Errors
///
/// [`Error::Structure`] for a broken chunk structure.
pub fn read(png: &[u8]) -> Result<Found<'_>, Error> {
    let chunks = chunks(png)?;
    Ok(Found {
        block: chunks
            .iter()
            .find(|chunk| &chunk.kind == b"eXIf")
            .map(|chunk| &png[chunk.start..chunk.end]),
        more_images: chunks.iter().any(|chunk| &chunk.kind == b"acTL"),
    })
}

/// `png`, as an encoder wrote it, with `block` as its `eXIf` right after
/// the header, and no text or time chunk -- where XMP or a comment would
/// be -- and nothing after its end.
///
/// # Errors
///
/// [`Error::Structure`] for a broken PNG, [`Error::Size`] for a block
/// longer than a chunk holds.
pub fn with_exif(png: &[u8], block: &[u8]) -> Result<Vec<u8>, Error> {
    let chunks = chunks(png)?;
    let mut written = SIGNATURE.to_vec();
    let length = u32::try_from(block.len()).map_err(|_| Error::Size(block.len()))?;
    for (place, chunk) in chunks.iter().enumerate() {
        if matches!(&chunk.kind, b"eXIf" | b"tEXt" | b"zTXt" | b"iTXt" | b"tIME") {
            continue;
        }
        written.extend_from_slice(&png[chunk.start - 8..chunk.end + 4]);
        if place == 0 {
            let body = [&b"eXIf"[..], block].concat();
            written.extend_from_slice(&length.to_be_bytes());
            written.extend_from_slice(&body);
            written.extend_from_slice(&atomos_crc::IEEE.checksum(&body).to_be_bytes());
        }
    }
    Ok(written)
}

#[cfg(test)]
mod tests {
    use super::{SIGNATURE, chunks, read, with_exif};
    use crate::metadata::{Error, Found};

    fn chunk(kind: [u8; 4], data: &[u8]) -> Vec<u8> {
        let body = [&kind[..], data].concat();
        [
            &u32::try_from(data.len()).expect("short").to_be_bytes()[..],
            &body,
            &atomos_crc::IEEE.checksum(&body).to_be_bytes(),
        ]
        .concat()
    }

    fn png(middle: &[Vec<u8>]) -> Vec<u8> {
        let mut png = SIGNATURE.to_vec();
        png.extend(chunk(*b"IHDR", &[0; 13]));
        for part in middle {
            png.extend_from_slice(part);
        }
        png.extend(chunk(*b"IDAT", &[1, 2, 3]));
        png.extend(chunk(*b"IEND", &[]));
        png
    }

    #[test]
    fn an_encoders_png_takes_the_block_and_loses_its_text() {
        let original = [
            png(&[chunk(*b"tEXt", b"GPS\0here"), chunk(*b"eXIf", b"old")]),
            b"trailing".to_vec(),
        ]
        .concat();
        assert_eq!(
            read(&original).map(|found| found.block),
            Ok(Some(&b"old"[..]))
        );
        let written = with_exif(&original, b"new").expect("a PNG");
        assert_eq!(
            read(&written).map(|found| found.block),
            Ok(Some(&b"new"[..]))
        );
        assert!(!written.windows(4).any(|window| window == b"here"));
        assert!(written.ends_with(&chunk(*b"IEND", &[])));
        assert_eq!(chunks(&written).map(|chunks| chunks.len()), Ok(4));
    }

    #[test]
    fn an_animated_png_holds_more_images() {
        let animated = png(&[chunk(*b"acTL", &[0, 0, 0, 2, 0, 0, 0, 0])]);
        assert_eq!(read(&animated).map(|found| found.more_images), Ok(true));
        assert_eq!(read(&png(&[])).map(|found| found.more_images), Ok(false));
    }

    #[test]
    fn a_broken_png_is_refused_where_it_breaks() {
        assert_eq!(chunks(b"GIF89a"), Err(Error::Container));
        let mut broken = png(&[]);
        broken[30] ^= 1;
        assert_eq!(chunks(&broken), Err(Error::Structure(8)));
        let short = &png(&[])[..20];
        assert_eq!(chunks(short), Err(Error::Structure(8)));
        let truncated = &png(&[])[..8 + 8 + 13];
        assert_eq!(chunks(truncated), Err(Error::Structure(8)));
        let unended = &png(&[])[..png(&[]).len() - 12];
        assert_eq!(chunks(unended), Err(Error::Structure(unended.len())));
        let mut huge = SIGNATURE.to_vec();
        huge.extend_from_slice(&[0xff, 0xff, 0xff, 0xff, b'I', b'H', b'D', b'R']);
        assert!(chunks(&huge).is_err());
        assert_eq!(
            read(&png(&[])),
            Ok(Found {
                block: None,
                more_images: false
            })
        );
    }
}
