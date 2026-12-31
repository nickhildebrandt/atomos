// SPDX-License-Identifier: Apache-2.0

//! A PNG's chunks: the EXIF read from its `eXIf` chunk, and written into
//! an encoder's output.
//!
//! The chunks are walked by the one reader of a PNG's framing
//! (`atomos_png`), which holds each to its length bound, its letters and
//! its CRC-32 and stops at `IEND`; what is read here is which chunks there
//! are (W3C PNG third edition, which defines `eXIf`).

use atomos_png::Chunk;

use super::{Error, Found};

/// The chunks of `png` up to and including `IEND`.
fn chunks(png: &[u8]) -> Result<Vec<Chunk<'_>>, Error> {
    atomos_png::read(png)
        .and_then(Iterator::collect)
        .map_err(|error| match error {
            atomos_png::Error::Signature => Error::Container,
            atomos_png::Error::Cut { at }
            | atomos_png::Error::Length { at }
            | atomos_png::Error::Kind { at }
            | atomos_png::Error::Sum { at, .. } => Error::Structure(at),
        })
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
            .map(|chunk| chunk.data),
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
    let exif = atomos_png::framed(*b"eXIf", block).ok_or(Error::Size(block.len()))?;
    let mut written = atomos_png::SIGNATURE.to_vec();
    for (place, chunk) in chunks.iter().enumerate() {
        if matches!(&chunk.kind, b"eXIf" | b"tEXt" | b"zTXt" | b"iTXt" | b"tIME") {
            continue;
        }
        written.extend_from_slice(chunk.framed);
        if place == 0 {
            written.extend_from_slice(&exif);
        }
    }
    Ok(written)
}

#[cfg(test)]
mod tests {
    use atomos_png::SIGNATURE;

    use super::{chunks, read, with_exif};
    use crate::allowed::{Error, Found};

    fn chunk(kind: [u8; 4], data: &[u8]) -> Vec<u8> {
        atomos_png::framed(kind, data).expect("a chunk")
    }

    fn png(middle: &[Vec<u8>]) -> Vec<u8> {
        let mut png = SIGNATURE.to_vec();
        png.extend(
            atomos_png::Header::new(
                1,
                1,
                8,
                atomos_png::ColourType::Grey,
                atomos_png::Interlace::None,
            )
            .expect("a header PNG allows")
            .framed(),
        );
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
