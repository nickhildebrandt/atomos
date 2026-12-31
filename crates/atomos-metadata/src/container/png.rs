// SPDX-License-Identifier: Apache-2.0

//! A PNG's regions, and the chunks a metadata block is framed in.
//!
//! The chunks are walked by the one reader of a PNG's framing
//! (`atomos_png`, decision 0251), which holds each to its length, its
//! letters and its CRC-32 and stops at `IEND`; what is read here is what
//! each chunk is (W3C PNG third edition, sections 4.3 and 11.3): the
//! critical chunks and every ancillary chunk a decoder reads -- the
//! transparency, the gamma, the chromaticities, sRGB, `cICP`, the
//! mastering and light levels, the significant bits, the background, the
//! physical dimensions and an animation's control and frames -- are
//! content; `eXIf` is EXIF, `iCCP` the ICC profile, an `iTXt` keyed
//! `XML:com.adobe.xmp` XMP (XMP Part 3, 1.1.5), every other text chunk
//! text, `caBX` C2PA's JUMBF; any other ancillary chunk is carried as it
//! is, never moved across `IDAT` (section 5.6: a chunk's place relative to
//! `IDAT` may be its meaning).

use super::{Error, Part, Region};

/// The keyword of an `iTXt` chunk holding XMP.
pub const XMP_KEYWORD: &[u8] = b"XML:com.adobe.xmp";

/// The ancillary chunks a decoder reads, which are content.
const DECODED: [&[u8; 4]; 13] = [
    b"tRNS", b"gAMA", b"cHRM", b"sRGB", b"cICP", b"mDCV", b"cLLI", b"sBIT", b"bKGD", b"pHYs",
    b"acTL", b"fcTL", b"fdAT",
];

/// What a chunk of `kind` holding `data` is.
fn part(kind: [u8; 4], data: &[u8]) -> Part {
    match &kind {
        b"IEND" => Part::Framing,
        b"eXIf" => Part::Exif,
        b"iCCP" => Part::Icc,
        b"iTXt" if data.starts_with(XMP_KEYWORD) && data.get(XMP_KEYWORD.len()) == Some(&0) => {
            Part::Xmp
        }
        b"tEXt" | b"zTXt" | b"iTXt" => Part::Text,
        b"caBX" => Part::Provenance,
        _ if kind[0].is_ascii_uppercase() || DECODED.contains(&&kind) => Part::Content,
        _ => Part::Ancillary,
    }
}

/// The regions of `png`.
///
/// # Errors
///
/// [`Error::Format`] for bytes that do not begin as a PNG,
/// [`Error::Framing`] at the chunk that breaks its framing.
pub fn regions(png: &[u8]) -> Result<Vec<Region>, Error> {
    let mut chunks = atomos_png::read(png).map_err(refusal)?;
    let mut regions = vec![Region {
        part: Part::Framing,
        range: 0..atomos_png::SIGNATURE.len(),
    }];
    for chunk in chunks.by_ref() {
        let chunk = chunk.map_err(refusal)?;
        regions.push(Region {
            part: part(chunk.kind, chunk.data),
            range: chunk.at..chunk.at + chunk.framed.len(),
        });
    }
    // The walk ends at IEND or at the chunk it refused, so what is left is
    // what follows IEND.
    let after = chunks.after_end().unwrap_or_default();
    if !after.is_empty() {
        regions.push(Region {
            part: Part::Trailer,
            range: png.len() - after.len()..png.len(),
        });
    }
    Ok(regions)
}

/// `atomos_png`'s refusal as the container layer's: no signature is
/// another kind of file, every other refusal the framing broken where it
/// says.
fn refusal(error: atomos_png::Error) -> Error {
    match error {
        atomos_png::Error::Signature => Error::Format,
        atomos_png::Error::Cut { at }
        | atomos_png::Error::Length { at }
        | atomos_png::Error::Kind { at }
        | atomos_png::Error::Sum { at, .. } => Error::Framing(at),
    }
}

/// The data of the chunk `region` of `png` holds, between its type and
/// its CRC-32.
#[must_use]
pub fn data<'a>(png: &'a [u8], region: &Region) -> &'a [u8] {
    let bytes = &png[region.range.clone()];
    bytes
        .get(8..bytes.len().saturating_sub(4))
        .unwrap_or_default()
}

/// An EXIF block framed: one `eXIf`.
///
/// # Errors
///
/// [`Error::Size`] for a block longer than a chunk holds.
pub fn exif_chunk(block: &[u8]) -> Result<Vec<u8>, Error> {
    atomos_png::framed(*b"eXIf", block).ok_or(Error::Size(block.len()))
}

/// An XMP packet framed (XMP Part 3, 1.1.5): one `iTXt` keyed
/// `XML:com.adobe.xmp`, uncompressed, with no language tag and no
/// translated keyword.
///
/// # Errors
///
/// [`Error::Size`] for a packet longer than a chunk holds.
pub fn xmp_chunk(packet: &[u8]) -> Result<Vec<u8>, Error> {
    let data = [XMP_KEYWORD, &[0, 0, 0, 0, 0], packet].concat();
    atomos_png::framed(*b"iTXt", &data).ok_or(Error::Size(packet.len()))
}

/// The XMP packet an `iTXt` chunk's data holds, where it is keyed for XMP
/// and uncompressed; none otherwise.
#[must_use]
pub fn xmp(data: &[u8]) -> Option<&[u8]> {
    let rest = data.strip_prefix(XMP_KEYWORD)?.strip_prefix(&[0])?;
    let (&[compressed, _method], rest) = rest.split_first_chunk::<2>()?;
    if compressed != 0 {
        return None;
    }
    // The language tag and the translated keyword, each ending in a zero.
    let language = rest.iter().position(|byte| *byte == 0)?;
    let rest = &rest[language + 1..];
    let translated = rest.iter().position(|byte| *byte == 0)?;
    Some(&rest[translated + 1..])
}

/// A text chunk's keyword and text, where it reads without decompressing:
/// a `tEXt` (ISO 8859-1) or an uncompressed `iTXt` (UTF-8).
#[must_use]
pub fn text(kind: [u8; 4], data: &[u8]) -> Option<(String, String)> {
    let keyword_end = data.iter().position(|byte| *byte == 0)?;
    let keyword = latin1(&data[..keyword_end]);
    let rest = &data[keyword_end + 1..];
    match &kind {
        b"tEXt" => Some((keyword, latin1(rest))),
        b"iTXt" => {
            let (&[0, _method], rest) = rest.split_first_chunk::<2>()? else {
                return None;
            };
            let language = rest.iter().position(|byte| *byte == 0)?;
            let rest = &rest[language + 1..];
            let translated = rest.iter().position(|byte| *byte == 0)?;
            let text = std::str::from_utf8(&rest[translated + 1..]).ok()?;
            Some((keyword, text.to_owned()))
        }
        _ => None,
    }
}

/// `bytes` read as ISO 8859-1, each byte the character of its number.
fn latin1(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| char::from(*byte)).collect()
}

/// A text chunk of `keyword` holding `text`: a `tEXt` where the text is
/// ISO 8859-1, else an uncompressed `iTXt` in UTF-8.
///
/// # Errors
///
/// [`Error::Size`] for a keyword that is not 1 to 79 bytes of ISO 8859-1
/// (section 11.3.3.2), or a text longer than a chunk holds.
pub fn text_chunk(keyword: &str, text: &str) -> Result<Vec<u8>, Error> {
    let keyword: Vec<u8> = keyword
        .chars()
        .map(|character| u8::try_from(u32::from(character)).ok())
        .collect::<Option<Vec<u8>>>()
        .filter(|keyword| (1..=79).contains(&keyword.len()) && !keyword.contains(&0))
        .ok_or(Error::Size(keyword.len()))?;
    let latin: Option<Vec<u8>> = text
        .chars()
        .map(|character| {
            u8::try_from(u32::from(character))
                .ok()
                .filter(|byte| *byte != 0)
        })
        .collect();
    let (kind, data) = match latin {
        Some(latin) => (*b"tEXt", [keyword.as_slice(), &[0], &latin].concat()),
        None => (
            *b"iTXt",
            [keyword.as_slice(), &[0, 0, 0, 0, 0], text.as_bytes()].concat(),
        ),
    };
    atomos_png::framed(kind, &data).ok_or(Error::Size(text.len()))
}

#[cfg(test)]
mod tests {
    use atomos_png::SIGNATURE;

    use super::{data, exif_chunk, regions, text, text_chunk, xmp, xmp_chunk};
    use crate::container::{Error, Part};

    fn chunk(kind: [u8; 4], data: &[u8]) -> Vec<u8> {
        atomos_png::framed(kind, data).expect("a chunk")
    }

    /// Verifies: REQ-METADATA-1. Technique: partition. Oracle: specification.
    #[test]
    fn every_kind_of_chunk_is_the_region_its_type_says() {
        let png = [
            SIGNATURE.to_vec(),
            atomos_png::Header::new(
                1,
                1,
                8,
                atomos_png::ColourType::Grey,
                atomos_png::Interlace::None,
            )
            .expect("a header PNG allows")
            .framed(),
            chunk(*b"eXIf", b"MM\0*"),
            chunk(*b"iCCP", b"sRGB\0\0z"),
            chunk(*b"iTXt", b"XML:com.adobe.xmp\0\0\0\0\0<x/>"),
            chunk(*b"iTXt", b"Title\0\0\0\0\0A title"),
            chunk(*b"tEXt", b"Author\0Maria"),
            chunk(*b"zTXt", b"Comment\0\0x"),
            chunk(*b"caBX", b"jumb"),
            chunk(*b"gAMA", &[0, 0, 0xb1, 0x8f]),
            chunk(*b"vpAg", &[1]),
            chunk(*b"PLTE", &[0, 0, 0]),
            chunk(*b"IDAT", &[1, 2]),
            chunk(*b"tIME", &[7; 7]),
            chunk(*b"IEND", &[]),
            b"after".to_vec(),
        ]
        .concat();
        let read = regions(&png).expect("a PNG");
        let parts: Vec<Part> = read.iter().map(|region| region.part).collect();
        assert_eq!(
            parts,
            vec![
                Part::Framing,
                Part::Content,
                Part::Exif,
                Part::Icc,
                Part::Xmp,
                Part::Text,
                Part::Text,
                Part::Text,
                Part::Provenance,
                Part::Content,
                Part::Ancillary,
                Part::Content,
                Part::Content,
                Part::Ancillary,
                Part::Framing,
                Part::Trailer,
            ]
        );
        assert_eq!(data(&png, &read[2]), b"MM\0*");
        let joined: Vec<u8> = read
            .iter()
            .flat_map(|region| png[region.range.clone()].iter().copied())
            .collect();
        assert_eq!(joined, png);
    }

    /// Verifies: REQ-METADATA-20. Technique: partition. Oracle: specification.
    #[test]
    fn a_broken_png_is_refused_where_it_breaks() {
        assert_eq!(regions(b"GIF89a"), Err(Error::Format));
        let whole = [
            SIGNATURE.to_vec(),
            atomos_png::Header::new(
                1,
                1,
                8,
                atomos_png::ColourType::Grey,
                atomos_png::Interlace::None,
            )
            .expect("a header PNG allows")
            .framed(),
            chunk(*b"IEND", &[]),
        ]
        .concat();
        let mut summed = whole.clone();
        summed[20] ^= 1;
        assert_eq!(regions(&summed), Err(Error::Framing(8)));
        assert_eq!(regions(&whole[..whole.len() - 12]), Err(Error::Framing(33)));
        let mut lettered = whole.clone();
        lettered[12] = b'1';
        assert_eq!(regions(&lettered), Err(Error::Framing(8)));
        let mut long = whole.clone();
        long[8..12].copy_from_slice(&[0xff; 4]);
        assert_eq!(regions(&long), Err(Error::Framing(8)));
        assert_eq!(regions(&whole[..20]), Err(Error::Framing(8)));
    }

    /// Verifies: REQ-METADATA-11. Technique: partition. Oracle: specification.
    #[test]
    fn an_xmp_chunk_is_framed_and_read_back_and_a_compressed_one_is_not_read() {
        let framed = xmp_chunk(b"<x:xmpmeta/>").expect("framed");
        let png = [SIGNATURE.to_vec(), framed, chunk(*b"IEND", &[])].concat();
        let read = regions(&png).expect("a PNG");
        assert_eq!(read[1].part, Part::Xmp);
        assert_eq!(xmp(data(&png, &read[1])), Some(&b"<x:xmpmeta/>"[..]));
        assert_eq!(xmp(b"XML:com.adobe.xmp\0\x01\0\0\0zzz"), None);
        assert_eq!(
            xmp(b"XML:com.adobe.xmp\0\0\0en\0Title\0<x/>"),
            Some(&b"<x/>"[..])
        );
        assert_eq!(xmp(b"XML:com.adobe.xmp\0\0"), None);
        assert_eq!(xmp(b"XML:com.adobe.xmp\0\0\0en"), None);
        assert_eq!(xmp(b"XML:com.adobe.xmp\0\0\0\0x"), None);
        assert_eq!(xmp(b"Title\0\0\0\0\0x"), None);
    }

    /// Verifies: REQ-METADATA-7. Technique: partition. Oracle: specification.
    #[test]
    fn text_is_written_as_text_in_latin1_and_as_international_text_otherwise() {
        let latin = text_chunk("Author", "Ren\u{e9}e").expect("framed");
        assert_eq!(latin, chunk(*b"tEXt", b"Author\0Ren\xe9e"));
        let international = text_chunk("Title", "\u{65e5}\u{672c}").expect("framed");
        assert_eq!(
            international,
            chunk(*b"iTXt", "Title\0\0\0\0\0\u{65e5}\u{672c}".as_bytes())
        );
        assert_eq!(
            text(*b"tEXt", b"Author\0Ren\xe9e"),
            Some(("Author".to_owned(), "Ren\u{e9}e".to_owned()))
        );
        assert_eq!(
            text(*b"iTXt", "Title\0\0\0de\0Titel\0\u{65e5}".as_bytes()),
            Some(("Title".to_owned(), "\u{65e5}".to_owned()))
        );
        assert_eq!(text(*b"iTXt", b"Title\0\x01\0\0\0x"), None);
        assert_eq!(text(*b"iTXt", b"Title\0\0"), None);
        assert_eq!(text(*b"iTXt", b"Title\0\0\0en"), None);
        assert_eq!(text(*b"iTXt", b"Title\0\0\0\0x"), None);
        assert_eq!(text(*b"iTXt", b"Title\0\0\0\0\0\xff"), None);
        assert_eq!(text(*b"zTXt", b"Comment\0\0x"), None);
        assert_eq!(text(*b"tEXt", b"no keyword's end"), None);
        assert_eq!(text_chunk("", "x"), Err(Error::Size(0)));
        assert_eq!(text_chunk(&"k".repeat(80), "x"), Err(Error::Size(80)));
        assert_eq!(text_chunk("\u{65e5}", "x"), Err(Error::Size(3)));
        // A zero in the text is no ISO 8859-1 text a tEXt holds.
        assert_eq!(
            text_chunk("Comment", "a\0b").expect("framed"),
            chunk(*b"iTXt", b"Comment\0\0\0\0\0a\0b")
        );
    }

    /// Verifies: REQ-METADATA-4. Technique: partition. Oracle: specification.
    #[test]
    fn an_exif_block_is_one_exif_chunk() {
        assert_eq!(
            exif_chunk(b"II*\0").expect("framed"),
            chunk(*b"eXIf", b"II*\0")
        );
    }
}
