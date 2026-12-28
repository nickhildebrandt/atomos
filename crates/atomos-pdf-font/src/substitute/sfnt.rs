// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The facts of a face read from its file without the rest of the file.
//!
//! Choosing a substitute needs a face's names, its style and which
//! characters it maps -- its `name`, `OS/2`, `post`, `head` and `cmap`
//! tables, a few kilobytes of a file that may hold tens of megabytes of
//! outlines (a collection of CJK faces does). So the index reads the
//! table directory (ISO/IEC 14496-22 section 4.5.1) and those tables
//! alone, and lays them out as a font file of their own, which `skrifa`
//! reads as any other. A collection (`ttcf`, section 4.6) names the
//! offset of each face's directory in its header; every table offset is
//! from the start of the file in both forms.
//!
//! Every count and offset comes from a file nobody checked: each is
//! bounded, and a table that does not lie within the file makes the face
//! unreadable, never a read past the end or an allocation larger than the
//! file.

use std::io::{Read, Seek, SeekFrom};

/// The tables a face's facts are read from: its style (`OS/2`, `head`,
/// `post`), its names (`name`), the characters it maps (`cmap`), its
/// glyph count (`maxp`) and, for a variable face, the axes its default
/// style is read on (`fvar`, `avar`, `STAT`).
const TABLES: [[u8; 4]; 9] = [
    *b"OS/2", *b"STAT", *b"avar", *b"cmap", *b"fvar", *b"head", *b"maxp", *b"name", *b"post",
];

/// The most faces a collection's header is believed to hold.
const MOST_FACES: u32 = 256;

/// The most table records a face's directory is believed to hold.
const MOST_RECORDS: u16 = 1024;

/// A face's table directory as its first bytes say it: the version, which
/// names the outlines (`0x00010000` and `true` TrueType, `OTTO` CFF).
const VERSIONS: [[u8; 4]; 3] = [[0, 1, 0, 0], *b"true", *b"OTTO"];

/// The offset of each face's table directory in a font file: `0` for a
/// lone face, each face's for a collection. `None` where the file is
/// neither.
pub(super) fn faces<R: Read + Seek>(file: &mut R) -> Option<Vec<u64>> {
    let mut header = [0_u8; 12];
    file.seek(SeekFrom::Start(0)).ok()?;
    file.read_exact(&mut header).ok()?;
    let (tag, rest) = header.split_first_chunk::<4>()?;
    if tag != b"ttcf" {
        return VERSIONS.contains(tag).then(|| vec![0]);
    }
    let (_, count) = rest.split_first_chunk::<4>()?;
    let count = u32::from_be_bytes(*count.first_chunk::<4>()?);
    if count == 0 || count > MOST_FACES {
        return None;
    }
    let mut offsets = vec![0_u8; usize::try_from(count).ok()?.checked_mul(4)?];
    file.read_exact(&mut offsets).ok()?;
    Some(
        offsets
            .as_chunks::<4>()
            .0
            .iter()
            .map(|offset| u64::from(u32::from_be_bytes(*offset)))
            .collect(),
    )
}

/// The tables of [`TABLES`] the face whose directory starts at `offset`
/// has, laid out as a font file of their own; `None` where the directory
/// cannot be read, names none of them, or one lies outside the file.
pub(super) fn tables<R: Read + Seek>(file: &mut R, offset: u64) -> Option<Vec<u8>> {
    let length = file.seek(SeekFrom::End(0)).ok()?;
    file.seek(SeekFrom::Start(offset)).ok()?;
    let mut directory = [0_u8; 12];
    file.read_exact(&mut directory).ok()?;
    let version: [u8; 4] = *directory.first_chunk::<4>()?;
    if !VERSIONS.contains(&version) {
        return None;
    }
    let records = u16::from_be_bytes([directory[4], directory[5]]);
    if records > MOST_RECORDS {
        return None;
    }
    let mut raw = vec![0_u8; usize::from(records).checked_mul(16)?];
    file.read_exact(&mut raw).ok()?;
    let mut wanted: Vec<([u8; 4], u64, u64)> = Vec::new();
    for record in raw.as_chunks::<16>().0 {
        let tag: [u8; 4] = record.get(0..4)?.try_into().ok()?;
        if !TABLES.contains(&tag) || wanted.iter().any(|(seen, _, _)| *seen == tag) {
            continue;
        }
        let start = u64::from(u32::from_be_bytes(record.get(8..12)?.try_into().ok()?));
        let size = u64::from(u32::from_be_bytes(record.get(12..16)?.try_into().ok()?));
        if start.checked_add(size)? > length {
            return None;
        }
        wanted.push((tag, start, size));
    }
    if wanted.is_empty() {
        return None;
    }
    wanted.sort_unstable_by_key(|(tag, _, _)| *tag);
    lay_out(file, version, &wanted)
}

/// A font file of the `tables` (each a tag, its offset in `file` and its
/// length, sorted by tag), its directory first and each table after it on
/// a four-byte boundary.
fn lay_out<R: Read + Seek>(
    file: &mut R,
    version: [u8; 4],
    tables: &[([u8; 4], u64, u64)],
) -> Option<Vec<u8>> {
    let count = u16::try_from(tables.len()).ok()?;
    // The binary-search fields of section 4.5.1: the largest power of two
    // not above the count, times 16, its exponent, and the rest.
    let exponent = u16::try_from(count.checked_ilog2()?).ok()?;
    let range = 16_u16.checked_mul(1_u16.checked_shl(u32::from(exponent))?)?;
    let shift = count.checked_mul(16)?.checked_sub(range)?;
    let mut font = Vec::new();
    font.extend_from_slice(&version);
    for field in [count, range, exponent, shift] {
        font.extend_from_slice(&field.to_be_bytes());
    }
    let mut place = 12_u64.checked_add(16_u64.checked_mul(u64::from(count))?)?;
    let mut bodies = Vec::with_capacity(tables.len());
    for (tag, start, size) in tables {
        font.extend_from_slice(tag);
        font.extend_from_slice(&0_u32.to_be_bytes());
        font.extend_from_slice(&u32::try_from(place).ok()?.to_be_bytes());
        font.extend_from_slice(&u32::try_from(*size).ok()?.to_be_bytes());
        let mut body = vec![0_u8; usize::try_from(*size).ok()?];
        file.seek(SeekFrom::Start(*start)).ok()?;
        file.read_exact(&mut body).ok()?;
        bodies.push(body);
        place = place.checked_add(size.checked_next_multiple_of(4)?)?;
    }
    for body in bodies {
        let padded = body.len().checked_next_multiple_of(4)?;
        font.extend_from_slice(&body);
        font.resize(font.len().checked_add(padded.checked_sub(body.len())?)?, 0);
    }
    Some(font)
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use crate::substitute::sfnt::{faces, tables};

    /// A face's directory of `records` (tag, offset, length) at the start
    /// of `body`, which follows it.
    fn face(version: [u8; 4], records: &[(&[u8; 4], u32, u32)], body: &[u8]) -> Vec<u8> {
        let mut file = Vec::new();
        file.extend_from_slice(&version);
        let count = u16::try_from(records.len()).unwrap_or(u16::MAX);
        file.extend_from_slice(&count.to_be_bytes());
        file.extend_from_slice(&[0; 6]);
        for (tag, offset, length) in records {
            file.extend_from_slice(*tag);
            file.extend_from_slice(&[0; 4]);
            file.extend_from_slice(&offset.to_be_bytes());
            file.extend_from_slice(&length.to_be_bytes());
        }
        file.extend_from_slice(body);
        file
    }

    /// Verifies: REQ-PDF-42. Technique: partition. Oracle:
    /// specification (ISO/IEC 14496-22 sections 4.5.1 and 4.6: a lone
    /// face's directory is at the start, a collection names each one's).
    #[test]
    fn a_lone_face_is_at_the_start_and_a_collection_names_each_face() {
        let lone = face(*b"OTTO", &[], &[]);
        assert_eq!(faces(&mut Cursor::new(lone)), Some(vec![0]));
        let mut collection = b"ttcf\x00\x01\x00\x00\x00\x00\x00\x02".to_vec();
        collection.extend_from_slice(&20_u32.to_be_bytes());
        collection.extend_from_slice(&40_u32.to_be_bytes());
        assert_eq!(faces(&mut Cursor::new(collection)), Some(vec![20, 40]));
        assert_eq!(
            faces(&mut Cursor::new(b"wOFF\0\0\0\0\0\0\0\0".to_vec())),
            None
        );
        let mut empty = b"ttcf\x00\x01\x00\x00\x00\x00\x00\x00".to_vec();
        empty.extend_from_slice(&[0; 4]);
        assert_eq!(faces(&mut Cursor::new(empty)), None);
    }

    /// Verifies: REQ-PDF-42. Technique: partition. Oracle:
    /// specification (section 4.5.1: the directory of the tables kept,
    /// sorted by tag, each at a four-byte boundary, with the
    /// binary-search fields of their count).
    #[test]
    fn the_tables_read_are_laid_out_as_a_font_of_their_own() {
        // Directory of three records (12 + 48 bytes), then `post` (5
        // bytes), `glyf` (2, not kept) and `name` (3).
        let file = face(
            [0, 1, 0, 0],
            &[(b"post", 60, 5), (b"glyf", 65, 2), (b"name", 67, 3)],
            b"PPPPPGGNNN",
        );
        let font = tables(&mut Cursor::new(file), 0).unwrap_or_default();
        let mut expected = vec![0, 1, 0, 0, 0, 2, 0, 32, 0, 1, 0, 0];
        expected.extend_from_slice(b"name\0\0\0\0");
        expected.extend_from_slice(&44_u32.to_be_bytes());
        expected.extend_from_slice(&3_u32.to_be_bytes());
        expected.extend_from_slice(b"post\0\0\0\0");
        expected.extend_from_slice(&48_u32.to_be_bytes());
        expected.extend_from_slice(&5_u32.to_be_bytes());
        expected.extend_from_slice(b"NNN\0PPPPP\0\0\0");
        assert_eq!(font, expected);
    }

    /// Verifies: REQ-PDF-42. Technique: boundary.
    /// Oracle: specification (a table must lie within its file).
    #[test]
    fn a_table_past_the_end_of_its_file_makes_the_face_unreadable() {
        let within = face(*b"true", &[(b"name", 28, 4)], b"NNNN");
        assert!(tables(&mut Cursor::new(within), 0).is_some());
        let past = face(*b"true", &[(b"name", 28, 5)], b"NNNN");
        assert_eq!(tables(&mut Cursor::new(past), 0), None);
        let none_kept = face(*b"true", &[(b"glyf", 28, 4)], b"GGGG");
        assert_eq!(tables(&mut Cursor::new(none_kept), 0), None);
        let unknown = face(*b"wOFF", &[(b"name", 28, 4)], b"NNNN");
        assert_eq!(tables(&mut Cursor::new(unknown), 0), None);
    }
}
