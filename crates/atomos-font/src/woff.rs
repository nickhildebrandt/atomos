// SPDX-License-Identifier: Apache-2.0

//! A font written as WOFF 1.0 (W3C Recommendation, 2012-12-13), which a
//! page's `@font-face` carries: the sfnt's tables, each stored as the sfnt
//! holds it (the Recommendation's `compLength` equal to `origLength`),
//! behind a header and a directory of their own. No table is compressed:
//! a compressor's output differs with its version and build, and the page
//! a release document's verification renders again is held to its bytes
//! (decision 0314 section 6), so the bytes depend on nothing outside
//! atomos.
//!
//! The file holds no metadata and no private data. Its `majorVersion` and
//! `minorVersion`, which the Recommendation leaves to the writer, are the
//! halves of the font's `head.fontRevision` (16.16), its integer part and
//! its fraction's bits, as fontTools writes them. The sfnt is read by the
//! one font reader, `skrifa`'s `read-fonts` (decision 0254). The same font
//! gives the same bytes.

use skrifa::raw::types::Tag;
use skrifa::raw::{FontRef, ReadError, TableProvider};

/// Why a font could not be written as WOFF.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The sfnt is no font the font reader reads.
    #[error("the sfnt is no font the font reader reads")]
    Unreadable(#[source] ReadError),
    /// The font's `head` table, which gives the WOFF file its version, is
    /// absent or malformed.
    #[error("the font's `head` table is absent or malformed")]
    UnreadableHead(#[source] ReadError),
    /// A table the sfnt's directory names lies beyond its bytes.
    #[error("the sfnt's `{tag}` table lies beyond its bytes")]
    TableOutOfBounds {
        /// The table's tag.
        tag: String,
    },
    /// A value of the file is larger than its field holds.
    #[error("the WOFF file's {field} is larger than its field holds")]
    TooLarge {
        /// The field, as the Recommendation names it.
        field: &'static str,
    },
}

/// The WOFF header's signature.
const SIGNATURE: &[u8; 4] = b"wOFF";

/// The WOFF header's length.
const HEADER: usize = 44;

/// The length of a table's entry in the WOFF directory.
const ENTRY: usize = 20;

/// The sfnt header's length.
const SFNT_HEADER: usize = 12;

/// The length of a table's record in the sfnt's directory.
const SFNT_RECORD: usize = 16;

/// One table as the WOFF file holds it.
struct Table {
    /// The table's tag.
    tag: Tag,
    /// The table's checksum, as the sfnt's directory gives it.
    checksum: u32,
    /// The table's length in the sfnt.
    original_length: usize,
    /// The table's data in the WOFF file: the sfnt's own.
    stored: Vec<u8>,
}

/// `sfnt`, a font's file, written as WOFF 1.0, as the module says.
///
/// # Errors
///
/// [`Error::Unreadable`] where `sfnt` is no font; [`Error::UnreadableHead`]
/// where its `head` table is absent or malformed; [`Error::TableOutOfBounds`]
/// where a table lies beyond its bytes; [`Error::TooLarge`] where a length
/// or an offset outgrows its 32-bit field.
pub fn write(sfnt: &[u8]) -> Result<Vec<u8>, Error> {
    let font = FontRef::new(sfnt).map_err(Error::Unreadable)?;
    let [major_high, major_low, minor_high, minor_low] = font
        .head()
        .map_err(Error::UnreadableHead)?
        .font_revision()
        .to_be_bytes();
    let directory = font.table_directory();

    let mut records: Vec<_> = directory.table_records().iter().collect();
    records.sort_by_key(|record| record.tag());
    let mut tables = Vec::with_capacity(records.len());
    for record in records {
        let tag = record.tag();
        let original = font
            .table_data(tag)
            .ok_or_else(|| Error::TableOutOfBounds {
                tag: tag.to_string(),
            })?
            .as_bytes();
        let stored = original.to_vec();
        tables.push(Table {
            tag,
            checksum: record.checksum(),
            original_length: original.len(),
            stored,
        });
    }

    let mut offset = HEADER + ENTRY * tables.len();
    let mut entries = Vec::with_capacity(ENTRY * tables.len());
    let mut total_sfnt_size = SFNT_HEADER + SFNT_RECORD * tables.len();
    for table in &tables {
        entries.extend(table.tag.to_be_bytes());
        for field in [
            narrow(offset, "offset")?,
            narrow(table.stored.len(), "compLength")?,
            narrow(table.original_length, "origLength")?,
            table.checksum,
        ] {
            entries.extend(field.to_be_bytes());
        }
        offset = padded(offset + table.stored.len())?;
        total_sfnt_size = padded(total_sfnt_size + table.original_length)?;
    }

    let mut woff = Vec::with_capacity(offset);
    woff.extend(SIGNATURE);
    woff.extend(directory.sfnt_version().to_be_bytes());
    woff.extend(narrow(offset, "length")?.to_be_bytes());
    woff.extend(directory.num_tables().to_be_bytes());
    // reserved
    woff.extend(0_u16.to_be_bytes());
    woff.extend(narrow(total_sfnt_size, "totalSfntSize")?.to_be_bytes());
    woff.extend([major_high, major_low, minor_high, minor_low]);
    // metaOffset, metaLength, metaOrigLength, privOffset and privLength.
    woff.extend([0; 20]);
    woff.extend(entries);
    for table in &tables {
        woff.extend_from_slice(&table.stored);
        woff.resize(padded(woff.len())?, 0);
    }
    Ok(woff)
}

/// `value` as a 32-bit field, or [`Error::TooLarge`] where it does not
/// fit.
fn narrow(value: usize, field: &'static str) -> Result<u32, Error> {
    u32::try_from(value).ok().ok_or(Error::TooLarge { field })
}

/// `length` rounded up to a whole number of 32-bit words.
fn padded(length: usize) -> Result<usize, Error> {
    length
        .checked_next_multiple_of(4)
        .ok_or(Error::TooLarge { field: "length" })
}

#[cfg(test)]
mod tests {
    use super::{Error, narrow, padded};

    /// Verifies: REQ-DOCUMENT-14. Technique: boundary. Oracle: specification.
    /// The largest value of a 32-bit field is written, the next is refused with
    /// the field's name.
    #[test]
    fn a_value_beyond_a_thirty_two_bit_field_is_refused_by_the_field_name() {
        assert_eq!(narrow(4_294_967_295, "origLength").ok(), Some(u32::MAX));
        let refused = narrow(4_294_967_296, "origLength");
        assert!(
            matches!(
                refused,
                Err(Error::TooLarge {
                    field: "origLength"
                })
            ),
            "{refused:?}"
        );
        assert_eq!(
            refused.map_err(|error| error.to_string()).err().as_deref(),
            Some("the WOFF file's origLength is larger than its field holds")
        );
    }

    /// Verifies: REQ-DOCUMENT-14. Technique: boundary. Oracle: specification.
    /// Lengths round up to a word, and one no word holds is refused.
    #[test]
    fn a_length_is_padded_to_a_word_or_refused_beyond_the_last() {
        assert_eq!(padded(0).ok(), Some(0));
        assert_eq!(padded(5).ok(), Some(8));
        assert!(matches!(
            padded(usize::MAX),
            Err(Error::TooLarge { field: "length" })
        ));
    }
}
