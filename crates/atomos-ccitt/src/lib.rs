// SPDX-License-Identifier: Apache-2.0

//! Follows `hayro-ccitt`: `hayro-ccitt/src/lib.rs`; the parameters of ISO
//! 32000-2 table 11, the budget and the damaged rows are atomos's own.
//!
//! The one decoder of CCITT fax images: ITU-T T.4 (Group 3, one- and
//! two-dimensional) and T.6 (Group 4), as PDF's `CCITTFaxDecode` filter
//! and JBIG2's MMR coding use them (decision 0254), adopted from
//! hayro-ccitt (ATTRIBUTION.md). It is adopted ahead of its product
//! callers: only `atomos-pdf-image` and `atomos-jbig2` link it, which fuzz
//! targets alone link until roadmap M22.402 is done (their row of
//! `ci/dependency-direction.tsv`), and the PDF interpreter, roadmap
//! M22.192, is the code that will call it.
//!
//! [`decode`] reads the coded rows under the codec's part of ISO 32000-2
//! table 11 ([`Parameters`]) and gives each to a [`RowSink`] as the
//! positions where its colour changes; [`PackedRows`] is the sink that
//! keeps them packed one bit a pixel (REQ-PDF-24).
//!
//! Every byte here comes from outside the machine, so the decode is total
//! and bounded by its [`Budget`]: its two change lists are reserved before
//! they are made, [`PackedRows`] reserves its rows in strips before it
//! grows (REQ-PDF-17), and the decode spends one work unit per 1,024
//! pixels of each row, at least one a row, and one per 1,024 codes read
//! (REQ-PDF-18), so that neither an endless stream of rows nor codes that
//! never end a row outlast the fuel. A request gone stale stops it at its
//! next spend.
//!
//! The decode is lenient as PDF's readers must be: a run past the row's
//! end is cut at it, an end-of-line code is looked for where `/EndOfLine`
//! says there is none, and Group 4 data that ends inside a row ends the
//! image. Where it stops with an [`Error`], the sink keeps every row it
//! was given, so that a caller can keep a partial picture. A Group 3 row
//! that does not decode, where end-of-line codes find its end, is a
//! damaged row: it is replaced as table 11 says, and
//! `/DamagedRowsBeforeError` bounds how many may follow one another.
//!
//! # Examples
//!
//! A row of eight black pixels, coded in one dimension (a white run of 0,
//! then a black run of 8), kept packed with black as 1:
//!
//! ```
//! use atomos_budget::{Budget, Limits};
//! use atomos_ccitt::{Coding, Extent, PackedRows, Parameters, decode};
//!
//! let budget = Budget::new(Limits { bytes: 1 << 20, work: 1_000 });
//! let parameters = Parameters {
//!     columns: 8,
//!     rows: Some(1),
//!     coding: Coding::Group3OneDimensional,
//!     end_of_line: false,
//!     encoded_byte_align: false,
//!     end_of_block: true,
//!     damaged_rows_before_error: 0,
//! };
//! let mut rows = PackedRows::new(8, true, &budget);
//! let decoded = decode(&[0b0011_0101, 0b0001_0100], &parameters, &mut rows, &budget)?;
//! assert_eq!(decoded, Extent { consumed: 2, rows: 1, truncated: false });
//! let (pixels, _reservation) = rows.into_parts();
//! assert_eq!(pixels, [0xFF]);
//! # Ok::<(), atomos_ccitt::Error>(())
//! ```

#![forbid(unsafe_code)]

mod bit_reader;
mod codes;
mod decoder;
mod error;
mod group3;
mod group4;
mod packed;
mod tables;

use atomos_budget::{Budget, Stop};

use crate::bit_reader::BitReader;
use crate::decoder::Decoder;

pub use error::Error;
pub use packed::PackedRows;

/// The codec's part of the parameters of ISO 32000-2 table 11.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Parameters {
    /// `/Columns`: the pixels of a row, more than 0.
    pub columns: u32,
    /// `/Rows`: the rows of the image; none to decode until the end of
    /// the block or of the data.
    pub rows: Option<u32>,
    /// The coding `/K` chooses.
    pub coding: Coding,
    /// `/EndOfLine`: whether each row is preceded by an end-of-line code.
    pub end_of_line: bool,
    /// `/EncodedByteAlign`: whether each row starts at a byte boundary.
    pub encoded_byte_align: bool,
    /// `/EndOfBlock`: whether the data ends with an end-of-block pattern.
    pub end_of_block: bool,
    /// `/DamagedRowsBeforeError`: the damaged rows tolerated, one after
    /// another, before the decode stops with [`Error::DamagedRows`]; it
    /// applies where the rows are found by end-of-line codes and `/K` is 0
    /// or more (table 11), and 0, the default, stops at the first.
    pub damaged_rows_before_error: u32,
}

/// The coding of the rows, as `/K` chooses it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Coding {
    /// `/K` = 0: T.4's one-dimensional coding (Group 3, MH).
    Group3OneDimensional,
    /// `/K` > 0: T.4's mixed one- and two-dimensional coding (Group 3, MR).
    Group3TwoDimensional,
    /// `/K` < 0: T.6's two-dimensional coding (Group 4, MMR).
    Group4,
}

/// Where the decoded rows go.
pub trait RowSink {
    /// Takes the next row as the positions where its colour changes,
    /// ascending, starting from white.
    ///
    /// # Errors
    ///
    /// A [`Stop`] when the sink's budget refuses the row; the decode then
    /// stops with it.
    fn row(&mut self, changes: &[u32]) -> Result<(), Stop>;
}

/// How far a decode reached: the bytes it read, the rows it gave, and
/// whether the data ended inside a row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Extent {
    /// The bytes of the data read.
    pub consumed: usize,
    /// The rows given to the sink.
    pub rows: u32,
    /// Whether the data ended inside a row, whose rest was given white:
    /// Group 4 data ends the image there, as PDF's readers end it.
    pub truncated: bool,
}

/// Decodes `data` under `parameters`, giving each row to `sink`, until
/// `/Rows` rows are given, the block ends or the data does. No columns or
/// no rows decode to nothing, reading nothing.
///
/// # Errors
///
/// [`Error`] when the data is broken past what the decode tolerates, or
/// the budget stops it; the sink keeps every row it was given.
pub fn decode(
    data: &[u8],
    parameters: &Parameters,
    sink: &mut impl RowSink,
    budget: &Budget,
) -> Result<Extent, Error> {
    if parameters.columns == 0 || parameters.rows == Some(0) {
        return Ok(Extent {
            consumed: 0,
            rows: 0,
            truncated: false,
        });
    }
    let mut reader = BitReader::new(data);
    let mut decoder = Decoder::new(parameters, budget)?;
    match parameters.coding {
        Coding::Group4 => group4::decode(&mut decoder, &mut reader, sink)?,
        Coding::Group3OneDimensional | Coding::Group3TwoDimensional => {
            group3::decode(&mut decoder, &mut reader, sink)?;
        }
    }
    reader.align();
    Ok(Extent {
        consumed: reader.byte_position(),
        rows: decoder.rows,
        truncated: decoder.truncated,
    })
}
