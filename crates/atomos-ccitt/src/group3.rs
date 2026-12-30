// SPDX-License-Identifier: Apache-2.0
//
// From hayro-ccitt's `group3.rs` at upstream commit abc33a272 by Laurenz
// Stampfl and the hayro authors, under Apache-2.0 OR MIT (ATTRIBUTION.md);
// the damaged rows of ISO 32000-2 table 11 in place of upstream's
// recovery without a limit, the fuel and the names are atomos's own.

//! T.4's Group 3 coding: rows in one dimension, or, under `/K` > 0, each
//! row led by a tag bit that says whether it is coded in one dimension (1)
//! or two (0) (T.4 4.2.1); end-of-line codes between rows, and the return
//! to control (RTC, six end-of-line codes) that ends the block
//! (T.4 4.1.4).

use crate::bit_reader::BitReader;
use crate::decoder::Decoder;
use crate::{Coding, Error, RowSink};

/// The end-of-line codes of a return to control (T.4 4.1.4).
const RETURN_TO_CONTROL: usize = 6;

/// Decodes the rows of Group 3 data into `sink`.
///
/// # Errors
///
/// [`Error`] when a row does not decode and the rows cannot be found by
/// their end-of-line codes, when more damaged rows follow one another than
/// tolerated, or when the budget stops the decode. Data that end inside a
/// row end the decode there, the decoder's `truncated` set.
pub(crate) fn decode(
    decoder: &mut Decoder<'_>,
    reader: &mut BitReader<'_>,
    sink: &mut dyn RowSink,
) -> Result<(), Error> {
    let two_dimensional = decoder.parameters.coding == Coding::Group3TwoDimensional;
    // PDF's producers often set `/EndOfLine` wrongly, so the data is
    // looked at for an end of line before its first row as well.
    let leading = reader.skip_end_of_lines(usize::MAX);
    decoder.count_codes(leading)?;
    decoder.has_end_of_lines = leading > 0 || decoder.parameters.end_of_line;
    // Data of nothing but zeros holds no row, as at the end of the rows.
    if reader.only_zeros_left() {
        return Ok(());
    }

    loop {
        decoder.begin_row()?;
        let row_start = reader.clone();
        let result = if two_dimensional {
            reader.read_bit().and_then(|one_dimensional| {
                if one_dimensional {
                    decoder.one_dimensional_row(reader)
                } else {
                    decoder.two_dimensional_row(reader)
                }
            })
        } else {
            decoder.one_dimensional_row(reader)
        };
        match result {
            Ok(()) => decoder.row_undamaged(),
            // The data end inside the row: no damage the end-of-line codes
            // could step over, but the data's end. The rows before it
            // stand; the row cut is left out, as bytes that are no fax at
            // all end inside a first row too.
            Err(Error::Truncated) => {
                decoder.truncated = true;
                return Ok(());
            }
            Err(error) => replace(decoder, reader, row_start, error)?,
        }
        decoder.next_row(sink)?;
        if finish_row(decoder, reader)? {
            return Ok(());
        }
    }
}

/// Treats a row that did not decode as damaged where the end-of-line codes
/// find its end: the reader goes back to its start, from where
/// `finish_row` looks for the next end of line, and the row is replaced
/// (ISO 32000-2 table 11).
fn replace<'a>(
    decoder: &mut Decoder<'_>,
    reader: &mut BitReader<'a>,
    row_start: BitReader<'a>,
    error: Error,
) -> Result<(), Error> {
    if !decoder.has_end_of_lines || matches!(error, Error::Stopped(_)) {
        return Err(error);
    }
    decoder.replace_damaged_row()?;
    *reader = row_start;
    Ok(())
}

/// Moves past the end of a row and says whether the block has ended.
fn finish_row(decoder: &mut Decoder<'_>, reader: &mut BitReader<'_>) -> Result<bool, Error> {
    // Without end-of-line codes, the alignment's padding and the next
    // row's leading zeros could read as one.
    if decoder.parameters.encoded_byte_align && !decoder.has_end_of_lines {
        reader.align();
    }

    let mut end_of_lines = skip_end_of_lines_and_tags(decoder, reader)?;
    let rows_done = decoder.all_rows_decoded();

    if end_of_lines == 0 && decoder.has_end_of_lines && !rows_done && !reader.at_end() {
        // What follows the row is no end of line: it is skipped to the
        // next, or, where there is none, the rows follow without them.
        if reader.skip_to_end_of_line() {
            end_of_lines = skip_end_of_lines_and_tags(decoder, reader)?;
        } else {
            decoder.has_end_of_lines = false;
        }
    }

    // PDFBOX-2778 has seven end-of-line codes in place of six.
    if decoder.parameters.end_of_block && end_of_lines >= RETURN_TO_CONTROL {
        return Ok(true);
    }

    Ok(rows_done || reader.only_zeros_left())
}

/// Moves past end-of-line codes and returns how many. In two-dimensional
/// data a return to control is six end-of-line codes each followed by a
/// tag bit of 1 (T.4 4.2.4), so tag bits between them are moved past too.
fn skip_end_of_lines_and_tags(
    decoder: &mut Decoder<'_>,
    reader: &mut BitReader<'_>,
) -> Result<usize, Error> {
    let mut end_of_lines = reader.skip_end_of_lines(usize::MAX);
    decoder.count_codes(end_of_lines)?;

    if decoder.parameters.coding != Coding::Group3TwoDimensional {
        return Ok(end_of_lines);
    }

    while end_of_lines > 0 {
        let mut next = reader.clone();
        if next.read_bit() != Ok(true) {
            break;
        }
        match next.skip_end_of_lines(usize::MAX) {
            0 => {
                // Unless it is the last tag bit of a return to control, the
                // tag bit is the next row's.
                if end_of_lines >= RETURN_TO_CONTROL {
                    *reader = next;
                }
                break;
            }
            count => {
                decoder.count_codes(count)?;
                *reader = next;
                end_of_lines = end_of_lines.saturating_add(count);
            }
        }
    }

    Ok(end_of_lines)
}
