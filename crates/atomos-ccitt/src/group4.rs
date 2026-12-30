// SPDX-License-Identifier: Apache-2.0
//
// From hayro-ccitt's `group4.rs` at upstream commit abc33a272 by Laurenz
// Stampfl and the hayro authors, under Apache-2.0 OR MIT (ATTRIBUTION.md);
// the fuel and the names are atomos's own.

//! T.6's Group 4 coding: every row in two dimensions against the row
//! before it, the first against an imaginary white row (T.6 2.2), and the
//! end of facsimile block (EOFB, two end-of-line codes) that ends it
//! (T.6 2.4).

use crate::bit_reader::BitReader;
use crate::decoder::Decoder;
use crate::{Error, RowSink};

/// The end-of-line codes of an end of facsimile block (T.6 2.4).
const END_OF_BLOCK: usize = 2;

/// Decodes the rows of Group 4 data into `sink`. Data that ends inside a
/// row ends the image: the row is given, filled white, and the decode
/// ends without an error.
///
/// # Errors
///
/// [`Error::InvalidCode`] where a row holds a pattern that is no code,
/// after the row decoded so far is given, filled white; [`Error::Stopped`]
/// when the budget stops the decode.
pub(crate) fn decode(
    decoder: &mut Decoder<'_>,
    reader: &mut BitReader<'_>,
    sink: &mut dyn RowSink,
) -> Result<(), Error> {
    loop {
        // PDF allows end-of-line codes here; with an end of block, no more
        // than its two are read, as the data after it can look like one.
        let most = if decoder.parameters.end_of_block {
            END_OF_BLOCK
        } else {
            usize::MAX
        };
        let end_of_lines = reader.skip_end_of_lines(most);
        decoder.count_codes(end_of_lines)?;

        if decoder.parameters.end_of_block && end_of_lines >= END_OF_BLOCK {
            return Ok(());
        }
        if decoder.all_rows_decoded() || reader.only_zeros_left() {
            return Ok(());
        }

        decoder.begin_row()?;
        if let Err(error) = decoder.two_dimensional_row(reader) {
            if matches!(error, Error::Stopped(_)) {
                return Err(error);
            }
            if decoder.decoded > 0 {
                decoder.fill_row_white();
                decoder.next_row(sink)?;
            }
            if error == Error::Truncated {
                decoder.truncated = true;
                return Ok(());
            }
            return Err(error);
        }
        decoder.next_row(sink)?;

        if decoder.parameters.encoded_byte_align {
            reader.align();
        }
    }
}
