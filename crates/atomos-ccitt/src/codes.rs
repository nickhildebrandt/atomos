// SPDX-License-Identifier: Apache-2.0
//
// From hayro-ccitt's `codes.rs` at upstream commit abc33a272 by Laurenz
// Stampfl and the hayro authors, under Apache-2.0 OR MIT (ATTRIBUTION.md);
// one code read at a time (the decoder sums the make-up codes and fuels
// each), the zero runs counted 32 bits at a time and the names are
// atomos's own.

//! The codes of T.4 and T.6 read from the bits: a run-length code
//! (T.4 4.1.1), a mode code of the two-dimensional coding (T.4 4.2.1.3.2,
//! table 4) and the end-of-line code (T.4 4.1.2: eleven zeros and a one,
//! any fill of zeros before it).

use crate::Error;
use crate::bit_reader::BitReader;
use crate::tables::{LOOKUP_BITS, LOOKUP_INVALID};

/// The zeros of an end-of-line code before its one.
const END_OF_LINE_ZEROS: u32 = 11;

/// A mode of the two-dimensional coding (T.4 4.2.1.3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mode {
    /// Pass mode: `b2` is to the left of `a1`.
    Pass,
    /// Horizontal mode: two runs follow, coded as in one dimension.
    Horizontal,
    /// Vertical mode: `a1` lies this far right of `b1` (left when
    /// negative), at most 3 either way.
    Vertical(i8),
}

impl BitReader<'_> {
    /// The run one code of `lookup` stands for: a terminating code's run
    /// is below 64, a make-up code's 64 or more.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidCode`] when the bits begin no code, having moved
    /// past the bits that could still have been one;
    /// [`Error::UnexpectedEnd`] when the data ends inside the code.
    pub(crate) fn run_code(&mut self, lookup: &[u32]) -> Result<u32, Error> {
        let index = usize::try_from(self.peek() >> (32 - LOOKUP_BITS)).unwrap_or(0);
        let entry = lookup.get(index).copied().unwrap_or(LOOKUP_INVALID);
        self.consume(entry >> 12)?;
        let run = entry & 0xFFF;
        if run == LOOKUP_INVALID {
            return Err(Error::InvalidCode);
        }
        Ok(run)
    }

    /// The next mode code (T.4 table 4).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidCode`] for six zeros or more, an extension code or
    /// an end of line, having moved past six bits;
    /// [`Error::UnexpectedEnd`] when the data ends inside the code.
    pub(crate) fn mode(&mut self) -> Result<Mode, Error> {
        let bits = self.peek();
        if bits >> 31 == 1 {
            self.consume(1)?;
            return Ok(Mode::Vertical(0));
        }
        let zeros = bits.leading_zeros();
        // The bit after the first one says right (1) or left (0).
        let offset = if bits.checked_shl(zeros + 1).unwrap_or(0) >> 31 == 1 {
            1
        } else {
            -1
        };
        let (mode, length) = match zeros {
            1 => (Mode::Vertical(offset), 3),
            2 => (Mode::Horizontal, 3),
            3 => (Mode::Pass, 4),
            4 => (Mode::Vertical(2 * offset), 6),
            5 => (Mode::Vertical(3 * offset), 7),
            _ => {
                self.consume(6)?;
                return Err(Error::InvalidCode);
            }
        };
        self.consume(length)?;
        Ok(mode)
    }

    /// Moves past at most `most` end-of-line codes that follow one
    /// another, and returns how many.
    pub(crate) fn skip_end_of_lines(&mut self, most: usize) -> usize {
        let mut count = 0;
        while count < most
            && let Some((zeros, after)) = self.zero_run()
        {
            if zeros < END_OF_LINE_ZEROS {
                break;
            }
            *self = after;
            count += 1;
        }
        count
    }

    /// Moves to the next end-of-line code, before its zeros, and says
    /// whether there was one; stays where it was when there was none.
    pub(crate) fn skip_to_end_of_line(&mut self) -> bool {
        let mut reader = self.clone();
        while let Some((zeros, after)) = reader.zero_run() {
            if zeros >= END_OF_LINE_ZEROS {
                *self = reader;
                return true;
            }
            reader = after;
        }
        false
    }

    /// Whether nothing but zeros is left: no row, whose codes each hold a
    /// one, can follow, so the padding of the last byte ends the image.
    pub(crate) fn only_zeros_left(&self) -> bool {
        self.zero_run().is_none()
    }

    /// The zeros from here to the next one, and a reader past that one;
    /// none when the data ends first.
    fn zero_run(&self) -> Option<(u32, Self)> {
        let mut reader = self.clone();
        let mut zeros: u32 = 0;
        loop {
            let leading = reader.peek().leading_zeros();
            // The bits past the data's end read as zeros, so a one among
            // the 32 at hand lies within the data.
            if leading < 32 {
                reader.consume(leading + 1).ok()?;
                return Some((zeros.saturating_add(leading), reader));
            }
            reader.consume(32).ok()?;
            zeros = zeros.saturating_add(32);
        }
    }
}
