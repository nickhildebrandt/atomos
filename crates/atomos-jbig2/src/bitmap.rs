// SPDX-License-Identifier: Apache-2.0
//
// From hayro-jbig2's `bitmap.rs` at upstream commit abc33a272 by Laurenz
// Stampfl and the hayro authors, under Apache-2.0 OR MIT (ATTRIBUTION.md);
// the reservation each bitmap holds, the combination's fuel and its
// checked arithmetic are atomos's own.

//! The bitmaps of T.88 section 4.2: rows of 32-bit words, the first pixel
//! of a word in its most significant bit, 1 black.

use std::ops::Range;

use atomos_budget::{Budget, Reservation};

use crate::decode::CombinationOperator;
use crate::error::Error;
use crate::fuel::{self, Fuel};

/// The word a row is made of.
pub(crate) type Word = u32;

/// The pixels of a word.
pub(crate) const WORD_BITS: u32 = Word::BITS;

/// The shift of a word's first pixel.
pub(crate) const WORD_SHIFT: u32 = WORD_BITS - 1;

/// The widest and highest bitmap: pixel coordinates plus offsets stay
/// within `i32`.
pub(crate) const MAX_DIMENSION: u32 = 1 << 22;

/// A bitmap, its words reserved from the decode's budget for as long as
/// it lives.
#[derive(Debug)]
pub(crate) struct Bitmap {
    /// The pixels of a row.
    pub(crate) width: u32,
    /// The rows.
    pub(crate) height: u32,
    /// The words of a row.
    pub(crate) stride: u32,
    /// The rows, one after another.
    pub(crate) data: Vec<Word>,
    /// Where the bitmap's left edge lies on the page.
    pub(crate) x_location: i32,
    /// Where the bitmap's top edge lies on the page.
    pub(crate) y_location: i32,
    /// The bytes of `data`, held of the budget.
    pub(crate) reservation: Reservation,
}

impl Bitmap {
    /// A bitmap of `width` by `height` white pixels at the page's origin.
    ///
    /// # Errors
    ///
    /// [`Error::BitmapTooLarge`] past 2^22 pixels a side;
    /// [`Error::Stopped`] when the budget refuses its words.
    pub(crate) fn new(width: u32, height: u32, budget: &Budget) -> Result<Self, Error> {
        Self::new_with(width, height, 0, 0, false, budget)
    }

    /// A bitmap of `width` by `height` pixels of `default_pixel` (true
    /// black) at the given place on the page, its words reserved before
    /// they are allocated.
    ///
    /// # Errors
    ///
    /// [`Error::BitmapTooLarge`] past 2^22 pixels a side;
    /// [`Error::Stopped`] when the budget refuses its words.
    pub(crate) fn new_with(
        width: u32,
        height: u32,
        x_location: i32,
        y_location: i32,
        default_pixel: bool,
        budget: &Budget,
    ) -> Result<Self, Error> {
        check_size(width, height)?;

        let stride = width.div_ceil(WORD_BITS);
        let words = u64::from(stride) * u64::from(height);
        let reservation = budget.reserve(words * u64::from(Word::BITS / u8::BITS))?;
        // The budget granted `words` words, so they fit the address space.
        let len = usize::try_from(words).map_err(|_| Error::BitmapTooLarge)?;
        let default_word: Word = if default_pixel { !0 } else { 0 };
        let mut bitmap = Self {
            width,
            height,
            stride,
            data: vec![default_word; len],
            x_location,
            y_location,
            reservation,
        };

        if default_pixel {
            bitmap.clear_padding();
        }

        Ok(bitmap)
    }

    /// The index of the word of row `y` that holds column `x`.
    fn word_index(&self, x: u32, y: u32) -> usize {
        // Both are below the bitmap's size, whose words fit the address
        // space, and so does the index.
        y as usize * self.stride as usize + (x / WORD_BITS) as usize
    }

    /// The pixel at `x`, `y`, 1 black; 0 outside the bitmap.
    pub(crate) fn get_pixel(&self, x: u32, y: u32) -> u8 {
        if x >= self.width || y >= self.height {
            return 0;
        }

        let bit = WORD_SHIFT - (x % WORD_BITS);
        self.data
            .get(self.word_index(x, y))
            .map_or(0, |word| u8::from((word >> bit) & 1 != 0))
    }

    /// Sets the pixel at `x`, `y` black where `value` is 1; nothing
    /// outside the bitmap.
    pub(crate) fn set_pixel(&mut self, x: u32, y: u32, value: u8) {
        if x >= self.width {
            return;
        }

        let bit = WORD_SHIFT - (x % WORD_BITS);
        // A row past the last lies past the words.
        let index = (y as usize)
            .saturating_mul(self.stride as usize)
            .saturating_add((x / WORD_BITS) as usize);
        if let Some(word) = self.data.get_mut(index) {
            *word |= Word::from(value & 1) << bit;
        }
    }

    /// The word `word` of row `row`; 0 outside the bitmap.
    pub(crate) fn get_word(&self, row: u32, word: u32) -> Word {
        if row >= self.height || word >= self.stride {
            return 0;
        }

        self.data
            .get(row as usize * self.stride as usize + word as usize)
            .copied()
            .unwrap_or(0)
    }

    /// Combines `other`, placed with its top left pixel at `x`, `y` of
    /// this bitmap, into this bitmap with `operator` (T.88 section
    /// 6.2.5.7's and 7.4.8.4's combination operators); what lies outside
    /// is cut off. Charges the work of the words it combines.
    ///
    /// # Errors
    ///
    /// [`Error::Stopped`] when the budget refuses the work.
    pub(crate) fn combine(
        &mut self,
        other: &Self,
        x: i32,
        y: i32,
        operator: CombinationOperator,
        budget: &Fuel<'_>,
    ) -> Result<(), Error> {
        // Each is clamped to between 0 and a bitmap's width or height, so
        // each conversion holds.
        let within =
            |value: i64, limit: u32| u32::try_from(value.clamp(0, i64::from(limit))).unwrap_or(0);
        let x_start = within(i64::from(x), self.width);
        let x_end = within(i64::from(x) + i64::from(other.width), self.width);
        let y_start = within(-i64::from(y), other.height);
        let y_end = within(i64::from(self.height) - i64::from(y), other.height);

        if x_start >= x_end || y_start >= y_end {
            return Ok(());
        }

        budget.charge(fuel::words(x_end - x_start, y_end - y_start))?;

        let columns = x_start..x_end;
        let rows = y_start..y_end;
        match operator {
            CombinationOperator::Or => self.combine_with(other, x, y, columns, rows, |d, s| d | s),
            CombinationOperator::And => self.combine_with(other, x, y, columns, rows, |d, s| d & s),
            CombinationOperator::Xor => self.combine_with(other, x, y, columns, rows, |d, s| d ^ s),
            CombinationOperator::Xnor => {
                self.combine_with(other, x, y, columns, rows, |d, s| !(d ^ s));
            }
            CombinationOperator::Replace => {
                self.combine_with(other, x, y, columns, rows, |_, s| s);
            }
        }

        Ok(())
    }

    /// Combines the rows `source_rows` of `other` into the columns
    /// `columns` of this bitmap, `other` placed at `x`, `y`, word by
    /// word.
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_possible_wrap,
        reason = "a word index of a row fits i64, and a shifted pair of words is cut to the word it holds"
    )]
    fn combine_with(
        &mut self,
        other: &Self,
        x: i32,
        y: i32,
        columns: Range<u32>,
        source_rows: Range<u32>,
        operator: impl Fn(Word, Word) -> Word,
    ) {
        let first_word = (columns.start / WORD_BITS) as usize;
        let last_word = ((columns.end - 1) / WORD_BITS) as usize;
        let first_mask = Word::MAX >> (columns.start % WORD_BITS);
        // `last_word` is the word of `columns.end - 1`, so the shift is 1
        // to 32 bits.
        let last_mask =
            !(Word::MAX.unbounded_shr(columns.end - (columns.end - 1) / WORD_BITS * WORD_BITS));
        let word_offset = i64::from(x).div_euclid(i64::from(WORD_BITS));
        // A remainder of a division by 32.
        let shift = u32::try_from(i64::from(x).rem_euclid(i64::from(WORD_BITS))).unwrap_or(0);
        let destination_y = i64::from(y) + i64::from(source_rows.start);
        let stride = self.stride as usize;
        let source_stride = other.stride as usize;
        // The destination row lies within this bitmap: the rows were cut
        // to it.
        let start = usize::try_from(destination_y)
            .unwrap_or(usize::MAX)
            .saturating_mul(stride);
        let destination_rows = self
            .data
            .get_mut(start..)
            .unwrap_or_default()
            .chunks_exact_mut(stride);
        let source_rows_data = other
            .data
            .get(source_rows.start as usize * source_stride..)
            .unwrap_or_default()
            .chunks_exact(source_stride);
        let apply =
            |d: &mut Word, s: Word, mask: Word| *d = (*d & !mask) | (operator(*d, s) & mask);
        let count = (source_rows.end - source_rows.start) as usize;

        for (destination_row, source_row) in destination_rows.zip(source_rows_data).take(count) {
            let word = |i: i64| {
                usize::try_from(i)
                    .ok()
                    .and_then(|i| source_row.get(i))
                    .map_or(0, |&word| u64::from(word))
            };
            let aligned = |w: usize| {
                let j = w as i64 - word_offset;
                (((word(j - 1) << WORD_BITS) | word(j)) >> shift) as Word
            };

            // The columns lie within the row: its words from the first to
            // the last, the first and the last masked to the columns.
            let words = destination_row
                .iter_mut()
                .enumerate()
                .take(last_word + 1)
                .skip(first_word);
            for (index, destination) in words {
                let mut mask = Word::MAX;
                if index == first_word {
                    mask &= first_mask;
                }
                if index == last_word {
                    mask &= last_mask;
                }
                apply(destination, aligned(index), mask);
            }
        }
    }

    /// Clears row `row` and every row below it.
    pub(crate) fn clear_rows_from(&mut self, row: usize) {
        let start = row.saturating_mul(self.stride as usize);
        for word in self.data.iter_mut().skip(start) {
            *word = 0;
        }
    }

    /// Clears the bits past the width in each row's last word.
    pub(crate) fn clear_padding(&mut self) {
        let trailing = self.width % WORD_BITS;
        if trailing == 0 {
            return;
        }

        // A width that is no multiple of 32 is at least 1, so each row has
        // a word at least.
        let stride = self.stride as usize;
        let mask: Word = !0 << (WORD_BITS - trailing);
        for last in self.data.iter_mut().skip(stride - 1).step_by(stride) {
            *last &= mask;
        }
    }
}

/// Refuses a bitmap wider or higher than [`MAX_DIMENSION`].
///
/// # Errors
///
/// [`Error::BitmapTooLarge`] when it is.
pub(crate) fn check_size(width: u32, height: u32) -> Result<(), Error> {
    if width > MAX_DIMENSION || height > MAX_DIMENSION {
        return Err(Error::BitmapTooLarge);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use atomos_budget::{Budget, Limits, Resource};

    use super::Bitmap;
    use crate::decode::CombinationOperator;
    use crate::error::Error;
    use crate::fuel::Fuel;

    /// Verifies: REQ-PDF-20. Technique: boundary. Oracle: specification.
    /// (A bitmap placed at the largest offsets, past every edge: T.88
    /// section 6.2.5.7 cuts off what lies outside, so the page stays white.)
    #[test]
    fn a_bitmap_placed_far_outside_changes_nothing() {
        let budget = Budget::new(Limits::UNLIMITED);
        let fuel = Fuel::new(&budget);
        let mut page = Bitmap::new(8, 8, &fuel).expect("a page");
        let region = Bitmap::new_with(8, 8, 0, 0, true, &fuel).expect("a region");
        for (x, y) in [
            (i32::MAX - 1, 0),
            (0, i32::MAX - 1),
            (i32::MIN, 0),
            (0, i32::MIN),
        ] {
            assert_eq!(
                page.combine(&region, x, y, CombinationOperator::Or, &fuel),
                Ok(())
            );
        }
        assert!(page.data.iter().all(|&word| word == 0));
        assert_eq!(page.get_pixel(8, 0), 0);
        page.set_pixel(0, 8, 1);
        page.set_pixel(8, 0, 1);
        page.set_pixel(u32::MAX, u32::MAX, 1);
        assert!(
            page.data.iter().all(|&word| word == 0),
            "nothing set outside"
        );
        assert_eq!(page.get_word(8, 0), 0);
        assert_eq!(page.get_word(0, 1), 0);
        page.set_pixel(7, 7, 1);
        assert_eq!(page.get_pixel(7, 7), 1);
    }

    /// Verifies: REQ-PDF-24. Technique: boundary. Oracle: specification.
    /// (A black bitmap of 32, 33 and 64 pixels a row: the bits past its
    /// width are 0 in each row's last word, and a width of whole words has
    /// none.)
    #[test]
    fn a_black_bitmap_has_no_bit_past_its_width() {
        let budget = Budget::new(Limits::UNLIMITED);
        for (width, words) in [
            (32, vec![0xFFFF_FFFF; 2]),
            (33, vec![0xFFFF_FFFF, 0x8000_0000, 0xFFFF_FFFF, 0x8000_0000]),
            (64, vec![0xFFFF_FFFF; 4]),
        ] {
            let bitmap = Bitmap::new_with(width, 2, 0, 0, true, &budget).expect("a bitmap");
            assert_eq!(bitmap.data, words, "{width} pixels a row");
        }
    }

    /// Verifies: REQ-PDF-17. Technique: boundary. Oracle: specification.
    /// (The words of a bitmap exactly, and one byte fewer; a side past
    /// 2^22: the words are reserved before the allocation and given back
    /// when the bitmap is dropped.)
    #[test]
    fn a_bitmap_reserves_its_words_before_it_is_allocated() {
        // 33 pixels take two words a row: 8 bytes, 5 rows.
        let budget = Budget::new(Limits {
            bytes: 40,
            work: u64::MAX,
        });
        let bitmap = Bitmap::new_with(33, 5, 0, 0, true, &budget).expect("40 bytes");
        assert_eq!(budget.drawn(Resource::Bytes), 40);
        assert_eq!(bitmap.data[1], 0x8000_0000);
        assert!(matches!(Bitmap::new(1, 1, &budget), Err(Error::Stopped(_))));
        drop(bitmap);
        assert_eq!(budget.drawn(Resource::Bytes), 0);
        assert!(matches!(
            Bitmap::new(33, 6, &budget),
            Err(Error::Stopped(_))
        ));
        assert!(matches!(
            Bitmap::new((1 << 22) + 1, 1, &budget),
            Err(Error::BitmapTooLarge)
        ));
        assert!(matches!(
            Bitmap::new(1, (1 << 22) + 1, &budget),
            Err(Error::BitmapTooLarge)
        ));
    }
}
