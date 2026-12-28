// SPDX-License-Identifier: Apache-2.0

//! A line of a page compressed as both formats compress it (PWG 5102.4
//! section 4.4; Apple Raster as CUPS's `raster-stream.c` writes it): a
//! count of the times the line repeats, then its pixels in runs -- 1 to
//! 128 equal pixels as the count less one and the pixel, 2 to 128 unequal
//! ones as 257 less the count and the pixels. A pixel is the whole of its
//! samples, a byte of eight pixels where a pixel is one bit.
//!
//! The runs are found greedily, as the standard's own samples (sections
//! 4.4.1 to 4.4.3) have them, which this writes byte for byte: two equal
//! pixels begin a run of equals, the unequal ones before them a run of
//! their own, and a single pixel left over is a run of one.
//! Apple Raster's code 128, "the rest of the line is white", which PWG
//! Raster does not define, is never written.

/// The most pixels a run holds, of either kind.
pub(crate) const RUN_LIMIT: usize = 128;

/// The most times one count says a line is written.
pub(crate) const REPEAT_LIMIT: usize = 256;

/// `line`, of pixels `pixel` bytes long, written `repeats` times
/// (1 to [`REPEAT_LIMIT`]), appended to `written` compressed.
pub(crate) fn compressed(line: &[u8], pixel: usize, repeats: usize, written: &mut Vec<u8>) {
    written.push(count(repeats - 1));
    let pixels = line.len() / pixel;
    let at_pixel = |index: usize| &line[index * pixel..(index + 1) * pixel];
    let mut at = 0;
    while at < pixels {
        // The pairs of neighbours from `at` on, as far as a run may reach.
        let pairs = (at..pixels - 1).take(RUN_LIMIT);
        let equal = pairs
            .clone()
            .take(RUN_LIMIT - 1)
            .take_while(|&index| at_pixel(index) == at_pixel(index + 1))
            .count();
        let unequal = pairs
            .take_while(|&index| at_pixel(index) != at_pixel(index + 1))
            .count();
        // Unequal pixels run up to the first of two equal ones, the last
        // pixel of the line among them where they reach it.
        let literal = if at + unequal + 1 == pixels {
            unequal + 1
        } else {
            unequal
        }
        .min(RUN_LIMIT);
        if literal < 2 {
            let run = equal + 1;
            written.push(count(run - 1));
            written.extend_from_slice(at_pixel(at));
            at += run;
        } else {
            written.push(count(257 - literal));
            written.extend_from_slice(&line[at * pixel..(at + literal) * pixel]);
            at += literal;
        }
    }
}

/// A count of 0 to 255 as its byte; every count the runs and repeats make
/// is within it.
fn count(value: usize) -> u8 {
    u8::try_from(value).unwrap_or(u8::MAX)
}

#[cfg(test)]
mod tests {
    //! The runs at their limits, as section 4.4 bounds them.

    use super::{RUN_LIMIT, compressed};

    /// `line` of one-byte pixels compressed once.
    fn of(line: &[u8]) -> Vec<u8> {
        let mut written = Vec::new();
        compressed(line, 1, 1, &mut written);
        written
    }

    #[test]
    fn a_single_pixel_is_a_run_of_one() {
        assert_eq!(of(&[7]), [0, 0, 7]);
    }

    #[test]
    fn a_pixel_after_unequal_ones_ends_their_run() {
        assert_eq!(of(&[1, 2, 3]), [0, 254, 1, 2, 3]);
    }

    #[test]
    fn one_unequal_pixel_before_two_equal_ones_is_a_run_of_one() {
        assert_eq!(of(&[1, 2, 2]), [0, 0, 1, 1, 2]);
    }

    #[test]
    fn unequal_pixels_end_where_two_equal_ones_begin() {
        assert_eq!(of(&[1, 2, 3, 3]), [0, 255, 1, 2, 1, 3]);
    }

    #[test]
    fn one_hundred_and_twenty_eight_equal_pixels_are_one_run_and_the_next_begins_another() {
        assert_eq!(of(&[9; RUN_LIMIT]), [0, 127, 9]);
        assert_eq!(of(&[9; RUN_LIMIT + 1]), [0, 127, 9, 0, 9]);
    }

    #[test]
    fn one_hundred_and_twenty_eight_unequal_pixels_are_one_run_and_the_next_begins_another() {
        let line: Vec<u8> = (0..=255).cycle().step_by(2).take(RUN_LIMIT + 1).collect();
        let written = of(&line);
        assert_eq!(written[..2], [0, 129]);
        assert_eq!(written[2..130], line[..RUN_LIMIT]);
        assert_eq!(written[130..], [0, line[RUN_LIMIT]]);
    }

    #[test]
    fn a_line_repeated_says_its_count_less_one() {
        let mut written = Vec::new();
        compressed(&[5, 5, 5, 5, 5, 5], 3, 256, &mut written);
        assert_eq!(written, [255, 1, 5, 5, 5]);
    }
}
