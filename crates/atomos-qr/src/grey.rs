// SPDX-License-Identifier: Apache-2.0
//
// atomos's own, in place of rqrr 0.11.0's `ImageBuffer` and the closures
// its `PreparedImage::prepare_from_greyscale` read an image through
// (ATTRIBUTION.md).

//! An 8-bit luminance image, borrowed: a camera's frame as it is handed
//! over, rows apart by a stride.

use crate::Refused;

/// The longest side of an image read, in pixels: 32 768. Every coordinate
/// the reader computes with fits in 16 bits and its products in 64.
pub const LONGEST_SIDE: usize = 1 << 15;

/// The most pixels an image read may have: 2^25, an 8K frame of 7680 by
/// 4320 within it. The reader holds about five bytes a pixel while it
/// reads -- a label of 32 bits and the image -- so an image at the bound
/// costs about 160 MiB, where the longest side alone would admit 2^30
/// pixels and some 5 GiB.
pub const MOST_PIXELS: usize = 1 << 25;

/// An 8-bit luminance image, borrowed: `width` pixels a row, `height`
/// rows, each row's first pixel `stride` bytes after the one before's,
/// nought black and 255 white.
#[derive(Debug, Clone, Copy)]
pub struct Grey<'a> {
    /// The pixels of a row.
    width: usize,
    /// The rows.
    height: usize,
    /// The bytes from one row's start to the next's, at least `width`.
    stride: usize,
    /// Every row but the last at its stride, and the last row's pixels.
    pixels: &'a [u8],
}

impl<'a> Grey<'a> {
    /// The image of `pixels`: `height` rows of `width` pixels, each
    /// `stride` bytes after the one before. Refused where a side is
    /// nought or longer than [`LONGEST_SIDE`], where it has more than
    /// [`MOST_PIXELS`], where a row is wider than its stride, and where
    /// `pixels` ends before the last row does; bytes after it are not
    /// read.
    ///
    /// # Errors
    ///
    /// [`Refused::Empty`], [`Refused::TooLarge`],
    /// [`Refused::StrideShorterThanRow`] or
    /// [`Refused::ShortPixels`], as said.
    pub fn new(
        width: usize,
        height: usize,
        stride: usize,
        pixels: &'a [u8],
    ) -> Result<Self, Refused> {
        if width == 0 || height == 0 {
            return Err(Refused::Empty { width, height });
        }
        // Both sides are at most 2^15 once the first test holds, so their
        // product is within 2^30.
        if width > LONGEST_SIDE || height > LONGEST_SIDE || width * height > MOST_PIXELS {
            return Err(Refused::TooLarge {
                width,
                height,
                longest_side: LONGEST_SIDE,
                most_pixels: MOST_PIXELS,
            });
        }
        if stride < width {
            return Err(Refused::StrideShorterThanRow { stride, width });
        }
        // Saturating, as a stride may be any number: a need past the
        // address space is a need no slice meets.
        let needed = stride.saturating_mul(height - 1).saturating_add(width);
        if pixels.len() < needed {
            return Err(Refused::ShortPixels {
                width,
                height,
                stride,
                needed,
                given: pixels.len(),
            });
        }
        Ok(Self {
            width,
            height,
            stride,
            pixels,
        })
    }

    /// The pixels of a row.
    #[must_use]
    pub fn width(&self) -> usize {
        self.width
    }

    /// The rows.
    #[must_use]
    pub fn height(&self) -> usize {
        self.height
    }

    /// The luminances of row `y`, its `width` pixels from the left and not
    /// the stride's bytes after them; none below the image.
    pub(crate) fn row(&self, y: usize) -> &'a [u8] {
        if y >= self.height {
            return &[];
        }
        // Within the image the row ends at most at `needed`, which `new`
        // held the pixels to.
        y.checked_mul(self.stride)
            .and_then(|start| self.pixels.get(start..start.checked_add(self.width)?))
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::{Grey, LONGEST_SIDE, MOST_PIXELS};
    use crate::Refused;

    /// Verifies: REQ-QR-2. Technique: boundary, partition. Oracle: specification.
    #[test]
    fn an_image_without_pixels_is_refused_with_its_sides() {
        assert_eq!(
            Grey::new(0, 4, 4, &[0; 16]).err(),
            Some(Refused::Empty {
                width: 0,
                height: 4
            })
        );
        assert_eq!(
            Grey::new(4, 0, 4, &[0; 16]).err(),
            Some(Refused::Empty {
                width: 4,
                height: 0
            })
        );
    }

    /// Verifies: REQ-QR-2. Technique: boundary, partition. Oracle: specification.
    #[test]
    fn a_side_beyond_the_longest_is_refused() {
        let wide = Grey::new(LONGEST_SIDE + 1, 1, LONGEST_SIDE + 1, &[]).err();
        assert_eq!(
            wide,
            Some(Refused::TooLarge {
                width: LONGEST_SIDE + 1,
                height: 1,
                longest_side: LONGEST_SIDE,
                most_pixels: MOST_PIXELS
            })
        );
        let tall = Grey::new(1, LONGEST_SIDE + 1, 1, &[]).err();
        assert!(
            matches!(tall, Some(Refused::TooLarge { height, .. }) if height == LONGEST_SIDE + 1)
        );
    }

    /// Verifies: REQ-QR-2. Technique: boundary, partition. Oracle: specification.
    #[test]
    fn an_image_of_more_pixels_than_the_most_is_refused_and_one_at_it_is_not() {
        // 2^15 by 2^10 is the most; one row more is beyond it, though each
        // side is within the longest.
        let pixels = vec![0_u8; MOST_PIXELS];
        assert!(
            Grey::new(
                LONGEST_SIDE,
                MOST_PIXELS / LONGEST_SIDE,
                LONGEST_SIDE,
                &pixels
            )
            .is_ok()
        );
        let refused = Grey::new(
            LONGEST_SIDE,
            MOST_PIXELS / LONGEST_SIDE + 1,
            LONGEST_SIDE,
            &[],
        )
        .err();
        assert!(matches!(
            refused,
            Some(Refused::TooLarge { most_pixels, .. }) if most_pixels == MOST_PIXELS
        ));
    }

    /// Verifies: REQ-QR-2. Technique: boundary, partition. Oracle: specification.
    #[test]
    fn a_stride_shorter_than_a_row_is_refused() {
        assert_eq!(
            Grey::new(5, 2, 4, &[0; 10]).err(),
            Some(Refused::StrideShorterThanRow {
                stride: 4,
                width: 5
            })
        );
    }

    /// Verifies: REQ-QR-2. Technique: boundary, partition. Oracle: specification.
    #[test]
    fn pixels_ending_before_the_last_row_are_refused_with_the_need() {
        // Two rows of three at a stride of eight: the first row's eight
        // and the last row's three.
        assert_eq!(
            Grey::new(3, 2, 8, &[0; 10]).err(),
            Some(Refused::ShortPixels {
                width: 3,
                height: 2,
                stride: 8,
                needed: 11,
                given: 10
            })
        );
        assert!(Grey::new(3, 2, 8, &[0; 11]).is_ok());
    }

    /// Verifies: REQ-QR-2. Technique: boundary, partition. Oracle: specification.
    #[test]
    fn a_stride_past_the_address_space_needs_more_than_any_slice() {
        let refused = Grey::new(1, 3, usize::MAX, &[0; 4]).err();
        assert!(matches!(
            refused,
            Some(Refused::ShortPixels {
                needed: usize::MAX,
                ..
            })
        ));
    }

    /// Verifies: REQ-QR-2. Technique: boundary, partition. Oracle: specification.
    #[test]
    fn a_row_is_read_at_its_stride_without_the_padding_after_it() {
        let pixels = [1, 2, 3, 99, 4, 5, 6];
        let image = Grey::new(3, 2, 4, &pixels).expect("two rows of three at a stride of four");
        assert_eq!((image.width(), image.height()), (3, 2));
        assert_eq!(image.row(0), [1, 2, 3], "the stride's padding is no pixel");
        assert_eq!(image.row(1), [4, 5, 6]);
    }

    /// Verifies: REQ-QR-2. Technique: boundary, partition. Oracle: specification.
    #[test]
    fn a_row_below_the_image_has_no_pixels() {
        // Bytes enough for a third row: they are past the image all the same.
        let pixels = [1, 2, 3, 99, 4, 5, 6, 99, 7, 8, 9];
        let image = Grey::new(3, 2, 4, &pixels).expect("two rows of three at a stride of four");
        assert_eq!(
            image.row(2),
            [0_u8; 0],
            "the bytes past the last row are not read"
        );
        assert_eq!(image.row(usize::MAX), [0_u8; 0]);
    }
}
