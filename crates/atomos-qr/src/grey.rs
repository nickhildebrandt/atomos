// SPDX-License-Identifier: Apache-2.0
//
// atomos's own, in place of rqrr 0.11.0's `ImageBuffer` and the closures
// its `PreparedImage::prepare_from_greyscale` read an image through
// (ATTRIBUTION.md).

//! An 8-bit luminance image, borrowed: a camera's frame as it is handed
//! over, rows apart by a stride.

use crate::Error;

/// The longest side of an image read, in pixels: 32 768. Every coordinate
/// the reader computes with fits in 16 bits and its products in 64, and an
/// image holds fewer than 2^30 pixels, whose regions the reader numbers in
/// 32 bits. A camera's largest picture is well within it.
pub const LONGEST_SIDE: usize = 1 << 15;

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
    /// nought or longer than [`LONGEST_SIDE`], where a row is wider than
    /// its stride, and where `pixels` ends before the last row does; bytes
    /// after it are not read.
    ///
    /// # Errors
    ///
    /// [`Error::Empty`], [`Error::TooLarge`],
    /// [`Error::StrideShorterThanRow`] or [`Error::ShortPixels`], as said.
    pub fn new(
        width: usize,
        height: usize,
        stride: usize,
        pixels: &'a [u8],
    ) -> Result<Self, Error> {
        if width == 0 || height == 0 {
            return Err(Error::Empty { width, height });
        }
        if width > LONGEST_SIDE || height > LONGEST_SIDE {
            return Err(Error::TooLarge {
                width,
                height,
                most: LONGEST_SIDE,
            });
        }
        if stride < width {
            return Err(Error::StrideShorterThanRow { stride, width });
        }
        // Saturating, as a stride may be any number: a need past the
        // address space is a need no slice meets.
        let needed = stride.saturating_mul(height - 1).saturating_add(width);
        if pixels.len() < needed {
            return Err(Error::ShortPixels {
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

    /// The luminance of the pixel `x` from the left of row `y`; white
    /// outside the image.
    pub(crate) fn luminance(&self, x: usize, y: usize) -> u8 {
        if x >= self.width {
            return u8::MAX;
        }
        // Within the image the place is at most `needed` less one, which
        // `new` held the pixels to.
        y.checked_mul(self.stride)
            .and_then(|start| start.checked_add(x))
            .and_then(|place| self.pixels.get(place))
            .copied()
            .unwrap_or(u8::MAX)
    }
}

#[cfg(test)]
mod tests {
    use super::{Grey, LONGEST_SIDE};
    use crate::Error;

    #[test]
    fn an_image_without_pixels_is_refused_with_its_sides() {
        assert_eq!(
            Grey::new(0, 4, 4, &[0; 16]).err(),
            Some(Error::Empty {
                width: 0,
                height: 4
            })
        );
        assert_eq!(
            Grey::new(4, 0, 4, &[0; 16]).err(),
            Some(Error::Empty {
                width: 4,
                height: 0
            })
        );
    }

    #[test]
    fn a_side_beyond_the_longest_is_refused() {
        let wide = Grey::new(LONGEST_SIDE + 1, 1, LONGEST_SIDE + 1, &[]).err();
        assert_eq!(
            wide,
            Some(Error::TooLarge {
                width: LONGEST_SIDE + 1,
                height: 1,
                most: LONGEST_SIDE
            })
        );
        let tall = Grey::new(1, LONGEST_SIDE + 1, 1, &[]).err();
        assert!(matches!(tall, Some(Error::TooLarge { height, .. }) if height == LONGEST_SIDE + 1));
    }

    #[test]
    fn a_stride_shorter_than_a_row_is_refused() {
        assert_eq!(
            Grey::new(5, 2, 4, &[0; 10]).err(),
            Some(Error::StrideShorterThanRow {
                stride: 4,
                width: 5
            })
        );
    }

    #[test]
    fn pixels_ending_before_the_last_row_are_refused_with_the_need() {
        // Two rows of three at a stride of eight: the first row's eight
        // and the last row's three.
        assert_eq!(
            Grey::new(3, 2, 8, &[0; 10]).err(),
            Some(Error::ShortPixels {
                width: 3,
                height: 2,
                stride: 8,
                needed: 11,
                given: 10
            })
        );
        assert!(Grey::new(3, 2, 8, &[0; 11]).is_ok());
    }

    #[test]
    fn a_stride_past_the_address_space_needs_more_than_any_slice() {
        let refused = Grey::new(1, 3, usize::MAX, &[0; 4]).err();
        assert!(matches!(
            refused,
            Some(Error::ShortPixels {
                needed: usize::MAX,
                ..
            })
        ));
    }

    #[test]
    fn a_pixel_is_read_at_its_row_and_stride() {
        let pixels = [1, 2, 3, 99, 4, 5, 6];
        let image = Grey::new(3, 2, 4, &pixels).expect("two rows of three at a stride of four");
        assert_eq!((image.width(), image.height()), (3, 2));
        assert_eq!(image.luminance(0, 0), 1);
        assert_eq!(image.luminance(2, 1), 6);
    }

    #[test]
    fn a_place_outside_the_image_reads_as_white() {
        let pixels = [1, 2, 3, 99, 4, 5, 6];
        let image = Grey::new(3, 2, 4, &pixels).expect("two rows of three at a stride of four");
        assert_eq!(
            image.luminance(3, 0),
            u8::MAX,
            "the stride's padding is no pixel"
        );
        assert_eq!(image.luminance(0, 2), u8::MAX);
        assert_eq!(image.luminance(0, usize::MAX), u8::MAX);
    }
}
