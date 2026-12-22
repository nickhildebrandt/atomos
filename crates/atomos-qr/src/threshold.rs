// SPDX-License-Identifier: Apache-2.0
//
// From rqrr 0.11.0's `PreparedImage::prepare` by WanzenBug, under the MIT
// licence, and quirc's `threshold` by Daniel Beer, under the ISC licence,
// whose notices are in this crate's ATTRIBUTION.md: the algorithm is
// theirs; the sums held in 64 bits are atomos's own.

//! The image made black and white by an adaptive threshold: each pixel
//! compared with a moving average of the pixels before it along its row,
//! run in both directions, so that a shadow or a gradient across a symbol
//! does not swallow its modules.

use crate::grey::Grey;
use crate::raster::Raster;

/// How far below the local average, in per cent, a pixel must be to be
/// black.
const MARGIN: u64 = 5;

/// The raster of `image`: a pixel black where it is more than [`MARGIN`]
/// per cent darker than the average around it along its row.
///
/// The average is an exponential moving one over about an eighth of the
/// row's width, run once from the left and once from the right -- the two
/// directions swapped from row to row, and each run carried on into the
/// next row -- and the two runs added, so that the average at a pixel
/// weighs its neighbours on both sides alike.
pub(crate) fn binarised(image: &Grey<'_>) -> Raster {
    let (width, height) = (image.width(), image.height());
    // The width is at most 2^15, so every sum below fits in 64 bits:
    // an average is at most 255 times the window.
    let window = u64::try_from((width / 8).max(1)).unwrap_or(u64::MAX);
    // The two runs' averages, each carried on from row to row.
    let mut first: u64 = 0;
    let mut second: u64 = 0;
    let mut sums = vec![0_u64; width];
    let mut dark = vec![false; width.saturating_mul(height)];
    for (y, row) in dark.chunks_mut(width).enumerate() {
        sums.fill(0);
        for x in 0..width {
            let mirrored = width - 1 - x;
            // The first run from the right in even rows, the second from
            // the left; the other way round in odd ones.
            let (first_place, second_place) = if y % 2 == 0 {
                (mirrored, x)
            } else {
                (x, mirrored)
            };
            first = first * (window - 1) / window + u64::from(image.luminance(first_place, y));
            second = second * (window - 1) / window + u64::from(image.luminance(second_place, y));
            // Both places are below the width, the sums' length.
            sums[first_place] += first;
            sums[second_place] += second;
        }
        for (x, (sum, place)) in sums.iter().zip(row).enumerate() {
            // Each run's average is its sum over the window; the two are
            // halved, and the pixel is held to (100 - MARGIN) per cent.
            *place = u64::from(image.luminance(x, y)) < sum * (100 - MARGIN) / (200 * window);
        }
    }
    Raster::new(width, height, |x, y| {
        dark.get(y * width + x).copied().unwrap_or(false)
    })
}

#[cfg(test)]
mod tests {
    use super::binarised;
    use crate::grey::Grey;
    use crate::raster::Pixel;

    fn shown(width: usize, height: usize, pixels: &[u8]) -> Vec<String> {
        let image = Grey::new(width, height, width, pixels).expect("a whole image");
        let raster = binarised(&image);
        (0..height)
            .map(|y| {
                (0..width)
                    .map(|x| {
                        if raster.pixel(x, y) == Pixel::Black {
                            '#'
                        } else {
                            '.'
                        }
                    })
                    .collect()
            })
            .collect()
    }

    #[test]
    fn a_flat_image_is_all_white() {
        assert_eq!(shown(4, 2, &[128; 8]), ["....", "...."]);
        assert_eq!(
            shown(3, 1, &[0; 3]),
            ["..."],
            "black on black is no darker than its average"
        );
    }

    #[test]
    fn a_dark_pixel_among_light_ones_is_black_in_either_row_direction() {
        let mut pixels = vec![200; 16 * 2];
        pixels[5] = 20;
        pixels[16 + 9] = 20;
        assert_eq!(
            shown(16, 2, &pixels),
            [".....#..........", ".........#......"]
        );
    }

    #[test]
    fn a_gradient_without_marks_stays_white_and_a_mark_on_it_is_found() {
        // Light from 250 at the left to 130 at the right, a mark of half
        // the local light at column 30.
        let width = 40;
        let mut pixels: Vec<u8> = (0..width)
            .map(|x| u8::try_from(250 - 3 * x).expect("a luminance"))
            .collect();
        assert_eq!(shown(width, 1, &pixels), [".".repeat(width)]);
        pixels[30] /= 2;
        let mut expected = ".".repeat(width);
        expected.replace_range(30..31, "#");
        assert_eq!(shown(width, 1, &pixels), [expected]);
    }
}
