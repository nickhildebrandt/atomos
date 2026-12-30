// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The block threshold is `ZXing`'s `HybridBinarizer`'s design (the `ZXing`
//! authors, as of commit 5c99cfafcd2969632355731fc1c29e9de383b862;
//! ATTRIBUTION.md), written anew here: the blocks of eight pixels, their
//! black points, the low-contrast block's point taken from its neighbours
//! and the threshold of five by five blocks. It replaces the threshold rqrr
//! and quirc keep -- a moving average along each row, a pixel black 5 per
//! cent below it -- which measurement 0331 found reads fewer symbols of
//! real photographs (155 against 175 of 236), fewer of the seeded corpus
//! (245 against 264 of 340), and loses symbols whose rows run long in one
//! colour (38 of 448 not read, 58 more read only by correcting codewords),
//! at more than twice the time. The midpoint, the reader's second
//! threshold, is atomos's own, after rqrr issue 57.
//!
//! The image made black and white by a threshold that adapts to its
//! surroundings in both directions: the image cut into blocks of eight by
//! eight pixels, each block's black point found, and each pixel held to
//! the mean of the black points of the five by five blocks around its own,
//! so that a shadow or a gradient across a symbol does not swallow its
//! modules, and a module's row of one colour is judged against the rows
//! above and below it -- or held to the midpoint of those blocks' darkest
//! and lightest pixel, which a dark surround does not pull down, and which
//! keeps a module of two or three pixels blurred into its neighbours
//! (measurement 0331).

use crate::grey::Grey;
use crate::raster::Raster;

/// The side of a block, in pixels.
const BLOCK: usize = 8;

/// How many blocks a side the threshold of a block averages over: its
/// own and two each way.
const NEIGHBOURHOOD: usize = 5;

/// The least spread of a block's luminances, from its darkest pixel to its
/// lightest, that makes it hold an edge; a block of less is one colour.
const LEAST_CONTRAST: u32 = 24;

/// How a pixel's threshold is taken from the five by five blocks around
/// its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Threshold {
    /// The mean of their black points (`ZXing`'s `HybridBinarizer`).
    Block,
    /// The midpoint between their darkest and their lightest pixel, where
    /// they hold an edge -- a spread above [`LEAST_CONTRAST`] --, and
    /// elsewhere as [`Threshold::Block`] takes it (rqrr issue 57: a mean
    /// falls below the midpoint where much of the neighbourhood is dark,
    /// and a module drawn in two or three pixels, blurred into its
    /// neighbours, is lost below it).
    Midpoint,
}

/// The raster of `image`: a pixel black where it is darker than the
/// `threshold` of its surroundings -- or, where `inverted`, lighter, the
/// image's luminance read reversed (section 5.2), so that a symbol light
/// on dark is found as one dark on light.
///
/// A block's black point is the mean of its pixels where they hold an
/// edge. A block of one colour has none of its own: it is taken as half
/// its darkest pixel -- light, below which nothing of it is black -- but
/// where its upper and left neighbours' points lie above its darkest pixel,
/// as theirs (a dark module larger than a block, inside a symbol), weighed
/// one, two and one. A pixel is black below the mean of the points of the
/// five by five blocks around its own, or below their midpoint, the
/// neighbourhood held inside the image. Blocks at the right and bottom edge
/// are shifted inward to a whole block where the image has one.
pub(crate) fn binarised(image: &Grey<'_>, inverted: bool, threshold: Threshold) -> Raster {
    let (width, height) = (image.width(), image.height());
    let luminance = |x: usize, y: usize| {
        let value = image.luminance(x, y);
        u32::from(if inverted { u8::MAX - value } else { value })
    };
    let columns = width.div_ceil(BLOCK);
    let rows = height.div_ceil(BLOCK);
    let mut extremes = vec![(0, 0); columns * rows];
    let black_points = black_points(columns, rows, |row, column| {
        let (left, top) = (origin(column, width), origin(row, height));
        let (mut sum, mut darkest, mut lightest, mut count) = (0, u32::MAX, 0, 0);
        for y in top..(top + BLOCK).min(height) {
            for x in left..(left + BLOCK).min(width) {
                let value = luminance(x, y);
                sum += value;
                darkest = darkest.min(value);
                lightest = lightest.max(value);
                count += 1;
            }
        }
        // The block's place is below the rows times the columns.
        extremes[row * columns + column] = (darkest, lightest);
        // A block holds at least one pixel: its origin is inside the image.
        (sum / count.max(1), darkest, lightest)
    });
    let mut dark = vec![false; width.saturating_mul(height)];
    for row in 0..rows {
        let top = origin(row, height);
        let first_row = row
            .saturating_sub(2)
            .min(rows.saturating_sub(NEIGHBOURHOOD));
        for column in 0..columns {
            let left = origin(column, width);
            let first_column = column
                .saturating_sub(2)
                .min(columns.saturating_sub(NEIGHBOURHOOD));
            let (mut sum, mut count, mut darkest, mut lightest) = (0, 0, u32::MAX, 0);
            for neighbour_row in first_row..(first_row + NEIGHBOURHOOD).min(rows) {
                for neighbour_column in first_column..(first_column + NEIGHBOURHOOD).min(columns) {
                    let place = neighbour_row * columns + neighbour_column;
                    sum += black_points[place];
                    count += 1;
                    let (low, high) = extremes[place];
                    darkest = darkest.min(low);
                    lightest = lightest.max(high);
                }
            }
            let level = match threshold {
                Threshold::Midpoint if lightest.saturating_sub(darkest) > LEAST_CONTRAST => {
                    u32::midpoint(darkest, lightest)
                }
                Threshold::Block | Threshold::Midpoint => sum / count.max(1),
            };
            for y in top..(top + BLOCK).min(height) {
                for x in left..(left + BLOCK).min(width) {
                    // Inside the image: the place is below its pixels. A
                    // pixel of two blocks -- the last one along a side
                    // shifted inward -- is dark where either block finds it
                    // so, as ZXing sets it.
                    if luminance(x, y) < level {
                        dark[y * width + x] = true;
                    }
                }
            }
        }
    }
    Raster::new(width, height, |x, y| {
        dark.get(y * width + x).copied().unwrap_or(false)
    })
}

/// The first pixel of the block `index` along a side of `length` pixels:
/// a whole block from the edge where the side holds one.
fn origin(index: usize, length: usize) -> usize {
    (index * BLOCK).min(length.saturating_sub(BLOCK))
}

/// The black point of each of `rows` by `columns` blocks, row after row,
/// from each block's mean, darkest and lightest luminance, which `measured`
/// gives by its row and column.
fn black_points(
    columns: usize,
    rows: usize,
    mut measured: impl FnMut(usize, usize) -> (u32, u32, u32),
) -> Vec<u32> {
    let mut points = vec![0; columns * rows];
    for row in 0..rows {
        for column in 0..columns {
            let (mean, darkest, lightest) = measured(row, column);
            let point = if lightest - darkest > LEAST_CONTRAST {
                mean
            } else if row > 0 && column > 0 {
                let neighbours = (points[(row - 1) * columns + column]
                    + 2 * points[row * columns + column - 1]
                    + points[(row - 1) * columns + column - 1])
                    / 4;
                if darkest < neighbours {
                    neighbours
                } else {
                    darkest / 2
                }
            } else {
                darkest / 2
            };
            points[row * columns + column] = point;
        }
    }
    points
}

#[cfg(test)]
mod tests {
    use super::{Threshold, binarised};
    use crate::grey::Grey;
    use crate::raster::Pixel;

    fn shown(width: usize, height: usize, pixels: &[u8]) -> Vec<String> {
        shown_as(width, height, pixels, false)
    }

    fn shown_as(width: usize, height: usize, pixels: &[u8], inverted: bool) -> Vec<String> {
        shown_by(width, height, pixels, inverted, Threshold::Block)
    }

    fn shown_by(
        width: usize,
        height: usize,
        pixels: &[u8],
        inverted: bool,
        threshold: Threshold,
    ) -> Vec<String> {
        let image = Grey::new(width, height, width, pixels).expect("a whole image");
        let raster = binarised(&image, inverted, threshold);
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

    /// Verifies: REQ-QR-4, REQ-QR-8. Technique: partition. Oracle: specification.
    #[test]
    fn a_flat_image_is_all_white() {
        assert_eq!(shown(4, 2, &[128; 8]), ["....", "...."]);
        assert_eq!(
            shown(3, 1, &[0; 3]),
            ["..."],
            "black on black is no darker than its black point"
        );
    }

    /// Verifies: REQ-QR-4, REQ-QR-8. Technique: partition. Oracle: specification.
    #[test]
    fn a_dark_pixel_among_light_ones_is_black() {
        let mut pixels = vec![200; 16 * 2];
        pixels[5] = 20;
        pixels[16 + 9] = 20;
        assert_eq!(
            shown(16, 2, &pixels),
            [".....#..........", ".........#......"]
        );
    }

    /// Verifies: REQ-QR-4, REQ-QR-8. Technique: partition. Oracle: specification.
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

    /// Verifies: REQ-QR-4, REQ-QR-8. Technique: partition. Oracle: specification.
    #[test]
    fn read_reversed_a_light_pixel_among_dark_ones_is_black() {
        // The mirror of the test above: a light mark on a dark row is black
        // read reversed, and its place white read as it is.
        let mut pixels = vec![55; 16];
        pixels[5] = 235;
        assert_eq!(shown_as(16, 1, &pixels, true), [".....#.........."]);
        assert_eq!(shown_as(16, 1, &pixels, false)[0].as_bytes()[5], b'.');
    }

    /// Verifies: REQ-QR-4. Technique: partition. Oracle: specification.
    #[test]
    fn a_dark_square_larger_than_a_block_is_black_through_and_through() {
        // A dark square of 24 pixels in a light frame of 40: its middle
        // block is of one colour, and takes the black point of the edges
        // above and left of it.
        let pixels: Vec<u8> = (0..40 * 40)
            .map(|place| {
                let (x, y) = (place % 40, place / 40);
                if (8..32).contains(&x) && (8..32).contains(&y) {
                    40
                } else {
                    210
                }
            })
            .collect();
        let shown = shown(40, 40, &pixels);
        for (y, row) in shown.iter().enumerate() {
            let expected: String = (0..40)
                .map(|x| {
                    if (8..32).contains(&x) && (8..32).contains(&y) {
                        '#'
                    } else {
                        '.'
                    }
                })
                .collect();
            assert_eq!(*row, expected, "row {y}");
        }
    }

    /// Verifies: REQ-QR-4. Technique: partition. Oracle: specification.
    #[test]
    fn rows_of_one_colour_are_judged_against_the_rows_around_them() {
        // Bands of eight rows, dark and light in turn, each across the
        // whole width: a module's row of one colour, which a threshold
        // along the row alone takes as its own background.
        let (width, height) = (96, 48);
        let pixels: Vec<u8> = (0..width * height)
            .map(|place| {
                if (place / width / 8) % 2 == 0 {
                    30
                } else {
                    220
                }
            })
            .collect();
        let shown = shown(width, height, &pixels);
        for (y, row) in shown.iter().enumerate() {
            let band = if (y / 8) % 2 == 0 { "#" } else { "." };
            assert_eq!(*row, band.repeat(width), "row {y}");
        }
    }

    /// Verifies: REQ-QR-4. Technique: boundary. Oracle: specification.
    #[test]
    fn a_block_s_contrast_at_the_least_is_one_colour_and_above_it_holds_an_edge() {
        // Two blocks side by side, a light column at each block's last
        // place: a spread of 24 is one colour, whose point is half its
        // darkest, under which nothing is black; a spread of 25 an edge,
        // whose mean its darker pixels lie below.
        let row = |spread: u8| -> Vec<u8> {
            (0..16)
                .map(|x| if x % 8 == 7 { 100 + spread } else { 100 })
                .collect()
        };
        assert_eq!(shown(16, 1, &row(24)), ["................"]);
        assert_eq!(shown(16, 1, &row(25)), ["#######.#######."]);
        // The midpoint alike: a spread of 24 is no edge, and the block's
        // threshold is taken -- its midpoint, 112, would make the darker
        // pixels black --; of 25, the midpoint, 112, which they lie below.
        let midpoint = |spread| shown_by(16, 1, &row(spread), false, Threshold::Midpoint);
        assert_eq!(midpoint(24), ["................"]);
        assert_eq!(midpoint(25), ["#######.#######."]);
    }

    /// Verifies: REQ-QR-4. Technique: partition. Oracle: specification.
    #[test]
    fn a_grey_module_in_a_dark_surround_is_black_below_the_midpoint_but_not_the_mean() {
        // rqrr issue 57: a light card on a dark page. Four blocks of the
        // dark page at 30, and a block of the card at 200 holding one grey
        // module of 90. The mean of the five black points -- each dark
        // block's half its darkest, 15, the card's its mean, 186 -- is 49,
        // above which the grey module is white; the midpoint of 30 and 200
        // is 115, below which it is black.
        let mut pixels = vec![30; 40];
        pixels[32..].fill(200);
        pixels[35] = 90;
        let dark_page = "#".repeat(32);
        assert_eq!(
            shown_by(40, 1, &pixels, false, Threshold::Block),
            [format!("{dark_page}........")]
        );
        assert_eq!(
            shown_by(40, 1, &pixels, false, Threshold::Midpoint),
            [format!("{dark_page}...#....")]
        );
    }

    /// Verifies: REQ-QR-4, REQ-QR-8. Technique: partition. Oracle: specification.
    #[test]
    fn a_flat_image_is_all_white_by_the_midpoint_too() {
        assert_eq!(
            shown_by(4, 2, &[128; 8], false, Threshold::Midpoint),
            ["....", "...."]
        );
    }
}
