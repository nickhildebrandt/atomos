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
//! (measurement 0331). The blocks' statistics are taken once a frame and
//! read by each of its readings, light on dark reversed; each row of the
//! raster is judged in one pass against the levels of the blocks that hold
//! it (block qrspeed, measurement 0331 amended 2026-12-28).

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

/// What the threshold reads of the pixels of a block: their sum, how many
/// they are, the darkest and the lightest luminance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Statistics {
    /// The sum of the luminances.
    sum: u32,
    /// The pixels.
    count: u32,
    /// The darkest luminance; 255 of no pixel.
    darkest: u8,
    /// The lightest luminance; nought of no pixel.
    lightest: u8,
}

impl Statistics {
    /// The statistics of no pixel.
    const NONE: Self = Self {
        sum: 0,
        count: 0,
        darkest: u8::MAX,
        lightest: 0,
    };

    /// These statistics and `luminances`' together.
    fn with(self, luminances: &[u8]) -> Self {
        luminances.iter().fold(self, |statistics, luminance| Self {
            sum: statistics.sum + u32::from(*luminance),
            count: statistics.count + 1,
            darkest: statistics.darkest.min(*luminance),
            lightest: statistics.lightest.max(*luminance),
        })
    }

    /// The statistics of the same pixels read light on dark, each
    /// luminance `v` as `255 - v` (section 6.2's reflectance reversal):
    /// exactly, the sum 255 times the count less the sum, the darkest 255
    /// less the lightest, the lightest 255 less the darkest.
    fn reversed(self) -> Self {
        Self {
            // Each luminance is at most 255: the sum is at most 255 times
            // the count.
            sum: u32::from(u8::MAX) * self.count - self.sum,
            count: self.count,
            darkest: u8::MAX - self.lightest,
            lightest: u8::MAX - self.darkest,
        }
    }
}

/// An image cut into blocks of eight by eight pixels, with each block's
/// [`Statistics`]: taken once a frame, each pixel read once from its row,
/// and read by each of the frame's readings -- dark on light and light on
/// dark, by each threshold --, the readings light on dark by
/// [`Statistics::reversed`]. Blocks at the right and bottom edge are
/// shifted inward to a whole block where the image has one, so that a
/// pixel near those edges is in two blocks.
#[derive(Debug, Clone)]
pub(crate) struct Blocks<'a> {
    /// The image.
    image: Grey<'a>,
    /// Blocks a row of blocks.
    columns: usize,
    /// Rows of blocks.
    rows: usize,
    /// Each block's statistics, row after row.
    statistics: Vec<Statistics>,
}

impl<'a> Blocks<'a> {
    /// The blocks of `image`.
    pub(crate) fn of(image: Grey<'a>) -> Self {
        let (width, height) = (image.width(), image.height());
        let (columns, rows) = (width.div_ceil(BLOCK), height.div_ceil(BLOCK));
        let mut statistics = vec![Statistics::NONE; columns * rows];
        for y in 0..height {
            let luminances = image.row(y);
            for row in holding(y, height).into_iter().flatten() {
                let blocks = statistics
                    .get_mut(row * columns..(row + 1) * columns)
                    .unwrap_or_default();
                for (block, pixels) in blocks.iter_mut().zip(along(luminances)) {
                    *block = block.with(pixels);
                }
            }
        }
        Self {
            image,
            columns,
            rows,
            statistics,
        }
    }

    /// The statistics of the block at `place`, row after row, read light
    /// on dark where `inverted`.
    fn read(&self, place: usize, inverted: bool) -> Statistics {
        let block = self
            .statistics
            .get(place)
            .copied()
            .unwrap_or(Statistics::NONE);
        if inverted { block.reversed() } else { block }
    }
}

/// The raster of `blocks`' image: a pixel black where it is darker than
/// the `threshold` of its surroundings -- or, where `inverted`, lighter,
/// the image's luminance read reversed (section 6.2), so that a symbol
/// light on dark is found as one dark on light.
///
/// A block's black point is the mean of its pixels where they hold an
/// edge. A block of one colour has none of its own: it is taken as half
/// its darkest pixel -- light, below which nothing of it is black -- but
/// where its upper and left neighbours' points lie above its darkest pixel,
/// as theirs (a dark module larger than a block, inside a symbol), weighed
/// one, two and one. A block's level is the mean of the points of the five
/// by five blocks around its own, or their midpoint, the neighbourhood held
/// inside the image. A pixel is black below the level of the block its
/// column and row, divided by eight, fall in. The last block along a side,
/// shifted inward over the one before it ([`Blocks`]), shares that block's
/// neighbourhood -- both are held inside the image to the same five -- and
/// so its level: a pixel of both is dark where either finds it so, as
/// `ZXing` sets it. Each row of blocks lays its row of levels once, the
/// neighbourhoods taken down each column once and across five of those
/// ([`levels_along`]), and each row of the raster is judged in one pass
/// against it.
pub(crate) fn binarised(blocks: &Blocks<'_>, inverted: bool, threshold: Threshold) -> Raster {
    let (width, height) = (blocks.image.width(), blocks.image.height());
    let points = black_points(blocks.columns, blocks.rows, |place| {
        blocks.read(place, inverted)
    });
    // A luminance read reversed: `255 - v` is `v` with every bit flipped.
    let reversal = if inverted { u8::MAX } else { 0 };
    let mut levels = vec![0; width];
    Raster::judged(width, height, |y, judged| {
        if y.is_multiple_of(BLOCK) {
            let row = levels_along(blocks, &points, y / BLOCK, (inverted, threshold));
            for (pixels, level) in levels.chunks_mut(BLOCK).zip(row) {
                pixels.fill(level);
            }
        }
        judged.judge(blocks.image.row(y), &levels, |luminance, level| {
            u32::from(luminance ^ reversal) < level
        });
    })
}

/// The blocks along a side of `length` pixels that hold its pixel `place`:
/// its own whole block, and the last block where that is shifted inward
/// over it -- one or both, in that order.
fn holding(place: usize, length: usize) -> [Option<usize>; 2] {
    let whole = length / BLOCK;
    let own = Some(place / BLOCK).filter(|block| *block < whole);
    let shifted = (!length.is_multiple_of(BLOCK) && place + BLOCK >= length).then_some(whole);
    [own, shifted]
}

/// The pixels of each block along a row, `luminances`, from the left: the
/// whole blocks, and where pixels are left over, the last block shifted
/// inward to a whole one, or the whole row where it is shorter
/// than a block.
fn along(luminances: &[u8]) -> impl Iterator<Item = &[u8]> {
    let (whole, left_over) = luminances.as_chunks::<BLOCK>();
    let shifted = if left_over.is_empty() {
        None
    } else {
        luminances.rchunks(BLOCK).next()
    };
    whole.iter().map(<[u8; BLOCK]>::as_slice).chain(shifted)
}

/// The black point of each of `rows` by `columns` blocks, row after row,
/// from each block's statistics, which `block` gives by its place.
fn black_points(columns: usize, rows: usize, block: impl Fn(usize) -> Statistics) -> Vec<u32> {
    let mut points = vec![0; columns * rows];
    for row in 0..rows {
        for column in 0..columns {
            let Statistics {
                sum,
                count,
                darkest,
                lightest,
            } = block(row * columns + column);
            let (darkest, lightest) = (u32::from(darkest), u32::from(lightest));
            let point = if lightest.saturating_sub(darkest) > LEAST_CONTRAST {
                // A block holds at least one pixel: its origin is inside
                // the image.
                sum / count.max(1)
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

/// The points and the luminances of a part of a block's neighbourhood: the
/// sum and count of its black points, its darkest and lightest pixel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Neighbours {
    /// The sum of the blocks' black points.
    points: u32,
    /// The blocks.
    count: u32,
    /// The darkest pixel of the blocks, read dark on light.
    darkest: u8,
    /// The lightest pixel of the blocks, read dark on light.
    lightest: u8,
}

impl Neighbours {
    /// No blocks.
    const NONE: Self = Self {
        points: 0,
        count: 0,
        darkest: u8::MAX,
        lightest: 0,
    };

    /// These and `other` together.
    fn and(self, other: Self) -> Self {
        Self {
            points: self.points + other.points,
            count: self.count + other.count,
            darkest: self.darkest.min(other.darkest),
            lightest: self.lightest.max(other.lightest),
        }
    }

    /// The level of a block whose neighbourhood these are, by `threshold`,
    /// read light on dark where `inverted`: the midpoint of the darkest and
    /// lightest pixel where they differ by more than the least contrast,
    /// otherwise the mean of the black points. Read reversed, the
    /// neighbourhood's darkest is 255 less its lightest, and its lightest
    /// 255 less its darkest, the same difference and midpoint 255 less it.
    fn level(self, inverted: bool, threshold: Threshold) -> u32 {
        let (darkest, lightest) = if inverted {
            (u8::MAX - self.lightest, u8::MAX - self.darkest)
        } else {
            (self.darkest, self.lightest)
        };
        let (darkest, lightest) = (u32::from(darkest), u32::from(lightest));
        match threshold {
            Threshold::Midpoint if lightest.saturating_sub(darkest) > LEAST_CONTRAST => {
                u32::midpoint(darkest, lightest)
            }
            Threshold::Block | Threshold::Midpoint => self.points / self.count.max(1),
        }
    }
}

/// The first of the `NEIGHBOURHOOD` blocks around the block `place` along
/// a side of `length` blocks, held inside it, and the one past the last.
fn around(place: usize, length: usize) -> std::ops::Range<usize> {
    let first = place
        .saturating_sub(2)
        .min(length.saturating_sub(NEIGHBOURHOOD));
    first..(first + NEIGHBOURHOOD).min(length)
}

/// The level of each block of block row `row`, from the left, by the
/// `reading` -- read light on dark, by the threshold --: the black `points`
/// and the pixels of the five by five blocks around each (`level` is one
/// block's). Each column's blocks of the neighbourhood's rows are taken
/// down once, kept for the five columns whose neighbourhoods hold it --
/// these only advance from the left --, and five of those taken across.
fn levels_along(
    blocks: &Blocks<'_>,
    points: &[u32],
    row: usize,
    (inverted, threshold): (bool, Threshold),
) -> impl Iterator<Item = u32> {
    let columns = blocks.columns;
    let rows = around(row, blocks.rows);
    let down = move |column: usize| {
        rows.clone()
            .map(|neighbour_row| neighbour_row * columns + column)
            .fold(Neighbours::NONE, |down, place| {
                let block = blocks.read(place, false);
                down.and(Neighbours {
                    points: points.get(place).copied().unwrap_or(0),
                    count: 1,
                    darkest: block.darkest,
                    lightest: block.lightest,
                })
            })
    };
    // The columns taken down, each at its place modulo five: a window of
    // five ends at the last taken and so holds no column overwritten.
    let (mut kept, mut taken) = ([Neighbours::NONE; NEIGHBOURHOOD], 0);
    (0..columns).map(move |column| {
        let window = around(column, columns);
        while taken < window.end {
            kept[taken % NEIGHBOURHOOD] = down(taken);
            taken += 1;
        }
        window
            .map(|neighbour| kept[neighbour % NEIGHBOURHOOD])
            .fold(Neighbours::NONE, Neighbours::and)
            .level(inverted, threshold)
    })
}

/// The level the pixels of the block in `row` and `column` are held to, by
/// the definition: by `threshold`, from the black `points` and the
/// statistics of the five by five blocks around it, each read one by one,
/// read light on dark where `inverted`.
#[cfg(test)]
fn level(
    blocks: &Blocks<'_>,
    points: &[u32],
    (row, column): (usize, usize),
    inverted: bool,
    threshold: Threshold,
) -> u32 {
    let (columns, rows) = (blocks.columns, blocks.rows);
    let first_row = row
        .saturating_sub(2)
        .min(rows.saturating_sub(NEIGHBOURHOOD));
    let first_column = column
        .saturating_sub(2)
        .min(columns.saturating_sub(NEIGHBOURHOOD));
    let (mut sum, mut count, mut neighbourhood) = (0, 0, Statistics::NONE);
    for neighbour_row in first_row..(first_row + NEIGHBOURHOOD).min(rows) {
        for neighbour_column in first_column..(first_column + NEIGHBOURHOOD).min(columns) {
            let place = neighbour_row * columns + neighbour_column;
            sum += points[place];
            count += 1;
            let block = blocks.read(place, false);
            neighbourhood.darkest = neighbourhood.darkest.min(block.darkest);
            neighbourhood.lightest = neighbourhood.lightest.max(block.lightest);
        }
    }
    // Read reversed, the neighbourhood's darkest is 255 less its lightest,
    // and its lightest 255 less its darkest.
    let neighbourhood = if inverted {
        neighbourhood.reversed()
    } else {
        neighbourhood
    };
    let (darkest, lightest) = (
        u32::from(neighbourhood.darkest),
        u32::from(neighbourhood.lightest),
    );
    match threshold {
        Threshold::Midpoint if lightest.saturating_sub(darkest) > LEAST_CONTRAST => {
            u32::midpoint(darkest, lightest)
        }
        Threshold::Block | Threshold::Midpoint => sum / count.max(1),
    }
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use proptest::prelude::{Strategy, any, prop_assert_eq, proptest};

    use super::{
        BLOCK, Blocks, Statistics, Threshold, binarised, black_points, level, levels_along,
    };
    use crate::READINGS;
    use crate::grey::Grey;
    use crate::raster::{Pixel, Raster};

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
        drawn(&binarised(&Blocks::of(image), inverted, threshold))
    }

    /// The first pixel of the block `index` along a side of `length`
    /// pixels, by the definition: eight pixels a block from the start, a
    /// whole block from the end where the side holds one.
    fn first(index: usize, length: usize) -> usize {
        (index * BLOCK).min(length.saturating_sub(BLOCK))
    }

    /// The blocks along a side of `length` pixels whose pixels hold its
    /// pixel `place`, each block placed by [`first`].
    fn holding_blocks(place: usize, length: usize) -> impl Iterator<Item = usize> {
        (0..length.div_ceil(BLOCK)).filter(move |block| {
            let start = first(*block, length);
            (start..start + BLOCK).contains(&place)
        })
    }

    /// The four rasters of `blocks`, one for each reading, as text under a
    /// line that names the reading.
    fn rasters(blocks: &Blocks<'_>) -> String {
        let mut rasters = String::new();
        for (inverted, threshold) in READINGS {
            let raster = binarised(blocks, inverted, threshold);
            let reflectance = if inverted {
                "light on dark"
            } else {
                "dark on light"
            };
            let _ = writeln!(rasters, "read {reflectance} by {threshold:?}");
            for row in drawn(&raster) {
                let _ = writeln!(rasters, "{row}");
            }
        }
        rasters
    }

    /// The luminance of the corpus photograph `zxing/qrcode-5/01.png`, a
    /// code photographed in uneven light, decoded as
    /// `tests/photographs.rs` decodes an RGB picture -- by `png`, each
    /// pixel Rec. 601's luma, rounded --: its width, height and pixels.
    fn photograph() -> (usize, usize, Vec<u8>) {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/photographs/zxing/qrcode-5/01.png");
        let bytes = std::fs::read(&path).expect("the photograph is in the corpus");
        let mut decoder = png::Decoder::new(std::io::Cursor::new(bytes));
        decoder.set_transformations(png::Transformations::EXPAND | png::Transformations::STRIP_16);
        let mut reader = decoder
            .read_info()
            .expect("the photograph's header decodes");
        let mut samples = vec![0; reader.output_buffer_size().expect("a bounded size")];
        let output = reader
            .next_frame(&mut samples)
            .expect("the photograph decodes");
        samples.truncate(output.buffer_size());
        let luma = |rgb: &[u8; 3]| {
            let weighed = rgb
                .iter()
                .zip([299, 587, 114])
                .map(|(sample, weight)| weight * u32::from(*sample))
                .sum::<u32>();
            u8::try_from((weighed + 500) / 1000).expect("a luminance")
        };
        let (width, height) = (
            usize::try_from(output.width).expect("a width"),
            usize::try_from(output.height).expect("a height"),
        );
        assert_eq!(
            samples.len(),
            3 * width * height,
            "three samples a pixel: RGB"
        );
        (
            width,
            height,
            samples.as_chunks::<3>().0.iter().map(luma).collect(),
        )
    }

    /// The raster as text: `#` black, `.` white.
    fn drawn(raster: &Raster) -> Vec<String> {
        (0..raster.height())
            .map(|y| {
                (0..raster.width())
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

    /// An image of up to `most` pixels a side, at a stride of up to
    /// sixteen bytes more than its row: its width, height, stride and
    /// bytes, padding and all. Its pixels are a lightness, a spread above
    /// it and a jump between cells of nine by seven pixels, so that blocks
    /// of one colour and blocks of an edge both occur, and neighbours of
    /// either kind.
    fn images(most: usize) -> impl Strategy<Value = (usize, usize, usize, Vec<u8>)> {
        let spreads = proptest::prop_oneof![0..=30_u16, 0..=255_u16];
        (
            1..=most,
            1..=most,
            0..=16_usize,
            any::<u8>(),
            spreads,
            any::<u8>(),
        )
            .prop_flat_map(|(width, height, padding, low, spread, jump)| {
                let stride = width + padding;
                let bytes = stride * (height - 1) + width;
                proptest::collection::vec(any::<u8>(), bytes).prop_map(move |noise| {
                    let pixels = noise
                        .iter()
                        .enumerate()
                        .map(|(place, noise)| {
                            let (x, y) = (place % stride, place / stride);
                            let above = u16::from(*noise) % (spread + 1);
                            let cell = if (x / 9 + y / 7) % 2 == 0 { 0 } else { jump };
                            low.saturating_add(u8::try_from(above).expect("at most 255"))
                                .saturating_add(cell)
                        })
                        .collect();
                    (width, height, stride, pixels)
                })
            })
    }

    /// The statistics of the block in `row` and `column` of `image`, by
    /// their definition: every pixel of the block, read one by one.
    fn by_definition(image: &Grey<'_>, row: usize, column: usize) -> Statistics {
        let (left, top) = (first(column, image.width()), first(row, image.height()));
        let mut statistics = Statistics::NONE;
        for y in top..(top + BLOCK).min(image.height()) {
            for x in left..(left + BLOCK).min(image.width()) {
                let luminance = image.row(y)[x];
                statistics.sum += u32::from(luminance);
                statistics.count += 1;
                statistics.darkest = statistics.darkest.min(luminance);
                statistics.lightest = statistics.lightest.max(luminance);
            }
        }
        statistics
    }

    /// Every byte of `pixels` read reversed, `255 - v`, the padding too.
    fn reversed(pixels: &[u8]) -> Vec<u8> {
        pixels.iter().map(|pixel| u8::MAX - pixel).collect()
    }

    /// Verifies: REQ-QR-4. Technique: boundary. Oracle: specification.
    #[test]
    fn a_one_pixel_image_is_one_block_of_one_pixel_read_either_way() {
        let image = Grey::new(1, 1, 1, &[77]).expect("one pixel");
        let blocks = Blocks::of(image);
        let pixel = Statistics {
            sum: 77,
            count: 1,
            darkest: 77,
            lightest: 77,
        };
        assert_eq!((blocks.columns, blocks.rows), (1, 1));
        assert_eq!(blocks.statistics, [pixel]);
        assert_eq!(
            blocks.read(0, true),
            Statistics {
                sum: 178,
                count: 1,
                darkest: 178,
                lightest: 178,
            }
        );
    }

    /// Verifies: REQ-QR-4. Technique: boundary. Oracle: specification.
    #[test]
    fn the_blocks_at_the_right_and_bottom_edge_are_shifted_inward_to_a_whole_block() {
        // Nine by ten pixels at a stride of thirteen, each pixel its
        // column and ten times its row: the second column of blocks is
        // the columns 1 to 8, the second row of blocks the rows 2 to 9,
        // and the padding, 255, is in none.
        let (width, height, stride) = (9, 10, 13);
        let pixels: Vec<u8> = (0..stride * height)
            .map(|place| {
                let (x, y) = (place % stride, place / stride);
                if x < width {
                    u8::try_from(x + 10 * y).expect("at most 98")
                } else {
                    u8::MAX
                }
            })
            .collect();
        let image = Grey::new(width, height, stride, &pixels).expect("a whole image");
        let blocks = Blocks::of(image);
        assert_eq!((blocks.columns, blocks.rows), (2, 2));
        let block = |left: u32, top: u32| Statistics {
            sum: 8 * (left..left + 8).sum::<u32>() + 8 * 10 * (top..top + 8).sum::<u32>(),
            count: 64,
            darkest: u8::try_from(left + 10 * top).expect("a luminance"),
            lightest: u8::try_from(left + 7 + 10 * (top + 7)).expect("a luminance"),
        };
        assert_eq!(
            blocks.statistics,
            [block(0, 0), block(1, 0), block(0, 2), block(1, 2)]
        );
    }

    /// Verifies: REQ-QR-4. Technique: boundary. Oracle: specification.
    #[test]
    fn a_side_shorter_than_a_block_is_one_block_as_long_as_the_side() {
        // Three by nine pixels at a stride of five: one column of blocks
        // three pixels wide, its second row the rows 1 to 8.
        let pixels: Vec<u8> = (0..5 * 8 + 3)
            .map(|place| u8::try_from(place % 5 + 10 * (place / 5)).expect("at most 84"))
            .collect();
        let image = Grey::new(3, 9, 5, &pixels).expect("a whole image");
        let blocks = Blocks::of(image);
        assert_eq!((blocks.columns, blocks.rows), (1, 2));
        assert_eq!(
            blocks.statistics,
            [by_definition(&image, 0, 0), by_definition(&image, 1, 0)]
        );
        assert_eq!(
            blocks.statistics[1],
            Statistics {
                sum: 8 * 3 + 3 * 10 * (1..9).sum::<u32>(),
                count: 24,
                darkest: 10,
                lightest: 82,
            }
        );
    }

    /// Verifies: REQ-QR-4, REQ-QR-8. Technique: boundary. Oracle: specification.
    #[test]
    fn no_pixel_reversed_is_still_no_pixel() {
        assert_eq!(Statistics::NONE.reversed(), Statistics::NONE);
        assert_eq!(Statistics::NONE.with(&[]), Statistics::NONE);
    }

    /// Verifies: REQ-QR-4. Technique: boundary, partition. Oracle: specification.
    #[test]
    fn a_pixel_near_the_right_or_bottom_edge_is_held_by_its_block_and_the_shifted_last() {
        let held = |place, length| {
            super::holding(place, length)
                .into_iter()
                .flatten()
                .collect::<Vec<_>>()
        };
        assert_eq!(held(0, 20), [0]);
        assert_eq!(held(11, 20), [1]);
        assert_eq!(held(12, 20), [1, 2], "the last block starts at 12");
        assert_eq!(held(15, 20), [1, 2]);
        assert_eq!(held(16, 20), [2]);
        assert_eq!(held(15, 16), [1], "no block is shifted along a whole side");
        assert_eq!(held(4, 5), [0], "a side shorter than a block is one block");
        let along = |row: &[u8]| super::along(row).map(<[u8]>::to_vec).collect::<Vec<_>>();
        let row: Vec<u8> = (0..20).collect();
        assert_eq!(
            along(&row),
            [
                (0..8).collect::<Vec<u8>>(),
                (8..16).collect(),
                (12..20).collect()
            ]
        );
        assert_eq!(
            along(&row[..16]),
            [(0..8).collect::<Vec<u8>>(), (8..16).collect()]
        );
        assert_eq!(along(&row[..5]), [(0..5).collect::<Vec<u8>>()]);
    }

    /// A frame of 59 by 55 pixels at a stride of 64: a version-1 symbol at
    /// two pixels a module from pixel 6 of row 5, on a ground lightening
    /// from 160 at the right to 220 at the left, with a texture of eleven
    /// grey levels over symbol and ground; the frame reversed where
    /// `light_on_dark`, its padding 255 either way.
    fn frame(light_on_dark: bool) -> Vec<u8> {
        let symbol = crate::encode::encode(
            &[crate::encode::Segment::bytes(b"atomos")],
            crate::ErrorCorrectionLevel::Medium,
            Some(2),
        )
        .expect("six bytes fit a version-1 symbol");
        let (width, height, stride, (left, top)) = (59, 55, 64, (6, 5));
        (0..stride * height)
            .map(|place| {
                let (x, y) = (place % stride, place / stride);
                let module = |at: usize, from: usize| at.checked_sub(from).map(|inside| inside / 2);
                let dark = match (module(y, top), module(x, left)) {
                    (Some(row), Some(column)) => symbol.is_dark(row, column),
                    _ => false,
                };
                let texture = u8::try_from((x * 7 + y * 13) % 11).expect("below eleven");
                let ground = u8::try_from(220 - x * 60 / width).expect("a luminance");
                let pixel = if dark { 50 + texture } else { ground - texture };
                match (x < width, light_on_dark) {
                    (false, _) => u8::MAX,
                    (true, false) => pixel,
                    (true, true) => u8::MAX - pixel,
                }
            })
            .collect()
    }

    /// Verifies: REQ-QR-4, REQ-QR-8. Technique: scenario. Oracle: approved
    /// (the rasters the threshold of two passes made, before it went).
    #[test]
    fn the_rasters_of_a_symbol_dark_on_light_and_light_on_dark_are_the_recorded_ones() {
        for (name, light_on_dark) in [("dark-on-light", false), ("light-on-dark", true)] {
            let pixels = frame(light_on_dark);
            let image = Grey::new(59, 55, 64, &pixels).expect("a whole frame");
            atomos_testkit::golden::held(
                std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("tests/golden/threshold")
                    .join(format!("{name}.txt")),
                rasters(&Blocks::of(image)),
            );
        }
    }

    /// Verifies: REQ-QR-4, REQ-QR-8. Technique: scenario. Oracle: approved
    /// (the rasters of a corner of a corpus photograph, 128 by 128 pixels
    /// at the photograph's stride of 240: whole blocks each way, so that
    /// each row of blocks lays its levels at a row eight divides, and no
    /// block is shifted; each pixel of them held to its definition by the
    /// property `each_pixel_is_black_where_a_block_holding_it_finds_it_darker`).
    #[test]
    fn the_rasters_of_a_corner_of_a_photograph_in_whole_blocks_are_the_recorded_ones() {
        let (width, height, pixels) = photograph();
        assert_eq!((width, height), (240, 240), "the photograph's size");
        let image = Grey::new(128, 128, width, &pixels).expect("a corner of the photograph");
        atomos_testkit::golden::held(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/golden/threshold/photograph-corner.txt"),
            rasters(&Blocks::of(image)),
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-QR-4. Technique: property. Oracle: specification.
        #[test]
        fn each_block_s_statistics_are_its_pixels_read_one_by_one(
            (width, height, stride, pixels) in images(40)
        ) {
            let image = Grey::new(width, height, stride, &pixels).expect("a whole image");
            let blocks = Blocks::of(image);
            let expected: Vec<Statistics> = (0..blocks.rows)
                .flat_map(|row| (0..blocks.columns).map(move |column| (row, column)))
                .map(|(row, column)| by_definition(&image, row, column))
                .collect();
            prop_assert_eq!(blocks.statistics, expected);
        }

        /// Verifies: REQ-QR-8. Technique: property. Oracle: relation (the
        /// image reversed).
        #[test]
        fn read_light_on_dark_a_block_s_statistics_are_those_of_the_image_reversed(
            (width, height, stride, pixels) in images(40)
        ) {
            let image = Grey::new(width, height, stride, &pixels).expect("a whole image");
            let negative = reversed(&pixels);
            let negative = Grey::new(width, height, stride, &negative).expect("a whole image");
            let (blocks, reversed_blocks) = (Blocks::of(image), Blocks::of(negative));
            for place in 0..blocks.statistics.len() {
                prop_assert_eq!(blocks.read(place, true), reversed_blocks.read(place, false));
            }
        }

        /// Verifies: REQ-QR-4, REQ-QR-8. Technique: property. Oracle:
        /// specification (`ZXing`'s rule, the one the threshold of two
        /// passes kept: a pixel is black where any block holding it finds
        /// its luminance, reversed where read light on dark, below that
        /// block's level, each block placed and each level taken by its
        /// definition).
        #[test]
        fn each_pixel_is_black_where_a_block_holding_it_finds_it_darker(
            (width, height, stride, pixels) in images(64)
        ) {
            let image = Grey::new(width, height, stride, &pixels).expect("a whole image");
            let blocks = Blocks::of(image);
            for (inverted, threshold) in READINGS {
                let points = black_points(blocks.columns, blocks.rows, |place| {
                    blocks.read(place, inverted)
                });
                let raster = binarised(&blocks, inverted, threshold);
                for y in 0..height {
                    for x in 0..width {
                        let luminance = pixels[y * stride + x];
                        let read = if inverted { u8::MAX - luminance } else { luminance };
                        let dark = holding_blocks(y, height).any(|row| {
                            holding_blocks(x, width).any(|column| {
                                u32::from(read)
                                    < level(&blocks, &points, (row, column), inverted, threshold)
                            })
                        });
                        prop_assert_eq!(
                            raster.pixel(x, y) == Pixel::Black,
                            dark,
                            "the pixel at ({}, {}) read {} by {:?}",
                            x,
                            y,
                            if inverted { "light on dark" } else { "dark on light" },
                            threshold
                        );
                    }
                }
            }
        }

        /// Verifies: REQ-QR-4. Technique: property. Oracle: relation
        /// (each block's level by its definition, its neighbourhood's
        /// blocks read one by one).
        #[test]
        fn a_row_of_blocks_levels_are_each_block_s_by_its_neighbourhood(
            (width, height, stride, pixels) in images(64)
        ) {
            let image = Grey::new(width, height, stride, &pixels).expect("a whole image");
            let blocks = Blocks::of(image);
            for (inverted, threshold) in READINGS {
                let points = black_points(blocks.columns, blocks.rows, |place| {
                    blocks.read(place, inverted)
                });
                for row in 0..blocks.rows {
                    let along: Vec<u32> =
                        levels_along(&blocks, &points, row, (inverted, threshold))
                            .collect();
                    let defined: Vec<u32> = (0..blocks.columns)
                        .map(|column| level(&blocks, &points, (row, column), inverted, threshold))
                        .collect();
                    prop_assert_eq!(along, defined);
                }
            }
        }

        /// Verifies: REQ-QR-4. Technique: property. Oracle: invariant (a
        /// level is its neighbourhood's, and the last two blocks along a
        /// side have one).
        #[test]
        fn the_last_block_along_a_side_has_the_level_of_the_one_it_is_shifted_over(
            (width, height, stride, pixels) in images(64)
        ) {
            let image = Grey::new(width, height, stride, &pixels).expect("a whole image");
            let blocks = Blocks::of(image);
            let (columns, rows) = (blocks.columns, blocks.rows);
            for (inverted, threshold) in READINGS {
                let points = black_points(columns, rows, |place| blocks.read(place, inverted));
                let level_of = |row, column| level(&blocks, &points, (row, column), inverted, threshold);
                for row in (columns > 1).then_some(0..rows).into_iter().flatten() {
                    prop_assert_eq!(level_of(row, columns - 1), level_of(row, columns - 2));
                }
                for column in (rows > 1).then_some(0..columns).into_iter().flatten() {
                    prop_assert_eq!(level_of(rows - 1, column), level_of(rows - 2, column));
                }
            }
        }

        /// Verifies: REQ-QR-4, REQ-QR-8. Technique: property. Oracle:
        /// relation (the image reversed).
        #[test]
        fn read_light_on_dark_the_raster_is_the_image_reversed_read_dark_on_light(
            (width, height, stride, pixels) in images(64)
        ) {
            let image = Grey::new(width, height, stride, &pixels).expect("a whole image");
            let negative = reversed(&pixels);
            let negative = Grey::new(width, height, stride, &negative).expect("a whole image");
            for threshold in [Threshold::Block, Threshold::Midpoint] {
                prop_assert_eq!(
                    drawn(&binarised(&Blocks::of(image), true, threshold)),
                    drawn(&binarised(&Blocks::of(negative), false, threshold))
                );
            }
        }
    }
}
