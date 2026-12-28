// SPDX-License-Identifier: Apache-2.0
//
// From rqrr 0.11.0's `prepare` by WanzenBug, under the MIT licence, and
// quirc's `identify.c` by Daniel Beer, under the ISC licence, whose notices
// are in this crate's ATTRIBUTION.md: the flood fill and the regions are
// theirs. Labels of 32 bits, every region numbered for good, are atomos's
// own, in place of rqrr's 251 colours recycled through a cache of the
// least recently used and quirc's 254 or 65 534 regions with none after.

//! The thresholded image the finder works on: each pixel white, black, or
//! the label of what it was found to be part of -- a region of connected
//! black pixels, a finder pattern's ring, an alignment pattern.

/// What a pixel of the raster is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Pixel {
    /// Light.
    White,
    /// Dark, and not yet part of a region.
    Black,
    /// The ring of a finder pattern found.
    Finder,
    /// An alignment pattern found.
    Alignment,
    /// A region being measured, between two fills.
    Scratch,
    /// The region of this number: dark, connected, counted.
    Region(u32),
}

/// The label of the first region; the labels below it are the other kinds.
const FIRST_REGION: u32 = 5;

impl Pixel {
    /// The pixel's label.
    fn label(self) -> u32 {
        match self {
            Self::White => 0,
            Self::Black => 1,
            Self::Finder => 2,
            Self::Alignment => 3,
            Self::Scratch => 4,
            // Fewer regions than pixels, and fewer pixels than 2^30.
            Self::Region(number) => number.saturating_add(FIRST_REGION),
        }
    }

    /// The pixel a label is.
    fn of_label(label: u32) -> Self {
        match label {
            0 => Self::White,
            1 => Self::Black,
            2 => Self::Finder,
            3 => Self::Alignment,
            4 => Self::Scratch,
            region => Self::Region(region - FIRST_REGION),
        }
    }
}

/// A run of pixels of one row a fill painted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Span {
    /// Its first pixel from the left.
    pub(crate) left: usize,
    /// Its last pixel from the left.
    pub(crate) right: usize,
    /// Its row.
    pub(crate) y: usize,
}

/// What looks at each span a fill paints: a count, the extreme points of
/// the area painted.
pub(crate) trait SpanVisitor {
    /// The fill painted `span`.
    fn visit(&mut self, span: Span);
}

/// A visitor that looks at nothing: a test's fill.
#[cfg(test)]
#[derive(Debug, Clone, Copy)]
pub(crate) struct Unobserved;

#[cfg(test)]
impl SpanVisitor for Unobserved {
    fn visit(&mut self, _span: Span) {}
}

/// A visitor that counts the pixels painted.
#[derive(Debug, Clone, Copy, Default)]
struct PixelCount(usize);

impl SpanVisitor for PixelCount {
    fn visit(&mut self, span: Span) {
        self.0 += span.right - span.left + 1;
    }
}

/// A region of connected black pixels, not yet claimed by a pattern.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Region {
    /// Its number.
    pub(crate) number: u32,
    /// Its pixels.
    pub(crate) pixels: usize,
}

/// The thresholded image: one label a pixel, row after row, and what is
/// known of each region numbered.
#[derive(Debug, Clone)]
pub(crate) struct Raster {
    /// Pixels a row.
    width: usize,
    /// Rows.
    height: usize,
    /// Each pixel's label.
    labels: Vec<u32>,
    /// Each region's pixel count, by its number.
    regions: Vec<usize>,
}

/// A row of a raster being made: its labels, appended to the raster's.
#[derive(Debug)]
pub(crate) struct Row<'a>(&'a mut Vec<u32>);

impl Row<'_> {
    /// The row's pixels from the left judged: black where `dark` holds
    /// a luminance of `luminances` dark against its level in `levels`,
    /// white otherwise -- as many as both give.
    pub(crate) fn judge(
        &mut self,
        luminances: &[u8],
        levels: &[u32],
        dark: impl Fn(u8, u32) -> bool,
    ) {
        self.0
            .extend(luminances.iter().zip(levels).map(|(luminance, level)| {
                if dark(*luminance, *level) {
                    Pixel::Black.label()
                } else {
                    Pixel::White.label()
                }
            }));
    }
}

impl Raster {
    /// A raster of `width` by `height` pixels, each row judged by `judged`,
    /// shown the row's number: a pixel past what it judges of a row is
    /// white, and what it judges past the row's width is not taken.
    pub(crate) fn judged(
        width: usize,
        height: usize,
        mut judged: impl FnMut(usize, &mut Row<'_>),
    ) -> Self {
        let mut labels = Vec::with_capacity(width.saturating_mul(height));
        for y in 0..height {
            judged(y, &mut Row(&mut labels));
            labels.resize((y + 1) * width, Pixel::White.label());
        }
        Self {
            width,
            height,
            labels,
            regions: Vec::new(),
        }
    }

    /// A raster of `width` by `height` pixels, each black where `dark`
    /// says so and white elsewhere: a test's drawing.
    #[cfg(test)]
    pub(crate) fn new(
        width: usize,
        height: usize,
        mut dark: impl FnMut(usize, usize) -> bool,
    ) -> Self {
        let mut labels = Vec::with_capacity(width.saturating_mul(height));
        for y in 0..height {
            for x in 0..width {
                let pixel = if dark(x, y) {
                    Pixel::Black
                } else {
                    Pixel::White
                };
                labels.push(pixel.label());
            }
        }
        Self {
            width,
            height,
            labels,
            regions: Vec::new(),
        }
    }

    /// Pixels a row.
    pub(crate) fn width(&self) -> usize {
        self.width
    }

    /// Rows.
    pub(crate) fn height(&self) -> usize {
        self.height
    }

    /// The pixel at `(x, y)`; white outside the raster.
    pub(crate) fn pixel(&self, x: usize, y: usize) -> Pixel {
        Pixel::of_label(self.label(x, y))
    }

    /// The label at `(x, y)`; white's outside the raster.
    fn label(&self, x: usize, y: usize) -> u32 {
        if x >= self.width {
            return Pixel::White.label();
        }
        y.checked_mul(self.width)
            .and_then(|start| self.labels.get(start + x))
            .copied()
            .unwrap_or(0)
    }

    /// Sets the label at `(x, y)`, inside the raster.
    fn set(&mut self, x: usize, y: usize, label: u32) {
        if let Some(place) = y
            .checked_mul(self.width)
            .and_then(|start| self.labels.get_mut(start + x))
        {
            *place = label;
        }
    }

    /// The unclaimed region the pixel at `(x, y)` is in: numbered and
    /// counted now where the pixel is black and in no region yet. `None`
    /// for a white pixel and one a pattern claimed.
    pub(crate) fn region(&mut self, x: usize, y: usize) -> Option<Region> {
        match self.pixel(x, y) {
            Pixel::Region(number) => Some(Region {
                number,
                pixels: self.regions.get(usize::try_from(number).ok()?).copied()?,
            }),
            Pixel::Black => {
                let number = u32::try_from(self.regions.len()).ok()?;
                let PixelCount(pixels) =
                    self.repainted(x, y, Pixel::Region(number), PixelCount::default());
                self.regions.push(pixels);
                Some(Region { number, pixels })
            }
            Pixel::White | Pixel::Finder | Pixel::Alignment | Pixel::Scratch => None,
        }
    }

    /// Paints the dark area connected to `(x, y)` -- every pixel of the
    /// one label it has, four-connected -- as `to`, showing `visitor` each
    /// span painted. Nothing is painted where the pixel is white or `to`
    /// already.
    pub(crate) fn repainted<V: SpanVisitor>(
        &mut self,
        x: usize,
        y: usize,
        to: Pixel,
        mut visitor: V,
    ) -> V {
        let from = self.label(x, y);
        let to = to.label();
        if from == Pixel::White.label() || from == to {
            return visitor;
        }
        // A stack of seeds, each the first pixel of a run to paint: no
        // recursion, so no area is too large for the thread's stack.
        let mut seeds = vec![(x, y)];
        while let Some((x, y)) = seeds.pop() {
            if self.label(x, y) != from {
                continue;
            }
            let mut left = x;
            while left > 0 && self.label(left - 1, y) == from {
                left -= 1;
            }
            let mut right = x;
            while right + 1 < self.width && self.label(right + 1, y) == from {
                right += 1;
            }
            for column in left..=right {
                self.set(column, y, to);
            }
            visitor.visit(Span { left, right, y });
            let above = y.checked_sub(1);
            let below = Some(y + 1).filter(|below| *below < self.height);
            for row in [above, below].into_iter().flatten() {
                // One seed for each run of the area along the row, at its
                // first pixel.
                let mut seeded = false;
                for column in left..=right {
                    let inside = self.label(column, row) == from;
                    if inside && !seeded {
                        seeds.push((column, row));
                    }
                    seeded = inside;
                }
            }
        }
        visitor
    }
}

#[cfg(test)]
mod tests {
    use super::{Pixel, Raster, Span, SpanVisitor, Unobserved};

    /// A raster drawn as text: `#` black, anything else white.
    fn drawn(rows: &[&str]) -> Raster {
        let width = rows.first().map_or(0, |row| row.len());
        Raster::new(width, rows.len(), |x, y| rows[y].as_bytes()[x] == b'#')
    }

    /// The raster as text: `.` white, `#` black, `F` finder, `A`
    /// alignment, `S` scratch, a region's number as its last digit.
    fn shown(raster: &Raster) -> Vec<String> {
        (0..raster.height())
            .map(|y| {
                (0..raster.width())
                    .map(|x| match raster.pixel(x, y) {
                        Pixel::White => '.',
                        Pixel::Black => '#',
                        Pixel::Finder => 'F',
                        Pixel::Alignment => 'A',
                        Pixel::Scratch => 'S',
                        Pixel::Region(number) => {
                            char::from(b'0' + u8::try_from(number % 10).expect("a digit"))
                        }
                    })
                    .collect()
            })
            .collect()
    }

    #[derive(Default)]
    struct Spans(Vec<Span>);

    impl SpanVisitor for Spans {
        fn visit(&mut self, span: Span) {
            self.0.push(span);
        }
    }

    /// Verifies: REQ-QR-4, REQ-QR-7. Technique: partition. Oracle: specification.
    #[test]
    fn a_fill_paints_the_whole_four_connected_area_and_no_more() {
        let mut raster = drawn(&["##.#", "#..#", "####", "...#", "#..."]);
        raster.repainted(0, 0, Pixel::Scratch, Unobserved);
        assert_eq!(shown(&raster), ["SS.S", "S..S", "SSSS", "...S", "#..."]);
    }

    /// Verifies: REQ-QR-4, REQ-QR-7. Technique: partition. Oracle: specification.
    #[test]
    fn a_fill_reaches_around_a_hole_and_into_a_u() {
        let mut ring = drawn(&["###", "#.#", "###"]);
        ring.repainted(0, 0, Pixel::Finder, Unobserved);
        assert_eq!(shown(&ring), ["FFF", "F.F", "FFF"]);
        let mut cup = drawn(&["#.#", "#.#", "###"]);
        cup.repainted(2, 0, Pixel::Alignment, Unobserved);
        assert_eq!(shown(&cup), ["A.A", "A.A", "AAA"]);
    }

    /// Verifies: REQ-QR-4, REQ-QR-7. Technique: partition. Oracle: specification.
    #[test]
    fn a_fill_shows_each_span_it_paints() {
        let mut raster = drawn(&["#.#", "###"]);
        let Spans(spans) = raster.repainted(0, 0, Pixel::Scratch, Spans::default());
        assert_eq!(
            spans,
            [
                Span {
                    left: 0,
                    right: 0,
                    y: 0
                },
                Span {
                    left: 0,
                    right: 2,
                    y: 1
                },
                Span {
                    left: 2,
                    right: 2,
                    y: 0
                }
            ]
        );
    }

    /// Verifies: REQ-QR-4, REQ-QR-7. Technique: partition. Oracle: specification.
    #[test]
    fn a_white_pixel_or_one_painted_already_is_not_filled() {
        let mut raster = drawn(&["#.", ".#"]);
        let Spans(white) = raster.repainted(1, 0, Pixel::Scratch, Spans::default());
        assert_eq!(white, []);
        raster.repainted(0, 0, Pixel::Scratch, Unobserved);
        let Spans(again) = raster.repainted(0, 0, Pixel::Scratch, Spans::default());
        assert_eq!(again, []);
        assert_eq!(
            shown(&raster),
            ["S.", ".#"],
            "diagonal pixels are not connected"
        );
    }

    /// Verifies: REQ-QR-4, REQ-QR-7. Technique: partition. Oracle: specification.
    #[test]
    fn a_region_is_numbered_and_counted_once_and_read_back_after() {
        let mut raster = drawn(&["#.#", "#.#", "###", "...", "##."]);
        let first = raster.region(0, 0).expect("a black pixel");
        assert_eq!((first.number, first.pixels), (0, 7));
        assert_eq!(
            raster.region(2, 0),
            Some(first),
            "the same area is the same region"
        );
        let second = raster.region(1, 4).expect("another black pixel");
        assert_eq!((second.number, second.pixels), (1, 2));
        assert_eq!(shown(&raster), ["0.0", "0.0", "000", "...", "11."]);
    }

    /// Verifies: REQ-QR-4, REQ-QR-7. Technique: partition. Oracle: specification.
    #[test]
    fn a_white_or_claimed_pixel_is_in_no_region() {
        let mut raster = drawn(&["#.", "##"]);
        assert_eq!(raster.region(1, 0), None);
        raster.repainted(0, 0, Pixel::Finder, Unobserved);
        assert_eq!(raster.region(0, 0), None);
        let mut alignment = drawn(&["#"]);
        alignment.repainted(0, 0, Pixel::Alignment, Unobserved);
        assert_eq!(alignment.region(0, 0), None);
        let mut scratch = drawn(&["#"]);
        scratch.repainted(0, 0, Pixel::Scratch, Unobserved);
        assert_eq!(scratch.region(0, 0), None);
    }

    /// Verifies: REQ-QR-4, REQ-QR-7. Technique: partition. Oracle: specification.
    #[test]
    fn a_region_no_count_was_kept_for_is_none() {
        let mut raster = drawn(&["#"]);
        raster.repainted(0, 0, Pixel::Region(3), Unobserved);
        assert_eq!(raster.region(0, 0), None);
    }

    /// Verifies: REQ-QR-4, REQ-QR-7. Technique: partition. Oracle: specification.
    #[test]
    fn a_place_outside_the_raster_is_white_and_cannot_be_painted() {
        let mut raster = drawn(&["##", "##"]);
        assert_eq!(raster.pixel(2, 0), Pixel::White);
        assert_eq!(raster.pixel(0, 2), Pixel::White);
        assert_eq!(raster.pixel(0, usize::MAX), Pixel::White);
        raster.set(0, 2, 3);
        assert_eq!(shown(&raster), ["##", "##"]);
    }

    /// Verifies: REQ-QR-4. Technique: boundary. Oracle: specification.
    #[test]
    fn a_row_judged_short_is_white_to_its_end_and_one_judged_long_is_cut() {
        let luminances = [10, 200, 10, 200, 10];
        let raster = Raster::judged(4, 3, |y, row| {
            let length = [4, 2, 5][y];
            row.judge(&luminances[..length], &[100; 5], |luminance, level| {
                u32::from(luminance) < level
            });
        });
        assert_eq!(shown(&raster), ["#.#.", "#...", "#.#."]);
    }

    /// Verifies: REQ-QR-4, REQ-QR-7. Technique: partition. Oracle: specification.
    #[test]
    fn every_kind_of_pixel_keeps_its_label() {
        for pixel in [
            Pixel::White,
            Pixel::Black,
            Pixel::Finder,
            Pixel::Alignment,
            Pixel::Scratch,
            Pixel::Region(9),
        ] {
            assert_eq!(Pixel::of_label(pixel.label()), pixel);
        }
    }
}
