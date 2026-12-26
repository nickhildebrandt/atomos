// SPDX-License-Identifier: Apache-2.0
//
// From rqrr 0.11.0's `identify::grid` by WanzenBug, under the MIT licence,
// and quirc's `identify.c` by Daniel Beer, under the ISC licence, whose
// notices are in this crate's ATTRIBUTION.md: the timing scan, the
// alignment pattern's search and the refinement of the homography are
// theirs. A timing point outside the image refused as quirc refuses it, no
// count of nought asserted, a rotation that makes no quadrilateral
// refused rather than expected, the alignment search bounded by the
// image and moving on from a pixel already claimed, and the corners at the
// symbol's edge rather than a module beyond it are atomos's own.

//! Where a symbol is: its version, measured along its timing patterns, and
//! the homography from its modules to the image, set on three finder
//! patterns and an alignment pattern and refined against every pattern
//! the version has; and the matrix of its modules, sampled through it.

use crate::finder::FinderPattern;
use crate::geometry::{DigitalLine, Homography, Point, intersection};
use crate::matrix::Matrix;
use crate::raster::{Pixel, Raster, Span, SpanVisitor};
use crate::versions;

/// A symbol located in the image.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Location {
    /// Its version, from 1 to 40, as its timing patterns measure it.
    pub(crate) version: u8,
    /// The homography from its modules -- `(0, 0)` the outer corner of the
    /// top left module -- to the image.
    pub(crate) homography: Homography,
}

/// How well an image holds a symbol's function patterns, nine points a
/// module: the points as the standard places them less those unlike, out
/// of the points that lie in the image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Conformity {
    /// The points as expected less those not, from minus `most` to `most`.
    agreement: i64,
    /// The points that lie in the image; nought where none does.
    most: i64,
}

impl Conformity {
    /// The two shares compared: `agreement / most` against the other's, by
    /// their products, exact.
    pub(crate) fn compared(self, other: Self) -> std::cmp::Ordering {
        (self.agreement * other.most).cmp(&(other.agreement * self.most))
    }
}

/// The most homographies of one image refined, and grids sampled through
/// them -- one for each place of a group's alignment pattern tried, a
/// place tried only where the ones before it gave no grid that holds what
/// the pass asks --: a refinement evaluates the version's patterns 81
/// times, at most about 1.2 million points for version 40, whatever the
/// image's size. Lifted to 100 000, the corpus of measurement 0331 reads
/// the same.
pub(crate) const MOST_REFINEMENTS: u32 = 32;

/// What the search for symbols may still do in one reading of an image --
/// one threshold, one reflectance, of at most four (`crate::read`) --,
/// shared by every group tried, so that the work of a frame is linear in
/// its size however many groups its finder patterns make (quirc's
/// CVE-2026-110596 was the alignment search unbounded): as many places the
/// alignment spirals visit as it has pixels, as many pixels the timing
/// lines cross again, and [`MOST_REFINEMENTS`] refinements, each of a cost
/// bounded by the highest version's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SearchBudget {
    /// The spirals' places left.
    left: u64,
    /// The spirals' places visited.
    spent: u64,
    /// The timing lines' pixels left.
    line_pixels: u64,
    /// The refinements left.
    refinements: u32,
}

impl SearchBudget {
    /// The budget of `raster`: its pixels for the spirals and its pixels
    /// for the lines, and [`MOST_REFINEMENTS`].
    pub(crate) fn of(raster: &Raster) -> Self {
        let pixels = u64::try_from(raster.width() * raster.height()).unwrap_or(u64::MAX);
        Self {
            left: pixels,
            spent: 0,
            line_pixels: pixels,
            refinements: MOST_REFINEMENTS,
        }
    }

    /// Takes one place of a spiral; `false` where none is left.
    fn take(&mut self) -> bool {
        if self.left == 0 {
            return false;
        }
        self.left -= 1;
        self.spent += 1;
        true
    }

    /// Takes one pixel of a timing line; `false` where none is left.
    fn take_line_pixel(&mut self) -> bool {
        let Some(left) = self.line_pixels.checked_sub(1) else {
            return false;
        };
        self.line_pixels = left;
        true
    }

    /// Whether a refinement is left.
    pub(crate) fn has_refinement(self) -> bool {
        self.refinements > 0
    }

    /// Takes one refinement; `false` where none is left.
    fn take_refinement(&mut self) -> bool {
        let Some(left) = self.refinements.checked_sub(1) else {
            return false;
        };
        self.refinements = left;
        true
    }

    /// The places visited so far.
    #[cfg(test)]
    pub(crate) fn spent(self) -> u64 {
        self.spent
    }

    /// The refinements left.
    #[cfg(test)]
    pub(crate) fn refinements_left(self) -> u32 {
        self.refinements
    }

    /// A budget of `left` places of the spirals, as many pixels of the
    /// lines, and `refinements` refinements.
    #[cfg(test)]
    pub(crate) fn with(left: u64, refinements: u32) -> Self {
        Self {
            left,
            spent: 0,
            line_pixels: left,
            refinements,
        }
    }

    /// The pixels of the lines left.
    #[cfg(test)]
    pub(crate) fn line_pixels_left(self) -> u64 {
        self.line_pixels
    }
}

impl Location {
    /// The matrix of its modules: each dark where the pixel at its centre
    /// is, the place held to the image's edge.
    pub(crate) fn sampled(&self, raster: &Raster) -> Matrix {
        let side = versions::side(self.version);
        let mut modules = Vec::with_capacity(side * side);
        for row in 0..side {
            for column in 0..side {
                let centre = self
                    .homography
                    .image_of(module_place(column) + 0.5, module_place(row) + 0.5);
                modules.push(centre.is_some_and(|point| is_dark(raster, clamped(raster, point))));
            }
        }
        Matrix::new(side, modules)
    }

    /// How well the image holds the symbol's function patterns here -- its
    /// timing patterns, finder patterns and alignment patterns, the
    /// measure its homography was refined by --: their agreement, from
    /// minus to plus its most, and that most, nine points a module.
    pub(crate) fn conformity(&self, raster: &Raster) -> Conformity {
        agreement(raster, &self.homography, &pattern_modules(self.version))
    }

    /// Whether `point` lies on the symbol's modules: its place through the
    /// homography within the symbol's side from its outer corner. The
    /// homography maps the square of the modules one to one onto the
    /// quadrilateral the image shows them in, so a point covered is one
    /// inside that quadrilateral.
    pub(crate) fn covers(&self, point: Point) -> bool {
        let side = module_place(versions::side(self.version));
        let (u, v) = self.homography.preimage_of(point);
        // A point without a preimage, not a number, is in no range.
        (0.0..=side).contains(&u) && (0.0..=side).contains(&v)
    }
}

/// A module's place as a coordinate; a symbol has at most 177 a side.
fn module_place(module: usize) -> f64 {
    f64::from(u32::try_from(module).unwrap_or(u32::MAX))
}

/// The pixel nearest `point` inside the raster.
fn clamped(raster: &Raster, point: Point) -> (usize, usize) {
    let x = usize::try_from(point.x)
        .unwrap_or(0)
        .min(raster.width() - 1);
    let y = usize::try_from(point.y)
        .unwrap_or(0)
        .min(raster.height() - 1);
    (x, y)
}

/// Whether the pixel at `(x, y)` is anything but white.
fn is_dark(raster: &Raster, (x, y): (usize, usize)) -> bool {
    raster.pixel(x, y) != Pixel::White
}

/// Where the symbol the finder patterns `group` make -- the one below the
/// corner, the corner, the one beside it -- may lie, before any
/// homography is refined: its version measured along its timing patterns,
/// and the places its alignment pattern may be. Each place is a region of
/// a module's size the search finds where the version has one, within
/// what is left of `budget` -- at most [`ALIGNMENT_CANDIDATES`], the
/// nearest its estimated place first --, and then that place itself, as
/// quirc keeps it where none is found. An alignment pattern found is
/// painted [`Pixel::Alignment`], so that no other symbol takes it.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Placement {
    /// Its version, from 1 to 40, as its timing patterns measure it.
    version: u8,
    /// The outer corners of the patterns at the corner, beside it and
    /// below it.
    corners: [Point; 3],
    /// The places of its alignment pattern, in the order they are tried.
    alignments: Vec<Point>,
    /// Whether both lines between its finder patterns change as a timing
    /// pattern does, not only the one it is measured by.
    timed_both: bool,
}

impl Placement {
    /// How many places of its alignment pattern it has.
    pub(crate) fn places(&self) -> usize {
        self.alignments.len()
    }

    /// Whether both lines between its finder patterns change as a timing
    /// pattern does ([`TIMING_SHARE`]) -- a symbol has two timing
    /// patterns (ISO/IEC 18004:2015 6.3.5) --, not only the one of the
    /// larger count.
    pub(crate) fn has_both_timing_patterns(&self) -> bool {
        self.timed_both
    }

    /// The symbol with its alignment pattern at the place `place`: the
    /// homography set on the four and refined, a refinement taken from
    /// `budget`. `None` where none is left, where `place` is none of its
    /// places, and where the four make no homography.
    pub(crate) fn located(
        &self,
        raster: &Raster,
        place: usize,
        budget: &mut SearchBudget,
    ) -> Option<Location> {
        let alignment = *self.alignments.get(place)?;
        if !budget.take_refinement() {
            return None;
        }
        let span = f64::from(versions::side_u16(self.version) - 7);
        let [corner, beside, below] = self.corners;
        let initial = Homography::fitted(&[corner, beside, alignment, below], span, span)?;
        Some(Location {
            version: self.version,
            homography: refined(raster, initial, self.version),
        })
    }
}

/// How many regions of a module's size the alignment search takes as the
/// alignment pattern, the nearest the estimate first: at two or three
/// pixels a module the nearest is often a dark module of the data, and
/// the next the pattern (measurement 0331, by the block threshold alone:
/// the corpus reads 269 of 340 with three, 268 with two, 264 with one).
const ALIGNMENT_CANDIDATES: usize = 3;

/// The [`Placement`] of the symbol the finder patterns `group` make;
/// `None` where they make none, and where no refinement is left in
/// `budget` to locate it by.
pub(crate) fn placed(
    raster: &mut Raster,
    group: &[FinderPattern; 3],
    budget: &mut SearchBudget,
) -> Option<Placement> {
    if !budget.has_refinement() {
        return None;
    }
    let [mut first, corner, mut last] = *group;
    // The hypotenuse from the first to the last; the corner must lie to
    // its left, so that the three run clockwise.
    let origin = first.centre.wide();
    let mut hypotenuse = (
        last.centre.x - first.centre.x,
        last.centre.y - first.centre.y,
    );
    let (corner_x, corner_y) = corner.centre.wide();
    if (corner_x - origin.0) * -i64::from(hypotenuse.1)
        + (corner_y - origin.1) * i64::from(hypotenuse.0)
        > 0
    {
        std::mem::swap(&mut first, &mut last);
        hypotenuse = (-hypotenuse.0, -hypotenuse.1);
    }
    let direction = (i64::from(hypotenuse.0), i64::from(hypotenuse.1));
    let group = [
        rotated(first, origin, direction)?,
        rotated(corner, origin, direction)?,
        rotated(last, origin, direction)?,
    ];
    let (version, timed_both) = measured_version(raster, &group, budget)?;
    // The alignment pattern's place, estimated where the outer edges of
    // the first and the last pattern meet.
    let estimate = intersection(
        group[0].corners[0],
        group[0].corners[1],
        group[2].corners[0],
        group[2].corners[3],
    )?;
    let mut found = Vec::new();
    while version > 1
        && found.len() < ALIGNMENT_CANDIDATES
        && let Some(seed) = alignment_pattern(raster, estimate, &group[0], &group[2], budget)
        && let Some((x, y)) = seed.pixel(raster.width(), raster.height())
    {
        let (seed_x, seed_y) = seed.wide();
        let leftmost = LeftMost {
            direction,
            best: seed,
            score: -direction.1 * seed_x + direction.0 * seed_y,
        };
        found.push(raster.repainted(x, y, Pixel::Alignment, leftmost).best);
    }
    found.push(estimate);
    Some(Placement {
        version,
        corners: [
            group[1].corners[0],
            group[2].corners[0],
            group[0].corners[0],
        ],
        alignments: found,
        timed_both,
    })
}

/// The pattern turned so that its first corner is the one outermost from
/// the hypotenuse through `origin` along `direction`: the symbol's own
/// corner of the pattern.
fn rotated(
    pattern: FinderPattern,
    origin: (i64, i64),
    direction: (i64, i64),
) -> Option<FinderPattern> {
    let outermost = pattern
        .corners
        .iter()
        .enumerate()
        .min_by_key(|(_, corner)| {
            let (x, y) = corner.wide();
            (x - origin.0) * -direction.1 + (y - origin.1) * direction.0
        })
        .map_or(0, |(index, _)| index);
    let mut corners = pattern.corners;
    corners.rotate_left(outermost);
    Some(FinderPattern {
        corners,
        centre: pattern.centre,
        homography: Homography::fitted(&corners, 7.0, 7.0)?,
    })
}

/// The version the timing patterns between the three finder patterns
/// measure, and whether both lines change as a timing pattern does: the
/// light and dark modules along the line between the corner's inner ring
/// and each other's counted, and the larger count taken to the nearest
/// version, each pixel crossed taken from `budget`'s pixels of the lines.
/// `None` where a line's end lies outside the image, the budget runs out,
/// the line of the larger count changes at fewer than [`TIMING_SHARE`] of
/// the modules it crosses or at more than its inverse -- no timing
/// pattern --, or the count is no version's.
fn measured_version(
    raster: &Raster,
    group: &[FinderPattern; 3],
    budget: &mut SearchBudget,
) -> Option<(u8, bool)> {
    let (width, height) = (raster.width(), raster.height());
    let below = group[0].homography.image_of(6.5, 0.5)?;
    let corner = group[1].homography.image_of(6.5, 6.5)?;
    let beside = group[2].homography.image_of(0.5, 6.5)?;
    for end in [below, corner, beside] {
        end.pixel(width, height)?;
    }
    // A module's width along a line, from a pattern's own seven: its
    // corners are the outermost pixels of its ring, which spans one pixel
    // more than the distance between them.
    let pattern_module = |pattern: &FinderPattern, across: bool| -> Option<f64> {
        let (start, end) = if across {
            ((0.0, 6.5), (7.0, 6.5))
        } else {
            ((6.5, 0.0), (6.5, 7.0))
        };
        let span = distance(
            pattern.homography.image_of(start.0, start.1)?,
            pattern.homography.image_of(end.0, end.1)?,
        );
        Some((span + 1.0) / 7.0)
    };
    let mut count = 0;
    let mut share = 0.0;
    let mut timed_both = true;
    for (end, other, across) in [(beside, &group[2], true), (below, &group[0], false)] {
        let crossed = transitions(raster, corner, end, budget)?;
        let module = pattern_module(&group[1], across)?.midpoint(pattern_module(other, across)?);
        let changes = f64::from(u32::try_from(crossed).unwrap_or(u32::MAX));
        let crossed_share = changes / (distance(corner, end) / module);
        timed_both &= (TIMING_SHARE..=1.0 / TIMING_SHARE).contains(&crossed_share);
        if crossed >= count {
            count = crossed;
            share = crossed_share;
        }
    }
    if !(TIMING_SHARE..=1.0 / TIMING_SHARE).contains(&share) {
        return None;
    }
    // The timing pattern of a symbol of side s crosses s - 13 changes; the
    // version is the nearest whole one below.
    let version = u8::try_from(count.checked_sub(2)? / 4).ok()?;
    (1..=versions::HIGHEST)
        .contains(&version)
        .then_some((version, timed_both))
}

/// The least share of the modules between two finder patterns' inner
/// rings a timing line changes at, and the inverse the most. A timing
/// pattern alternates module by module (ISO/IEC 18004:2015 6.3.5), so its
/// line changes at every one; a line through data, or across two
/// symbols, at about every other; one across a finer texture than the
/// modules, at more than one. Three patterns whose line of the larger
/// count changes at fewer, or at more than the inverse, are refused before
/// their alignment pattern is searched for -- the lattice of finder
/// patterns of measurement 0331, on a checkerboard of pixels, is no
/// longer searched --; the first pass takes only groups both of whose
/// lines change so ([`Placement::has_both_timing_patterns`]). Groups of a symbol's
/// finder-like shapes, or across two symbols, thus leave the reading's
/// refinements to the symbols: two of versions 35 and 37, turned by half
/// a turn six modules apart, lost all 32 to the groups across them and
/// neither was read. In measurement 0331's corpus and photographs no
/// symbol is refused.
const TIMING_SHARE: f64 = 0.75;

/// The distance between two points, in pixels.
fn distance(from: Point, to: Point) -> f64 {
    (f64::from(to.x) - f64::from(from.x)).hypot(f64::from(to.y) - f64::from(from.y))
}

/// How often the pixel changes along the line from `from` to `to`, each
/// pixel taken from `budget`'s pixels of the lines; `None` where they run
/// out.
fn transitions(
    raster: &Raster,
    from: Point,
    to: Point,
    budget: &mut SearchBudget,
) -> Option<usize> {
    let mut count = 0;
    let mut previous = None;
    for (x, y) in DigitalLine::new(from, to) {
        if !budget.take_line_pixel() {
            return None;
        }
        let pixel = raster.pixel(
            usize::try_from(x).unwrap_or(usize::MAX),
            usize::try_from(y).unwrap_or(usize::MAX),
        );
        if previous.is_some_and(|previous| previous != pixel) {
            count += 1;
        }
        previous = Some(pixel);
    }
    Some(count)
}

/// The alignment pattern nearest the estimate `seed`: a spiral out from
/// it to the first unclaimed dark region about a module's size -- between
/// half and twice the area a module of the two finder patterns has there
/// -- no farther than ten modules, each place visited taken from
/// `budget`. `None` where there is none, where the budget runs out, and
/// where a module would cover more than a hundredth of the image, which no
/// symbol with an alignment pattern seen whole has.
fn alignment_pattern(
    raster: &mut Raster,
    seed: Point,
    below: &FinderPattern,
    beside: &FinderPattern,
    budget: &mut SearchBudget,
) -> Option<Point> {
    let (u, v) = below.homography.preimage_of(seed);
    let down = below.homography.image_of(u, v + 1.0)?;
    let (u, v) = beside.homography.preimage_of(seed);
    let across = beside.homography.image_of(u + 1.0, v)?;
    let (seed_x, seed_y) = seed.wide();
    let (down_x, down_y) = down.wide();
    let (across_x, across_y) = across.wide();
    let area = (down_x - seed_x)
        .checked_mul(-(across_y - seed_y))?
        .checked_add((down_y - seed_y).checked_mul(across_x - seed_x)?)?
        .unsigned_abs();
    let pixels = u64::try_from(raster.width() * raster.height()).ok()?;
    if area > pixels / 100 {
        return None;
    }
    let (mut x, mut y) = (seed_x, seed_y);
    let mut direction = 0;
    let mut step: u64 = 1;
    // The area is at most a hundredth of the image's pixels, so the spiral
    // visits at most about as many places as the image has pixels.
    while step * step < area * 100 {
        let (towards_x, towards_y) = [(1, 0), (0, -1), (-1, 0), (0, 1)][direction];
        for _ in 0..step {
            if !budget.take() {
                return None;
            }
            if let Some(found) = alignment_region(raster, x, y, area) {
                return Some(found);
            }
            x += towards_x;
            y += towards_y;
        }
        direction = (direction + 1) % 4;
        if direction % 2 == 0 {
            step += 1;
        }
    }
    None
}

/// The point `(x, y)`, where its pixel is in an unclaimed dark region of
/// between half and twice `area` pixels.
fn alignment_region(raster: &mut Raster, x: i64, y: i64, area: u64) -> Option<Point> {
    let point = Point::new(i32::try_from(x).ok()?, i32::try_from(y).ok()?);
    let (column, row) = point.pixel(raster.width(), raster.height())?;
    let region = raster.region(column, row)?;
    let pixels = u64::try_from(region.pixels).ok()?;
    (pixels >= area / 2 && pixels <= area * 2).then_some(point)
}

/// The pixel of an area farthest to the left of a line's direction.
#[derive(Debug, Clone, Copy)]
struct LeftMost {
    /// The line's direction.
    direction: (i64, i64),
    /// The leftmost pixel yet.
    best: Point,
    /// How far to the right it lies: the lower, the farther left.
    score: i64,
}

impl SpanVisitor for LeftMost {
    fn visit(&mut self, span: Span) {
        for x in [span.left, span.right] {
            let point = Point::of_pixel(x, span.y);
            let (x, y) = point.wide();
            let score = -self.direction.1 * x + self.direction.0 * y;
            if score < self.score {
                self.score = score;
                self.best = point;
            }
        }
    }
}

/// The homography adjusted until the patterns of the version agree with
/// the image best: each coefficient moved up and down by a step -- two
/// per cent of it at first, halved after each of five passes -- and the
/// move kept where it raises the agreement.
fn refined(raster: &Raster, mut homography: Homography, version: u8) -> Homography {
    let modules = pattern_modules(version);
    let mut best = agreement(raster, &homography, &modules).agreement;
    let mut steps = homography.0.map(|coefficient| coefficient * 0.02);
    for _ in 0..5 {
        for (index, step) in steps.iter().enumerate() {
            for change in [-*step, *step] {
                let old = homography.0[index];
                homography.0[index] = old + change;
                let trial = agreement(raster, &homography, &modules).agreement;
                if trial > best {
                    best = trial;
                } else {
                    homography.0[index] = old;
                }
            }
        }
        for step in &mut steps {
            *step *= 0.5;
        }
    }
    homography
}

/// A module of a symbol's function patterns, `(column, row)`, and what it
/// is: 1 dark, -1 light.
type PatternModule = (i32, i32, i64);

/// The modules of the function patterns of `version` -- its timing
/// patterns, its three finder patterns and every alignment pattern --, each
/// with what it is.
fn pattern_modules(version: u8) -> Vec<PatternModule> {
    let side = i32::from(versions::side_u16(version));
    let mut modules = Vec::new();
    for module in 0..side - 14 {
        // The timing patterns start light at module 7: odd modules dark.
        let expected = if module % 2 == 1 { 1 } else { -1 };
        modules.push((module + 7, 6, expected));
        modules.push((6, module + 7, expected));
    }
    for (x, y) in [(0, 0), (side - 7, 0), (0, side - 7)] {
        // The stone, its centre and the ring around it; the light ring
        // around the stone; the dark ring outermost.
        for (radius, expected) in [(0, 1), (1, 1), (2, -1), (3, 1)] {
            ring(&mut modules, (x + 3, y + 3), radius, expected);
        }
    }
    let centres: Vec<i32> = versions::version(version)
        .map_or(&[][..], |held| held.alignment)
        .iter()
        .filter_map(|centre| i32::try_from(*centre).ok())
        .collect();
    let count = centres.len();
    let mut alignments = Vec::new();
    // The patterns on the timing patterns, then those inside, which leave
    // out the three where the finder patterns are.
    for centre in centres.iter().take(count.saturating_sub(1)).skip(1) {
        alignments.extend([(6, *centre), (*centre, 6)]);
    }
    for row in centres.iter().skip(1) {
        for column in centres.iter().skip(1) {
            alignments.push((*column, *row));
        }
    }
    for centre in alignments {
        // Its dark centre, its light ring, its dark ring.
        for (radius, expected) in [(0, 1), (1, -1), (2, 1)] {
            ring(&mut modules, centre, radius, expected);
        }
    }
    modules
}

/// The modules of the ring `radius` from the module `(x, y)` -- the module
/// itself where `radius` is nought --, pushed onto `modules` as `expected`.
fn ring(modules: &mut Vec<PatternModule>, (x, y): (i32, i32), radius: i32, expected: i64) {
    if radius == 0 {
        modules.push((x, y, expected));
    }
    for offset in 0..radius * 2 {
        modules.extend([
            (x - radius + offset, y - radius, expected),
            (x - radius, y + radius - offset, expected),
            (x + radius, y - radius + offset, expected),
            (x + radius - offset, y + radius, expected),
        ]);
    }
}

/// How well the image agrees with the function pattern `modules` seen
/// through `homography`: each module's nine points counted up where the
/// module is as expected and down where it is not, out of the points that
/// lie in the image.
fn agreement(raster: &Raster, homography: &Homography, modules: &[PatternModule]) -> Conformity {
    let mut conformity = Conformity {
        agreement: 0,
        most: 0,
    };
    for (x, y, expected) in modules {
        let (dark, inside) = cell(raster, homography, *x, *y);
        conformity.agreement += expected * dark;
        conformity.most += inside;
    }
    conformity
}

/// The agreement of the module `(x, y)` with being dark, and how many of
/// its points lie in the image: nine points across it, each one up where
/// its pixel is dark and down where it is light; a point outside the image
/// counts nothing.
fn cell(raster: &Raster, homography: &Homography, x: i32, y: i32) -> (i64, i64) {
    const OFFSETS: [f64; 3] = [0.3, 0.5, 0.7];
    let (mut score, mut inside) = (0, 0);
    for down in OFFSETS {
        for across in OFFSETS {
            let place = homography
                .image_of(f64::from(x) + across, f64::from(y) + down)
                .and_then(|point| point.pixel(raster.width(), raster.height()));
            if let Some(pixel) = place {
                score += if is_dark(raster, pixel) { 1 } else { -1 };
                inside += 1;
            }
        }
    }
    (score, inside)
}

#[cfg(test)]
mod tests {
    use super::{
        LeftMost, Location, MOST_REFINEMENTS, SearchBudget, alignment_pattern, cell, clamped,
        measured_version, placed, rotated, transitions,
    };
    use crate::ErrorCorrectionLevel;
    use crate::encode::{Segment, encode};
    use crate::finder::{self, FinderPattern};
    use crate::geometry::{Homography, Point};
    use crate::raster::{Pixel, Raster, Unobserved};

    fn upright(x: i32, y: i32, side: i32) -> FinderPattern {
        let corners = [
            Point::new(x, y),
            Point::new(x + side, y),
            Point::new(x + side, y + side),
            Point::new(x, y + side),
        ];
        FinderPattern::of_corners(corners, 1000, 1000).expect("an upright square")
    }

    /// A version-2 symbol -- one alignment pattern -- of four pixels a
    /// module with a quiet zone of four, and its finder patterns in the
    /// order [`located`] takes them: below the corner, the corner, beside
    /// it.
    fn version_2() -> (Raster, [FinderPattern; 3]) {
        let symbol = encode(
            &[Segment::bytes(b"An alignment pattern")],
            ErrorCorrectionLevel::Medium,
            None,
        )
        .expect("twenty bytes fit version 2-M");
        assert_eq!(symbol.version(), 2);
        let side = (symbol.side() + 8) * 4;
        let mut raster = Raster::new(side, side, |x, y| {
            let (column, row) = ((x / 4).wrapping_sub(4), (y / 4).wrapping_sub(4));
            column < symbol.side() && row < symbol.side() && symbol.is_dark(row, column)
        });
        let patterns = finder::located(&mut raster);
        let [first, second, third] = patterns[..] else {
            panic!("three finder patterns, not {}", patterns.len());
        };
        let mut sorted = [first, second, third];
        sorted.sort_by_key(|pattern| (pattern.centre.x + pattern.centre.y, pattern.centre.x));
        // The corner nearest the origin, then the one below it (the
        // smaller x of the other two), then the one beside it.
        let [corner, below, beside] = sorted;
        (raster, [below, corner, beside])
    }

    /// Verifies: REQ-QR-7. Technique: boundary. Oracle: invariant (a
    /// group is placed only with a refinement left, and each place of its
    /// alignment pattern refined only with one of the reading's budget).
    #[test]
    fn a_group_is_located_only_with_a_refinement_left() {
        let (mut raster, group) = version_2();
        let pixels = u64::try_from(raster.width() * raster.height()).expect("a count");
        let mut none = SearchBudget::with(pixels, 0);
        assert_eq!(placed(&mut raster, &group, &mut none), None, "no search");
        assert_eq!(none.spent(), 0, "no place of a spiral visited");
        let mut one = SearchBudget::with(pixels, 1);
        let placement = placed(&mut raster, &group, &mut one).expect("the symbol is placed");
        assert!(placement.has_both_timing_patterns());
        assert!(
            placement.places() >= 2,
            "the pattern found and the estimate"
        );
        let location = placement
            .located(&raster, 0, &mut one)
            .expect("located at the pattern found");
        assert_eq!(location.version, 2);
        assert_eq!(one.refinements_left(), 0);
        assert_eq!(placement.located(&raster, 1, &mut one), None, "none left");
        let mut more = SearchBudget::with(pixels, 2);
        assert!(placement.located(&raster, 1, &mut more).is_some());
        assert_eq!(
            placement.located(&raster, placement.places(), &mut more),
            None,
            "no such place"
        );
        assert_eq!(
            SearchBudget::of(&raster).refinements_left(),
            MOST_REFINEMENTS,
            "a reading starts with {MOST_REFINEMENTS}"
        );
    }

    /// Verifies: REQ-QR-4, REQ-QR-7. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn a_pattern_is_turned_to_its_corner_outermost_from_the_hypotenuse() {
        // The hypotenuse of an upright symbol runs from below the corner,
        // (0, 100), up and to the right: the corner's side of it is the top
        // left, where each pattern's outer corner is.
        let pattern = upright(0, 0, 7);
        let turned = rotated(pattern, (0, 100), (100, -100)).expect("a square turned");
        assert_eq!(turned.corners[0], Point::new(0, 0));
        let turned = rotated(pattern, (100, 0), (-100, 100)).expect("a square turned");
        assert_eq!(
            turned.corners[0],
            Point::new(7, 7),
            "the other way round, the far corner"
        );
        assert_eq!(turned.centre, pattern.centre);
    }

    /// Verifies: REQ-QR-4, REQ-QR-7. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn transitions_count_the_changes_along_a_line() {
        let row = ".#.#..##.";
        let raster = Raster::new(row.len(), 1, |x, _| row.as_bytes()[x] == b'#');
        let mut budget = SearchBudget::with(100, 0);
        let mut count = |from, to| transitions(&raster, from, to, &mut budget);
        assert_eq!(count(Point::new(0, 0), Point::new(8, 0)), Some(6));
        assert_eq!(count(Point::new(8, 0), Point::new(8, 0)), Some(0));
        assert_eq!(
            count(Point::new(-2, 0), Point::new(0, 0)),
            Some(0),
            "outside is white"
        );
    }

    /// Verifies: REQ-QR-7. Technique: boundary. Oracle: invariant (each
    /// pixel a line crosses is one place of the reading's budget).
    #[test]
    fn a_timing_line_takes_a_place_a_pixel_and_stops_where_none_is_left() {
        let row = ".#.#..##.";
        let raster = Raster::new(row.len(), 1, |x, _| row.as_bytes()[x] == b'#');
        let (from, to) = (Point::new(0, 0), Point::new(8, 0));
        let mut exact = SearchBudget::with(9, 0);
        assert_eq!(transitions(&raster, from, to, &mut exact), Some(6));
        assert_eq!(exact.line_pixels_left(), 0, "nine pixels from 0 to 8");
        assert_eq!(exact.spent(), 0, "no place of a spiral");
        let mut short = SearchBudget::with(8, 0);
        assert_eq!(transitions(&raster, from, to, &mut short), None);
    }

    /// Verifies: REQ-QR-4, REQ-QR-7. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn a_timing_line_ending_outside_the_image_measures_no_version() {
        let raster = Raster::new(5, 5, |_, _| false);
        let group = [upright(0, 0, 7), upright(0, 0, 7), upright(0, 0, 7)];
        assert_eq!(
            measured_version(&raster, &group, &mut SearchBudget::of(&raster)),
            None,
            "the corner's inner ring is outside"
        );
    }

    /// Verifies: REQ-QR-4, REQ-QR-7. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn a_count_too_small_or_too_large_measures_no_version() {
        let blank = Raster::new(100, 100, |_, _| false);
        let group = [upright(0, 20, 7), upright(0, 0, 7), upright(20, 0, 7)];
        let mut budget = SearchBudget::of(&blank);
        assert_eq!(
            measured_version(&blank, &group, &mut budget),
            None,
            "no change at all"
        );
        // A checkerboard of single pixels: 11 changes between the inner
        // rings at (7, 7) and (18, 7), version 2 -- and 794, beyond
        // version 40.
        let striped = Raster::new(1000, 1000, |x, y| (x + y) % 2 == 0);
        let mut budget = SearchBudget::of(&striped);
        let near = [upright(0, 17, 7), upright(0, 0, 7), upright(17, 0, 7)];
        assert_eq!(
            measured_version(&striped, &near, &mut budget),
            Some((2, true))
        );
        let far = [upright(0, 800, 7), upright(0, 0, 7), upright(800, 0, 7)];
        assert_eq!(measured_version(&striped, &far, &mut budget), None);
    }

    /// Verifies: REQ-QR-4. Technique: partition, boundary. Oracle:
    /// specification (ISO/IEC 18004:2015 6.3.5: a timing pattern
    /// alternates module by module).
    #[test]
    fn a_line_that_changes_at_fewer_than_three_quarters_of_its_modules_is_no_timing_pattern() {
        let measured = |group: &[FinderPattern; 3], dark: fn(usize, usize) -> bool| {
            let raster = Raster::new(100, 100, dark);
            measured_version(&raster, group, &mut SearchBudget::of(&raster))
        };
        // Patterns of one pixel a module, their inner rings 11 apart.
        let near = [upright(0, 17, 7), upright(0, 0, 7), upright(17, 0, 7)];
        // Columns of one pixel: the line across changes at all 11, the
        // line down at none -- the larger count is taken, and only one
        // line is a timing pattern.
        assert_eq!(measured(&near, |x, _| x % 2 == 0), Some((2, false)));
        // Squares of two pixels: 6 changes of 11 modules, as a line
        // through data has -- version 1 by its count alone.
        assert_eq!(measured(&near, |x, y| (x / 2 + y / 2) % 2 == 0), None);
        // Patterns of two pixels a module over a checkerboard of one: both
        // lines change at every pixel, twice a module -- more than a
        // timing pattern can.
        let coarse = [upright(0, 34, 14), upright(0, 0, 14), upright(34, 0, 14)];
        assert_eq!(measured(&coarse, |x, y| (x + y) % 2 == 0), None);
    }

    /// Verifies: REQ-QR-4, REQ-QR-7. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn the_spiral_finds_a_region_of_a_module_s_size_and_passes_others() {
        // Modules of four pixels; the seed at (40, 40) on a dark region of
        // one pixel, a region of four pixels two to the right, which the
        // spiral meets at (42, 41).
        let mut raster = Raster::new(100, 100, |x, y| {
            (x, y) == (40, 40) || ((42..44).contains(&x) && (40..42).contains(&y))
        });
        let below = upright(0, 50, 14);
        let beside = upright(50, 0, 14);
        let mut budget = SearchBudget::of(&raster);
        let found = alignment_pattern(
            &mut raster,
            Point::new(40, 40),
            &below,
            &beside,
            &mut budget,
        );
        assert_eq!(found, Some(Point::new(42, 41)));
    }

    /// Verifies: REQ-QR-4, REQ-QR-7. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn the_spiral_stops_where_the_reading_s_budget_is_spent() {
        // The region of the test above, a dozen places into the spiral:
        // found within a hundred places, not within five.
        let draw = |x: usize, y: usize| {
            (x, y) == (40, 40) || ((42..44).contains(&x) && (40..42).contains(&y))
        };
        let below = upright(0, 50, 14);
        let beside = upright(50, 0, 14);
        let mut raster = Raster::new(100, 100, draw);
        let mut short = SearchBudget::with(5, 0);
        assert_eq!(
            alignment_pattern(&mut raster, Point::new(40, 40), &below, &beside, &mut short),
            None
        );
        assert_eq!(short.spent(), 5);
        let mut raster = Raster::new(100, 100, draw);
        let mut enough = SearchBudget::with(100, 0);
        assert_eq!(
            alignment_pattern(
                &mut raster,
                Point::new(40, 40),
                &below,
                &beside,
                &mut enough
            ),
            Some(Point::new(42, 41))
        );
    }

    /// Verifies: REQ-QR-4, REQ-QR-7. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn the_spiral_passes_a_claimed_region_and_gives_up_past_ten_modules() {
        let mut raster = Raster::new(100, 100, |x, y| {
            (40..42).contains(&x) && (40..42).contains(&y)
        });
        raster.repainted(40, 40, Pixel::Alignment, Unobserved);
        let below = upright(0, 50, 14);
        let beside = upright(50, 0, 14);
        let mut budget = SearchBudget::of(&raster);
        assert_eq!(
            alignment_pattern(
                &mut raster,
                Point::new(40, 40),
                &below,
                &beside,
                &mut budget
            ),
            None
        );
    }

    /// Verifies: REQ-QR-4, REQ-QR-7. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn a_module_too_large_for_the_image_has_no_alignment_pattern() {
        let mut raster = Raster::new(100, 100, |_, _| true);
        // Modules of eleven pixels: 121 pixels, more than a hundredth.
        let below = upright(0, 50, 77);
        let beside = upright(50, 0, 77);
        let mut budget = SearchBudget::of(&raster);
        assert_eq!(
            alignment_pattern(
                &mut raster,
                Point::new(40, 40),
                &below,
                &beside,
                &mut budget
            ),
            None
        );
    }

    /// Verifies: REQ-QR-4, REQ-QR-7. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn the_leftmost_pixel_of_an_area_is_the_farthest_left_of_the_line() {
        let mut raster = Raster::new(5, 5, |x, y| (1..4).contains(&x) && (1..4).contains(&y));
        let found = raster.repainted(
            2,
            2,
            Pixel::Alignment,
            LeftMost {
                direction: (1, 1),
                best: Point::new(2, 2),
                score: 0,
            },
        );
        // Left of the direction (1, 1), in the image's axes with y down, is
        // up and to the right.
        assert_eq!(found.best, Point::new(3, 1));
    }

    /// Verifies: REQ-QR-4, REQ-QR-7. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn a_place_is_held_to_the_image_s_edge() {
        let raster = Raster::new(10, 20, |_, _| false);
        assert_eq!(clamped(&raster, Point::new(-5, 30)), (0, 19));
        assert_eq!(clamped(&raster, Point::new(3, 4)), (3, 4));
    }

    /// Verifies: REQ-QR-4, REQ-QR-7. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn patterns_without_a_symbol_between_them_locate_none() {
        let mut raster = Raster::new(200, 200, |_, _| false);
        let group = [
            upright(10, 100, 14),
            upright(10, 10, 14),
            upright(100, 10, 14),
        ];
        let mut budget = SearchBudget::of(&raster);
        assert_eq!(placed(&mut raster, &group, &mut budget), None);
    }

    /// Verifies: REQ-QR-4. Technique: partition, boundary. Oracle:
    /// specification (the square of the modules seen through the
    /// homography).
    #[test]
    fn a_symbol_covers_the_points_on_its_modules_and_no_other() {
        // A version-1 symbol of two pixels a module, its outer corner at
        // (10, 20): its modules cover x from 10 to 52 and y from 20 to 62.
        let upright = Location {
            version: 1,
            homography: Homography([2.0, 0.0, 10.0, 0.0, 2.0, 20.0, 0.0, 0.0]),
        };
        for (point, covered) in [
            (Point::new(10, 20), true),
            (Point::new(52, 62), true),
            (Point::new(31, 41), true),
            (Point::new(9, 41), false),
            (Point::new(53, 41), false),
            (Point::new(31, 19), false),
            (Point::new(31, 63), false),
        ] {
            assert_eq!(upright.covers(point), covered, "{point:?}");
        }
        // Turned a quarter, its outer corner at (60, 0): the modules run
        // down the image's x and along its y.
        let turned = Location {
            version: 1,
            homography: Homography([0.0, -2.0, 60.0, 2.0, 0.0, 0.0, 0.0, 0.0]),
        };
        assert!(turned.covers(Point::new(40, 21)));
        assert!(!turned.covers(Point::new(61, 21)), "beyond its first row");
        assert!(!turned.covers(Point::new(40, 43)), "beyond its last column");
        // A homography without an inverse gives no point a place.
        let flat = Location {
            version: 1,
            homography: Homography([0.0; 8]),
        };
        assert!(!flat.covers(Point::new(0, 0)));
    }

    /// Verifies: REQ-QR-4. Technique: partition. Oracle: specification
    /// (the function patterns ISO/IEC 18004:2015 6.3 places: version 2's
    /// timing patterns of eleven modules each, three finder patterns of 49
    /// and one alignment pattern of 25).
    #[test]
    fn a_symbol_seen_where_it_lies_conforms_wholly_and_a_module_off_less() {
        let (raster, _) = version_2();
        // Four pixels a module, the symbol's outer corner at (16, 16), and
        // the same a module to the right.
        let at = |right: f64| Location {
            version: 2,
            homography: Homography([4.0, 0.0, 16.0 + right, 0.0, 4.0, 16.0, 0.0, 0.0]),
        };
        let (exact, off) = (at(0.0).conformity(&raster), at(4.0).conformity(&raster));
        assert_eq!(exact.most, 9 * (2 * 11 + 3 * 49 + 25));
        assert_eq!(
            exact.agreement, exact.most,
            "every point as the standard places it"
        );
        assert_eq!(off.most, exact.most);
        assert!(off.agreement < off.most, "{off:?}");
        assert!(exact.compared(off).is_gt());
        assert!(off.compared(exact).is_lt());
        assert!(exact.compared(exact).is_eq());
    }

    /// Verifies: REQ-QR-4, REQ-QR-7. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn a_module_s_agreement_counts_its_nine_points_inside_the_image() {
        // Modules of two pixels; the first module dark.
        let raster = Raster::new(10, 10, |x, y| x < 2 && y < 2);
        let doubled = Homography([2.0, 0.0, 0.0, 0.0, 2.0, 0.0, 0.0, 0.0]);
        assert_eq!(
            cell(&raster, &doubled, 0, 0),
            (9, 9),
            "dark where dark is expected"
        );
        assert_eq!(cell(&raster, &doubled, 2, 2), (-9, 9), "light");
        assert_eq!(
            cell(&raster, &doubled, -5, 0),
            (0, 0),
            "outside the image, nothing"
        );
        // Modules of 2.6 pixels: the points of module (3, 3) fall at 8.58,
        // 9.1 and 9.62 each way, the last rounded outside -- four of nine
        // inside, each light.
        let wider = Homography([2.6, 0.0, 0.0, 0.0, 2.6, 0.0, 0.0, 0.0]);
        assert_eq!(cell(&raster, &wider, 3, 3), (-4, 4), "partly inside");
    }
}
