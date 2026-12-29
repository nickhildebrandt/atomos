// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! A region of an output: pixels as a list of rectangles that never
//! overlap, as `cairo_region_t` and pixman's regions are to Clutter, cut to
//! what damage needs. The rectangles never overlapping is what lets a
//! frame draw a translucent surface once per rectangle and blend each pixel
//! once.
//!
//! A region holds at most [`MOST_RECTANGLES`]: damage past it becomes its
//! bounding box, which covers more pixels than changed and never fewer, so
//! a scattered frame costs at most one rectangle's draw per surface. A
//! region of what is hidden ([`Region::add_exact`]) instead drops what does
//! not fit, so that it never claims a pixel hidden that is not.
//!
//! Every edge is reckoned in `i64`, so that no rectangle a client can
//! describe overflows; what reaches the output is cut to it first.

use atomos_graphics::Rect;

/// The most rectangles a region holds.
pub const MOST_RECTANGLES: usize = 32;

/// A region: rectangles of at least one pixel each, none overlapping
/// another. Its buffers are kept between frames, so that once warm a frame
/// allocates nothing for it.
#[derive(Debug, Default)]
pub struct Region {
    rectangles: Vec<Rect>,
    pieces: Vec<Rect>,
    next: Vec<Rect>,
}

impl Region {
    /// The empty region.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            rectangles: Vec::new(),
            pieces: Vec::new(),
            next: Vec::new(),
        }
    }

    /// The region's rectangles, none overlapping another.
    #[must_use]
    pub fn rectangles(&self) -> &[Rect] {
        &self.rectangles
    }

    /// Whether it holds no pixel.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rectangles.is_empty()
    }

    /// The pixels it holds.
    #[must_use]
    pub fn area(&self) -> u64 {
        self.rectangles.iter().map(|rect| area(*rect)).sum()
    }

    /// Empties it, its buffers kept.
    pub fn clear(&mut self) {
        self.rectangles.clear();
    }

    /// Becomes `other`, its buffers kept.
    pub fn assign(&mut self, other: &Self) {
        self.rectangles.clear();
        self.rectangles.extend_from_slice(&other.rectangles);
    }

    /// The smallest rectangle holding the whole region; `None` for the empty
    /// one.
    #[must_use]
    pub fn bounds(&self) -> Option<Rect> {
        let mut rectangles = self.rectangles.iter().copied();
        let first = rectangles.next()?;
        Some(rectangles.fold(first, bounding))
    }

    /// `rect` added: the pixels it covers that the region did not become
    /// rectangles of their own. Past [`MOST_RECTANGLES`] the region becomes
    /// its bounding box. An empty rectangle adds nothing.
    pub fn add(&mut self, rect: Rect) {
        if is_empty(rect) {
            return;
        }
        // What the new rectangle holds whole goes, so that the region does
        // not fray into the pieces around it.
        self.rectangles.retain(|kept| !contains(rect, *kept));
        self.uncovered(rect);
        self.rectangles.append(&mut self.pieces);
        if self.rectangles.len() > MOST_RECTANGLES
            && let Some(bounds) = self.bounds()
        {
            self.rectangles.clear();
            self.rectangles.push(bounds);
        }
    }

    /// Every rectangle of `other` added.
    pub fn add_region(&mut self, other: &Self) {
        for rect in &other.rectangles {
            self.add(*rect);
        }
    }

    /// `rect` added where it fits in [`MOST_RECTANGLES`] whole; left out
    /// otherwise. Returns whether it was added: a region of what is hidden
    /// must never hold more than is.
    pub fn add_exact(&mut self, rect: Rect) -> bool {
        if is_empty(rect) {
            return true;
        }
        self.uncovered(rect);
        if self.rectangles.len() + self.pieces.len() > MOST_RECTANGLES {
            self.pieces.clear();
            return false;
        }
        self.rectangles.append(&mut self.pieces);
        true
    }

    /// `hole` taken out: each rectangle it reaches becomes the pieces of it
    /// around the hole. Past [`MOST_RECTANGLES`] the pieces that do not fit
    /// are left out, so that, as [`Region::add_exact`] keeps it, a region
    /// of what hides never holds more than it should.
    pub fn subtract(&mut self, hole: Rect) {
        if is_empty(hole) {
            return;
        }
        self.next.clear();
        for kept in &self.rectangles {
            subtract(*kept, hole, &mut self.next);
        }
        self.next.truncate(MOST_RECTANGLES);
        std::mem::swap(&mut self.rectangles, &mut self.next);
    }

    /// The region cut to `bounds`.
    pub fn clip(&mut self, bounds: Rect) {
        self.rectangles
            .retain_mut(|rect| match intersection(*rect, bounds) {
                Some(cut) => {
                    *rect = cut;
                    true
                }
                None => false,
            });
    }

    /// The parts of `rect` this region does not cover, pushed onto `into`:
    /// rectangles that overlap neither each other nor the region.
    pub fn subtracted_from(&mut self, rect: Rect, into: &mut Vec<Rect>) {
        if is_empty(rect) {
            return;
        }
        self.uncovered(rect);
        into.append(&mut self.pieces);
    }

    /// The parts of `rect` the region does not cover, in `self.pieces`.
    fn uncovered(&mut self, rect: Rect) {
        self.pieces.clear();
        self.pieces.push(rect);
        for kept in &self.rectangles {
            self.next.clear();
            for piece in &self.pieces {
                subtract(*piece, *kept, &mut self.next);
            }
            std::mem::swap(&mut self.pieces, &mut self.next);
            if self.pieces.is_empty() {
                break;
            }
        }
    }
}

/// A rectangle's edges: left, top, right and bottom.
fn edges(rect: Rect) -> (i64, i64, i64, i64) {
    let (left, top) = (i64::from(rect.x), i64::from(rect.y));
    (
        left,
        top,
        left + i64::from(rect.width),
        top + i64::from(rect.height),
    )
}

/// The rectangle of edges -- left, top, right and bottom -- held to what a
/// [`Rect`] holds: a corner beyond `i32`'s ends is moved to them, and so
/// is a far edge; one whose far edge is not past its near one is empty.
#[must_use]
pub fn of_edges(left: i64, top: i64, right: i64, bottom: i64) -> Rect {
    let corner = |value: i64| {
        i32::try_from(value.clamp(i64::from(i32::MIN), i64::from(i32::MAX))).unwrap_or_default()
    };
    let (x, y) = (corner(left), corner(top));
    let length = |start: i32, end: i64| {
        u32::try_from(
            end.saturating_sub(i64::from(start))
                .clamp(0, i64::from(u32::MAX)),
        )
        .unwrap_or_default()
    };
    Rect {
        x,
        y,
        width: length(x, right),
        height: length(y, bottom),
    }
}

/// Whether `rect` holds no pixel.
#[must_use]
pub fn is_empty(rect: Rect) -> bool {
    rect.width == 0 || rect.height == 0
}

/// The pixels `rect` holds.
#[must_use]
pub fn area(rect: Rect) -> u64 {
    u64::from(rect.width) * u64::from(rect.height)
}

/// What `one` and `other` share; `None` where that is no pixel.
#[must_use]
pub fn intersection(one: Rect, other: Rect) -> Option<Rect> {
    let (left, top, right, bottom) = edges(one);
    let (other_left, other_top, other_right, other_bottom) = edges(other);
    let (left, top) = (left.max(other_left), top.max(other_top));
    let (right, bottom) = (right.min(other_right), bottom.min(other_bottom));
    (left < right && top < bottom).then(|| of_edges(left, top, right, bottom))
}

/// The smallest rectangle holding both.
#[must_use]
pub fn bounding(one: Rect, other: Rect) -> Rect {
    let (left, top, right, bottom) = edges(one);
    let (other_left, other_top, other_right, other_bottom) = edges(other);
    of_edges(
        left.min(other_left),
        top.min(other_top),
        right.max(other_right),
        bottom.max(other_bottom),
    )
}

/// Whether `outer` holds every pixel of `inner`.
fn contains(outer: Rect, inner: Rect) -> bool {
    let (left, top, right, bottom) = edges(outer);
    let (inner_left, inner_top, inner_right, inner_bottom) = edges(inner);
    left <= inner_left && top <= inner_top && right >= inner_right && bottom >= inner_bottom
}

/// `rect` less `hole`, as at most four rectangles pushed onto `into`: the
/// band above the hole, the band below, and the two sides between.
fn subtract(rect: Rect, hole: Rect, into: &mut Vec<Rect>) {
    let Some(hole) = intersection(rect, hole) else {
        into.push(rect);
        return;
    };
    let (left, top, right, bottom) = edges(rect);
    let (hole_left, hole_top, hole_right, hole_bottom) = edges(hole);
    let pieces = [
        (left, top, right, hole_top),
        (left, hole_bottom, right, bottom),
        (left, hole_top, hole_left, hole_bottom),
        (hole_right, hole_top, right, hole_bottom),
    ];
    for (piece_left, piece_top, piece_right, piece_bottom) in pieces {
        if piece_left < piece_right && piece_top < piece_bottom {
            into.push(of_edges(piece_left, piece_top, piece_right, piece_bottom));
        }
    }
}

#[cfg(test)]
mod tests {
    use atomos_graphics::Rect;
    use proptest::prelude::{Strategy, prop_assert, prop_assert_eq, proptest};

    use super::{MOST_RECTANGLES, Region, area, bounding, intersection, is_empty, of_edges};

    fn rect(x: i32, y: i32, width: u32, height: u32) -> Rect {
        Rect {
            x,
            y,
            width,
            height,
        }
    }

    /// Whether `point` lies in `rect`.
    fn holds(rect: Rect, (x, y): (i64, i64)) -> bool {
        let (left, top) = (i64::from(rect.x), i64::from(rect.y));
        x >= left
            && y >= top
            && x < left + i64::from(rect.width)
            && y < top + i64::from(rect.height)
    }

    fn overlapping(region: &Region) -> bool {
        let rectangles = region.rectangles();
        rectangles.iter().enumerate().any(|(index, one)| {
            rectangles[index + 1..]
                .iter()
                .any(|other| intersection(*one, *other).is_some())
        })
    }

    fn small() -> impl Strategy<Value = Rect> {
        (0_i32..40, 0_i32..40, 0_u32..20, 0_u32..20)
            .prop_map(|(x, y, width, height)| rect(x, y, width, height))
    }

    #[test]
    fn two_overlapping_rectangles_cover_their_union_once() {
        let mut region = Region::new();
        region.add(rect(0, 0, 10, 10));
        region.add(rect(5, 5, 10, 10));
        assert_eq!(region.area(), 100 + 100 - 25);
        assert!(!overlapping(&region));
        assert_eq!(region.bounds(), Some(rect(0, 0, 15, 15)));
    }

    #[test]
    fn a_rectangle_holding_others_replaces_them() {
        let mut region = Region::new();
        region.add(rect(2, 2, 2, 2));
        region.add(rect(6, 6, 2, 2));
        region.add(rect(0, 0, 10, 10));
        assert_eq!(region.rectangles(), [rect(0, 0, 10, 10)]);
        // Added again, or inside, it changes nothing.
        region.add(rect(0, 0, 10, 10));
        region.add(rect(3, 3, 1, 1));
        assert_eq!(region.rectangles(), [rect(0, 0, 10, 10)]);
    }

    #[test]
    fn an_empty_rectangle_adds_nothing_and_an_empty_region_has_no_bounds() {
        let mut region = Region::new();
        region.add(rect(4, 4, 0, 9));
        assert!(region.add_exact(rect(4, 4, 9, 0)));
        assert!(region.is_empty());
        assert_eq!(region.bounds(), None);
        let mut pieces = Vec::new();
        region.subtracted_from(rect(1, 1, 0, 0), &mut pieces);
        assert_eq!(pieces, Vec::<Rect>::new());
    }

    #[test]
    fn past_its_most_rectangles_a_region_becomes_its_bounds() {
        let mut region = Region::new();
        for index in 0..=MOST_RECTANGLES {
            let at = i32::try_from(index).expect("a small index") * 4;
            region.add(rect(at, at, 1, 1));
        }
        assert_eq!(region.rectangles().len(), 1);
        let far = i32::try_from(MOST_RECTANGLES).expect("a small count") * 4;
        assert_eq!(
            region.bounds(),
            Some(rect(0, 0, far.unsigned_abs() + 1, far.unsigned_abs() + 1))
        );
    }

    #[test]
    fn what_hides_never_grows_past_what_was_added() {
        let mut hidden = Region::new();
        for index in 0..MOST_RECTANGLES {
            let at = i32::try_from(index).expect("a small index") * 4;
            assert!(hidden.add_exact(rect(at, 0, 1, 1)));
        }
        // A rectangle that would make more pieces than fit is left out.
        assert!(!hidden.add_exact(rect(1000, 0, 1, 1)));
        assert_eq!(hidden.rectangles().len(), MOST_RECTANGLES);
        assert_eq!(hidden.area(), MOST_RECTANGLES as u64);
        // One it already holds adds nothing, and fits.
        assert!(hidden.add_exact(rect(0, 0, 1, 1)));
    }

    #[test]
    fn a_hole_leaves_the_pieces_around_it_and_never_more_than_fit() {
        let mut region = Region::new();
        assert!(region.add_exact(rect(0, 0, 10, 10)));
        region.subtract(rect(4, 4, 2, 2));
        assert_eq!(region.area(), 100 - 4);
        assert!(!overlapping(&region));
        // An empty hole, or one beside the region, takes nothing.
        region.subtract(rect(5, 5, 0, 3));
        region.subtract(rect(20, 20, 4, 4));
        assert_eq!(region.area(), 100 - 4);
        // Holes that would cut it into more pieces than a region holds
        // leave out what does not fit: less, never more.
        let mut striped = Region::new();
        assert!(striped.add_exact(rect(0, 0, 200, 1)));
        for index in 0..=MOST_RECTANGLES {
            let at = i32::try_from(index).expect("a small index") * 3 + 1;
            striped.subtract(rect(at, 0, 1, 1));
        }
        assert_eq!(striped.rectangles().len(), MOST_RECTANGLES);
        assert!(striped.area() < 200 - u64::try_from(MOST_RECTANGLES).expect("a count"));
    }

    #[test]
    fn clipping_keeps_only_what_lies_inside() {
        let mut region = Region::new();
        region.add(rect(-5, -5, 10, 10));
        region.add(rect(50, 50, 10, 10));
        region.clip(rect(0, 0, 20, 20));
        assert_eq!(region.rectangles(), [rect(0, 0, 5, 5)]);
        let mut copy = Region::new();
        copy.assign(&region);
        assert_eq!(copy.rectangles(), region.rectangles());
        copy.clear();
        assert!(copy.is_empty());
    }

    #[test]
    fn rectangles_at_the_ends_of_the_coordinates_never_overflow() {
        let far = rect(i32::MAX - 1, i32::MAX - 1, u32::MAX, u32::MAX);
        let near = rect(i32::MIN, i32::MIN, u32::MAX, u32::MAX);
        let both = bounding(far, near);
        assert_eq!((both.x, both.y), (i32::MIN, i32::MIN));
        assert_eq!(both.width, u32::MAX);
        assert_eq!(intersection(far, rect(0, 0, 1, 1)), None);
        assert_eq!(of_edges(0, 0, -5, 3).width, 0);
        let widest = of_edges(i64::MIN, i64::MIN, i64::MAX, i64::MAX);
        assert_eq!((widest.x, widest.width), (i32::MIN, u32::MAX));
        assert!(is_empty(of_edges(3, 3, 3, 9)));
        assert_eq!(area(rect(0, 0, u32::MAX, 2)), u64::from(u32::MAX) * 2);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn a_region_covers_exactly_what_was_added_and_nothing_twice(
            added in proptest::collection::vec(small(), 0..12),
            probes in proptest::collection::vec((0_i64..64, 0_i64..64), 32),
        ) {
            let mut region = Region::new();
            for rect in &added {
                region.add(*rect);
            }
            prop_assert!(!overlapping(&region));
            prop_assert!(region.rectangles().len() <= MOST_RECTANGLES);
            prop_assert!(region.rectangles().iter().all(|rect| !is_empty(*rect)));
            for point in probes {
                let wanted = added.iter().any(|rect| holds(*rect, point));
                let covered = region.rectangles().iter().any(|rect| holds(*rect, point));
                prop_assert_eq!(covered, wanted, "{:?} of {:?}", point, added);
            }
        }

        #[test]
        fn a_region_of_what_hides_built_and_cut_holds_nothing_outside_its_rectangles(
            operations in proptest::collection::vec((proptest::bool::ANY, small()), 0..10),
            probes in proptest::collection::vec((0_i64..64, 0_i64..64), 32),
        ) {
            let mut hidden = Region::new();
            for (added, rect) in &operations {
                if *added {
                    hidden.add_exact(*rect);
                } else {
                    hidden.subtract(*rect);
                }
            }
            prop_assert!(!overlapping(&hidden));
            prop_assert!(hidden.rectangles().len() <= MOST_RECTANGLES);
            for point in probes {
                // The last operation that holds a point decides it, as
                // `wl_region` has it.
                let wanted = operations
                    .iter()
                    .rev()
                    .find(|(_, rect)| holds(*rect, point))
                    .is_some_and(|(added, _)| *added);
                let covered = hidden.rectangles().iter().any(|rect| holds(*rect, point));
                prop_assert!(!covered || wanted, "{:?} of {:?}", point, operations);
            }
        }

        #[test]
        fn what_is_subtracted_is_exactly_the_rest_and_never_overlaps(
            added in proptest::collection::vec(small(), 0..8),
            from in small(),
            probes in proptest::collection::vec((0_i64..64, 0_i64..64), 32),
        ) {
            let mut hidden = Region::new();
            for rect in &added {
                hidden.add_exact(*rect);
            }
            let mut pieces = Vec::new();
            hidden.subtracted_from(from, &mut pieces);
            let mut rest = Region::new();
            for piece in &pieces {
                prop_assert!(hidden.rectangles().iter().all(|kept| intersection(*kept, *piece).is_none()));
                rest.add(*piece);
            }
            prop_assert_eq!(rest.area(), pieces.iter().map(|piece| area(*piece)).sum::<u64>());
            for point in probes {
                let wanted = holds(from, point)
                    && !hidden.rectangles().iter().any(|rect| holds(*rect, point));
                prop_assert_eq!(pieces.iter().any(|rect| holds(*rect, point)), wanted);
            }
        }
    }
}
