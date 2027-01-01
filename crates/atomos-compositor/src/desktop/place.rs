// SPDX-License-Identifier: GPL-3.0-or-later

//! Where a new window goes: Mutter's `place.c`, as GNOME sets it
//! (`org.gnome.mutter center-new-windows`, true by default).
//!
//! A window with a parent -- a dialog, or any Wayland window that set one --
//! is centred over its parent horizontally and placed a third of the
//! parent's spare height below its top, so that twice as much space is left
//! below it as above ("visually centred", `meta_window_place`). Every other
//! window is centred in the work area and, where windows already stand
//! there, cascaded: moved down and right by Mutter's title bar height past
//! each window whose corner is within 15 pixels of where it would go,
//! starting a new cascade 50 pixels to the right once one runs off the
//! work area (`find_next_cascade`). A window that would cover more than
//! four fifths of the work area is maximised as it first shows
//! (`auto-maximize`, `MAX_UNMAXIMIZED_WINDOW_AREA`).
//!
//! What placement chooses is then held to the work area, as Mutter's
//! constraints hold a window on its monitor: the whole window where it
//! fits, its top left corner where it does not. No window is ever placed
//! off every output. The cascade runs left to right: the desktop speaks no
//! language written from right to left (D-20261227-2016), so none is
//! mirrored, as Mutter mirrors it for one.
//!
//! A modal dialog attached to its parent (the desktop's `dialog` module) is
//! not placed a third down but centred on its parent both ways, and held to
//! the work area the same way, wherever its parent goes (`constraints.c`,
//! `constrain_modal_dialog`): [`attached`].

use atomos_wayland::geometry::{Logical, Point, Rectangle, Size};

/// How far a window's corner may be from a cascade position and still be
/// counted as standing on it (`CASCADE_FUZZ`).
pub const CASCADE_FUZZ: i32 = 15;

/// How far right each new cascade starts from the one before
/// (`CASCADE_INTERVAL`).
pub const CASCADE_INTERVAL: i32 = 50;

/// How far each window of a cascade is moved down and right from the one
/// before: Mutter's title bar height (`META_WINDOW_TITLEBAR_HEIGHT`).
pub const CASCADE_STEP: i32 = 50;

/// The share of the work area, in thousandths, a window may cover without
/// being maximised as it first shows (`MAX_UNMAXIMIZED_WINDOW_AREA`, 0.8).
pub const MAXIMISED_ABOVE_PER_MILLE: i64 = 800;

/// Where a window of `size` goes on the work area `work`: over `parent`,
/// the window geometry of its parent where it has one shown, else centred
/// and cascaded past `others`, the window geometries of the windows shown
/// on its workspace; then held to the work area.
#[must_use]
pub fn place(
    size: Size<Logical>,
    work: Rectangle<Logical>,
    parent: Option<Rectangle<Logical>>,
    others: &[Rectangle<Logical>],
) -> Point<Logical> {
    let chosen = parent.map_or_else(
        || cascade(size, work, others),
        |parent| {
            Point::new(
                parent
                    .location
                    .x
                    .saturating_add(parent.size.width / 2)
                    .saturating_sub(size.width / 2),
                parent
                    .location
                    .y
                    .saturating_add(parent.size.height.saturating_sub(size.height) / 3),
            )
        },
    );
    hold(Rectangle::new(chosen, size), work)
}

/// Where a modal dialog of `size` attached to `parent`, its parent's window
/// geometry, goes on the work area `work`: centred on its parent across and
/// down, then held to the work area.
#[must_use]
pub fn attached(
    size: Size<Logical>,
    parent: Rectangle<Logical>,
    work: Rectangle<Logical>,
) -> Point<Logical> {
    // In i64, where a side and a half of i32 fit, then brought into i32.
    let centred = |start: i32, parent: i32, length: i32| {
        let centred = i64::from(start) + i64::from(parent / 2) - i64::from(length / 2);
        i32::try_from(centred).unwrap_or(if centred < 0 { i32::MIN } else { i32::MAX })
    };
    let chosen = Point::new(
        centred(parent.location.x, parent.size.width, size.width),
        centred(parent.location.y, parent.size.height, size.height),
    );
    hold(Rectangle::new(chosen, size), work)
}

/// Whether a window of `size` covers so much of the work area `work` that
/// it is maximised as it first shows.
#[must_use]
pub fn maximised_at_first(size: Size<Logical>, work: Rectangle<Logical>) -> bool {
    // In i128: two sides of i32 and the thousand of a per mille fit there,
    // and in i64 they do not.
    let area = |size: Size<Logical>| i128::from(size.width.max(0)) * i128::from(size.height.max(0));
    area(size) * 1000 > area(work.size) * i128::from(MAXIMISED_ABOVE_PER_MILLE)
}

/// The size a window `size` large is given back when it floats again:
/// where it covers more than four fifths of the work area `work`, it is
/// shrunk, its aspect kept, so that its longer side spans the square root
/// of four fifths of the work area's, but never below `smallest`
/// (`meta_window_unmaximize`).
#[must_use]
pub fn floating_size(
    size: Size<Logical>,
    work: Rectangle<Logical>,
    smallest: Size<Logical>,
) -> Size<Logical> {
    if !maximised_at_first(size, work) || size.width <= 0 || size.height <= 0 {
        return size;
    }
    // The square root of 0.8.
    let root_of_four_fifths = 0.894_427_190_999_915_9;
    let whole = |value: f64| {
        #[expect(
            clippy::cast_possible_truncation,
            reason = "a side within the work area, which is within i32"
        )]
        let whole = value.clamp(0.0, f64::from(i32::MAX)) as i32;
        whole
    };
    let (width, height) = (f64::from(size.width), f64::from(size.height));
    if size.width > size.height {
        let width = whole(f64::from(work.size.width) * root_of_four_fifths).max(smallest.width);
        let height = whole(f64::from(width) * height / f64::from(size.width)).max(smallest.height);
        Size::new(width, height)
    } else {
        let height = whole(f64::from(work.size.height) * root_of_four_fifths).max(smallest.height);
        let width = whole(f64::from(height) * width / f64::from(size.height)).max(smallest.width);
        Size::new(width, height)
    }
}

/// `rect` moved so that all of it is on the work area `work` where it fits,
/// and its top left corner where it does not: the place a window is held to.
#[must_use]
pub fn hold(rect: Rectangle<Logical>, work: Rectangle<Logical>) -> Point<Logical> {
    let axis = |at: i32, length: i32, start: i32, room: i32| {
        let end = start.saturating_add(room);
        // The far edge first, then the near one, so that a window larger
        // than the area keeps its corner on it.
        at.min(end.saturating_sub(length)).max(start)
    };
    Point::new(
        axis(
            rect.location.x,
            rect.size.width,
            work.location.x,
            work.size.width,
        ),
        axis(
            rect.location.y,
            rect.size.height,
            work.location.y,
            work.size.height,
        ),
    )
}

/// Mutter's `find_next_cascade` with `place_centered`, left to right: the
/// first cascade position from the centre that no window of `others`
/// stands on.
fn cascade(
    size: Size<Logical>,
    work: Rectangle<Logical>,
    others: &[Rectangle<Logical>],
) -> Point<Logical> {
    let centre = Point::<Logical>::new(
        work.location
            .x
            .saturating_add(work.size.width / 2)
            .saturating_sub(size.width / 2),
        work.location
            .y
            .saturating_add(work.size.height / 2)
            .saturating_sub(size.height / 2),
    );
    // The windows nearest the centred corner first, as
    // `window_distance_cmp` sorts them.
    let corner = (
        i64::from(work.size.width / 2 - size.width / 2),
        i64::from(work.size.height / 2 - size.height / 2),
    );
    let mut sorted: Vec<Rectangle<Logical>> = others.to_vec();
    sorted.sort_by_key(|other| {
        let dx = corner.0 - (i64::from(other.location.x) - i64::from(work.location.x));
        let dy = corner.1 - (i64::from(other.location.y) - i64::from(work.location.y));
        dx.saturating_mul(dx).saturating_add(dy.saturating_mul(dy))
    });
    let origin_y = centre.y.max(0);
    let mut x = centre.x;
    let mut y = origin_y;
    let right = work.location.x.saturating_add(work.size.width);
    let bottom = work.location.y.saturating_add(work.size.height);
    let mut stage = 0;
    let mut index = 0;
    while let Some(other) = sorted.get(index) {
        let nearby = other.location.x.abs_diff(x) < CASCADE_FUZZ.unsigned_abs()
            && other.location.y.abs_diff(y) < CASCADE_FUZZ.unsigned_abs();
        index += 1;
        if !nearby {
            continue;
        }
        x = other.location.x.saturating_add(CASCADE_STEP);
        y = other.location.y.saturating_add(CASCADE_STEP);
        let off = x.saturating_add(size.width) > right
            || x < work.location.x
            || y.saturating_add(size.height) > bottom;
        if !off {
            continue;
        }
        // Off the work area: a new cascade, further right, from the top of
        // the list again, while one still fits.
        stage += 1;
        x = centre
            .x
            .saturating_add(CASCADE_INTERVAL.saturating_mul(stage));
        y = origin_y;
        if x.saturating_add(size.width) < right && x >= work.location.x {
            index = 0;
        } else {
            x = centre.x;
            break;
        }
    }
    Point::new(x, y)
}

#[cfg(test)]
mod tests {
    use atomos_wayland::geometry::{Logical, Point, Rectangle, Size};
    use proptest::prelude::*;

    use super::{CASCADE_STEP, attached, floating_size, hold, maximised_at_first, place};

    fn rect(x: i32, y: i32, width: i32, height: i32) -> Rectangle<Logical> {
        Rectangle::new(Point::new(x, y), Size::new(width, height))
    }

    const WORK: Rectangle<Logical> = Rectangle::new(Point::new(0, 32), Size::new(1280, 768));

    #[test]
    fn a_first_window_is_centred_in_the_work_area() {
        assert_eq!(
            place(Size::new(400, 300), WORK, None, &[]),
            Point::new(440, 32 + 234)
        );
    }

    #[test]
    fn a_window_where_another_stands_is_cascaded_past_it_by_the_title_bar_height() {
        let size = Size::new(400, 300);
        let first = place(size, WORK, None, &[]);
        let standing = Rectangle::new(first, size);
        let second = place(size, WORK, None, &[standing]);
        assert_eq!(
            second,
            Point::new(first.x + CASCADE_STEP, first.y + CASCADE_STEP)
        );
        // A window near, within the fuzz, counts as standing there too.
        let near = Rectangle::new(Point::new(first.x + 10, first.y - 10), size);
        assert_eq!(
            place(size, WORK, None, &[near]),
            Point::new(first.x + 10 + CASCADE_STEP, first.y - 10 + CASCADE_STEP)
        );
        // A window further away does not.
        let far = Rectangle::new(Point::new(first.x + 20, first.y), size);
        assert_eq!(place(size, WORK, None, &[far]), first);
        let third = place(size, WORK, None, &[standing, Rectangle::new(second, size)]);
        assert_eq!(third, Point::new(second.x + 50, second.y + 50));
    }

    #[test]
    fn a_cascade_off_the_work_area_starts_again_further_right() {
        let size = Size::new(400, 300);
        let mut standing = Vec::new();
        let mut places = Vec::new();
        for _ in 0..7 {
            let at = place(size, WORK, None, &standing);
            places.push(at);
            standing.push(Rectangle::new(at, size));
        }
        let centre = places[0];
        // From 266, five steps reach 516, and 516 + 300 passes the work
        // area's bottom at 800: the sixth window starts a new cascade 50
        // pixels right of the centre.
        assert_eq!(places[4], Point::new(centre.x + 200, centre.y + 200));
        assert_eq!(places[5], Point::new(centre.x + 50, centre.y));
        assert_eq!(places[6], Point::new(centre.x + 100, centre.y + 50));
    }

    #[test]
    fn a_cascade_with_no_room_for_another_stays_at_the_centre() {
        let size = Size::new(1200, 700);
        let first = place(size, WORK, None, &[]);
        let second = place(size, WORK, None, &[Rectangle::new(first, size)]);
        assert_eq!(second, first);
    }

    #[test]
    fn a_window_with_a_parent_is_centred_over_it_a_third_down() {
        let parent = rect(100, 100, 800, 600);
        assert_eq!(
            place(Size::new(400, 300), WORK, Some(parent), &[parent]),
            Point::new(100 + 400 - 200, 100 + 100)
        );
        // A child taller than its parent goes above its top, held to the
        // work area.
        assert_eq!(
            place(Size::new(400, 700), WORK, Some(parent), &[]),
            Point::new(300, 67)
        );
    }

    /// Verifies: M22.7 (attached modal dialogs as gnome-shell's default
    /// attaches them). Technique: example. Oracle: Mutter 51's
    /// `constrain_modal_dialog`: the parent's frame's x plus half its
    /// width less half the dialog's, likewise down, then the screen's
    /// constraints.
    #[test]
    fn an_attached_dialog_is_centred_on_its_parent_both_ways_and_held_to_the_work_area() {
        let parent = rect(100, 100, 800, 600);
        assert_eq!(
            attached(Size::new(400, 300), parent, WORK),
            Point::new(100 + 400 - 200, 100 + 300 - 150)
        );
        // Odd sides halve as Mutter's integer division halves them.
        assert_eq!(
            attached(Size::new(401, 301), rect(0, 40, 801, 601), WORK),
            Point::new(400 - 200, 40 + 300 - 150)
        );
        // A parent half off the work area: the dialog held on it.
        assert_eq!(
            attached(Size::new(400, 300), rect(-600, 700, 800, 600), WORK),
            Point::new(0, 800 - 300)
        );
        // Larger than the work area: its corner on it.
        assert_eq!(
            attached(Size::new(2000, 1000), parent, WORK),
            Point::new(0, 32)
        );
        // A parent reckoned past either end of i32: held from that end.
        let far = i32::MAX;
        assert_eq!(
            attached(Size::new(100, 100), rect(far, far, far, far), WORK),
            Point::new(1180, 700)
        );
        assert_eq!(
            attached(Size::new(far, far), rect(i32::MIN, i32::MIN, 0, 0), WORK),
            Point::new(0, 32)
        );
    }

    #[test]
    fn a_place_is_held_to_the_work_area_and_a_large_window_keeps_its_corner_on_it() {
        assert_eq!(hold(rect(-50, 0, 100, 100), WORK), Point::new(0, 32));
        assert_eq!(hold(rect(1250, 790, 100, 100), WORK), Point::new(1180, 700));
        assert_eq!(hold(rect(500, 500, 2000, 2000), WORK), Point::new(0, 32));
    }

    #[test]
    fn a_window_of_more_than_four_fifths_of_the_work_area_is_maximised_at_first() {
        assert!(maximised_at_first(Size::new(1280, 700), WORK));
        assert!(!maximised_at_first(Size::new(1024, 614), WORK));
        assert!(!maximised_at_first(Size::new(-5, 900), WORK));
        // Sides as large as i32 holds are weighed, not overflowed.
        assert!(maximised_at_first(Size::new(i32::MAX, i32::MAX), WORK));
        assert!(!maximised_at_first(
            Size::new(1, 1),
            rect(0, 0, i32::MAX, i32::MAX)
        ));
    }

    #[test]
    fn a_window_floating_again_is_given_at_most_four_fifths_of_the_work_area() {
        // 1280 wide by 760: wider than tall, so 1280 * 0.894 = 1144 wide,
        // the aspect kept.
        assert_eq!(
            floating_size(Size::new(1280, 760), WORK, Size::default()),
            Size::new(1144, 679)
        );
        // Taller than wide: the height is shrunk, never below its smallest.
        assert_eq!(
            floating_size(
                Size::new(900, 1000),
                rect(0, 0, 1000, 1000),
                Size::new(850, 0)
            ),
            Size::new(850, 894)
        );
        assert_eq!(
            floating_size(Size::new(400, 300), WORK, Size::default()),
            Size::new(400, 300)
        );
    }

    fn rects() -> impl Strategy<Value = Rectangle<Logical>> {
        (any::<i32>(), any::<i32>(), any::<i32>(), any::<i32>())
            .prop_map(|(x, y, width, height)| rect(x, y, width, height))
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn any_size_is_weighed_and_given_back_within_its_bounds(
            (width, height) in (any::<i32>(), any::<i32>()),
            (work_width, work_height) in (any::<i32>(), any::<i32>()),
            (smallest_width, smallest_height) in (0..i32::MAX, 0..i32::MAX),
        ) {
            let size = Size::new(width, height);
            let work = rect(0, 0, work_width, work_height);
            let smallest = Size::new(smallest_width, smallest_height);
            let maximised = maximised_at_first(size, work);
            let floating = floating_size(size, work, smallest);
            if maximised && width > 0 && height > 0 {
                // Shrunk to four fifths of the work area, or to its smallest.
                prop_assert!(floating.width >= smallest_width && floating.height >= smallest_height);
            } else {
                prop_assert_eq!(floating, size);
            }
        }

        #[test]
        fn no_window_is_ever_placed_off_the_work_area(
            (width, height) in (1..i32::MAX, 1..i32::MAX),
            (x, y, work_width, work_height) in (any::<i32>(), any::<i32>(), 1..4096, 1..4096),
            parent in proptest::option::of(rects()),
            others in proptest::collection::vec(rects(), 0..8),
        ) {
            let work = rect(x, y, work_width, work_height);
            let at = place(Size::new(width, height), work, parent, &others);
            // Its corner is on the work area, and where it fits, all of it.
            prop_assert!(work.contains(at), "{at:?} off {work:?}");
            if width <= work_width && height <= work_height {
                prop_assert!(i64::from(at.x) + i64::from(width) <= i64::from(x) + i64::from(work_width));
                prop_assert!(i64::from(at.y) + i64::from(height) <= i64::from(y) + i64::from(work_height));
            }
        }

        /// Verifies: M22.7's property, no window ever off all outputs, for
        /// an attached modal dialog. Technique: property over any parent,
        /// anywhere, and any work area. Oracle: the work area itself; and
        /// Mutter's centring where the dialog fits whole beside a parent
        /// on the work area.
        #[test]
        fn an_attached_dialog_is_never_off_the_work_area(
            (width, height) in (1..i32::MAX, 1..i32::MAX),
            (x, y, work_width, work_height) in (any::<i32>(), any::<i32>(), 1..4096, 1..4096),
            parent in rects(),
        ) {
            let work = rect(x, y, work_width, work_height);
            let at = attached(Size::new(width, height), parent, work);
            prop_assert!(work.contains(at), "{at:?} off {work:?}");
            let within = |start: i32, length: i32, area_start: i32, area: i32| {
                i64::from(start) >= i64::from(area_start)
                    && i64::from(start) + i64::from(length) <= i64::from(area_start) + i64::from(area)
            };
            if width <= work_width && height <= work_height {
                prop_assert!(within(at.x, width, x, work_width));
                prop_assert!(within(at.y, height, y, work_height));
            }
            // Centred, where the centred place needs no holding.
            let centred = (
                i64::from(parent.location.x) + i64::from(parent.size.width / 2) - i64::from(width / 2),
                i64::from(parent.location.y) + i64::from(parent.size.height / 2) - i64::from(height / 2),
            );
            if let (Ok(cx), Ok(cy)) = (i32::try_from(centred.0), i32::try_from(centred.1))
                && within(cx, width, x, work_width)
                && within(cy, height, y, work_height)
            {
                prop_assert_eq!(at, Point::new(cx, cy));
            }
        }
    }
}
