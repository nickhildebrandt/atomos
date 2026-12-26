// SPDX-License-Identifier: GPL-3.0-or-later

//! The view mode's viewport (roadmap M22.27's view mode, Loupe 48.1's
//! `src/widgets/image/zoom.rs`, `scrollable.rs` and `rotation.rs`): the
//! best fit, the zoom's bounds and steps, the point kept under the pointer,
//! the scrolling's bounds, the turns, and the frame the screen needs --
//! cases worked out by hand from Loupe's arithmetic, and properties that
//! hold for every picture, area and zoom.

use atomos_image_viewer_model::view::viewport::{
    BUTTON_FACTOR, DOUBLE_TAP_FACTOR, LARGEST_ZOOM, Placement, Point, SURFACE_FACTOR, Scroll,
    ScrollUnit, Viewport, WHEEL_FACTOR,
};
use atomos_metadata::Orientation;
use atomos_testkit::floats;
use proptest::prelude::*;

/// A picture of `width` by `height`, upright, in an area of `area` at
/// `scale`.
fn shown(width: u32, height: u32, area: (f64, f64), scale: f64) -> Viewport {
    let mut viewport = Viewport::new(width, height, Orientation::UPRIGHT);
    viewport.resized(area.0, area.1, scale);
    viewport
}

/// Whether `a` and `b` differ by at most `within`.
fn near(a: f64, b: f64, within: f64) -> bool {
    (a - b).abs() <= within
}

/// Verifies: M22.27. Technique: partition. Oracle: specification (Loupe's
/// `FitMode::BestFit`, by hand).
///
/// A picture opens whole in its window, at most at its own size: 4000 x
/// 3000 in 800 x 400 at scale 1 fits by its height, 400 / 3000; drawn
/// 533.3 wide, centred.
#[test]
fn a_large_picture_fits_its_area_and_is_centred() {
    let viewport = shown(4000, 3000, (800.0, 400.0), 1.0);
    assert!(viewport.is_fitted());
    assert!(near(viewport.zoom(), 400.0 / 3000.0, 1e-12));
    assert_eq!(viewport.percent(), 13);
    let placement = viewport.placement();
    assert!(near(placement.width, 4000.0 * 400.0 / 3000.0, 1e-9));
    assert!(near(placement.height, 400.0, 1e-9));
    assert!(near(placement.x, (800.0 - placement.width) / 2.0, 1e-9));
    assert!(near(placement.y, 0.0, 1e-9));
    assert!(viewport.can_zoom_in());
    assert!(!viewport.can_zoom_out());
}

/// Verifies: M22.27. Technique: boundary. Oracle: specification (Loupe's
/// `max_zoom_factor` of 1 for `BestFit`, by hand).
///
/// The best fit never enlarges: 100 x 50 in 800 x 600 at scale 2 is 1
/// device pixel each, 50 x 25 logical, centred.
#[test]
fn a_small_picture_is_shown_at_its_own_size() {
    let viewport = shown(100, 50, (800.0, 600.0), 2.0);
    assert!(near(viewport.best_fit(), 1.0, 0.0));
    assert_eq!(
        viewport.placement(),
        Placement {
            x: 375.0,
            y: 287.5,
            width: 50.0,
            height: 25.0
        }
    );
    assert_eq!(viewport.percent(), 100);
    assert_eq!(viewport.wanted_pixels(), (100, 50));
}

/// Verifies: M22.27. Technique: boundary. Oracle: specification (the
/// documented best fit of 1 and a scale of 1).
///
/// A viewport before its first allocation draws nothing wrong: sizes and
/// scales of 0, negative and not a number.
#[test]
fn an_area_of_no_size_has_a_best_fit_of_one() {
    let mut viewport = Viewport::new(0, 0, Orientation::UPRIGHT);
    assert_eq!(viewport.shown_size(), (1, 1));
    assert!(near(viewport.best_fit(), 1.0, 0.0));
    viewport.resized(f64::NAN, -5.0, 0.0);
    assert!(near(viewport.best_fit(), 1.0, 0.0));
    assert_eq!(viewport.placement().width, 1.0);
    viewport.resized(10.0, f64::INFINITY, f64::NAN);
    assert!(near(viewport.best_fit(), 1.0, 0.0));
}

/// Verifies: M22.27. Technique: boundary. Oracle: specification (Loupe's
/// `zoom_to_full`, a quarter of a button's step, by hand).
///
/// Zooming in and out by buttons comes back to the best fit exactly; the
/// values lie either side of the snap: best fit 0.1, the snap at 0.1 x
/// 1.125.
#[test]
fn a_zoom_near_the_best_fit_snaps_to_it() {
    let mut viewport = shown(8000, 6000, (800.0, 600.0), 1.0);
    assert!(near(viewport.best_fit(), 0.1, 1e-15));
    viewport.zoom_to(0.1 * 1.125, None);
    assert!(viewport.is_fitted());
    viewport.zoom_to(0.1 * 1.13, None);
    assert!(!viewport.is_fitted());
    assert!(near(viewport.zoom(), 0.113, 1e-12));
    assert!(viewport.can_zoom_out());
    viewport.zoom_out(BUTTON_FACTOR, None);
    assert!(viewport.is_fitted());
    viewport.zoom_in(BUTTON_FACTOR, None);
    viewport.zoom_out(BUTTON_FACTOR, None);
    assert!(viewport.is_fitted());
    assert!(near(viewport.zoom(), 0.1, 1e-15));
}

/// Verifies: M22.27. Technique: boundary. Oracle: specification (Loupe
/// 48.1's `zoom_to_exact`, which snaps nothing to the best fit).
#[test]
fn an_exact_zoom_is_never_snapped_to_the_best_fit() {
    // Best fit 0.9: 100 % lies within the step's snap above it (0.9 x
    // 1.125 = 1.0125), and is reached all the same; a step to it is
    // snapped; an exact zoom at or below the best fit fits.
    let mut viewport = shown(1000, 500, (900.0, 600.0), 1.0);
    assert!(near(viewport.best_fit(), 0.9, 1e-15));
    viewport.zoom_to_exact(1.0, None);
    assert!(!viewport.is_fitted());
    assert!(near(viewport.zoom(), 1.0, 0.0));
    assert_eq!(viewport.percent(), 100);
    viewport.zoom_to(1.0, None);
    assert!(viewport.is_fitted());
    viewport.zoom_to_exact(0.9, None);
    assert!(viewport.is_fitted());
    viewport.zoom_to_exact(f64::NAN, None);
    assert!(viewport.is_fitted());
}

/// Verifies: M22.27. Technique: decision-table. Oracle: specification
/// (Loupe 48.1's `input_handling.rs` and GTK 4.18's scrolled window, by
/// hand).
#[test]
fn a_scroll_zooms_or_moves_by_its_device_and_keys() {
    // The rules: a touchpad zooms with Ctrl only; a wheel zooms without
    // Ctrl and Shift; a whole notch is a step (snapped), less is not; a
    // pixel zooms by the surface factor; a move is a pixel a pixel, a
    // notch the area's side to the power 2/3, across where Shift is held.
    let scroll = |wheel, touchpad, control, shift, dx, dy| Scroll {
        unit: if wheel {
            ScrollUnit::Notches
        } else {
            ScrollUnit::Pixels
        },
        touchpad,
        control,
        shift,
        dx,
        dy,
    };
    let zoomed = |scroll: Scroll| {
        let mut viewport = shown(1000, 1000, (500.0, 500.0), 1.0);
        viewport.zoom_to(1.0, None);
        viewport.scrolled(scroll, None);
        viewport
    };
    // A wheel, no keys: a notch up zooms in by the wheel's factor.
    assert!(near(
        zoomed(scroll(true, false, false, false, 0.0, -1.0)).zoom(),
        WHEEL_FACTOR,
        1e-12
    ));
    // A touchpad with Ctrl: by the surface factor a pixel.
    assert!(near(
        zoomed(scroll(false, true, true, false, 0.0, -10.0)).zoom(),
        SURFACE_FACTOR.powf(10.0),
        1e-12
    ));
    // A touchpad without Ctrl moves the picture by its pixels.
    let moved = zoomed(scroll(false, true, false, false, 7.0, 40.0)).placement();
    assert!(near(moved.x, -250.0 - 7.0, 1e-9) && near(moved.y, -250.0 - 40.0, 1e-9));
    // A wheel with Ctrl moves it down by a notch's step; with Shift, across.
    let step = 500.0_f64.powf(2.0 / 3.0);
    let down = zoomed(scroll(true, false, true, false, 0.0, 1.0)).placement();
    assert!(near(down.y, -250.0 - step, 1e-9) && near(down.x, -250.0, 1e-9));
    let across = zoomed(scroll(true, false, false, true, 0.0, 1.0)).placement();
    assert!(near(across.x, -250.0 - step, 1e-9) && near(across.y, -250.0, 1e-9));
    // From the best fit, less than a notch is no step and leaves it; a
    // whole notch out of a zoom within the snap fits.
    let mut fitted = shown(1000, 1000, (500.0, 500.0), 1.0);
    fitted.scrolled(scroll(true, false, false, false, 0.0, -0.125), None);
    assert!(!fitted.is_fitted());
    assert!(near(fitted.zoom(), 0.5 * WHEEL_FACTOR.powf(0.125), 1e-12));
    fitted.scrolled(scroll(false, true, true, false, 0.0, -2.0), None);
    assert!(!fitted.is_fitted());
    fitted.scrolled(scroll(true, false, false, false, 0.0, 1.0), None);
    assert!(fitted.is_fitted());
}

/// Verifies: M22.27. Technique: state-transition. Oracle: specification
/// (Loupe 48.1's `ZOOM_FACTOR_DOUBLE_TAP`).
#[test]
fn a_double_tap_zooms_in_and_back() {
    let mut viewport = shown(4000, 3000, (800.0, 600.0), 1.0);
    let fit = viewport.best_fit();
    viewport.double_tapped(Some(Point { x: 100.0, y: 100.0 }));
    assert!(near(viewport.zoom(), fit * DOUBLE_TAP_FACTOR, 1e-12));
    viewport.double_tapped(None);
    assert!(viewport.is_fitted());
}

/// Verifies: M22.27. Technique: boundary. Oracle: specification (Loupe
/// 48.1's `applicable_zoom`, the zoom over the display's scale).
#[test]
fn pixels_are_drawn_sharp_from_a_logical_pixel_up() {
    let mut viewport = shown(100, 100, (800.0, 600.0), 1.25);
    viewport.zoom_to_exact(1.2, None);
    assert!(!viewport.magnifies());
    viewport.zoom_to_exact(1.25, None);
    assert!(viewport.magnifies());
}

/// Verifies: M22.27. Technique: partition, boundary. Oracle: specification
/// (the frame's sides against the stored and the wanted ones, by hand).
#[test]
fn the_whole_is_wanted_only_past_the_frame() {
    // A 2000 x 4000 picture turned a quarter, shown 4000 x 2000 in
    // 800 x 400: fitted at 0.2 it wants 800 x 400 shown, 400 x 800 stored.
    let mut viewport = Viewport::new(2000, 4000, Orientation::new(1, false));
    viewport.resized(800.0, 400.0, 1.0);
    assert!(near(viewport.best_fit(), 0.2, 1e-15));
    assert!(!viewport.wants_more_than((400, 800)));
    assert!(viewport.wants_more_than((399, 800)));
    assert!(viewport.is_whole((2000, 4000)));
    assert!(!viewport.is_whole((4000, 2000)));
    viewport.zoom_to_exact(2.0, None);
    assert!(viewport.wants_more_than((400, 800)));
    assert!(
        !viewport.wants_more_than((2000, 4000)),
        "the whole wants nothing more"
    );
}

/// Verifies: M22.27. Technique: partition, boundary. Oracle: specification
/// (the frame's sides against the wanted ones, by hand).
///
/// An upright picture's frame is held side for side, untraded.
#[test]
fn an_upright_picture_s_frame_is_held_to_its_own_sides() {
    // A 4000 x 2000 picture upright in 800 x 400: fitted at 0.2 it wants
    // 800 x 400, stored as shown.
    let mut viewport = Viewport::new(4000, 2000, Orientation::UPRIGHT);
    viewport.resized(800.0, 400.0, 1.0);
    assert!(near(viewport.best_fit(), 0.2, 1e-15));
    assert!(!viewport.wants_more_than((800, 400)));
    assert!(viewport.wants_more_than((799, 400)));
    assert!(viewport.wants_more_than((800, 399)));
    assert!(
        viewport.wants_more_than((400, 800)),
        "a frame's sides are not traded for an upright picture"
    );
    viewport.zoom_to_exact(2.0, None);
    assert!(viewport.wants_more_than((800, 400)));
    assert!(!viewport.wants_more_than((4000, 2000)));
}

/// Verifies: M22.27. Technique: boundary. Oracle: specification (Loupe's
/// `MAX_ZOOM_LEVEL`: `LARGEST_ZOOM`, and 2000 %).
///
/// The zoom is bounded above.
#[test]
fn the_zoom_stops_at_twenty() {
    let mut viewport = shown(400, 300, (800.0, 600.0), 1.0);
    viewport.zoom_to(19.0, None);
    assert!(viewport.can_zoom_in());
    viewport.zoom_in(WHEEL_FACTOR, None);
    assert!(near(viewport.zoom(), LARGEST_ZOOM, 0.0));
    assert!(!viewport.can_zoom_in());
    assert_eq!(viewport.percent(), 2000);
    viewport.zoom_to(f64::INFINITY, None);
    assert!(near(viewport.zoom(), LARGEST_ZOOM, 0.0));
    viewport.zoom_to(f64::NAN, None);
    assert!(near(viewport.zoom(), LARGEST_ZOOM, 0.0));
    viewport.zoom_to(-3.0, None);
    assert!(viewport.is_fitted());
}

/// Verifies: M22.27. Technique: partition. Oracle: specification (Loupe's
/// `set_zoom_aiming`, by hand).
///
/// A zoom by the wheel keeps what is under the pointer under it: 1000 x
/// 1000 at 100 % in 500 x 500 scrolled to (250, 250); the pointer at
/// (100, 100) is picture point (350, 350), which at 200 % is at 700 - 100
/// = 600 scrolled.
#[test]
fn zooming_keeps_the_point_under_the_pointer() {
    let mut viewport = shown(1000, 1000, (500.0, 500.0), 1.0);
    viewport.zoom_to(1.0, None);
    assert_eq!(viewport.placement().x, -250.0);
    viewport.zoom_to(2.0, Some(Point { x: 100.0, y: 100.0 }));
    let placement = viewport.placement();
    assert!(near(placement.x, -600.0, 1e-9));
    assert!(near(placement.y, -600.0, 1e-9));
    assert_eq!(viewport.wanted_pixels(), (1000, 1000));
}

/// Verifies: M22.27. Technique: boundary. Oracle: specification (Loupe's
/// adjustments, clamped to `0..=content - page`, by hand).
///
/// No gap opens beside a picture larger than its window; a side that fits
/// stays centred: 1000 x 200 at 100 % in 500 x 500.
#[test]
fn panning_stops_at_the_picture_s_edges() {
    let mut viewport = shown(1000, 200, (500.0, 500.0), 1.0);
    viewport.zoom_to(1.0, None);
    viewport.pan(10_000.0, 77.0);
    assert_eq!(viewport.placement().x, 0.0);
    assert_eq!(viewport.placement().y, 150.0);
    viewport.pan(-10_000.0, 0.0);
    assert_eq!(viewport.placement().x, -500.0);
    viewport.pan(100.0, 0.0);
    assert_eq!(viewport.placement().x, -400.0);
    viewport.pan(f64::NAN, 1.0);
    assert_eq!(viewport.placement().x, -400.0);
}

/// Verifies: M22.27. Technique: partition. Oracle: specification (Loupe's
/// `rotate_by` and `zoom_level_best_fit_for_rotation`, by hand).
///
/// Ctrl+R turns the picture and a fitted one fits again: 4000 x 3000
/// turned is 3000 x 4000, which fits 800 x 400 by its height, 400 / 4000.
#[test]
fn a_turned_picture_is_fitted_the_other_way_round() {
    let mut viewport = shown(4000, 3000, (800.0, 400.0), 1.0);
    viewport.turned(Orientation::new(1, false));
    assert_eq!(viewport.shown_size(), (3000, 4000));
    assert_eq!(viewport.orientation(), Orientation::new(1, false));
    assert!(near(viewport.zoom(), 0.1, 1e-15));
    assert!(viewport.is_fitted());
}

/// Verifies: M22.27. Technique: partition. Oracle: specification (the
/// turn's arithmetic, by hand).
///
/// Turning a zoomed picture keeps what is in the middle of the window
/// there: 1000 x 1000 at 100 % in 200 x 200, the centre on picture point
/// (100, 300); a clockwise turn takes (x, y) to (1000 - y, x) = (700,
/// 100), which is scrolled to (600, 0).
#[test]
fn a_turned_zoomed_picture_keeps_its_centre() {
    let mut viewport = shown(1000, 1000, (200.0, 200.0), 1.0);
    viewport.zoom_to(1.0, None);
    viewport.pan(400.0, 200.0);
    assert_eq!(viewport.placement().x, 0.0);
    assert_eq!(viewport.placement().y, -200.0);
    viewport.turned(Orientation::new(1, false));
    assert!(!viewport.is_fitted());
    let placement = viewport.placement();
    assert!(near(placement.x, -600.0, 1e-9));
    assert!(near(placement.y, 0.0, 1e-9));
    // Mirrored: (x, y) to (1000 - x, y), the centre then on (300, 100).
    viewport.turned(Orientation::new(0, true));
    let placement = viewport.placement();
    assert!(near(placement.x, -200.0, 1e-9));
    assert!(near(placement.y, 0.0, 1e-9));
}

/// Verifies: M22.27. Technique: boundary. Oracle: specification (the best
/// fits, by hand).
///
/// A turn leaves no zoom below the best fit: 2000 x 500 in 400 x 1600
/// fits at 0.2; turned, 500 x 2000 fits at 0.8, above the zoom of 0.3.
#[test]
fn a_turn_that_fits_the_zoomed_picture_fits_it() {
    let mut viewport = shown(2000, 500, (400.0, 1600.0), 1.0);
    viewport.zoom_to(0.3, None);
    assert!(!viewport.is_fitted());
    viewport.turned(Orientation::new(1, false));
    assert!(viewport.is_fitted());
}

/// Verifies: M22.27. Technique: state-transition. Oracle: specification
/// (Loupe's `configure_best_fit`, by hand).
///
/// A fitted picture follows its window; a zoomed one keeps its zoom until
/// the window outgrows it: 2000 x 1000 in 400 x 400 and 1000 x 1000.
#[test]
fn a_resized_window_keeps_or_fits_the_zoom() {
    let mut viewport = shown(2000, 1000, (400.0, 400.0), 1.0);
    assert!(near(viewport.zoom(), 0.2, 1e-15));
    viewport.resized(1000.0, 1000.0, 1.0);
    assert!(near(viewport.zoom(), 0.5, 1e-15));
    viewport.zoom_to(0.8, None);
    viewport.pan(-1000.0, 0.0);
    assert!(near(viewport.placement().x, -600.0, 1e-9));
    viewport.resized(1400.0, 1000.0, 1.0);
    assert!(near(viewport.zoom(), 0.8, 1e-15));
    assert!(near(viewport.placement().x, -200.0, 1e-9));
    viewport.resized(2000.0, 2000.0, 1.0);
    assert!(viewport.is_fitted());
    assert!(near(viewport.zoom(), 1.0, 0.0));
}

/// Verifies: M22.27, M22.112. Technique: partition. Oracle: specification
/// (the wanted frames, by hand).
///
/// The decode helper is asked for the whole picture only where the screen
/// shows more than the frame held (M22.112's screen-sized first frame):
/// 4000 x 3000 at 0.1, 0.25 and 1.
#[test]
fn the_frame_wanted_grows_with_the_zoom() {
    let mut viewport = shown(4000, 3000, (400.0, 300.0), 1.0);
    assert_eq!(viewport.wanted_pixels(), (400, 300));
    viewport.zoom_to(0.25, None);
    assert_eq!(viewport.wanted_pixels(), (1000, 750));
    viewport.zoom_to(1.0, None);
    assert_eq!(viewport.wanted_pixels(), (4000, 3000));
    viewport.zoom_to(3.0, None);
    assert_eq!(viewport.wanted_pixels(), (4000, 3000));
}

/// An area's side, in logical pixels.
fn side() -> impl Strategy<Value = f64> {
    floats::within(1.0_f64..3000.0)
}

/// Any viewport -- a picture, its orientation, an area and a scale --
/// fitted, and its area.
fn viewport() -> impl Strategy<Value = (Viewport, (f64, f64))> {
    (
        1_u32..20_000,
        1_u32..20_000,
        0_u8..4,
        any::<bool>(),
        side(),
        side(),
        prop_oneof![Just(1.0_f64), Just(1.25), Just(2.0)],
    )
        .prop_map(
            |(width, height, turns, mirrored, area_width, area_height, scale)| {
                let mut viewport = Viewport::new(width, height, Orientation::new(turns, mirrored));
                viewport.resized(area_width, area_height, scale);
                (viewport, (area_width, area_height))
            },
        )
}

/// Where a picture of `length` starts along a side of `page`: centred
/// where it fits, else at `wanted` as far as its edges allow.
fn start_along(wanted: f64, length: f64, page: f64) -> f64 {
    if length <= page {
        (page - length) / 2.0
    } else {
        wanted.clamp(page - length, 0.0)
    }
}

/// Whether no gap lies between the picture and the area's edges along a
/// side where it is larger, and it is centred where it is not.
fn holds_the_area(placement: Placement, area: (f64, f64)) -> bool {
    let fits = |start: f64, length: f64, page: f64| {
        if length <= page {
            near(start, (page - length) / 2.0, 1e-6)
        } else {
            start <= 1e-6 && start + length >= page - 1e-6
        }
    };
    fits(placement.x, placement.width, area.0) && fits(placement.y, placement.height, area.1)
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: M22.27. Technique: property. Oracle: invariant (the zoom's
    /// bounds themselves).
    ///
    /// The zoom lies in [best fit, `LARGEST_ZOOM`] whatever is asked, over
    /// random zoom sequences.
    #[test]
    fn the_zoom_stays_within_its_bounds(
        (mut viewport, _) in viewport(),
        zooms in proptest::collection::vec(floats::within(0.0_f64..50.0), 1..6),
    ) {
        for zoom in zooms {
            viewport.zoom_to(zoom, None);
            prop_assert!(viewport.zoom() >= viewport.best_fit() - 1e-12);
            prop_assert!(viewport.zoom() <= LARGEST_ZOOM);
            prop_assert_eq!(viewport.is_fitted(), !viewport.can_zoom_out());
        }
    }

    /// Verifies: M22.27. Technique: property. Oracle: invariant (the
    /// fraction of the picture under the point before, put under it at the
    /// new size and held within the area's edges by the scrolling's
    /// bounds).
    ///
    /// Zooming around a point keeps the picture's point under it, as far as
    /// the picture's edges allow (Loupe's `set_zoom_aiming`).
    #[test]
    fn the_point_under_the_pointer_stays_under_it(
        (mut viewport, area) in viewport(),
        first in floats::within(0.0_f64..10.0),
        second in floats::within(0.0_f64..10.0),
        at in (floats::within(0.0_f64..1.0), floats::within(0.0_f64..1.0)),
    ) {
        viewport.zoom_to(first, None);
        let before = viewport.placement();
        let point = Point { x: at.0 * area.0, y: at.1 * area.1 };
        let fraction = (
            (point.x - before.x) / before.width,
            (point.y - before.y) / before.height,
        );
        viewport.zoom_to(second, Some(point));
        let after = viewport.placement();
        let x = start_along(point.x - fraction.0 * after.width, after.width, area.0);
        let y = start_along(point.y - fraction.1 * after.height, after.height, area.1);
        prop_assert!(near(after.x, x, 1e-6), "{} against {}", after.x, x);
        prop_assert!(near(after.y, y, 1e-6), "{} against {}", after.y, y);
    }

    /// Verifies: M22.27. Technique: property. Oracle: invariant (the area's
    /// edges).
    ///
    /// The picture never leaves a gap beside it where it is larger than the
    /// area, and is centred where it is not (Loupe's clamped adjustments),
    /// over random drags after a resize.
    #[test]
    fn panning_never_opens_a_gap(
        (mut viewport, _) in viewport(),
        zoom in floats::within(0.0_f64..20.0),
        moves in proptest::collection::vec(
            (floats::within(-5000.0_f64..5000.0), floats::within(-5000.0_f64..5000.0)),
            0..6,
        ),
        area in (side(), side()),
    ) {
        viewport.zoom_to(zoom, None);
        viewport.resized(area.0, area.1, 1.0);
        prop_assert!(holds_the_area(viewport.placement(), area));
        for (dx, dy) in moves {
            viewport.pan(dx, dy);
            prop_assert!(holds_the_area(viewport.placement(), area));
        }
    }

    /// Verifies: M22.27. Technique: property, metamorphic. Oracle: relation
    /// (the orientation and size before; the group's identity), invariant
    /// (the area's edges).
    ///
    /// Turning right four times shows the picture as it was, and every turn
    /// leaves no gap.
    #[test]
    fn four_quarter_turns_are_no_turn(
        (mut viewport, area) in viewport(),
        zoom in floats::within(0.0_f64..20.0),
    ) {
        viewport.zoom_to(zoom, None);
        let (orientation, size) = (viewport.orientation(), viewport.shown_size());
        for _ in 0..4 {
            viewport.turned(Orientation::new(1, false));
            prop_assert!(holds_the_area(viewport.placement(), area));
        }
        prop_assert_eq!(viewport.orientation(), orientation);
        prop_assert_eq!(viewport.shown_size(), size);
    }

    /// Verifies: M22.27. Technique: property. Oracle: invariant (the area's
    /// edges and the picture's own size).
    ///
    /// The best fit shows the whole picture centred, at most at its own
    /// size, and wants no frame larger than the picture.
    #[test]
    fn a_fitted_picture_is_whole_and_centred((viewport, area) in viewport()) {
        let placement = viewport.placement();
        prop_assert!(viewport.is_fitted());
        prop_assert!(viewport.best_fit() <= 1.0);
        prop_assert!(placement.width <= area.0 + 1e-6);
        prop_assert!(placement.height <= area.1 + 1e-6);
        prop_assert!(near(placement.x * 2.0 + placement.width, area.0, 1e-6));
        prop_assert!(near(placement.y * 2.0 + placement.height, area.1, 1e-6));
        let wanted = viewport.wanted_pixels();
        let shown = viewport.shown_size();
        prop_assert!(wanted.0 >= 1 && wanted.0 <= shown.0);
        prop_assert!(wanted.1 >= 1 && wanted.1 <= shown.1);
    }
}
