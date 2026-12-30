// SPDX-License-Identifier: Apache-2.0

//! What a hostile list meets, as the removed rasteriser drew it and its
//! frozen pictures hold it: clips and groups nested past the bound left
//! out and named too deep, a non-isolated group that looks for other
//! blending no deeper than the bound, colours and a group's opacity
//! outside nought and one -- or not numbers at all -- held to them, so
//! that a tile's pixels are always premultiplied, and a gradient of no
//! stops painting nothing (REQ-PAINT-16); a colour's and a transfer's own
//! holding is the list's (REQ-PAINT-15).
//!
//! These scenes were frozen by 01-geometryadopt's fix round from the
//! rasteriser of develop 4ff84787f3d, the last tree that held it. The
//! rasteriser's tests of its own costs -- a dash's segments paid for in
//! work, a region too large for its budget refused, the largest region
//! refused before a block of it was drawn -- went with it: they measured
//! the budget of a drawer that no executor of tile programs shares, and
//! froze no imaging model's case.

mod common;

use std::sync::Arc;

use atomos_error::said;
use atomos_geometry::{Affine, Rect, Shape as _};
use atomos_paint::list::colour::{Colour, ColourSpace};
use atomos_paint::list::paint::{Extend, Geometry, Gradient, Paint};
use atomos_paint::list::{Blend, FillRule, Item, Kind, NESTING, Transfer};

use common::frozen::{Approximation, Precision, on_white, pixels_of, tile_of};
use common::{filled, group, item, list, pixel, rgb, transforms};

/// `inner` within `levels` clips of the whole plane, each holding a red
/// square beneath what it holds, so that every level has bounds of its
/// own.
fn nested(levels: usize, inner: Item) -> Item {
    (0..levels).fold(inner, |within, _| {
        item(
            Kind::Clip {
                path: Rect::new(-1000.0, -1000.0, 1000.0, 1000.0).to_path(0.1),
                rule: FillRule::NonZero,
                transform: Affine::IDENTITY,
                items: vec![
                    filled(Rect::new(0.0, 0.0, 8.0, 8.0), rgb(1.0, 0.0, 0.0)),
                    within,
                ],
            },
            1,
        )
    })
}

/// Verifies: REQ-PAINT-16. Technique: boundary value analysis (clips nested to the bound, and one past it). Oracle: specification (`NESTING`: a clip or group deeper is left out and named too deep), held by the frozen scenes.
#[test]
fn clips_nested_past_the_bound_are_left_out_and_named_too_deep() {
    let blue = || filled(Rect::new(0.0, 0.0, 8.0, 8.0), rgb(0.0, 0.0, 1.0));
    let at_the_bound = tile_of(&list(vec![nested(NESTING, blue())]), &on_white(0, 0, 8, 8));
    assert_eq!(pixel(&at_the_bound.pixels, 8, 4, 4), [0, 0, 255, 255]);
    assert_eq!(at_the_bound.departures, []);
    // One clip more: the innermost clip, which holds the blue square, is
    // within the bound's count of clips and left out.
    let past = tile_of(
        &list(vec![nested(NESTING + 1, blue())]),
        &on_white(0, 0, 8, 8),
    );
    assert_eq!(pixel(&past.pixels, 8, 4, 4), [255, 0, 0, 255]);
    assert_eq!(
        past.departures
            .iter()
            .map(|departure| departure.approximation)
            .collect::<Vec<_>>(),
        [Approximation::TooDeep]
    );
    // Its bounds are those of what is within the bound: nested in nothing
    // but groups, nothing.
    let bare = (0..=NESTING).fold(blue(), |within, _| {
        item(
            Kind::Group(group(vec![within], Blend::Normal, true, false)),
            2,
        )
    });
    assert_eq!(bare.bounds(), None);
}

/// Verifies: REQ-PAINT-16. Technique: boundary value analysis (a group whose items blend otherwise only past the bound). Oracle: specification (`NESTING`; ISO 32000-2 §11.4.8: a non-isolated group is drawn isolated where its items blend other than normally), held by the frozen scenes.
#[test]
fn a_non_isolated_group_looks_for_other_blending_no_deeper_than_the_bound() {
    let multiplied = item(
        Kind::Group(group(
            vec![filled(Rect::new(0.0, 0.0, 8.0, 8.0), rgb(0.0, 1.0, 0.0))],
            Blend::Multiply,
            true,
            false,
        )),
        3,
    );
    let translucent = |within: Item| {
        let mut outer = group(vec![within], Blend::Normal, false, false);
        outer.opacity = 0.5;
        item(Kind::Group(outer), 4)
    };
    let shallow = tile_of(
        &list(vec![translucent(nested(2, multiplied.clone()))]),
        &on_white(0, 0, 8, 8),
    );
    assert!(
        shallow
            .departures
            .iter()
            .any(|departure| departure.approximation == Approximation::NonIsolatedGroup)
    );
    let deep = tile_of(
        &list(vec![translucent(nested(NESTING, multiplied))]),
        &on_white(0, 0, 8, 8),
    );
    assert!(
        deep.departures
            .iter()
            .all(|departure| departure.approximation != Approximation::NonIsolatedGroup)
    );
}

/// Verifies: REQ-PAINT-15, REQ-PAINT-16. Technique: equivalence partitioning (components above one, below nought, not numbers; a background so; a transfer table so). Oracle: specification (a component held to nought and one, one that is not a number nought), and the frozen tile's pixels premultiplied.
#[test]
fn colours_outside_nought_and_one_are_held_to_them() {
    let wild = Colour {
        space: ColourSpace::Rgb,
        components: Arc::from([f32::NAN, 2.0, -1.0]),
        alpha: f32::NAN,
    };
    let near = |found: [f32; 4], expected: [f32; 4]| {
        found
            .iter()
            .zip(expected)
            .all(|(found, expected)| (found - expected).abs() < 1e-6)
    };
    let converted = wild
        .srgb(&transforms())
        .unwrap_or_else(|refused| panic!("{}", said(&refused)));
    assert!(near(converted, [0.0, 1.0, 0.0, 0.0]), "{converted:?}");
    let half = Colour {
        alpha: 0.5,
        ..wild.clone()
    };
    let mut over_nothing = on_white(0, 0, 8, 8);
    over_nothing.background = [f32::NAN, 2.0, -1.0, 0.5];
    let pixels = pixels_of(
        &list(vec![filled(Rect::new(0.0, 0.0, 4.0, 8.0), half)]),
        &over_nothing,
    );
    // Green at half: 128 of 255 premultiplied; over it, green at half
    // again, three quarters, 191 or 192 as the pipeline rounds.
    assert_eq!(pixel(&pixels, 8, 6, 4), [0, 128, 0, 128]);
    let over = pixel(&pixels, 8, 2, 4);
    assert!(
        over[0] == 0 && over[2] == 0 && over[1] == over[3] && (191..=192).contains(&over[3]),
        "{over:?}"
    );
    assert!(
        pixels
            .as_chunks::<4>()
            .0
            .iter()
            .all(|pixel| pixel[..3].iter().all(|&channel| channel <= pixel[3]))
    );
    let table = Transfer::Table(Arc::from([0.25, 2.0]));
    assert!((table.applied(f32::NAN) - 0.25).abs() < 1e-6);
    assert!((table.applied(1.0) - 1.0).abs() < 1e-6);
    assert!((Transfer::Table(Arc::from([f32::NAN])).applied(0.5) - 0.0).abs() < 1e-6);
}

/// Verifies: REQ-PAINT-16. Technique: equivalence partitioning (a group's opacity not a number, below nought, above one; on both pipelines). Oracle: specification (an opacity held to nought and one as a colour's component is, one that is not a number nought): the same frozen pixels as the group of opacity nought or one.
#[test]
fn a_group_s_opacity_outside_nought_and_one_is_held_to_them() {
    let at = |opacity: f32, precision: Precision| {
        let mut held = group(
            vec![filled(Rect::new(0.0, 0.0, 6.0, 8.0), rgb(0.9, 0.2, 0.1))],
            Blend::Normal,
            true,
            false,
        );
        held.opacity = opacity;
        let mut over_white = on_white(0, 0, 8, 8);
        over_white.precision = precision;
        pixels_of(&list(vec![item(Kind::Group(held), 1)]), &over_white)
    };
    for precision in [Precision::Eight, Precision::Float] {
        let nothing = at(0.0, precision);
        let whole = at(1.0, precision);
        assert_ne!(nothing, whole, "{precision:?}");
        assert_eq!(at(f32::NAN, precision), nothing, "{precision:?}");
        assert_eq!(at(-1.0, precision), nothing, "{precision:?}");
        assert_eq!(at(2.0, precision), whole, "{precision:?}");
    }
}

/// Verifies: REQ-PAINT-16. Technique: boundary value analysis (a gradient of no stops). Oracle: specification (a gradient without a stop has no colour, and paints nothing), held by the frozen scene.
#[test]
fn a_gradient_without_stops_paints_nothing() {
    let pixels = pixels_of(
        &list(vec![item(
            Kind::Fill {
                path: Rect::new(0.0, 0.0, 8.0, 8.0).to_path(0.1),
                rule: FillRule::NonZero,
                paint: Paint::Gradient(Gradient {
                    geometry: Geometry::Linear {
                        start: (0.0, 0.0).into(),
                        end: (8.0, 0.0).into(),
                    },
                    stops: Vec::new(),
                    extend: Extend::Pad,
                    transform: Affine::IDENTITY,
                }),
                transform: Affine::IDENTITY,
            },
            5,
        )]),
        &on_white(0, 0, 8, 8),
    );
    assert!(
        pixels
            .as_chunks::<4>()
            .0
            .iter()
            .all(|pixel| *pixel == [255, 255, 255, 255])
    );
}
