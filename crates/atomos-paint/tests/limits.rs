// SPDX-License-Identifier: Apache-2.0

//! What a hostile list meets: clips and groups nested past the bound left
//! out and named, a dash's segments paid for in work, a region too large
//! for the budget refused, and colours outside nought and one -- or not
//! numbers at all -- held to them, so that a tile's pixels are always
//! premultiplied (REQ-PAINT-11, REQ-PAINT-12).

mod common;

use std::num::NonZeroUsize;
use std::sync::Arc;

use atomos_budget::{Budget, Limits, Resource, Stop, Store};
use atomos_error::said;
use atomos_paint::kurbo::{Affine, BezPath, Rect, Shape as _};
use atomos_paint::list::colour::{Colour, ColourSpace};
use atomos_paint::list::paint::{Extend, Geometry, Gradient, Paint};
use atomos_paint::list::stroke::Stroke;
use atomos_paint::list::{Blend, FillRule, Item, Kind, NESTING, Transfer};
use atomos_paint::pool::Pool;
use atomos_paint::raster::{Approximation, Precision, Rasteriser};

use common::{ample, drawn, filled, group, item, list, pixel, request, rgb, transforms};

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

/// A rasteriser of a document whose budget has `bytes` bytes and `work`
/// units of work.
fn within(bytes: u64, work: u64) -> Rasteriser {
    let budget = Budget::new(Limits { bytes, work });
    Rasteriser::new(budget.clone(), Store::new(&budget))
}

/// Verifies: REQ-PAINT-12. Technique: boundary value analysis (clips nested to the bound, and one past it). Oracle: specification (`NESTING`: a clip or group deeper is left out and named too deep).
#[test]
fn clips_nested_past_the_bound_are_left_out_and_named_too_deep() {
    let blue = || filled(Rect::new(0.0, 0.0, 8.0, 8.0), rgb(0.0, 0.0, 1.0));
    let at_the_bound = ample()
        .draw(&list(vec![nested(NESTING, blue())]), &request(0, 0, 8, 8))
        .unwrap_or_else(|stop| panic!("stopped: {}", said(&stop)));
    assert_eq!(pixel(&at_the_bound.pixels, 8, 4, 4), [0, 0, 255, 255]);
    assert_eq!(at_the_bound.departures, []);
    // One clip more: the innermost clip, which holds the blue square, is
    // within the bound's count of clips and left out.
    let past = ample()
        .draw(
            &list(vec![nested(NESTING + 1, blue())]),
            &request(0, 0, 8, 8),
        )
        .unwrap_or_else(|stop| panic!("stopped: {}", said(&stop)));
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

/// Verifies: REQ-PAINT-12, REQ-PAINT-13. Technique: boundary value analysis (a group whose items blend otherwise only past the bound). Oracle: specification (`NESTING`; ISO 32000-2 §11.4.8: a non-isolated group is drawn isolated where its items blend other than normally).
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
    let shallow = ample()
        .draw(
            &list(vec![translucent(nested(2, multiplied.clone()))]),
            &request(0, 0, 8, 8),
        )
        .unwrap_or_else(|stop| panic!("stopped: {}", said(&stop)));
    assert!(
        shallow
            .departures
            .iter()
            .any(|departure| departure.approximation == Approximation::NonIsolatedGroup)
    );
    let deep = ample()
        .draw(
            &list(vec![translucent(nested(NESTING, multiplied))]),
            &request(0, 0, 8, 8),
        )
        .unwrap_or_else(|stop| panic!("stopped: {}", said(&stop)));
    assert!(
        deep.departures
            .iter()
            .all(|departure| departure.approximation != Approximation::NonIsolatedGroup)
    );
}

/// Verifies: REQ-PAINT-11. Technique: boundary value analysis (a dash whose segments cost more work than the budget has, and one that costs less). Oracle: specification (a unit of work for each thousand of a dash's segments).
#[test]
fn a_dash_s_segments_are_paid_for_in_work() {
    let line = |dash: f64| {
        let mut path = BezPath::new();
        path.move_to((0.0, 4.0));
        path.line_to((10_000.0, 4.0));
        common::stroked(
            path,
            Stroke {
                width: 2.0,
                dash: Some((vec![dash, dash], 0.0)),
                ..Stroke::default()
            },
            rgb(0.0, 0.0, 0.0),
        )
    };
    // 10,000 long in dashes of half a thousandth: 2 * 10^7 segments,
    // 20,000 units of work.
    let fine = within(1 << 26, 10_000).draw(&list(vec![line(0.0005)]), &request(0, 0, 8, 8));
    assert!(matches!(fine, Err(Stop::Exhausted(_))), "{fine:?}");
    // In dashes of four: 2,500 segments, three units.
    let coarse = within(1 << 26, 10_000)
        .draw(&list(vec![line(4.0)]), &request(0, 0, 8, 8))
        .unwrap_or_else(|stop| panic!("stopped: {}", said(&stop)));
    assert_eq!(pixel(&coarse.pixels, 8, 1, 4), [0, 0, 0, 255]);
    assert_eq!(pixel(&coarse.pixels, 8, 5, 4), [255, 255, 255, 255]);
    // A dashed path whose length is no number marks nothing.
    let mut endless = BezPath::new();
    endless.move_to((0.0, 4.0));
    endless.line_to((f64::INFINITY, 4.0));
    let none = drawn(
        &list(vec![common::stroked(
            endless,
            Stroke {
                width: 2.0,
                dash: Some((vec![1.0, 1.0], 0.0)),
                ..Stroke::default()
            },
            rgb(0.0, 0.0, 0.0),
        )]),
        &request(0, 0, 8, 8),
    );
    assert!(
        none.as_chunks::<4>()
            .0
            .iter()
            .all(|pixel| *pixel == [255, 255, 255, 255])
    );
}

/// Verifies: REQ-PAINT-11. Technique: boundary value analysis (a region whose blocks outgrow the budget; one whose tile does). Oracle: specification (a block's pixels held of the budget until the tile is laid, and the tile's while it is laid).
#[test]
fn a_region_too_large_for_the_budget_is_refused() {
    let page = list(Vec::new());
    // Sixteen blocks of 256 KiB each against two MiB.
    let blocks = within(2 << 20, 1 << 20).draw(&page, &request(0, 0, 1024, 1024));
    assert!(matches!(blocks, Err(Stop::Exhausted(_))), "{blocks:?}");
    // One block, 256 KiB, and its tile of the same again: one byte short.
    let tile = within(2 * 256 * 1024 - 1, 1 << 20).draw(&page, &request(0, 0, 256, 256));
    assert!(matches!(tile, Err(Stop::Exhausted(_))), "{tile:?}");
    let enough = within(2 * 256 * 1024, 1 << 20).draw(&page, &request(0, 0, 256, 256));
    assert!(enough.is_ok(), "{enough:?}");
}

/// Verifies: REQ-PAINT-11. Technique: boundary value analysis (the largest region a request can name, drawn alone and among other pages on the pool). Oracle: specification (a tile's bytes reserved before any of its blocks is drawn or its places counted), and the work of the small page drawn alone.
#[test]
fn the_largest_region_is_refused_before_a_block_of_it_is_drawn() {
    let page = list(vec![filled(
        Rect::new(0.0, 0.0, 8.0, 8.0),
        rgb(1.0, 0.0, 0.0),
    )]);
    let largest = request(0, 0, u32::MAX, u32::MAX);
    let alone = within(64 << 20, 1 << 20);
    let refused = alone.draw(&page, &largest);
    assert!(matches!(refused, Err(Stop::Exhausted(_))), "{refused:?}");
    assert_eq!(alone.budget().drawn(Resource::Work), 0, "no block drawn");
    let small = request(0, 0, 8, 8);
    let by_itself = within(64 << 20, 1 << 20);
    by_itself
        .draw(&page, &small)
        .unwrap_or_else(|stop| panic!("stopped: {}", said(&stop)));
    let pooled = within(64 << 20, 1 << 20);
    let tiles = Pool::new(NonZeroUsize::new(4).expect("four"))
        .draw(&pooled, &[(&page, largest), (&page, small)]);
    assert!(
        matches!(tiles[0], Err(Stop::Exhausted(_))),
        "{:?}",
        tiles[0]
    );
    let tile = tiles[1]
        .as_ref()
        .unwrap_or_else(|stop| panic!("stopped: {}", said(stop)));
    assert_eq!(pixel(&tile.pixels, 8, 4, 4), [255, 0, 0, 255]);
    assert_eq!(
        pooled.budget().drawn(Resource::Work),
        by_itself.budget().drawn(Resource::Work),
        "the small page's blocks alone drawn"
    );
}

/// Verifies: REQ-PAINT-12. Technique: equivalence partitioning (components above one, below nought, not numbers; a background so; a transfer table so). Oracle: specification (a component held to nought and one, one that is not a number nought), and the tile's pixels premultiplied.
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
    let mut over_nothing = request(0, 0, 8, 8);
    over_nothing.background = [f32::NAN, 2.0, -1.0, 0.5];
    let pixels = drawn(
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

/// Verifies: REQ-PAINT-12. Technique: equivalence partitioning (a group's opacity not a number, below nought, above one; on both pipelines). Oracle: specification (an opacity held to nought and one as a colour's component is, one that is not a number nought): the same pixels as the group of opacity nought or one.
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
        let mut over_white = request(0, 0, 8, 8);
        over_white.background = [1.0, 1.0, 1.0, 1.0];
        over_white.precision = precision;
        drawn(&list(vec![item(Kind::Group(held), 1)]), &over_white)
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

/// Verifies: REQ-PAINT-13. Technique: boundary value analysis (a gradient of no stops). Oracle: specification (a gradient without a stop has no colour, and paints nothing).
#[test]
fn a_gradient_without_stops_paints_nothing() {
    let pixels = drawn(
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
        &request(0, 0, 8, 8),
    );
    assert!(
        pixels
            .as_chunks::<4>()
            .0
            .iter()
            .all(|pixel| *pixel == [255, 255, 255, 255])
    );
}
