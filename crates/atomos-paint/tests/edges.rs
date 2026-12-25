// SPDX-License-Identifier: Apache-2.0

//! The edges of drawing: transforms that flatten the plane, the shapes a
//! knockout group erases by, glyphs whose coverage misses the block or
//! the budget, and a departure named once however often it is met
//! (REQ-PAINT-11, REQ-PAINT-12, REQ-PAINT-13).

mod common;

use std::sync::Arc;

use atomos_budget::{Budget, Limits, Stop, Store};
use atomos_error::said;
use atomos_paint::kurbo::{Affine, BezPath, Point, Rect, Shape as _};
use atomos_paint::list::colour::{ColourSpace, IccSpace};
use atomos_paint::list::glyph::{Font, Glyph, GlyphRun, Rendering};
use atomos_paint::list::image::Image;
use atomos_paint::list::paint::{Extend, Geometry, Gradient, Paint, Pattern};
use atomos_paint::list::stroke::Stroke;
use atomos_paint::list::{Blend, FillRule, Item, Kind};
use atomos_paint::raster::{Approximation, Rasteriser, Tile};
use atomos_resample::{Layout, Raster};

use common::{
    Boxes, Pixels, ample, drawn, filled, group, item, list, onto, pixel, request, rgb, transforms,
};

/// Every pixel of `pixels` white.
fn white(pixels: &[u8]) -> bool {
    pixels
        .as_chunks::<4>()
        .0
        .iter()
        .all(|pixel| *pixel == [255, 255, 255, 255])
}

/// The tile of `request`'s region of `items`, drawn with ample room.
fn drawn_tile(items: Vec<Item>, width: u32) -> Tile {
    ample()
        .draw(&list(items), &request(0, 0, width, 16))
        .unwrap_or_else(|stop| panic!("stopped: {}", said(&stop)))
}

/// `items` in a knockout group, isolated.
fn knocked_out(items: Vec<Item>) -> Item {
    item(Kind::Group(group(items, Blend::Normal, true, true)), 40)
}

/// A run of glyph 1 of [`Boxes`] at each of `places`, `size` pixels to the
/// em, drawn as `rendering` says.
fn boxes_at(places: &[(f64, f64)], size: f64, rendering: Rendering) -> Item {
    let glyphs = places
        .iter()
        .map(|&(x, y)| Glyph {
            id: 1,
            transform: Affine::new([size, 0.0, 0.0, size, x, y]),
            text: Arc::from("o"),
            bounds: Rect::new(x, y, x + size, y + size),
        })
        .collect();
    item(
        Kind::Glyphs(GlyphRun {
            font: Arc::new(Boxes::default()) as Arc<dyn Font>,
            glyphs,
            rendering,
        }),
        41,
    )
}

/// A solid black fill for a run.
fn black_fill() -> Rendering {
    Rendering {
        fill: Some(Paint::Solid(rgb(0.0, 0.0, 0.0))),
        stroke: None,
    }
}

/// Verifies: REQ-PAINT-12. Technique: equivalence partitioning (a clip, a fill and a stencil's paint whose transforms flatten the plane). Oracle: specification (a transform without an inverse maps nothing onto the page: nothing is drawn).
#[test]
fn what_a_transform_flattens_draws_nothing() {
    let flat = Affine::new([1.0, 1.0, 1.0, 1.0, 0.0, 0.0]);
    let clip = item(
        Kind::Clip {
            path: Rect::new(0.0, 0.0, 16.0, 16.0).to_path(0.1),
            rule: FillRule::NonZero,
            transform: flat,
            items: vec![filled(Rect::new(0.0, 0.0, 16.0, 16.0), rgb(0.0, 0.0, 0.0))],
        },
        42,
    );
    let fill = item(
        Kind::Fill {
            path: Rect::new(0.0, 0.0, 16.0, 16.0).to_path(0.1),
            rule: FillRule::NonZero,
            paint: Paint::Solid(rgb(0.0, 0.0, 0.0)),
            transform: flat,
        },
        43,
    );
    // A stencil whose gradient has no stops paints nothing through it.
    let stencil = item(
        Kind::Image(Image {
            source: Pixels::new(
                44,
                Raster {
                    width: 1,
                    height: 1,
                    layout: Layout::G8,
                    pixels: vec![0],
                },
            ),
            space: ColourSpace::Rgb,
            transform: onto(Rect::new(0.0, 0.0, 16.0, 16.0)),
            interpolate: false,
            stencil: Some(Paint::Gradient(Gradient {
                geometry: Geometry::Linear {
                    start: Point::new(0.0, 0.0),
                    end: Point::new(16.0, 0.0),
                },
                stops: Vec::new(),
                extend: Extend::Pad,
                transform: Affine::IDENTITY,
            })),
        }),
        45,
    );
    for item in [clip, fill, stencil] {
        assert!(white(&drawn(&list(vec![item]), &request(0, 0, 16, 16))));
    }
}

/// Verifies: REQ-PAINT-13. Technique: decision table over what a knockout group holds (a group, a glyph run, a stencil, an item off the block). Oracle: specification (ISO 32000-2 §11.4.6.2: each item replaces what is beneath it where it has shape).
#[test]
fn a_knockout_group_erases_by_every_kind_of_shape() {
    let red = || filled(Rect::new(0.0, 0.0, 16.0, 16.0), rgb(1.0, 0.0, 0.0));
    // A group within: its items' shapes.
    let inner = item(
        Kind::Group(group(
            vec![filled(
                Rect::new(0.0, 0.0, 8.0, 16.0),
                rgb(0.0, 0.0, 1.0).with_alpha(0.5),
            )],
            Blend::Normal,
            true,
            false,
        )),
        46,
    );
    let pixels = drawn_tile(vec![knocked_out(vec![red(), inner])], 16).pixels;
    // Half blue over white where it knocked the red out -- 127 or 128 of
    // red and green as the pipeline rounds --, red beside it.
    let knocked = pixel(&pixels, 16, 4, 8);
    assert!(
        (127..=128).contains(&knocked[0]) && knocked[0] == knocked[1] && knocked[2..] == [255, 255],
        "{knocked:?}"
    );
    assert_eq!(pixel(&pixels, 16, 12, 8), [255, 0, 0, 255]);
    // A glyph run: its outlines.
    let glyphs = boxes_at(&[(0.0, 0.0)], 16.0, black_fill());
    let pixels = drawn_tile(vec![knocked_out(vec![red(), glyphs])], 16).pixels;
    // The box's edge, outside its counter, black; past the box, red.
    assert_eq!(pixel(&pixels, 16, 2, 2), [0, 0, 0, 255]);
    assert_eq!(pixel(&pixels, 16, 14, 14), [255, 0, 0, 255]);
    // A stencil: where it marks.
    let stencil = item(
        Kind::Image(Image {
            source: Pixels::new(
                47,
                Raster {
                    width: 2,
                    height: 1,
                    layout: Layout::G8,
                    pixels: vec![255, 0],
                },
            ),
            space: ColourSpace::Rgb,
            transform: onto(Rect::new(0.0, 0.0, 16.0, 16.0)),
            interpolate: false,
            stencil: Some(Paint::Solid(rgb(0.0, 1.0, 0.0))),
        }),
        48,
    );
    let pixels = drawn_tile(vec![knocked_out(vec![red(), stencil])], 16).pixels;
    assert_eq!(pixel(&pixels, 16, 2, 8), [0, 255, 0, 255]);
    assert_eq!(pixel(&pixels, 16, 14, 8), [255, 0, 0, 255]);
    // An item off the block knocks nothing out.
    let far = filled(Rect::new(1000.0, 0.0, 1016.0, 16.0), rgb(0.0, 0.0, 0.0));
    let pixels = drawn_tile(vec![knocked_out(vec![red(), far])], 16).pixels;
    assert_eq!(pixel(&pixels, 16, 8, 8), [255, 0, 0, 255]);
}

/// Verifies: REQ-PAINT-6, REQ-PAINT-11. Technique: boundary value analysis (a glyph of a run that lies off the block; a budget that holds the block and the tile but not a glyph's coverage). Oracle: specification (a glyph off the block marks nothing there; a coverage the budget refuses stops the tile).
#[test]
fn a_glyph_s_coverage_is_drawn_where_it_lies_and_within_the_budget() {
    // Two glyphs, one on the block and one far off it: the run's bounds
    // meet the block, the far glyph does not and is not drawn there.
    let pixels = drawn_tile(
        vec![boxes_at(&[(0.0, 0.0), (900.0, 0.0)], 12.0, black_fill())],
        16,
    )
    .pixels;
    assert_eq!(pixel(&pixels, 16, 1, 1), [0, 0, 0, 255]);
    let block = 256 * 256 * 4;
    let tile_bytes = 16 * 16 * 4;
    let budget = Budget::new(Limits {
        bytes: block + tile_bytes + 1024,
        work: 1 << 20,
    });
    let tight = Rasteriser::new(budget.clone(), Store::new(&budget));
    let refused = tight.draw(
        &list(vec![boxes_at(&[(0.0, 0.0)], 100.0, black_fill())]),
        &request(0, 0, 16, 16),
    );
    assert!(matches!(refused, Err(Stop::Exhausted(_))), "{refused:?}");
}

/// Verifies: REQ-PAINT-13. Technique: boundary value analysis (one approximation met by two glyphs of a block, and by two blocks of a tile). Oracle: specification (a tile names every item drawn approximately once).
#[test]
fn a_departure_is_named_once_however_often_it_is_met() {
    let overlapping = Pattern {
        cell: list(vec![filled(
            Rect::new(0.0, 0.0, 4.0, 4.0),
            rgb(0.0, 0.0, 0.0),
        )]),
        bounds: Rect::new(0.0, 0.0, 12.0, 8.0),
        step: (8.0, 8.0),
        transform: Affine::IDENTITY,
    };
    let patterned = Rendering {
        fill: Some(Paint::Pattern(Arc::new(overlapping))),
        stroke: None,
    };
    // Two glyphs of one run on one block, and on two blocks.
    let glyphs = boxes_at(&[(0.0, 0.0), (250.0, 0.0)], 12.0, patterned);
    let departures = drawn_tile(vec![glyphs], 300).departures;
    assert_eq!(
        departures
            .iter()
            .map(|departure| departure.approximation)
            .collect::<Vec<_>>(),
        [Approximation::OverlappingCells]
    );
}

/// Verifies: REQ-PAINT-5, REQ-PAINT-12. Technique: worked example (a list's bounds; an ICC space shown). Oracle: specification (a list's bounds are its items'; a space shows its components and nothing of its transform).
#[test]
fn a_list_s_bounds_are_its_items_and_a_space_shows_its_components() {
    let page = list(vec![
        filled(Rect::new(0.0, 0.0, 4.0, 4.0), rgb(0.0, 0.0, 0.0)),
        filled(Rect::new(10.0, 2.0, 12.0, 20.0), rgb(0.0, 0.0, 0.0)),
    ]);
    assert_eq!(page.bounds(), Some(Rect::new(0.0, 0.0, 12.0, 20.0)));
    assert_eq!(list(Vec::new()).bounds(), None);
    let profile = moxcms::ColorProfile::new_srgb()
        .encode()
        .expect("sRGB's profile is written");
    let space = IccSpace::new(9, Arc::from(profile), &transforms())
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(
        format!("{space:?}"),
        "IccSpace { identity: 9, components: 3, .. }"
    );
    // A dashed path whose length is no number, though its bounds are a
    // rectangle, marks nothing.
    let mut broken = BezPath::new();
    broken.move_to((0.0, 4.0));
    broken.line_to((f64::NAN, 4.0));
    broken.line_to((8.0, 4.0));
    let dashed = common::stroked(
        broken,
        Stroke {
            width: 2.0,
            dash: Some((vec![1.0, 1.0], 0.0)),
            ..Stroke::default()
        },
        rgb(0.0, 0.0, 0.0),
    );
    assert!(white(&drawn(&list(vec![dashed]), &request(0, 0, 16, 16))));
}
