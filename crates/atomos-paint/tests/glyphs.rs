// SPDX-License-Identifier: Apache-2.0

//! Glyph runs: their coverage kept as entries of the document's one
//! store under the font, the glyph, the size in quarter pixels, the axes'
//! directions and the sub-pixel offset (REQ-PAINT-6); drawn from the cache
//! as the outline would be; a run carrying its text and its boxes for the
//! readers of the list (REQ-PAINT-5).

mod common;

use std::sync::Arc;
use std::sync::atomic::Ordering;

use atomos_budget::{Budget, EntryKind, Key, Limits, Store};
use atomos_paint::kurbo::{Affine, Point, Rect};
use atomos_paint::list::glyph::{Glyph, GlyphRun, Rendering};
use atomos_paint::list::paint::{Extend, Geometry, Gradient, Paint};
use atomos_paint::list::stroke::Stroke;
use atomos_paint::list::{Item, Kind};
use atomos_paint::raster::Rasteriser;

use common::{Boxes, item, list, pixel, request, rgb};

/// A run of the glyphs `ids` of `font`, each `size` pixels to the em,
/// standing in a row from `(x, y)` along `turn`, drawn as `rendering`.
fn run(
    font: &Arc<Boxes>,
    ids: &[u32],
    size: f64,
    (x, y): (f64, f64),
    turn: f64,
    rendering: Rendering,
) -> Item {
    item(
        Kind::Glyphs(GlyphRun {
            font: Arc::clone(font) as Arc<dyn atomos_paint::list::glyph::Font>,
            glyphs: ids
                .iter()
                .zip(0_u32..)
                .map(|(&id, index)| Glyph {
                    id,
                    transform: Affine::translate((x + size * f64::from(index), y))
                        * Affine::rotate(turn)
                        * Affine::scale(size),
                    text: Arc::from("o"),
                    bounds: Rect::new(
                        x + size * f64::from(index),
                        y,
                        x + size * f64::from(index + 1),
                        y + size,
                    ),
                })
                .collect(),
            rendering,
        }),
        11,
    )
}

/// Black fill.
fn black() -> Rendering {
    Rendering {
        fill: Some(Paint::Solid(rgb(0.0, 0.0, 0.0))),
        stroke: None,
    }
}

/// A rasteriser and its store, inspected by the test.
fn with_store() -> (Rasteriser, Arc<Store>) {
    let budget = Budget::new(Limits {
        bytes: 1 << 30,
        work: 1 << 30,
    });
    let store = Store::new(&budget);
    (Rasteriser::new(budget, Arc::clone(&store)), store)
}

/// Verifies: REQ-PAINT-6. Technique: decision table over the key's parts. Oracle: specification (the key: font, glyph, quarter pixels to the em, the axes' directions and the quarter-pixel offset, packed as the store's part).
#[test]
fn a_glyphs_coverage_is_one_store_entry_under_its_font_glyph_size_and_offset() {
    let font = Arc::new(Boxes::default());
    let (rasteriser, store) = with_store();
    // Glyph 3 at 20 pixels to the em, its origin at (10.25, 30.5).
    let list = list(vec![run(&font, &[3], 20.0, (10.25, 30.5), 0.0, black())]);
    rasteriser
        .draw(&list, &request(0, 0, 64, 64))
        .expect("drawn");
    assert_eq!(store.len(), 1);
    // The glyph's part: glyph 3, 80 quarters, no axis turned, a quarter
    // across and two down.
    // No flips: the bits from the fourth are nought.
    let part = 3_u64 << 32 | 80 << 8 | 2 << 2 | 1;
    let key = Key {
        kind: EntryKind::GlyphCoverage,
        object: 7,
        part,
    };
    // Drawn again: taken from the store, the entry still one.
    rasteriser
        .draw(&list, &request(0, 0, 64, 64))
        .expect("drawn");
    assert_eq!(store.len(), 1);
    assert!(store.remove(&key), "the entry is under its key");
    // The y axis turned, as a page's glyphs stand: a part of its own.
    let flipped = list_flipped(&font);
    rasteriser
        .draw(&flipped, &request(0, 0, 64, 64))
        .expect("drawn");
    assert!(store.remove(&Key {
        part: 3_u64 << 32 | 80 << 8 | 1 << 4,
        ..key
    }));
}

/// Glyph 3 at 20 pixels to the em, its y axis turned, at a whole pixel.
fn list_flipped(font: &Arc<Boxes>) -> atomos_paint::list::DisplayList {
    list(vec![item(
        Kind::Glyphs(GlyphRun {
            font: Arc::clone(font) as Arc<dyn atomos_paint::list::glyph::Font>,
            glyphs: vec![Glyph {
                id: 3,
                transform: Affine::new([20.0, 0.0, 0.0, -20.0, 10.0, 40.0]),
                text: Arc::from("o"),
                bounds: Rect::new(10.0, 20.0, 30.0, 40.0),
            }],
            rendering: black(),
        }),
        12,
    )])
}

/// Verifies: REQ-PAINT-6. Technique: differential (the cache against the outline). Oracle: the same glyph drawn as an outline, turned by a hair so that the cache does not keep it.
#[test]
fn a_glyph_from_the_cache_is_the_glyph_its_outline_draws() {
    let font = Arc::new(Boxes::default());
    let cached = common::drawn(
        &list(vec![run(&font, &[1, 2, 3], 24.0, (4.0, 8.0), 0.0, black())]),
        &request(0, 0, 96, 40),
    );
    let (rasteriser, store) = with_store();
    let outline = rasteriser
        .draw(
            &list(vec![run(
                &font,
                &[1, 2, 3],
                24.0,
                (4.0, 8.0),
                1e-12,
                black(),
            )]),
            &request(0, 0, 96, 40),
        )
        .expect("drawn")
        .pixels;
    assert_eq!(store.len(), 0, "a turned glyph is no entry");
    let differing = cached
        .iter()
        .zip(&outline)
        .filter(|(cached, outline)| cached.abs_diff(**outline) > 1)
        .count();
    assert_eq!(differing, 0);
    // The counter of the "o" is white, its stem black.
    assert_eq!(pixel(&cached, 96, 4 + 8, 8 + 10), [255, 255, 255, 255]);
    assert_eq!(pixel(&cached, 96, 4 + 3, 8 + 10), [0, 0, 0, 255]);
}

/// Verifies: REQ-PAINT-6. Technique: equivalence partitioning (a glyph without an outline, an empty one, one too large to cache, a gradient's fill, a stroke). Oracle: specification (each drawn as its outline is, or not at all).
#[test]
fn glyphs_the_cache_does_not_keep_are_drawn_as_their_outlines() {
    let font = Arc::new(Boxes::default());
    let (rasteriser, store) = with_store();
    // No outline, and an empty one: nothing drawn; the empty one cached
    // as nothing.
    let none = rasteriser
        .draw(
            &list(vec![run(&font, &[0, 8], 20.0, (4.0, 4.0), 0.0, black())]),
            &request(0, 0, 48, 32),
        )
        .expect("drawn");
    assert!(
        none.pixels
            .as_chunks::<4>()
            .0
            .iter()
            .all(|pixel| *pixel == [255, 255, 255, 255])
    );
    // A thousand ems long: no entry, drawn as an outline to the edge.
    let long = rasteriser
        .draw(
            &list(vec![run(&font, &[9], 10.0, (0.0, 0.0), 0.0, black())]),
            &request(0, 0, 300, 20),
        )
        .expect("drawn");
    assert_eq!(pixel(&long.pixels, 300, 290, 5), [0, 0, 0, 255]);
    let entries = store.len();
    // A gradient's fill: drawn from the outline, red to blue along it.
    let gradient = Rendering {
        fill: Some(Paint::Gradient(Gradient {
            geometry: Geometry::Linear {
                start: Point::new(0.0, 0.0),
                end: Point::new(48.0, 0.0),
            },
            stops: vec![(0.0, rgb(1.0, 0.0, 0.0)), (1.0, rgb(0.0, 0.0, 1.0))],
            extend: Extend::Pad,
            transform: Affine::IDENTITY,
        })),
        stroke: None,
    };
    let shaded = rasteriser
        .draw(
            &list(vec![run(&font, &[1, 1], 24.0, (0.0, 0.0), 0.0, gradient)]),
            &request(0, 0, 48, 24),
        )
        .expect("drawn");
    assert_eq!(store.len(), entries, "a gradient's glyph is no entry");
    let left = pixel(&shaded.pixels, 48, 3, 10);
    let right = pixel(&shaded.pixels, 48, 27, 10);
    assert!(
        left[0] > left[2] && right[2] > right[0],
        "{left:?} {right:?}"
    );
    // Stroked only: the outline's edge marked, the inside of the stem
    // left white.
    let stroked = rasteriser
        .draw(
            &list(vec![run(
                &font,
                &[1],
                40.0,
                (0.0, 0.0),
                0.0,
                Rendering {
                    fill: None,
                    stroke: Some((
                        Stroke {
                            width: 2.0,
                            ..Stroke::default()
                        },
                        Paint::Solid(rgb(0.0, 0.0, 0.0)),
                    )),
                },
            )]),
            &request(0, 0, 40, 40),
        )
        .expect("drawn");
    assert_eq!(
        pixel(&stroked.pixels, 40, 2, 15),
        [0, 0, 0, 255],
        "the edge"
    );
    assert_eq!(pixel(&stroked.pixels, 40, 5, 15), [255, 255, 255, 255]);
}

/// Verifies: REQ-PAINT-5. Technique: worked example. Oracle: specification (an invisible run is in the list for its text and boxes and marks nothing).
#[test]
fn an_invisible_run_marks_nothing_and_keeps_its_text_and_boxes() {
    let font = Arc::new(Boxes::default());
    let invisible = run(
        &font,
        &[1, 2],
        20.0,
        (0.0, 0.0),
        0.0,
        Rendering {
            fill: None,
            stroke: None,
        },
    );
    assert_eq!(invisible.bounds(), None);
    let Kind::Glyphs(glyphs) = &invisible.kind else {
        panic!("a run");
    };
    assert!(!glyphs.rendering.visible());
    assert_eq!(&*glyphs.glyphs[1].text, "o");
    assert_eq!(glyphs.glyphs[1].bounds, Rect::new(20.0, 0.0, 40.0, 20.0));
    assert_eq!(invisible.provenance.source, 11);
    let asked = font.asked.load(Ordering::SeqCst);
    let pixels = common::drawn(&list(vec![invisible]), &request(0, 0, 40, 20));
    assert!(
        pixels
            .as_chunks::<4>()
            .0
            .iter()
            .all(|pixel| *pixel == [255, 255, 255, 255])
    );
    assert_eq!(
        font.asked.load(Ordering::SeqCst),
        asked,
        "no outline asked for"
    );
}
