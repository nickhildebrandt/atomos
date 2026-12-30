// SPDX-License-Identifier: Apache-2.0

//! Glyph runs: drawn as their outlines, as the removed rasteriser drew
//! them and their frozen pictures hold them; a run carrying its text and
//! its boxes for the readers of the list (REQ-PAINT-5).

mod common;

use std::sync::Arc;
use std::sync::atomic::Ordering;

use atomos_geometry::{Affine, Rect};
use atomos_paint::list::glyph::{Glyph, GlyphRun, Rendering};
use atomos_paint::list::paint::Paint;
use atomos_paint::list::{Item, Kind};

use common::frozen::{on_white, pixels_of};
use common::{Boxes, item, list, pixel, rgb};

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

/// Verifies: REQ-PAINT-16. Technique: worked example (three glyphs of boxes with a counter, filled). Oracle: specification (a glyph's outline filled by the nonzero rule: the counter, wound the other way, white, the stem black).
#[test]
fn a_glyph_is_drawn_as_its_outline_its_counter_open() {
    let font = Arc::new(Boxes::default());
    let boxes = pixels_of(
        &list(vec![run(&font, &[1, 2, 3], 24.0, (4.0, 8.0), 0.0, black())]),
        &on_white(0, 0, 96, 40),
    );
    // The counter of the "o" is white, its stem black.
    assert_eq!(pixel(&boxes, 96, 4 + 8, 8 + 10), [255, 255, 255, 255]);
    assert_eq!(pixel(&boxes, 96, 4 + 3, 8 + 10), [0, 0, 0, 255]);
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
    let pixels = pixels_of(&list(vec![invisible]), &on_white(0, 0, 40, 20));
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
