// SPDX-License-Identifier: Apache-2.0

//! Where an item lies against the region, as the removed rasteriser drew
//! it and its frozen pictures hold it: an item that misses the block of
//! the grid it drew in marked none of its pixels, one whose anti-aliasing
//! reached into it did; a path of no point or of points not finite marks
//! nothing; and a region left of the origin is drawn as any other.

mod common;

use atomos_geometry::{Affine, BezPath, Rect};
use atomos_paint::list::paint::Paint;
use atomos_paint::list::{DisplayList, FillRule, Kind};

use common::frozen::{BLOCK, on_white, pixels_of};
use common::{filled, item, list, rgb};

/// Verifies: REQ-PAINT-16. Technique: boundary value analysis (an item a pixel past the block, one whose anti-aliasing reaches into it). Oracle: the background where nothing marks.
#[test]
fn an_item_past_the_block_marks_none_of_its_pixels_and_one_reaching_into_it_does() {
    let side = f64::from(BLOCK);
    // A square whose right edge lies at the block's left edge, and one a
    // quarter of a pixel into the next block.
    let outside = list(vec![filled(
        Rect::new(side - 50.0, 0.0, side, 10.0),
        rgb(0.0, 0.0, 0.0),
    )]);
    let tile = pixels_of(
        &outside,
        &on_white(i32::try_from(BLOCK).expect("a block"), 0, 4, 4),
    );
    assert!(
        tile.as_chunks::<4>()
            .0
            .iter()
            .all(|pixel| *pixel == [255, 255, 255, 255])
    );
    let reaching = list(vec![filled(
        Rect::new(side - 50.0, 0.0, side + 0.25, 10.0),
        rgb(0.0, 0.0, 0.0),
    )]);
    let tile = pixels_of(
        &reaching,
        &on_white(i32::try_from(BLOCK).expect("a block"), 0, 4, 4),
    );
    assert!(tile[0] < 255 && tile[0] > 128, "{:?}", &tile[..4]);
    // A path of no point marks nothing, and one whose coordinates are not
    // finite has no bounds: it is drawn nowhere.
    let mut broken = BezPath::new();
    broken.move_to((f64::INFINITY, 0.0));
    broken.line_to((10.0, 10.0));
    broken.line_to((0.0, 10.0));
    let nothing: DisplayList = list(vec![
        item(
            Kind::Fill {
                path: BezPath::new(),
                rule: FillRule::NonZero,
                paint: Paint::Solid(rgb(0.0, 0.0, 0.0)),
                transform: Affine::IDENTITY,
            },
            0,
        ),
        item(
            Kind::Fill {
                path: broken,
                rule: FillRule::NonZero,
                paint: Paint::Solid(rgb(0.0, 0.0, 0.0)),
                transform: Affine::IDENTITY,
            },
            1,
        ),
    ]);
    assert_eq!(nothing.items[1].bounds(), None);
    let tile = pixels_of(&nothing, &on_white(0, 0, 2, 2));
    assert!(
        tile.as_chunks::<4>()
            .0
            .iter()
            .all(|pixel| *pixel == [255, 255, 255, 255])
    );
}

/// Verifies: REQ-PAINT-16. Technique: boundary value analysis (a region of negative places). Oracle: specification (the item's square, black, covers the region whole).
#[test]
fn a_region_left_of_the_origin_is_drawn() {
    let list = list(vec![filled(
        Rect::new(-300.0, -300.0, -100.0, -100.0),
        rgb(0.0, 0.0, 0.0),
    )]);
    let left = pixels_of(&list, &on_white(-200, -200, 2, 2));
    assert!(
        left.as_chunks::<4>()
            .0
            .iter()
            .all(|pixel| *pixel == [0, 0, 0, 255])
    );
}
