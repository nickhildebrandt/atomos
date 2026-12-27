// SPDX-License-Identifier: Apache-2.0

//! A region drawn whole and drawn as any tiling of it, on any count of
//! threads, is the same pixels (REQ-PAINT-1), on every run (REQ-PAINT-2);
//! an item that misses a block is not drawn there and changes none of its
//! pixels (REQ-PAINT-7).

mod common;

use std::num::NonZeroUsize;
use std::sync::Arc;

use atomos_paint::kurbo::{Affine, BezPath, Circle, Rect, Shape as _};
use atomos_paint::list::colour::ColourSpace;
use atomos_paint::list::glyph::{Glyph, GlyphRun, Rendering};
use atomos_paint::list::image::Image;
use atomos_paint::list::paint::Paint;
use atomos_paint::list::stroke::{Cap, Join, Stroke};
use atomos_paint::list::{Blend, DisplayList, FillRule, Item, Kind};
use atomos_paint::pool::Pool;
use atomos_paint::raster::{BLOCK, Region, Request};
use atomos_resample::{Layout, Raster};
use atomos_testkit::floats::within;
use proptest::prelude::*;

use common::{Boxes, Pixels, ample, drawn, filled, group, item, list, onto, request, rgb};

/// An item drawn by a test of tilings: one of each kind, placed by the
/// numbers drawn.
#[expect(
    clippy::too_many_lines,
    reason = "one item of every kind, read best whole"
)]
fn any_item() -> impl Strategy<Value = Item> {
    let place = (within(-40.0..700.0_f64), within(-40.0..700.0_f64));
    let size = (within(1.0..400.0_f64), within(1.0..400.0_f64));
    let colour = (
        within(0.0..=1.0_f32),
        within(0.0..=1.0_f32),
        within(0.0..=1.0_f32),
        within(0.1..=1.0_f32),
    );
    (place, size, colour, 0_u8..7).prop_map(
        |((x, y), (width, height), (red, green, blue, alpha), kind)| {
            let rect = Rect::new(x, y, x + width, y + height);
            let colour = rgb(red, green, blue).with_alpha(alpha);
            match kind {
                0 => filled(rect, colour),
                1 => item(
                    Kind::Fill {
                        path: Circle::new(rect.center(), width.min(height) / 2.0).to_path(0.1),
                        rule: FillRule::EvenOdd,
                        paint: Paint::Solid(colour),
                        transform: Affine::rotate(0.3),
                    },
                    1,
                ),
                2 => {
                    let mut path = BezPath::new();
                    path.move_to((x, y));
                    path.quad_to((x + width, y), (x + width, y + height));
                    path.line_to((x, y + height / 2.0));
                    item(
                        Kind::Stroke {
                            path,
                            stroke: Stroke {
                                width: height / 20.0,
                                join: Join::Round,
                                cap: Cap::Square,
                                miter_limit: 4.0,
                                dash: Some((vec![7.0, 3.0], 1.0)),
                            },
                            paint: Paint::Solid(colour),
                            transform: Affine::IDENTITY,
                        },
                        2,
                    )
                }
                3 => item(
                    Kind::Glyphs(GlyphRun {
                        font: Arc::new(Boxes::default()),
                        glyphs: (0..6)
                            .map(|index| Glyph {
                                id: 1 + index,
                                transform: Affine::new([
                                    height / 4.0,
                                    0.0,
                                    0.0,
                                    height / 4.0,
                                    x + f64::from(index) * height / 4.3,
                                    y,
                                ]),
                                text: Arc::from("o"),
                                bounds: rect,
                            })
                            .collect(),
                        rendering: Rendering {
                            fill: Some(Paint::Solid(colour)),
                            stroke: None,
                        },
                    }),
                    3,
                ),
                4 => item(
                    Kind::Clip {
                        path: Circle::new(rect.center(), width.max(height) / 3.0).to_path(0.1),
                        rule: FillRule::NonZero,
                        transform: Affine::IDENTITY,
                        items: vec![filled(rect.inflate(20.0, 20.0), colour)],
                    },
                    4,
                ),
                5 => item(
                    Kind::Group(group(
                        vec![
                            filled(rect, colour.clone()),
                            filled(
                                rect.inflate(-width / 4.0, -height / 4.0),
                                rgb(blue, red, green),
                            ),
                        ],
                        Blend::Multiply,
                        true,
                        false,
                    )),
                    5,
                ),
                _ => {
                    let pixels = (0_u32..16 * 16)
                        .flat_map(|at| [at.to_le_bytes()[0], (at * 7).to_le_bytes()[0], 128, 255])
                        .collect();
                    item(
                        Kind::Image(Image {
                            source: Pixels::new(
                                6,
                                Raster {
                                    width: 16,
                                    height: 16,
                                    layout: Layout::R8g8b8a8,
                                    pixels,
                                },
                            ),
                            space: ColourSpace::Rgb,
                            transform: onto(rect),
                            interpolate: true,
                            stencil: None,
                        }),
                        6,
                    )
                }
            }
        },
    )
}

/// A tiling of `region`: its columns cut at `cuts_x`, its rows at
/// `cuts_y`, each a share of its side.
#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    reason = "edges within a region of a few hundred pixels"
)]
fn tiling(region: Region, cuts_x: &[f64], cuts_y: &[f64]) -> Vec<Region> {
    let edges = |start: i32, length: u32, cuts: &[f64]| {
        let mut edges: Vec<i32> = cuts
            .iter()
            .map(|share| start + (share * f64::from(length)) as i32)
            .collect();
        edges.push(start);
        edges.push(start + length as i32);
        edges.sort_unstable();
        edges.dedup();
        edges
    };
    let columns = edges(region.x, region.width, cuts_x);
    let rows = edges(region.y, region.height, cuts_y);
    let mut tiles = Vec::new();
    for row in rows.windows(2) {
        for column in columns.windows(2) {
            tiles.push(Region {
                x: column[0],
                y: row[0],
                width: (column[1] - column[0]) as u32,
                height: (row[1] - row[0]) as u32,
            });
        }
    }
    tiles
}

/// `tiles`, drawn, laid into `region`'s pixels.
#[expect(
    clippy::cast_sign_loss,
    reason = "a tile's offset within its region, never negative"
)]
fn laid(region: Region, tiles: &[Region], drawn: &[Vec<u8>]) -> Vec<u8> {
    let mut pixels = vec![0; (region.width * region.height * 4) as usize];
    for (tile, tile_pixels) in tiles.iter().zip(drawn) {
        for row in 0..tile.height {
            let from = (row * tile.width * 4) as usize;
            let to = (((tile.y - region.y) as u32 + row) * region.width
                + (tile.x - region.x) as u32)
                * 4;
            pixels[to as usize..to as usize + (tile.width * 4) as usize]
                .copy_from_slice(&tile_pixels[from..from + (tile.width * 4) as usize]);
        }
    }
    pixels
}

proptest! {
    #![proptest_config(atomos_testkit::properties::with_cases(
        48,
        "48 cases, fewer than the tier's: each draws a region of up to 600 by 600 pixels \
        whole and again as a tiling on a pool of threads."
    ))]

    /// Verifies: REQ-PAINT-1, REQ-PAINT-2, REQ-PAINT-7. Technique: metamorphic (any tiling, any count of threads). Oracle: the region drawn whole on one thread.
    #[test]
    fn a_region_drawn_whole_and_as_any_tiling_on_any_threads_is_the_same_pixels(
        items in proptest::collection::vec(any_item(), 1..8),
        scale in within(0.25..3.0_f64),
        turn in within(-0.5..0.5_f64),
        x in -300_i32..300,
        y in -300_i32..300,
        width in 1_u32..600,
        height in 1_u32..600,
        cuts_x in proptest::collection::vec(within(0.0..1.0_f64), 0..4),
        cuts_y in proptest::collection::vec(within(0.0..1.0_f64), 0..4),
        threads in 1_usize..6,
    ) {
        let list = list(items);
        let whole = Request {
            transform: Affine::rotate(turn) * Affine::scale(scale),
            ..request(x, y, width, height)
        };
        let expected = drawn(&list, &whole);
        let tiles = tiling(whole.region, &cuts_x, &cuts_y);
        let requests: Vec<Request> = tiles
            .iter()
            .map(|&region| Request { region, ..whole })
            .collect();
        let pool = Pool::new(NonZeroUsize::new(threads).expect("at least one"));
        let pages: Vec<(&DisplayList, Request)> =
            requests.iter().map(|&request| (&list, request)).collect();
        let drawn: Vec<Vec<u8>> = pool
            .draw(&ample(), &pages)
            .into_iter()
            .map(|tile| tile.expect("drawn").pixels)
            .collect();
        prop_assert_eq!(laid(whole.region, &tiles, &drawn), expected);
    }
}

/// Verifies: REQ-PAINT-2. Technique: equivalence partitioning (pages of different lists drawn together on the pool's threads). Oracle: each page drawn alone on the caller's thread.
#[test]
fn pages_of_different_lists_drawn_together_are_each_as_drawn_alone() {
    let red = list(vec![filled(
        Rect::new(10.5, 20.25, 500.0, 300.0),
        rgb(1.0, 0.0, 0.0),
    )]);
    let blue = list(vec![filled(
        Rect::new(-30.0, 40.75, 200.0, 610.0),
        rgb(0.0, 0.0, 1.0).with_alpha(0.5),
    )]);
    let pages = [
        (&red, request(0, 0, 600, 400)),
        (&blue, request(-20, 30, 300, 600)),
        (&red, request(250, 250, 7, 9)),
    ];
    for threads in 1..5 {
        let tiles =
            Pool::new(NonZeroUsize::new(threads).expect("at least one")).draw(&ample(), &pages);
        for ((list, request), tile) in pages.iter().zip(tiles) {
            assert_eq!(
                tile.expect("drawn").pixels,
                drawn(list, request),
                "{threads} threads"
            );
        }
    }
}

/// Verifies: REQ-PAINT-2. Technique: repeated runs. Oracle: the first run.
#[test]
fn the_same_list_and_region_are_the_same_pixels_on_every_run() {
    let list = list(vec![
        filled(
            Rect::new(3.3, 4.7, 400.1, 300.9),
            rgb(0.2, 0.4, 0.6).with_alpha(0.7),
        ),
        item(
            Kind::Group(group(
                vec![filled(
                    Rect::new(100.5, 50.25, 600.0, 520.0),
                    rgb(0.9, 0.1, 0.3),
                )],
                Blend::Hue,
                true,
                false,
            )),
            1,
        ),
    ]);
    let request = request(-10, -10, 700, 600);
    let first = drawn(&list, &request);
    for threads in 1..5 {
        let pool = Pool::new(NonZeroUsize::new(threads).expect("at least one"));
        for _ in 0..3 {
            let again = pool.draw(&ample(), &[(&list, request)]);
            assert_eq!(
                again[0].as_ref().expect("drawn").pixels,
                first,
                "{threads} threads"
            );
        }
    }
}

/// Verifies: REQ-PAINT-7. Technique: boundary value analysis (an item a pixel past the block, one whose anti-aliasing reaches into it). Oracle: the background where nothing marks.
#[test]
fn an_item_past_the_block_marks_none_of_its_pixels_and_one_reaching_into_it_does() {
    let side = f64::from(BLOCK);
    // A square whose right edge lies at the block's left edge, and one a
    // quarter of a pixel into the next block.
    let outside = list(vec![filled(
        Rect::new(side - 50.0, 0.0, side, 10.0),
        rgb(0.0, 0.0, 0.0),
    )]);
    let tile = drawn(
        &outside,
        &request(i32::try_from(BLOCK).expect("a block"), 0, 4, 4),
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
    let tile = drawn(
        &reaching,
        &request(i32::try_from(BLOCK).expect("a block"), 0, 4, 4),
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
    let tile = drawn(&nothing, &request(0, 0, 2, 2));
    assert!(
        tile.as_chunks::<4>()
            .0
            .iter()
            .all(|pixel| *pixel == [255, 255, 255, 255])
    );
}

/// Verifies: REQ-PAINT-1. Technique: boundary value analysis (an empty region, a region of negative places). Oracle: specification (an empty region has no pixel).
#[test]
fn an_empty_region_has_no_pixel_and_a_region_left_of_the_origin_is_drawn() {
    let list = list(vec![filled(
        Rect::new(-300.0, -300.0, -100.0, -100.0),
        rgb(0.0, 0.0, 0.0),
    )]);
    let empty = ample().draw(&list, &request(0, 0, 0, 5)).expect("drawn");
    assert_eq!(empty.pixels, Vec::<u8>::new());
    let pool = Pool::new(NonZeroUsize::MIN);
    let empty = pool.draw(&ample(), &[(&list, request(0, 0, 5, 0))]);
    assert_eq!(empty[0].as_ref().expect("drawn").pixels, Vec::<u8>::new());
    let left = drawn(&list, &request(-200, -200, 2, 2));
    assert!(
        left.as_chunks::<4>()
            .0
            .iter()
            .all(|pixel| *pixel == [0, 0, 0, 255])
    );
}
