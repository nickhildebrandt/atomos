// SPDX-License-Identifier: Apache-2.0

//! Each program on Mesa's llvmpipe, exactly: a named scene drawn whole,
//! held to its golden picture (design C5: pictures compared exactly, per
//! pinned Mesa), and the pixels its shape decides held to what the scene
//! says -- an interior its colour, the outside nothing.

mod common;

use atomos_display_scale::Scale;
use atomos_graphics::{Format, Size};
use atomos_renderer::{Error, Kind};
use atomos_scene::{
    Affine, Border, Clip, ClipShape, Colour, Fragment, Item, Layer, Mask, MaskKind, MaskRun, Node,
    Opacity, Outline, Radii, Rectangle, RoundedRectangle, Scene, Shadow, Texture, TextureHandle,
    TextureKind, Transform, Widths,
};
use atomos_testkit::golden;

use common::{area, list, opaque, picture, pixel, pixels, reaching_past, renderer, scene, target};

/// A rounded rectangle's outline over `left`, `top` to `right`, `bottom`,
/// every corner `radius` pixels round.
fn outline(left: i32, top: i32, right: i32, bottom: i32, radius: u32) -> Outline {
    Outline::new(area(left, top, right, bottom), Radii::uniform(radius * 64))
}

/// `items` drawn whole into a target `width` by `height`: its pixels.
fn drawn(width: u32, height: u32, items: Vec<Item>) -> Vec<u8> {
    let mut renderer = renderer();
    let mut target = target(&mut renderer, width, height);
    let whole = area(
        0,
        0,
        i32::try_from(width).expect("a width"),
        i32::try_from(height).expect("a height"),
    );
    renderer
        .draw(&scene(whole, items), &mut target)
        .expect("the scene drawn");
    pixels(&mut renderer, &target)
}

/// Verifies: REQ-RENDERER-3. Technique: partition. Oracle: specification.
#[test]
fn a_rectangle_is_one_plain_fill_of_its_colour_exactly() {
    let mut renderer = renderer();
    let mut target = target(&mut renderer, 8, 6);
    let items = vec![Item::Rectangle(Rectangle {
        area: area(2, 1, 6, 5),
        colour: opaque(0x35, 0x84, 0xe4),
    })];
    let counts = renderer
        .draw(&scene(area(0, 0, 8, 6), items), &mut target)
        .expect("drawn");
    assert_eq!(
        (counts.draws, counts.quads, counts.programs_bound),
        (1, 1, 1)
    );
    assert_eq!(renderer.issued(), [Kind::Quad]);
    let pixels = pixels(&mut renderer, &target);
    for y in 0..6 {
        for x in 0..8 {
            let inside = (2..6).contains(&x) && (1..5).contains(&y);
            let expected = if inside {
                [0x35, 0x84, 0xe4, 255]
            } else {
                [0; 4]
            };
            assert_eq!(pixel(&pixels, 8, x, y), expected, "at {x},{y}");
        }
    }
}

/// Verifies: REQ-RENDERER-3. Technique: partition. Oracle: golden (llvmpipe), specification.
#[test]
fn a_rounded_rectangle_is_banded_round_its_plain_interior() {
    let mut renderer = renderer();
    let mut target = target(&mut renderer, 24, 24);
    let card = Item::RoundedRectangle(RoundedRectangle {
        outline: outline(2, 2, 22, 22, 6),
        colour: opaque(0xff, 0xff, 0xff),
    });
    let counts = renderer
        .draw(&scene(area(0, 0, 24, 24), vec![card]), &mut target)
        .expect("drawn");
    // The interior replacing what is there, then the two bands over it: two
    // draws of one program.
    assert_eq!(
        (
            counts.draws,
            counts.quads,
            counts.unblended,
            counts.programs_bound
        ),
        (2, 3, 1, 1)
    );
    let pixels = pixels(&mut renderer, &target);
    assert_eq!(pixel(&pixels, 24, 12, 12), [255; 4]);
    assert_eq!(
        pixel(&pixels, 24, 2, 12),
        [255; 4],
        "a straight side is whole"
    );
    assert_eq!(
        pixel(&pixels, 24, 2, 2),
        [0; 4],
        "the corner's outside is nothing"
    );
    let corner = pixel(&pixels, 24, 3, 3);
    assert!(
        corner[3] > 0 && corner[3] < 255,
        "the arc is smoothed: {corner:?}"
    );
    golden::held(common::golden("rounded-rectangle"), picture(&pixels, 24));
}

/// Verifies: REQ-RENDERER-3. Technique: partition. Oracle: golden (llvmpipe), specification.
#[test]
fn a_border_paints_its_band_and_leaves_its_inside() {
    let border = Border::new(
        outline(1, 1, 23, 19, 5),
        Widths {
            top: 1,
            right: 3,
            bottom: 1,
            left: 2,
        },
        opaque(0xd8, 0xd8, 0xdc),
    )
    .expect("a border");
    let pixels = drawn(24, 20, vec![Item::Border(border)]);
    assert_eq!(
        pixel(&pixels, 24, 1, 10),
        [0xd8, 0xd8, 0xdc, 255],
        "the left side"
    );
    assert_eq!(
        pixel(&pixels, 24, 2, 10),
        [0xd8, 0xd8, 0xdc, 255],
        "two wide"
    );
    assert_eq!(pixel(&pixels, 24, 3, 10), [0; 4], "its inside");
    assert_eq!(
        pixel(&pixels, 24, 21, 10),
        [0xd8, 0xd8, 0xdc, 255],
        "the right side"
    );
    assert_eq!(
        pixel(&pixels, 24, 12, 1),
        [0xd8, 0xd8, 0xdc, 255],
        "the top"
    );
    assert_eq!(pixel(&pixels, 24, 12, 2), [0; 4]);
    golden::held(common::golden("border"), picture(&pixels, 24));
}

/// A border whose sides meet fills its outline.
///
/// Verifies: REQ-RENDERER-3. Technique: boundary. Oracle: specification.
#[test]
fn a_border_whose_sides_meet_fills_its_outline() {
    let colour = opaque(0x10, 0x20, 0x30);
    let full = Border::new(outline(0, 0, 8, 8, 0), Widths::uniform(4), colour).expect("a border");
    let pixels = drawn(8, 8, vec![Item::Border(full)]);
    for y in 0..8 {
        for x in 0..8 {
            assert_eq!(pixel(&pixels, 8, x, y), [0x10, 0x20, 0x30, 255]);
        }
    }
}

/// A border whose corners meet above and below is one band, every pixel
/// of it its distance; the inside stays empty.
///
/// Verifies: REQ-RENDERER-3. Technique: boundary. Oracle: specification.
#[test]
fn a_border_whose_corners_meet_is_one_band() {
    let colour = opaque(0x10, 0x20, 0x30);
    let pill = Border::new(outline(0, 0, 20, 10, 5), Widths::uniform(1), colour).expect("a border");
    let mut renderer = renderer();
    let mut target = target(&mut renderer, 20, 10);
    let counts = renderer
        .draw(
            &scene(area(0, 0, 20, 10), vec![Item::Border(pill)]),
            &mut target,
        )
        .expect("drawn");
    assert_eq!(counts.quads, 1, "one band");
    let pixels = pixels(&mut renderer, &target);
    assert_eq!(
        pixel(&pixels, 20, 10, 0),
        [0x10, 0x20, 0x30, 255],
        "the top"
    );
    assert_eq!(
        pixel(&pixels, 20, 10, 9),
        [0x10, 0x20, 0x30, 255],
        "the bottom"
    );
    assert_eq!(pixel(&pixels, 20, 10, 5), [0; 4], "the inside");
    assert_eq!(pixel(&pixels, 20, 0, 0), [0; 4], "outside the corner");
    // Rules above and below alone: a side of no width is no strip.
    let widths = Widths {
        top: 1,
        right: 0,
        bottom: 1,
        left: 0,
    };
    let above_and_below = Border::new(outline(0, 0, 12, 8, 0), widths, colour).expect("a border");
    let counts = renderer
        .draw(
            &scene(area(0, 0, 20, 10), vec![Item::Border(above_and_below)]),
            &mut target,
        )
        .expect("drawn");
    assert_eq!(counts.quads, 2, "the top and the bottom band");
    let pixels = common::pixels(&mut renderer, &target);
    assert_eq!(
        pixel(&pixels, 20, 6, 0),
        [0x10, 0x20, 0x30, 255],
        "the top rule"
    );
    assert_eq!(pixel(&pixels, 20, 0, 5), [0; 4], "no left side");
}

/// Verifies: REQ-RENDERER-9. Technique: partition. Oracle: golden (llvmpipe), specification (CSS box-shadow).
#[test]
fn a_shadow_falls_outside_its_box_or_inside_it() {
    let shade = Colour::straight(0, 0, 0, 128);
    let outset = Item::Shadow(Shadow {
        outline: outline(8, 8, 24, 24, 4),
        colour: shade,
        x: 0,
        y: 2,
        spread: 1,
        blur: 6 * 64,
        inset: false,
    });
    let pixels = drawn(32, 32, vec![outset]);
    assert_eq!(pixel(&pixels, 32, 16, 16), [0; 4], "nothing under the box");
    assert_eq!(pixel(&pixels, 32, 0, 0), [0; 4], "nothing beyond the blur");
    assert!(
        pixel(&pixels, 32, 16, 25)[3] > pixel(&pixels, 32, 16, 29)[3],
        "it fades away"
    );
    golden::held(common::golden("shadow-outset"), picture(&pixels, 32));
    let inset = Item::Shadow(Shadow {
        outline: outline(4, 4, 28, 28, 6),
        colour: shade,
        x: 2,
        y: 2,
        spread: 0,
        blur: 4 * 64,
        inset: true,
    });
    let pixels = drawn(32, 32, vec![inset]);
    assert_eq!(pixel(&pixels, 32, 2, 2), [0; 4], "nothing outside the box");
    assert!(
        pixel(&pixels, 32, 5, 16)[3] > 0,
        "shade along the inner edge"
    );
    assert_eq!(
        pixel(&pixels, 32, 20, 20),
        [0; 4],
        "nothing in the lit middle"
    );
    golden::held(common::golden("shadow-inset"), picture(&pixels, 32));
}

/// A hard shadow, and a spread that leaves nothing of the box.
///
/// Verifies: REQ-RENDERER-9. Technique: boundary. Oracle: specification (CSS box-shadow).
#[test]
fn a_shadow_without_blur_is_its_box_and_a_box_spread_away_casts_all_or_nothing() {
    let shade = opaque(0x20, 0x20, 0x20);
    let hard = Item::Shadow(Shadow {
        outline: outline(2, 2, 6, 6, 0),
        colour: shade,
        x: 2,
        y: 0,
        spread: 0,
        blur: 0,
        inset: false,
    });
    let pixels = drawn(10, 8, vec![hard]);
    assert_eq!(
        pixel(&pixels, 10, 7, 3),
        [0x20, 0x20, 0x20, 255],
        "beside the box"
    );
    assert_eq!(pixel(&pixels, 10, 4, 3), [0; 4], "under the box");
    assert_eq!(pixel(&pixels, 10, 8, 3), [0; 4], "past the shadow");
    let gone = Item::Shadow(Shadow {
        spread: -3,
        inset: false,
        ..shadow(shade)
    });
    assert_eq!(drawn(10, 8, vec![gone]), vec![0; 10 * 8 * 4]);
    let all = Item::Shadow(Shadow {
        spread: 3,
        inset: true,
        ..shadow(shade)
    });
    let pixels = drawn(10, 8, vec![all]);
    assert_eq!(
        pixel(&pixels, 10, 3, 3),
        [0x20, 0x20, 0x20, 255],
        "all of the box shaded"
    );
    assert_eq!(pixel(&pixels, 10, 7, 3), [0; 4]);
}

/// A shadow of a 4 by 4 box at (2, 2) in `colour`.
fn shadow(colour: Colour) -> Shadow {
    Shadow {
        outline: outline(2, 2, 6, 6, 0),
        colour,
        x: 0,
        y: 0,
        spread: 0,
        blur: 0,
        inset: false,
    }
}

/// Verifies: REQ-RENDERER-8. Technique: partition. Oracle: specification (`wl_shm`'s formats).
#[test]
fn a_picture_is_sampled_as_its_format_says() {
    let mut renderer = renderer();
    let mut target = target(&mut renderer, 4, 2);
    // Two pixels: ARGB8888's bytes are blue, green, red, alpha; XRGB8888's
    // fourth byte is unused.
    let size = Size {
        width: 2,
        height: 1,
    };
    let blue_first = renderer
        .context()
        .upload(Format::Argb8888, size, 8, &[0, 0, 255, 255, 255, 0, 0, 255])
        .expect("uploaded");
    let unused_alpha = renderer
        .context()
        .upload(Format::Xrgb8888, size, 8, &[0, 255, 0, 0, 0, 0, 0, 7])
        .expect("uploaded");
    let first = TextureHandle {
        kind: TextureKind::Picture,
        number: 1,
    };
    let second = TextureHandle {
        kind: TextureKind::Picture,
        number: 2,
    };
    assert!(renderer.insert_texture(first, blue_first).is_none());
    assert!(renderer.insert_texture(second, unused_alpha).is_none());
    let items = vec![
        Item::Texture(Texture {
            handle: first,
            area: area(0, 0, 2, 1),
        }),
        Item::Texture(Texture {
            handle: second,
            area: area(2, 1, 4, 2),
        }),
    ];
    let counts = renderer
        .draw(&scene(area(0, 0, 4, 2), items), &mut target)
        .expect("drawn");
    assert_eq!((counts.draws, counts.quads), (2, 2), "one draw a texture");
    assert_eq!(renderer.issued(), [Kind::Picture]);
    let pixels = pixels(&mut renderer, &target);
    assert_eq!(pixel(&pixels, 4, 0, 0), [255, 0, 0, 255]);
    assert_eq!(pixel(&pixels, 4, 1, 0), [0, 0, 255, 255]);
    assert_eq!(
        pixel(&pixels, 4, 2, 1),
        [0, 255, 0, 255],
        "opaque whatever its fourth byte"
    );
    assert_eq!(pixel(&pixels, 4, 3, 1), [0, 0, 0, 255]);
    assert_eq!(pixel(&pixels, 4, 3, 0), [0; 4]);
    assert!(renderer.remove_texture(first).is_some());
    let unknown = scene(
        area(0, 0, 4, 2),
        vec![Item::Texture(Texture {
            handle: first,
            area: area(0, 0, 1, 1),
        })],
    );
    assert!(matches!(
        renderer.draw(&unknown, &mut target),
        Err(Error::UnknownTexture(handle)) if handle == first
    ));
    assert!(matches!(
        renderer.prepare(&unknown, (4, 2)),
        Err(Error::UnknownTexture(handle)) if handle == first
    ));
}

/// Verifies: REQ-RENDERER-6. Technique: partition. Oracle: specification.
#[test]
fn a_rectangle_clip_is_a_scissor_and_a_rounded_one_cuts_each_piece() {
    let white = opaque(255, 255, 255);
    let fill = Item::Rectangle(Rectangle {
        area: area(0, 0, 16, 16),
        colour: white,
    });
    let cut = Item::Clip(Clip {
        shape: ClipShape::Rectangle(area(4, 4, 12, 12)),
        items: vec![fill.clone()],
    });
    let pixels = drawn(16, 16, vec![cut]);
    assert_eq!(pixel(&pixels, 16, 4, 4), [255; 4]);
    assert_eq!(pixel(&pixels, 16, 11, 11), [255; 4]);
    assert_eq!(pixel(&pixels, 16, 3, 8), [0; 4]);
    assert_eq!(pixel(&pixels, 16, 12, 8), [0; 4]);
    let rounded = Item::Clip(Clip {
        shape: ClipShape::RoundedRectangle(outline(2, 2, 14, 14, 5)),
        items: vec![fill],
    });
    let pixels = drawn(16, 16, vec![rounded]);
    assert_eq!(pixel(&pixels, 16, 8, 8), [255; 4]);
    assert_eq!(pixel(&pixels, 16, 2, 2), [0; 4], "cut away at the corner");
    assert_eq!(pixel(&pixels, 16, 2, 8), [255; 4], "kept along the side");
    golden::held(common::golden("rounded-clip"), picture(&pixels, 16));
}

/// Verifies: REQ-RENDERER-6. Technique: partition. Oracle: specification.
#[test]
fn a_shape_clip_inside_another_is_drawn_apart_and_cut_by_both() {
    let mut renderer = renderer();
    let mut target = target(&mut renderer, 16, 16);
    let inner = Item::Clip(Clip {
        shape: ClipShape::RoundedRectangle(outline(6, 0, 16, 16, 4)),
        items: vec![Item::Rectangle(Rectangle {
            area: area(0, 0, 16, 16),
            colour: opaque(255, 0, 0),
        })],
    });
    let outer = Item::Clip(Clip {
        shape: ClipShape::RoundedRectangle(outline(0, 0, 10, 16, 4)),
        items: vec![inner],
    });
    let counts = renderer
        .draw(&scene(area(0, 0, 16, 16), vec![outer]), &mut target)
        .expect("drawn");
    assert_eq!(counts.groups, 1);
    let pixels = pixels(&mut renderer, &target);
    assert_eq!(pixel(&pixels, 16, 8, 8), [255, 0, 0, 255], "inside both");
    assert_eq!(pixel(&pixels, 16, 3, 8), [0; 4], "outside the inner");
    assert_eq!(pixel(&pixels, 16, 12, 8), [0; 4], "outside the outer");
    assert_eq!(pixel(&pixels, 16, 6, 0), [0; 4], "the inner's corner");
}

/// Verifies: REQ-RENDERER-6. Technique: partition. Oracle: specification (a group composited as a whole).
#[test]
fn an_opacity_group_is_faded_as_a_whole_not_piece_by_piece() {
    let mut renderer = renderer();
    let mut target = target(&mut renderer, 12, 4);
    let red = opaque(255, 0, 0);
    let group = Item::Opacity(Opacity {
        alpha: 128,
        items: vec![
            Item::Rectangle(Rectangle {
                area: area(0, 0, 8, 4),
                colour: red,
            }),
            Item::Rectangle(Rectangle {
                area: area(4, 0, 12, 4),
                colour: red,
            }),
        ],
    });
    let counts = renderer
        .draw(&scene(area(0, 0, 12, 4), vec![group]), &mut target)
        .expect("drawn");
    assert_eq!(counts.groups, 1);
    let pixels = pixels(&mut renderer, &target);
    // Where the two overlap the group is red, and faded once.
    assert_eq!(pixel(&pixels, 12, 6, 2), pixel(&pixels, 12, 1, 2));
    assert_eq!(pixel(&pixels, 12, 1, 2), [128, 0, 0, 128]);
    let hidden = Item::Opacity(Opacity {
        alpha: 0,
        items: vec![Item::Rectangle(Rectangle {
            area: area(0, 0, 12, 4),
            colour: red,
        })],
    });
    let whole = Item::Opacity(Opacity {
        alpha: 255,
        items: vec![Item::Rectangle(Rectangle {
            area: area(0, 0, 2, 4),
            colour: red,
        })],
    });
    let pixels = drawn(12, 4, vec![hidden, whole]);
    assert_eq!(pixel(&pixels, 12, 1, 1), [255, 0, 0, 255]);
    assert_eq!(pixel(&pixels, 12, 6, 1), [0; 4]);
}

/// Verifies: REQ-RENDERER-7. Technique: partition. Oracle: specification (an affine transform).
#[test]
fn a_transform_places_every_quad() {
    let moved = Item::Transform(Transform {
        affine: Affine::translation(3 * 64, 2 * 64),
        items: vec![Item::Rectangle(Rectangle {
            area: area(0, 0, 2, 2),
            colour: opaque(0, 255, 0),
        })],
    });
    // A quarter turn about the origin, then moved right: (x, y) to (8 - y, x).
    let turned = Item::Transform(Transform {
        affine: Affine {
            xx: 0,
            yx: 1 << 16,
            xy: -(1 << 16),
            yy: 0,
            x: 8 * 64,
            y: 0,
        },
        items: vec![Item::Rectangle(Rectangle {
            area: area(0, 0, 4, 1),
            colour: opaque(0, 0, 255),
        })],
    });
    let pixels = drawn(10, 6, vec![moved, turned]);
    assert_eq!(pixel(&pixels, 10, 3, 2), [0, 255, 0, 255]);
    assert_eq!(pixel(&pixels, 10, 4, 3), [0, 255, 0, 255]);
    assert_eq!(pixel(&pixels, 10, 2, 2), [0; 4]);
    // The turned bar stands from (7, 0) to (8, 4).
    assert_eq!(pixel(&pixels, 10, 7, 0), [0, 0, 255, 255]);
    assert_eq!(pixel(&pixels, 10, 7, 3), [0, 0, 255, 255]);
    assert_eq!(pixel(&pixels, 10, 8, 1), [0; 4]);
    assert_eq!(pixel(&pixels, 10, 7, 4), [0; 4]);
}

/// A fragment in its node's own coordinates, placed by the references
/// that draw it -- a card at 3, 5 of the window and a bar at 2, 1 of the
/// card; a bar at 3, 2 of a group scaled by two and moved a pixel, its
/// origin scaled with it -- is drawn pixel for pixel as the same drawing
/// in the window's coordinates.
///
/// Verifies: REQ-RENDERER-7. Technique: differential. Oracle: reference (the window's coordinates).
#[test]
fn a_fragment_placed_by_its_reference_is_drawn_where_the_window_puts_it() {
    let card = |area| {
        Item::RoundedRectangle(RoundedRectangle {
            outline: Outline::new(area, Radii::uniform(3 * 64)),
            colour: opaque(0x35, 0x84, 0xe4),
        })
    };
    let bar = |area| {
        Item::Rectangle(Rectangle {
            area,
            colour: Colour::straight(0xff, 0xff, 0xff, 0xc0),
        })
    };
    let whole = area(0, 0, 20, 16);
    let window = scene(whole, vec![card(area(3, 5, 17, 13)), bar(area(5, 6, 9, 8))]);
    let mut local = Scene::new(Scale::ONE, Node(0));
    local
        .insert(
            Node(2),
            Fragment::new(area(0, 0, 4, 2), vec![bar(area(0, 0, 4, 2))]).expect("the bar"),
        )
        .expect("the bar inserted");
    local
        .insert(
            Node(1),
            Fragment::new(
                area(0, 0, 14, 8),
                vec![card(area(0, 0, 14, 8)), Item::Node(Node(2).at(2, 1))],
            )
            .expect("the card"),
        )
        .expect("the card inserted");
    local
        .insert(
            Node(0),
            Fragment::new(whole, vec![Item::Node(Node(1).at(3, 5))]).expect("the window"),
        )
        .expect("the window inserted");
    let drawn = |scene: &Scene| {
        let mut renderer = renderer();
        let mut target = target(&mut renderer, 20, 16);
        renderer.draw(scene, &mut target).expect("the scene drawn");
        pixels(&mut renderer, &target)
    };
    let by_reference = drawn(&local);
    assert_eq!(pixel(&by_reference, 20, 10, 10), [0x35, 0x84, 0xe4, 255]);
    assert_ne!(pixel(&by_reference, 20, 6, 6), [0x35, 0x84, 0xe4, 255]);
    assert_eq!(pixel(&by_reference, 20, 2, 10), [0; 4]);
    assert_eq!(by_reference, drawn(&window));
    let scaled = |items| {
        Item::Transform(Transform {
            affine: Affine {
                xx: 2 << 16,
                yx: 0,
                xy: 0,
                yy: 2 << 16,
                x: 64,
                y: 0,
            },
            items,
        })
    };
    let window = scene(whole, vec![scaled(vec![bar(area(3, 2, 7, 4))])]);
    let mut local = Scene::new(Scale::ONE, Node(0));
    local
        .insert(
            Node(2),
            Fragment::new(area(0, 0, 4, 2), vec![bar(area(0, 0, 4, 2))]).expect("the bar"),
        )
        .expect("the bar inserted");
    local
        .insert(
            Node(0),
            Fragment::new(whole, vec![scaled(vec![Item::Node(Node(2).at(3, 2))])])
                .expect("the window"),
        )
        .expect("the window inserted");
    let by_reference = drawn(&local);
    // The bar's origin is scaled with it: 3, 2 lands on 7, 4.
    assert_eq!(pixel(&by_reference, 20, 7, 4), [0xc0; 4]);
    assert_eq!(pixel(&by_reference, 20, 6, 4), [0; 4]);
    assert_eq!(by_reference, drawn(&window));
}

/// A child's fragment that reaches past the bounds of the fragment that
/// draws it is cut at them, as damage cuts it: a fragment draws nothing
/// past its bounds, its children included.
///
/// Verifies: REQ-RENDERER-6. Technique: partition, boundary. Oracle: specification.
#[test]
fn a_child_reaching_past_its_parent_s_bounds_is_cut_at_them() {
    let mut renderer = renderer();
    let mut target = target(&mut renderer, 20, 8);
    renderer
        .draw(&reaching_past(opaque(255, 0, 0)), &mut target)
        .expect("drawn");
    let pixels = pixels(&mut renderer, &target);
    assert_eq!(pixel(&pixels, 20, 6, 2), [255, 0, 0, 255]);
    assert_eq!(pixel(&pixels, 20, 9, 5), [255, 0, 0, 255]);
    assert_eq!(
        pixel(&pixels, 20, 10, 2),
        [0; 4],
        "past the parent's bounds"
    );
    assert_eq!(
        pixel(&pixels, 20, 13, 5),
        [0; 4],
        "past the parent's bounds"
    );
}

/// A card taller than 4,096 pixels: its corners, top and bottom, are a
/// short card's, pixel for pixel. A distance computed from the
/// card's centre in `mediump`, as llvmpipe lowers it to 16 bits, moves in
/// steps of 4 pixels that far out (uigbmprobe; design C5).
///
/// Verifies: REQ-RENDERER-4. Technique: boundary, metamorphic. Oracle: metamorphic (the corners of a short card).
#[test]
fn a_shape_taller_than_4096_pixels_is_exact_in_its_corner_bands() {
    let height = 4_200_u32;
    let tall = i32::try_from(height).expect("a height");
    let mut renderer = renderer();
    let mut target = target(&mut renderer, 32, height);
    let card = Item::RoundedRectangle(RoundedRectangle {
        outline: outline(4, 2, 28, tall - 2, 12),
        colour: opaque(0x35, 0x84, 0xe4),
    });
    renderer
        .draw(&scene(area(0, 0, 32, tall), vec![card]), &mut target)
        .expect("drawn");
    let pixels = pixels(&mut renderer, &target);
    // The same corners on a card 28 pixels tall, whose distances are small
    // in any precision.
    let short = Item::RoundedRectangle(RoundedRectangle {
        outline: outline(4, 2, 28, 30, 12),
        colour: opaque(0x35, 0x84, 0xe4),
    });
    let near = drawn(32, 32, vec![short]);
    for y in 0..16 {
        for x in 0..32 {
            assert_eq!(
                pixel(&pixels, 32, x, y),
                pixel(&near, 32, x, y),
                "at {x},{y}"
            );
            assert_eq!(
                pixel(&pixels, 32, x, height - 1 - y),
                pixel(&near, 32, x, 31 - y),
                "at {x},{y} from the bottom"
            );
        }
    }
    assert_eq!(pixel(&pixels, 32, 4, 2), [0; 4]);
    assert_eq!(pixel(&pixels, 32, 16, height / 2), [0x35, 0x84, 0xe4, 255]);
}

/// Verifies: REQ-RENDERER-2. Technique: boundary. Oracle: specification.
#[test]
fn the_programs_are_four_and_each_links_on_llvmpipe() {
    // The fifth, the masks', is uirenderer2's (roadmap M22.475).
    assert_eq!(Kind::ALL.len(), 4);
    let mut renderer = renderer();
    let mut target = target(&mut renderer, 8, 8);
    let shadow = Item::Shadow(shadow(opaque(0, 0, 0)));
    let group = Item::Opacity(Opacity {
        alpha: 7,
        items: vec![Item::Rectangle(Rectangle {
            area: area(0, 0, 8, 8),
            colour: opaque(1, 2, 3),
        })],
    });
    renderer
        .draw(&scene(area(0, 0, 8, 8), vec![shadow, group]), &mut target)
        .expect("drawn");
    assert_eq!(renderer.issued(), [Kind::Quad, Kind::Shadow, Kind::Picture]);
}

/// A red square of `left`, `top` to `right`, `bottom`.
fn red(left: i32, top: i32, right: i32, bottom: i32) -> Item {
    Item::Rectangle(Rectangle {
        area: area(left, top, right, bottom),
        colour: opaque(255, 0, 0),
    })
}

/// What is not drawn yet or lies where nothing is drawn costs no quad: a
/// scene without a root, the masks (uirenderer2's), what lies outside the
/// target or its clip, a rounded clip a transform flattens, and a group
/// with nothing in it or outside its fragment.
///
/// Verifies: REQ-RENDERER-6. Technique: partition. Oracle: specification.
#[test]
fn nothing_outside_what_is_drawn_costs_a_quad() {
    let mut renderer = renderer();
    let mut target = target(&mut renderer, 12, 4);
    let counts = renderer
        .draw(&Scene::new(Scale::ONE, Node(0)), &mut target)
        .expect("a scene of nothing drawn");
    assert_eq!((counts.quads, counts.draws), (0, 0));
    let masks = Item::Masks(MaskRun {
        kind: MaskKind::Path,
        colour: opaque(255, 0, 0),
        masks: vec![Mask { key: 1, x: 0, y: 0 }],
    });
    let flattened = Item::Transform(Transform {
        // Every point onto one row, half a pixel down.
        affine: Affine {
            xx: 1 << 16,
            yx: 0,
            xy: 0,
            yy: 0,
            x: 0,
            y: 32,
        },
        items: vec![Item::Clip(Clip {
            shape: ClipShape::RoundedRectangle(outline(0, 0, 4, 4, 1)),
            items: vec![red(0, 0, 4, 4)],
        })],
    });
    let items = vec![
        masks.clone(),
        red(20, 0, 24, 4),
        Item::Clip(Clip {
            shape: ClipShape::Rectangle(area(20, 0, 24, 4)),
            items: vec![red(0, 0, 4, 4)],
        }),
        flattened,
        // Beside a rounded clip whose corners leave it no interior.
        Item::Clip(Clip {
            shape: ClipShape::RoundedRectangle(outline(0, 0, 4, 4, 2)),
            items: vec![red(8, 0, 12, 4)],
        }),
        Item::Opacity(Opacity {
            alpha: 128,
            items: vec![masks],
        }),
        // On the target, but outside the fragment's bounds, which a group
        // drawn apart covers no more than.
        Item::Clip(Clip {
            shape: ClipShape::Rectangle(area(8, 0, 12, 4)),
            items: vec![Item::Opacity(Opacity {
                alpha: 128,
                items: vec![red(8, 0, 12, 4)],
            })],
        }),
    ];
    // Drawn whole, not by the damage against the scene of nothing.
    renderer.forget();
    let counts = renderer
        .draw(&scene(area(0, 0, 4, 4), items), &mut target)
        .expect("drawn");
    assert_eq!((counts.quads, counts.groups), (0, 0));
    assert!(pixels(&mut renderer, &target).iter().all(|byte| *byte == 0));
}

/// A layer -- what the compositor may one day place as a subsurface -- is
/// drawn inside its area for now.
///
/// Verifies: REQ-RENDERER-6. Technique: partition. Oracle: specification.
#[test]
fn a_layer_is_drawn_inside_its_area() {
    let layer = Item::Layer(Layer {
        key: 1,
        area: area(0, 0, 4, 4),
        items: vec![red(0, 0, 8, 4)],
    });
    let pixels = drawn(8, 4, vec![layer]);
    assert_eq!(pixel(&pixels, 8, 3, 2), [255, 0, 0, 255]);
    assert_eq!(pixel(&pixels, 8, 4, 2), [0; 4]);
}

/// A rectangle clip whose edges a transform lays between pixels is cut by
/// its shape, not widened to the pixels a scissor would keep.
///
/// Verifies: REQ-RENDERER-6. Technique: boundary. Oracle: specification.
#[test]
fn a_rectangle_clip_between_pixels_is_cut_by_its_edge() {
    let clipped = Item::Transform(Transform {
        // Half a pixel across: the clip spans 0.5 to 4.5.
        affine: Affine::translation(32, 0),
        items: vec![Item::Clip(Clip {
            shape: ClipShape::Rectangle(area(0, 0, 4, 4)),
            items: vec![red(0, 0, 8, 4)],
        })],
    });
    let pixels = drawn(10, 4, vec![clipped]);
    assert_eq!(pixel(&pixels, 10, 2, 2), [255, 0, 0, 255], "inside");
    let edge = pixel(&pixels, 10, 4, 2);
    assert!(
        (126..=129).contains(&edge[3]),
        "half the edge pixel: {edge:?}"
    );
    assert_eq!(pixel(&pixels, 10, 5, 2), [0; 4], "beyond the clip");
}

/// An edge a transform stretches is smoothed over one device pixel: the
/// pixel inside it whole, the one outside it untouched.
///
/// Verifies: REQ-RENDERER-7. Technique: boundary. Oracle: specification.
#[test]
fn a_stretched_edge_is_smoothed_over_one_device_pixel() {
    let stretched = Item::Transform(Transform {
        // Four times across, once down: the square of two spans 0 to 8.
        affine: Affine {
            xx: 4 << 16,
            yx: 0,
            xy: 0,
            yy: 1 << 16,
            x: 0,
            y: 0,
        },
        items: vec![red(0, 0, 2, 4)],
    });
    let pixels = drawn(10, 4, vec![stretched]);
    assert_eq!(
        pixel(&pixels, 10, 7, 2),
        [255, 0, 0, 255],
        "the last inside"
    );
    assert_eq!(pixel(&pixels, 10, 8, 2), [0; 4], "the first outside");
}

/// A group drawn apart lands upright where it stands.
///
/// Verifies: REQ-RENDERER-6. Technique: partition. Oracle: specification.
#[test]
fn a_group_lands_upright_where_it_stands() {
    let group = Item::Opacity(Opacity {
        alpha: 128,
        items: vec![red(2, 1, 6, 3)],
    });
    let pixels = drawn(8, 8, vec![group]);
    assert_eq!(pixel(&pixels, 8, 3, 2), [128, 0, 0, 128]);
    assert_eq!(pixel(&pixels, 8, 3, 0), [0; 4], "above");
    assert_eq!(
        pixel(&pixels, 8, 3, 5),
        [0; 4],
        "below, where it would stand flipped"
    );
}

/// An opaque piece over a blended one before it keeps the painter's order:
/// the run is drawn as one batch, blended, rather than the opaque pieces
/// first.
///
/// Verifies: REQ-RENDERER-3. Technique: decision-table. Oracle: specification.
#[test]
fn an_opaque_piece_over_a_blended_one_keeps_its_place() {
    let mut renderer = renderer();
    let mut target = target(&mut renderer, 8, 8);
    let card = Item::RoundedRectangle(RoundedRectangle {
        outline: outline(0, 0, 8, 8, 2),
        colour: opaque(255, 0, 0),
    });
    let bar = Item::Rectangle(Rectangle {
        area: area(0, 0, 8, 2),
        colour: opaque(0, 0, 255),
    });
    let counts = renderer
        .draw(&scene(area(0, 0, 8, 8), vec![card, bar]), &mut target)
        .expect("drawn");
    assert_eq!((counts.draws, counts.unblended), (1, 0));
    let pixels = pixels(&mut renderer, &target);
    assert_eq!(
        pixel(&pixels, 8, 4, 0),
        [0, 0, 255, 255],
        "the bar over the band"
    );
    assert_eq!(
        pixel(&pixels, 8, 4, 4),
        [255, 0, 0, 255],
        "the card below it"
    );
}

/// A rounded clip cuts only the rows its corners reach: a fill inside it
/// is drawn there cut by the clip's shape, and between them, where the
/// clip's edges land on whole pixels, by the scissor alone and without
/// blending -- the pixels the same as the shape would give.
///
/// Verifies: REQ-RENDERER-6. Technique: partition. Oracle: specification.
#[test]
fn a_rounded_clip_cuts_only_the_rows_its_corners_reach() {
    let mut renderer = renderer();
    let mut frame_target = target(&mut renderer, 16, 32);
    let white = opaque(255, 255, 255);
    let frame = Item::Clip(Clip {
        shape: ClipShape::RoundedRectangle(outline(0, 0, 16, 32, 4)),
        items: vec![Item::Rectangle(Rectangle {
            area: area(0, 0, 16, 32),
            colour: white,
        })],
    });
    let counts = renderer
        .draw(&scene(area(0, 0, 16, 32), vec![frame]), &mut frame_target)
        .expect("drawn");
    assert_eq!(
        (counts.draws, counts.quads, counts.unblended),
        (3, 3, 1),
        "the top band, the interior unblended, the bottom band"
    );
    let pixels = pixels(&mut renderer, &frame_target);
    assert_eq!(pixel(&pixels, 16, 0, 0), [0; 4], "cut at the corner");
    assert_eq!(pixel(&pixels, 16, 15, 31), [0; 4], "cut at the corner");
    assert_eq!(pixel(&pixels, 16, 8, 0), [255; 4], "kept along the top");
    for row in 4..28 {
        for column in 0..16 {
            assert_eq!(pixel(&pixels, 16, column, row), [255; 4], "{column}, {row}");
        }
    }
    // A clip that lands between pixels has no interior: cut whole.
    let mut shifted_target = target(&mut renderer, 16, 32);
    let shifted = Item::Transform(Transform {
        affine: Affine {
            xx: 1 << 16,
            yx: 0,
            xy: 0,
            yy: 1 << 16,
            x: 32,
            y: 0,
        },
        items: vec![Item::Clip(Clip {
            shape: ClipShape::RoundedRectangle(outline(0, 0, 15, 32, 4)),
            items: vec![red(0, 0, 15, 32)],
        })],
    });
    let counts = renderer
        .draw(
            &scene(area(0, 0, 16, 32), vec![shifted]),
            &mut shifted_target,
        )
        .expect("drawn");
    assert_eq!((counts.draws, counts.unblended), (1, 0));
}

/// What reaches past its fragment's bounds is cut there, as the damage of
/// the fragment is: a frame drawn by damage is the frame drawn whole.
///
/// Verifies: REQ-RENDERER-5, REQ-RENDERER-6. Technique: partition. Oracle: specification.
#[test]
fn a_piece_reaching_past_its_fragment_is_cut_at_its_bounds() {
    let mut renderer = renderer();
    let mut target = target(&mut renderer, 16, 16);
    let blur = Item::Shadow(Shadow {
        outline: outline(12, 4, 16, 12, 0),
        blur: 4 * 64,
        ..shadow(opaque(0, 0, 255))
    });
    let scene = list(
        area(0, 0, 16, 16),
        &[
            (area(4, 4, 12, 12), vec![red(0, 0, 16, 16)]),
            (area(12, 0, 16, 16), vec![blur, red(12, 0, 16, 4)]),
            (area(0, 12, 12, 16), vec![red(0, 12, 12, 16)]),
        ],
    );
    renderer.draw(&scene, &mut target).expect("drawn");
    let pixels = pixels(&mut renderer, &target);
    assert_eq!(
        pixel(&pixels, 16, 2, 2),
        [0; 4],
        "outside the first's bounds"
    );
    assert_eq!(pixel(&pixels, 16, 8, 8), [255, 0, 0, 255]);
    assert_eq!(
        pixel(&pixels, 16, 10, 1),
        [0; 4],
        "no shade beside the second"
    );
    assert_eq!(pixel(&pixels, 16, 14, 2), [255, 0, 0, 255]);
    assert_eq!(pixel(&pixels, 16, 4, 14), [255, 0, 0, 255]);
}
