// SPDX-License-Identifier: Apache-2.0

//! Each item's writing, byte for byte, as the crate's page gives the form:
//! the expected bytes are worked out from the form by hand, never by the
//! writer, and each reads back as its scene.

mod common;

use atomos_display_scale::Scale;
use atomos_scene::{
    Affine, Area, Border, Clip, ClipShape, Colour, Fragment, Item, Layer, Mask, MaskKind, MaskRun,
    Node, Opacity, Outline, Radii, Rectangle, RoundedRectangle, Scene, Shadow, Texture,
    TextureHandle, TextureKind, Transform, Widths, read, write,
};

use common::sized;

/// The writing of a scene at a scale of one, drawn from node 0, whose one
/// fragment, within an empty area at the origin, draws one item: before
/// the item's bytes.
const ONE_ITEM: [u8; 9] = [0x78, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01];

/// Opaque red, as written.
const RED: [u8; 4] = [0xff, 0x00, 0x00, 0xff];

/// The scene of [`ONE_ITEM`] drawing `item`, its writing checked to be
/// [`ONE_ITEM`] and `bytes`, and read back.
fn written_as(item: Item, bytes: &[u8]) {
    let mut scene = Scene::new(Scale::ONE, Node(0));
    let bounds = Area::new(0, 0, 0, 0).expect("ordered");
    scene
        .insert(
            Node(0),
            Fragment::new(bounds, vec![item]).expect("one item"),
        )
        .expect("the root's fragment");
    let writing = write(&scene);
    assert_eq!(writing[..ONE_ITEM.len()], ONE_ITEM);
    assert_eq!(&writing[ONE_ITEM.len()..], bytes);
    assert_eq!(read(&writing), Ok(scene));
}

/// Opaque red.
fn red() -> Colour {
    Colour::straight(255, 0, 0, 255)
}

/// Verifies: REQ-SCENE-1, REQ-SCENE-2, REQ-SCENE-4, REQ-SCENE-7. Technique: partition. Oracle: specification.
#[test]
fn a_rectangle_is_its_tag_its_area_zigzagged_and_sized_and_its_colour() {
    written_as(
        Item::Rectangle(Rectangle {
            area: sized(-1, 2, 3, 4),
            colour: red(),
        }),
        &[[0x00, 0x01, 0x04, 0x03, 0x04].as_slice(), &RED].concat(),
    );
}

/// Verifies: REQ-SCENE-1, REQ-SCENE-5, REQ-SCENE-7. Technique: partition. Oracle: specification.
#[test]
fn a_rounded_rectangle_is_its_outline_with_four_radii_clockwise() {
    // A pill 100 by 40 whose radius of 9,999 pixels is written fitted:
    // 20 pixels, 1,280 sixty-fourths, 0x80 0x0a.
    written_as(
        Item::RoundedRectangle(RoundedRectangle {
            outline: Outline::new(sized(0, 0, 100, 40), Radii::uniform(9_999 * 64)),
            colour: Colour::straight(255, 255, 255, 128),
        }),
        &[
            0x01, 0x00, 0x00, 0x64, 0x28, 0x80, 0x0a, 0x80, 0x0a, 0x80, 0x0a, 0x80, 0x0a, 0x80,
            0x80, 0x80, 0x80,
        ],
    );
}

/// Verifies: REQ-SCENE-1, REQ-SCENE-7. Technique: partition. Oracle: specification.
#[test]
fn a_border_is_its_outline_its_widths_from_the_top_clockwise_and_its_colour() {
    written_as(
        Item::Border(
            Border::new(
                Outline::new(sized(0, 0, 10, 6), Radii::uniform(0)),
                Widths {
                    top: 1,
                    right: 2,
                    bottom: 3,
                    left: 4,
                },
                red(),
            )
            .expect("widths within the outline"),
        ),
        &[
            [
                0x02, 0x00, 0x00, 0x0a, 0x06, 0x00, 0x00, 0x00, 0x00, 0x01, 0x02, 0x03, 0x04,
            ]
            .as_slice(),
            &RED,
        ]
        .concat(),
    );
}

/// Verifies: REQ-SCENE-1, REQ-SCENE-7. Technique: partition. Oracle: specification.
#[test]
fn a_shadow_is_its_outline_colour_offset_spread_blur_and_whether_inset() {
    let shadow = |inset| Shadow {
        outline: Outline::new(sized(0, 0, 10, 6), Radii::uniform(0)),
        colour: red(),
        x: -2,
        y: 3,
        spread: -1,
        blur: 128,
        inset,
    };
    let before = [0x03, 0x00, 0x00, 0x0a, 0x06, 0x00, 0x00, 0x00, 0x00];
    let after = [0x03, 0x06, 0x01, 0x80, 0x01];
    written_as(
        Item::Shadow(shadow(false)),
        &[before.as_slice(), &RED, &after, &[0x00]].concat(),
    );
    written_as(
        Item::Shadow(shadow(true)),
        &[before.as_slice(), &RED, &after, &[0x01]].concat(),
    );
}

/// Verifies: REQ-SCENE-1, REQ-SCENE-3, REQ-SCENE-7. Technique: partition. Oracle: specification.
#[test]
fn a_run_of_masks_is_its_kind_its_colour_and_each_place_as_its_step() {
    let masks = vec![
        Mask {
            key: 253,
            x: 96,
            y: 38,
        },
        Mask {
            key: 282,
            x: 134,
            y: 38,
        },
        Mask { key: 1, x: 0, y: 0 },
    ];
    // Steps across 96, 38 and -134; down 38, 0 and -38.
    let placed = [
        0x03, 0xfd, 0x01, 0xc0, 0x01, 0x4c, 0x9a, 0x02, 0x4c, 0x00, 0x01, 0x8b, 0x02, 0x4b,
    ];
    for (kind, head) in [
        (
            MaskKind::Glyph { face: 2, size: 939 },
            vec![0x00, 0x02, 0xab, 0x07],
        ),
        (MaskKind::Icon { size: 16 }, vec![0x01, 0x10]),
        (MaskKind::Path, vec![0x02]),
    ] {
        written_as(
            Item::Masks(MaskRun {
                kind,
                colour: red(),
                masks: masks.clone(),
            }),
            &[[0x04].as_slice(), &head, &RED, &placed].concat(),
        );
    }
}

/// Verifies: REQ-SCENE-1, REQ-SCENE-7. Technique: partition. Oracle: specification.
#[test]
fn a_texture_is_its_kind_its_number_and_its_area() {
    for (kind, byte) in [
        (TextureKind::Picture, 0x00),
        (TextureKind::DmaBuffer, 0x01),
        (TextureKind::Tile, 0x02),
    ] {
        written_as(
            Item::Texture(Texture {
                handle: TextureHandle { kind, number: 300 },
                area: sized(0, 0, 2, 2),
            }),
            &[0x05, byte, 0xac, 0x02, 0x00, 0x00, 0x02, 0x02],
        );
    }
}

/// Verifies: REQ-SCENE-1, REQ-SCENE-7. Technique: partition. Oracle: specification.
#[test]
fn a_clip_is_its_shape_and_its_items() {
    let inside = Item::Opacity(Opacity {
        alpha: 0x80,
        items: Vec::new(),
    });
    written_as(
        Item::Clip(Clip {
            shape: ClipShape::Rectangle(sized(1, 1, 2, 2)),
            items: vec![inside.clone()],
        }),
        &[0x06, 0x00, 0x02, 0x02, 0x02, 0x02, 0x01, 0x08, 0x80, 0x00],
    );
    written_as(
        Item::Clip(Clip {
            shape: ClipShape::RoundedRectangle(Outline::new(sized(0, 0, 4, 4), Radii::uniform(64))),
            items: vec![inside],
        }),
        &[
            0x06, 0x01, 0x00, 0x00, 0x04, 0x04, 0x40, 0x40, 0x40, 0x40, 0x01, 0x08, 0x80, 0x00,
        ],
    );
}

/// Verifies: REQ-SCENE-1, REQ-SCENE-7. Technique: partition. Oracle: specification.
#[test]
fn a_transform_is_its_six_coefficients_zigzagged_and_its_items() {
    // One, 65,536, is 131,072 zigzagged: 0x80 0x80 0x08.
    written_as(
        Item::Transform(Transform {
            affine: Affine::translation(64, -64),
            items: Vec::new(),
        }),
        &[
            0x07, 0x80, 0x80, 0x08, 0x00, 0x00, 0x80, 0x80, 0x08, 0x80, 0x01, 0x7f, 0x00,
        ],
    );
}

/// Verifies: REQ-SCENE-1, REQ-SCENE-7. Technique: partition. Oracle: specification.
#[test]
fn a_layer_is_its_key_its_area_and_its_items() {
    written_as(
        Item::Layer(Layer {
            key: 5,
            area: sized(0, 93, 800, 507),
            items: Vec::new(),
        }),
        &[0x09, 0x05, 0x00, 0xba, 0x01, 0xa0, 0x06, 0xfb, 0x03, 0x00],
    );
}

/// Verifies: REQ-SCENE-1, REQ-SCENE-7, REQ-SCENE-9, REQ-SCENE-14. Technique: partition. Oracle: specification.
#[test]
fn a_node_s_fragment_is_written_before_the_fragment_that_draws_it_at_its_origin() {
    let mut scene = Scene::new(Scale::ONE, Node(0));
    let bounds = Area::new(0, 0, 0, 0).expect("ordered");
    scene
        .insert(Node(7), Fragment::new(bounds, Vec::new()).expect("empty"))
        .expect("a child");
    scene
        .insert(
            Node(0),
            Fragment::new(bounds, vec![Item::Node(Node(7).at(-3, 70))]).expect("the root"),
        )
        .expect("the root's fragment");
    let writing = write(&scene);
    assert_eq!(
        writing,
        [
            0x78, 0x00, 0x02, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            // The reference: node 7, its origin 3 to the left and 70
            // down, zigzagged.
            0x01, 0x0a, 0x07, 0x05, 0x8c, 0x01,
        ]
    );
    assert_eq!(read(&writing), Ok(scene));
}

/// Verifies: REQ-SCENE-1, REQ-SCENE-7. Technique: partition. Oracle: specification.
#[test]
fn an_empty_scene_is_its_scale_its_root_and_no_fragment() {
    let scale = Scale::from_120ths(180).expect("from 1 to 4");
    let scene = Scene::new(scale, Node(300));
    assert_eq!(write(&scene), [0xb4, 0x01, 0xac, 0x02, 0x00]);
    assert_eq!(read(&write(&scene)), Ok(scene));
}
