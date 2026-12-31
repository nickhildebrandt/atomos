// SPDX-License-Identifier: Apache-2.0

//! Only what changed is drawn again: the count budgets of a frame -- one
//! changed rectangle one scissored draw, an unchanged scene no draw at all
//! -- and, over generated scenes, a scene drawn by damage over its last
//! frame the very pixels it is drawn whole.

mod common;

use atomos_display_scale::Scale;
use atomos_graphics::{Format, Rect, Size};
use atomos_renderer::Counts;
use atomos_scene::{
    Affine, Area, Border, Clip, ClipShape, Colour, Fragment, Item, Node, Opacity, Outline, Radii,
    Rectangle, RoundedRectangle, Scene, Shadow, Texture, TextureHandle, TextureKind, Transform,
    Widths,
};
use proptest::collection;
use proptest::prelude::{Strategy, any, prop_assert_eq, proptest};

use common::{area, list, opaque, pixel, pixels, reaching_past, renderer, target};

/// A list of `rows` rows of 20 pixels, each a fragment of its own with a
/// card in the row's colour.
fn rows(colours: &[Colour]) -> atomos_scene::Scene {
    let children: Vec<_> = (0..)
        .zip(colours)
        .map(|(index, colour)| {
            let top = index * 20;
            let row = area(0, top, 40, top + 20);
            let card = Item::RoundedRectangle(RoundedRectangle {
                outline: Outline::new(area(2, top + 2, 38, top + 18), Radii::uniform(4 * 64)),
                colour: *colour,
            });
            (row, vec![card])
        })
        .collect();
    let bottom = i32::try_from(colours.len() * 20).expect("a height");
    list(area(0, 0, 40, bottom), &children)
}

/// Verifies: REQ-RENDERER-5. Technique: state-transition. Oracle: specification (the count budget).
#[test]
fn one_changed_row_is_one_scissored_draw_and_an_unchanged_scene_none() {
    let mut renderer = renderer();
    let mut target = target(&mut renderer, 40, 100);
    let grey = opaque(0xde, 0xdd, 0xda);
    let mut colours = vec![grey; 5];
    let first = renderer.draw(&rows(&colours), &mut target).expect("drawn");
    assert_eq!(first.damaged_area, 40 * 100);
    assert_eq!(
        (first.draws, first.quads, first.unblended),
        (2, 15, 1),
        "five cards, three quads each: the interiors replacing, then the bands"
    );
    let again = renderer.draw(&rows(&colours), &mut target).expect("drawn");
    assert_eq!(again, Counts::default(), "nothing changed, nothing drawn");
    colours[2] = opaque(0x35, 0x84, 0xe4);
    let changed = renderer.draw(&rows(&colours), &mut target).expect("drawn");
    assert_eq!(
        changed,
        Counts {
            draws: 2,
            programs_bound: 1,
            quads: 3,
            unblended: 1,
            damaged_area: 40 * 20,
            groups: 0,
        }
    );
    let pixels = pixels(&mut renderer, &target);
    assert_eq!(pixel(&pixels, 40, 20, 50), [0x35, 0x84, 0xe4, 255]);
    assert_eq!(pixel(&pixels, 40, 20, 30), [0xde, 0xdd, 0xda, 255]);
}

/// Verifies: REQ-RENDERER-5. Technique: state-transition. Oracle: specification.
#[test]
fn a_row_that_goes_damages_where_it_was_and_a_new_size_is_drawn_whole() {
    let mut renderer = renderer();
    let mut target = target(&mut renderer, 40, 100);
    let grey = opaque(0xde, 0xdd, 0xda);
    renderer
        .draw(&rows(&[grey; 5]), &mut target)
        .expect("drawn");
    // The list shorter by a row: its root changes, and its bounds with it.
    let shorter = renderer
        .draw(&rows(&[grey; 4]), &mut target)
        .expect("drawn");
    assert_eq!(shorter.damaged_area, 40 * 100);
    let pixels = pixels(&mut renderer, &target);
    assert_eq!(
        pixel(&pixels, 40, 20, 90),
        [0; 4],
        "the row that went is gone"
    );
    let mut larger = common::target(&mut renderer, 40, 120);
    assert_eq!(
        renderer
            .draw(&rows(&[grey; 4]), &mut larger)
            .expect("drawn")
            .damaged_area,
        40 * 120
    );
    renderer.forget();
    assert_eq!(
        renderer
            .draw(&rows(&[grey; 4]), &mut larger)
            .expect("drawn")
            .damaged_area,
        40 * 120,
        "a forgotten frame is drawn whole"
    );
}

/// Verifies: REQ-RENDERER-5. Technique: state-transition. Oracle: specification (a texture's revision).
#[test]
fn a_texture_s_new_pixels_damage_where_it_is_drawn() {
    let mut renderer = renderer();
    let mut target = target(&mut renderer, 16, 16);
    let size = Size {
        width: 1,
        height: 1,
    };
    let texture = renderer
        .context()
        .upload(Format::Abgr8888, size, 4, &[255, 0, 0, 255])
        .expect("uploaded");
    let handle = TextureHandle {
        kind: TextureKind::Picture,
        number: 7,
    };
    renderer.insert_texture(handle, texture);
    let picture = || {
        common::scene(
            area(0, 0, 16, 16),
            vec![
                Item::Rectangle(Rectangle {
                    area: area(0, 0, 16, 16),
                    colour: opaque(1, 1, 1),
                }),
                Item::Texture(Texture {
                    handle,
                    area: area(4, 4, 8, 8),
                }),
            ],
        )
    };
    renderer.draw(&picture(), &mut target).expect("drawn");
    assert_eq!(
        renderer.draw(&picture(), &mut target).expect("drawn").draws,
        0
    );
    // The texture taken back and handed over again: another texture.
    let taken = renderer.remove_texture(handle).expect("handed over");
    renderer.insert_texture(handle, taken);
    assert_eq!(
        renderer.draw(&picture(), &mut target).expect("drawn").draws,
        0
    );
    let replaced = renderer
        .context()
        .upload(Format::Abgr8888, size, 4, &[0, 255, 0, 255])
        .expect("uploaded");
    renderer.insert_texture(handle, replaced);
    let counts = renderer.draw(&picture(), &mut target).expect("drawn");
    assert_eq!(counts.damaged_area, 16);
    let pixels = pixels(&mut renderer, &target);
    assert_eq!(pixel(&pixels, 16, 5, 5), [0, 255, 0, 255]);
    assert_eq!(pixel(&pixels, 16, 1, 1), [1, 1, 1, 255]);
}

/// Damage of disjoint rows is drawn rectangle by rectangle.
///
/// Verifies: REQ-RENDERER-5. Technique: state-transition. Oracle: specification.
#[test]
fn rows_changed_apart_are_drawn_each_under_its_own_scissor() {
    let mut renderer = renderer();
    let mut target = target(&mut renderer, 40, 100);
    let grey = opaque(0xde, 0xdd, 0xda);
    let mut colours = vec![grey; 5];
    renderer.draw(&rows(&colours), &mut target).expect("drawn");
    colours[0] = opaque(1, 2, 3);
    colours[4] = opaque(4, 5, 6);
    let counts = renderer.draw(&rows(&colours), &mut target).expect("drawn");
    // Each rectangle of the damage: its interior replacing, its bands over.
    assert_eq!(
        (counts.draws, counts.quads, counts.damaged_area),
        (4, 6, 2 * 40 * 20)
    );
    assert_eq!(counts.programs_bound, 1, "one program throughout");
}

/// What a generated frame holds: how far down its rows are placed, and up
/// to six rows, each of a colour, an alpha, a radius and a kind of
/// drawing, overlapping the row below.
fn frame() -> impl Strategy<Value = (i32, Vec<(u8, u8, u32, u8)>)> {
    (
        0..4_i32,
        collection::vec((any::<u8>(), any::<u8>(), 0..9_u32, 0..7_u8), 1..=6),
    )
}

/// A generated row's drawing over `shape`, of `kind`: a rectangle, a
/// rounded rectangle, a border, a blurred shadow, a rounded rectangle cut
/// by a rounded clip, faded in a group, or moved by half a pixel.
fn drawing(kind: u8, shape: Area, radius: u32, colour: Colour) -> Item {
    let outline = Outline::new(shape, Radii::uniform(radius * 64));
    let card = Item::RoundedRectangle(RoundedRectangle { outline, colour });
    match kind {
        0 => Item::Rectangle(Rectangle {
            area: shape,
            colour,
        }),
        1 => card,
        2 => Item::Border(Border::new(outline, Widths::uniform(2), colour).expect("a border")),
        3 => Item::Shadow(Shadow {
            outline: Outline::new(inset(shape, 3), Radii::uniform(radius * 32)),
            colour,
            x: 1,
            y: 0,
            spread: 0,
            blur: 64,
            inset: false,
        }),
        4 => Item::Clip(Clip {
            shape: ClipShape::RoundedRectangle(Outline::new(inset(shape, 2), Radii::uniform(256))),
            items: vec![card],
        }),
        5 => Item::Opacity(Opacity {
            alpha: 160,
            items: vec![card],
        }),
        _ => Item::Transform(Transform {
            affine: Affine::translation(32, 32),
            items: vec![card],
        }),
    }
}

/// `area` shrunk by `by` pixels on every side.
fn inset(area: Area, by: i32) -> Area {
    common::area(
        area.left() + by,
        area.top() + by,
        area.right() - by,
        area.bottom() - by,
    )
}

/// The scene of a generated frame: each row a fragment in its own
/// coordinates, placed by the root 12 pixels below the one before it and
/// `shift` further down, so that a row the next frame keeps may move.
fn generated((shift, rows): &(i32, Vec<(u8, u8, u32, u8)>)) -> Scene {
    let mut scene = Scene::new(Scale::ONE, Node(0));
    let mut references = Vec::new();
    for (index, &(red, alpha, radius, kind)) in (0..).zip(rows) {
        let colour = Colour::straight(red, 0x80, 0x40, alpha);
        let row = Fragment::new(
            area(0, 0, 24, 16),
            vec![drawing(kind, area(1, 1, 23, 15), radius, colour)],
        )
        .expect("a row");
        let node = Node(index + 1);
        scene.insert(node, row).expect("a row inserted");
        let top = i32::try_from(index).expect("a row's number") * 12 + shift;
        references.push(Item::Node(node.at(0, top)));
    }
    scene
        .insert(
            Node(0),
            Fragment::new(area(0, 0, 24, 80), references).expect("the list"),
        )
        .expect("the list inserted");
    scene
}

proptest! {
    // Each case draws three frames on llvmpipe: 64 keep the run short.
    #![proptest_config(atomos_testkit::properties::with_cases(64))]

    /// A frame drawn by damage over the frame before it -- its rows
    /// changed, gone, come or moved by their references alone -- is the
    /// very frame drawn whole into a target that held nothing.
    ///
    /// Verifies: REQ-RENDERER-5. Technique: property, metamorphic. Oracle: metamorphic (drawn whole).
    #[test]
    fn a_frame_drawn_by_damage_is_the_frame_drawn_whole(before in frame(), after in frame()) {
        let mut renderer = renderer();
        let mut kept = target(&mut renderer, 24, 80);
        let mut fresh = target(&mut renderer, 24, 80);
        renderer.draw(&generated(&before), &mut kept).expect("drawn");
        renderer.draw(&generated(&after), &mut kept).expect("drawn");
        renderer.forget();
        renderer.draw(&generated(&after), &mut fresh).expect("drawn");
        let whole = Rect::of(Size { width: 24, height: 80 });
        let by_damage = renderer.context().read(&kept, whole).expect("read");
        let drawn_whole = renderer.context().read(&fresh, whole).expect("read");
        prop_assert_eq!(by_damage, drawn_whole);
    }
}

/// A child reaching past its parent's bounds, changed, is drawn by damage
/// as it is drawn whole: the frame cuts it at its parent's bounds as the
/// damage does, so no pixel past them is left from the frame before.
///
/// Verifies: REQ-RENDERER-5, REQ-RENDERER-6. Technique: state-transition. Oracle: metamorphic (drawn whole).
#[test]
fn a_changed_child_reaching_past_its_parent_leaves_nothing_stale() {
    let mut renderer = renderer();
    let mut kept = target(&mut renderer, 20, 8);
    let mut fresh = target(&mut renderer, 20, 8);
    let blue = opaque(0x35, 0x84, 0xe4);
    renderer
        .draw(&reaching_past(opaque(255, 0, 0)), &mut kept)
        .expect("drawn");
    let changed = renderer
        .draw(&reaching_past(blue), &mut kept)
        .expect("drawn");
    assert_eq!(changed.damaged_area, 4 * 4, "the bar within its parent");
    renderer.forget();
    renderer
        .draw(&reaching_past(blue), &mut fresh)
        .expect("drawn");
    let whole = Rect::of(Size {
        width: 20,
        height: 8,
    });
    let by_damage = renderer.context().read(&kept, whole).expect("read");
    let drawn_whole = renderer.context().read(&fresh, whole).expect("read");
    assert_eq!(pixel(&by_damage, 20, 12, 3), [0; 4]);
    assert_eq!(by_damage, drawn_whole);
}

/// A frame drawn into another target than the last is drawn whole: what the
/// last frame drew is in the other.
///
/// Verifies: REQ-RENDERER-5. Technique: state-transition. Oracle: specification.
#[test]
fn a_frame_into_another_target_is_drawn_whole() {
    let mut renderer = renderer();
    let mut front = target(&mut renderer, 40, 100);
    let mut back = target(&mut renderer, 40, 100);
    let grey = opaque(0xde, 0xdd, 0xda);
    let mut colours = vec![grey; 5];
    renderer.draw(&rows(&colours), &mut front).expect("drawn");
    colours[2] = opaque(0x35, 0x84, 0xe4);
    let counts = renderer.draw(&rows(&colours), &mut back).expect("drawn");
    assert_eq!(counts.damaged_area, 40 * 100);
    let pixels = pixels(&mut renderer, &back);
    assert_eq!(pixel(&pixels, 40, 20, 10), [0xde, 0xdd, 0xda, 255]);
    assert_eq!(pixel(&pixels, 40, 20, 50), [0x35, 0x84, 0xe4, 255]);
}
