// SPDX-License-Identifier: Apache-2.0

//! What the renderer's tests share (§5d rule 30): a renderer on the
//! surfaceless display -- Mesa's llvmpipe on the build machines (design
//! C5) --, scenes of one fragment or of a list of them, and the pixels a
//! frame drew, read back and written as text for a golden picture.

#![allow(
    dead_code,
    reason = "each test target uses the part of the helpers it needs"
)]

use std::path::PathBuf;

use atomos_display_scale::Scale;
use atomos_graphics::{Display, Offscreen, Rect, Size};
use atomos_renderer::Renderer;
use atomos_scene::{Area, Colour, Fragment, Item, Node, Rectangle, Scene};

/// A renderer on the surfaceless display.
pub(crate) fn renderer() -> Renderer {
    Renderer::new(&Display::surfaceless().expect("the surfaceless display")).expect("a renderer")
}

/// A target of `width` by `height` of `renderer`'s context.
pub(crate) fn target(renderer: &mut Renderer, width: u32, height: u32) -> Offscreen {
    renderer
        .context()
        .offscreen(Size { width, height })
        .expect("an offscreen target")
}

/// An area from `left`, `top` to `right`, `bottom`.
pub(crate) fn area(left: i32, top: i32, right: i32, bottom: i32) -> Area {
    Area::new(left, top, right, bottom).expect("an ordered area")
}

/// An opaque colour of its three bytes.
pub(crate) fn opaque(red: u8, green: u8, blue: u8) -> Colour {
    Colour::straight(red, green, blue, 255)
}

/// A scene whose root, over `bounds`, draws `items`.
pub(crate) fn scene(bounds: Area, items: Vec<Item>) -> Scene {
    let mut scene = Scene::new(Scale::ONE, Node(0));
    scene
        .insert(Node(0), Fragment::new(bounds, items).expect("a fragment"))
        .expect("the root inserted");
    scene
}

/// A scene whose root, over `bounds`, draws one fragment per entry of
/// `children`, numbered from one, each over its area with its items.
pub(crate) fn list(bounds: Area, children: &[(Area, Vec<Item>)]) -> Scene {
    let mut scene = Scene::new(Scale::ONE, Node(0));
    let mut references = Vec::new();
    for (number, (area, items)) in (1..).zip(children) {
        scene
            .insert(
                Node(number),
                Fragment::new(*area, items.clone()).expect("a child's fragment"),
            )
            .expect("a child inserted");
        references.push(Item::Node(Node(number).at(0, 0)));
    }
    scene
        .insert(
            Node(0),
            Fragment::new(bounds, references).expect("the root"),
        )
        .expect("the root inserted");
    scene
}

/// A scene 20 by 8 whose root draws node 1, 10 by 8 at its origin, which
/// draws node 2 at 6, 2: a bar 8 by 4 in `colour`, reaching 4 pixels past
/// its parent's bounds, from 10 to 14 across.
pub(crate) fn reaching_past(colour: Colour) -> Scene {
    let mut scene = Scene::new(Scale::ONE, Node(0));
    let bar = area(0, 0, 8, 4);
    let fragments = [
        (
            Node(2),
            bar,
            vec![Item::Rectangle(Rectangle { area: bar, colour })],
        ),
        (
            Node(1),
            area(0, 0, 10, 8),
            vec![Item::Node(Node(2).at(6, 2))],
        ),
        (
            Node(0),
            area(0, 0, 20, 8),
            vec![Item::Node(Node(1).at(0, 0))],
        ),
    ];
    for (node, bounds, items) in fragments {
        scene
            .insert(node, Fragment::new(bounds, items).expect("a fragment"))
            .expect("children first");
    }
    scene
}

/// Every pixel of `target`, RGBA bytes, rows from the top.
pub(crate) fn pixels(renderer: &mut Renderer, target: &Offscreen) -> Vec<u8> {
    let size = target.size();
    renderer
        .context()
        .read(target, Rect::of(size))
        .expect("the pixels read back")
}

/// The pixel at `x`, `y` of `pixels`, `width` pixels a row.
pub(crate) fn pixel(pixels: &[u8], width: u32, x: u32, y: u32) -> [u8; 4] {
    let start = usize::try_from((y * width + x) * 4).expect("an index");
    pixels[start..start + 4].try_into().expect("four bytes")
}

/// `pixels`, `width` a row, as text: a row a line, each pixel its eight
/// hexadecimal digits of red, green, blue and alpha, a blank pixel `.`
/// padded, so that a golden's difference shows where it is.
pub(crate) fn picture(pixels: &[u8], width: u32) -> String {
    let mut text = String::new();
    let row = usize::try_from(width).expect("a width") * 4;
    for line in pixels.chunks(row) {
        let cells: Vec<String> = line
            .chunks(4)
            .map(|pixel| {
                if pixel == [0, 0, 0, 0] {
                    String::from("........")
                } else {
                    atomos_hexadecimal::encode(pixel)
                }
            })
            .collect();
        text.push_str(&cells.join(" "));
        text.push('\n');
    }
    text
}

/// The golden picture of `name`, beside the tests.
pub(crate) fn golden(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden/drawing")
        .join(format!("{name}.txt"))
}
