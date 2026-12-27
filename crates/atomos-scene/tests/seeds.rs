// SPDX-License-Identifier: Apache-2.0

//! The seeds of the fuzz target `read_scene`, each written by the crate's
//! own writer and held to what it writes now; `ATOMOS_BLESS=1 cargo test
//! -p atomos-scene --test seeds` writes them again. Each is a scene, so
//! that a run starts deep in the reader: none at all, every item once in
//! groups of every kind, a tree with a node no fragment draws, the list
//! window of eight rows, and items at the depth bound through groups and
//! through fragments.

mod common;

use std::path::Path;

use atomos_display_scale::Scale;
use atomos_scene::{
    Affine, Area, Border, Clip, ClipShape, Colour, Fragment, Item, Layer, MOST_DEPTH, Mask,
    MaskKind, MaskRun, Node, Opacity, Outline, Radii, Rectangle, RoundedRectangle, Scene, Shadow,
    Texture, TextureHandle, TextureKind, Transform, Widths, read, write,
};

use common::list_window;

/// `seeds` are the files of `target`'s corpus, or with `ATOMOS_BLESS=1`
/// become them.
fn kept(target: &str, seeds: &[(&str, Vec<u8>)]) {
    let directory = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fuzz/corpus")
        .join(target);
    let blessing = std::env::var_os("ATOMOS_BLESS").is_some_and(|value| value == "1");
    for (file, seed) in seeds {
        let path = directory.join(file);
        if blessing {
            std::fs::create_dir_all(&directory).expect("the corpus made");
            std::fs::write(&path, seed).expect("the seed written");
        }
        let kept = std::fs::read(&path).expect("the seed, which ATOMOS_BLESS=1 writes");
        assert!(
            &kept == seed,
            "{} is other than the writer writes; ATOMOS_BLESS=1 writes it again",
            path.display()
        );
    }
}

/// Every item once: each primitive, within a clip of each shape, a
/// transform, an opacity group and a layer, and a reference.
fn every_item() -> Scene {
    let area = |left, top, width, height| {
        Area::sized(left, top, width, height).expect("within a coordinate")
    };
    let colour = Colour::straight(0x35, 0x84, 0xe4, 0xc0);
    let outline = Outline::new(area(4, 4, 40, 24), Radii::uniform(6 * 64));
    let primitives = vec![
        Item::Rectangle(Rectangle {
            area: area(0, 0, 48, 32),
            colour,
        }),
        Item::RoundedRectangle(RoundedRectangle { outline, colour }),
        Item::Border(Border::new(outline, Widths::uniform(1), colour).expect("a border")),
        Item::Shadow(Shadow {
            outline,
            colour: Colour::straight(0, 0, 6, 18),
            x: 0,
            y: 1,
            spread: -1,
            blur: 3 * 64,
            inset: false,
        }),
        Item::Masks(MaskRun {
            kind: MaskKind::Glyph { face: 1, size: 939 },
            colour,
            masks: vec![
                Mask {
                    key: 300,
                    x: 32,
                    y: 20,
                },
                Mask {
                    key: 301,
                    x: 61,
                    y: 20,
                },
            ],
        }),
        Item::Masks(MaskRun {
            kind: MaskKind::Icon { size: 16 },
            colour,
            masks: vec![Mask { key: 7, x: 0, y: 0 }],
        }),
        Item::Texture(Texture {
            handle: TextureHandle {
                kind: TextureKind::Tile,
                number: 2,
            },
            area: area(0, 0, 256, 256),
        }),
    ];
    let mut scene = Scene::new(Scale::ONE, Node(0));
    let bounds = area(0, 0, 256, 256);
    scene
        .insert(
            Node(1),
            Fragment::new(bounds, primitives.clone()).expect("the primitives"),
        )
        .expect("a child");
    let root = vec![
        Item::Clip(Clip {
            shape: ClipShape::Rectangle(bounds),
            items: vec![Item::Clip(Clip {
                shape: ClipShape::RoundedRectangle(outline),
                items: primitives,
            })],
        }),
        Item::Transform(Transform {
            affine: Affine {
                xx: 0,
                yx: 1 << 16,
                xy: -(1 << 16),
                yy: 0,
                x: 64,
                y: -64,
            },
            items: vec![Item::Opacity(Opacity {
                alpha: 128,
                items: vec![Item::Node(Node(1))],
            })],
        }),
        Item::Layer(Layer {
            key: 1,
            area: bounds,
            items: Vec::new(),
        }),
    ];
    scene
        .insert(Node(0), Fragment::new(bounds, root).expect("the root"))
        .expect("the root's fragment");
    scene
}

/// A tree of three with a node no fragment draws, at a scale of 1.5.
fn with_a_node_undrawn() -> Scene {
    let empty = |nodes: &[u32]| {
        let items = nodes.iter().map(|&node| Item::Node(Node(node))).collect();
        Fragment::new(Area::new(0, 0, 1, 1).expect("ordered"), items).expect("a fragment")
    };
    let mut scene = Scene::new(Scale::from_120ths(180).expect("from 1 to 4"), Node(5));
    for (node, children) in [(9, &[][..]), (3, &[]), (4, &[9]), (5, &[3, 4]), (2, &[])] {
        scene
            .insert(Node(node), empty(children))
            .expect("children first");
    }
    scene
}

/// One fragment whose rectangle lies at the depth bound, within
/// [`MOST_DEPTH`] opacity groups: the reader's deepest recursion, which
/// the replay runs on the fuzz workspace's fixed stack (C-DEPTH-1).
fn groups_to_the_bound() -> Scene {
    let bounds = Area::new(0, 0, 1, 1).expect("ordered");
    let mut items = vec![Item::Rectangle(Rectangle {
        area: bounds,
        colour: Colour::straight(0, 0, 0, 255),
    })];
    for _ in 0..MOST_DEPTH {
        items = vec![Item::Opacity(Opacity { alpha: 255, items })];
    }
    let mut scene = Scene::new(Scale::ONE, Node(0));
    scene
        .insert(Node(0), Fragment::new(bounds, items).expect("at the bound"))
        .expect("the root's fragment");
    scene
}

/// A chain of fragments, each drawing the next, whose last rectangle lies
/// at the depth bound: the deepest a walk through references goes.
fn fragments_to_the_bound() -> Scene {
    let bounds = Area::new(0, 0, 1, 1).expect("ordered");
    let mut scene = Scene::new(Scale::ONE, Node(0));
    let last = vec![Item::Rectangle(Rectangle {
        area: bounds,
        colour: Colour::straight(0, 0, 0, 255),
    })];
    scene
        .insert(
            Node(MOST_DEPTH),
            Fragment::new(bounds, last).expect("a rectangle"),
        )
        .expect("the last");
    for node in (0..MOST_DEPTH).rev() {
        let next = vec![Item::Node(Node(node + 1))];
        scene
            .insert(
                Node(node),
                Fragment::new(bounds, next).expect("a reference"),
            )
            .expect("within the bound");
    }
    scene
}

/// Verifies: REQ-SCENE-6, REQ-SCENE-7. Technique: syntax. Oracle: relation.
#[test]
fn the_fuzz_target_s_seeds_are_scenes_the_writer_writes() {
    let scenes = [
        ("empty", Scene::new(Scale::ONE, Node(0))),
        ("every-item", every_item()),
        ("undrawn-node", with_a_node_undrawn()),
        ("list-window", list_window(8)),
        ("at-the-depth-bound-groups", groups_to_the_bound()),
        ("at-the-depth-bound-fragments", fragments_to_the_bound()),
    ];
    for (_, scene) in &scenes {
        assert_eq!(read(&write(scene)).as_ref(), Ok(scene));
    }
    for depth in [&scenes[4].1, &scenes[5].1].map(|scene| scene.totals().depth) {
        assert_eq!(depth, MOST_DEPTH);
    }
    let seeds: Vec<(&str, Vec<u8>)> = scenes
        .iter()
        .map(|(file, scene)| (*file, write(scene)))
        .collect();
    kept("read_scene", &seeds);
}
