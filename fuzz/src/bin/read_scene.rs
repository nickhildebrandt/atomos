// SPDX-License-Identifier: Apache-2.0

//! A scene's serial form as `atomos-scene` reads it (decision 0393;
//! CONTRIBUTING.md §7: every parser boundary): what an application's
//! runtime hands its renderer, and what a confined drawing service would
//! read from an application it does not trust. What is checked, and
//! nothing more:
//!
//! - the input is read or refused, never a panic, and refused at a byte
//!   within it;
//! - a scene read lies within the bounds -- its fragments, items, masks
//!   and depth, counted again from its fragments as a renderer walks them
//!   -- and is written back as the very input.
//!
//! Its seeds are scenes the writer writes: none at all, every item once in
//! groups of every kind, a tree with a node no fragment draws, the list
//! window of eight rows, and items at the depth bound through groups and
//! through fragments (C-DEPTH-1).
//!
//! Verifies: REQ-SCENE-7, REQ-SCENE-8. Technique: fuzz. Oracle: invariant, relation.
//!
//! Checksums: none.

use atomos_scene::{
    Clip, Item, Layer, MOST_DEPTH, MOST_FRAGMENTS, MOST_ITEMS, MOST_MASKS, Opacity, Scene,
    Transform, read, write,
};

/// The items, masks and depth of `items` at `depth`, a reference's
/// fragment counted at its place.
fn walk(scene: &Scene, items: &[Item], depth: u32, counted: &mut (usize, usize)) -> u32 {
    let mut height = 0;
    for item in items {
        counted.0 += 1;
        height = height.max(depth);
        let inner = match item {
            Item::Masks(run) => {
                counted.1 += run.masks.len();
                continue;
            }
            Item::Node(reference) => {
                let child = scene
                    .fragment(reference.node)
                    .expect("a node drawn has a fragment");
                let deeper = walk(scene, child.items(), 0, &mut (0, 0));
                height = height.max(depth + 1 + deeper);
                continue;
            }
            Item::Clip(Clip { items, .. })
            | Item::Transform(Transform { items, .. })
            | Item::Opacity(Opacity { items, .. })
            | Item::Layer(Layer { items, .. }) => items,
            Item::Rectangle(_)
            | Item::RoundedRectangle(_)
            | Item::Border(_)
            | Item::Shadow(_)
            | Item::Texture(_) => continue,
        };
        height = height.max(walk(scene, inner, depth + 1, counted));
    }
    height
}

/// One run.
fn exercise(input: &[u8]) {
    let scene = match read(input) {
        Ok(scene) => scene,
        Err(error) => {
            assert!(
                error.at <= input.len(),
                "refused past the input: {}",
                atomos_error::said(&error)
            );
            return;
        }
    };
    let mut counted = (0, 0);
    let mut depth = 0;
    let mut fragments = 0;
    for (_, fragment) in scene.fragments() {
        fragments += 1;
        depth = depth.max(walk(&scene, fragment.items(), 0, &mut counted));
    }
    let totals = scene.totals();
    assert_eq!(
        (totals.fragments, totals.items, totals.masks, totals.depth),
        (fragments, counted.0, counted.1, depth)
    );
    assert!(fragments <= MOST_FRAGMENTS && counted.0 <= MOST_ITEMS);
    assert!(counted.1 <= MOST_MASKS && depth <= MOST_DEPTH);
    assert_eq!(write(&scene), input);
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
