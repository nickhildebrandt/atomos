// SPDX-License-Identifier: Apache-2.0

//! A node's fragment in its own coordinates, placed by its parent's
//! reference: over generated trees at the fractional scales 1.25 and 1.5,
//! every edge lands on the device pixel the window's coordinates gave it,
//! and a node moved by whole device pixels within the window keeps its
//! fragment; moved across the window's edge on a half pixel, it is
//! recorded anew (the crate's page, "A node's own coordinates").

use atomos_display_scale::Scale;
use atomos_scene::{Area, Colour, Fragment, Item, Node, Rectangle, Scene};
use atomos_testkit::floats::within;
use proptest::collection;
use proptest::prelude::{Just, Strategy, any, prop_assert_eq, prop_oneof, proptest};

/// A rectangle of logical units: its left, top, width and height.
type Logical = (f32, f32, f32, f32);

/// One node of a generated tree: the node it is drawn by among those
/// before it, its origin in its parent's logical coordinates, its bounds
/// and its rectangles in its own.
#[derive(Debug, Clone)]
struct Laid {
    parent: u8,
    origin: (f32, f32),
    bounds: Logical,
    rectangles: Vec<Logical>,
}

/// A rectangle of a node's logical coordinates.
fn logical() -> impl Strategy<Value = Logical> {
    (
        within(-60.0_f32..=60.0),
        within(-60.0_f32..=60.0),
        within(0.0_f32..=240.0),
        within(0.0_f32..=240.0),
    )
}

/// A tree of up to eight nodes, the root first, each laid out by a parent
/// before it.
fn tree() -> impl Strategy<Value = Vec<Laid>> {
    collection::vec(
        (
            any::<u8>(),
            (within(-400.0_f32..=400.0), within(-400.0_f32..=400.0)),
            logical(),
            collection::vec(logical(), 0..4),
        )
            .prop_map(|(parent, origin, bounds, rectangles)| Laid {
                parent,
                origin,
                bounds,
                rectangles,
            }),
        1..9,
    )
}

/// A logical place or length of `low` to `high` eighths: exact in a
/// float and in a scale's product, and half a device pixel at 1.25 and 1.5
/// among them.
fn eighths(low: i16, high: i16) -> impl Strategy<Value = f32> {
    (low..=high).prop_map(|eighths| f32::from(eighths) / 8.0)
}

/// A rectangle of a node's logical coordinates, in eighths.
fn logical_in_eighths() -> impl Strategy<Value = Logical> {
    (
        eighths(-480, 480),
        eighths(-480, 480),
        eighths(0, 1_920),
        eighths(0, 1_920),
    )
}

/// The root at the window's origin, drawing a node at `origin` with
/// `bounds` and `rectangles` in its own coordinates.
fn one_node(origin: (f32, f32), bounds: Logical, rectangles: &[Logical]) -> [Laid; 2] {
    [
        Laid {
            parent: 0,
            origin: (0.0, 0.0),
            bounds: (0.0, 0.0, 800.0, 600.0),
            rectangles: Vec::new(),
        },
        Laid {
            parent: 0,
            origin,
            bounds,
            rectangles: rectangles.to_vec(),
        },
    ]
}

/// 1.25 or 1.5, where whole logical edges fall between device pixels.
fn fractional() -> impl Strategy<Value = Scale> {
    prop_oneof![Just(150_u32), Just(180)]
        .prop_map(|value| Scale::from_120ths(value).expect("from 1 to 4"))
}

/// Each node's parent's index, the root its own.
fn parents(tree: &[Laid]) -> Vec<usize> {
    (0..tree.len())
        .map(|index| match index {
            0 => 0,
            _ => usize::from(tree[index].parent) % index,
        })
        .collect()
}

/// Each node's origin in the window's logical coordinates: the root's is
/// the window's.
fn origins(tree: &[Laid]) -> Vec<(f32, f32)> {
    let parents = parents(tree);
    let mut origins: Vec<(f32, f32)> = vec![(0.0, 0.0)];
    for (index, laid) in tree.iter().enumerate().skip(1) {
        let (x, y) = origins[parents[index]];
        origins.push((x + laid.origin.0, y + laid.origin.1));
    }
    origins
}

/// `rectangle` of a node at `origin`, snapped where it lies in the window.
fn snapped(scale: Scale, origin: (f32, f32), (left, top, width, height): Logical) -> Area {
    let (left, top) = (origin.0 + left, origin.1 + top);
    Area::snapped(scale, left, top, left + width, top + height).expect("within a coordinate")
}

/// `tree` as a scene at `scale`: with `local`, each fragment in its node's
/// own coordinates and placed by its parent's reference at its snapped
/// origin less its parent's; without, every fragment in the window's
/// coordinates and every reference at nought.
fn recorded(scale: Scale, tree: &[Laid], local: bool) -> Scene {
    let parents = parents(tree);
    let origins = origins(tree);
    let device: Vec<(i32, i32)> = origins
        .iter()
        .map(|&(x, y)| {
            let edge = |logical| scale.physical_in_parts(logical, 1).expect("an edge");
            if local { (edge(x), edge(y)) } else { (0, 0) }
        })
        .collect();
    let colour = Colour::straight(0x35, 0x84, 0xe4, 255);
    let mut scene = Scene::new(scale, Node(0));
    for (index, laid) in tree.iter().enumerate().rev() {
        let (x, y) = device[index];
        let area = |rectangle| {
            snapped(scale, origins[index], rectangle)
                .translated(-x, -y)
                .expect("within a coordinate")
        };
        let mut items: Vec<Item> = laid
            .rectangles
            .iter()
            .map(|&rectangle| {
                Item::Rectangle(Rectangle {
                    area: area(rectangle),
                    colour,
                })
            })
            .collect();
        for child in (index + 1..tree.len()).filter(|&child| parents[child] == index) {
            let (child_x, child_y) = device[child];
            items.push(Item::Node(
                Node(u32::try_from(child).expect("a node")).at(child_x - x, child_y - y),
            ));
        }
        let node = Node(u32::try_from(index).expect("a node"));
        let fragment = Fragment::new(area(laid.bounds), items).expect("a fragment");
        scene.insert(node, fragment).expect("children first");
    }
    scene
}

/// Every area `scene` draws, its fragments' bounds among them, in the
/// window's device pixels and in the order it draws them: each placed by
/// the references that draw it.
fn placed(scene: &Scene) -> Vec<[i64; 4]> {
    /// `node`'s fragment and what it draws, its origin at `x`, `y`.
    fn walk(scene: &Scene, node: Node, (x, y): (i64, i64), out: &mut Vec<[i64; 4]>) {
        let fragment = scene.fragment(node).expect("a node drawn has a fragment");
        let at = |area: Area| {
            [
                x + i64::from(area.left()),
                y + i64::from(area.top()),
                x + i64::from(area.right()),
                y + i64::from(area.bottom()),
            ]
        };
        out.push(at(fragment.bounds()));
        for item in fragment.items() {
            match item {
                Item::Rectangle(rectangle) => out.push(at(rectangle.area)),
                Item::Node(reference) => walk(
                    scene,
                    reference.node,
                    (x + i64::from(reference.x), y + i64::from(reference.y)),
                    out,
                ),
                other => unreachable!("the tree draws rectangles and nodes: {other:?}"),
            }
        }
    }
    let mut out = Vec::new();
    walk(scene, scene.root(), (0, 0), &mut out);
    out
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// The recipe's origins cancel along every path: a tree of fragments
    /// recorded in their nodes' own coordinates -- each edge snapped in
    /// the window less its node's snapped origin -- and placed back by its
    /// whole-pixel references, the scene's `Area::translated` and
    /// references' offsets the code under test, lands every edge of every
    /// fragment's bounds and every rectangle on the pixel the same tree
    /// recorded in the window's coordinates puts it on, at 1.25 and 1.5.
    /// It proves the composition, not the rounding: the rounding's tests
    /// are the property of a node moved by whole pixels and the two
    /// boundary cases below, and the placement's the renderer's
    /// differential (`atomos-renderer`'s tests/drawing.rs).
    ///
    /// Verifies: REQ-SCENE-14. Technique: property, metamorphic. Oracle: relation (the origins cancel).
    #[test]
    fn a_fragment_placed_by_its_parent_lands_every_edge_where_the_window_puts_it(
        scale in fractional(),
        tree in tree(),
    ) {
        let window = recorded(scale, &tree, false);
        let local = recorded(scale, &tree, true);
        prop_assert_eq!(placed(&local), placed(&window));
    }

    /// A node moved by whole device pixels -- 4 logical units at 1.25 are
    /// 5, 2 at 1.5 are 3 -- with every edge of it within the window before
    /// and after keeps its fragment: a scroll or a row inserted above it
    /// records it again by none, its halves of a pixel among its edges.
    ///
    /// Verifies: REQ-SCENE-14. Technique: property, metamorphic. Oracle: relation.
    #[test]
    fn a_node_moved_by_whole_pixels_within_the_window_keeps_its_fragment(
        scale in fractional(),
        origin in (eighths(480, 3_200), eighths(480, 3_200)),
        steps in (0_u8..40, 0_u8..40),
        bounds in logical_in_eighths(),
        rectangles in collection::vec(logical_in_eighths(), 0..4),
    ) {
        let step = if scale.in_120ths() == 150 { 4.0 } else { 2.0 };
        let moved = (
            origin.0 + step * f32::from(steps.0),
            origin.1 + step * f32::from(steps.1),
        );
        let before = recorded(scale, &one_node(origin, bounds, &rectangles), true);
        let after = recorded(scale, &one_node(moved, bounds, &rectangles), true);
        prop_assert_eq!(before.fragment(Node(1)), after.fragment(Node(1)));
    }
}

/// At 1.5 a node 1 logical unit square, at -1 and at 1 down -- 3 device
/// pixels apart --, crosses the window's top edge on half pixels: a half
/// rounds away from nought, so the window's coordinates make it 2 pixels
/// tall above the edge, from -2 to 0, and 1 below it, from 2 to 3. Its
/// fragment is recorded anew to land there, and each form lands where the
/// window's coordinates put it.
///
/// Verifies: REQ-SCENE-14, REQ-SCENE-2. Technique: boundary. Oracle: specification.
#[test]
fn a_node_moved_across_the_window_s_edge_on_half_pixels_is_recorded_anew() {
    let scale = Scale::from_120ths(180).expect("from 1 to 4");
    let square = (0.0, 0.0, 1.0, 1.0);
    let above = one_node((0.0, -1.0), square, &[square]);
    let below = one_node((0.0, 1.0), square, &[square]);
    let (above_local, below_local) = (recorded(scale, &above, true), recorded(scale, &below, true));
    let bounds = |scene: &Scene| scene.fragment(Node(1)).map(Fragment::bounds);
    assert_eq!(bounds(&above_local), Area::new(0, 0, 2, 2).ok());
    assert_eq!(bounds(&below_local), Area::new(0, 0, 2, 1).ok());
    assert_eq!(placed(&above_local)[1], [0, -2, 2, 0]);
    assert_eq!(placed(&below_local)[1], [0, 2, 2, 3]);
    assert_eq!(
        placed(&above_local),
        placed(&recorded(scale, &above, false))
    );
    assert_eq!(
        placed(&below_local),
        placed(&recorded(scale, &below, false))
    );
}

/// A node whose origin falls between device pixels: at 1.25 a row at 1
/// logical unit, 1.25 pixels, is placed at pixel 1, and its edges at 1.2
/// and 3 logical units -- 1.5 and 3.75 pixels -- are held at 1 and 3 of its
/// own, 2 and 4 of the window's, where the window's coordinates put them.
/// Snapped in its own coordinates instead, from 0.25 pixels, its left
/// edge would be its 0 and the window's 1: a pixel from its neighbour's.
///
/// Verifies: REQ-SCENE-14. Technique: boundary. Oracle: specification.
#[test]
fn a_node_between_pixels_holds_its_edges_less_its_snapped_origin() {
    let scale = Scale::from_120ths(150).expect("from 1 to 4");
    let tree = [
        Laid {
            parent: 0,
            origin: (0.0, 0.0),
            bounds: (0.0, 0.0, 8.0, 8.0),
            rectangles: Vec::new(),
        },
        Laid {
            parent: 0,
            origin: (1.0, 1.0),
            bounds: (0.2, 0.2, 1.8, 1.8),
            rectangles: vec![(0.2, 0.2, 1.8, 1.8)],
        },
    ];
    let local = recorded(scale, &tree, true);
    let row = local.fragment(Node(1)).expect("the row");
    assert_eq!(Some(row.bounds()), Area::new(1, 1, 3, 3).ok());
    let root = local.fragment(Node(0)).expect("the root");
    assert_eq!(root.items(), [Item::Node(Node(1).at(1, 1))]);
    assert_eq!(placed(&local), [[0, 0, 10, 10], [2, 2, 4, 4], [2, 2, 4, 4]]);
    assert_eq!(placed(&local), placed(&recorded(scale, &tree, false)));
}
