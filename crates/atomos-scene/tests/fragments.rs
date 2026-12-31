// SPDX-License-Identifier: Apache-2.0

//! A scene's fragments as the runtime changes them: a node's fragment
//! replaced alone, a node removed once nothing draws it, every fragment
//! refused that would break the tree -- the scene then as it was -- and
//! the bounds of depth, fragments, items and masks held to the item.

mod common;

use atomos_display_scale::Scale;
use atomos_scene::{
    Area, Colour, Fault, Fragment, Item, Layer, MOST_DEPTH, MOST_FRAGMENTS, MOST_ITEMS, MOST_MASKS,
    Mask, MaskKind, MaskRun, Node, Opacity, Rectangle, Scene, Totals, read, write,
};

use common::{list_window, nodes, recount};

/// An empty area at the origin.
const NOWHERE: Area = match Area::new(0, 0, 0, 0) {
    Ok(area) => area,
    Err(_) => panic!("an empty area is ordered"),
};

/// A fragment of `items` within [`NOWHERE`].
fn drawing(items: Vec<Item>) -> Fragment {
    Fragment::new(NOWHERE, items).expect("a fragment within the bounds")
}

/// A grey square at `left`.
fn square(left: i32) -> Item {
    Item::Rectangle(Rectangle {
        area: Area::sized(left, 0, 8, 8).expect("within a coordinate"),
        colour: Colour::straight(128, 128, 128, 255),
    })
}

/// A layer of `key` holding nothing.
fn layer(key: u32) -> Item {
    Item::Layer(Layer {
        key,
        area: NOWHERE,
        items: Vec::new(),
    })
}

/// `item` within `levels` opacity groups.
fn nested(item: Item, levels: u32) -> Item {
    (0..levels).fold(item, |inner, _| {
        Item::Opacity(Opacity {
            alpha: 255,
            items: vec![inner],
        })
    })
}

/// A scene drawn from node 1, which draws node 2, which draws node 3.
fn chain() -> Scene {
    let mut scene = Scene::new(Scale::ONE, Node(1));
    scene
        .insert(Node(3), drawing(vec![square(0)]))
        .expect("a leaf");
    scene
        .insert(Node(2), drawing(vec![Item::Node(Node(3).at(0, 0))]))
        .expect("a parent");
    scene
        .insert(Node(1), drawing(vec![Item::Node(Node(2).at(0, 0))]))
        .expect("the root");
    scene
}

/// Verifies: REQ-SCENE-9. Technique: state-transition. Oracle: specification.
#[test]
fn a_node_s_fragment_is_replaced_alone() {
    let mut scene = list_window(3);
    let before = scene.clone();
    let new = Fragment::new(
        scene.fragment(Node(4)).expect("row 1's fragment").bounds(),
        vec![square(20), square(40)],
    )
    .expect("a row drawn anew");
    assert_eq!(scene.insert(Node(4), new.clone()), Ok(()));
    assert_eq!(scene.fragment(Node(4)), Some(&new));
    for (node, fragment) in before.fragments().filter(|&(node, _)| node != Node(4)) {
        assert_eq!(scene.fragment(node), Some(fragment), "node {}", node.0);
    }
    assert_eq!(scene.totals(), recount(&scene));
    assert_eq!(read(&write(&scene)), Ok(scene));
}

/// Verifies: REQ-SCENE-9. Technique: state-transition. Oracle: specification.
#[test]
fn a_scene_is_drawn_from_its_root_by_its_number() {
    let scene = chain();
    assert_eq!((scene.root(), scene.scale()), (Node(1), Scale::ONE));
    assert_eq!(
        scene
            .fragment(Node(1))
            .map(|root| root.children().collect::<Vec<_>>()),
        Some(vec![Node(2)])
    );
    assert_eq!(
        [Node(1), Node(2), Node(3), Node(4)].map(|node| scene.parent(node)),
        [None, Some(Node(1)), Some(Node(2)), None]
    );
    assert_eq!(
        scene.totals(),
        Totals {
            fragments: 3,
            items: 3,
            masks: 0,
            depth: 2,
        }
    );
    assert_eq!(Scene::new(Scale::ONE, Node(9)).totals(), Totals::default());
}

/// Verifies: REQ-SCENE-10. Technique: decision-table, state-transition. Oracle: specification.
#[test]
fn a_fragment_that_breaks_the_tree_is_refused_and_the_scene_kept() {
    let mut scene = chain();
    scene
        .insert(Node(4), drawing(vec![layer(7)]))
        .expect("a node none draws, holding a layer");
    let kept = scene.clone();
    let cases = [
        (
            Node(5),
            vec![Item::Node(Node(1).at(0, 0))],
            Fault::RootDrawn,
        ),
        (
            Node(3),
            vec![Item::Node(Node(3).at(0, 0))],
            Fault::Cycle(Node(3)),
        ),
        (
            Node(5),
            vec![Item::Node(Node(5).at(0, 0))],
            Fault::Cycle(Node(5)),
        ),
        (
            Node(3),
            vec![Item::Node(Node(2).at(0, 0))],
            Fault::Cycle(Node(2)),
        ),
        (
            Node(5),
            vec![Item::Node(Node(6).at(0, 0))],
            Fault::NoFragment(Node(6)),
        ),
        (
            Node(5),
            vec![Item::Node(Node(3).at(0, 0))],
            Fault::DrawnTwice(Node(3)),
        ),
        (Node(5), vec![layer(7)], Fault::LayerTwice(7)),
    ];
    for (node, items, fault) in cases {
        assert_eq!(scene.insert(node, drawing(items)), Err(fault));
        assert_eq!(scene, kept);
    }
    // What a node already draws and holds, it may draw and hold again.
    assert!(
        scene
            .insert(
                Node(2),
                drawing(vec![Item::Node(Node(3).at(0, 0)), square(1)])
            )
            .is_ok()
    );
    assert!(
        scene
            .insert(Node(4), drawing(vec![layer(7), square(2)]))
            .is_ok()
    );
    assert_eq!(scene.totals(), recount(&scene));
}

/// Verifies: REQ-SCENE-10. Technique: partition. Oracle: specification.
#[test]
fn a_fragment_draws_a_node_and_holds_a_layer_once() {
    assert_eq!(
        Fragment::new(
            NOWHERE,
            vec![
                Item::Node(Node(2).at(0, 0)),
                nested(Item::Node(Node(2).at(0, 0)), 1)
            ]
        ),
        Err(Fault::DrawnTwice(Node(2)))
    );
    assert_eq!(
        Fragment::new(NOWHERE, vec![layer(3), nested(layer(3), 2)]),
        Err(Fault::LayerTwice(3))
    );
    let layered = Fragment::new(
        NOWHERE,
        vec![Item::Layer(Layer {
            key: 1,
            area: NOWHERE,
            items: vec![layer(2), Item::Node(Node(5).at(0, 0))],
        })],
    )
    .expect("two layers and a node");
    assert_eq!(layered.children().collect::<Vec<_>>(), vec![Node(5)]);
    assert_eq!(layered.bounds(), NOWHERE);
    assert_eq!(layered.items().len(), 1);
}

/// Verifies: REQ-SCENE-9, REQ-SCENE-10. Technique: state-transition. Oracle: specification.
#[test]
fn a_node_drawn_is_kept_and_one_drawn_by_none_is_removed() {
    let mut scene = chain();
    let kept = scene.clone();
    assert_eq!(scene.remove(Node(3)), Err(Fault::StillDrawn(Node(3))));
    assert_eq!(scene, kept);
    assert_eq!(scene.remove(Node(8)), Ok(false));
    // Node 2 stops drawing node 3, which none draws then, and is
    // written after the root's tree.
    scene
        .insert(Node(2), drawing(vec![square(5)]))
        .expect("node 2 drawn without its child");
    assert_eq!(read(&write(&scene)).as_ref(), Ok(&scene));
    assert_eq!(scene.remove(Node(3)), Ok(true));
    assert_eq!(scene.fragment(Node(3)), None);
    assert_eq!(scene.totals(), recount(&scene));
    assert_eq!(scene.remove(Node(1)), Ok(true));
    assert_eq!(nodes(&scene), [Node(2)].into());
    assert_eq!(read(&write(&scene)), Ok(scene));
}

/// Verifies: REQ-SCENE-10. Technique: state-transition. Oracle: specification.
#[test]
fn a_layer_of_a_removed_or_replaced_fragment_is_free_again() {
    let mut scene = Scene::new(Scale::ONE, Node(0));
    scene
        .insert(Node(1), drawing(vec![layer(4)]))
        .expect("a layer");
    scene
        .insert(Node(1), drawing(vec![layer(5)]))
        .expect("another");
    scene
        .insert(Node(2), drawing(vec![layer(4)]))
        .expect("the first freed");
    assert_eq!(scene.remove(Node(2)), Ok(true));
    scene
        .insert(Node(3), drawing(vec![layer(4)]))
        .expect("freed again");
    assert_eq!(read(&write(&scene)), Ok(scene));
}

/// Verifies: REQ-SCENE-8. Technique: boundary. Oracle: specification.
#[test]
fn items_nest_within_a_fragment_to_the_bound_and_no_deeper() {
    let deepest = drawing(vec![nested(square(0), MOST_DEPTH)]);
    assert_eq!(
        Fragment::new(NOWHERE, vec![nested(square(0), MOST_DEPTH + 1)]),
        Err(Fault::TooDeep)
    );
    let empty = nested(
        Item::Opacity(Opacity {
            alpha: 0,
            items: Vec::new(),
        }),
        MOST_DEPTH,
    );
    let mut scene = Scene::new(Scale::ONE, Node(0));
    scene.insert(Node(0), deepest).expect("the deepest");
    scene
        .insert(Node(1), drawing(vec![empty]))
        .expect("an empty group deepest");
    assert_eq!(scene.totals().depth, MOST_DEPTH);
    assert_eq!(scene.totals(), recount(&scene));
    assert_eq!(read(&write(&scene)), Ok(scene));
}

/// Verifies: REQ-SCENE-8, REQ-SCENE-10. Technique: boundary, state-transition. Oracle: specification.
#[test]
fn fragments_nest_through_their_references_to_the_bound_and_no_deeper() {
    // Node n draws node n + 1, each at depth nought: a height of one a
    // node, the leaf's nought.
    let mut scene = Scene::new(Scale::ONE, Node(0));
    scene
        .insert(Node(MOST_DEPTH), drawing(vec![square(0)]))
        .expect("the leaf");
    for node in (0..MOST_DEPTH).rev() {
        scene
            .insert(
                Node(node),
                drawing(vec![Item::Node(Node(node + 1).at(0, 0))]),
            )
            .expect("a node within the bound");
    }
    assert_eq!(scene.totals().depth, MOST_DEPTH);
    let kept = scene.clone();
    // One more above it, or a leaf one deeper, and the root would lie
    // past the bound.
    scene
        .insert(Node(MOST_DEPTH + 1), drawing(vec![square(0)]))
        .expect("a node none draws");
    let above = drawing(vec![Item::Node(Node(MOST_DEPTH + 1).at(0, 0))]);
    assert_eq!(scene.insert(Node(MOST_DEPTH), above), Err(Fault::TooDeep));
    assert_eq!(
        scene.insert(Node(MOST_DEPTH), drawing(vec![nested(square(0), 1)])),
        Err(Fault::TooDeep)
    );
    assert_eq!(scene.remove(Node(MOST_DEPTH + 1)), Ok(true));
    assert_eq!(scene, kept);
    // A leaf no deeper keeps every height above it.
    scene
        .insert(Node(MOST_DEPTH), drawing(vec![square(1), square(2)]))
        .expect("a leaf as deep");
    assert_eq!(scene.totals(), recount(&scene));
    assert_eq!(
        read(&write(&scene)).map(|read| read.totals()),
        Ok(scene.totals())
    );
}

/// Verifies: REQ-SCENE-8. Technique: state-transition. Oracle: specification.
#[test]
fn a_deeper_child_raises_its_parent_only_past_its_deepest_other_child() {
    // Node 1 draws node 2 within a group and node 3 beside it: node 2's
    // reference lies one deeper.
    let mut scene = Scene::new(Scale::ONE, Node(1));
    scene
        .insert(Node(2), drawing(vec![square(0)]))
        .expect("a leaf");
    scene
        .insert(Node(3), drawing(vec![square(0)]))
        .expect("a leaf");
    scene
        .insert(
            Node(1),
            drawing(vec![
                nested(Item::Node(Node(2).at(0, 0)), 1),
                Item::Node(Node(3).at(0, 0)),
            ]),
        )
        .expect("the root");
    assert_eq!(scene.totals().depth, 2);
    // Node 3 one deeper changes nothing above it: node 2's side decides.
    scene
        .insert(Node(3), drawing(vec![nested(square(0), 1)]))
        .expect("node 3 one deeper");
    assert_eq!(scene.totals().depth, 2);
    scene
        .insert(Node(3), drawing(vec![nested(square(0), 3)]))
        .expect("node 3 three deeper");
    assert_eq!(scene.totals().depth, 4);
    assert_eq!(scene.totals(), recount(&scene));
}

/// Verifies: REQ-SCENE-8. Technique: boundary. Oracle: specification.
#[test]
fn a_scene_holds_fragments_to_their_bound_and_no_more() {
    let mut scene = Scene::new(Scale::ONE, Node(0));
    let bound = u32::try_from(MOST_FRAGMENTS).expect("the bound in 32 bits");
    for node in 0..bound {
        scene
            .insert(Node(node), drawing(Vec::new()))
            .expect("within the bound");
    }
    let kept = scene.clone();
    assert_eq!(
        scene.insert(Node(bound), drawing(Vec::new())),
        Err(Fault::TooManyFragments)
    );
    assert_eq!(scene, kept);
    assert!(scene.insert(Node(0), drawing(vec![square(0)])).is_ok());
    assert_eq!(scene.totals().fragments, MOST_FRAGMENTS);
}

/// Verifies: REQ-SCENE-8. Technique: boundary. Oracle: specification.
#[test]
fn a_fragment_and_a_scene_hold_items_to_their_bound_and_no_more() {
    let squares = |count: usize| vec![square(0); count];
    assert_eq!(
        Fragment::new(NOWHERE, squares(MOST_ITEMS + 1)),
        Err(Fault::TooManyItems)
    );
    let mut scene = Scene::new(Scale::ONE, Node(0));
    scene
        .insert(Node(0), drawing(squares(MOST_ITEMS - 1)))
        .expect("within the bound");
    scene
        .insert(Node(1), drawing(squares(1)))
        .expect("at the bound");
    let kept = scene.clone();
    assert_eq!(
        scene.insert(Node(2), drawing(squares(1))),
        Err(Fault::TooManyItems)
    );
    assert_eq!(scene, kept);
    // The fragment replaced gives its items back first.
    assert!(scene.insert(Node(1), drawing(squares(1))).is_ok());
    assert_eq!(scene.totals().items, MOST_ITEMS);
}

/// Verifies: REQ-SCENE-8. Technique: boundary. Oracle: specification.
#[test]
fn a_fragment_and_a_scene_hold_masks_to_their_bound_and_no_more() {
    let run = |count: usize| {
        Item::Masks(MaskRun {
            kind: MaskKind::Path,
            colour: Colour::TRANSPARENT,
            masks: vec![Mask { key: 0, x: 0, y: 0 }; count],
        })
    };
    assert_eq!(
        Fragment::new(NOWHERE, vec![run(MOST_MASKS), run(1)]),
        Err(Fault::TooManyMasks)
    );
    let mut scene = Scene::new(Scale::ONE, Node(0));
    scene
        .insert(Node(0), drawing(vec![run(MOST_MASKS - 1)]))
        .expect("within the bound");
    scene
        .insert(Node(1), drawing(vec![run(1)]))
        .expect("at the bound");
    let kept = scene.clone();
    assert_eq!(
        scene.insert(Node(2), drawing(vec![run(1)])),
        Err(Fault::TooManyMasks)
    );
    assert_eq!(scene, kept);
    assert!(scene.insert(Node(1), drawing(vec![run(1)])).is_ok());
    assert_eq!(scene.totals().masks, MOST_MASKS);
}

/// Verifies: REQ-SCENE-8, REQ-SCENE-10. Technique: boundary, state-transition. Oracle: specification.
#[test]
fn a_node_drawn_past_the_bound_is_refused_before_what_draws_it_is_counted() {
    // Node 2, drawn by the root, would draw node 3, whose items already
    // lie at the bound: node 2 itself lies past it.
    let mut scene = Scene::new(Scale::ONE, Node(1));
    scene
        .insert(Node(2), drawing(vec![square(0)]))
        .expect("a leaf");
    scene
        .insert(Node(1), drawing(vec![Item::Node(Node(2).at(0, 0))]))
        .expect("the root");
    scene
        .insert(Node(3), drawing(vec![nested(square(0), MOST_DEPTH)]))
        .expect("a node none draws, at the bound");
    let kept = scene.clone();
    assert_eq!(
        scene.insert(Node(2), drawing(vec![Item::Node(Node(3).at(0, 0))])),
        Err(Fault::TooDeep)
    );
    assert_eq!(scene, kept);
}
