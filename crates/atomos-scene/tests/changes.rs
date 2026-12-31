// SPDX-License-Identifier: Apache-2.0

//! What a frame changed, as the scene states it: a scroll changes the
//! scrolled view's fragment alone, a row inserted above others the list's
//! and its own, and over generated edits the frame's changes are exactly
//! the fragments that differ from the frame's start, each node's revision
//! the frame it took its content in (the crate's page, "What changed").

mod common;

use std::collections::BTreeMap;

use atomos_display_scale::Scale;
use atomos_scene::{Area, Change, Colour, Fault, Fragment, Item, Layer, Node, Rectangle, Scene};
use proptest::collection;
use proptest::prelude::{Just, Strategy, any, prop_assert, prop_assert_eq, prop_oneof, proptest};

use common::{LIST, SCROLLED, list, list_window, row_fragment, row_node, scrolled_view};

/// The nodes `scene`'s open frame changed.
fn changed_nodes(scene: &Scene) -> Vec<Node> {
    scene.changes().map(|change| change.node).collect()
}

/// A fragment of one square `side` pixels wide, drawing `children` at
/// its corner.
fn square_drawing(side: u8, children: &[Node]) -> Fragment {
    let area = Area::sized(0, 0, side.into(), side.into()).expect("within a coordinate");
    let mut items = vec![Item::Rectangle(Rectangle {
        area,
        colour: Colour::straight(side, 0, 0, 255),
    })];
    let corner = i32::from(side);
    items.extend(
        children
            .iter()
            .map(|&child| Item::Node(child.at(corner, 0))),
    );
    Fragment::new(area, items).expect("a fragment")
}

/// Verifies: REQ-SCENE-15, REQ-SCENE-14. Technique: scenario, state-transition. Oracle: specification.
#[test]
fn a_scroll_changes_the_scrolled_view_s_fragment_alone() {
    let mut scene = list_window(200);
    scene.next_frame();
    let before = scene.fragment(SCROLLED).cloned();
    for scrolled in [1, 60, 6_000] {
        scene
            .insert(SCROLLED, scrolled_view(scrolled))
            .expect("the view scrolled");
        assert_eq!(changed_nodes(&scene), [SCROLLED], "scrolled by {scrolled}");
    }
    let change = scene.changes().next().expect("one change");
    assert_eq!(change.before, before.as_ref());
    assert_eq!(change.after, Some(&scrolled_view(6_000)));
    assert_eq!(scene.revision(SCROLLED), Some(1));
    assert_eq!(scene.revision(LIST), Some(0));
    assert_eq!(scene.revision(row_node(199)), Some(0));
    // Scrolled back within the frame: as it began, so no change.
    scene
        .insert(SCROLLED, scrolled_view(0))
        .expect("scrolled back");
    assert_eq!(changed_nodes(&scene), []);
    assert_eq!(scene.revision(SCROLLED), Some(0));
}

/// Verifies: REQ-SCENE-15, REQ-SCENE-14. Technique: scenario, state-transition. Oracle: specification.
#[test]
fn a_row_inserted_above_records_its_own_fragment_and_the_list_s() {
    let mut scene = list_window(200);
    scene.next_frame();
    let inserted = row_node(200);
    scene
        .insert(inserted, row_fragment(200))
        .expect("the new row");
    let rows: Vec<Node> = std::iter::once(inserted)
        .chain((0..200).map(row_node))
        .collect();
    scene
        .insert(LIST, list(&rows))
        .expect("the list drawn anew");
    let changes: Vec<Change<'_>> = scene.changes().collect();
    assert_eq!(changes.len(), 2);
    let recorded_again: Vec<Node> = changes
        .iter()
        .filter(|change| change.before.is_some() && change.after.is_some())
        .map(|change| change.node)
        .collect();
    assert_eq!(recorded_again, [LIST]);
    assert_eq!(
        changes
            .iter()
            .find(|change| change.before.is_none())
            .map(|change| change.node),
        Some(inserted)
    );
    assert!((0..200).all(|row| scene.revision(row_node(row)) == Some(0)));
    // The rows below are placed a row further down by the list alone.
    let list_items = scene.fragment(LIST).expect("the list").items();
    assert_eq!(list_items[3], Item::Node(row_node(0).at(0, 60)));
}

/// Verifies: REQ-SCENE-15. Technique: state-transition, decision-table. Oracle: specification.
#[test]
fn a_frame_states_each_kind_of_change_once_and_forgets_it_when_closed() {
    let mut scene = Scene::new(Scale::ONE, Node(0));
    assert_eq!((scene.frame(), scene.revision(Node(1))), (0, None));
    scene
        .insert(Node(1), square_drawing(1, &[]))
        .expect("node 1");
    scene
        .insert(Node(2), square_drawing(2, &[]))
        .expect("node 2");
    scene
        .insert(Node(3), square_drawing(3, &[]))
        .expect("node 3");
    scene
        .insert(Node(0), square_drawing(9, &[Node(1)]))
        .expect("the root");
    assert_eq!(changed_nodes(&scene), [Node(0), Node(1), Node(2), Node(3)]);
    scene.next_frame();
    assert_eq!((scene.frame(), changed_nodes(&scene)), (1, Vec::new()));
    // Equal to what it replaces: no change, and the revision kept.
    scene
        .insert(Node(1), square_drawing(1, &[]))
        .expect("node 1 again");
    // Changed, then changed again: the frame's first stays its before.
    scene
        .insert(Node(2), square_drawing(4, &[]))
        .expect("node 2 changed");
    scene
        .insert(Node(2), square_drawing(5, &[]))
        .expect("node 2 changed again");
    // Removed: what it was stays its before.
    assert_eq!(scene.remove(Node(3)), Ok(true));
    // Given a fragment and removed within the frame: no change.
    scene
        .insert(Node(7), square_drawing(7, &[]))
        .expect("node 7");
    assert_eq!(scene.remove(Node(7)), Ok(true));
    // Given a fragment it had none of as the frame began: a change.
    scene
        .insert(Node(8), square_drawing(8, &[]))
        .expect("node 8");
    let changes: Vec<(Node, Option<&Fragment>, Option<&Fragment>)> = scene
        .changes()
        .map(|change| (change.node, change.before, change.after))
        .collect();
    let (two, three, five, eight) = (
        square_drawing(2, &[]),
        square_drawing(3, &[]),
        square_drawing(5, &[]),
        square_drawing(8, &[]),
    );
    assert_eq!(
        changes,
        [
            (Node(2), Some(&two), Some(&five)),
            (Node(3), Some(&three), None),
            (Node(8), None, Some(&eight)),
        ]
    );
    assert_eq!(
        [0, 1, 2, 3, 8].map(|node| scene.revision(Node(node))),
        [Some(0), Some(0), Some(1), None, Some(1)]
    );
    // Changed and put back, removed and given its fragment back: no
    // change, and the revisions they began with.
    scene
        .insert(Node(2), square_drawing(2, &[]))
        .expect("node 2 put back");
    scene
        .insert(Node(3), square_drawing(3, &[]))
        .expect("node 3 put back");
    assert_eq!(changed_nodes(&scene), [Node(8)]);
    assert_eq!(
        [2, 3].map(|node| scene.revision(Node(node))),
        [Some(0), Some(0)]
    );
    scene.next_frame();
    scene.next_frame();
    assert_eq!((scene.frame(), changed_nodes(&scene)), (3, Vec::new()));
    assert_eq!(scene.revision(Node(8)), Some(1));
}

/// A scene's open frame as it says it: each change with its fragments
/// then and now, and every node's revision.
type History = (
    Vec<(Node, Option<Fragment>, Option<Fragment>)>,
    Vec<(Node, Option<u64>)>,
);

/// What `scene` says of its open frame.
fn history(scene: &Scene) -> History {
    let changes = scene
        .changes()
        .map(|change| (change.node, change.before.cloned(), change.after.cloned()))
        .collect();
    let revisions = scene
        .fragments()
        .map(|(node, _)| (node, scene.revision(node)))
        .collect();
    (changes, revisions)
}

/// Each kind of refusal, of an insertion and of a removal, leaves the open
/// frame's changes and every revision as they were.
///
/// Verifies: REQ-SCENE-15, REQ-SCENE-10. Technique: state-transition, decision-table. Oracle: specification.
#[test]
fn a_refused_edit_changes_nothing_of_the_frame() {
    let mut scene = Scene::new(Scale::ONE, Node(0));
    scene
        .insert(Node(1), square_drawing(1, &[]))
        .expect("node 1");
    scene
        .insert(Node(0), square_drawing(9, &[Node(1)]))
        .expect("the root");
    scene.next_frame();
    scene
        .insert(Node(1), square_drawing(3, &[]))
        .expect("node 1 changed");
    scene
        .insert(Node(2), square_drawing(2, &[]))
        .expect("node 2");
    let unit = Area::new(0, 0, 1, 1).expect("ordered");
    let layered = Fragment::new(
        unit,
        vec![Item::Layer(Layer {
            key: 4,
            area: unit,
            items: Vec::new(),
        })],
    )
    .expect("a layer");
    scene
        .insert(Node(3), layered.clone())
        .expect("node 3's layer");
    let kept = history(&scene);
    let refusals = [
        (Node(2), Node(1), Fault::DrawnTwice(Node(1))),
        (Node(2), Node(0), Fault::RootDrawn),
        (Node(2), Node(2), Fault::Cycle(Node(2))),
        (Node(2), Node(6), Fault::NoFragment(Node(6))),
    ];
    for (node, child, fault) in refusals {
        assert_eq!(scene.insert(node, square_drawing(2, &[child])), Err(fault));
        assert_eq!(history(&scene), kept, "{fault:?}");
    }
    assert_eq!(scene.insert(Node(5), layered), Err(Fault::LayerTwice(4)));
    assert_eq!(scene.remove(Node(1)), Err(Fault::StillDrawn(Node(1))));
    assert_eq!(scene.remove(Node(5)), Ok(false));
    assert_eq!(history(&scene), kept);
    assert_eq!(changed_nodes(&scene), [Node(1), Node(2), Node(3)]);
}

/// Verifies: REQ-SCENE-15, REQ-SCENE-9. Technique: partition. Oracle: specification.
#[test]
fn scenes_that_draw_the_same_are_equal_whatever_their_frames() {
    let mut drawn_at_once = Scene::new(Scale::ONE, Node(0));
    drawn_at_once
        .insert(Node(0), square_drawing(9, &[]))
        .expect("the root");
    let mut drawn_over_frames = Scene::new(Scale::ONE, Node(0));
    drawn_over_frames
        .insert(Node(0), square_drawing(4, &[]))
        .expect("the root");
    drawn_over_frames.next_frame();
    drawn_over_frames
        .insert(Node(0), square_drawing(9, &[]))
        .expect("the root drawn anew");
    assert_eq!(drawn_at_once, drawn_over_frames);
    assert_ne!(
        drawn_at_once.revision(Node(0)),
        drawn_over_frames.revision(Node(0))
    );
    let mut more = drawn_at_once.clone();
    more.insert(Node(1), square_drawing(1, &[]))
        .expect("one more");
    assert_ne!(drawn_at_once, more);
    assert_ne!(drawn_at_once, Scene::new(Scale::ONE, Node(1)));
    let larger = Scale::from_120ths(240).expect("from 1 to 4");
    let mut scaled = Scene::new(larger, Node(0));
    scaled
        .insert(Node(0), square_drawing(9, &[]))
        .expect("the root");
    assert_ne!(drawn_at_once, scaled);
}

/// One edit of a generated sequence.
#[derive(Debug, Clone)]
enum Edit {
    /// Node `node` given the look `look`, drawing `child` where some.
    Insert {
        node: u8,
        look: u8,
        child: Option<u8>,
    },
    /// Node `node`'s fragment removed.
    Remove { node: u8 },
    /// The frame closed.
    NextFrame,
}

/// Edits over seven nodes and three looks, so that a fragment is often
/// put back as it was, and refusals -- a cycle, a node drawn twice or
/// without a fragment, a node removed that is drawn -- come up.
fn edits() -> impl Strategy<Value = Vec<Edit>> {
    collection::vec(
        prop_oneof![
            6 => (any::<u8>(), any::<u8>(), any::<Option<u8>>()).prop_map(|(node, look, child)| {
                Edit::Insert {
                    node: node % 7,
                    look: look % 3 + 1,
                    child: child.map(|child| child % 7),
                }
            }),
            2 => any::<u8>().prop_map(|node| Edit::Remove { node: node % 7 }),
            1 => Just(Edit::NextFrame),
        ],
        0..48,
    )
}

/// Every node's fragment and revision, as the oracle keeps them.
fn snapshot(scene: &Scene) -> BTreeMap<Node, (Fragment, Option<u64>)> {
    scene
        .fragments()
        .map(|(node, fragment)| (node, (fragment.clone(), scene.revision(node))))
        .collect()
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// After every edit of a generated sequence, the open frame's changes
    /// are exactly what comparing every fragment with the frame's first
    /// finds -- the survey a renderer did before the scene said it, the
    /// oracle here alone --, each with its fragment then and now; a node
    /// the frame changed has the frame as its revision, every other the
    /// one it had.
    ///
    /// Verifies: REQ-SCENE-15. Technique: property, differential, state-transition. Oracle: reference.
    #[test]
    fn the_frame_s_changes_are_the_fragments_that_differ_from_its_start(edits in edits()) {
        let mut scene = Scene::new(Scale::ONE, Node(0));
        let mut start = snapshot(&scene);
        for edit in edits {
            match edit {
                Edit::Insert { node, look, child } => {
                    let children: Vec<Node> = child.map(|child| Node(child.into())).into_iter().collect();
                    let _refused_or_not = scene.insert(Node(node.into()), square_drawing(look, &children));
                }
                Edit::Remove { node } => {
                    let _refused_or_not = scene.remove(Node(node.into()));
                }
                Edit::NextFrame => {
                    scene.next_frame();
                    start = snapshot(&scene);
                }
            }
            let now = snapshot(&scene);
            let surveyed: Vec<(Node, Option<&Fragment>, Option<&Fragment>)> = start
                .keys()
                .chain(now.keys())
                .collect::<std::collections::BTreeSet<_>>()
                .into_iter()
                .map(|node| (*node, start.get(node).map(|kept| &kept.0), now.get(node).map(|kept| &kept.0)))
                .filter(|(_, before, after)| before != after)
                .collect();
            let stated: Vec<(Node, Option<&Fragment>, Option<&Fragment>)> = scene
                .changes()
                .map(|change| (change.node, change.before, change.after))
                .collect();
            prop_assert_eq!(&stated, &surveyed);
            for (node, (_, revision)) in &now {
                let expected = if stated.iter().any(|&(changed, ..)| changed == *node) {
                    Some(scene.frame())
                } else {
                    start.get(node).and_then(|kept| kept.1)
                };
                prop_assert_eq!(*revision, expected, "node {}", node.0);
            }
            prop_assert!(stated.iter().all(|(_, before, after)| before != after));
        }
    }
}
