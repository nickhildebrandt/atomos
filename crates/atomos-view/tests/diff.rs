// SPDX-License-Identifier: Apache-2.0

//! The keyed difference (frameworks §7 rules 7 and 9): only changed
//! properties written, each tagged with its phase; children compared by key
//! or by place; a key kept with its node however the list moves, the fewest
//! moves made, a key given twice refused.
//!
//! Each test describes the tree it shows as a [`Shape`], which one view
//! function, [`built`], makes through its context: a node is made only in a
//! view.

mod common;

use atomos_view::{
    Change, Element, Error, Key, Node, NodeId, Phase, PropertyId, Runtime, ViewContext, scope,
};
use proptest::prelude::{Just, Strategy, prop, proptest};

use common::kinds::{Button, Column, Emphasis, Label, Opacity, Text};
use common::mirror::{Mirror, Picture, picture};

/// What kind of node a shape is.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Part {
    Column,
    Label,
    Button,
}

/// A tree to show, as a test writes it: the props of [`built`].
#[derive(Debug, Clone, PartialEq)]
struct Shape {
    part: Part,
    key: Option<Key>,
    text: Option<String>,
    emphasis: Option<bool>,
    opacity: Option<f64>,
    children: Vec<Shape>,
}

impl Shape {
    /// A node of `part` and nothing else.
    fn of(part: Part) -> Self {
        Self {
            part,
            key: None,
            text: None,
            emphasis: None,
            opacity: None,
            children: Vec::new(),
        }
    }

    /// A label saying `text`.
    fn label(text: &str) -> Self {
        Self {
            text: Some(text.to_owned()),
            ..Self::of(Part::Label)
        }
    }

    /// The shape told apart by `key`.
    fn keyed(self, key: impl Into<Key>) -> Self {
        Self {
            key: Some(key.into()),
            ..self
        }
    }

    /// The shape with `children`.
    fn holding(self, children: Vec<Shape>) -> Self {
        Self { children, ..self }
    }
}

/// The nodes of `shape`, made through `view`.
fn build(view: &ViewContext<'_, (), Shape>, shape: &Shape) -> Node<()> {
    let node = match shape.part {
        Part::Column => view.node(Column),
        Part::Label => view.node(Label),
        Part::Button => view.node(Button),
    };
    let node = match &shape.text {
        Some(text) => node.set(Text, text.clone()),
        None => node,
    };
    let node = match shape.emphasis {
        Some(emphasis) => node.set(Emphasis, emphasis),
        None => node,
    };
    let node = match shape.opacity {
        Some(opacity) => node.set(Opacity, opacity),
        None => node,
    };
    let node = match &shape.key {
        Some(key) => node.key(key.clone()),
        None => node,
    };
    shape
        .children
        .iter()
        .fold(node, |node, child| node.child(build(view, child)))
}

/// Shows the shape its props give.
fn built(view: &mut ViewContext<'_, (), Shape>) -> Node<()> {
    let shape = view.props();
    build(view, shape)
}

/// The root element that shows `shape`.
fn root(shape: Shape) -> Element<()> {
    scope(shape, built)
}

/// A column of labels, each keyed by its number and saying it.
fn column(keys: &[u64]) -> Shape {
    let labels = keys
        .iter()
        .map(|key| Shape::label(&key.to_string()).keyed(*key));
    Shape::of(Part::Column).holding(labels.collect())
}

/// The picture of [`column`].
fn column_picture(keys: &[u64]) -> Picture {
    let labels = keys
        .iter()
        .map(|key| picture("label", &[("text", key.to_string().into())], Vec::new()));
    picture("column", &[], labels.collect())
}

/// A runtime showing `shape`, and its tree.
fn mounted(shape: Shape) -> (Runtime<()>, Mirror) {
    let mut runtime = Runtime::new(|_| ());
    let mut mirror = Mirror::default();
    mirror.apply(
        &runtime
            .mount(root(shape))
            .expect("nothing is refused")
            .changes,
    );
    (runtime, mirror)
}

/// The changes that show `shape` in place of what `runtime` shows, applied
/// to `mirror`.
fn show(runtime: &mut Runtime<()>, mirror: &mut Mirror, shape: Shape) -> Vec<Change> {
    let changes = runtime
        .mount(root(shape))
        .expect("nothing is refused")
        .changes;
    mirror.apply(&changes);
    changes
}

/// How many changes of `changes` are moves.
fn moves(changes: &[Change]) -> usize {
    changes
        .iter()
        .filter(|change| matches!(change, Change::Move { .. }))
        .count()
}

/// The length of the longest strictly increasing run of `sequence`, by the
/// quadratic count of every run's end.
fn longest_increasing(sequence: &[usize]) -> usize {
    let mut ending: Vec<usize> = Vec::with_capacity(sequence.len());
    for (place, value) in sequence.iter().enumerate() {
        let longest = (0..place)
            .filter(|before| sequence[*before] < *value)
            .map(|before| ending[before])
            .max();
        ending.push(longest.unwrap_or(0) + 1);
    }
    ending.into_iter().max().unwrap_or(0)
}

/// Verifies: R4.3. Technique: partition. Oracle: specification.
#[test]
fn a_changed_property_is_set_tagged_with_its_phase_and_nothing_else_is_written() {
    let label = |text: &str, emphasis: bool| Shape {
        emphasis: Some(emphasis),
        opacity: Some(1.0),
        ..Shape::label(text)
    };
    let (mut runtime, mut mirror) = mounted(label("one", false));
    let node = mirror.root().expect("a root is shown");
    let changes = show(&mut runtime, &mut mirror, label("one", true));
    assert_eq!(
        changes,
        [Change::Set {
            node,
            property: PropertyId::of::<Emphasis>(),
            value: true.into()
        }]
    );
    assert_eq!(changes[0].phase(), Phase::Paint);
    let flushed = runtime
        .mount(root(label("two", true)))
        .expect("nothing is refused");
    assert_eq!(
        (
            flushed.counts.layout,
            flushed.counts.paint,
            flushed.counts.structure
        ),
        (1, 0, 0)
    );
    assert_eq!(
        show(&mut runtime, &mut mirror, label("two", true)),
        Vec::<Change>::new()
    );
}

/// Verifies: R4.3. Technique: partition. Oracle: specification.
#[test]
fn a_property_given_no_longer_is_unset() {
    let (mut runtime, mut mirror) = mounted(Shape {
        emphasis: Some(true),
        ..Shape::label("one")
    });
    let node = mirror.root().expect("a root is shown");
    let changes = show(&mut runtime, &mut mirror, Shape::label("one"));
    assert_eq!(
        changes,
        [Change::Unset {
            node,
            property: PropertyId::of::<Emphasis>()
        }]
    );
    assert_eq!(
        mirror.picture(),
        Some(picture(
            "label",
            &[("text", "one".to_owned().into())],
            Vec::new()
        ))
    );
}

/// Verifies: R4.3. Technique: partition. Oracle: specification.
#[test]
fn children_without_keys_are_the_same_children_by_their_place() {
    let labels = |texts: &[&str]| {
        Shape::of(Part::Column).holding(texts.iter().map(|text| Shape::label(text)).collect())
    };
    let (mut runtime, mut mirror) = mounted(labels(&["a", "b", "c"]));
    let before = mirror.children(&mirror.root().expect("a root is shown"));
    let changes = show(&mut runtime, &mut mirror, labels(&["b", "c"]));
    let after = mirror.children(&mirror.root().expect("a root is shown"));
    // By place, the first two keep their nodes and take the new texts; the
    // third goes.
    assert_eq!(after, before[..2]);
    assert_eq!(
        changes
            .iter()
            .filter(|change| change.phase() == Phase::Layout)
            .count(),
        2
    );
    assert!(changes.contains(&Change::Remove {
        node: before[2].clone()
    }));
}

/// Verifies: R4.3. Technique: partition. Oracle: specification.
#[test]
fn a_keyed_child_keeps_its_node_wherever_the_list_moves_it() {
    let (mut runtime, mut mirror) = mounted(column(&[1, 2, 3, 4]));
    let before = mirror.children(&mirror.root().expect("a root is shown"));
    let changes = show(&mut runtime, &mut mirror, column(&[4, 1, 2, 3]));
    let after = mirror.children(&mirror.root().expect("a root is shown"));
    assert_eq!(
        after,
        [&before[3], &before[0], &before[1], &before[2]].map(NodeId::clone)
    );
    let root = mirror.root().expect("a root is shown");
    assert_eq!(
        changes,
        [Change::Move {
            parent: root,
            node: before[3].clone(),
            before: Some(before[0].clone())
        }]
    );
    assert_eq!(mirror.picture(), Some(column_picture(&[4, 1, 2, 3])));
}

/// Verifies: R4.3. Technique: boundary. Oracle: specification.
#[test]
fn a_reversed_list_moves_every_child_but_one() {
    let (mut runtime, mut mirror) = mounted(column(&[1, 2, 3, 4, 5]));
    let changes = show(&mut runtime, &mut mirror, column(&[5, 4, 3, 2, 1]));
    assert_eq!((moves(&changes), changes.len()), (4, 4));
    assert_eq!(mirror.picture(), Some(column_picture(&[5, 4, 3, 2, 1])));
}

/// Verifies: R4.3. Technique: partition. Oracle: specification.
#[test]
fn a_child_whose_kind_changes_under_its_key_is_made_new_in_its_place() {
    let (mut runtime, mut mirror) = mounted(column(&[1, 2]));
    let before = mirror.children(&mirror.root().expect("a root is shown"));
    let changes = show(&mut runtime, &mut mirror, mixed(&[1, 2], &[true, false]));
    let after = mirror.children(&mirror.root().expect("a root is shown"));
    assert_ne!(after[0], before[0]);
    assert_eq!(after[1], before[1]);
    assert!(changes.contains(&Change::Remove {
        node: before[0].clone()
    }));
    assert_eq!(runtime.nodes(), mirror.len());
}

/// A column of children keyed by their numbers: a button where `buttons`
/// says so, else a label saying its number.
fn mixed(keys: &[u64], buttons: &[bool]) -> Shape {
    let children = keys.iter().zip(buttons).map(|(key, button)| {
        let child = if *button {
            Shape::of(Part::Button)
        } else {
            Shape::label(&key.to_string())
        };
        child.keyed(*key)
    });
    Shape::of(Part::Column).holding(children.collect())
}

/// The picture of [`mixed`].
fn mixed_picture(keys: &[u64], buttons: &[bool]) -> Picture {
    let children = keys.iter().zip(buttons).map(|(key, button)| {
        if *button {
            picture("button", &[], Vec::new())
        } else {
            picture("label", &[("text", key.to_string().into())], Vec::new())
        }
    });
    picture("column", &[], children.collect())
}

/// Verifies: R4.3. Technique: partition. Oracle: specification.
#[test]
fn a_child_made_new_for_its_kind_neither_moves_nor_holds_a_kept_child_in_place() {
    let (mut runtime, mut mirror) = mounted(column(&[1, 2, 3]));
    let before = mirror.children(&mirror.root().expect("a root is shown"));
    // The third first, the first a button now: the third stays where it is,
    // the button is made after it, and nothing moves.
    let changes = show(&mut runtime, &mut mirror, mixed(&[3, 1], &[false, true]));
    let after = mirror.children(&mirror.root().expect("a root is shown"));
    assert_eq!(moves(&changes), 0);
    assert_eq!(after[0], before[2]);
    assert_eq!(
        changes.first(),
        Some(&Change::Remove {
            node: before[1].clone()
        })
    );
    assert_eq!(
        changes.last(),
        Some(&Change::Remove {
            node: before[0].clone()
        })
    );
    assert_eq!(
        mirror.picture(),
        Some(mixed_picture(&[3, 1], &[false, true]))
    );
}

/// Verifies: R4.3. Technique: partition. Oracle: specification.
#[test]
fn a_root_whose_key_changes_is_made_new_and_one_whose_key_stays_is_kept() {
    let keyed = |key: &'static str, text: &str| Shape::label(text).keyed(key);
    let (mut runtime, mut mirror) = mounted(keyed("notes.txt", "one"));
    let first = mirror.root().expect("a root is shown");
    let changes = show(&mut runtime, &mut mirror, keyed("notes.txt", "two"));
    assert_eq!((changes.len(), mirror.root()), (1, Some(first.clone())));
    let changes = show(&mut runtime, &mut mirror, keyed("todo.txt", "two"));
    let second = mirror.root().expect("a root is shown");
    assert_ne!(second, first);
    assert_eq!(changes.last(), Some(&Change::Remove { node: first }));
    assert_eq!(runtime.nodes(), 1);
}

/// Verifies: R4.3. Technique: partition. Oracle: specification.
#[test]
fn a_key_given_twice_among_siblings_is_refused_with_the_view_and_the_key() {
    let mut runtime = Runtime::new(|_| ());
    let refusal = runtime
        .mount(root(column(&[1, 2, 1])))
        .expect_err("two children share a key");
    assert!(
        matches!(&refusal, Error::Duplicated { view, key } if view.ends_with("diff::built") && *key == Key::from(1_u64)),
        "{refusal:?}"
    );
    let (mut runtime, _) = mounted(column(&[1, 2]));
    let twins = Shape::of(Part::Column).holding(vec![
        Shape::of(Part::Label).keyed("a"),
        Shape::of(Part::Label).keyed("a"),
    ]);
    let nested = Shape::of(Part::Column)
        .holding(vec![Shape::of(Part::Column).holding(vec![twins])])
        .keyed(1_u64);
    let refusal = runtime
        .mount(root(Shape::of(Part::Column).holding(vec![nested])))
        .expect_err("two grandchildren share a key");
    assert!(
        matches!(&refusal, Error::Duplicated { view, key } if view.ends_with("diff::built") && *key == Key::from("a")),
        "{refusal:?}"
    );
}

/// Keys of a list: distinct numbers, in any order.
fn keys() -> impl Strategy<Value = Vec<u64>> {
    prop::collection::hash_set(0_u64..40, 0..24)
        .prop_map(|keys| keys.into_iter().collect::<Vec<u64>>())
        .prop_shuffle()
}

/// A list of keys, and a permutation of it.
fn permutation() -> impl Strategy<Value = (Vec<u64>, Vec<u64>)> {
    keys().prop_flat_map(|keys| (Just(keys.clone()), Just(keys).prop_shuffle()))
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: R4.3. Technique: property. Oracle: invariant.
    #[test]
    fn the_changes_turn_the_old_list_into_the_new(old in keys(), new in keys()) {
        let (mut runtime, mut mirror) = mounted(column(&old));
        let before: Vec<NodeId> = mirror.children(&mirror.root().expect("a root is shown"));
        show(&mut runtime, &mut mirror, column(&new));
        proptest::prop_assert_eq!(mirror.picture(), Some(column_picture(&new)));
        proptest::prop_assert_eq!(runtime.nodes(), mirror.len());
        // Every key in both lists kept its node.
        let after = mirror.children(&mirror.root().expect("a root is shown"));
        for (place, key) in new.iter().enumerate() {
            if let Some(old_place) = old.iter().position(|old| old == key) {
                proptest::prop_assert_eq!(&after[place], &before[old_place]);
            }
        }
    }

    /// Verifies: R4.3. Technique: property. Oracle: invariant.
    #[test]
    fn a_permutation_moves_exactly_the_children_outside_a_longest_increasing_run((old, new) in permutation()) {
        let (mut runtime, mut mirror) = mounted(column(&old));
        let changes = show(&mut runtime, &mut mirror, column(&new));
        let places: Vec<usize> = new.iter().filter_map(|key| old.iter().position(|old| old == key)).collect();
        proptest::prop_assert_eq!(moves(&changes), new.len() - longest_increasing(&places));
        proptest::prop_assert_eq!(changes.len(), moves(&changes));
        proptest::prop_assert_eq!(mirror.picture(), Some(column_picture(&new)));
    }

    /// Verifies: R4.3. Technique: property. Oracle: invariant.
    #[test]
    fn a_permutation_that_changes_kinds_moves_only_kept_children_outside_a_longest_run(
        (old, new) in permutation(),
        buttons in prop::collection::vec(proptest::bool::ANY, 24),
    ) {
        let buttons = &buttons[..new.len()];
        let (mut runtime, mut mirror) = mounted(column(&old));
        let changes = show(&mut runtime, &mut mirror, mixed(&new, buttons));
        // Only the children still labels keep their nodes; a button is made
        // new where it stands and moves nothing.
        let places: Vec<usize> = new
            .iter()
            .zip(buttons)
            .filter(|(_, button)| !**button)
            .filter_map(|(key, _)| old.iter().position(|old| old == key))
            .collect();
        proptest::prop_assert_eq!(moves(&changes), places.len() - longest_increasing(&places));
        proptest::prop_assert_eq!(mirror.picture(), Some(mixed_picture(&new, buttons)));
        proptest::prop_assert_eq!(runtime.nodes(), mirror.len());
    }
}
