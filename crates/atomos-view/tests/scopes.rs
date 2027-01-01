// SPDX-License-Identifier: Apache-2.0

//! Scopes (frameworks §7 rule 6): a child scope whose props are equal is
//! skipped with its whole subtree, one whose props changed runs within its
//! parent's run, and a scope's output may change kind, or be another scope.

mod common;

use atomos_view::{Cause, Change, Element, NodeElement, Runtime, StateContext};

use common::kinds::{Button, Column, Label, Text};
use common::mirror::{Mirror, picture};

/// Rows of numbers, a selected one, and whether a row shows as a button.
struct Table {
    rows: Vec<u32>,
    selected: Option<u32>,
    buttons: bool,
}

/// The table: a row scope for each row, its props the row's number and
/// whether it is selected.
fn table(view: &mut StateContext<'_, Table>) -> NodeElement {
    let rows = view.select(|table: &Table| table.rows.clone());
    let selected = view.select(|table: &Table| table.selected);
    NodeElement::new(Column).keyed(
        rows.into_iter()
            .map(|row| (row, view.scope((row, selected == Some(row)), self::row))),
    )
}

/// A row: a label, or a button where the table says so, with a child
/// label.
fn row(view: &mut StateContext<'_, Table, (u32, bool)>) -> Element {
    let (number, selected) = *view.props();
    let buttons = view.select(|table: &Table| table.buttons);
    let text = if selected {
        format!("[{number}]")
    } else {
        number.to_string()
    };
    if buttons {
        NodeElement::new(Button).set(Text, text).into()
    } else {
        NodeElement::new(Label)
            .set(Text, text)
            .child(NodeElement::new(Label).set(Text, "detail".to_owned()))
            .into()
    }
}

/// The table shown, and its tree.
fn shown(rows: &[u32]) -> (Runtime<Table>, Mirror) {
    let rows = rows.to_vec();
    let mut runtime = Runtime::new(move |_| Table {
        rows,
        selected: None,
        buttons: false,
    });
    let mut mirror = Mirror::default();
    mirror.apply(
        &runtime
            .mount((), table)
            .expect("nothing is refused")
            .changes,
    );
    (runtime, mirror)
}

/// Verifies: R4.3. Technique: partition. Oracle: specification.
#[test]
fn a_child_scope_with_equal_props_is_skipped_with_its_whole_subtree() {
    let (mut runtime, mut mirror) = shown(&[1, 2, 3, 4]);
    runtime
        .handle(|table| table.selected = Some(3))
        .expect("nothing is refused");
    let flushed = runtime.flush().expect("nothing is refused");
    mirror.apply(&flushed.changes);
    assert_eq!((flushed.counts.ran, flushed.counts.skipped), (2, 3));
    assert!(matches!(flushed.reruns[1].cause, Cause::Props));
    assert_eq!(flushed.changes.len(), 1);
    let third = &mirror.picture().expect("a root is shown").children[2];
    assert_eq!(third.properties, [("text", "[3]".to_owned().into())]);
}

/// Verifies: R4.3. Technique: state-transition. Oracle: specification.
#[test]
fn a_scope_whose_output_changes_kind_puts_its_new_node_where_the_old_one_was() {
    let (mut runtime, mut mirror) = shown(&[1, 2]);
    let before = mirror.children(&mirror.root().expect("a root is shown"));
    runtime
        .handle(|table| table.buttons = true)
        .expect("nothing is refused");
    let flushed = runtime.flush().expect("nothing is refused");
    mirror.apply(&flushed.changes);
    let root = mirror.root().expect("a root is shown");
    let after = mirror.children(&root);
    assert!(after.iter().all(|node| !before.contains(node)));
    let expected = picture(
        "column",
        &[],
        vec![
            picture("button", &[("text", "1".to_owned().into())], Vec::new()),
            picture("button", &[("text", "2".to_owned().into())], Vec::new()),
        ],
    );
    assert_eq!(mirror.picture(), Some(expected));
    assert!(flushed.changes.contains(&Change::Insert {
        parent: root,
        node: after[0].clone(),
        before: Some(before[0].clone())
    }));
    assert_eq!(runtime.nodes(), mirror.len());
}

/// Two levels of scopes, the outer giving its output to the inner.
struct Nested {
    inner: bool,
    text: String,
}

/// Hands its output to a scope, which shows the text.
fn outer(view: &mut StateContext<'_, Nested>) -> Element {
    let inner = view.select(|nested: &Nested| nested.inner);
    if inner {
        view.scope((), self::inner)
    } else {
        NodeElement::new(Button).into()
    }
}

/// Shows the text, as a label or, where it is empty, a button.
fn inner(view: &mut StateContext<'_, Nested>) -> NodeElement {
    let text = view.select(|nested: &Nested| nested.text.clone());
    if text.is_empty() {
        NodeElement::new(Button)
    } else {
        NodeElement::new(Label).set(Text, text)
    }
}

/// A column around the outer scope.
fn around(view: &mut StateContext<'_, Nested>) -> NodeElement {
    NodeElement::new(Column).child(view.scope((), outer))
}

/// Verifies: R4.3. Technique: state-transition. Oracle: specification.
#[test]
fn a_scope_whose_output_is_another_scope_shows_that_scope_s_node_wherever_it_goes() {
    let mut runtime = Runtime::new(|_| Nested {
        inner: true,
        text: "one".to_owned(),
    });
    let mut mirror = Mirror::default();
    let shown = runtime.mount((), around).expect("nothing is refused");
    mirror.apply(&shown.changes);
    let column = mirror.root().expect("a root is shown");
    // The inner scope's output changes kind: the column holds its new node.
    runtime
        .handle(|nested| nested.text.clear())
        .expect("nothing is refused");
    mirror.apply(&runtime.flush().expect("nothing is refused").changes);
    assert_eq!(
        mirror.picture_of(&column).children,
        [picture("button", &[], Vec::new())]
    );
    // And back to a label: each new node of the inner scope is the column's
    // child, the outer scope's node with it.
    runtime
        .handle(|nested| nested.text.push('2'))
        .expect("nothing is refused");
    mirror.apply(&runtime.flush().expect("nothing is refused").changes);
    let label = picture("label", &[("text", "2".to_owned().into())], Vec::new());
    assert_eq!(mirror.picture_of(&column).children, [label]);
    // The outer scope gives up the inner: the inner scope runs no more.
    runtime
        .handle(|nested| nested.inner = false)
        .expect("nothing is refused");
    mirror.apply(&runtime.flush().expect("nothing is refused").changes);
    runtime
        .handle(|nested| nested.text.push('3'))
        .expect("nothing is refused");
    let flushed = runtime.flush().expect("nothing is refused");
    assert!(flushed.reruns.is_empty() && flushed.changes.is_empty());
    assert_eq!(
        mirror.picture_of(&column).children,
        [picture("button", &[], Vec::new())]
    );
    assert_eq!(runtime.nodes(), mirror.len());
}

/// Verifies: R4.3. Technique: state-transition. Oracle: specification.
#[test]
fn the_root_scope_whose_output_changes_kind_gives_the_tree_a_new_root() {
    let mut runtime = Runtime::new(|_| Nested {
        inner: true,
        text: "one".to_owned(),
    });
    let mut mirror = Mirror::default();
    mirror.apply(
        &runtime
            .mount((), outer)
            .expect("nothing is refused")
            .changes,
    );
    let first = mirror.root();
    runtime
        .handle(|nested| nested.text.clear())
        .expect("nothing is refused");
    let flushed = runtime.flush().expect("nothing is refused");
    mirror.apply(&flushed.changes);
    assert!(matches!(
        flushed.changes.as_slice(),
        [
            Change::Create { .. },
            Change::Root { .. },
            Change::Remove { .. }
        ]
    ));
    assert_ne!(mirror.root(), first);
    assert_eq!(mirror.picture(), Some(picture("button", &[], Vec::new())));
}

/// Verifies: R4.3. Technique: partition. Oracle: specification.
#[test]
fn a_row_taken_out_of_the_list_is_run_no_more_and_its_nodes_go() {
    let (mut runtime, mut mirror) = shown(&[1, 2, 3]);
    runtime
        .handle(|table| table.rows.retain(|row| *row != 2))
        .expect("nothing is refused");
    mirror.apply(&runtime.flush().expect("nothing is refused").changes);
    runtime
        .handle(|table| table.buttons = true)
        .expect("nothing is refused");
    let flushed = runtime.flush().expect("nothing is refused");
    mirror.apply(&flushed.changes);
    assert_eq!(flushed.counts.ran, 2);
    assert_eq!(runtime.nodes(), mirror.len());
    assert_eq!(mirror.len(), 3);
}
