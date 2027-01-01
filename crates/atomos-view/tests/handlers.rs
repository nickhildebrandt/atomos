// SPDX-License-Identifier: Apache-2.0

//! Handlers and the flush order (frameworks §7 rule 3, the brief's item 4):
//! state is written in handlers alone, batched into one flush a turn, which
//! runs the derived values, then the views, parents first, then the
//! effects.

mod common;

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use atomos_view::{Checking, Element, Error, NodeElement, Runtime, StateContext};

use common::kinds::{Column, Label, Text};
use common::line_of;

thread_local! {
    /// What ran, in order: the tests' own record, which a view writes to
    /// because the runtime cannot see it.
    static RAN: RefCell<Vec<&'static str>> = const { RefCell::new(Vec::new()) };
}

/// Notes that `step` ran.
fn note(step: &'static str) {
    RAN.with_borrow_mut(|ran| ran.push(step));
}

/// What ran since the last call.
fn ran() -> Vec<&'static str> {
    RAN.with_borrow_mut(std::mem::take)
}

/// A count and a heading.
struct Tally {
    count: u32,
    heading: String,
}

/// The heading over a child scope that shows the count.
fn parent(view: &mut StateContext<'_, Tally>) -> NodeElement {
    note("parent");
    let heading = view.select(|tally: &Tally| {
        note("selection");
        tally.heading.clone()
    });
    NodeElement::new(Column)
        .child(NodeElement::new(Label).set(Text, heading))
        .child(view.scope((), child))
}

/// The count.
fn child(view: &mut StateContext<'_, Tally>) -> NodeElement {
    note("child");
    let count = view.select(|tally: &Tally| tally.count);
    NodeElement::new(Label).set(Text, count.to_string())
}

/// A runtime showing the parent, each view function run once so that the
/// record shows each run once.
fn tallied() -> Runtime<Tally> {
    let mut runtime = Runtime::new(|_| Tally {
        count: 0,
        heading: "count".to_owned(),
    })
    .checking(Checking::Once);
    runtime.mount((), parent).expect("nothing is refused");
    ran();
    runtime
}

/// Verifies: R4.3. Technique: scenario. Oracle: specification.
#[test]
fn a_flush_runs_the_handlers_then_per_scope_its_derived_values_and_its_view_then_the_effects() {
    let mut runtime = tallied();
    runtime
        .handle(|tally| {
            note("handler");
            tally.heading.push('s');
            tally.effect(|effect| {
                note("effect");
                assert_eq!(effect.state().heading, "counts");
                Ok(())
            });
        })
        .expect("nothing is refused");
    assert_eq!(ran(), ["handler"]);
    runtime.flush().expect("nothing is refused");
    // The parent's selection is judged and the parent runs; only then is
    // the child's selection judged, against the state the parent saw, and
    // the child, its selection unchanged, is skipped; the effect comes last.
    assert_eq!(ran(), ["selection", "parent", "selection", "effect"]);
}

/// Verifies: R4.3. Technique: scenario. Oracle: specification.
#[test]
fn a_parent_and_its_child_both_changed_run_parent_first_and_each_once() {
    let mut runtime = tallied();
    runtime
        .handle(|tally| tally.count += 1)
        .expect("nothing is refused");
    runtime
        .handle(|tally| tally.heading.push('s'))
        .expect("nothing is refused");
    let flushed = runtime.flush().expect("nothing is refused");
    assert_eq!(ran(), ["selection", "parent", "selection", "child"]);
    assert_eq!(flushed.reruns.len(), 2);
    assert!(
        flushed.reruns[0].view.ends_with("::parent") && flushed.reruns[1].view.ends_with("::child")
    );
    assert_eq!(flushed.counts.skipped, 0);
}

/// Verifies: R4.3. Technique: partition. Oracle: specification.
#[test]
fn the_writes_of_many_handlers_are_flushed_once() {
    let mut runtime = tallied();
    for _ in 0..3 {
        runtime
            .handle(|tally| tally.count += 1)
            .expect("nothing is refused");
    }
    let flushed = runtime.flush().expect("nothing is refused");
    assert_eq!((flushed.reruns.len(), flushed.counts.layout), (1, 1));
    assert_eq!(
        runtime.flush().expect("nothing is refused").counts,
        atomos_view::Counts::default()
    );
}

/// Verifies: R4.3. Technique: partition. Oracle: specification.
#[test]
fn effects_run_once_in_the_order_they_were_left() {
    let mut runtime = tallied();
    let order = Rc::new(RefCell::new(Vec::new()));
    for step in 0..3 {
        let order = Rc::clone(&order);
        runtime
            .handle(move |tally| {
                tally.effect(move |_| {
                    order.borrow_mut().push(step);
                    Ok(())
                });
            })
            .expect("nothing is refused");
    }
    runtime.flush().expect("nothing is refused");
    runtime.flush().expect("nothing is refused");
    assert_eq!(*order.borrow(), [0, 1, 2]);
}

/// A table of rows, each row a scope that selects its entry by its index.
struct Sheet {
    rows: Vec<String>,
    /// Whether the rows are shown first or after a heading.
    headed: bool,
}

/// The rows, each a scope given its index.
fn sheet(view: &mut StateContext<'_, Sheet>) -> NodeElement {
    let count = view.select(|sheet: &Sheet| sheet.rows.len());
    NodeElement::new(Column).keyed(
        (0..count)
            .zip(0_u64..)
            .map(|(index, key)| (key, view.scope(index, entry))),
    )
}

/// A row: its entry selected by the index its props give, which panics
/// for an index past the rows' end.
fn entry(view: &mut StateContext<'_, Sheet, usize>) -> NodeElement {
    let index = *view.props();
    let text = view.select(move |sheet: &Sheet| sheet.rows[index].clone());
    NodeElement::new(Label).set(Text, text)
}

/// Verifies: R4.3. Technique: scenario. Oracle: specification.
#[test]
fn a_row_its_parent_removes_has_nothing_of_it_computed_after_its_entry_is_gone() {
    let mut runtime = Runtime::new(|_| Sheet {
        rows: vec!["ada".to_owned(), "grace".to_owned()],
        headed: false,
    })
    .checking(Checking::Twice);
    runtime.mount((), sheet).expect("nothing is refused");
    runtime
        .handle(|sheet| {
            sheet.rows.pop();
        })
        .expect("nothing is refused");
    let flushed = runtime.flush().expect("the removed row selects nothing");
    assert_eq!(flushed.reruns.len(), 1);
    assert!(flushed.reruns[0].view.ends_with("::sheet"));
    assert_eq!(runtime.nodes(), 2);
}

/// The rows below an optional heading, the heading's scope before them.
fn headed(view: &mut StateContext<'_, Sheet>) -> Element {
    let headed = view.select(|sheet: &Sheet| sheet.headed);
    if headed {
        NodeElement::new(Column)
            .child(view.scope((), heading))
            .child(view.scope((), sheet))
            .into()
    } else {
        NodeElement::new(Column)
            .child(view.scope((), sheet))
            .child(view.scope((), heading))
            .into()
    }
}

/// The count of rows.
fn heading(view: &mut StateContext<'_, Sheet>) -> NodeElement {
    let count = view.select(|sheet: &Sheet| sheet.rows.len());
    NodeElement::new(Label).set(Text, count.to_string())
}

/// Verifies: R4.3. Technique: scenario. Oracle: specification.
#[test]
fn scopes_are_judged_parents_first_whatever_their_places_among_the_scopes() {
    let mut runtime = Runtime::new(|_| Sheet {
        rows: vec!["ada".to_owned()],
        headed: true,
    })
    .checking(Checking::Once);
    // The heading and the table, made again in the other order: the table
    // takes a place the old row left, and its row one before it, so that a
    // row's place among the scopes comes before its table's.
    runtime.mount((), headed).expect("nothing is refused");
    runtime
        .handle(|sheet| sheet.headed = false)
        .expect("nothing is refused");
    runtime.flush().expect("nothing is refused");
    runtime
        .handle(|sheet| {
            sheet.rows[0] = "grace".to_owned();
            sheet.rows.push("hedy".to_owned());
        })
        .expect("nothing is refused");
    let flushed = runtime.flush().expect("nothing is refused");
    let views: Vec<&str> = flushed
        .reruns
        .iter()
        .map(|rerun| rerun.view.rsplit("::").next().unwrap_or_default())
        .collect();
    assert_eq!(views, ["sheet", "entry", "entry", "heading"]);
}

/// A state a view can change around its types, through a cell.
struct Sneaky {
    seen: Cell<u32>,
}

/// Counts its own runs into the state it selects from: a write in a view.
fn counting(view: &mut StateContext<'_, Sneaky>) -> NodeElement {
    let seen = view.select(|sneaky: &Sneaky| sneaky.seen.get());
    view.state().seen.set(seen + 1);
    NodeElement::new(Label)
}

/// Verifies: R4.3. Technique: partition. Oracle: specification.
#[test]
fn a_view_that_writes_the_state_it_selected_is_refused_with_its_name_and_the_place() {
    let mut runtime = Runtime::new(|_| Sneaky { seen: Cell::new(0) }).checking(Checking::Twice);
    let refusal = runtime.mount((), counting).expect_err("the view writes");
    let expected = line_of(include_str!("handlers.rs"), "let seen = view.select");
    assert!(
        matches!(
            refusal,
            Error::Written { view, at }
                if view.ends_with("handlers::counting")
                    && (at.file(), Some(at.line())) == (file!(), expected)
        ),
        "{refusal:?}"
    );
}
