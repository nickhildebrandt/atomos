// SPDX-License-Identifier: Apache-2.0

//! The debug check (frameworks §7 rules 2 and 14): under
//! [`Checking::Twice`] each view function runs twice and must give the same
//! elements; at the end of each flush every value a scope selected must
//! still be the one kept, and every scope that did not run runs once more
//! and must give what it shows; a difference is refused with the function's
//! name.

mod common;

use std::cell::Cell;

use atomos_view::{
    Checking, Element, Error, NodeElement, Runtime, StateContext, ViewContext, scope,
};

use common::kinds::{Column, Label, Opacity, Text};
use common::mirror::{Mirror, picture};

thread_local! {
    /// A global the runtime cannot see: what the tests' impure views read.
    static TICKS: Cell<u32> = const { Cell::new(0) };
}

/// Reads a global and moves it on: no function of its props and reads.
fn ticking(_: &mut StateContext<'_, u32>) -> NodeElement {
    let tick = TICKS.get();
    TICKS.set(tick + 1);
    NodeElement::new(Label).set(Text, tick.to_string())
}

/// Reads a global without moving it: stale once the global moves. A
/// component's scope, which reads no state.
fn global(_: &mut ViewContext<'_>) -> NodeElement {
    NodeElement::new(Label).set(Text, TICKS.get().to_string())
}

/// Shows the state's number above a scope that reads the global.
fn above_global(view: &mut StateContext<'_, u32>) -> NodeElement {
    let number = view.select(|number: &u32| *number);
    NodeElement::new(Column)
        .child(NodeElement::new(Label).set(Text, number.to_string()))
        .child(scope((), global))
}

/// A node or a scope, by the global's parity.
fn switching(_: &mut StateContext<'_, u32>) -> Element {
    if TICKS.get() % 2 == 0 {
        NodeElement::new(Label).into()
    } else {
        scope((), global)
    }
}

/// Verifies: R4.3. Technique: partition. Oracle: specification.
#[test]
fn a_view_function_that_gives_other_elements_on_its_second_run_is_refused_with_its_name() {
    let mut runtime = Runtime::new(|_| 0_u32).checking(Checking::Twice);
    let refusal = runtime
        .mount((), ticking)
        .expect_err("the view is no function of its reads");
    assert!(
        matches!(refusal, Error::Unequal { view } if view.ends_with("checks::ticking")),
        "{refusal:?}"
    );
}

/// Verifies: R4.3. Technique: partition. Oracle: specification.
#[test]
fn a_skipped_scope_that_would_show_otherwise_is_refused_with_its_name() {
    let mut runtime = Runtime::new(|_| 0_u32).checking(Checking::Twice);
    runtime
        .mount((), above_global)
        .expect("the global has not moved yet");
    TICKS.set(TICKS.get() + 1);
    runtime.handle(|number| **number += 1);
    let refusal = runtime
        .flush()
        .expect_err("the skipped scope read a global that moved");
    assert!(
        matches!(refusal, Error::Untracked { view } if view.ends_with("checks::global")),
        "{refusal:?}"
    );
}

/// A scope that reads the global, two columns down.
fn deep_global(_: &mut StateContext<'_, u32>) -> NodeElement {
    NodeElement::new(Column).child(NodeElement::new(Column).child(scope((), global)))
}

/// Verifies: R4.3. Technique: state-transition. Oracle: specification.
#[test]
fn every_scope_that_did_not_run_is_checked_though_nothing_around_it_ran() {
    let mut runtime = Runtime::new(|_| 0_u32).checking(Checking::Twice);
    runtime
        .mount((), deep_global)
        .expect("the global has not moved yet");
    TICKS.set(TICKS.get() + 1);
    // No handler ran, no scope is to run: the check still runs the scope.
    let refusal = runtime
        .flush()
        .expect_err("the scope read a global that moved");
    assert!(
        matches!(refusal, Error::Untracked { view } if view.ends_with("checks::global")),
        "{refusal:?}"
    );
}

/// A column around [`switching`].
fn around_switching(view: &mut StateContext<'_, u32>) -> NodeElement {
    NodeElement::new(Column).child(view.scope((), switching))
}

/// Verifies: R4.3. Technique: partition. Oracle: specification.
#[test]
fn a_scope_whose_output_turns_from_a_node_to_a_scope_unseen_is_refused() {
    let mut runtime = Runtime::new(|_| 0_u32).checking(Checking::Twice);
    TICKS.set(0);
    runtime
        .mount((), around_switching)
        .expect("the global has not moved yet");
    TICKS.set(1);
    let refusal = runtime
        .flush()
        .expect_err("the scope would show a scope where it shows a node");
    assert!(
        matches!(refusal, Error::Untracked { view } if view.ends_with("checks::switching")),
        "{refusal:?}"
    );
}

/// The state's number above a scope that reads and moves the global,
/// shown while the number is one.
fn ticking_at_one(view: &mut StateContext<'_, u32>) -> NodeElement {
    let number = view.select(|number: &u32| *number);
    let column =
        NodeElement::new(Column).child(NodeElement::new(Label).set(Text, number.to_string()));
    if number == 1 {
        column.child(view.scope((), ticking))
    } else {
        column
    }
}

/// Verifies: R4.3. Technique: state-transition. Oracle: specification.
///
/// A refusal of a view's second run is the round's: it changes nothing
/// -- its parent's new output is not shown, the scope it made is not kept
/// --, the next flush is refused again, and once the view is not shown
/// the flush shows what changed.
#[test]
fn a_view_refused_on_its_second_run_changes_nothing_and_is_refused_until_mended() {
    let mut runtime = Runtime::new(|_| 0_u32).checking(Checking::Twice);
    let mut mirror = Mirror::default();
    mirror.apply(
        &runtime
            .mount((), ticking_at_one)
            .expect("nothing ticks yet")
            .changes,
    );
    let before = (mirror.picture(), runtime.nodes(), runtime.signals());
    runtime.handle(|number| **number = 1);
    let refusal = runtime.flush().expect_err("the scope ticks");
    assert!(
        matches!(refusal, Error::Unequal { view } if view.ends_with("checks::ticking")),
        "{refusal:?}"
    );
    assert_eq!(
        (mirror.picture(), runtime.nodes(), runtime.signals()),
        before
    );
    assert_eq!(runtime.flush().err(), Some(refusal));
    runtime.handle(|number| **number = 2);
    let flushed = runtime.flush().expect("the scope is not shown");
    mirror.apply(&flushed.changes);
    assert_eq!(
        mirror.picture(),
        Some(picture(
            "column",
            &[],
            vec![picture(
                "label",
                &[("text", "2".to_owned().into())],
                Vec::new()
            )]
        ))
    );
}

/// Verifies: R4.3. Technique: state-transition. Oracle: specification.
///
/// The check at the flush's end is refused after the flush's rounds and
/// their effects ran: the rounds stand, their changes held for the next
/// flush, which is refused again while the skipped scope would show
/// otherwise, and gives them once it would not.
#[test]
fn a_check_refused_at_the_flush_s_end_holds_the_flush_s_changes_for_the_next() {
    let mut runtime = Runtime::new(|_| 0_u32).checking(Checking::Twice);
    let mut mirror = Mirror::default();
    mirror.apply(
        &runtime
            .mount((), above_global)
            .expect("the global has not moved yet")
            .changes,
    );
    let before = mirror.picture();
    TICKS.set(TICKS.get() + 1);
    runtime.handle(|number| **number += 1);
    let refusal = runtime
        .flush()
        .expect_err("the skipped scope read a global that moved");
    assert!(
        matches!(refusal, Error::Untracked { view } if view.ends_with("checks::global")),
        "{refusal:?}"
    );
    assert_eq!(runtime.flush().err(), Some(refusal));
    assert_eq!(mirror.picture(), before);
    TICKS.set(TICKS.get() - 1);
    let flushed = runtime.flush().expect("the global is back");
    assert_eq!(flushed.counts.ran, 1);
    mirror.apply(&flushed.changes);
    let shown = mirror.picture().expect("the root is shown");
    assert_eq!(
        shown.children[0].properties,
        [("text", "1".to_owned().into())]
    );
}

/// A window whose views share a counter through a `Cell`.
struct Shared {
    seen: Cell<u32>,
}

/// Counts its runs into the state: a write no type refuses.
fn writer(view: &mut StateContext<'_, Shared>) -> NodeElement {
    let seen = &view.state().seen;
    seen.set(seen.get() + 1);
    NodeElement::new(Label)
}

/// Shows the counter, selected.
fn reader(view: &mut StateContext<'_, Shared>) -> NodeElement {
    let seen = view.select(|shared: &Shared| shared.seen.get());
    NodeElement::new(Label).set(Text, seen.to_string())
}

/// The reader, then the writer.
fn read_then_written(view: &mut StateContext<'_, Shared>) -> NodeElement {
    NodeElement::new(Column)
        .child(view.scope((), reader))
        .child(view.scope((), writer))
}

/// Verifies: R4.3. Technique: partition. Oracle: specification.
#[test]
fn a_view_that_writes_what_another_scope_selected_is_refused_with_the_reader_s_name() {
    let mut runtime = Runtime::new(|_| Shared { seen: Cell::new(0) }).checking(Checking::Twice);
    let refusal = runtime
        .mount((), read_then_written)
        .expect_err("the writer changed what the reader shows");
    assert!(
        matches!(refusal, Error::Written { view, .. } if view.ends_with("checks::reader")),
        "{refusal:?}"
    );
}

/// Verifies: R4.3. Technique: partition. Oracle: specification.
#[test]
fn a_handler_that_changes_state_through_a_shared_reference_is_refused_and_told_so() {
    let mut runtime = Runtime::new(|_| Shared { seen: Cell::new(0) }).checking(Checking::Twice);
    runtime.mount((), reader).expect("nothing is refused");
    // The handler takes the state shared, so nothing is marked.
    runtime.handle(|shared| shared.seen.set(1));
    let refusal = runtime
        .flush()
        .expect_err("the reader's value changed and no handler marked it");
    assert!(
        matches!(refusal, Error::Written { view, .. } if view.ends_with("checks::reader")),
        "{refusal:?}"
    );
    assert!(
        refusal
            .to_string()
            .contains("never through a shared reference such as a `Cell`, in a handler either"),
        "{refusal:?}"
    );
}

/// The state's fraction, which is no number for a state of nothing.
fn fraction(view: &mut StateContext<'_, (f64, f64)>) -> NodeElement {
    let fraction = view.select(|state: &(f64, f64)| state.0 / state.1);
    NodeElement::new(Label).set(Opacity, fraction)
}

/// Verifies: R4.3. Technique: boundary. Oracle: specification.
#[test]
fn a_selected_value_unequal_to_itself_is_refused_in_a_check_and_runs_its_scope_always_without() {
    let mut checked = Runtime::new(|_| (0.0, 0.0)).checking(Checking::Twice);
    let refusal = checked
        .mount((), fraction)
        .expect_err("no number is equal to itself");
    assert!(
        matches!(refusal, Error::Irreflexive { view, .. } if view.ends_with("checks::fraction")),
        "{refusal:?}"
    );
    let mut unchecked = Runtime::new(|_| (0.0, 0.0)).checking(Checking::Once);
    unchecked.mount((), fraction).expect("nothing is checked");
    for _ in 0..2 {
        unchecked.handle(|state| state.0 = 0.0);
        let flushed = unchecked.flush().expect("nothing is checked");
        assert_eq!((flushed.counts.ran, flushed.changes.len()), (1, 0));
    }
}

/// A column around [`ticking`].
fn around_ticking(view: &mut StateContext<'_, u32>) -> NodeElement {
    NodeElement::new(Column).child(view.scope((), ticking))
}

/// Verifies: R4.3. Technique: partition. Oracle: specification.
#[test]
fn checking_once_runs_each_view_function_once_and_refuses_none_of_this() {
    let mut runtime = Runtime::new(|_| 0_u32).checking(Checking::Once);
    let before = TICKS.get();
    runtime.mount((), above_global).expect("nothing is checked");
    runtime
        .mount((), around_ticking)
        .expect("nothing is checked");
    assert_eq!(TICKS.get(), before + 1);
    TICKS.set(TICKS.get() + 1);
    runtime.handle(|number| **number += 1);
    assert_eq!(runtime.flush().expect("nothing is checked").counts.ran, 0);
}

/// Verifies: R4.3. Technique: partition. Oracle: specification.
#[test]
fn a_debug_build_checks_twice_and_a_release_build_once_unless_told_otherwise() {
    let built = if cfg!(debug_assertions) {
        Checking::Twice
    } else {
        Checking::Once
    };
    assert_eq!(Checking::default(), built);
    assert_eq!(Runtime::new(|_| ()).checks(), built);
    assert!(format!("{:?}", Runtime::new(|_| ())).contains(&format!("{built:?}")));
}
