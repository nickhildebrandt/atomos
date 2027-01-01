// SPDX-License-Identifier: Apache-2.0

//! The runtime as a value (frameworks §7 rules 1 and 4): its own state, its
//! own signals and scopes, nothing shared with another runtime, nothing sent
//! to another thread; a handler dispatched to a node; a refusal kept.

mod common;

use atomos_view::{
    Change, Checking, Element, Error, Handler, Key, NodeElement, Runtime, Signal, Signals,
    StateContext,
};

use common::kinds::{Activate, Button, Column, Label, Text, Typed};
use common::mirror::Mirror;

/// What the tests' windows show.
struct Window {
    title: String,
    presses: u32,
    typed: Signal<Vec<String>>,
}

impl Window {
    /// A window titled `title`.
    fn new(title: &str, signals: &mut Signals) -> Self {
        Self {
            title: title.to_owned(),
            presses: 0,
            typed: signals.add(Vec::new()),
        }
    }
}

/// The window's view: its title, and a button that counts and keeps what is
/// typed into it.
fn window(view: &mut StateContext<'_, Window>) -> NodeElement {
    let title = view.select(|window: &Window| window.title.clone());
    let presses = view.select(|window: &Window| window.presses);
    NodeElement::new(Column)
        .child(NodeElement::new(Label).set(Text, title))
        .child(
            NodeElement::new(Button)
                .set(Text, format!("{presses}"))
                .on(Activate, view.handler(|window, ()| window.presses += 1))
                .on(
                    Typed,
                    view.handler(|window, text: &String| {
                        let typed = window.typed;
                        if let Ok(typed) = window.write(typed) {
                            typed.push(text.clone());
                        }
                    }),
                ),
        )
}

/// A view of a plain label, in place of another.
fn plain<S: 'static>(_: &mut StateContext<'_, S>) -> NodeElement {
    NodeElement::new(Label)
}

/// A label saying its props.
fn saying(view: &mut StateContext<'_, (), String>) -> NodeElement {
    NodeElement::new(Label).set(Text, view.props().clone())
}

/// A column whose two children share a key.
fn twins(_: &mut StateContext<'_, ()>) -> NodeElement {
    NodeElement::new(Column).keyed([
        (1_u64, NodeElement::new(Label)),
        (1_u64, NodeElement::new(Label)),
    ])
}

/// A runtime of `title` with its window shown, and the tree it shows.
fn window_shown(title: &str) -> (Runtime<Window>, Mirror) {
    let mut runtime = Runtime::new(|signals| Window::new(title, signals));
    let mut mirror = Mirror::default();
    mirror.apply(
        &runtime
            .mount((), window)
            .expect("the window is shown")
            .changes,
    );
    (runtime, mirror)
}

/// The button's node.
fn button(mirror: &Mirror) -> atomos_view::ViewNodeId {
    let root = mirror.root().expect("a root is shown");
    mirror.children(&root)[1].clone()
}

/// Compiles only where `T` is not [`Send`]: where it is, both impls apply
/// and the call below is ambiguous.
trait Unsent<A> {
    fn unsent() {}
}

impl<T: ?Sized> Unsent<()> for T {}

/// The second impl's marker.
struct Sent;

impl<T: ?Sized + Send> Unsent<Sent> for T {}

/// Verifies: R4.3. Technique: partition. Oracle: specification.
#[test]
fn two_runtimes_in_one_thread_keep_their_states_and_their_scopes_apart() {
    let (mut first, mut first_tree) = window_shown("first");
    let (mut second, _) = window_shown("second");
    let node = button(&first_tree);
    // The first runtime's node names none of the second's, though both
    // runtimes made the same nodes in the same order.
    assert!(
        !second
            .dispatch(&node, Activate, &())
            .expect("the second runtime refused nothing")
    );
    assert!(
        first
            .dispatch(&node, Activate, &())
            .expect("the first runtime refused nothing")
    );
    let flushed = first.flush().expect("the first runtime refused nothing");
    first_tree.apply(&flushed.changes);
    assert_eq!(flushed.reruns.len(), 1);
    assert_eq!(
        second
            .flush()
            .expect("the second runtime refused nothing")
            .changes
            .len(),
        0
    );
    assert_eq!((first.state().presses, second.state().presses), (1, 0));
    assert_eq!(second.state().title, "second");
}

/// Verifies: R12.5, R4.3. Technique: partition. Oracle: specification.
#[test]
fn the_runtime_its_elements_and_its_handles_cannot_be_sent_to_another_thread() {
    <Runtime<()> as Unsent<_>>::unsent();
    <Element as Unsent<_>>::unsent();
    <NodeElement as Unsent<_>>::unsent();
    <Handler<()> as Unsent<_>>::unsent();
    <Signal<u8> as Unsent<_>>::unsent();
    <atomos_view::Binding<u8> as Unsent<_>>::unsent();
    <atomos_view::Collection<u8> as Unsent<_>>::unsent();
    // The marker's own impl: a type that is sent takes the second.
    <u8 as Unsent<Sent>>::unsent();
}

/// Verifies: R4.3. Technique: state-transition. Oracle: specification.
#[test]
fn a_handler_dispatched_to_a_node_changes_the_state_and_a_signal_through_its_context() {
    let (mut runtime, mut mirror) = window_shown("typing");
    let node = button(&mirror);
    assert!(
        runtime
            .dispatch(&node, Typed, &String::from("seven"))
            .expect("nothing is refused")
    );
    assert_eq!(
        runtime.read(runtime.state().typed),
        Ok(&vec![String::from("seven")])
    );
    // Nothing the window shows reads the typed texts: no scope runs.
    let flushed = runtime.flush().expect("nothing is refused");
    assert!(flushed.reruns.is_empty() && flushed.changes.is_empty());
    assert!(
        runtime
            .dispatch(&node, Activate, &())
            .expect("nothing is refused")
    );
    mirror.apply(&runtime.flush().expect("nothing is refused").changes);
    let picture = mirror.picture().expect("a root is shown");
    assert_eq!(
        picture.children[1].properties,
        [("text", "1".to_owned().into())]
    );
}

/// Verifies: R4.3. Technique: partition. Oracle: specification.
#[test]
fn a_node_removed_or_without_the_handler_runs_nothing() {
    let (mut runtime, mirror) = window_shown("removed");
    let root = mirror.root().expect("a root is shown");
    let label = mirror.children(&root)[0].clone();
    assert!(
        !runtime
            .dispatch(&label, Activate, &())
            .expect("nothing is refused")
    );
    let replaced = runtime.mount((), plain).expect("nothing is refused");
    assert!(matches!(
        replaced.changes.as_slice(),
        [
            Change::Create { .. },
            Change::Root { .. },
            Change::Remove { .. }
        ]
    ));
    assert!(
        !runtime
            .dispatch(&button(&mirror), Activate, &())
            .expect("nothing is refused")
    );
    assert_eq!((runtime.state().presses, runtime.nodes()), (0, 1));
}

/// Verifies: R4.3. Technique: state-transition. Oracle: specification.
#[test]
fn a_handler_runs_the_newest_closure_its_view_gave() {
    /// Each press adds the step the view showed last.
    struct Stepper {
        step: u32,
        total: u32,
    }
    fn stepper(view: &mut StateContext<'_, Stepper>) -> NodeElement {
        let step = view.select(|stepper: &Stepper| stepper.step);
        NodeElement::new(Button).on(
            Activate,
            view.handler(move |stepper, ()| stepper.total += step),
        )
    }
    let mut runtime = Runtime::new(|_| Stepper { step: 1, total: 0 });
    let mut mirror = Mirror::default();
    mirror.apply(
        &runtime
            .mount((), stepper)
            .expect("nothing is refused")
            .changes,
    );
    let node = mirror.root().expect("a root is shown");
    runtime
        .dispatch(&node, Activate, &())
        .expect("nothing is refused");
    runtime
        .handle(|stepper| stepper.step = 10)
        .expect("nothing is refused");
    assert_eq!(
        runtime.flush().expect("nothing is refused").changes.len(),
        0
    );
    runtime
        .dispatch(&node, Activate, &())
        .expect("nothing is refused");
    assert_eq!(runtime.state().total, 11);
}

/// Verifies: R4.3. Technique: state-transition. Oracle: specification.
#[test]
fn a_runtime_that_refused_gives_the_same_refusal_to_every_later_call() {
    let mut runtime = Runtime::new(|_| ()).checking(Checking::Once);
    let refusal = runtime
        .mount((), twins)
        .expect_err("two children share a key");
    assert!(
        matches!(&refusal, Error::Duplicated { view, key } if view.ends_with("::twins") && *key == Key::from(1_u64)),
        "{refusal:?}"
    );
    assert_eq!(runtime.flush(), Err(refusal.clone()));
    assert_eq!(runtime.handle(|_| ()), Err(refusal.clone()));
    assert_eq!(runtime.mount((), plain), Err(refusal.clone()));
    assert_eq!(runtime.dispatch(&first_node(), Activate, &()), Err(refusal));
    assert!(format!("{runtime:?}").contains("::twins\", key: Number(1) })"));
}

/// The first node a runtime names.
fn first_node() -> atomos_view::ViewNodeId {
    let mut runtime = Runtime::new(|_| ());
    let flushed = runtime.mount((), plain).expect("nothing is refused");
    let Some(Change::Root { node }) = flushed.changes.last() else {
        panic!("the root is shown last");
    };
    node.clone()
}

/// Verifies: R4.3. Technique: state-transition. Oracle: specification.
#[test]
fn a_new_root_of_the_same_view_is_compared_with_the_shown_one() {
    let mut runtime = Runtime::new(|_| ());
    let mut mirror = Mirror::default();
    mirror.apply(
        &runtime
            .mount("one".to_owned(), saying)
            .expect("nothing is refused")
            .changes,
    );
    let flushed = runtime
        .mount("two".to_owned(), saying)
        .expect("nothing is refused");
    assert!(matches!(flushed.changes.as_slice(), [Change::Set { .. }]));
    mirror.apply(&flushed.changes);
    assert_eq!(
        mirror.picture().expect("a root is shown").properties,
        [("text", "two".to_owned().into())]
    );
}
