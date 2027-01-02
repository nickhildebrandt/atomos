// SPDX-License-Identifier: Apache-2.0

//! Components never see the app's state (frameworks §7 rules 3 and 8;
//! the desktop's rulebook, R4.3 rules 3 and 8; roadmap M22.779): a
//! component takes handlers typed by what their events carry alone, the
//! app makes them from closures over its state at its own call site, a
//! handler is the same handler at its place across its view's runs and
//! runs the newest closure, and the runtime takes in only its own handlers
//! and views of its own state, refusing another's where it is shown.

mod common;

use std::cell::RefCell;
use std::rc::Rc;

use atomos_view::{
    Change, Checking, Element, Error, Event, Handler, NodeElement, Runtime, StateContext,
    ViewContext, ViewNodeId, scope,
};

use common::kinds::{Activate, Button, Column, Label, Text, Typed};
use common::mirror::Mirror;

/// A distance scrolled: a payload of a number.
struct Scrolled;

impl Event for Scrolled {
    type Payload = f64;
    const WORD: &'static str = "scrolled";
}

/// One of a few things picked: a payload of a value of the app's own type.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Pick {
    First,
    Second,
}

/// A choice made.
struct Picked;

impl Event for Picked {
    type Payload = Pick;
    const WORD: &'static str = "picked";
}

/// A press of another kind than [`Activate`], of the same payload.
struct LongPressed;

impl Event for LongPressed {
    type Payload = ();
    const WORD: &'static str = "held";
}

/// What a panel's handlers received, in order.
#[derive(Debug, Clone, PartialEq)]
enum Received {
    Pressed,
    Typed(String),
    Scrolled(f64),
    Picked(Pick),
}

/// A control answering an event of each kind of payload: a component,
/// which names no state.
fn control(
    pressed: Handler<()>,
    typed: Handler<String>,
    scrolled: Handler<f64>,
    picked: Handler<Pick>,
) -> NodeElement {
    NodeElement::new(Button)
        .on(Activate, pressed)
        .on(Typed, typed)
        .on(Scrolled, scrolled)
        .on(Picked, picked)
}

/// The app's view: the control, its handlers made from closures over the
/// app's state at the call site.
fn receiving(view: &mut StateContext<'_, Vec<Received>>) -> NodeElement {
    control(
        view.handler(|received, ()| received.push(Received::Pressed)),
        view.handler(|received, text: &String| received.push(Received::Typed(text.clone()))),
        view.handler(|received, distance: &f64| received.push(Received::Scrolled(*distance))),
        view.handler(|received, pick: &Pick| received.push(Received::Picked(*pick))),
    )
}

/// The root a flush shows first.
fn root_of(changes: &[Change]) -> ViewNodeId {
    let Some(Change::Root { node }) = changes.last() else {
        panic!("the first flush shows the root last");
    };
    node.clone()
}

/// Verifies: R4.3. Technique: partition. Oracle: specification.
#[test]
fn each_kind_of_payload_reaches_the_app_s_closure_through_the_component_s_handler() {
    let mut runtime = Runtime::new(|_| Vec::new()).checking(Checking::Twice);
    let node = root_of(
        &runtime
            .mount((), receiving)
            .expect("nothing is refused")
            .changes,
    );
    let dispatched = [
        runtime.dispatch(&node, Activate, &()),
        runtime.dispatch(&node, Typed, &"seven".to_owned()),
        runtime.dispatch(&node, Scrolled, &-0.5),
        runtime.dispatch(&node, Picked, &Pick::Second),
        runtime.dispatch(&node, Picked, &Pick::First),
        // An event of a payload the node answers, which it does not.
        runtime.dispatch(&node, LongPressed, &()),
    ];
    assert_eq!(dispatched, [true, true, true, true, true, false]);
    assert_eq!(
        runtime.state(),
        &[
            Received::Pressed,
            Received::Typed("seven".to_owned()),
            Received::Scrolled(-0.5),
            Received::Picked(Pick::Second),
            Received::Picked(Pick::First),
        ]
    );
}

/// Each press adds the step shown last, through a row in a scope of its
/// own.
struct Steps {
    step: u32,
    total: u32,
    /// Whether the press takes the step away instead.
    down: bool,
}

/// A row given its handler as its props: a component's scope.
fn step_row(view: &mut ViewContext<'_, Handler<()>>) -> NodeElement {
    NodeElement::new(Label).on(Activate, view.props().clone())
}

/// The steps: a heading saying the step, and the row given the press.
fn steps(view: &mut StateContext<'_, Steps>) -> NodeElement {
    let step = view.select(|steps: &Steps| steps.step);
    let down = view.select(|steps: &Steps| steps.down);
    let press = if down {
        view.handler(move |steps, ()| steps.total -= step)
    } else {
        view.handler(move |steps, ()| steps.total += step)
    };
    NodeElement::new(Column)
        .child(NodeElement::new(Label).set(Text, step.to_string()))
        .child(scope(press, step_row))
}

/// The row's node in `mirror`.
fn step_node(mirror: &Mirror) -> ViewNodeId {
    mirror.children(&mirror.root().expect("a root is shown"))[1].clone()
}

/// Verifies: R4.3. Technique: state-transition. Oracle: specification.
#[test]
fn a_component_given_the_same_handler_is_skipped_and_runs_its_view_s_newest_closure() {
    let mut runtime = Runtime::new(|_| Steps {
        step: 1,
        total: 0,
        down: false,
    })
    .checking(Checking::Twice);
    let mut mirror = Mirror::default();
    mirror.apply(
        &runtime
            .mount((), steps)
            .expect("nothing is refused")
            .changes,
    );
    let row = step_node(&mirror);
    runtime.dispatch(&row, Activate, &());
    runtime.handle(|steps| steps.step = 10);
    // The steps run; the row, given the same handler, is skipped, and the
    // debug check runs it again and finds it showing what it shows.
    let flushed = runtime.flush().expect("nothing is refused");
    mirror.apply(&flushed.changes);
    assert_eq!((flushed.counts.ran, flushed.counts.skipped), (1, 1));
    runtime.dispatch(&row, Activate, &());
    assert_eq!(runtime.state().total, 11);
    // Another closure at the handler's place is another handler: the row
    // runs again, and its node runs the new closure.
    runtime.handle(|steps| steps.down = true);
    let flushed = runtime.flush().expect("nothing is refused");
    mirror.apply(&flushed.changes);
    assert_eq!((flushed.counts.ran, flushed.counts.skipped), (2, 0));
    assert_eq!(step_node(&mirror), row);
    runtime.dispatch(&row, Activate, &());
    assert_eq!(runtime.state().total, 1);
}

/// What two windows share: a cell their views reach around the runtime,
/// which no window's view should, to carry a handler or an element from
/// one runtime to another.
#[derive(Default)]
struct Smuggled {
    handler: Option<Handler<()>>,
    element: Option<Element>,
}

/// A window's state: whether its view gives what it was given, and the
/// shared cell.
struct Smuggling<T> {
    gives: bool,
    shared: Rc<RefCell<Smuggled>>,
    own: T,
}

/// A window of the state `T` around `shared`, its view giving nothing yet.
fn smuggling<T: 'static>(own: T, shared: &Rc<RefCell<Smuggled>>) -> Runtime<Smuggling<T>> {
    let shared = Rc::clone(shared);
    Runtime::new(move |_| Smuggling {
        gives: false,
        shared,
        own,
    })
    .checking(Checking::Once)
}

/// Leaves a handler of its own and a view of its state in the shared cell,
/// and shows a button that answers with the handler.
fn maker<T: 'static>(view: &mut StateContext<'_, Smuggling<T>>) -> NodeElement {
    let handler = view.handler(|made, ()| made.gives = true);
    let element = view.scope((), maker_label::<T>);
    let shared = &view.state().shared;
    *shared.borrow_mut() = Smuggled {
        handler: Some(handler.clone()),
        element: Some(element),
    };
    NodeElement::new(Button).on(Activate, handler)
}

/// A label, as a view of the state `T`.
fn maker_label<T: 'static>(_: &mut StateContext<'_, Smuggling<T>>) -> NodeElement {
    NodeElement::new(Label)
}

/// A button that answers with the handler in the shared cell, once its
/// state says to give it.
fn handler_taker<T: 'static>(view: &mut StateContext<'_, Smuggling<T>>) -> NodeElement {
    let gives = view.select(|taker: &Smuggling<T>| taker.gives);
    let button = NodeElement::new(Button);
    match view.state().shared.borrow().handler.clone() {
        Some(handler) if gives => button.on(Activate, handler),
        _ => button,
    }
}

/// A column that shows the element in the shared cell, once its state says
/// to give it.
fn element_taker<T: 'static>(view: &mut StateContext<'_, Smuggling<T>>) -> NodeElement {
    let gives = view.select(|taker: &Smuggling<T>| taker.gives);
    let column = NodeElement::new(Column);
    match view.state().shared.borrow_mut().element.take() {
        Some(element) if gives => column.child(element),
        _ => column,
    }
}

/// Verifies: R4.3. Technique: state-transition. Oracle: specification.
#[test]
fn a_handler_another_runtime_made_is_refused_where_it_is_shown_and_its_own_runs_on() {
    let shared = Rc::new(RefCell::new(Smuggled::default()));
    let mut made = smuggling(7_u32, &shared);
    let made_node = root_of(&made.mount((), maker).expect("nothing is refused").changes);
    // Another window of the same state, and a window of another, each
    // shown first giving it.
    let mut same = smuggling(8_u32, &shared);
    same.handle(|taker| taker.gives = true);
    let mut other = smuggling(String::from("eight"), &shared);
    other.handle(|taker| taker.gives = true);
    for refusal in [
        same.mount((), handler_taker).err(),
        other.mount((), handler_taker).err(),
    ] {
        assert!(
            matches!(
                &refusal,
                Some(Error::ForeignHandler { view, event: "activate" })
                    if view.contains("components::handler_taker")
            ),
            "{refusal:?}"
        );
    }
    // Shown first without it, the same window refuses it when its node
    // takes it later, and the refused flush changes nothing: the node
    // holds no handler still, the window's handlers run, a flush that
    // shows the node with it again is refused again, and one that shows
    // it without it again, once a handler said so, finds nothing to do.
    let mut later = smuggling(9_u32, &shared);
    let later_node = root_of(
        &later
            .mount((), handler_taker)
            .expect("nothing is given yet")
            .changes,
    );
    later.handle(|taker| taker.gives = true);
    let refusal = later
        .flush()
        .expect_err("the node takes another runtime's handler");
    assert!(
        matches!(&refusal, Error::ForeignHandler { view, event: "activate" } if view.contains("components::handler_taker")),
        "{refusal:?}"
    );
    assert!(!later.dispatch(&later_node, Activate, &()));
    assert_eq!(later.nodes(), 1);
    assert_eq!(later.flush().err(), Some(refusal));
    later.handle(|taker| taker.gives = false);
    assert_eq!(later.flush().map(|flushed| flushed.changes), Ok(Vec::new()));
    // The window that made it runs it on.
    assert!(made.dispatch(&made_node, Activate, &()));
    assert!(made.state().gives && made.state().own == 7);
}

/// Verifies: R4.3. Technique: state-transition. Oracle: specification.
#[test]
fn a_view_of_another_state_is_refused_where_it_is_shown_and_one_of_the_same_is_shown() {
    let shared = Rc::new(RefCell::new(Smuggled::default()));
    let mut made = smuggling(7_u32, &shared);
    made.mount((), maker).expect("nothing is refused");
    let mut other = smuggling(String::from("eight"), &shared);
    other.handle(|taker| taker.gives = true);
    let refusal = other
        .mount((), element_taker)
        .expect_err("the view reads another state");
    assert!(
        matches!(
            &refusal,
            Error::ForeignState { view, scope, state }
                if view.contains("components::element_taker")
                    && scope.contains("components::maker_label")
                    && state.contains("components::Smuggling<u32>")
        ),
        "{refusal:?}"
    );
    // A view of the same state, made by another window's view, is a view
    // of this state all the same: shown, and run over this window's state.
    made.handle(|made| made.gives = false);
    made.flush()
        .expect("the maker runs again and leaves a new view");
    let mut same = smuggling(8_u32, &shared);
    same.handle(|taker| taker.gives = true);
    let shown = same.mount((), element_taker).expect("a view of this state");
    assert_eq!((shown.counts.ran, same.nodes()), (2, 2));
}
