// SPDX-License-Identifier: Apache-2.0

//! A handler made in a list follows its row (the desktop's rulebook, R4.3,
//! rule 3; the brief uicomponentmodel1's addendum of uistateerased): made
//! for the row's key, it runs its own row's newest closure wherever the
//! row moves, and once the row is gone it runs nothing, also where it was
//! kept outside what the view gives.

mod common;

use std::cell::RefCell;
use std::rc::Rc;

use atomos_view::{
    Checking, Error, Handler, Key, NodeElement, Runtime, Signal, SignalContext, StateContext,
    ViewContext, ViewNodeId, WriteContext, scope,
};

use common::kinds::{Activate, Button, Column, Label};
use common::mirror::Mirror;

/// An inbox: its rows in order, what was opened -- each a row's number
/// times a hundred and its place when its view last ran --, and the
/// handler of row 2 kept aside at the first run, as a dialog keeps an
/// action to run later.
struct Inbox {
    rows: Signal<Vec<u64>>,
    opened: Vec<u64>,
    aside: RefCell<Option<Handler<()>>>,
}

/// The row whose handler is kept aside.
const ASIDE: u64 = 2;

/// The inbox: the dialog, then a row per number, each with a handler made
/// for its key.
fn inbox(view: &mut StateContext<'_, Inbox>) -> Result<NodeElement, Error> {
    let signal = view.state().rows;
    let rows = view.read(signal)?.clone();
    let aside = &view.state().aside;
    let mut column = NodeElement::new(Column).child(view.scope((), dialog));
    for (place, row) in (0_u64..).zip(rows) {
        let open = view.handler_for(
            Key::from(row),
            move |inbox: &mut WriteContext<'_, Inbox>, (): &()| {
                inbox.opened.push(row * 100 + place);
            },
        );
        if row == ASIDE && aside.borrow().is_none() {
            aside.replace(Some(open.clone()));
        }
        column = column.child(NodeElement::new(Label).on(Activate, open).key(row));
    }
    Ok(column)
}

/// The dialog: a button holding the handler kept aside.
fn dialog(view: &mut StateContext<'_, Inbox>) -> NodeElement {
    let aside = view.state().aside.borrow().clone();
    let button = NodeElement::new(Button);
    match aside {
        Some(handler) => button.on(Activate, handler),
        None => button,
    }
}

/// The inbox's rows written, then flushed, the mirror following.
fn reorder(runtime: &mut Runtime<Inbox>, mirror: &mut Mirror, rows: &[u64]) {
    let signal = runtime.state().rows;
    let rows = rows.to_vec();
    runtime
        .handle(|inbox| inbox.write(signal).map(|held| *held = rows))
        .expect("nothing is refused")
        .expect("the rows are the runtime's");
    mirror.apply(&runtime.flush().expect("nothing is refused").changes);
}

/// Presses `node`; gives whether a handler ran, and what it opened.
fn press(runtime: &mut Runtime<Inbox>, mirror: &mut Mirror, node: &ViewNodeId) -> (bool, Vec<u64>) {
    let ran = runtime
        .dispatch(node, Activate, &())
        .expect("nothing is refused");
    mirror.apply(&runtime.flush().expect("nothing is refused").changes);
    let opened = runtime
        .handle(|inbox| std::mem::take(&mut inbox.opened))
        .expect("nothing is refused");
    (ran, opened)
}

/// Verifies: R4.3. Technique: state-transition. Oracle: specification.
#[test]
fn a_row_s_handler_kept_aside_runs_its_own_row_s_closure_until_the_row_is_gone() {
    let mut runtime = Runtime::new(|signals| Inbox {
        rows: signals.add(vec![1, 2, 3]),
        opened: Vec::new(),
        aside: RefCell::new(None),
    })
    .checking(Checking::Once);
    let mut mirror = Mirror::default();
    mirror.apply(
        &runtime
            .mount((), inbox)
            .expect("nothing is refused")
            .changes,
    );
    let root = mirror.root().expect("the inbox is shown");
    let [dialog, first, second, _] =
        <[ViewNodeId; 4]>::try_from(mirror.children(&root)).expect("the dialog and three rows");
    assert_eq!(press(&mut runtime, &mut mirror, &dialog), (true, vec![201]));
    // A row comes in before: each handler runs its own row's newest
    // closure, the one kept aside too.
    reorder(&mut runtime, &mut mirror, &[4, 1, 2, 3]);
    assert_eq!(press(&mut runtime, &mut mirror, &dialog), (true, vec![202]));
    assert_eq!(press(&mut runtime, &mut mirror, &first), (true, vec![101]));
    assert_eq!(press(&mut runtime, &mut mirror, &second), (true, vec![202]));
    // The rows reversed.
    reorder(&mut runtime, &mut mirror, &[3, 2, 1, 4]);
    assert_eq!(press(&mut runtime, &mut mirror, &dialog), (true, vec![201]));
    assert_eq!(press(&mut runtime, &mut mirror, &first), (true, vec![102]));
    // Row 2 taken out: its handler runs nothing, where it was kept aside as
    // where it was shown; and nothing once a row of the same key is back.
    reorder(&mut runtime, &mut mirror, &[3, 1, 4]);
    assert_eq!(
        press(&mut runtime, &mut mirror, &dialog),
        (false, Vec::new())
    );
    assert_eq!(
        press(&mut runtime, &mut mirror, &second),
        (false, Vec::new())
    );
    reorder(&mut runtime, &mut mirror, &[2, 3, 1, 4]);
    assert_eq!(
        press(&mut runtime, &mut mirror, &dialog),
        (false, Vec::new())
    );
    let back = mirror.children(&root)[1].clone();
    assert_eq!(press(&mut runtime, &mut mirror, &back), (true, vec![200]));
}

/// What the rows of a component's list opened, each a row's number times
/// a hundred and its place when the list last ran.
#[derive(Clone, Default)]
struct Opened(Rc<RefCell<Vec<u64>>>);

/// What was opened is no part of what the list shows.
impl PartialEq for Opened {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

/// A component's list: its rows in order, and what they opened.
#[derive(Clone, PartialEq)]
struct Listed {
    rows: Vec<u64>,
    opened: Opened,
}

/// The list, a component: a row per number, each with a handler the
/// component makes for the row's key, over no app's state.
fn listed(view: &mut ViewContext<'_, Listed>) -> NodeElement {
    let Listed { rows, opened } = view.props();
    let mut column = NodeElement::new(Column);
    for (place, row) in (0_u64..).zip(rows.iter().copied()) {
        let opened = opened.clone();
        let open = view.handler_for(Key::from(row), move |_: &mut SignalContext<'_>, (): &()| {
            opened.0.borrow_mut().push(row * 100 + place);
        });
        column = column.child(NodeElement::new(Label).on(Activate, open).key(row));
    }
    column
}

/// The app's window: its rows, and the list showing them.
struct Listing {
    rows: Signal<Vec<u64>>,
    opened: Opened,
}

/// The window: the list of its rows.
fn list_window(view: &mut StateContext<'_, Listing>) -> Result<NodeElement, Error> {
    let signal = view.state().rows;
    let rows = view.read(signal)?.clone();
    let opened = view.state().opened.clone();
    Ok(NodeElement::new(Column).child(scope(Listed { rows, opened }, listed)))
}

/// Verifies: R4.3. Technique: state-transition. Oracle: specification.
/// A component's handler made for a row's key runs its own row's newest
/// closure wherever the row moves, as a view of the state's does.
#[test]
fn a_component_s_row_handler_runs_its_own_row_s_closure_wherever_the_row_moves() {
    let mut runtime = Runtime::new(|signals| Listing {
        rows: signals.add(vec![1, 2, 3]),
        opened: Opened::default(),
    });
    let mut mirror = Mirror::default();
    mirror.apply(
        &runtime
            .mount((), list_window)
            .expect("nothing is refused")
            .changes,
    );
    let root = mirror.root().expect("the window is shown");
    let list = mirror.children(&root)[0].clone();
    let [first, second, _] =
        <[ViewNodeId; 3]>::try_from(mirror.children(&list)).expect("three rows");
    let opened = runtime.state().opened.clone();
    let press = |runtime: &mut Runtime<Listing>, node: &ViewNodeId| {
        let ran = runtime
            .dispatch(node, Activate, &())
            .expect("nothing is refused");
        (ran, std::mem::take(&mut *opened.0.borrow_mut()))
    };
    assert_eq!(press(&mut runtime, &second), (true, vec![201]));
    // A row comes in before: each runs its own row's newest closure.
    let rows = runtime.state().rows;
    let mut reorder = |runtime: &mut Runtime<Listing>, order: &[u64]| {
        let order = order.to_vec();
        runtime
            .handle(|state| state.write(rows).map(|held| *held = order))
            .expect("nothing is refused")
            .expect("the rows are the runtime's");
        mirror.apply(&runtime.flush().expect("nothing is refused").changes);
    };
    reorder(&mut runtime, &[4, 1, 2, 3]);
    assert_eq!(press(&mut runtime, &second), (true, vec![202]));
    assert_eq!(press(&mut runtime, &first), (true, vec![101]));
    // Row 2 taken out: its node is gone, and nothing runs.
    reorder(&mut runtime, &[3, 1, 4]);
    assert_eq!(press(&mut runtime, &second), (false, Vec::new()));
    assert_eq!(press(&mut runtime, &first), (true, vec![101]));
}
