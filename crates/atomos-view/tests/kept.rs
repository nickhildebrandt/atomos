// SPDX-License-Identifier: Apache-2.0

//! Values a component keeps (the desktop's rulebook, R4.3, rule 1; the
//! brief uicomponentmodel1's item 2): a signal its scope owns, alive
//! exactly as long as the scope is shown, moved with its row, made once,
//! written by the component's own handlers, and refused with a stated
//! error once freed. Each component here is a function of a
//! `ViewContext`, which names no app's state.

mod common;

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::rc::Rc;

use atomos_view::{
    Binding, Checking, Error, Event, Flushed, NodeElement, Output, Runtime, Signal, StateContext,
    ViewContext, ViewNodeId, scope,
};
use proptest::prelude::{Strategy, any, prop, proptest};

use common::kinds::{Activate, Column, Label, Text};
use common::mirror::Mirror;

/// A person sets a row's value.
struct Set;

impl Event for Set {
    type Payload = u64;
    const WORD: &'static str = "set";
}

/// A window shown: its runtime, and the tree its flushes built.
struct Shown<S: 'static> {
    runtime: Runtime<S>,
    mirror: Mirror,
}

impl<S: 'static> Shown<S> {
    /// `runtime` showing `view` as its root.
    fn mount<F, R>(mut runtime: Runtime<S>, view: F) -> Self
    where
        F: Fn(&mut StateContext<'_, S>) -> R + 'static,
        R: Output + 'static,
    {
        let shown = runtime.mount((), view).expect("nothing is refused");
        let mut mirror = Mirror::default();
        mirror.apply(&shown.changes);
        Self { runtime, mirror }
    }

    /// Ends the turn, and applies its changes to the tree.
    fn flush(&mut self) -> Flushed {
        let flushed = self.runtime.flush().expect("nothing is refused");
        self.mirror.apply(&flushed.changes);
        flushed
    }

    /// The node reached from the root by the children's places `path`.
    fn node(&self, path: &[usize]) -> ViewNodeId {
        let root = self.mirror.root().expect("the window is shown");
        path.iter()
            .fold(root, |node, at| self.mirror.children(&node)[*at].clone())
    }

    /// A person's `event` on the node at `path`, which holds a handler of
    /// it.
    fn press<E: Event>(&mut self, path: &[usize], event: E, payload: &E::Payload) {
        let node = self.node(path);
        assert!(
            self.runtime
                .dispatch(&node, event, payload)
                .expect("nothing is refused"),
            "the node holds a handler"
        );
    }
}

/// What the test sees of the rows: the handle each row's last run kept,
/// and how many kept values were made.
#[derive(Clone, Default)]
struct ShelfSeen {
    handles: Rc<RefCell<BTreeMap<u64, Signal<u64>>>>,
    made: Rc<Cell<usize>>,
}

impl ShelfSeen {
    /// The handle the row `key` kept last.
    fn handle(&self, key: u64) -> Signal<u64> {
        *self.handles.borrow().get(&key).expect("the row was shown")
    }

    /// How many kept values were made.
    fn made(&self) -> usize {
        self.made.get()
    }

    /// Notes that a kept value was made.
    fn count(&self) {
        self.made.set(self.made.get() + 1);
    }
}

/// What the test sees is no part of what a row shows: every row's is the
/// same.
impl PartialEq for ShelfSeen {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

/// A shelf of rows: the order of the rows' keys, the app's, and what the
/// test sees of the rows.
struct Shelf {
    order: Signal<Vec<u64>>,
    seen: ShelfSeen,
}

impl Shelf {
    /// A shelf of the rows `order`.
    fn new(signals: &mut atomos_view::Signals, order: Vec<u64>) -> Self {
        Self {
            order: signals.add(order),
            seen: ShelfSeen::default(),
        }
    }
}

/// A row's props: its key, and what the test sees.
#[derive(Clone, PartialEq)]
struct ShelfRow {
    key: u64,
    seen: ShelfSeen,
}

/// The shelf: each row of the order, by its key.
fn shelf(view: &mut StateContext<'_, Shelf>) -> Result<NodeElement, Error> {
    let order = view.state().order;
    let seen = view.state().seen.clone();
    let keys = view.read(order)?.clone();
    Ok(NodeElement::new(Column).keyed(keys.into_iter().map(|key| {
        let seen = seen.clone();
        (key, scope(ShelfRow { key, seen }, kept_row))
    })))
}

/// A row: keeps a value, made from its key a thousand times, shows it, and
/// sets it to what a person gives.
fn kept_row(view: &mut ViewContext<'_, ShelfRow>) -> Result<NodeElement, Error> {
    let ShelfRow { key, seen } = view.props();
    let kept = view.keep(|| {
        seen.count();
        key * 1000
    });
    seen.handles.borrow_mut().insert(*key, kept);
    let value = *view.read(kept)?;
    let set = view.handler(move |signals, value: &u64| {
        if let Ok(held) = signals.write(kept) {
            *held = *value;
        }
    });
    Ok(NodeElement::new(Label)
        .set(Text, value.to_string())
        .on(Set, set))
}

/// One edit of the shelf: a row put in at a place, one taken out, one
/// moved, or one's kept value set by a person.
#[derive(Debug, Clone)]
enum Shuffle {
    Insert(usize),
    Remove(usize),
    Move(usize, usize),
    Bump(usize),
}

/// An edit; places are taken modulo the rows there are.
fn shuffle() -> impl Strategy<Value = Shuffle> {
    proptest::prop_oneof![
        (any::<usize>()).prop_map(Shuffle::Insert),
        (any::<usize>()).prop_map(Shuffle::Remove),
        (any::<usize>(), any::<usize>()).prop_map(|(from, to)| Shuffle::Move(from, to)),
        (any::<usize>()).prop_map(Shuffle::Bump),
    ]
}

/// Writes the shelf's order, as a handler of the app does.
fn write_order(runtime: &mut Runtime<Shelf>, order: &[u64]) {
    let signal = runtime.state().order;
    let order = order.to_vec();
    runtime
        .handle(|shelf| shelf.write(signal).map(|held| *held = order))
        .expect("nothing is refused")
        .expect("the order is the runtime's");
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: R4.3. Technique: property. Oracle: reference.
    /// The reference is a plain list of the rows shown, their values and
    /// their handles. Under any inserts,
    /// removals, moves and a person's sets, the kept values alive are
    /// exactly those of the rows shown; a row keeps its value and its
    /// handle wherever it moves; each row's value is made once; a removed
    /// row's handle is refused with the error that says so, never another
    /// value.
    #[test]
    fn the_kept_values_alive_are_those_of_the_rows_shown_wherever_they_move(
        edits in prop::collection::vec(shuffle(), 1..60)
    ) {
        let runtime =
            Runtime::new(|signals| Shelf::new(signals, vec![0, 1, 2])).checking(Checking::Once);
        let mut window = Shown::mount(runtime, shelf);
        // The oracle: the rows shown in order, with their values.
        let mut shown: Vec<(u64, u64)> = vec![(0, 0), (1, 1000), (2, 2000)];
        let seen = window.runtime.state().seen.clone();
        let mut handles: BTreeMap<u64, Signal<u64>> =
            shown.iter().map(|(key, _)| (*key, seen.handle(*key))).collect();
        let mut freed: Vec<Signal<u64>> = Vec::new();
        let mut next = 3;
        let mut made = 3;
        for edit in edits {
            match edit {
                Shuffle::Insert(at) => {
                    shown.insert(at % (shown.len() + 1), (next, next * 1000));
                    next += 1;
                    made += 1;
                }
                Shuffle::Remove(_) | Shuffle::Move(..) | Shuffle::Bump(_) if shown.is_empty() => {
                    continue;
                }
                Shuffle::Remove(at) => {
                    let (key, _) = shown.remove(at % shown.len());
                    freed.extend(handles.remove(&key));
                }
                Shuffle::Move(from, to) => {
                    let row = shown.remove(from % shown.len());
                    shown.insert(to % (shown.len() + 1), row);
                }
                Shuffle::Bump(at) => {
                    let at = at % shown.len();
                    shown[at].1 += 1;
                    window.press(&[at], Set, &shown[at].1);
                }
            }
            let order: Vec<u64> = shown.iter().map(|(key, _)| *key).collect();
            write_order(&mut window.runtime, &order);
            window.flush();
            assert_eq!(window.runtime.signals(), 1 + shown.len());
            assert_eq!(seen.made(), made);
            for (key, value) in &shown {
                let handle = *handles.entry(*key).or_insert_with(|| seen.handle(*key));
                assert_eq!(seen.handle(*key), handle);
                assert_eq!(window.runtime.read(handle), Ok(value));
            }
            for handle in &freed {
                assert!(matches!(
                    window.runtime.read(*handle),
                    Err(Error::Freed { value: "u64", .. })
                ));
            }
        }
    }
}

/// Verifies: R4.3. Technique: state-transition. Oracle: specification.
/// A row keeps its value and its handle across a thousand flushes that
/// move it each time, a person setting the first row's value each time.
#[test]
fn a_kept_value_lives_through_a_thousand_flushes_that_move_its_row() {
    let runtime = Runtime::new(|signals| Shelf::new(signals, vec![0, 1, 2]));
    let mut window = Shown::mount(runtime, shelf);
    let seen = window.runtime.state().seen.clone();
    let handles: Vec<Signal<u64>> = (0..3).map(|key| seen.handle(key)).collect();
    let mut order = vec![0, 1, 2];
    for flush in 0..1000_u64 {
        let first = order
            .iter()
            .position(|key| *key == 0)
            .expect("row 0 is shown");
        window.press(&[first], Set, &flush);
        order.rotate_left(1);
        write_order(&mut window.runtime, &order);
        window.flush();
    }
    for (key, handle) in (0..3).zip(&handles) {
        assert_eq!(seen.handle(key), *handle);
    }
    assert_eq!(window.runtime.read(handles[0]), Ok(&999));
    assert_eq!(window.runtime.read(handles[2]), Ok(&2000));
    assert_eq!(seen.made(), 3);
    assert_eq!(window.runtime.signals(), 4);
}

/// Verifies: R4.3. Technique: state-transition. Oracle: specification.
/// A removed row's node runs its handler no more; a handle of its kept
/// value, kept past it, is refused for a write as for a read, and the
/// runtime goes on.
#[test]
fn a_freed_kept_value_is_refused_for_a_write_and_the_runtime_goes_on() {
    let runtime = Runtime::new(|signals| Shelf::new(signals, vec![0, 1]));
    let mut window = Shown::mount(runtime, shelf);
    let seen = window.runtime.state().seen.clone();
    let removed = seen.handle(1);
    let gone = window.node(&[1]);
    write_order(&mut window.runtime, &[0]);
    window.flush();
    assert_eq!(window.runtime.dispatch(&gone, Set, &7), Ok(false));
    let written = window
        .runtime
        .handle(|shelf| shelf.write(removed).map(|held| *held = 7))
        .expect("nothing is refused");
    assert!(matches!(written, Err(Error::Freed { value: "u64", .. })));
    // A new row takes the freed place, under a new generation: the old
    // handle is still refused, never the new row's value.
    write_order(&mut window.runtime, &[0, 2]);
    window.flush();
    assert!(matches!(
        window.runtime.read(removed),
        Err(Error::Freed { .. })
    ));
    assert_eq!(window.runtime.read(seen.handle(2)), Ok(&2000));
}

/// A titled row's props: its title, which its parent changes, and what the
/// test sees.
#[derive(Clone, PartialEq)]
struct Titled {
    title: String,
    seen: ShelfSeen,
}

/// A titled row: keeps a value, and shows it after its title.
fn titled(view: &mut ViewContext<'_, Titled>) -> Result<NodeElement, Error> {
    let Titled { title, seen } = view.props();
    let kept = view.keep(|| {
        seen.count();
        7_u64
    });
    seen.handles.borrow_mut().insert(0, kept);
    Ok(NodeElement::new(Label).set(Text, format!("{title}: {}", view.read(kept)?)))
}

/// A shelf whose one row is titled by the order's length.
fn titled_shelf(view: &mut StateContext<'_, Shelf>) -> Result<NodeElement, Error> {
    let order = view.state().order;
    let title = view.read(order)?.len().to_string();
    let seen = view.state().seen.clone();
    Ok(NodeElement::new(Column).child(scope(Titled { title, seen }, titled)))
}

/// Verifies: R4.3. Technique: state-transition. Oracle: specification.
/// The initialiser runs once per scope, not again when its props change.
#[test]
fn a_kept_value_s_initialiser_runs_once_per_scope_whatever_its_props() {
    let runtime = Runtime::new(|signals| Shelf::new(signals, Vec::new()));
    let mut window = Shown::mount(runtime, titled_shelf);
    let seen = window.runtime.state().seen.clone();
    let kept = seen.handle(0);
    for length in 1..=5 {
        write_order(&mut window.runtime, &vec![0; length]);
        assert_eq!(window.flush().counts.ran, 2);
    }
    assert_eq!(seen.made(), 1);
    assert_eq!(seen.handle(0), kept);
    assert_eq!(window.runtime.read(kept), Ok(&7));
}

/// A page's depth, scroll and path.
type PageValues = (Signal<u64>, Signal<u64>, Binding<u64>);

/// What the test sees of the page: what it kept in its last run.
#[derive(Clone, Default)]
struct PageSeen(Rc<Cell<Option<PageValues>>>);

impl PageSeen {
    /// What the page kept in its last run.
    fn last(&self) -> PageValues {
        self.0.get().expect("the page ran")
    }
}

/// What the test sees is no part of what the page shows.
impl PartialEq for PageSeen {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

/// Whether the page is shown, the app's, and what the test sees of it.
struct Pages {
    shown: Signal<bool>,
    seen: PageSeen,
}

impl Pages {
    /// The pages shown, nothing seen yet.
    fn new(signals: &mut atomos_view::Signals) -> Self {
        Self {
            shown: signals.add(true),
            seen: PageSeen::default(),
        }
    }
}

/// A page that keeps a depth it declares restorable, a scroll it does
/// not, and the value of a binding it is given none of, restorable too;
/// a person's press sets the depth to 3, the scroll to 40 and the path to
/// 5, by the page's own handler.
fn page(view: &mut ViewContext<'_, PageSeen>) -> Result<NodeElement, Error> {
    let depth = view.keep_restorable("depth", || 1_u64);
    let scroll = view.keep(|| 0_u64);
    let path = view.binding_restorable("path", None, || 0_u64);
    view.props().0.set(Some((depth, scroll, path)));
    let text = format!(
        "{} {} {}",
        view.read(depth)?,
        view.read(scroll)?,
        view.read(path)?
    );
    let scrolled = view.handler(move |signals, (): &()| {
        if let Ok(depth) = signals.write(depth) {
            *depth = 3;
        }
        if let Ok(scroll) = signals.write(scroll) {
            *scroll = 40;
        }
        signals.set(path, 5).unwrap_or_default();
    });
    Ok(NodeElement::new(Label)
        .set(Text, text)
        .on(Activate, scrolled))
}

/// A person scrolls the page at `at`, and the turn ends.
fn scroll_page(window: &mut Shown<Pages>, at: &[usize]) {
    window.press(at, Activate, &());
    window.flush();
    let (depth, scroll, path) = window.runtime.state().seen.last();
    let runtime = &window.runtime;
    assert_eq!(
        (
            runtime.read(depth),
            runtime.read(scroll),
            runtime.read(path)
        ),
        (Ok(&3), Ok(&40), Ok(&5))
    );
}

/// Writes whether the page is shown, and flushes.
fn show_page(window: &mut Shown<Pages>, now: bool) {
    let shown = window.runtime.state().shown;
    window
        .runtime
        .handle(|pages| pages.write(shown).map(|held| *held = now))
        .expect("nothing is refused")
        .expect("the signal is the runtime's");
    window.flush();
}

/// The page shown again as it was left: its restorable values back, its
/// plain one anew, those before freed.
fn assert_restored(runtime: &Runtime<Pages>, before: PageValues) {
    let (depth, scroll, path) = runtime.state().seen.last();
    assert_ne!(depth, before.0);
    assert_eq!(runtime.read(depth), Ok(&3));
    assert_eq!(runtime.read(scroll), Ok(&0));
    assert_eq!(runtime.read(path), Ok(&5));
    assert!(matches!(runtime.read(before.0), Err(Error::Freed { .. })));
}

/// A window that shows the page in a column, or in a row where its state
/// says so: the page's place the same, the node holding it another.
fn rewrapped_pages(view: &mut StateContext<'_, Pages>) -> Result<NodeElement, Error> {
    let shown = view.state().shown;
    let seen = view.state().seen.clone();
    let holder = if *view.read(shown)? {
        NodeElement::new(Column)
    } else {
        NodeElement::new(Label)
    };
    Ok(NodeElement::new(Column).child(holder.child(scope(seen, page))))
}

/// Verifies: R4.3. Technique: state-transition. Oracle: specification.
/// A page whose holding node is made new keeps its restorable values.
#[test]
fn a_restorable_kept_value_comes_back_when_the_node_holding_its_scope_is_made_new() {
    let runtime = Runtime::new(Pages::new).checking(Checking::Once);
    let mut window = Shown::mount(runtime, rewrapped_pages);
    scroll_page(&mut window, &[0, 0]);
    let before = window.runtime.state().seen.last();
    show_page(&mut window, false);
    assert_restored(&window.runtime, before);
}

/// A window that shows the page while its state says so.
fn window_of_pages(view: &mut StateContext<'_, Pages>) -> Result<NodeElement, Error> {
    let shown = view.state().shown;
    let seen = view.state().seen.clone();
    let column = NodeElement::new(Column);
    Ok(if *view.read(shown)? {
        column.child(scope(seen, page))
    } else {
        column
    })
}

/// Verifies: R4.3. Technique: state-transition. Oracle: specification.
/// A value declared restorable comes back to the scope shown again at the
/// same path; one not declared so starts anew.
#[test]
fn a_restorable_kept_value_comes_back_at_its_path_and_a_plain_one_starts_anew() {
    let runtime = Runtime::new(Pages::new).checking(Checking::Once);
    let mut window = Shown::mount(runtime, window_of_pages);
    scroll_page(&mut window, &[0]);
    let before = window.runtime.state().seen.last();
    show_page(&mut window, false);
    show_page(&mut window, true);
    assert_restored(&window.runtime, before);
}

/// The shelf, and an effect of the app's that reads the value row 0 kept:
/// a handle kept past its scope.
fn watched_shelf(view: &mut StateContext<'_, Shelf>) -> Result<NodeElement, Error> {
    view.effect(|effect| {
        let watched = effect.state().seen.handles.borrow().get(&0).copied();
        watched.map_or(Ok(()), |kept| effect.read(kept).map(|_| ()))
    });
    shelf(view)
}

/// Verifies: R4.3. Technique: fault-injection. Oracle: specification.
/// An effect that still reads a kept value once its row is gone runs
/// again, and its read is refused with the error that says so.
#[test]
fn a_computation_that_reads_a_kept_value_past_its_scope_is_refused() {
    let mut runtime = Runtime::new(|signals| Shelf::new(signals, vec![0, 1]));
    let shown = runtime
        .mount((), watched_shelf)
        .expect("nothing is refused");
    assert_eq!(shown.counts.effects, 1);
    write_order(&mut runtime, &[1]);
    assert!(matches!(
        runtime.flush(),
        Err(Error::Freed { value: "u64", .. })
    ));
}

/// A drawer: keeps a label and whether it is open, which a person's press
/// toggles by the drawer's own handler, and while open one more value and
/// a binding of the app's value it is given.
fn drawer(view: &mut ViewContext<'_, Binding<u8>>) -> Result<NodeElement, Error> {
    let shared = *view.props();
    let label = view.keep(|| 1_u8);
    let open = view.keep(|| true);
    let toggle = view.handler(move |signals, (): &()| {
        if let Ok(open) = signals.write(open) {
            *open = !*open;
        }
    });
    let mut text = view.read(label)?.to_string();
    if *view.read(open)? {
        let contents = view.keep(|| 2_u8);
        let shared = view.binding(Some(shared), || 3);
        text.push_str(&view.read(contents)?.to_string());
        text.push_str(&view.read(shared)?.to_string());
    }
    Ok(NodeElement::new(Label).set(Text, text).on(Activate, toggle))
}

/// A window of the drawer, given a binding of the app's value.
fn drawer_window(view: &mut StateContext<'_, Signal<u8>>) -> NodeElement {
    NodeElement::new(Column).child(scope(Binding::new(*view.state()), drawer))
}

/// Verifies: R4.3. Technique: state-transition. Oracle: specification.
/// A value a run keeps no more is freed then, and made anew when a later
/// run keeps it again; a binding given is the app's, and stays.
#[test]
fn a_value_a_run_keeps_no_more_is_freed() {
    let runtime = Runtime::new(|signals| signals.add(9_u8));
    let mut window = Shown::mount(runtime, drawer_window);
    assert_eq!(window.runtime.signals(), 4);
    for (text, live) in [("1", 3), ("129", 4)] {
        window.press(&[0], Activate, &());
        window.flush();
        let label = window.mirror.picture_of(&window.node(&[0]));
        assert_eq!(
            label.properties,
            [("text", atomos_view::PropertyValue::from(String::from(text)))]
        );
        assert_eq!(window.runtime.signals(), live);
    }
    assert_eq!(window.runtime.read(*window.runtime.state()), Ok(&9));
}

/// The two values a gated component keeps after its conditional one.
type GatedValues = (Signal<u8>, Signal<u8>);

/// What the test sees of the gated component: what its last run kept.
#[derive(Clone, Default)]
struct GatedSeen(Rc<Cell<Option<GatedValues>>>);

/// What the test sees is no part of what the component shows.
impl PartialEq for GatedSeen {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

/// The gated component's props: whether its conditional keep runs,
/// whether that keep is of the type of the keeps after it, and what the
/// test sees.
#[derive(Clone, PartialEq)]
struct Gated {
    open: bool,
    same: bool,
    seen: GatedSeen,
}

/// A component that breaks rule 1: a conditional keep before two others.
fn gated(view: &mut ViewContext<'_, Gated>) -> Result<NodeElement, Error> {
    let Gated { open, same, seen } = view.props();
    if *open && *same {
        let _: Signal<u8> = view.keep(|| 0_u8);
    } else if *open {
        let _: Signal<u16> = view.keep(|| 0_u16);
    }
    let later = view.keep(|| 9_u8);
    let tail = view.keep(|| 7_u8);
    seen.0.set(Some((later, tail)));
    let text = format!("{} {}", view.read(later)?, view.read(tail)?);
    Ok(NodeElement::new(Label).set(Text, text))
}

/// The window of the gated component: whether it is open, the app's,
/// whether its conditional keep is of the same type, and what the test
/// sees.
struct Gate {
    open: Signal<bool>,
    same: bool,
    seen: GatedSeen,
}

/// The window: the gated component, open as the state says.
fn gated_window(view: &mut StateContext<'_, Gate>) -> Result<NodeElement, Error> {
    let gate = view.state();
    let (same, seen) = (gate.same, gate.seen.clone());
    let open = *view.read(gate.open)?;
    Ok(NodeElement::new(Column).child(scope(Gated { open, same, seen }, gated)))
}

/// Verifies: R4.3. Technique: decision-table. Oracle: specification.
/// Rule 1's warning, as `ViewContext::keep` says it: once a conditional
/// keep before others is kept no more, the later keep takes its place --
/// the earlier value where the type matches, else it and every keep
/// after it start anew from their initialisers. No check refuses either.
#[test]
fn a_conditional_keep_before_others_hands_its_place_to_the_later_keep() {
    // Whether the conditional keep is of the later keeps' type; what the
    // later keeps read once it is kept no more.
    for (same, after) in [(true, (0, 1)), (false, (9, 7))] {
        let runtime = Runtime::new(|signals| Gate {
            open: signals.add(true),
            same,
            seen: GatedSeen::default(),
        });
        let mut window = Shown::mount(runtime, gated_window);
        let seen = window.runtime.state().seen.clone();
        let (later, tail) = seen.0.get().expect("the component ran");
        let open = window.runtime.state().open;
        window
            .runtime
            .handle(|gate| -> Result<(), Error> {
                *gate.write(later)? = 1;
                *gate.write(tail)? = 2;
                *gate.write(open)? = false;
                Ok(())
            })
            .expect("nothing is refused")
            .expect("the values are the runtime's");
        window.flush();
        let (later, tail) = seen.0.get().expect("the component ran");
        let runtime = &window.runtime;
        assert_eq!(
            (runtime.read(later), runtime.read(tail)),
            (Ok(&after.0), Ok(&after.1)),
            "same type: {same}"
        );
    }
}
