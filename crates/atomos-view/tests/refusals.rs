// SPDX-License-Identifier: Apache-2.0

//! A refused flush changes nothing (the runtime's *A refused flush*): a
//! round's views run as one whole, so a refusal -- two children keyed
//! alike, a handler or a view another runtime made -- leaves the runtime's
//! records and the caller's tree as the flush found them, the runtime in
//! use, and the next flush trying again what was refused. A refusal once a
//! round's effects ran holds the whole rounds before it, their changes
//! given with the next flush. Nothing is mended on the view's behalf.

mod common;

use std::cell::RefCell;
use std::rc::Rc;

use atomos_view::{
    Change, Checking, Element, Error, Flushed, Handler, NodeElement, PropertyValue, Runtime,
    Signal, StateContext, ViewContext, ViewNodeId, scope,
};
use proptest::prelude::{Strategy, any, prop, prop_assert, prop_assert_eq, proptest};
use proptest::sample::Index;

use common::kinds::{Activate, Button, Column, Label, Text};
use common::mirror::{Mirror, Picture};

/// Where a fault is put: in the root's own output, or in the section's, a
/// scope the root shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum At {
    Root,
    Section,
}

/// A fault of the program a view shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fault {
    /// Two children keyed alike.
    Doubled,
    /// A handler another runtime made.
    Handler,
    /// A view of another runtime's state.
    View,
}

/// What another runtime's view left for this one's views to carry in --
/// as no view should, around the runtime: a handler of its own, and a view
/// of its state.
#[derive(Default)]
struct Carried {
    handler: Option<Handler<()>>,
    element: Option<Element>,
}

/// The noticeboard: a title, a section of rows -- each a key, which the app
/// should make unique and, as a fault, does not always --, and the faults
/// its views show where the test puts them.
struct Noticeboard {
    title: Signal<String>,
    /// How often the noticeboard's effect saw the title.
    seen: Signal<u64>,
    rows: Vec<u64>,
    section: bool,
    faults: Vec<(Fault, At)>,
    carried: Rc<RefCell<Carried>>,
}

impl Noticeboard {
    /// Whether `fault` is put at `at`.
    fn has(&self, fault: Fault, at: At) -> bool {
        self.faults.contains(&(fault, at))
    }
}

/// The faults a view at `at` shows, selected.
fn faults_at(view: &mut StateContext<'_, Noticeboard>, at: At) -> [bool; 3] {
    view.select(move |noticeboard: &Noticeboard| {
        [Fault::Doubled, Fault::Handler, Fault::View].map(|fault| noticeboard.has(fault, at))
    })
}

/// Puts the faults `faults` says into `node`, a view's output: two more
/// children keyed alike, the carried handler and the carried view.
fn faulty(
    view: &mut StateContext<'_, Noticeboard>,
    node: NodeElement,
    [doubled, handler, element]: [bool; 3],
) -> NodeElement {
    let carried = Rc::clone(&view.state().carried);
    let mut node = node;
    if doubled {
        node = node.keyed(["doubled", "doubled"].map(|key| (key, NodeElement::new(Label))));
    }
    if handler && let Some(handler) = carried.borrow().handler.clone() {
        node = node.on(Activate, handler);
    }
    if element && let Some(element) = carried.borrow_mut().element.take() {
        node = node.child(element);
    }
    node
}

/// The noticeboard's root: its title, read from its signal, and the section
/// while it is shown; an effect counts the titles it sees.
fn noticeboard(view: &mut StateContext<'_, Noticeboard>) -> Result<NodeElement, Error> {
    let (title, seen) = (view.state().title, view.state().seen);
    let text = view.read(title)?.clone();
    let section = view.select(|noticeboard: &Noticeboard| noticeboard.section);
    let faults = faults_at(view, At::Root);
    view.effect(move |effect| {
        effect.read(title)?;
        *effect.write(seen)? += 1;
        Ok(())
    });
    let mut column =
        NodeElement::new(Column).keyed([("title", NodeElement::new(Label).set(Text, text))]);
    if section {
        column = column.keyed([("section", view.scope((), section_view))]);
    }
    Ok(faulty(view, column, faults))
}

/// The section: a row for each key, by its key.
fn section_view(view: &mut StateContext<'_, Noticeboard>) -> NodeElement {
    let rows = view.select(|noticeboard: &Noticeboard| noticeboard.rows.clone());
    let faults = faults_at(view, At::Section);
    let column =
        NodeElement::new(Column).keyed(rows.into_iter().map(|key| (key, scope(key, notice_row))));
    faulty(view, column, faults)
}

/// A row: its key and how often it was pressed, a value it keeps, given
/// back where the row is shown again.
fn notice_row(view: &mut ViewContext<'_, u64>) -> Result<NodeElement, Error> {
    let presses = view.keep_restorable("presses", || 0_u64);
    let text = format!("{} {}", view.props(), view.read(presses)?);
    let press = view.handler(move |signals, (): &()| {
        if let Ok(held) = signals.write(presses) {
            *held += 1;
        }
    });
    Ok(NodeElement::new(Label).set(Text, text).on(Activate, press))
}

/// Another window, whose view leaves its handler and a view of its state
/// in the cell the noticeboard's views carry them in from.
struct Elsewhere {
    carried: Rc<RefCell<Carried>>,
    round: u64,
}

/// Its root: leaves what it leaves anew on every run.
fn elsewhere(view: &mut StateContext<'_, Elsewhere>) -> NodeElement {
    let round = view.select(|elsewhere: &Elsewhere| elsewhere.round);
    let handler = view.handler(|other, ()| other.round += 1);
    let element = view.scope((), elsewhere_label);
    *view.state().carried.borrow_mut() = Carried {
        handler: Some(handler.clone()),
        element: Some(element),
    };
    NodeElement::new(Label)
        .set(Text, round.to_string())
        .on(Activate, handler)
}

/// A label, as a view of the other window's state.
fn elsewhere_label(_: &mut StateContext<'_, Elsewhere>) -> NodeElement {
    NodeElement::new(Label)
}

/// A noticeboard shown, the other window beside it, and the tree the noticeboard's
/// flushes built.
struct Desk {
    runtime: Runtime<Noticeboard>,
    elsewhere: Runtime<Elsewhere>,
    mirror: Mirror,
}

impl Desk {
    /// The noticeboard of the rows `rows`, shown, checked as `checking` says.
    fn new(rows: Vec<u64>, checking: Checking) -> Self {
        let carried = Rc::new(RefCell::new(Carried::default()));
        let mut other = Runtime::new({
            let carried = Rc::clone(&carried);
            move |_| Elsewhere { carried, round: 0 }
        })
        .checking(Checking::Once);
        other
            .mount((), elsewhere)
            .expect("the other window is shown");
        let mut runtime = Runtime::new(move |signals| Noticeboard {
            title: signals.add(String::from("noticeboard")),
            seen: signals.add(0),
            rows,
            section: true,
            faults: Vec::new(),
            carried,
        })
        .checking(checking);
        let shown = runtime
            .mount((), noticeboard)
            .expect("the noticeboard is shown");
        let mut mirror = Mirror::default();
        mirror.apply(&shown.changes);
        Self {
            runtime,
            elsewhere: other,
            mirror,
        }
    }

    /// A flush, the other window's view run first so that it leaves a new
    /// view to carry in; its changes go to the tree where it is not
    /// refused.
    fn flush(&mut self) -> Result<Flushed, Error> {
        self.elsewhere.handle(|elsewhere| elsewhere.round += 1);
        self.elsewhere.flush()?;
        let flushed = self.runtime.flush()?;
        self.mirror.apply(&flushed.changes);
        Ok(flushed)
    }

    /// Runs `change` on the noticeboard's state, as a handler.
    fn change(&mut self, change: impl FnOnce(&mut Noticeboard)) {
        self.runtime.handle(|noticeboard| change(noticeboard));
    }

    /// The noticeboard's title, written through its signal.
    fn retitle(&mut self, title: &str) {
        let signal = self.runtime.state().title;
        self.runtime.handle(|noticeboard| {
            if let Ok(held) = noticeboard.write(signal) {
                title.clone_into(held);
            }
        });
    }

    /// The rows' nodes, in order, where the section is shown.
    fn rows(&self) -> Vec<ViewNodeId> {
        let root = self.mirror.root().expect("the noticeboard is shown");
        self.mirror
            .children(&root)
            .get(1)
            .map_or_default(|section| self.mirror.children(section))
    }

    /// What the runtime and the tree hold: the picture, the nodes and the
    /// signals named, and the titles the effect saw.
    fn held(&self) -> (Option<Picture>, usize, usize, u64) {
        let seen = self.runtime.state().seen;
        (
            self.mirror.picture(),
            self.runtime.nodes(),
            self.runtime.signals(),
            *self.runtime.read(seen).expect("the runtime's own signal"),
        )
    }
}

/// The text of the node at `path` below the root of `picture`.
fn text_at(picture: Option<&Picture>, path: &[usize]) -> Option<PropertyValue> {
    let mut node = picture?;
    for at in path {
        node = node.children.get(*at)?;
    }
    node.properties
        .iter()
        .find(|(word, _)| *word == "text")
        .map(|(_, value)| value.clone())
}

/// `text` as a property's value.
fn said(text: &str) -> PropertyValue {
    text.to_owned().into()
}

/// Puts a fault into a world's state.
type Faulting = fn(&mut Desk);

/// Verifies: R4.3. Technique: state-transition. Oracle: specification.
///
/// Two rows keyed alike refuse the flush in a section's output, in a
/// section shown anew and in the root's own output, each time while its
/// parent changed in the same round; the refused flush leaves the tree,
/// the nodes, the signals and the effect as they were, handlers and
/// dispatches run on, the next flush is refused again, and the one after
/// the mend brings every change made meanwhile.
#[test]
fn a_doubled_key_refuses_the_flush_in_a_row_a_new_scope_and_the_root_and_changes_nothing() {
    let faults: [(&str, Faulting); 3] = [
        ("row", |world| {
            world.change(|noticeboard| noticeboard.rows.push(1));
        }),
        ("new scope", |world| {
            // Pressed before it is taken down: its restorable value is one.
            let pressed = world.rows()[0].clone();
            assert!(world.runtime.dispatch(&pressed, Activate, &()));
            world.flush().expect("the press is shown");
            world.change(|noticeboard| noticeboard.section = false);
            world.flush().expect("the section is taken down");
            world.change(|noticeboard| {
                noticeboard.section = true;
                noticeboard.rows.push(2);
            });
        }),
        ("root", |world| {
            world.change(|noticeboard| noticeboard.faults.push((Fault::Doubled, At::Root)));
        }),
    ];
    for (name, fault) in faults {
        let mut world = Desk::new(vec![1, 2], Checking::Twice);
        fault(&mut world);
        world.retitle("renamed");
        let before = world.held();
        let refusal = world.flush().expect_err(name);
        assert!(
            matches!(&refusal, Error::Duplicated { .. }),
            "{name}: {refusal:?}"
        );
        assert_eq!(world.held(), before, "{name}");
        assert_eq!(
            text_at(world.held().0.as_ref(), &[0]),
            Some(said("noticeboard")),
            "{name}"
        );
        // Used on: a person presses a row, and the flush is refused again.
        let pressed = world.rows().first().cloned();
        if let Some(pressed) = pressed {
            assert!(world.runtime.dispatch(&pressed, Activate, &()), "{name}");
        }
        assert_eq!(world.flush().err(), Some(refusal), "{name}");
        assert_eq!(world.held(), before, "{name}");
        world.change(|noticeboard| {
            noticeboard.faults.clear();
            noticeboard.rows = vec![1, 2];
        });
        world.flush().expect(name);
        let (picture, ..) = world.held();
        assert_eq!(
            text_at(picture.as_ref(), &[0]),
            Some(said("renamed")),
            "{name}"
        );
        assert_eq!(
            text_at(picture.as_ref(), &[1, 0]),
            Some(said("1 1")),
            "{name}"
        );
        assert_eq!(world.held().3, 2, "{name}: the effect saw two titles");
    }
}

/// Verifies: R4.3. Technique: state-transition. Oracle: specification.
///
/// A handler and a view another runtime made are refused where a later
/// flush shows them, at the root and in the section after its parent
/// changed; the refused flush changes nothing, the next is refused again,
/// and once the view gives them no more the flush shows what changed.
#[test]
fn a_handler_and_a_view_of_another_runtime_are_refused_at_the_root_and_in_a_scope() {
    for fault in [Fault::Handler, Fault::View] {
        for at in [At::Root, At::Section] {
            let mut world = Desk::new(vec![3], Checking::Once);
            world.change(|noticeboard| noticeboard.faults.push((fault, at)));
            world.retitle("carried");
            let before = world.held();
            let refusal = world.flush().expect_err("another runtime's part");
            match (fault, &refusal) {
                (
                    Fault::Handler,
                    Error::ForeignHandler {
                        view,
                        event: "activate",
                    },
                )
                | (Fault::View, Error::ForeignState { view, .. }) => assert!(
                    view.ends_with(if at == At::Root {
                        "::noticeboard"
                    } else {
                        "::section_view"
                    }),
                    "{view}"
                ),
                _ => panic!("{fault:?} at {at:?}: {refusal:?}"),
            }
            assert_eq!(world.held(), before);
            assert_eq!(world.flush().err(), Some(refusal));
            world.change(|noticeboard| noticeboard.faults.clear());
            world.flush().expect("nothing carried in");
            assert_eq!(
                text_at(world.held().0.as_ref(), &[0]),
                Some(said("carried"))
            );
        }
    }
}

/// Two labels: one keyed "first", and one keyed and titled by `title` --
/// two children keyed alike while the title is "first".
fn keyed_by_title(title: String) -> NodeElement {
    NodeElement::new(Column).keyed([
        (String::from("first"), NodeElement::new(Label)),
        (title.clone(), NodeElement::new(Label).set(Text, title)),
    ])
}

/// Another root of the noticeboard: its title keys a label, beside one
/// keyed "first".
fn captioned_board(view: &mut StateContext<'_, Noticeboard>) -> Result<NodeElement, Error> {
    let title = view.state().title;
    Ok(keyed_by_title(view.read(title)?.clone()))
}

/// Verifies: R4.3. Technique: state-transition. Oracle: specification.
///
/// A root mounted in place of another and refused is not shown: the one
/// shown before stays and its handlers run. The refused root waits: every
/// flush after tries it again, refused while its keys stay doubled, and the
/// first after the mend shows it in the old one's place.
#[test]
fn a_root_refused_in_place_of_another_waits_and_is_shown_once_mended() {
    let mut world = Desk::new(vec![4, 5], Checking::Twice);
    world.retitle("first");
    world.flush().expect("the new title is shown");
    let before = world.held();
    let refusal = world
        .runtime
        .mount((), captioned_board)
        .expect_err("two children keyed alike");
    assert!(matches!(refusal, Error::Duplicated { .. }), "{refusal:?}");
    assert_eq!(world.held(), before);
    let row = world.rows()[1].clone();
    assert!(world.runtime.dispatch(&row, Activate, &()));
    assert_eq!(world.flush().err(), Some(refusal));
    assert_eq!(world.held(), before);
    world.retitle("second");
    let flushed = world.flush().expect("the mended root is shown");
    assert!(
        flushed
            .changes
            .iter()
            .any(|change| matches!(change, Change::Root { .. })),
        "{flushed:?}"
    );
    let shown = world.held().0.expect("a root is shown");
    assert_eq!(
        (shown.children.len(), text_at(Some(&shown), &[1])),
        (2, Some(said("second")))
    );
    // Shown, it waits no more.
    assert_eq!(world.flush().map(|flushed| flushed.changes), Ok(Vec::new()));
}

/// A window of one title.
struct Caption {
    title: Signal<String>,
}

/// Its root: the title keys a label, beside one keyed "first".
fn captioned(view: &mut StateContext<'_, Caption>) -> Result<NodeElement, Error> {
    let title = view.state().title;
    Ok(keyed_by_title(view.read(title)?.clone()))
}

/// Verifies: R4.3. Technique: state-transition. Oracle: specification.
///
/// A window's first root refused is not shown, and the runtime shows
/// nothing; the root waits, refused again by the next flush while its
/// keys stay doubled, and shown by the first after the mend.
#[test]
fn a_first_root_refused_waits_and_is_shown_once_mended() {
    let mut runtime = Runtime::new(|signals| Caption {
        title: signals.add(String::from("first")),
    })
    .checking(Checking::Twice);
    let refusal = runtime
        .mount((), captioned)
        .expect_err("two children keyed alike");
    assert!(matches!(refusal, Error::Duplicated { .. }), "{refusal:?}");
    assert_eq!(runtime.nodes(), 0);
    assert_eq!(runtime.flush().err(), Some(refusal));
    assert_eq!(runtime.nodes(), 0);
    let title = runtime.state().title;
    runtime.handle(|caption| {
        if let Ok(held) = caption.write(title) {
            "second".clone_into(held);
        }
    });
    let flushed = runtime.flush().expect("the mended root is shown");
    let mut mirror = Mirror::default();
    mirror.apply(&flushed.changes);
    let shown = mirror.picture().expect("a root is shown");
    assert_eq!(
        (
            runtime.nodes(),
            shown.children.len(),
            text_at(Some(&shown), &[1])
        ),
        (3, 2, Some(said("second")))
    );
    assert_eq!(
        runtime.flush().map(|flushed| flushed.changes),
        Ok(Vec::new())
    );
}

/// A source, a signal an effect copies it into, and whether the copy's
/// view keys two children alike once the copy is past two.
struct Chain {
    source: Signal<u64>,
    echo: Signal<u64>,
}

/// The source's label, above the copy's scope; an effect copies the
/// source.
fn chain(view: &mut StateContext<'_, Chain>) -> Result<NodeElement, Error> {
    let (source, echo) = (
        view.select(|chain: &Chain| chain.source),
        view.select(|chain: &Chain| chain.echo),
    );
    let value = *view.read(source)?;
    view.effect(move |effect| {
        let copied = *effect.read(source)?;
        *effect.write(echo)? = copied;
        Ok(())
    });
    Ok(NodeElement::new(Column)
        .child(NodeElement::new(Label).set(Text, value.to_string()))
        .child(view.scope((), echoed)))
}

/// The copy, in two labels keyed by it -- alike past two, a fault.
fn echoed(view: &mut StateContext<'_, Chain>) -> Result<NodeElement, Error> {
    let echo = view.select(|chain: &Chain| chain.echo);
    let copied = *view.read(echo)?;
    let keys = if copied > 2 { [1_u64, 1] } else { [1, 2] };
    Ok(NodeElement::new(Column)
        .keyed(keys.map(|key| (key, NodeElement::new(Label).set(Text, copied.to_string())))))
}

/// Verifies: R4.3. Technique: state-transition. Oracle: specification.
///
/// A refusal in a flush's second round, after the first round's effect
/// ran, holds the first round: its changes are not given with the refusal
/// and are given first by the next flush that is not refused; the second
/// round changes nothing, and is refused again until a handler mends it.
#[test]
fn a_refusal_after_a_round_s_effects_holds_the_whole_rounds_before_it() {
    let mut runtime = Runtime::new(|signals| Chain {
        source: signals.add(1),
        echo: signals.add(0),
    })
    .checking(Checking::Twice);
    let mut mirror = Mirror::default();
    mirror.apply(&runtime.mount((), chain).expect("shown").changes);
    let before = mirror.picture();
    let (source, echo) = (runtime.state().source, runtime.state().echo);
    runtime
        .handle(|chain| chain.write(source).map(|held| *held = 5))
        .expect("its own");
    let refusal = runtime.flush().expect_err("the copy's keys are alike");
    assert!(
        matches!(&refusal, Error::Duplicated { view, .. } if view.ends_with("::echoed")),
        "{refusal:?}"
    );
    // The effect ran: its write stands.
    assert_eq!(runtime.read(echo), Ok(&5));
    assert_eq!(runtime.flush().err(), Some(refusal));
    assert_eq!(mirror.picture(), before);
    runtime
        .handle(|chain| chain.write(echo).map(|held| *held = 2))
        .expect("its own");
    let flushed = runtime.flush().expect("the copy is mended");
    assert!(
        matches!(flushed.changes.first(), Some(Change::Set { value, .. }) if *value == said("5")),
        "{:?}",
        flushed.changes
    );
    assert_eq!(flushed.counts.effects, 1);
    mirror.apply(&flushed.changes);
    let picture = mirror.picture();
    assert_eq!(text_at(picture.as_ref(), &[0]), Some(said("5")));
    assert_eq!(text_at(picture.as_ref(), &[1, 1]), Some(said("2")));
}

/// A source, the signal an effect copies it into, and how often the
/// button was pressed.
struct Relay {
    source: Signal<u64>,
    echo: Signal<u64>,
    presses: u64,
}

/// A button keyed by the source -- a new node for each value --, above the
/// copy's scope; an effect copies the source.
fn relay(view: &mut StateContext<'_, Relay>) -> Result<NodeElement, Error> {
    let (source, echo) = (
        view.select(|relay: &Relay| relay.source),
        view.select(|relay: &Relay| relay.echo),
    );
    let value = *view.read(source)?;
    view.effect(move |effect| {
        let copied = *effect.read(source)?;
        *effect.write(echo)? = copied;
        Ok(())
    });
    let press = view.handler(|relay, ()| relay.presses += 1);
    Ok(NodeElement::new(Column)
        .keyed([(value, NodeElement::new(Button).on(Activate, press))])
        .child(view.scope((), relayed)))
}

/// The copy, in two labels keyed alike past two, a fault.
fn relayed(view: &mut StateContext<'_, Relay>) -> Result<NodeElement, Error> {
    let echo = view.select(|relay: &Relay| relay.echo);
    let copied = *view.read(echo)?;
    let keys = if copied > 2 { [1_u64, 1] } else { [1, 2] };
    Ok(NodeElement::new(Column).keyed(keys.map(|key| (key, NodeElement::new(Label)))))
}

/// Verifies: R4.3. Technique: state-transition. Oracle: specification.
///
/// A node a held round removed -- the first round replaced it, a later
/// round was refused -- is still shown to the caller until the refusal is
/// mended; a dispatch to it is answered as to a node that is gone: it runs
/// nothing, and never the handler of the node shown in its place, whose
/// place among the nodes is the same. Once mended, the flush gives the
/// held changes and the new node runs its handler.
#[test]
fn a_node_a_held_round_removed_runs_nothing_and_never_another_s_handler() {
    let mut runtime = Runtime::new(|signals| Relay {
        source: signals.add(1),
        echo: signals.add(0),
        presses: 0,
    })
    .checking(Checking::Twice);
    let mut mirror = Mirror::default();
    mirror.apply(&runtime.mount((), relay).expect("shown").changes);
    let root = mirror.root().expect("shown");
    let removed = mirror.children(&root)[0].clone();
    assert!(runtime.dispatch(&removed, Activate, &()));
    let (source, echo) = (runtime.state().source, runtime.state().echo);
    runtime
        .handle(|relay| relay.write(source).map(|held| *held = 5))
        .expect("its own");
    runtime.flush().expect_err("the copy's keys are alike");
    // The caller still shows the button the held round removed.
    assert_eq!(mirror.children(&root)[0], removed);
    assert!(!runtime.dispatch(&removed, Activate, &()));
    assert_eq!(runtime.state().presses, 1);
    runtime
        .handle(|relay| relay.write(echo).map(|held| *held = 2))
        .expect("its own");
    mirror.apply(&runtime.flush().expect("the copy is mended").changes);
    let shown = mirror.children(&root)[0].clone();
    assert_ne!(shown, removed);
    assert_eq!(shown.index(), removed.index());
    assert!(!runtime.dispatch(&removed, Activate, &()));
    assert!(runtime.dispatch(&shown, Activate, &()));
    assert_eq!(runtime.state().presses, 2);
}

/// Effects, kept and left, that refuse while the state says so, and a
/// count of the effects that ran.
struct Flaky {
    refuses: bool,
    trigger: Signal<u64>,
    runs: Signal<u64>,
}

/// Declares a kept effect that refuses while the state says so, then one
/// that counts; both read the trigger.
fn flaky(view: &mut StateContext<'_, Flaky>) -> NodeElement {
    let (trigger, runs) = (
        view.select(|flaky: &Flaky| flaky.trigger),
        view.select(|flaky: &Flaky| flaky.runs),
    );
    view.effect(move |effect| {
        effect.read(trigger)?;
        if effect.state().refuses {
            return Err(Error::Unequal { view: "flaky" });
        }
        Ok(())
    });
    view.effect(move |effect| {
        effect.read(trigger)?;
        *effect.write(runs)? += 1;
        Ok(())
    });
    NodeElement::new(Label)
}

/// Verifies: R4.3. Technique: fault-injection. Oracle: specification.
///
/// A kept effect refused runs again at the next flush, with those after
/// it; a one-off effect refused is spent, and those after it run at the
/// next flush.
#[test]
fn an_effect_refused_runs_again_and_a_one_off_one_is_spent() {
    let mut runtime = Runtime::new(|signals| Flaky {
        refuses: false,
        trigger: signals.add(0),
        runs: signals.add(0),
    })
    .checking(Checking::Twice);
    runtime.mount((), flaky).expect("shown");
    let (trigger, runs) = (runtime.state().trigger, runtime.state().runs);
    assert_eq!(runtime.read(runs), Ok(&1));
    runtime
        .handle(|flaky| {
            flaky.refuses = true;
            flaky.write(trigger).map(|held| *held += 1)
        })
        .expect("its own");
    assert!(matches!(
        runtime.flush(),
        Err(Error::Unequal { view: "flaky" })
    ));
    assert_eq!(runtime.read(runs), Ok(&1));
    runtime.handle(|flaky| flaky.refuses = false);
    // The refused flush's round is held, its refused effect counted.
    assert_eq!(runtime.flush().map(|flushed| flushed.counts.effects), Ok(3));
    assert_eq!(runtime.read(runs), Ok(&2));
    // Two one-off effects, the first refusing.
    runtime.handle(|flaky| {
        flaky.effect(|_| Err(Error::Unequal { view: "once" }));
        flaky.effect(move |effect| {
            *effect.write(runs)? += 10;
            Ok(())
        });
    });
    assert!(matches!(
        runtime.flush(),
        Err(Error::Unequal { view: "once" })
    ));
    assert_eq!(runtime.read(runs), Ok(&2));
    assert_eq!(runtime.flush().map(|flushed| flushed.counts.effects), Ok(2));
    assert_eq!(runtime.read(runs), Ok(&12));
    assert_eq!(runtime.flush().map(|flushed| flushed.counts.effects), Ok(0));
}

/// A number, whether the second of two scopes keys two children alike,
/// and the count of the runs of the first's effects.
struct Siblings {
    number: u64,
    doubled: bool,
    runs: Signal<u64>,
}

/// Two scopes side by side.
fn siblings(view: &mut StateContext<'_, Siblings>) -> NodeElement {
    NodeElement::new(Column)
        .child(view.scope((), counting_runs))
        .child(view.scope((), doubling))
}

/// The number, and while it is odd as many effects as it says, each
/// counting its runs.
fn counting_runs(view: &mut StateContext<'_, Siblings>) -> NodeElement {
    let number = view.select(|siblings: &Siblings| siblings.number);
    let runs = view.select(|siblings: &Siblings| siblings.runs);
    if number % 2 == 1 {
        for _ in 0..number {
            view.effect(move |effect| {
                *effect.write(runs)? += 1;
                Ok(())
            });
        }
    }
    NodeElement::new(Label).set(Text, number.to_string())
}

/// One child, or two keyed alike.
fn doubling(view: &mut StateContext<'_, Siblings>) -> NodeElement {
    let doubled = view.select(|siblings: &Siblings| siblings.doubled);
    let keys: &[u64] = if doubled { &[1, 1] } else { &[1] };
    NodeElement::new(Column).keyed(keys.iter().map(|key| (*key, NodeElement::new(Label))))
}

/// Verifies: R4.3. Technique: state-transition. Oracle: specification.
///
/// A scope that ran in a round a later scope's refusal ends -- given a new
/// output, effects declared at a dropped effect's place and at new ones --
/// is put back whole: the tree shows what it showed, no effect runs, and
/// once the refusal is mended the flush runs the scope and its effects.
#[test]
fn what_a_scope_ran_before_a_sibling_s_refusal_is_put_back() {
    let mut runtime = Runtime::new(|signals| Siblings {
        number: 0,
        doubled: false,
        runs: signals.add(0),
    })
    .checking(Checking::Twice);
    let mut mirror = Mirror::default();
    mirror.apply(&runtime.mount((), siblings).expect("shown").changes);
    let runs = runtime.state().runs;
    for number in [1, 2] {
        runtime.handle(|siblings| siblings.number = number);
        mirror.apply(&runtime.flush().expect("no key doubled").changes);
    }
    // One effect ran, and was dropped.
    assert_eq!(runtime.read(runs), Ok(&1));
    let before = (mirror.picture(), runtime.nodes(), runtime.signals());
    runtime.handle(|siblings| {
        siblings.number = 3;
        siblings.doubled = true;
    });
    let refusal = runtime
        .flush()
        .expect_err("the second scope doubles its key");
    assert!(
        matches!(&refusal, Error::Duplicated { view, .. } if view.ends_with("::doubling")),
        "{refusal:?}"
    );
    assert_eq!(
        (mirror.picture(), runtime.nodes(), runtime.signals()),
        before
    );
    assert_eq!(runtime.read(runs), Ok(&1));
    assert_eq!(runtime.flush().err(), Some(refusal));
    runtime.handle(|siblings| siblings.doubled = false);
    let flushed = runtime.flush().expect("the key is mended");
    assert_eq!(flushed.counts.effects, 3);
    assert_eq!(runtime.read(runs), Ok(&4));
    mirror.apply(&flushed.changes);
    assert_eq!(text_at(mirror.picture().as_ref(), &[0]), Some(said("3")));
}

/// One act of a person, the app or the test on the noticeboard.
#[derive(Debug, Clone)]
enum Act {
    /// A row of the key, of six, whether or not one has it already.
    Add(u64),
    Remove(Index),
    /// The title written through its signal.
    Retitle(u8),
    /// A row pressed: its kept value written by its handler.
    Press(Index),
    /// The section taken down, or shown again.
    Section,
    Fault(Fault, At),
    /// The faults taken away and the rows' keys made unique.
    Mend,
    Flush,
}

fn act() -> impl Strategy<Value = Act> {
    let at = proptest::prop_oneof![
        proptest::strategy::Just(At::Root),
        proptest::strategy::Just(At::Section)
    ];
    let fault = proptest::prop_oneof![
        proptest::strategy::Just(Fault::Doubled),
        proptest::strategy::Just(Fault::Handler),
        proptest::strategy::Just(Fault::View),
    ];
    proptest::prop_oneof![
        3 => (0..6_u64).prop_map(Act::Add),
        2 => any::<Index>().prop_map(Act::Remove),
        1 => any::<u8>().prop_map(Act::Retitle),
        2 => any::<Index>().prop_map(Act::Press),
        1 => proptest::strategy::Just(Act::Section),
        2 => (fault, at).prop_map(|(fault, at)| Act::Fault(fault, at)),
        2 => proptest::strategy::Just(Act::Mend),
        4 => proptest::strategy::Just(Act::Flush),
    ]
}

/// Takes `act`, but a flush, on `world`; says whether a press reached a
/// handler.
fn take(world: &mut Desk, act: &Act) -> bool {
    match act {
        Act::Add(key) => world.change(|noticeboard| noticeboard.rows.push(*key)),
        Act::Remove(index) => world.change(|noticeboard| {
            if !noticeboard.rows.is_empty() {
                noticeboard.rows.remove(index.index(noticeboard.rows.len()));
            }
        }),
        Act::Retitle(number) => world.retitle(&format!("title {number}")),
        Act::Press(index) => {
            let rows = world.rows();
            if !rows.is_empty() {
                return world
                    .runtime
                    .dispatch(&rows[index.index(rows.len())], Activate, &());
            }
        }
        Act::Section => world.change(|noticeboard| noticeboard.section = !noticeboard.section),
        Act::Fault(fault, at) => world.change(|noticeboard| noticeboard.faults.push((*fault, *at))),
        Act::Mend => world.change(|noticeboard| {
            noticeboard.faults.clear();
            let mut seen = Vec::new();
            noticeboard.rows.retain(|key| {
                let first = !seen.contains(key);
                seen.push(*key);
                first
            });
        }),
        Act::Flush => {}
    }
    false
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: R4.3. Technique: property. Oracle: reference.
    ///
    /// The reference is the same noticeboard given the same steps, its flushes
    /// taken where the noticeboard's were not refused and left out where they
    /// were. Under any edits of the state and of its signals, presses of
    /// the rows and faults put in and mended, the noticeboard's every flush not
    /// refused gives the reference's record -- its changes, nodes named
    /// alike, its reruns and counts --, a refused one leaves the tree as it
    /// was, and after each act the tree, the nodes and signals named, the
    /// effect's count and the rows are the reference's.
    #[test]
    fn a_refused_flush_is_as_if_it_never_ran(steps in prop::collection::vec(act(), 1..60)) {
        let mut world = Desk::new(vec![1, 2], Checking::Once);
        let mut reference = Desk::new(vec![1, 2], Checking::Once);
        for act in steps.iter().chain([&Act::Mend, &Act::Flush]) {
            if let Act::Flush = act {
                let before = world.held();
                match world.flush() {
                    Ok(flushed) => {
                        let expected = reference.flush()?;
                        prop_assert_eq!(format!("{flushed:?}"), format!("{expected:?}"));
                    }
                    Err(refusal) => {
                        prop_assert!(
                            matches!(
                                refusal,
                                Error::Duplicated { .. }
                                    | Error::ForeignHandler { .. }
                                    | Error::ForeignState { .. }
                            ),
                            "{:?}",
                            refusal
                        );
                        prop_assert_eq!(world.held(), before);
                    }
                }
            } else {
                prop_assert_eq!(take(&mut world, act), take(&mut reference, act));
            }
            prop_assert_eq!(world.held(), reference.held());
            prop_assert_eq!(&world.runtime.state().rows, &reference.runtime.state().rows);
        }
    }
}
