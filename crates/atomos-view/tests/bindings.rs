// SPDX-License-Identifier: Apache-2.0

//! The one binding (the desktop's rulebook, R4.3, rule 3; the brief
//! uicomponentmodel1's item 3): made from a signal -- the app's, one a
//! model holds, one a component keeps --, read tracked, written with a
//! refusal where it is locked or freed, compared by its signal, and never
//! heard back as a person's input when set from outside.

mod common;

use std::cell::Cell;
use std::rc::Rc;

use atomos_view::{
    Binding, Error, Lock, NodeElement, Runtime, Signal, Signals, StateContext, ViewContext, scope,
};

use common::kinds::{Activate, Column, Emphasis, Label, Text};

/// Where the field's binding is made from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Made {
    /// None is given: the field keeps its value.
    Kept,
    /// A signal of the app.
    App,
    /// The app's signal, with a lock that refuses writes.
    Locked,
    /// A signal a model of the app holds among others.
    Model,
    /// A value the field's parent keeps.
    Parent,
}

/// A document model: signals among others.
struct Document {
    words: Signal<u64>,
    title: Signal<String>,
}

/// What the test sees of the field: the binding it used last, and how
/// often a person changed it.
#[derive(Clone, Default)]
struct Seen {
    binding: Rc<Cell<Option<Binding<u64>>>>,
    changed: Rc<Cell<usize>>,
}

/// What the test sees is no part of what the field shows: every field's
/// is the same.
impl PartialEq for Seen {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

/// The field's props: the binding its parent gives, if any, and what the
/// test sees of it.
#[derive(Clone, PartialEq)]
struct Field {
    given: Option<Binding<u64>>,
    seen: Seen,
}

/// The window's state: where the binding is made from, the signals it may
/// be made of, and what the test sees of the field.
struct Bound {
    made: Made,
    app: Signal<u64>,
    document: Document,
    lock: Signal<Lock>,
    seen: Seen,
}

impl Bound {
    /// The state of a window whose field's binding is made as `made`.
    fn new(signals: &mut Signals, made: Made) -> Self {
        Self {
            made,
            app: signals.add(0),
            document: Document {
                words: signals.add(0),
                title: signals.add(String::from("notes")),
            },
            lock: signals.add(Lock::Locked {
                reason: "set by the organisation".into(),
            }),
            seen: Seen::default(),
        }
    }

    /// The binding the field used last.
    fn seen(&self) -> Binding<u64> {
        self.seen.binding.get().expect("the field was shown")
    }
}

/// The window: titled by the document, and the field, given the binding
/// its state says.
fn bound_window(view: &mut StateContext<'_, Bound>) -> NodeElement {
    let bound = view.state();
    let title = view.read(bound.document.title).cloned().unwrap_or_default();
    let given = match bound.made {
        Made::Kept => None,
        Made::App => Some(Binding::new(bound.app)),
        Made::Locked => Some(Binding::locked_by(bound.app, bound.lock)),
        Made::Model => Some(Binding::new(bound.document.words)),
        Made::Parent => Some(Binding::new(view.keep(|| 5))),
    };
    let seen = bound.seen.clone();
    NodeElement::new(Column)
        .set(Text, title)
        .child(scope(Field { given, seen }, field))
}

/// A field showing its value, marked where it is locked; a person's press
/// adds one through the binding, by the field's own handler, which knows
/// no app's state.
fn field(view: &mut ViewContext<'_, Field>) -> Result<NodeElement, Error> {
    let Field { given, seen } = view.props();
    let bound = view.binding(*given, || 5);
    seen.binding.set(Some(bound));
    let changed = Rc::clone(&seen.changed);
    let value = *view.read(bound)?;
    let lock = view.lock(bound)?;
    let press = view.handler(move |signals, (): &()| {
        changed.set(changed.get() + 1);
        let next = signals.read(bound).map_or(0, |value| value + 1);
        signals.set(bound, next).unwrap_or_default();
    });
    Ok(NodeElement::new(Label)
        .set(Text, value.to_string())
        .set(Emphasis, !lock.writable())
        .on(Activate, press))
}

/// One row of the decision table: how the binding is made, and what a
/// write of 42 from outside gives.
struct Case {
    made: Made,
    shown: u64,
    written: Result<(), Error>,
    after: u64,
    signals: usize,
    app: u64,
    words: u64,
}

/// Verifies: R4.3. Technique: decision-table. Oracle: specification.
#[test]
fn a_binding_is_read_and_written_as_its_signal_and_its_lock_say() {
    let locked = Err(Error::Locked {
        reason: "set by the organisation".into(),
    });
    let table = [
        // The field keeps its own value: one signal more.
        Case {
            made: Made::Kept,
            shown: 5,
            written: Ok(()),
            after: 42,
            signals: 5,
            app: 0,
            words: 0,
        },
        Case {
            made: Made::App,
            shown: 0,
            written: Ok(()),
            after: 42,
            signals: 4,
            app: 42,
            words: 0,
        },
        Case {
            made: Made::Locked,
            shown: 0,
            written: locked,
            after: 0,
            signals: 4,
            app: 0,
            words: 0,
        },
        Case {
            made: Made::Model,
            shown: 0,
            written: Ok(()),
            after: 42,
            signals: 4,
            app: 0,
            words: 42,
        },
        // The parent keeps the value: one signal more.
        Case {
            made: Made::Parent,
            shown: 5,
            written: Ok(()),
            after: 42,
            signals: 5,
            app: 0,
            words: 0,
        },
    ];
    for case in table {
        let mut runtime = Runtime::new(|signals| Bound::new(signals, case.made));
        runtime.mount((), bound_window).expect("nothing is refused");
        let binding = runtime.state().seen();
        assert_eq!(runtime.read(binding), Ok(&case.shown), "{:?}", case.made);
        let writable = runtime
            .lock(binding)
            .expect("the lock is the runtime's")
            .writable();
        assert_eq!(writable, case.written.is_ok(), "{:?}", case.made);
        let written = runtime
            .handle(|state| state.set(binding, 42))
            .expect("nothing is refused");
        assert_eq!(written, case.written, "{:?}", case.made);
        let flushed = runtime.flush().expect("nothing is refused");
        // A set from outside runs the field again where it was written,
        // and is never heard as a person's change.
        assert_eq!(
            flushed.counts.ran,
            usize::from(written.is_ok()),
            "{:?}",
            case.made
        );
        assert_eq!(runtime.state().seen.changed.get(), 0, "{:?}", case.made);
        assert_eq!(runtime.read(binding), Ok(&case.after), "{:?}", case.made);
        assert_eq!(runtime.signals(), case.signals, "{:?}", case.made);
        let state = runtime.state();
        assert_eq!(runtime.read(state.app), Ok(&case.app), "{:?}", case.made);
        assert_eq!(
            runtime.read(state.document.words),
            Ok(&case.words),
            "{:?}",
            case.made
        );
        assert_eq!(
            runtime.read(state.document.title).map(String::as_str),
            Ok("notes")
        );
    }
}

/// Verifies: R4.3. Technique: state-transition. Oracle: specification.
/// A binding of a kept value whose scope is gone is refused with the
/// error that says so, for a read, a lock and a write; one of the app's
/// signal outlives the component.
#[test]
fn a_binding_of_a_freed_kept_value_is_refused() {
    let mut runtime = Runtime::new(|signals| Bound::new(signals, Made::Kept));
    runtime.mount((), bound_window).expect("nothing is refused");
    let binding = runtime.state().seen();
    runtime
        .mount((), |_: &mut StateContext<'_, Bound>| {
            NodeElement::new(Column)
        })
        .expect("nothing is refused");
    assert!(matches!(
        runtime.read(binding),
        Err(Error::Freed { value: "u64", .. })
    ));
    assert!(matches!(runtime.lock(binding), Err(Error::Freed { .. })));
    let written = runtime
        .handle(|state| state.set(binding, 1))
        .expect("nothing is refused");
    assert!(matches!(written, Err(Error::Freed { value: "u64", .. })));
    // A binding the app holds outlives the field it was given to.
    let mut runtime = Runtime::new(|signals| Bound::new(signals, Made::App));
    runtime.mount((), bound_window).expect("nothing is refused");
    let binding = runtime.state().seen();
    runtime
        .mount((), |_: &mut StateContext<'_, Bound>| {
            NodeElement::new(Column)
        })
        .expect("nothing is refused");
    assert_eq!(runtime.read(binding), Ok(&0));
    assert_eq!(runtime.signals(), 4);
}

/// Verifies: R4.3. Technique: partition. Oracle: specification.
/// Bindings are equal where their signals are, so a parent
/// run again that gives the same binding leaves its child skipped.
#[test]
fn bindings_compare_by_their_signals() {
    let mut runtime = Runtime::new(|signals| Bound::new(signals, Made::App));
    let state = runtime.state();
    let (app, words, lock) = (state.app, state.document.words, state.lock);
    assert_eq!(Binding::new(app), Binding::new(app));
    assert_ne!(Binding::new(app), Binding::new(words));
    assert_ne!(Binding::new(app), Binding::locked_by(app, lock));
    runtime.mount((), bound_window).expect("nothing is refused");
    let title = runtime.state().document.title;
    runtime
        .handle(|state| state.write(title).map(|title| title.push('!')))
        .expect("nothing is refused")
        .expect("the title is the runtime's");
    let flushed = runtime.flush().expect("nothing is refused");
    assert_eq!((flushed.counts.ran, flushed.counts.skipped), (1, 1));
}

/// Verifies: R4.3. Technique: decision-table. Oracle: specification.
/// A person's press runs the field's own handler, which writes through the
/// binding -- the app's value, or the one the field keeps -- and the write
/// runs the field again; a locked binding takes no write, and nothing runs.
#[test]
fn a_person_s_change_writes_through_the_binding() {
    // How the binding is made; the binding's value, the app's value and
    // the scopes run after one press.
    for (made, after, app, ran) in [
        (Made::App, 1, 1, 1),
        (Made::Kept, 6, 0, 1),
        (Made::Locked, 0, 0, 0),
    ] {
        let mut runtime = Runtime::new(|signals| Bound::new(signals, made));
        let shown = runtime.mount((), bound_window).expect("nothing is refused");
        let mut mirror = common::mirror::Mirror::default();
        mirror.apply(&shown.changes);
        let root = mirror.root().expect("the window is shown");
        let label = mirror.children(&root)[0].clone();
        assert!(
            runtime
                .dispatch(&label, Activate, &())
                .expect("nothing is refused")
        );
        let flushed = runtime.flush().expect("nothing is refused");
        assert_eq!(flushed.counts.ran, ran, "{made:?}");
        assert_eq!(runtime.state().seen.changed.get(), 1, "{made:?}");
        assert_eq!(runtime.read(runtime.state().seen()), Ok(&after), "{made:?}");
        assert_eq!(runtime.read(runtime.state().app), Ok(&app), "{made:?}");
    }
}
