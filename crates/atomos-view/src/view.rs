// SPDX-License-Identifier: Apache-2.0

//! What a view function reads through (frameworks §7 rule 2): its context
//! records every read, so that the scope runs again when, and only when,
//! what it read changed. A whole read depends on every write of what it
//! reads; a selection depends on the value it selected alone, compared by
//! `PartialEq`.
//!
//! A component's context, [`ViewContext`], names no app's state: it gives
//! the scope's props, reads signals, bindings and collections, and keeps the
//! component's own values, so a component is one function for every app. A
//! view of the window's state reads it through a [`crate::StateContext`],
//! which is a view context besides.
//!
//! **A value kept by a component** ([`ViewContext::keep`]) is a signal its
//! scope owns: made the first time the scope runs, its initial value worked
//! out then and never again -- not when the props change -- and freed when
//! the scope is removed, so that it lives exactly as long as the
//! component's place in the tree, a move in a keyed list included. The one
//! form of such a value ([`ViewContext::binding`]): with no binding given,
//! the component keeps it; given one, the app holds it, and it is then
//! restorable, settable from outside and visible to tests (`SwiftUI`'s
//! `NavigationStack(path:)`, React's controlled and uncontrolled inputs).
//!
//! The context hands out shared references only: a view function cannot
//! write what it is given, and the debug check (rule 14) finds a write
//! made around the types -- through a `Cell` -- by a value selected changing
//! under it: in the view's second run, or at the end of the flush for any
//! scope's values.

use std::any::{Any, TypeId};
use std::panic::Location;

use crate::binding::{Binding, Lock, Readable, signal_of};
use crate::collection::{Collection, Store};
use crate::element::Key;
use crate::error::Error;
use crate::handler::{Handler, Making, Places, SignalCall, SignalClosure, SignalSlot};
use crate::scope::ScopePath;
use crate::signal::{Owner, Signal, Signals, Source};

/// What the debug check found of a run that is not what the run before it
/// made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Finding {
    /// A value selected differs from the one kept: state changed while the
    /// views ran, or the selection reads something besides state.
    Written(&'static Location<'static>),
    /// A value selected is not equal even to itself, as a `NaN` is not: no
    /// run can tell it unchanged.
    Irreflexive(&'static Location<'static>),
    /// A value kept at this place was not kept there by the run before: the
    /// view keeps its values in another order, or more of them, from run to
    /// run.
    Unkept(&'static Location<'static>),
}

impl Finding {
    /// The refusal of the view function `view` for what was found.
    pub(crate) fn refusal(self, view: &'static str) -> Error {
        match self {
            Self::Written(at) => Error::Written { view, at },
            Self::Irreflexive(at) => Error::Irreflexive { view, at },
            Self::Unkept(at) => Error::Unkept { view, at },
        }
    }
}

/// What the debug check finds of `value`, selected at `at`, against the
/// `kept` one: nothing where they are equal.
pub(crate) fn compare<V: PartialEq>(
    kept: &V,
    value: &V,
    at: &'static Location<'static>,
) -> Option<Finding> {
    if kept == value {
        None
    } else if value.ne(value) {
        Some(Finding::Irreflexive(at))
    } else {
        Some(Finding::Written(at))
    }
}

/// A whole read: the scope depends on every write of `source`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Read {
    /// What was read.
    pub(crate) source: Source,
    /// Where the view read it.
    pub(crate) at: &'static Location<'static>,
}

/// A value a scope selected from a signal, which the runtime computes again
/// when the signal is written, to tell whether the scope must run again.
pub(crate) trait Selection {
    /// What the value is selected from.
    fn source(&self) -> Source;
    /// Where the view selected it.
    fn at(&self) -> &'static Location<'static>;
    /// Computes the value again from the signals, keeps it, and says
    /// whether it differs from the one kept before: it does where the
    /// signal was freed, so that the scope runs again and its read is
    /// refused.
    fn changed(&mut self, signals: &Signals) -> bool;
    /// Computes the value again, keeping nothing, and says what the debug
    /// check finds of it against the one kept; nothing where the signal
    /// was freed, which the scope's next run refuses.
    fn finding(&self, signals: &Signals) -> Option<Finding>;
    /// The selection as [`Any`], to find it again on the next run.
    fn as_any(&self) -> &dyn Any;
    /// The selection as [`Any`], to update it in place on the next run.
    fn as_any_mut(&mut self) -> &mut dyn Any;
}

/// A selection's value as its last computation gave it.
pub(crate) trait Last<V> {
    /// The value kept.
    fn last(&self) -> &V;
    /// Where the view selected it.
    fn place(&self) -> &'static Location<'static>;
}

/// A value selected from a signal.
struct OfSignal<T, F, V> {
    signal: Signal<T>,
    select: F,
    last: V,
    at: &'static Location<'static>,
}

impl<T: 'static, F: Fn(&T) -> V + 'static, V: PartialEq + 'static> Selection for OfSignal<T, F, V> {
    fn source(&self) -> Source {
        self.signal.source()
    }

    fn at(&self) -> &'static Location<'static> {
        self.at
    }

    fn changed(&mut self, signals: &Signals) -> bool {
        let Ok(value) = signals.get(self.signal).map(&self.select) else {
            return true;
        };
        let changed = value != self.last;
        self.last = value;
        changed
    }

    fn finding(&self, signals: &Signals) -> Option<Finding> {
        let value = signals.get(self.signal).map(&self.select).ok()?;
        compare(&self.last, &value, self.at)
    }

    fn as_any(&self) -> &dyn Any {
        self
    }

    fn as_any_mut(&mut self) -> &mut dyn Any {
        self
    }
}

impl<T, F, V> Last<V> for OfSignal<T, F, V> {
    fn last(&self) -> &V {
        &self.last
    }

    fn place(&self) -> &'static Location<'static> {
        self.at
    }
}

/// A place where a view keeps a value: the signal it keeps there, if it
/// made one yet -- none while a binding stands in for it
/// ([`ViewContext::binding`]).
pub(crate) struct KeptPlace {
    /// The kept signal's place among the runtime's signals.
    pub(crate) index: Option<u32>,
    /// The kept signal, its type forgotten; of the type the place was
    /// made for where there is none.
    held: Box<dyn Any>,
    /// The word it is restored by, where the component declared it
    /// restorable.
    pub(crate) restorable: Option<&'static str>,
}

/// What a place of a record holds for a value of `T` kept under a word.
enum Holding<T> {
    /// The signal kept there.
    Made(Signal<T>),
    /// No signal: the place was made for a value given as a binding.
    Given,
    /// Nothing for it: no place, or one made for another type or word.
    Absent,
}

impl<T: 'static> Holding<T> {
    /// What `place` holds for a value of `T` kept under `word`.
    fn of(place: Option<&KeptPlace>, word: Option<&'static str>) -> Self {
        match place
            .filter(|place| place.restorable == word)
            .and_then(|place| place.held.downcast_ref::<Option<Signal<T>>>())
        {
            Some(Some(signal)) => Self::Made(*signal),
            Some(None) => Self::Given,
            None => Self::Absent,
        }
    }
}

/// What one run of a scope read of the signals, and the values it keeps:
/// the part of its record a component's run keeps too.
#[derive(Default)]
pub(crate) struct Record {
    /// Its whole reads, each source once, at the place it was first read.
    pub(crate) reads: Vec<Read>,
    /// Its selections of signals, in the order the view made them.
    pub(crate) selections: Vec<Box<dyn Selection>>,
    /// The values it keeps, in the order the view kept them.
    pub(crate) kept: Vec<KeptPlace>,
    /// The places a run dropped -- past the last it kept, or of another
    /// type -- whose signals the runtime frees after the run.
    pub(crate) dropped: Vec<KeptPlace>,
    /// Its handlers over the signals, at their places.
    pub(crate) handlers: Places<SignalCall>,
}

/// Which run of a view function a context serves, over the record `T` the
/// scope keeps of what it read.
pub(crate) enum Pass<'a, T> {
    /// The run the runtime keeps, recording into the scope's record.
    Tracking(&'a mut T),
    /// The debug check's run, comparing with the record of the run before.
    Checking(&'a T),
}

/// Puts what `make` makes at `cursor` of `held`, in place of the one there
/// where that is of its type, else in place of it and all after it; moves
/// the cursor on.
pub(crate) fn place_at<T: ?Sized, K: 'static>(
    held: &mut Vec<Box<T>>,
    cursor: &mut usize,
    reuse: impl FnOnce(&mut T) -> Option<&mut K>,
    make: impl FnOnce() -> K,
    boxed: impl FnOnce(K) -> Box<T>,
) {
    if let Some(place) = held.get_mut(*cursor).and_then(|place| reuse(&mut **place)) {
        *place = make();
    } else {
        held.truncate(*cursor);
        held.push(boxed(make()));
    }
    *cursor += 1;
}

/// How a run of a view function treats what it reads.
enum Mode<'a> {
    /// Every read is recorded, each selection and each kept value at its
    /// place in the order, reusing the one the last run made there.
    Tracking {
        record: &'a mut Record,
        selected: usize,
        kept: usize,
        making: Making,
    },
    /// Each value selected is compared with the one the run before selected
    /// at the same place, and each value kept is the one kept there.
    Checking {
        record: &'a Record,
        selected: usize,
        kept: usize,
        making: Making,
        finding: Option<Finding>,
    },
}

/// Where a view function runs: the runtime's signals, the scope that runs
/// and its path.
#[derive(Clone, Copy)]
pub(crate) struct Stage<'a> {
    /// The runtime's signals.
    pub(crate) signals: &'a Signals,
    /// The scope's place among the runtime's scopes, which owns what it
    /// keeps.
    pub(crate) owner: usize,
    /// The scope's path from the root, which a restorable value is kept
    /// by.
    pub(crate) path: &'a ScopePath,
}

/// What a view function reads through, with its scope's props `P`: a
/// component's context, which names no app's state.
///
/// ```
/// use atomos_view::{Kind, NodeElement, Runtime, Signal, StateContext, ViewContext, scope};
///
/// struct Label;
/// impl Kind for Label {
///     const WORD: &'static str = "label";
/// }
///
/// /// A component: it counts the names of the signal its props name.
/// fn count(view: &mut ViewContext<'_, Signal<Vec<String>>>) -> Result<NodeElement, atomos_view::Error> {
///     let names = *view.props();
///     let count = view.select_from(names, |names: &Vec<String>| names.len() as u64)?;
///     Ok(NodeElement::new(Label).key(count))
/// }
///
/// fn window(view: &mut StateContext<'_, Signal<Vec<String>>>) -> NodeElement {
///     let names = *view.state();
///     NodeElement::new(Label).child(scope(names, count))
/// }
///
/// let mut runtime = Runtime::new(|signals| signals.add(vec![String::from("ada")]));
/// assert_eq!(runtime.mount((), window)?.reruns.len(), 2);
/// // A name renamed: the count is the same, the component does not run.
/// runtime.handle(|names| -> Result<(), atomos_view::Error> {
///     let signal = **names;
///     names.write(signal)?[0] = String::from("grace");
///     Ok(())
/// })??;
/// assert_eq!(runtime.flush()?.counts.ran, 0);
/// // A name more: it runs again.
/// runtime.handle(|names| -> Result<(), atomos_view::Error> {
///     let signal = **names;
///     names.write(signal)?.push(String::from("hedy"));
///     Ok(())
/// })??;
/// assert_eq!(runtime.flush()?.counts.ran, 1);
/// # Ok::<(), atomos_view::Error>(())
/// ```
///
/// It names no state and has no way to one: a component whose context
/// names the app's state type beside its props, to read it, is refused
/// (E0107, a type given an argument it does not take), as no app's state
/// is in reach of a component:
///
/// ```compile_fail
/// use atomos_view::{Kind, NodeElement, ViewContext};
///
/// struct Label;
/// impl Kind for Label {
///     const WORD: &'static str = "label";
/// }
/// struct Counter {
///     count: u64,
/// }
///
/// fn count(view: &mut ViewContext<'_, (), Counter>) -> NodeElement {
///     let count = view.state().count;
///     NodeElement::new(Label).key(count)
/// }
/// ```
///
/// Its twin, the same function as a view of the state, whose context is a
/// [`crate::StateContext`], is accepted, so the refusal above is the state
/// named in a component's context and nothing else:
///
/// ```
/// use atomos_view::{Kind, NodeElement, StateContext};
///
/// struct Label;
/// impl Kind for Label {
///     const WORD: &'static str = "label";
/// }
/// struct Counter {
///     count: u64,
/// }
///
/// fn count(view: &mut StateContext<'_, Counter, ()>) -> NodeElement {
///     let count = view.state().count;
///     NodeElement::new(Label).key(count)
/// }
/// ```
pub struct ViewContext<'a, P: 'static = ()> {
    stage: Stage<'a>,
    props: &'a P,
    mode: Mode<'a>,
}

impl<P: 'static> std::fmt::Debug for ViewContext<'_, P> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mode = match self.mode {
            Mode::Tracking { .. } => "tracking",
            Mode::Checking { .. } => "checking",
        };
        formatter
            .debug_struct("ViewContext")
            .field("signals", self.stage.signals)
            .field("mode", &mode)
            .finish_non_exhaustive()
    }
}

impl<'a, P: 'static> ViewContext<'a, P> {
    /// The context of a run on `stage` with `props`, for `pass`.
    pub(crate) fn new(stage: Stage<'a>, props: &'a P, pass: Pass<'a, Record>) -> Self {
        let mode = match pass {
            Pass::Tracking(record) => {
                record.reads.clear();
                Mode::Tracking {
                    record,
                    selected: 0,
                    kept: 0,
                    making: Making::default(),
                }
            }
            Pass::Checking(record) => Mode::Checking {
                record,
                selected: 0,
                kept: 0,
                making: Making::default(),
                finding: None,
            },
        };
        Self { stage, props, mode }
    }

    /// Ends the run: a tracking run drops the selections and the kept
    /// places past the last ones it made, the places' signals to be freed;
    /// a checking run says what it found first that is not what the run
    /// before made.
    pub(crate) fn conclude(self) -> Option<Finding> {
        match self.mode {
            Mode::Tracking {
                record,
                selected,
                kept,
                making,
            } => {
                record.selections.truncate(selected);
                let past = record.kept.split_off(kept.min(record.kept.len()));
                record.dropped.extend(past);
                record.handlers.conclude(&making);
                None
            }
            Mode::Checking { finding, .. } => finding,
        }
    }

    /// Where the run is: for the context of a view of the state, which
    /// records its own reads and makes its handlers and effects.
    pub(crate) fn stage(&self) -> Stage<'a> {
        self.stage
    }

    /// Notes `found`, a finding of a checking run, where nothing was found
    /// before it.
    pub(crate) fn found(&mut self, found: Option<Finding>) {
        if let Mode::Checking { finding, .. } = &mut self.mode {
            *finding = finding.or(found);
        }
    }

    /// The scope's props, as its parent gave them.
    ///
    /// ```
    /// use atomos_view::{Kind, NodeElement, Runtime, StateContext, ViewContext, scope};
    ///
    /// struct Label;
    /// impl Kind for Label {
    ///     const WORD: &'static str = "label";
    /// }
    ///
    /// fn numbered(view: &mut ViewContext<'_, u64>) -> NodeElement {
    ///     NodeElement::new(Label).key(*view.props())
    /// }
    ///
    /// fn window(view: &mut StateContext<'_, (), u64>) -> NodeElement {
    ///     NodeElement::new(Label).child(scope(*view.props(), numbered))
    /// }
    ///
    /// let mut runtime = Runtime::new(|_| ());
    /// assert_eq!(runtime.mount(7_u64, window)?.reruns.len(), 2);
    /// // Other props: the window and the scope it gives them to run again.
    /// assert_eq!(runtime.mount(8_u64, window)?.reruns.len(), 2);
    /// // The same props: the window is skipped.
    /// assert_eq!(runtime.mount(8_u64, window)?.counts.skipped, 1);
    /// # Ok::<(), atomos_view::Error>(())
    /// ```
    #[must_use]
    pub fn props(&self) -> &'a P {
        self.props
    }

    /// The whole value of a signal, or of the signal a binding holds, on
    /// which the scope then depends whole: it runs again on every write of
    /// it.
    ///
    /// # Errors
    ///
    /// [`Error::Freed`] where the signal was freed, [`Error::ForeignSignal`]
    /// where another runtime made it.
    ///
    /// ```
    /// use atomos_view::{Key, Kind, NodeElement, Runtime, Signal, StateContext};
    ///
    /// struct Label;
    /// impl Kind for Label {
    ///     const WORD: &'static str = "label";
    /// }
    ///
    /// fn names(view: &mut StateContext<'_, Signal<Vec<String>>>) -> Result<NodeElement, atomos_view::Error> {
    ///     let signal = *view.state();
    ///     let names = view.read(signal)?;
    ///     Ok(NodeElement::new(Label).keyed(names.iter().map(|name| (name.clone(), NodeElement::new(Label)))))
    /// }
    ///
    /// let mut runtime = Runtime::new(|signals| signals.add(vec![String::from("ada")]));
    /// assert_eq!(runtime.mount((), names)?.counts.structure, 4);
    /// runtime.handle(|names| -> Result<(), atomos_view::Error> {
    ///     let signal = **names;
    ///     names.write(signal)?.push(String::from("grace"));
    ///     Ok(())
    /// })??;
    /// assert_eq!(runtime.flush()?.counts.ran, 1);
    /// # let _: Option<Key> = None;
    /// # Ok::<(), atomos_view::Error>(())
    /// ```
    #[track_caller]
    pub fn read<T: 'static>(&mut self, readable: impl Readable<T>) -> Result<&'a T, Error> {
        let signal = signal_of(readable);
        self.record(signal.source(), Location::caller());
        self.stage.signals.get(signal)
    }

    /// Whether `binding` may be written, on which the scope then depends:
    /// it runs again when the binding is locked or unlocked.
    ///
    /// # Errors
    ///
    /// A refusal of the read of the binding's value or of its lock, as
    /// [`Self::read`]: a binding of a freed value is no binding, and is
    /// never shown writable.
    ///
    /// ```
    /// use atomos_view::{Binding, Kind, Lock, NodeElement, Runtime, StateContext};
    ///
    /// struct Switch;
    /// impl Kind for Switch {
    ///     const WORD: &'static str = "switch";
    /// }
    ///
    /// fn switch(view: &mut StateContext<'_, Binding<bool>>) -> Result<NodeElement, atomos_view::Error> {
    ///     let binding = *view.state();
    ///     let writable = view.lock(binding)?.writable();
    ///     Ok(NodeElement::new(Switch).key(u64::from(writable)))
    /// }
    ///
    /// let mut runtime = Runtime::new(|signals| {
    ///     let lock = signals.add(Lock::Locked { reason: "Set by the organisation".into() });
    ///     Binding::locked_by(signals.add(true), lock)
    /// });
    /// runtime.mount((), switch)?;
    /// # Ok::<(), atomos_view::Error>(())
    /// ```
    #[track_caller]
    pub fn lock<T: 'static>(&mut self, binding: Binding<T>) -> Result<Lock, Error> {
        self.stage.signals.get(binding.value())?;
        match binding.lock() {
            Some(lock) => {
                self.record(lock.source(), Location::caller());
                self.stage.signals.get(lock).cloned()
            }
            None => Ok(Lock::Writable),
        }
    }

    /// The keys of `collection`'s items, in their order, on which the scope
    /// then depends: it runs again when an item comes, goes or moves, and
    /// not when an item is changed.
    ///
    /// # Errors
    ///
    /// A refusal of the read of the collection's signal, as [`Self::read`].
    ///
    /// ```
    /// use atomos_view::{Collection, Key, Kind, NodeElement, Runtime, StateContext};
    ///
    /// struct Column;
    /// impl Kind for Column {
    ///     const WORD: &'static str = "column";
    /// }
    ///
    /// fn list(view: &mut StateContext<'_, Result<Collection<u8>, atomos_view::Error>>) -> Result<NodeElement, atomos_view::Error> {
    ///     let collection = view.state().clone()?;
    ///     let keys = view.order(collection)?;
    ///     Ok(NodeElement::new(Column).keyed(keys.iter().map(|key| (key.clone(), NodeElement::new(Column)))))
    /// }
    ///
    /// let mut runtime = Runtime::new(|signals| signals.collection([(Key::from("a"), 1_u8)]));
    /// runtime.mount((), list)?;
    /// let numbers = runtime.state().clone()?;
    /// // An item changed: the order is the same, the list does not run.
    /// runtime.handle(|state| -> Result<(), atomos_view::Error> {
    ///     state.items(numbers)?.get_mut(&Key::from("a")).map(|number| *number += 1);
    ///     Ok(())
    /// })??;
    /// assert_eq!(runtime.flush()?.counts.ran, 0);
    /// # Ok::<(), atomos_view::Error>(())
    /// ```
    #[track_caller]
    pub fn order<T: 'static>(&mut self, collection: Collection<T>) -> Result<&'a [Key], Error> {
        let store = collection.store();
        self.record(store.source(), Location::caller());
        Ok(self.stage.signals.get(store)?.order())
    }

    /// The item of `key` in `collection`, on which the scope then depends
    /// alone: it runs again when that item is changed or taken out, and
    /// for no other item.
    ///
    /// # Errors
    ///
    /// [`Error::Absent`] where no item has `key` -- the scope then depends
    /// on the collection's order, and runs again when an item comes --; a
    /// refusal of the read of the collection's signal, as [`Self::read`].
    ///
    /// ```
    /// use atomos_view::{Collection, Key, Kind, NodeElement, Phase, Property, Runtime, ViewContext, scope, StateContext};
    ///
    /// struct Label;
    /// impl Kind for Label {
    ///     const WORD: &'static str = "label";
    /// }
    /// struct Text;
    /// impl Property for Text {
    ///     type Value = String;
    ///     const WORD: &'static str = "text";
    ///     const PHASE: Phase = Phase::Layout;
    /// }
    ///
    /// /// A row: the one item it shows.
    /// fn row(view: &mut ViewContext<'_, (Collection<String>, Key)>) -> Result<NodeElement, atomos_view::Error> {
    ///     let (names, key) = view.props().clone();
    ///     let name = view.item(names, &key)?;
    ///     Ok(NodeElement::new(Label).set(Text, name.clone()))
    /// }
    ///
    /// fn list(view: &mut StateContext<'_, Result<Collection<String>, atomos_view::Error>>) -> Result<NodeElement, atomos_view::Error> {
    ///     let names = view.state().clone()?;
    ///     let keys = view.order(names)?;
    ///     Ok(NodeElement::new(Label).keyed(keys.iter().map(|key| (key.clone(), scope((names, key.clone()), row)))))
    /// }
    ///
    /// let mut runtime = Runtime::new(|signals| {
    ///     signals.collection([(Key::from(1_u64), String::from("ada")), (Key::from(2_u64), String::from("grace"))])
    /// });
    /// runtime.mount((), list)?;
    /// let names = runtime.state().clone()?;
    /// // One name renamed: its row alone runs.
    /// runtime.handle(|state| -> Result<(), atomos_view::Error> {
    ///     if let Some(name) = state.items(names)?.get_mut(&Key::from(2_u64)) {
    ///         *name = String::from("hedy");
    ///     }
    ///     Ok(())
    /// })??;
    /// assert_eq!(runtime.flush()?.counts.ran, 1);
    /// # Ok::<(), atomos_view::Error>(())
    /// ```
    #[track_caller]
    pub fn item<T: 'static>(
        &mut self,
        collection: Collection<T>,
        key: &Key,
    ) -> Result<&'a T, Error> {
        let store: &'a Store<T> = self.stage.signals.get(collection.store())?;
        match store.item(key) {
            Ok((number, item)) => {
                self.record(collection.item_source(number), Location::caller());
                Ok(item)
            }
            Err(absent) => {
                // No item yet: the view depends on the order, which
                // changes when one comes under the key.
                self.record(collection.store().source(), Location::caller());
                Err(absent)
            }
        }
    }

    /// The value `select` gives of a signal, or of the signal a binding
    /// holds, on which the scope then depends alone: it runs again only
    /// when the value differs, by `PartialEq`, after a write of the signal.
    ///
    /// The value is equal to itself: one that is not, as a `NaN` is not, is
    /// never found unchanged, so that a release build runs its scope on
    /// every write of the signal, and the debug check refuses it
    /// ([`crate::Error::Irreflexive`]). A number is selected as its bits or
    /// rounded.
    ///
    /// # Errors
    ///
    /// A refusal of the read, as [`Self::read`].
    ///
    /// ```
    /// use atomos_view::{Kind, NodeElement, Runtime, Signal, StateContext};
    ///
    /// struct Label;
    /// impl Kind for Label {
    ///     const WORD: &'static str = "label";
    /// }
    ///
    /// fn count(view: &mut StateContext<'_, Signal<Vec<String>>>) -> Result<NodeElement, atomos_view::Error> {
    ///     let signal = *view.state();
    ///     let count = view.select_from(signal, |names: &Vec<String>| names.len() as u64)?;
    ///     Ok(NodeElement::new(Label).key(count))
    /// }
    ///
    /// let mut runtime = Runtime::new(|signals| signals.add(vec![String::from("ada")]));
    /// runtime.mount((), count)?;
    /// // A name renamed: the count is the same, the view does not run.
    /// runtime.handle(|names| -> Result<(), atomos_view::Error> {
    ///     let signal = **names;
    ///     names.write(signal)?[0] = String::from("grace");
    ///     Ok(())
    /// })??;
    /// assert_eq!(runtime.flush()?.counts.ran, 0);
    /// # Ok::<(), atomos_view::Error>(())
    /// ```
    #[track_caller]
    pub fn select_from<T, V, F>(
        &mut self,
        readable: impl Readable<T>,
        select: F,
    ) -> Result<V, Error>
    where
        T: 'static,
        V: PartialEq + Clone + 'static,
        F: Fn(&T) -> V + 'static,
    {
        let signal = signal_of(readable);
        let value = select(self.stage.signals.get(signal)?);
        let at = Location::caller();
        let make = || OfSignal {
            signal,
            select,
            last: value.clone(),
            at,
        };
        match &mut self.mode {
            Mode::Tracking {
                record, selected, ..
            } => place_at(
                &mut record.selections,
                selected,
                |held| held.as_any_mut().downcast_mut(),
                make,
                |made| Box::new(made),
            ),
            Mode::Checking {
                record,
                selected,
                finding,
                ..
            } => {
                let found = record
                    .selections
                    .get(*selected)
                    .and_then(|held| held.as_any().downcast_ref::<OfSignal<T, F, V>>())
                    .and_then(|held| compare(held.last(), &value, held.place()));
                *finding = finding.or(found);
                *selected += 1;
            }
        }
        Ok(value)
    }

    /// A value the component keeps: a signal its scope owns, made holding
    /// what `initial` gives the first time the scope runs and kept at its
    /// place in the view across the scope's runs -- `initial` runs once per
    /// scope, never again when the props change -- and freed when the scope
    /// is removed. The component reads it as any signal, and a handler it
    /// makes writes it ([`Self::handler`]).
    ///
    /// Kept values are kept by their place in the view, as selections are:
    /// a view keeps the same values in the same order on every run, and
    /// the debug check refuses a run that keeps otherwise than its checking
    /// run of the same state ([`crate::Error::Unkept`]). Values kept under
    /// an `if` come after every other keep, and are freed in a run that
    /// does not keep them. A conditional keep before another keep is found
    /// by no check: once the condition turns, the later keep takes its
    /// place -- the earlier value where the type and the restorable word
    /// match, else it and every keep after it start anew from their
    /// initialisers -- so review catches it.
    ///
    /// A value the app must restore, set from outside or see in a test is
    /// the app's, given as a binding: [`Self::binding`] is the one form.
    ///
    /// ```
    /// use atomos_view::{Event, Kind, NodeElement, Runtime, Signal, StateContext, ViewContext, scope};
    ///
    /// struct Row;
    /// impl Kind for Row {
    ///     const WORD: &'static str = "row";
    /// }
    /// struct Activate;
    /// impl Event for Activate {
    ///     type Payload = ();
    ///     const WORD: &'static str = "activate";
    /// }
    ///
    /// /// A row that keeps whether it is expanded.
    /// fn expander(view: &mut ViewContext<'_>) -> Result<NodeElement, atomos_view::Error> {
    ///     let expanded: Signal<bool> = view.keep(|| false);
    ///     let shown = *view.read(expanded)?;
    ///     Ok(NodeElement::new(Row).key(u64::from(shown)))
    /// }
    ///
    /// fn window(_: &mut StateContext<'_, ()>) -> NodeElement {
    ///     NodeElement::new(Row).child(scope((), expander))
    /// }
    ///
    /// let mut runtime = Runtime::new(|_| ());
    /// runtime.mount((), window)?;
    /// assert_eq!(runtime.signals(), 1);
    /// # Ok::<(), atomos_view::Error>(())
    /// ```
    #[track_caller]
    pub fn keep<T: 'static>(&mut self, initial: impl FnOnce() -> T) -> Signal<T> {
        self.kept(None, None, initial)
    }

    /// A value the component keeps, as [`Self::keep`], and declares
    /// restorable under `word`: the runtime keeps it by the scope's path
    /// in the view when the scope is removed, and gives it back, in place
    /// of `initial`'s, to the scope shown again at that path -- the page
    /// of a navigation stack, a row expanded. A kept value not declared
    /// restorable starts at its initial value whenever its scope is shown
    /// anew. Writing them to the app's session and back at its start is
    /// the session store's (05-uiapplication3).
    ///
    /// ```
    /// use atomos_view::{Kind, NodeElement, Runtime, Signal, StateContext, ViewContext, scope};
    ///
    /// struct Page;
    /// impl Kind for Page {
    ///     const WORD: &'static str = "page";
    /// }
    ///
    /// fn pages(view: &mut ViewContext<'_>) -> Result<NodeElement, atomos_view::Error> {
    ///     let depth: Signal<u64> = view.keep_restorable("depth", || 1);
    ///     Ok(NodeElement::new(Page).key(*view.read(depth)?))
    /// }
    ///
    /// fn window(view: &mut StateContext<'_, bool>) -> NodeElement {
    ///     let shown = view.select(|shown: &bool| *shown);
    ///     let page = NodeElement::new(Page);
    ///     if shown { page.child(scope((), pages)) } else { page }
    /// }
    ///
    /// let mut runtime = Runtime::new(|_| true);
    /// runtime.mount((), window)?;
    /// runtime.handle(|shown| **shown = false)?;
    /// runtime.flush()?;
    /// runtime.handle(|shown| **shown = true)?;
    /// runtime.flush()?;
    /// # Ok::<(), atomos_view::Error>(())
    /// ```
    #[track_caller]
    pub fn keep_restorable<T: 'static>(
        &mut self,
        word: &'static str,
        initial: impl FnOnce() -> T,
    ) -> Signal<T> {
        self.kept(None, Some(word), initial)
    }

    /// The binding the component's parent gave, or, where it gave none,
    /// one of a value the component keeps, made from `initial` as
    /// [`Self::keep`] makes it: the one form of a value a component shows
    /// and changes. With no binding the component keeps the value; given
    /// one, the app holds it, restores it, sets it from outside and sees it
    /// in a test.
    ///
    /// ```
    /// use atomos_view::{Binding, Kind, NodeElement, Runtime, StateContext, ViewContext, scope};
    ///
    /// struct Expander;
    /// impl Kind for Expander {
    ///     const WORD: &'static str = "expander";
    /// }
    ///
    /// /// An expander, expanded where the app binds it, or by itself.
    /// fn expander(view: &mut ViewContext<'_, Option<Binding<bool>>>) -> Result<NodeElement, atomos_view::Error> {
    ///     let given = *view.props();
    ///     let expanded = view.binding(given, || false);
    ///     Ok(NodeElement::new(Expander).key(u64::from(*view.read(expanded)?)))
    /// }
    ///
    /// fn window(view: &mut StateContext<'_, Binding<bool>>) -> NodeElement {
    ///     let held = *view.state();
    ///     // One expander the app holds, one that keeps its own value.
    ///     NodeElement::new(Expander)
    ///         .child(scope(Some(held), expander))
    ///         .child(scope(None, expander))
    /// }
    ///
    /// let mut runtime = Runtime::new(|signals| Binding::new(signals.add(true)));
    /// runtime.mount((), window)?;
    /// // The app's value and the one the second expander keeps.
    /// assert_eq!(runtime.signals(), 2);
    /// # Ok::<(), atomos_view::Error>(())
    /// ```
    #[track_caller]
    pub fn binding<T: 'static>(
        &mut self,
        given: Option<Binding<T>>,
        initial: impl FnOnce() -> T,
    ) -> Binding<T> {
        let kept = self.kept(given.map(Binding::value), None, initial);
        given.unwrap_or_else(|| Binding::new(kept))
    }

    /// The binding the component's parent gave, or one of a value the
    /// component keeps, as [`Self::binding`]; the kept value declared
    /// restorable under `word`, as [`Self::keep_restorable`] declares one,
    /// so that a component the app binds nothing to -- a navigation
    /// stack's pages -- is shown again as it was left.
    ///
    /// ```
    /// use atomos_view::{Binding, Kind, NodeElement, Runtime, StateContext, ViewContext, scope};
    ///
    /// struct Stack;
    /// impl Kind for Stack {
    ///     const WORD: &'static str = "stack";
    /// }
    ///
    /// fn stack(view: &mut ViewContext<'_, Option<Binding<u64>>>) -> Result<NodeElement, atomos_view::Error> {
    ///     let given = *view.props();
    ///     let depth = view.binding_restorable("depth", given, || 1);
    ///     Ok(NodeElement::new(Stack).key(*view.read(depth)?))
    /// }
    ///
    /// fn window(_: &mut StateContext<'_, ()>) -> NodeElement {
    ///     NodeElement::new(Stack).child(scope(None, stack))
    /// }
    ///
    /// let mut runtime = Runtime::new(|_| ());
    /// runtime.mount((), window)?;
    /// assert_eq!(runtime.signals(), 1);
    /// # Ok::<(), atomos_view::Error>(())
    /// ```
    #[track_caller]
    pub fn binding_restorable<T: 'static>(
        &mut self,
        word: &'static str,
        given: Option<Binding<T>>,
        initial: impl FnOnce() -> T,
    ) -> Binding<T> {
        let kept = self.kept(given.map(Binding::value), Some(word), initial);
        given.unwrap_or_else(|| Binding::new(kept))
    }

    /// A handler the component makes, which runs `handler` over the signals
    /// -- the values the component keeps, the bindings it is given, the
    /// collections it shows -- and never over the app's state, whose type
    /// the component does not know. It is kept at its place in the order
    /// of the view's calls, as a view of the state's handler is
    /// ([`crate::StateContext::handler`]): the view's next run gives the
    /// same handler there, holding the closure that run made. Once a run
    /// makes none there, or the scope is removed, it runs nothing.
    ///
    /// ```
    /// use atomos_view::{Change, Event, Kind, NodeElement, Runtime, StateContext, ViewContext, scope};
    ///
    /// struct Expander;
    /// impl Kind for Expander {
    ///     const WORD: &'static str = "expander";
    /// }
    /// struct Activate;
    /// impl Event for Activate {
    ///     type Payload = ();
    ///     const WORD: &'static str = "activate";
    /// }
    ///
    /// /// An expander that keeps whether it is expanded, and toggles it when
    /// /// pressed: no app's state in sight.
    /// fn expander(view: &mut ViewContext<'_>) -> Result<NodeElement, atomos_view::Error> {
    ///     let expanded = view.keep(|| false);
    ///     let toggle = view.handler(move |signals, ()| {
    ///         if let Ok(expanded) = signals.write(expanded) {
    ///             *expanded = !*expanded;
    ///         }
    ///     });
    ///     let shown = *view.read(expanded)?;
    ///     let children = if shown { vec![NodeElement::new(Expander)] } else { Vec::new() };
    ///     Ok(children.into_iter().fold(NodeElement::new(Expander).on(Activate, toggle), NodeElement::child))
    /// }
    ///
    /// fn window(_: &mut StateContext<'_, ()>) -> NodeElement {
    ///     NodeElement::new(Expander).child(scope((), expander))
    /// }
    ///
    /// let mut runtime = Runtime::new(|_| ());
    /// let shown = runtime.mount((), window)?;
    /// let Some(node) = shown.changes.iter().find_map(|change| match change {
    ///     Change::Insert { node, .. } => Some(node.clone()),
    ///     _ => None,
    /// }) else {
    ///     panic!("the expander is put in the window");
    /// };
    /// // Pressed: it expands, and its content is shown.
    /// assert!(runtime.dispatch(&node, Activate, &())?);
    /// let flushed = runtime.flush()?;
    /// assert_eq!(flushed.counts.ran, 1);
    /// assert!(matches!(flushed.changes.as_slice(), [Change::Create { .. }, Change::Insert { .. }]));
    /// // Pressed again: it folds.
    /// runtime.dispatch(&node, Activate, &())?;
    /// assert!(matches!(runtime.flush()?.changes.as_slice(), [Change::Remove { .. }]));
    /// # Ok::<(), atomos_view::Error>(())
    /// ```
    pub fn handler<Q, F>(&mut self, handler: F) -> Handler<Q>
    where
        Q: 'static,
        F: Fn(&mut crate::write::SignalContext<'_>, &Q) + 'static,
    {
        self.boxed(None, TypeId::of::<F>(), Box::new(handler))
    }

    /// A handler the component makes for the row of `key`, as
    /// [`Self::handler`] makes one: the form a handler made in a loop over
    /// rows takes. Its place is the row's key, the closure's type and how
    /// many of that type the run made for the row before it, so it follows
    /// its row wherever the row moves and runs its own row's newest closure,
    /// as a view of the state's does ([`crate::StateContext::handler_for`]).
    /// Once a run makes none there, or the scope is removed, it runs
    /// nothing.
    ///
    /// ```
    /// use atomos_view::{Change, Collection, Event, Key, Kind, KindId, NodeElement, Runtime, StateContext, ViewContext, scope};
    ///
    /// struct List;
    /// impl Kind for List {
    ///     const WORD: &'static str = "list";
    /// }
    /// struct Row;
    /// impl Kind for Row {
    ///     const WORD: &'static str = "row";
    /// }
    /// struct Activate;
    /// impl Event for Activate {
    ///     type Payload = ();
    ///     const WORD: &'static str = "activate";
    /// }
    ///
    /// /// A list whose rows a press takes out of the collection.
    /// fn list(view: &mut ViewContext<'_, Collection<String>>) -> Result<NodeElement, atomos_view::Error> {
    ///     let names = *view.props();
    ///     let keys = view.order(names)?.to_vec();
    ///     let rows = keys.into_iter().map(|key| {
    ///         let taken = key.clone();
    ///         let remove = view.handler_for(key.clone(), move |signals, ()| {
    ///             if let Ok(mut items) = signals.items(names) {
    ///                 items.remove(&taken);
    ///             }
    ///         });
    ///         (key, NodeElement::new(Row).on(Activate, remove))
    ///     });
    ///     Ok(NodeElement::new(List).keyed(rows.collect::<Vec<_>>()))
    /// }
    ///
    /// type Names = Result<Collection<String>, atomos_view::Error>;
    ///
    /// fn window(view: &mut StateContext<'_, Names, Collection<String>>) -> NodeElement {
    ///     NodeElement::new(List).child(scope(*view.props(), list))
    /// }
    ///
    /// let mut runtime = Runtime::new(|signals| signals.collection([(Key::from("ada"), String::from("Ada"))]));
    /// let names = runtime.state().clone()?;
    /// let shown = runtime.mount(names, window)?;
    /// let Some(row) = shown.changes.iter().find_map(|change| match change {
    ///     Change::Create { node, kind } if *kind == KindId::of::<Row>() => Some(node.clone()),
    ///     _ => None,
    /// }) else {
    ///     panic!("the row is made");
    /// };
    /// // Pressed: the row takes itself out, and is removed.
    /// assert!(runtime.dispatch(&row, Activate, &())?);
    /// assert!(matches!(runtime.flush()?.changes.as_slice(), [Change::Remove { .. }]));
    /// assert!(runtime.order(names)?.is_empty());
    /// # Ok::<(), atomos_view::Error>(())
    /// ```
    pub fn handler_for<Q, F>(&mut self, key: Key, handler: F) -> Handler<Q>
    where
        Q: 'static,
        F: Fn(&mut crate::write::SignalContext<'_>, &Q) + 'static,
    {
        self.boxed(Some(key), TypeId::of::<F>(), Box::new(handler))
    }

    /// [`Self::handler`] and [`Self::handler_for`] past the closure's type,
    /// so that this is compiled once for each payload, not again for each
    /// closure: at the row of `key`, where one is given, else at the next
    /// place of the order.
    fn boxed<Q: 'static>(
        &mut self,
        key: Option<Key>,
        function: TypeId,
        closure: SignalClosure<Q>,
    ) -> Handler<Q> {
        let brand = self.stage.signals.identity();
        let made = |closure| SignalSlot::of_signals(brand.clone(), function, closure);
        let renew = |slot: &SignalSlot, closure| slot.renew_signals(closure);
        Handler::new(match (&mut self.mode, key) {
            (Mode::Tracking { record, making, .. }, None) => record
                .handlers
                .in_order(making, function, closure, renew, made),
            (Mode::Tracking { record, making, .. }, Some(key)) => {
                record
                    .handlers
                    .for_row(making, (key, function), closure, renew, made)
            }
            (Mode::Checking { record, making, .. }, None) => record
                .handlers
                .found_in_order(making, function, closure, made),
            (Mode::Checking { record, making, .. }, Some(key)) => {
                record
                    .handlers
                    .found_for_row(making, (key, function), closure, made)
            }
        })
    }

    /// The signal kept at the view's next place: `given`, where one is
    /// given, without a kept one made; else the one kept there, or one
    /// made holding `initial`'s value -- or a restored one, where `word`
    /// declares it restorable.
    #[track_caller]
    fn kept<T: 'static>(
        &mut self,
        given: Option<Signal<T>>,
        word: Option<&'static str>,
        initial: impl FnOnce() -> T,
    ) -> Signal<T> {
        let stage = self.stage;
        let make = |initial: Box<dyn FnOnce() -> T + '_>| {
            let value = word
                .and_then(|word| stage.signals.restore::<T>(stage.path, word))
                .unwrap_or_else(initial);
            stage.signals.make(value, Owner::Scope(stage.owner))
        };
        match &mut self.mode {
            Mode::Tracking { record, kept, .. } => {
                let at = *kept;
                *kept += 1;
                let reused = Holding::<T>::of(record.kept.get(at), word);
                let absent = matches!(reused, Holding::Absent);
                let signal = match (reused, given) {
                    (Holding::Made(signal), _) => return signal,
                    (_, Some(given)) => {
                        if absent {
                            replace::<T>(record, at, None, word);
                        }
                        return given;
                    }
                    (_, None) => make(Box::new(initial)),
                };
                if absent {
                    replace(record, at, Some(signal), word);
                } else {
                    // A place a binding stood in for: the component keeps
                    // its own value there now, and the places after it
                    // stay as they are.
                    record.kept[at] = place_of(Some(signal), word);
                }
                signal
            }
            Mode::Checking {
                record,
                kept,
                finding,
                ..
            } => {
                let at = *kept;
                *kept += 1;
                match (Holding::<T>::of(record.kept.get(at), word), given) {
                    (Holding::Made(signal), _) => signal,
                    (Holding::Given, Some(given)) => given,
                    (_, given) => {
                        *finding = finding.or(Some(Finding::Unkept(Location::caller())));
                        given.unwrap_or_else(|| make(Box::new(initial)))
                    }
                }
            }
        }
    }

    /// Records a whole read of `source`, once per source.
    pub(crate) fn record(&mut self, source: Source, at: &'static Location<'static>) {
        if let Mode::Tracking { record, .. } = &mut self.mode
            && !record.reads.iter().any(|read| read.source == source)
        {
            record.reads.push(Read { source, at });
        }
    }
}

/// Puts a place kept for `signal` at `at` of `record`, the places from `at`
/// on dropped, their signals to be freed.
fn replace<T: 'static>(
    record: &mut Record,
    at: usize,
    signal: Option<Signal<T>>,
    word: Option<&'static str>,
) {
    let past = record.kept.split_off(at.min(record.kept.len()));
    record.dropped.extend(past);
    record.kept.push(place_of(signal, word));
}

/// A place kept for `signal`, or for a value a binding stands in for where
/// none is given, restored by `word`.
fn place_of<T: 'static>(signal: Option<Signal<T>>, word: Option<&'static str>) -> KeptPlace {
    KeptPlace {
        index: signal.map(Signal::index),
        held: Box::new(signal),
        restorable: word,
    }
}

#[cfg(test)]
mod tests {
    use std::panic::Location;

    use super::{Finding, Pass, Read, Record, Source, Stage, ViewContext};
    use crate::binding::{Binding, Lock};
    use crate::error::Error;
    use crate::scope::ScopePath;
    use crate::signal::{Signal, Signals};

    /// The stage of scope 0 at the root.
    fn stage<'a>(signals: &'a Signals, path: &'a ScopePath) -> Stage<'a> {
        Stage {
            signals,
            owner: 0,
            path,
        }
    }

    /// Verifies: R4.3. Technique: partition. Oracle: specification.
    #[test]
    fn a_component_naming_the_state_in_its_context_and_its_twin_differ_by_the_context_alone() {
        let examples = crate::tests::examples(
            include_str!("view.rs"),
            "pub struct ViewContext<'a, P: 'static = ()> {",
        );
        assert_eq!(examples.len(), 3);
        let accepted = examples[1]
            .replace(
                "{Kind, NodeElement, ViewContext}",
                "{Kind, NodeElement, StateContext}",
            )
            .replace(
                "ViewContext<'_, (), Counter>",
                "StateContext<'_, Counter, ()>",
            );
        assert!(
            examples[1]
                .contains("fn count(view: &mut ViewContext<'_, (), Counter>) -> NodeElement {")
        );
        assert_eq!(accepted, examples[2]);
    }

    /// Verifies: R4.3. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_tracking_run_records_each_source_once_and_keeps_its_selections_in_order() {
        let mut signals = Signals::new();
        let names = signals.add(vec!["ada".to_owned()]);
        let count = signals.add(7_u32);
        let path = ScopePath::root();
        let mut record = Record::default();
        let mut context =
            ViewContext::new(stage(&signals, &path), &3_u8, Pass::Tracking(&mut record));
        assert_eq!(
            (
                context.read(count).copied(),
                context.read(Binding::new(count)).copied(),
                *context.props()
            ),
            (Ok(7), Ok(7), 3)
        );
        assert_eq!(context.read(names).map(Vec::len), Ok(1));
        assert_eq!(context.select_from(count, |count: &u32| *count * 2), Ok(14));
        assert_eq!(
            context.select_from(names, |names: &Vec<String>| names.len()),
            Ok(1)
        );
        assert!(format!("{context:?}").contains("tracking"));
        assert_eq!(context.conclude(), None);
        let sources: Vec<Source> = record.reads.iter().map(|read: &Read| read.source).collect();
        assert_eq!(sources, [count.source(), names.source()]);
        assert_eq!(record.selections.len(), 2);
        // A run that selects less drops the selections past its last.
        let mut context =
            ViewContext::new(stage(&signals, &path), &(), Pass::Tracking(&mut record));
        assert_eq!(context.select_from(count, |count: &u32| *count * 2), Ok(14));
        context.conclude();
        assert_eq!((record.reads.len(), record.selections.len()), (0, 1));
    }

    /// The two selections of one view, made alike on every run.
    fn selections(context: &mut ViewContext<'_>, count: Signal<u32>) {
        assert!(context.select_from(count, |count: &u32| *count).is_ok());
        assert!(context.select_from(count, |count: &u32| *count + 1).is_ok());
    }

    /// Verifies: R4.3. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_checking_run_finds_the_first_selected_value_that_changed_since_the_run_before() {
        let mut signals = Signals::new();
        let count = signals.add(1_u32);
        let path = ScopePath::root();
        let mut record = Record::default();
        let mut context =
            ViewContext::new(stage(&signals, &path), &(), Pass::Tracking(&mut record));
        selections(&mut context, count);
        // A tracking run finds nothing, whatever is noted to it.
        context.found(Some(Finding::Irreflexive(Location::caller())));
        assert_eq!(context.conclude(), None);
        let mut same = ViewContext::new(stage(&signals, &path), &(), Pass::Checking(&record));
        selections(&mut same, count);
        assert_eq!(same.conclude(), None);
        *signals.get_mut(count).expect("the count lives") = 2;
        let mut checking = ViewContext::new(stage(&signals, &path), &(), Pass::Checking(&record));
        selections(&mut checking, count);
        assert!(format!("{checking:?}").contains("checking"));
        // A finding noted later does not take the first one's place.
        checking.found(Some(Finding::Irreflexive(record.selections[1].at())));
        assert_eq!(
            checking.conclude(),
            Some(Finding::Written(record.selections[0].at()))
        );
    }

    /// Verifies: R4.3. Technique: boundary. Oracle: specification.
    #[test]
    fn a_value_unequal_to_itself_is_found_as_such_and_never_as_a_write() {
        let mut signals = Signals::new();
        let nothing = signals.add((0.0_f64, 0.0_f64));
        let fraction = |state: &(f64, f64)| state.0 / state.1;
        let path = ScopePath::root();
        let mut record = Record::default();
        let mut context =
            ViewContext::new(stage(&signals, &path), &(), Pass::Tracking(&mut record));
        assert!(context.select_from(nothing, fraction).is_ok());
        context.conclude();
        let mut checking = ViewContext::new(stage(&signals, &path), &(), Pass::Checking(&record));
        assert!(checking.select_from(nothing, fraction).is_ok());
        let at = record.selections[0].at();
        assert_eq!(checking.conclude(), Some(Finding::Irreflexive(at)));
        assert_eq!(
            record.selections[0].finding(&signals),
            Some(Finding::Irreflexive(at))
        );
        assert_eq!(
            Finding::Irreflexive(at).refusal("files::progress"),
            Error::Irreflexive {
                view: "files::progress",
                at
            }
        );
    }

    /// Verifies: R4.3. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_kept_selection_finds_a_value_changed_since_without_keeping_it() {
        let mut signals = Signals::new();
        let names = signals.add(vec!["ada".to_owned()]);
        let path = ScopePath::root();
        let mut record = Record::default();
        let mut context =
            ViewContext::new(stage(&signals, &path), &(), Pass::Tracking(&mut record));
        assert!(
            context
                .select_from(names, |names: &Vec<String>| names.len())
                .is_ok()
        );
        context.conclude();
        let at = record.selections[0].at();
        assert_eq!(record.selections[0].finding(&signals), None);
        signals
            .get_mut(names)
            .expect("the names live")
            .push("grace".to_owned());
        assert_eq!(
            record.selections[0].finding(&signals),
            Some(Finding::Written(at))
        );
        // Nothing was kept: the same value is found again.
        assert_eq!(
            record.selections[0].finding(&signals),
            Some(Finding::Written(at))
        );
        assert!(record.selections[0].changed(&signals));
        assert!(!record.selections[0].changed(&signals));
        assert_eq!(
            Finding::Written(at).refusal("files::count"),
            Error::Written {
                view: "files::count",
                at
            }
        );
    }

    /// Verifies: R4.3. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_selection_of_a_freed_signal_counts_as_changed_and_finds_nothing() {
        let mut signals = Signals::new();
        let kept = signals.make(3_u8, crate::signal::Owner::Scope(0));
        let path = ScopePath::root();
        let mut record = Record::default();
        let mut context =
            ViewContext::new(stage(&signals, &path), &(), Pass::Tracking(&mut record));
        assert_eq!(context.select_from(kept, |value: &u8| *value), Ok(3));
        context.conclude();
        signals.free(0, crate::signal::Owner::Scope(0));
        assert!(record.selections[0].changed(&signals));
        assert_eq!(record.selections[0].finding(&signals), None);
        let mut context =
            ViewContext::new(stage(&signals, &path), &(), Pass::Tracking(&mut record));
        assert!(matches!(context.read(kept), Err(Error::Freed { .. })));
        assert!(matches!(
            context.select_from(kept, |value: &u8| *value),
            Err(Error::Freed { .. })
        ));
    }

    /// The values one view keeps, alike on every run: one kept, one bound
    /// where `given` is, one restorable.
    fn kept(
        context: &mut ViewContext<'_>,
        given: Option<Binding<u8>>,
    ) -> (Signal<u8>, Binding<u8>, Signal<u16>) {
        (
            context.keep(|| 1),
            context.binding(given, || 2),
            context.keep_restorable("depth", || 3),
        )
    }

    /// Verifies: R4.3. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_kept_value_is_made_once_at_its_place_and_a_given_binding_stands_in_for_it() {
        let mut signals = Signals::new();
        let app = Binding::new(signals.add(9_u8));
        let path = ScopePath::root();
        let mut record = Record::default();
        let made = std::cell::Cell::new(0);
        let mut context =
            ViewContext::new(stage(&signals, &path), &(), Pass::Tracking(&mut record));
        let first = kept(&mut context, None);
        let counted: Signal<u8> = context.keep(|| {
            made.set(made.get() + 1);
            4
        });
        context.conclude();
        assert_eq!(signals.live(), 5);
        // The next run: the same signals, no initial value worked out again.
        let mut context =
            ViewContext::new(stage(&signals, &path), &(), Pass::Tracking(&mut record));
        assert_eq!(kept(&mut context, None), first);
        let again: Signal<u8> = context.keep(u8::default);
        context.conclude();
        assert_eq!((again, made.get()), (counted, 1));
        assert_eq!(signals.get(again), Ok(&4));
        // A checking run finds every value where the run before kept it.
        let mut checking = ViewContext::new(stage(&signals, &path), &(), Pass::Checking(&record));
        assert_eq!(kept(&mut checking, None), first);
        let _: Signal<u8> = checking.keep(|| 4);
        assert_eq!(checking.conclude(), None);
        // A run that keeps one value less drops the last place.
        let mut context =
            ViewContext::new(stage(&signals, &path), &(), Pass::Tracking(&mut record));
        assert_eq!(kept(&mut context, None), first);
        context.conclude();
        assert_eq!((record.kept.len(), record.dropped.len()), (3, 1));
        assert_eq!(record.dropped[0].index, Some(4));
        // The app's binding given in place of the kept one: it stands in,
        // and the kept one stays at its place, for when none is given.
        let mut context =
            ViewContext::new(stage(&signals, &path), &(), Pass::Tracking(&mut record));
        let (_, bound, _) = kept(&mut context, Some(app));
        context.conclude();
        assert_eq!(bound, app);
        assert_eq!(record.kept[1].index, Some(2));
        let mut checking = ViewContext::new(stage(&signals, &path), &(), Pass::Checking(&record));
        assert_eq!(kept(&mut checking, Some(app)).1, app);
        assert_eq!(checking.conclude(), None);
        let mut context =
            ViewContext::new(stage(&signals, &path), &(), Pass::Tracking(&mut record));
        let (_, own, _) = kept(&mut context, None);
        context.conclude();
        assert_eq!(own, first.1);
        assert_eq!(signals.get(own.value()), Ok(&2));
        // A place first given a binding holds no kept value until none is
        // given; then one is made from its initial value.
        let mut fresh = Record::default();
        let mut context = ViewContext::new(stage(&signals, &path), &(), Pass::Tracking(&mut fresh));
        assert_eq!(context.binding(Some(app), || 6), app);
        assert_eq!(context.binding(Some(app), || 6), app);
        context.conclude();
        assert_eq!(fresh.kept[0].index, None);
        let mut context = ViewContext::new(stage(&signals, &path), &(), Pass::Tracking(&mut fresh));
        let made = context.binding(None, || 6_u8);
        assert_eq!(context.binding(Some(app), || 6), app);
        context.conclude();
        assert_eq!(signals.get(made.value()), Ok(&6));
        assert_eq!(
            fresh
                .kept
                .iter()
                .map(|place| place.index.is_some())
                .collect::<Vec<_>>(),
            [true, false]
        );
        // A binding given, then none: the component's own value is made at
        // that place, and the values kept after it stay theirs.
        let mut record = Record::default();
        let mut context =
            ViewContext::new(stage(&signals, &path), &(), Pass::Tracking(&mut record));
        context.binding(Some(app), || 6);
        let after: Signal<u8> = context.keep(|| 7);
        context.conclude();
        let mut context =
            ViewContext::new(stage(&signals, &path), &(), Pass::Tracking(&mut record));
        let own = context.binding(None, || 6_u8);
        assert_eq!(context.keep(u8::default), after);
        context.conclude();
        assert_eq!(
            (signals.get(own.value()), signals.get(after)),
            (Ok(&6), Ok(&7))
        );
        assert_eq!(record.dropped.len(), 0);
    }

    /// A value of `u16` kept by `context`, and where the caller kept it.
    #[track_caller]
    fn kept_other(context: &mut ViewContext<'_>) -> (Signal<u16>, &'static Location<'static>) {
        (context.keep(|| 2), Location::caller())
    }

    /// Verifies: R4.3. Technique: fault-injection. Oracle: specification.
    #[test]
    fn a_checking_run_that_keeps_a_value_the_run_before_did_not_is_found() {
        let signals = Signals::new();
        let path = ScopePath::root();
        let mut record = Record::default();
        let mut context =
            ViewContext::new(stage(&signals, &path), &(), Pass::Tracking(&mut record));
        let _: Signal<u8> = context.keep(|| 1);
        context.conclude();
        let mut checking = ViewContext::new(stage(&signals, &path), &(), Pass::Checking(&record));
        let _: Signal<u8> = checking.keep(|| 1);
        // Of another type at the same place, and one place more.
        let (_, at) = kept_other(&mut checking);
        let _: Signal<u8> = checking.keep(|| 3);
        assert_eq!(checking.conclude(), Some(Finding::Unkept(at)));
        assert_eq!(
            Finding::Unkept(at).refusal("files::row"),
            Error::Unkept {
                view: "files::row",
                at
            }
        );
        // A binding given where the run before kept its own value: the
        // binding stands in, nothing found.
        let mut checking = ViewContext::new(stage(&signals, &path), &(), Pass::Checking(&record));
        let given = Binding::new(signals.make(5_u8, crate::signal::Owner::Runtime));
        assert_eq!(checking.binding(Some(given), || 1), given);
        assert_eq!(checking.conclude(), None);
        // A place holding no kept value yet, given no binding: found.
        let mut placeholder = Record::default();
        let mut context = ViewContext::new(
            stage(&signals, &path),
            &(),
            Pass::Tracking(&mut placeholder),
        );
        assert_eq!(context.binding(Some(given), || 1), given);
        context.conclude();
        let mut checking =
            ViewContext::new(stage(&signals, &path), &(), Pass::Checking(&placeholder));
        assert_ne!(checking.binding(None, || 1), given);
        assert!(matches!(checking.conclude(), Some(Finding::Unkept(_))));
    }

    /// Verifies: R4.3. Technique: partition. Oracle: specification.
    #[test]
    fn a_binding_s_lock_is_read_as_a_tracked_read_of_its_own_signal() {
        let mut signals = Signals::new();
        let value = signals.add(true);
        let locked = Lock::Locked {
            reason: "Set by the organisation".into(),
        };
        let lock = signals.add(locked.clone());
        let path = ScopePath::root();
        let mut record = Record::default();
        let mut context =
            ViewContext::new(stage(&signals, &path), &(), Pass::Tracking(&mut record));
        assert_eq!(context.lock(Binding::new(value)), Ok(Lock::Writable));
        assert_eq!(context.lock(Binding::locked_by(value, lock)), Ok(locked));
        context.conclude();
        assert_eq!(record.reads.len(), 1);
        assert_eq!(record.reads[0].source, lock.source());
    }
}
