// SPDX-License-Identifier: Apache-2.0

//! What a view of the window's state reads it through (frameworks §7 rule
//! 2), and where its handlers are made (rule 3): the app's own context, of
//! its state's type. It is a component's context besides, which it gives
//! to every function of the view that needs no state; a component never
//! sees it.

use std::any::{Any, TypeId};
use std::ops::{Deref, DerefMut};
use std::panic::Location;
use std::rc::Rc;

use crate::effect::{EffectContext, EffectSlot, Kept};
use crate::element::{Element, Key};
use crate::error::Error;
use crate::handler::{Call, Closure, Handler, Making, Places, Slot};
use crate::scope::{Output, of_state};
use crate::signal::{Signals, Source};
use crate::view::{Finding, Last, Pass, Record, Stage, ViewContext, compare};
use crate::write::WriteContext;

/// A value a scope selected from the state `S`, which the runtime computes
/// again when the state changes, to tell whether the scope must run again.
pub(crate) trait Selection<S: 'static> {
    /// Where the view selected it.
    fn at(&self) -> &'static Location<'static>;
    /// Computes the value again from the state, keeping nothing, and says
    /// whether it differs from the one kept: a scope whose value differs
    /// runs again, and its run selects anew, so that a refused flush leaves
    /// the value kept as it was and the next flush finds the change again.
    fn changed(&self, state: &S) -> bool;
    /// Computes the value again, keeping nothing, and says what the debug
    /// check finds of it against the one kept.
    fn finding(&self, state: &S) -> Option<Finding>;
    /// The selection as [`Any`], to find it again on the next run.
    fn as_any(&self) -> &dyn Any;
}

/// A value selected from the window's state.
struct OfState<F, V> {
    select: F,
    last: V,
    at: &'static Location<'static>,
}

impl<S: 'static, F: Fn(&S) -> V + 'static, V: PartialEq + 'static> Selection<S> for OfState<F, V> {
    fn at(&self) -> &'static Location<'static> {
        self.at
    }

    fn changed(&self, state: &S) -> bool {
        (self.select)(state) != self.last
    }

    fn finding(&self, state: &S) -> Option<Finding> {
        compare(&self.last, &(self.select)(state), self.at)
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

impl<F, V> Last<V> for OfState<F, V> {
    fn last(&self) -> &V {
        &self.last
    }

    fn place(&self) -> &'static Location<'static> {
        self.at
    }
}

/// What one run of a view of the state `S` read and made: the runtime's
/// record of its dependencies, and its handlers and effects at their
/// places.
pub(crate) struct Tracked<S: 'static> {
    /// Its whole reads, its selections of signals and its kept values.
    pub(crate) record: Record,
    /// Its selections of the state, in the order the view made them.
    pub(crate) selections: Vec<Box<dyn Selection<S>>>,
    /// Its handlers over the state, at their places.
    pub(crate) handlers: Places<Call<S>>,
    /// Its kept effects, in the order the view declared them.
    pub(crate) effects: Vec<Rc<EffectSlot<S>>>,
}

impl<S: 'static> Tracked<S> {
    /// Nothing read or made.
    pub(crate) fn new() -> Self {
        Self {
            record: Record::default(),
            selections: Vec::new(),
            handlers: Places::default(),
            effects: Vec::new(),
        }
    }

    /// What a run starts from, the record of the runs before it left as
    /// it is: the values kept and the handlers' and effects' places, the
    /// same places; the reads and selections, which a run makes anew, none.
    /// A run refused leaves this record, and the places its copy changed
    /// are put back by `signals`' journal.
    pub(crate) fn fork(&self) -> Self {
        Self {
            record: self.record.fork(),
            selections: Vec::new(),
            handlers: self.handlers.clone(),
            effects: self.effects.clone(),
        }
    }

    /// Takes down every handler the view made, over the state and over
    /// the signals, in `signals`' journal: its scope is removed.
    pub(crate) fn retire(&self, signals: &Signals) {
        self.handlers.retire(signals);
        self.record.handlers.retire(signals);
    }

    /// Each source read or selected from, once.
    pub(crate) fn sources(&self) -> Vec<Source> {
        let mut sources: Vec<Source> = Vec::new();
        let state = (!self.selections.is_empty()).then_some(Source::State);
        let all = self
            .record
            .reads
            .iter()
            .map(|read| read.source)
            .chain(state)
            .chain(
                self.record
                    .selections
                    .iter()
                    .map(|selection| selection.source()),
            );
        for source in all {
            if !sources.contains(&source) {
                sources.push(source);
            }
        }
        sources
    }
}

impl<'a, S: 'static> Pass<'a, Tracked<S>> {
    /// The pass over what a run of a component keeps: the reads and the
    /// selections of signals, and the values it keeps.
    pub(crate) fn record(self) -> Pass<'a, Record> {
        match self {
            Self::Tracking(tracked) => Pass::Tracking(&mut tracked.record),
            Self::Checking(tracked) => Pass::Checking(&tracked.record),
        }
    }
}

/// How a run of a view of the state treats what it selects of the state
/// and the handlers and effects it makes.
enum Mode<'a, S: 'static> {
    /// Each selection is made anew, in the order the view makes them; each
    /// handler and effect is kept at its place in the order, reusing the one
    /// the last run made there; a handler made for a row, at the row's
    /// place.
    Tracking {
        selections: &'a mut Vec<Box<dyn Selection<S>>>,
        handlers: &'a mut Places<Call<S>>,
        making: Making,
        effects: &'a mut Vec<Rc<EffectSlot<S>>>,
        declared: usize,
    },
    /// Each value selected is compared with the one the run before selected
    /// at the same place, and each handler and effect is the one it made
    /// there.
    Checking {
        selections: &'a [Box<dyn Selection<S>>],
        selected: usize,
        handlers: &'a Places<Call<S>>,
        making: Making,
    },
}

/// What a view of the window's state `S` reads it through, with its
/// scope's props `P`; a component's [`ViewContext`] besides, which it
/// dereferences to.
///
/// ```
/// use atomos_view::{Kind, NodeElement, Runtime, StateContext};
///
/// struct Label;
/// impl Kind for Label {
///     const WORD: &'static str = "label";
/// }
///
/// struct Counter {
///     count: u64,
///     name: String,
/// }
///
/// fn count(view: &mut StateContext<'_, Counter>) -> NodeElement {
///     let count = view.select(|counter: &Counter| counter.count);
///     NodeElement::new(Label).key(count)
/// }
///
/// let mut runtime = Runtime::new(|_| Counter { count: 0, name: String::from("clicks") });
/// let shown = runtime.mount((), count)?;
/// assert_eq!(shown.reruns.len(), 1);
///
/// // The name is not selected: changing it runs no view.
/// runtime.handle(|counter| counter.name.push('!'));
/// assert!(runtime.flush()?.reruns.is_empty());
///
/// // The count is: changing it runs the view again.
/// runtime.handle(|counter| counter.count += 1);
/// assert_eq!(runtime.flush()?.reruns.len(), 1);
/// # Ok::<(), atomos_view::Error>(())
/// ```
pub struct StateContext<'a, S: 'static, P: 'static = ()> {
    view: ViewContext<'a, P>,
    state: &'a S,
    mode: Mode<'a, S>,
}

impl<S: 'static, P: 'static> std::fmt::Debug for StateContext<'_, S, P> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (selections, handlers) = match &self.mode {
            Mode::Tracking {
                selections, making, ..
            } => (selections.len(), making.count()),
            Mode::Checking {
                selections, making, ..
            } => (selections.len(), making.count()),
        };
        formatter
            .debug_struct("StateContext")
            .field("view", &self.view)
            .field("selections", &selections)
            .field("handlers", &handlers)
            .finish_non_exhaustive()
    }
}

impl<'a, S: 'static, P: 'static> Deref for StateContext<'a, S, P> {
    type Target = ViewContext<'a, P>;

    fn deref(&self) -> &ViewContext<'a, P> {
        &self.view
    }
}

impl<'a, S: 'static, P: 'static> DerefMut for StateContext<'a, S, P> {
    fn deref_mut(&mut self) -> &mut ViewContext<'a, P> {
        &mut self.view
    }
}

impl<'a, S: 'static, P: 'static> StateContext<'a, S, P> {
    /// The context of a run over `state` on `staged` with `props`, for
    /// `pass`.
    pub(crate) fn new(
        state: &'a S,
        staged: Stage<'a>,
        props: &'a P,
        pass: Pass<'a, Tracked<S>>,
    ) -> Self {
        let (record, mode) = match pass {
            Pass::Tracking(tracked) => {
                let Tracked {
                    record,
                    selections,
                    handlers,
                    effects,
                } = tracked;
                selections.clear();
                let mode = Mode::Tracking {
                    selections,
                    handlers,
                    making: Making::default(),
                    effects,
                    declared: 0,
                };
                (Pass::Tracking(record), mode)
            }
            Pass::Checking(tracked) => {
                let mode = Mode::Checking {
                    selections: &tracked.selections,
                    selected: 0,
                    handlers: &tracked.handlers,
                    making: Making::default(),
                };
                (Pass::Checking(&tracked.record), mode)
            }
        };
        Self {
            view: ViewContext::new(staged, props, record),
            state,
            mode,
        }
    }

    /// Ends the run: a tracking run drops the selections, handlers and
    /// effects past the last ones it made, and takes down the handlers of
    /// rows it made none for; a checking run says what it found of the
    /// first value selected that is not the one the run before selected,
    /// if one is not.
    pub(crate) fn conclude(self) -> Option<Finding> {
        let signals = self.view.stage().signals;
        if let Mode::Tracking {
            handlers,
            making,
            effects,
            declared,
            ..
        } = self.mode
        {
            handlers.conclude(&making, signals);
            effects.truncate(declared);
        }
        self.view.conclude()
    }

    /// The whole state, on which the scope then depends whole: it runs
    /// again on every change of it. A view that needs a part selects it
    /// instead.
    ///
    /// ```
    /// use atomos_view::{Cause, Kind, NodeElement, Runtime, StateContext};
    ///
    /// struct Label;
    /// impl Kind for Label {
    ///     const WORD: &'static str = "label";
    /// }
    ///
    /// fn whole(view: &mut StateContext<'_, (u64, u64)>) -> NodeElement {
    ///     NodeElement::new(Label).key(view.state().0)
    /// }
    ///
    /// let mut runtime = Runtime::new(|_| (1_u64, 2_u64));
    /// runtime.mount((), whole)?;
    /// // The part the view does not show changes, and still it runs again.
    /// runtime.handle(|pair| pair.1 += 1);
    /// assert!(matches!(runtime.flush()?.reruns[0].cause, Cause::Read { .. }));
    /// # Ok::<(), atomos_view::Error>(())
    /// ```
    #[track_caller]
    pub fn state(&mut self) -> &'a S {
        self.view.record(Source::State, Location::caller());
        self.state
    }

    /// The value `select` gives of the state, on which the scope then
    /// depends alone: it runs again only when the value differs, by
    /// `PartialEq`, after a change of the state.
    ///
    /// The value is equal to itself: one that is not, as a `NaN` is not, is
    /// never found unchanged, so that a release build runs its scope on
    /// every change of the state, and the debug check refuses it
    /// ([`crate::Error::Irreflexive`]). A number is selected as its bits or
    /// rounded.
    ///
    /// ```
    /// use atomos_view::{Kind, NodeElement, Runtime, StateContext};
    ///
    /// struct Label;
    /// impl Kind for Label {
    ///     const WORD: &'static str = "label";
    /// }
    ///
    /// struct Download {
    ///     received: u64,
    ///     total: u64,
    /// }
    ///
    /// fn percent(view: &mut StateContext<'_, Download>) -> NodeElement {
    ///     let percent = view.select(|download: &Download| download.received * 100 / download.total);
    ///     NodeElement::new(Label).key(percent)
    /// }
    ///
    /// let mut runtime = Runtime::new(|_| Download { received: 0, total: 1000 });
    /// runtime.mount((), percent)?;
    /// // Five bytes more change no percent: the view does not run.
    /// runtime.handle(|download| download.received += 5);
    /// assert_eq!(runtime.flush()?.counts.ran, 0);
    /// runtime.handle(|download| download.received += 5);
    /// assert_eq!(runtime.flush()?.counts.ran, 1);
    /// # Ok::<(), atomos_view::Error>(())
    /// ```
    #[track_caller]
    pub fn select<V, F>(&mut self, select: F) -> V
    where
        V: PartialEq + Clone + 'static,
        F: Fn(&S) -> V + 'static,
    {
        let value = select(self.state);
        let at = Location::caller();
        let make = || OfState {
            select,
            last: value.clone(),
            at,
        };
        match &mut self.mode {
            Mode::Tracking { selections, .. } => selections.push(Box::new(make())),
            Mode::Checking {
                selections,
                selected,
                ..
            } => {
                let found = selections
                    .get(*selected)
                    .and_then(|held| held.as_any().downcast_ref::<OfState<F, V>>())
                    .and_then(|held| compare(held.last(), &value, held.place()));
                *selected += 1;
                self.view.found(found);
            }
        }
        value
    }

    /// A handler of an event that carries a `Q`, which runs `handler` over
    /// the state: the app's one way to make a handler, at its own call
    /// site, which a node or a component then takes typed by `Q` alone. The
    /// handler gets the runtime's write context, the only way to change
    /// state (frameworks §7 rule 3).
    ///
    /// The handler is kept at its place in the view, as a selected value
    /// is: the view's next run gives the same handler there, holding the
    /// closure that run made. A component given it is skipped while its
    /// other props are equal, and its nodes run the newest closure all the
    /// same.
    ///
    /// ```
    /// use atomos_view::{Change, Event, Handler, Kind, NodeElement, Runtime, StateContext, ViewContext, scope};
    ///
    /// struct Button;
    /// impl Kind for Button {
    ///     const WORD: &'static str = "button";
    /// }
    /// struct Activate;
    /// impl Event for Activate {
    ///     type Payload = ();
    ///     const WORD: &'static str = "activate";
    /// }
    ///
    /// /// A component in a scope of its own, given a handler as its props.
    /// fn adder(view: &mut ViewContext<'_, Handler<()>>) -> NodeElement {
    ///     NodeElement::new(Button).on(Activate, view.props().clone())
    /// }
    ///
    /// /// Each press adds the step the view showed last.
    /// struct Stepper {
    ///     step: u32,
    ///     total: u32,
    /// }
    ///
    /// fn stepper(view: &mut StateContext<'_, Stepper>) -> NodeElement {
    ///     let step = view.select(|stepper: &Stepper| stepper.step);
    ///     let add = view.handler(move |stepper, ()| stepper.total += step);
    ///     NodeElement::new(Button).child(scope(add, adder))
    /// }
    ///
    /// let mut runtime = Runtime::new(|_| Stepper { step: 1, total: 0 });
    /// let shown = runtime.mount((), stepper)?;
    /// let Some(node) = shown.changes.iter().find_map(|change| match change {
    ///     Change::Insert { node, .. } => Some(node.clone()),
    ///     _ => None,
    /// }) else {
    ///     panic!("the adder's button is put in the stepper's");
    /// };
    /// runtime.handle(|stepper| stepper.step = 10);
    /// // The stepper runs; the adder, given the same handler, is skipped.
    /// let flushed = runtime.flush()?;
    /// assert_eq!((flushed.counts.ran, flushed.counts.skipped), (1, 1));
    /// // Its button runs the newest closure: it adds ten.
    /// runtime.dispatch(&node, Activate, &());
    /// assert_eq!(runtime.state().total, 10);
    /// # Ok::<(), atomos_view::Error>(())
    /// ```
    pub fn handler<Q, F>(&mut self, handler: F) -> Handler<Q>
    where
        Q: 'static,
        F: Fn(&mut WriteContext<'_, S>, &Q) + 'static,
    {
        self.boxed(TypeId::of::<F>(), Box::new(handler))
    }

    /// [`Self::handler`] past the closure's type: `function` names it,
    /// `closure` is it boxed, so that this is compiled once for each
    /// payload, not again for each closure.
    fn boxed<Q: 'static>(&mut self, function: TypeId, closure: Closure<S, Q>) -> Handler<Q> {
        let signals = self.view.stage().signals;
        let brand = signals.identity();
        let made = |closure| Slot::new(brand.clone(), function, closure);
        Handler::new(match &mut self.mode {
            Mode::Tracking {
                handlers, making, ..
            } => handlers.in_order(
                making,
                signals,
                function,
                closure,
                |slot, closure| slot.renew(closure, signals),
                made,
            ),
            Mode::Checking {
                handlers, making, ..
            } => handlers.found_in_order(making, function, closure, made),
        })
    }

    /// A handler made for the row of `key`, which runs `handler` over the
    /// state: the form a handler made in a loop over rows takes. Its place
    /// is the row's key, the closure's type and how many of that type the
    /// run made for the row before it -- not its place in the order of the
    /// view's calls --, so it is the same handler while the view makes one
    /// there, holding the newest closure made for it, wherever the row
    /// moves; kept beyond the view's output -- in the state, as a dialog's
    /// action to run later -- it still runs its own row's closure. Once a
    /// run of the view makes none there, or the view's scope is removed,
    /// it runs nothing.
    ///
    /// ```
    /// use atomos_view::{Change, Event, Key, Kind, NodeElement, Runtime, StateContext};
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
    /// struct Inbox {
    ///     rows: Vec<u64>,
    ///     opened: Vec<u64>,
    /// }
    ///
    /// fn inbox(view: &mut StateContext<'_, Inbox>) -> NodeElement {
    ///     let rows = view.select(|inbox: &Inbox| inbox.rows.clone());
    ///     NodeElement::new(Row).keyed(rows.into_iter().map(|row| {
    ///         let open = view.handler_for(Key::from(row), move |inbox, ()| inbox.opened.push(row));
    ///         (row, NodeElement::new(Row).on(Activate, open))
    ///     }))
    /// }
    ///
    /// let mut runtime = Runtime::new(|_| Inbox { rows: vec![1, 2], opened: Vec::new() });
    /// let shown = runtime.mount((), inbox)?;
    /// let Some(Change::Insert { node: first, .. }) = shown.changes.iter().find(|change| matches!(change, Change::Insert { .. })).cloned() else {
    ///     panic!("the first row is put in the inbox");
    /// };
    /// // A row comes in before it: the first row's node still opens it.
    /// runtime.handle(|inbox| inbox.rows.insert(0, 3));
    /// runtime.flush()?;
    /// runtime.dispatch(&first, Activate, &());
    /// assert_eq!(runtime.state().opened, [1]);
    /// # Ok::<(), atomos_view::Error>(())
    /// ```
    pub fn handler_for<Q, F>(&mut self, key: Key, handler: F) -> Handler<Q>
    where
        Q: 'static,
        F: Fn(&mut WriteContext<'_, S>, &Q) + 'static,
    {
        self.boxed_for(key, TypeId::of::<F>(), Box::new(handler))
    }

    /// [`Self::handler_for`] past the closure's type, as [`Self::boxed`].
    fn boxed_for<Q: 'static>(
        &mut self,
        key: Key,
        function: TypeId,
        closure: Closure<S, Q>,
    ) -> Handler<Q> {
        let signals = self.view.stage().signals;
        let brand = signals.identity();
        let made = |closure| Slot::new(brand.clone(), function, closure);
        Handler::new(match &mut self.mode {
            Mode::Tracking {
                handlers, making, ..
            } => handlers.for_row(
                making,
                (key, function),
                closure,
                |slot, closure| slot.renew(closure, signals),
                made,
            ),
            Mode::Checking {
                handlers, making, ..
            } => handlers.found_for_row(making, (key, function), closure, made),
        })
    }

    /// An effect kept by the view's scope: run after the views of the
    /// flush that first showed the scope, and again after those of every
    /// flush in which a signal or the state it read was written; never
    /// after the scope is removed. It is kept at its place in the view, as
    /// a handler is, holding the closure the view's newest run gave.
    ///
    /// ```
    /// use atomos_view::{Kind, NodeElement, Runtime, Signal, StateContext};
    ///
    /// struct Label;
    /// impl Kind for Label {
    ///     const WORD: &'static str = "label";
    /// }
    ///
    /// /// The name, and its length counted by an effect into a signal.
    /// struct Named {
    ///     name: Signal<String>,
    ///     length: Signal<usize>,
    /// }
    ///
    /// fn named(view: &mut StateContext<'_, Named>) -> NodeElement {
    ///     let (name, length) = (view.state().name, view.state().length);
    ///     view.effect(move |effect| {
    ///         let counted = effect.read(name)?.chars().count();
    ///         *effect.write(length)? = counted;
    ///         Ok(())
    ///     });
    ///     NodeElement::new(Label)
    /// }
    ///
    /// let mut runtime = Runtime::new(|signals| Named {
    ///     name: signals.add(String::from("ada")),
    ///     length: signals.add(0),
    /// });
    /// runtime.mount((), named)?;
    /// assert_eq!(*runtime.read(runtime.state().length)?, 3);
    /// runtime.handle(|named| -> Result<(), atomos_view::Error> {
    ///     let name = named.name;
    ///     named.write(name)?.push_str(" lovelace");
    ///     Ok(())
    /// })?;
    /// assert_eq!(runtime.flush()?.counts.effects, 1);
    /// assert_eq!(*runtime.read(runtime.state().length)?, 12);
    /// # Ok::<(), atomos_view::Error>(())
    /// ```
    #[track_caller]
    pub fn effect<F>(&mut self, effect: F)
    where
        F: Fn(&mut EffectContext<'_, S>) -> Result<(), Error> + 'static,
    {
        self.kept_effect(Location::caller(), TypeId::of::<F>(), Rc::new(effect));
    }

    /// [`Self::effect`] past the closure's type, as [`Self::boxed`].
    fn kept_effect(&mut self, at: &'static Location<'static>, function: TypeId, closure: Kept<S>) {
        let signals = self.view.stage().signals;
        match &mut self.mode {
            Mode::Tracking {
                effects, declared, ..
            } => {
                match effects.get(*declared) {
                    Some(slot) if slot.holds(function) => slot.renew(closure, signals),
                    _ => {
                        effects.truncate(*declared);
                        effects.push(Rc::new(EffectSlot::new(at, function, closure)));
                    }
                }
                *declared += 1;
            }
            // The run before declared the effects the runtime keeps.
            Mode::Checking { .. } => {}
        }
    }

    /// A scope of a view of this state: `view` run with `props`, its output
    /// standing where the scope's element stands (frameworks §7 rule 6), as
    /// a component's scope ([`crate::scope`]) but reading the state through
    /// a context of its own.
    ///
    /// ```
    /// use atomos_view::{Kind, NodeElement, Runtime, StateContext};
    ///
    /// struct Column;
    /// impl Kind for Column {
    ///     const WORD: &'static str = "column";
    /// }
    /// struct Label;
    /// impl Kind for Label {
    ///     const WORD: &'static str = "label";
    /// }
    ///
    /// struct Tally {
    ///     count: u64,
    ///     heading: String,
    /// }
    ///
    /// fn tally(view: &mut StateContext<'_, Tally>) -> NodeElement {
    ///     let heading = view.select(|tally: &Tally| tally.heading.clone());
    ///     NodeElement::new(Column).key(heading).child(view.scope((), count))
    /// }
    ///
    /// fn count(view: &mut StateContext<'_, Tally>) -> NodeElement {
    ///     NodeElement::new(Label).key(view.select(|tally: &Tally| tally.count))
    /// }
    ///
    /// let mut runtime = Runtime::new(|_| Tally { count: 0, heading: String::from("count") });
    /// runtime.mount((), tally)?;
    /// // The count alone runs again.
    /// runtime.handle(|tally| tally.count += 1);
    /// let flushed = runtime.flush()?;
    /// assert!(flushed.reruns.len() == 1 && flushed.reruns[0].view.ends_with("::count"));
    /// # Ok::<(), atomos_view::Error>(())
    /// ```
    #[must_use]
    pub fn scope<Q, F, R>(&self, props: Q, view: F) -> Element
    where
        Q: PartialEq + 'static,
        F: Fn(&mut StateContext<'_, S, Q>) -> R + 'static,
        R: Output + 'static,
    {
        of_state(props, view)
    }
}

#[cfg(test)]
mod tests {
    use super::{Pass, StateContext, Tracked};
    use crate::element::Key;
    use crate::scope::ScopePath;
    use crate::signal::{Signals, Source};
    use crate::view::{Finding, Stage};

    /// The stage of scope 0 at the root.
    fn stage<'a>(signals: &'a Signals, path: &'a ScopePath) -> Stage<'a> {
        Stage {
            signals,
            owner: 0,
            path,
        }
    }

    /// A handler of a view that does nothing, made alike on every run.
    fn nothing(context: &mut StateContext<'_, u32>) -> crate::handler::Handler<()> {
        context.handler(|_, ()| ())
    }

    /// Verifies: R4.3. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_tracking_run_records_the_state_once_and_keeps_its_selections_and_handlers_in_order() {
        let mut signals = Signals::new();
        let names = signals.add(vec!["ada".to_owned()]);
        let path = ScopePath::root();
        let state = 7_u32;
        let mut tracked = Tracked::new();
        let mut context = StateContext::new(
            &state,
            stage(&signals, &path),
            &(),
            Pass::Tracking(&mut tracked),
        );
        assert_eq!((*context.state(), *context.state()), (7, 7));
        assert_eq!(context.read(names).map(Vec::len), Ok(1));
        assert_eq!(context.select(|state: &u32| *state * 2), 14);
        assert_eq!(
            context.select_from(names, |names: &Vec<String>| names.len()),
            Ok(1)
        );
        let first = nothing(&mut context);
        assert!(format!("{context:?}").contains("selections: 1, handlers: 1"));
        assert_eq!(context.conclude(), None);
        assert_eq!(tracked.sources(), [Source::State, names.source()]);
        assert_eq!(
            (tracked.selections.len(), tracked.handlers.len()),
            (1, (1, 0))
        );
        // The next run: the same handler at the same place, and the places
        // past the last one it made dropped.
        let mut context = StateContext::new(
            &state,
            stage(&signals, &path),
            &(),
            Pass::Tracking(&mut tracked),
        );
        assert_eq!(nothing(&mut context), first);
        context.conclude();
        assert_eq!(tracked.handlers.len(), (1, 0));
        let mut context = StateContext::new(
            &state,
            stage(&signals, &path),
            &(),
            Pass::Tracking(&mut tracked),
        );
        context.select(|state: &u32| *state);
        context.conclude();
        assert_eq!(
            (tracked.selections.len(), tracked.handlers.len()),
            (1, (0, 0))
        );
        assert_eq!(tracked.sources(), [Source::State]);
    }

    /// The handler of a view, made alike on every run.
    fn made(context: &mut StateContext<'_, u32>) -> crate::handler::Handler<()> {
        context.handler(|count, ()| **count += 1)
    }

    /// Verifies: R4.3. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_closure_of_another_type_at_a_handler_s_place_is_another_handler() {
        let signals = Signals::new();
        let path = ScopePath::root();
        let mut tracked = Tracked::new();
        let mut context = StateContext::new(
            &1_u32,
            stage(&signals, &path),
            &(),
            Pass::Tracking(&mut tracked),
        );
        let first = made(&mut context);
        context.conclude();
        let mut context = StateContext::new(
            &1_u32,
            stage(&signals, &path),
            &(),
            Pass::Tracking(&mut tracked),
        );
        assert_ne!(context.handler(|count, ()| **count += 2), first);
        context.conclude();
        assert_eq!(tracked.handlers.len(), (1, 0));
        // A checking run finds the handler the run before made at its
        // place, where it is of the same closure, and another where not.
        let mut context = StateContext::new(
            &1_u32,
            stage(&signals, &path),
            &(),
            Pass::Tracking(&mut tracked),
        );
        let kept = made(&mut context);
        context.conclude();
        let mut checking = StateContext::new(
            &1_u32,
            stage(&signals, &path),
            &(),
            Pass::Checking(&tracked),
        );
        assert_eq!(made(&mut checking), kept);
        assert_ne!(checking.handler(|count, ()| **count += 2), kept);
        assert!(format!("{checking:?}").contains("checking"));
        assert_eq!(checking.conclude(), None);
    }

    /// A handler that adds `step`, made for the row of `key` by one
    /// closure type whatever the step.
    fn adding(
        context: &mut StateContext<'_, u32>,
        key: u64,
        step: u32,
    ) -> crate::handler::Handler<()> {
        context.handler_for(Key::from(key), move |count, ()| **count += step)
    }

    /// Verifies: R4.3. Technique: state-transition. Oracle: specification.
    #[test]
    fn two_handlers_one_closure_makes_for_one_row_keep_places_of_their_own() {
        let signals = Signals::new();
        let path = ScopePath::root();
        let mut tracked = Tracked::new();
        let mut context = StateContext::new(
            &1_u32,
            stage(&signals, &path),
            &(),
            Pass::Tracking(&mut tracked),
        );
        let (first, second) = (adding(&mut context, 1, 1), adding(&mut context, 1, 10));
        context.conclude();
        assert_ne!(first, second);
        assert_eq!(tracked.handlers.len(), (0, 2));
        let mut context = StateContext::new(
            &1_u32,
            stage(&signals, &path),
            &(),
            Pass::Tracking(&mut tracked),
        );
        assert_eq!(
            (adding(&mut context, 1, 1), adding(&mut context, 1, 10)),
            (first.clone(), second.clone())
        );
        context.conclude();
        let mut checking = StateContext::new(
            &1_u32,
            stage(&signals, &path),
            &(),
            Pass::Checking(&tracked),
        );
        assert_eq!(
            (adding(&mut checking, 1, 1), adding(&mut checking, 1, 10)),
            (first, second)
        );
    }

    /// The handlers one view makes for the rows of `rows`, in their order.
    fn rows(context: &mut StateContext<'_, u32>, rows: &[u64]) -> Vec<crate::handler::Handler<()>> {
        rows.iter()
            .map(|row| context.handler_for(Key::from(*row), |count, ()| **count += 1))
            .collect()
    }

    /// Verifies: R4.3. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_handler_made_for_a_row_keeps_its_place_by_the_row_s_key_and_goes_with_its_row() {
        let signals = Signals::new();
        let path = ScopePath::root();
        let mut tracked = Tracked::new();
        let mut context = StateContext::new(
            &1_u32,
            stage(&signals, &path),
            &(),
            Pass::Tracking(&mut tracked),
        );
        let first = rows(&mut context, &[1, 2, 3]);
        context.conclude();
        // The rows reordered, one gone: each row keeps its handler.
        let mut context = StateContext::new(
            &1_u32,
            stage(&signals, &path),
            &(),
            Pass::Tracking(&mut tracked),
        );
        let again = rows(&mut context, &[3, 1]);
        context.conclude();
        assert_eq!((&again[0], &again[1]), (&first[2], &first[0]));
        assert_eq!(tracked.handlers.len(), (0, 2));
        // A checking run finds a row's handler by its key, and makes
        // another for a row the run before made none for.
        let mut checking = StateContext::new(
            &1_u32,
            stage(&signals, &path),
            &(),
            Pass::Checking(&tracked),
        );
        let checked = rows(&mut checking, &[1, 2]);
        assert_eq!(checked[0], first[0]);
        assert_ne!(checked[1], first[1]);
        assert_eq!(checking.conclude(), None);
    }

    /// The two selections of one view, made alike on every run.
    fn selections(context: &mut StateContext<'_, u32>) {
        context.select(|state: &u32| *state);
        context.select(|state: &u32| *state + 1);
    }

    /// Verifies: R4.3. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_checking_run_finds_the_first_value_selected_of_the_state_that_changed_since() {
        let signals = Signals::new();
        let path = ScopePath::root();
        let mut tracked = Tracked::new();
        let mut context = StateContext::new(
            &1_u32,
            stage(&signals, &path),
            &(),
            Pass::Tracking(&mut tracked),
        );
        selections(&mut context);
        context.conclude();
        let mut same = StateContext::new(
            &1_u32,
            stage(&signals, &path),
            &(),
            Pass::Checking(&tracked),
        );
        selections(&mut same);
        assert_eq!(same.conclude(), None);
        let mut checking = StateContext::new(
            &2_u32,
            stage(&signals, &path),
            &(),
            Pass::Checking(&tracked),
        );
        selections(&mut checking);
        assert_eq!(
            checking.conclude(),
            Some(Finding::Written(tracked.selections[0].at()))
        );
        assert_eq!(tracked.selections[1].finding(&1), None);
        assert_eq!(
            tracked.selections[1].finding(&2),
            Some(Finding::Written(tracked.selections[1].at()))
        );
        // Nothing is kept: the change is found again.
        assert!(tracked.selections[0].changed(&2) && tracked.selections[0].changed(&2));
        assert!(!tracked.selections[0].changed(&1));
    }

    /// The effects of one view, declared alike on every run.
    fn effects(context: &mut StateContext<'_, u32>) {
        context.effect(|_| Ok(()));
        context.effect(|_| Err(crate::error::Error::ForeignSignal { value: "u32" }));
    }

    /// Verifies: R4.3. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_kept_effect_keeps_its_place_in_the_view_and_a_checking_run_declares_none() {
        let signals = Signals::new();
        let path = ScopePath::root();
        let mut tracked = Tracked::new();
        let mut context = StateContext::new(
            &1_u32,
            stage(&signals, &path),
            &(),
            Pass::Tracking(&mut tracked),
        );
        effects(&mut context);
        context.conclude();
        let kept: Vec<_> = tracked.effects.iter().map(std::rc::Rc::clone).collect();
        assert_eq!(kept.len(), 2);
        let mut context = StateContext::new(
            &1_u32,
            stage(&signals, &path),
            &(),
            Pass::Tracking(&mut tracked),
        );
        effects(&mut context);
        context.conclude();
        assert!(
            tracked
                .effects
                .iter()
                .zip(&kept)
                .all(|(now, before)| std::rc::Rc::ptr_eq(now, before))
        );
        // Another closure at the first place: a new effect, and none after.
        let mut context = StateContext::new(
            &1_u32,
            stage(&signals, &path),
            &(),
            Pass::Tracking(&mut tracked),
        );
        context.effect(|_| Err(crate::error::Error::ForeignSignal { value: "u8" }));
        context.conclude();
        assert_eq!(tracked.effects.len(), 1);
        assert!(!std::rc::Rc::ptr_eq(&tracked.effects[0], &kept[0]));
        let mut checking = StateContext::new(
            &1_u32,
            stage(&signals, &path),
            &(),
            Pass::Checking(&tracked),
        );
        effects(&mut checking);
        assert_eq!(checking.conclude(), None);
        assert_eq!(tracked.effects.len(), 1);
    }
}
