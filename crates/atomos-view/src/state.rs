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

use crate::element::Element;
use crate::handler::{Closure, Handler, Slot};
use crate::model::{Models, Source};
use crate::scope::of_state;
use crate::view::{Finding, Kept, Pass, Record, ViewContext, compare, keep};
use crate::write::WriteContext;

/// A value a scope selected from the state `S`, which the runtime computes
/// again when the state changes, to tell whether the scope must run again.
pub(crate) trait Selection<S: 'static> {
    /// Where the view selected it.
    fn at(&self) -> &'static Location<'static>;
    /// Computes the value again from the state, keeps it, and says whether
    /// it differs from the one kept before.
    fn changed(&mut self, state: &S) -> bool;
    /// Computes the value again, keeping nothing, and says what the debug
    /// check finds of it against the one kept.
    fn finding(&self, state: &S) -> Option<Finding>;
    /// The selection as [`Any`], to find it again on the next run.
    fn as_any(&self) -> &dyn Any;
    /// The selection as [`Any`], to update it in place on the next run.
    fn as_any_mut(&mut self) -> &mut dyn Any;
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

    fn changed(&mut self, state: &S) -> bool {
        let value = (self.select)(state);
        let changed = value != self.last;
        self.last = value;
        changed
    }

    fn finding(&self, state: &S) -> Option<Finding> {
        compare(&self.last, &(self.select)(state), self.at)
    }

    fn as_any(&self) -> &dyn Any {
        self
    }

    fn as_any_mut(&mut self) -> &mut dyn Any {
        self
    }
}

impl<F, V> Kept<V> for OfState<F, V> {
    fn last(&self) -> &V {
        &self.last
    }

    fn place(&self) -> &'static Location<'static> {
        self.at
    }
}

/// What one run of a view of the state `S` read and made: the runtime's
/// record of its dependencies, and its handlers at their places.
pub(crate) struct Tracked<S: 'static> {
    /// Its whole reads and its selections of models.
    pub(crate) record: Record,
    /// Its selections of the state, in the order the view made them.
    pub(crate) selections: Vec<Box<dyn Selection<S>>>,
    /// Its handlers, in the order the view made them.
    pub(crate) handlers: Vec<Rc<Slot<S>>>,
}

impl<S: 'static> Tracked<S> {
    /// Nothing read or made.
    pub(crate) fn new() -> Self {
        Self {
            record: Record::default(),
            selections: Vec::new(),
            handlers: Vec::new(),
        }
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
    /// selections of models alone.
    pub(crate) fn record(self) -> Pass<'a, Record> {
        match self {
            Self::Tracking(tracked) => Pass::Tracking(&mut tracked.record),
            Self::Checking(tracked) => Pass::Checking(&tracked.record),
        }
    }
}

/// How a run of a view of the state treats what it selects of the state
/// and the handlers it makes.
enum Mode<'a, S: 'static> {
    /// Each selection and each handler is kept at its place in the order,
    /// reusing the one the last run made there.
    Tracking {
        selections: &'a mut Vec<Box<dyn Selection<S>>>,
        selected: usize,
        handlers: &'a mut Vec<Rc<Slot<S>>>,
        made: usize,
    },
    /// Each value selected is compared with the one the run before selected
    /// at the same place, and each handler is the one it made there.
    Checking {
        selections: &'a [Box<dyn Selection<S>>],
        selected: usize,
        handlers: &'a [Rc<Slot<S>>],
        made: usize,
    },
}

/// What a view of the window's state `S` reads it through, with its
/// scope's props `P`; a component's [`ViewContext`] besides, which it
/// dereferences to.
///
/// ```
/// use atomos_view::{Kind, Node, Runtime, StateContext};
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
/// fn count(view: &mut StateContext<'_, Counter>) -> Node {
///     let count = view.select(|counter: &Counter| counter.count);
///     Node::new(Label).key(count)
/// }
///
/// let mut runtime = Runtime::new(|_| Counter { count: 0, name: String::from("clicks") });
/// let shown = runtime.mount((), count)?;
/// assert_eq!(shown.reruns.len(), 1);
///
/// // The name is not selected: changing it runs no view.
/// runtime.handle(|counter| counter.name.push('!'))?;
/// assert!(runtime.flush()?.reruns.is_empty());
///
/// // The count is: changing it runs the view again.
/// runtime.handle(|counter| counter.count += 1)?;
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
                selections,
                handlers,
                ..
            } => (selections.len(), handlers.len()),
            Mode::Checking {
                selections,
                handlers,
                ..
            } => (selections.len(), handlers.len()),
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
    /// The context of a run over `state` and `models` with `props`, for
    /// `pass`.
    pub(crate) fn new(
        state: &'a S,
        models: &'a Models,
        props: &'a P,
        pass: Pass<'a, Tracked<S>>,
    ) -> Self {
        let (record, mode) = match pass {
            Pass::Tracking(tracked) => {
                let Tracked {
                    record,
                    selections,
                    handlers,
                } = tracked;
                let mode = Mode::Tracking {
                    selections,
                    selected: 0,
                    handlers,
                    made: 0,
                };
                (Pass::Tracking(record), mode)
            }
            Pass::Checking(tracked) => {
                let mode = Mode::Checking {
                    selections: &tracked.selections,
                    selected: 0,
                    handlers: &tracked.handlers,
                    made: 0,
                };
                (Pass::Checking(&tracked.record), mode)
            }
        };
        Self {
            view: ViewContext::new(models, props, record),
            state,
            mode,
        }
    }

    /// Ends the run: a tracking run drops the selections and the handlers
    /// past the last ones it made; a checking run says what it found of the
    /// first value selected that is not the one the run before selected,
    /// if one is not.
    pub(crate) fn conclude(self) -> Option<Finding> {
        if let Mode::Tracking {
            selections,
            selected,
            handlers,
            made,
        } = self.mode
        {
            selections.truncate(selected);
            handlers.truncate(made);
        }
        self.view.conclude()
    }

    /// The whole state, on which the scope then depends whole: it runs
    /// again on every change of it. A view that needs a part selects it
    /// instead.
    ///
    /// ```
    /// use atomos_view::{Cause, Kind, Node, Runtime, StateContext};
    ///
    /// struct Label;
    /// impl Kind for Label {
    ///     const WORD: &'static str = "label";
    /// }
    ///
    /// fn whole(view: &mut StateContext<'_, (u64, u64)>) -> Node {
    ///     Node::new(Label).key(view.state().0)
    /// }
    ///
    /// let mut runtime = Runtime::new(|_| (1_u64, 2_u64));
    /// runtime.mount((), whole)?;
    /// // The part the view does not show changes, and still it runs again.
    /// runtime.handle(|pair| pair.1 += 1)?;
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
    /// use atomos_view::{Kind, Node, Runtime, StateContext};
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
    /// fn percent(view: &mut StateContext<'_, Download>) -> Node {
    ///     let percent = view.select(|download: &Download| download.received * 100 / download.total);
    ///     Node::new(Label).key(percent)
    /// }
    ///
    /// let mut runtime = Runtime::new(|_| Download { received: 0, total: 1000 });
    /// runtime.mount((), percent)?;
    /// // Five bytes more change no percent: the view does not run.
    /// runtime.handle(|download| download.received += 5)?;
    /// assert_eq!(runtime.flush()?.counts.ran, 0);
    /// runtime.handle(|download| download.received += 5)?;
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
            Mode::Tracking {
                selections,
                selected,
                ..
            } => keep(
                selections,
                selected,
                |held| held.as_any_mut().downcast_mut(),
                make,
                |made| Box::new(made),
            ),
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
    /// use atomos_view::{Change, Event, Handler, Kind, Node, Runtime, StateContext, ViewContext, scope};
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
    /// fn adder(view: &mut ViewContext<'_, Handler<()>>) -> Node {
    ///     Node::new(Button).on(Activate, view.props().clone())
    /// }
    ///
    /// /// Each press adds the step the view showed last.
    /// struct Stepper {
    ///     step: u32,
    ///     total: u32,
    /// }
    ///
    /// fn stepper(view: &mut StateContext<'_, Stepper>) -> Node {
    ///     let step = view.select(|stepper: &Stepper| stepper.step);
    ///     let add = view.handler(move |stepper, ()| stepper.total += step);
    ///     Node::new(Button).child(scope(add, adder))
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
    /// runtime.handle(|stepper| stepper.step = 10)?;
    /// // The stepper runs; the adder, given the same handler, is skipped.
    /// let flushed = runtime.flush()?;
    /// assert_eq!((flushed.counts.ran, flushed.counts.skipped), (1, 1));
    /// // Its button runs the newest closure: it adds ten.
    /// runtime.dispatch(&node, Activate, &())?;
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
        let brand = self.view.models().identity();
        match &mut self.mode {
            Mode::Tracking { handlers, made, .. } => {
                let slot = match handlers.get(*made) {
                    Some(slot) if slot.holds(function) => {
                        slot.renew(closure);
                        Rc::clone(slot)
                    }
                    _ => {
                        handlers.truncate(*made);
                        let slot = Rc::new(Slot::new(brand.clone(), function, closure));
                        handlers.push(Rc::clone(&slot));
                        slot
                    }
                };
                *made += 1;
                Handler::new(slot)
            }
            Mode::Checking { handlers, made, .. } => {
                let kept = handlers.get(*made).filter(|slot| slot.holds(function));
                *made += 1;
                Handler::new(kept.map_or_else(
                    || Rc::new(Slot::new(brand.clone(), function, closure)),
                    Rc::clone,
                ))
            }
        }
    }

    /// A scope of a view of this state: `view` run with `props`, its output
    /// standing where the scope's element stands (frameworks §7 rule 6), as
    /// a component's scope ([`crate::scope`]) but reading the state through
    /// a context of its own.
    ///
    /// ```
    /// use atomos_view::{Kind, Node, Runtime, StateContext};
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
    /// fn tally(view: &mut StateContext<'_, Tally>) -> Node {
    ///     let heading = view.select(|tally: &Tally| tally.heading.clone());
    ///     Node::new(Column).key(heading).child(view.scope((), count))
    /// }
    ///
    /// fn count(view: &mut StateContext<'_, Tally>) -> Node {
    ///     Node::new(Label).key(view.select(|tally: &Tally| tally.count))
    /// }
    ///
    /// let mut runtime = Runtime::new(|_| Tally { count: 0, heading: String::from("count") });
    /// runtime.mount((), tally)?;
    /// // The count alone runs again.
    /// runtime.handle(|tally| tally.count += 1)?;
    /// let flushed = runtime.flush()?;
    /// assert!(flushed.reruns.len() == 1 && flushed.reruns[0].view.ends_with("::count"));
    /// # Ok::<(), atomos_view::Error>(())
    /// ```
    #[must_use]
    pub fn scope<Q, F, R>(&self, props: Q, view: F) -> Element
    where
        Q: PartialEq + 'static,
        F: Fn(&mut StateContext<'_, S, Q>) -> R + 'static,
        R: Into<Element> + 'static,
    {
        of_state(props, view)
    }
}

#[cfg(test)]
mod tests {
    use super::{Pass, StateContext, Tracked};
    use crate::model::{Models, Source};
    use crate::view::Finding;

    /// A handler of a view that does nothing, made alike on every run.
    fn nothing(context: &mut StateContext<'_, u32>) -> crate::handler::Handler<()> {
        context.handler(|_, ()| ())
    }

    /// Verifies: R4.3. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_tracking_run_records_the_state_once_and_keeps_its_selections_and_handlers_in_order() {
        let mut models = Models::new();
        let names = models.add(vec!["ada".to_owned()]);
        let state = 7_u32;
        let mut tracked = Tracked::new();
        let mut context = StateContext::new(&state, &models, &(), Pass::Tracking(&mut tracked));
        assert_eq!((*context.state(), *context.state()), (7, 7));
        assert_eq!(context.read(&names).len(), 1);
        assert_eq!(context.select(|state: &u32| *state * 2), 14);
        assert_eq!(
            context.select_from(&names, |names: &Vec<String>| names.len()),
            1
        );
        let first = nothing(&mut context);
        assert!(format!("{context:?}").contains("selections: 1, handlers: 1"));
        assert_eq!(context.conclude(), None);
        assert_eq!(tracked.sources(), [Source::State, Source::Model(0)]);
        assert_eq!((tracked.selections.len(), tracked.handlers.len()), (1, 1));
        // The next run: the same handler at the same place, and the places
        // past the last one it made dropped.
        let mut context = StateContext::new(&state, &models, &(), Pass::Tracking(&mut tracked));
        assert_eq!(nothing(&mut context), first);
        context.conclude();
        assert_eq!(tracked.handlers.len(), 1);
        let mut context = StateContext::new(&state, &models, &(), Pass::Tracking(&mut tracked));
        context.select(|state: &u32| *state);
        context.conclude();
        assert_eq!((tracked.selections.len(), tracked.handlers.len()), (1, 0));
        assert_eq!(tracked.sources(), [Source::State]);
    }

    /// The handler of a view, made alike on every run.
    fn made(context: &mut StateContext<'_, u32>) -> crate::handler::Handler<()> {
        context.handler(|count, ()| **count += 1)
    }

    /// Verifies: R4.3. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_closure_of_another_type_at_a_handler_s_place_is_another_handler() {
        let models = Models::new();
        let mut tracked = Tracked::new();
        let mut context = StateContext::new(&1_u32, &models, &(), Pass::Tracking(&mut tracked));
        let first = made(&mut context);
        context.conclude();
        let mut context = StateContext::new(&1_u32, &models, &(), Pass::Tracking(&mut tracked));
        assert_ne!(context.handler(|count, ()| **count += 2), first);
        context.conclude();
        assert_eq!(tracked.handlers.len(), 1);
        // A checking run finds the handler the run before made at its
        // place, where it is of the same closure, and another where not.
        let mut context = StateContext::new(&1_u32, &models, &(), Pass::Tracking(&mut tracked));
        let kept = made(&mut context);
        context.conclude();
        let mut checking = StateContext::new(&1_u32, &models, &(), Pass::Checking(&tracked));
        assert_eq!(made(&mut checking), kept);
        assert_ne!(checking.handler(|count, ()| **count += 2), kept);
        assert!(format!("{checking:?}").contains("checking"));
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
        let models = Models::new();
        let mut tracked = Tracked::new();
        let mut context = StateContext::new(&1_u32, &models, &(), Pass::Tracking(&mut tracked));
        selections(&mut context);
        context.conclude();
        let mut same = StateContext::new(&1_u32, &models, &(), Pass::Checking(&tracked));
        selections(&mut same);
        assert_eq!(same.conclude(), None);
        let mut checking = StateContext::new(&2_u32, &models, &(), Pass::Checking(&tracked));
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
        assert!(tracked.selections[0].changed(&2) && !tracked.selections[0].changed(&2));
    }
}
