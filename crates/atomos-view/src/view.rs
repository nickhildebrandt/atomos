// SPDX-License-Identifier: Apache-2.0

//! What a view function reads state through (frameworks §7 rule 2): its
//! context records every read, so that the scope runs again when, and only
//! when, what it read changed. A whole read depends on all of what it reads;
//! a selection depends on the value it selected alone, compared by
//! `PartialEq`.
//!
//! The context hands out shared references only: a view function cannot
//! write the state it is given, and the debug check (rule 14) finds a write
//! made around the types -- through a `Cell` in the state -- by a value
//! selected changing under it: in the view's second run, or at the end of
//! the flush for any scope's values.

use std::any::Any;
use std::panic::Location;

use crate::element::{Kind, Node};
use crate::error::Error;
use crate::model::{Model, Models, Source};

/// What the debug check found of a value selected that is not the one
/// kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Finding {
    /// The value differs from the one kept: state changed while the views
    /// ran, or the selection reads something besides state.
    Written(&'static Location<'static>),
    /// The value is not equal even to itself, as a `NaN` is not: no run can
    /// tell it unchanged.
    Irreflexive(&'static Location<'static>),
}

impl Finding {
    /// The refusal of the view function `view` for what was found.
    pub(crate) fn refusal(self, view: &'static str) -> Error {
        match self {
            Self::Written(at) => Error::Written { view, at },
            Self::Irreflexive(at) => Error::Irreflexive { view, at },
        }
    }
}

/// What the debug check finds of `value`, selected at `at`, against the
/// `kept` one: nothing where they are equal.
fn compare<V: PartialEq>(kept: &V, value: &V, at: &'static Location<'static>) -> Option<Finding> {
    if kept == value {
        None
    } else if value.ne(value) {
        Some(Finding::Irreflexive(at))
    } else {
        Some(Finding::Written(at))
    }
}

/// A whole read: the scope depends on every change of `source`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Read {
    /// What was read.
    pub(crate) source: Source,
    /// Where the view read it.
    pub(crate) at: &'static Location<'static>,
}

/// A value a scope selected, which the runtime computes again when its
/// source changes, to tell whether the scope must run again.
pub(crate) trait Selection<S: 'static> {
    /// What the value is selected from.
    fn source(&self) -> Source;
    /// Where the view selected it.
    fn at(&self) -> &'static Location<'static>;
    /// Computes the value again from the state and the models, keeps it,
    /// and says whether it differs from the one kept before.
    fn changed(&mut self, state: &S, models: &Models) -> bool;
    /// Computes the value again, keeping nothing, and says what the debug
    /// check finds of it against the one kept.
    fn finding(&self, state: &S, models: &Models) -> Option<Finding>;
    /// The selection as [`Any`], to find it again on the next run.
    fn as_any(&self) -> &dyn Any;
    /// The selection as [`Any`], to update it in place on the next run.
    fn as_any_mut(&mut self) -> &mut dyn Any;
}

/// A selection's value as its last computation gave it.
trait Kept<V> {
    /// The value kept.
    fn last(&self) -> &V;
}

/// A value selected from the window's state.
struct OfState<F, V> {
    select: F,
    last: V,
    at: &'static Location<'static>,
}

impl<S: 'static, F: Fn(&S) -> V + 'static, V: PartialEq + 'static> Selection<S> for OfState<F, V> {
    fn source(&self) -> Source {
        Source::State
    }

    fn at(&self) -> &'static Location<'static> {
        self.at
    }

    fn changed(&mut self, state: &S, _: &Models) -> bool {
        let value = (self.select)(state);
        let changed = value != self.last;
        self.last = value;
        changed
    }

    fn finding(&self, state: &S, _: &Models) -> Option<Finding> {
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
}

/// A value selected from a model.
struct OfModel<T, F, V> {
    model: Model<T>,
    select: F,
    last: V,
    at: &'static Location<'static>,
}

impl<S: 'static, T: 'static, F: Fn(&T) -> V + 'static, V: PartialEq + 'static> Selection<S>
    for OfModel<T, F, V>
{
    fn source(&self) -> Source {
        Source::Model(self.model.index())
    }

    fn at(&self) -> &'static Location<'static> {
        self.at
    }

    fn changed(&mut self, _: &S, models: &Models) -> bool {
        let value = (self.select)(models.get(&self.model));
        let changed = value != self.last;
        self.last = value;
        changed
    }

    fn finding(&self, _: &S, models: &Models) -> Option<Finding> {
        compare(&self.last, &(self.select)(models.get(&self.model)), self.at)
    }

    fn as_any(&self) -> &dyn Any {
        self
    }

    fn as_any_mut(&mut self) -> &mut dyn Any {
        self
    }
}

impl<T, F, V> Kept<V> for OfModel<T, F, V> {
    fn last(&self) -> &V {
        &self.last
    }
}

/// What one run of a scope read: the runtime's record of its dependencies.
pub(crate) struct Tracked<S: 'static> {
    /// Its whole reads, each source once, at the place it was first read.
    pub(crate) reads: Vec<Read>,
    /// Its selections, in the order the view made them.
    pub(crate) selections: Vec<Box<dyn Selection<S>>>,
}

impl<S: 'static> Tracked<S> {
    /// Nothing read.
    pub(crate) fn new() -> Self {
        Self {
            reads: Vec::new(),
            selections: Vec::new(),
        }
    }

    /// Each source read or selected from, once.
    pub(crate) fn sources(&self) -> Vec<Source> {
        let mut sources: Vec<Source> = Vec::new();
        let all = self
            .reads
            .iter()
            .map(|read| read.source)
            .chain(self.selections.iter().map(|selection| selection.source()));
        for source in all {
            if !sources.contains(&source) {
                sources.push(source);
            }
        }
        sources
    }
}

/// Which run of a view function a context serves.
pub(crate) enum Pass<'a, S: 'static> {
    /// The run the runtime keeps, recording into the scope's record.
    Tracking(&'a mut Tracked<S>),
    /// The debug check's second run, comparing with the first run's record.
    Checking(&'a Tracked<S>),
    /// A run whose reads count for nothing: the check of a skipped scope.
    Untracked,
}

/// How a run of a view function treats what it reads.
enum Mode<'a, S: 'static> {
    /// Every read is recorded, each selection at its place in the order,
    /// reusing the one the last run made there.
    Tracking {
        tracked: &'a mut Tracked<S>,
        cursor: usize,
    },
    /// Each value selected is compared with the one the first run selected
    /// at the same place.
    Checking {
        tracked: &'a Tracked<S>,
        cursor: usize,
        finding: Option<Finding>,
    },
    /// Nothing is recorded.
    Untracked,
}

/// What a view function reads the state through, with its scope's props
/// `P`.
///
/// ```
/// use atomos_view::{Kind, Node, Runtime, ViewContext, scope};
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
/// fn count(view: &mut ViewContext<'_, Counter>) -> Node<Counter> {
///     let count = view.select(|counter: &Counter| counter.count);
///     view.node(Label).key(count)
/// }
///
/// let mut runtime = Runtime::new(|_| Counter { count: 0, name: String::from("clicks") });
/// let shown = runtime.mount(scope((), count))?;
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
pub struct ViewContext<'a, S: 'static, P: 'static = ()> {
    state: &'a S,
    models: &'a Models,
    props: &'a P,
    mode: Mode<'a, S>,
}

impl<S: 'static, P: 'static> std::fmt::Debug for ViewContext<'_, S, P> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mode = match self.mode {
            Mode::Tracking { .. } => "tracking",
            Mode::Checking { .. } => "checking",
            Mode::Untracked => "untracked",
        };
        formatter
            .debug_struct("ViewContext")
            .field("models", self.models)
            .field("mode", &mode)
            .finish_non_exhaustive()
    }
}

impl<'a, S: 'static, P: 'static> ViewContext<'a, S, P> {
    /// The context of a run over `state` and `models` with `props`, for
    /// `pass`.
    pub(crate) fn new(state: &'a S, models: &'a Models, props: &'a P, pass: Pass<'a, S>) -> Self {
        let mode = match pass {
            Pass::Tracking(tracked) => {
                tracked.reads.clear();
                Mode::Tracking { tracked, cursor: 0 }
            }
            Pass::Checking(tracked) => Mode::Checking {
                tracked,
                cursor: 0,
                finding: None,
            },
            Pass::Untracked => Mode::Untracked,
        };
        Self {
            state,
            models,
            props,
            mode,
        }
    }

    /// Ends the run: a tracking run drops the selections past the last one
    /// it made; a checking run says what it found of the first value
    /// selected that is not the one the first run selected, if one is not.
    pub(crate) fn conclude(self) -> Option<Finding> {
        match self.mode {
            Mode::Tracking { tracked, cursor } => {
                tracked.selections.truncate(cursor);
                None
            }
            Mode::Checking { finding, .. } => finding,
            Mode::Untracked => None,
        }
    }

    /// The scope's props, as its parent gave them.
    ///
    /// ```
    /// use atomos_view::{Kind, Node, Runtime, ViewContext, scope};
    ///
    /// struct Label;
    /// impl Kind for Label {
    ///     const WORD: &'static str = "label";
    /// }
    ///
    /// fn numbered(view: &mut ViewContext<'_, (), u64>) -> Node<()> {
    ///     view.node(Label).key(*view.props())
    /// }
    ///
    /// let mut runtime = Runtime::new(|_| ());
    /// assert_eq!(runtime.mount(scope(7_u64, numbered))?.reruns.len(), 1);
    /// // Other props: the scope runs again.
    /// assert_eq!(runtime.mount(scope(8_u64, numbered))?.reruns.len(), 1);
    /// // The same props: it is skipped.
    /// assert_eq!(runtime.mount(scope(8_u64, numbered))?.counts.skipped, 1);
    /// # Ok::<(), atomos_view::Error>(())
    /// ```
    #[must_use]
    pub fn props(&self) -> &'a P {
        self.props
    }

    /// A node of `kind`, of this view's state: the one way a node is made
    /// (CONTRIBUTING §1, one way), so that a handler given to the node
    /// needs no type written. A function that builds a part of a view
    /// takes the context, `&ViewContext`, to make its nodes.
    ///
    /// ```
    /// use atomos_view::{Event, Kind, Node, ViewContext};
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
    /// fn button(view: &mut ViewContext<'_, u64>) -> Node<u64> {
    ///     // The handler's context is known to be the state's, a `u64`.
    ///     view.node(Button).on(Activate, |clicks, ()| **clicks += 1)
    /// }
    /// ```
    #[must_use]
    pub fn node<K: Kind>(&self, kind: K) -> Node<S> {
        Node::new(kind)
    }

    /// The whole state, on which the scope then depends whole: it runs
    /// again on every change of it. A view that needs a part selects it
    /// instead.
    ///
    /// ```
    /// use atomos_view::{Cause, Kind, Node, Runtime, ViewContext, scope};
    ///
    /// struct Label;
    /// impl Kind for Label {
    ///     const WORD: &'static str = "label";
    /// }
    ///
    /// fn whole(view: &mut ViewContext<'_, (u64, u64)>) -> Node<(u64, u64)> {
    ///     view.node(Label).key(view.state().0)
    /// }
    ///
    /// let mut runtime = Runtime::new(|_| (1_u64, 2_u64));
    /// runtime.mount(scope((), whole))?;
    /// // The part the view does not show changes, and still it runs again.
    /// runtime.handle(|pair| pair.1 += 1)?;
    /// assert!(matches!(runtime.flush()?.reruns[0].cause, Cause::Read { .. }));
    /// # Ok::<(), atomos_view::Error>(())
    /// ```
    #[track_caller]
    pub fn state(&mut self) -> &'a S {
        self.record(Source::State, Location::caller());
        self.state
    }

    /// The whole of `model`, on which the scope then depends whole.
    ///
    /// # Panics
    ///
    /// Where `model` is a handle another runtime made.
    ///
    /// ```
    /// use atomos_view::{Kind, Model, Node, Runtime, ViewContext, scope};
    ///
    /// struct Label;
    /// impl Kind for Label {
    ///     const WORD: &'static str = "label";
    /// }
    ///
    /// fn names(view: &mut ViewContext<'_, Model<Vec<String>>>) -> Node<Model<Vec<String>>> {
    ///     let model = view.state();
    ///     let names = view.read(model);
    ///     view.node(Label).keyed(names.iter().map(|name| (name.clone(), view.node(Label))))
    /// }
    ///
    /// let mut runtime = Runtime::new(|models| models.add(vec![String::from("ada")]));
    /// assert_eq!(runtime.mount(scope((), names))?.counts.structure, 4);
    /// runtime.handle(|names| {
    ///     let model = (**names).clone();
    ///     names.write(&model).push(String::from("grace"));
    /// })?;
    /// assert_eq!(runtime.flush()?.counts.ran, 1);
    /// # Ok::<(), atomos_view::Error>(())
    /// ```
    #[track_caller]
    pub fn read<T: 'static>(&mut self, model: &Model<T>) -> &'a T {
        self.record(Source::Model(model.index()), Location::caller());
        self.models.get(model)
    }

    /// The value `select` gives of the state, on which the scope then
    /// depends alone: it runs again only when the value differs, by
    /// `PartialEq`, after a change of the state.
    ///
    /// The value is equal to itself: one that is not, as a `NaN`, is never
    /// found unchanged, so that a release build runs its scope on every
    /// change of the state, and the debug check refuses it
    /// ([`crate::Error::Irreflexive`]). A number is selected as its bits or
    /// rounded.
    ///
    /// ```
    /// use atomos_view::{Kind, Node, Runtime, ViewContext, scope};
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
    /// fn percent(view: &mut ViewContext<'_, Download>) -> Node<Download> {
    ///     let percent = view.select(|download: &Download| download.received * 100 / download.total);
    ///     view.node(Label).key(percent)
    /// }
    ///
    /// let mut runtime = Runtime::new(|_| Download { received: 0, total: 1000 });
    /// runtime.mount(scope((), percent))?;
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
        self.selected(&value, || OfState {
            select,
            last: value.clone(),
            at,
        });
        value
    }

    /// The value `select` gives of `model`, on which the scope then
    /// depends alone, as [`ViewContext::select`] of the state.
    ///
    /// # Panics
    ///
    /// Where `model` is a handle another runtime made.
    ///
    /// ```
    /// use atomos_view::{Kind, Model, Node, Runtime, ViewContext, scope};
    ///
    /// struct Label;
    /// impl Kind for Label {
    ///     const WORD: &'static str = "label";
    /// }
    ///
    /// fn count(view: &mut ViewContext<'_, Model<Vec<String>>>) -> Node<Model<Vec<String>>> {
    ///     let model = view.state();
    ///     let count = view.select_from(model, |names: &Vec<String>| names.len() as u64);
    ///     view.node(Label).key(count)
    /// }
    ///
    /// let mut runtime = Runtime::new(|models| models.add(vec![String::from("ada")]));
    /// runtime.mount(scope((), count))?;
    /// // A name renamed: the count is the same, the view does not run.
    /// runtime.handle(|names| {
    ///     let model = (**names).clone();
    ///     names.write(&model)[0] = String::from("grace");
    /// })?;
    /// assert_eq!(runtime.flush()?.counts.ran, 0);
    /// # Ok::<(), atomos_view::Error>(())
    /// ```
    #[track_caller]
    pub fn select_from<T, V, F>(&mut self, model: &Model<T>, select: F) -> V
    where
        T: 'static,
        V: PartialEq + Clone + 'static,
        F: Fn(&T) -> V + 'static,
    {
        let value = select(self.models.get(model));
        let at = Location::caller();
        self.selected(&value, || OfModel {
            model: model.clone(),
            select,
            last: value.clone(),
            at,
        });
        value
    }

    /// Keeps the selection `make` makes at its place in the order, or
    /// compares `value` with the one kept there.
    fn selected<V: PartialEq, K: Selection<S> + Kept<V> + 'static>(
        &mut self,
        value: &V,
        make: impl FnOnce() -> K,
    ) {
        match &mut self.mode {
            Mode::Tracking { tracked, cursor } => {
                if let Some(held) = tracked
                    .selections
                    .get_mut(*cursor)
                    .and_then(|held| held.as_any_mut().downcast_mut::<K>())
                {
                    *held = make();
                } else {
                    tracked.selections.truncate(*cursor);
                    tracked.selections.push(Box::new(make()));
                }
                *cursor += 1;
            }
            Mode::Checking {
                tracked,
                cursor,
                finding,
            } => {
                let found = tracked
                    .selections
                    .get(*cursor)
                    .and_then(|held| held.as_any().downcast_ref::<K>())
                    .and_then(|held| compare(held.last(), value, held.at()));
                *finding = finding.or(found);
                *cursor += 1;
            }
            Mode::Untracked => {}
        }
    }

    /// Records a whole read of `source`, once per source.
    fn record(&mut self, source: Source, at: &'static Location<'static>) {
        if let Mode::Tracking { tracked, .. } = &mut self.mode
            && !tracked.reads.iter().any(|read| read.source == source)
        {
            tracked.reads.push(Read { source, at });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Finding, Pass, Read, Source, Tracked, ViewContext};
    use crate::error::Error;
    use crate::model::Models;

    /// Verifies: R4.3. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_tracking_run_records_each_source_once_and_keeps_its_selections_in_order() {
        let mut models = Models::new();
        let names = models.add(vec!["ada".to_owned()]);
        let state = 7_u32;
        let mut tracked = Tracked::new();
        let mut context = ViewContext::new(&state, &models, &3_u8, Pass::Tracking(&mut tracked));
        assert_eq!(
            (*context.state(), *context.state(), *context.props()),
            (7, 7, 3)
        );
        assert_eq!(context.read(&names).len(), 1);
        assert_eq!(context.select(|state: &u32| *state * 2), 14);
        assert_eq!(
            context.select_from(&names, |names: &Vec<String>| names.len()),
            1
        );
        assert!(format!("{context:?}").contains("tracking"));
        assert_eq!(context.conclude(), None);
        let sources: Vec<Source> = tracked
            .reads
            .iter()
            .map(|read: &Read| read.source)
            .collect();
        assert_eq!(sources, [Source::State, Source::Model(0)]);
        assert_eq!(tracked.sources(), [Source::State, Source::Model(0)]);
        assert_eq!(tracked.selections.len(), 2);
        // A run that selects less drops the selections past its last.
        let mut context = ViewContext::new(&state, &models, &(), Pass::Tracking(&mut tracked));
        context.select(|state: &u32| *state * 2);
        context.conclude();
        assert_eq!((tracked.reads.len(), tracked.selections.len()), (0, 1));
    }

    /// The two selections of one view, made alike on every run.
    fn selections(context: &mut ViewContext<'_, u32>) {
        context.select(|state: &u32| *state);
        context.select(|state: &u32| *state + 1);
    }

    /// Verifies: R4.3. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_checking_run_finds_the_first_selected_value_that_changed_since_the_first_run() {
        let models = Models::new();
        let mut tracked = Tracked::new();
        let mut context = ViewContext::new(&1_u32, &models, &(), Pass::Tracking(&mut tracked));
        selections(&mut context);
        context.conclude();
        let mut same = ViewContext::new(&1_u32, &models, &(), Pass::Checking(&tracked));
        selections(&mut same);
        assert_eq!(same.conclude(), None);
        let mut checking = ViewContext::new(&2_u32, &models, &(), Pass::Checking(&tracked));
        selections(&mut checking);
        assert!(format!("{checking:?}").contains("checking"));
        assert_eq!(
            checking.conclude(),
            Some(Finding::Written(tracked.selections[0].at()))
        );
    }

    /// The fraction of the state, which is `NaN` for a state of nothing.
    fn fraction(context: &mut ViewContext<'_, (f64, f64)>) {
        context.select(|state: &(f64, f64)| state.0 / state.1);
    }

    /// Verifies: R4.3. Technique: boundary. Oracle: specification.
    #[test]
    fn a_value_unequal_to_itself_is_found_as_such_and_never_as_a_write() {
        let models = Models::new();
        let nothing = (0.0, 0.0);
        let mut tracked = Tracked::new();
        let mut context = ViewContext::new(&nothing, &models, &(), Pass::Tracking(&mut tracked));
        fraction(&mut context);
        context.conclude();
        let mut checking = ViewContext::new(&nothing, &models, &(), Pass::Checking(&tracked));
        fraction(&mut checking);
        let at = tracked.selections[0].at();
        assert_eq!(checking.conclude(), Some(Finding::Irreflexive(at)));
        assert_eq!(
            tracked.selections[0].finding(&nothing, &models),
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
        let mut models = Models::new();
        let names = models.add(vec!["ada".to_owned()]);
        let mut tracked = Tracked::new();
        let mut context = ViewContext::new(&1_u32, &models, &(), Pass::Tracking(&mut tracked));
        context.select(|state: &u32| *state);
        context.select_from(&names, |names: &Vec<String>| names.len());
        context.conclude();
        let [of_state, of_model] = [0, 1].map(|index| tracked.selections[index].at());
        assert_eq!(tracked.selections[0].finding(&1, &models), None);
        assert_eq!(tracked.selections[1].finding(&1, &models), None);
        models.get_mut(&names).push("grace".to_owned());
        assert_eq!(
            tracked.selections[0].finding(&2, &models),
            Some(Finding::Written(of_state))
        );
        assert_eq!(
            tracked.selections[1].finding(&1, &models),
            Some(Finding::Written(of_model))
        );
        // Nothing was kept: the same values are found again.
        assert_eq!(
            tracked.selections[1].finding(&1, &models),
            Some(Finding::Written(of_model))
        );
        assert_eq!(
            Finding::Written(of_state).refusal("files::count"),
            Error::Written {
                view: "files::count",
                at: of_state
            }
        );
    }

    /// Verifies: R4.3. Technique: partition. Oracle: specification.
    #[test]
    fn an_untracked_run_reads_and_records_nothing() {
        let models = Models::new();
        let mut untracked = ViewContext::new(&2_u32, &models, &(), Pass::Untracked);
        assert_eq!(
            (untracked.select(|state: &u32| *state), *untracked.state()),
            (2, 2)
        );
        assert!(format!("{untracked:?}").contains("untracked"));
        assert_eq!(untracked.conclude(), None);
    }
}
