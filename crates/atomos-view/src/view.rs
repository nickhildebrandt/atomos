// SPDX-License-Identifier: Apache-2.0

//! What a view function reads through (frameworks §7 rule 2): its context
//! records every read, so that the scope runs again when, and only when,
//! what it read changed. A whole read depends on all of what it reads; a
//! selection depends on the value it selected alone, compared by
//! `PartialEq`.
//!
//! A component's context, [`ViewContext`], names no app's state: it gives
//! the scope's props and reads the models, so a component is one function
//! for every app. A view of the window's state reads it through a
//! [`crate::StateContext`], which is a view context besides.
//!
//! The context hands out shared references only: a view function cannot
//! write what it is given, and the debug check (rule 14) finds a write
//! made around the types -- through a `Cell` -- by a value selected changing
//! under it: in the view's second run, or at the end of the flush for any
//! scope's values.

use std::any::Any;
use std::panic::Location;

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

/// A whole read: the scope depends on every change of `source`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Read {
    /// What was read.
    pub(crate) source: Source,
    /// Where the view read it.
    pub(crate) at: &'static Location<'static>,
}

/// A value a scope selected from a model, which the runtime computes again
/// when the model changes, to tell whether the scope must run again.
pub(crate) trait Selection {
    /// What the value is selected from.
    fn source(&self) -> Source;
    /// Where the view selected it.
    fn at(&self) -> &'static Location<'static>;
    /// Computes the value again from the models, keeps it, and says
    /// whether it differs from the one kept before.
    fn changed(&mut self, models: &Models) -> bool;
    /// Computes the value again, keeping nothing, and says what the debug
    /// check finds of it against the one kept.
    fn finding(&self, models: &Models) -> Option<Finding>;
    /// The selection as [`Any`], to find it again on the next run.
    fn as_any(&self) -> &dyn Any;
    /// The selection as [`Any`], to update it in place on the next run.
    fn as_any_mut(&mut self) -> &mut dyn Any;
}

/// A selection's value as its last computation gave it.
pub(crate) trait Kept<V> {
    /// The value kept.
    fn last(&self) -> &V;
    /// Where the view selected it.
    fn place(&self) -> &'static Location<'static>;
}

/// A value selected from a model.
struct OfModel<T, F, V> {
    model: Model<T>,
    select: F,
    last: V,
    at: &'static Location<'static>,
}

impl<T: 'static, F: Fn(&T) -> V + 'static, V: PartialEq + 'static> Selection for OfModel<T, F, V> {
    fn source(&self) -> Source {
        Source::Model(self.model.index())
    }

    fn at(&self) -> &'static Location<'static> {
        self.at
    }

    fn changed(&mut self, models: &Models) -> bool {
        let value = (self.select)(models.get(&self.model));
        let changed = value != self.last;
        self.last = value;
        changed
    }

    fn finding(&self, models: &Models) -> Option<Finding> {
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

    fn place(&self) -> &'static Location<'static> {
        self.at
    }
}

/// What one run of a scope read of the models, and whether it read the
/// state whole: the part of its record a component's run keeps too.
#[derive(Default)]
pub(crate) struct Record {
    /// Its whole reads, each source once, at the place it was first read.
    pub(crate) reads: Vec<Read>,
    /// Its selections of models, in the order the view made them.
    pub(crate) selections: Vec<Box<dyn Selection>>,
}

/// Which run of a view function a context serves, over the record `T` the
/// scope keeps of what it read.
pub(crate) enum Pass<'a, T> {
    /// The run the runtime keeps, recording into the scope's record.
    Tracking(&'a mut T),
    /// The debug check's run, comparing with the record of the run before.
    Checking(&'a T),
}

/// Keeps what `make` makes at `cursor` of `held`, in place of the one there
/// where that is of its type, else in place of it and all after it; moves
/// the cursor on.
pub(crate) fn keep<T: ?Sized, K: 'static>(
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
    /// Every read is recorded, each selection at its place in the order,
    /// reusing the one the last run made there.
    Tracking {
        record: &'a mut Record,
        cursor: usize,
    },
    /// Each value selected is compared with the one the run before selected
    /// at the same place.
    Checking {
        record: &'a Record,
        cursor: usize,
        finding: Option<Finding>,
    },
}

/// What a view function reads through, with its scope's props `P`: a
/// component's context, which names no app's state.
///
/// ```
/// use atomos_view::{Kind, Model, Node, Runtime, StateContext, ViewContext, scope};
///
/// struct Label;
/// impl Kind for Label {
///     const WORD: &'static str = "label";
/// }
///
/// /// A component: it counts the names of the model its props name.
/// fn count(view: &mut ViewContext<'_, Model<Vec<String>>>) -> Node {
///     let names = view.props();
///     let count = view.select_from(names, |names: &Vec<String>| names.len() as u64);
///     Node::new(Label).key(count)
/// }
///
/// fn window(view: &mut StateContext<'_, Model<Vec<String>>>) -> Node {
///     let names = view.state().clone();
///     Node::new(Label).child(scope(names, count))
/// }
///
/// let mut runtime = Runtime::new(|models| models.add(vec![String::from("ada")]));
/// assert_eq!(runtime.mount((), window)?.reruns.len(), 2);
/// // A name renamed: the count is the same, the component does not run.
/// runtime.handle(|names| {
///     let model = (**names).clone();
///     names.write(&model)[0] = String::from("grace");
/// })?;
/// assert_eq!(runtime.flush()?.counts.ran, 0);
/// // A name more: it runs again.
/// runtime.handle(|names| {
///     let model = (**names).clone();
///     names.write(&model).push(String::from("hedy"));
/// })?;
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
/// use atomos_view::{Kind, Node, ViewContext};
///
/// struct Label;
/// impl Kind for Label {
///     const WORD: &'static str = "label";
/// }
/// struct Counter {
///     count: u64,
/// }
///
/// fn count(view: &mut ViewContext<'_, (), Counter>) -> Node {
///     let count = view.state().count;
///     Node::new(Label).key(count)
/// }
/// ```
///
/// Its twin, the same function as a view of the state, whose context is a
/// [`crate::StateContext`], is accepted, so the refusal above is the state
/// named in a component's context and nothing else:
///
/// ```
/// use atomos_view::{Kind, Node, StateContext};
///
/// struct Label;
/// impl Kind for Label {
///     const WORD: &'static str = "label";
/// }
/// struct Counter {
///     count: u64,
/// }
///
/// fn count(view: &mut StateContext<'_, Counter, ()>) -> Node {
///     let count = view.state().count;
///     Node::new(Label).key(count)
/// }
/// ```
pub struct ViewContext<'a, P: 'static = ()> {
    models: &'a Models,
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
            .field("models", self.models)
            .field("mode", &mode)
            .finish_non_exhaustive()
    }
}

impl<'a, P: 'static> ViewContext<'a, P> {
    /// The context of a run over `models` with `props`, for `pass`.
    pub(crate) fn new(models: &'a Models, props: &'a P, pass: Pass<'a, Record>) -> Self {
        let mode = match pass {
            Pass::Tracking(record) => {
                record.reads.clear();
                Mode::Tracking { record, cursor: 0 }
            }
            Pass::Checking(record) => Mode::Checking {
                record,
                cursor: 0,
                finding: None,
            },
        };
        Self {
            models,
            props,
            mode,
        }
    }

    /// Ends the run: a tracking run drops the selections past the last one
    /// it made; a checking run says what it found of the first value
    /// selected that is not the one the run before selected, if one is not.
    pub(crate) fn conclude(self) -> Option<Finding> {
        match self.mode {
            Mode::Tracking { record, cursor } => {
                record.selections.truncate(cursor);
                None
            }
            Mode::Checking { finding, .. } => finding,
        }
    }

    /// The models the run reads, unrecorded: for the context of a view of
    /// the state, which records its own reads.
    pub(crate) fn models(&self) -> &'a Models {
        self.models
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
    /// use atomos_view::{Kind, Node, Runtime, StateContext, ViewContext, scope};
    ///
    /// struct Label;
    /// impl Kind for Label {
    ///     const WORD: &'static str = "label";
    /// }
    ///
    /// fn numbered(view: &mut ViewContext<'_, u64>) -> Node {
    ///     Node::new(Label).key(*view.props())
    /// }
    ///
    /// fn window(view: &mut StateContext<'_, (), u64>) -> Node {
    ///     Node::new(Label).child(scope(*view.props(), numbered))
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

    /// The whole of `model`, on which the scope then depends whole.
    ///
    /// # Panics
    ///
    /// Where `model` is a handle another runtime made.
    ///
    /// ```
    /// use atomos_view::{Kind, Model, Node, Runtime, StateContext};
    ///
    /// struct Label;
    /// impl Kind for Label {
    ///     const WORD: &'static str = "label";
    /// }
    ///
    /// fn names(view: &mut StateContext<'_, Model<Vec<String>>>) -> Node {
    ///     let model = view.state();
    ///     let names = view.read(model);
    ///     Node::new(Label).keyed(names.iter().map(|name| (name.clone(), Node::new(Label))))
    /// }
    ///
    /// let mut runtime = Runtime::new(|models| models.add(vec![String::from("ada")]));
    /// assert_eq!(runtime.mount((), names)?.counts.structure, 4);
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

    /// The value `select` gives of `model`, on which the scope then
    /// depends alone: it runs again only when the value differs, by
    /// `PartialEq`, after a change of the model.
    ///
    /// The value is equal to itself: one that is not, as a `NaN` is not, is
    /// never found unchanged, so that a release build runs its scope on
    /// every change of the model, and the debug check refuses it
    /// ([`crate::Error::Irreflexive`]). A number is selected as its bits or
    /// rounded.
    ///
    /// # Panics
    ///
    /// Where `model` is a handle another runtime made.
    ///
    /// ```
    /// use atomos_view::{Kind, Model, Node, Runtime, StateContext};
    ///
    /// struct Label;
    /// impl Kind for Label {
    ///     const WORD: &'static str = "label";
    /// }
    ///
    /// fn count(view: &mut StateContext<'_, Model<Vec<String>>>) -> Node {
    ///     let model = view.state();
    ///     let count = view.select_from(model, |names: &Vec<String>| names.len() as u64);
    ///     Node::new(Label).key(count)
    /// }
    ///
    /// let mut runtime = Runtime::new(|models| models.add(vec![String::from("ada")]));
    /// runtime.mount((), count)?;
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
        let make = || OfModel {
            model: model.clone(),
            select,
            last: value.clone(),
            at,
        };
        match &mut self.mode {
            Mode::Tracking { record, cursor } => keep(
                &mut record.selections,
                cursor,
                |held| held.as_any_mut().downcast_mut(),
                make,
                |made| Box::new(made),
            ),
            Mode::Checking {
                record,
                cursor,
                finding,
            } => {
                let found = record
                    .selections
                    .get(*cursor)
                    .and_then(|held| held.as_any().downcast_ref::<OfModel<T, F, V>>())
                    .and_then(|held| compare(held.last(), &value, held.place()));
                *finding = finding.or(found);
                *cursor += 1;
            }
        }
        value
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

#[cfg(test)]
mod tests {
    use std::panic::Location;

    use super::{Finding, Pass, Read, Record, Source, ViewContext};
    use crate::error::Error;
    use crate::model::{Model, Models};

    /// Verifies: R4.3. Technique: partition. Oracle: specification.
    #[test]
    fn a_component_naming_the_state_in_its_context_and_its_twin_differ_by_the_context_alone() {
        let examples = crate::tests::examples(
            include_str!("view.rs"),
            "pub struct ViewContext<'a, P: 'static = ()> {",
        );
        assert_eq!(examples.len(), 3);
        let accepted = examples[1]
            .replace("{Kind, Node, ViewContext}", "{Kind, Node, StateContext}")
            .replace(
                "ViewContext<'_, (), Counter>",
                "StateContext<'_, Counter, ()>",
            );
        assert!(
            examples[1].contains("fn count(view: &mut ViewContext<'_, (), Counter>) -> Node {")
        );
        assert_eq!(accepted, examples[2]);
    }

    /// Verifies: R4.3. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_tracking_run_records_each_source_once_and_keeps_its_selections_in_order() {
        let mut models = Models::new();
        let names = models.add(vec!["ada".to_owned()]);
        let count = models.add(7_u32);
        let mut record = Record::default();
        let mut context = ViewContext::new(&models, &3_u8, Pass::Tracking(&mut record));
        assert_eq!(
            (
                *context.read(&count),
                *context.read(&count),
                *context.props()
            ),
            (7, 7, 3)
        );
        assert_eq!(context.read(&names).len(), 1);
        assert_eq!(context.select_from(&count, |count: &u32| *count * 2), 14);
        assert_eq!(
            context.select_from(&names, |names: &Vec<String>| names.len()),
            1
        );
        assert!(format!("{context:?}").contains("tracking"));
        assert_eq!(context.conclude(), None);
        let sources: Vec<Source> = record.reads.iter().map(|read: &Read| read.source).collect();
        assert_eq!(sources, [Source::Model(1), Source::Model(0)]);
        assert_eq!(record.selections.len(), 2);
        // A run that selects less drops the selections past its last.
        let mut context = ViewContext::new(&models, &(), Pass::Tracking(&mut record));
        context.select_from(&count, |count: &u32| *count * 2);
        context.conclude();
        assert_eq!((record.reads.len(), record.selections.len()), (0, 1));
    }

    /// The two selections of one view, made alike on every run.
    fn selections(context: &mut ViewContext<'_>, count: &Model<u32>) {
        context.select_from(count, |count: &u32| *count);
        context.select_from(count, |count: &u32| *count + 1);
    }

    /// Verifies: R4.3. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_checking_run_finds_the_first_selected_value_that_changed_since_the_run_before() {
        let mut models = Models::new();
        let count = models.add(1_u32);
        let mut record = Record::default();
        let mut context = ViewContext::new(&models, &(), Pass::Tracking(&mut record));
        selections(&mut context, &count);
        // A tracking run finds nothing, whatever is noted to it.
        context.found(Some(Finding::Irreflexive(Location::caller())));
        assert_eq!(context.conclude(), None);
        let mut same = ViewContext::new(&models, &(), Pass::Checking(&record));
        selections(&mut same, &count);
        assert_eq!(same.conclude(), None);
        *models.get_mut(&count) = 2;
        let mut checking = ViewContext::new(&models, &(), Pass::Checking(&record));
        selections(&mut checking, &count);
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
        let mut models = Models::new();
        let nothing = models.add((0.0_f64, 0.0_f64));
        let fraction = |state: &(f64, f64)| state.0 / state.1;
        let mut record = Record::default();
        let mut context = ViewContext::new(&models, &(), Pass::Tracking(&mut record));
        context.select_from(&nothing, fraction);
        context.conclude();
        let mut checking = ViewContext::new(&models, &(), Pass::Checking(&record));
        checking.select_from(&nothing, fraction);
        let at = record.selections[0].at();
        assert_eq!(checking.conclude(), Some(Finding::Irreflexive(at)));
        assert_eq!(
            record.selections[0].finding(&models),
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
        let mut record = Record::default();
        let mut context = ViewContext::new(&models, &(), Pass::Tracking(&mut record));
        context.select_from(&names, |names: &Vec<String>| names.len());
        context.conclude();
        let at = record.selections[0].at();
        assert_eq!(record.selections[0].finding(&models), None);
        models.get_mut(&names).push("grace".to_owned());
        assert_eq!(
            record.selections[0].finding(&models),
            Some(Finding::Written(at))
        );
        // Nothing was kept: the same value is found again.
        assert_eq!(
            record.selections[0].finding(&models),
            Some(Finding::Written(at))
        );
        assert!(record.selections[0].changed(&models));
        assert!(!record.selections[0].changed(&models));
        assert_eq!(
            Finding::Written(at).refusal("files::count"),
            Error::Written {
                view: "files::count",
                at
            }
        );
    }
}
