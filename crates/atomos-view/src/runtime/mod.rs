// SPDX-License-Identifier: Apache-2.0

//! The runtime (frameworks §7 rules 1 and 3): a value that owns a window's
//! state, its models, its scopes and their last outputs, and that turns a
//! turn's writes into the changes of the retained tree.
//!
//! **The flush order.** A turn of the loop runs in one order, always:
//!
//! 1. **handlers** -- [`Runtime::handle`] and [`Runtime::dispatch`] -- change
//!    the state and the models, which marks what they changed; nothing
//!    else runs yet, however many handlers run;
//! 2. **derived values and views, scope by scope, parents first**:
//!    [`Runtime::flush`] takes the scopes that read or selected from what
//!    was marked, the shallowest first. For each, just before its view
//!    would run, it computes again the values the scope selected from what
//!    was marked; the scope runs where one of them differs, or where it read
//!    a marked source whole, and its output is compared with the one it
//!    showed into changes of the retained tree. A child whose props changed
//!    runs within its parent's run; one whose props are equal has its values
//!    judged there and is skipped whole where none differs. A scope is
//!    judged once a flush, after every scope above it, so that a parent that
//!    removes a child is done before anything of the child is computed
//!    (glitch-free, parents before children). So the derived values of all
//!    scopes are not worked out before any view runs: a child's selection is
//!    never computed for a child its parent has just taken away;
//! 3. **effects** the handlers left run, in the order they were left, over
//!    the state the views showed.
//!
//! There is no global and no thread-local state: two runtimes in one thread
//! know nothing of each other, and every test makes its own.

mod nodes;
mod tree;

use std::collections::BTreeSet;
use std::mem;

use crate::change::NodeId;
use crate::element::{Element, Event, EventId, Key, KindId, PropertyId, Value};
use crate::error::Error;
use crate::model::{Model, Models, Source};
use crate::record::{Cause, Flushed};
use crate::scope::{Run, of_state};
use crate::state::{StateContext, Tracked};
use crate::time::Schedule;
use crate::view::Pass;
use crate::write::{Effect, EffectContext, WriteContext, Written};
use nodes::Nodes;

/// How the runtime runs a view function: twice, the debug check of
/// frameworks §7 rules 2 and 14, or once.
///
/// Twice, the second run of a view function must give the elements the
/// first gave, and the values it selects must be the ones the first
/// selected; and at the end of each flush, every value a scope selected
/// must still be the one kept, and every scope that did not run runs once
/// more, uncounted, and must give the output it shows. A debug build checks
/// by default, a release build does not; either can be told otherwise, so
/// that a check and its refusal are the same in every build.
///
/// ```
/// use atomos_view::{Checking, Runtime};
///
/// let runtime = Runtime::new(|_| ()).checking(Checking::Twice);
/// assert_eq!(runtime.checks(), Checking::Twice);
/// assert_eq!(Checking::default(), if cfg!(debug_assertions) { Checking::Twice } else { Checking::Once });
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Checking {
    /// Each view function runs twice, and a scope that did not run once
    /// more at the end of the flush.
    Twice,
    /// Each view function runs once.
    Once,
}

/// A debug build's checking.
#[cfg(debug_assertions)]
const BUILT: Checking = Checking::Twice;

/// A release build's checking.
#[cfg(not(debug_assertions))]
const BUILT: Checking = Checking::Once;

impl Default for Checking {
    fn default() -> Self {
        BUILT
    }
}

/// A scope as the runtime keeps it between its runs.
struct Instance<S: 'static> {
    /// The view function and the props it last ran on.
    view: Box<dyn Run<S>>,
    /// Whether it is shown: a removed scope's place waits to be given
    /// again.
    live: bool,
    /// What its last run showed.
    output: Option<Mounted>,
    /// The root node of its output.
    node: NodeId,
    /// The node its output's root is a child of; none at the root.
    parent: Option<NodeId>,
    /// The scope whose output's root is this scope, if one is.
    above: Option<usize>,
    /// How many scopes are around it: parents are judged before children.
    depth: usize,
    /// What its last run read.
    tracked: Tracked<S>,
    /// The flush it last ran in.
    ran: u64,
    /// The flush its reads were last judged in: it ran, or what it read was
    /// found unchanged.
    judged: u64,
}

/// An element as it is shown: what the runtime compares the next output
/// with.
pub(crate) struct Mounted {
    /// Its key among its siblings.
    key: Option<Key>,
    /// What it is.
    body: MountedBody,
}

/// What a shown element is.
enum MountedBody {
    /// A node.
    Node(MountedNode),
    /// A scope, by its place among the runtime's scopes and its view
    /// function's type.
    Scope {
        instance: usize,
        view_type: std::any::TypeId,
    },
}

/// A shown node.
struct MountedNode {
    node: NodeId,
    kind: KindId,
    properties: Vec<(PropertyId, Value)>,
    children: Vec<Mounted>,
}

/// Which scopes read or selected from each source.
#[derive(Default)]
struct Subscribers {
    state: BTreeSet<usize>,
    models: Vec<BTreeSet<usize>>,
}

impl Subscribers {
    /// The scopes of `source`.
    fn of(&mut self, source: Source) -> &mut BTreeSet<usize> {
        match source {
            Source::State => &mut self.state,
            Source::Model(index) => {
                if self.models.len() <= index {
                    self.models.resize_with(index + 1, BTreeSet::new);
                }
                &mut self.models[index]
            }
        }
    }
}

/// A window's view runtime over its state `S`.
///
/// ```
/// use atomos_view::{Change, Kind, Node, Phase, Property, Runtime, StateContext};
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
/// struct Calculator {
///     expression: String,
/// }
///
/// let mut runtime = Runtime::new(|_| Calculator { expression: String::new() });
/// let shown = runtime.mount((), |view: &mut StateContext<'_, Calculator>| {
///     let expression = view.select(|calculator: &Calculator| calculator.expression.clone());
///     Node::new(Label).set(Text, expression)
/// })?;
/// assert_eq!(shown.counts.structure, 2);
///
/// runtime.handle(|calculator| calculator.expression.push('7'))?;
/// let flushed = runtime.flush()?;
/// assert!(matches!(flushed.changes.as_slice(), [Change::Set { .. }]));
/// assert_eq!(flushed.counts.layout, 1);
/// # Ok::<(), atomos_view::Error>(())
/// ```
pub struct Runtime<S: 'static> {
    state: S,
    models: Models,
    scopes: Vec<Instance<S>>,
    vacant: Vec<usize>,
    nodes: Nodes<S>,
    root: Option<Mounted>,
    subscribers: Subscribers,
    written: Written,
    /// What the handlers before the flush running changed.
    sources: Vec<Source>,
    /// How many flushes have begun.
    turn: u64,
    effects: Vec<Effect<S>>,
    /// What the handlers asked of time, until the window's loop takes it.
    schedule: Schedule<S>,
    checking: Checking,
    refused: Option<Error>,
}

impl<S: 'static> Runtime<S> {
    /// A runtime over the state `build` makes, given the runtime's models
    /// to add the state's own to.
    ///
    /// ```
    /// use atomos_view::{Model, Runtime};
    ///
    /// struct Files {
    ///     listing: Model<Vec<String>>,
    /// }
    ///
    /// let runtime = Runtime::new(|models| Files { listing: models.add(Vec::new()) });
    /// assert!(runtime.read(&runtime.state().listing).is_empty());
    /// ```
    pub fn new(build: impl FnOnce(&mut Models) -> S) -> Self {
        let mut models = Models::new();
        let state = build(&mut models);
        let nodes = Nodes::new(models.identity().clone());
        Self {
            state,
            models,
            scopes: Vec::new(),
            vacant: Vec::new(),
            nodes,
            root: None,
            subscribers: Subscribers::default(),
            written: Written::default(),
            sources: Vec::new(),
            turn: 0,
            effects: Vec::new(),
            schedule: Schedule::default(),
            checking: Checking::default(),
            refused: None,
        }
    }

    /// The runtime, running its view functions as `checking` says.
    ///
    /// ```
    /// use atomos_view::{Checking, Runtime};
    ///
    /// let runtime = Runtime::new(|_| ()).checking(Checking::Once);
    /// assert_eq!(runtime.checks(), Checking::Once);
    /// ```
    #[must_use]
    pub fn checking(mut self, checking: Checking) -> Self {
        self.checking = checking;
        self
    }

    /// How the runtime runs its view functions.
    ///
    /// ```
    /// use atomos_view::{Checking, Runtime};
    ///
    /// assert_eq!(Runtime::new(|_| ()).checks(), Checking::default());
    /// ```
    #[must_use]
    pub fn checks(&self) -> Checking {
        self.checking
    }

    /// The window's state, unrecorded: for its owner and its tests, never
    /// for a view, which reads through its context.
    ///
    /// ```
    /// use atomos_view::Runtime;
    ///
    /// let mut runtime = Runtime::new(|_| 7_u32);
    /// runtime.handle(|number| **number += 1)?;
    /// assert_eq!(*runtime.state(), 8);
    /// # Ok::<(), atomos_view::Error>(())
    /// ```
    #[must_use]
    pub fn state(&self) -> &S {
        &self.state
    }

    /// The model `model` names, unrecorded, as [`Runtime::state`].
    ///
    /// # Panics
    ///
    /// Where `model` is a handle another runtime made.
    ///
    /// ```
    /// use atomos_view::{Model, Runtime};
    ///
    /// let runtime = Runtime::new(|models| models.add(String::from("seven")));
    /// let name: &Model<String> = runtime.state();
    /// assert_eq!(runtime.read(name), "seven");
    /// ```
    #[must_use]
    pub fn read<T: 'static>(&self, model: &Model<T>) -> &T {
        self.models.get(model)
    }

    /// How many retained nodes the runtime has named and not removed.
    ///
    /// ```
    /// use atomos_view::{Kind, Node, Runtime, StateContext};
    ///
    /// struct Label;
    /// impl Kind for Label {
    ///     const WORD: &'static str = "label";
    /// }
    ///
    /// fn nested(_: &mut StateContext<'_, ()>) -> Node {
    ///     Node::new(Label).child(Node::new(Label))
    /// }
    ///
    /// let mut runtime = Runtime::new(|_| ());
    /// runtime.mount((), nested)?;
    /// assert_eq!(runtime.nodes(), 2);
    /// # Ok::<(), atomos_view::Error>(())
    /// ```
    #[must_use]
    pub fn nodes(&self) -> usize {
        self.nodes.live()
    }

    /// Runs `handler`, which changes state from outside any element: work
    /// that came back, a test's step. What it changes is marked for the
    /// next flush.
    ///
    /// # Errors
    ///
    /// The runtime's refusal, where an earlier flush refused.
    ///
    /// ```
    /// use atomos_view::Runtime;
    ///
    /// let mut runtime = Runtime::new(|_| String::new());
    /// let length = runtime.handle(|text| {
    ///     text.push_str("seven");
    ///     text.len()
    /// })?;
    /// assert_eq!(length, 5);
    /// # Ok::<(), atomos_view::Error>(())
    /// ```
    pub fn handle<R>(
        &mut self,
        handler: impl FnOnce(&mut WriteContext<'_, S>) -> R,
    ) -> Result<R, Error> {
        self.refusal()?;
        let Self {
            state,
            models,
            written,
            effects,
            schedule,
            ..
        } = self;
        Ok(handler(&mut WriteContext::new(
            state, models, written, effects, schedule,
        )))
    }

    /// Runs the handler of `event` the element shown as `node` holds, the
    /// newest closure its view gave, with `payload`; says whether there was
    /// one. A node removed since, one of another runtime, or one without
    /// such a handler, runs nothing. Every handler a node holds was taken in
    /// as one of this runtime's state where the node was shown
    /// ([`crate::Error::ForeignHandler`]), so running it cannot fail.
    ///
    /// # Errors
    ///
    /// The runtime's refusal, where an earlier flush refused.
    ///
    /// ```
    /// use atomos_view::{Change, Event, Kind, Node, Runtime, StateContext};
    ///
    /// struct Entry;
    /// impl Kind for Entry {
    ///     const WORD: &'static str = "entry";
    /// }
    /// struct Typed;
    /// impl Event for Typed {
    ///     type Payload = String;
    ///     const WORD: &'static str = "typed";
    /// }
    ///
    /// fn entry(view: &mut StateContext<'_, String>) -> Node {
    ///     Node::new(Entry).on(Typed, view.handler(|text, typed: &String| text.push_str(typed)))
    /// }
    ///
    /// let mut runtime = Runtime::new(|_| String::new());
    /// let shown = runtime.mount((), entry)?;
    /// let Some(Change::Root { node }) = shown.changes.last() else {
    ///     panic!("the first flush shows the root last");
    /// };
    /// assert!(runtime.dispatch(node, Typed, &String::from("seven"))?);
    /// assert_eq!(runtime.state(), "seven");
    /// # Ok::<(), atomos_view::Error>(())
    /// ```
    pub fn dispatch<E: Event>(
        &mut self,
        node: &NodeId,
        _event: E,
        payload: &E::Payload,
    ) -> Result<bool, Error> {
        self.refusal()?;
        let Self {
            state,
            models,
            written,
            effects,
            schedule,
            nodes,
            ..
        } = self;
        Ok(nodes
            .handler(node, EventId::of::<E>())
            .is_some_and(|handler| {
                handler.call(
                    &mut WriteContext::new(state, models, written, effects, schedule),
                    payload,
                )
            }))
    }

    /// Shows `view`, a view of the window's state, run with `props`, as
    /// the window's root: the first time made whole, later compared with
    /// what the root shows, as a scope's output is; then flushes, as
    /// [`Runtime::flush`].
    ///
    /// # Errors
    ///
    /// A refusal, as [`Runtime::flush`].
    ///
    /// ```
    /// use atomos_view::{Change, Kind, Node, Runtime, StateContext};
    ///
    /// struct Label;
    /// impl Kind for Label {
    ///     const WORD: &'static str = "label";
    /// }
    ///
    /// fn label(_: &mut StateContext<'_, ()>) -> Node {
    ///     Node::new(Label)
    /// }
    ///
    /// let mut runtime = Runtime::new(|_| ());
    /// assert_eq!(runtime.mount((), label)?.changes.len(), 2);
    /// // The same root again: nothing to change.
    /// assert_eq!(runtime.mount((), label)?.changes, Vec::<Change>::new());
    /// # Ok::<(), atomos_view::Error>(())
    /// ```
    ///
    /// The root's state is the runtime's by its type: a view of another
    /// state is refused where it is mounted, when the window's code is
    /// compiled (E0631, a function of other arguments than asked):
    ///
    /// ```compile_fail
    /// use atomos_view::{Kind, Node, Runtime, StateContext};
    ///
    /// struct Label;
    /// impl Kind for Label {
    ///     const WORD: &'static str = "label";
    /// }
    ///
    /// fn title(view: &mut StateContext<'_, String>) -> Node {
    ///     Node::new(Label).key(view.select(|title: &String| title.clone()))
    /// }
    ///
    /// let mut runtime = Runtime::new(|_| 7_u64);
    /// runtime.mount((), title);
    /// ```
    ///
    /// Its twin, the same view mounted by a runtime of its state, is
    /// accepted, so the refusal above is the state's and nothing else's:
    ///
    /// ```
    /// use atomos_view::{Kind, Node, Runtime, StateContext};
    ///
    /// struct Label;
    /// impl Kind for Label {
    ///     const WORD: &'static str = "label";
    /// }
    ///
    /// fn title(view: &mut StateContext<'_, String>) -> Node {
    ///     Node::new(Label).key(view.select(|title: &String| title.clone()))
    /// }
    ///
    /// let mut runtime = Runtime::new(|_| String::from("notes.txt"));
    /// runtime.mount((), title);
    /// ```
    pub fn mount<P, F, R>(&mut self, props: P, view: F) -> Result<Flushed, Error>
    where
        P: PartialEq + 'static,
        F: Fn(&mut StateContext<'_, S, P>) -> R + 'static,
        R: Into<Element> + 'static,
    {
        self.turn(Some(of_state(props, view)))
    }

    /// Ends the turn: works out the derived values, runs the scopes whose
    /// reads changed and the effects left, and gives the changes of the
    /// retained tree with the record of the work.
    ///
    /// # Errors
    ///
    /// [`Error::Duplicated`] where a node's children share a key, and
    /// under [`Checking::Twice`] [`Error::Unequal`], [`Error::Written`],
    /// [`Error::Irreflexive`] and [`Error::Untracked`] where a view function
    /// is no function of its props and its reads. A runtime that refused
    /// gives the same refusal from then on.
    ///
    /// ```
    /// use atomos_view::Runtime;
    ///
    /// let mut runtime = Runtime::new(|_| 0_u32);
    /// runtime.handle(|number| **number += 1)?;
    /// // Nothing is shown, so nothing runs.
    /// assert_eq!(runtime.flush()?.counts.ran, 0);
    /// # Ok::<(), atomos_view::Error>(())
    /// ```
    pub fn flush(&mut self) -> Result<Flushed, Error> {
        self.turn(None)
    }

    /// Whether a handler changed what a flush has yet to show, or left an
    /// effect for it: the next turn of the window's loop flushes.
    pub(crate) fn is_pending(&self) -> bool {
        self.written.state || !self.written.models.is_empty() || !self.effects.is_empty()
    }

    /// What the handlers asked of time, for the window's loop to take in.
    pub(crate) fn schedule(&mut self) -> &mut Schedule<S> {
        &mut self.schedule
    }

    /// The refusal the runtime gave, if it gave one.
    fn refusal(&self) -> Result<(), Error> {
        self.refused.clone().map_or(Ok(()), Err)
    }

    /// One flush, with a new root where one is given.
    fn turn(&mut self, root: Option<Element>) -> Result<Flushed, Error> {
        self.refusal()?;
        let mut flushed = Flushed::default();
        if let Err(error) = self.views(root, &mut flushed) {
            self.refused = Some(error.clone());
            return Err(error);
        }
        let context = EffectContext::new(&self.state, &self.models);
        for effect in mem::take(&mut self.effects) {
            effect(&context);
        }
        Ok(flushed)
    }

    /// The derived values and the views, then the debug check.
    fn views(&mut self, root: Option<Element>, flushed: &mut Flushed) -> Result<(), Error> {
        self.turn += 1;
        self.sources = mem::take(&mut self.written).sources();
        let mut candidates = BTreeSet::new();
        for source in &self.sources {
            candidates.extend(self.subscribers.of(*source).iter().copied());
        }
        let mut candidates: Vec<usize> = candidates.into_iter().collect();
        candidates.sort_by_key(|index| self.scopes[*index].depth);
        if let Some(root) = root {
            let shown = self.root.take();
            let mounted = self.replace(shown, root, &tree::Place::root(), flushed)?;
            self.root = Some(mounted);
        }
        for index in candidates {
            if let Some(cause) = self.judge(index, flushed) {
                self.rerun(index, cause, flushed)?;
            }
        }
        if self.checking == Checking::Twice {
            self.check()?;
        }
        Ok(())
    }

    /// Judges the scope `index` once a flush, if it is still shown: why it
    /// is to run again -- a source it read whole was written, or a value it
    /// selected from a written source differs -- or nothing.
    fn judge(&mut self, index: usize, flushed: &mut Flushed) -> Option<Cause> {
        let Self {
            state,
            models,
            scopes,
            sources,
            turn,
            ..
        } = self;
        let instance = &mut scopes[index];
        if !instance.live || instance.judged == *turn {
            return None;
        }
        instance.judged = *turn;
        let tracked = &mut instance.tracked;
        for source in sources.iter() {
            if let Some(read) = tracked
                .record
                .reads
                .iter()
                .find(|read| read.source == *source)
            {
                return Some(Cause::Read {
                    origin: models.origin(*source),
                    at: read.at,
                });
            }
            // Each value selected from the source computed again, in the
            // order the view selected them, up to the first that differs.
            let found = if *source == Source::State {
                tracked.selections.iter_mut().find_map(|selection| {
                    flushed.counts.evaluated += 1;
                    selection.changed(state).then_some(selection.at())
                })
            } else {
                tracked
                    .record
                    .selections
                    .iter_mut()
                    .filter(|selection| selection.source() == *source)
                    .find_map(|selection| {
                        flushed.counts.evaluated += 1;
                        selection.changed(models).then_some(selection.at())
                    })
            };
            if let Some(at) = found {
                return Some(Cause::Selected {
                    origin: models.origin(*source),
                    at,
                });
            }
        }
        None
    }

    /// The debug check at the end of a flush: every value a shown scope
    /// selected is still the one kept -- else a view or a selection changed
    /// state, or a selection reads something besides it -- and every shown
    /// scope that did not run gives the output it shows.
    fn check(&self) -> Result<(), Error> {
        let shown = || self.scopes.iter().filter(|instance| instance.live);
        for instance in shown() {
            let tracked = &instance.tracked;
            if let Some(finding) = tracked
                .selections
                .iter()
                .find_map(|selection| selection.finding(&self.state))
                .or_else(|| {
                    tracked
                        .record
                        .selections
                        .iter()
                        .find_map(|selection| selection.finding(&self.models))
                })
            {
                return Err(finding.refusal(instance.view.view()));
            }
        }
        for instance in shown().filter(|instance| instance.ran != self.turn) {
            // Its values all found unchanged above, the run finds nothing:
            // it compares, and gives the handlers the scope keeps.
            let (again, _) =
                instance
                    .view
                    .run(&self.state, &self.models, Pass::Checking(&instance.tracked));
            if !instance
                .output
                .as_ref()
                .is_some_and(|output| self.shows(output, &again))
            {
                return Err(Error::Untracked {
                    view: instance.view.view(),
                });
            }
        }
        Ok(())
    }
}

impl<S: 'static> std::fmt::Debug for Runtime<S> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Runtime")
            .field("models", &self.models)
            .field("scopes", &(self.scopes.len() - self.vacant.len()))
            .field("nodes", &self.nodes.live())
            .field("checking", &self.checking)
            .field("refused", &self.refused)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::{Checking, Runtime, Subscribers};
    use crate::model::Source;

    /// Verifies: R4.3. Technique: partition. Oracle: specification.
    #[test]
    fn each_source_has_its_own_subscribers_made_as_it_is_first_named() {
        let mut subscribers = Subscribers::default();
        subscribers.of(Source::Model(2)).insert(7);
        subscribers.of(Source::State).insert(1);
        assert_eq!(
            subscribers.of(Source::Model(2)).iter().collect::<Vec<_>>(),
            [&7]
        );
        assert_eq!(subscribers.of(Source::Model(0)).len(), 0);
        assert_eq!(subscribers.state.iter().collect::<Vec<_>>(), [&1]);
    }

    /// Verifies: R4.3. Technique: partition. Oracle: specification.
    #[test]
    fn a_root_of_another_state_and_its_accepted_twin_differ_by_the_runtime_s_state_alone() {
        let examples = crate::tests::examples(
            include_str!("mod.rs"),
            "    pub fn mount<P, F, R>(&mut self, props: P, view: F) -> Result<Flushed, Error>",
        );
        let refused = "let mut runtime = Runtime::new(|_| 7_u64);";
        assert_eq!(examples.len(), 3);
        assert!(examples[1].contains(refused));
        assert_eq!(
            examples[1].replace(
                refused,
                "let mut runtime = Runtime::new(|_| String::from(\"notes.txt\"));"
            ),
            examples[2]
        );
    }

    /// Verifies: R4.3. Technique: partition. Oracle: specification.
    #[test]
    fn a_runtime_is_told_how_to_check_and_starts_with_nothing_shown() {
        let runtime = Runtime::new(|_| 0_u8).checking(Checking::Once);
        assert_eq!(
            (runtime.checks(), runtime.nodes(), *runtime.state()),
            (Checking::Once, 0, 0)
        );
        assert!(runtime.root.is_none());
        assert_eq!(
            format!("{runtime:?}"),
            "Runtime { models: [], scopes: 0, nodes: 0, checking: Once, refused: None, .. }"
        );
    }
}
