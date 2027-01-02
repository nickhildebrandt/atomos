// SPDX-License-Identifier: Apache-2.0

//! The runtime (frameworks §7 rules 1 and 3): a value that owns a window's
//! state, its signals, its scopes and their last outputs, and that turns a
//! turn's writes into the changes of the retained tree.
//!
//! **Tracking.** A read a computation -- a scope's view function, or a kept
//! effect -- makes of the state, a signal or a collection's item records the
//! computation as a reader of it; a computation's reads are taken anew each
//! time it runs, so a signal it no longer reads no longer wakes it, and a
//! removed scope's computations are dropped from everything they read. A
//! write marks what it wrote and wakes exactly the computations that read
//! it, each once a round.
//!
//! **The flush order.** A turn of the loop runs in one order, always:
//!
//! 1. **handlers** -- [`Runtime::handle`] and [`Runtime::dispatch`] -- change
//!    the state and the signals, which marks what they changed; nothing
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
//!    judged once a round, after every scope above it, so that a parent that
//!    removes a child is done before anything of the child is computed
//!    (glitch-free, parents before children). So the derived values of all
//!    scopes are not worked out before any view runs: a child's selection is
//!    never computed for a child its parent has just taken away;
//! 3. **effects**: the kept effects that what was marked woke, and those the
//!    views just declared, in the order they were declared; then the
//!    one-off effects the handlers left, in the order they were left; each
//!    over the state the views showed.
//!
//! An effect that writes a signal something read marks it, and steps 2 and
//! 3 run again for what it woke, round after round, until a round writes
//! nothing; past [`ROUNDS`] rounds the flush is refused
//! ([`Error::Cycle`]). That refusal falls between two whole rounds: the
//! changes of the rounds run are held for the next flush, which gives them
//! first, and what the last round wrote still wakes its readers there --
//! the cycle goes on until a handler breaks it, and is refused again at
//! each flush until then.
//!
//! **A refused flush.** A round's views run as one whole. Where one is
//! refused -- two children keyed alike ([`Error::Duplicated`]), a handler
//! or a view another runtime made ([`Error::ForeignHandler`],
//! [`Error::ForeignState`]), a read or a write a view made, or the debug
//! check's refusal of a view's second run ([`Error::Unequal`],
//! [`Error::Written`], [`Error::Irreflexive`], [`Error::Unkept`]) -- the
//! round changes nothing: the scopes, what they show and read and keep, the
//! nodes and their handlers, the readers of each source and the signals are
//! as they were before it, a root it was to show is not shown but waits for
//! the next flush ([`Runtime::mount`]), and what woke its computations
//! wakes them again. A refusal in the first round's views so leaves the
//! runtime as it was before the flush. What an effect did cannot be taken
//! back -- its work outside the runtime, a one-off effect spent --, so a
//! refusal once a round's effects ran -- an effect's own, a later round's,
//! or the debug check's at the flush's end over the scopes that did not run
//! ([`Error::Untracked`] among them) -- leaves the whole rounds before it
//! standing, as the cycle does: their changes are held for the next flush,
//! which gives them first. Until then the caller's tree still shows what
//! those rounds changed or removed: a node they removed is gone from the
//! runtime, and a dispatch to it runs nothing, as to any node removed --
//! never another node's handler, its place named again only in a new
//! generation -- until the refusal is mended and the flush gives the
//! changes. Either way the runtime stays in use: handlers run, and the next
//! flush tries again what was refused, and is refused again until a handler
//! changes what the view made of it. Nothing is mended on the view's
//! behalf: a refusal is the view's fault, said, never worked around.
//!
//! There is no global and no thread-local state: two runtimes in one thread
//! know nothing of each other, and every test makes its own.

mod nodes;
mod tree;

use std::collections::{BTreeMap, BTreeSet};
use std::mem;
use std::panic::Location;
use std::rc::Rc;

use crate::binding::{Binding, Lock, Readable, signal_of};
use crate::change::ViewNodeId;
use crate::collection::Collection;
use crate::effect::{EffectContext, EffectSlot, Left, ROUNDS};
use crate::element::{Element, Event, EventId, Key, KindId, PropertyId, PropertyValue};
use crate::error::Error;
use crate::record::{Cause, Flushed};
use crate::scope::{Mounting, Output, Run, ScopePath};
use crate::signal::{Signals, Source};
use crate::state::{StateContext, Tracked};
use crate::time::Schedule;
use crate::view::{Pass, Stage};
use crate::write::{WriteContext, Written};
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
    node: ViewNodeId,
    /// The node its output's root is a child of; none at the root.
    parent: Option<ViewNodeId>,
    /// The scope whose output's root is this scope, if one is.
    above: Option<usize>,
    /// How many scopes are around it: parents are judged before children.
    depth: usize,
    /// Its path from the root, which its restorable values are kept by.
    path: ScopePath,
    /// What its last run read and made.
    tracked: Tracked<S>,
    /// The kept effects it declared, by their entries.
    effects: Vec<usize>,
    /// The round it last ran in.
    ran: u64,
    /// The round its reads were last judged in: it ran, or what it read was
    /// found unchanged.
    judged: u64,
}

/// A kept effect as the runtime keeps it.
struct Entry<S: 'static> {
    /// Its place in the view that declared it.
    slot: Rc<EffectSlot<S>>,
    /// Whether it is kept: a dropped effect's entry waits to be given
    /// again.
    live: bool,
    /// What its last run read.
    reads: Vec<Source>,
    /// When it was declared, among all the runtime's effects: the order
    /// effects run in.
    declared: u64,
}

/// An element as it is shown: what the runtime compares the next output
/// with.
#[derive(Clone)]
pub(crate) struct Mounted {
    /// Its key among its siblings.
    key: Option<Key>,
    /// What it is.
    body: MountedBody,
}

/// What a shown element is.
#[derive(Clone)]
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
#[derive(Clone)]
struct MountedNode {
    node: ViewNodeId,
    kind: KindId,
    properties: Vec<(PropertyId, PropertyValue)>,
    children: Vec<Mounted>,
}

/// A computation: a scope's view function, or a kept effect, by its place.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Computation {
    /// The scope of this place.
    Scope(usize),
    /// The kept effect of this entry.
    Effect(usize),
}

/// Which computations read each source: a source's readers are recorded
/// when the first reads it, and dropped when the last stops -- an item of a
/// collection has readers only while one reads it.
#[derive(Default)]
struct Readers {
    sources: BTreeMap<Source, BTreeSet<Computation>>,
    /// What the round under way changed -- a reader recorded, or one taken
    /// off --, to be undone where the round is refused; none outside a
    /// round.
    journal: Option<Vec<(Source, Computation, bool)>>,
}

impl Readers {
    /// Begins a round whose changes are kept to be undone.
    fn begin(&mut self) {
        self.journal = Some(Vec::new());
    }

    /// Ends the round, its changes standing.
    fn commit(&mut self) {
        self.journal = None;
    }

    /// Ends the round, its changes undone, the last first.
    fn roll_back(&mut self) {
        for (source, computation, added) in
            self.journal.take().unwrap_or_default().into_iter().rev()
        {
            if added {
                self.take_off(source, computation);
            } else {
                self.sources.entry(source).or_default().insert(computation);
            }
        }
    }

    /// Records `computation` a reader of `source`.
    fn add(&mut self, source: Source, computation: Computation) {
        if self.sources.entry(source).or_default().insert(computation)
            && let Some(journal) = &mut self.journal
        {
            journal.push((source, computation, true));
        }
    }

    /// Takes `computation` off the readers of `source`.
    fn remove(&mut self, source: Source, computation: Computation) {
        if self.take_off(source, computation)
            && let Some(journal) = &mut self.journal
        {
            journal.push((source, computation, false));
        }
    }

    /// Takes `computation` off the readers of `source`, and says whether
    /// it was one.
    fn take_off(&mut self, source: Source, computation: Computation) -> bool {
        let Some(readers) = self.sources.get_mut(&source) else {
            return false;
        };
        let removed = readers.remove(&computation);
        if readers.is_empty() {
            self.sources.remove(&source);
        }
        removed
    }

    /// The readers of `source`.
    fn of(&self, source: Source) -> impl Iterator<Item = Computation> + '_ {
        self.sources.get(&source).into_iter().flatten().copied()
    }
}

/// One change of the runtime's scopes, root and kept effects a round's
/// views made, with what undoes it.
enum Undo<S: 'static> {
    /// The root showed this before the round showed a new one.
    Root(Option<Mounted>),
    /// A scope was given the place `index`: a vacant one, where `vacated`
    /// is the removed scope it held, or a new one.
    Allocated {
        index: usize,
        vacated: Option<Box<Instance<S>>>,
    },
    /// A removed scope's place was made vacant.
    Vacated,
    /// A field of the scope at this place held this before the round.
    Held(usize, Field<S>),
    /// A kept effect was given `entry`: a dropped one's, where `dropped`
    /// is what it held, or a new one.
    Entered {
        entry: usize,
        dropped: Option<Entry<S>>,
    },
    /// The kept effect of `entry`, which read `reads`, was dropped.
    Dropped { entry: usize, reads: Vec<Source> },
}

/// A field of a scope as it was before a round changed it.
enum Field<S: 'static> {
    View(Box<dyn Run<S>>),
    Live(bool),
    Output(Option<Mounted>),
    Node(ViewNodeId),
    Tracked(Box<Tracked<S>>),
    Effects(Vec<usize>),
    Times { ran: u64, judged: u64 },
}

/// A window's view runtime over its state `S`.
///
/// ```
/// use atomos_view::{Change, Kind, NodeElement, Phase, Property, Runtime, StateContext};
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
///     NodeElement::new(Label).set(Text, expression)
/// })?;
/// assert_eq!(shown.counts.structure, 2);
///
/// runtime.handle(|calculator| calculator.expression.push('7'));
/// let flushed = runtime.flush()?;
/// assert!(matches!(flushed.changes.as_slice(), [Change::Set { .. }]));
/// assert_eq!(flushed.counts.layout, 1);
/// # Ok::<(), atomos_view::Error>(())
/// ```
pub struct Runtime<S: 'static> {
    state: S,
    signals: Signals,
    scopes: Vec<Instance<S>>,
    vacant: Vec<usize>,
    nodes: Nodes<S>,
    root: Option<Mounted>,
    /// A root mounted and not yet shown by a round that stands: the next
    /// flush's first round shows it, and where that round is refused it
    /// waits here for the flush after.
    mounting: Option<Mounting<S>>,
    readers: Readers,
    written: Written,
    /// What the handlers, or the effects of the round before, changed.
    sources: Vec<Source>,
    /// How many rounds have begun.
    turn: u64,
    /// The one-off effects the handlers left.
    effects: Vec<Left<S>>,
    /// The kept effects.
    entries: Vec<Entry<S>>,
    /// The entries of dropped effects, to be given again.
    dropped: Vec<usize>,
    /// How many effects were ever declared.
    declared: u64,
    /// The kept effects declared since the last effects ran, which run
    /// next.
    pending: BTreeSet<usize>,
    /// The record of a flush refused as a cycle, and its first round:
    /// what the next flush gives first.
    held: Option<(Flushed, u64)>,
    /// What the handlers asked of time, until the window's loop takes it.
    schedule: Schedule<S>,
    checking: Checking,
    /// What the round's views under way changed of the scopes, the root
    /// and the kept effects; empty outside a round's views.
    undo: Vec<Undo<S>>,
    /// Whether the last flush was refused and no handler ran since: the
    /// window's loop does not flush again until one does.
    stalled: bool,
    /// Whether the flush under way was refused by a one-off effect, which
    /// its refusal spent: the next flush does not meet it again, so the
    /// runtime is not stalled by it.
    spent: bool,
}

impl<S: 'static> Runtime<S> {
    /// A runtime over the state `build` makes, given the runtime's signals
    /// to add the state's own to.
    ///
    /// ```
    /// use atomos_view::{Runtime, Signal};
    ///
    /// struct Files {
    ///     listing: Signal<Vec<String>>,
    /// }
    ///
    /// let runtime = Runtime::new(|signals| Files { listing: signals.add(Vec::new()) });
    /// assert!(runtime.read(runtime.state().listing)?.is_empty());
    /// # Ok::<(), atomos_view::Error>(())
    /// ```
    pub fn new(build: impl FnOnce(&mut Signals) -> S) -> Self {
        let mut signals = Signals::new();
        let state = build(&mut signals);
        let nodes = Nodes::new(signals.identity().clone());
        Self {
            state,
            signals,
            scopes: Vec::new(),
            vacant: Vec::new(),
            nodes,
            root: None,
            mounting: None,
            readers: Readers::default(),
            written: Written::default(),
            sources: Vec::new(),
            turn: 0,
            effects: Vec::new(),
            entries: Vec::new(),
            dropped: Vec::new(),
            declared: 0,
            pending: BTreeSet::new(),
            held: None,
            schedule: Schedule::default(),
            checking: Checking::default(),
            undo: Vec::new(),
            stalled: false,
            spent: false,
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
    /// runtime.handle(|number| **number += 1);
    /// assert_eq!(*runtime.state(), 8);
    /// # Ok::<(), atomos_view::Error>(())
    /// ```
    #[must_use]
    pub fn state(&self) -> &S {
        &self.state
    }

    /// The value of a signal, or of the signal a binding holds, unrecorded,
    /// as [`Runtime::state`].
    ///
    /// # Errors
    ///
    /// [`Error::Freed`] where the signal was freed, [`Error::ForeignSignal`]
    /// where another runtime made it.
    ///
    /// ```
    /// use atomos_view::{Runtime, Signal};
    ///
    /// let runtime = Runtime::new(|signals| signals.add(String::from("seven")));
    /// let name: Signal<String> = *runtime.state();
    /// assert_eq!(runtime.read(name)?, "seven");
    /// # Ok::<(), atomos_view::Error>(())
    /// ```
    pub fn read<T: 'static>(&self, readable: impl Readable<T>) -> Result<&T, Error> {
        self.signals.get(signal_of(readable))
    }

    /// Whether `binding` may be written, unrecorded.
    ///
    /// # Errors
    ///
    /// A refusal of the read of the binding's value or of its lock, as
    /// [`Runtime::read`].
    ///
    /// ```
    /// use atomos_view::{Binding, Lock, Runtime};
    ///
    /// let runtime = Runtime::new(|signals| Binding::new(signals.add(0_u8)));
    /// assert_eq!(runtime.lock(*runtime.state())?, Lock::Writable);
    /// # Ok::<(), atomos_view::Error>(())
    /// ```
    pub fn lock<T: 'static>(&self, binding: Binding<T>) -> Result<Lock, Error> {
        self.signals.get(binding.value())?;
        binding
            .lock()
            .map_or(Ok(Lock::Writable), |lock| self.signals.get(lock).cloned())
    }

    /// The keys of `collection`'s items, in their order, unrecorded.
    ///
    /// # Errors
    ///
    /// A refusal of the read of the collection's signal, as
    /// [`Runtime::read`].
    ///
    /// ```
    /// use atomos_view::{Key, Runtime};
    ///
    /// let runtime = Runtime::new(|signals| signals.collection([(Key::from("a"), 1_u8)]));
    /// assert_eq!(runtime.order(runtime.state().clone()?)?, [Key::from("a")]);
    /// # Ok::<(), atomos_view::Error>(())
    /// ```
    pub fn order<T: 'static>(&self, collection: Collection<T>) -> Result<&[Key], Error> {
        Ok(self.signals.get(collection.store())?.order())
    }

    /// The item of `key` in `collection`, unrecorded.
    ///
    /// # Errors
    ///
    /// [`Error::Absent`] where no item has `key`; a refusal of the read of
    /// the collection's signal, as [`Runtime::read`].
    ///
    /// ```
    /// use atomos_view::{Key, Runtime};
    ///
    /// let runtime = Runtime::new(|signals| signals.collection([(Key::from("a"), 1_u8)]));
    /// assert_eq!(*runtime.item(runtime.state().clone()?, &Key::from("a"))?, 1);
    /// # Ok::<(), atomos_view::Error>(())
    /// ```
    pub fn item<T: 'static>(&self, collection: Collection<T>, key: &Key) -> Result<&T, Error> {
        Ok(self.signals.get(collection.store())?.item(key)?.1)
    }

    /// How many retained nodes the runtime has named and not removed.
    ///
    /// ```
    /// use atomos_view::{Kind, NodeElement, Runtime, StateContext};
    ///
    /// struct Label;
    /// impl Kind for Label {
    ///     const WORD: &'static str = "label";
    /// }
    ///
    /// fn nested(_: &mut StateContext<'_, ()>) -> NodeElement {
    ///     NodeElement::new(Label).child(NodeElement::new(Label))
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

    /// How many signals live: the app's, and those the shown scopes keep.
    ///
    /// ```
    /// use atomos_view::Runtime;
    ///
    /// let runtime = Runtime::new(|signals| (signals.add(1_u8), signals.add(2_u8)));
    /// assert_eq!(runtime.signals(), 2);
    /// ```
    #[must_use]
    pub fn signals(&self) -> usize {
        self.signals.live()
    }

    /// Runs `handler`, which changes state from outside any element: work
    /// that came back, a test's step. What it changes is marked for the
    /// next flush. A handler runs after a refused flush as after any other.
    ///
    /// ```
    /// use atomos_view::Runtime;
    ///
    /// let mut runtime = Runtime::new(|_| String::new());
    /// let length = runtime.handle(|text| {
    ///     text.push_str("seven");
    ///     text.len()
    /// });
    /// assert_eq!(length, 5);
    /// ```
    pub fn handle<R>(&mut self, handler: impl FnOnce(&mut WriteContext<'_, S>) -> R) -> R {
        self.stalled = false;
        let Self {
            state,
            signals,
            written,
            effects,
            schedule,
            ..
        } = self;
        handler(&mut WriteContext::new(
            state, signals, written, effects, schedule,
        ))
    }

    /// Runs the handler of `event` the element shown as `node` holds, the
    /// newest closure its view gave, with `payload`; says whether there was
    /// one. A node removed since, one of another runtime, or one without
    /// such a handler, runs nothing. Every handler a node holds was taken in
    /// as one of this runtime's state where the node was shown
    /// ([`crate::Error::ForeignHandler`]), so running it cannot fail; a
    /// handler runs after a refused flush as after any other.
    ///
    /// ```
    /// use atomos_view::{Change, Event, Kind, NodeElement, Runtime, StateContext};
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
    /// fn entry(view: &mut StateContext<'_, String>) -> NodeElement {
    ///     NodeElement::new(Entry).on(Typed, view.handler(|text, typed: &String| text.push_str(typed)))
    /// }
    ///
    /// let mut runtime = Runtime::new(|_| String::new());
    /// let shown = runtime.mount((), entry)?;
    /// let Some(Change::Root { node }) = shown.changes.last() else {
    ///     panic!("the first flush shows the root last");
    /// };
    /// assert!(runtime.dispatch(node, Typed, &String::from("seven")));
    /// assert_eq!(runtime.state(), "seven");
    /// # Ok::<(), atomos_view::Error>(())
    /// ```
    pub fn dispatch<E: Event>(
        &mut self,
        node: &ViewNodeId,
        _event: E,
        payload: &E::Payload,
    ) -> bool {
        let Self {
            state,
            signals,
            written,
            effects,
            schedule,
            nodes,
            ..
        } = self;
        let ran = nodes
            .handler(node, EventId::of::<E>())
            .is_some_and(|handler| {
                handler.call(
                    &mut WriteContext::new(state, signals, written, effects, schedule),
                    payload,
                )
            });
        self.stalled &= !ran;
        ran
    }

    /// Shows `view`, a view of the window's state, run with `props`, as
    /// the window's root: the first time made whole, later compared with
    /// what the root shows, as a scope's output is; then flushes, as
    /// [`Runtime::flush`].
    ///
    /// # Errors
    ///
    /// A refusal, as [`Runtime::flush`]. A root refused in the flush's
    /// first round is not shown, and the one shown before stays; the
    /// refused root waits, and every flush after tries it again first --
    /// refused again while what it shows stays at fault, shown once a
    /// handler mends it. A root mounted meanwhile takes its place.
    ///
    /// ```
    /// use atomos_view::{Change, Kind, NodeElement, Runtime, StateContext};
    ///
    /// struct Label;
    /// impl Kind for Label {
    ///     const WORD: &'static str = "label";
    /// }
    ///
    /// fn label(_: &mut StateContext<'_, ()>) -> NodeElement {
    ///     NodeElement::new(Label)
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
    /// use atomos_view::{Kind, NodeElement, Runtime, StateContext};
    ///
    /// struct Label;
    /// impl Kind for Label {
    ///     const WORD: &'static str = "label";
    /// }
    ///
    /// fn title(view: &mut StateContext<'_, String>) -> NodeElement {
    ///     NodeElement::new(Label).key(view.select(|title: &String| title.clone()))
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
    /// use atomos_view::{Kind, NodeElement, Runtime, StateContext};
    ///
    /// struct Label;
    /// impl Kind for Label {
    ///     const WORD: &'static str = "label";
    /// }
    ///
    /// fn title(view: &mut StateContext<'_, String>) -> NodeElement {
    ///     NodeElement::new(Label).key(view.select(|title: &String| title.clone()))
    /// }
    ///
    /// let mut runtime = Runtime::new(|_| String::from("notes.txt"));
    /// runtime.mount((), title);
    /// ```
    pub fn mount<P, F, R>(&mut self, props: P, view: F) -> Result<Flushed, Error>
    where
        P: PartialEq + 'static,
        F: Fn(&mut StateContext<'_, S, P>) -> R + 'static,
        R: Output + 'static,
    {
        self.mounting = Some(Mounting::of(props, view));
        self.turn()
    }

    /// Ends the turn: works out the derived values, runs the scopes whose
    /// reads changed and the effects woken or left, round after round while
    /// an effect wakes more, and gives the changes of the retained tree with
    /// the record of the work.
    ///
    /// # Errors
    ///
    /// [`Error::Duplicated`] where a node's children share a key; a view's
    /// or an effect's refusal of a read or a write ([`Error::Freed`],
    /// [`Error::Absent`], ...); [`Error::Cycle`] where effects still woke
    /// computations after [`ROUNDS`] rounds; and under [`Checking::Twice`]
    /// [`Error::Unequal`], [`Error::Written`], [`Error::Irreflexive`],
    /// [`Error::Unkept`] and [`Error::Untracked`] where a view function is
    /// no function of its props and its reads. A refused round's views
    /// change nothing, and the whole rounds before it are held for the next
    /// flush, which gives their changes first (the module's *A refused
    /// flush*): until then a node they removed is still shown to the
    /// caller, and a dispatch to it runs nothing. The runtime stays in
    /// use, and the next flush tries again what was refused. A kept effect
    /// refused runs again at the next flush, with those after it; a one-off
    /// effect refused is spent, and those after it run at the next flush.
    ///
    /// ```
    /// use atomos_view::Runtime;
    ///
    /// let mut runtime = Runtime::new(|_| 0_u32);
    /// runtime.handle(|number| **number += 1);
    /// // Nothing is shown, so nothing runs.
    /// assert_eq!(runtime.flush()?.counts.ran, 0);
    /// # Ok::<(), atomos_view::Error>(())
    /// ```
    pub fn flush(&mut self) -> Result<Flushed, Error> {
        self.turn()
    }

    /// Whether a handler changed what a flush has yet to show, left an
    /// effect for it, a refused flush holds the changes of its whole
    /// rounds, or a root mounted waits to be shown: the next turn of the
    /// window's loop flushes. After a refused flush it waits for a
    /// handler first, so that a refusal is not met again turn after turn
    /// with nothing changed -- but after a one-off effect's, spent by it,
    /// which the next flush does not meet.
    pub(crate) fn is_pending(&self) -> bool {
        !self.stalled
            && (self.held.is_some()
                || self.mounting.is_some()
                || !self.written.is_empty()
                || !self.effects.is_empty())
    }

    /// What the handlers asked of time, for the window's loop to take in.
    pub(crate) fn schedule(&mut self) -> &mut Schedule<S> {
        &mut self.schedule
    }

    /// One flush, with the root mounted where one waits.
    fn turn(&mut self) -> Result<Flushed, Error> {
        let (mut flushed, first) = self
            .held
            .take()
            .unwrap_or_else(|| (Flushed::default(), self.turn + 1));
        self.spent = false;
        let rounds = self.rounds(&mut flushed, first);
        self.stalled = rounds.is_err() && !self.spent;
        // Refused, the whole rounds before the refusal stand: their changes
        // are held for the next flush, which gives them first.
        match rounds {
            Ok(()) => Ok(flushed),
            Err(error) => {
                if self.turn >= first {
                    self.held = Some((flushed, first));
                }
                Err(error)
            }
        }
    }

    /// The rounds of a flush whose first round was `first`, the root that
    /// waits shown by this flush's first, then the debug check.
    fn rounds(&mut self, flushed: &mut Flushed, first: u64) -> Result<(), Error> {
        let mut root = self.mounting.as_ref().map(Mounting::element);
        let mut writer = Location::caller();
        for round in 0..=ROUNDS {
            if round == ROUNDS {
                return Err(Error::Cycle {
                    at: writer,
                    rounds: ROUNDS,
                });
            }
            self.views(root.take(), flushed)?;
            if let Some(at) = self.effects_run(flushed)? {
                writer = at;
            }
            if self.written.is_empty() {
                break;
            }
        }
        if self.checking == Checking::Twice {
            // A view's check run may keep a value its run did not: made
            // for the run alone, and undone with the refusal.
            self.signals.begin();
            let checked = self.check(first);
            if checked.is_ok() {
                self.signals.commit();
            } else {
                self.signals.roll_back();
            }
            checked?;
        }
        Ok(())
    }

    /// A round's views, as one whole: refused, the round changes nothing
    /// -- its changes of the scopes, the root, the kept effects, the nodes,
    /// the readers and the signals undone, the last first, and what woke it
    /// marked again; a root it was to show still waits. Standing, the root
    /// it showed waits no more.
    fn views(&mut self, root: Option<Element>, flushed: &mut Flushed) -> Result<(), Error> {
        let rooted = root.is_some();
        let turn = self.turn;
        let written = mem::take(&mut self.written);
        let pending = self.pending.clone();
        let declared = self.declared;
        let (changes, reruns, counts) =
            (flushed.changes.len(), flushed.reruns.len(), flushed.counts);
        self.signals.begin();
        self.nodes.begin();
        self.readers.begin();
        let shown = self.show(root, &written, flushed);
        let undo = mem::take(&mut self.undo);
        if shown.is_ok() {
            if rooted {
                self.mounting = None;
            }
            self.signals.commit();
            self.nodes.commit();
            self.readers.commit();
            return shown;
        }
        for undo in undo.into_iter().rev() {
            self.put_back(undo);
        }
        self.readers.roll_back();
        self.nodes.roll_back();
        self.signals.roll_back();
        self.turn = turn;
        self.written = written;
        self.pending = pending;
        self.declared = declared;
        flushed.changes.truncate(changes);
        flushed.reruns.truncate(reruns);
        flushed.counts = counts;
        shown
    }

    /// The views of a round: `root` shown where one is given, then the
    /// scopes that read or selected from what `written` marks judged,
    /// parents first, and run where their reads changed.
    fn show(
        &mut self,
        root: Option<Element>,
        written: &Written,
        flushed: &mut Flushed,
    ) -> Result<(), Error> {
        self.turn += 1;
        self.sources = written.sources().to_vec();
        let mut woken = BTreeSet::new();
        for source in &self.sources {
            woken.extend(self.readers.of(*source));
        }
        // A woken effect runs after this round's views, where they keep
        // it; a woken scope is judged, parents first.
        let mut scopes = Vec::new();
        for computation in woken {
            match computation {
                Computation::Scope(index) => scopes.push(index),
                Computation::Effect(entry) => {
                    self.pending.insert(entry);
                }
            }
        }
        scopes.sort_by_key(|index| self.scopes[*index].depth);
        if let Some(root) = root {
            let shown = self.root.take();
            self.note(Undo::Root(shown.clone()));
            let mounted = self.replace(shown, root, &tree::Place::root(), flushed)?;
            self.root = Some(mounted);
        }
        for index in scopes {
            if let Some(cause) = self.judge(index, flushed) {
                self.rerun(index, cause, flushed)?;
            }
        }
        Ok(())
    }

    /// Keeps `undo`, a change of a round's views: only they change what
    /// it undoes.
    fn note(&mut self, undo: Undo<S>) {
        self.undo.push(undo);
    }

    /// Undoes `undo`, the last change of a refused round not yet undone.
    fn put_back(&mut self, undo: Undo<S>) {
        match undo {
            Undo::Root(root) => self.root = root,
            Undo::Allocated { index, vacated } => {
                if let Some(vacated) = vacated {
                    self.scopes[index] = *vacated;
                    self.vacant.push(index);
                } else {
                    self.scopes.pop();
                }
            }
            Undo::Vacated => {
                self.vacant.pop();
            }
            Undo::Held(index, field) => {
                let scope = &mut self.scopes[index];
                match field {
                    Field::View(view) => scope.view = view,
                    Field::Live(live) => scope.live = live,
                    Field::Output(output) => scope.output = output,
                    Field::Node(node) => scope.node = node,
                    Field::Tracked(tracked) => scope.tracked = *tracked,
                    Field::Effects(effects) => scope.effects = effects,
                    Field::Times { ran, judged } => {
                        scope.ran = ran;
                        scope.judged = judged;
                    }
                }
            }
            Undo::Entered { entry, dropped } => {
                if let Some(dropped) = dropped {
                    self.entries[entry] = dropped;
                    self.dropped.push(entry);
                } else {
                    self.entries.pop();
                }
            }
            Undo::Dropped { entry, reads } => {
                let kept = &mut self.entries[entry];
                kept.live = true;
                kept.reads = reads;
                self.dropped.pop();
            }
        }
    }

    /// Runs the kept effects pending, in the order they were declared, then
    /// the one-off effects left; gives where the last that wrote anything
    /// was made.
    fn effects_run(
        &mut self,
        flushed: &mut Flushed,
    ) -> Result<Option<&'static Location<'static>>, Error> {
        let mut pending: Vec<usize> = mem::take(&mut self.pending).into_iter().collect();
        pending.sort_by_key(|entry| self.entries[*entry].declared);
        let mut writer = None;
        for (at, &entry) in pending.iter().enumerate() {
            let before = self.written.marks();
            for source in mem::take(&mut self.entries[entry].reads) {
                self.readers.remove(source, Computation::Effect(entry));
            }
            let slot = Rc::clone(&self.entries[entry].slot);
            let mut reads = Vec::new();
            let ran = (slot.closure())(&mut EffectContext::new(
                &self.state,
                &mut self.signals,
                &mut self.written,
                Some(&mut reads),
            ));
            for source in &reads {
                self.readers.add(*source, Computation::Effect(entry));
            }
            self.entries[entry].reads = reads;
            flushed.counts.effects += 1;
            if let Err(error) = ran {
                // Refused, it runs again at the next flush, and those
                // after it with it.
                self.pending.extend(&pending[at..]);
                return Err(error);
            }
            if self.written.marks() > before {
                writer = Some(slot.at);
            }
        }
        let mut left = mem::take(&mut self.effects).into_iter();
        while let Some(Left { closure, at }) = left.next() {
            let before = self.written.marks();
            let ran = closure(&mut EffectContext::new(
                &self.state,
                &mut self.signals,
                &mut self.written,
                None,
            ));
            flushed.counts.effects += 1;
            if let Err(error) = ran {
                // Refused, it is spent; those after it run at the next
                // flush, before any a handler leaves until then.
                let mut later: Vec<Left<S>> = left.collect();
                later.append(&mut self.effects);
                self.effects = later;
                self.spent = true;
                return Err(error);
            }
            if self.written.marks() > before {
                writer = Some(at);
            }
        }
        Ok(writer)
    }

    /// Takes in the kept effects the scope `index`'s last run declared, to
    /// run after this round's views, and drops those it no longer declares.
    fn keep_effects(&mut self, index: usize) {
        let slots = self.scopes[index].tracked.effects.clone();
        let mut kept = Vec::with_capacity(slots.len());
        for slot in slots {
            if let Some(entry) = slot.entry() {
                kept.push(entry);
                continue;
            }
            let entry = Entry {
                slot: Rc::clone(&slot),
                live: true,
                reads: Vec::new(),
                declared: self.declared,
            };
            self.declared += 1;
            let made = if let Some(made) = self.dropped.pop() {
                let dropped = mem::replace(&mut self.entries[made], entry);
                self.note(Undo::Entered {
                    entry: made,
                    dropped: Some(dropped),
                });
                made
            } else {
                self.entries.push(entry);
                let made = self.entries.len() - 1;
                self.note(Undo::Entered {
                    entry: made,
                    dropped: None,
                });
                made
            };
            slot.enter(Some(made), &self.signals);
            self.pending.insert(made);
            kept.push(made);
        }
        let before = mem::replace(&mut self.scopes[index].effects, kept);
        for &entry in &before {
            if !self.scopes[index].effects.contains(&entry) {
                self.drop_effect(entry);
            }
        }
        self.note(Undo::Held(index, Field::Effects(before)));
    }

    /// Drops the kept effect of `entry`: it reads nothing and runs no more.
    fn drop_effect(&mut self, entry: usize) {
        let dropped = &mut self.entries[entry];
        dropped.live = false;
        dropped.slot.enter(None, &self.signals);
        let reads = mem::take(&mut dropped.reads);
        for source in &reads {
            self.readers.remove(*source, Computation::Effect(entry));
        }
        self.pending.remove(&entry);
        self.dropped.push(entry);
        self.note(Undo::Dropped { entry, reads });
    }

    /// Judges the scope `index` once a round, if it is still shown: why it
    /// is to run again -- a source it read whole was written, or a value it
    /// selected from a written source differs -- or nothing.
    fn judge(&mut self, index: usize, flushed: &mut Flushed) -> Option<Cause> {
        let instance = &self.scopes[index];
        if !instance.live || instance.judged == self.turn {
            return None;
        }
        let (ran, judged) = (instance.ran, instance.judged);
        self.note(Undo::Held(index, Field::Times { ran, judged }));
        let Self {
            state,
            signals,
            scopes,
            sources,
            turn,
            ..
        } = self;
        let instance = &mut scopes[index];
        instance.judged = *turn;
        let tracked = &instance.tracked;
        for source in sources.iter() {
            if let Some(read) = tracked
                .record
                .reads
                .iter()
                .find(|read| read.source == *source)
            {
                return Some(Cause::Read {
                    origin: signals.origin(*source),
                    at: read.at,
                });
            }
            // Each value selected from the source computed again, in the
            // order the view selected them, up to the first that differs.
            let found = if *source == Source::State {
                tracked.selections.iter().find_map(|selection| {
                    flushed.counts.evaluated += 1;
                    selection.changed(state).then_some(selection.at())
                })
            } else {
                tracked
                    .record
                    .selections
                    .iter()
                    .filter(|selection| selection.source() == *source)
                    .find_map(|selection| {
                        flushed.counts.evaluated += 1;
                        selection.changed(signals).then_some(selection.at())
                    })
            };
            if let Some(at) = found {
                return Some(Cause::Selected {
                    origin: signals.origin(*source),
                    at,
                });
            }
        }
        None
    }

    /// The debug check at the end of a flush whose first round was `first`:
    /// every value a shown scope selected is still the one kept -- else a
    /// view or a selection changed state, or a selection reads something
    /// besides it -- and every shown scope that did not run gives the
    /// output it shows.
    fn check(&self, first: u64) -> Result<(), Error> {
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
                        .find_map(|selection| selection.finding(&self.signals))
                })
            {
                return Err(finding.refusal(instance.view.view()));
            }
        }
        for (index, instance) in self
            .scopes
            .iter()
            .enumerate()
            .filter(|(_, instance)| instance.live && instance.ran < first)
        {
            // Its values all found unchanged above, the run finds nothing:
            // it compares, and gives the handlers the scope keeps.
            let stage = Stage {
                signals: &self.signals,
                owner: index,
                path: &instance.path,
            };
            let (again, _) =
                instance
                    .view
                    .run(&self.state, stage, Pass::Checking(&instance.tracked));
            let again = again?;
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
            .field("signals", &self.signals)
            .field("scopes", &(self.scopes.len() - self.vacant.len()))
            .field("nodes", &self.nodes.live())
            .field("checking", &self.checking)
            .field("stalled", &self.stalled)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::{Checking, Computation, Readers, Runtime};
    use crate::signal::Source;

    /// Verifies: R4.3. Technique: partition. Oracle: specification.
    #[test]
    fn each_source_has_its_own_readers_recorded_while_one_reads_it() {
        let mut readers = Readers::default();
        let signal = Source::Signal {
            index: 2,
            generation: 0,
        };
        readers.add(signal, Computation::Scope(7));
        readers.add(Source::State, Computation::Effect(1));
        assert_eq!(
            readers.of(signal).collect::<Vec<_>>(),
            [Computation::Scope(7)]
        );
        readers.remove(signal, Computation::Scope(7));
        readers.remove(signal, Computation::Scope(7));
        assert!(!readers.sources.contains_key(&signal));
        assert_eq!(readers.of(signal).count(), 0);
        readers.add(Source::State, Computation::Scope(1));
        readers.remove(Source::State, Computation::Scope(1));
        assert_eq!(
            readers.of(Source::State).collect::<Vec<_>>(),
            [Computation::Effect(1)]
        );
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

    /// A kind of node for the tests' views.
    struct Label;

    impl crate::Kind for Label {
        const WORD: &'static str = "label";
    }

    /// Two labels keyed alike once the number is two.
    fn doubled_at_two(view: &mut crate::StateContext<'_, u8>) -> crate::NodeElement {
        let number = view.select(|number: &u8| *number);
        let keys: &[u8] = if number == 2 { &[1, 1] } else { &[1] };
        crate::NodeElement::new(Label).keyed(
            keys.iter()
                .map(|key| (u64::from(*key), crate::NodeElement::new(Label))),
        )
    }

    /// Verifies: R4.3. Technique: state-transition. Oracle: specification.
    ///
    /// A refused flush waits for a handler before the window's loop flushes
    /// again, but for a one-off effect's refusal, which spent it: what it
    /// left then flushes at the next turn.
    #[test]
    fn a_refused_flush_waits_for_a_handler_but_after_a_spent_one_off_effect() {
        let mut runtime = Runtime::new(|_| 0_u8).checking(Checking::Once);
        runtime.mount((), doubled_at_two).expect("one label");
        runtime.handle(|number| {
            **number = 1;
            number.effect(|_| Err(crate::Error::Unequal { view: "once" }));
            number.effect(|_| Ok(()));
        });
        assert!(runtime.is_pending());
        assert!(runtime.flush().is_err());
        assert!(runtime.is_pending());
        // The refused flush's round is held, its spent effect counted.
        assert_eq!(runtime.flush().map(|flushed| flushed.counts.effects), Ok(2));
        assert!(!runtime.is_pending());
        // A view's refusal, which the next flush meets again, waits.
        runtime.handle(|number| **number = 2);
        assert!(runtime.flush().is_err());
        assert!(!runtime.is_pending());
        runtime.handle(|_| ());
        assert!(runtime.is_pending());
    }

    /// Verifies: R4.3. Technique: partition. Oracle: specification.
    #[test]
    fn a_runtime_is_told_how_to_check_and_starts_with_nothing_shown() {
        let runtime = Runtime::new(|_| 0_u8).checking(Checking::Once);
        assert_eq!(
            (
                runtime.checks(),
                runtime.nodes(),
                runtime.signals(),
                *runtime.state()
            ),
            (Checking::Once, 0, 0, 0)
        );
        assert!(runtime.root.is_none());
        assert_eq!(
            format!("{runtime:?}"),
            "Runtime { signals: [], scopes: 0, nodes: 0, checking: Once, stalled: false, .. }"
        );
    }
}
