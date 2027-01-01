// SPDX-License-Identifier: Apache-2.0

//! What a handler changes state through (frameworks §7 rule 3).
//!
//! A handler gets the state by `&mut`, through a context that marks what it
//! changes: the state when the handler takes it mutably, a signal when it
//! writes the signal, a collection's order or one of its items when it
//! changes them. The runtime batches the marks of a turn's handlers and
//! works out in its one flush which computations they wake.

use std::ops::{Deref, DerefMut};
use std::panic::Location;

use crate::binding::{Binding, Lock, Readable, signal_of};
use crate::collection::{Collection, Items, store};
use crate::effect::{EffectContext, Left};
use crate::element::Key;
use crate::error::Error;
use crate::signal::{Signal, Signals, Source};
use crate::time::Schedule;

/// What the handlers of one turn, or the effects of one round, changed.
#[derive(Debug, Default)]
pub(crate) struct Written {
    /// Each source written, once, in the order it was first written.
    sources: Vec<Source>,
    /// How many writes were marked, each source as often as it was
    /// written.
    marks: usize,
}

impl Written {
    /// Marks `source` changed.
    pub(crate) fn mark(&mut self, source: Source) {
        self.marks += 1;
        if !self.sources.contains(&source) {
            self.sources.push(source);
        }
    }

    /// How many writes were marked, a source written again counted again.
    pub(crate) fn marks(&self) -> usize {
        self.marks
    }

    /// Each source changed, in the order each was first changed.
    pub(crate) fn sources(&self) -> &[Source] {
        &self.sources
    }

    /// Whether nothing was changed.
    pub(crate) fn is_empty(&self) -> bool {
        self.sources.is_empty()
    }
}

/// Writes `value` through `binding` into `signals`, marking into `written`:
/// refused where the binding is locked, or a signal of it freed.
pub(crate) fn set_bound<T: 'static>(
    signals: &mut Signals,
    written: &mut Written,
    binding: Binding<T>,
    value: T,
) -> Result<(), Error> {
    if let Some(lock) = binding.lock()
        && let Lock::Locked { reason } = signals.get(lock)?
    {
        return Err(Error::Locked {
            reason: reason.clone(),
        });
    }
    let signal = binding.value();
    *signals.get_mut(signal)? = value;
    written.mark(signal.source());
    Ok(())
}

/// What a handler changes state through. It dereferences to the window's
/// state: reading it marks nothing, taking it mutably marks the state
/// changed. A change through a shared reference -- a `Cell` in the state --
/// marks nothing either, so no scope runs for it: a release build shows
/// the views stale, and the debug check refuses it
/// ([`crate::Error::Written`]). State is changed by taking it mutably.
///
/// ```
/// use atomos_view::Runtime;
///
/// struct Calculator {
///     expression: String,
/// }
///
/// let mut runtime = Runtime::new(|_| Calculator { expression: String::new() });
/// runtime.handle(|calculator| calculator.expression.push('7'))?;
/// assert_eq!(runtime.state().expression, "7");
/// # Ok::<(), atomos_view::Error>(())
/// ```
pub struct WriteContext<'a, S: 'static> {
    state: &'a mut S,
    signals: &'a mut Signals,
    written: &'a mut Written,
    effects: &'a mut Vec<Left<S>>,
    schedule: &'a mut Schedule<S>,
}

impl<'a, S: 'static> WriteContext<'a, S> {
    /// The context of a handler that changes `state` and `signals`,
    /// marking into `written`, leaving effects in `effects` and asking
    /// time of `schedule`.
    pub(crate) fn new(
        state: &'a mut S,
        signals: &'a mut Signals,
        written: &'a mut Written,
        effects: &'a mut Vec<Left<S>>,
        schedule: &'a mut Schedule<S>,
    ) -> Self {
        Self {
            state,
            signals,
            written,
            effects,
            schedule,
        }
    }

    /// What the handler asks of time: timers, works and tasks, which the
    /// window's loop takes in after it.
    pub(crate) fn schedule(&mut self) -> &mut Schedule<S> {
        self.schedule
    }

    /// The value of a signal, or of the signal a binding holds, unchanged
    /// and unmarked.
    ///
    /// # Errors
    ///
    /// [`Error::Freed`] where the signal was freed, [`Error::ForeignSignal`]
    /// where another runtime made it.
    ///
    /// ```
    /// use atomos_view::Runtime;
    ///
    /// let mut runtime = Runtime::new(|signals| signals.add(vec![1_u32, 2, 3]));
    /// let sum = runtime.handle(|numbers| {
    ///     let signal = **numbers;
    ///     numbers.read(signal).map(|numbers| numbers.iter().sum::<u32>())
    /// })??;
    /// assert_eq!(sum, 6);
    /// # Ok::<(), atomos_view::Error>(())
    /// ```
    pub fn read<T: 'static>(&self, readable: impl Readable<T>) -> Result<&T, Error> {
        self.signals.get(signal_of(readable))
    }

    /// The value of `signal`, to be changed: it is marked changed.
    ///
    /// # Errors
    ///
    /// A refusal of the signal, as [`Self::read`].
    ///
    /// ```
    /// use atomos_view::Runtime;
    ///
    /// let mut runtime = Runtime::new(|signals| signals.add(0_u32));
    /// runtime.handle(|count| -> Result<(), atomos_view::Error> {
    ///     let signal = **count;
    ///     *count.write(signal)? += 1;
    ///     Ok(())
    /// })??;
    /// assert_eq!(*runtime.read(*runtime.state())?, 1);
    /// # Ok::<(), atomos_view::Error>(())
    /// ```
    pub fn write<T: 'static>(&mut self, signal: Signal<T>) -> Result<&mut T, Error> {
        let value = self.signals.get_mut(signal)?;
        self.written.mark(signal.source());
        Ok(value)
    }

    /// Writes `value` through `binding`: the control's answer to the
    /// person's input.
    ///
    /// # Errors
    ///
    /// [`Error::Locked`] where the binding is locked, with the reason a
    /// person is shown; a refusal of its signals, as [`Self::read`].
    ///
    /// ```
    /// use atomos_view::{Binding, Error, Lock, Runtime};
    ///
    /// let mut runtime = Runtime::new(|signals| {
    ///     let value = signals.add(false);
    ///     let lock = signals.add(Lock::Locked { reason: "Set by the organisation".into() });
    ///     (Binding::new(value), Binding::locked_by(value, lock))
    /// });
    /// let (free, fixed) = *runtime.state();
    /// assert!(runtime.handle(|state| state.set(free, true))?.is_ok());
    /// assert_eq!(
    ///     runtime.handle(|state| state.set(fixed, false))?,
    ///     Err(Error::Locked { reason: "Set by the organisation".into() })
    /// );
    /// assert!(*runtime.read(free)?);
    /// # Ok::<(), atomos_view::Error>(())
    /// ```
    pub fn set<T: 'static>(&mut self, binding: Binding<T>, value: T) -> Result<(), Error> {
        set_bound(self.signals, self.written, binding, value)
    }

    /// A new signal holding `value`, owned by the runtime, whose handle the
    /// handler keeps in the state.
    ///
    /// ```
    /// use atomos_view::{Runtime, Signal};
    ///
    /// let mut runtime = Runtime::new(|_| Vec::<Signal<String>>::new());
    /// runtime.handle(|tabs| {
    ///     let tab = tabs.add(String::from("notes.txt"));
    ///     tabs.push(tab);
    /// })?;
    /// assert_eq!(runtime.read(runtime.state()[0])?, "notes.txt");
    /// # Ok::<(), atomos_view::Error>(())
    /// ```
    pub fn add<T: 'static>(&mut self, value: T) -> Signal<T> {
        self.signals.add(value)
    }

    /// A new collection of `items`, in their order, owned by the runtime.
    ///
    /// # Errors
    ///
    /// [`Error::Present`] where two items share a key.
    ///
    /// ```
    /// use atomos_view::{Collection, Key, Runtime};
    ///
    /// let mut runtime = Runtime::new(|_| None::<Collection<u8>>);
    /// runtime.handle(|state| -> Result<(), atomos_view::Error> {
    ///     let made = state.collection([(Key::from("a"), 1)])?;
    ///     **state = Some(made);
    ///     Ok(())
    /// })??;
    /// # Ok::<(), atomos_view::Error>(())
    /// ```
    pub fn collection<T: 'static>(
        &mut self,
        items: impl IntoIterator<Item = (Key, T)>,
    ) -> Result<Collection<T>, Error> {
        self.signals.collection(items)
    }

    /// The items of `collection`, to be changed, each change marked.
    ///
    /// # Errors
    ///
    /// A refusal of the collection's signal, as [`Self::read`].
    ///
    /// ```
    /// use atomos_view::{Key, Runtime};
    ///
    /// let mut runtime = Runtime::new(|signals| signals.collection([(Key::from("a"), 1_u8)]));
    /// let numbers = runtime.state().clone()?;
    /// runtime.handle(|state| state.items(numbers)?.push(Key::from("b"), 2))??;
    /// assert_eq!(runtime.order(numbers)?.len(), 2);
    /// # Ok::<(), atomos_view::Error>(())
    /// ```
    pub fn items<T: 'static>(&mut self, collection: Collection<T>) -> Result<Items<'_, T>, Error> {
        let store = self.signals.get_mut(collection.store())?;
        Ok(Items::new(collection, store, self.written))
    }

    /// Leaves `effect` to run once this turn's views have run, with the
    /// state as they showed it: a one-off act that needs what the views
    /// made, such as the focus moved to a node just shown. An effect reads
    /// the state and signals and writes signals; a signal it writes that a
    /// view or an effect read runs them again in the same flush
    /// ([`crate::effect::ROUNDS`]).
    ///
    /// ```
    /// use std::sync::mpsc;
    ///
    /// use atomos_view::Runtime;
    ///
    /// let (sender, received) = mpsc::channel();
    /// let mut runtime = Runtime::new(|_| String::new());
    /// runtime.handle(|title| {
    ///     title.push_str("Notes");
    ///     title.effect(move |effect| {
    ///         sender.send(effect.state().clone()).unwrap_or_default();
    ///         Ok(())
    ///     });
    /// })?;
    /// // Nothing runs before the flush.
    /// assert!(received.try_recv().is_err());
    /// runtime.flush()?;
    /// assert_eq!(received.try_recv().ok(), Some(String::from("Notes")));
    /// # Ok::<(), atomos_view::Error>(())
    /// ```
    #[track_caller]
    pub fn effect(
        &mut self,
        effect: impl FnOnce(&mut EffectContext<'_, S>) -> Result<(), Error> + 'static,
    ) {
        self.effects.push(Left {
            closure: Box::new(effect),
            at: Location::caller(),
        });
    }
}

impl<S: 'static> WriteContext<'_, S> {
    /// The context of a component's handler run in this one's place: the
    /// signals alone, the marks going where this context's go.
    pub(crate) fn signal_context(&mut self) -> SignalContext<'_> {
        SignalContext {
            signals: self.signals,
            written: self.written,
        }
    }
}

/// What a component's handler changes signals through: the values the
/// component keeps, the bindings it is given and the collections it
/// shows -- never the app's state, whose type the component does not know
/// ([`crate::ViewContext::handler`]). Each write is marked, as a
/// [`WriteContext`]'s is, and wakes what read it.
///
/// ```
/// use atomos_view::{Binding, Event, Kind, NodeElement, Runtime, StateContext, ViewContext, scope};
///
/// struct Stepper;
/// impl Kind for Stepper {
///     const WORD: &'static str = "stepper";
/// }
/// struct Activate;
/// impl Event for Activate {
///     type Payload = ();
///     const WORD: &'static str = "activate";
/// }
///
/// /// A stepper that adds one to the value it is bound to, or to its own.
/// fn stepper(view: &mut ViewContext<'_, Option<Binding<u32>>>) -> Result<NodeElement, atomos_view::Error> {
///     let given = *view.props();
///     let value = view.binding(given, || 0);
///     let step = view.handler(move |signals, ()| {
///         let next = signals.read(value).map_or(0, |value| value + 1);
///         signals.set(value, next).unwrap_or_default();
///     });
///     Ok(NodeElement::new(Stepper).key(u64::from(*view.read(value)?)).on(Activate, step))
/// }
///
/// fn window(view: &mut StateContext<'_, Binding<u32>>) -> NodeElement {
///     let count = *view.state();
///     NodeElement::new(Stepper).child(scope(Some(count), stepper))
/// }
///
/// let mut runtime = Runtime::new(|signals| Binding::new(signals.add(0_u32)));
/// let shown = runtime.mount((), window)?;
/// let Some(node) = shown.changes.iter().find_map(|change| match change {
///     atomos_view::Change::Insert { node, .. } => Some(node.clone()),
///     _ => None,
/// }) else {
///     panic!("the stepper is put in the window");
/// };
/// runtime.dispatch(&node, Activate, &())?;
/// runtime.flush()?;
/// assert_eq!(*runtime.read(*runtime.state())?, 1);
/// # Ok::<(), atomos_view::Error>(())
/// ```
pub struct SignalContext<'a> {
    signals: &'a mut Signals,
    written: &'a mut Written,
}

impl SignalContext<'_> {
    /// The value of a signal, or of the signal a binding holds, unchanged
    /// and unmarked.
    ///
    /// # Errors
    ///
    /// [`Error::Freed`] where the signal was freed, [`Error::ForeignSignal`]
    /// where another runtime made it.
    pub fn read<T: 'static>(&self, readable: impl Readable<T>) -> Result<&T, Error> {
        self.signals.get(signal_of(readable))
    }

    /// Whether `binding` may be written.
    ///
    /// # Errors
    ///
    /// A refusal of the read of the binding's value or of its lock, as
    /// [`Self::read`].
    pub fn lock<T: 'static>(&self, binding: Binding<T>) -> Result<Lock, Error> {
        self.signals.get(binding.value())?;
        binding
            .lock()
            .map_or(Ok(Lock::Writable), |lock| self.signals.get(lock).cloned())
    }

    /// The value of `signal` -- one the component keeps --, to be changed:
    /// it is marked changed.
    ///
    /// # Errors
    ///
    /// A refusal of the signal, as [`Self::read`].
    pub fn write<T: 'static>(&mut self, signal: Signal<T>) -> Result<&mut T, Error> {
        let value = self.signals.get_mut(signal)?;
        self.written.mark(signal.source());
        Ok(value)
    }

    /// Writes `value` through `binding`: the control's answer to the
    /// person's input.
    ///
    /// # Errors
    ///
    /// [`Error::Locked`] where the binding is locked, with the reason a
    /// person is shown; a refusal of its signals, as [`Self::read`].
    pub fn set<T: 'static>(&mut self, binding: Binding<T>, value: T) -> Result<(), Error> {
        set_bound(self.signals, self.written, binding, value)
    }

    /// The items of `collection`, to be changed, each change marked.
    ///
    /// # Errors
    ///
    /// A refusal of the collection's signal, as [`Self::read`].
    pub fn items<T: 'static>(&mut self, collection: Collection<T>) -> Result<Items<'_, T>, Error> {
        let store = self.signals.get_mut(collection.store())?;
        Ok(Items::new(collection, store, self.written))
    }
}

impl std::fmt::Debug for SignalContext<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SignalContext")
            .field("signals", &*self.signals)
            .field("written", &*self.written)
            .finish()
    }
}

impl<S: 'static> std::fmt::Debug for WriteContext<'_, S> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("WriteContext")
            .field("signals", &*self.signals)
            .field("written", &*self.written)
            .field("effects", &self.effects.len())
            .field("schedule", &*self.schedule)
            .finish_non_exhaustive()
    }
}

impl<S: 'static> Deref for WriteContext<'_, S> {
    type Target = S;

    fn deref(&self) -> &S {
        self.state
    }
}

impl<S: 'static> DerefMut for WriteContext<'_, S> {
    fn deref_mut(&mut self) -> &mut S {
        self.written.mark(Source::State);
        self.state
    }
}

impl Signals {
    /// Adds a collection of `items`, in their order, owned by the runtime.
    ///
    /// # Errors
    ///
    /// [`Error::Present`] where two items share a key.
    ///
    /// ```
    /// use atomos_view::{Key, Runtime};
    ///
    /// let runtime = Runtime::new(|signals| signals.collection([(Key::from("a"), 1_u8)]));
    /// let numbers = runtime.state().clone()?;
    /// assert_eq!(*runtime.item(numbers, &Key::from("a"))?, 1);
    /// # Ok::<(), atomos_view::Error>(())
    /// ```
    pub fn collection<T: 'static>(
        &mut self,
        items: impl IntoIterator<Item = (Key, T)>,
    ) -> Result<Collection<T>, Error> {
        Ok(Collection::new(self.add(store(items)?)))
    }
}

#[cfg(test)]
mod tests {
    use super::{WriteContext, Written};
    use crate::binding::{Binding, Lock};
    use crate::element::Key;
    use crate::error::Error;
    use crate::signal::{Signals, Source};

    /// Verifies: R4.3. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_handler_marks_what_it_takes_mutably_and_nothing_it_only_reads() {
        let mut state = 7_u32;
        let mut signals = Signals::new();
        let name = signals.add(String::from("seven"));
        let count = signals.add(1_u8);
        let mut written = Written::default();
        let mut effects = Vec::new();
        let mut schedule = crate::time::Schedule::default();
        let mut context = WriteContext::new(
            &mut state,
            &mut signals,
            &mut written,
            &mut effects,
            &mut schedule,
        );
        assert_eq!(
            (*context, context.read(name).map(String::as_str)),
            (7, Ok("seven"))
        );
        assert!(context.write(count).is_ok());
        assert!(context.write(count).is_ok());
        let added = context.add(2_u16);
        *context += 1;
        context.effect(|_| Ok(()));
        assert_eq!(
            format!("{context:?}"),
            concat!(
                "WriteContext { signals: [\"alloc::string::String\", \"u8\", \"u16\"], ",
                "written: Written { sources: [Signal { index: 1, generation: 0 }, State], marks: 3 }, effects: 1, ",
                "schedule: Schedule { requests: 0 }, .. }"
            )
        );
        assert_eq!(written.sources(), [count.source(), Source::State]);
        assert!(!written.is_empty());
        assert_eq!(effects.len(), 1);
        assert_eq!(signals.get(added), Ok(&2));
    }

    /// Verifies: R4.3. Technique: fault-injection. Oracle: specification.
    #[test]
    fn a_refused_write_marks_nothing() {
        let mut state = 7_u32;
        let mut signals = Signals::new();
        let value = signals.add(1_u8);
        let lock = signals.add(Lock::Locked {
            reason: "Set by the organisation".into(),
        });
        let foreign = Signals::new().add(2_u8);
        let mut written = Written::default();
        let mut effects = Vec::new();
        let mut schedule = crate::time::Schedule::default();
        let mut context = WriteContext::new(
            &mut state,
            &mut signals,
            &mut written,
            &mut effects,
            &mut schedule,
        );
        assert!(matches!(
            context.write(foreign),
            Err(Error::ForeignSignal { .. })
        ));
        assert_eq!(
            context.set(Binding::locked_by(value, lock), 3),
            Err(Error::Locked {
                reason: "Set by the organisation".into()
            })
        );
        assert!(matches!(
            context.set(Binding::new(foreign), 3),
            Err(Error::ForeignSignal { .. })
        ));
        assert!(matches!(
            context.set(
                Binding::locked_by(value, Signals::new().add(Lock::Writable)),
                3
            ),
            Err(Error::ForeignSignal { .. })
        ));
        assert!(matches!(
            context.collection([(Key::from(1_u32), 1), (Key::from(1_u32), 2)]),
            Err(Error::Present { .. })
        ));
        assert!(written.is_empty());
        assert_eq!(signals.get(value), Ok(&1));
    }

    /// Verifies: R4.3. Technique: partition. Oracle: specification.
    #[test]
    fn a_write_through_a_writable_binding_is_taken_and_marked() {
        let mut state = 7_u32;
        let mut signals = Signals::new();
        let value = signals.add(1_u8);
        let lock = signals.add(Lock::Writable);
        let mut written = Written::default();
        let mut effects = Vec::new();
        let mut schedule = crate::time::Schedule::default();
        let mut context = WriteContext::new(
            &mut state,
            &mut signals,
            &mut written,
            &mut effects,
            &mut schedule,
        );
        assert_eq!(context.set(Binding::locked_by(value, lock), 3), Ok(()));
        assert_eq!(context.set(Binding::new(value), 4), Ok(()));
        let made = context.collection([(Key::from(1_u32), 'a')]);
        assert!(made.is_ok_and(|made| context.items(made).is_ok()));
        assert_eq!(written.sources(), [value.source()]);
        assert_eq!(signals.get(value), Ok(&4));
        let _ = state;
    }

    /// Verifies: R4.3. Technique: state-transition. Oracle: specification.
    /// A component's handler reads, asks the lock of, and writes signals
    /// alone; a read marks nothing, each write is marked where the
    /// handler's run marks, and a locked binding takes no write.
    #[test]
    fn a_component_s_context_marks_what_it_writes_and_nothing_it_only_reads() {
        let mut state = 7_u32;
        let mut signals = Signals::new();
        let kept = signals.add(1_u8);
        let lock = signals.add(Lock::Locked {
            reason: "Set by the organisation".into(),
        });
        let locked = Binding::locked_by(kept, lock);
        let names = signals
            .collection([(Key::from("a"), 1_u8)])
            .expect("one key");
        let mut written = Written::default();
        let mut effects = Vec::new();
        let mut schedule = crate::time::Schedule::default();
        let mut context = WriteContext::new(
            &mut state,
            &mut signals,
            &mut written,
            &mut effects,
            &mut schedule,
        );
        let mut component = context.signal_context();
        assert_eq!(component.read(locked), Ok(&1));
        assert_eq!(component.lock(Binding::new(kept)), Ok(Lock::Writable));
        assert!(
            !component
                .lock(locked)
                .expect("the lock is the runtime's")
                .writable()
        );
        assert!(matches!(
            component.set(locked, 2),
            Err(Error::Locked { .. })
        ));
        assert!(format!("{component:?}").starts_with("SignalContext { signals: [\"u8\""));
        assert!(written.is_empty());
        let mut context = WriteContext::new(
            &mut state,
            &mut signals,
            &mut written,
            &mut effects,
            &mut schedule,
        );
        let mut component = context.signal_context();
        *component.write(kept).expect("the value is the runtime's") = 3;
        assert_eq!(component.set(Binding::new(kept), 4), Ok(()));
        let removed = component
            .items(names)
            .expect("the collection is the runtime's")
            .remove(&Key::from("a"));
        assert_eq!(removed, Some(1));
        assert_eq!(written.sources()[0], kept.source());
        assert_eq!(signals.get(kept), Ok(&4));
    }
}
