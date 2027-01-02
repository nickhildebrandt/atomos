// SPDX-License-Identifier: Apache-2.0

//! Effects (frameworks §3 B, §7 rule 3): work the runtime runs after the
//! views of a flush, over what they showed. A handler leaves a one-off
//! effect, run once after the views of the flush that follows it
//! ([`crate::WriteContext::effect`]): the focus moved to a node just shown.
//! A view of the state declares a kept effect ([`crate::StateContext::effect`]),
//! owned by its scope: run after the views of the flush that showed it, and
//! again after those of every flush in which a signal it read was written;
//! dropped with its scope.
//!
//! An effect reads the state and signals, each read of a kept effect
//! recorded, and writes signals, each write marked, never the state, which
//! handlers change. A write wakes the signal's readers again within the same
//! flush: the views run again, then the effects they woke, round after
//! round, until a round writes nothing that anything read; past
//! [`ROUNDS`] rounds the flush is refused ([`crate::Error::Cycle`]), never
//! left hanging and never repaired.

use std::any::TypeId;
use std::cell::{Cell, RefCell};
use std::fmt;
use std::panic::Location;
use std::rc::Rc;

use crate::binding::{Binding, Readable, signal_of};
use crate::error::Error;
use crate::signal::{Signal, Signals, Source};
use crate::write::{Written, set_bound};

/// How many rounds of views and effects one flush runs at most: Vue's bound
/// on recursive updates, 100, where React refuses at 25 renders and Solid
/// has none. A cycle meets it at once; a chain of effects that each write
/// what the next reads, acyclic, is as long as the effects are many, and
/// no form writes one of a hundred links.
pub const ROUNDS: usize = 100;

/// A kept effect's closure over the state `S`.
pub(crate) type Kept<S> = Rc<dyn Fn(&mut EffectContext<'_, S>) -> Result<(), Error>>;

/// A one-off effect's closure over the state `S`.
pub(crate) type Once<S> = Box<dyn FnOnce(&mut EffectContext<'_, S>) -> Result<(), Error>>;

/// A one-off effect a handler left, with where it left it.
pub(crate) struct Left<S: 'static> {
    /// The closure.
    pub(crate) closure: Once<S>,
    /// Where the handler left it.
    pub(crate) at: &'static Location<'static>,
}

/// A kept effect's place in the view that declared it: the closure the
/// view's newest run gave there, and the entry the runtime keeps for it.
pub(crate) struct EffectSlot<S: 'static> {
    /// Where the view declared it.
    pub(crate) at: &'static Location<'static>,
    /// The type of the closures given there.
    function: TypeId,
    /// The newest closure. Only a view's run replaces it, and no view runs
    /// while an effect does.
    closure: RefCell<Kept<S>>,
    /// The runtime's entry of the effect, once it took it in.
    entry: Cell<Option<usize>>,
}

impl<S: 'static> EffectSlot<S> {
    /// A place holding `closure`, of the type `function`, declared at `at`.
    pub(crate) fn new(at: &'static Location<'static>, function: TypeId, closure: Kept<S>) -> Self {
        Self {
            at,
            function,
            closure: RefCell::new(closure),
            entry: Cell::new(None),
        }
    }

    /// Whether the place holds closures of the type `function`.
    pub(crate) fn holds(&self, function: TypeId) -> bool {
        self.function == function
    }

    /// Holds `closure` from now on, or, in a round of a flush that is
    /// refused, the closure before it again (`signals`' journal).
    pub(crate) fn renew(self: &Rc<Self>, closure: Kept<S>, signals: &Signals) {
        let before = self.closure.replace(closure);
        let slot = Rc::clone(self);
        signals.on_roll_back(move || drop(slot.closure.replace(before)));
    }

    /// Takes `entry` as the runtime's entry of the effect, or none, as
    /// [`Self::renew`] takes a closure.
    pub(crate) fn enter(self: &Rc<Self>, entry: Option<usize>, signals: &Signals) {
        let before = self.entry.replace(entry);
        let slot = Rc::clone(self);
        signals.on_roll_back(move || slot.entry.set(before));
    }

    /// The runtime's entry of the effect, once it took it in.
    pub(crate) fn entry(&self) -> Option<usize> {
        self.entry.get()
    }

    /// The newest closure.
    pub(crate) fn closure(&self) -> Kept<S> {
        Rc::clone(&self.closure.borrow())
    }
}

impl<S: 'static> fmt::Debug for EffectSlot<S> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("EffectSlot")
            .field("at", &self.at)
            .field("entry", &self.entry.get())
            .finish_non_exhaustive()
    }
}

/// What an effect reads and writes through: the state as the views showed
/// it, read alone, and the signals, read and written.
///
/// ```
/// use std::sync::mpsc;
///
/// use atomos_view::{EffectContext, Runtime};
///
/// let (sender, received) = mpsc::channel();
/// let mut runtime = Runtime::new(|_| 7_u32);
/// runtime.handle(|number| {
///     // A handler leaves the effect; the effect reads, after the views.
///     number.effect(move |effect: &mut EffectContext<'_, u32>| {
///         sender.send(*effect.state()).unwrap_or_default();
///         Ok(())
///     });
/// });
/// runtime.flush()?;
/// assert_eq!(received.try_recv().ok(), Some(7));
/// # Ok::<(), atomos_view::Error>(())
/// ```
pub struct EffectContext<'a, S: 'static> {
    state: &'a S,
    signals: &'a mut Signals,
    written: &'a mut Written,
    /// What a kept effect read, recorded; none for a one-off effect.
    reads: Option<&'a mut Vec<Source>>,
}

impl<'a, S: 'static> EffectContext<'a, S> {
    /// The context of an effect over `state` and `signals`, marking into
    /// `written`, recording its reads into `reads` where it is kept.
    pub(crate) fn new(
        state: &'a S,
        signals: &'a mut Signals,
        written: &'a mut Written,
        reads: Option<&'a mut Vec<Source>>,
    ) -> Self {
        Self {
            state,
            signals,
            written,
            reads,
        }
    }

    /// Records a read of `source`.
    fn record(&mut self, source: Source) {
        if let Some(reads) = &mut self.reads
            && !reads.contains(&source)
        {
            reads.push(source);
        }
    }

    /// The window's state, as the views showed it; a kept effect then
    /// depends on it whole.
    ///
    /// ```
    /// use std::sync::mpsc;
    ///
    /// use atomos_view::Runtime;
    ///
    /// let (sender, received) = mpsc::channel();
    /// let mut runtime = Runtime::new(|_| 7_u32);
    /// runtime.handle(|number| {
    ///     **number += 1;
    ///     number.effect(move |effect| {
    ///         sender.send(*effect.state()).unwrap_or_default();
    ///         Ok(())
    ///     });
    /// });
    /// runtime.flush()?;
    /// assert_eq!(received.try_recv().ok(), Some(8));
    /// # Ok::<(), atomos_view::Error>(())
    /// ```
    pub fn state(&mut self) -> &S {
        self.record(Source::State);
        self.state
    }

    /// The value of a signal, or of the signal a binding holds; a kept
    /// effect then depends on it.
    ///
    /// # Errors
    ///
    /// [`Error::Freed`] where the signal was freed, [`Error::ForeignSignal`]
    /// where another runtime made it.
    ///
    /// ```
    /// use std::sync::mpsc;
    ///
    /// use atomos_view::Runtime;
    ///
    /// let (sender, received) = mpsc::channel();
    /// let mut runtime = Runtime::new(|signals| signals.add(String::from("notes.txt")));
    /// runtime.handle(|name| {
    ///     let signal = **name;
    ///     name.effect(move |effect| {
    ///         sender.send(effect.read(signal)?.clone()).unwrap_or_default();
    ///         Ok(())
    ///     });
    /// });
    /// runtime.flush()?;
    /// assert_eq!(received.try_recv().ok(), Some(String::from("notes.txt")));
    /// # Ok::<(), atomos_view::Error>(())
    /// ```
    pub fn read<T: 'static>(&mut self, readable: impl Readable<T>) -> Result<&T, Error> {
        let signal = signal_of(readable);
        self.record(signal.source());
        self.signals.get(signal)
    }

    /// The value of `signal`, to be changed: it is marked written, and what
    /// read it runs again within the flush.
    ///
    /// # Errors
    ///
    /// A refusal of the signal, as [`Self::read`].
    ///
    /// ```
    /// use atomos_view::Runtime;
    ///
    /// let mut runtime = Runtime::new(|signals| signals.add(0_u32));
    /// runtime.handle(|count| {
    ///     let signal = **count;
    ///     count.effect(move |effect| {
    ///         *effect.write(signal)? += 1;
    ///         Ok(())
    ///     });
    /// });
    /// runtime.flush()?;
    /// assert_eq!(*runtime.read(*runtime.state())?, 1);
    /// # Ok::<(), atomos_view::Error>(())
    /// ```
    pub fn write<T: 'static>(&mut self, signal: Signal<T>) -> Result<&mut T, Error> {
        let value = self.signals.get_mut(signal)?;
        self.written.mark(signal.source());
        Ok(value)
    }

    /// Writes `value` through `binding`, as a handler does
    /// ([`crate::WriteContext::set`]).
    ///
    /// # Errors
    ///
    /// [`Error::Locked`] where the binding is locked; a refusal of its
    /// signals, as [`Self::read`].
    ///
    /// ```
    /// use atomos_view::{Binding, Runtime};
    ///
    /// let mut runtime = Runtime::new(|signals| Binding::new(signals.add(false)));
    /// runtime.handle(|binding| {
    ///     let bound = **binding;
    ///     binding.effect(move |effect| effect.set(bound, true));
    /// });
    /// runtime.flush()?;
    /// assert!(*runtime.read(*runtime.state())?);
    /// # Ok::<(), atomos_view::Error>(())
    /// ```
    pub fn set<T: 'static>(&mut self, binding: Binding<T>, value: T) -> Result<(), Error> {
        set_bound(self.signals, self.written, binding, value)
    }
}

impl<S: 'static> fmt::Debug for EffectContext<'_, S> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("EffectContext")
            .field("signals", &*self.signals)
            .field("written", &*self.written)
            .field("kept", &self.reads.is_some())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use std::any::TypeId;
    use std::panic::Location;
    use std::rc::Rc;

    use super::{EffectContext, EffectSlot};
    use crate::binding::Binding;
    use crate::signal::{Signals, Source};
    use crate::write::Written;

    /// Verifies: R4.3. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_kept_effect_records_each_read_once_and_a_one_off_effect_records_none_but_its_writes() {
        let mut signals = Signals::new();
        let count = signals.add(1_u32);
        let mut written = Written::default();
        let mut reads = Vec::new();
        let mut context = EffectContext::new(&7_u8, &mut signals, &mut written, Some(&mut reads));
        assert_eq!((*context.state(), *context.state()), (7, 7));
        assert_eq!(context.read(count).copied(), Ok(1));
        assert_eq!(context.read(count).copied(), Ok(1));
        assert!(format!("{context:?}").contains("kept: true"));
        *context.write(count).expect("the count lives") = 2;
        assert_eq!(reads, [Source::State, count.source()]);
        assert_eq!(written.sources(), [count.source()]);
        let mut written = Written::default();
        let mut context = EffectContext::new(&7_u8, &mut signals, &mut written, None);
        assert_eq!(context.read(count).copied(), Ok(2));
        assert_eq!(context.set(Binding::new(count), 3), Ok(()));
        assert_eq!(context.read(count).copied(), Ok(3));
        assert!(format!("{context:?}").contains("kept: false"));
        assert_eq!(written.sources(), [count.source()]);
    }

    /// Verifies: R4.3. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_renewed_effect_place_runs_its_newest_closure_and_holds_the_type_it_was_made_with() {
        let slot: EffectSlot<u8> = EffectSlot::new(
            Location::caller(),
            TypeId::of::<u8>(),
            Rc::new(|_: &mut EffectContext<'_, u8>| Ok(())),
        );
        assert!(slot.holds(TypeId::of::<u8>()) && !slot.holds(TypeId::of::<u16>()));
        let mut signals = Signals::new();
        let slot = Rc::new(slot);
        signals.begin();
        slot.renew(
            Rc::new(|_: &mut EffectContext<'_, u8>| {
                Err(crate::error::Error::ForeignSignal { value: "u8" })
            }),
            &signals,
        );
        slot.enter(Some(3), &signals);
        assert_eq!(slot.entry(), Some(3));
        let mut written = Written::default();
        assert!(
            (slot.closure())(&mut EffectContext::new(
                &0,
                &mut signals,
                &mut written,
                None
            ))
            .is_err()
        );
        // A round rolled back holds the closure and the entry before it.
        signals.roll_back();
        assert_eq!(slot.entry(), None);
        let mut written = Written::default();
        assert!(
            (slot.closure())(&mut EffectContext::new(
                &0,
                &mut signals,
                &mut written,
                None
            ))
            .is_ok()
        );
        slot.renew(
            Rc::new(|_: &mut EffectContext<'_, u8>| {
                Err(crate::error::Error::ForeignSignal { value: "u8" })
            }),
            &signals,
        );
        let mut written = Written::default();
        let closure = slot.closure();
        assert!(
            closure(&mut EffectContext::new(
                &0,
                &mut signals,
                &mut written,
                None
            ))
            .is_err()
        );
        assert!(format!("{slot:?}").starts_with("EffectSlot { at: "));
    }
}
