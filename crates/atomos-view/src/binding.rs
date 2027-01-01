// SPDX-License-Identifier: Apache-2.0

//! Bindings (frameworks §4.2, `SwiftUI`'s `Binding`, a signal's getter and
//! setter pair in Solid): the one way a control shows and changes one
//! value it does not own. A binding is made from a signal -- the app's, one
//! a model holds, or one a component keeps -- never from a stored function
//! or a boxed closure, so two bindings are equal when they hold the same
//! signal, and a component given the same binding again is skipped.
//!
//! A binding is read as a tracked read of its signal, written by a fallible
//! write, and says whether it may be written: writable, or locked with the
//! reason a person is shown (a setting the machine's configuration fixes,
//! 05-uiapplication2's). Its write runs in a handler and is refused where it
//! is locked or its signal freed; a write made from outside -- another
//! handler setting the value -- reaches the control as a new value to show,
//! never as the person's input, since a control's input comes from its
//! events alone.

use std::borrow::Cow;
use std::fmt;

use crate::sealed;
use crate::signal::Signal;

/// Whether a bound value may be written.
///
/// ```
/// use atomos_view::Lock;
///
/// let lock = Lock::Locked { reason: "Set by the organisation".into() };
/// assert!(Lock::Writable.writable() && !lock.writable());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Lock {
    /// A person's write is taken.
    Writable,
    /// Every write is refused, for the reason a person is shown.
    Locked {
        /// Why: who holds the value, said to the person.
        reason: Cow<'static, str>,
    },
}

impl Lock {
    /// Whether a write is taken.
    ///
    /// ```
    /// use atomos_view::Lock;
    ///
    /// assert!(Lock::Writable.writable());
    /// ```
    #[must_use]
    pub fn writable(&self) -> bool {
        matches!(self, Self::Writable)
    }
}

/// One value a control shows and changes, held by whoever made the binding:
/// the app, a model, or the component that keeps it
/// ([`crate::ViewContext::binding`]).
///
/// It is `Copy`, as the signals it holds are, and equal to another that
/// holds the same signals.
///
/// ```
/// use atomos_view::{Binding, Lock, Runtime};
///
/// let runtime = Runtime::new(|signals| {
///     let volume = signals.add(7_u8);
///     let held = signals.add(Lock::Locked { reason: "Set by the organisation".into() });
///     (volume, Binding::new(volume), Binding::locked_by(volume, held))
/// });
/// let (volume, free, fixed) = *runtime.state();
/// assert_ne!(free, fixed);
/// assert_eq!(free, Binding::new(volume));
/// ```
///
/// A binding gives no signal to write: its value is written only through
/// its fallible write, which its lock refuses, so a control given a locked
/// binding cannot pass the lock by writing the signal (E0624, a private
/// method):
///
/// ```compile_fail,E0624
/// use atomos_view::{Binding, Lock, Runtime, Signal};
///
/// let runtime = Runtime::new(|signals| {
///     let held = signals.add(Lock::Locked { reason: "Set by the organisation".into() });
///     Binding::locked_by(signals.add(7_u8), held)
/// });
/// let fixed = *runtime.state();
/// let _written: Signal<u8> = fixed.value();
/// ```
///
/// The code pins the refusal to the private method: any other error fails
/// the test. Its twin, the same binding made the same way and read as a
/// tracked read, is taken:
///
/// ```
/// use atomos_view::{Binding, Lock, Runtime};
///
/// let runtime = Runtime::new(|signals| {
///     let held = signals.add(Lock::Locked { reason: "Set by the organisation".into() });
///     Binding::locked_by(signals.add(7_u8), held)
/// });
/// let fixed = *runtime.state();
/// assert_eq!(*runtime.read(fixed)?, 7);
/// # Ok::<(), atomos_view::Error>(())
/// ```
pub struct Binding<T> {
    value: Signal<T>,
    lock: Option<Signal<Lock>>,
}

impl<T> Binding<T> {
    /// A writable binding of `value`.
    ///
    /// ```
    /// use atomos_view::{Binding, Runtime};
    ///
    /// let runtime = Runtime::new(|signals| Binding::new(signals.add(true)));
    /// assert_eq!(runtime.lock(*runtime.state())?, atomos_view::Lock::Writable);
    /// # Ok::<(), atomos_view::Error>(())
    /// ```
    #[must_use]
    pub fn new(value: Signal<T>) -> Self {
        Self { value, lock: None }
    }

    /// A binding of `value`, writable or locked as `lock` holds it: a
    /// setting whose lock the machine's configuration can set or lift
    /// while the window is shown.
    ///
    /// ```
    /// use atomos_view::{Binding, Lock, Runtime};
    ///
    /// let runtime = Runtime::new(|signals| {
    ///     let locked = signals.add(Lock::Locked { reason: "Set by the organisation".into() });
    ///     Binding::locked_by(signals.add(true), locked)
    /// });
    /// assert!(!runtime.lock(*runtime.state())?.writable());
    /// # Ok::<(), atomos_view::Error>(())
    /// ```
    #[must_use]
    pub fn locked_by(value: Signal<T>, lock: Signal<Lock>) -> Self {
        Self {
            value,
            lock: Some(lock),
        }
    }

    /// The signal whose value the binding shows and changes: the crate's
    /// alone, since a write of it would pass the binding's lock. Whoever
    /// made the binding holds the signal it was made from.
    pub(crate) fn value(self) -> Signal<T> {
        self.value
    }

    /// The signal of its lock, if it has one.
    pub(crate) fn lock(self) -> Option<Signal<Lock>> {
        self.lock
    }
}

impl<T> Clone for Binding<T> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<T> Copy for Binding<T> {}

impl<T> PartialEq for Binding<T> {
    fn eq(&self, other: &Self) -> bool {
        self.value == other.value && self.lock == other.lock
    }
}

impl<T> Eq for Binding<T> {}

impl<T> fmt::Debug for Binding<T> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Binding")
            .field("value", &self.value)
            .field("lock", &self.lock)
            .finish()
    }
}

/// What a computation reads as a value it depends on: a signal, or the
/// signal a binding holds. Sealed: nothing outside the crate implements it,
/// and nothing outside it can call its method, so a binding's signal is
/// written only through the binding's fallible write.
pub trait Readable<T>: sealed::Sealed {
    /// The signal read.
    #[doc(hidden)]
    fn signal(self, token: sealed::Token) -> Signal<T>;
}

impl<T> sealed::Sealed for Signal<T> {}

impl<T> Readable<T> for Signal<T> {
    fn signal(self, _: sealed::Token) -> Signal<T> {
        self
    }
}

impl<T> sealed::Sealed for Binding<T> {}

impl<T> Readable<T> for Binding<T> {
    fn signal(self, _: sealed::Token) -> Signal<T> {
        self.value
    }
}

/// The signal `readable` reads.
pub(crate) fn signal_of<T>(readable: impl Readable<T>) -> Signal<T> {
    readable.signal(sealed::Token(()))
}

#[cfg(test)]
mod tests {
    use super::{Binding, Lock, signal_of};
    use crate::signal::Signals;

    /// Verifies: R4.3. Technique: partition. Oracle: specification.
    #[test]
    fn a_binding_is_the_same_as_another_by_the_signals_it_holds_alone() {
        let mut signals = Signals::new();
        let value = signals.add(1_u32);
        let other = signals.add(1_u32);
        let lock = signals.add(Lock::Writable);
        assert_eq!(Binding::new(value), Binding::new(value).clone());
        assert_ne!(Binding::new(value), Binding::new(other));
        assert_ne!(Binding::new(value), Binding::locked_by(value, lock));
        assert_eq!(Binding::locked_by(value, lock).lock(), Some(lock));
        assert_eq!(signal_of(Binding::new(other)), other);
        assert_eq!(signal_of(value), value);
        assert_eq!(
            format!("{:?}", Binding::locked_by(value, lock)),
            "Binding { value: Signal<u32>(0.0), lock: Some(Signal<atomos_view::binding::Lock>(2.0)) }"
        );
        let locked = Lock::Locked {
            reason: "Set by the organisation".into(),
        };
        assert!(Lock::Writable.writable() && !locked.writable());
    }
}
