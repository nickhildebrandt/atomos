// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/global_safety.rs`; the unused wrappers that
//! logged each borrow of a cell or a lock (`DebugRef`, `DebugRefMut`,
//! `DebugMutexGuard`) cut, and its documentation and lints by atomos's rules.
//!
//! Globals the Shell shares between its threads and its signal handler
//! without a lock: a flag and a reference to a static value, each read and
//! written with relaxed ordering.

use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicPtr, Ordering};

/// A flag shared between threads, read and written with relaxed ordering:
/// for a flag that orders nothing else, such as whether a feature is on,
/// so that no caller has to name an ordering.
#[derive(Debug, Default)]
pub struct RelaxedAtomicBool(AtomicBool);

impl RelaxedAtomicBool {
    /// A flag that holds `value`.
    #[must_use]
    pub const fn new(value: bool) -> Self {
        Self(AtomicBool::new(value))
    }

    /// The flag's value.
    pub fn load(&self) -> bool {
        self.0.load(Ordering::Relaxed)
    }

    /// Sets the flag to `value`.
    pub fn store(&self, value: bool) {
        self.0.store(value, Ordering::Relaxed);
    }

    /// Sets the flag to `value` and returns the value it held before.
    pub fn swap(&self, value: bool) -> bool {
        self.0.swap(value, Ordering::Relaxed)
    }
}

impl Clone for RelaxedAtomicBool {
    fn clone(&self) -> Self {
        Self(AtomicBool::new(self.load()))
    }
}

/// An atomic reference to a `'static` value, read and written with relaxed
/// ordering: meant for string literals.
///
/// A reference to an unsized value such as a string literal is a fat
/// pointer, which an `AtomicPtr` cannot hold, so this holds a pointer to a
/// `'static` reference to the value instead.
pub struct AtomicRef<T: ?Sized + 'static>(AtomicPtr<&'static T>);

impl<T: ?Sized> fmt::Debug for AtomicRef<T> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_tuple("AtomicRef").finish_non_exhaustive()
    }
}

impl<T: ?Sized> AtomicRef<T> {
    /// A reference that refers to `*value`.
    pub const fn new(value: &'static &'static T) -> Self {
        Self(AtomicPtr::new(std::ptr::from_ref(value).cast_mut()))
    }

    /// The value referred to.
    pub fn load(&self) -> &'static T {
        unsafe { *self.0.load(Ordering::Relaxed) }
    }

    /// Refers to `*value` from now on.
    pub fn store(&self, value: &'static &'static T) {
        self.0
            .store(std::ptr::from_ref(value).cast_mut(), Ordering::Relaxed);
    }
}
