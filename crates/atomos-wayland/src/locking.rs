// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! A lock taken whether or not a holder panicked: the compositor's state
//! outlives a panic in one client's request (desktop-quality ST-8), so a
//! poisoned lock is a lock like any other, never a second panic that ends
//! every client. Smithay unwraps each lock it takes; this crate takes them
//! through [`locked`].

use std::sync::{Mutex, MutexGuard, PoisonError};

/// `mutex`, locked, poisoned or not.
pub(crate) fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::locked;

    #[test]
    fn a_lock_a_panic_poisoned_is_taken_all_the_same() {
        let mutex = Mutex::new(1);
        let poisoned = std::panic::catch_unwind(|| {
            let _guard = mutex.lock();
            panic!("a request's handler failed while it held the lock");
        });
        assert!(poisoned.is_err());
        assert!(mutex.is_poisoned());
        *locked(&mutex) += 1;
        assert_eq!(*locked(&mutex), 2);
    }
}
