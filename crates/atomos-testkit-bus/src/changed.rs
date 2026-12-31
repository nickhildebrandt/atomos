// SPDX-License-Identifier: Apache-2.0

//! A change told to whoever waits for one: a stand-in's thread tells it
//! each time it has done something -- a call answered, a signal heard, a
//! word sent -- and a played journal each time it is written; a test waits
//! until what it waits for holds, looked at again as each change is told,
//! never after a pause (CONTRIBUTING.md §5d rule 44). A played systemd is
//! `atomos_journal::notify::Told`, which is waited on by itself.
//!
//! The wait has one deadline, set once for the whole wait, and says what it
//! waited for where it passes: a change that does not make it hold never
//! stretches it.

use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

/// Where changes are told, and waited for: one for everything a test
/// waits on together, each of its tellers holding a copy.
#[derive(Debug, Clone, Default)]
pub struct Changed {
    /// How many changes were told so far, and the waiters woken by each.
    told: Arc<(Mutex<u64>, Condvar)>,
}

impl Changed {
    /// None told yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// A change told: every waiter looks again.
    pub fn tell(&self) {
        let (count, woken) = &*self.told;
        *count.lock().unwrap_or_else(PoisonError::into_inner) += 1;
        woken.notify_all();
    }

    /// Waits until `done` holds, looked at now and again after each change
    /// told, within `within` -- a [`Timeout`](atomos_testkit::timeout::Timeout)'s,
    /// or a deadline under test.
    ///
    /// # Panics
    ///
    /// Where `done` does not hold by then, saying `what` was waited for and
    /// how long.
    #[track_caller]
    pub fn awaited(&self, what: &str, within: Duration, mut done: impl FnMut() -> bool) {
        let deadline = Instant::now() + within;
        let (count, woken) = &*self.told;
        // The count read before each look: a change told while `done` looks
        // is seen as one, and looked at again.
        let mut seen = *count.lock().unwrap_or_else(PoisonError::into_inner);
        while !done() {
            let left = deadline.saturating_duration_since(Instant::now());
            assert!(!left.is_zero(), "waited {within:?} in vain for {what}");
            let guard = count.lock().unwrap_or_else(PoisonError::into_inner);
            let (guard, _) = woken
                .wait_timeout_while(guard, left, |now| *now == seen)
                .unwrap_or_else(PoisonError::into_inner);
            seen = *guard;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, mpsc};
    use std::time::Duration;

    use atomos_testkit::timeout::Timeout;

    use super::Changed;

    #[test]
    fn a_wait_ends_with_the_change_that_makes_it_hold() {
        // Technique: state transition -- a teller on another thread tells
        // three changes, each looked at, and the third makes it hold.
        let changed = Changed::new();
        let made = Arc::new(AtomicUsize::new(0));
        let (go, gone) = mpsc::channel::<()>();
        let teller = std::thread::spawn({
            let (changed, made) = (changed.clone(), Arc::clone(&made));
            move || {
                for _ in 0..3 {
                    gone.recv().expect("asked for the next change");
                    made.fetch_add(1, Ordering::SeqCst);
                    changed.tell();
                }
            }
        });
        let mut looks = 0;
        changed.awaited("three changes", Timeout::Answer.duration(), || {
            looks += 1;
            let now = made.load(Ordering::SeqCst);
            if now < 3 {
                // The next change asked for only once this one was looked
                // at: each change is a look of its own.
                let _ = go.send(());
            }
            now == 3
        });
        teller.join().expect("the teller");
        assert_eq!(looks, 4, "looked at first, then once for each change");
    }

    #[test]
    fn a_wait_that_holds_already_waits_for_nothing() {
        Changed::new().awaited("nothing", Timeout::Answer.duration(), || true);
    }

    #[test]
    #[should_panic(expected = "in vain for a change never told")]
    fn a_wait_that_never_holds_says_what_it_waited_for() {
        // The deadline under test: the wait ends there, and says so.
        Changed::new().awaited("a change never told", Duration::from_millis(100), || false);
    }
}
