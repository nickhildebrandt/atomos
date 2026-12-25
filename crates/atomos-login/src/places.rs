// SPDX-License-Identifier: Apache-2.0

//! The daemon's places, counted: the connections it serves and the PAM
//! transactions whose threads run, each bounded by a most it takes.
//!
//! A place is taken where one is free and given back when its holder ends,
//! and each one given back is said to whoever waits for the places to
//! empty: a waiter is woken by the giving back itself (a condition
//! variable beside the count), never by a look at the count after a while.
//!
//! A place is given back only by its [`Held`] going, so each is given back
//! once and only one that was taken is: nothing else can give one back,
//! and a [`Held`] is made only here and in this crate, of the places its
//! holder leads to.
//!
//! ```compile_fail,E0624
//! let places = atomos_login::places::Places::new();
//! places.give_back();
//! ```

use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

/// Places taken among a most, and the word that one was given back.
#[derive(Debug, Default)]
pub struct Places {
    /// How many are taken now.
    taken: Mutex<usize>,
    /// Told of each place given back.
    given_back: Condvar,
}

impl Places {
    /// No place taken.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            taken: Mutex::new(0),
            given_back: Condvar::new(),
        }
    }

    /// The count, held -- whatever a thread that panicked holding it left.
    fn count(&self) -> MutexGuard<'_, usize> {
        self.taken.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Takes a place where fewer than `most` are taken: whether it did.
    fn take(&self, most: usize) -> bool {
        let mut taken = self.count();
        if *taken >= most {
            return false;
        }
        *taken += 1;
        true
    }

    /// Gives a place back, and tells whoever waits. Only a [`Held`]
    /// going calls it, once for the place it took: the count is above
    /// none here.
    fn give_back(&self) {
        let mut taken = self.count();
        *taken -= 1;
        drop(taken);
        self.given_back.notify_all();
    }

    /// How many places are taken now.
    #[must_use]
    pub fn taken(&self) -> usize {
        *self.count()
    }

    /// Whether every place is given back within `within`: at once where
    /// none is taken, and otherwise as the last is given back.
    #[expect(
        clippy::disallowed_methods,
        reason = "the places given back waited for as the last is given back, within the bound the login's caller keeps"
    )]
    #[must_use]
    pub fn emptied_within(&self, within: Duration) -> bool {
        let (taken, _) = self
            .given_back
            .wait_timeout_while(self.count(), within, |taken| *taken > 0)
            .unwrap_or_else(PoisonError::into_inner);
        *taken == 0
    }
}

/// A place held among the [`Places`] its holder leads to, given back when
/// it goes, however it goes: dropped, unwound by a panic, or with a
/// closure never run.
#[derive(Debug)]
pub struct Held<H> {
    /// What holds the places, kept alive while the place is taken.
    holder: H,
    /// The places among the holder's that this one is of.
    of: fn(&H) -> &Places,
}

impl<H> Held<H> {
    /// A place among `of(&holder)`, where fewer than `most` are taken.
    #[must_use]
    pub(crate) fn take(holder: H, of: fn(&H) -> &Places, most: usize) -> Option<Self> {
        if of(&holder).take(most) {
            Some(Self { holder, of })
        } else {
            None
        }
    }

    /// What holds the places.
    #[must_use]
    pub const fn holder(&self) -> &H {
        &self.holder
    }
}

impl Held<Arc<Places>> {
    /// A place among `places` themselves, where fewer than `most` are
    /// taken.
    #[must_use]
    pub fn among(places: &Arc<Places>, most: usize) -> Option<Self> {
        Self::take(Arc::clone(places), themselves, most)
    }
}

/// Places held by themselves.
fn themselves(places: &Arc<Places>) -> &Places {
    places
}

impl<H> Drop for Held<H> {
    fn drop(&mut self) {
        (self.of)(&self.holder).give_back();
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use atomos_testkit::own_time::own_time;
    use atomos_testkit::timeout::Timeout;

    use super::{Held, Places};

    /// Verifies: REQ-LOGIN-47, REQ-LOGIN-48. Technique: boundary. Oracle: specification.
    /// No more places are taken than the most -- the most, one past it --
    /// and one given back is free again; each place goes once, by its
    /// guard.
    #[test]
    fn places_are_taken_up_to_the_most_and_free_again_once_given_back() {
        let places = Arc::new(Places::new());
        let take = || Held::among(&places, 3);
        assert_eq!(places.taken(), 0);
        let mut held = Vec::new();
        for taken in 1..=3 {
            held.push(take().expect("a free place"));
            assert_eq!(places.taken(), taken);
        }
        assert!(take().is_none(), "one past the most");
        assert_eq!(places.taken(), 3);
        assert!(std::ptr::eq(
            Arc::as_ptr(held[0].holder()),
            Arc::as_ptr(&places)
        ));
        drop(held.pop());
        assert_eq!(places.taken(), 2);
        held.push(take().expect("the place given back is free again"));
        assert_eq!(places.taken(), 3);
        drop(held);
        assert_eq!(places.taken(), 0, "each place given back once");
    }

    /// Verifies: REQ-LOGIN-47, REQ-LOGIN-48. Technique: fault-injection. Oracle: specification.
    /// A place is given back however its holder ends, a panic included:
    /// the holder's thread unwinds.
    #[test]
    fn a_place_is_given_back_by_a_panic_that_ends_its_holder() {
        let places = Arc::new(Places::new());
        let place = Held::among(&places, 1).expect("a free place");
        let ended = std::thread::spawn(move || {
            let _place = place;
            panic!("on purpose");
        })
        .join();
        assert!(ended.is_err(), "the holder panicked");
        assert_eq!(places.taken(), 0);
    }

    /// Verifies: REQ-LOGIN-48. Technique: state-transition. Oracle: observation.
    /// A waiter learns of the last place given back by its giving back,
    /// and one whose places stay taken is told so at its bound: the event
    /// both arriving and missing, judged by the waiter's answer and its own
    /// time. The order of the waiter's start and the giving back is the
    /// scheduler's: a waiter that starts after both are given back is
    /// answered at once, one that waits first is woken by the giving back --
    /// either way long before its bound on its own time (the clock less its
    /// waits for a processor), which a giving back that told nobody would
    /// spend whole.
    #[test]
    fn a_waiter_is_told_when_the_last_place_is_given_back_and_not_before() {
        let places = Arc::new(Places::new());
        assert!(places.emptied_within(Duration::ZERO), "none taken: at once");
        let first = Held::among(&places, 2).expect("a free place");
        let second = Held::among(&places, 2).expect("a free place");
        // Missing: a place still taken at the bound.
        assert!(!places.emptied_within(Duration::ZERO));
        let (telling, told) = std::sync::mpsc::channel();
        let waiter = {
            let places = Arc::clone(&places);
            std::thread::spawn(move || {
                let answered = own_time(|| places.emptied_within(Timeout::Answer.duration()));
                let _ = telling.send(answered);
            })
        };
        drop(first);
        drop(second);
        let (emptied, took) =
            atomos_testkit::waited::received(&told, Timeout::Answer).expect("the waiter's answer");
        assert!(emptied, "the waiter told of the last place given back");
        // Told by the giving back, never by its bound.
        assert!(
            took < Timeout::Answer.duration() / 2,
            "{took:?} of its own time"
        );
        waiter.join().expect("the waiter ended");
    }
}
