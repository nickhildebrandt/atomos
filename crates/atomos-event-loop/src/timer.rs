// SPDX-License-Identifier: Apache-2.0
//
// From calloop 0.14.5's `sources::timer` by Elinor Berger and the calloop
// contributors, under the MIT licence (ATTRIBUTION.md); its counter wide
// enough never to wrap is atomos's own.

//! A deadline as a source: kept in the loop's own heap rather than the
//! kernel's, so that a timer costs no descriptor and no system call, and the
//! next deadline shortens the loop's wait.

use std::cell::RefCell;
use std::cmp::Ordering;
use std::collections::BinaryHeap;
use std::convert::Infallible;
use std::rc::Rc;
use std::time::{Duration, Instant};

use crate::token::{Token, TokenFactory};
use crate::{Error, EventSource, Poll, PostAction, Readiness};

/// A source that fires once its deadline is reached -- at once, where it is
/// past as the timer is registered -- and then as its callback says.
#[derive(Debug)]
pub struct Timer {
    /// When it fires; `None` where the deadline asked for is beyond what an
    /// `Instant` holds, and it never fires.
    deadline: Option<Instant>,
    /// Its place in the loop's heap, while it is registered.
    registration: Option<Registration>,
}

/// A registered timer's place in the loop's heap.
#[derive(Debug)]
struct Registration {
    token: Token,
    wheel: Rc<RefCell<TimerWheel>>,
    counter: u64,
}

/// What a timer does once its callback has run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimeoutAction {
    /// It fires no more: it leaves the loop.
    Drop,
    /// It fires again, this long after now.
    ToDuration(Duration),
}

impl Timer {
    /// A timer that fires `duration` from now.
    #[must_use]
    pub fn from_duration(duration: Duration) -> Self {
        Self {
            deadline: Instant::now().checked_add(duration),
            registration: None,
        }
    }
}

impl EventSource for Timer {
    /// The deadline it fired for, which may be earlier than now.
    type Event = Instant;
    type Ret = TimeoutAction;
    /// A timer cannot fail.
    type Error = Infallible;

    fn process_events<F>(
        &mut self,
        _readiness: Readiness,
        token: Token,
        mut callback: F,
    ) -> Result<PostAction, Infallible>
    where
        F: FnMut(Instant) -> TimeoutAction,
    {
        let (Some(registration), Some(deadline)) = (&self.registration, self.deadline) else {
            return Ok(PostAction::Continue);
        };
        if registration.token != token {
            return Ok(PostAction::Continue);
        }
        let TimeoutAction::ToDuration(duration) = callback(deadline) else {
            return Ok(PostAction::Remove);
        };
        let Some(next) = Instant::now().checked_add(duration) else {
            // Beyond what an `Instant` holds: it would never fire.
            self.deadline = None;
            return Ok(PostAction::Remove);
        };
        registration
            .wheel
            .borrow_mut()
            .reinsert(registration.counter, next, registration.token);
        self.deadline = Some(next);
        Ok(PostAction::Continue)
    }

    /// Registered again, it leaves its earlier place in the heap first, so
    /// that it fires once for its deadline however often it is registered.
    fn register(&mut self, poll: &mut Poll, tokens: &mut TokenFactory) -> Result<(), Error> {
        self.leave();
        let Some(deadline) = self.deadline else {
            return Ok(());
        };
        let token = tokens.token()?;
        let wheel = Rc::clone(poll.timers());
        let counter = wheel.borrow_mut().insert(deadline, token);
        self.registration = Some(Registration {
            token,
            wheel,
            counter,
        });
        Ok(())
    }

    fn reregister(&mut self, poll: &mut Poll, tokens: &mut TokenFactory) -> Result<(), Error> {
        self.register(poll, tokens)
    }

    fn unregister(&mut self, _poll: &mut Poll) -> Result<(), Error> {
        self.leave();
        Ok(())
    }
}

impl Timer {
    /// Out of the heap, where it is in it.
    fn leave(&mut self) {
        if let Some(registration) = self.registration.take() {
            registration.wheel.borrow_mut().cancel(registration.counter);
        }
    }
}

impl Drop for Timer {
    /// Leaves the heap, where it is still in it: a timer dropped unregistered
    /// -- with a composite source whose later part the kernel refused --
    /// would otherwise fire for a token the loop may give the next source.
    fn drop(&mut self) {
        self.leave();
    }
}

/// A registered deadline in the heap.
#[derive(Debug)]
struct Timeout {
    deadline: Instant,
    token: Token,
    /// The registration's own number, by which it is cancelled.
    counter: u64,
}

impl PartialEq for Timeout {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for Timeout {}

impl PartialOrd for Timeout {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Timeout {
    /// The earlier deadline first out of the heap, and of two equal ones
    /// the earlier registration.
    fn cmp(&self, other: &Self) -> Ordering {
        (self.deadline, self.counter)
            .cmp(&(other.deadline, other.counter))
            .reverse()
    }
}

/// The deadlines of the timers registered in one loop, earliest first.
#[derive(Debug, Default)]
pub(crate) struct TimerWheel {
    heap: BinaryHeap<Timeout>,
    /// The next registration's number: 64 bits, which no loop counts out.
    counter: u64,
}

impl TimerWheel {
    /// `deadline` kept for `token`; the registration's number.
    pub(crate) fn insert(&mut self, deadline: Instant, token: Token) -> u64 {
        let counter = self.counter;
        self.counter += 1;
        self.heap.push(Timeout {
            deadline,
            token,
            counter,
        });
        counter
    }

    /// A registration that fired, kept again with its next deadline -- in
    /// place of any entry it still has, as one registered again between its
    /// deadline's passing and its firing has.
    fn reinsert(&mut self, counter: u64, deadline: Instant, token: Token) {
        self.cancel(counter);
        self.heap.push(Timeout {
            deadline,
            token,
            counter,
        });
    }

    /// The registration numbered `counter` taken out, if it is still in.
    ///
    /// A pass over the whole heap, as `BinaryHeap` finds no entry by its
    /// number: linear in the timers registered, of which the compositor has
    /// one -- the listening socket's backoff -- so a keyed heap would cost
    /// more code than it saves time.
    fn cancel(&mut self, counter: u64) {
        self.heap.retain(|timeout| timeout.counter != counter);
    }

    /// The token of a registration whose deadline is at or before `now`,
    /// taken out; the earliest first.
    pub(crate) fn next_expired(&mut self, now: Instant) -> Option<Token> {
        self.heap.peek().filter(|timeout| timeout.deadline <= now)?;
        self.heap.pop().map(|timeout| timeout.token)
    }

    /// The earliest deadline kept.
    pub(crate) fn next_deadline(&self) -> Option<Instant> {
        self.heap.peek().map(|timeout| timeout.deadline)
    }

    /// How many deadlines are kept.
    pub(crate) fn len(&self) -> usize {
        self.heap.len()
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::{Timeout, TimeoutAction, Timer, TimerWheel};
    use crate::token::Token;
    use crate::{EventSource as _, Poll, PostAction, Readiness, TokenFactory};

    /// The tokens of the registration of place `slot`.
    fn tokens(slot: u32) -> TokenFactory {
        TokenFactory::new(Token::first(slot, 0).registration())
    }

    #[test]
    fn the_earliest_deadline_comes_out_first_and_a_cancelled_one_never() {
        let mut wheel = TimerWheel::default();
        let now = Instant::now();
        let later = now + Duration::from_secs(1);
        let first = wheel.insert(later, Token::first(1, 0));
        let second = wheel.insert(now, Token::first(2, 0));
        wheel.insert(now, Token::first(3, 0));
        assert_eq!((first, second), (0, 1));
        assert_eq!(wheel.next_deadline(), Some(now));
        wheel.cancel(second);
        assert_eq!(wheel.len(), 2);
        // Kept again while it is still in: once, at its new deadline.
        wheel.reinsert(first, later, Token::first(1, 0));
        assert_eq!(wheel.len(), 2);
        // Of two equal deadlines, the earlier registration first; one not
        // yet due stays.
        assert_eq!(wheel.next_expired(now), Some(Token::first(3, 0)));
        assert_eq!(wheel.next_expired(now), None);
        assert_eq!(wheel.next_expired(later), Some(Token::first(1, 0)));
        assert_eq!(wheel.next_deadline(), None);
    }

    #[test]
    fn two_timeouts_are_the_same_by_deadline_and_registration_alone() {
        let now = Instant::now();
        let timeout = |slot, counter| Timeout {
            deadline: now,
            token: Token::first(slot, 0),
            counter,
        };
        assert_eq!(timeout(1, 0), timeout(2, 0));
        assert_ne!(timeout(1, 0), timeout(1, 1));
        assert!(timeout(1, 0) > timeout(1, 1));
    }

    #[test]
    fn a_timer_fires_for_its_own_token_alone_and_as_its_callback_says() {
        let mut poll = Poll::new().expect("a poll");
        let mut timer = Timer::from_duration(Duration::ZERO);
        // Not registered: nothing to fire.
        let unregistered = timer.process_events(Readiness::EMPTY, Token::first(1, 0), |_| {
            TimeoutAction::Drop
        });
        assert_eq!(unregistered.ok(), Some(PostAction::Continue));
        timer
            .register(&mut poll, &mut tokens(1))
            .expect("registered");
        let ours = Token::first(1, 0);
        let fired = timer.process_events(Readiness::EMPTY, Token::first(2, 0), |_| {
            TimeoutAction::Drop
        });
        assert_eq!(fired.ok(), Some(PostAction::Continue));
        // Due: the loop takes it out of the heap before it hands it over.
        let due = poll.timers().borrow_mut().next_expired(Instant::now());
        assert_eq!(due, Some(ours));
        let again = Duration::from_secs(60);
        let fired =
            timer.process_events(Readiness::EMPTY, ours, |_| TimeoutAction::ToDuration(again));
        assert_eq!(fired.ok(), Some(PostAction::Continue));
        // Kept again for its next deadline, a minute on.
        let next = poll.timers().borrow().next_deadline().expect("kept");
        assert!(next > Instant::now() + again / 2);
        let fired = timer.process_events(Readiness::EMPTY, ours, |_| TimeoutAction::Drop);
        assert_eq!(fired.ok(), Some(PostAction::Remove));
        // Reregistered, it is kept once; unregistered, not at all.
        timer.reregister(&mut poll, &mut tokens(1)).expect("again");
        timer.reregister(&mut poll, &mut tokens(1)).expect("again");
        assert_eq!(poll.timers().borrow().len(), 1);
        timer.unregister(&mut poll).expect("out");
        timer.unregister(&mut poll).expect("out twice");
        assert_eq!(poll.timers().borrow().len(), 0);
    }

    #[test]
    fn a_timer_registered_twice_is_kept_once_and_dropped_leaves_the_heap() {
        let mut poll = Poll::new().expect("a poll");
        let mut timer = Timer::from_duration(Duration::ZERO);
        timer
            .register(&mut poll, &mut tokens(1))
            .expect("registered");
        timer
            .register(&mut poll, &mut tokens(1))
            .expect("registered again");
        assert_eq!(poll.timers().borrow().len(), 1);
        drop(timer);
        assert_eq!(poll.timers().borrow().len(), 0);
        assert_eq!(
            poll.timers().borrow_mut().next_expired(Instant::now()),
            None
        );
    }

    #[test]
    fn a_deadline_beyond_an_instant_never_fires() {
        let mut poll = Poll::new().expect("a poll");
        let mut never = Timer::from_duration(Duration::MAX);
        never
            .register(&mut poll, &mut tokens(1))
            .expect("registered");
        assert_eq!(poll.timers().borrow().len(), 0);
        let fired = never.process_events(Readiness::EMPTY, Token::first(1, 0), |_| {
            TimeoutAction::Drop
        });
        assert_eq!(fired.ok(), Some(PostAction::Continue));
        // Asked to fire again beyond an instant, it leaves the loop.
        let mut timer = Timer::from_duration(Duration::ZERO);
        timer
            .register(&mut poll, &mut tokens(2))
            .expect("registered");
        let fired = timer.process_events(Readiness::EMPTY, Token::first(2, 0), |_| {
            TimeoutAction::ToDuration(Duration::MAX)
        });
        assert_eq!(fired.ok(), Some(PostAction::Remove));
        assert_eq!(timer.deadline, None);
    }

    #[test]
    fn a_registration_without_tokens_left_is_refused() {
        let mut poll = Poll::new().expect("a poll");
        let mut exhausted = tokens(1);
        while exhausted.token().is_ok() {}
        let mut timer = Timer::from_duration(Duration::ZERO);
        assert!(timer.register(&mut poll, &mut exhausted).is_err());
    }
}
