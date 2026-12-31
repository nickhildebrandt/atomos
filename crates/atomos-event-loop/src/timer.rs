// SPDX-License-Identifier: Apache-2.0

//! Follows `calloop`: `src/sources/timer.rs`; its deadline kept in atomos's
//! one store of deadlines, `Deadlines`, and read on the loop's clock.
//!
//! A deadline as a source: kept in the loop's own store of deadlines rather
//! than the kernel's, so that a timer costs no descriptor and no system
//! call, and the next deadline shortens the loop's wait. Its deadline is
//! reckoned on the loop's clock, which a test moves.

use std::cell::RefCell;
use std::convert::Infallible;
use std::rc::Rc;
use std::time::{Duration, Instant};

use atomos_monotonic::Now;

use crate::deadlines::{DeadlineKey, Deadlines};
use crate::token::{Token, TokenFactory};
use crate::{Error, EventSource, Poll, PostAction, Readiness};

/// A source that fires once its deadline is reached -- at once, where it is
/// past as the timer is registered -- and then as its callback says.
#[derive(Debug)]
pub struct Timer {
    /// When it fires.
    due: Due,
    /// Its entry in the loop's deadlines, while it is registered.
    registration: Option<Registration>,
}

/// When a timer fires.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Due {
    /// This long after it is first registered, on the loop's clock.
    After(Duration),
    /// At this moment of the loop's clock.
    At(Instant),
    /// Never: its deadline is beyond what an `Instant` holds.
    Never,
}

/// A registered timer's entry in the loop's deadlines.
#[derive(Debug)]
struct Registration {
    token: Token,
    timers: Rc<Timers>,
    key: DeadlineKey,
}

/// The timers of one loop: their deadlines, each with its timer's token,
/// and the clock they are reckoned on.
#[derive(Debug)]
pub(crate) struct Timers {
    deadlines: RefCell<Deadlines<Token>>,
    clock: Box<dyn Now>,
}

impl Timers {
    /// No timer yet, on `clock`.
    pub(crate) fn new(clock: Box<dyn Now>) -> Self {
        Self {
            deadlines: RefCell::new(Deadlines::new()),
            clock,
        }
    }

    /// The loop's clock now.
    pub(crate) fn now(&self) -> Instant {
        self.clock.now()
    }

    /// The deadlines of the timers registered.
    pub(crate) fn deadlines(&self) -> &RefCell<Deadlines<Token>> {
        &self.deadlines
    }
}

/// What a timer does once its callback has run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimeoutAction {
    /// It fires no more: it leaves the loop.
    Drop,
    /// It fires again, this long after now.
    ToDuration(Duration),
    /// It fires again at this moment of the loop's clock -- at once, where
    /// it is past --: a grid of deadlines kept without the drift of the
    /// time between the callback's reading of now and the loop's.
    ToInstant(Instant),
}

impl Timer {
    /// A timer that fires `duration` after it is registered -- inserted
    /// into a loop --, on that loop's clock.
    #[must_use]
    pub fn from_duration(duration: Duration) -> Self {
        Self {
            due: Due::After(duration),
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
        let (Some(registration), Due::At(deadline)) = (&mut self.registration, self.due) else {
            return Ok(PostAction::Continue);
        };
        if registration.token != token {
            return Ok(PostAction::Continue);
        }
        let next = match callback(deadline) {
            TimeoutAction::Drop => return Ok(PostAction::Remove),
            TimeoutAction::ToInstant(next) => next,
            TimeoutAction::ToDuration(duration) => {
                let Some(next) = registration.timers.now().checked_add(duration) else {
                    // Beyond what an `Instant` holds: it would never fire.
                    self.due = Due::Never;
                    return Ok(PostAction::Remove);
                };
                next
            }
        };
        // In place of any entry it still has, as one registered again
        // between its deadline's passing and its firing has.
        let mut deadlines = registration.timers.deadlines.borrow_mut();
        deadlines.cancel(registration.key);
        registration.key = deadlines.insert(next, registration.token);
        self.due = Due::At(next);
        Ok(PostAction::Continue)
    }

    /// Registered again, it leaves its earlier entry first, so that it
    /// fires once for its deadline however often it is registered; its
    /// deadline is reckoned at its first registration, and kept.
    fn register(&mut self, poll: &mut Poll, tokens: &mut TokenFactory) -> Result<(), Error> {
        self.leave();
        let timers = poll.timers();
        if let Due::After(duration) = self.due {
            self.due = timers
                .now()
                .checked_add(duration)
                .map_or(Due::Never, Due::At);
        }
        let Due::At(deadline) = self.due else {
            return Ok(());
        };
        let token = tokens.token()?;
        let key = timers.deadlines.borrow_mut().insert(deadline, token);
        self.registration = Some(Registration {
            token,
            timers: Rc::clone(timers),
            key,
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
    /// Out of the loop's deadlines, where it is in them.
    fn leave(&mut self) {
        if let Some(registration) = self.registration.take() {
            registration
                .timers
                .deadlines
                .borrow_mut()
                .cancel(registration.key);
        }
    }
}

impl Drop for Timer {
    /// Leaves the loop's deadlines, where it is still in them: a timer
    /// dropped unregistered -- with a composite source whose later part the
    /// kernel refused -- would otherwise fire for a token the loop may give
    /// the next source.
    fn drop(&mut self) {
        self.leave();
    }
}

#[cfg(test)]
mod tests {
    use std::rc::Rc;
    use std::time::Duration;

    use atomos_monotonic::{Moved, Now as _};

    use super::{Due, TimeoutAction, Timer};
    use crate::token::Token;
    use crate::{EventSource as _, Poll, PostAction, Readiness, TokenFactory};

    /// The tokens of the registration of place `slot`.
    fn tokens(slot: u32) -> TokenFactory {
        TokenFactory::new(Token::first(slot, 0).registration())
    }

    /// A polling system on a clock of the test's own, and that clock.
    fn on_a_moved_clock() -> (Poll, Rc<Moved>) {
        let clock = Rc::new(Moved::new());
        let poll = Poll::on(Box::new(Rc::clone(&clock))).expect("a poll");
        (poll, clock)
    }

    /// Verifies: decision 0149 §4 (a timer fires once for its deadline).
    /// Technique: state-transition. Oracle: specification.
    ///
    /// A timer fires for its own token alone, as its callback says, its
    /// deadline reckoned on the loop's clock at its registration and its
    /// next from the clock's now.
    #[test]
    fn a_timer_fires_for_its_own_token_alone_and_as_its_callback_says() {
        let (mut poll, clock) = on_a_moved_clock();
        let mut timer = Timer::from_duration(Duration::from_secs(5));
        // Not registered: nothing to fire.
        let ours = Token::first(1, 0);
        let unregistered = timer.process_events(Readiness::EMPTY, ours, |_| TimeoutAction::Drop);
        assert_eq!(unregistered.ok(), Some(PostAction::Continue));
        // Registered a second after its making: five seconds after that.
        clock.advance(Duration::from_secs(1));
        let registered = clock.now();
        timer
            .register(&mut poll, &mut tokens(1))
            .expect("registered");
        let deadline = registered + Duration::from_secs(5);
        assert_eq!(timer.due, Due::At(deadline));
        let other = Token::first(2, 0);
        let fired = timer.process_events(Readiness::EMPTY, other, |_| TimeoutAction::Drop);
        assert_eq!(fired.ok(), Some(PostAction::Continue));
        // Due: the loop takes it out of its deadlines before it hands it
        // over.
        let due = poll.timers().deadlines().borrow_mut().take_due(deadline);
        assert_eq!(due, Some((deadline, ours)));
        clock.advance(Duration::from_secs(7));
        let again = Duration::from_secs(60);
        let mut told = None;
        let fired = timer.process_events(Readiness::EMPTY, ours, |fired_for| {
            told = Some(fired_for);
            TimeoutAction::ToDuration(again)
        });
        assert_eq!(fired.ok(), Some(PostAction::Continue));
        assert_eq!(told, Some(deadline));
        // Kept again for its next deadline, a minute after the clock's now.
        let next = clock.now() + again;
        assert_eq!(
            poll.timers().deadlines().borrow().next_deadline(),
            Some(next)
        );
        let fired = timer.process_events(Readiness::EMPTY, ours, |_| TimeoutAction::Drop);
        assert_eq!(fired.ok(), Some(PostAction::Remove));
        // Reregistered, it is kept once, at the deadline it had; it keeps
        // it; unregistered, it is not kept at all.
        timer.reregister(&mut poll, &mut tokens(1)).expect("again");
        timer.reregister(&mut poll, &mut tokens(1)).expect("again");
        assert_eq!(poll.timers().deadlines().borrow().len(), 1);
        assert_eq!(
            poll.timers().deadlines().borrow().next_deadline(),
            Some(next)
        );
        timer.unregister(&mut poll).expect("out");
        timer.unregister(&mut poll).expect("out twice");
        assert!(poll.timers().deadlines().borrow().is_empty());
    }

    /// Verifies: decision 0149 §4. Technique: state-transition. Oracle:
    /// specification.
    ///
    /// A timer told an instant fires again at that instant, however much
    /// later than it the loop's clock is read: its deadlines keep their
    /// grid.
    #[test]
    fn a_timer_told_an_instant_is_kept_for_that_instant() {
        let (mut poll, clock) = on_a_moved_clock();
        let mut timer = Timer::from_duration(Duration::ZERO);
        timer
            .register(&mut poll, &mut tokens(1))
            .expect("registered");
        let deadline = clock.now();
        let due = poll.timers().deadlines().borrow_mut().take_due(deadline);
        assert_eq!(due, Some((deadline, Token::first(1, 0))));
        let next = deadline + Duration::from_secs(60);
        // The loop reads its clock later than the callback did.
        clock.advance(Duration::from_secs(1));
        let fired = timer.process_events(Readiness::EMPTY, Token::first(1, 0), |_| {
            TimeoutAction::ToInstant(next)
        });
        assert_eq!(fired.ok(), Some(PostAction::Continue));
        assert_eq!(timer.due, Due::At(next));
        assert_eq!(
            poll.timers().deadlines().borrow().next_deadline(),
            Some(next)
        );
    }

    /// Verifies: decision 0149 §4 (a timer leaves the heap when it is
    /// dropped or registered again). Technique: state-transition. Oracle:
    /// specification.
    ///
    /// A timer registered again between its deadline's passing and its
    /// firing is kept once, at its next deadline after it fires.
    #[test]
    fn a_timer_registered_again_before_it_fires_is_kept_once_after() {
        let (mut poll, clock) = on_a_moved_clock();
        let mut timer = Timer::from_duration(Duration::ZERO);
        timer
            .register(&mut poll, &mut tokens(1))
            .expect("registered");
        let now = clock.now();
        let due = poll.timers().deadlines().borrow_mut().take_due(now);
        assert_eq!(due, Some((now, Token::first(1, 0))));
        timer
            .register(&mut poll, &mut tokens(1))
            .expect("registered again");
        let fired = timer.process_events(Readiness::EMPTY, Token::first(1, 0), |_| {
            TimeoutAction::ToDuration(Duration::from_secs(1))
        });
        assert_eq!(fired.ok(), Some(PostAction::Continue));
        let deadlines = poll.timers().deadlines();
        assert_eq!(deadlines.borrow().len(), 1);
        assert_eq!(
            deadlines.borrow().next_deadline(),
            Some(now + Duration::from_secs(1))
        );
    }

    /// Verifies: decision 0149 §4 (a timer leaves the heap when it is
    /// dropped or registered again). Technique: state-transition. Oracle:
    /// specification.
    #[test]
    fn a_timer_registered_twice_is_kept_once_and_dropped_leaves_the_deadlines() {
        let (mut poll, clock) = on_a_moved_clock();
        let mut timer = Timer::from_duration(Duration::ZERO);
        timer
            .register(&mut poll, &mut tokens(1))
            .expect("registered");
        timer
            .register(&mut poll, &mut tokens(1))
            .expect("registered again");
        assert_eq!(poll.timers().deadlines().borrow().len(), 1);
        drop(timer);
        assert!(poll.timers().deadlines().borrow().is_empty());
        assert_eq!(
            poll.timers().deadlines().borrow_mut().take_due(clock.now()),
            None
        );
    }

    /// Verifies: decision 0149 §4. Technique: boundary, a duration past what
    /// an `Instant` holds. Oracle: specification.
    #[test]
    fn a_deadline_beyond_an_instant_never_fires() {
        let (mut poll, _clock) = on_a_moved_clock();
        let mut never = Timer::from_duration(Duration::MAX);
        never
            .register(&mut poll, &mut tokens(1))
            .expect("registered");
        assert_eq!(never.due, Due::Never);
        assert!(poll.timers().deadlines().borrow().is_empty());
        let its = Token::first(1, 0);
        let fired = never.process_events(Readiness::EMPTY, its, |_| TimeoutAction::Drop);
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
        assert_eq!(timer.due, Due::Never);
    }

    /// Verifies: decision 0149 §4 ("tokens never panic"). Technique:
    /// boundary, a registration's tokens spent. Oracle: specification.
    #[test]
    fn a_registration_without_tokens_left_is_refused() {
        let (mut poll, _clock) = on_a_moved_clock();
        let mut exhausted = tokens(1);
        while exhausted.token().is_ok() {}
        let mut timer = Timer::from_duration(Duration::ZERO);
        assert!(timer.register(&mut poll, &mut exhausted).is_err());
    }
}
