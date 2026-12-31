// SPDX-License-Identifier: Apache-2.0

//! Follows `calloop`: `src/sources/timer.rs`; its deadline kept in atomos's
//! one store of deadlines, `Deadlines`, read on the loop's clock, and
//! counted on the clock the timer chose.
//!
//! A deadline as a source: kept in the loop's own store of deadlines rather
//! than the kernel's, so that a timer costs no descriptor and no system
//! call, and the next deadline shortens the loop's wait. Its deadline is
//! reckoned on the loop's clock, which a test moves.
//!
//! A timer counts on one of the kernel's clocks of elapsed time
//! ([`TimerClock`]): the monotonic clock, the time the machine is awake,
//! unless it says another; the boot clock, which counts the time the
//! machine was suspended too -- a wait that must run out across a suspend,
//! a battery's next look --; or the boot clock's alarm, which also wakes the
//! machine from a suspend at its deadline. Or it waits for a moment of the
//! wall clock ([`TimerClock::Realtime`]), a date: due once the clock reads
//! it, and told whenever the clock is set while it waits, as its moment may
//! then have come or gone. The loop keeps one store of deadlines a clock,
//! and ends its wait by one timer descriptor a clock, made as the first
//! timer of that clock is registered (decision 0149 §4, as amended
//! 2026-12-31).

use std::cell::{Cell, RefCell};
use std::convert::Infallible;
use std::rc::Rc;
use std::time::{Duration, Instant, SystemTime};

use atomos_monotonic::Now;
use atomos_syscall_process::Errno;

use crate::deadlines::{DeadlineKey, Deadlines};
use crate::token::{Token, TokenFactory};
use crate::{Error, EventSource, Poll, PostAction, Readiness};

/// The kernel's clock a timer counts on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum TimerClock {
    /// `CLOCK_MONOTONIC`, the clock of [`Instant`]: the time the machine is
    /// awake, a suspend left out.
    #[default]
    Monotonic,
    /// `CLOCK_BOOTTIME`: the time since the machine booted, the time it was
    /// suspended included, so that a deadline passed in a suspend is due as
    /// the machine wakes.
    Boottime,
    /// `CLOCK_BOOTTIME_ALARM`: the boot clock, whose deadline also wakes
    /// the machine from a suspend -- which the kernel grants a process that
    /// holds `CAP_WAKE_ALARM` alone, and refuses the timer of any other as
    /// it is registered (`EPERM`, `timerfd_create(2)`).
    BoottimeAlarm,
    /// `CLOCK_REALTIME`, the clock of [`SystemTime`]: the wall clock, a
    /// date, which is set -- by the time service, by hand -- as no clock of
    /// elapsed time is. Its descriptor is armed for the moment itself
    /// (`TFD_TIMER_ABSTIME`), so that a clock set forward past it brings it
    /// due at once, and cancelled as the clock is set
    /// (`TFD_TIMER_CANCEL_ON_SET`): every timer of it is then told, with
    /// the wall clock's now rather than its moment, for its owner to ask
    /// again what it waits for.
    Realtime,
}

/// A moment of one of the timers' clocks: what a timer is due at, and
/// what it is told it fired for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Moment {
    /// A moment of the monotonic clock, as [`Instant`] reads it.
    Monotonic(Instant),
    /// A moment of the boot clock: its time since the machine booted, as
    /// `atomos_monotonic::Now::boot` reads it.
    Boottime(Duration),
    /// A moment of the boot clock, which wakes the machine where it
    /// sleeps: its time since the machine booted.
    BoottimeAlarm(Duration),
    /// A moment of the wall clock, a date. A timer is told one before its
    /// own moment where the clock was set while it waited.
    Realtime(SystemTime),
}

impl Moment {
    /// The clock it is a moment of.
    #[must_use]
    pub const fn clock(self) -> TimerClock {
        match self {
            Self::Monotonic(_) => TimerClock::Monotonic,
            Self::Boottime(_) => TimerClock::Boottime,
            Self::BoottimeAlarm(_) => TimerClock::BoottimeAlarm,
            Self::Realtime(_) => TimerClock::Realtime,
        }
    }

    /// The moment `length` later on the same clock: none past what the
    /// clock's moments hold.
    #[must_use]
    pub fn after(self, length: Duration) -> Option<Self> {
        match self {
            Self::Monotonic(at) => at.checked_add(length).map(Self::Monotonic),
            Self::Boottime(at) => at.checked_add(length).map(Self::Boottime),
            Self::BoottimeAlarm(at) => at.checked_add(length).map(Self::BoottimeAlarm),
            Self::Realtime(at) => at.checked_add(length).map(Self::Realtime),
        }
    }
}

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
    /// This long after it is first registered, on its clock.
    After(TimerClock, Duration),
    /// At this moment of its clock.
    At(Moment),
    /// Never: its deadline is beyond what a moment of its clock holds.
    Never,
}

/// A registered timer's entry in the loop's deadlines.
#[derive(Debug)]
struct Registration {
    token: Token,
    timers: Rc<Timers>,
    /// Its entry, in its clock's store.
    key: DeadlineKey,
    clock: TimerClock,
}

/// The timers of one loop: their deadlines, each with its timer's token,
/// a store of each clock's, and the clock they are reckoned on.
#[derive(Debug)]
pub(crate) struct Timers {
    deadlines: RefCell<Deadlines<Token>>,
    /// The boot clock's deadlines, and its alarm's.
    boot: [RefCell<Deadlines<Token, Duration>>; 2],
    /// The boot clock as the last wait read it, which took the timers of
    /// the boot clocks due: what such a timer fires again from.
    boot_read: Cell<Option<Duration>>,
    /// The wall clock's deadlines.
    wall: RefCell<Deadlines<Token, SystemTime>>,
    /// The timers of the wall clock told that it was set, taken out of
    /// `wall` by the wait that saw it, until each has fired with the
    /// clock's now.
    wall_set: RefCell<Vec<Token>>,
    clock: Box<dyn Now>,
}

impl Timers {
    /// No timer yet, on `clock`.
    pub(crate) fn new(clock: Box<dyn Now>) -> Self {
        Self {
            deadlines: RefCell::new(Deadlines::new()),
            boot: [
                RefCell::new(Deadlines::new()),
                RefCell::new(Deadlines::new()),
            ],
            boot_read: Cell::new(None),
            wall: RefCell::new(Deadlines::new()),
            wall_set: RefCell::new(Vec::new()),
            clock,
        }
    }

    /// The loop's clock now.
    pub(crate) fn now(&self) -> Instant {
        self.clock.now()
    }

    /// The loop's boot clock now: its time since the machine booted.
    pub(crate) fn boot(&self) -> Result<Duration, Errno> {
        self.clock.boot()
    }

    /// `now`, the boot clock as a wait read it to take the timers due.
    pub(crate) fn read_boot(&self, now: Duration) {
        self.boot_read.set(Some(now));
    }

    /// The moment a timer that fired for `fired` fires again from, on its
    /// clock: the monotonic clock now; a boot clock as the wait that took
    /// the timer read it -- the kernel asked no more in a dispatch, so that
    /// firing again never fails --, and never before `fired`; the wall
    /// clock now, which a read never fails.
    fn again_from(&self, fired: Moment) -> Moment {
        let read = |fired: Duration| self.boot_read.get().map_or(fired, |read| read.max(fired));
        match fired {
            Moment::Monotonic(_) => Moment::Monotonic(self.now()),
            Moment::Boottime(at) => Moment::Boottime(read(at)),
            Moment::BoottimeAlarm(at) => Moment::BoottimeAlarm(read(at)),
            Moment::Realtime(_) => Moment::Realtime(SystemTime::now()),
        }
    }

    /// The deadlines of the timers of the monotonic clock registered.
    pub(crate) fn deadlines(&self) -> &RefCell<Deadlines<Token>> {
        &self.deadlines
    }

    /// The deadlines of the timers of a boot clock registered: the boot
    /// clock's, or its alarm's where `alarm`.
    pub(crate) fn boot_deadlines(&self, alarm: bool) -> &RefCell<Deadlines<Token, Duration>> {
        &self.boot[usize::from(alarm)]
    }

    /// The deadlines of the timers of the wall clock registered.
    pub(crate) fn wall_deadlines(&self) -> &RefCell<Deadlines<Token, SystemTime>> {
        &self.wall
    }

    /// The tokens of the wall clock's timers taken as the clock was set:
    /// each fires with the clock's now.
    pub(crate) fn wall_set(&self, tokens: &[Token]) {
        self.wall_set.borrow_mut().extend_from_slice(tokens);
    }

    /// Whether `token`'s timer fires as the wall clock was set, rather than
    /// at its moment: told once.
    fn told_set(&self, token: Token) -> bool {
        let mut set = self.wall_set.borrow_mut();
        let told = set.iter().position(|each| *each == token);
        told.map(|at| set.swap_remove(at)).is_some()
    }

    /// `clock` now, as a moment of it.
    fn now_of(&self, clock: TimerClock) -> Result<Moment, Errno> {
        Ok(match clock {
            TimerClock::Monotonic => Moment::Monotonic(self.now()),
            TimerClock::Boottime => Moment::Boottime(self.boot()?),
            TimerClock::BoottimeAlarm => Moment::BoottimeAlarm(self.boot()?),
            TimerClock::Realtime => Moment::Realtime(SystemTime::now()),
        })
    }

    /// `token` kept until `moment`, in its clock's store.
    fn insert(&self, moment: Moment, token: Token) -> DeadlineKey {
        match moment {
            Moment::Monotonic(at) => self.deadlines.borrow_mut().insert(at, token),
            Moment::Boottime(at) => self.boot_deadlines(false).borrow_mut().insert(at, token),
            Moment::BoottimeAlarm(at) => self.boot_deadlines(true).borrow_mut().insert(at, token),
            Moment::Realtime(at) => self.wall.borrow_mut().insert(at, token),
        }
    }

    /// The entry of `key` taken out of `clock`'s store.
    fn cancel(&self, clock: TimerClock, key: DeadlineKey) {
        match clock {
            TimerClock::Monotonic => self.deadlines.borrow_mut().cancel(key),
            TimerClock::Boottime => self.boot_deadlines(false).borrow_mut().cancel(key),
            TimerClock::BoottimeAlarm => self.boot_deadlines(true).borrow_mut().cancel(key),
            TimerClock::Realtime => self.wall.borrow_mut().cancel(key),
        };
    }
}

/// What a timer does once its callback has run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimeoutAction {
    /// It fires no more: it leaves the loop.
    Drop,
    /// It fires again, this long after now, on its clock: on a boot clock,
    /// after that clock as the wait before the dispatch read it.
    ToDuration(Duration),
    /// It fires again at this moment of its own clock -- at once, where it
    /// is past --: a grid of deadlines kept without the drift of the time
    /// between the callback's reading of now and the loop's, and, on the
    /// wall clock, a date that stays the same date however the clock is set
    /// before it. The one way to name a moment to fire again at: a moment
    /// of another clock -- a monotonic instant for a timer of the boot or
    /// the wall clock, which would bring it due at the wrong time after a
    /// suspend or a set of the clock -- is refused, and the timer fires no
    /// more, as one whose moment is past what its clock holds.
    ToMoment(Moment),
}

impl Timer {
    /// A timer that fires `duration` after it is registered -- inserted
    /// into a loop --, on that loop's monotonic clock.
    #[must_use]
    pub fn from_duration(duration: Duration) -> Self {
        Self::on(TimerClock::Monotonic, duration)
    }

    /// A timer that fires `duration` after it is registered, counted on
    /// `clock`: on the boot clock, a suspend in between counts.
    #[must_use]
    pub fn on(clock: TimerClock, duration: Duration) -> Self {
        Self {
            due: Due::After(clock, duration),
            registration: None,
        }
    }

    /// A timer that fires at `moment` of its clock: at once where the clock
    /// is past it as the timer is registered.
    #[must_use]
    pub fn at(moment: Moment) -> Self {
        Self {
            due: Due::At(moment),
            registration: None,
        }
    }
}

impl EventSource for Timer {
    /// The deadline it fired for, which may be earlier than now.
    type Event = Moment;
    type Ret = TimeoutAction;
    /// A timer never fails as it fires.
    type Error = Infallible;

    fn process_events<F>(
        &mut self,
        _readiness: Readiness,
        token: Token,
        mut callback: F,
    ) -> Result<PostAction, Infallible>
    where
        F: FnMut(Moment) -> TimeoutAction,
    {
        let (Some(registration), Due::At(deadline)) = (&mut self.registration, self.due) else {
            return Ok(PostAction::Continue);
        };
        if registration.token != token {
            return Ok(PostAction::Continue);
        }
        // A timer of the wall clock taken as the clock was set is told the
        // clock's now, before its moment or past it, for its owner to ask
        // again.
        let told =
            if registration.clock == TimerClock::Realtime && registration.timers.told_set(token) {
                Moment::Realtime(SystemTime::now())
            } else {
                deadline
            };
        let next = match callback(told) {
            TimeoutAction::Drop => return Ok(PostAction::Remove),
            TimeoutAction::ToMoment(next) if next.clock() == registration.clock => next,
            TimeoutAction::ToMoment(_) => {
                // A moment of another clock -- a monotonic instant for a
                // timer of the boot or the wall clock -- would bring it due
                // at the wrong time after a suspend or a set of the clock:
                // refused, it fires no more.
                self.due = Due::Never;
                return Ok(PostAction::Remove);
            }
            TimeoutAction::ToDuration(duration) => {
                let now = registration.timers.again_from(deadline);
                let Some(next) = now.after(duration) else {
                    // Beyond what a moment holds: it would never fire.
                    self.due = Due::Never;
                    return Ok(PostAction::Remove);
                };
                next
            }
        };
        // In place of any entry it still has, as one registered again
        // between its deadline's passing and its firing has.
        registration
            .timers
            .cancel(registration.clock, registration.key);
        registration.key = registration.timers.insert(next, registration.token);
        self.due = Due::At(next);
        Ok(PostAction::Continue)
    }

    /// Registered again, it leaves its earlier entry first, so that it
    /// fires once for its deadline however often it is registered; its
    /// deadline is reckoned at its first registration, and kept. The first
    /// timer of a boot clock has the loop make that clock's timer
    /// descriptor.
    fn register(&mut self, poll: &mut Poll, tokens: &mut TokenFactory) -> Result<(), Error> {
        self.leave();
        let clock = match self.due {
            Due::After(clock, _) => clock,
            Due::At(moment) => moment.clock(),
            Due::Never => return Ok(()),
        };
        poll.counts_on(clock)?;
        let timers = poll.timers();
        if let Due::After(clock, duration) = self.due {
            let now = timers
                .now_of(clock)
                .map_err(Error::kernel("clock_gettime"))?;
            self.due = now.after(duration).map_or(Due::Never, Due::At);
        }
        let Due::At(deadline) = self.due else {
            return Ok(());
        };
        let token = tokens.token()?;
        let key = timers.insert(deadline, token);
        self.registration = Some(Registration {
            token,
            timers: Rc::clone(timers),
            key,
            clock,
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
                .cancel(registration.clock, registration.key);
            // Nor told a clock set it no longer waits through.
            registration.timers.told_set(registration.token);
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
    use std::time::{Duration, SystemTime};

    use atomos_monotonic::{Moved, Now as _};
    use atomos_testkit::timeout::Timeout;

    use super::{Due, Moment, TimeoutAction, Timer, TimerClock, Timers};
    use crate::token::Token;
    use crate::{EventSource as _, Poll, PostAction, Readiness, TokenFactory};

    /// The tokens of the registration of place `slot`.
    fn tokens(slot: u32) -> TokenFactory {
        TokenFactory::new(Token::first(slot, 0).registration())
    }

    /// Verifies: decision 0149 §4 as amended 2026-12-31 (one timer on a
    /// chosen clock: a set of the wall clock told to each of its timers,
    /// the clock-set event its owner's). Technique: state transition --
    /// two timers of the wall clock waiting, the clock set, each told once
    /// and asked again or dropped. Oracle: specification,
    /// `timerfd_create(2)`: a timer armed with `TFD_TIMER_CANCEL_ON_SET`
    /// is cancelled whenever the clock is set, its moment then come or
    /// not, which its read says as `ECANCELED`.
    #[test]
    fn a_set_of_the_wall_clock_is_told_to_each_of_its_timers_with_the_clock_s_now() {
        let (mut poll, _clock) = on_a_moved_clock();
        let ahead = SystemTime::now() + Timeout::Answer.duration();
        let mut first = Timer::at(Moment::Realtime(ahead));
        let mut second = Timer::at(Moment::Realtime(ahead + Duration::from_secs(1)));
        first
            .register(&mut poll, &mut tokens(1))
            .expect("registered");
        second
            .register(&mut poll, &mut tokens(2))
            .expect("registered");
        let tokens_of = |ready: &[(Token, Readiness)]| -> Vec<Token> {
            ready.iter().map(|(token, _)| *token).collect()
        };
        let mut ready = Vec::new();
        poll.wait(Some(Duration::ZERO), &mut ready).expect("waited");
        assert_eq!(tokens_of(&ready), []);
        // The clock set: both told at the next wait, before their moments.
        poll.wall_clock_set();
        poll.wait(Some(Duration::ZERO), &mut ready).expect("waited");
        let (one, two) = (Token::first(1, 0), Token::first(2, 0));
        assert_eq!(tokens_of(&ready), [one, two]);
        let before = SystemTime::now();
        let mut told = None;
        let fired = first.process_events(Readiness::EMPTY, one, |moment| {
            told = Some(moment);
            TimeoutAction::ToDuration(Duration::from_secs(60))
        });
        assert_eq!(fired.ok(), Some(PostAction::Continue));
        let Some(Moment::Realtime(now)) = told else {
            panic!("told a moment of the wall clock: {told:?}");
        };
        assert!(now >= before && now < ahead, "{now:?}");
        let fired = second.process_events(Readiness::EMPTY, two, |_| TimeoutAction::Drop);
        assert_eq!(fired.ok(), Some(PostAction::Remove));
        // Told once: the first waits again, a minute after its now, and
        // the next wait tells nothing.
        poll.wait(Some(Duration::ZERO), &mut ready).expect("waited");
        assert_eq!(tokens_of(&ready), []);
        assert_eq!(poll.timers().wall_deadlines().borrow().len(), 1);
        let Due::At(Moment::Realtime(again)) = first.due else {
            panic!("due again on the wall clock: {:?}", first.due);
        };
        assert!(again >= now + Duration::from_secs(60), "{again:?}");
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
        assert_eq!(timer.due, Due::At(Moment::Monotonic(deadline)));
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
        assert_eq!(told, Some(Moment::Monotonic(deadline)));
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

    /// Verifies: decision 0149 §4 as amended 2026-12-31 (one form of a
    /// moment to fire again at). Technique: state-transition. Oracle:
    /// specification.
    ///
    /// A timer told a moment of its clock fires again at that moment,
    /// however much later than it the loop's clock is read: its deadlines
    /// keep their grid.
    #[test]
    fn a_timer_told_a_moment_is_kept_for_that_moment() {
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
            TimeoutAction::ToMoment(Moment::Monotonic(next))
        });
        assert_eq!(fired.ok(), Some(PostAction::Continue));
        assert_eq!(timer.due, Due::At(Moment::Monotonic(next)));
        assert_eq!(
            poll.timers().deadlines().borrow().next_deadline(),
            Some(next)
        );
    }

    /// Verifies: decision 0149 §4 as amended 2026-12-31 (one form of a
    /// moment to fire again at, a moment of the timer's own clock: the
    /// coordinator's ruling coretech-r143 A143-1). Technique:
    /// state-transition -- a timer of the wall clock re-armed at a date,
    /// the loop's monotonic clock moved far past it, the wall clock set,
    /// the timer re-armed at the date the set clock reads, then handed a
    /// monotonic instant. Oracle: specification: a date is due once the
    /// wall clock reads it, whatever the monotonic clock did meanwhile
    /// (`timerfd_create(2)`, `TFD_TIMER_ABSTIME`).
    ///
    /// Kept as a monotonic instant -- the arm the ruling refuses --, the
    /// date would be in the monotonic store, due as the moved clock passes
    /// it and never as the wall clock reads it: the first empty wait, the
    /// wall store's deadline and the wait that tells the date would each
    /// fail, and the instant handed last would be kept.
    #[test]
    fn a_wall_clock_timer_re_armed_at_a_moment_fires_at_that_wall_time_after_the_clock_is_set() {
        let (mut poll, clock) = on_a_moved_clock();
        let far = Timeout::Answer.duration();
        let mut timer = Timer::at(Moment::Realtime(SystemTime::now() + far));
        timer
            .register(&mut poll, &mut tokens(1))
            .expect("registered");
        let ours = Token::first(1, 0);
        let mut ready = Vec::new();
        // Re-armed at a date ahead, as the clock was set once.
        poll.wall_clock_set();
        poll.wait(Some(Duration::ZERO), &mut ready).expect("waited");
        assert_eq!(ready, [(ours, Readiness::EMPTY)]);
        let date = SystemTime::now() + far;
        let fired = timer.process_events(Readiness::EMPTY, ours, |_| {
            TimeoutAction::ToMoment(Moment::Realtime(date))
        });
        assert_eq!(fired.ok(), Some(PostAction::Continue));
        assert_eq!(timer.due, Due::At(Moment::Realtime(date)));
        assert_eq!(
            poll.timers().wall_deadlines().borrow().next_deadline(),
            Some(date)
        );
        assert!(poll.timers().deadlines().borrow().is_empty());
        // The loop's monotonic clock far past the date's distance: the
        // wall clock does not read the date yet, and nothing is due.
        clock.advance(far * 2);
        poll.wait(Some(Duration::ZERO), &mut ready).expect("waited");
        assert_eq!(ready, []);
        // The clock set: told with its now, and re-armed at that date of
        // the set clock, which the next wait finds the clock reading.
        poll.wall_clock_set();
        poll.wait(Some(Duration::ZERO), &mut ready).expect("waited");
        assert_eq!(ready, [(ours, Readiness::EMPTY)]);
        let mut set = None;
        let fired = timer.process_events(Readiness::EMPTY, ours, |told| {
            set = Some(told);
            TimeoutAction::ToMoment(told)
        });
        assert_eq!(fired.ok(), Some(PostAction::Continue));
        let Some(Moment::Realtime(now)) = set else {
            panic!("told a moment of the wall clock: {set:?}");
        };
        assert!(now < date, "told the set clock's now: {now:?}");
        poll.wait(Some(Duration::ZERO), &mut ready).expect("waited");
        assert_eq!(ready, [(ours, Readiness::EMPTY)]);
        let mut told = None;
        let fired = timer.process_events(Readiness::EMPTY, ours, |fired_for| {
            told = Some(fired_for);
            // A monotonic instant for a timer of the wall clock: refused.
            TimeoutAction::ToMoment(Moment::Monotonic(clock.now() + far))
        });
        assert_eq!(told, Some(Moment::Realtime(now)));
        assert_eq!(fired.ok(), Some(PostAction::Remove));
        assert_eq!(timer.due, Due::Never);
        assert!(poll.timers().deadlines().borrow().is_empty());
        assert!(poll.timers().wall_deadlines().borrow().is_empty());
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

    /// Verifies: decision 0149 §4 as amended 2026-12-31 (a timer counts on
    /// the clock it chose). Technique: state-transition. Oracle:
    /// specification.
    ///
    /// A timer of the boot clock is kept in that clock's store, reckoned on
    /// the boot clock, and fires again from its now -- a suspend between
    /// counted --; the first such timer has the loop make the clock's
    /// descriptor, once; one at a moment of a clock is kept at it.
    #[test]
    fn a_timer_of_the_boot_clock_is_kept_and_reckoned_on_that_clock() {
        let (mut poll, clock) = on_a_moved_clock();
        clock.suspend(Duration::from_secs(7));
        let boot = clock.boot().expect("a moved clock");
        let mut timer = Timer::on(TimerClock::Boottime, Duration::from_secs(5));
        timer
            .register(&mut poll, &mut tokens(1))
            .expect("registered");
        let deadline = boot + Duration::from_secs(5);
        assert_eq!(timer.due, Due::At(Moment::Boottime(deadline)));
        let timers = Rc::clone(poll.timers());
        assert!(timers.deadlines().borrow().is_empty());
        let boots = timers.boot_deadlines(false);
        assert_eq!(boots.borrow().next_deadline(), Some(deadline));
        assert!(timers.boot_deadlines(true).borrow().is_empty());
        // The boot clock's descriptor made, not yet armed: no wait yet.
        assert_eq!(poll.boot_descriptors(), [(true, false), (false, false)]);
        // Due, taken by a wait that read the boot clock a suspend moved on
        // alone, and fired again a minute after that read.
        let ours = Token::first(1, 0);
        assert_eq!(
            boots.borrow_mut().take_due(deadline),
            Some((deadline, ours))
        );
        clock.suspend(Duration::from_secs(60));
        timers.read_boot(clock.boot().expect("a moved clock"));
        let fired = timer.process_events(Readiness::EMPTY, ours, |fired_for| {
            assert_eq!(fired_for, Moment::Boottime(deadline));
            TimeoutAction::ToDuration(Duration::from_secs(60))
        });
        assert_eq!(fired.ok(), Some(PostAction::Continue));
        let again = clock.boot().expect("a moved clock") + Duration::from_secs(60);
        assert_eq!(boots.borrow().next_deadline(), Some(again));
        assert_eq!(timer.due, Due::At(Moment::Boottime(again)));
        // A second timer of the clock, at a moment of it: kept at that
        // moment, by the descriptor made already.
        let mut at = Timer::at(Moment::Boottime(boot));
        at.register(&mut poll, &mut tokens(2)).expect("registered");
        assert_eq!(boots.borrow().len(), 2);
        assert_eq!(boots.borrow().next_deadline(), Some(boot));
        drop(at);
        timer.unregister(&mut poll).expect("out");
        assert!(boots.borrow().is_empty());
    }

    /// Verifies: decision 0149 §4 as amended 2026-12-31. Technique:
    /// partition, the alarm's store beside the boot clock's. Oracle:
    /// specification.
    ///
    /// A timer of the boot clock's alarm -- registered only where the
    /// process may wake the machine, which a test's is not -- is reckoned on
    /// the boot clock, kept in the alarm's store alone, fired again from the
    /// boot clock as the last wait read it and never before the deadline it
    /// fired for, and taken out of that store.
    #[test]
    fn an_alarm_s_timer_is_kept_in_the_alarm_s_store_on_the_boot_clock() {
        let clock = Rc::new(Moved::new());
        clock.suspend(Duration::from_secs(7));
        let timers = Timers::new(Box::new(Rc::clone(&clock)));
        let boot = clock.boot().expect("a moved clock");
        assert_eq!(
            timers
                .now_of(TimerClock::BoottimeAlarm)
                .expect("a moved clock"),
            Moment::BoottimeAlarm(boot)
        );
        let deadline = boot + Duration::from_secs(5);
        let key = timers.insert(Moment::BoottimeAlarm(deadline), Token::first(1, 0));
        assert_eq!(
            timers.boot_deadlines(true).borrow().next_deadline(),
            Some(deadline)
        );
        assert!(timers.boot_deadlines(false).borrow().is_empty());
        assert!(timers.deadlines().borrow().is_empty());
        // No wait read the boot clock yet: again from the deadline itself.
        assert_eq!(
            timers.again_from(Moment::BoottimeAlarm(deadline)),
            Moment::BoottimeAlarm(deadline)
        );
        clock.suspend(Duration::from_secs(60));
        let read = clock.boot().expect("a moved clock");
        timers.read_boot(read);
        assert_eq!(
            timers.again_from(Moment::BoottimeAlarm(deadline)),
            Moment::BoottimeAlarm(read)
        );
        timers.cancel(TimerClock::BoottimeAlarm, key);
        assert!(timers.boot_deadlines(true).borrow().is_empty());
    }

    /// Verifies: decision 0149 §4 as amended 2026-12-31. Technique:
    /// boundary, a moment of each clock and one past what it holds.
    /// Oracle: specification.
    #[test]
    fn a_moment_names_its_clock_and_a_length_past_what_it_holds_is_none() {
        let boot = Duration::from_secs(9);
        let monotonic = std::time::Instant::now();
        assert_eq!(Moment::Monotonic(monotonic).clock(), TimerClock::Monotonic);
        assert_eq!(Moment::Boottime(boot).clock(), TimerClock::Boottime);
        assert_eq!(
            Moment::BoottimeAlarm(boot).clock(),
            TimerClock::BoottimeAlarm
        );
        assert_eq!(TimerClock::default(), TimerClock::Monotonic);
        let second = Duration::from_secs(1);
        assert_eq!(
            Moment::BoottimeAlarm(boot).after(second),
            Some(Moment::BoottimeAlarm(boot + second))
        );
        assert_eq!(
            Moment::Boottime(boot).after(second),
            Some(Moment::Boottime(boot + second))
        );
        assert_eq!(
            Moment::Monotonic(monotonic).after(second),
            Some(Moment::Monotonic(monotonic + second))
        );
        assert_eq!(Moment::Boottime(boot).after(Duration::MAX), None);
        assert_eq!(Moment::Monotonic(monotonic).after(Duration::MAX), None);
        // A timer whose first deadline is past what the boot clock holds
        // never fires, and is in no store.
        let (mut poll, _clock) = on_a_moved_clock();
        let mut never = Timer::on(TimerClock::Boottime, Duration::MAX);
        never
            .register(&mut poll, &mut tokens(1))
            .expect("registered");
        assert_eq!(never.due, Due::Never);
        assert!(poll.timers().boot_deadlines(false).borrow().is_empty());
        // Registered again, a timer that never fires asks for nothing.
        never
            .register(&mut poll, &mut tokens(1))
            .expect("registered");
        assert_eq!(never.due, Due::Never);
    }

    /// Verifies: decision 0149 §4 as amended 2026-12-31 (the alarm's
    /// descriptor made as its first timer registers). Technique: partition
    /// by the process's right to wake the machine -- without
    /// `CAP_WAKE_ALARM` of the first user namespace, as the tests run
    /// under a lane's user, and with it, as root on a test machine. Oracle:
    /// `timerfd_create(2)` (`EPERM` without it) and capabilities(7).
    #[test]
    fn an_alarm_is_made_as_its_timer_registers_only_with_the_right_to_wake() {
        let (mut poll, _clock) = on_a_moved_clock();
        let mut alarm = Timer::on(TimerClock::BoottimeAlarm, Duration::from_secs(1));
        let registered = alarm.register(&mut poll, &mut tokens(1));
        let right = wakes_the_machine();
        let refused = matches!(
            &registered,
            Err(crate::Error::Kernel {
                call: "timerfd_create",
                errno: atomos_syscall_process::Errno::PERM
            })
        );
        // With the right the timer registers; without it the kernel's
        // `EPERM` is its answer, and nothing else either way.
        assert_eq!((registered.is_ok(), refused), (right, !right));
        // Made and watched with the right, armed by the next wait and not
        // by registering; neither made nor armed without it.
        assert_eq!(poll.boot_descriptors()[1], (right, false));
        assert_eq!(
            poll.timers().boot_deadlines(true).borrow().len(),
            usize::from(right)
        );
        assert!(poll.timers().boot_deadlines(false).borrow().is_empty());
    }

    /// Whether this process may make an alarm clock's timer: `CAP_WAKE_ALARM`
    /// effective, in the first user namespace -- the one that maps every
    /// user as itself --, the namespace the kernel judges the alarm clocks'
    /// capability in (`timerfd_create(2)`, `capabilities(7)`).
    fn wakes_the_machine() -> bool {
        let effective = atomos_syscall::thread::capabilities()
            .expect("its capabilities")
            .effective;
        let map = std::fs::read_to_string("/proc/self/uid_map").expect("its users' map");
        let first = map.split_whitespace().collect::<Vec<_>>() == ["0", "0", "4294967295"];
        let held = effective.contains(atomos_syscall::thread::CapabilitySet::WAKE_ALARM);
        held && first
    }
}
