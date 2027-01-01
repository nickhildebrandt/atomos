// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! A moment of the wall clock as a source, woken too when the clock is set:
//! the one way a program waits for a moment of the calendar -- a deadline
//! of the day, not a length of time -- in the loop or without one.
//!
//! calloop has no timer on the wall clock. This is a timer of
//! `timerfd_create(2)` on `CLOCK_REALTIME`, armed at an absolute moment and
//! cancelled by the kernel as the clock is set (`TFD_TIMER_CANCEL_ON_SET`),
//! its source on the `Generic` source as the ping's is.

use std::cell::Cell;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::rc::Rc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use atomos_syscall::time::{
    self, Itimerspec, TimerfdClockId, TimerfdFlags, TimerfdTimerFlags, Timespec,
};
use atomos_syscall_process::Errno;

use crate::token::{Token, TokenFactory};
use crate::{Error, EventSource, Generic, Poll, PostAction, Readiness};

/// No time at all: a timer's setting of nought disarms it, and a timer of
/// one expiry repeats after nought.
const NOUGHT: Timespec = Timespec {
    tv_sec: 0,
    tv_nsec: 0,
};

/// What woke a [`WallTimer`], as its read tells it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WallWake {
    /// The wall clock reached the moment the timer was armed for, which
    /// this is -- by its running on, or by being set past it. The timer is
    /// armed for nothing from then on, until it is armed again.
    Due(SystemTime),
    /// The wall clock was set while the timer was armed: stepped by a
    /// `clock_settime(2)` or the like, forwards or backwards. The timer
    /// has armed itself again for its moment already, as the kernel
    /// cancelled it; where the clock was set to its moment or past it,
    /// [`WallWake::Due`] follows at once.
    Set,
}

/// A timer on the wall clock, `CLOCK_REALTIME`, at an absolute moment: due
/// once the clock reads the moment -- never before it, however the clock
/// is set in between -- and woken besides whenever the clock is set while
/// it is armed, so that its owner judges anew whatever it reckoned by the
/// clock (`timerfd_create(2)`, `TFD_TIMER_ABSTIME` and
/// `TFD_TIMER_CANCEL_ON_SET`).
///
/// It is usable without a loop: its descriptor ([`AsFd`]) is readable once
/// something woke it, for a program to wait on by `poll(2)` or its own
/// epoll, and [`WallTimer::read`] tells what did and clears it. In a loop,
/// [`WallTimer::source`] is the source inserted, whose callback is handed
/// each [`WallWake`]; the timer stays the owner's, armed and disarmed from
/// anywhere on the loop's thread -- from that callback too.
///
/// Armed again, or disarmed, it forgets what its earlier arming had left
/// to tell and was not read: a moment come, or the clock set.
///
/// ```
/// use std::time::SystemTime;
///
/// use atomos_event_loop::{EventLoop, PostAction, WallTimer, WallWake};
///
/// let timer = WallTimer::new()?;
/// let mut event_loop = EventLoop::<Vec<WallWake>>::new()?;
/// event_loop
///     .handle()
///     .insert_source(timer.source(), |wake, woken: &mut Vec<WallWake>| {
///         woken.push(wake);
///         PostAction::Remove
///     })?;
/// // A moment the clock has passed already: due at once.
/// let moment = SystemTime::now();
/// timer.arm(moment)?;
/// let mut woken = Vec::new();
/// event_loop.dispatch(None, &mut woken)?;
/// assert_eq!(woken, [WallWake::Due(moment)]);
/// assert_eq!(timer.moment(), None);
/// # Ok::<(), atomos_event_loop::Error>(())
/// ```
#[derive(Debug)]
pub struct WallTimer {
    shared: Rc<Shared<OwnedFd>>,
}

/// The source of a [`WallTimer`], made by [`WallTimer::source`]: its
/// callback is handed what woke the timer, and returns what the loop does
/// with the source after it. A timer woken for nothing -- disarmed, or
/// spent, as the clock is set -- calls no callback.
#[derive(Debug)]
pub struct WallTimerSource {
    timer: Generic<Rc<Shared<OwnedFd>>, Error>,
}

/// What the timer and its source share: the kernel's timer, and the moment
/// it is armed for.
#[derive(Debug)]
struct Shared<K> {
    /// The kernel's timer: a descriptor that does not block, or the tests'
    /// model of one.
    timer: K,
    /// The moment it is armed for: none while it is disarmed, and once its
    /// moment came.
    moment: Cell<Option<SystemTime>>,
}

/// What the timer asks of the kernel's: a descriptor's calls, and the
/// tests' model of them -- the wall clock is set only with
/// `CAP_SYS_TIME`, which no test holds, so what a setting of the clock does
/// is tested on the model.
trait Kernel {
    /// `timerfd_settime(2)`: armed at the moment `at`, absolute and
    /// cancelled by a setting of the clock; disarmed for none, and so
    /// cancelled by nothing.
    fn set(&self, at: Option<Timespec>) -> Result<(), Errno>;

    /// `read(2)` of its expiries, which clears them: [`Errno::AGAIN`]
    /// where nothing came, [`Errno::CANCELED`] where the clock was set.
    fn read(&self) -> Result<(), Errno>;
}

impl Kernel for OwnedFd {
    fn set(&self, at: Option<Timespec>) -> Result<(), Errno> {
        let flags = at.map_or(TimerfdTimerFlags::empty(), |_| {
            TimerfdTimerFlags::ABSTIME | TimerfdTimerFlags::CANCEL_ON_SET
        });
        let setting = Itimerspec {
            it_interval: NOUGHT,
            it_value: at.unwrap_or(NOUGHT),
        };
        time::timerfd_settime(self, flags, &setting)
    }

    fn read(&self) -> Result<(), Errno> {
        atomos_syscall::io::read(self, &mut [0; 8]).map(|_| ())
    }
}

impl<K: Kernel> Shared<K> {
    /// Armed for `at`, disarmed for none.
    ///
    /// The kernel answers an arming with `ECANCELED` where the clock was
    /// set under the earlier arming and that was not read -- and arms the
    /// timer all the same: the setting is forgotten with the arming it was
    /// told to.
    fn arm(&self, at: Option<SystemTime>) -> Result<(), Error> {
        match self.timer.set(at.map(timespec)) {
            Ok(()) | Err(Errno::CANCELED) => {
                self.moment.set(at);
                Ok(())
            }
            Err(errno) => Err(Error::kernel("timerfd_settime")(errno)),
        }
    }

    /// What woke the timer, read and so cleared; none where nothing did.
    ///
    /// Cancelled by a setting of the clock, the kernel's timer is armed
    /// again for its moment -- it fires at once where the clock was set
    /// past it, and the read after this one tells it due. A timer armed
    /// for nothing has nothing to tell of the clock.
    fn read(&self) -> Result<Option<WallWake>, Error> {
        match self.timer.read() {
            Ok(()) => Ok(self.moment.take().map(WallWake::Due)),
            Err(Errno::AGAIN) => Ok(None),
            Err(Errno::CANCELED) => self.moment.get().map_or(Ok(None), |at| {
                self.arm(Some(at))?;
                Ok(Some(WallWake::Set))
            }),
            Err(errno) => Err(Error::kernel("read")(errno)),
        }
    }
}

impl AsFd for Shared<OwnedFd> {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.timer.as_fd()
    }
}

/// `at` as the kernel's timer is armed for it: a nanosecond after the
/// epoch at the earliest -- long past, as every moment before it is -- as
/// nought would disarm it.
fn timespec(at: SystemTime) -> Timespec {
    let since = at.duration_since(UNIX_EPOCH).unwrap_or(Duration::ZERO);
    Timespec::from(since.max(Duration::from_nanos(1)))
}

impl WallTimer {
    /// A timer on the wall clock, armed for nothing.
    ///
    /// # Errors
    ///
    /// [`Error::Kernel`] where the kernel's timer cannot be made.
    pub fn new() -> Result<Self, Error> {
        let timer = time::timerfd_create(TimerfdClockId::Realtime, TimerfdFlags::NONBLOCK)
            .map_err(Error::kernel("timerfd_create"))?;
        Ok(Self {
            shared: Rc::new(Shared {
                timer,
                moment: Cell::new(None),
            }),
        })
    }

    /// Armed for the moment `at` in place of what it was armed for: due at
    /// once where the clock has passed it.
    ///
    /// # Errors
    ///
    /// [`Error::Kernel`] where the kernel refuses the arming; the timer is
    /// then armed as it was.
    pub fn arm(&self, at: SystemTime) -> Result<(), Error> {
        self.shared.arm(Some(at))
    }

    /// Armed for nothing: it tells nothing more, a setting of the clock
    /// included, until it is armed again.
    ///
    /// # Errors
    ///
    /// [`Error::Kernel`] where the kernel refuses; the timer is then armed
    /// as it was.
    pub fn disarm(&self) -> Result<(), Error> {
        self.shared.arm(None)
    }

    /// The moment it is armed for: none while it is disarmed, and once its
    /// moment was told due.
    #[must_use]
    pub fn moment(&self) -> Option<SystemTime> {
        self.shared.moment.get()
    }

    /// What woke it, read and so cleared -- none where nothing did -- for a
    /// program that waits on its descriptor itself. Told [`WallWake::Set`],
    /// it is armed again for its moment by this read.
    ///
    /// # Errors
    ///
    /// [`Error::Kernel`] where the kernel refuses the read, or the arming
    /// again after a setting of the clock.
    pub fn read(&self) -> Result<Option<WallWake>, Error> {
        self.shared.read()
    }

    /// Its source for a loop, which reads it as it wakes and hands its
    /// callback what woke it. One source a timer: a second one's
    /// registration the kernel refuses, as for any descriptor
    /// ([`Generic`]).
    #[must_use]
    pub fn source(&self) -> WallTimerSource {
        WallTimerSource {
            timer: Generic::new(Rc::clone(&self.shared)),
        }
    }
}

impl AsFd for WallTimer {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.shared.as_fd()
    }
}

impl EventSource for WallTimerSource {
    /// What woke the timer.
    type Event = WallWake;
    type Ret = PostAction;
    /// The kernel's refusal of the read, or of the arming again after a
    /// setting of the clock.
    type Error = Error;

    fn process_events<C>(
        &mut self,
        readiness: Readiness,
        token: Token,
        mut callback: C,
    ) -> Result<PostAction, Error>
    where
        C: FnMut(WallWake) -> PostAction,
    {
        let shared = Rc::clone(self.timer.get_ref());
        self.timer.process_events(readiness, token, |_| {
            Ok(shared.read()?.map_or(PostAction::Continue, &mut callback))
        })
    }

    fn register(&mut self, poll: &mut Poll, tokens: &mut TokenFactory) -> Result<(), Error> {
        self.timer.register(poll, tokens)
    }

    fn reregister(&mut self, poll: &mut Poll, tokens: &mut TokenFactory) -> Result<(), Error> {
        self.timer.reregister(poll, tokens)
    }

    fn unregister(&mut self, poll: &mut Poll) -> Result<(), Error> {
        self.timer.unregister(poll)
    }
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};
    use std::os::fd::OwnedFd;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use atomos_syscall::event::{PollFd, PollFlags};
    use atomos_syscall::time::Timespec;
    use atomos_syscall_process::Errno;
    use atomos_testkit::timeout::Timeout;
    use proptest::prelude::{Just, Strategy, prop, prop_assert_eq, prop_oneof, proptest};

    use super::{Kernel, Shared, WallTimer, WallWake, timespec};
    use crate::token::Token;
    use crate::{Error, EventSource as _, Poll, PostAction, Readiness, TokenFactory};

    /// Nanoseconds in a second.
    const SECOND: i128 = 1_000_000_000;

    /// Where the model's clock starts: 2027-01-15, in nanoseconds since the
    /// epoch.
    const START: i128 = 1_800_000_000 * SECOND;

    /// A timer of `timerfd_create(2)` on the wall clock, armed absolute and
    /// cancelled by a setting of the clock, as the kernel keeps one
    /// (fs/timerfd.c: `timerfd_setup`, `timerfd_clock_was_set`,
    /// `timerfd_canceled`, `timerfd_read_iter`), with a clock of its own
    /// that runs and is set as a test says.
    #[derive(Debug, Default)]
    struct Model {
        state: RefCell<State>,
    }

    /// The model's clock and timer.
    #[derive(Debug, Default)]
    struct State {
        /// What the wall clock reads, in nanoseconds since the epoch.
        now: i128,
        /// The moment the timer expires at, while it is pending.
        expiry: Option<i128>,
        /// Whether a read has something to tell: an expiry, or a setting
        /// of the clock (the kernel's `ticks`).
        ticks: bool,
        /// Whether the clock was set since the timer was last told
        /// cancelled (the kernel's `moffs` at its greatest).
        set: bool,
        /// Whether a setting of the clock cancels it (`might_cancel`).
        cancellable: bool,
    }

    impl State {
        /// The timer expired, where its moment is reached.
        fn expire(&mut self) {
            if self.expiry.is_some_and(|expiry| expiry <= self.now) {
                self.expiry = None;
                self.ticks = true;
            }
        }

        /// Whether a setting of the clock cancels the timer now, which
        /// telling it clears (`timerfd_canceled`).
        fn cancelled(&mut self) -> bool {
            let cancelled = self.cancellable && self.set;
            self.set &= !cancelled;
            cancelled
        }
    }

    impl Model {
        /// A model whose clock reads `now`.
        fn at(now: i128) -> Self {
            Self {
                state: RefCell::new(State {
                    now,
                    ..State::default()
                }),
            }
        }

        /// What its clock reads.
        fn now(&self) -> i128 {
            self.state.borrow().now
        }

        /// Its clock run on by `nanoseconds`.
        fn pass(&self, nanoseconds: i128) {
            let mut state = self.state.borrow_mut();
            state.now += nanoseconds;
            state.expire();
        }

        /// Its clock set to read `now` (`timerfd_clock_was_set`): a
        /// cancellable timer is told so, and an absolute one expires where
        /// the clock is set past its moment.
        fn set_clock(&self, now: i128) {
            let mut state = self.state.borrow_mut();
            state.now = now;
            if state.cancellable {
                state.set = true;
                state.ticks = true;
            }
            state.expire();
        }
    }

    impl Kernel for Model {
        fn set(&self, at: Option<Timespec>) -> Result<(), Errno> {
            let mut state = self.state.borrow_mut();
            state.cancellable = at.is_some();
            state.ticks = false;
            state.expiry = at.map(|at| i128::from(at.tv_sec) * SECOND + i128::from(at.tv_nsec));
            state.expire();
            if at.is_some() && state.cancelled() {
                return Err(Errno::CANCELED);
            }
            Ok(())
        }

        fn read(&self) -> Result<(), Errno> {
            let mut state = self.state.borrow_mut();
            let cancelled = state.cancelled();
            let ticks = std::mem::take(&mut state.ticks);
            match (cancelled, ticks) {
                (true, _) => Err(Errno::CANCELED),
                (false, true) => Ok(()),
                (false, false) => Err(Errno::AGAIN),
            }
        }
    }

    /// The moment `nanoseconds` after the epoch.
    fn moment(nanoseconds: i128) -> SystemTime {
        let nanoseconds = u64::try_from(nanoseconds).expect("after the epoch");
        UNIX_EPOCH + Duration::from_nanos(nanoseconds)
    }

    /// A timer on a model whose clock reads [`START`].
    fn modelled() -> Shared<Model> {
        Shared {
            timer: Model::at(START),
            moment: Cell::new(None),
        }
    }

    /// Everything a timer has to tell, read until it has nothing more.
    fn told(timer: &Shared<Model>) -> Vec<WallWake> {
        std::iter::from_fn(|| timer.read().expect("read"))
            .take(3)
            .collect()
    }

    /// The tokens of the registration of place `slot`.
    fn tokens(slot: u32) -> TokenFactory {
        TokenFactory::new(Token::first(slot, 0).registration())
    }

    /// Waits until `timer` has something to tell, for as long as an answer
    /// may take.
    #[expect(
        clippy::disallowed_methods,
        reason = "a test of the event loop's own, beside the loop it holds to poll(2) (ci/owners.tsv, decision 0149)"
    )]
    fn readable(timer: &WallTimer) {
        let mut watched = [PollFd::new(timer, PollFlags::IN)];
        let bound = Timespec::from(Timeout::Answer.duration());
        let ready = atomos_syscall::event::poll(&mut watched, Some(&bound)).expect("polled");
        assert_eq!(ready, 1, "woken within {:?}", Timeout::Answer.duration());
    }

    /// Verifies: decision 0149 §4 as amended 2026-12-29 (a wall clock's
    /// moment, never due before it). Technique: state transition over the
    /// clock running on. Oracle: specification, `timerfd_create(2)` -- an
    /// absolute timer expires once its clock reaches its moment.
    #[test]
    fn a_moment_is_due_once_as_the_clock_reaches_it_and_never_before() {
        let timer = modelled();
        let at = START + SECOND;
        timer.arm(Some(moment(at))).expect("armed");
        assert_eq!(timer.moment.get(), Some(moment(at)));
        timer.timer.pass(SECOND - 1);
        assert_eq!(told(&timer), []);
        timer.timer.pass(1);
        assert_eq!(told(&timer), [WallWake::Due(moment(at))]);
        // Spent: nothing more, and armed for nothing.
        timer.timer.pass(SECOND);
        assert_eq!(told(&timer), []);
        assert_eq!(timer.moment.get(), None);
        // A moment the clock has passed: due at once.
        timer.arm(Some(moment(START))).expect("armed");
        assert_eq!(told(&timer), [WallWake::Due(moment(START))]);
    }

    /// Verifies: decision 0149 §4 as amended 2026-12-29 (woken when the
    /// clock is set, told as its own event, and armed again by itself).
    /// Technique: state transition, the clock set backwards and then
    /// forwards past the moment. Oracle: specification,
    /// `timerfd_create(2)` -- a read after a setting of the clock fails
    /// with `ECANCELED` under `TFD_TIMER_CANCEL_ON_SET`.
    #[test]
    fn a_setting_of_the_clock_is_told_at_once_and_one_past_the_moment_makes_it_due() {
        let timer = modelled();
        let at = START + SECOND;
        timer.arm(Some(moment(at))).expect("armed");
        // Backwards: told, and still armed for its moment.
        timer.timer.set_clock(START - SECOND);
        assert_eq!(told(&timer), [WallWake::Set]);
        assert_eq!(timer.moment.get(), Some(moment(at)));
        timer.timer.pass(SECOND);
        assert_eq!(told(&timer), []);
        // Forwards past it: told, and due at once.
        timer.timer.set_clock(at + SECOND);
        assert_eq!(told(&timer), [WallWake::Set, WallWake::Due(moment(at))]);
    }

    /// Verifies: decision 0149 §4 as amended 2026-12-29 (a timer armed for
    /// nothing tells nothing; an arming forgets the earlier one's).
    /// Technique: decision table over the timer disarmed, spent, and armed
    /// again over a setting unread. Oracle: specification,
    /// `timerfd_settime(2)` -- a disarmed timer is cancelled by nothing,
    /// and fs/timerfd.c's `timerfd_setup` answers `ECANCELED` for a
    /// setting not read, with the timer armed.
    #[test]
    fn a_timer_armed_for_nothing_tells_no_setting_and_an_arming_forgets_the_last() {
        let timer = modelled();
        // Disarmed: a setting of the clock is no event.
        timer.arm(None).expect("disarmed");
        timer.timer.set_clock(START + SECOND);
        assert_eq!(told(&timer), []);
        // Spent: the kernel still cancels it, and the read tells nothing.
        timer.arm(Some(moment(START))).expect("armed");
        assert_eq!(told(&timer), [WallWake::Due(moment(START))]);
        timer.timer.set_clock(START);
        assert_eq!(told(&timer), []);
        // A setting unread under one arming is forgotten by the next.
        let at = START + SECOND;
        timer.arm(Some(moment(at))).expect("armed");
        timer.timer.set_clock(START - SECOND);
        timer
            .arm(Some(moment(at)))
            .expect("armed though the kernel said cancelled");
        assert_eq!(told(&timer), []);
        assert_eq!(timer.moment.get(), Some(moment(at)));
    }

    /// One step of a sequence the property draws.
    #[derive(Debug, Clone, Copy)]
    enum Step {
        /// Armed for a moment this many nanoseconds from the clock's
        /// reading, either way.
        Arm(i64),
        /// Armed for nothing.
        Disarm,
        /// The clock runs on by this many nanoseconds.
        Pass(u32),
        /// The clock set this many nanoseconds from its reading, either
        /// way.
        Set(i64),
    }

    /// Sequences of armings and of the clock running and set, within ten
    /// seconds either way of each moment.
    fn steps() -> impl Strategy<Value = Vec<Step>> {
        const SPAN: i64 = 10_000_000_000;
        let step = prop_oneof![
            3 => (-SPAN..SPAN).prop_map(Step::Arm),
            1 => Just(Step::Disarm),
            3 => (0..u32::MAX).prop_map(Step::Pass),
            3 => (-SPAN..SPAN).prop_map(Step::Set),
        ];
        prop::collection::vec(step, 1..32)
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: decision 0149 §4 as amended 2026-12-29 -- "a clock set
        /// backwards and forwards past a due moment wakes it at once; never
        /// before its moment otherwise". Technique: property, sequences of
        /// armings and of the clock running and set, drawn against the
        /// model of the kernel's timer. Oracle: invariant -- after each
        /// step the timer tells a setting of the clock where one came while
        /// it was armed, and then its moment due exactly where the clock
        /// has reached it, once.
        #[test]
        fn a_timer_is_woken_by_every_setting_at_once_and_due_only_at_its_moment(
            steps in steps()
        ) {
            let timer = modelled();
            let mut armed = None;
            for step in steps {
                let now = timer.timer.now();
                let set = matches!(step, Step::Set(_)) && armed.is_some();
                match step {
                    Step::Arm(from) => {
                        let at = now + i128::from(from);
                        timer.arm(Some(moment(at))).expect("armed");
                        armed = Some(at);
                    }
                    Step::Disarm => {
                        timer.arm(None).expect("disarmed");
                        armed = None;
                    }
                    Step::Pass(nanoseconds) => timer.timer.pass(i128::from(nanoseconds)),
                    Step::Set(from) => timer.timer.set_clock(now + i128::from(from)),
                }
                let due = armed.filter(|&at| timer.timer.now() >= at);
                let expected: Vec<WallWake> = set
                    .then_some(WallWake::Set)
                    .into_iter()
                    .chain(due.map(|at| WallWake::Due(moment(at))))
                    .collect();
                prop_assert_eq!(told(&timer), expected, "{:?}", step);
                if due.is_some() {
                    armed = None;
                }
                prop_assert_eq!(timer.moment.get(), armed.map(moment));
            }
        }
    }

    /// Verifies: decision 0149 §4 as amended 2026-12-29 (usable without a
    /// loop). Technique: the kernel's own timer, armed for moments the
    /// clock has passed and for one it will not reach in the test, waited
    /// on by `poll(2)`. Oracle: specification, `timerfd_create(2)`.
    #[test]
    fn a_wall_timer_waited_on_by_its_descriptor_tells_its_moment_due_and_nothing_else() {
        let timer = WallTimer::new().expect("a timer");
        assert_eq!(timer.read().ok(), Some(None));
        assert_eq!(timer.moment(), None);
        // The epoch itself, and a moment as far before it as now is after:
        // each long past, and due at once.
        let since = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("after the epoch");
        let before = UNIX_EPOCH
            .checked_sub(since)
            .expect("a moment before the epoch");
        for at in [UNIX_EPOCH, before, SystemTime::now()] {
            timer.arm(at).expect("armed");
            assert_eq!(timer.moment(), Some(at));
            readable(&timer);
            assert_eq!(timer.read().ok(), Some(Some(WallWake::Due(at))));
            assert!(SystemTime::now() >= at);
            assert_eq!(timer.read().ok(), Some(None));
            assert_eq!(timer.moment(), None);
        }
        // A moment the test does not reach: nothing, and disarmed, still
        // nothing.
        timer
            .arm(SystemTime::now() + Timeout::Answer.duration())
            .expect("armed");
        assert_eq!(timer.read().ok(), Some(None));
        timer.disarm().expect("disarmed");
        assert_eq!(timer.moment(), None);
        assert_eq!(timer.read().ok(), Some(None));
    }

    /// Verifies: decision 0149 §4 as amended 2026-12-29 (the kernel's
    /// timer armed for a moment to the nanosecond, never for nought).
    /// Technique: boundary values about the epoch. Oracle: specification,
    /// `timerfd_settime(2)` -- a setting of nought disarms.
    #[test]
    fn a_moment_is_armed_to_the_nanosecond_and_never_as_nought() {
        let nanosecond = Timespec {
            tv_sec: 0,
            tv_nsec: 1,
        };
        assert_eq!(timespec(UNIX_EPOCH), nanosecond);
        assert_eq!(timespec(moment(1)), nanosecond);
        assert_eq!(
            timespec(moment(START + 7)),
            Timespec {
                tv_sec: 1_800_000_000,
                tv_nsec: 7
            }
        );
    }

    /// Verifies: decision 0149 §4 as amended 2026-12-29 (a source of the
    /// loop, its callback handed what woke it). Technique: state
    /// transition through registration, a token not its own, and a wake.
    /// Oracle: specification, the `EventSource` contract.
    #[test]
    fn a_wall_timer_s_source_hands_its_callback_what_woke_it_for_its_own_token_alone() {
        let mut poll = Poll::new().expect("a poll");
        let timer = WallTimer::new().expect("a timer");
        let mut source = timer.source();
        assert!(format!("{source:?}").starts_with("WallTimerSource"));
        source
            .register(&mut poll, &mut tokens(1))
            .expect("registered");
        source
            .reregister(&mut poll, &mut tokens(2))
            .expect("registered again");
        let ours = Token::first(2, 0);
        let mut woken = Vec::new();
        let mut handed = |wake: WallWake| {
            woken.push(wake);
            PostAction::Remove
        };
        // Nothing woke it: no call, and it stays.
        let nothing = source.process_events(Readiness::EMPTY, ours, &mut handed);
        assert_eq!(nothing.ok(), Some(PostAction::Continue));
        let at = SystemTime::now();
        timer.arm(at).expect("armed");
        readable(&timer);
        let others = source.process_events(Readiness::EMPTY, Token::first(1, 0), &mut handed);
        assert_eq!(others.ok(), Some(PostAction::Continue));
        let due = source.process_events(Readiness::EMPTY, ours, &mut handed);
        assert_eq!(due.ok(), Some(PostAction::Remove));
        assert_eq!(woken, [WallWake::Due(at)]);
        source.unregister(&mut poll).expect("unregistered");
    }

    /// Verifies: decision 0149 §4 ("every failure is returned").
    /// Technique: error guessing, a descriptor that is no timer. Oracle:
    /// specification, `timerfd_settime(2)` refuses it (`EINVAL`), and
    /// `read(2)` a descriptor opened for writing (`EBADF`).
    #[test]
    fn what_the_kernel_refuses_is_said_with_the_call() {
        let (_reader, writer) = std::io::pipe().expect("a pipe");
        let timer = Shared {
            timer: OwnedFd::from(writer),
            moment: Cell::new(None),
        };
        assert!(matches!(
            timer.arm(Some(UNIX_EPOCH)),
            Err(Error::Kernel {
                call: "timerfd_settime",
                errno: Errno::INVAL
            })
        ));
        assert_eq!(timer.moment.get(), None);
        assert!(matches!(
            timer.read(),
            Err(Error::Kernel {
                call: "read",
                errno: Errno::BADF
            })
        ));
    }
}
