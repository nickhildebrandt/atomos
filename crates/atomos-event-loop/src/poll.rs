// SPDX-License-Identifier: Apache-2.0

//! Follows `calloop`: `src/sys.rs`; on atomos-syscall's epoll and timerfd
//! rather than the polling crate, its one timer descriptor a clock armed only
//! when the end of a wait changes (measurement 0137), its timers' deadlines
//! read on the loop's one clock.
//!
//! The polling system: the loop's epoll instance, the timers it keeps, and
//! the timer descriptor of each clock they count on, which every timed wait
//! ends by.

use std::os::fd::{AsFd, OwnedFd};
use std::rc::Rc;
use std::time::{Duration, Instant, SystemTime};

use atomos_monotonic::{Monotonic, Now};
use atomos_syscall::event::epoll::{self, Event, EventFlags, Events};
use atomos_syscall::time::{
    self, Itimerspec, TimerfdClockId, TimerfdFlags, TimerfdTimerFlags, Timespec,
};
use atomos_syscall_process::Errno;

use crate::Error;
use crate::timer::{TimerClock, Timers};
use crate::token::Token;
use crate::wall::{Read, Wall};

/// What a descriptor is waited for: something to read, room to write, both
/// or neither -- a descriptor waited for with neither is told only of its
/// hang-up or failure, which epoll reports however little it was asked.
/// Level-triggered, as every descriptor of the loop is: a descriptor is
/// told at every wait for as long as it is ready.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Interest {
    /// Something to read.
    pub readable: bool,
    /// Room to write without waiting.
    pub writable: bool,
}

impl Interest {
    /// Something to read: what every descriptor is waited for unless its
    /// source says otherwise.
    pub const READ: Self = Self {
        readable: true,
        writable: false,
    };

    /// Something to read, or room to write: a connection with something
    /// queued to send.
    pub const BOTH: Self = Self {
        readable: true,
        writable: true,
    };

    /// Room to write alone: a connection whose queue reached its high
    /// water, read no more until it drains.
    pub const WRITE: Self = Self {
        readable: false,
        writable: true,
    };

    /// Neither: only a hang-up or a failure.
    pub const HANG_UP: Self = Self {
        readable: false,
        writable: false,
    };

    /// The flags epoll is asked with.
    fn flags(self) -> EventFlags {
        let mut flags = EventFlags::empty();
        flags.set(EventFlags::IN, self.readable);
        flags.set(EventFlags::OUT, self.writable);
        flags
    }
}

/// What a descriptor was ready for at one wait, as its source is told: a
/// hang-up or a failure makes it both readable and writable, as the next
/// read or write is then answered at once -- with its end or its error --,
/// as the polling crate under calloop reads epoll's flags; and is said
/// apart besides ([`Readiness::hung_up`]), for a holder that handles the
/// ends of its descriptors before what the others sent (the bus's broker,
/// decision 0228).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Readiness {
    /// A read answers at once.
    pub readable: bool,
    /// A write answers at once.
    pub writable: bool,
    /// It hung up or failed (`EPOLLHUP`, `EPOLLERR`): its peer closed, or
    /// both ways are shut, or an error is pending -- which epoll reports
    /// however little it was asked.
    pub hung_up: bool,
}

impl Readiness {
    /// Nothing ready: what a timer is told.
    pub const EMPTY: Self = Self {
        readable: false,
        writable: false,
        hung_up: false,
    };

    /// What epoll's `flags` say.
    fn of(flags: EventFlags) -> Self {
        let ended = flags.intersects(EventFlags::HUP | EventFlags::ERROR);
        Self {
            readable: ended || flags.contains(EventFlags::IN),
            writable: ended || flags.contains(EventFlags::OUT),
            hung_up: ended,
        }
    }
}

/// How many ready descriptors one wait takes in: a compositor has a handful
/// of sources, and a level-triggered descriptor left over is told again at
/// the next wait. A source of signals reads as many at most at one
/// dispatch (`signals.rs`).
pub(crate) const EVENTS_A_WAIT: usize = 32;

/// The number the timer descriptor's events carry: no source's token, as
/// the loop gives no source the last place (`event_loop::vacant`).
const CLOCK: u64 = u64::MAX;

/// The numbers the boot clock's timer descriptor's events carry, and its
/// alarm's: of the last place too.
const BOOT_CLOCKS: [u64; 2] = [u64::MAX - 1, u64::MAX - 2];

/// The number the wall clock's timer descriptor's events carry: of the
/// last place too.
const WALL_CLOCK: u64 = u64::MAX - 3;

/// No time at all: a wait that only looks.
const LOOK: Timespec = Timespec {
    tv_sec: 0,
    tv_nsec: 0,
};

/// The polling system a source registers its descriptors and timers with:
/// handed to [`EventSource`](crate::EventSource)'s registration methods,
/// and passed on to the sources a source is made of.
///
/// A timed wait ends by a timer descriptor on `CLOCK_MONOTONIC`, the clock
/// of [`Instant`], rather than by epoll's own timeout: the kernel stretches
/// that by the thread's timer slack or a thousandth of the timeout,
/// whichever is more -- 50 µs at least, measured late by 53 to 72 µs at the
/// median (measurement 0137) -- and a timer descriptor fires on time. It
/// is armed only when the end of the wait changes. The timers of the boot
/// clock, and of its alarm, end it by a timer descriptor of that clock,
/// made as the first such timer is registered and armed the same way, as
/// only the kernel's own timer of a clock counts the time it was
/// suspended. The timers of the wall clock end it by its descriptor, armed
/// for their earliest moment itself and cancelled as the clock is set,
/// which tells each of them ([`crate::wall`]).
///
/// Now is read on the loop's clock alone ([`Now`]): the machine's, or a
/// test's ([`EventLoop::on`](crate::EventLoop::on)). A timer is due when
/// that clock reaches its deadline, and a wait is armed for what that clock
/// says is left of it, in real time; on a test's clock a timer fires once
/// the test has moved the clock past it, at the next dispatch, however
/// little real time passed.
pub struct Poll {
    /// The epoll instance, shared with every [`Generic`](crate::Generic)
    /// registered in it, so that one dropped still in it leaves it.
    epoll: Rc<OwnedFd>,
    /// The events of the last wait, and room for the next's.
    events: Events,
    /// The deadlines of the timers registered, and the clock they and
    /// every wait are reckoned on.
    timers: Rc<Timers>,
    /// The timer descriptor, in the epoll set as [`CLOCK`].
    clock: OwnedFd,
    /// The moment `clock` is armed for, until it fires.
    armed: Option<Instant>,
    /// Whether the last wait took in as many events as one wait takes:
    /// more descriptors may have been ready than it told.
    filled: bool,
    /// The boot clock's timer descriptor and its alarm's, once a timer
    /// counts on it: in the epoll set as [`BOOT_CLOCKS`] says.
    boot: [Option<Counted>; 2],
    /// The wall clock's timer descriptor, once a timer counts on it: in
    /// the epoll set as [`WALL_CLOCK`].
    wall: Option<Wall>,
    /// Whether the wall clock was set since its timers were last taken:
    /// the next wait takes them all.
    wall_set: bool,
}

/// The timer descriptor of a boot clock, and the moment of that clock it
/// is armed for, until it fires.
#[derive(Debug)]
struct Counted {
    descriptor: OwnedFd,
    armed: Option<Duration>,
}

impl std::fmt::Debug for Poll {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Poll")
            .field("timers", &self.timers.deadlines().borrow().len())
            .field("armed", &self.armed.is_some())
            .finish_non_exhaustive()
    }
}

impl Poll {
    /// A polling system of a new epoll instance and timer descriptor, on
    /// the machine's clock.
    pub(crate) fn new() -> Result<Self, Error> {
        Self::on(Box::new(Monotonic))
    }

    /// A polling system of a new epoll instance and timer descriptor, its
    /// timers and waits reckoned on `clock`.
    pub(crate) fn on(clock: Box<dyn Now>) -> Result<Self, Error> {
        let epoll = epoll::create().map_err(Error::kernel("epoll_create1"))?;
        let descriptor = time::timerfd_create(TimerfdClockId::Monotonic, TimerfdFlags::NONBLOCK)
            .map_err(Error::kernel("timerfd_create"))?;
        epoll::add(
            &epoll,
            &descriptor,
            Event {
                flags: EventFlags::IN,
                data: CLOCK,
            },
        )
        .map_err(Error::kernel("epoll_ctl"))?;
        Ok(Self {
            epoll: Rc::new(epoll),
            events: Events::with_capacity(EVENTS_A_WAIT),
            timers: Rc::new(Timers::new(clock)),
            clock: descriptor,
            armed: None,
            filled: false,
            boot: [None, None],
            wall: None,
            wall_set: false,
        })
    }

    /// Whether each boot clock's timer descriptor -- the boot clock's, its
    /// alarm's -- is made, and whether it is armed.
    #[cfg(test)]
    pub(crate) fn boot_descriptors(&self) -> [(bool, bool); 2] {
        self.boot.each_ref().map(|counted| {
            (
                counted.is_some(),
                counted
                    .as_ref()
                    .is_some_and(|counted| counted.armed.is_some()),
            )
        })
    }

    /// The timer descriptor of `clock` made and watched, where it was not
    /// yet: a timer counts on it. The monotonic clock's is the loop's own
    /// from the start.
    ///
    /// # Errors
    ///
    /// [`Error::Kernel`] of `timerfd_create` -- `EPERM` for the boot
    /// clock's alarm, without `CAP_WAKE_ALARM` -- or `epoll_ctl`.
    pub(crate) fn counts_on(&mut self, clock: TimerClock) -> Result<(), Error> {
        let (place, kind) = match clock {
            TimerClock::Monotonic => return Ok(()),
            TimerClock::Boottime => (0, TimerfdClockId::Boottime),
            TimerClock::BoottimeAlarm => (1, TimerfdClockId::BoottimeAlarm),
            TimerClock::Realtime => return self.counts_on_the_wall_clock(),
        };
        if self.boot[place].is_some() {
            return Ok(());
        }
        let descriptor = time::timerfd_create(kind, TimerfdFlags::NONBLOCK)
            .map_err(Error::kernel("timerfd_create"))?;
        epoll::add(
            &*self.epoll,
            &descriptor,
            Event {
                flags: EventFlags::IN,
                data: BOOT_CLOCKS[place],
            },
        )
        .map_err(Error::kernel("epoll_ctl"))?;
        self.boot[place] = Some(Counted {
            descriptor,
            armed: None,
        });
        Ok(())
    }

    /// The wall clock's timer descriptor made and watched, where it was not
    /// yet.
    fn counts_on_the_wall_clock(&mut self) -> Result<(), Error> {
        if self.wall.is_some() {
            return Ok(());
        }
        let wall = Wall::new()?;
        epoll::add(
            &*self.epoll,
            wall.descriptor(),
            Event {
                flags: EventFlags::IN,
                data: WALL_CLOCK,
            },
        )
        .map_err(Error::kernel("epoll_ctl"))?;
        self.wall = Some(wall);
        Ok(())
    }

    /// The wall clock taken as set, as its descriptor would tell it: every
    /// timer of it is told at the next wait.
    #[cfg(test)]
    pub(crate) fn wall_clock_set(&mut self) {
        self.wall_set = true;
    }

    /// The epoll instance, for a source to leave it as it is dropped.
    pub(crate) fn epoll(&self) -> &Rc<OwnedFd> {
        &self.epoll
    }

    /// The timers, for a timer to keep its deadline in.
    pub(crate) fn timers(&self) -> &Rc<Timers> {
        &self.timers
    }

    /// `file` watched for `interest`, level-triggered: its events numbered
    /// `token`.
    pub(crate) fn add(
        &self,
        file: impl AsFd,
        token: Token,
        interest: Interest,
    ) -> Result<(), Errno> {
        epoll::add(&*self.epoll, file, Self::watched(token, interest))
    }

    /// `file` watched for `interest`, level-triggered, this loop woken alone
    /// among the loops that wait on its file (`EPOLLEXCLUSIVE`): its events
    /// numbered `token`.
    pub(crate) fn add_exclusive(
        &self,
        file: impl AsFd,
        token: Token,
        interest: Interest,
    ) -> Result<(), Errno> {
        epoll::add(&*self.epoll, file, Self::watched_alone(token, interest))
    }

    /// The number `file`'s events carry changed to `token`, and what it is
    /// watched for to `interest`.
    pub(crate) fn modify(
        &self,
        file: impl AsFd,
        token: Token,
        interest: Interest,
    ) -> Result<(), Errno> {
        epoll::modify(&*self.epoll, file, Self::watched(token, interest))
    }

    /// `file` no longer watched.
    pub(crate) fn delete(&self, file: impl AsFd) -> Result<(), Errno> {
        epoll::delete(&*self.epoll, file)
    }

    /// Waits until a watched descriptor is ready, a timer is due or
    /// `timeout` has passed -- never, for `None` -- and puts the token of
    /// each ready descriptor with what it is ready for, in the order the
    /// kernel readied them (epoll's ready list), then of each timer due by
    /// the end of `timeout`, with [`Readiness::EMPTY`], into `ready`: in the
    /// order they came due -- the one due longest first, each reckoned on
    /// its own clock --, and of timers due as long, the monotonic clock's
    /// before the boot clock's and its alarm's, each clock's by deadline
    /// and then insertion.
    ///
    /// # Errors
    ///
    /// [`Error::Kernel`] of the call refused, `ready` then empty.
    pub(crate) fn wait(
        &mut self,
        timeout: Option<Duration>,
        ready: &mut Vec<(Token, Readiness)>,
    ) -> Result<(), Error> {
        let now = self.timers.now();
        // A timeout past what an `Instant` holds is none.
        let until = timeout.and_then(|timeout| now.checked_add(timeout));
        self.waited(now, until, ready)
    }

    /// [`Poll::wait`] until the moment `until` of the loop's clock rather
    /// than for a timeout: a holder whose next deadline is a moment hands
    /// it as it is, so that the end of its waits moves only where that
    /// deadline does -- one reckoned again from now at each wait moves by
    /// the time between two readings of the clock, and the timer
    /// descriptor is armed anew at each (measurement 0568).
    ///
    /// # Errors
    ///
    /// [`Error::Kernel`] of the call refused, `ready` then empty.
    pub(crate) fn wait_until(
        &mut self,
        until: Option<Instant>,
        ready: &mut Vec<(Token, Readiness)>,
    ) -> Result<(), Error> {
        let now = self.timers.now();
        self.waited(now, until, ready)
    }

    /// The wait of [`Poll::wait`], begun at `now`, ending at `until`.
    fn waited(
        &mut self,
        now: Instant,
        until: Option<Instant>,
        ready: &mut Vec<(Token, Readiness)>,
    ) -> Result<(), Error> {
        ready.clear();
        self.filled = false;
        let due = self.timers.deadlines().borrow().next_deadline();
        let end = match (until, due) {
            (Some(until), Some(due)) => Some(until.min(due)),
            (until, due) => until.or(due),
        };
        // The boot clocks' earliest deadlines, and the boot clock now where
        // a timer counts on it.
        let boot_next =
            [false, true].map(|alarm| self.timers.boot_deadlines(alarm).borrow().next_deadline());
        let boot_now = boot_next
            .iter()
            .any(Option::is_some)
            .then(|| self.timers.boot())
            .transpose()
            .map_err(Error::kernel("clock_gettime"))?;
        let boot_due =
            boot_now.is_some_and(|boot| boot_next.iter().flatten().any(|at| *at <= boot));
        // The wall clock's earliest moment, due where the clock reads it or
        // was set.
        let wall_next = self.timers.wall_deadlines().borrow().next_deadline();
        let wall_due = self.wall_set || wall_next.is_some_and(|at| at <= SystemTime::now());
        let mut look = end.is_some_and(|end| end <= now) || boot_due || wall_due;
        if !look {
            self.arm(end, now)?;
            self.arm_boot(boot_next, boot_now)?;
            if let Some(wall) = &mut self.wall {
                self.wall_set |= wall.arm(wall_next)?;
            }
            look = self.wall_set;
        }
        epoll::wait(&*self.epoll, &mut self.events, look.then_some(&LOOK))
            .map_err(Error::kernel("epoll_pwait2"))?;
        self.filled = self.events.iter().count() == EVENTS_A_WAIT;
        for event in self.events.iter() {
            if event.data == CLOCK {
                drained(&self.clock).map_err(Error::kernel("read"))?;
                self.armed = None;
            } else if event.data == WALL_CLOCK {
                if let Some(wall) = &mut self.wall {
                    self.wall_set |= wall.read()? == Read::Set;
                }
            } else if let Some(place) = BOOT_CLOCKS.iter().position(|data| *data == event.data) {
                if let Some(counted) = &mut self.boot[place] {
                    drained(&counted.descriptor).map_err(Error::kernel("read"))?;
                    counted.armed = None;
                }
            } else {
                ready.push((Token::of(event.data), Readiness::of(event.flags)));
            }
        }
        // The timeout is held before a timer fires: one that came due only
        // past it -- the process stopped past it, say -- is told at the
        // next wait, as one due after a wait that ended at its timeout.
        let now = self.timers.now();
        let by = until.map_or(now, |until| until.min(now));
        let wall = self.wall_due(now.saturating_duration_since(by));
        let counts_on_boot = boot_next.iter().any(Option::is_some);
        if !counts_on_boot && wall.is_empty() {
            let mut deadlines = self.timers.deadlines().borrow_mut();
            while let Some((_, token)) = deadlines.take_due(by) {
                ready.push((token, Readiness::EMPTY));
            }
            return Ok(());
        }
        // The boot clocks held to the same end: as far before their now as
        // the monotonic clock's end is before its.
        let boot_by = if counts_on_boot {
            let boot_now = self.timers.boot().map_err(Error::kernel("clock_gettime"))?;
            self.timers.read_boot(boot_now);
            Some(boot_now.saturating_sub(now.saturating_duration_since(by)))
        } else {
            None
        };
        ready.extend(
            self.due_on_every_clock(by, boot_by, wall)
                .into_iter()
                .map(|token| (token, Readiness::EMPTY)),
        );
        Ok(())
    }

    /// The timers of the wall clock due, held as far before its now as
    /// `held`, taken out of its store, each with how long ago it came due;
    /// every one of them, told as due nought ago, where the clock was set
    /// since they were last taken -- each told so as it fires.
    fn wall_due(&mut self, held: Duration) -> Vec<(Duration, Token)> {
        let mut deadlines = self.timers.wall_deadlines().borrow_mut();
        let mut due = Vec::new();
        if std::mem::take(&mut self.wall_set) {
            while let Some(next) = deadlines.next_deadline() {
                if let Some((_, token)) = deadlines.take_due(next) {
                    due.push((Duration::ZERO, token));
                }
            }
            let told: Vec<Token> = due.iter().map(|(_, token)| *token).collect();
            self.timers.wall_set(&told);
            return due;
        }
        let now = SystemTime::now();
        let by = now.checked_sub(held).unwrap_or(now);
        while let Some((deadline, token)) = deadlines.take_due(by) {
            let late = by.duration_since(deadline).unwrap_or(Duration::ZERO);
            due.push((late, token));
        }
        due
    }

    /// The tokens of the timers due by `by` on the monotonic clock and by
    /// `boot_by` on the boot clock and its alarm, where a timer counts on
    /// them, taken out of their stores, and of `wall`, the wall clock's: the
    /// one due longest first, each reckoned on its own clock, and of those
    /// due as long, the monotonic clock's, the boot clock's, its alarm's and
    /// the wall clock's, each clock's in the order its store hands them.
    fn due_on_every_clock(
        &self,
        by: Instant,
        boot_by: Option<Duration>,
        wall: Vec<(Duration, Token)>,
    ) -> Vec<Token> {
        // Each timer due, with how long ago it came due on its clock.
        let mut due = Vec::new();
        {
            let mut deadlines = self.timers.deadlines().borrow_mut();
            while let Some((deadline, token)) = deadlines.take_due(by) {
                due.push((by.saturating_duration_since(deadline), token));
            }
        }
        for alarm in [false, true] {
            let Some(boot_by) = boot_by else {
                break;
            };
            let mut deadlines = self.timers.boot_deadlines(alarm).borrow_mut();
            while let Some((deadline, token)) = deadlines.take_due(boot_by) {
                due.push((boot_by.saturating_sub(deadline), token));
            }
        }
        due.extend(wall);
        // Stable: of equal ones, the order they were taken in.
        due.sort_by_key(|(late, _)| std::cmp::Reverse(*late));
        due.into_iter().map(|(_, token)| token).collect()
    }

    /// Each boot clock's timer descriptor armed to fire at its clock's
    /// earliest deadline, `next`, or disarmed for none, where it is not so
    /// already: `now` is the boot clock now, read where a deadline is.
    fn arm_boot(
        &mut self,
        next: [Option<Duration>; 2],
        now: Option<Duration>,
    ) -> Result<(), Error> {
        for (counted, next) in self.boot.iter_mut().zip(next) {
            let Some(counted) = counted else {
                continue;
            };
            if counted.armed == next {
                continue;
            }
            // Nought disarms it: a moment already reached is a nanosecond
            // away -- a wait that only looks takes it before it is armed.
            let after = next.map_or(Duration::ZERO, |next| {
                next.saturating_sub(now.unwrap_or(next))
                    .max(Duration::from_nanos(1))
            });
            let setting = Itimerspec {
                it_interval: LOOK,
                it_value: Timespec::from(after),
            };
            time::timerfd_settime(&counted.descriptor, TimerfdTimerFlags::empty(), &setting)
                .map_err(Error::kernel("timerfd_settime"))?;
            counted.armed = next;
        }
        Ok(())
    }

    /// Whether the last wait took in as many ready descriptors as one wait
    /// takes, [`EVENTS_A_WAIT`]: more may be ready, told at the next wait.
    pub(crate) const fn filled(&self) -> bool {
        self.filled
    }

    /// The timer descriptor armed to fire at `end`, or disarmed for `None`,
    /// where it is not so already.
    fn arm(&mut self, end: Option<Instant>, now: Instant) -> Result<(), Error> {
        if self.armed == end {
            return Ok(());
        }
        // Nought disarms it: a moment already reached is a nanosecond away.
        let after = end.map_or(Duration::ZERO, |end| {
            end.saturating_duration_since(now)
                .max(Duration::from_nanos(1))
        });
        let setting = Itimerspec {
            it_interval: LOOK,
            it_value: Timespec::from(after),
        };
        time::timerfd_settime(&self.clock, TimerfdTimerFlags::empty(), &setting)
            .map_err(Error::kernel("timerfd_settime"))?;
        self.armed = end;
        Ok(())
    }

    /// What a descriptor is registered with.
    pub(crate) fn watched(token: Token, interest: Interest) -> Event {
        Event {
            flags: interest.flags(),
            data: token.data(),
        }
    }

    /// What a descriptor woken alone among the loops that wait on its file
    /// is registered with.
    pub(crate) fn watched_alone(token: Token, interest: Interest) -> Event {
        Event {
            flags: interest.flags() | EventFlags::EXCLUSIVE,
            data: token.data(),
        }
    }
}

/// The expirations a timer descriptor counted, read and so cleared: none
/// where it has counted none since.
fn drained(clock: &OwnedFd) -> Result<(), Errno> {
    match atomos_syscall::io::read(clock, &mut [0; 8]) {
        Ok(_) | Err(Errno::AGAIN) => Ok(()),
        Err(errno) => Err(errno),
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::rc::Rc;
    use std::time::{Duration, Instant};

    use atomos_monotonic::Now as _;
    use atomos_syscall::time::{
        self, Itimerspec, TimerfdClockId, TimerfdFlags, TimerfdTimerFlags, Timespec,
    };
    use atomos_syscall_process::Errno;
    use atomos_testkit::timeout::Timeout;

    use super::{Interest, Poll, Readiness};
    use crate::token::Token;
    use crate::{Error, TimerClock};

    /// What a descriptor with something to read is told.
    const READABLE: Readiness = Readiness {
        readable: true,
        writable: false,
        hung_up: false,
    };

    #[test]
    fn a_ready_descriptor_and_a_due_timer_are_told_in_that_order() {
        let mut poll = Poll::new().expect("a poll");
        let (reader, mut writer) = std::io::pipe().expect("a pipe");
        let descriptor = Token::first(1, 0);
        let timer = Token::first(2, 0);
        poll.add(&reader, descriptor, Interest::READ)
            .expect("watched");
        poll.timers()
            .deadlines()
            .borrow_mut()
            .insert(Instant::now(), timer);
        writer.write_all(b"x").expect("written");
        let mut ready = vec![(Token::first(9, 9), Readiness::EMPTY)];
        poll.wait(None, &mut ready).expect("waited");
        assert_eq!(ready, [(descriptor, READABLE), (timer, Readiness::EMPTY)]);
        // Numbered anew, and then no longer watched.
        let renumbered = Token::first(3, 1);
        poll.modify(&reader, renumbered, Interest::READ)
            .expect("modified");
        poll.wait(Some(Duration::ZERO), &mut ready).expect("waited");
        assert_eq!(ready, [(renumbered, READABLE)]);
        poll.delete(&reader).expect("deleted");
        poll.wait(Some(Duration::ZERO), &mut ready).expect("waited");
        assert_eq!(ready, []);
        assert_eq!(format!("{poll:?}"), "Poll { timers: 0, armed: false, .. }");
        assert_eq!(Rc::strong_count(poll.epoll()), 1);
    }

    #[test]
    fn a_wait_ends_at_the_next_deadline_or_the_timeout_whichever_comes_first() {
        let mut poll = Poll::new().expect("a poll");
        let mut ready = Vec::new();
        // The timeout first: nothing is due before a deadline as far as the
        // strictest timeout, which a 1 ms wait ends long before however late
        // a loaded machine runs it -- never one a scheduler's delay could
        // pass first; and a wait that took no notice of its timeout ends
        // there, with the timer's token, and fails.
        let unreached = Instant::now() + Timeout::Answer.duration();
        poll.timers()
            .deadlines()
            .borrow_mut()
            .insert(unreached, Token::first(1, 0));
        poll.wait(Some(Duration::ZERO), &mut ready).expect("waited");
        assert_eq!(ready, []);
        poll.wait(Some(Duration::from_millis(1)), &mut ready)
            .expect("waited");
        assert_eq!(ready, []);
        // The deadline first, though the wait was asked to have no end:
        // the timer descriptor fired, and was read.
        let deadline = Instant::now() + Duration::from_millis(500);
        poll.timers()
            .deadlines()
            .borrow_mut()
            .insert(deadline, Token::first(3, 0));
        poll.wait(None, &mut ready).expect("waited");
        assert!(Instant::now() >= deadline);
        assert_eq!(ready, [(Token::first(3, 0), Readiness::EMPTY)]);
        assert_eq!(poll.armed, None);
        // A timeout longer than an `Instant` holds waits for the deadline.
        poll.timers()
            .deadlines()
            .borrow_mut()
            .insert(Instant::now(), Token::first(2, 0));
        poll.wait(Some(Duration::MAX), &mut ready).expect("waited");
        assert_eq!(ready, [(Token::first(2, 0), Readiness::EMPTY)]);
    }

    /// Verifies: decision 0149 §4 (the timer descriptor armed only when the
    /// end of the wait changes) as amended 2026-12-31 (a wait's end handed
    /// as a moment). Technique: scenario, on a test's clock. Oracle:
    /// specification.
    ///
    /// With a descriptor always ready, each wait returns at once and the
    /// moment armed says what it was armed for: the moment handed, the same
    /// while the clock moves -- not reckoned again from now -- and another
    /// once another is handed. That the same moment is not armed again is
    /// counted in a trace (`tests/cost.rs`).
    #[test]
    fn a_wait_until_a_moment_is_armed_for_that_moment_however_the_clock_moves() {
        let clock = Rc::new(atomos_monotonic::Moved::new());
        let mut poll = Poll::on(Box::new(Rc::clone(&clock))).expect("a poll");
        let (reader, mut writer) = std::io::pipe().expect("a pipe");
        poll.add(&reader, Token::first(1, 0), Interest::READ)
            .expect("watched");
        writer.write_all(b"x").expect("written");
        let mut ready = Vec::new();
        let mut armed_after = |poll: &mut Poll, until: Option<Instant>| {
            poll.wait_until(until, &mut ready).expect("waited");
            assert_eq!(ready, [(Token::first(1, 0), READABLE)]);
            poll.armed
        };
        // Hours away: no moment armed rings in real time while the test
        // runs.
        let far = Timeout::Acceptance.duration();
        let at = Some(clock.now() + far);
        assert_eq!(armed_after(&mut poll, at), at);
        clock.advance(far / 2);
        assert_eq!(armed_after(&mut poll, at), at);
        let later = at.map(|at| at + far);
        assert_eq!(armed_after(&mut poll, later), later);
    }

    /// Verifies: decision 0149 §4 as amended 2026-12-31. Technique:
    /// state-transition. Oracle: specification.
    ///
    /// A boot clock's descriptor is armed for its clock's earliest deadline
    /// at the first wait, and stays so: a wait its timeout ends leaves it
    /// armed, and the next arms it no more while that deadline stands.
    #[test]
    fn a_boot_clock_s_descriptor_stays_armed_for_a_deadline_that_stands() {
        let mut poll = Poll::new().expect("a poll");
        poll.counts_on(TimerClock::Boottime)
            .expect("the boot clock's descriptor");
        assert_eq!(poll.boot_descriptors(), [(true, false), (false, false)]);
        let boot = poll.timers().boot().expect("the boot clock");
        poll.timers()
            .boot_deadlines(false)
            .borrow_mut()
            .insert(boot + Timeout::Answer.duration(), Token::first(1, 0));
        let mut ready = Vec::new();
        for _ in 0..2 {
            poll.wait(Some(Duration::from_millis(1)), &mut ready)
                .expect("waited");
            assert_eq!(ready, []);
            assert_eq!(poll.boot_descriptors(), [(true, true), (false, false)]);
        }
    }

    #[test]
    fn a_wait_armed_for_a_moment_and_then_for_none_is_not_ended_by_it() {
        let mut poll = Poll::new().expect("a poll");
        let mut ready = Vec::new();
        // Long enough that a loaded machine reaches the wait before it.
        let short = Duration::from_millis(200);
        // Armed for a short timeout, ended early by a descriptor.
        let (reader, mut writer) = std::io::pipe().expect("a pipe");
        poll.add(&reader, Token::first(1, 0), Interest::READ)
            .expect("watched");
        writer.write_all(b"x").expect("written");
        poll.wait(Some(short), &mut ready).expect("waited");
        assert!(poll.armed.is_some());
        poll.delete(&reader).expect("deleted");
        // Then asked to wait for a descriptor alone -- a timer of the test's
        // own, which fires past the old moment: disarmed, the old moment
        // passes without a word -- had it ended the wait, the clock's event
        // would have left nothing ready.
        let other = time::timerfd_create(TimerfdClockId::Monotonic, TimerfdFlags::empty())
            .expect("a timer");
        let past = Instant::now() + short * 2;
        time::timerfd_settime(
            &other,
            TimerfdTimerFlags::empty(),
            &Itimerspec {
                it_interval: Timespec::from(Duration::ZERO),
                it_value: Timespec::from(short * 2),
            },
        )
        .expect("armed");
        poll.add(&other, Token::first(2, 0), Interest::READ)
            .expect("watched");
        poll.wait(None, &mut ready).expect("waited");
        assert!(
            matches!(ready.as_slice(), [(token, ready)] if *token == Token::first(2, 0) && ready.readable),
            "{ready:?}"
        );
        assert!(Instant::now() >= past, "ended by its own timer alone");
    }

    /// Verifies: REQ-SERVING-1. Technique: decision-table. Oracle: specification.
    ///
    /// epoll's flags read as the polling crate reads them: something to
    /// read readable, room to write writable, a hang-up or a failure both
    /// and said apart as a hang-up; and an interest asks epoll for exactly
    /// its flags.
    #[test]
    fn epoll_s_flags_are_read_as_what_a_descriptor_is_ready_for() {
        use atomos_syscall::event::epoll::EventFlags;

        let table = [
            (EventFlags::empty(), (false, false, false)),
            (EventFlags::IN, (true, false, false)),
            (EventFlags::OUT, (false, true, false)),
            (EventFlags::IN | EventFlags::OUT, (true, true, false)),
            (EventFlags::HUP, (true, true, true)),
            (EventFlags::ERROR, (true, true, true)),
            (EventFlags::IN | EventFlags::HUP, (true, true, true)),
        ];
        for (flags, (readable, writable, hung_up)) in table {
            assert_eq!(
                Readiness::of(flags),
                Readiness {
                    readable,
                    writable,
                    hung_up
                },
                "{flags:?}"
            );
        }
        assert_eq!(Interest::READ.flags(), EventFlags::IN);
        assert_eq!(Interest::BOTH.flags(), EventFlags::IN | EventFlags::OUT);
        assert_eq!(Interest::HANG_UP.flags(), EventFlags::empty());
        assert_eq!(
            Interest {
                readable: false,
                writable: true
            }
            .flags(),
            EventFlags::OUT
        );
        assert_eq!(Readiness::default(), Readiness::EMPTY);
    }

    #[test]
    fn a_timer_descriptor_that_counted_nothing_reads_as_drained() {
        let poll = Poll::new().expect("a poll");
        assert_eq!(super::drained(&poll.clock), Ok(()));
        // One that cannot be read is the kernel's refusal.
        let directory = tempfile::tempdir().expect("a directory");
        let written = std::fs::File::create(directory.path().join("file")).expect("a file");
        assert_eq!(super::drained(&written.into()), Err(Errno::BADF));
    }

    #[test]
    fn what_the_kernel_refuses_is_said_with_the_call() {
        let (reader, writer) = std::io::pipe().expect("a pipe");
        let mut poll = Poll::new().expect("a poll");
        poll.epoll = Rc::new(reader.into());
        let mut ready = Vec::new();
        assert!(matches!(
            poll.wait(Some(Duration::ZERO), &mut ready),
            Err(Error::Kernel {
                call: "epoll_pwait2",
                errno: Errno::INVAL
            })
        ));
        // A clock that is no timer cannot be armed.
        let mut poll = Poll::new().expect("a poll");
        poll.clock = writer.into();
        assert!(matches!(
            poll.wait(Some(Duration::from_secs(1)), &mut ready),
            Err(Error::Kernel {
                call: "timerfd_settime",
                errno: Errno::INVAL
            })
        ));
    }
}
