// SPDX-License-Identifier: Apache-2.0
//
// From calloop 0.14.5's `sys` by Elinor Berger and the calloop contributors,
// under the MIT licence (ATTRIBUTION.md); on atomos-syscall's epoll and
// timerfd rather than the polling crate, its one timer descriptor armed only
// when the end of a wait changes, is atomos's own (measurement 0137).

//! The polling system: the loop's epoll instance, the timers it keeps, and
//! the one timer descriptor every timed wait ends by.

use std::cell::RefCell;
use std::os::fd::{AsFd, OwnedFd};
use std::rc::Rc;
use std::time::{Duration, Instant};

use atomos_syscall::event::epoll::{self, Event, EventFlags, Events};
use atomos_syscall::time::{
    self, Itimerspec, TimerfdClockId, TimerfdFlags, TimerfdTimerFlags, Timespec,
};
use atomos_syscall_process::Errno;

use crate::Error;
use crate::timer::TimerWheel;
use crate::token::Token;

/// What a descriptor is watched for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Watch {
    /// Something to read, a hang-up or a failure.
    Read,
    /// Something to read, room to write, a hang-up or a failure.
    ReadWrite,
    /// Room to write, a hang-up or a failure: what it has to read does
    /// not make it ready.
    Write,
    /// A hang-up or a failure alone: what it has to read does not make it
    /// ready.
    HangUp,
    /// Something exceptional (`EPOLLPRI`), a hang-up or a failure: what it
    /// has to read does not make it ready.
    Priority,
}

/// How many ready descriptors one wait takes in: a compositor has a handful
/// of sources, and a level-triggered descriptor left over is told again at
/// the next wait.
const EVENTS_A_WAIT: usize = 32;

/// The number the timer descriptor's events carry: no source's token, as
/// the loop gives no source the last place (`event_loop::vacant`).
const CLOCK: u64 = u64::MAX;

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
/// is armed only when the end of the wait changes.
pub struct Poll {
    /// The epoll instance, shared with every [`Generic`](crate::Generic)
    /// registered in it, so that one dropped still in it leaves it.
    epoll: Rc<OwnedFd>,
    /// The events of the last wait, and room for the next's.
    events: Events,
    /// The deadlines of the timers registered.
    timers: Rc<RefCell<TimerWheel>>,
    /// The timer descriptor, in the epoll set as [`CLOCK`].
    clock: OwnedFd,
    /// The moment `clock` is armed for, until it fires.
    armed: Option<Instant>,
}

impl std::fmt::Debug for Poll {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Poll")
            .field("timers", &self.timers.borrow().len())
            .field("armed", &self.armed.is_some())
            .finish_non_exhaustive()
    }
}

impl Poll {
    /// A polling system of a new epoll instance and timer descriptor.
    pub(crate) fn new() -> Result<Self, Error> {
        let epoll = epoll::create().map_err(Error::kernel("epoll_create1"))?;
        let clock = time::timerfd_create(
            TimerfdClockId::Monotonic,
            TimerfdFlags::NONBLOCK | TimerfdFlags::CLOEXEC,
        )
        .map_err(Error::kernel("timerfd_create"))?;
        epoll::add(
            &epoll,
            &clock,
            Event {
                flags: EventFlags::IN,
                data: CLOCK,
            },
        )
        .map_err(Error::kernel("epoll_ctl"))?;
        Ok(Self {
            epoll: Rc::new(epoll),
            events: Events::with_capacity(EVENTS_A_WAIT),
            timers: Rc::new(RefCell::new(TimerWheel::default())),
            clock,
            armed: None,
        })
    }

    /// The epoll instance, for a source to leave it as it is dropped.
    pub(crate) fn epoll(&self) -> &Rc<OwnedFd> {
        &self.epoll
    }

    /// The deadlines of the timers, for a timer to keep its own in.
    pub(crate) fn timers(&self) -> &Rc<RefCell<TimerWheel>> {
        &self.timers
    }

    /// `file` watched for `watch`, level-triggered: its events numbered
    /// `token`.
    pub(crate) fn add(&self, file: impl AsFd, token: Token, watch: Watch) -> Result<(), Errno> {
        epoll::add(&*self.epoll, file, Self::watched(token, watch))
    }

    /// The number `file`'s events carry changed to `token`, and what it is
    /// watched for to `watch`.
    pub(crate) fn modify(&self, file: impl AsFd, token: Token, watch: Watch) -> Result<(), Errno> {
        epoll::modify(&*self.epoll, file, Self::watched(token, watch))
    }

    /// `file` no longer watched.
    pub(crate) fn delete(&self, file: impl AsFd) -> Result<(), Errno> {
        epoll::delete(&*self.epoll, file)
    }

    /// Waits until a watched descriptor is ready, a timer is due or
    /// `timeout` has passed -- never, for `None` -- and puts the token of
    /// each ready descriptor, then of each timer due, into `ready`.
    ///
    /// # Errors
    ///
    /// [`Error::Kernel`] of the call refused: `epoll_pwait2` with
    /// [`Errno::INTR`] where a signal came first, and `ready` then empty.
    pub(crate) fn wait(
        &mut self,
        timeout: Option<Duration>,
        ready: &mut Vec<Token>,
    ) -> Result<(), Error> {
        ready.clear();
        let now = Instant::now();
        let due = self.timers.borrow().next_deadline();
        // A timeout past what an `Instant` holds is none.
        let until = timeout.and_then(|timeout| now.checked_add(timeout));
        let end = match (until, due) {
            (Some(until), Some(due)) => Some(until.min(due)),
            (until, due) => until.or(due),
        };
        let look = end.is_some_and(|end| end <= now);
        if !look {
            self.arm(end, now)?;
        }
        epoll::wait(&*self.epoll, &mut self.events, look.then_some(&LOOK))
            .map_err(Error::kernel("epoll_pwait2"))?;
        for event in self.events.iter() {
            if event.data == CLOCK {
                drained(&self.clock).map_err(Error::kernel("read"))?;
                self.armed = None;
            } else {
                ready.push(Token::of(event.data));
            }
        }
        let now = Instant::now();
        let mut timers = self.timers.borrow_mut();
        while let Some(token) = timers.next_expired(now) {
            ready.push(token);
        }
        Ok(())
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
            it_value: timespec(after),
        };
        time::timerfd_settime(&self.clock, TimerfdTimerFlags::empty(), &setting)
            .map_err(Error::kernel("timerfd_settime"))?;
        self.armed = end;
        Ok(())
    }

    /// What a descriptor is registered with.
    pub(crate) fn watched(token: Token, watch: Watch) -> Event {
        Event {
            flags: match watch {
                Watch::Read => EventFlags::IN,
                Watch::ReadWrite => EventFlags::IN | EventFlags::OUT,
                Watch::Write => EventFlags::OUT,
                // epoll reports a hang-up and a failure however little it
                // is asked: asked nothing, it reports only those.
                Watch::HangUp => EventFlags::empty(),
                Watch::Priority => EventFlags::PRI,
            },
            data: token.data(),
        }
    }
}

/// `duration` as the kernel takes it: an `Instant`'s distance from now,
/// which no timespec's seconds are short of.
fn timespec(duration: Duration) -> Timespec {
    Timespec {
        tv_sec: i64::try_from(duration.as_secs()).unwrap_or(i64::MAX),
        tv_nsec: i64::from(duration.subsec_nanos()),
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

    use atomos_syscall::time::Timespec;
    use atomos_syscall_process::Errno;
    use atomos_testkit::timeout::Timeout;

    use super::{Poll, Watch};
    use crate::Error;
    use crate::token::Token;

    #[test]
    fn a_ready_descriptor_and_a_due_timer_are_told_in_that_order() {
        let mut poll = Poll::new().expect("a poll");
        let (reader, mut writer) = std::io::pipe().expect("a pipe");
        let descriptor = Token::first(1, 0);
        let timer = Token::first(2, 0);
        poll.add(&reader, descriptor, Watch::Read).expect("watched");
        poll.timers().borrow_mut().insert(Instant::now(), timer);
        writer.write_all(b"x").expect("written");
        let mut ready = vec![Token::first(9, 9)];
        poll.wait(None, &mut ready).expect("waited");
        assert_eq!(ready, [descriptor, timer]);
        // Numbered anew, and then no longer watched.
        let renumbered = Token::first(3, 1);
        poll.modify(&reader, renumbered, Watch::Read)
            .expect("modified");
        poll.wait(Some(Duration::ZERO), &mut ready).expect("waited");
        assert_eq!(ready, [renumbered]);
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
            .borrow_mut()
            .insert(deadline, Token::first(3, 0));
        poll.wait(None, &mut ready).expect("waited");
        assert!(Instant::now() >= deadline);
        assert_eq!(ready, [Token::first(3, 0)]);
        assert_eq!(poll.armed, None);
        // A timeout longer than an `Instant` holds waits for the deadline.
        poll.timers()
            .borrow_mut()
            .insert(Instant::now(), Token::first(2, 0));
        poll.wait(Some(Duration::MAX), &mut ready).expect("waited");
        assert_eq!(ready, [Token::first(2, 0)]);
    }

    #[test]
    fn a_wait_armed_for_a_moment_and_then_for_none_is_not_ended_by_it() {
        let mut poll = Poll::new().expect("a poll");
        let mut ready = Vec::new();
        // Long enough that a loaded machine reaches the wait before it.
        let short = Duration::from_millis(200);
        // Armed for a short timeout, ended early by a descriptor.
        let (reader, mut writer) = std::io::pipe().expect("a pipe");
        poll.add(&reader, Token::first(1, 0), Watch::Read)
            .expect("watched");
        writer.write_all(b"x").expect("written");
        poll.wait(Some(short), &mut ready).expect("waited");
        assert!(poll.armed.is_some());
        poll.delete(&reader).expect("deleted");
        // Then asked to wait for the descriptor alone: disarmed, the old
        // moment passes without a word -- had it ended the wait, the clock's
        // event would have left nothing ready.
        let (other, mut other_writer) = std::io::pipe().expect("a pipe");
        poll.add(&other, Token::first(2, 0), Watch::Read)
            .expect("watched");
        let writing = std::thread::spawn(move || {
            #[expect(
                clippy::disallowed_methods,
                reason = "debt (ci/pauses.tsv): the disarmed moment is let pass while the \
                          wait goes on, which is the subject; the event it should wait on \
                          instead: a timer descriptor of the test's own, armed past that moment"
            )]
            std::thread::sleep(short * 2);
            other_writer.write_all(b"x").expect("written");
        });
        poll.wait(None, &mut ready).expect("waited");
        assert_eq!(ready, [Token::first(2, 0)]);
        writing.join().expect("written");
    }

    #[test]
    fn a_timespec_is_the_duration_where_it_fits_and_the_longest_where_not() {
        assert_eq!(
            super::timespec(Duration::new(3, 7)),
            Timespec {
                tv_sec: 3,
                tv_nsec: 7
            }
        );
        assert_eq!(super::timespec(Duration::MAX).tv_sec, i64::MAX);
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
