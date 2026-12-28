// SPDX-License-Identifier: MIT OR Apache-2.0

//! Follows `rustix`: `src/backend/libc/event/epoll.rs`, `src/event/epoll.rs`;
//! the instance always close-on-exec and the wait by `epoll_pwait2(2)` are
//! atomos's own.
//!
//! epoll(7): many descriptors watched at once, one call telling which of
//! them are ready.
//!
//! An instance is a descriptor of its own ([`create`]); a descriptor is
//! added to it with what it is watched for and a number of the caller's
//! that comes back with each event ([`add`], [`modify`], [`delete`]), and
//! [`wait`] returns the events of those ready. Registrations are
//! level-triggered: a descriptor that stays ready is told again at every
//! wait.

use std::os::fd::{AsFd, OwnedFd};

use atomos_syscall_process::Errno;
use bitflags::bitflags;

use crate::raw;
use crate::time::Timespec;

bitflags! {
    /// `EPOLL*`: what a descriptor is watched for, and what it was ready
    /// for.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct EventFlags: u32 {
        /// `EPOLLIN`: there is something to read.
        const IN = libc::EPOLLIN as u32;
        /// `EPOLLOUT`: something can be written without waiting -- for a
        /// Unix stream socket, once at most a quarter of its send buffer is
        /// unread by its peer.
        const OUT = libc::EPOLLOUT as u32;
        /// `EPOLLPRI`: something exceptional -- for a pressure trigger,
        /// that its stall was reached within its window; for a file of
        /// the kernel's that it notifies, such as a control group's
        /// `cgroup.events`, that it changed since it was last read.
        const PRI = libc::EPOLLPRI as u32;
        /// `EPOLLERR`: the descriptor failed -- reported whether asked for
        /// or not.
        const ERROR = libc::EPOLLERR as u32;
        /// `EPOLLHUP`: the other end hung up -- reported whether asked for
        /// or not.
        const HUP = libc::EPOLLHUP as u32;
        /// `EPOLLEXCLUSIVE`: of the epoll instances that wait on one file,
        /// one is woken for each readiness rather than all -- given only
        /// as the file is added, never by a change.
        const EXCLUSIVE = libc::EPOLLEXCLUSIVE as u32;
        /// `EPOLLET`: watched edge-triggered -- a readiness told once each
        /// time it comes, not for as long as it lasts (epoll(7)).
        const EDGE_TRIGGERED = libc::EPOLLET.cast_unsigned();

        /// `EPOLLET`: told once each time the kernel wakes the descriptor's
        /// waiters -- for a Unix stream socket watched for [`Self::OUT`],
        /// each time its peer's reading lets go of what it sent while a
        /// quarter of its send buffer or less is unread -- not for as long
        /// as it is ready.
        const EDGE = libc::EPOLLET.cast_unsigned();

        // What the kernel answers keeps every bit it set.
        const _ = !0;
    }
}

/// One event: what a descriptor was ready for, and the number it was added
/// with (`struct epoll_event`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Event {
    /// What it is watched for, or was ready for.
    pub flags: EventFlags,
    /// The caller's number, handed back with each of its events.
    pub data: u64,
}

impl Event {
    /// The event as the kernel reads and writes it.
    const fn raw(self) -> libc::epoll_event {
        libc::epoll_event {
            events: self.flags.bits(),
            u64: self.data,
        }
    }

    /// The event the kernel wrote.
    const fn of(raw: libc::epoll_event) -> Self {
        Self {
            flags: EventFlags::from_bits_retain(raw.events),
            data: raw.u64,
        }
    }
}

/// Room for the events one [`wait`] returns, reused from one wait to the
/// next: the events of the last wait, and room for as many next time.
#[derive(Debug)]
pub struct Events {
    raw: Vec<libc::epoll_event>,
    told: usize,
}

impl Events {
    /// Room for `capacity` events a wait, at least one.
    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            raw: vec![libc::epoll_event { events: 0, u64: 0 }; capacity.max(1)],
            told: 0,
        }
    }

    /// The events the last wait returned, in the kernel's order.
    pub fn iter(&self) -> impl Iterator<Item = Event> + '_ {
        self.raw[..self.told].iter().copied().map(Event::of)
    }
}

/// `epoll_create1(2)`: a new instance, closed when the process executes a
/// program (`EPOLL_CLOEXEC`) -- there is no other way to make one.
///
/// # Errors
///
/// What the kernel answered: `EMFILE` where the process has as many
/// descriptors as it may.
pub fn create() -> Result<OwnedFd, Errno> {
    raw::event::epoll_create1(libc::EPOLL_CLOEXEC)
}

/// `epoll_ctl(2)` with `EPOLL_CTL_ADD`: `file` watched by `epoll` for
/// `event.flags`, its events numbered `event.data`.
///
/// # Errors
///
/// What the kernel answered: [`Errno::EXIST`] where it is watched already,
/// [`Errno::PERM`] for a file epoll cannot watch (a regular file).
pub fn add(epoll: impl AsFd, file: impl AsFd, event: Event) -> Result<(), Errno> {
    let mut raw = event.raw();
    raw::event::epoll_ctl(
        epoll.as_fd(),
        libc::EPOLL_CTL_ADD,
        file.as_fd(),
        Some(&mut raw),
    )
}

/// `epoll_ctl(2)` with `EPOLL_CTL_MOD`: what `file` is watched for and the
/// number its events carry, changed.
///
/// # Errors
///
/// What the kernel answered: [`Errno::NOENT`] where it is not watched.
pub fn modify(epoll: impl AsFd, file: impl AsFd, event: Event) -> Result<(), Errno> {
    let mut raw = event.raw();
    raw::event::epoll_ctl(
        epoll.as_fd(),
        libc::EPOLL_CTL_MOD,
        file.as_fd(),
        Some(&mut raw),
    )
}

/// `epoll_ctl(2)` with `EPOLL_CTL_DEL`: `file` no longer watched.
///
/// # Errors
///
/// What the kernel answered: [`Errno::NOENT`] where it is not watched.
pub fn delete(epoll: impl AsFd, file: impl AsFd) -> Result<(), Errno> {
    raw::event::epoll_ctl(epoll.as_fd(), libc::EPOLL_CTL_DEL, file.as_fd(), None)
}

/// `epoll_pwait2(2)`, with the thread's own signal mask: returns once a
/// watched descriptor is ready or `timeout` has passed -- never, for
/// `None` -- with the events of those ready in `events`, at most as many as
/// it has room for; how many.
///
/// The timeout is written to the nanosecond, as `epoll_wait(2)`'s whole
/// milliseconds are not, but the kernel may end the wait later by the
/// thread's timer slack (prctl(2), `PR_SET_TIMERSLACK`; 50 µs by default) or
/// a thousandth of the timeout -- a two-hundredth for a thread of positive
/// nice value -- whichever is more, at most 100 ms: a wait that must end on
/// time waits for a timerfd instead (measurement 0137). A signal never ends
/// the wait sooner, and one that interrupts it -- the kernel never restarts
/// an epoll wait -- leaves it what is left (the [module](super)'s words).
///
/// # Errors
///
/// What the kernel answered: [`Errno::INVAL`] for a timeout out of range,
/// `events` then holding none; never [`Errno::INTR`].
pub fn wait(
    epoll: impl AsFd,
    events: &mut Events,
    timeout: Option<&Timespec>,
) -> Result<usize, Errno> {
    events.told = 0;
    let told = super::uninterrupted(timeout, |left| {
        raw::event::epoll_pwait2(epoll.as_fd(), &mut events.raw, left)
    })?;
    events.told = told;
    Ok(told)
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::time::{Duration, Instant};

    use atomos_syscall_process::Errno;
    use proptest::prelude::*;

    use super::{Event, EventFlags, Events};
    use crate::time::Timespec;

    /// The timeout of the waits signals fall on, a test's subject.
    const HELD: Duration = Duration::from_millis(40);

    /// No time at all: the wait only looks.
    const LOOK: Timespec = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };

    #[test]
    fn a_descriptor_with_something_to_read_is_told_with_its_number() {
        let epoll = super::create().expect("an instance");
        let (reader, mut writer) = std::io::pipe().expect("a pipe");
        let (quiet, _quiet_writer) = std::io::pipe().expect("a pipe");
        let watched = |data| Event {
            flags: EventFlags::IN,
            data,
        };
        super::add(&epoll, &reader, watched(7)).expect("added");
        super::add(&epoll, &quiet, watched(8)).expect("added");
        let mut events = Events::with_capacity(4);
        assert_eq!(super::wait(&epoll, &mut events, Some(&LOOK)), Ok(0));
        assert_eq!(events.iter().count(), 0);
        writer.write_all(b"x").expect("written");
        assert_eq!(super::wait(&epoll, &mut events, None), Ok(1));
        assert_eq!(events.iter().collect::<Vec<_>>(), [watched(7)]);
        // Level-triggered: still unread, told again.
        assert_eq!(super::wait(&epoll, &mut events, Some(&LOOK)), Ok(1));
        // Its number changed, it comes with the new one.
        super::modify(&epoll, &reader, watched(9)).expect("modified");
        assert_eq!(super::wait(&epoll, &mut events, Some(&LOOK)), Ok(1));
        assert_eq!(events.iter().collect::<Vec<_>>(), [watched(9)]);
        // Taken out, it is told no more.
        super::delete(&epoll, &reader).expect("deleted");
        assert_eq!(super::wait(&epoll, &mut events, Some(&LOOK)), Ok(0));
    }

    #[test]
    fn a_socket_is_told_writable_until_its_peer_leaves_it_full_and_again_once_it_reads() {
        // State transition of a Unix stream socket watched for `OUT`: free,
        // full (the peer reads nothing), and free again once the peer read
        // what was written.
        use std::io::Read as _;
        use std::os::unix::net::UnixStream;

        let epoll = super::create().expect("an instance");
        let (mut ours, mut theirs) = UnixStream::pair().expect("a socket pair");
        ours.set_nonblocking(true).expect("non-blocking");
        let writable = Event {
            flags: EventFlags::OUT,
            data: 3,
        };
        super::add(&epoll, &ours, writable).expect("added");
        let mut events = Events::with_capacity(1);
        assert_eq!(super::wait(&epoll, &mut events, Some(&LOOK)), Ok(1));
        assert_eq!(events.iter().collect::<Vec<_>>(), [writable]);
        let mut written = 0;
        while let Ok(count) = ours.write(&[0; 4096]) {
            written += count;
        }
        assert_eq!(super::wait(&epoll, &mut events, Some(&LOOK)), Ok(0));
        let mut read = vec![0; written];
        theirs.read_exact(&mut read).expect("read");
        assert_eq!(super::wait(&epoll, &mut events, Some(&LOOK)), Ok(1));
    }

    /// Verifies: R22.64. Technique: state transition. Oracle:
    /// epoll(7), "edge-triggered"; unix(7).
    ///
    /// A Unix stream socket watched for `OUT` by its edge, with a message
    /// unread: told once as it is watched, then not while its peer reads
    /// nothing, though it stays writable, and once more as the peer reads.
    #[test]
    fn a_socket_watched_by_its_edge_is_told_once_each_time_its_peer_reads() {
        use std::io::Read as _;
        use std::os::unix::net::UnixStream;

        let epoll = super::create().expect("an instance");
        let (mut ours, mut theirs) = UnixStream::pair().expect("a socket pair");
        ours.write_all(b"unread").expect("written");
        let edge = Event {
            flags: EventFlags::OUT | EventFlags::EDGE,
            data: 5,
        };
        super::add(&epoll, &ours, edge).expect("added");
        let mut events = Events::with_capacity(1);
        assert_eq!(super::wait(&epoll, &mut events, Some(&LOOK)), Ok(1));
        assert_eq!(super::wait(&epoll, &mut events, Some(&LOOK)), Ok(0));
        let mut read = [0; 6];
        theirs.read_exact(&mut read).expect("read");
        assert_eq!(super::wait(&epoll, &mut events, Some(&LOOK)), Ok(1));
        assert_eq!(
            events.iter().map(|event| event.data).collect::<Vec<_>>(),
            [5]
        );
        assert_eq!(super::wait(&epoll, &mut events, Some(&LOOK)), Ok(0));
    }

    #[test]
    fn a_hang_up_is_told_though_it_was_not_asked_for() {
        let epoll = super::create().expect("an instance");
        let (reader, writer) = std::io::pipe().expect("a pipe");
        super::add(
            &epoll,
            &reader,
            Event {
                flags: EventFlags::empty(),
                data: 1,
            },
        )
        .expect("added");
        drop(writer);
        // Waited for, never only looked at: a child another test starts
        // meanwhile holds a copy of the writer from its fork until it
        // executes its program, which closes it -- every descriptor here is
        // closed on `exec` -- and the hang-up comes then.
        let mut events = Events::with_capacity(1);
        let within = Timespec::from(atomos_testkit::timeout::Timeout::Answer.duration());
        assert_eq!(super::wait(&epoll, &mut events, Some(&within)), Ok(1));
        let told = events.iter().next().expect("one event");
        assert_eq!(told.flags, EventFlags::HUP);
    }

    /// A wait is told the room its buffer has, and the count it returns, and
    /// the events read, are at most that room.
    ///
    /// Verifies: SC-3
    #[test]
    fn a_wait_returns_no_more_events_than_it_has_room_for() {
        let epoll = super::create().expect("an instance");
        let mut pipes = Vec::new();
        for data in 0..3 {
            let (reader, mut writer) = std::io::pipe().expect("a pipe");
            writer.write_all(b"x").expect("written");
            super::add(
                &epoll,
                &reader,
                Event {
                    flags: EventFlags::IN,
                    data,
                },
            )
            .expect("added");
            pipes.push((reader, writer));
        }
        // Room for none is room for one.
        let mut events = Events::with_capacity(0);
        assert_eq!(super::wait(&epoll, &mut events, None), Ok(1));
        let mut events = Events::with_capacity(2);
        assert_eq!(super::wait(&epoll, &mut events, None), Ok(2));
        assert_eq!(events.iter().count(), 2);
    }

    /// The timeout [`a_timeout_is_kept_below_a_millisecond`]'s waits wait
    /// for, as a length and as the wait takes it.
    const ASKED: Duration = Duration::from_micros(300);
    const TIMEOUT: Timespec = Timespec {
        tv_sec: 0,
        tv_nsec: 300_000,
    };

    #[test]
    fn a_timeout_is_kept_below_a_millisecond() {
        let epoll = super::create().expect("an instance");
        let mut events = Events::with_capacity(1);
        // The shortest of twenty waits on an instance that watches nothing,
        // each counted in the thread's own time: the clock less what it
        // waited for a processor once its timer had fired, which a loaded
        // machine's run queue adds and the wait does not.
        let shortest = (0..20)
            .map(|_| {
                let ((answered, took), own) = atomos_testkit::own_time::own_time(|| {
                    let started = Instant::now();
                    (
                        super::wait(&epoll, &mut events, Some(&TIMEOUT)),
                        started.elapsed(),
                    )
                });
                assert_eq!(answered, Ok(0));
                assert!(took >= ASKED, "{took:?}");
                own
            })
            .min()
            .expect("twenty waits");
        // epoll_wait(2) would have waited a whole millisecond at least.
        assert!(shortest < Duration::from_millis(1), "{shortest:?}");
    }

    /// An epoll wait on an instance that watches nothing.
    fn waited_for_nothing(timeout: &Timespec) -> Result<usize, Errno> {
        let epoll = super::create().expect("an instance");
        super::wait(&epoll, &mut Events::with_capacity(1), Some(timeout))
    }

    /// An epoll wait that signals keep interrupting -- which the
    /// kernel never restarts -- ends at its timeout. Technique: state
    /// transition under load, as poll's storm. Oracle: the module's words;
    /// nothing ready, never sooner than its timeout, within four times it
    /// in its own time, where a wait given its whole timeout again after
    /// each signal would last eleven times it.
    #[test]
    fn a_storm_of_signals_neither_ends_an_epoll_wait_nor_holds_it_past_its_timeout() {
        let seen = crate::event::tests::signalled_wait(
            HELD,
            crate::event::tests::storm(HELD),
            waited_for_nothing,
        );
        assert_eq!(seen.answered, Ok(0), "{}", seen.said);
        assert!(seen.took >= HELD, "{}", seen.said);
        assert!(seen.own < 4 * HELD, "{}", seen.said);
    }

    proptest! {
        // Each case is a whole wait of `HELD`, 40 ms; sixteen place signals
        // before, inside and after it many times over (§5d rule 34).
        #![proptest_config(atomos_testkit::properties::with_cases(16))]

        /// No signal ends an epoll wait sooner than its timeout,
        /// or makes it answer anything but that nothing is ready.
        /// Technique: property, signals at moments drawn before, inside and
        /// after the wait. Oracle: the module's words.
        #[test]
        fn signals_at_any_moment_never_end_an_epoll_wait_before_its_timeout(
            moments in prop::collection::vec(0..2 * HELD.as_micros(), 1..8),
        ) {
            let moments = moments
                .into_iter()
                .filter_map(|moment| u64::try_from(moment).ok())
                .map(Duration::from_micros)
                .collect();
            let seen = crate::event::tests::signalled_wait(HELD, moments, waited_for_nothing);
            prop_assert_eq!(seen.answered, Ok(0), "{}", seen.said);
            prop_assert!(seen.took >= HELD, "{}", seen.said);
        }
    }

    #[test]
    fn what_the_kernel_refuses_is_its_error() {
        let epoll = super::create().expect("an instance");
        let (reader, _writer) = std::io::pipe().expect("a pipe");
        let watched = Event {
            flags: EventFlags::IN,
            data: 0,
        };
        assert_eq!(super::modify(&epoll, &reader, watched), Err(Errno::NOENT));
        assert_eq!(super::delete(&epoll, &reader), Err(Errno::NOENT));
        super::add(&epoll, &reader, watched).expect("added");
        assert_eq!(super::add(&epoll, &reader, watched), Err(Errno::EXIST));
        // A regular file is always ready, and epoll refuses to watch one.
        let directory = tempfile::tempdir().expect("a directory");
        let file = std::fs::File::create(directory.path().join("file")).expect("a file");
        assert_eq!(super::add(&epoll, &file, watched), Err(Errno::PERM));
        let mut events = Events::with_capacity(1);
        let wrong = Timespec {
            tv_sec: 0,
            tv_nsec: -1,
        };
        assert_eq!(
            super::wait(&epoll, &mut events, Some(&wrong)),
            Err(Errno::INVAL)
        );
        assert_eq!(events.iter().count(), 0);
        // A descriptor that is no instance.
        assert_eq!(
            super::wait(&reader, &mut events, Some(&LOOK)),
            Err(Errno::INVAL)
        );
    }

    #[test]
    fn the_instance_is_closed_on_exec() {
        let epoll = super::create().expect("an instance");
        let flags = crate::io::fcntl_getfd(&epoll).expect("its flags");
        assert!(flags.contains(crate::io::FdFlags::CLOEXEC), "{flags:?}");
    }

    #[test]
    fn the_flags_and_the_event_are_the_kernel_s() {
        use linux_raw_sys::general as kernel;
        assert_eq!(EventFlags::IN.bits(), kernel::EPOLLIN);
        assert_eq!(EventFlags::OUT.bits(), kernel::EPOLLOUT);
        assert_eq!(EventFlags::PRI.bits(), kernel::EPOLLPRI);
        assert_eq!(EventFlags::ERROR.bits(), kernel::EPOLLERR);
        assert_eq!(EventFlags::HUP.bits(), kernel::EPOLLHUP);
        assert_eq!(EventFlags::EDGE_TRIGGERED.bits(), kernel::EPOLLET);
        assert_eq!(libc::EPOLL_CLOEXEC.cast_unsigned(), kernel::EPOLL_CLOEXEC);
        assert_eq!(libc::EPOLL_CTL_ADD.cast_unsigned(), kernel::EPOLL_CTL_ADD);
        assert_eq!(libc::EPOLL_CTL_MOD.cast_unsigned(), kernel::EPOLL_CTL_MOD);
        assert_eq!(libc::EPOLL_CTL_DEL.cast_unsigned(), kernel::EPOLL_CTL_DEL);
        // x86-64's event is packed: twelve bytes, its number at four.
        assert_eq!(
            size_of::<libc::epoll_event>(),
            size_of::<kernel::epoll_event>()
        );
        assert_eq!(size_of::<libc::epoll_event>(), 12);
        assert_eq!(
            std::mem::offset_of!(libc::epoll_event, u64),
            std::mem::offset_of!(kernel::epoll_event, data)
        );
    }
}
