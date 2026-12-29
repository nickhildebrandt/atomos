// SPDX-License-Identifier: Apache-2.0
//
// The interface follows rustix 1.1.6's `event::epoll` by Dan Gohman and the
// rustix contributors, under the Apache License 2.0 (ATTRIBUTION.md); the
// instance always close-on-exec and the wait by epoll_pwait2(2) are
// atomos's own.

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
        /// `EPOLLET`: told once each time the kernel wakes the descriptor's
        /// waiters -- for a Unix stream socket watched for [`Self::OUT`],
        /// each time its peer's reading lets go of what it sent while a
        /// quarter of its send buffer or less is unread -- not for as long
        /// as it is ready.
        const EDGE = libc::EPOLLET.cast_unsigned();

        // What the kernel answers keeps every bit it set (`EPOLLHUP`,
        // `EPOLLERR`, which it reports whether asked or not).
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
/// time waits for a timerfd instead (measurement 0137).
///
/// # Errors
///
/// What the kernel answered: [`Errno::INTR`] where a signal came first --
/// a handler's, or a stop and a continue, which interrupt it with no
/// handler installed (signal(7)) -- and [`Errno::INVAL`] for a timeout out
/// of range. `events` then holds none.
pub fn wait(
    epoll: impl AsFd,
    events: &mut Events,
    timeout: Option<&Timespec>,
) -> Result<usize, Errno> {
    events.told = 0;
    let timeout = timeout.map(|timeout| timeout.raw());
    let told = raw::event::epoll_pwait2(epoll.as_fd(), &mut events.raw, timeout.as_ref())?;
    events.told = told;
    Ok(told)
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::os::fd::OwnedFd;
    use std::sync::mpsc::RecvTimeoutError;
    use std::time::{Duration, Instant};

    use atomos_syscall_process::Errno;
    use atomos_syscall_process::process::Signal;
    use proptest::prelude::*;

    use super::{Event, EventFlags, Events};
    use crate::process::PidfdFlags;
    use crate::time::Timespec;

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

    /// Verifies: R22.64, REQ-BUS-154. Technique: state transition. Oracle:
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
        // Waited for, never only looked at: a child another test forks
        // meanwhile holds a copy of the writer, and the hang-up comes as
        // that child ends -- at the latest when `forked` kills it, so as
        // long as that.
        let mut events = Events::with_capacity(1);
        let within = Timespec::from(crate::raw::process::FORKED_WITHIN);
        assert_eq!(super::wait(&epoll, &mut events, Some(&within)), Ok(1));
        let told = events.iter().next().expect("one event");
        assert_eq!(
            told.flags,
            EventFlags::from_bits_retain(libc::EPOLLHUP.cast_unsigned())
        );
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

    /// What this thread has waited for a processor since it began: the
    /// second field of its `schedstat`, which the kernel counts up each time
    /// the thread is given a processor, and so whole for the thread itself.
    fn queued() -> Duration {
        let schedstat =
            std::fs::read_to_string("/proc/thread-self/schedstat").expect("its schedstat");
        let nanoseconds = schedstat
            .split_whitespace()
            .nth(1)
            .and_then(|field| field.parse().ok())
            .expect("its wait for a processor");
        Duration::from_nanos(nanoseconds)
    }

    /// What this thread has waited for a processor since it had waited
    /// `before`.
    fn queued_since(before: Duration) -> Duration {
        queued().saturating_sub(before)
    }

    /// The timeout [`whole_waits`] waits for, as a length and as the wait
    /// takes it.
    const ASKED: Duration = Duration::from_micros(300);
    const TIMEOUT: Timespec = Timespec {
        tv_sec: 0,
        tv_nsec: 300_000,
    };

    /// The shortest of `count` waits of [`TIMEOUT`] on `epoll`, which
    /// watches nothing, each counted in the thread's own time -- the clock
    /// less what it waited for a processor once its timer had fired, which
    /// a loaded machine's run queue adds and the wait does not (§5d rule
    /// 45; atomos-testkit's `own_time`, which this crate's tests cannot
    /// reach: the testkit depends on it).
    ///
    /// Each counts only whole: one a signal ended (`EINTR`), with no event,
    /// measured no timeout and is made again. A test's process is
    /// interrupted so without any handler of its own: glibc's
    /// `posix_spawn(3)` blocks every signal in the spawning thread until
    /// its child has executed its program, so a child whose `execve` fails
    /// -- `spawn`'s test of a program that is not there -- ends with its
    /// `SIGCHLD` blocked by the thread it is the child of; the kernel then
    /// queues the signal, where it drops an ignored one, wakes another
    /// thread for it, and that thread's epoll wait answers `EINTR` before
    /// the signal is found ignored and dropped. A thread that started a
    /// missing program by `pidfd_spawn(3)` 20,000 times in two seconds ended
    /// a sibling's wait so 14,268 times, against none for 4,400 starts of
    /// `/bin/true` (atomos-build3, 2026-12-23).
    fn whole_waits(epoll: &OwnedFd, count: usize) -> Duration {
        let mut events = Events::with_capacity(1);
        (0..count)
            .map(|_| {
                crate::io::retry_on_intr(|| {
                    let queued = queued();
                    let started = Instant::now();
                    let waited = super::wait(epoll, &mut events, Some(&TIMEOUT));
                    let took = started.elapsed();
                    assert_eq!(events.iter().count(), 0);
                    waited.map(|told| {
                        assert_eq!(told, 0);
                        assert!(took >= ASKED, "{took:?}");
                        took.saturating_sub(queued_since(queued))
                    })
                })
                .expect("a whole wait")
            })
            .min()
            .expect("a wait at least")
    }

    #[test]
    fn a_timeout_is_kept_below_a_millisecond() {
        let epoll = super::create().expect("an instance");
        let shortest = whole_waits(&epoll, 20);
        // epoll_wait(2) would have waited a whole millisecond at least.
        assert!(shortest < Duration::from_millis(1), "{shortest:?}");
    }

    /// `SIGUSR1` caught, its calls restarted where the kernel restarts
    /// them -- which an epoll wait it never is (signal(7)) -- by
    /// atomos-syscall-process's handler, which only counts: no other test of
    /// this crate's sends it.
    fn caught() {
        atomos_syscall_process::process::note_signals(&[Signal::USR1]).expect("caught");
    }

    /// The calling thread's descriptor (`PIDFD_THREAD`), which a signal is
    /// sent to that thread alone through.
    fn this_thread() -> OwnedFd {
        let thread = crate::thread::gettid().expect("its ID");
        crate::process::pidfd_open(thread, PidfdFlags::THREAD).expect("its descriptor")
    }

    #[test]
    fn a_signal_that_comes_first_ends_the_wait_with_no_event() {
        caught();
        let epoll = super::create().expect("an instance");
        let (handing, handed) = std::sync::mpsc::channel();
        let (answered, heard) = std::sync::mpsc::channel();
        let waiter = std::thread::spawn(move || {
            handing.send(this_thread()).expect("told");
            let mut events = Events::with_capacity(1);
            let started = Instant::now();
            let answer = super::wait(
                &epoll,
                &mut events,
                Some(&Timespec::from(answered_within())),
            );
            let took = started.elapsed();
            answered.send(()).expect("told");
            (answer, events.iter().count(), took)
        });
        let thread = handed.recv().expect("its descriptor");
        // A signal that comes before the thread is inside its wait is taken
        // by the handler there and ends nothing; nothing tells when it is
        // inside, so the signal is sent again each millisecond until the
        // wait answers -- within its timeout, whether a signal ended it or
        // not. A thread that has ended is no longer there to be sent one.
        loop {
            let sent = crate::process::pidfd_send_signal(&thread, Signal::USR1);
            assert!(matches!(sent, Ok(()) | Err(Errno::SRCH)), "{sent:?}");
            if heard.recv_timeout(Duration::from_millis(1)) != Err(RecvTimeoutError::Timeout) {
                break;
            }
        }
        let (answer, told, took) = waiter.join().expect("the waiter ended well");
        assert_eq!(answer, Err(Errno::INTR));
        assert_eq!(told, 0);
        assert!(took < answered_within(), "{took:?}");
    }

    /// The timeout of the wait a signal is to end: a thread's answer
    /// (§5d rule 35).
    fn answered_within() -> Duration {
        atomos_testkit::timeout::Timeout::Answer.duration()
    }

    proptest! {
        // Each case is twenty waits and up to seven signals, some
        // milliseconds of the test's; sixteen cases place signals before,
        // inside and after the waits many times over (§5d rule 34).
        #![proptest_config(atomos_testkit::properties::with_cases(16))]

        /// However the signals fall on the waits -- each before, inside or
        /// after one -- every whole wait lasts its timeout at least, and the
        /// shortest still less than a millisecond.
        #[test]
        fn signals_at_any_moment_leave_the_timeout_kept_below_a_millisecond(
            moments in prop::collection::vec(0_u64..8_000, 1..8),
        ) {
            caught();
            let epoll = super::create().expect("an instance");
            let (handing, handed) = std::sync::mpsc::channel();
            let mut moments = moments;
            moments.sort_unstable();
            let sender = std::thread::spawn(move || {
                let thread: OwnedFd = handed.recv().expect("its descriptor");
                let started = Instant::now();
                for moment in moments {
                    // The waits' own schedule: microseconds from the first.
                    #[expect(
                        clippy::disallowed_methods,
                        reason = "the case's subject: signals at the moments the case drew, \
                                  which no event marks"
                    )]
                    std::thread::sleep(
                        Duration::from_micros(moment).saturating_sub(started.elapsed()),
                    );
                    crate::process::pidfd_send_signal(&thread, Signal::USR1).expect("sent");
                }
            });
            handing.send(this_thread()).expect("told");
            let shortest = whole_waits(&epoll, 20);
            sender.join().expect("the sender ended well");
            prop_assert!(shortest < Duration::from_millis(1), "{:?}", shortest);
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
        assert_eq!(libc::EPOLLHUP.cast_unsigned(), kernel::EPOLLHUP);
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
