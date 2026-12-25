// SPDX-License-Identifier: MIT OR Apache-2.0

//! Follows `rustix`: `src/backend/libc/event/poll_fd.rs`,
//! `src/backend/libc/event/types.rs`, `src/event/eventfd.rs`,
//! `src/event/poll.rs`; changed by atomos as the crate's `ATTRIBUTION.md` says
//! file by file.
//!
//! Waiting until a descriptor is ready: poll(2), and many at once by
//! epoll(7) in [`epoll`]; and eventfd(2), a counter on a descriptor that
//! another thread makes ready by adding to it.
//!
//! **A wait is held to its timeout, whatever signals come.** The kernel
//! ends a wait for descriptors with `EINTR` where a signal's handler ran
//! in the waiting thread -- `poll(2)` and `epoll_wait(2)` alike, whatever
//! `SA_RESTART` says (signal(7)) -- and an epoll wait with no handler at
//! all: after a stop and a continue (a debugger, a cgroup's freezer), and
//! where the thread was woken for a signal another thread blocks. A child
//! that ends while the thread it is the child of blocks `SIGCHLD` -- glibc's
//! `posix_spawn(3)` blocks every signal until its child has executed its
//! program, so a child whose `execve` fails ends inside that window -- has
//! its signal queued where an ignored one is dropped, and the kernel wakes
//! another thread for it (`complete_signal`), whose epoll wait fails
//! before the signal is found ignored. So [`poll`] and [`epoll::wait`]
//! -- through atomos-syscall-process's `event`, the one wrapper of
//! `poll(2)` and of the wait so held --
//! keep the timeout by the monotonic clock from their call, and a wait a
//! signal interrupts is made again with what is left: never sooner than
//! its timeout, and later only by as long as the thread was kept from
//! running past it (stopped, or in a handler). No caller handles `EINTR`
//! from them; a program that must wake for a signal while it waits
//! watches a signalfd ([`crate::signal::signalfd`]), as atomos-event-loop's
//! sources do.

use std::os::fd::{AsFd, OwnedFd};
use std::time::Instant;

use atomos_syscall_process::Errno;
use bitflags::bitflags;

use crate::raw;
use crate::time::Timespec;

pub mod epoll;

bitflags! {
    /// `POLL*`: what a descriptor is waited to be ready for, and what it
    /// was.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct PollFlags: u16 {
        /// `POLLIN`: there is something to read.
        const IN = libc::POLLIN as u16;
        /// `POLLOUT`: something can be written without waiting.
        const OUT = libc::POLLOUT as u16;
        /// `POLLERR`: an error is pending; answered, never asked for.
        const ERROR = libc::POLLERR as u16;
        /// `POLLHUP`: hung up -- a pipe's writer gone, a socket shut down
        /// both ways; answered, never asked for.
        const HUP = libc::POLLHUP as u16;
        /// `POLLNVAL`: the number is no open descriptor; answered, never
        /// asked for.
        const NVAL = libc::POLLNVAL as u16;
        /// `POLLPRI`: something exceptional -- for a sysfs attribute, that
        /// the kernel changed it (`sysfs_notify`), read again to wait anew.
        const PRI = libc::POLLPRI as u16;
        /// `POLLRDHUP`: a socket shut down for reading -- the peer done
        /// writing, or a listening socket shut by a holder of it; answered
        /// only where asked for.
        const READ_HANG_UP = libc::POLLRDHUP as u16;

        // What the kernel answers keeps every bit it set, the ones it says
        // unasked (`POLLERR`, `POLLHUP`) too.
        const _ = !0;
    }
}

bitflags! {
    /// `EFD_*` of eventfd(2): how the descriptor is made.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct EventfdFlags: u32 {
        /// `EFD_NONBLOCK`: a read of a counter at nought answers
        /// [`Errno::AGAIN`] rather than waiting.
        const NONBLOCK = libc::EFD_NONBLOCK as u32;
    }
}

/// `eventfd(2)`: a counter of 64 bits on a descriptor -- closed when the process executes a program, whatever `flags` say
/// (`EFD_CLOEXEC`) --, starting at
/// `initial`. A write of eight bytes adds their number to it, in the
/// machine's byte order; a read of eight answers it and sets it to nought;
/// the descriptor is readable while it is not nought.
///
/// # Errors
///
/// What the kernel answered: [`Errno::MFILE`] where the process has no
/// descriptor left.
pub fn eventfd(initial: u32, flags: EventfdFlags) -> Result<OwnedFd, Errno> {
    raw::event::eventfd(initial, flags.bits().cast_signed() | libc::EFD_CLOEXEC)
}

/// One descriptor waited for, `struct pollfd`, borrowed for as long as the
/// value lives: atomos-syscall-process's, the one wrapper's, typed.
#[derive(Debug, Clone, Copy)]
pub struct PollFd<'a>(atomos_syscall_process::event::PollFd<'a>);

impl<'a> PollFd<'a> {
    /// `file` waited for until it is ready for `events`.
    #[must_use]
    pub fn new(file: &'a impl AsFd, events: PollFlags) -> Self {
        Self(atomos_syscall_process::event::PollFd::new(
            file.as_fd(),
            events.bits().cast_signed(),
        ))
    }

    /// What it was ready for when [`poll`] returned: none where it timed
    /// out.
    #[must_use]
    pub fn revents(&self) -> PollFlags {
        PollFlags::from_bits_retain(self.0.revents().cast_unsigned())
    }
}

/// `poll(2)`: returns once one of `descriptors` is ready, or `timeout` has
/// passed by the monotonic clock -- never, for `None`; how many are. A
/// signal never ends the wait sooner, and one that interrupts it leaves it
/// what is left (the module's words).
///
/// # Errors
///
/// What the kernel answered: [`Errno::INVAL`] for a timeout out of range;
/// never [`Errno::INTR`].
pub fn poll(descriptors: &mut [PollFd<'_>], timeout: Option<&Timespec>) -> Result<usize, Errno> {
    let mut beneath: Vec<atomos_syscall_process::event::PollFd<'_>> =
        descriptors.iter().map(|descriptor| descriptor.0).collect();
    let ready = atomos_syscall_process::event::poll(&mut beneath, left_of(timeout))?;
    for (descriptor, answered) in descriptors.iter_mut().zip(beneath) {
        descriptor.0 = answered;
    }
    Ok(ready)
}

/// `wait` given `timeout`, and given what is left of it again each time a
/// signal ends it first (`EINTR`): atomos-syscall-process's
/// `event::uninterrupted`, the one place a wait for descriptors is held to
/// its timeout (the module's words), by the monotonic clock from the first
/// call. A timeout that is no length is handed on as it is, for the kernel
/// to refuse.
fn uninterrupted<T>(
    timeout: Option<&Timespec>,
    wait: impl FnMut(Option<&libc::timespec>) -> Result<T, Errno>,
) -> Result<T, Errno> {
    atomos_syscall_process::event::uninterrupted(left_of(timeout), wait)
}

/// What is left of `timeout` after what has passed of a wait, as the
/// kernel takes it: none where there is none.
fn left_of(
    timeout: Option<&Timespec>,
) -> impl Fn(std::time::Duration) -> Option<libc::timespec> + '_ {
    move |passed| timeout.map(|asked| asked.left_after(passed).raw())
}

/// [`poll`] until `deadline` -- never, for `None`: how many of
/// `descriptors` are ready, nought where the deadline came first. A signal
/// that comes meanwhile ends no wait sooner ([`poll`]).
///
/// The one bounded wait on descriptors every program of atomos makes: a
/// child's end on its pidfd beside a word on a pipe or an eventfd, a
/// file's change by inotify, a socket's readiness.
///
/// # Errors
///
/// What the kernel answered but [`Errno::INTR`].
#[expect(
    clippy::disallowed_methods,
    reason = "atomos-syscall's own poll(2), held to a deadline: the one wait a program's single descriptor is waited on by (ci/owners.tsv, decision 0149)"
)]
pub fn poll_until(
    descriptors: &mut [PollFd<'_>],
    deadline: Option<Instant>,
) -> Result<usize, Errno> {
    let timeout =
        deadline.map(|deadline| Timespec::from(deadline.saturating_duration_since(Instant::now())));
    poll(descriptors, timeout.as_ref())
}

#[cfg(test)]
pub(crate) mod tests {
    use std::io::Write as _;
    use std::time::{Duration, Instant};

    use atomos_syscall_process::Errno;
    use atomos_testkit::timeout::Timeout;
    use proptest::prelude::*;

    use super::{PollFd, PollFlags, poll_until};
    use crate::time::Timespec;

    /// A test's signals: `SIGUSR1` caught by atomos-syscall-process's handler,
    /// which only counts it -- so that a wait it interrupts fails with `EINTR`
    /// (the module's words) -- and sent, by a thread of its own, to the
    /// calling thread alone (`PIDFD_THREAD`) at each of `moments` from now,
    /// the earliest first, in whatever order they were drawn. No other test
    /// of the crate's sends it. The sender, to be joined once the wait is
    /// done.
    pub(crate) fn signalled_at(
        mut moments: Vec<std::time::Duration>,
    ) -> std::thread::JoinHandle<()> {
        use atomos_syscall_process::process::Signal;
        moments.sort_unstable();
        atomos_syscall_process::process::note_signals(&[Signal::USR1]).expect("caught");
        let this = crate::thread::gettid().expect("its ID");
        let thread = crate::process::pidfd_open(this, crate::process::PidfdFlags::THREAD)
            .expect("its descriptor");
        let started = std::time::Instant::now();
        std::thread::spawn(move || {
            for moment in moments {
                // The waits' own schedule: from the first moment on.
                #[expect(
                    clippy::disallowed_methods,
                    reason = "the case's subject: signals at the moments the case drew, which no event marks"
                )]
                std::thread::sleep(moment.saturating_sub(started.elapsed()));
                crate::process::pidfd_send_signal(&thread, Signal::USR1).expect("sent");
            }
        })
    }

    /// A wait for nothing by `wait`, given `asked`, with signals sent to its
    /// thread at `moments` from its start: what it answered, how long it took
    /// by the clock, and in its own time (atomos-testkit's `own_time`, §5d rule
    /// 45). Each signal is noted before the sender is joined; the moments and
    /// how many signals the handler took are said with each failure.
    pub(crate) fn signalled_wait(
        asked: std::time::Duration,
        moments: Vec<std::time::Duration>,
        wait: impl FnOnce(&Timespec) -> Result<usize, Errno>,
    ) -> SignalledWait {
        let said = format!("{moments:?}");
        let noted = atomos_syscall_process::process::times_noted();
        let timeout = Timespec::from(asked);
        let sender = signalled_at(moments);
        let ((answered, took), own) = atomos_testkit::own_time::own_time(|| {
            let started = std::time::Instant::now();
            (wait(&timeout), started.elapsed())
        });
        sender.join().expect("the sender ended well");
        SignalledWait {
            answered,
            took,
            own,
            said: format!(
                "signals at {said}, {} taken; {took:?} by the clock, {own:?} its own",
                atomos_syscall_process::process::times_noted() - noted
            ),
        }
    }

    /// What [`signalled_wait`] saw.
    pub(crate) struct SignalledWait {
        /// What the wait answered.
        pub(crate) answered: Result<usize, Errno>,
        /// How long it took by the clock.
        pub(crate) took: std::time::Duration,
        /// How long it took in its thread's own time.
        pub(crate) own: std::time::Duration,
        /// The moments and the counts, for a failure to say.
        pub(crate) said: String,
    }

    /// A signal each millisecond for ten times `asked`: a wait made again with
    /// its whole timeout after each would last as long, and one more `asked`.
    pub(crate) fn storm(asked: std::time::Duration) -> Vec<std::time::Duration> {
        (0..10 * asked.as_millis())
            .filter_map(|moment| u64::try_from(moment).ok())
            .map(std::time::Duration::from_millis)
            .collect()
    }

    /// The timeout of the waits signals fall on, a test's subject.
    const HELD: Duration = Duration::from_millis(40);

    /// What [`super::uninterrupted`] hands its wait, each time it is
    /// asked, where the wait answers `answers` in turn and lasts a
    /// millisecond at least each time; and what it answered in the end.
    fn handed(
        timeout: Option<&Timespec>,
        answers: Vec<Result<usize, Errno>>,
    ) -> (Vec<Option<Timespec>>, Result<usize, Errno>) {
        let mut answers = answers.into_iter();
        let mut handed = Vec::new();
        let answered = super::uninterrupted(timeout, |left| {
            handed.push(left.map(|left| Timespec {
                tv_sec: left.tv_sec,
                tv_nsec: left.tv_nsec,
            }));
            #[expect(
                clippy::disallowed_methods,
                reason = "the case's subject: a wait that lasts a millisecond, whose time the next is handed less of"
            )]
            std::thread::sleep(Duration::from_millis(1));
            answers.next().expect("an answer for each call")
        });
        (handed, answered)
    }

    /// A wait a signal interrupts is made again with what is
    /// left of its timeout, and only such a wait. Technique: state
    /// transition, with the wait stood in for -- `EINTR` three times, then
    /// an answer. Oracle: the module's words; each wait is handed a
    /// millisecond less than the one before at least, never more than was
    /// asked -- a wait given its whole timeout again is the breaker -- and
    /// any other answer, an error among them, ends it as it is.
    #[test]
    fn a_wait_a_signal_interrupts_is_made_again_with_what_is_left() {
        let asked = Timespec::from(Duration::from_secs(5));
        let intr = Err(Errno::INTR);
        let (given, answered) = handed(Some(&asked), vec![intr, intr, intr, Ok(2)]);
        assert_eq!(answered, Ok(2));
        assert_eq!(given.len(), 4);
        let left: Vec<Duration> = given
            .iter()
            .map(|left| {
                let left = left.expect("a timeout");
                Duration::new(
                    u64::try_from(left.tv_sec).expect("a length"),
                    u32::try_from(left.tv_nsec).expect("a length"),
                )
            })
            .collect();
        assert!(left[0] <= Duration::from_secs(5), "{left:?}");
        for pair in left.windows(2) {
            assert!(pair[1] + Duration::from_millis(1) <= pair[0], "{left:?}");
        }
        let (given, answered) = handed(Some(&asked), vec![Err(Errno::BADF)]);
        assert_eq!((given.len(), answered), (1, Err(Errno::BADF)));
    }

    /// What is not a length of time stays what it is across
    /// interruptions. Technique: partition -- no timeout, none at all, one
    /// that is no length. Oracle: poll(2) -- `NULL` waits without end, a
    /// zero only looks, and a negative one is the kernel's to refuse.
    #[test]
    fn no_timeout_a_look_and_a_wrong_one_stay_as_they_are_when_waited_for_again() {
        let intr = Err(Errno::INTR);
        assert_eq!(handed(None, vec![intr, Ok(1)]), (vec![None, None], Ok(1)));
        let look = Timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        assert_eq!(
            handed(Some(&look), vec![intr, Ok(0)]),
            (vec![Some(look), Some(look)], Ok(0))
        );
        let wrong = Timespec {
            tv_sec: -1,
            tv_nsec: 0,
        };
        assert_eq!(
            handed(Some(&wrong), vec![intr, Err(Errno::INVAL)]),
            (vec![Some(wrong), Some(wrong)], Err(Errno::INVAL))
        );
    }

    /// A poll(2) of a pipe nothing is written to.
    /// Moments drawn out of order are sent earliest first.
    /// Technique: example, the breaker of a sender that sleeps until each
    /// moment in the order drawn, where one drawn later holds back every one
    /// after it. Oracle: one wait of the kernel's own, which nothing makes
    /// again -- an epoll wait on nothing --, ends with `EINTR` at the earlier
    /// moment, inside its timeout, where the later moment falls after it.
    #[test]
    fn moments_drawn_out_of_order_are_sent_earliest_first() {
        use std::os::fd::AsFd as _;
        let epoll = super::epoll::create().expect("an epoll");
        let sender = signalled_at(vec![
            Duration::from_millis(1500),
            Duration::from_millis(200),
        ]);
        let timeout = Timespec::from(Duration::from_secs(1)).raw();
        let mut none: [libc::epoll_event; 1] = [libc::epoll_event { events: 0, u64: 0 }];
        let answered = crate::raw::event::epoll_pwait2(epoll.as_fd(), &mut none, Some(&timeout));
        sender.join().expect("the sender ended well");
        assert_eq!(answered, Err(Errno::INTR));
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "a test of atomos-syscall's own, over the poll(2) it owns (ci/owners.tsv, decision 0149)"
    )]
    fn polled_for_nothing(timeout: &Timespec) -> Result<usize, Errno> {
        let (quiet, _writer) = std::io::pipe().expect("a pipe");
        super::poll(&mut [PollFd::new(&quiet, PollFlags::IN)], Some(timeout))
    }

    /// A poll that signals keep interrupting ends at its timeout.
    /// Technique: state transition under load -- a signal each millisecond
    /// for ten times the timeout, each caught by a handler. Oracle: the
    /// module's words; it answers that nothing is ready, never sooner than
    /// its timeout, and within four times it in its own time -- a kernel
    /// that keeps a thread from running (a lock a fork holds) costs tens of
    /// milliseconds at most, and a wait given its whole timeout again after
    /// each signal would last eleven times it.
    #[test]
    fn a_storm_of_signals_neither_ends_a_poll_nor_holds_it_past_its_timeout() {
        let seen = signalled_wait(HELD, storm(HELD), polled_for_nothing);
        assert_eq!(seen.answered, Ok(0), "{}", seen.said);
        assert!(seen.took >= HELD, "{}", seen.said);
        assert!(seen.own < 4 * HELD, "{}", seen.said);
    }

    proptest! {
        // Each case is a whole wait of `HELD`, 40 ms; sixteen place signals
        // before, inside and after it many times over (§5d rule 34).
        #![proptest_config(atomos_testkit::properties::with_cases(16))]

        /// No signal ends a poll sooner than its timeout, or makes
        /// it answer anything but that nothing is ready. Technique:
        /// property, signals at moments drawn before, inside and after the
        /// wait. Oracle: the module's words.
        #[test]
        fn signals_at_any_moment_never_end_a_poll_before_its_timeout(
            moments in prop::collection::vec(0..2 * HELD.as_micros(), 1..8),
        ) {
            let moments = moments
                .into_iter()
                .filter_map(|moment| u64::try_from(moment).ok())
                .map(Duration::from_micros)
                .collect();
            let seen = signalled_wait(HELD, moments, polled_for_nothing);
            prop_assert_eq!(seen.answered, Ok(0), "{}", seen.said);
            prop_assert!(seen.took >= HELD, "{}", seen.said);
        }
    }

    /// State transition, oracle `poll(2)`: a pipe with nothing to read is
    /// waited for to the deadline and answers nought, and one written to
    /// from another thread wakes the wait at once, long before its bound.
    #[test]
    fn a_wait_ends_at_its_deadline_or_when_a_descriptor_is_ready_whichever_comes_first() {
        let (reader, mut writer) = std::io::pipe().expect("a pipe");
        let short = Duration::from_millis(30);
        let began = Instant::now();
        let ready = poll_until(
            &mut [PollFd::new(&reader, PollFlags::IN)],
            Some(began + short),
        );
        assert_eq!(ready, Ok(0));
        assert!(began.elapsed() >= short, "{:?}", began.elapsed());
        let (written, write) = std::sync::mpsc::channel::<()>();
        // The writer kept open until the wait is judged: its end would add
        // `POLLHUP` to what the wait answers.
        let writing = std::thread::spawn(move || {
            write.recv().expect("told to write");
            writer.write_all(b"x").expect("written");
            writer
        });
        let long = Timeout::Answer.duration();
        let began = Instant::now();
        written.send(()).expect("the writer waits");
        let mut asked = [PollFd::new(&reader, PollFlags::IN)];
        assert_eq!(poll_until(&mut asked, Some(began + long)), Ok(1));
        assert_eq!(asked[0].revents(), PollFlags::IN);
        assert!(began.elapsed() < long, "woken by the write, not the bound");
        drop(writing.join().expect("the writer ended"));
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test of atomos-syscall's own, over the poll(2) it owns (ci/owners.tsv, decision 0149)"
    )]
    fn an_eventfd_counts_what_is_written_and_is_ready_until_it_is_read() {
        use std::io::{Read as _, Write as _};

        let counter = super::eventfd(2, super::EventfdFlags::NONBLOCK).expect("an eventfd");
        let mut file = std::fs::File::from(counter);
        let none = Timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // Made with a count: ready at once.
        let mut asked = [PollFd::new(&file, PollFlags::IN)];
        assert_eq!(super::poll(&mut asked, Some(&none)), Ok(1));
        file.write_all(&5_u64.to_ne_bytes()).expect("added");
        let mut count = [0_u8; 8];
        file.read_exact(&mut count).expect("read");
        assert_eq!(u64::from_ne_bytes(count), 7);
        // Read, it is nought: not ready, and a read does not wait.
        let mut asked = [PollFd::new(&file, PollFlags::IN)];
        assert_eq!(super::poll(&mut asked, Some(&none)), Ok(0));
        let empty = file.read(&mut count).map_err(|error| error.raw_os_error());
        assert_eq!(empty, Err(Some(libc::EAGAIN)));
        // A write of fewer than eight bytes is refused.
        assert!(file.write(&[1]).is_err());
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test of atomos-syscall's own, over the poll(2) it owns (ci/owners.tsv, decision 0149)"
    )]
    fn a_descriptor_with_something_to_read_is_ready_and_one_without_times_out() {
        let (reader, mut writer) = std::io::pipe().expect("a pipe");
        let (quiet, _quiet_writer) = std::io::pipe().expect("a pipe");
        let none = Timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        let mut asked = [
            PollFd::new(&reader, PollFlags::IN),
            PollFd::new(&quiet, PollFlags::IN),
        ];
        assert_eq!(super::poll(&mut asked, Some(&none)), Ok(0));
        assert!(asked[0].revents().is_empty());
        writer.write_all(b"x").expect("written");
        assert_eq!(super::poll(&mut asked, None), Ok(1));
        assert_eq!(asked[0].revents(), PollFlags::IN);
        assert!(asked[1].revents().is_empty());
        // A writer gone: the reader is ready, with the hang-up said.
        drop(writer);
        let mut buffer = [0_u8; 1];
        assert_eq!(crate::io::read(&reader, &mut buffer), Ok(1));
        assert_eq!(super::poll(&mut asked[..1], None), Ok(1));
        assert!(asked[0].revents().contains(PollFlags::HUP));
        let wrong = Timespec {
            tv_sec: 0,
            tv_nsec: -1,
        };
        assert_eq!(super::poll(&mut asked, Some(&wrong)), Err(Errno::INVAL));
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test of atomos-syscall's own, over the poll(2) it owns (ci/owners.tsv, decision 0149)"
    )]
    fn a_descriptor_that_can_be_written_is_ready_for_it_and_a_full_one_is_not() {
        let (reader, mut writer) = std::io::pipe().expect("a pipe");
        let mut asked = [PollFd::new(&writer, PollFlags::OUT)];
        assert_eq!(super::poll(&mut asked, None), Ok(1));
        assert_eq!(asked[0].revents(), PollFlags::OUT);
        crate::fs::fcntl_setfl(&writer, crate::fs::OFlags::NONBLOCK).expect("set");
        while writer.write(&[0_u8; 4096]).is_ok() {}
        let none = Timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        let mut asked = [PollFd::new(&writer, PollFlags::OUT)];
        assert_eq!(super::poll(&mut asked, Some(&none)), Ok(0));
        // The reader gone: the writer is ready, with the error said unasked.
        drop(reader);
        assert_eq!(super::poll(&mut asked, None), Ok(1));
        assert_eq!(
            u32::from(asked[0].revents().bits()) & linux_raw_sys::general::POLLERR,
            linux_raw_sys::general::POLLERR
        );
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test of atomos-syscall's own, over the poll(2) it owns (ci/owners.tsv, decision 0149)"
    )]
    fn a_socket_shut_down_both_ways_is_hung_up() {
        let (socket, _peer) = std::os::unix::net::UnixStream::pair().expect("a pair");
        socket
            .shutdown(std::net::Shutdown::Both)
            .expect("shut down");
        let mut asked = [PollFd::new(&socket, PollFlags::IN)];
        assert_eq!(super::poll(&mut asked, None), Ok(1));
        assert!(asked[0].revents().contains(PollFlags::HUP));
        assert!(
            !asked[0]
                .revents()
                .contains(PollFlags::NVAL | PollFlags::ERROR)
        );
    }

    #[test]
    fn the_flags_are_the_kernel_s() {
        use linux_raw_sys::general as kernel;
        for (ours, theirs) in [
            (PollFlags::IN, kernel::POLLIN),
            (PollFlags::OUT, kernel::POLLOUT),
            (PollFlags::ERROR, kernel::POLLERR),
            (PollFlags::HUP, kernel::POLLHUP),
            (PollFlags::NVAL, kernel::POLLNVAL),
            (PollFlags::PRI, kernel::POLLPRI),
            (PollFlags::READ_HANG_UP, kernel::POLLRDHUP),
        ] {
            assert_eq!(u32::from(ours.bits()), theirs);
        }
    }
}
