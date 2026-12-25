// SPDX-License-Identifier: Apache-2.0
//
// The interface follows rustix 1.1.6's `event::poll` by Dan Gohman and the
// rustix contributors, under the Apache License 2.0 (ATTRIBUTION.md).

//! Waiting until a descriptor is ready: poll(2), and many at once by
//! epoll(7) in [`epoll`]; and eventfd(2), a counter on a descriptor that
//! another thread makes ready by adding to it.

use std::marker::PhantomData;
use std::os::fd::{AsFd, AsRawFd as _, BorrowedFd, OwnedFd};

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
        /// `EFD_CLOEXEC`: closed when the process executes a program.
        const CLOEXEC = libc::EFD_CLOEXEC as u32;
    }
}

/// `eventfd(2)`: a counter of 64 bits on a descriptor, starting at
/// `initial`. A write of eight bytes adds their number to it, in the
/// machine's byte order; a read of eight answers it and sets it to nought;
/// the descriptor is readable while it is not nought.
///
/// # Errors
///
/// What the kernel answered: [`Errno::MFILE`] where the process has no
/// descriptor left.
pub fn eventfd(initial: u32, flags: EventfdFlags) -> Result<OwnedFd, Errno> {
    raw::event::eventfd(initial, flags.bits().cast_signed())
}

/// One descriptor waited for, `struct pollfd`, borrowed for as long as the
/// value lives.
#[derive(Debug, Clone, Copy)]
pub struct PollFd<'a> {
    raw: libc::pollfd,
    descriptor: PhantomData<BorrowedFd<'a>>,
}

impl<'a> PollFd<'a> {
    /// `file` waited for until it is ready for `events`.
    #[must_use]
    pub fn new(file: &'a impl AsFd, events: PollFlags) -> Self {
        Self {
            raw: libc::pollfd {
                fd: file.as_fd().as_raw_fd(),
                events: events.bits().cast_signed(),
                revents: 0,
            },
            descriptor: PhantomData,
        }
    }

    /// What it was ready for when [`poll`] returned: none where it timed
    /// out.
    #[must_use]
    pub fn revents(&self) -> PollFlags {
        PollFlags::from_bits_retain(self.raw.revents.cast_unsigned())
    }
}

/// `poll(2)`: returns once one of `descriptors` is ready, or `timeout` has
/// passed -- never, for `None`; how many are.
///
/// # Errors
///
/// What the kernel answered: [`Errno::INTR`] where a signal came first.
pub fn poll(descriptors: &mut [PollFd<'_>], timeout: Option<&Timespec>) -> Result<usize, Errno> {
    let timeout = timeout.map(|timeout| timeout.raw());
    let mut raw: Vec<libc::pollfd> = descriptors
        .iter()
        .map(|descriptor| descriptor.raw)
        .collect();
    let ready = raw::event::ppoll(&mut raw, timeout.as_ref())?;
    for (descriptor, answered) in descriptors.iter_mut().zip(raw) {
        descriptor.raw.revents = answered.revents;
    }
    Ok(ready)
}

/// [`poll`] until `deadline` -- never, for `None` -- however many signals
/// come meanwhile: the kernel ends a `poll` with [`Errno::INTR`] when a
/// handler ran, and never restarts it, whatever `SA_RESTART` says
/// (`signal(7)`), which tells nothing of what is waited for; so it is
/// asked again with the time left, never with the whole bound again. How
/// many of `descriptors` are ready: nought where the deadline came first.
///
/// The one bounded wait on descriptors every program of atomos makes: a
/// child's end on its pidfd beside a word on a pipe or an eventfd, a
/// file's change by inotify, a socket's readiness.
///
/// # Errors
///
/// What the kernel answered but [`Errno::INTR`].
pub fn poll_until(
    descriptors: &mut [PollFd<'_>],
    deadline: Option<std::time::Instant>,
) -> Result<usize, Errno> {
    asked_until(deadline, |left| poll(descriptors, left))
}

/// What `asked` answered, given the time left until `deadline` -- none for
/// no deadline -- and asked again with what is left where a signal ended
/// it ([`Errno::INTR`]).
fn asked_until(
    deadline: Option<std::time::Instant>,
    mut asked: impl FnMut(Option<&Timespec>) -> Result<usize, Errno>,
) -> Result<usize, Errno> {
    loop {
        let left = deadline.map(|deadline| {
            Timespec::from(deadline.saturating_duration_since(std::time::Instant::now()))
        });
        match asked(left.as_ref()) {
            Err(Errno::INTR) => {}
            answered => return answered,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::time::{Duration, Instant};

    use atomos_syscall_process::Errno;
    use atomos_testkit::timeout::Timeout;

    use super::{PollFd, PollFlags, asked_until, poll_until};
    use crate::time::Timespec;

    /// The nanoseconds `left` says.
    fn nanoseconds(left: &Timespec) -> i128 {
        i128::from(left.tv_sec) * 1_000_000_000 + i128::from(left.tv_nsec)
    }

    /// Fault injection, oracle `signal(7)` (`poll` is never restarted): a
    /// wait a signal ends twice is asked again each time, with no more time
    /// than was left before and never more than the bound, and its answer
    /// is the wait's.
    #[test]
    fn a_wait_a_signal_ends_is_asked_again_with_the_time_left() {
        let bound = Timeout::Answer.duration();
        let deadline = Instant::now() + bound;
        let mut asked: Vec<i128> = Vec::new();
        let answered = asked_until(Some(deadline), |left| {
            asked.push(nanoseconds(left.expect("a deadline gives a bound")));
            if asked.len() < 3 {
                Err(Errno::INTR)
            } else {
                Ok(1)
            }
        });
        assert_eq!(answered, Ok(1));
        assert_eq!(asked.len(), 3);
        assert!(asked.windows(2).all(|pair| pair[1] <= pair[0]), "{asked:?}");
        let bound = i128::try_from(bound.as_nanos()).expect("small");
        assert!(asked.iter().all(|left| *left <= bound), "{asked:?}");
    }

    /// Equivalence partitioning of the answers and the bounds: any answer
    /// but a signal's is the wait's at once, a deadline that has passed
    /// leaves no time, and no deadline is no bound.
    #[test]
    fn any_other_answer_ends_the_wait_at_once_and_no_deadline_is_no_bound() {
        let mut times = 0;
        let answered = asked_until(Some(Instant::now()), |left| {
            times += 1;
            assert_eq!(
                left.map(nanoseconds),
                Some(0),
                "a deadline passed leaves no time"
            );
            Err(Errno::BADF)
        });
        assert_eq!((answered, times), (Err(Errno::BADF), 1));
        let unbounded = asked_until(None, |left| {
            assert!(left.is_none(), "no deadline, no bound");
            Ok(2)
        });
        assert_eq!(unbounded, Ok(2));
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
        // The write end handed back, open until the wait was read: closed
        // before, it would add its hang-up to what the wait says.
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
    fn an_eventfd_counts_what_is_written_and_is_ready_until_it_is_read() {
        use std::io::{Read as _, Write as _};

        let counter = super::eventfd(
            2,
            super::EventfdFlags::NONBLOCK | super::EventfdFlags::CLOEXEC,
        )
        .expect("an eventfd");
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
