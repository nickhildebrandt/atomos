// SPDX-License-Identifier: Apache-2.0

//! The threads an attacker above a machine's base holds
//! (`exhaustion:thread_bomb`, decision 0152): as many as it is given, up to
//! a most of its own, asking again at once for each it was refused, as a
//! fork bomb does, until it is stopped -- the attack measurement 0140 made
//! of a workload's tasks, retried on `EAGAIN`.
//!
//! Threads, not processes: a thread costs the machine a task and its
//! smallest stack, so the workload's bound of tasks (`TasksMax=`) is what
//! refuses it, where a shell's processes, each with memory of its own, are
//! refused by the workload's memory long before.
//!
//! It waits for nothing by the clock: it holds what it was given until its
//! unit stops it, its `SIGTERM` read from a signalfd, and says on its way
//! out how many it held and how often it was refused. The unit's own time
//! (`RuntimeMaxSec=`) is how long the attack lasts. The memory an attacker
//! fills ([`crate::fill`]) is held so too, a chunk at a time
//! ([`held_until_stopped`]).

use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::process::ExitCode;

use atomos_syscall::event::{PollFd, PollFlags, poll};
use atomos_syscall::signal::{
    Masking, SignalSet, SignalfdFlags, pthread_sigmask, signalfd, signalfd_read,
};
use atomos_syscall_process::Errno;
use atomos_syscall_process::process::Signal;

/// The stack each thread is given: the least the C library allows.
const STACK: usize = 16 * 1024;

/// How a holder learns it is stopped: the descriptor its stop is read
/// from, made before the first thread is, and the wait until that
/// descriptor has something to read. The program's are [`SIGTERM`]'s; a
/// test's fail where the program's do not.
pub(crate) struct Stop {
    /// The descriptor a stop is read from without waiting.
    made: fn() -> Result<OwnedFd, Errno>,
    /// Waited for until the descriptor has something to read.
    waited: fn(BorrowedFd<'_>) -> Result<(), Errno>,
}

/// The program's stop: `SIGTERM`, as its unit sends it, read from a
/// signalfd and waited for by `poll`.
pub(crate) const SIGTERM: Stop = Stop {
    made: stopping,
    waited: readable,
};

/// `hold-threads <most>`: threads held, up to `most`, until the holder is
/// stopped, as [`held_until_stopped`] holds them.
#[expect(
    clippy::disallowed_macros,
    clippy::print_stderr,
    reason = "a program inside an image answers the unit, the serial line or the socket that runs it on its standard streams, never a person (CONTRIBUTING.md §6b)"
)]
pub(crate) fn hold_threads(arguments: &[String]) -> ExitCode {
    let Some(most) = read(arguments) else {
        eprintln!("hold-threads: usage: hold-threads <most>");
        return ExitCode::FAILURE;
    };
    crate::exited(
        "hold-threads",
        held_until_stopped(("threads", most), spawned, &SIGTERM),
    )
}

/// What an attack holds, one `unit` more from each `spawn` that is not
/// refused, up to `most`, until it is stopped as `stop` says: `holds
/// <most> <unit>` said once it holds them all, and `asks again after <n>
/// refusals` once it was refused twice and asks on; how many it held and
/// how often it was refused said on the way out. Asked whether it was
/// stopped before each `spawn`, so that a stop ends it however long the
/// holding takes. Why it could not learn of its stop, where it could not.
#[expect(
    clippy::print_stdout,
    reason = "a program inside an image answers the unit, the serial line or the socket that runs it on its standard streams, never a person (CONTRIBUTING.md §6b)"
)]
pub(crate) fn held_until_stopped<E>(
    (unit, most): (&str, usize),
    spawn: impl FnMut() -> Result<(), E>,
    stop: &Stop,
) -> Result<(), String> {
    // Blocked before the first thread is made, which inherits the mask: the
    // stop stays pending until it is read here.
    let signals = (stop.made)().map_err(|error| {
        format!(
            "SIGTERM could not be read from a signalfd: {}",
            atomos_error::said(&error)
        )
    })?;
    let mut stopped = false;
    let mut seen = 0;
    let (held, refused) = hold(most, spawn, |refused| {
        if refused > seen {
            seen = refused;
            if refused == 2 {
                println!("atomos-testd asks again after {refused} refusals");
            }
            std::thread::yield_now();
        }
        stopped = signalfd_read(&signals).is_ok();
        !stopped
    });
    // Not stopped, it holds its most: nothing else ends the holding.
    if !stopped {
        println!("atomos-testd holds {held} {unit}");
        stopped_by(&signals, stop.waited).map_err(|error| {
            format!(
                "the stop could not be waited for: {}",
                atomos_error::said(&error)
            )
        })?;
    }
    println!("atomos-testd held {held} {unit}, refused {refused} times");
    Ok(())
}

/// The most `arguments` say, where they say it and nothing else.
fn read(arguments: &[String]) -> Option<usize> {
    match arguments {
        [most] => most.parse().ok(),
        _ => None,
    }
}

/// `SIGTERM` blocked in the calling thread, and a signalfd it is read from
/// without waiting.
fn stopping() -> Result<OwnedFd, Errno> {
    let set = SignalSet::empty().with(Signal::TERM)?;
    pthread_sigmask(Masking::Block, set)?;
    signalfd(set, SignalfdFlags::NONBLOCK | SignalfdFlags::CLOEXEC)
}

/// Waited for by `waited` until `stop`, a signalfd, has a signal to read,
/// and that signal taken.
fn stopped_by(
    stop: &impl AsFd,
    waited: fn(BorrowedFd<'_>) -> Result<(), Errno>,
) -> Result<(), Errno> {
    loop {
        match signalfd_read(stop) {
            Ok(_) => return Ok(()),
            Err(Errno::AGAIN) => match waited(stop.as_fd()) {
                Ok(()) | Err(Errno::INTR) => {}
                Err(error) => return Err(error),
            },
            Err(error) => return Err(error),
        }
    }
}

/// Waited for, for as long as it takes, until `descriptor` has something
/// to read.
fn readable(descriptor: BorrowedFd<'_>) -> Result<(), Errno> {
    let mut watched = [PollFd::new(&descriptor, PollFlags::IN)];
    poll(&mut watched, None).map(drop)
}

/// One thread more, parked until the process ends.
fn spawned() -> Result<(), std::io::Error> {
    std::thread::Builder::new()
        .stack_size(STACK)
        .spawn(|| {
            loop {
                std::thread::park();
            }
        })
        .map(drop)
}

/// What `spawn` holds, asked of it until `most` are held, asking again
/// after each refusal, for as long as `going`, asked before each and told
/// how many refusals there were so far, says to: how many are held, and
/// how often `spawn` refused.
fn hold<E>(
    most: usize,
    mut spawn: impl FnMut() -> Result<(), E>,
    mut going: impl FnMut(usize) -> bool,
) -> (usize, usize) {
    let (mut held, mut refused) = (0, 0);
    while held < most && going(refused) {
        if spawn().is_ok() {
            held += 1;
        } else {
            refused += 1;
        }
    }
    (held, refused)
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};
    use std::io::Write as _;
    use std::os::fd::{AsFd as _, BorrowedFd};
    use std::os::unix::net::UnixStream;

    use atomos_syscall::process::{PidfdFlags, pidfd_open, pidfd_send_signal};
    use atomos_syscall::signal::{
        Masking, SignalSet, SignalfdFlags, pthread_sigmask, signalfd, signalfd_read,
    };
    use atomos_syscall::thread::gettid;
    use atomos_syscall_process::Errno;
    use atomos_syscall_process::process::Signal;

    use super::{Stop, held_until_stopped, hold, read, readable, stopped_by};

    /// A signalfd's record, `struct signalfd_siginfo`: 128 bytes
    /// (signalfd(2)), read whole or refused.
    const RECORD: usize = 128;

    thread_local! {
        /// The other end of the stand-in for a signalfd that
        /// [`arriving`] writes a stop's record to.
        static PEER: RefCell<Option<UnixStream>> = const { RefCell::new(None) };
        /// How often [`arriving`] was waited on.
        static WAITED: Cell<usize> = const { Cell::new(0) };
    }

    /// A wait during which the stop arrives: a whole record written to
    /// [`PEER`], then `descriptor` waited on until it is readable, as the
    /// program's wait ([`readable`]) waits.
    fn arriving(descriptor: BorrowedFd<'_>) -> Result<(), Errno> {
        WAITED.set(WAITED.get() + 1);
        PEER.with_borrow_mut(|peer| {
            peer.as_mut()
                .expect("the stop's other end")
                .write_all(&[0; RECORD])
                .expect("the stop's record written");
        });
        readable(descriptor)
    }

    #[test]
    fn a_stop_that_arrives_after_the_first_read_is_waited_for_and_taken() {
        // The holder's stop as its unit sends it after the holder has asked
        // once: nothing to read at the first read, which does not wait, and
        // the record there while it waits. A socket stands for the signalfd,
        // as a signal sent to this thread alone (and to no other of the test
        // harness's) is nothing the system calls here send; what the loop
        // reads is a record of a signalfd's length all the same.
        let (stop, peer) = UnixStream::pair().expect("a pair of sockets");
        stop.set_nonblocking(true).expect("reads that do not wait");
        assert_eq!(signalfd_read(&stop), Err(Errno::AGAIN));
        PEER.set(Some(peer));
        assert_eq!(stopped_by(&stop, arriving), Ok(()));
        // Waited on once, between the read that found nothing and the read
        // that took the record -- and the record taken: nothing left.
        assert_eq!(WAITED.get(), 1);
        assert_eq!(signalfd_read(&stop), Err(Errno::AGAIN));
    }

    #[test]
    fn a_descriptor_that_holds_something_is_readable_at_once() {
        let (reader, mut writer) = std::io::pipe().expect("a pipe");
        writer.write_all(b"x").expect("a byte written");
        assert_eq!(readable(reader.as_fd()), Ok(()));
    }

    #[test]
    fn it_holds_what_it_is_given_up_to_its_most_and_asks_again_while_it_is_told() {
        // Given all: the most, and never refused.
        assert_eq!(hold(5, || Ok::<(), ()>(()), |_| true), (5, 0));
        // Refused every second time, and told to go on: still the most.
        let mut asked = 0;
        let alternating = || {
            asked += 1;
            if asked % 2 == 0 {
                Err(std::io::Error::from(std::io::ErrorKind::WouldBlock))
            } else {
                Ok(())
            }
        };
        assert_eq!(hold(3, alternating, |_| true), (3, 2));
        // Refused, asked before each and told the refusals so far, and told
        // to stop after the second refusal.
        let mut told = Vec::new();
        let refusing = || Err(std::io::Error::from(std::io::ErrorKind::WouldBlock));
        assert_eq!(
            hold(3, refusing, |refused| {
                told.push(refused);
                refused < 2
            }),
            (0, 2)
        );
        assert_eq!(told, [0, 1, 2]);
        // Told to stop while it is given what it asks for: stopped there, a
        // most it would never reach notwithstanding.
        let mut asked = 0;
        assert_eq!(
            hold(
                usize::MAX,
                || Ok::<(), ()>(()),
                |_| {
                    asked += 1;
                    asked <= 4
                }
            ),
            (4, 0)
        );
    }

    /// The stop's wait of a test: `SIGTERM` sent to the waiting thread
    /// alone (`PIDFD_THREAD`) -- the stop come after the holder's first
    /// look found none -- then waited for as the program waits for it.
    fn stopped_while_it_waits(descriptor: BorrowedFd<'_>) -> Result<(), Errno> {
        let thread = pidfd_open(gettid()?, PidfdFlags::THREAD)?;
        pidfd_send_signal(&thread, Signal::TERM)?;
        readable(descriptor)
    }

    #[test]
    fn a_stop_that_comes_while_it_waits_is_read_once_the_wait_answers() {
        // State transition: the holder holds its most with no stop to read,
        // looks, finds none, and waits; the stop comes in that wait and is
        // read once the wait answers. The order is forced, not raced: the
        // wait sends the stop itself, to its own thread, whose `SIGTERM`
        // the program's stop blocked there -- no other thread of the test
        // is sent it. Oracle: the holding ends well, its most asked for.
        let late = Stop {
            made: super::stopping,
            waited: stopped_while_it_waits,
        };
        let mut asked = 0;
        let held = held_until_stopped(
            ("threads", 2),
            || {
                asked += 1;
                Ok::<(), ()>(())
            },
            &late,
        );
        // The thread's `SIGTERM` as it was before, for the tests after.
        let term = SignalSet::empty().with(Signal::TERM).expect("a set");
        pthread_sigmask(Masking::Unblock, term).expect("unblocked");
        assert_eq!(held, Ok(()));
        assert_eq!(asked, 2);
    }

    #[test]
    fn what_is_no_signalfd_is_refused_and_not_waited_on() {
        // A file that reads as ended at once: no signal's record, said as
        // the error it is rather than waited on for good.
        let null = std::fs::File::open("/dev/null").expect("/dev/null opened");
        assert!(stopped_by(&null, readable).is_err());
    }

    #[test]
    fn a_holder_that_cannot_learn_of_its_stop_says_why_and_fails() {
        let mut asked = 0;
        let mut asking = || {
            asked += 1;
            Ok::<(), ()>(())
        };
        // No descriptor to read a stop from: said so, and ended before a
        // thing was asked for, as nothing could end the holding.
        let unreadable = Stop {
            made: || Err(Errno::MFILE),
            waited: readable,
        };
        assert_eq!(
            held_until_stopped(("threads", 5), &mut asking, &unreadable),
            Err(format!(
                "SIGTERM could not be read from a signalfd: {}",
                atomos_error::said(&Errno::MFILE)
            ))
        );
        // A signalfd of no signal, which never has one to read, and a wait
        // on it refused: its most held, then said why the stop could not
        // be waited for.
        let unwaitable = Stop {
            made: || {
                signalfd(
                    SignalSet::empty(),
                    SignalfdFlags::NONBLOCK | SignalfdFlags::CLOEXEC,
                )
            },
            waited: |_| Err(Errno::NOMEM),
        };
        assert_eq!(
            held_until_stopped(("threads", 3), &mut asking, &unwaitable),
            Err(format!(
                "the stop could not be waited for: {}",
                atomos_error::said(&Errno::NOMEM)
            ))
        );
        // Asked three times in all: none by the first, its most by the
        // second.
        assert_eq!(asked, 3);
    }

    #[test]
    fn its_argument_is_a_most_and_nothing_else() {
        let words = |words: &[&str]| {
            words
                .iter()
                .map(|word| (*word).to_owned())
                .collect::<Vec<_>>()
        };
        assert_eq!(read(&words(&["40"])), Some(40));
        assert_eq!(read(&words(&[])), None);
        assert_eq!(read(&words(&["many"])), None);
        assert_eq!(read(&words(&["40", "20"])), None);
    }
}
