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
//! (`RuntimeMaxSec=`) is how long the attack lasts.

use std::os::fd::{AsFd, OwnedFd};
use std::process::ExitCode;

use atomos_syscall::event::{PollFd, PollFlags, poll};
use atomos_syscall::signal::{
    Masking, SignalSet, SignalfdFlags, pthread_sigmask, signalfd, signalfd_read,
};
use atomos_syscall_process::Errno;
use atomos_syscall_process::process::Signal;

/// The stack each thread is given: the least the C library allows.
const STACK: usize = 16 * 1024;

/// `hold-threads <most>`: threads held, up to `most`, until the holder is
/// stopped; `holds <most> threads` said once it holds them all, and
/// `asks again after <n> refusals` once it was refused twice and asks on;
/// how many it held and how often it was refused said on the way out.
#[expect(
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "a program inside an image answers the unit, the serial line or the socket that runs it on its standard streams, never a person (CONTRIBUTING.md §6b)"
)]
pub(crate) fn hold_threads(arguments: &[String]) -> ExitCode {
    let Some(most) = read(arguments) else {
        eprintln!("hold-threads: usage: hold-threads <most>");
        return ExitCode::FAILURE;
    };
    // Blocked before the first thread is made, which inherits the mask: the
    // stop stays pending until it is read here.
    let stop = match stopping() {
        Ok(stop) => stop,
        Err(error) => {
            eprintln!(
                "hold-threads: SIGTERM could not be read from a signalfd: {}",
                atomos_error::said(&error)
            );
            return ExitCode::FAILURE;
        }
    };
    let mut stopped = false;
    let (held, refused) = hold(most, spawned, |refused| {
        if refused == 2 {
            println!("atomos-testd asks again after {refused} refusals");
        }
        std::thread::yield_now();
        stopped = signalfd_read(&stop).is_ok();
        !stopped
    });
    if !stopped {
        if held == most {
            println!("atomos-testd holds {held} threads");
        }
        if let Err(error) = stopped_by(&stop) {
            eprintln!(
                "hold-threads: the stop could not be waited for: {}",
                atomos_error::said(&error)
            );
            return ExitCode::FAILURE;
        }
    }
    println!("atomos-testd held {held} threads, refused {refused} times");
    ExitCode::SUCCESS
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

/// Waited for until `stop`, a signalfd, has a signal to read, and that
/// signal taken.
fn stopped_by(stop: &impl AsFd) -> Result<(), Errno> {
    loop {
        match signalfd_read(stop) {
            Ok(_) => return Ok(()),
            Err(Errno::AGAIN) => {
                let mut watched = [PollFd::new(stop, PollFlags::IN)];
                match poll(&mut watched, None) {
                    Ok(_) | Err(Errno::INTR) => {}
                    Err(error) => return Err(error),
                }
            }
            Err(error) => return Err(error),
        }
    }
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

/// Threads asked of `spawn` until `most` are held, asking again after each
/// refusal for as long as `going`, told how many refusals there were so
/// far, says to: how many are held, and how often `spawn` refused.
fn hold(
    most: usize,
    mut spawn: impl FnMut() -> Result<(), std::io::Error>,
    mut going: impl FnMut(usize) -> bool,
) -> (usize, usize) {
    let (mut held, mut refused) = (0, 0);
    while held < most {
        if spawn().is_ok() {
            held += 1;
        } else {
            refused += 1;
            if !going(refused) {
                break;
            }
        }
    }
    (held, refused)
}

#[cfg(test)]
mod tests {
    use super::{hold, read};

    #[test]
    fn it_holds_what_it_is_given_up_to_its_most_and_asks_again_while_it_is_told() {
        // Given all: the most, and never refused.
        assert_eq!(hold(5, || Ok(()), |_| true), (5, 0));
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
        // Refused, and told to stop after the second refusal.
        let mut told = 0;
        let refusing = || Err(std::io::Error::from(std::io::ErrorKind::WouldBlock));
        assert_eq!(
            hold(3, refusing, |refused| {
                told += 1;
                assert_eq!(refused, told, "told the refusals so far");
                told < 2
            }),
            (0, 2)
        );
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
