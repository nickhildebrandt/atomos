// SPDX-License-Identifier: Apache-2.0

//! The threads an attacker above a machine's base holds
//! (`exhaustion:thread_bomb`, decision 0152): as many as it is given, up to
//! a most of its own, asking again every hundredth of a second for each it
//! was refused, for as long as it is told -- the attack measurement 0140
//! made of a workload's tasks.
//!
//! Threads, not processes: a thread costs the machine a task and its
//! smallest stack, so the workload's bound of tasks (`TasksMax=`) is what
//! refuses it, where a shell's processes, each with memory of its own, are
//! refused by the workload's memory long before.

use std::process::ExitCode;
use std::time::{Duration, Instant};

/// The stack each thread is given: the least the C library allows.
const STACK: usize = 16 * 1024;

/// How long the holder waits before it asks again for a thread it was
/// refused.
const AGAIN: Duration = Duration::from_millis(10);

/// `hold-threads <most> <seconds>`: threads held, up to `most`, for
/// `seconds`, and how many it held and how often it was refused said on
/// the way out.
pub(crate) fn hold_threads(arguments: &[String]) -> ExitCode {
    let Some((most, seconds)) = read(arguments) else {
        eprintln!("hold-threads: usage: hold-threads <most> <seconds>");
        return ExitCode::FAILURE;
    };
    let until = Instant::now() + Duration::from_secs(seconds);
    let (held, refused) = hold(most, spawned, || {
        std::thread::sleep(AGAIN);
        Instant::now() < until
    });
    std::thread::sleep(until.saturating_duration_since(Instant::now()));
    println!("atomos-testd held {held} threads, refused {refused} times");
    ExitCode::SUCCESS
}

/// The most and the seconds `arguments` say, where they say both and
/// nothing else.
fn read(arguments: &[String]) -> Option<(usize, u64)> {
    match arguments {
        [most, seconds] => most.parse().ok().zip(seconds.parse().ok()),
        _ => None,
    }
}

/// One thread more, parked until the process ends.
fn spawned() -> std::io::Result<()> {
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
/// refusal for as long as `going` says to: how many are held, and how often
/// `spawn` refused.
fn hold(
    most: usize,
    mut spawn: impl FnMut() -> std::io::Result<()>,
    mut going: impl FnMut() -> bool,
) -> (usize, usize) {
    let (mut held, mut refused) = (0, 0);
    while held < most {
        if spawn().is_ok() {
            held += 1;
        } else {
            refused += 1;
            if !going() {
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
        assert_eq!(hold(5, || Ok(()), || true), (5, 0));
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
        assert_eq!(hold(3, alternating, || true), (3, 2));
        // Refused, and told to stop after the second refusal.
        let mut told = 0;
        let refusing = || Err(std::io::Error::from(std::io::ErrorKind::WouldBlock));
        assert_eq!(
            hold(3, refusing, || {
                told += 1;
                told < 2
            }),
            (0, 2)
        );
    }

    #[test]
    fn its_arguments_are_a_most_and_seconds_and_nothing_else() {
        let words = |words: &[&str]| {
            words
                .iter()
                .map(|word| (*word).to_owned())
                .collect::<Vec<_>>()
        };
        assert_eq!(read(&words(&["40", "20"])), Some((40, 20)));
        assert_eq!(read(&words(&["40"])), None);
        assert_eq!(read(&words(&["many", "20"])), None);
        assert_eq!(read(&words(&["40", "20", "more"])), None);
    }
}
