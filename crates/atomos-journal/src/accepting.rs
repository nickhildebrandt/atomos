// SPDX-License-Identifier: Apache-2.0

//! A serving loop that could not accept a connection: what it says, and how
//! long it waits before it asks again.
//!
//! `accept(2)` that fails for want of a descriptor -- `EMFILE`, the process's
//! own limit, or `ENFILE`, the machine's -- fails again at once, as long as
//! nothing is closed: a loop that only goes round spins at a whole core, and
//! one that says each failure fills the journal as fast. So each failure in a
//! row waits twice as long as the one before, from [`FIRST_PAUSE`] to
//! [`LONGEST_PAUSE`] at most, and a run of them is said at its first, second,
//! fourth, eighth failure and on -- a line for every doubling, never one for
//! every failure; the next connection accepted ends the run, and says so.
//!
//! The decision is here, where every program of atomos's that serves a socket
//! can reach it, and with it the message each line is an instance of: a
//! failure [`CONNECTION_NOT_ACCEPTED`], a run's end [`ACCEPTING_AGAIN`],
//! whichever program it is. The waiting and the saying are the program's
//! own, handed in, so that a test decides both.

use std::time::Duration;

use crate::message::Message;
use crate::message::journal::{ACCEPTING_AGAIN, CONNECTION_NOT_ACCEPTED};
use crate::{Priority, Said};

/// How long the first failure in a row waits.
pub const FIRST_PAUSE: Duration = Duration::from_millis(10);

/// How long a failure waits at most, however many came before it.
pub const LONGEST_PAUSE: Duration = Duration::from_secs(1);

/// `ENFILE`, `ENOMEM`, `EMFILE` and `ENOBUFS`, as Linux numbers them: the
/// failures that are the machine's or the process's want of something, which
/// nothing but time or a person mends -- said at the error level; any other
/// at the warning level.
const WANTING: [i32; 4] = [23, 12, 24, 105];

/// A run of failures to accept, as long as it lasts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Backoff {
    /// How many failed in a row.
    failed: u32,
}

impl Backoff {
    /// The failure `error` to accept on `socket`: how long to wait before
    /// accepting again, and the line to say -- where this failure is one of
    /// a run's that are said.
    pub fn failed(&mut self, socket: &str, error: &std::io::Error) -> (Duration, Option<Said>) {
        self.failed = self.failed.saturating_add(1);
        let doublings = self.failed - 1;
        let pause = FIRST_PAUSE
            .checked_mul(1 << doublings.min(16))
            .map_or(LONGEST_PAUSE, |pause| pause.min(LONGEST_PAUSE));
        let priority = if error
            .raw_os_error()
            .is_some_and(|code| WANTING.contains(&code))
        {
            Priority::Error
        } else {
            Priority::Warning
        };
        let said = self.failed.is_power_of_two().then(|| {
            (
                priority,
                &CONNECTION_NOT_ACCEPTED,
                format!(
                    "{socket}: a connection could not be accepted, {} time(s) in a row: {}; \
                     asked again in {} ms",
                    self.failed,
                    atomos_error::said(&error),
                    pause.as_millis()
                ),
            )
        });
        (pause, said)
    }

    /// A connection accepted on `socket`: the line that says a run of
    /// failures ended, where there was one.
    pub fn accepted(&mut self, socket: &str) -> Option<Said> {
        let failed = std::mem::take(&mut self.failed);
        (failed > 0).then(|| {
            (
                Priority::Info,
                &ACCEPTING_AGAIN,
                format!("{socket}: accepting again, after {failed} failure(s) in a row"),
            )
        })
    }
}

/// Each of `connections` answered by `answer`, in turn, for as long as they
/// come: one that could not be accepted waited for by `pause`, as
/// [`Backoff`] has it, and said by `say` with the message it is an instance
/// of.
pub fn serve<S>(
    connections: impl IntoIterator<Item = Result<S, std::io::Error>>,
    socket: &str,
    mut answer: impl FnMut(S),
    mut pause: impl FnMut(Duration),
    mut say: impl FnMut(Priority, &'static Message, &str),
) {
    let mut backoff = Backoff::default();
    for connection in connections {
        match connection {
            Ok(stream) => {
                if let Some((priority, message, line)) = backoff.accepted(socket) {
                    say(priority, message, &line);
                }
                answer(stream);
            }
            Err(error) => {
                let (waited, said) = backoff.failed(socket, &error);
                if let Some((priority, message, line)) = said {
                    say(priority, message, &line);
                }
                pause(waited);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{Backoff, FIRST_PAUSE, LONGEST_PAUSE, serve};
    use crate::Priority;
    use crate::message::Message;
    use crate::message::journal::{ACCEPTING_AGAIN, CONNECTION_NOT_ACCEPTED};

    /// What a process out of descriptors is told.
    fn out_of_descriptors() -> std::io::Error {
        std::io::Error::from_raw_os_error(24)
    }

    #[test]
    fn each_failure_in_a_row_waits_twice_as_long_up_to_a_second() {
        let mut backoff = Backoff::default();
        let waited: Vec<u128> = (0..10)
            .map(|_| backoff.failed("keep", &out_of_descriptors()).0.as_millis())
            .collect();
        assert_eq!(waited, [10, 20, 40, 80, 160, 320, 640, 1000, 1000, 1000]);
        // However long the run, never past the longest, and never nought.
        let mut long = Backoff::default();
        for _ in 0..100_000 {
            let (pause, _) = long.failed("keep", &out_of_descriptors());
            assert!(pause >= FIRST_PAUSE && pause <= LONGEST_PAUSE);
        }
        // A connection accepted begins again from the first pause.
        assert!(backoff.accepted("keep").is_some());
        assert_eq!(backoff.failed("keep", &out_of_descriptors()).0, FIRST_PAUSE);
    }

    #[test]
    fn a_run_is_said_at_each_doubling_and_its_end_once() {
        let mut backoff = Backoff::default();
        let said: Vec<u32> = (1..=20)
            .filter(|_| backoff.failed("keep", &out_of_descriptors()).1.is_some())
            .collect();
        // Five lines for twenty failures: the first, second, fourth, eighth
        // and sixteenth.
        assert_eq!(said.len(), 5);
        let (priority, message, line) = backoff.accepted("keep").expect("the run's end said");
        assert_eq!(priority, Priority::Info);
        assert_eq!(message, &ACCEPTING_AGAIN);
        assert_eq!(line, "keep: accepting again, after 20 failure(s) in a row");
        // Nothing to say of a connection after another.
        assert_eq!(backoff.accepted("keep"), None);
    }

    #[test]
    fn wanting_a_descriptor_is_an_error_and_anything_else_a_warning() {
        let mut backoff = Backoff::default();
        let (_, said) = backoff.failed("/run/atomos-keyring/keep", &out_of_descriptors());
        let (priority, message, line) = said.expect("the first is said");
        assert_eq!(priority, Priority::Error);
        assert_eq!(message, &CONNECTION_NOT_ACCEPTED);
        assert_eq!(
            line,
            format!(
                "/run/atomos-keyring/keep: a connection could not be accepted, 1 time(s) in a \
                 row: {}; asked again in 10 ms",
                out_of_descriptors()
            )
        );
        for code in [23, 12, 105] {
            let (_, said) =
                Backoff::default().failed("keep", &std::io::Error::from_raw_os_error(code));
            assert_eq!(said.map(|(priority, ..)| priority), Some(Priority::Error));
        }
        let aborted = std::io::Error::from(std::io::ErrorKind::ConnectionAborted);
        let (_, said) = Backoff::default().failed("keep", &aborted);
        assert_eq!(said.map(|(priority, ..)| priority), Some(Priority::Warning));
    }

    #[test]
    fn a_loop_waits_out_its_failures_says_them_and_answers_the_next() {
        // Three failures, a connection, a failure again, a connection: each
        // answered, each failure waited for -- the second run from the first
        // pause again -- and said, the first run's end too.
        let connections = vec![
            Err(out_of_descriptors()),
            Err(out_of_descriptors()),
            Err(out_of_descriptors()),
            Ok(1),
            Err(out_of_descriptors()),
            Ok(2),
        ];
        let (mut answered, mut paused, mut said) = (Vec::new(), Vec::new(), Vec::new());
        serve(
            connections,
            "keep",
            |stream| answered.push(stream),
            |pause: Duration| paused.push(pause.as_millis()),
            |priority, message: &'static Message, line: &str| {
                said.push((priority, message.name, line.to_owned()));
            },
        );
        assert_eq!(answered, [1, 2]);
        assert_eq!(paused, [10, 20, 40, 10]);
        let kinds: Vec<(Priority, &str)> = said
            .iter()
            .map(|(priority, message, _)| (*priority, *message))
            .collect();
        assert_eq!(
            kinds,
            [
                // The first and second of the first run, not its third.
                (Priority::Error, "connection-not-accepted"),
                (Priority::Error, "connection-not-accepted"),
                (Priority::Info, "accepting-again"),
                (Priority::Error, "connection-not-accepted"),
                (Priority::Info, "accepting-again"),
            ]
        );
        assert!(
            said[2].2.ends_with("after 3 failure(s) in a row"),
            "{said:?}"
        );
    }
}
