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
//! can reach it; the waiting and the saying are the program's own, handed in,
//! so that a test decides both.
//!
//! A connection accepted takes a [`Slot`] of those a server runs at once,
//! where one is free under its [`Bounds`] -- in all, and of one address
//! (CONTRIBUTING §14) -- and gives it back as it ends; one that finds none
//! is closed at once, and the server says why ([`Crowded`]).

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use crate::Priority;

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
    pub fn failed(
        &mut self,
        socket: &str,
        error: &std::io::Error,
    ) -> (Duration, Option<(Priority, String)>) {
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
    pub fn accepted(&mut self, socket: &str) -> Option<(Priority, String)> {
        let failed = std::mem::take(&mut self.failed);
        (failed > 0).then(|| {
            (
                Priority::Info,
                format!("{socket}: accepting again, after {failed} failure(s) in a row"),
            )
        })
    }
}

/// Each of `connections` answered by `answer`, in turn, for as long as they
/// come: one that could not be accepted waited for by `pause`, as
/// [`Backoff`] has it, and said by `say`.
pub fn serve<S>(
    connections: impl IntoIterator<Item = Result<S, std::io::Error>>,
    socket: &str,
    mut answer: impl FnMut(S),
    mut pause: impl FnMut(Duration),
    mut say: impl FnMut(Priority, &str),
) {
    let mut backoff = Backoff::default();
    for connection in connections {
        match connection {
            Ok(stream) => {
                if let Some((priority, line)) = backoff.accepted(socket) {
                    say(priority, &line);
                }
                answer(stream);
            }
            Err(error) => {
                let (waited, said) = backoff.failed(socket, &error);
                if let Some((priority, line)) = said {
                    say(priority, &line);
                }
                pause(waited);
            }
        }
    }
}

/// How many connections a server runs at once: in all, and of one
/// address, each at least one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bounds {
    /// In all.
    pub all: usize,
    /// Of one address.
    pub per_peer: usize,
}

/// The connections a server runs: in all, and of each address.
#[derive(Debug, Default)]
pub struct Active {
    /// In all.
    all: usize,
    /// Of each address that runs any.
    of: HashMap<IpAddr, usize>,
}

impl Active {
    /// How many run in all, and of how many addresses.
    #[must_use]
    pub fn running(&self) -> (usize, usize) {
        (self.all, self.of.len())
    }
}

/// Why a connection found no slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Crowded {
    /// As many as the bounds allow run already.
    #[error("{0} run already")]
    All(usize),
    /// As many of its address as the bounds allow run already.
    #[error("{most} from {peer} run already")]
    Peer {
        /// How many of one address run at most.
        most: usize,
        /// The address.
        peer: IpAddr,
    },
}

/// One of the connections a server runs at once, given back as it ends.
#[derive(Debug)]
pub struct Slot {
    /// Those running.
    active: Arc<Mutex<Active>>,
    /// The address it is of.
    peer: IpAddr,
}

impl Slot {
    /// A slot of `active`'s for a connection of `peer`, where one is free
    /// under `bounds`: fewer run than they allow in all, and fewer of
    /// `peer`.
    ///
    /// # Errors
    ///
    /// [`Crowded`]: which bound is reached.
    pub fn taken(
        active: &Arc<Mutex<Active>>,
        peer: IpAddr,
        bounds: Bounds,
    ) -> Result<Self, Crowded> {
        let mut running = active.lock().unwrap_or_else(PoisonError::into_inner);
        if running.all >= bounds.all {
            return Err(Crowded::All(bounds.all));
        }
        let of_peer = running.of.entry(peer).or_insert(0);
        if *of_peer >= bounds.per_peer {
            return Err(Crowded::Peer {
                most: bounds.per_peer,
                peer,
            });
        }
        *of_peer += 1;
        running.all += 1;
        Ok(Self {
            active: Arc::clone(active),
            peer,
        })
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut running = self.active.lock().unwrap_or_else(PoisonError::into_inner);
        running.all -= 1;
        // A slot taken counted its address once: at least one is there.
        let left = running.of.get(&self.peer).map_or(0, |of_peer| of_peer - 1);
        if left == 0 {
            running.of.remove(&self.peer);
        } else {
            running.of.insert(self.peer, left);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use super::{Active, Backoff, Bounds, Crowded, FIRST_PAUSE, LONGEST_PAUSE, Slot, serve};
    use crate::Priority;

    /// The `last`th address of 10.0.0.0/24.
    fn address(last: u8) -> IpAddr {
        IpAddr::from([10, 0, 0, last])
    }

    /// Verifies: CONTRIBUTING §14 (at most `all` connections at once and
    /// `per_peer` of one address; a slot freed as its connection ends, and
    /// an address left with none forgotten). Technique: boundaries.
    #[test]
    fn at_most_the_connections_allowed_run_at_once_and_the_share_of_one_address() {
        let bounds = Bounds {
            all: 6,
            per_peer: 2,
        };
        let active = Arc::new(Mutex::new(Active::default()));
        let mut one: Vec<Slot> = (0..2)
            .map(|_| Slot::taken(&active, address(1), bounds).expect("free"))
            .collect();
        assert_eq!(
            Slot::taken(&active, address(1), bounds).map(drop),
            Err(Crowded::Peer {
                most: 2,
                peer: address(1)
            })
        );
        one.pop();
        one.push(Slot::taken(&active, address(1), bounds).expect("freed"));
        let others: Vec<Slot> = (2..6)
            .map(|last| Slot::taken(&active, address(last), bounds).expect("free"))
            .collect();
        assert_eq!(
            Slot::taken(&active, address(200), bounds).map(drop),
            Err(Crowded::All(6))
        );
        assert_eq!(Crowded::All(6).to_string(), "6 run already");
        assert_eq!(
            Crowded::Peer {
                most: 2,
                peer: address(1)
            }
            .to_string(),
            "2 from 10.0.0.1 run already"
        );
        assert_eq!(active.lock().expect("the count").running(), (6, 5));
        drop(one);
        drop(others);
        assert_eq!(active.lock().expect("the count").running(), (0, 0));
    }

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
        let (priority, line) = backoff.accepted("keep").expect("the run's end said");
        assert_eq!(priority, Priority::Info);
        assert_eq!(line, "keep: accepting again, after 20 failure(s) in a row");
        // Nothing to say of a connection after another.
        assert_eq!(backoff.accepted("keep"), None);
    }

    #[test]
    fn wanting_a_descriptor_is_an_error_and_anything_else_a_warning() {
        let mut backoff = Backoff::default();
        let (_, said) = backoff.failed("/run/atomos-keyring/keep", &out_of_descriptors());
        let (priority, line) = said.expect("the first is said");
        assert_eq!(priority, Priority::Error);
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
            assert_eq!(said.map(|(priority, _)| priority), Some(Priority::Error));
        }
        let aborted = std::io::Error::from(std::io::ErrorKind::ConnectionAborted);
        let (_, said) = Backoff::default().failed("keep", &aborted);
        assert_eq!(said.map(|(priority, _)| priority), Some(Priority::Warning));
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
            |priority, line: &str| said.push((priority, line.to_owned())),
        );
        assert_eq!(answered, [1, 2]);
        assert_eq!(paused, [10, 20, 40, 10]);
        let priorities: Vec<Priority> = said.iter().map(|(priority, _)| *priority).collect();
        assert_eq!(
            priorities,
            [
                // The first and second of the first run, not its third.
                Priority::Error,
                Priority::Error,
                Priority::Info,
                Priority::Error,
                Priority::Info,
            ]
        );
        assert!(
            said[2].1.ends_with("after 3 failure(s) in a row"),
            "{said:?}"
        );
    }
}
