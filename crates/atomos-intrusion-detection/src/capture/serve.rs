// SPDX-License-Identifier: Apache-2.0

//! The engine's life on its connection: the reconciler's one call read,
//! the sockets beside it placed at their slots, the engine confined, and
//! then every network's frames read and followed until the reconciler ends
//! the connection, the counts answered as they change.
//!
//! Nothing of a network is read before the engine is confined: the call
//! and its descriptors are the reconciler's, and the first frame is read
//! after the last layer is laid. The loop waits on the connection and the
//! sockets together, and on the next second at the most: the flows' and
//! fragments' timeouts are counted in seconds, so that each second the idle
//! ones are given up and the kernel's counts of each socket taken.

use std::ops::ControlFlow;
use std::os::fd::{AsFd as _, AsRawFd as _, OwnedFd};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

use atomos_budget::{Budget, Limits as BudgetLimits};
use atomos_confinement::layers::{self, Confinement};
use atomos_journal::Priority;
use atomos_syscall::event::{PollFd, PollFlags, poll};
use atomos_syscall::net::packet::set_packet_auxdata;
use atomos_syscall::time::Timespec;
use atomos_syscall_process::Errno;
use atomos_varlink::connection::{Connection, Descriptors, Filled};
use atomos_varlink::message::Message;
use atomos_varlink::service::Failure;

use super::confinement::{allow_list, limits};
use super::interface::{self, Counts, LONGEST_CALL};
use super::reader::{Handed, Reader};
use super::slot::{CONNECTION, place};
use crate::Moment;
use crate::engine::{Engine, Limits};
use crate::network::{NetworkId, Networks};

/// How long the engine waits for the reconciler's call after its start:
/// the reconciler sends it as soon as its connection is accepted.
pub const CALL_WAITED: Duration = Duration::from_secs(10);

/// The most frames read of one socket in one turn of the loop: a flood on
/// one network delays the others and the connection by one turn of as
/// many frames, never more.
pub const FRAMES_A_TURN: usize = 4096;

/// The longest the loop waits: a second, the unit of every timeout.
const TICK: Duration = Duration::from_secs(1);

/// The most bytes the engine holds unsent for the reconciler: more, and
/// the reconciler no longer reads, so the engine ends.
const UNSENT: usize = 256 * 1024;

/// Says `text` to `journal` at `priority`, as the engine: the one place it
/// writes a line (section 5d rule 27), from the line that calls it, so that
/// each line names its own place (`CODE_FILE`, `CODE_LINE`) and is limited
/// apart from the others.
#[track_caller]
pub fn say(journal: &mut dyn atomos_journal::Journal, priority: Priority, text: &str) {
    journal.record(&atomos_journal::entry::Entry::new(
        priority,
        &format!("atomos-intrusion-detection: {text}"),
    ));
}

/// Why the engine has no call to serve.
#[derive(Debug, thiserror::Error)]
enum Unserved {
    /// A reply came where the call was awaited.
    #[error("a reply came where the reconciler's call was awaited")]
    Reply,
    /// The call cannot be served; the reconciler was answered why.
    #[error("the reconciler's call is refused")]
    Refused(#[source] Failure),
    /// None came in time.
    #[error("no call came within {CALL_WAITED:?}")]
    Late,
    /// The connection ended first.
    #[error("the connection ended before a call")]
    Ended,
    /// The connection failed.
    #[error("the connection failed")]
    Connection(#[source] atomos_varlink::connection::Error),
}

/// The call read from `connection` within [`CALL_WAITED`], with its
/// sockets.
fn called(connection: &mut Connection) -> Result<(Networks, Vec<OwnedFd>), Unserved> {
    let deadline = Instant::now() + CALL_WAITED;
    loop {
        if let Some(received) = connection.received().map_err(Unserved::Connection)? {
            let Message::Call(call) = received.message else {
                return Err(Unserved::Reply);
            };
            // A one-way call is answered with nothing (Varlink), its
            // refusal said in the journal alone.
            return interface::read_capture(&call, received.descriptors.len())
                .map(|networks| (networks, received.descriptors))
                .map_err(|failure| {
                    if !call.oneway {
                        connection.send(&failure.reply().json(), Vec::new());
                    }
                    Unserved::Refused(failure)
                });
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(Unserved::Late);
        }
        let file = connection.as_fd();
        let mut ready = [PollFd::new(&file, PollFlags::IN)];
        // Whatever the wait answers, the connection is read again, and the
        // deadline bounds the loop.
        let _ = poll(&mut ready, Some(&Timespec::from(left)));
        if connection.fill().map_err(Unserved::Connection)? == Filled::Ended {
            return Err(Unserved::Ended);
        }
    }
}

/// The engine on `connection`, the descriptor systemd handed it, its flow
/// table and defragmenter held to `memory` bytes -- given by its caller
/// until the hardware record's part for the engine is derived (Q-505,
/// roadmap M5.261) --: its call served for as
/// long as the connection lasts. 0 where the reconciler ended it, 1 where
/// the engine could not serve or was cut off.
pub fn serve(connection: OwnedFd, memory: u64, journal: &mut dyn atomos_journal::Journal) -> u8 {
    if connection.as_raw_fd() != CONNECTION {
        say(
            journal,
            Priority::Error,
            &format!(
                "the connection is at descriptor {}, not at {CONNECTION}",
                connection.as_raw_fd()
            ),
        );
        return 1;
    }
    let mut connection = Connection::new(
        UnixStream::from(connection),
        LONGEST_CALL,
        Descriptors::Taken,
    );
    let (networks, handed) = match called(&mut connection) {
        Ok(called) => called,
        Err(unserved) => {
            let _ = connection.flush();
            say(journal, Priority::Error, &atomos_error::said(&unserved));
            return 1;
        }
    };
    let mut sockets = Vec::with_capacity(handed.len());
    for (index, socket) in handed.into_iter().enumerate() {
        let network = NetworkId(u16::try_from(index).unwrap_or(u16::MAX));
        let placed = place(socket, index)
            .and_then(|placed| set_packet_auxdata(&placed, true).map(|()| placed));
        match placed {
            Ok(socket) => sockets.push(Handed { network, socket }),
            Err(error) => {
                let reason = format!(
                    "the socket of network {index} cannot be placed: {}",
                    atomos_error::said(&error)
                );
                connection.send(&interface::refused(&reason).json(), Vec::new());
                let _ = connection.flush();
                say(journal, Priority::Error, &reason);
                return 1;
            }
        }
    }
    let budget = Budget::new(BudgetLimits {
        bytes: memory,
        work: u64::MAX,
    });
    let engine = match Engine::new(networks, Limits::within(memory), &budget) {
        Ok(engine) => engine,
        Err(error) => {
            let reason = format!(
                "the engine does not fit its memory bound: {}",
                atomos_error::said(&error)
            );
            connection.send(&interface::refused(&reason).json(), Vec::new());
            let _ = connection.flush();
            say(journal, Priority::Error, &reason);
            return 1;
        }
    };
    let list = match allow_list() {
        Ok(list) => list,
        Err(error) => {
            say(journal, Priority::Critical, &atomos_error::said(&error));
            return 1;
        }
    };
    // From here on, a layer that cannot be laid ends the engine, so it
    // never reads a frame unconfined.
    layers::confine(&Confinement {
        limits: limits(memory),
        system_calls: &list,
    });
    say(
        journal,
        Priority::Info,
        &format!("watching {} networks, confined", sockets.len()),
    );
    let mut serving = Serving {
        engine,
        reader: Reader::new(sockets),
        start: Instant::now(),
        said: Vec::new(),
    };
    serving.answer(&mut connection);
    serving.run(&mut connection, journal)
}

/// The engine at work: what it follows, what it reads, and what it last
/// answered.
#[derive(Debug)]
struct Serving {
    engine: Engine,
    reader: Reader,
    start: Instant,
    said: Vec<Counts>,
}

impl Serving {
    /// The moment of the engine's clock now.
    fn now(&self) -> Moment {
        Moment(u64::try_from(self.start.elapsed().as_nanos()).unwrap_or(u64::MAX))
    }

    /// The counts of every network, answered where they changed.
    fn answer(&mut self, connection: &mut Connection) {
        let counts: Vec<Counts> = self
            .reader
            .counters()
            .map(|(network, counters)| Counts {
                network: self
                    .engine
                    .networks()
                    .get(network)
                    .map_or_else(String::new, |network| network.name().to_owned()),
                frames: counters.frames,
                bytes: counters.bytes,
                cut: counters.cut,
                handed: counters.handed,
                lost: counters.lost,
            })
            .collect();
        if counts != self.said {
            connection.send(&interface::counts(&counts, true).json(), Vec::new());
            self.said = counts;
        }
    }

    /// The loop, until the connection ends.
    fn run(
        &mut self,
        connection: &mut Connection,
        journal: &mut dyn atomos_journal::Journal,
    ) -> u8 {
        let mut next_tick = Instant::now() + TICK;
        loop {
            let waited = {
                let file = connection.as_fd();
                let flags = if connection.queued() > 0 {
                    PollFlags::IN | PollFlags::OUT
                } else {
                    PollFlags::IN
                };
                let sockets: Vec<_> = self.reader.sockets().collect();
                let mut ready: Vec<PollFd<'_>> = std::iter::once(PollFd::new(&file, flags))
                    .chain(
                        sockets
                            .iter()
                            .map(|socket| PollFd::new(socket, PollFlags::IN)),
                    )
                    .collect();
                let left = next_tick.saturating_duration_since(Instant::now());
                poll(&mut ready, Some(&Timespec::from(left)))
            };
            if let Err(error) = waited.map(drop).or_else(|error| match error {
                Errno::INTR => Ok(()),
                error => Err(error),
            }) {
                say(
                    journal,
                    Priority::Error,
                    &format!("waiting failed: {}", atomos_error::said(&error)),
                );
                return 1;
            }
            if let ControlFlow::Break(code) = self.turn(connection, journal) {
                return code;
            }
            if Instant::now() >= next_tick {
                next_tick = Instant::now() + TICK;
                self.engine.expire(self.now());
                if let Err(error) = self.reader.take_statistics() {
                    say(
                        journal,
                        Priority::Error,
                        &format!("the kernel's counts: {}", atomos_error::said(&error)),
                    );
                }
                self.answer(connection);
            }
            match connection.flush() {
                Ok(_) if connection.queued() <= UNSENT => {}
                Ok(_) => {
                    say(
                        journal,
                        Priority::Error,
                        "the reconciler reads no more of what the engine answers",
                    );
                    return 1;
                }
                Err(atomos_varlink::connection::Error::Socket(Errno::PIPE | Errno::CONNRESET)) => {
                    return 0;
                }
                Err(error) => {
                    say(journal, Priority::Error, &atomos_error::said(&error));
                    return 1;
                }
            }
        }
    }

    /// One turn: the connection read for its end, then every socket's
    /// frames read and followed.
    fn turn(
        &mut self,
        connection: &mut Connection,
        journal: &mut dyn atomos_journal::Journal,
    ) -> ControlFlow<u8> {
        match connection.fill() {
            Ok(Filled::Waiting) => {}
            Ok(Filled::Ended)
            | Err(atomos_varlink::connection::Error::Socket(Errno::PIPE | Errno::CONNRESET)) => {
                return ControlFlow::Break(0);
            }
            Ok(Filled::Read) => {
                say(
                    journal,
                    Priority::Error,
                    "the reconciler sent a second message on a connection of one call",
                );
                return ControlFlow::Break(1);
            }
            Err(error) => {
                say(journal, Priority::Error, &atomos_error::said(&error));
                return ControlFlow::Break(1);
            }
        }
        let now = self.now();
        let engine = &mut self.engine;
        if let Err(error) = self.reader.turn(FRAMES_A_TURN, |frame| {
            engine.frame(frame.network, frame.bytes, frame.tag, now);
        }) {
            say(
                journal,
                Priority::Notice,
                &format!(
                    "a capture socket could not be read: {}",
                    atomos_error::said(&error)
                ),
            );
        }
        ControlFlow::Continue(())
    }
}

#[cfg(test)]
mod tests {
    use atomos_journal::entry::Entry;
    use atomos_journal::{Journal, Priority};

    use super::say;

    /// A journal that keeps the `CODE_LINE` each entry is written with, as
    /// the journal's native protocol carries it.
    #[derive(Debug, Default)]
    struct CodeLines(Vec<String>);

    impl Journal for CodeLines {
        fn record(&mut self, entry: &Entry<'_>) {
            let native = entry.native("atomos-intrusion-detection");
            self.0.extend(
                String::from_utf8_lossy(&native)
                    .lines()
                    .filter_map(|line| line.strip_prefix("CODE_LINE="))
                    .map(str::to_owned),
            );
        }
    }

    /// Verifies: REQ-OBSERVE-70. Technique: scenario. Oracle: specification.
    /// `say` hands its caller's place on (`#[track_caller]`, section 5d
    /// rule 27): two lines said from two lines of the source are written
    /// with those two lines as `CODE_LINE`, not `say`'s own.
    #[test]
    fn each_line_the_engine_says_names_the_line_that_said_it() {
        let mut journal = CodeLines::default();
        say(&mut journal, Priority::Info, "the first");
        let first = line!() - 1;
        say(&mut journal, Priority::Warning, "the second");
        let second = line!() - 1;
        assert_eq!(journal.0, [first.to_string(), second.to_string()]);
    }
}
