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
use atomos_journal::message::intrusion_detection::{
    INTRUSION_DETECTION_CONNECTION_FAILED, INTRUSION_DETECTION_COUNTS_UNTAKEN,
    INTRUSION_DETECTION_MISPLACED, INTRUSION_DETECTION_SOCKET_UNREAD,
    INTRUSION_DETECTION_UNCONFINABLE, INTRUSION_DETECTION_UNREAD, INTRUSION_DETECTION_UNSERVED,
    INTRUSION_DETECTION_WATCHING,
};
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
        journal.say(
            Priority::Error,
            &INTRUSION_DETECTION_MISPLACED,
            format_args!(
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
            journal.say(
                Priority::Error,
                &INTRUSION_DETECTION_UNSERVED,
                atomos_error::said(&unserved),
            );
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
                journal.say(Priority::Error, &INTRUSION_DETECTION_UNSERVED, &reason);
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
            journal.say(Priority::Error, &INTRUSION_DETECTION_UNSERVED, &reason);
            return 1;
        }
    };
    let list = match allow_list() {
        Ok(list) => list,
        Err(error) => {
            journal.say(
                Priority::Critical,
                &INTRUSION_DETECTION_UNCONFINABLE,
                atomos_error::said(&error),
            );
            return 1;
        }
    };
    // From here on, a layer that cannot be laid ends the engine, so it
    // never reads a frame unconfined.
    layers::confine(&Confinement {
        limits: limits(memory),
        system_calls: &list,
        beneath: &[],
    });
    journal.say(
        Priority::Info,
        &INTRUSION_DETECTION_WATCHING,
        format_args!("watching {} networks, confined", sockets.len()),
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

/// A wait of the loop's, `waited`, as the loop takes it: a signal that
/// interrupted it is a wait that ended early -- the loop turns and waits
/// again -- and any other error a failure.
fn waited_out(waited: Result<(), Errno>) -> Result<(), Errno> {
    match waited {
        Err(Errno::INTR) => Ok(()),
        waited => waited,
    }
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
            if let Err(error) = waited_out(waited.map(drop)) {
                journal.say(
                    Priority::Error,
                    &INTRUSION_DETECTION_CONNECTION_FAILED,
                    format_args!("waiting failed: {}", atomos_error::said(&error)),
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
                    journal.say(
                        Priority::Error,
                        &INTRUSION_DETECTION_COUNTS_UNTAKEN,
                        format_args!("the kernel's counts: {}", atomos_error::said(&error)),
                    );
                }
                self.answer(connection);
            }
            match connection.flush() {
                Ok(_) if connection.queued() <= UNSENT => {}
                Ok(_) => {
                    journal.say(
                        Priority::Error,
                        &INTRUSION_DETECTION_UNREAD,
                        "the reconciler reads no more of what the engine answers",
                    );
                    return 1;
                }
                Err(atomos_varlink::connection::Error::Socket(Errno::PIPE | Errno::CONNRESET)) => {
                    return 0;
                }
                Err(error) => {
                    journal.say(
                        Priority::Error,
                        &INTRUSION_DETECTION_CONNECTION_FAILED,
                        atomos_error::said(&error),
                    );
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
                journal.say(
                    Priority::Error,
                    &INTRUSION_DETECTION_CONNECTION_FAILED,
                    "the reconciler sent a second message on a connection of one call",
                );
                return ControlFlow::Break(1);
            }
            Err(error) => {
                journal.say(
                    Priority::Error,
                    &INTRUSION_DETECTION_CONNECTION_FAILED,
                    atomos_error::said(&error),
                );
                return ControlFlow::Break(1);
            }
        }
        let now = self.now();
        let engine = &mut self.engine;
        if let Err(error) = self.reader.turn(FRAMES_A_TURN, |frame| {
            engine.frame(frame.network, frame.bytes, frame.tag, now);
        }) {
            journal.say(
                Priority::Notice,
                &INTRUSION_DETECTION_SOCKET_UNREAD,
                format_args!(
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
    use std::io::Read as _;
    use std::os::unix::net::UnixStream;
    use std::time::Instant;

    use atomos_budget::{Budget, Limits as BudgetLimits};
    use atomos_syscall_process::Errno;
    use atomos_varlink::connection::{Connection, Descriptors};

    use super::{LONGEST_CALL, Serving, waited_out};
    use crate::capture::reader::Reader;
    use crate::engine::{Engine, Limits};
    use crate::network::Networks;

    /// Verifies: REQ-IDS-19. Technique: boundary. Oracle: specification.
    /// Counts no other than those last answered are not answered again:
    /// with no network nothing has changed since the empty answer the
    /// engine starts from, and nothing reaches the reconciler.
    #[test]
    fn counts_the_same_as_the_last_answered_are_not_answered_again() {
        let (ours, theirs) = UnixStream::pair().expect("a pair");
        let mut connection = Connection::new(ours, LONGEST_CALL, Descriptors::Taken);
        let budget = Budget::new(BudgetLimits {
            bytes: 32 << 20,
            work: u64::MAX,
        });
        let mut serving = Serving {
            engine: Engine::new(Networks::new(), Limits::within(32 << 20), &budget).expect("made"),
            reader: Reader::new(Vec::new()),
            start: Instant::now(),
            said: Vec::new(),
        };
        serving.answer(&mut connection);
        assert!(connection.flush().expect("flushed"));
        theirs.set_nonblocking(true).expect("not waiting");
        let mut byte = [0_u8; 1];
        assert_eq!(
            (&theirs).read(&mut byte).map_err(|error| error.kind()),
            Err(std::io::ErrorKind::WouldBlock)
        );
    }

    /// Verifies: REQ-IDS-19. Technique: partition. Oracle: specification.
    /// A wait interrupted by a signal is a wait that ended early; a wait
    /// that ended is one; any other error is the loop's failure.
    #[test]
    fn a_wait_a_signal_interrupted_is_waited_out_and_any_other_error_fails() {
        assert_eq!(waited_out(Ok(())), Ok(()));
        assert_eq!(waited_out(Err(Errno::INTR)), Ok(()));
        assert_eq!(waited_out(Err(Errno::NOSYS)), Err(Errno::NOSYS));
    }
}
