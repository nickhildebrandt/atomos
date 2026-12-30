// SPDX-License-Identifier: Apache-2.0

//! An engine's life on its connection: the reconciler's one call read, the
//! sockets beside it placed at their slots, the engine confined, and then
//! the link's frames read and its facts answered until the reconciler ends
//! the connection.
//!
//! Nothing of the link is read before the engine is confined: the call and
//! its descriptors are the reconciler's, and the first frame is read after
//! the last layer is laid. The loop waits on the connection and the slots
//! together and on the next neighbour's time to live, never on a time of
//! its own (research section 4.7: no timer without a protocol deadline).
//! An engine ends when its connection ends, when the reconciler no longer
//! reads what it answers, or when its call cannot be served -- the
//! reconciler starts another.

use std::collections::BTreeMap;
use std::mem::Discriminant;
use std::ops::ControlFlow;
use std::os::fd::{AsFd as _, AsRawFd as _, OwnedFd};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

use atomos_confinement::layers::{self, Confinement};
use atomos_confinement::system_calls::AllowList;
use atomos_journal::Priority;
use atomos_journal::message::network_manager::{
    ENGINE_CONNECTION_FAILED, ENGINE_CONNECTION_MISPLACED, ENGINE_CONNECTION_UNPLACED,
    ENGINE_FRAME_REFUSED, ENGINE_NEIGHBOURS_OVERFLOWED, ENGINE_REPLIES_UNREAD,
    ENGINE_SECOND_MESSAGE, ENGINE_SERVING, ENGINE_SLOT_UNPLACED, ENGINE_SLOT_UNREAD,
    ENGINE_UNCONFINABLE, ENGINE_UNSERVED, ENGINE_WAIT_FAILED,
};
use atomos_network_plan::InterfaceName;
use atomos_syscall::event::{PollFd, PollFlags, poll};
use atomos_syscall::net::{self, RecvFlags};
use atomos_syscall::time::Timespec;
use atomos_syscall_process::Errno;
use atomos_varlink::connection::{Connection, Descriptors, Filled};
use atomos_varlink::message::Message;
use atomos_varlink::service::Failure;

use super::confinement::{self, LIMITS, allow_list};
use super::interface::{self, LONGEST_CALL};
use super::lldp::{self, Error as Refusal};
use super::neighbours::{Change, MOST, Neighbours, latest};
use super::slot::{CONNECTION, Slot, place};

/// How long an engine waits for the reconciler's call after its start: the
/// reconciler sends it as soon as its connection is accepted.
pub const CALL_WAITED: Duration = Duration::from_secs(10);

/// The most bytes an engine holds unsent for the reconciler: more, and the
/// reconciler no longer reads, so the engine ends.
pub const UNSENT: usize = 256 * 1024;

/// The most frames an engine reads from a slot in one turn of its loop;
/// more wait for the next turn. Anyone on the link can send frames faster
/// than the engine reads them: bounded, a flood delays the engine's reply
/// and its neighbours' ages by one turn of as many frames, and never
/// keeps it from answering. Twice the table's [`MOST`], so that every
/// neighbour of a full table told at once is read in one turn.
pub const FRAMES_A_TURN: usize = 2 * MOST;

/// Why an engine has no call to serve.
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
/// descriptors.
fn called(connection: &mut Connection) -> Result<(interface::Serve, Vec<OwnedFd>), Unserved> {
    let deadline = Instant::now() + CALL_WAITED;
    loop {
        if let Some(received) = connection.received().map_err(Unserved::Connection)? {
            let Message::Call(call) = received.message else {
                return Err(Unserved::Reply);
            };
            // The kernel ends a read at a message that carried
            // descriptors: a message sent after the call is read once the
            // engine waits on its connection, which it ends.
            return interface::read_serve(&call, received.descriptors.len())
                .map(|serve| (serve, received.descriptors))
                .map_err(|failure| {
                    connection.send(&failure.reply().json(), Vec::new());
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

/// `connection`, the copy `take_inherited` made at the lowest number free
/// then, put back at `slot` -- the number systemd handed it at, free again
/// once the copy is dropped, where the engine's filter knows it -- and
/// handed to `served` there. Where it cannot be put there, that is said,
/// and 1.
pub fn placed(
    connection: OwnedFd,
    slot: i32,
    journal: &mut dyn atomos_journal::Journal,
    served: impl FnOnce(OwnedFd, &mut dyn atomos_journal::Journal) -> u8,
) -> u8 {
    let placed = atomos_syscall::io::dup_at_slot(&connection, slot);
    drop(connection);
    match placed {
        Ok(connection) => served(connection, journal),
        Err(errno) => {
            journal.say(
                Priority::Error,
                &ENGINE_CONNECTION_UNPLACED,
                format_args!(
                    "the connection could not be put at descriptor {slot}: {}",
                    atomos_error::said(&errno)
                ),
            );
            1
        }
    }
}

/// The engine on `connection`, the descriptor systemd handed it: its call
/// served, for as long as the connection lasts. 0 where the reconciler
/// ended it, 1 where the engine could not serve or was cut off.
pub fn serve(connection: OwnedFd, journal: &mut dyn atomos_journal::Journal) -> u8 {
    // The filter lets the engine send on [`CONNECTION`] alone: a connection
    // at another number could carry no reply.
    if connection.as_raw_fd() != CONNECTION {
        journal.say(
            Priority::Error,
            &ENGINE_CONNECTION_MISPLACED,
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
    let (serve, handed) = match called(&mut connection) {
        Ok(called) => called,
        Err(unserved) => {
            let _ = connection.flush();
            journal.say(
                Priority::Error,
                &ENGINE_UNSERVED,
                atomos_error::said(&unserved),
            );
            return 1;
        }
    };
    let mut slots: BTreeMap<Slot, OwnedFd> = BTreeMap::new();
    for (slot, handed) in serve.slots.iter().copied().zip(handed) {
        match place(handed, slot) {
            Ok(placed) => {
                slots.insert(slot, placed);
            }
            Err(error) => {
                let reason = format!(
                    "the socket of slot {slot} cannot be placed: {}",
                    atomos_error::said(&error)
                );
                connection.send(&interface::refused(&reason).json(), Vec::new());
                let _ = connection.flush();
                journal.say(Priority::Error, &ENGINE_SLOT_UNPLACED, reason);
                return 1;
            }
        }
    }
    listed(allow_list(), journal).map_or(1, |list| {
        confined(&list, &serve.link, &mut connection, &slots, journal)
    })
}

/// The engine confined by `list` and run: from here on, a layer that
/// cannot be laid ends the engine (`layers::confine`), so it never reads its
/// link unconfined.
fn confined(
    list: &AllowList,
    link: &InterfaceName,
    connection: &mut Connection,
    slots: &BTreeMap<Slot, OwnedFd>,
    journal: &mut dyn atomos_journal::Journal,
) -> u8 {
    layers::confine(&Confinement {
        limits: LIMITS,
        system_calls: list,
    });
    journal.say(
        Priority::Info,
        &ENGINE_SERVING,
        format_args!("serving {link} confined"),
    );
    let mut engine = Engine {
        neighbours: Neighbours::default(),
        refused: Vec::new(),
    };
    // The first reply: what the engine holds when it is confined.
    connection.send(&interface::facts(&[]).json(), Vec::new());
    engine.run(connection, slots, journal)
}

/// The engine's list, or why it has none, said: it never runs without one.
fn listed(
    list: Result<AllowList, confinement::Error>,
    journal: &mut dyn atomos_journal::Journal,
) -> Option<AllowList> {
    list.map_err(|error| {
        journal.say(
            Priority::Critical,
            &ENGINE_UNCONFINABLE,
            atomos_error::said(&error),
        );
    })
    .ok()
}

/// What a flush of the connection left -- how much is still unsent, or why
/// nothing could be -- decides: none where the engine goes on, 0 where the
/// reconciler ended the connection while a reply was on its way (the
/// socket's peer gone: an end as the connection's end read is), 1 where
/// it reads no more or the connection failed.
fn sent(
    flushed: Result<usize, atomos_varlink::connection::Error>,
    journal: &mut dyn atomos_journal::Journal,
) -> ControlFlow<u8> {
    match flushed {
        Ok(queued) if queued <= UNSENT => return ControlFlow::Continue(()),
        Err(error) if ended_by_the_reconciler(&error) => return ControlFlow::Break(0),
        Ok(_) => journal.say(
            Priority::Error,
            &ENGINE_REPLIES_UNREAD,
            "the reconciler reads no more of what the engine answers",
        ),
        Err(error) => journal.say(
            Priority::Error,
            &ENGINE_CONNECTION_FAILED,
            atomos_error::said(&error),
        ),
    }
    ControlFlow::Break(1)
}

/// What the connection is waited for: to be read, and to be written where
/// `queued` bytes wait.
fn events(queued: usize) -> PollFlags {
    if queued > 0 {
        PollFlags::IN | PollFlags::OUT
    } else {
        PollFlags::IN
    }
}

/// What a wait answered decides: none where the engine goes on -- woken,
/// or interrupted --, its status where the wait failed.
fn waited(
    answered: Result<usize, Errno>,
    journal: &mut dyn atomos_journal::Journal,
) -> ControlFlow<u8> {
    match answered {
        Ok(_) | Err(Errno::INTR) => ControlFlow::Continue(()),
        Err(error) => {
            journal.say(
                Priority::Error,
                &ENGINE_WAIT_FAILED,
                format_args!("waiting failed: {}", atomos_error::said(&error)),
            );
            ControlFlow::Break(1)
        }
    }
}

/// Whether `error` is the reconciler's ending the connection with bytes
/// still between the two: the peer gone while the engine sent (`EPIPE`),
/// or gone leaving the engine's replies unread (`ECONNRESET`, which the
/// kernel answers the engine's next read and send with).
const fn ended_by_the_reconciler(error: &atomos_varlink::connection::Error) -> bool {
    matches!(
        error,
        atomos_varlink::connection::Error::Socket(Errno::PIPE | Errno::CONNRESET)
    )
}

/// What the reconciler sent decides: none where nothing came, 0 where it
/// ended the connection, which ends the engine -- read as its end, or as
/// its end with replies left unread; 1 for any message, which is none it
/// answers on a connection that carries one call, or a failed connection.
fn from_reconciler(
    filled: Result<Filled, atomos_varlink::connection::Error>,
    journal: &mut dyn atomos_journal::Journal,
) -> ControlFlow<u8> {
    match filled {
        Ok(Filled::Waiting) => return ControlFlow::Continue(()),
        Ok(Filled::Ended) => return ControlFlow::Break(0),
        Err(error) if ended_by_the_reconciler(&error) => return ControlFlow::Break(0),
        Ok(Filled::Read) => journal.say(
            Priority::Error,
            &ENGINE_SECOND_MESSAGE,
            "the reconciler sent a second message on a connection of one call",
        ),
        Err(error) => journal.say(
            Priority::Error,
            &ENGINE_CONNECTION_FAILED,
            atomos_error::said(&error),
        ),
    }
    ControlFlow::Break(1)
}

/// Whether a slot that answered `error` is to be read again: after an
/// interruption; not when it is empty, nor where it failed -- a card that
/// went down answers `ENETDOWN` once --, which is said.
fn unread(error: Errno, slot: Slot, journal: &mut dyn atomos_journal::Journal) -> bool {
    match error {
        Errno::INTR => true,
        Errno::AGAIN => false,
        _ => {
            journal.say(
                Priority::Notice,
                &ENGINE_SLOT_UNREAD,
                format_args!(
                    "the slot {slot} could not be read: {}",
                    atomos_error::said(&error)
                ),
            );
            false
        }
    }
}

/// What an engine keeps between its frames.
#[derive(Debug)]
struct Engine {
    neighbours: Neighbours,
    /// The frames refused, counted by the kind of why: the first of each
    /// kind said.
    refused: Vec<(Discriminant<Refusal>, u64)>,
}

impl Engine {
    /// The loop: the connection, the slots and the neighbours' times to
    /// live waited on together.
    fn run(
        &mut self,
        connection: &mut Connection,
        slots: &BTreeMap<Slot, OwnedFd>,
        journal: &mut dyn atomos_journal::Journal,
    ) -> u8 {
        loop {
            if let ControlFlow::Break(code) = self.turn(connection, slots, journal) {
                return code;
            }
        }
    }

    /// One turn of the loop: what waits sent, one wait, and what it woke
    /// read; a break ends the engine with its status.
    fn turn(
        &mut self,
        connection: &mut Connection,
        slots: &BTreeMap<Slot, OwnedFd>,
        journal: &mut dyn atomos_journal::Journal,
    ) -> ControlFlow<u8> {
        sent(connection.flush().map(|_| connection.queued()), journal)?;
        let now = Instant::now();
        let timeout = self
            .neighbours
            .next_expiry()
            .map(|at| Timespec::from(at.saturating_duration_since(now)));
        let events = events(connection.queued());
        let file = connection.as_fd();
        let mut ready: Vec<PollFd<'_>> = vec![PollFd::new(&file, events)];
        ready.extend(
            slots
                .values()
                .map(|socket| PollFd::new(socket, PollFlags::IN)),
        );
        waited(poll(&mut ready, timeout.as_ref()), journal)?;
        let connection_ready = !ready[0].revents().is_empty();
        let slots_ready: Vec<(Slot, &OwnedFd)> = slots
            .iter()
            .zip(&ready[1..])
            .filter(|(_, polled)| !polled.revents().is_empty())
            .map(|((slot, socket), _)| (*slot, socket))
            .collect();
        drop(ready);
        if connection_ready {
            from_reconciler(connection.fill(), journal)?;
        }
        let mut changes = self.neighbours.expired(Instant::now());
        for (slot, socket) in slots_ready {
            changes.extend(self.frames(slot, socket, journal));
        }
        let changes = latest(changes);
        if !changes.is_empty() {
            connection.send(&interface::facts(&changes).json(), Vec::new());
        }
        ControlFlow::Continue(())
    }

    /// The frames waiting on `socket`, [`FRAMES_A_TURN`] at most, read, and
    /// the changes they make.
    fn frames(
        &mut self,
        slot: Slot,
        socket: &OwnedFd,
        journal: &mut dyn atomos_journal::Journal,
    ) -> Vec<Change> {
        let mut changes = Vec::new();
        let mut buffer = vec![0; lldp::LONGEST];
        for _ in 0..FRAMES_A_TURN {
            let taken = match net::recv(socket, &mut buffer, RecvFlags::DONTWAIT | RecvFlags::TRUNC)
            {
                Ok((taken, came)) if came > taken => {
                    self.refuse(&Refusal::Length(came), journal);
                    continue;
                }
                Ok((taken, _)) => taken,
                Err(error) if unread(error, slot, journal) => continue,
                Err(_) => break,
            };
            match lldp::read(&buffer[..taken]) {
                Ok(frame) => {
                    let passed_over = self.neighbours.overflowed();
                    changes.extend(self.neighbours.heard(frame.heard, Instant::now()));
                    if passed_over == 0 && self.neighbours.overflowed() == 1 {
                        journal.say(
                            Priority::Notice,
                            &ENGINE_NEIGHBOURS_OVERFLOWED,
                            format_args!(
                                "the link has more than {MOST} neighbours: the frames of one more are passed over until one leaves"
                            ),
                        );
                    }
                }
                Err(refusal) => self.refuse(&refusal, journal),
            }
        }
        changes
    }

    /// A frame refused, counted, and said the first time a frame is refused
    /// for its reason.
    fn refuse(&mut self, refusal: &Refusal, journal: &mut dyn atomos_journal::Journal) {
        let kind = std::mem::discriminant(refusal);
        if let Some((_, count)) = self.refused.iter_mut().find(|(known, _)| *known == kind) {
            *count += 1;
            return;
        }
        self.refused.push((kind, 1));
        journal.say(
            Priority::Notice,
            &ENGINE_FRAME_REFUSED,
            format_args!(
                "a neighbour's frame is refused, as each of its kind will be: {}",
                atomos_error::said(refusal)
            ),
        );
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::io::Read as _;
    use std::ops::ControlFlow;
    use std::os::unix::net::UnixStream;

    use atomos_confinement::system_calls::Restricted;
    use atomos_syscall::event::PollFlags;
    use atomos_syscall::net::{self, AddressFamily, SocketType};
    use atomos_syscall_process::Errno;
    use atomos_varlink::connection::{Connection, Descriptors, Error, Filled};

    use super::{
        Engine, FRAMES_A_TURN, UNSENT, events, from_reconciler, listed, placed, sent, unread,
        waited,
    };
    use crate::engine::confinement::{self, allow_list};
    use crate::engine::interface::LONGEST_CALL;
    use crate::engine::neighbours::{Change, Neighbours};
    use crate::engine::slot::Slot;

    /// What `decide` said to a journal of its own, and what it answered.
    fn said<T>(decide: impl FnOnce(&mut Vec<u8>) -> T) -> (T, String) {
        let mut journal = Vec::new();
        let answered = decide(&mut journal);
        (answered, String::from_utf8(journal).expect("text"))
    }

    #[test]
    fn a_connection_that_cannot_be_put_at_its_slot_is_said_and_never_served() {
        // Requirement (syscallsound): the engine serves its connection at
        // the number its filter knows alone, and says where it cannot put
        // it there. Technique: the slot held by a descriptor of the test's
        // own, so that the copy lands above it. Oracle: the status, the
        // journal's line and that nothing was served.
        let (connection, _other) = UnixStream::pair().expect("a pair");
        let (held, _peer) = UnixStream::pair().expect("a pair");
        let slot = std::os::fd::AsRawFd::as_raw_fd(&held);
        let mut served = false;
        let (status, journal) = said(|journal| {
            placed(connection.into(), slot, journal, |_, _| {
                served = true;
                0
            })
        });
        assert_eq!(status, 1);
        assert!(!served, "nothing served off its slot");
        assert!(
            journal.starts_with(&format!(
                "<3>[network-manager-engine-connection-unplaced] the connection could not be put \
                 at descriptor {slot}: "
            )),
            "{journal}"
        );
    }

    /// A TLV of `kind` holding `information` (IEEE 802.1AB-2016 clause 8.4).
    fn serve_tlv(kind: u8, information: &[u8]) -> Vec<u8> {
        let header = (u16::from(kind) << 9) | u16::try_from(information.len()).expect("short");
        let mut tlv = header.to_be_bytes().to_vec();
        tlv.extend_from_slice(information);
        tlv
    }

    /// A switch's frame to the nearest bridge, its port `swp7` of the
    /// chassis `02:00:00:00:00:0a`, naming its system `name`.
    fn switch_named(name: &str) -> Vec<u8> {
        let mut frame = vec![0x01, 0x80, 0xc2, 0x00, 0x00, 0x0e, 0x02, 0, 0, 0, 0, 0x0a];
        frame.extend_from_slice(&0x88cc_u16.to_be_bytes());
        frame.extend(serve_tlv(1, &[4, 0x02, 0, 0, 0, 0, 0x0a]));
        frame.extend(serve_tlv(2, b"\x05swp7"));
        frame.extend(serve_tlv(3, &120_u16.to_be_bytes()));
        frame.extend(serve_tlv(5, name.as_bytes()));
        frame.extend(serve_tlv(0, &[]));
        frame.resize(frame.len().max(60), 0);
        frame
    }

    /// Verifies: REQ-NET-11. Technique: boundary. Oracle: specification.
    ///
    /// A slot holding more frames than a turn reads -- a flood on the link,
    /// each frame renaming the one neighbour -- is read [`FRAMES_A_TURN`]
    /// frames a turn, the rest left for the next turns, so that the loop
    /// comes back to its connection and its neighbours' ages in between.
    #[test]
    fn a_turn_reads_its_most_frames_and_leaves_the_rest_for_the_next() {
        let (slot, link) =
            net::socketpair(AddressFamily::UNIX, SocketType::SEQPACKET, None).expect("a pair");
        let left = 36;
        for index in 0..FRAMES_A_TURN + left {
            net::send(&link, &switch_named(&format!("name {index}"))).expect("queued");
        }
        let mut engine = Engine {
            neighbours: Neighbours::default(),
            refused: Vec::new(),
        };
        let mut turn = || said(|journal| engine.frames(Slot::Neighbours, &slot, journal));
        let (first, nothing) = turn();
        assert_eq!(nothing, "");
        assert_eq!(first.len(), FRAMES_A_TURN, "each frame renames it");
        let (second, _) = turn();
        assert_eq!(second.len(), left);
        let Some(Change::Present(last)) = second.last() else {
            panic!("the last frame's neighbour present: {second:?}");
        };
        let last_name = format!("name {}", FRAMES_A_TURN + left - 1);
        assert_eq!(last.system_name.as_deref(), Some(last_name.as_str()));
        let (third, _) = turn();
        assert_eq!(third, Vec::new());
    }

    /// Verifies: REQ-NET-11. Technique: scenario. Oracle: specification.
    ///
    /// A turn that hears a neighbour on its slot tells the reconciler: the
    /// change goes out on the connection as one reply of facts, which
    /// continues, naming the neighbour as its frame does -- and a turn that
    /// hears nothing new sends nothing.
    #[test]
    fn a_neighbour_heard_in_a_turn_is_told_to_the_reconciler_as_facts() {
        let (slot, link) =
            net::socketpair(AddressFamily::UNIX, SocketType::SEQPACKET, None).expect("a pair");
        net::send(&link, &switch_named("core switch")).expect("queued");
        let (ours, mut reconciler) = UnixStream::pair().expect("a pair");
        // Read only what is written: the reply is whole by the flush.
        reconciler.set_nonblocking(true).expect("not blocking");
        let mut connection = Connection::new(ours, LONGEST_CALL, Descriptors::Taken);
        let slots = BTreeMap::from([(Slot::Neighbours, slot)]);
        let mut engine = Engine {
            neighbours: Neighbours::default(),
            refused: Vec::new(),
        };
        let (flow, nothing) = said(|journal| engine.turn(&mut connection, &slots, journal));
        assert_eq!(flow, ControlFlow::Continue(()));
        assert_eq!(nothing, "");
        assert!(connection.queued() > 0, "the facts wait to be written");
        connection.flush().expect("written");
        let mut written = Vec::new();
        let mut buffer = [0_u8; 4096];
        loop {
            match reconciler.read(&mut buffer) {
                Ok(0) => break,
                Ok(taken) => written.extend_from_slice(&buffer[..taken]),
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(error) => panic!("{}", atomos_error::said(&error)),
            }
        }
        assert_eq!(written.pop(), Some(0), "one message, ended by its NUL");
        let reply: atomos_json::Value = atomos_json::from_slice(&written).expect("JSON");
        assert_eq!(reply["continues"], true, "{reply}");
        let facts = reply["parameters"]["facts"].as_array().expect("facts");
        assert_eq!(facts.len(), 1, "{reply}");
        assert_eq!(
            facts[0]["neighbour"]["systemName"], "core switch",
            "{reply}"
        );
        // The same frame again changes nothing: the turn sends nothing.
        net::send(&link, &switch_named("core switch")).expect("queued");
        let (flow, _) = said(|journal| engine.turn(&mut connection, &slots, journal));
        assert_eq!(flow, ControlFlow::Continue(()));
        assert_eq!(connection.queued(), 0);
    }

    /// Verifies: REQ-NET-10. Technique: partition. Oracle: specification.
    #[test]
    fn an_engine_without_its_list_ends_and_says_why() {
        let (list, nothing) = said(|journal| listed(allow_list(), journal));
        assert!(list.is_some());
        assert_eq!(nothing, "");
        let refused = Err(confinement::Error::Restricted(Restricted::Clone));
        let (list, why) = said(|journal| listed(refused, journal));
        assert!(list.is_none());
        assert!(
            why.starts_with(
                "<2>[network-manager-engine-unconfinable] the engine's restrictions were refused"
            ),
            "{why}"
        );
    }

    /// Verifies: REQ-NET-10. Technique: boundary, partition. Oracle: specification.
    #[test]
    fn an_engine_ends_where_the_reconciler_reads_no_more_or_the_connection_fails() {
        assert_eq!(
            said(|journal| sent(Ok(UNSENT), journal)),
            (ControlFlow::Continue(()), String::new())
        );
        let (code, why) = said(|journal| sent(Ok(UNSENT + 1), journal));
        assert_eq!(code, ControlFlow::Break(1));
        assert_eq!(
            why,
            "<3>[network-manager-engine-replies-unread] the reconciler reads no more of what \
             the engine answers\n"
        );
        let (code, why) = said(|journal| sent(Err(Error::EndedInMessage), journal));
        assert_eq!(code, ControlFlow::Break(1));
        assert!(
            why.starts_with("<3>[network-manager-engine-connection-failed] "),
            "{why}"
        );
        let (code, why) = said(|journal| sent(Err(Error::Socket(Errno::NOBUFS)), journal));
        assert_eq!(code, ControlFlow::Break(1));
        assert!(
            why.starts_with("<3>[network-manager-engine-connection-failed] "),
            "{why}"
        );
    }

    /// Verifies: REQ-NET-10. Technique: partition. Oracle: specification.
    ///
    /// The reconciler that ends the connection while a reply is on its way
    /// ends the engine as its connection's end read does: with 0, saying
    /// nothing -- the peer gone (`EPIPE`) or gone with bytes unread
    /// (`ECONNRESET`).
    #[test]
    fn a_reply_the_reconciler_left_unread_by_ending_ends_the_engine_as_an_end() {
        for gone in [Errno::PIPE, Errno::CONNRESET] {
            assert_eq!(
                said(|journal| sent(Err(Error::Socket(gone)), journal)),
                (ControlFlow::Break(0), String::new()),
                "{gone:?}"
            );
            assert_eq!(
                said(|journal| from_reconciler(Err(Error::Socket(gone)), journal)),
                (ControlFlow::Break(0), String::new()),
                "{gone:?}"
            );
        }
    }

    /// Verifies: REQ-NET-10. Technique: partition. Oracle: specification.
    #[test]
    fn the_connection_is_waited_on_to_be_written_only_while_a_reply_waits() {
        assert_eq!(events(0), PollFlags::IN);
        assert_eq!(events(1), PollFlags::IN | PollFlags::OUT);
    }

    /// Verifies: REQ-NET-10. Technique: partition. Oracle: specification.
    #[test]
    fn a_wait_goes_on_when_woken_or_interrupted_and_ends_the_engine_when_it_fails() {
        assert_eq!(
            said(|journal| waited(Ok(1), journal)),
            (ControlFlow::Continue(()), String::new())
        );
        assert_eq!(
            said(|journal| waited(Err(Errno::INTR), journal)),
            (ControlFlow::Continue(()), String::new())
        );
        let (code, why) = said(|journal| waited(Err(Errno::NOMEM), journal));
        assert_eq!(code, ControlFlow::Break(1));
        assert!(
            why.starts_with("<3>[network-manager-engine-wait-failed] waiting failed: "),
            "{why}"
        );
    }

    /// Verifies: REQ-NET-10. Technique: partition. Oracle: specification.
    #[test]
    fn the_reconciler_ends_an_engine_by_its_connection_and_any_message_ends_it_too() {
        assert_eq!(
            said(|journal| from_reconciler(Ok(Filled::Waiting), journal)),
            (ControlFlow::Continue(()), String::new())
        );
        assert_eq!(
            said(|journal| from_reconciler(Ok(Filled::Ended), journal)),
            (ControlFlow::Break(0), String::new())
        );
        let (code, why) = said(|journal| from_reconciler(Ok(Filled::Read), journal));
        assert_eq!(code, ControlFlow::Break(1));
        assert_eq!(
            why,
            "<3>[network-manager-engine-second-message] the reconciler sent a second message \
             on a connection of one call\n"
        );
        let (code, why) = said(|journal| from_reconciler(Err(Error::EndedInMessage), journal));
        assert_eq!(code, ControlFlow::Break(1));
        assert!(
            why.starts_with("<3>[network-manager-engine-connection-failed] "),
            "{why}"
        );
    }

    /// Verifies: REQ-NET-11. Technique: partition. Oracle: specification.
    #[test]
    fn a_slot_is_read_again_after_an_interruption_and_a_failure_is_said() {
        assert_eq!(
            said(|journal| unread(Errno::INTR, Slot::Neighbours, journal)),
            (true, String::new())
        );
        assert_eq!(
            said(|journal| unread(Errno::AGAIN, Slot::Neighbours, journal)),
            (false, String::new())
        );
        let (again, why) = said(|journal| unread(Errno::NETDOWN, Slot::Neighbours, journal));
        assert!(!again);
        assert!(
            why.starts_with(
                "<5>[network-manager-engine-slot-unread] the slot neighbours could not be read"
            ),
            "{why}"
        );
    }
}
