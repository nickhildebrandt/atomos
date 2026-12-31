// SPDX-License-Identifier: Apache-2.0

//! An engine's life on its connection: the reconciler's first call read,
//! the descriptors beside it placed at their slots, the engine confined,
//! and then the link's frames read and its facts answered until the
//! reconciler ends the connection.
//!
//! Nothing of the link is read before the engine is confined: the call and
//! its descriptors are the reconciler's -- a line's password among them,
//! the memory file the keyring answered the reconciler's request with
//! (roadmap M21.25), read and closed --, and the first frame is read after
//! the last layer is laid. The loop waits on the connection and the slots
//! together, on the next neighbour's time to live and on the next timer a
//! line's client set, never on a time of its own (research section 4.7: no
//! timer without a protocol deadline). An engine ends when its connection
//! ends -- leaving a line's session as the kernel carries it, for the
//! reconciler that takes it up again (decision 0145, item 5) --, when its
//! line was hung up and its session is over, when the reconciler no longer
//! reads what it answers or sends what it does not take, or when its call
//! cannot be served -- the reconciler starts another.

use std::collections::BTreeMap;
use std::mem::Discriminant;
use std::ops::ControlFlow;
use std::os::fd::{AsFd as _, AsRawFd as _, OwnedFd};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

use atomos_confinement::layers::{self, Confinement};
use atomos_confinement::system_calls::AllowList;
use atomos_journal::Priority;
use atomos_monotonic::{Monotonic, Now};
use atomos_network_pppoe::{Established, Fact, Settings, Watch};
use atomos_pppoe::header;
use atomos_syscall::event::{PollFd, PollFlags, poll};
use atomos_syscall::net::{self, RecvFlags};
use atomos_syscall::ppp;
use atomos_syscall::time::Timespec;
use atomos_syscall_process::Errno;
use atomos_varlink::connection::{Connection, Descriptors, Filled};
use atomos_varlink::message::Message;
use atomos_varlink::service::Failure;

use super::confinement::{self, LIMITS, allow_list};
use super::interface::{self, LONGEST_CALL};
use super::line::{Line, Out};
use super::lldp::{self, Error as Refusal};
use super::neighbours::{Change, MOST, Neighbours, latest};
use super::slot::{CONNECTION, Slot, place};
use crate::hosting::reply::MOST_FACTS;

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

/// The longest frame a line's slot reads: an Ethernet frame of the largest
/// payload a card carries for PPPoE, RFC 4638's 1508 bytes -- PPPoE's
/// header among them --, behind its 14 bytes of Ethernet; a longer one is
/// no PPPoE frame of the line's and is passed by.
pub const LONGEST_LINE_FRAME: usize = 14 + header::LONGEST_LARGER;

/// How long nothing received a unit may be said to have been: what the
/// watch is asked by.
pub trait UnitIdle: std::fmt::Debug {
    /// How long the unit received no data packet, where it carried one.
    fn received_idle(&self) -> Option<Duration>;
}

/// The kernel's unit, asked by `PPPIOCGIDLE`; a refusal of it is none.
impl UnitIdle for ppp::Unit {
    fn received_idle(&self) -> Option<Duration> {
        ppp::get_idle(self).ok().and_then(|idle| idle.received)
    }
}

/// Says `text` to `journal` at `priority`, as an engine: the one place an
/// engine writes a line (§5d rule 27).
#[expect(
    clippy::disallowed_methods,
    reason = "free text of a program not yet converted to the journal's catalogue: a debt of ci/journal-unidentified.tsv (CONTRIBUTING.md §5d rule 27)"
)]
pub fn say(journal: &mut dyn atomos_journal::Journal, priority: Priority, text: &str) {
    journal.record(&atomos_journal::entry::Entry::unidentified(
        priority,
        &format!("atomos-network-manager engine: {text}"),
    ));
}

/// Why an engine has no call to serve.
#[derive(Debug, thiserror::Error)]
enum Unserved {
    /// A reply came where the call was awaited.
    #[error("a reply came where the reconciler's call was awaited")]
    Reply,
    /// The call cannot be served; the reconciler was answered why.
    #[error("the reconciler's call is refused")]
    Refused(#[source] Failure),
    /// None came in time: how long it was waited for.
    #[error("no call came within {0:?}")]
    Late(Duration),
    /// The connection ended first.
    #[error("the connection ended before a call")]
    Ended,
    /// The connection failed.
    #[error("the connection failed")]
    Connection(#[source] atomos_varlink::connection::Error),
}

/// Waits until `connection` is readable or `left` has passed: the
/// engine's wait for the reconciler's call. Whatever the wait answers, the
/// connection is read again, and the deadline bounds the reading.
#[expect(
    clippy::disallowed_methods,
    reason = "a wait of its own over poll(2), standing when the row came, granted until 08-onebackoff takes it onto `poll_until`, by 2027-03-26 (ci/owners.tsv, decision 0149)"
)]
fn readable(connection: &Connection, left: Duration) {
    let file = connection.as_fd();
    let mut ready = [PollFd::new(&file, PollFlags::IN)];
    let _ = poll(&mut ready, Some(&Timespec::from(left)));
}

/// The call read from `connection` within `within` -- [`CALL_WAITED`] --
/// on `clock` -- the kernel's monotonic clock, or a test's own --, with
/// its descriptors: between reads, `wait` waits for the connection until
/// what is left of `within` has passed ([`readable`]).
fn called(
    connection: &mut Connection,
    (within, clock): (Duration, &dyn Now),
    wait: &mut dyn FnMut(&Connection, Duration),
) -> Result<(interface::Serve, Vec<OwnedFd>), Unserved> {
    let deadline = clock.now() + within;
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
        let left = deadline.saturating_duration_since(clock.now());
        if left.is_zero() {
            return Err(Unserved::Late(within));
        }
        wait(connection, left);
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
            say(
                journal,
                Priority::Error,
                &format!(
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
    let (serve, handed) = match called(&mut connection, (CALL_WAITED, &Monotonic), &mut readable) {
        Ok(called) => called,
        Err(unserved) => {
            let _ = connection.flush();
            say(journal, Priority::Error, &atomos_error::said(&unserved));
            return 1;
        }
    };
    let mut slots: BTreeMap<Slot, OwnedFd> = BTreeMap::new();
    let line = serve.line.clone();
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
                say(journal, Priority::Error, &reason);
                return 1;
            }
        }
    }
    let dialled = match line.map(|line| {
        let password = secret_of(&mut slots);
        dialled(&line, password, || unit_of(&mut slots))
    }) {
        None => None,
        Some(Ok(dialled)) => Some(dialled),
        Some(Err(undialled)) => {
            let reason = atomos_error::said(&undialled);
            connection.send(&interface::refused(&reason).json(), Vec::new());
            let _ = connection.flush();
            say(journal, Priority::Error, &reason);
            return 1;
        }
    };
    let serving = format!("serving {} confined", serve.link);
    listed(allow_list(&serve.slots), journal).map_or(1, |list| {
        confined(&list, &serving, &mut connection, &slots, dialled, journal)
    })
}

/// Why a line cannot be dialled: what its call is refused for.
#[derive(Debug, thiserror::Error)]
enum Undialled {
    /// No descriptor came at the secret's slot.
    #[error("the line's password was not handed over")]
    NoSecret,
    /// What came at the secret's slot could not be read as a password:
    /// longer than [`LONGEST_SECRET`], or no file.
    #[error("the line's password cannot be read")]
    Password(#[source] std::io::Error),
    /// The client refuses its settings.
    #[error("the line cannot be dialled")]
    Settings(#[source] atomos_network_pppoe::Error),
    /// No descriptor came at the unit's slot.
    #[error("the line's unit was not handed over")]
    NoUnit,
    /// What came at the unit's slot is no PPP unit.
    #[error("the descriptor of the slot unit is no PPP unit")]
    NotAUnit(#[source] Errno),
}

/// The unit handed at its slot, taken from `slots` as the unit it is.
fn unit_of(slots: &mut BTreeMap<Slot, OwnedFd>) -> Result<Box<dyn UnitIdle>, Undialled> {
    let handed = slots.remove(&Slot::Unit).ok_or(Undialled::NoUnit)?;
    ppp::handed_unit(handed)
        .map(|unit| Box::new(unit) as Box<dyn UnitIdle>)
        .map_err(Undialled::NotAUnit)
}

/// The longest password a line's secret may hold, in bytes: far past
/// PAP's 255 octets (RFC 1334, its length one octet) -- CHAP's secret has
/// no bound of the protocol's, and none a provider issues comes near.
pub const LONGEST_SECRET: usize = 1024;

/// The line's password, read from the memory file handed at its slot --
/// taken from `slots` and closed once read: no call on it is allowed once
/// the engine is confined.
fn secret_of(slots: &mut BTreeMap<Slot, OwnedFd>) -> Result<atomos_secret::Bytes, Undialled> {
    let handed = slots.remove(&Slot::Secret).ok_or(Undialled::NoSecret)?;
    let mut file = std::fs::File::from(handed);
    atomos_secret::whole(&mut file, LONGEST_SECRET).map_err(Undialled::Password)
}

/// The line `line` the engine dials, made before it is confined: its
/// password `password`, read from its slot ([`secret_of`]), and its unit
/// taken by `unit`.
fn dialled(
    line: &interface::Line,
    password: Result<atomos_secret::Bytes, Undialled>,
    unit: impl FnOnce() -> Result<Box<dyn UnitIdle>, Undialled>,
) -> Result<Dialled, Undialled> {
    let password = password?;
    // CHAP's MD5 computed once before the engine is confined: OpenSSL
    // initialises itself at its first use, reading its configuration's file
    // (`openat`), which the engine's filter ends it for once it is confined
    // -- as a line engine's run in a guest showed on 2026-12-30. Refused or
    // not, it answers the same later, where a failure of the session's
    // CHAP says it.
    let _ = atomos_cryptography::chap::response(0, &atomos_secret::bytes(&[]), &[]);
    let settings = Settings {
        hardware: line.hardware,
        service: Vec::new(),
        concentrator: None,
        preferred: line.preferred,
        left_behind: line.left_behind,
        larger_payload: line.larger_payload,
        account: line.account.as_bytes().to_vec(),
        password,
        authentication: line.authentication,
        watch: Watch {
            interval: atomos_network_plan::WATCH_INTERVAL,
            failures: atomos_network_plan::WATCH_FAILURES,
        },
    };
    let dialled = Line::new(settings, Instant::now()).map_err(Undialled::Settings)?;
    Ok(Dialled {
        line: dialled,
        unit: unit()?,
        resumed: line.resumed.clone(),
        unsent: Vec::new(),
    })
}

/// The engine confined by `list` and run: from here on, a layer that
/// cannot be laid ends the engine (`layers::confine`), so it never reads its
/// link unconfined.
fn confined(
    list: &AllowList,
    serving: &str,
    connection: &mut Connection,
    slots: &BTreeMap<Slot, OwnedFd>,
    dialled: Option<Dialled>,
    journal: &mut dyn atomos_journal::Journal,
) -> u8 {
    layers::confine(&Confinement {
        limits: LIMITS,
        system_calls: list,
        beneath: &[],
    });
    say(journal, Priority::Info, serving);
    let mut engine = Engine {
        neighbours: Neighbours::default(),
        refused: Vec::new(),
        dialled,
    };
    // The first reply: what the engine holds when it is confined.
    connection.send(&interface::facts(&[]).json(), Vec::new());
    engine
        .dial(connection, slots, journal)
        .break_value()
        .unwrap_or_else(|| engine.run(connection, slots, journal))
}

/// The engine's list, or why it has none, said: it never runs without one.
fn listed(
    list: Result<AllowList, confinement::Error>,
    journal: &mut dyn atomos_journal::Journal,
) -> Option<AllowList> {
    list.map_err(|error| say(journal, Priority::Critical, &atomos_error::said(&error)))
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
    let why = match flushed {
        Ok(queued) if queued <= UNSENT => return ControlFlow::Continue(()),
        Err(error) if ended_by_the_reconciler(&error) => return ControlFlow::Break(0),
        Ok(_) => "the reconciler reads no more of what the engine answers".to_owned(),
        Err(error) => atomos_error::said(&error),
    };
    say(journal, Priority::Error, &why);
    ControlFlow::Break(1)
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
            say(
                journal,
                Priority::Error,
                &format!("waiting failed: {}", atomos_error::said(&error)),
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
    let why = match filled {
        Ok(Filled::Waiting) => return ControlFlow::Continue(()),
        Ok(Filled::Ended) => return ControlFlow::Break(0),
        Err(error) if ended_by_the_reconciler(&error) => return ControlFlow::Break(0),
        Ok(Filled::Read) => {
            "the reconciler sent a second message on a connection of one call".to_owned()
        }
        Err(error) => atomos_error::said(&error),
    };
    say(journal, Priority::Error, &why);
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
            say(
                journal,
                Priority::Notice,
                &format!(
                    "the slot {slot} could not be read: {}",
                    atomos_error::said(&error)
                ),
            );
            false
        }
    }
}

/// A line an engine dials, and what it keeps of it.
#[derive(Debug)]
struct Dialled {
    line: Line,
    /// The unit its sessions carry IP by, asked for the watch.
    unit: Box<dyn UnitIdle>,
    /// The session the kernel still carries, taken up in place of the
    /// first dial.
    resumed: Option<Established>,
    /// The failures to send each slot met, each said the first time.
    unsent: Vec<(Slot, Errno)>,
}

/// What an engine keeps between its frames.
#[derive(Debug)]
struct Engine {
    neighbours: Neighbours,
    /// The frames refused, counted by the kind of why: the first of each
    /// kind said.
    refused: Vec<(Discriminant<Refusal>, u64)>,
    /// The PPPoE line it dials, where it dials one.
    dialled: Option<Dialled>,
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
    #[expect(
        clippy::disallowed_methods,
        reason = "a wait of its own over poll(2), standing when the row came, granted by 2027-03-26; no brief moves it yet, which is the coordinator's to name (ci/owners.tsv, decision 0149)"
    )]
    fn turn(
        &mut self,
        connection: &mut Connection,
        slots: &BTreeMap<Slot, OwnedFd>,
        journal: &mut dyn atomos_journal::Journal,
    ) -> ControlFlow<u8> {
        sent(connection.flush().map(|_| connection.queued()), journal)?;
        let now = Instant::now();
        let due = [
            self.neighbours.next_expiry(),
            self.dialled.as_ref().and_then(|dialled| dialled.line.due()),
        ]
        .into_iter()
        .flatten()
        .min();
        let timeout = due.map(|at| Timespec::from(at.saturating_duration_since(now)));
        let events = connection.interest();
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
        let mut out = Vec::new();
        if connection_ready {
            from_reconciler(connection.fill(), journal)?;
        }
        let mut changes = self.neighbours.expired(Instant::now());
        for (slot, socket) in slots_ready {
            match slot {
                Slot::Neighbours => changes.extend(self.frames(slot, socket, journal)),
                // A line's discovery or session: its unit and its secret
                // are never among the slots waited on, taken out of them as
                // the line's (`unit_of`, `secret_of`) -- the unit asked and
                // never read, the secret read and closed before the engine
                // is confined.
                Slot::Discovery | Slot::Session | Slot::Unit | Slot::Secret => {
                    out.extend(self.line_frames(slot, socket, journal)?);
                }
            }
        }
        if let Some(dialled) = &mut self.dialled {
            let unit = &dialled.unit;
            let expired = dialled.line.expire(Instant::now(), || unit.received_idle());
            out.extend(lined(expired, journal)?);
        }
        let told = self.carry(out, slots, journal);
        replied(connection, &latest(changes), &told);
        ControlFlow::Continue(())
    }

    /// The line dialled, or its session taken up, once the engine is
    /// confined, and what that sends and tells carried out.
    fn dial(
        &mut self,
        connection: &mut Connection,
        slots: &BTreeMap<Slot, OwnedFd>,
        journal: &mut dyn atomos_journal::Journal,
    ) -> ControlFlow<u8> {
        let Some(dialled) = &mut self.dialled else {
            return ControlFlow::Continue(());
        };
        let now = Instant::now();
        let out = match dialled.resumed.take() {
            Some(established) => dialled.line.resume(now, established),
            None => dialled.line.start(now),
        };
        let out = lined(out, journal)?;
        let told = self.carry(out, slots, journal);
        replied(connection, &[], &told);
        ControlFlow::Continue(())
    }

    /// The frames waiting on a line's `socket`, [`FRAMES_A_TURN`] at most,
    /// handed to the line, and what it asks.
    fn line_frames(
        &mut self,
        slot: Slot,
        socket: &OwnedFd,
        journal: &mut dyn atomos_journal::Journal,
    ) -> ControlFlow<u8, Vec<Out>> {
        let mut out = Vec::new();
        let Some(dialled) = &mut self.dialled else {
            return ControlFlow::Continue(out);
        };
        let mut buffer = vec![0; LONGEST_LINE_FRAME];
        for _ in 0..FRAMES_A_TURN {
            let taken = match net::recv(socket, &mut buffer, RecvFlags::DONTWAIT | RecvFlags::TRUNC)
            {
                // Longer than a PPPoE frame: none of the line's.
                Ok((taken, came)) if came > taken => continue,
                Ok((taken, _)) => taken,
                Err(error) if unread(error, slot, journal) => continue,
                Err(_) => break,
            };
            let frame = &buffer[..taken];
            let now = Instant::now();
            let handed = if slot == Slot::Discovery {
                dialled.line.discovery(now, frame)
            } else {
                dialled.line.session(now, frame)
            };
            out.extend(lined(handed, journal)?);
        }
        ControlFlow::Continue(out)
    }

    /// What a line asked, carried out: each frame sent on its slot -- a
    /// failure said the first time it is met --, and the facts returned.
    fn carry(
        &mut self,
        out: Vec<Out>,
        slots: &BTreeMap<Slot, OwnedFd>,
        journal: &mut dyn atomos_journal::Journal,
    ) -> Vec<Fact> {
        let mut told = Vec::new();
        for out in out {
            let (slot, frame) = match &out {
                Out::Told(fact) => {
                    told.push(fact.clone());
                    continue;
                }
                Out::Discovery(frame) => (Slot::Discovery, frame.as_slice()),
                Out::Session(frame) => (Slot::Session, frame.bytes()),
            };
            let Some(socket) = slots.get(&slot) else {
                continue;
            };
            if let Err(errno) = net::send(socket, frame)
                && let Some(dialled) = &mut self.dialled
                && !dialled.unsent.contains(&(slot, errno))
            {
                dialled.unsent.push((slot, errno));
                say(
                    journal,
                    Priority::Notice,
                    &format!(
                        "a frame of the slot {slot} could not be sent, as others may not be: {}",
                        atomos_error::said(&errno)
                    ),
                );
            }
        }
        told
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
                        say(
                            journal,
                            Priority::Notice,
                            &format!(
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
        say(
            journal,
            Priority::Notice,
            &format!(
                "a neighbour's frame is refused, as each of its kind will be: {}",
                atomos_error::said(refusal)
            ),
        );
    }
}

/// `changes` of the neighbours and `told` of the line, sent in replies of
/// at most [`MOST_FACTS`] facts each -- what the reconciler reads one reply
/// of at most --; none where there is nothing to tell.
fn replied(connection: &mut Connection, changes: &[Change], told: &[Fact]) {
    let mut changes = changes;
    let mut told = told;
    while !changes.is_empty() || !told.is_empty() {
        let neighbours = changes.len().min(MOST_FACTS);
        let line = told.len().min(MOST_FACTS - neighbours);
        connection.send(
            &interface::told(&changes[..neighbours], &told[..line]).json(),
            Vec::new(),
        );
        changes = &changes[neighbours..];
        told = &told[line..];
    }
}

/// What a line's step answered decides: what it asks, where the engine
/// goes on; 1, said, where the kernel gave it no randomness.
fn lined(
    answered: Result<Vec<Out>, super::line::Error>,
    journal: &mut dyn atomos_journal::Journal,
) -> ControlFlow<u8, Vec<Out>> {
    answered.map_or_else(
        |error| {
            say(journal, Priority::Critical, &atomos_error::said(&error));
            ControlFlow::Break(1)
        },
        ControlFlow::Continue,
    )
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::io::{Read as _, Write as _};
    use std::ops::ControlFlow;
    use std::os::unix::net::UnixStream;
    use std::time::{Duration, Instant};

    use atomos_confinement::system_calls::Restricted;
    use atomos_monotonic::{Monotonic, Moved};
    use atomos_syscall::net::{self, AddressFamily, SocketType};
    use atomos_syscall_process::Errno;
    use atomos_varlink::connection::{Connection, Descriptors, Error, Filled};

    use super::{
        CALL_WAITED, Engine, FRAMES_A_TURN, UNSENT, Unserved, called, from_reconciler, lined,
        listed, placed, readable, sent, unread, waited,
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

    /// Verifies: REQ-NET-167. Technique: fault-injection -- the kernel's
    /// randomness refused. Oracle: specification (decision 0145): a line
    /// cannot go on without it.
    ///
    /// A line's step the kernel gave no randomness ends the engine with 1,
    /// said; one that answered goes on with what it asks.
    #[test]
    fn a_line_s_step_without_randomness_ends_the_engine_said() {
        let (flow, journal) = said(|journal| {
            lined(
                Err(crate::engine::line::Error::Randomness(Errno::NOSYS)),
                journal,
            )
        });
        assert_eq!(flow, std::ops::ControlFlow::Break(1));
        assert!(!journal.is_empty(), "said");
        let (flow, journal) = said(|journal| lined(Ok(Vec::new()), journal));
        assert_eq!(flow, std::ops::ControlFlow::Continue(Vec::new()));
        assert!(journal.is_empty(), "{journal}");
    }

    /// Verifies: REQ-NET-10. Technique: boundary, on a clock of the
    /// test's own. Oracle: specification.
    ///
    /// The reconciler's call is waited for as long as the engine waits and
    /// no longer: none by the end of the wait is late, said with how long
    /// it was waited for; a message that comes while the engine waits is
    /// read -- here a reply, where the call is awaited.
    #[test]
    fn the_reconciler_s_call_is_waited_for_its_time_and_no_longer() {
        let clock = Moved::new();
        let (ours, mut reconciler) = UnixStream::pair().expect("a pair");
        let mut connection = Connection::new(ours, LONGEST_CALL, Descriptors::Taken);
        let mut waits = Vec::new();
        let late = called(&mut connection, (CALL_WAITED, &clock), &mut |_, left| {
            waits.push(left);
            clock.advance(left);
        });
        assert!(
            matches!(late, Err(Unserved::Late(within)) if within == CALL_WAITED),
            "{late:?}"
        );
        assert_eq!(waits, [CALL_WAITED]);
        let mut woken = 0;
        let replied = called(&mut connection, (CALL_WAITED, &clock), &mut |_, _| {
            woken += 1;
            reconciler
                .write_all(b"{\"parameters\":{}}\0")
                .expect("sent");
        });
        assert!(matches!(replied, Err(Unserved::Reply)), "{replied:?}");
        assert_eq!(woken, 1);
    }

    /// Verifies: REQ-NET-10. Technique: boundary. Oracle: specification.
    ///
    /// The engine's own wait, on the kernel's clock: a call that never
    /// comes is late once the time given has passed, and not before.
    #[test]
    fn the_reconciler_s_call_is_waited_for_on_the_kernel_s_clock() {
        let (ours, _reconciler) = UnixStream::pair().expect("a pair");
        let mut connection = Connection::new(ours, LONGEST_CALL, Descriptors::Taken);
        let within = Duration::from_millis(50);
        let started = Instant::now();
        let late = called(&mut connection, (within, &Monotonic), &mut readable);
        assert!(matches!(late, Err(Unserved::Late(_))), "{late:?}");
        assert!(started.elapsed() >= within);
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
            journal.contains(&format!(
                "the connection could not be put at descriptor {slot}"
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
            dialled: None,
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
            dialled: None,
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
        let (list, nothing) = said(|journal| listed(allow_list(&Slot::LINE), journal));
        assert!(list.is_some());
        assert_eq!(nothing, "");
        let refused = Err(confinement::Error::Restricted(Restricted::Clone));
        let (list, why) = said(|journal| listed(refused, journal));
        assert!(list.is_none());
        assert!(
            why.starts_with(
                "<2>atomos-network-manager engine: the engine's restrictions were refused"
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
        assert!(why.contains("reads no more"), "{why}");
        let (code, why) = said(|journal| sent(Err(Error::EndedInMessage), journal));
        assert_eq!(code, ControlFlow::Break(1));
        assert!(why.starts_with("<3>"), "{why}");
        let (code, why) = said(|journal| sent(Err(Error::Socket(Errno::NOBUFS)), journal));
        assert_eq!(code, ControlFlow::Break(1));
        assert!(why.starts_with("<3>"), "{why}");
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
        assert!(why.contains("waiting failed"), "{why}");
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
        assert!(why.contains("second message"), "{why}");
        let (code, why) = said(|journal| from_reconciler(Err(Error::EndedInMessage), journal));
        assert_eq!(code, ControlFlow::Break(1));
        assert!(why.starts_with("<3>"), "{why}");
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
                "<5>atomos-network-manager engine: the slot neighbours could not be read"
            ),
            "{why}"
        );
    }

    /// A PPPoE line's engine in a turn of its loop (decision 0145, items 1
    /// to 4): its sockets a pair of the test's own each, its unit one that
    /// says what the test tells it.
    mod lines {
        use std::collections::BTreeMap;
        use std::io::{Read as _, Write as _};
        use std::ops::ControlFlow;
        use std::os::fd::OwnedFd;
        use std::os::unix::net::UnixStream;
        use std::time::Duration;

        use atomos_network_plan::Authentication;
        use atomos_network_pppoe::Established;
        use atomos_packet::ethernet;
        use atomos_pppoe::discovery::{self, Code};
        use atomos_pppoe::session::{self, Id};
        use atomos_syscall::net::{self, AddressFamily, RecvFlags, SocketType};
        use atomos_syscall_process::Errno;
        use atomos_testkit::timeout::Timeout;
        use atomos_varlink::connection::{Connection, Descriptors};

        use super::super::{
            Dialled, Engine, LONGEST_LINE_FRAME, LONGEST_SECRET, Undialled, UnitIdle, dialled,
            secret_of, unit_of,
        };
        use super::said;
        use crate::engine::interface::{self, LONGEST_CALL};
        use crate::engine::neighbours::Neighbours;
        use crate::engine::slot::Slot;

        const CARD: [u8; 6] = [0x52, 0x54, 0, 0, 3, 1];
        const AC: [u8; 6] = [0x52, 0x54, 0, 0, 0x0f, 1];

        /// A unit that says what it was made with.
        #[derive(Debug)]
        struct Quiet(Option<Duration>);

        impl UnitIdle for Quiet {
            fn received_idle(&self) -> Option<Duration> {
                self.0
            }
        }

        fn established() -> Established {
            Established {
                session: Id::fixed::<0x42>(),
                concentrator: AC,
                name: "BNG-1".to_owned(),
                larger_payload: false,
                round_trip: Duration::ZERO,
            }
        }

        fn line(resumed: Option<Established>) -> interface::Line {
            interface::Line {
                network: "uplink".to_owned().try_into().expect("a name"),
                hardware: CARD,
                account: "atomos".to_owned(),
                authentication: Authentication::Chap,
                larger_payload: false,
                preferred: None,
                resumed,
                left_behind: None,
            }
        }

        /// The line's password, as the engine reads it from a sealed memory
        /// file at its slot.
        fn password() -> Result<atomos_secret::Bytes, Undialled> {
            let mut slots = BTreeMap::from([(Slot::Secret, sealed(b"secret"))]);
            secret_of(&mut slots)
        }

        /// `bytes` in a memory file sealed as the keyring seals a secret.
        fn sealed(bytes: &[u8]) -> OwnedFd {
            OwnedFd::from(
                atomos_syscall::fs::memfd_sealed(c"a line's secret", bytes).expect("sealed"),
            )
        }

        /// The test's ends: the reconciler's, the discovery wire's, the
        /// session wire's.
        struct Ends {
            reconciler: UnixStream,
            discovery: OwnedFd,
            session: OwnedFd,
        }

        /// An engine that took up `established`'s session, its slots and
        /// its connection, and the test's ends.
        fn started(
            resumed: Option<Established>,
        ) -> (Engine, Connection, BTreeMap<Slot, OwnedFd>, Ends) {
            let dialled =
                dialled(&line(resumed), password(), || Ok(Box::new(Quiet(None)))).expect("dialled");
            let pair = || {
                net::socketpair(AddressFamily::UNIX, SocketType::SEQPACKET, None).expect("a pair")
            };
            let (discovery, discovery_wire) = pair();
            let (session, session_wire) = pair();
            let (ours, reconciler) = UnixStream::pair().expect("a pair");
            reconciler.set_nonblocking(true).expect("not blocking");
            let engine = Engine {
                neighbours: Neighbours::default(),
                refused: Vec::new(),
                dialled: Some(dialled),
            };
            (
                engine,
                Connection::new(ours, LONGEST_CALL, Descriptors::Taken),
                BTreeMap::from([(Slot::Discovery, discovery), (Slot::Session, session)]),
                Ends {
                    reconciler,
                    discovery: discovery_wire,
                    session: session_wire,
                },
            )
        }

        /// The next frame on `wire`, within [`Timeout::Answer`].
        fn frame(wire: &OwnedFd) -> Vec<u8> {
            assert!(
                atomos_testkit::peers::readable(wire, Timeout::Answer),
                "a frame in time"
            );
            let mut buffer = vec![0; 2048];
            let (taken, _) = net::recv(wire, &mut buffer, RecvFlags::DONTWAIT).expect("a frame");
            buffer.truncate(taken);
            buffer
        }

        /// The control packet's code and protocol a session frame carries.
        fn carried(frame: &[u8]) -> (u16, u8) {
            let read = ethernet::read(frame).expect("an Ethernet frame");
            assert_eq!(
                (read.destination, read.source, read.ethertype),
                (AC, CARD, ethernet::PPPOE_SESSION)
            );
            let packet = session::read(read.payload).expect("a session packet");
            assert_eq!(packet.session, Id::fixed::<0x42>());
            (
                u16::from_be_bytes([packet.ppp[0], packet.ppp[1]]),
                packet.ppp[2],
            )
        }

        /// The replies the reconciler's end holds now.
        fn replies(reconciler: &mut UnixStream) -> Vec<atomos_json::Value> {
            let mut written = Vec::new();
            let mut buffer = [0_u8; 4096];
            loop {
                match reconciler.read(&mut buffer) {
                    Ok(taken) if taken > 0 => written.extend_from_slice(&buffer[..taken]),
                    // Nothing more to read now, or the engine's end closed.
                    read => {
                        assert!(
                            !matches!(&read, Err(error) if error.kind() != std::io::ErrorKind::WouldBlock),
                            "{read:?}"
                        );
                        break;
                    }
                }
            }
            written
                .split(|byte| *byte == 0)
                .filter(|message| !message.is_empty())
                .map(|message| atomos_json::from_slice(message).expect("JSON"))
                .collect()
        }

        /// Verifies: REQ-NET-167. Technique: state transition. Oracle:
        /// specification (decision 0145, item 5; RFC 1661, section 4.3).
        ///
        /// State transition (decision 0145, item 5): an engine that takes
        /// up a session the kernel carries sends LCP's request in it and
        /// tells the session, with no PADT and no PADI on its discovery
        /// socket.
        #[test]
        fn a_resumed_line_negotiates_in_its_session_and_tells_it() {
            let (mut engine, mut connection, slots, mut ends) = started(Some(established()));
            let (flow, nothing) = said(|journal| engine.dial(&mut connection, &slots, journal));
            assert_eq!(flow, ControlFlow::Continue(()));
            assert_eq!(nothing, "");
            assert_eq!(carried(&frame(&ends.session)), (0xc021, 1));
            connection.flush().expect("written");
            let told = replies(&mut ends.reconciler);
            assert_eq!(
                told[0]["parameters"]["facts"][0]["line"]["discovered"]["session"],
                0x42
            );
            let mut nothing = [0; 64];
            assert_eq!(
                net::recv(&ends.discovery, &mut nothing, RecvFlags::DONTWAIT).map(drop),
                Err(Errno::AGAIN),
                "no PADT, no PADI"
            );
        }

        /// Verifies: REQ-NET-167. Technique: state transition. Oracle:
        /// specification (RFC 2516, section 5.1; RFC 1661, section 5.5).
        ///
        /// State transition (RFC 2516 section 5.1, RFC 1661 section 5.5):
        /// a dial sends its PADI on the discovery socket, and the
        /// concentrator's Terminate-Request in the session is answered by a
        /// Terminate-Ack in it.
        #[test]
        fn a_line_s_frames_go_by_its_slots_both_ways() {
            let (mut engine, mut connection, slots, ends) = started(None);
            let (dialling, _) = said(|journal| engine.dial(&mut connection, &slots, journal));
            assert_eq!(dialling, ControlFlow::Continue(()));
            let padi = frame(&ends.discovery);
            let read = ethernet::read(&padi).expect("a frame");
            assert_eq!(
                discovery::read(read.payload).expect("discovery").code,
                Code::Initiation
            );
            let (mut engine, mut connection, slots, ends) = started(Some(established()));
            let (dialling, _) = said(|journal| engine.dial(&mut connection, &slots, journal));
            assert_eq!(dialling, ControlFlow::Continue(()));
            frame(&ends.session);
            let terminate = ethernet::write(
                CARD,
                AC,
                ethernet::PPPOE_SESSION,
                &session::write(Id::fixed::<0x42>(), &[0xc0, 0x21, 5, 9, 0, 4]),
            );
            net::send(&ends.session, &terminate).expect("sent");
            // A frame longer than any PPPoE frame is passed by.
            net::send(&ends.session, &vec![0; LONGEST_LINE_FRAME + 1]).expect("sent");
            let (flow, _) = said(|journal| engine.turn(&mut connection, &slots, journal));
            assert_eq!(flow, ControlFlow::Continue(()));
            assert_eq!(carried(&frame(&ends.session)), (0xc021, 6));
        }

        /// Verifies: REQ-NET-10. Technique: partition. Oracle:
        /// specification (decision 0139, as amended 2026-12-24).
        ///
        /// Whatever follows the first call ends the engine, whether it
        /// dials a line or not: a connection carries one call.
        #[test]
        fn a_later_call_ends_the_engine() {
            let (mut engine, mut connection, slots, mut ends) = started(Some(established()));
            let mut message = interface::serve_call(
                &"eth0".to_owned().try_into().expect("a name"),
                &[Slot::Neighbours],
                None,
            )
            .json();
            message.push(0);
            ends.reconciler.write_all(&message).expect("sent");
            let (flow, why) = said(|journal| engine.turn(&mut connection, &slots, journal));
            assert_eq!(flow, ControlFlow::Break(1));
            assert!(why.contains("second message"), "{why}");
            let (mut engine, mut connection, slots, mut ends) = started(None);
            engine.dialled = None;
            ends.reconciler.write_all(&message).expect("sent");
            let (flow, _) = said(|journal| engine.turn(&mut connection, &slots, journal));
            assert_eq!(flow, ControlFlow::Break(1));
            assert_eq!(
                said(|journal| engine.line_frames(Slot::Session, &ends.session, journal)).0,
                ControlFlow::Continue(Vec::new()),
                "no line, no frames of one"
            );
        }

        /// Verifies: REQ-NET-167. Technique: fault injection. Oracle:
        /// specification.
        ///
        /// A frame a slot cannot take is said once for its failure, however
        /// often it is met.
        #[test]
        fn a_failure_to_send_is_said_once() {
            let (mut engine, _connection, slots, ends) = started(None);
            drop(ends.discovery);
            let padi = || super::super::Out::Discovery(vec![0; 60]);
            let (told, why) = said(|journal| engine.carry(vec![padi(), padi()], &slots, journal));
            assert!(told.is_empty(), "nothing told");
            assert_eq!(why.matches("could not be sent").count(), 1, "{why}");
            let unsent = &engine.dialled.as_ref().expect("dialled").unsent;
            assert_eq!(unsent.len(), 1);
            assert_eq!(unsent[0].0, Slot::Discovery);
            // A slot that is not there sends nothing, and says nothing.
            let (_, nothing) =
                said(|journal| engine.carry(vec![padi()], &BTreeMap::new(), journal));
            assert_eq!(nothing, "");
        }

        /// Verifies: REQ-NET-10. Technique: partition. Oracle:
        /// specification (decision 0145, as amended 2026-12-30).
        ///
        /// Partition of what a line needs before it is confined: its
        /// password -- handed, not handed, longer than any --, a client
        /// that takes its settings, and its unit.
        #[test]
        fn a_line_without_its_password_its_settings_or_its_unit_is_refused_naming_why() {
            let refused = |line: &interface::Line, password| {
                atomos_error::said(
                    &dialled(line, password, || Ok(Box::new(Quiet(None)))).expect_err("refused"),
                )
            };
            let mut none = BTreeMap::new();
            assert!(
                refused(&line(None), secret_of(&mut none))
                    .starts_with("the line's password was not handed over"),
            );
            let mut longer = BTreeMap::from([(Slot::Secret, sealed(&[b'x'; LONGEST_SECRET + 1]))]);
            assert!(
                refused(&line(None), secret_of(&mut longer))
                    .starts_with("the line's password cannot be read"),
            );
            assert!(longer.is_empty(), "the slot taken, and closed once read");
            let mut longest = BTreeMap::from([(Slot::Secret, sealed(&[b'x'; LONGEST_SECRET]))]);
            assert_eq!(
                secret_of(&mut longest)
                    .expect("the longest read")
                    .expose_secret()
                    .len(),
                LONGEST_SECRET
            );
            let unanswerable = interface::Line {
                account: "a".repeat(256),
                ..line(None)
            };
            assert!(refused(&unanswerable, password()).starts_with("the line cannot be dialled"));
            let unit = dialled(&line(None), password(), || Err(Undialled::NoUnit));
            assert!(matches!(unit, Err(Undialled::NoUnit)), "{unit:?}");
            let mut slots = BTreeMap::new();
            assert!(matches!(unit_of(&mut slots), Err(Undialled::NoUnit)));
            slots.insert(
                Slot::Unit,
                OwnedFd::from(std::io::pipe().expect("a pipe").0),
            );
            assert!(
                atomos_error::said(&unit_of(&mut slots).expect_err("refused"))
                    .starts_with("the descriptor of the slot unit is no PPP unit")
            );
            assert_eq!(
                format!("{:?}", Quiet(Some(Duration::ZERO)).received_idle()),
                "Some(0ns)"
            );
        }

        /// Verifies: REQ-NET-179. Technique: scenario. Oracle:
        /// specification (decision 0145, item 4).
        ///
        /// The engine dialling a line holds the unit it was handed, the one
        /// its watch asks.
        #[test]
        fn a_dialled_engine_holds_the_unit_it_was_handed() {
            let (engine, ..) = started(None);
            let dialled: &Dialled = engine.dialled.as_ref().expect("dialled");
            assert_eq!(dialled.unit.received_idle(), None);
        }
    }
}
