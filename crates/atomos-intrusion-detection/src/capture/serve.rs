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
//!
//! Every frame followed -- a fragment as it came, never the datagram its
//! fragments joined -- is also judged for a server of the link that is
//! not this machine ([`crate::servers`]): a new one is said on the journal
//! at once, as `rogue-ipv6-router` or `rogue-dhcp-server` of its network,
//! and a finding whose servers' times have all passed is said cleared at
//! the second it is found so -- never one that let a server go for room
//! ([`crate::servers`], "Bounded").
//!
//! What the engine says goes to its journal: a datagram socket connected to
//! journald that its unit hands it beside the connection -- systemd
//! connects one to `/run/systemd/journal/socket` for `OpenFile=` before the
//! engine runs, so that the engine itself makes no socket and connects
//! none --, placed at its slot ([`super::slot::JOURNAL`]) before the call
//! is read and written by `write(2)` alone, one entry of journald's native
//! protocol a datagram (`atomos_journal::System::on`). So a finding keeps
//! the fields that name its sender, which the standard error, journald's
//! stream, would drop; the standard error is left for what that socket
//! cannot say and for a panic. Each entry is held below the socket's room,
//! cut by its own word where longer, and a full socket never holds up the
//! capture: what it dropped is counted and said once it takes entries
//! again, each second at the latest.
//!
//! journald restarting keeps the socket: its socket unit holds it, the
//! same socket at the same path, and the new journald reads on what waited
//! in it. Where the socket itself goes -- journald's socket unit stopped or
//! started anew, a new socket at the path --, the engine's connected socket
//! is refused for good, and a finding said after would lose its fields: the
//! engine says so on its standard error and ends with 1, to be started anew
//! by whoever started it, connected to the socket that stands then.

use std::ops::ControlFlow;
use std::os::fd::{AsFd as _, AsRawFd as _, OwnedFd};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

use atomos_budget::{Budget, Limits as BudgetLimits};
use atomos_confinement::layers::{self, Confinement};
use atomos_dhcp::message::HardwareAddress;
use atomos_journal::entry::{Entry, FieldName};
use atomos_journal::field::{Field, Personal, Technical};
use atomos_journal::message::intrusion_detection::{
    INTRUSION_DETECTION_COUNTS_UNTAKEN, INTRUSION_DETECTION_MISPLACED,
    INTRUSION_DETECTION_SOCKET_UNREAD, INTRUSION_DETECTION_UNCONFINABLE,
    INTRUSION_DETECTION_UNREAD, INTRUSION_DETECTION_WATCHING, ROGUE_DHCP_SERVER,
    ROGUE_DHCP_SERVER_CLEARED, ROGUE_IPV6_ROUTER, ROGUE_IPV6_ROUTER_CLEARED,
};
use atomos_journal::message::{NETWORK, PEER_ADDRESS, PEER_HARDWARE_ADDRESS};
use atomos_journal::{Journal, Priority, Stream, System};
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
use super::slot::{CONNECTION, place, place_journal};
use crate::Moment;
use crate::decode::link::{Evidence, Role};
use crate::engine::{Carried, Engine, Limits};
use crate::network::{NetworkId, Networks};
use crate::servers::{Change, MOST_SERVERS, Servers};

/// The field naming the router's socket a server was seen on.
pub const SOCKET: FieldName = FieldName::new("ATOMOS_SOCKET");

/// The field naming the client whose request chose a server.
pub const CLIENT_HARDWARE_ADDRESS: FieldName = FieldName::new("ATOMOS_CLIENT_HARDWARE_ADDRESS");

/// The name the engine's entries carry (`SYSLOG_IDENTIFIER`).
pub const IDENTIFIER: &str = "atomos-intrusion-detection";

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
#[expect(
    clippy::disallowed_methods,
    reason = "a wait of its own over poll(2), standing when the row came, granted by 2027-03-26; no brief moves it yet, which is the coordinator's to name (ci/owners.tsv, decision 0149)"
)]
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
/// roadmap M5.261) --, saying what it says on `journal`, the datagram
/// socket connected to journald its unit handed it beside the connection:
/// its call served for as long as the connection lasts. 0 where the
/// reconciler ended it, 1 where the engine could not serve or was cut off,
/// or journald's socket is gone.
pub fn serve(connection: OwnedFd, memory: u64, journal: OwnedFd) -> u8 {
    let mut journal = match place_journal(journal)
        .map_err(std::io::Error::from)
        .and_then(|placed| System::on(placed, IDENTIFIER))
    {
        Ok(journal) => journal,
        Err(error) => {
            let stream: &mut dyn Journal = &mut Stream;
            crate::journal::unheard(
                stream,
                format_args!(
                    "the journal's socket it was handed cannot be taken: {}",
                    atomos_error::said(&error)
                ),
            );
            return 1;
        }
    };
    served(connection, memory, &mut journal)
}

/// [`serve`], its journal taken.
fn served(connection: OwnedFd, memory: u64, system: &mut System) -> u8 {
    let journal: &mut dyn Journal = &mut *system;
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
            crate::journal::unserved(journal, atomos_error::said(&unserved));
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
                crate::journal::unserved(journal, &reason);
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
            crate::journal::unserved(journal, &reason);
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
        servers: Servers::new(engine.networks()),
        engine,
        reader: Reader::new(sockets),
        start: Instant::now(),
        said: Vec::new(),
    };
    serving.answer(&mut connection);
    serving.run(&mut connection, system)
}

/// `system` as the journal the engine's parts say through.
fn journal(system: &mut System) -> &mut dyn Journal {
    system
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
    servers: Servers,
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

    /// The loop, until the connection ends, or journald's socket does
    /// (`System::severed`): each second the count of what a full journal
    /// socket dropped is said, where it takes it.
    #[expect(
        clippy::disallowed_methods,
        reason = "a wait of its own over poll(2), standing when the row came, granted by 2027-03-26; no brief moves it yet, which is the coordinator's to name (ci/owners.tsv, decision 0149)"
    )]
    fn run(&mut self, connection: &mut Connection, system: &mut System) -> u8 {
        let mut next_tick = Instant::now() + TICK;
        loop {
            let waited = {
                let file = connection.as_fd();
                let flags = connection.interest();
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
                crate::journal::connection_failed(
                    journal(system),
                    format_args!("waiting failed: {}", atomos_error::said(&error)),
                );
                return 1;
            }
            if let ControlFlow::Break(code) = self.turn(connection, journal(system)) {
                return code;
            }
            if Instant::now() >= next_tick {
                next_tick = Instant::now() + TICK;
                self.engine.expire(self.now());
                if let Err(error) = self.reader.take_statistics() {
                    journal(system).say(
                        Priority::Error,
                        &INTRUSION_DETECTION_COUNTS_UNTAKEN,
                        format_args!("the kernel's counts: {}", atomos_error::said(&error)),
                    );
                }
                self.answer(connection);
                system.say_dropped();
            }
            if let Some(error) = system.severed() {
                let reason = format!(
                    "journald's socket refused the engine's entries for good ({}): it ends, to be \
                     started anew on the socket that stands now",
                    atomos_error::said(error)
                );
                crate::journal::unheard(journal(system), reason);
                return 1;
            }
            match connection.flush() {
                Ok(_) if connection.queued() <= UNSENT => {}
                Ok(_) => {
                    journal(system).say(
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
                    crate::journal::connection_failed(journal(system), atomos_error::said(&error));
                    return 1;
                }
            }
        }
    }

    /// One turn: the connection read for its end, then every socket's
    /// frames read and followed, each whole frame taken in by the findings
    /// of the link's servers, and every server whose lifetime has run out
    /// let go -- each change said.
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
                crate::journal::connection_failed(
                    journal,
                    "the reconciler sent a second message on a connection of one call",
                );
                return ControlFlow::Break(1);
            }
            Err(error) => {
                crate::journal::connection_failed(journal, atomos_error::said(&error));
                return ControlFlow::Break(1);
            }
        }
        let now = self.now();
        let engine = &mut self.engine;
        let servers = &mut self.servers;
        let mut changes = Vec::new();
        let read = self.reader.turn(FRAMES_A_TURN, |frame| {
            engine.observe(frame.network, frame.bytes, frame.tag, now, |observed| {
                // A datagram joined from fragments is judged by its first
                // fragment, as it came: a host drops a fragmented router
                // advertisement (RFC 6980), and a fragmented DHCP answer
                // is judged by its ports alone.
                if observed.carried != Carried::Joined {
                    changes.extend(servers.observe(
                        observed.network,
                        observed.packet,
                        frame.direction,
                        now,
                    ));
                }
            });
        });
        changes.extend(self.servers.expire(now));
        for change in &changes {
            say(change, self.engine.networks(), journal);
        }
        if let Err(error) = read {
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

/// How a finding ended, `what` its servers gave: by every server's time
/// passed, `unkept` frames of servers past the sixteen it kept counted,
/// whose servers may serve still, and `again` frames of its kept servers
/// counted. Neither the network nor an address is named: the record's
/// fields carry them (coretech-r107 E-3).
fn ended(what: &str, unkept: u64, again: u64) -> String {
    let heard = match again {
        0 => String::new(),
        1 => " (their frames heard once more, counted, not said)".to_owned(),
        again => format!(" (their frames heard {again} times more, counted, not said)"),
    };
    match unkept {
        0 => format!("every {what} seen on the network has run out{heard}"),
        unkept => format!(
            "every {what} of the sixteen kept has run out{heard}; {unkept} frames of servers \
             past them were counted, not said, and those servers may serve still"
        ),
    }
}

/// The name and the socket of `network`, as `networks` holds it; both
/// empty where it holds none.
fn named(networks: &Networks, network: NetworkId) -> (String, String) {
    networks.get(network).map_or_else(
        || (String::new(), String::new()),
        |network| (network.name().to_owned(), network.socket().to_owned()),
    )
}

/// `change` said on the journal: a server raised, by its finding's
/// message with the network, the router's socket, the server and how it was
/// seen, and what to switch on at the switch; a finding cleared, by its
/// own. The text names the socket and what to do, never the network or an
/// address: those are the record's fields alone, which are pseudonymised
/// when an entry leaves the machine and the text is not (coretech-r107
/// E-3, the coordinator's ruling of 2026-12-31 02:18).
fn say(change: &Change, networks: &Networks, journal: &mut dyn atomos_journal::Journal) {
    // The finding a server raises, said from here alone (C-WARNINGS-2).
    let raised = |role: Role| match role {
        Role::Ipv6Router => &ROGUE_IPV6_ROUTER,
        Role::DhcpServer => &ROGUE_DHCP_SERVER,
    };
    match *change {
        Change::Raised {
            network,
            role,
            server,
            first,
        } => {
            let (network, socket) = named(networks, network);
            let address = server.address.to_string();
            let seen = match server.evidence {
                Evidence::Sent(_) => "heard from its own card",
                Evidence::Named(_) => "chosen by a client's broadcast request",
                Evidence::Unoffered(_) => {
                    "chosen by a client's broadcast request by this machine's own identifier, for \
                     an offer this machine was not seen to make -- its DHCP server's own record \
                     of its offers not asked"
                }
                Evidence::Fragmented(_) => {
                    "heard from its own card in a fragmented datagram, read by its ports unjoined"
                }
                Evidence::Partner(_) => {
                    "heard from the card of this machine's partner, with an address the \
                     configuration does not give the partner"
                }
            };
            let field = if server.evidence.heard() {
                PEER_HARDWARE_ADDRESS
            } else {
                CLIENT_HARDWARE_ADDRESS
            };
            let hardware = HardwareAddress(server.evidence.hardware()).to_string();
            let (what, remedy) = match role {
                Role::Ipv6Router => (
                    "advertises itself as an IPv6 router",
                    "switch on RA guard and DHCPv6-Shield",
                ),
                Role::DhcpServer => (
                    "serves as a DHCP server",
                    "switch on DHCP snooping with ARP inspection",
                ),
            };
            let also = if first { "" } else { " (one more)" };
            let text = format!(
                "atomos-intrusion-detection: {finding}{also}: a device ({seen}) {what} on a \
                 network this machine serves, seen on this machine's socket {socket}: {remedy} on \
                 the switch's ports behind it, this machine's port alone trusted",
                finding = role.finding(),
            );
            let fields = [
                Field::new(NETWORK, &Personal(network.as_str())),
                Field::new(SOCKET, &Technical(&socket)),
                Field::new(PEER_ADDRESS, &Personal(address.as_str())),
                Field::new(field, &Personal(hardware.as_str())),
            ];
            journal.record(&Entry::new(Priority::Warning, raised(role), &text).with(&fields));
        }
        Change::Crowded { network, role } => {
            let (network, socket) = named(networks, network);
            let what = match role {
                Role::Ipv6Router => "IPv6 routers",
                Role::DhcpServer => "DHCP servers",
            };
            let text = format!(
                "atomos-intrusion-detection: {finding} (crowded): more {what} than the \
                 {MOST_SERVERS} said announce themselves on a network this machine serves, seen on \
                 this machine's socket {socket}: each further one is counted, not said, until one \
                 of these runs out -- a device forging its addresses, most likely",
                finding = role.finding(),
            );
            let fields = [
                Field::new(NETWORK, &Personal(network.as_str())),
                Field::new(SOCKET, &Technical(&socket)),
            ];
            journal.record(&Entry::new(Priority::Warning, raised(role), &text).with(&fields));
        }
        Change::Cleared {
            network,
            role,
            unkept,
            again,
        } => {
            let (network, _) = named(networks, network);
            let (message, what) = match role {
                Role::Ipv6Router => (&ROGUE_IPV6_ROUTER_CLEARED, "router advertisement"),
                Role::DhcpServer => (&ROGUE_DHCP_SERVER_CLEARED, "DHCP server's lease"),
            };
            let ended = ended(what, unkept, again);
            let text = format!(
                "atomos-intrusion-detection: {finding} cleared: {ended}",
                finding = role.finding(),
            );
            let fields = [Field::new(NETWORK, &Personal(network.as_str()))];
            journal.record(&Entry::new(Priority::Notice, message, &text).with(&fields));
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Read as _;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::ops::ControlFlow;
    use std::os::fd::OwnedFd;
    use std::os::unix::net::{UnixDatagram, UnixStream};
    use std::time::Instant;

    use atomos_budget::{Budget, Limits as BudgetLimits};
    use atomos_dhcp::message::Kind;
    use atomos_journal::Priority;
    use atomos_journal::Recording;
    use atomos_journal::message::intrusion_detection::{
        ROGUE_DHCP_SERVER, ROGUE_DHCP_SERVER_CLEARED, ROGUE_IPV6_ROUTER, ROGUE_IPV6_ROUTER_CLEARED,
    };
    use atomos_packet::{ethernet, ipv4, protocol};
    use atomos_syscall_process::Errno;
    use atomos_varlink::connection::{Connection, Descriptors};

    use super::{LONGEST_CALL, Serving, ended, say, waited_out};
    use crate::capture::reader::{Handed, Reader};
    use crate::decode::link::tests::{BROADCAST, CLIENT, OWN, ROGUE, ROGUE_ADDRESS, answer, dhcp};
    use crate::decode::link::{Evidence, Role};
    use crate::engine::{Engine, Limits};
    use crate::network::{Network, NetworkId, Networks};
    use crate::servers::{Change, Kept, LEAST, Servers, Until};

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
            servers: Servers::new(&Networks::new()),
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

    /// Verifies: REQ-IDS-39, REQ-IDS-40, REQ-IDS-41. Technique: scenario.
    /// Oracle: RFC 2131 section 3.3 (a lease of nought seconds has run out
    /// as it is given), RFC 791 section 2.3 (a first fragment carries the
    /// UDP header) and RFC 6980: a turn reads every frame its sockets hold,
    /// follows each, takes it in by the findings of its network and says
    /// each change -- a rogue's offer of such a lease is said raised, and
    /// held for [`LEAST`] all the same --; the same offer in two fragments
    /// from another address is said by its first fragment's ports, unjoined,
    /// and the datagram the engine joins of them says nothing more.
    #[test]
    fn a_turn_says_each_server_its_frames_bring_and_a_fragmented_answer_by_its_first_fragment() {
        let (ours, theirs) = UnixDatagram::pair().expect("a pair");
        ours.set_nonblocking(true).expect("not waiting");
        let mut networks = Networks::new();
        networks
            .add(
                Network::new(
                    "household",
                    vec!["192.168.1.0/24".parse().expect("a prefix")],
                )
                .on("pci-0000:03:00.0", vec![OWN])
                .serving(Vec::new()),
            )
            .expect("added");
        let budget = Budget::new(BudgetLimits {
            bytes: 32 << 20,
            work: u64::MAX,
        });
        let engine = Engine::new(networks, Limits::within(32 << 20), &budget).expect("made");
        let mut serving = Serving {
            servers: Servers::new(engine.networks()),
            engine,
            reader: Reader::new(vec![Handed {
                network: NetworkId(0),
                socket: OwnedFd::from(ours),
            }]),
            start: Instant::now(),
            said: Vec::new(),
        };
        let (stream, _reconciler) = UnixStream::pair().expect("a pair");
        stream.set_nonblocking(true).expect("not waiting");
        let mut connection = Connection::new(stream, LONGEST_CALL, Descriptors::Taken);
        let offer = dhcp(
            ROGUE,
            ROGUE_ADDRESS,
            (67, 68),
            BROADCAST,
            &answer(Kind::Offer, Some(ROGUE_ADDRESS), Some(0)),
        );
        assert_eq!(theirs.send(&offer).expect("sent"), offer.len());
        let mut journal = Recording::default();
        assert_eq!(
            serving.turn(&mut connection, &mut journal),
            ControlFlow::Continue(())
        );
        assert_eq!(journal.said(), [ROGUE_DHCP_SERVER.id]);
        let kept = serving.servers.kept(NetworkId(0), Role::DhcpServer);
        assert_eq!(kept.len(), 1);
        assert!(!kept[0].ran_out(crate::Moment(LEAST - 1)));
        let datagram = offer.get(14 + 20..).expect("its datagram");
        let (head, tail) = datagram.split_at(16);
        let sender = Ipv4Addr::new(192, 168, 1, 67);
        let part = |fragment: u16, data: &[u8]| {
            let packet = ipv4::Header {
                version: ipv4::VERSION,
                header_words: 5,
                type_of_service: 0,
                total_length: u16::try_from(20 + data.len()).expect("short"),
                identification: 9,
                fragment,
                time_to_live: 64,
                protocol: protocol::UDP,
                checksum: 0,
                source: sender,
                destination: Ipv4Addr::BROADCAST,
            }
            .sealed(&[])
            .write(&[], data);
            ethernet::write(ethernet::BROADCAST, ROGUE, ethernet::IPV4, &packet)
        };
        // More fragments follow the first; the second at 16 bytes, two
        // units of eight.
        for fragment in [part(ipv4::MORE_FRAGMENTS, head), part(2, tail)] {
            assert_eq!(theirs.send(&fragment).expect("sent"), fragment.len());
        }
        assert_eq!(
            serving.turn(&mut connection, &mut journal),
            ControlFlow::Continue(())
        );
        assert_eq!(journal.said(), [ROGUE_DHCP_SERVER.id, ROGUE_DHCP_SERVER.id]);
        let said = &journal.entries[1].text;
        assert!(said.contains("in a fragmented datagram"), "{said}");
        assert_eq!(serving.engine.counters().joined, 1);
        assert_eq!(
            serving.servers.kept(NetworkId(0), Role::DhcpServer)[1].evidence,
            Evidence::Fragmented(ROGUE)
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

    /// Verifies: REQ-IDS-41. Technique: partition. Oracle: the
    /// coordinator's ruling of 2026-12-29 21:37 (rulings-1229-2145.md
    /// item 6) and the brief linkcontrolplane2: each finding says the
    /// network, the router's socket it was seen on, the server's address
    /// and hardware -- or the client that chose it --, how it was seen of
    /// the five ways, and what to switch on at the switch; a finding
    /// crowded past the servers it keeps says so once, with its network and
    /// socket; its end says the network, how often its servers were heard
    /// again, and that the servers past the sixteen may serve still where
    /// any was counted; each by its catalogue message.
    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "a table of eleven changes and the line and fields each says"
    )]
    fn a_server_is_said_with_its_network_socket_sender_and_remedy_and_its_end_with_its_network() {
        let mut networks = Networks::new();
        let lan = networks
            .add(
                Network::new(
                    "household",
                    vec!["192.168.1.0/24".parse().expect("a prefix")],
                )
                .on("pci-0000:03:00.0", vec![OWN]),
            )
            .expect("added");
        let router = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0xff, 0xfe00, 0x6601);
        let mut journal = Recording::default();
        let raised = |role, address, evidence| Change::Raised {
            network: lan,
            role,
            server: Kept {
                address,
                evidence,
                until: Until::Unsaid,
                least: crate::Moment(LEAST),
            },
            first: matches!(evidence, Evidence::Sent(_)),
        };
        let cleared = |network, role, unkept, again| Change::Cleared {
            network,
            role,
            unkept,
            again,
        };
        let rogue = IpAddr::V4(ROGUE_ADDRESS);
        for change in [
            raised(Role::Ipv6Router, IpAddr::V6(router), Evidence::Sent(ROGUE)),
            raised(Role::DhcpServer, rogue, Evidence::Named(CLIENT)),
            cleared(lan, Role::Ipv6Router, 0, 0),
            cleared(lan, Role::DhcpServer, 3, 0),
            // A network the engine was never told of is said by no name.
            cleared(NetworkId(9), Role::DhcpServer, 0, 0),
            Change::Crowded {
                network: lan,
                role: Role::Ipv6Router,
            },
            Change::Crowded {
                network: lan,
                role: Role::DhcpServer,
            },
            cleared(lan, Role::DhcpServer, 2, 5),
            raised(
                Role::DhcpServer,
                IpAddr::V4(OWN),
                Evidence::Unoffered(CLIENT),
            ),
            raised(Role::DhcpServer, rogue, Evidence::Fragmented(ROGUE)),
            raised(Role::DhcpServer, rogue, Evidence::Partner(ROGUE)),
        ] {
            say(&change, &networks, &mut journal);
        }
        assert_eq!(
            journal.said(),
            [
                ROGUE_IPV6_ROUTER.id,
                ROGUE_DHCP_SERVER.id,
                ROGUE_IPV6_ROUTER_CLEARED.id,
                ROGUE_DHCP_SERVER_CLEARED.id,
                ROGUE_DHCP_SERVER_CLEARED.id,
                ROGUE_IPV6_ROUTER.id,
                ROGUE_DHCP_SERVER.id,
                ROGUE_DHCP_SERVER_CLEARED.id,
                ROGUE_DHCP_SERVER.id,
                ROGUE_DHCP_SERVER.id,
                ROGUE_DHCP_SERVER.id,
            ]
        );
        let field = |entry: usize| {
            journal.entries[entry]
                .fields
                .iter()
                .map(|(name, value)| format!("{name}={value}"))
                .collect::<Vec<_>>()
        };
        assert_eq!(journal.entries[0].priority, Priority::Warning);
        assert_eq!(
            journal.entries[0].text,
            "atomos-intrusion-detection: rogue-ipv6-router: a device (heard from its own card) \
             advertises itself as an IPv6 router on a network this machine serves, seen on this \
             machine's socket pci-0000:03:00.0: switch on RA guard and DHCPv6-Shield on the \
             switch's ports behind it, this machine's port alone trusted"
        );
        assert_eq!(
            field(0),
            [
                "ATOMOS_NETWORK=household",
                "ATOMOS_SOCKET=pci-0000:03:00.0",
                "ATOMOS_PEER_ADDRESS=fe80::ff:fe00:6601",
                "ATOMOS_PEER_HARDWARE_ADDRESS=02:00:00:00:66:01",
            ]
        );
        assert_eq!(
            journal.entries[1].text,
            "atomos-intrusion-detection: rogue-dhcp-server (one more): a device (chosen by a \
             client's broadcast request) serves as a DHCP server on a network this machine \
             serves, seen on this machine's socket pci-0000:03:00.0: switch on DHCP snooping \
             with ARP inspection on the switch's ports behind it, this machine's port alone \
             trusted"
        );
        assert_eq!(
            field(1)[3],
            "ATOMOS_CLIENT_HARDWARE_ADDRESS=02:00:00:00:10:01"
        );
        assert_eq!(journal.entries[2].priority, Priority::Notice);
        assert_eq!(
            journal.entries[2].text,
            "atomos-intrusion-detection: rogue-ipv6-router cleared: every router \
             advertisement seen on the network has run out"
        );
        assert_eq!(field(2), ["ATOMOS_NETWORK=household"]);
        assert_eq!(
            journal.entries[3].text,
            "atomos-intrusion-detection: rogue-dhcp-server cleared: every DHCP server's lease \
             of the sixteen kept has run out; 3 frames of servers past them were counted, not \
             said, and those servers may serve still"
        );
        assert_eq!(field(4), ["ATOMOS_NETWORK="]);
        assert_eq!(journal.entries[5].priority, Priority::Warning);
        assert_eq!(
            journal.entries[5].text,
            "atomos-intrusion-detection: rogue-ipv6-router (crowded): more IPv6 routers than \
             the 16 said announce themselves on a network this machine serves, seen on this \
             machine's socket pci-0000:03:00.0: each further one is counted, not said, until \
             one of these runs out -- a device forging its addresses, most likely"
        );
        assert_eq!(
            field(5),
            ["ATOMOS_NETWORK=household", "ATOMOS_SOCKET=pci-0000:03:00.0"]
        );
        assert!(
            journal.entries[6].text.starts_with(
                "atomos-intrusion-detection: rogue-dhcp-server (crowded): more DHCP servers \
                 than the 16 said"
            ),
            "{}",
            journal.entries[6].text
        );
        assert_eq!(
            journal.entries[7].text,
            "atomos-intrusion-detection: rogue-dhcp-server cleared: every DHCP server's lease \
             of the sixteen kept has run out (their frames heard 5 times more, counted, not \
             said); 2 frames of servers past them were counted, not said, and those servers \
             may serve still"
        );
        assert_eq!(
            ended("router advertisement", 0, 1),
            "every router advertisement seen on the network has run out (their frames heard \
             once more, counted, not said)"
        );
        assert!(
            journal.entries[8].text.contains(
                "a device (chosen by a client's broadcast request by this machine's own \
                 identifier, for an offer this machine was not seen to make -- its DHCP server's \
                 own record of its offers not asked) serves"
            ),
            "{}",
            journal.entries[8].text
        );
        assert_eq!(
            field(8)[2..],
            [
                "ATOMOS_PEER_ADDRESS=192.168.1.1",
                "ATOMOS_CLIENT_HARDWARE_ADDRESS=02:00:00:00:10:01"
            ]
        );
        assert!(
            journal.entries[9]
                .text
                .contains("a device (heard from its own card in a fragmented datagram, read by its ports unjoined) serves"),
            "{}",
            journal.entries[9].text
        );
        assert!(
            journal.entries[10].text.contains(
                "a device (heard from the card of this machine's partner, with an address the \
                 configuration does not give the partner) serves"
            ),
            "{}",
            journal.entries[10].text
        );
        for entry in [9, 10] {
            assert_eq!(
                field(entry)[3],
                "ATOMOS_PEER_HARDWARE_ADDRESS=02:00:00:00:66:01"
            );
        }
    }
}
