// SPDX-License-Identifier: Apache-2.0

//! The link's transport on real UDP sockets, in a network of the target's
//! own (`atomos_testkit::network_namespace`, CONTRIBUTING section 5d rule
//! 33): the loopback alone, all of 127/8 the machine's. OpenSSL's own QUIC
//! client is the reference the transport is held to -- its Initial read by
//! the transport's header parser and opened where the parser placed it,
//! and answered with silence -- and the contact listener holds a flood from
//! many sources: strangers get not one byte, a replayed Initial no more
//! than one Retry smaller than itself, to the source it first came from,
//! and a keyholder connects meanwhile.

mod common;

use std::collections::HashMap;
use std::io::{self, Cursor};
use std::net::{SocketAddr, UdpSocket};
use std::num::NonZeroUsize;
use std::process::{Child, ExitCode, Stdio};
use std::time::{Duration, Instant};

use atomos_cryptography::quic::{Side as Role, Version};
use atomos_cryptography::random::Seeded;
use atomos_cryptography::tls::Uninterrupted;
use atomos_quic::link::{Received, Transport};
use atomos_quic::prefilter::{Budgets, Dropped};
use atomos_quic::{
    Connection, ConnectionHandle, Event, FixedLengthConnectionIdParser, ProtectedHeader,
};
use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::time::Timespec;
use atomos_syscall_process::Errno;
use atomos_testkit::network_namespace::Test;
use atomos_testkit::port::Port;
use atomos_testkit::timeout::Timeout;
use bytes::BytesMut;

use common::{crypto, wide};

/// The longest any test of the target waits for the network, in all: what
/// runs on this machine answers.
const PATIENCE: Duration = Timeout::Answer.duration();

/// How many sources the flooded listener's pre-filter tracks at most.
const TRACKED: NonZeroUsize = NonZeroUsize::new(16).expect("sixteen is not nought");

/// An end of the link on a socket of its own.
struct Node {
    /// Its socket.
    socket: UdpSocket,
    /// Its socket's port, read where it was bound.
    port: Port,
    /// Its transport.
    transport: Transport,
    /// Its connections.
    connections: HashMap<ConnectionHandle, Connection>,
    /// Every event its connections gave.
    events: Vec<Event>,
    /// What its pre-filter dropped.
    dropped: Vec<Dropped>,
    /// What it sent back, by destination: bytes and datagrams.
    answered: HashMap<SocketAddr, (u64, u64)>,
}

impl Node {
    /// An end of project `byte` on `address`.
    fn new(byte: u8, address: &str) -> Self {
        Self::budgeted(byte, address, wide())
    }

    /// An end of project `byte` on `address` whose pre-filter holds
    /// `budgets`.
    fn budgeted(byte: u8, address: &str, budgets: Budgets) -> Self {
        let socket = UdpSocket::bind(address).expect("the socket binds");
        socket.set_nonblocking(true).expect("non-blocking");
        let port = Port::of_datagrams(&socket).expect("its address");
        Self {
            socket,
            port,
            transport: Transport::new(&crypto(byte), budgets, Instant::now())
                .expect("the transport"),
            connections: HashMap::new(),
            events: Vec::new(),
            dropped: Vec::new(),
            answered: HashMap::new(),
        }
    }

    /// Where it receives.
    fn address(&self) -> SocketAddr {
        self.port.address()
    }

    /// Takes in every datagram that waits on its socket.
    fn take(&mut self) {
        let mut datagram = vec![0; 65_536];
        loop {
            let (length, from) = match self.socket.recv_from(&mut datagram) {
                Ok(received) => received,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => return,
                Err(error) => panic!("the socket fails: {}", atomos_error::said(&error)),
            };
            let mut answer = Vec::new();
            let received = self.transport.receive(
                Instant::now(),
                from,
                None,
                None,
                BytesMut::from(&datagram[..length]),
                &mut answer,
            );
            match received {
                Received::Dropped(dropped) => self.dropped.push(dropped),
                Received::Event(handle, event) => {
                    if let Some(connection) = self.connections.get_mut(&handle) {
                        connection.handle_event(event);
                    }
                }
                Received::Accepted(handle, connection) => {
                    self.connections.insert(handle, *connection);
                }
                Received::Retried(transmit) | Received::Answered(transmit) => {
                    answer.truncate(transmit.size);
                    let sent = self
                        .socket
                        .send_to(&answer, transmit.destination)
                        .expect("the answer is sent");
                    let entry = self.answered.entry(transmit.destination).or_default();
                    entry.0 += sent as u64;
                    entry.1 += 1;
                }
                Received::Ignored => {}
            }
        }
    }

    /// Runs its connections' timers, events and transmissions now.
    fn pump(&mut self) {
        let now = Instant::now();
        for (handle, connection) in &mut self.connections {
            if connection.poll_timeout().is_some_and(|due| due <= now) {
                connection.handle_timeout(now);
            }
            while let Some(event) = connection.poll_endpoint_events() {
                if let Some(back) = self.transport.handle_event(*handle, event) {
                    connection.handle_event(back);
                }
            }
            while let Some(event) = connection.poll() {
                self.events.push(event);
            }
            let mut buffer = Vec::new();
            while let Some(transmit) = connection.poll_transmit(now, 1, &mut buffer) {
                buffer.truncate(transmit.size);
                self.socket
                    .send_to(&buffer, transmit.destination)
                    .expect("a datagram is sent");
                buffer.clear();
            }
        }
    }

    /// When its connections are next due, if ever.
    fn due(&mut self) -> Option<Instant> {
        self.connections
            .values_mut()
            .filter_map(Connection::poll_timeout)
            .min()
    }
}

/// Runs `nodes` until `done` holds of them or [`PATIENCE`] has passed,
/// each wait one for their sockets or their next timer; answers whether
/// `done` held.
fn run(nodes: &mut [&mut Node], mut done: impl FnMut(&[&mut Node]) -> bool) -> bool {
    let deadline = Instant::now() + PATIENCE;
    loop {
        for node in nodes.iter_mut() {
            node.take();
            node.pump();
        }
        if done(nodes) {
            return true;
        }
        let now = Instant::now();
        if now >= deadline {
            return false;
        }
        let next = nodes
            .iter_mut()
            .filter_map(|node| node.due())
            .min()
            .map_or(deadline, |due| due.min(deadline));
        let left = Timespec::from(next.saturating_duration_since(now));
        let mut polled: Vec<PollFd<'_>> = nodes
            .iter()
            .map(|node| PollFd::new(&node.socket, PollFlags::IN))
            .collect();
        match atomos_syscall::event::poll(&mut polled, Some(&left)) {
            Ok(_) => {}
            Err(error) if error == Errno::INTR => {}
            Err(error) => panic!("poll fails: {}", atomos_error::said(&error)),
        }
    }
}

/// `openssl` with `arguments`, its output nowhere, started.
fn openssl(arguments: &[&str]) -> Child {
    atomos_testkit::run::command("openssl")
        .args(arguments)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("openssl starts")
}

/// Ends `child`, a program the test started, and reaps it.
fn end(mut child: Child) {
    child.kill().expect("the test's own child ends");
    atomos_testkit::run::reaped(&mut child, Timeout::Answer).expect("it is reaped");
}

/// Verifies: REQ-QUIC-1, REQ-QUIC-11. Technique: differential. Oracle: reference.
fn openssls_quic_client_initial_reads_and_opens_and_is_answered_with_silence() {
    let mut node = Node::new(7, "127.0.0.2:0");
    let target = node.address().to_string();
    let client = openssl(&["s_client", "-quic", "-alpn", "atomos", "-connect", &target]);
    // The client's first datagram: waited for by the socket, for no longer
    // than the target's patience.
    node.socket.set_nonblocking(false).expect("blocking");
    let mut datagram = vec![0; 65_536];
    let (length, from) = Uninterrupted::new(&node.socket, PATIENCE)
        .received(|socket| socket.recv_from(&mut datagram))
        .expect("OpenSSL's client sends within the patience");
    end(client);
    datagram.truncate(length);

    // atomos-quic's header parser finds the packet's fields where OpenSSL
    // wrote them: version 1, its destination ID, and the packet number's
    // place, which the Initial keys of RFC 9001 for that ID must open.
    let mut cursor = Cursor::new(BytesMut::from(&datagram[..]));
    let header = ProtectedHeader::decode(
        &mut cursor,
        &FixedLengthConnectionIdParser::new(0),
        &[1],
        false,
    )
    .expect("OpenSSL's Initial reads");
    let ProtectedHeader::Initial(initial) = header else {
        panic!("OpenSSL's first packet is an Initial, not {header:?}");
    };
    assert_eq!(initial.version, 1);
    let number_at = usize::try_from(cursor.position()).expect("within the datagram");
    let end_at = number_at + usize::try_from(initial.len).expect("a length");
    assert!(
        end_at <= datagram.len(),
        "the packet lies within its datagram"
    );
    let keys = Version::quic_v1()
        .initial_keys(&initial.dst_cid, Role::Server)
        .expect("the Initial keys");
    let mut packet = datagram[..end_at].to_vec();
    keys.remote
        .header
        .unprotect(number_at, &mut packet)
        .expect("the header protection comes off");
    let number_length = usize::from(packet[0] & 0x03) + 1;
    let mut number = 0_u64;
    for byte in &packet[number_at..number_at + number_length] {
        number = (number << 8) | u64::from(*byte);
    }
    let (header_bytes, payload) = packet.split_at_mut(number_at + number_length);
    let opened = keys
        .remote
        .packet
        .open(number, header_bytes, payload)
        .expect("the payload opens where the parser placed it");
    // The plaintext's first frame that is no PADDING or PING is CRYPTO at
    // offset 0, holding a ClientHello (handshake type 1).
    let frames = &payload[..opened];
    let start = frames
        .iter()
        .position(|byte| *byte != 0x00 && *byte != 0x01)
        .expect("a frame");
    assert_eq!(frames[start], 0x06, "a CRYPTO frame");
    assert_eq!(frames[start + 1], 0x00, "at offset 0");
    let length_size = 1 << (frames[start + 2] >> 6);
    assert_eq!(frames[start + 2 + length_size], 0x01, "a ClientHello");

    // The link's transport answers it with silence: a version none of
    // the project's links speaks (step 1).
    let mut answer = Vec::new();
    let received = node.transport.receive(
        Instant::now(),
        from,
        None,
        None,
        BytesMut::from(&datagram[..]),
        &mut answer,
    );
    assert!(
        matches!(received, Received::Dropped(Dropped::Foreign)),
        "dropped as foreign, not {received:?}"
    );
    assert!(answer.is_empty(), "nothing to send");
}

/// Verifies: REQ-QUIC-11, REQ-QUIC-12, REQ-QUIC-13. Technique: scenario. Oracle: specification.
fn a_flood_from_many_sources_gets_strangers_nothing_and_a_keyholder_still_connects() {
    // The listener tracks 16 sources at most: fewer than the flood has.
    let mut listener = Node::budgeted(
        7,
        "127.0.0.2:0",
        Budgets {
            sources: TRACKED,
            ..wide()
        },
    );
    let target = listener.address();
    // A keyholder's genuine first flight, captured to be replayed.
    let mut captor = Node::new(7, "127.0.0.5:0");
    let (_, mut captured_connection) = captor
        .transport
        .connect(Instant::now(), target)
        .expect("an attempt");
    let mut captured = Vec::new();
    let transmit = captured_connection
        .poll_transmit(Instant::now(), 1, &mut captured)
        .expect("its first Initial");
    captured.truncate(transmit.size);
    // 64 sources on 127.0.1.0/24, each sending junk, a QUIC version 1
    // Initial, a short header and the replay.
    let mut draws = Seeded::new(11);
    let flooders: Vec<UdpSocket> = (1..=64_u8)
        .map(|last| {
            let socket = UdpSocket::bind((std::net::Ipv4Addr::new(127, 0, 1, last), 0))
                .expect("a source binds");
            socket.set_nonblocking(true).expect("non-blocking");
            socket
        })
        .collect();
    let mut sent = 0_u64;
    let mut replayed = 0_u64;
    for socket in &flooders {
        let junk: Vec<u8> = (0..1_200).map(|_| draws.draw().to_le_bytes()[0]).collect();
        // A well-formed long header of version 1: two IDs of 8 bytes.
        let mut version_1 = vec![0xc0, 0, 0, 0, 1, 8];
        version_1.extend((0..8).map(|_| draws.draw().to_le_bytes()[1]));
        version_1.push(8);
        version_1.extend((0..1_177).map(|_| draws.draw().to_le_bytes()[1]));
        let mut short = vec![0x40];
        short.extend((0..60).map(|_| draws.draw().to_le_bytes()[2]));
        for datagram in [&junk, &version_1, &short, &captured] {
            socket.send_to(datagram, target).expect("the flood is sent");
            sent += datagram.len() as u64;
        }
        replayed += captured.len() as u64;
        // Loopback delivers within the send: the listener takes each
        // source's datagrams before its socket's buffer could overflow, so
        // that every one is counted.
        listener.take();
    }
    // Meanwhile a keyholder connects.
    let mut keyholder = Node::new(7, "127.0.0.3:0");
    let (handle, connection) = keyholder
        .transport
        .connect(Instant::now(), target)
        .expect("the keyholder starts");
    keyholder.connections.insert(handle, connection);
    let connected = run(&mut [&mut listener, &mut keyholder], |nodes| {
        nodes[1]
            .events
            .iter()
            .any(|event| matches!(event, Event::Connected))
    });
    assert!(connected, "the keyholder connects during the flood");
    // The table of sources stays within its bound: of the 64 forged
    // sources, only the first whose replay opened spent a budget; the
    // other 63 copies were replays of an ID it held, dropped before any.
    let tracked = listener.transport.prefilter().sources();
    assert!(
        tracked <= TRACKED.get(),
        "{tracked} sources tracked, past {TRACKED}"
    );
    let replays = listener
        .dropped
        .iter()
        .filter(|dropped| **dropped == Dropped::Replayed)
        .count();
    assert_eq!(
        replays, 63,
        "every copy after the first dropped as a replay"
    );
    // Strangers get not one byte; the replay gets one Retry, smaller than
    // itself, at the one source it was held to.
    let mut answered = 0_u64;
    let mut retried = 0;
    for socket in &flooders {
        let source = Port::of_datagrams(socket).expect("its address").address();
        let (bytes, datagrams) = listener.answered.get(&source).copied().unwrap_or((0, 0));
        assert!(datagrams <= 1, "{source} got {datagrams} answers");
        assert!(bytes < captured.len() as u64, "{source} got {bytes} bytes");
        answered += bytes;
        retried += datagrams;
    }
    assert_eq!(retried, 1, "one Retry over all forged sources");
    assert!(
        answered <= replayed,
        "amplification at most 1 for the replays"
    );
    assert!(answered < sent, "the flood got back less than it sent");
    let foreign = listener
        .dropped
        .iter()
        .filter(|dropped| **dropped == Dropped::Foreign)
        .count();
    let unknown = listener
        .dropped
        .iter()
        .filter(|dropped| **dropped == Dropped::Unknown)
        .count();
    // The junk adds to either count where its first byte reads so.
    assert!(foreign >= 64, "every version 1 Initial dropped as foreign");
    assert!(unknown >= 64, "every short header dropped as unknown");
}

fn main() -> ExitCode {
    atomos_testkit::network_namespace::run(&[], TESTS)
}

/// This target's tests, each named as its function is.
const TESTS: &[Test] = &[
    Test {
        name: "openssls_quic_client_initial_reads_and_opens_and_is_answered_with_silence",
        body: openssls_quic_client_initial_reads_and_opens_and_is_answered_with_silence,
    },
    Test {
        name: "a_flood_from_many_sources_gets_strangers_nothing_and_a_keyholder_still_connects",
        body: a_flood_from_many_sources_gets_strangers_nothing_and_a_keyholder_still_connects,
    },
];
