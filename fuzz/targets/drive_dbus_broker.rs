// SPDX-License-Identifier: Apache-2.0

//! The broker of atomos-bus driven by what its connections send (the
//! broker design's B2; §7: every parser boundary): four connections,
//! authenticated and registered, then the input as a run of records --
//! a connection and the bytes and descriptors it sends, or a connection
//! hanging up and a new one, not yet authenticated, in its place. What
//! any connection sends is taken or ends that connection, never a panic;
//! and every byte the bus writes any connection reads as its
//! authentication's lines and then whole messages that hold to the
//! protocol -- the bus forwards nothing it did not check.
//!
//! A record is one byte -- its low two bits the connection, its high bit a
//! hang-up, and otherwise its bits 2 to 6 how many descriptors go with the
//! bytes -- and, for bytes sent, their length in two bytes,
//! little-endian, and the bytes, as many as there are left. A hang-up's
//! record with its bit 6 set fails every start of a name asked since; one
//! with its bit 5 set, and not bit 6, answers each started, so that a
//! name's queue waits on for its owner and a later queue of it is asked
//! again.
//!
//! **The budgets** (decision 0240) are lowered, so that a few records reach
//! each of them: `RequestName`, `AddMatch` and calls waiting for replies
//! meet their caps, and the last connection reads only when it sends, so
//! that what floods it fills its outbox. Each record is a second of the
//! bus's clock, which looks for stalled readers after it. After every
//! record each connection holds no more than its budget -- its senders,
//! the replies to its calls and the bus's own messages each at most the
//! budget, or the longest frame the input can make where that is longer --
//! every byte and descriptor a connection reads is one its outbox counted,
//! and every connection the bus ended is one of the four, replaced by a
//! new one, as the event loop closes it. The bus's policy, a session
//! bus's with a file of the system's kinds after it ([`POLICY`]), gives
//! one name to the superuser alone, which the connections, of another
//! user, ask for and are refused, and denies one interface both to be sent
//! and received, so that the policy's judgment is driven at every call,
//! signal and broadcast. One name is activatable ([`STARTED`]): what is
//! sent to it waits for a connection to take it, or for its start to fail
//! or pass its patience.
//!
//! Checksums: none.

use std::collections::BTreeSet;
use std::sync::LazyLock;
use std::time::{Duration, Instant};

use atomos_bus::broker::{
    Broker, Credentials, FRAME_COST, Limits, Monitoring, Options, PeerId, Scope,
};
use atomos_bus::policy::{Accounts, Policy};
use atomos_dbus::authentication::{GREETING, Guid};
use atomos_dbus::message::Message;
use atomos_syscall::net::MAX_DESCRIPTORS;

/// The bus's policy file: the superuser's name, and an interface no
/// message of may be sent or received.
const POLICY: &str = r#"<busconfig>
  <policy context="default">
    <deny own="de.ts13.atomos.Root"/>
    <deny send_interface="de.ts13.atomos.Denied"/>
    <deny receive_interface="de.ts13.atomos.Denied"/>
  </policy>
  <policy user="0">
    <allow own="de.ts13.atomos.Root"/>
  </policy>
</busconfig>
"#;

/// [`POLICY`] compiled after a session bus's defaults, once.
static COMPILED: LazyLock<Policy> = LazyLock::new(|| {
    atomos_bus::policy::compile_text(
        Policy::of(Scope::Session),
        "/usr/share/dbus-1/session.d/fuzz.conf",
        POLICY,
        &Accounts::default(),
    )
    .expect("the target's policy compiles")
    .policy
});

/// The connections the input drives.
const PEERS: usize = 4;

/// The connection that reads only when it sends: a reader that floods
/// fill.
const STALLED: usize = PEERS - 1;

/// Budgets a few records reach.
const LIMITS: Limits = Limits {
    outbox_bytes: 4096,
    outbox_fds: 4,
    match_rules: 4,
    pending_replies: 4,
    names: 3,
    stall: Duration::from_secs(8),
};

/// The name the bus may start: what a record sends it waits, until a
/// connection takes the name, its start fails ([`FAILS`]) or its patience
/// is past; a start answered started ([`STARTS`]) leaves it waiting for
/// the name's owner.
const STARTED: &str = "de.ts13.atomos.Started";

/// The bit of a hang-up's record -- whose bits 2 to 6 say no descriptors
/// -- that fails every start asked besides.
const FAILS: u8 = 0x40;

/// The bit of a hang-up's record that answers every start asked besides
/// started, where [`FAILS`] is not set.
const STARTS: u8 = 0x20;

/// The longest message the bus makes of its own: twice its longest answer,
/// `Introspect`'s, of 3 641 bytes of text and its header.
const LONGEST_OF_THE_BUS: usize = 8192;

/// What a message the bus forwards may grow by: its sender's name written
/// into its header, and the padding of the fields.
const SENDER_FIELD: usize = 256;

/// Every connection held to its budget, where the longest frame the bus
/// writes, of `input` bytes in all, is the bus's own or a message of all of
/// them.
fn within_budget(broker: &Broker, peers: &[PeerId], input: usize) {
    let longest = LONGEST_OF_THE_BUS.max(input + SENDER_FIELD) + FRAME_COST;
    for peer in peers {
        let usage = broker.usage(*peer).expect("connected");
        assert!(usage.outbox_bytes <= 3 * LIMITS.outbox_bytes.max(longest));
        assert!(usage.outbox_fds <= 3 * LIMITS.outbox_fds.max(MAX_DESCRIPTORS));
        assert!(usage.match_rules <= LIMITS.match_rules);
        assert!(usage.pending_replies <= LIMITS.pending_replies);
        assert!(usage.names <= LIMITS.names);
    }
}

/// Every byte waiting for `peer` taken into `stream`, as many bytes and
/// descriptors as its outbox counted, and every whole message in it held
/// to the protocol.
fn drain(broker: &mut Broker, peer: PeerId, stream: &mut Vec<u8>) {
    let usage = broker.usage(peer).expect("connected");
    let (mut bytes, mut fds) = (0, 0);
    if let Some(outbox) = broker.outbox(peer) {
        while let Some(chunk) = outbox.chunk() {
            stream.extend_from_slice(chunk.bytes);
            let count = chunk.bytes.len();
            bytes += count;
            fds += chunk.fds.len();
            outbox.written(count);
        }
    }
    assert_eq!(bytes + usage.outbox_frames * FRAME_COST, usage.outbox_bytes);
    assert_eq!(fds, usage.outbox_fds);
    // The authentication's lines -- OK, REJECTED, DATA, ERROR and
    // AGREE_UNIX_FD -- before the first message, which begins with its
    // byte order, `l` or `B`.
    while matches!(stream.first(), Some(b'O' | b'R' | b'D' | b'E' | b'A')) {
        let Some(end) = stream.windows(2).position(|pair| pair == b"\r\n") else {
            return;
        };
        stream.drain(..end + 2);
    }
    while let Some(length) = Message::length(stream).expect("the bus writes a length") {
        if stream.len() < length {
            return;
        }
        let message = Message::read(&stream[..length]).expect("the bus writes messages");
        message
            .check_body()
            .expect("the bus writes bodies that hold to their signature");
        stream.drain(..length);
    }
}

/// Who every connection is.
fn credentials() -> Credentials {
    Credentials {
        uid: 1000,
        gids: atomos_bus::policy::Groups::default(),
        pid: Some(2),
        pidfd: None,
    }
}

/// A connection accepted and judged, as of no unit: its `Hello` is
/// answered once it is.
fn connected(broker: &mut Broker) -> atomos_bus::broker::PeerId {
    let peer = broker.connect(credentials());
    broker.identify(peer, Ok(atomos_bus::identity::Identity::default()));
    peer
}

/// One run: four connections registered, then the records.
fn exercise(data: &[u8]) {
    let mut broker = Broker::new(Options {
        guid: Guid::new([0x5a; 16]),
        machine_id: None,
        monitoring: Monitoring::Permitted,
        policy: COMPILED.clone(),
        limits: LIMITS,
        activatable: BTreeSet::from([STARTED.to_owned()]),
        own_uid: 0,
        own_pid: 1,
    });
    let mut peers = Vec::with_capacity(PEERS);
    let mut streams = vec![Vec::new(); PEERS];
    for _ in 0..PEERS {
        let peer = connected(&mut broker);
        let mut hello = Message::method_call("/org/freedesktop/DBus", "Hello")
            .and_then(|hello| hello.with_interface("org.freedesktop.DBus"))
            .and_then(|hello| hello.with_destination("org.freedesktop.DBus"))
            .expect("a Hello");
        let mut greeting = GREETING.to_vec();
        greeting.extend(hello.encode(std::num::NonZeroU32::MIN).expect("written"));
        let _ = hello.take_fds();
        broker
            .receive(peer, &greeting, Vec::new())
            .expect("a greeting and a Hello");
        // The authentication's lines, then the welcome.
        if let Some(outbox) = broker.outbox(peer) {
            while let Some(chunk) = outbox.chunk() {
                let count = chunk.bytes.len();
                outbox.written(count);
            }
        }
        peers.push(peer);
    }
    let mut rest = data;
    let mut now = Instant::now();
    let mut starting: Vec<String> = Vec::new();
    while let Some((&record, after)) = rest.split_first() {
        let which = usize::from(record & 0x3);
        let peer = peers[which];
        if record & 0x80 != 0 {
            broker.hang_up(peer);
            peers[which] = connected(&mut broker);
            streams[which].clear();
            rest = after;
        } else {
            let length = match after {
                [low, high, ..] => usize::from(u16::from_le_bytes([*low, *high])),
                _ => after.len(),
            };
            let bytes = after.get(2..).unwrap_or_default();
            let (sent, left) = bytes.split_at(length.min(bytes.len()));
            let fds = (0..(record >> 2) & 0x1f)
                .map(|_| std::fs::File::open("/dev/null").expect("/dev/null").into())
                .collect();
            let _ = broker.receive(peer, sent, fds);
            rest = left;
        }
        // The starts asked, failed or started where the record says so.
        starting.extend(broker.activations_asked());
        if record & 0x80 != 0 && record & FAILS != 0 {
            for name in starting.drain(..) {
                broker.activation_failed(
                    &name,
                    "org.freedesktop.DBus.Error.Spawn.Failed",
                    "fuzzed",
                );
            }
        } else if record & 0x80 != 0 && record & STARTS != 0 {
            for name in starting.drain(..) {
                broker.activation_started(&name);
            }
        }
        // A second later, the bus looks for stalled readers; the
        // connections it ended, closed and replaced.
        now += Duration::from_secs(1);
        let _ = broker.expire(now);
        for (ended, _) in broker.ended() {
            let place = peers
                .iter()
                .position(|each| *each == ended)
                .expect("the bus ends one of the connections, once");
            peers[place] = connected(&mut broker);
            streams[place].clear();
        }
        within_budget(&broker, &peers, data.len());
        for (place, (each, stream)) in peers.iter().zip(streams.iter_mut()).enumerate() {
            if place != STALLED || place == which {
                drain(&mut broker, *each, stream);
            }
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
