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
//! again. Its bits 2 to 4 choose who the new connection acts for: its
//! user, one of four, and its unit -- with bit 4 none, else one of three
//! by the connection's place.
//!
//! **Many principals** (decision 0240, amended 2026-12-26): the four
//! connections act for users and units of their own, so that what floods
//! a reader, and what waits for a name's start, is shared out among
//! users, units and connections. A user may hold at most two
//! connections: a new one beyond is refused, and the slot taken by a user
//! of its own instead. A connection is read only while the broker admits
//! a read of it -- what waits in it, and its place's reserve or its part
//! of what the users share, each leave room for as many descriptors as one
//! read brings --, as the event loop reads it; what the bus holds never
//! passes what is charged to its users, nor what its connections can hold,
//! each descriptor once, and what is charged never what they share; and
//! every connection of a place -- a unit, or a connection of no unit --
//! none of whose connections holds descriptors waiting is read (decision
//! 0240, amended 2026-12-28 and 2026-12-29). What waits in a connection is
//! the target's own count ([`Reading`]), of what it sent, never the
//! broker's: so the property is held to a second working of it.
//!
//! **The budgets** (decision 0240) are lowered, so that a few records reach
//! each of them: `RequestName`, `AddMatch` and calls waiting for replies
//! meet their caps, and the last connection reads only when it sends, so
//! that what floods it fills its outbox: its output withheld across every
//! record of the others, on `atomos_testkit::backlog`'s account. Each
//! record is a second of the bus's clock, which looks for stalled readers
//! after it. After every record, and after the stalled reader read, each
//! connection's outbox holds no more than its budget -- its senders, the
//! replies to its calls and the bus's own messages each at most the budget,
//! or the longest frame the input can make where that is longer
//! ([`outbox_bound`]) --, each connection no more match rules, calls
//! waiting for replies and names than its caps; every byte and descriptor a
//! connection reads is one its outbox counted, and every connection the bus
//! ended is one of the four, replaced by a new one, as the event loop
//! closes it. The bus's policy, a session bus's with a file of the system's
//! kinds after it ([`POLICY`]), gives one name to the superuser alone,
//! which the connections, of another user, ask for and are refused, and
//! denies one interface both to be sent and received, so that the policy's
//! judgment is driven at every call, signal and broadcast. One name is
//! activatable ([`STARTED`]): what is sent to it waits for a connection to
//! take it, or for its start to fail or pass its patience.
//!
//! Checksums: none.

use std::collections::{BTreeSet, VecDeque};
use std::sync::LazyLock;
use std::time::{Duration, Instant};

use atomos_bus::broker::{
    Broker, CONNECTION_DESCRIPTORS, Credentials, FRAME_COST, Failed, Limits, Monitoring, Options,
    PeerId, RESERVED_DESCRIPTORS, Unadmitted,
};
use atomos_bus::identity::Identity;
use atomos_bus_policy::{Accounts, Policy, Scope};
use atomos_dbus::authentication::{GREETING, Guid, Received, Server};
use atomos_dbus::message::Message;
use atomos_dbus::specified::{BUS, SPAWN_FAILED};
use atomos_peer::unit::Placement;
use atomos_syscall::net::MAX_DESCRIPTORS;
use atomos_testkit::backlog::{Backlog, Held, Step};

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
    atomos_bus_policy::compile_text(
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
    connections: 2,
    longest_message: 1 << 16,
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

/// The most descriptors the connections can hold at once, each counted
/// once: each of the four its socket and what waits in it, read no further
/// than [`CONNECTION_DESCRIPTORS`]; the frames its outbox holds, three
/// charges of at most a message's; and what waits for a start, within an
/// outbox's budget of descriptors, which its senders share.
const HELD: usize = PEERS * (1 + CONNECTION_DESCRIPTORS + 3 * MAX_DESCRIPTORS) + LIMITS.outbox_fds;

/// The descriptors the users share: what can be charged to them at once
/// -- each of the four connections its socket and its place's reserve of
/// [`CONNECTION_DESCRIPTORS`], and what the pool holds of the users': what
/// waits in a connection, at most [`CONNECTION_DESCRIPTORS`], and what its
/// outbox's three charges and its messages waiting for a start hold, a
/// message's at most each -- and a user to come, its socket and its
/// reserve: so that a user of its own is always admitted, whatever the
/// others hold; and within its share, what the three others' sockets and
/// reserves leave among four users and one to come. That share holds a
/// user's two connections, too: the room a user of its own needs leaves
/// a user's share no bound below its cap of connections, so the target
/// never meets a refusal for a user's share -- the broker's unit tests
/// and the ledger's model test do.
const SHARED: usize = 1 << 14;

const _: () = assert!(
    SHARED
        >= (PEERS + 1) * (1 + CONNECTION_DESCRIPTORS)
            + PEERS * (CONNECTION_DESCRIPTORS + 4 * MAX_DESCRIPTORS)
        && (SHARED - (PEERS - 1) * (1 + CONNECTION_DESCRIPTORS)) / (PEERS + 1)
            >= LIMITS.connections * (1 + CONNECTION_DESCRIPTORS),
    "a user of its own is always admitted, and a user's every connection within its share"
);

/// The longest message the bus makes of its own: twice its longest answer,
/// `Introspect`'s, of 3 641 bytes of text and its header.
const LONGEST_OF_THE_BUS: usize = 8192;

/// What a message the bus forwards may grow by: its sender's name written
/// into its header, and the padding of the fields.
const SENDER_FIELD: usize = 256;

/// The budget of a connection's outbox, where the longest frame the bus
/// writes, of `input` bytes in all, is the bus's own or a message of all of
/// them: of its three charges -- its senders, the replies to its calls and
/// the bus's own messages -- each at most the budget, or that frame where
/// it is longer.
fn outbox_bound(input: usize) -> Held {
    let longest = LONGEST_OF_THE_BUS.max(input + SENDER_FIELD) + FRAME_COST;
    Held {
        bytes: 3 * LIMITS.outbox_bytes.max(longest),
        descriptors: 3 * LIMITS.outbox_fds.max(MAX_DESCRIPTORS),
    }
}

/// What the fullest outbox of the connections holds, by the broker's own
/// count.
fn fullest_outbox(broker: &Broker, peers: &[PeerId]) -> Held {
    peers.iter().fold(Held::default(), |fullest, peer| {
        let usage = broker.usage(*peer).expect("connected");
        fullest.fullest(Held {
            bytes: usage.outbox_bytes,
            descriptors: usage.outbox_fds,
        })
    })
}

/// Every connection held to its caps of match rules, calls waiting for
/// replies and names.
fn within_caps(broker: &Broker, peers: &[PeerId]) {
    for peer in peers {
        let usage = broker.usage(*peer).expect("connected");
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

/// What one connection read of what the target sent it, worked out by the
/// target alone as the broker's connection reads it: its authentication
/// until it began, then whole messages by their length, each taking the
/// descriptors that came by its end, those of the bytes before it
/// included.
struct Reading {
    /// The authentication, until the connection began.
    authentication: Option<Server>,
    /// How many bytes came, in all.
    received: usize,
    /// Where among them the next message begins, once begun.
    position: usize,
    /// What came since that no whole message took.
    bytes: Vec<u8>,
    /// The descriptors that came that no message took yet: each batch and
    /// how many bytes had come with it.
    batches: VecDeque<(usize, usize)>,
    /// Whether what came breaks the protocol, which the bus ends the
    /// connection for.
    broken: bool,
}

impl Reading {
    /// A connection of `user` just accepted, its authentication to come.
    fn new(user: u32) -> Self {
        Self {
            authentication: Some(Server::new(Guid::new([0x5a; 16]), user, true)),
            received: 0,
            position: 0,
            bytes: Vec::new(),
            batches: VecDeque::new(),
            broken: false,
        }
    }

    /// A connection begun, whose every byte a message took.
    fn begun() -> Self {
        Self {
            authentication: None,
            ..Self::new(0)
        }
    }

    /// How many descriptors came that no message took yet.
    fn waiting(&self) -> usize {
        self.batches.iter().map(|(_, count)| count).sum()
    }

    /// `bytes` and `fds` descriptors that came, read as far as whole
    /// messages go -- where no more than [`CONNECTION_DESCRIPTORS`] wait
    /// then, and no message is longer than the bus reads.
    fn took(&mut self, bytes: &[u8], fds: usize) {
        if self.broken || self.waiting() + fds > CONNECTION_DESCRIPTORS {
            self.broken = true;
            return;
        }
        self.received += bytes.len();
        if fds > 0 {
            self.batches.push_back((self.received, fds));
        }
        if let Some(server) = &mut self.authentication {
            match server.receive(bytes) {
                Ok(Received {
                    begun: Some(begun), ..
                }) => {
                    self.position = self.received - begun.rest.len();
                    self.bytes = begun.rest;
                    self.authentication = None;
                }
                Ok(_) => return,
                Err(_) => {
                    self.broken = true;
                    return;
                }
            }
        } else {
            self.bytes.extend_from_slice(bytes);
        }
        loop {
            match Message::length(&self.bytes) {
                Ok(Some(length)) if length > LIMITS.longest_message => break self.broken = true,
                Ok(Some(length)) if length <= self.bytes.len() => {
                    self.bytes.drain(..length);
                    self.position += length;
                    while self
                        .batches
                        .front()
                        .is_some_and(|(at, _)| *at <= self.position)
                    {
                        self.batches.pop_front();
                    }
                }
                Ok(_) => break,
                Err(_) => break self.broken = true,
            }
        }
    }
}

/// Who the connection in `place` acts for, of `choice`'s low three bits:
/// its user, one of four, and its unit -- with bit 2 none, else one of
/// three by its place.
fn principal(choice: u8, place: usize) -> (u32, Option<String>) {
    let user = 1000 + u32::from(choice & 0x3);
    let unit = (choice & 0x4 == 0).then(|| format!("unit-{}.service", place % 3));
    (user, unit)
}

/// A connection of `user` accepted and judged to be of `unit`: its
/// `Hello` is answered once it is. One its user may not hold -- as many
/// connections as one user may, or the room what is charged leaves -- is
/// refused for exactly that, and the connection made as a user of its
/// own, `alone`, instead; none is refused for its user's share
/// ([`SHARED`]). A refusal for what only the event loop reads -- who is
/// at the socket's other end, its process's descriptor -- is no answer
/// the broker gives, and a failure of the target. The connection, and who
/// it acts for.
fn connected(
    broker: &mut Broker,
    (user, unit): (u32, Option<String>),
    alone: u32,
) -> (PeerId, (u32, Option<String>)) {
    let made = |uid| Credentials {
        uid,
        gids: atomos_bus_policy::Groups::default(),
        pid: Some(2),
        pidfd: None,
    };
    let (peer, user) = match broker.connect(made(user)) {
        Ok(peer) => (peer, user),
        Err(Unadmitted::Connections {
            user: refused,
            connections,
        }) => {
            assert_eq!(refused, user);
            assert_eq!(connections, LIMITS.connections);
            (
                broker.connect(made(alone)).expect("a user of its own"),
                alone,
            )
        }
        Err(share @ Unadmitted::Share { .. }) => {
            panic!("a user's connection refused within its share: {share}")
        }
        Err(Unadmitted::Descriptors {
            user: refused,
            needed,
            charged,
            shared,
        }) => {
            assert_eq!(refused, user);
            assert_eq!((charged, shared), (broker.descriptors_charged(), SHARED));
            assert!(charged + needed > shared);
            (
                broker.connect(made(alone)).expect("a user of its own"),
                alone,
            )
        }
        // Who is at a socket's other end, its process's descriptor and the
        // watch of its socket are the event loop's to have; the broker
        // refuses by its limits alone.
        Err(why @ (Unadmitted::Untold(_) | Unadmitted::Unwatched { .. })) => panic!(
            "the broker refused for what only its event loop reads: {}",
            atomos_error::said(&why)
        ),
    };
    let identity = Identity {
        unit: unit.clone().map(|unit| Placement {
            slices: vec!["app.slice".to_owned()],
            unit,
        }),
    };
    broker.identify(peer, Ok(identity));
    (peer, (user, unit))
}

/// The property, of what the broker admits and what the target counted
/// waiting ([`Reading`]) (decision 0240, amended 2026-12-29): every
/// connection of a place -- a user's unit, or a connection of no unit --
/// none of whose connections holds descriptors waiting is read, where what
/// waits in it admits a read; and none past [`CONNECTION_DESCRIPTORS`]
/// waiting. The bus ended every connection whose bytes broke the protocol.
fn every_place_is_read(
    broker: &Broker,
    peers: &[PeerId],
    who: &[(u32, Option<String>)],
    readings: &[Reading],
) {
    assert!(readings.iter().all(|reading| !reading.broken));
    for ((peer, principal), reading) in peers.iter().zip(who).zip(readings) {
        let waiting = reading.waiting();
        let quiet = peers
            .iter()
            .zip(who)
            .zip(readings)
            .all(|((other, each), theirs)| {
                let same = other == peer || (principal.1.is_some() && each == principal);
                !same || theirs.waiting() == 0
            });
        assert!(!broker.admits_read(*peer) || waiting + MAX_DESCRIPTORS <= CONNECTION_DESCRIPTORS);
        if quiet {
            assert!(broker.admits_read(*peer));
        }
    }
}

/// One run: four connections registered, then the records.
fn exercise(data: &[u8]) {
    let mut broker = Broker::new(
        Options {
            guid: Guid::new([0x5a; 16]),
            machine_id: None,
            monitoring: Monitoring::Permitted,
            policy: COMPILED.clone(),
            limits: LIMITS,
            activatable: BTreeSet::from([STARTED.to_owned()]),
            own_uid: 0,
            own_pid: 1,
        },
        (SHARED + RESERVED_DESCRIPTORS) as u64,
    );
    let mut peers = Vec::with_capacity(PEERS);
    let mut who = Vec::with_capacity(PEERS);
    let mut streams = vec![Vec::new(); PEERS];
    let mut readings = Vec::with_capacity(PEERS);
    for place in 0..PEERS {
        let choice = u8::try_from(place * 5).expect("small");
        let (peer, principal) = connected(&mut broker, principal(choice, place), 2000);
        who.push(principal);
        let mut hello = Message::method_call(atomos_dbus::specified::BUS_PATH, "Hello")
            .and_then(|hello| hello.with_interface(BUS))
            .and_then(|hello| hello.with_destination(BUS.word()))
            .expect("a Hello");
        let mut greeting = GREETING.to_vec();
        greeting.extend(hello.encode(std::num::NonZeroU32::MIN).expect("written"));
        let _ = hello.take_fds();
        broker
            .receive(peer, &greeting, Vec::new())
            .expect("a greeting and a Hello");
        readings.push(Reading::begun());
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
    let mut backlog = Backlog::new(outbox_bound(data.len()));
    while let Some((&record, after)) = rest.split_first() {
        let which = usize::from(record & 0x3);
        let peer = peers[which];
        if record & 0x80 != 0 {
            broker.hang_up(peer);
            (peers[which], who[which]) = connected(
                &mut broker,
                principal(record >> 2, which),
                3000 + which as u32,
            );
            readings[which] = Reading::new(who[which].0);
            streams[which].clear();
            rest = after;
        } else {
            let length = match after {
                [low, high, ..] => usize::from(u16::from_le_bytes([*low, *high])),
                _ => after.len(),
            };
            let bytes = after.get(2..).unwrap_or_default();
            let (sent, left) = bytes.split_at(length.min(bytes.len()));
            // Read only while the broker admits a read, as the event loop
            // reads it.
            if broker.admits_read(peer) {
                let count = (record >> 2) & 0x1f;
                let fds = (0..count)
                    .map(|_| std::fs::File::open("/dev/null").expect("/dev/null").into())
                    .collect();
                let _ = broker.receive(peer, sent, fds);
                readings[which].took(sent, usize::from(count));
            }
            rest = left;
        }
        // The starts asked, failed or started where the record says so.
        starting.extend(broker.activations_asked());
        if record & 0x80 != 0 && record & FAILS != 0 {
            for name in starting.drain(..) {
                broker.activation_failed(&name, &Failed::Coined(SPAWN_FAILED), "fuzzed");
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
            (peers[place], who[place]) =
                connected(&mut broker, principal(0, place), 4000 + place as u32);
            readings[place] = Reading::new(who[place].0);
            streams[place].clear();
        }
        backlog.after(Step::Input, fullest_outbox(&broker, &peers));
        within_caps(&broker, &peers);
        assert!(broker.descriptors_held() <= HELD);
        assert!(broker.descriptors_held() <= broker.descriptors_charged());
        assert!(broker.descriptors_charged() <= SHARED);
        every_place_is_read(&broker, &peers, &who, &readings);
        for (place, (each, stream)) in peers.iter().zip(streams.iter_mut()).enumerate() {
            if place != STALLED || place == which {
                drain(&mut broker, *each, stream);
            }
        }
        if which == STALLED {
            backlog.after(Step::Drain, fullest_outbox(&broker, &peers));
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
