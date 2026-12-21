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
//! little-endian, and the bytes, as many as there are left.

use atomos_bus::broker::{Broker, Credentials, Monitoring, Options, PeerId};
use atomos_dbus::authentication::{GREETING, Guid};
use atomos_dbus::message::Message;

/// The connections the input drives.
const PEERS: usize = 4;

/// Every byte waiting for `peer` taken into `stream`, and every whole
/// message in it held to the protocol.
fn drain(broker: &mut Broker, peer: PeerId, stream: &mut Vec<u8>) {
    if let Some(outbox) = broker.outbox(peer) {
        while let Some(chunk) = outbox.chunk() {
            stream.extend_from_slice(chunk.bytes);
            let count = chunk.bytes.len();
            outbox.written(count);
        }
    }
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
        gids: Vec::new(),
        pid: Some(2),
        pidfd: None,
    }
}

/// One run: four connections registered, then the records.
fn exercise(data: &[u8]) {
    let mut broker = Broker::new(Options {
        guid: Guid::new([0x5a; 16]),
        machine_id: None,
        monitoring: Monitoring::Permitted,
        own_uid: 0,
        own_pid: 1,
    });
    let mut peers = Vec::with_capacity(PEERS);
    let mut streams = vec![Vec::new(); PEERS];
    for _ in 0..PEERS {
        let peer = broker.connect(credentials());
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
    while let Some((&record, after)) = rest.split_first() {
        let which = usize::from(record & 0x3);
        let peer = peers[which];
        if record & 0x80 != 0 {
            broker.hang_up(peer);
            peers[which] = broker.connect(credentials());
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
                .map(|_| {
                    std::fs::File::open("/dev/null")
                        .expect("/dev/null")
                        .into()
                })
                .collect();
            let _ = broker.receive(peer, sent, fds);
            rest = left;
        }
        for (each, stream) in peers.iter().zip(streams.iter_mut()) {
            drain(&mut broker, *each, stream);
        }
    }
}

/// Under AFL -- `cargo afl build` sets this -- the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("drive_dbus_broker: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
