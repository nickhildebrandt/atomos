// SPDX-License-Identifier: Apache-2.0

//! Follows `wayland-backend`: `src/rs/socket.rs`; its round trip of a message
//! written anew against this crate's interface, the rest atomos's own.
//!
//! One connection: what it reads, and what it sends -- the descriptors no
//! more at once than a peer reads, the bytes in order.

#![cfg(test)]

use std::ffi::CString;
use std::fs::File;
use std::io::Write as _;
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::net::UnixStream;

use atomos_syscall::fs::fstat;
use atomos_syscall::net::{RecvFlags, SendFlags, recvmsg, sendmsg};
use wayland_backend::protocol::{AllowNull, Argument, ArgumentType, Message};

use super::{Backlogged, Connection, Filled, SEND_DESCRIPTORS};
use crate::ClientId;
use crate::ledger::Descriptors;
use crate::wire::{self, Framing};

/// A client of a display.
const CLIENT: ClientId = ClientId {
    index: 0,
    serial: 1,
};

/// A connection and its peer's end.
fn pair() -> (Connection, UnixStream) {
    let (theirs, ours) = UnixStream::pair().expect("a socket pair");
    ours.set_nonblocking(true).expect("not waiting");
    (Connection::new(std::sync::Arc::new(theirs)), ours)
}

/// An event on object 3 carrying `descriptor`, with a word.
fn event(descriptor: BorrowedFd<'_>) -> Message<u32, BorrowedFd<'_>> {
    Message {
        sender_id: 3,
        opcode: 0,
        args: [Argument::Fd(descriptor), Argument::Uint(9)]
            .into_iter()
            .collect(),
    }
}

/// Verifies: R22.33. Technique: boundary. Oracle: specification.
#[test]
fn descriptors_go_out_no_more_at_once_than_a_peer_reads_each_beside_its_bytes() {
    let (mut connection, peer) = pair();
    let file = File::open("/dev/null").expect("a descriptor");
    let events = SEND_DESCRIPTORS + 12;
    for _ in 0..events {
        connection.write(&event(file.as_fd())).expect("queued");
    }
    connection.flush().expect("sent");
    assert_eq!(connection.unsent(), 0);
    let mut bytes = Vec::new();
    let mut descriptors = 0;
    let mut largest = 0;
    let mut buffer = [0_u8; 4096];
    while let Ok(received) = recvmsg(&peer, &mut buffer, RecvFlags::DONTWAIT) {
        assert!(!received.descriptors_cut);
        largest = largest.max(received.descriptors.len());
        descriptors += received.descriptors.len();
        bytes.extend_from_slice(&buffer[..received.length]);
    }
    assert_eq!(descriptors, events);
    assert!(largest <= SEND_DESCRIPTORS);
    assert_eq!(bytes.len(), events * 12);
    let mut held = &bytes[..];
    while let Framing::Whole(header) = wire::frame(held) {
        assert_eq!((header.sender, header.opcode, header.length), (3, 0, 12));
        held = &held[header.length..];
    }
    assert_eq!(held, [0_u8; 0]);
}

/// Verifies: R22.32. Technique: state-transition. Oracle: specification.
#[test]
fn a_read_says_bytes_none_yet_and_the_end_and_takes_each_frame_once() {
    let (mut connection, mut peer) = pair();
    let ledger = Descriptors::new();
    assert_eq!(connection.fill(&ledger, &CLIENT), Filled::Empty);
    let mut request = 1_u32.to_ne_bytes().to_vec();
    request.extend_from_slice(&(12_u32 << 16).to_ne_bytes());
    request.extend_from_slice(&7_u32.to_ne_bytes());
    peer.write_all(&request).expect("sent");
    assert_eq!(connection.fill(&ledger, &CLIENT), Filled::Read);
    assert_eq!(connection.held(), &request[..]);
    let read = connection.read(12, &[ArgumentType::Uint]).expect("read");
    assert!(matches!(&read[..], [Argument::Uint(7)]));
    assert_eq!(connection.held(), [0_u8; 0]);
    assert_eq!(connection.queued_descriptors(), 0);
    // Shut for reading, it reads its end at once, though its peer is
    // there still.
    connection.shut_reading();
    assert_eq!(connection.fill(&ledger, &CLIENT), Filled::Closed);
    drop(peer);
}

/// Verifies: R22.33. Technique: boundary. Oracle: specification.
#[test]
fn an_event_too_long_for_the_wire_is_refused_and_queues_nothing() {
    let (mut connection, _peer) = pair();
    let long = Message {
        sender_id: 3,
        opcode: 0,
        args: [Argument::Array(Box::new(vec![0_u8; wire::LONGEST]))]
            .into_iter()
            .collect(),
    };
    assert_eq!(
        connection.write(&long),
        Err(Backlogged::Unwritable(wire::Unwritable::TooLong))
    );
    assert_eq!(connection.unsent(), 0);
}

/// Verifies: R22.33. Technique: fault-injection. Oracle: specification.
#[test]
fn a_flush_to_a_peer_gone_fails_and_keeps_what_it_did_not_send() {
    let (mut connection, peer) = pair();
    // Shut, not only dropped: a process another test spawns meanwhile
    // holds a copy of the descriptor until its exec.
    peer.shutdown(std::net::Shutdown::Both).expect("shut");
    drop(peer);
    let file = File::open("/dev/null").expect("a descriptor");
    connection.write(&event(file.as_fd())).expect("queued");
    assert!(connection.flush().is_err());
    assert_eq!(connection.unsent(), 12);
    assert!(connection.as_fd().try_clone_to_owned().is_ok());
}

/// A request a test sends: its object, its opcode, its arguments, and
/// the types its interface reads them by.
struct Sent<'a> {
    sender_id: u32,
    opcode: u16,
    args: Vec<Argument<u32, BorrowedFd<'a>>>,
    signature: &'static [ArgumentType],
}

/// Five requests that carry every kind of argument between them: two
/// descriptors in one, `null` and `zero`, one in another, `full`, and a
/// string whose length is a multiple of four (wayland-backend 0.3.17's
/// `src/rs/socket.rs` tests' messages).
fn requests_of_every_kind<'a>(
    null: BorrowedFd<'a>,
    zero: BorrowedFd<'a>,
    full: BorrowedFd<'a>,
) -> [Sent<'a>; 5] {
    let text = |said: &str| Argument::Str(Some(Box::new(CString::new(said).expect("no NUL"))));
    [
        Sent {
            sender_id: 42,
            opcode: 7,
            args: vec![
                Argument::Uint(3),
                Argument::Fixed(-89),
                text("I like trains!"),
                Argument::Array(Box::new(vec![1, 2, 3, 4, 5, 6, 7, 8, 9])),
                Argument::Object(88),
                Argument::NewId(56),
                Argument::Int(-25),
            ],
            signature: &[
                ArgumentType::Uint,
                ArgumentType::Fixed,
                ArgumentType::Str(AllowNull::No),
                ArgumentType::Array,
                ArgumentType::Object(AllowNull::No),
                ArgumentType::NewId,
                ArgumentType::Int,
            ],
        },
        Sent {
            sender_id: 42,
            opcode: 0,
            args: vec![Argument::Int(42), text("I like trains")],
            signature: &[ArgumentType::Int, ArgumentType::Str(AllowNull::No)],
        },
        Sent {
            sender_id: 42,
            opcode: 1,
            args: vec![Argument::Fd(zero), Argument::Fd(null)],
            signature: &[ArgumentType::Fd, ArgumentType::Fd],
        },
        Sent {
            sender_id: 42,
            opcode: 2,
            args: vec![Argument::Uint(3), Argument::Fd(full)],
            signature: &[ArgumentType::Uint, ArgumentType::Fd],
        },
        Sent {
            sender_id: 2,
            opcode: 0,
            args: vec![Argument::Uint(18), text("wl_shell"), Argument::Uint(1)],
            signature: &[
                ArgumentType::Uint,
                ArgumentType::Str(AllowNull::No),
                ArgumentType::Uint,
            ],
        },
    ]
}

/// Verifies: R22.32. Technique: example. Oracle: wayland-backend 0.3.17's
/// `src/rs/socket.rs` tests `write_read_cycle`, `write_read_cycle_fd`,
/// `write_read_cycle_multiple` and `parse_with_string_len_multiple_of_4`:
/// requests sent at once, every kind of argument among them and a string
/// whose length is a multiple of four, are read back in order, each
/// descriptor the very file sent beside its own request.
#[test]
fn requests_sent_at_once_are_read_back_in_order_each_descriptor_beside_its_own() {
    let (mut connection, peer) = pair();
    let ledger = Descriptors::new();
    let null = File::open("/dev/null").expect("a descriptor");
    let zero = File::open("/dev/zero").expect("a descriptor");
    let full = File::open("/dev/full").expect("a descriptor");
    let sent = requests_of_every_kind(null.as_fd(), zero.as_fd(), full.as_fd());
    let mut bytes = Vec::new();
    let mut descriptors = Vec::new();
    for request in &sent {
        let message = Message {
            sender_id: request.sender_id,
            opcode: request.opcode,
            args: request.args.iter().cloned().collect(),
        };
        wire::write(&message, &mut bytes, &mut descriptors).expect("written");
    }
    let borrowed: Vec<BorrowedFd<'_>> = descriptors.iter().map(AsFd::as_fd).collect();
    let length = sendmsg(&peer, &bytes, &borrowed, SendFlags::NOSIGNAL).expect("sent");
    assert_eq!(length, bytes.len());
    assert_eq!(connection.fill(&ledger, &CLIENT), Filled::Read);
    assert_eq!(connection.queued_descriptors(), 3);
    let file_of = |file: BorrowedFd<'_>| {
        let status = fstat(file).expect("a status");
        (status.st_dev, status.st_ino)
    };
    for request in &sent {
        let Framing::Whole(header) = wire::frame(connection.held()) else {
            panic!(
                "the request of {} and {} is whole",
                request.sender_id, request.opcode
            );
        };
        assert_eq!(
            (header.sender, header.opcode),
            (request.sender_id, request.opcode)
        );
        let read = connection
            .read(header.length, request.signature)
            .expect("read back");
        assert_eq!(read.len(), request.args.len());
        for (read, sent) in read.iter().zip(&request.args) {
            if let (Argument::Fd(kept), Argument::Fd(file)) = (read, sent) {
                assert_eq!(file_of(kept.get().as_fd()), file_of(*file));
            } else {
                // Said alike: the vocabulary compares no arguments of
                // two kinds of descriptor.
                assert_eq!(format!("{read:?}"), format!("{sent:?}"));
            }
        }
    }
    assert_eq!(connection.held(), [0_u8; 0]);
    assert_eq!(connection.queued_descriptors(), 0);
}

/// Verifies: R22.33, ST-7 (a client's queues bounded, and their memory
/// returned). Technique: state transition -- a burst queued past what the
/// socket takes, read late, the queue emptied. Oracle: the desktop-quality
/// stability suite's finding that a compositor kept what a burst grew it
/// by (§6.1): the queue keeps no more than its mark once all of it was
/// sent.
#[test]
fn a_burst_read_late_gives_its_memory_back_once_all_of_it_was_sent() {
    let (mut connection, peer) = pair();
    let told = Message {
        sender_id: 3,
        opcode: 0,
        args: [Argument::Array(Box::new(vec![7; 1024]))]
            .into_iter()
            .collect(),
    };
    // Some 512 KiB: more than the socket takes before its peer reads.
    for _ in 0..512 {
        connection.write(&told).expect("queued");
    }
    assert!(connection.flush().is_err(), "the socket took it all");
    assert!(connection.outgoing.capacity() > 64 * 1024);
    let mut read = 0;
    let mut buffer = [0_u8; 4096];
    while connection.unsent() > 0 {
        while let Ok(received) = recvmsg(&peer, &mut buffer, RecvFlags::DONTWAIT) {
            read += received.length;
        }
        let _sent = connection.flush();
    }
    while let Ok(received) = recvmsg(&peer, &mut buffer, RecvFlags::DONTWAIT) {
        read += received.length;
    }
    assert_eq!(read, 512 * (wire::HEADER + 4 + 1024));
    assert!(
        connection.outgoing.capacity() <= super::KEPT_BYTES,
        "{} kept",
        connection.outgoing.capacity()
    );
}

/// Verifies: R22.33 (the memory of a client's queue returned, and no
/// allocation a turn below its mark). Technique: boundary -- a queue of
/// 16 KiB, of its mark, and of a byte past it, emptied. Oracle: the
/// independent review of block wlfindings (FL-11: no allocation a frame):
/// at or below the mark the queue is neither moved nor shrunk; past it, it
/// is given back to the mark (where the allocator puts what is kept is its
/// own).
#[test]
fn an_emptied_queue_keeps_its_memory_up_to_its_mark_and_gives_back_what_lies_past() {
    let told = Message {
        sender_id: 3,
        opcode: 0,
        args: [Argument::Array(Box::new(vec![7; 4]))]
            .into_iter()
            .collect(),
    };
    for (capacity, kept, given_back) in [
        (16 * 1024, 16 * 1024, false),
        (super::KEPT_BYTES, super::KEPT_BYTES, false),
        (super::KEPT_BYTES + 1, super::KEPT_BYTES, true),
    ] {
        let (mut connection, _peer) = pair();
        connection.outgoing = Vec::with_capacity(capacity);
        let held = connection.outgoing.as_ptr();
        connection.write(&told).expect("queued");
        connection.flush().expect("sent");
        assert_eq!(connection.unsent(), 0, "{capacity}");
        assert_eq!(connection.outgoing.capacity(), kept, "{capacity}");
        if !given_back {
            assert_eq!(connection.outgoing.as_ptr(), held, "{capacity}: moved");
        }
    }
}
