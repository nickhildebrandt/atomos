// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! One connection: what it reads, and what it sends -- the descriptors no
//! more at once than a peer reads, the bytes in order.

#![cfg(test)]

use std::fs::File;
use std::io::Write as _;
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::net::UnixStream;

use atomos_syscall::net::{RecvFlags, recvmsg};
use wayland_backend::protocol::{Argument, ArgumentType, Message};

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
    (Connection::new(theirs), ours)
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
