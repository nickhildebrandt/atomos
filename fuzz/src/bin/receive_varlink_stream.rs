// SPDX-License-Identifier: Apache-2.0

//! A Varlink connection of atomos-varlink reading a peer whose every byte
//! is the input (§7: every outermost reader is fuzzed raw, C-FUZZ-2; the
//! study qualityconcept's R6): `atomos_varlink::connection::Connection`, as
//! every service of atomos's reads its callers -- the login daemon, the
//! power, location and forecasts services, the scanner's, the network
//! manager's control -- and every client its answers: each read off the
//! socket with the descriptors beside it, pushed into the framer, the
//! descriptors placed at the message they came with, and each message read
//! whole. The `read_varlink_stream` target cuts the framer alone. The
//! input's first byte says how the connection takes descriptors and how
//! the peer sends; the rest is what the peer sends, in pieces -- each sent
//! once the reader has read all the one before, so that the reader meets
//! them one by one and none waits for room -- and then the peer's end
//! closed:
//!
//! - bits 0 and 1: the connection refuses descriptors, takes them, or
//!   takes them and marks a message whose descriptors the kernel cut;
//! - bits 2 to 4: how many descriptors, of `/dev/null`, go with each
//!   piece;
//! - bits 5 to 7: how long a piece is -- the whole at once, or 1, 2, 7,
//!   64, 512, 4,096 or 16,384 bytes.
//!
//! What is checked, and nothing more: nothing panics; a message read is
//! handed on with no more descriptors than one piece carried; and, where
//! no piece carries descriptors, every byte of the input is sent.
//!
//! Its seeds are recorded off the socket of systemd 257's
//! `io.systemd.DynamicUser` (2026-12-28): `varlinkctl`'s calls -- the
//! service's information, its interface's description, a user's record
//! and the groups', one asked with `more` -- as a service reads them, and
//! systemd's answers as a client reads them, each whole and in pieces with
//! descriptors beside.
//!
//! Checksums: none.

use std::fs::File;
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::net::UnixStream;

use atomos_syscall::net::{SendFlags, sendmsg};
use atomos_varlink::connection::{Connection, Descriptors, Filled};

/// The most a message may be: a service's own limit.
const LIMIT: usize = 64 * 1024;

/// How long a piece is, by bits 5 to 7 of the first byte: none for the
/// whole at once.
const PIECES: [Option<usize>; 8] = [
    None,
    Some(1),
    Some(2),
    Some(7),
    Some(64),
    Some(512),
    Some(4096),
    Some(16384),
];

/// What the run holds throughout: a file to send descriptors of.
fn prepare() -> File {
    File::open("/dev/null").expect("/dev/null")
}

/// Everything the socket holds read by `connection` and each message it
/// makes of it handed on, each with no more than `count` descriptors:
/// whether the connection goes on -- it waits for more -- or is over, its
/// peer gone or a read failed, as its programs end it. What came before an
/// end is handed on still.
fn drained(connection: &mut Connection, count: usize) -> bool {
    // Each read takes a byte of what the socket holds at least: the turns
    // end where the bytes do.
    loop {
        let Ok(filled) = connection.fill() else {
            return false;
        };
        loop {
            match connection.received() {
                Ok(Some(received)) => assert!(
                    received.descriptors.len() <= count,
                    "a message with {} descriptors, of {count} a piece",
                    received.descriptors.len()
                ),
                Ok(None) => break,
                Err(_) => return false,
            }
        }
        match filled {
            Filled::Read => {}
            Filled::Waiting => return true,
            Filled::Ended => return false,
        }
    }
}

/// One run: the first byte as the module says, the rest as the peer's.
fn exercise(null: &File, data: &[u8]) {
    let Some((&first, said)) = data.split_first() else {
        return;
    };
    let taken = match first & 3 {
        0 => Descriptors::Refused,
        1 => Descriptors::Taken,
        _ => Descriptors::Marked,
    };
    let count = usize::from((first >> 2) & 7);
    let piece = PIECES[usize::from(first >> 5)];
    let (ours, theirs) = UnixStream::pair().expect("a socket pair");
    ours.set_nonblocking(true).expect("not blocking");
    let beside: Vec<BorrowedFd<'_>> = vec![null.as_fd(); count];
    let mut connection = Connection::new(ours, LIMIT, taken);
    let flags = SendFlags::NOSIGNAL | SendFlags::DONTWAIT;
    let mut rest = said;
    // A piece at a time, read whole before the next is sent: the socket
    // holds one piece at most, so each send finds room, and the kernel never
    // joins two pieces into one read.
    while !rest.is_empty() {
        let length = piece.unwrap_or(rest.len()).min(rest.len());
        let Ok(sent) = sendmsg(&theirs, &rest[..length], &beside, flags) else {
            break;
        };
        rest = &rest[sent..];
        if !drained(&mut connection, count) {
            return;
        }
    }
    // Without descriptors, a piece always finds room in the socket the
    // reader emptied: every byte of the input reaches the reader.
    assert!(
        count > 0 || rest.is_empty(),
        "{} bytes of the input never reached the reader",
        rest.len()
    );
    let _ = theirs.shutdown(std::net::Shutdown::Write);
    let _ = drained(&mut connection, count);
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run_with(prepare, exercise);
}
