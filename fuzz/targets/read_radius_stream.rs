// SPDX-License-Identifier: Apache-2.0

//! A TLS stream of RADIUS/1.1 packets as the RADIUS server reads it (§7:
//! every parser boundary; decision 0390): the packets told apart by their
//! Length (RFC 6614 section 2.5; draft-ietf-radext-radiusdtls-bis-18
//! section 4.1) and each read as a packet. The input's first byte is the
//! most bytes a read hands over, so that a packet arrives in the pieces a
//! TLS connection may cut it into; the rest is the stream. Every packet
//! handed out is as long as its Length says and no byte of the stream is
//! read past it: the packets handed out and the stream's rest add up to the
//! stream, and the reading ends at the stream's end, a cut, or a Length no
//! packet has.

use std::io::{Cursor, Read};

use atomos_radius::framing::{self, Unframed};
use atomos_radius::packet::Packet;
use atomos_radius::{HEADER, LONGEST};

/// A stream that hands out at most `most` bytes a read.
struct Pieces {
    stream: Cursor<Vec<u8>>,
    most: usize,
}

impl Read for Pieces {
    fn read(&mut self, into: &mut [u8]) -> std::io::Result<usize> {
        let end = into.len().min(self.most);
        self.stream.read(&mut into[..end])
    }
}

/// One run: the first byte the pieces' size, the rest the stream.
fn exercise(data: &[u8]) {
    let Some((&most, stream)) = data.split_first() else {
        return;
    };
    let mut pieces = Pieces {
        stream: Cursor::new(stream.to_vec()),
        most: usize::from(most).max(1),
    };
    let mut handed = 0;
    loop {
        match framing::next(&mut pieces) {
            Ok(Some(packet)) => {
                assert!((HEADER..=LONGEST).contains(&packet.len()));
                assert_eq!(framing::length(&packet), Ok(packet.len()));
                assert_eq!(&stream[handed..handed + packet.len()], &packet[..]);
                handed += packet.len();
                // A packet read or refused: never a panic.
                let _ = Packet::read(&packet);
            }
            Ok(None) => {
                assert_eq!(handed, stream.len(), "a clean end only at the stream's");
                return;
            }
            Err(Unframed::CutShort { held }) => {
                assert_eq!(
                    handed + held,
                    stream.len(),
                    "cut short only at the stream's end"
                );
                return;
            }
            Err(Unframed::Malformed(_)) => return,
            Err(Unframed::Carried(error)) => panic!("a stream in memory failed: {error}"),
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
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("read_radius_stream: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
