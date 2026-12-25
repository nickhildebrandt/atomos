// SPDX-License-Identifier: Apache-2.0

//! What the world's resolvers and the provider's zone server the test
//! daemon stands for read off a TCP or TLS stream (§7: every parser
//! boundary): DNS messages, each after its two octets of length (RFC 1035,
//! 4.2.2; RFC 7766; RFC 7858). Any client of the world may send it.
//!
//! The reading ends in a message, the stream's end or an error, never a
//! panic; and what was read is what the stream began with, framed again --
//! no octet invented, lost or moved, and no message longer than a length
//! says.
//!
//! Checksums: none.

use std::io::Cursor;

use atomos_testd::framed;

/// One run: the bytes as what a client sent before it stopped.
fn exercise(data: &[u8]) {
    let mut stream = Cursor::new(data);
    let mut again = Vec::new();
    let ended = loop {
        match framed::read(&mut stream) {
            Ok(Some(message)) => {
                assert!(message.len() <= framed::LONGEST);
                framed::write(&mut again, &message).expect("a message read is one written");
            }
            Ok(None) => break true,
            Err(_) => break false,
        }
    };
    assert_eq!(
        &data[..again.len()],
        &again[..],
        "what was read, framed again"
    );
    assert_eq!(ended, again.len() == data.len(), "an end between messages");
}

/// Under AFL — `cargo afl build` sets this — the loop is AFL's.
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
        eprintln!("read_dns_frames: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
