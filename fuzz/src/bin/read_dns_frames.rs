// SPDX-License-Identifier: Apache-2.0

//! What DNS over TCP and TLS read off a stream (§7: every parser boundary;
//! decision 0271), by `atomos_dns::tcp`'s one reader: the dynamic DNS
//! client its zone's primary's answers, the world's resolvers and the
//! provider's zone server the test daemon stands for their clients'
//! questions -- DNS messages, each after its two octets of length (RFC 1035
//! section 4.2.2; RFC 7766; RFC 7858). Anybody at the other end may send
//! it.
//!
//! The reading ends in a message, the stream's end or an error, never a
//! panic; and what was read is what the stream began with, framed again --
//! no octet invented, lost or moved, and no message longer than a length
//! says.
//!
//! Checksums: none.

use std::io::Cursor;

use atomos_dns::tcp;

/// One run: the bytes as what a client sent before it stopped.
fn exercise(data: &[u8]) {
    let mut stream = Cursor::new(data);
    let mut again = Vec::new();
    let ended = loop {
        match tcp::read(&mut stream) {
            Ok(Some(message)) => {
                assert!(message.len() <= atomos_dns::message::LONGEST);
                tcp::write(&mut again, &message).expect("a message read is one written");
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

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
