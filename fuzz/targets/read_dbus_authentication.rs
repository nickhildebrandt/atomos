// SPDX-License-Identifier: Apache-2.0

//! The authentication of D-Bus as atomos-dbus speaks it (decision 0150;
//! §7: every parser boundary): what a client says to the server side, and
//! what a server says to the client, in the pieces they arrive in -- the
//! first byte says how long each piece is. Any bytes are answered or
//! refused by each side, never a panic; every reply the server makes is a
//! line that reads as that reply; what either side begins its messages
//! with is the end of what came; and every line that reads as a command or a reply is
//! written as one that reads the same.
//!
//! Checksums: none.

use atomos_dbus::authentication::{Client, Command, Guid, Reply, Server};

/// One run: the bytes as what each side receives.
fn exercise(data: &[u8]) {
    let Some((first, rest)) = data.split_first() else {
        return;
    };
    let piece = usize::from(*first).max(1);
    let mut server = Server::new(Guid::new([0x5a; 16]), 1000, true);
    for (index, bytes) in rest.chunks(piece).enumerate() {
        let came = &rest[..(index * piece + bytes.len())];
        let Ok(received) = server.receive(bytes) else {
            break;
        };
        for reply in &received.replies {
            assert_eq!(
                &Reply::read(&reply.to_string()).expect("a reply's line"),
                reply
            );
        }
        if let Some(begun) = received.begun {
            assert!(came.ends_with(&begun.rest));
            break;
        }
    }
    let mut client = Client::new();
    for (index, bytes) in rest.chunks(piece).enumerate() {
        let came = &rest[..(index * piece + bytes.len())];
        match client.receive(bytes) {
            Ok(None) => {}
            Ok(Some(authenticated)) => {
                assert!(came.ends_with(&authenticated.rest));
                break;
            }
            Err(_) => break,
        }
    }
    let Ok(text) = std::str::from_utf8(rest) else {
        return;
    };
    for line in text.split("\r\n") {
        if let Ok(command) = Command::read(line) {
            assert_eq!(
                Command::read(&command.to_string()).expect("a command's line"),
                command
            );
        }
        if let Ok(reply) = Reply::read(line) {
            assert_eq!(
                Reply::read(&reply.to_string()).expect("a reply's line"),
                reply
            );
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
        eprintln!("read_dbus_authentication: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
