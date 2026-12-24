// SPDX-License-Identifier: GPL-3.0-or-later

//! Verifies: R22.34. Technique: syntax. Oracle: invariant.
//!
//! An event of the login daemon's as the compositor reads it on its
//! connection as the session's leader (§7: every parser boundary; roadmap
//! M22.227; `atomos_compositor::questions`): a Varlink message, and
//! as many descriptors beside it as the input's first byte says, 0 to 2,
//! and whether the kernel cut some (its bit 2).
//!
//! What must hold, whatever the input: an event read is a continuing reply
//! of exactly one question opened, with exactly one descriptor, or one
//! ended, with none, or, the kernel's cut said, one question unreceived;
//! its cookie and session are words the interface allows; and every
//! descriptor that came with it is the event's or closed -- none is kept
//! by a refusal or an unreceived question.

use std::io::Read as _;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;

use atomos_compositor::questions::{Event, is_word, read_event};
use atomos_varlink::message::read;

/// Whether every one of `peers` finds its end: their descriptors closed.
fn all_closed(peers: Vec<UnixStream>) {
    for mut peer in peers {
        let mut byte = [0_u8; 1];
        assert_eq!(
            peer.read(&mut byte).expect("a closed end read"),
            0,
            "a descriptor kept by a refusal"
        );
    }
}

/// One run: the first byte the descriptors and the cut, the rest one
/// message.
fn exercise(data: &[u8]) {
    let Some((&count, message)) = data.split_first() else {
        return;
    };
    let Ok(message) = read(message) else {
        return;
    };
    // Each descriptor one end of a pair, its other end kept here: read
    // without blocking, it finds its end once the descriptor is closed.
    let (descriptors, peers): (Vec<OwnedFd>, Vec<UnixStream>) = (0..count % 3)
        .map(|_| {
            let (given, peer) = UnixStream::pair().expect("a socket pair");
            peer.set_nonblocking(true).expect("a peer not blocking");
            (OwnedFd::from(given), peer)
        })
        .unzip();
    let given = descriptors.len();
    let cut = count & 4 != 0;
    match read_event(message, descriptors, cut) {
        Ok(Event::Opened {
            cookie, session, ..
        }) => {
            assert!(!cut && given == 1, "an opened question carries one end");
            assert!(is_word(cookie.as_str()) && is_word(&session));
        }
        Ok(Event::Ended(cookie)) => {
            assert!(!cut && given == 0, "an ended question carries none");
            assert!(is_word(cookie.as_str()));
        }
        Ok(Event::Unreceived(cookie)) => {
            assert!(cut, "a question unreceived only where its end was cut");
            assert!(is_word(cookie.as_str()));
            all_closed(peers);
        }
        Err(_) => all_closed(peers),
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
        eprintln!("read_leader_event: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
