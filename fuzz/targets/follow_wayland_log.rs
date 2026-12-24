// SPDX-License-Identifier: Apache-2.0

//! libwayland's log of a client's messages as the test daemon's `read-cost`
//! reads it off a program's standard error to time a window's start (§7:
//! every parser boundary): each line's message, and whether it says the
//! first window's first frame was shown. Whatever the program under
//! measurement writes is read, its own lines among libwayland's.
//!
//! The reading ends in a message or in none, never a panic. A message read
//! names its interface and itself by the protocol's names, holds its
//! arguments as the line printed them, and is read again as itself from
//! the line `wl_closure_print` would print for it; and only an event
//! `wl_callback.done` ever says a frame was shown.

use atomos_testd::wayland_log::{Frames, Message, named};

/// One run: the bytes as a program's standard error, a line at a time.
fn exercise(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    let mut frames = Frames::default();
    for line in text.split('\n') {
        let message = Message::logged(line);
        if let Some(message) = &message {
            assert!(named(message.interface) && named(message.name), "{line:?}");
            assert!(line.contains(message.arguments), "{line:?}");
            let again = format!(
                "[0.000] {}{}#{}.{}({})",
                if message.request { " -> " } else { "" },
                message.interface,
                message.id,
                message.name,
                message.arguments,
            );
            assert_eq!(Message::logged(&again).as_ref(), Some(message), "{line:?}");
        }
        if frames.seen(line) {
            assert!(
                message.is_some_and(|message| !message.request
                    && message.interface == "wl_callback"
                    && message.name == "done"),
                "a frame said by {line:?}"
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
        eprintln!("follow_wayland_log: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
