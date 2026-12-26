// SPDX-License-Identifier: Apache-2.0

//! What a fanotify(7) group hands the central search's index on every
//! read (§7: every parser boundary): events of any length, version and
//! records, read into events or refused where they stop being events --
//! never a panic, never a handle longer than a handle is, and never a
//! name with a NUL in it; and the processes cleared as the feed's relay
//! clears them, which changes nothing of an event but its process.

/// One run: the events, and each identifier's handle and name looked at.
fn exercise(data: &[u8]) {
    use atomos_syscall::fs::{FileHandle, fanotify};
    let mut cleared = data.to_vec();
    if fanotify::without_pids(&mut cleared).is_ok() {
        let unsaid = fanotify::read(data).map(|events| {
            events
                .into_iter()
                .map(|event| fanotify::Event {
                    process: None,
                    ..event
                })
                .collect::<Vec<_>>()
        });
        assert_eq!(fanotify::read(&cleared), unsaid);
    }
    if let Ok(events) = fanotify::read(data) {
        for event in events {
            for identifier in event.identifiers {
                assert!(identifier.handle.bytes().len() <= FileHandle::LONGEST);
                assert!(identifier.name.is_none_or(|name| !name.contains(&0)));
            }
        }
    }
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
        eprintln!("read_fanotify_events: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
