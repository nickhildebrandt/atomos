// SPDX-License-Identifier: Apache-2.0

//! What a fanotify(7) group hands the central search's index on every
//! read (§7: every parser boundary): events of any length, version and
//! records, read into events or refused where they stop being events --
//! never a panic, never a handle longer than a handle is, and never a
//! name with a NUL in it; and the processes cleared as the feed's relay
//! clears them, by the reader's own walk -- refused where the reader
//! refuses, clearing nothing then -- which changes nothing of an event but
//! its process.
//!
//! Checksums: none.

/// One run: the events, and each identifier's handle and name looked at.
fn exercise(data: &[u8]) {
    use atomos_syscall::fs::{FileHandle, fanotify};
    let mut cleared = data.to_vec();
    // One walk: what the reader refuses, the clearing refuses alike, and
    // clears nothing of.
    let walked = fanotify::without_pids(&mut cleared);
    assert_eq!(walked.as_ref().err(), fanotify::read(data).as_ref().err());
    if walked.is_err() {
        assert_eq!(cleared, data);
    } else {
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

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
