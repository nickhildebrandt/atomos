// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-SYSCALL-116. Technique: fuzz, property. Oracle: invariant.
//!
//! The events a read of an inotify(7) descriptor returns, as
//! atomos-syscall's `fs::inotify` reads them for every watch of the file
//! system (§7: every parser boundary): each `struct inotify_event`'s watch,
//! mask, cookie and name's length, the name to its first NUL -- read into
//! events or refused where they stop being events (a record cut in its
//! header or its name, a name without its NUL), at a byte within them,
//! never a panic, no event shorter than its header and no name with a NUL
//! in it; and the events read, written again as the kernel writes them,
//! read as the same events. None is read past the bytes. The events are
//! the kernel's, writing names anybody who can make a file may choose.
//!
//! Checksums: none.

use atomos_syscall::fs::inotify::{self, Event};
use atomos_syscall::malformed::Malformed;

/// The length of a `struct inotify_event` before its name.
const HEADER: usize = 16;

/// `events` written as the kernel writes them: each header, then its name
/// and one NUL, or no name at all.
fn written(events: &[Event]) -> Vec<u8> {
    let mut bytes = Vec::new();
    for event in events {
        let name = event
            .name
            .as_ref()
            .map_or(&[][..], |name| name.as_encoded_bytes());
        let length = if name.is_empty() { 0 } else { name.len() + 1 };
        bytes.extend(event.watch.to_ne_bytes());
        bytes.extend(event.mask.bits().to_ne_bytes());
        bytes.extend(event.cookie.to_ne_bytes());
        bytes.extend(
            u32::try_from(length)
                .expect("a name read from the input")
                .to_ne_bytes(),
        );
        bytes.extend(name);
        bytes.resize(bytes.len() + length - name.len(), 0);
    }
    bytes
}

/// One run: the bytes as one read's events, and those events again.
fn exercise(data: &[u8]) {
    let events = match inotify::read(data) {
        Ok(events) => events,
        Err(
            Malformed::Header { at, .. } | Malformed::Cut { at, .. } | Malformed::Record { at, .. },
        ) => {
            assert!(at < data.len(), "refused at {at} of {} bytes", data.len());
            return;
        }
        Err(other) => panic!(
            "a refusal no reader of inotify's events makes: {}",
            atomos_error::said(&other)
        ),
    };
    assert!(
        events.len() * HEADER <= data.len(),
        "{} events read from {} bytes",
        events.len(),
        data.len()
    );
    for event in &events {
        if let Some(name) = &event.name {
            let name = name.as_encoded_bytes();
            assert!(!name.is_empty() && !name.contains(&0), "{name:?}");
        }
    }
    assert_eq!(inotify::read(&written(&events)), Ok(events));
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
