// SPDX-License-Identifier: Apache-2.0

//! The latch on a person's presence as the USB service kept it, read by
//! `atomos-hotplug` when it starts again: each session's entry, a file of
//! its hints or of its latches, named by the session's object path with
//! each `/` written `-` and holding `1` or `0`. The input is cut at its
//! NUL bytes, which no file's name holds, into a name and a content, entry
//! after entry; a name without its content is a file that holds nothing.
//! Each entry is read or refused, never a panic; what reads is written
//! again as the very name and content, and reads back as itself. Written by
//! the service alone, in its runtime directory, which root alone may
//! write.
//!
//! Checksums: none.

use atomos_hotplug::presence::Entry;

/// One run: each entry the input frames, read.
fn exercise(data: &[u8]) {
    let parts: Vec<&[u8]> = data.split(|byte| *byte == 0).collect();
    for pair in parts.chunks(2) {
        let (name, content) = match pair {
            [name, content] => (*name, *content),
            [name] => (*name, &[][..]),
            _ => continue,
        };
        let Ok(entry) = Entry::read(name, content) else {
            continue;
        };
        // What reads is what is written, and reads back as itself.
        let (name_written, content_written) =
            entry.written().expect("an entry read is written again");
        assert_eq!(name_written.as_bytes(), name);
        assert_eq!(content_written, content);
        assert_eq!(
            Entry::read(name_written.as_bytes(), content_written).ok(),
            Some(entry)
        );
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
