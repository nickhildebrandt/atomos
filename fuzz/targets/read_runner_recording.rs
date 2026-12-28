// SPDX-License-Identifier: Apache-2.0

//! How cargo started a step's test programs, as the CI's driver recorded
//! it standing in as cargo's runner (decision 0144, point 1), and read
//! again to run them: the recording, one JSON object a line -- each
//! program's file, arguments, directory, environment, the builds of the
//! binaries its tests start and its target -- each line ended; and the
//! arguments a step's command handed its programs, each ended by a zero
//! byte. The input is read as both. What reads is written again and reads
//! back as itself, the arguments as the very bytes. Written by the driver
//! and by `ci/legacy.sh`, in the directory of a run's steps, and read by
//! the driver from there.
//!
//! Checksums: none.

use atomos_ci::programs::recorded::{Handed, Recording};

/// One run: the bytes as a recording, and as the arguments a step handed.
fn exercise(data: &[u8]) {
    if let Ok(text) = std::str::from_utf8(data)
        && let Ok(recording) = Recording::read(text)
    {
        // What reads is what is written, and reads back as itself.
        let written = recording.written();
        assert_eq!(Recording::read(&written).ok(), Some(recording));
    }
    if let Ok(handed) = Handed::read(data) {
        assert_eq!(handed.written(), data);
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
