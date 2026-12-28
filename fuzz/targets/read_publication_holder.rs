// SPDX-License-Identifier: Apache-2.0

//! The lock's file of the machine's one publication, as the updater's
//! receiver reads it where another receiver holds the lock (decision 0098,
//! amended 2026-12-26): the name of the administrator who began the
//! publication under way and a line break, or nothing. Written by the
//! receiver that holds the lock, in a directory of the receiver's account;
//! read as a crash, or a read while it is written, leaves it.
//!
//! What reads is written back as the very bytes, and reads back as itself.
//!
//! Checksums: none.

use atomos_update::receive::{Holder, LONGEST_HOLDER};

/// One run: the input read as the lock's file.
fn exercise(data: &[u8]) {
    let Ok(holder) = Holder::read(data) else {
        return;
    };
    let written = holder.written();
    assert!(written.len() <= LONGEST_HOLDER);
    assert_eq!(written.as_bytes(), data);
    assert_eq!(Holder::read(written.as_bytes()), Ok(holder));
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
