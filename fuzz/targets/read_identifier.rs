// SPDX-License-Identifier: Apache-2.0

//! A UUID as its text writes it (RFC 9562 §4), read by the one reader PID 1
//! reads the partition systemd-stub names with and every crate reads a
//! UUID by (`atomos_uuid`): any text read or refused, never a panic; one
//! read is written in lower case and reads back as itself, and its bytes in
//! UEFI's order are the same UUID again.
//!
//! Checksums: none.

use atomos_uuid::Uuid;

/// One run: the text read, written, read again, and turned to UEFI's order
/// and back.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(uuid) = Uuid::read(text) else {
        return;
    };
    let written = uuid.to_string();
    assert_eq!(written, text.to_ascii_lowercase());
    assert_eq!(Uuid::read(&written), Ok(uuid));
    assert_eq!(Uuid::from_gpt_bytes(uuid.gpt_bytes()), uuid);
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
