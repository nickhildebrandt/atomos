// SPDX-License-Identifier: Apache-2.0

//! A bus's address as atomos-dbus reads it (decision 0150; §7: every
//! parser boundary): what a program is told to connect to. Any text is
//! read or refused, never a panic; every address of a list read, the empty
//! ones passed over; an address read is written as text that
//! reads as the same address, and says a place to connect to or why it
//! does not.
//!
//! Checksums: none.

use atomos_dbus::address;

/// One run: the text as a list of addresses.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(addresses) = address::read(text) else {
        return;
    };
    assert_eq!(
        addresses.len(),
        text.split(';').filter(|one| !one.is_empty()).count()
    );
    let written: Vec<String> = addresses.iter().map(ToString::to_string).collect();
    assert_eq!(
        address::read(&written.join(";")).expect("addresses written read"),
        addresses
    );
    for one in &addresses {
        let _ = one.place();
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
