// SPDX-License-Identifier: Apache-2.0

//! Verifies: C-FORMATS-2. Technique: fuzz. Oracle: invariant.
//!
//! The wires file the prober is handed (Q-144): which of its cards is on
//! which network, a line each -- the network, the card's hardware address
//! and `tagged` or `untagged`, each escaped as a field of the world is --
//! as the prober reads it, `atomos_test_world::wires::read`. `atomos test`
//! writes it from the image it is handed, which is anyone's. The reading
//! ends in the wires or in the line that is none; the wires read are
//! written by `atomos_test_world::wires::written` and read back as the same
//! wires.
//!
//! Its seeds are a trunk of three networks on one card and another on a
//! second, a field escaped, a line a column short, one a column too many
//! and one tagged neither way.
//!
//! Checksums: none.

use atomos_test_world::wires::{read, written};

/// One run: the bytes as the wires file.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(wires) = read(text) else {
        return;
    };
    let again = written(&wires);
    assert!(again.is_ok(), "wires read are written: {again:?}");
    assert_eq!(
        again.ok().map(|again| read(&again)),
        Some(Ok(wires)),
        "wires written read back as others"
    );
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
