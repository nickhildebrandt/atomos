// SPDX-License-Identifier: Apache-2.0

//! The compositor's observation as `atomos-compositor-interface` reads it
//! for the session driver (§7: every parser boundary; the session road,
//! D-20261227-1526-4): one reply's parameters, a JSON object, holding one
//! event of the session -- a window mapped, placed or unmapped, a first
//! frame presented, a configure acknowledged, the focus, the lock, the
//! overview, the compositor idle --, every number in its range and every
//! word within its bound.
//!
//! What reads is written again and reads back as itself.
//!
//! Checksums: none.

use atomos_compositor_interface::observation::read;
use atomos_json::{Map, Value};

/// One run: read the input as one reply's parameters.
fn exercise(data: &[u8]) {
    let Ok(parameters) = atomos_json::from_slice::<Map<String, Value>>(data) else {
        return;
    };
    let Ok(event) = read(&parameters) else {
        return;
    };
    assert_eq!(read(&event.parameters()).as_ref(), Ok(&event));
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
