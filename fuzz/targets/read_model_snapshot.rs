// SPDX-License-Identifier: Apache-2.0

//! The model the Network Manager keeps across a restart of its own, as it
//! takes it up again (§7: every parser boundary; decision 0136): the JSON
//! a sealed memfd in systemd's descriptor store holds, its form, and every
//! object of the layers a restart admits -- leases, served leases,
//! enforcement -- held together, and what it retains of the persons'
//! profiles naming only profiles a directory keeps.
//!
//! What reads is written again and reads back as itself, and its layers
//! hold no more objects than the model.
//!
//! Checksums: none.

use atomos_network_manager::snapshot::{layers, read};

/// One run: read the input as a kept model.
fn exercise(data: &[u8]) {
    let Ok(kept) = read(data) else {
        return;
    };
    let Ok(admitted) = layers(&kept.model) else {
        panic!("a kept model read holds its layers together");
    };
    assert!(
        admitted.facts.leases.len()
            + admitted.facts.served.len()
            + admitted.enforcement.elements.len()
            <= kept.model.entries.len()
    );
    assert!(kept.profiles.holds_together());
    assert_eq!(read(&kept.json()).ok().as_ref(), Some(&kept));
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
        eprintln!("read_model_snapshot: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
