// SPDX-License-Identifier: Apache-2.0

//! An event of the kernel's radio switches (`/dev/rfkill`; §7: every parser
//! boundary; roadmap M21.12), read by
//! `atomos_network_manager::wifi::rfkill::read`, and what the switches say
//! together once it is taken in.
//!
//! What reads is of the kernel's length, and a kind of radio a switch holds
//! hard is a kind the machine has.
//!
//! Checksums: none.

use atomos_network_manager::wifi::rfkill::{EVENT, Kind, LONGEST_EVENT, Radios, read};

/// One run: the input's events, each of the kernel's longest length, taken
/// in turn.
fn exercise(data: &[u8]) {
    let mut radios = Radios::default();
    for piece in data.chunks(LONGEST_EVENT) {
        let Ok(event) = read(piece) else {
            continue;
        };
        assert!(piece.len() == EVENT || piece.len() == LONGEST_EVENT);
        radios.heard(&event);
        if radios.hard_blocked(event.kind) {
            assert!(radios.blocked(event.kind).is_some());
        }
    }
    let _ = radios.blocked(Kind::Wlan);
}

/// Under AFL -- `cargo afl build` sets this -- the loop is AFL's.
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
        eprintln!("read_rfkill_event: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
