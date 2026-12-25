// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-NET-11. Technique: property. Oracle: invariant.
//!
//! A frame a link's engine receives on its LLDP socket (IEEE 802.1AB-2016;
//! §7: every parser boundary; roadmap M21.6), read by
//! `atomos_network_manager::engine::lldp::read`.
//!
//! What reads holds to the standard's bounds: a key of two identifiers of
//! 1 to 255 octets, texts of 255 octets at most, every capability enabled
//! one the system has, management addresses of 1 to 31 octets and object
//! identifiers of 128 at most, no more of them than a frame holds; texts
//! with no control character but a tab or a line's end and no mark of
//! bidirectional text; and every identifier, address and error shown.

use atomos_network_manager::engine::lldp::{Heard, MOST_MANAGEMENT_ADDRESSES, read};

/// The marks of bidirectional text (Unicode Standard Annex #9: the explicit
/// directional formatting characters and the implicit marks ALM, LRM and
/// RLM).
const BIDIRECTIONAL_MARKS: [char; 12] = [
    '\u{061c}', '\u{200e}', '\u{200f}', '\u{202a}', '\u{202b}', '\u{202c}', '\u{202d}', '\u{202e}',
    '\u{2066}', '\u{2067}', '\u{2068}', '\u{2069}',
];

/// One run: the input as one frame.
fn exercise(data: &[u8]) {
    let frame = match read(data) {
        Ok(frame) => frame,
        Err(error) => {
            assert!(!error.to_string().is_empty());
            return;
        }
    };
    let msap = match &frame.heard {
        Heard::Present(neighbour) => &neighbour.msap,
        Heard::Leaving(msap) => msap,
    };
    assert!((1..=255).contains(&msap.chassis.value.len()));
    assert!((1..=255).contains(&msap.port.value.len()));
    assert!(!msap.to_string().is_empty());
    assert_eq!(frame.source[0] & 1, 0);
    // A neighbour leaving is its key alone.
    let Heard::Present(neighbour) = &frame.heard else {
        return;
    };
    for text in [
        &neighbour.port_description,
        &neighbour.system_name,
        &neighbour.system_description,
    ]
    .into_iter()
    .flatten()
    {
        assert!(text.len() <= 255);
        assert!(text.chars().all(|character| {
            !character.is_control() || matches!(character, '\t' | '\n' | '\r')
        }));
        assert!(!text.contains(BIDIRECTIONAL_MARKS));
    }
    if let Some(capabilities) = neighbour.capabilities {
        assert_eq!(capabilities.enabled & !capabilities.system, 0);
    }
    assert!(neighbour.management_addresses.len() <= MOST_MANAGEMENT_ADDRESSES);
    for address in &neighbour.management_addresses {
        assert!((1..=31).contains(&address.address.len()));
        assert!(address.object.len() <= 128);
        assert!(!address.to_string().is_empty());
    }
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
        eprintln!("read_lldp_frame: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
