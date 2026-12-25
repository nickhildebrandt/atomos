// SPDX-License-Identifier: Apache-2.0

//! ALSA's `/proc/asound/cards` as the hardware harness reads it (§7:
//! every parser boundary; decision 0263): each card's line and its long
//! name under it.
//!
//! What reads is written again as ALSA writes it, and reads back as
//! itself.
//!
//! Checksums: none.

/// One run: read the input, and hold what reads to what it says.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(cards) = atomos_hardware_harness::claims::sound::read(text) else {
        return;
    };
    let written: String = cards
        .iter()
        .map(|card| {
            format!(
                "{:2} [{:<15}]: {} - {}\n                      {}\n",
                card.number, card.id, card.driver, card.name, card.long_name
            )
        })
        .collect();
    let again = atomos_hardware_harness::claims::sound::read(&written).expect("written cards read");
    assert_eq!(again.len(), cards.len());
    for (card, back) in cards.iter().zip(&again) {
        assert_eq!(card.number, back.number);
        assert_eq!(card.long_name, back.long_name);
    }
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
        eprintln!("read_sound_cards: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
