// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-RATES-5, REQ-RATES-6. Technique: fuzz. Oracle: invariant.
//! The ECB's reference rates as `atomos-exchange-rates` reads them (§7:
//! every parser boundary; decision 0369): its document, bounded, a GESMES
//! envelope around one dated cube, its date a day of the calendar, each
//! currency three capital letters given once, each rate a positive decimal.
//!
//! What reads is written again in the ECB's form and reads back as itself.

use atomos_exchange_rates::rates::{EUROFXREF, GESMES, MOST, read};

/// One run: read the input as the ECB's document.
fn exercise(data: &[u8]) {
    let Ok(rates) = read(data) else {
        return;
    };
    assert!(!rates.rates.is_empty() && rates.rates.len() <= MOST);
    let cubes: Vec<String> = rates
        .rates
        .iter()
        .map(|(currency, rate)| format!("<Cube currency='{currency}' rate='{rate}'/>"))
        .collect();
    let written = format!(
        "<gesmes:Envelope xmlns:gesmes=\"{GESMES}\" xmlns=\"{EUROFXREF}\"><Cube><Cube \
         time='{}'>{}</Cube></Cube></gesmes:Envelope>",
        rates.date,
        cubes.concat()
    );
    assert_eq!(read(written.as_bytes()).ok().as_ref(), Some(&rates));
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
        eprintln!("read_reference_rates: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
