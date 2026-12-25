// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-RATES-5, REQ-RATES-6. Technique: fuzz. Oracle: invariant.
//! The ECB's reference rates as `atomos-exchange-rates` reads them (§7:
//! every parser boundary; decision 0369): its document, bounded, a GESMES
//! envelope around one dated cube, its date a day of the calendar, each
//! currency three capital letters given once, each rate a positive decimal.
//!
//! What reads is written again in the ECB's form and reads back as itself.
//!
//! Checksums: none.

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

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
