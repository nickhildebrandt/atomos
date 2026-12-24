// SPDX-License-Identifier: Apache-2.0

//! A geolocation service's answer, as `atomos-location` reads it (§7:
//! every parser boundary; decision 0201): the Geolocation API's JSON --
//! beaconDB's and Google's alike -- a position and its accuracy, where it
//! came from, or the error the service refused with.
//!
//! What reads is a place on the Earth, its radius finite and not negative;
//! a refusal's message is printable and bounded, as the journal says it.
//!
//! Checksums: none.

use atomos_location::lookup::{Answer, Error, read};

/// The longest message of a refusal the journal is told, in characters.
const MESSAGE: usize = 160;

/// One run: read the input as one answer.
fn exercise(data: &[u8]) {
    match read(data) {
        Ok(Answer::Found { position, .. }) => {
            assert!((-90.0..=90.0).contains(&position.latitude()));
            assert!((-180.0..=180.0).contains(&position.longitude()));
            assert!(position.radius().is_finite() && position.radius() >= 0.0);
        }
        Err(Error::Refused { message, .. }) => {
            assert!(message.chars().count() <= MESSAGE);
            assert!(!message.chars().any(char::is_control));
        }
        Ok(Answer::NotFound) | Err(_) => {}
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
