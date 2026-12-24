// SPDX-License-Identifier: Apache-2.0

//! A subject and its details as a caller of the authority sends them in
//! `CheckAuthorization` (decision 0297 point 4): a `(sa{sv})` and an
//! `a{ss}` in D-Bus's marshalling, little-endian, from anyone on the
//! system bus. What reads names its process so that the kernel can be
//! asked, and details within their bounds.

use atomos_authority_model::subject::{self, Claim, DETAILS, KEY, TOTAL, VALUE};
use atomos_dbus::marshalling::{Endianness, decode};
use atomos_dbus::signature::Signature;

/// One run: decode the input as a subject and details, and read both.
fn exercise(data: &[u8]) {
    let Ok(signature) = Signature::read("(sa{sv})a{ss}") else {
        return;
    };
    let Ok(values) = decode(data, signature.types(), Endianness::Little, 4) else {
        return;
    };
    if let Ok(claim) = subject::read(&values[0]) {
        match claim {
            Claim::Pidfd(index) => assert!(index < 4),
            Claim::Started { pid, start } => assert!(pid > 0 && start > 0),
            Claim::BusName(name) => assert!(name.starts_with(':')),
        }
    }
    if let Ok(details) = subject::details(&values[1]) {
        assert!(details.len() <= DETAILS);
        assert!(
            details
                .iter()
                .all(|(key, value)| key.len() <= KEY && value.len() <= VALUE)
        );
        assert!(
            details
                .iter()
                .map(|(key, value)| key.len() + value.len())
                .sum::<usize>()
                <= TOTAL
        );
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
        eprintln!("read_authority_subject: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
