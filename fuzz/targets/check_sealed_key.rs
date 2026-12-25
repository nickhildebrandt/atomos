// SPDX-License-Identifier: Apache-2.0

//! The secrets a machine keeps sealed on its ESP -- the SSH host key, the
//! vault's passphrase in full or as atomos Setup staged it -- held by PID 1
//! to how atomos seals them before anything opens them (CONTRIBUTING.md 7:
//! every parser boundary; decisions 0065, 0258): the credential's base64
//! and its headers. The ESP is not signed, so whoever held the disk wrote
//! these bytes; each reading ends in the secret handed on or in a refusal
//! said -- never in a panic, which in PID 1 is a machine that stops before
//! it can say why.
//!
//! Checksums: none.

/// One run: the input split at its first nought into the ESP's file and
/// the image's PCR public key -- where it has none, the file alone, held to
/// an empty key -- checked as each secret's, its refusal said, and read as
/// base64 alone.
fn exercise(data: &[u8]) {
    let (file, key) = match data.iter().position(|byte| *byte == 0) {
        Some(at) => (&data[..at], &data[at + 1..]),
        None => (data, &data[..0]),
    };
    for kept in [
        &atomos_init::sealed_key::HOST_KEY,
        &atomos_init::sealed_key::VAULT,
    ] {
        if let Err(refusal) = atomos_init::sealed_key::check(file, key, kept) {
            let _ = refusal.to_string();
        }
    }
    let _ = atomos_init::sealed_key::base64(file);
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
        eprintln!("check_sealed_key: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
