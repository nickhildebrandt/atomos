// SPDX-License-Identifier: Apache-2.0

//! The SSH host key a machine keeps sealed on its ESP, held by PID 1 to how
//! atomos seals it before anything opens it (CONTRIBUTING.md 7: every
//! parser boundary; decision 0065): the credential's base64 and its
//! headers. The ESP is not signed, so whoever held the disk wrote these
//! bytes; each reading ends in the key handed on or in a refusal said --
//! never in a panic, which in PID 1 is a machine that stops before it can
//! say why. The vault's seal is no credential, and PID 1 reads none
//! (decision 0258 as amended 2026-12-23): `read_vault_seal` reads it.

/// One run: the input split at its first nought into the ESP's file and
/// the image's PCR public key -- where it has none, the file alone, held to
/// an empty key -- checked as the host key's, its refusal said, and read as
/// base64 alone.
fn exercise(data: &[u8]) {
    let (file, key) = match data.iter().position(|byte| *byte == 0) {
        Some(at) => (&data[..at], &data[at + 1..]),
        None => (data, &data[..0]),
    };
    if let Err(refusal) = atomos_init::sealed_key::check(file, key) {
        let _ = refusal.to_string();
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
