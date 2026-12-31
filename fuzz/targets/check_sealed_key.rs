// SPDX-License-Identifier: Apache-2.0

//! The SSH host key a machine keeps sealed on its ESP, held by PID 1 to how
//! atomos seals it before anything opens it (CONTRIBUTING.md 7: every
//! parser boundary; decision 0065): the credential's base64 and its
//! headers. The ESP is not signed, so whoever held the disk wrote these
//! bytes; each reading ends in the key handed on or in a refusal said --
//! never in a panic, which in PID 1 is a machine that stops before it can
//! say why. The vault's seal is no credential, and PID 1 reads none
//! (decision 0258 as amended 2026-12-23): `read_vault_seal` reads it. The
//! record beside the sealed key lies on the same unsigned ESP, and PID 1
//! reads it at every start that finds a sealed key, and leaves it as it
//! read it for the unit that says why a key did not open (roadmap M4.276):
//! the whole input read as one. Its seeds are credentials systemd 257
//! sealed every way it seals one (`atomos_testkit_oracles::credentials`), each
//! beside the key, and a record.
//!
//! Checksums: none.

/// One run: the input split at its first nought into the ESP's file and
/// the image's PCR public key -- where it has none, the file alone, held to
/// an empty key -- checked as the host key's, its refusal said, and read as
/// base64 alone; then the whole input read as the key's record, which a
/// record read is written back as byte for byte.
fn exercise(data: &[u8]) {
    use atomos_init::host_identity::Record;
    let (file, key) = match data.iter().position(|byte| *byte == 0) {
        Some(at) => (&data[..at], &data[at + 1..]),
        None => (data, &data[..0]),
    };
    if let Err(refusal) = atomos_init_interface::sealed_key::check(file, key) {
        let _ = refusal.to_string();
    }
    let _ = atomos_init_interface::sealed_key::base64(file);
    match Record::read(data) {
        Ok(record) => assert_eq!(
            record.to_text().as_bytes(),
            data,
            "a record read is not written back as it was"
        ),
        Err(malformed) => {
            let _ = malformed.to_string();
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
