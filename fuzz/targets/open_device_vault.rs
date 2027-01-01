// SPDX-License-Identifier: Apache-2.0

//! A device vault's file as the keyring opens it (§7: every parser
//! boundary; decision 0019 as amended 2026-12-31, REQ-VAULT-363), through
//! `atomos_vault::DeviceVault::open` under one fixed key, the keyring's own
//! path: its first line, its master key sealed, the count its anchor in the
//! TPM was asked to reach, each entry's name and sealed value, the seal --
//! every line taken apart before any key is tried. It lies on the machine's
//! pool, and whoever held the disk wrote it. The key is one vault's, made
//! once a process; no input the fuzzer makes is sealed under it, so each
//! reading ends in the file refused: damaged, a name no vault holds, or
//! not opened by the key.
//!
//! Verifies: REQ-VAULT-363. Technique: fuzz, property. Oracle: relation.
//!
//! Checksums: none: its seal is an AEAD's tag under the device vault's own
//! key, a code under a key, no checksum.

use atomos_cryptography::password::Cost;
use atomos_secret::SecretBox;
use atomos_vault::{DeviceVault, Error, Vault};

/// The vault whose device vault key opens every input: made once a
/// process, at the floor's cost.
fn prepare() -> Vault {
    Vault::create(&SecretBox::new(Box::from("a fuzzed machine")), Cost::FLOOR)
        .expect("a vault made")
}

/// One run: the bytes as a device vault's text, opened with `vault`'s key.
fn exercise(vault: &Vault, data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let key = vault.device_vault_key().expect("a device vault key");
    match DeviceVault::open(text, key) {
        Ok(opened) => {
            let names: Vec<&str> = opened.names().collect();
            assert!(
                names.windows(2).all(|pair| pair[0] < pair[1]),
                "names in order, each once"
            );
            let third = text.lines().nth(2).expect("a third line");
            assert_eq!(third, format!("anchored {}", opened.anchored()));
        }
        Err(Error::Damaged { .. } | Error::Name { .. } | Error::Foreign | Error::Unsealed) => {}
        Err(other) => panic!("a device vault refused as no reader refuses one: {other}"),
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run_with(prepare, exercise);
}
