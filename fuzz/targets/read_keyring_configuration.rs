// SPDX-License-Identifier: Apache-2.0

//! The keyring's configuration, `/etc/atomos/keyring.yaml`, as the keyring
//! reads it at its start (Q-266): read or refused, and what is read is what
//! its own writing reads back as.
//!
//! Checksums: none.

/// One run: the bytes as the input.
fn exercise(data: &[u8]) {
    use atomos_keyring::configuration::{Configuration, FILE};
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let file = std::path::Path::new(FILE);
    if let Ok(configuration) = Configuration::read(text, file) {
        assert_eq!(
            Configuration::read(&configuration.written(), file).ok(),
            Some(configuration)
        );
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
