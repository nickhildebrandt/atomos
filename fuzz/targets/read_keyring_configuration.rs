// SPDX-License-Identifier: Apache-2.0

//! The keyring's configuration, `/etc/atomos/keyring.yaml`, as the keyring
//! reads it at its start (Q-266): read or refused, and what is read is what
//! its own writing reads back as.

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
        eprintln!("read_keyring_configuration: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
