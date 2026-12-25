// SPDX-License-Identifier: Apache-2.0

//! What the observer of isolation reads as it starts (roadmap M5.74): its
//! settings, which the build wrote into `/etc/atomos/isolation` -- the
//! networks kept apart this machine is a client of, and their provider's
//! addresses, with the hardware addresses it answers with where the project
//! names them. Any text is read or refused at a line; what is read names at
//! least one network, each once with at least one address, each a name an
//! interface can have, and written back it reads as itself.

use atomos_node::isolation::settings::{Settings, interface_name};

/// One run: the bytes as text, read as the settings.
fn exercise(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    match Settings::read(&text) {
        Ok(settings) => {
            assert!(!settings.networks.is_empty());
            for (at, kept) in settings.networks.iter().enumerate() {
                assert!(interface_name(&kept.network));
                assert!(!kept.providers.is_empty());
                assert!(
                    settings.networks[..at]
                        .iter()
                        .all(|before| before.network != kept.network)
                );
            }
            assert_eq!(Settings::read(&settings.written()), Ok(settings.clone()));
        }
        Err(malformed) => {
            let _ = malformed.to_string();
        }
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
        eprintln!("read_isolation_settings: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
