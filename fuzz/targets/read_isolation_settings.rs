// SPDX-License-Identifier: Apache-2.0

//! What the observer of isolation reads as it starts (roadmap M5.74): its
//! settings, which the build wrote into `/etc/atomos/isolation` -- the
//! networks kept apart this machine is a client of, and their provider's
//! addresses, with the hardware addresses it answers with where the project
//! names them. Any text is read or refused at a line; what is read names at
//! least one network, each once with at least one address, each a name the
//! one reader of a network card's name reads as itself, and written back
//! it reads as itself.
//!
//! Checksums: none.

use atomos_interface_name::InterfaceName;
use atomos_node::isolation::settings::Settings;

/// One run: the bytes as text, read as the settings.
fn exercise(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    match Settings::read(&text) {
        Ok(settings) => {
            assert!(!settings.networks.is_empty());
            for (at, kept) in settings.networks.iter().enumerate() {
                assert_eq!(
                    InterfaceName::read(kept.network.as_bytes()).as_ref(),
                    Ok(&kept.network)
                );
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

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
