// SPDX-License-Identifier: Apache-2.0

//! What the observer of overlaps reads as it starts (attack-r7-1): its
//! settings, which the build wrote into `/etc/atomos/overlap` -- the ways
//! out a lease numbers and every prefix each tunnel of the project carries.
//! Any text is read or refused at a line; what is read names at least one
//! way out and one prefix carried, each once, each name one the one reader
//! of a network card's name reads as itself and each prefix its network's,
//! and written back it reads as itself.
//!
//! Its seeds are one way out with one prefix, two ways out with two
//! tunnels' prefixes, and a file refused for a carriage return, a way out
//! said twice and a prefix that is not its network's.
//!
//! Checksums: none.

use atomos_interface_name::InterfaceName;
use atomos_node::overlap::settings::Settings;

/// One run: the bytes as text, read as the settings.
fn exercise(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    match Settings::read(&text) {
        Ok(settings) => {
            assert!(!settings.ways.is_empty() && !settings.carried.is_empty());
            for (at, way) in settings.ways.iter().enumerate() {
                assert_eq!(InterfaceName::read(way.as_bytes()).as_ref(), Ok(way));
                assert!(!settings.ways[..at].contains(way));
            }
            for (at, carried) in settings.carried.iter().enumerate() {
                assert_eq!(
                    InterfaceName::read(carried.0.as_bytes()).as_ref(),
                    Ok(&carried.0)
                );
                assert_eq!(carried.1, carried.1.network());
                assert!(!settings.carried[..at].contains(carried));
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
