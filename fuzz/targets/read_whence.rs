// SPDX-License-Identifier: Apache-2.0

//! linux-firmware's `WHENCE`, as `atomos-kernel-firmware` reads it (roadmap
//! M24.15): the catalogue of a release the build fetches, whose every file,
//! link and licence decides what an image lays (CONTRIBUTING.md 7: every
//! parser boundary). What is checked, and nothing more:
//!
//! - the text, read as UTF-8 with what is not replaced, is read or refused
//!   without a panic, and the same each time;
//! - in a catalogue read, every entry has a licence;
//! - a selection for the modules its stanzas name, each asking for every
//!   path the catalogue holds, is the same each time and lays nothing the
//!   catalogue does not list: every file and every link is an entry of its
//!   own kind, and a free licence alone admits nothing a vendor's terms
//!   cover.
//!
//! Its seed is stanzas of release 20261124's own file: a file with its
//! source, two licences in one stanza, two SPDX lines for one file, links.

use std::collections::BTreeMap;

use atomos_kernel_firmware::selection::{Admitted, select};
use atomos_kernel_firmware::whence::{self, Kind};
use atomos_kernel_modules::Name;

/// One run.
fn exercise(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    let first = whence::read(&text);
    assert_eq!(
        first.as_ref().map_err(|error| error.to_string()).err(),
        whence::read(&text).map_err(|error| error.to_string()).err(),
        "read, or refused, the same each time"
    );
    let Ok(catalogue) = first else {
        return;
    };
    let paths: Vec<String> = catalogue
        .entries()
        .map(|(path, _)| path.to_owned())
        .collect();
    for (path, entry) in catalogue.entries() {
        assert!(catalogue.licence(entry).is_some(), "{path} is licensed");
    }
    let modules: BTreeMap<Name, Vec<String>> = text
        .lines()
        .filter_map(|line| line.strip_prefix("Driver:"))
        .filter_map(|driver| driver.split_whitespace().next())
        .map(|driver| (Name::new(driver), paths.clone()))
        .collect();
    for admitted in [Admitted::Free, Admitted::Proprietary] {
        let selection = select(&catalogue, &modules, admitted);
        assert_eq!(
            selection,
            select(&catalogue, &modules, admitted),
            "a function"
        );
        for file in &selection.files {
            assert!(
                matches!(
                    catalogue.entry(file).map(whence::Entry::kind),
                    Some(Kind::File)
                ),
                "{file} is a file of the catalogue"
            );
        }
        for link in selection.links.keys() {
            assert!(
                matches!(
                    catalogue.entry(link).map(whence::Entry::kind),
                    Some(Kind::Link { .. })
                ),
                "{link} is a link of the catalogue"
            );
        }
        if admitted == Admitted::Free {
            for file in &selection.files {
                let licence = catalogue
                    .entry(file)
                    .and_then(|entry| catalogue.licence(entry));
                assert!(
                    licence.is_some_and(whence::Licence::free),
                    "{file}: only a free licence is admitted"
                );
            }
        }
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
        eprintln!("read_whence: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
