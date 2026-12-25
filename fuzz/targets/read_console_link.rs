// SPDX-License-Identifier: GPL-3.0-or-later

//! A link in the Console's terminal -- one a program marks (OSC 8), or
//! text one of upstream's five patterns found -- read by
//! `atomos-console-model` before Ctrl and a click open it (§7: every parser
//! boundary). The first byte chooses the pattern, or none for a marked
//! link; the rest is the link's text. A link read opens a file of this
//! machine by its absolute path, or an address with its scheme -- a
//! marked one's a scheme a pattern finds -- never one with white space or
//! a control in it.

use atomos_console_model::link::{self, Link};
use atomos_console_model::location::Location;

/// One run: the text read as the chosen pattern's, in a shell whose
/// directory is the person's home, and the link held to what may be opened.
fn exercise(data: &[u8]) {
    let Some((&choice, rest)) = data.split_first() else {
        return;
    };
    let Ok(text) = std::str::from_utf8(rest) else {
        return;
    };
    let flavour = link::PATTERNS
        .get(usize::from(choice))
        .map(|(_, flavour)| *flavour);
    let directory = Location::read("file:///home/person/project").ok();
    match Link::read(text, flavour, directory.as_ref(), "machine") {
        Ok(Link::File(path)) => {
            assert!(path.is_absolute(), "{path:?}");
            let address = Link::File(path).address().expect("an absolute path");
            assert!(address.starts_with("file:///"), "{address}");
        }
        Ok(Link::Address(address)) => {
            assert!(!address.is_empty());
            assert!(
                !address
                    .chars()
                    .any(|character| character.is_whitespace() || character.is_control()),
                "{address:?}"
            );
            assert!(address.contains(':'), "{address:?} has no scheme");
            if flavour.is_none() {
                assert!(
                    link::SCHEMES
                        .iter()
                        .any(|scheme| address.starts_with(scheme)),
                    "{address:?} is of a scheme no pattern finds"
                );
            }
        }
        Err(_) => {}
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
        eprintln!("read_console_link: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
