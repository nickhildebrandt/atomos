// SPDX-License-Identifier: Apache-2.0

//! The list of the tests of what is on its way out, `ci/obsolete.tsv`, as
//! its one reader types it (`atomos_conformance::obsolete::read`, CONTRIBUTING
//! §9): its header, and each row's kind, exact name, decision, debt and
//! grant. Whoever changes the checkout writes it. Whatever it is,
//! the reader answers with rows or with the lines that do not read, never
//! stops, and a row it reads says its name again as it was written.
//!
//! Checksums: none.

use atomos_conformance::obsolete::read;

/// One run: the input read as the list, and every row read checked.
fn exercise(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    match read(&text) {
        Ok(entries) => {
            for entry in entries {
                let line = text
                    .lines()
                    .nth(entry.line - 1)
                    .unwrap_or_else(|| panic!("line {} is past the list", entry.line));
                let name = entry.subject.to_string();
                assert!(
                    line.split('\t').nth(1) == Some(name.as_str()),
                    "line {} names {name} otherwise: {line}",
                    entry.line
                );
            }
        }
        Err(wrong) => assert!(!wrong.is_empty(), "refused without a line"),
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
        eprintln!("read_obsolete_list: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
