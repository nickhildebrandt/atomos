// SPDX-License-Identifier: Apache-2.0

//! The quarantine of flaky tests, `ci/quarantine.tsv`, as the driver reads
//! it (`atomos-conformance`'s `quarantine`, decision 0259 §9): its header's
//! declaration, each row's keyed columns read into an entry, and the normal
//! form of a failure's cause. Whoever changes the checkout writes the list;
//! a failing test writes the panic's message. Whatever the input is, the
//! entries are read or each line that does not read is named, by a line of
//! the input, and never a panic; and the normal form of any text is its own,
//! as is a signature written of the input, its text up to the first NUL
//! the panic's site and the rest its message.
//!
//! Checksums: none.

use atomos_conformance::quarantine;

/// One run: the input read as the list, normalised, and signed.
fn exercise(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    if let Err(wrong) = quarantine::read(&text) {
        let lines = text.lines().count();
        for (line, why) in wrong {
            assert!(line <= lines, "line {line} of {lines}: {why}");
        }
    }
    let normal = quarantine::normalised(&text);
    assert_eq!(quarantine::normalised(&normal), normal);
    let (site, message) = text.split_once('\0').unwrap_or((&text, ""));
    assert!(quarantine::is_normal(&quarantine::signature(site, message)));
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
        eprintln!("read_quarantine_list: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
