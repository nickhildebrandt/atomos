// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-CI-23. Technique: property. Oracle: invariant.
//! A commit message as the commit stage judges it
//! (`atomos_conformance::commits`, CONTRIBUTING §9, the desktop's rulebook
//! R9.5): its subject, its invisible characters, its attribution, and its
//! `Languages-Dropped` trailers against an app's lists of languages before
//! and after. Anyone who pushes writes a message. Whatever it is, every
//! verdict says something, and a change that drops nothing is judged only
//! by what its trailers name.
//!
//! Checksums: none.

use atomos_conformance::commits::{ListChange, dropped, judged, languages};

/// One run: the input is the message, the trailers' answer and an app's
/// two lists, split at the first two NUL bytes.
fn exercise(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    let mut parts = text.splitn(3, '\0');
    let message = parts.next().unwrap_or_default();
    let before = languages(parts.next().unwrap_or_default());
    let after = languages(parts.next().unwrap_or_default());
    for verdict in judged(message) {
        assert!(!verdict.finding.is_empty(), "{verdict:?}");
    }
    for list in [&before, &after] {
        assert!(list.windows(2).all(|pair| pair[0] < pair[1]), "{list:?}");
    }
    let change = ListChange {
        path: "crates/atomos-alpha/po/LINGUAS".to_owned(),
        app: "atomos-alpha".to_owned(),
        app_remains: true,
        before: before.clone(),
        after: after.clone(),
    };
    for verdict in dropped(&[change], message) {
        assert!(!verdict.finding.is_empty(), "{verdict:?}");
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
        eprintln!("judge_commit_message: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
