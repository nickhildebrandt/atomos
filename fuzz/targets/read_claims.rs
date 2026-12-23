// SPDX-License-Identifier: Apache-2.0

//! The claims file the build lays into an image, read as the test daemon and
//! `atomos test` read it (§7: every parser boundary): each line a claim or an
//! error that names its line, never a panic; each claim written back as the
//! build writes it and read again as itself.

use atomos_test_world::claim;

/// One run: the bytes read as a claims file, each claim written back and read
/// again as itself, and as many claims and errors as lines that hold anything.
fn exercise(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    let (claims, unreadable) = claim::read(&text);
    let holding = text.split('\n').filter(|line| !line.trim().is_empty());
    assert_eq!(claims.len() + unreadable.len(), holding.count());
    for read in claims {
        let line = claim::written(&read.id, read.level, &read.origin, &read.check);
        let (again, none) = claim::read(&line);
        assert!(none.is_empty(), "{line:?}: {none:?}");
        assert_eq!(again, [read]);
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
        eprintln!("read_claims: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
