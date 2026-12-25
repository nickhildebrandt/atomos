// SPDX-License-Identifier: GPL-3.0-or-later

//! The places of a person's windows as the compositor reads them at its
//! start, from the file it keeps them in (§7: every parser boundary;
//! decision 0361): any bytes read or refused, never a panic; a record read
//! holds no more identities than its bound, and is written as bytes that
//! read as a record written as those very bytes again.

use atomos_compositor::restoration::{MOST_IDENTITIES, Record};

/// One run.
fn exercise(data: &[u8]) {
    let Ok(record) = Record::read(data) else {
        return;
    };
    assert!(record.len() <= MOST_IDENTITIES, "{} identities", record.len());
    let written = record.write();
    let again = Record::read(&written).expect("a record written reads");
    assert_eq!(again.write(), written, "written again otherwise");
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
        eprintln!("read_window_layouts: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
