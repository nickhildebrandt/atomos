// SPDX-License-Identifier: Apache-2.0

//! The resolved features, as `atomos-epoch` reads what cargo resolves into
//! the cache epochs (decision 0159's amendment of 2026-12-22;
//! CONTRIBUTING.md 7: every parser boundary -- a file the driver writes and
//! a person may edit by hand). What is checked, and nothing more:
//!
//! - the text, read as UTF-8 with what is not replaced, is read or refused
//!   without a panic, and the same each time;
//! - what is read, written again as `cargo xtask features` writes it, reads
//!   as the same: no root, no row and no inputs are lost or made up;
//! - each root is said once, with a row at least, and no field is empty.

use atomos_epoch::resolved::{self, Resolved};

/// The file written again as the driver writes it.
fn written(read: &Resolved) -> String {
    let mut text = format!("# written again\ninputs\t{:016x}\n", read.inputs);
    for (root, rows) in &read.roots {
        for (package, features) in rows {
            text.push_str(&format!("{root}\t{package}\t{features}\n"));
        }
    }
    text
}

/// One run.
fn exercise(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    let Ok(read) = resolved::read(&text) else {
        return;
    };
    assert_eq!(
        resolved::read(&text),
        Ok(read.clone()),
        "read twice, the same"
    );
    let again = written(&read);
    assert_eq!(
        resolved::read(&again),
        Ok(read.clone()),
        "written again as {again:?}, it reads the same"
    );
    for (at, (root, rows)) in read.roots.iter().enumerate() {
        assert!(
            read.roots[..at].iter().all(|(other, _)| other != root),
            "{root} said once"
        );
        assert!(!rows.is_empty(), "{root} has a row");
        for (package, features) in rows {
            assert!(
                !root.is_empty() && !package.is_empty() && !features.is_empty(),
                "{root}: {package:?} {features:?}"
            );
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
        eprintln!("read_resolved_features: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
