// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-CI-6095. Technique: property. Oracle: invariant.
//!
//! The record of each release's sizes a build machine keeps beside its
//! runs' times, as the `package` stage's job of the programs a release
//! ships reads it to hold each program to the last release
//! (`atomos_ci::hardening::sizes`): whatever the bytes, the record is read
//! or the line out of its form is named; a record read is written as text
//! that reads as the same record, and the last release it holds against
//! any tree is a tree of it, never that tree, with each program's newest
//! size of it.

use atomos_ci::hardening::sizes::{Recorded, last_release, read};

/// One run: the input as the record.
fn exercise(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    match read(&text) {
        Ok(record) => {
            let written: String = record.iter().map(Recorded::line).collect();
            assert_eq!(read(&written), Ok(record.clone()));
            for judged in record.iter().map(|line| line.tree.as_str()).chain(["-"]) {
                if let Some((tree, sizes)) = last_release(&record, judged) {
                    assert_ne!(tree, judged);
                    for (program, bytes) in &sizes {
                        let newest = record
                            .iter()
                            .rev()
                            .find(|line| line.tree == tree && &line.program == program)
                            .map(|line| line.bytes);
                        assert_eq!(newest, Some(*bytes));
                    }
                }
            }
        }
        Err(error) => {
            assert!(error.line >= 1 && error.line <= text.lines().count());
            let _ = error.to_string();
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
        eprintln!("read_size_record: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
