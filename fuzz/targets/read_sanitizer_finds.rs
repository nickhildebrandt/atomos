// SPDX-License-Identifier: Apache-2.0

//! What the sanitizers' runs leave for the router's import (decision 0259
//! §10, decision 0059), the first byte picking the reader: the results'
//! record of the runs, `sanitizers.tsv`, and the finds' table -- a run's
//! own `finds.tsv` and the repository's `ci/sanitizer-finds.tsv`, one
//! form -- and the list of the finds' regression tests,
//! `ci/sanitizer-regressions.tsv`. Whatever the rest is, it is refused by
//! its line, or read: each run's line reads as itself, the table's rows,
//! written, read as the same rows, and each regression's test names its
//! file and function again.
//!
//! Checksums: none.

use atomos_ci::continuous::sanitizer_record;
use atomos_ci::continuous::tables::{regressions, sanitizers};

/// One run: read the input as what its first byte picks, and what was
/// read written and read back.
fn exercise(data: &[u8]) {
    let Some((pick, rest)) = data.split_first() else {
        return;
    };
    let text = String::from_utf8_lossy(rest);
    if pick % 3 == 2 {
        if let Ok(held) = sanitizers::read_regressions(&text) {
            for row in &held {
                assert_eq!(
                    regressions::test_of(&row.test()),
                    Some((row.file.as_str(), row.function.as_str()))
                );
            }
        }
    } else if pick % 3 == 0 {
        if let Ok(runs) = sanitizer_record::read(&text) {
            let written: String = runs.iter().map(sanitizer_record::Recorded::line).collect();
            assert_eq!(
                sanitizer_record::read(&written).expect("written reads"),
                runs
            );
        }
    } else if let Ok(mut rows) = sanitizers::read(&text) {
        let again = sanitizers::read(&sanitizers::write(&rows).expect("what reads is written"))
            .expect("written reads");
        rows.sort();
        assert_eq!(again, rows);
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
        eprintln!("read_sanitizer_finds: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
