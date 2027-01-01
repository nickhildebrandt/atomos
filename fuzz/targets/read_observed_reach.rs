// SPDX-License-Identifier: Apache-2.0

//! The record of observed reach (`crates/atomos-modules/data/observed-reach.tsv`,
//! roadmap M4.334), as the profiles' compiler and SELinux's generator read
//! it: whatever a trace or a hand wrote there is read or refused, and a row
//! read is one the record holds -- its line, written again, reads back as
//! the same row and as nothing else; and the reach kept by hand beside it
//! (`observed-reach-kept.tsv`), each row of which, read, says what a row of
//! the record holding it would.
//!
//! Checksums: none.

use atomos_modules::systemd::reach::{Row, Trace, kept, read};

/// One run: the input read, and each row read written and read again.
fn exercise(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    if let Ok(rows) = read(&text) {
        for row in rows {
            let line = row.line().unwrap_or_else(|unfit| {
                panic!(
                    "a row read is one the record cannot hold: {}",
                    atomos_error::said(&unfit)
                )
            });
            let again = read(&line).unwrap_or_else(|unread| {
                panic!(
                    "a row's own line does not read: {}",
                    atomos_error::said(&unread)
                )
            });
            assert_eq!(again, [row], "{line:?}");
        }
    }
    if let Ok(rows) = kept(&text) {
        for kept in rows {
            let row = Row {
                program: kept.program.clone(),
                access: kept.access,
                reached: kept.reached.clone(),
                trace: Trace::ComplainMode,
                machine: "kept".to_owned(),
            };
            assert!(kept.says(&row), "{kept:?}");
            let line = row.line().unwrap_or_else(|unfit| {
                panic!(
                    "a row kept by hand is one the record cannot hold: {}",
                    atomos_error::said(&unfit)
                )
            });
            assert_eq!(read(&line).ok(), Some(vec![row]), "{line:?}");
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
