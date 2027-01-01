// SPDX-License-Identifier: Apache-2.0

//! The tables the router's finds are returned in (decision 0059):
//! `ci/mutants-survived.tsv`, `ci/fuzz-crashes.tsv`,
//! `ci/continuous-jobs.tsv`, `ci/fuzz-regressions.tsv`,
//! `ci/mutation-scores.tsv` and `ci/mutation-module-scores.tsv`, as `cargo
//! xtask continuous import` reads them before it writes all but the fourth
//! again; the two tables of scores share the fifth byte. Whoever changes the checkout writes them; the last,
//! whoever writes a regression's unit test. The input's first byte picks
//! the table; whatever the rest is, it is refused by its line, or its
//! rows, written as the table, read as the same rows.
//!
//! Checksums: none.

use atomos_ci::continuous::tables::{crashes, jobs, modules, regressions, scores, survivors};

/// One run: read the input as the table its first byte picks, and its rows
/// written read back.
fn exercise(data: &[u8]) {
    let Some((pick, rest)) = data.split_first() else {
        return;
    };
    let text = String::from_utf8_lossy(rest);
    match pick % 5 {
        0 => {
            if let Ok(mut rows) = survivors::read(&text) {
                let again =
                    survivors::read(&survivors::write(&rows).expect("what reads is written"))
                        .expect("written reads");
                rows.sort();
                assert_eq!(again, rows);
            }
        }
        1 => {
            if let Ok(mut rows) = crashes::read(&text) {
                let again = crashes::read(&crashes::write(&rows).expect("what reads is written"))
                    .expect("written reads");
                rows.sort();
                assert_eq!(again, rows);
            }
        }
        4 => {
            if let Ok(mut rows) = scores::read(&text) {
                let again = scores::read(&scores::write(&rows).expect("what reads is written"))
                    .expect("written reads");
                rows.sort();
                assert_eq!(again, rows);
            }
            if let Ok(mut rows) = modules::read(&text) {
                let again = modules::read(&modules::write(&rows).expect("what reads is written"))
                    .expect("written reads");
                rows.sort();
                assert_eq!(again, rows);
            }
        }
        3 => {
            if let Ok(rows) = regressions::read(&text) {
                let written: String = rows
                    .iter()
                    .map(|row| row.line().expect("what reads is written"))
                    .collect();
                assert_eq!(regressions::read(&written).expect("written reads"), rows);
            }
        }
        _ => {
            if let Ok(mut rows) = jobs::read(&text) {
                let again = jobs::read(&jobs::write(&rows).expect("what reads is written"))
                    .expect("written reads");
                rows.sort_by_key(|state| state.job);
                assert_eq!(again, rows);
            }
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
