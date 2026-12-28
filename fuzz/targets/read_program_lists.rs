// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-PROGDATA-2, REQ-PROGDATA-3. Technique: fuzz. Oracle: invariant.
//! What `atomos-feeds data` reads of a program's list as its publisher or
//! the project's router serves it (§7: every parser boundary, decision
//! 0428): the header's `Expires` line, and the list itself as the checks
//! every list is held to read it before any step does.
//!
//! The first byte says which. An `Expires` that reads is a period of one
//! hour to 999 days, and the interval it gives is within the hour and the
//! week. A list is counted as each kind's, and a list the checks take
//! lists as many entries as it is counted to, at least one, and within its
//! row's bounds.
//!
//! Checksums: none.

use atomos_feeds::data::catalogue::{self, Program};
use atomos_feeds::data::{expires, step};

/// One run: read the rest as what the first byte says it is.
fn exercise(data: &[u8]) {
    let Some((&which, rest)) = data.split_first() else {
        return;
    };
    let Ok(text) = std::str::from_utf8(rest) else {
        return;
    };
    match which % 2 {
        0 => {
            if let Ok(said) = expires::read(text) {
                if let Some(seconds) = said {
                    assert!((3600..=999 * 24 * 3600).contains(&seconds), "{seconds}");
                }
                let interval = expires::interval(said, 0);
                assert!((expires::SOONEST..=expires::LATEST).contains(&interval));
            }
        }
        _ => {
            for word in ["easylist", "phishing-database"] {
                let Some(row) = catalogue::row(Program::Web, word) else {
                    continue;
                };
                let counted = step::entries(row.kind, text);
                assert!(counted <= text.lines().count());
                if let Ok(entries) = step::checked(row, text, None) {
                    assert_eq!(entries, counted);
                    assert!(entries > 0 && entries <= row.bounds().most);
                }
            }
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
