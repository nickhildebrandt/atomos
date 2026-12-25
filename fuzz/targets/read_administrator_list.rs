// SPDX-License-Identifier: Apache-2.0

//! The project's administrators as the image carries them,
//! `/etc/atomos/administrators`, and the public half of its recovery key,
//! `/etc/atomos/recovery`, as the updater reads them to know whose
//! signature an update is accepted under (§7: every parser boundary;
//! decisions 0057, 0097). The build writes both from the project's file,
//! which is anyone's who commits to it; the input's first byte picks the
//! reader.
//!
//! A list read holds an administrator at least, each written again as
//! `administrators::line` writes it reading as the same administrator --
//! the one way of writing an entry, which an update's manifest declares
//! too; a recovery key written again reads as the same key. Its seeds
//! are a list of two with the header, one of nobody, a day that is no day,
//! a key that is no administrator's, and a recovery key without a comment
//! and one with a comment, which is refused: the image's line is the key
//! alone.
//!
//! Checksums: none.

use atomos_update::administrators::{line, read, recovery};

fn exercise(data: &[u8]) {
    let Some((&first, rest)) = data.split_first() else {
        return;
    };
    let Ok(text) = std::str::from_utf8(rest) else {
        return;
    };
    // Even: the list (`L`, the seeds say); odd: the recovery key (`K`).
    if first % 2 == 0 {
        let Ok(listed) = read(text) else {
            return;
        };
        assert!(!listed.is_empty(), "a list of nobody read");
        let written: String = listed
            .iter()
            .map(|administrator| format!("{}\n", line(administrator)))
            .collect();
        let again = read(&written).ok();
        assert_eq!(
            again.as_deref(),
            Some(listed.as_slice()),
            "an administrator written again who reads as another"
        );
    } else if let Ok(key) = recovery(text) {
        let again = recovery(&format!("{key}\n")).ok();
        assert_eq!(
            again.as_ref(),
            Some(&key),
            "a recovery key written again that reads as another"
        );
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
        eprintln!("read_administrator_list: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
