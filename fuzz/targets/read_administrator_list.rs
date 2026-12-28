// SPDX-License-Identifier: Apache-2.0

//! The project's administrators as the image carries them,
//! `/etc/atomos/administrators`, and the public half of its recovery key,
//! `/etc/atomos/recovery`, as the updater reads them to know whose
//! signature an update is accepted under (§7: every parser boundary;
//! decisions 0057, 0097). The build writes both from the project's file,
//! which is anyone's who commits to it; the input's first byte picks the
//! reader.
//!
//! A list read holds an administrator at least, and is written again by
//! its one writer, `administrators::written` -- each administrator as
//! `Administrator`'s `Display` writes them, the one way of writing an
//! entry, which an update's manifest declares too, held to this reader --
//! which refuses none of it, reads as the same administrators, and is the
//! text the reader took, header and blank lines aside; a list refused is
//! refused at a line the text has. A recovery key written again reads as
//! the same key. Its seeds are a list of two with the header, one of
//! nobody, a day that is no day, a key that is no administrator's, a name
//! twice, a name that is no name of the project's, a key that expires
//! before the day it was made, and a recovery key without a comment and
//! one with a comment, which is refused: the image's line is the key
//! alone.
//!
//! Checksums: none.

use atomos_update::administrators::{Error, read, recovery, written};

fn exercise(data: &[u8]) {
    let Some((&first, rest)) = data.split_first() else {
        return;
    };
    let Ok(text) = std::str::from_utf8(rest) else {
        return;
    };
    // Even: the list (`L`, the seeds say); odd: the recovery key (`K`).
    if first % 2 == 0 {
        let listed = match read(text) {
            Ok(listed) => listed,
            Err(Error::Line { line, .. }) => {
                assert!(
                    (1..=text.split('\n').count()).contains(&line),
                    "a line refused that the text does not have: {line}"
                );
                return;
            }
            Err(_) => return,
        };
        assert!(!listed.is_empty(), "a list of nobody read");
        let written = written(&listed).expect("a list read is written");
        let taken: String = text
            .split('\n')
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .map(|line| format!("{line}\n"))
            .collect();
        assert_eq!(
            written, taken,
            "a line read that its writer writes otherwise"
        );
        let again = read(&written).ok();
        assert_eq!(
            again.as_deref(),
            Some(listed.as_slice()),
            "an administrator read who is refused or reads as another written again"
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

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
