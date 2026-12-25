// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-BACKUP-6, REQ-BACKUP-7. Technique: syntax. Oracle: relation.
//!
//! Verifies: REQ-BACKUP-183 besides.
//!
//! The backup's list (Q-454), as an endpoint answers `list`: a machine's,
//! which the hub's pull reads, the hub's, which a machine's fetch reads, or
//! a replicated volume's holder's, which a copy's pull and the hub's read
//! (decision 0127) -- the first byte says whose: `C` the holder's of the
//! volume `forgejo`, else its parity, odd a machine's (`M`) and even the
//! hub's (`H`) (section 7: every parser boundary). Read or refused, never a
//! panic; a list read written again as the very text it was read from, and
//! read back as itself, each line as its own line; a bookmark only in a
//! machine's or a holder's, a volume's line only in its holder's, and a
//! holder's list read as its chain or refused as contradicting itself.

use atomos_config::schema::backup::{List, Listed, Sender};

/// One run: the rest of the input read as the list the first byte's sender
/// answers.
fn exercise(data: &[u8]) {
    let Some((&first, rest)) = data.split_first() else {
        return;
    };
    let sender = match first {
        b'C' => Sender::Holder("forgejo".parse().expect("a volume")),
        odd if odd % 2 == 1 => Sender::Machine,
        _ => Sender::Hub,
    };
    let text = String::from_utf8_lossy(rest);
    match List::read(&text, &sender) {
        Ok(list) => {
            let written = list.text();
            assert_eq!(written, text, "a list is written as it was read");
            for listed in &list.entries {
                assert_eq!(Listed::read(&listed.line()).as_ref(), Ok(listed));
                match sender {
                    Sender::Machine => assert!(matches!(
                        listed,
                        Listed::Snapshot { .. } | Listed::Bookmark { .. }
                    )),
                    Sender::Hub => assert!(matches!(listed, Listed::Snapshot { .. })),
                    Sender::Holder(_) => assert!(matches!(
                        listed,
                        Listed::VolumeSnapshot { .. } | Listed::VolumeBookmark { .. }
                    )),
                }
            }
            if let Ok(chain) = list.chain() {
                assert!(chain.windows(2).all(|pair| pair[0] < pair[1]));
            }
            assert_eq!(List::read(&written, &sender), Ok(list));
        }
        Err(refusal) => assert!(!refusal.to_string().is_empty()),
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
        eprintln!("read_backup_list: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
