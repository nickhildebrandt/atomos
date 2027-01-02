// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-BACKUP-6, REQ-BACKUP-7. Technique: syntax. Oracle: relation.
//!
//! Verifies: REQ-BACKUP-183 besides.
//!
//! The backup's list (Q-454), as an endpoint answers `list`: a machine's,
//! which the hub's pull reads, the hub's, which a machine's fetch reads, or
//! a replicated volume's home's, which a copy's pull and the hub's read
//! (decision 0127) -- the first byte says whose: `C` the home's of the
//! volume `forgejo`, else its parity, odd a machine's (`M`) and even the
//! hub's (`H`) (section 7: every parser boundary). Read or refused, never a
//! panic; a list read written again as the very text it was read from, and
//! read back as itself, each line as its own line; a bookmark only in a
//! machine's or a home's, a snapshot and a deposit of the machine's key
//! in a machine's or the hub's, a volume's line only in its home's, and a
//! home's list read as its chain or refused as contradicting itself. Its
//! seeds are a machine's list with a real SSHSIG, the hub's, an empty one,
//! a bookmark from the hub, one cut short, a home's, and a home's
//! snapshot without its generation. The endpoint at the other end -- a
//! machine for the hub, the hub for a machine -- may be compromised.
//!
//! Checksums: none.

use atomos_backup_endpoint_interface::{List, Listed, Sender};

/// One run: the rest of the input read as the list the first byte's sender
/// answers.
fn exercise(data: &[u8]) {
    let Some((&first, rest)) = data.split_first() else {
        return;
    };
    let sender = match first {
        b'C' => Sender::Home("forgejo".parse().expect("a volume")),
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
                        Listed::Snapshot { .. } | Listed::Bookmark { .. } | Listed::Deposit { .. }
                    )),
                    Sender::Hub => assert!(matches!(
                        listed,
                        Listed::Snapshot { .. } | Listed::Deposit { .. }
                    )),
                    Sender::Home(_) => assert!(matches!(
                        listed,
                        Listed::VolumeSnapshot { .. } | Listed::VolumeBookmark { .. }
                    )),
                }
            }
            if let Ok(chain) = list.chain() {
                assert!(chain.windows(2).all(|pair| {
                    pair[0].place() < pair[1].place()
                        && pair[0].generation() <= pair[1].generation()
                }));
            }
            assert_eq!(List::read(&written, &sender), Ok(list));
        }
        Err(refusal) => assert!(!refusal.to_string().is_empty()),
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
