// SPDX-License-Identifier: Apache-2.0

//! An approval of the velocity brake as an executor reads it from
//! whoever hands it a version (decisions 0097 and 0098, §7: every parser
//! boundary): bytes the push hands over from the network, read before a
//! signature is checked over them. Whatever they are, the reader refuses them or reads an
//! approval of one statement at least, none twice, each naming its signer
//! and one act at least, no class twice, with a reason and one signature at
//! least -- never a crash -- and what it read, written out again, reads back
//! the same.
//!
//! Checksums: none.

use atomos_brake::approval::{LONGEST_REASON, read};

/// One run: read the approval, and hold what is read to what it says.
fn exercise(data: &[u8]) {
    if let Ok(signed) = read(data) {
        let approval = &signed.approval;
        assert!(!approval.statements.is_empty());
        assert!(!approval.because.is_empty() && approval.because.len() <= LONGEST_REASON);
        assert!(!signed.signatures.is_empty());
        for statement in &approval.statements {
            assert!(signed.covering(&statement.digest) == Some(statement));
            assert!(!statement.acts.is_empty());
            for (place, act) in statement.acts.iter().enumerate() {
                assert!(act.weight >= 1);
                assert!(
                    statement.acts[..place]
                        .iter()
                        .all(|other| other.class != act.class)
                );
            }
        }
        let again = read(signed.text().as_bytes());
        assert!(again.is_ok_and(|again| again.approval == *approval
            && again.signatures.len() == signed.signatures.len()
            && again.text() == signed.text()));
    }
}

/// Under AFL — `cargo afl build` sets this — the loop is AFL's.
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
        eprintln!("read_brake_approval: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
