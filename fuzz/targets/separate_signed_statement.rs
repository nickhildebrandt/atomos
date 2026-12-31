// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-SIGN-215. Technique: fuzz. Oracle: invariant.
//! A signed statement of the one form held apart from its signatures, as
//! the writer holds an update's manifest apart before it checks a
//! signature (decisions 0067 and 0349, §7: every parser boundary;
//! REQ-SIGN-215): any bytes, the statement's lines unread, the signatures
//! after the first line that begins one read, the form's bounds held before
//! any is checked. Whatever the bytes are, the split refuses them or holds
//! them apart -- never a crash; what it holds apart is at most the form's
//! length and one to its count of signatures, the statement is the bytes
//! before the signatures, no line of it begins one, and the signatures are
//! the rest written in their one way, held apart from nothing the same. The bytes come from whoever hands the
//! machine a version -- the administrator's `atomos publish`, or whoever
//! stands between it and the machine (decisions 0067, 0098).
//!
//! Checksums: none: the split checks no signature, which the verifier does
//! after it (`read_update_manifest` applies it).

use atomos_statement::{LONGEST, SIGNATURES, separated};
use atomos_vault::administrator::MARK;

/// One run: the bytes held apart from their signatures.
fn exercise(data: &[u8]) {
    let Ok(apart) = separated(data) else {
        return;
    };
    assert!(data.len() <= LONGEST);
    assert!((1..=SIGNATURES).contains(&apart.signatures.len()));
    let mark = MARK.as_bytes();
    assert!(
        !apart.statement.starts_with(mark)
            && !apart
                .statement
                .windows(mark.len() + 1)
                .any(|window| window.first() == Some(&b'\n') && window.ends_with(mark))
    );
    // The rest is the signatures in their one writing; written out again,
    // after no statement, they are held apart the same.
    let again: String = apart.signatures.iter().map(ToString::to_string).collect();
    assert_eq!([apart.statement, again.as_bytes()].concat(), data);
    let read = separated(again.as_bytes());
    assert!(read.is_ok_and(|read| {
        read.statement.is_empty() && read.signatures.len() == apart.signatures.len()
    }));
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
