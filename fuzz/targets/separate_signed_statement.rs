// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-SIGN-215. Technique: fuzz. Oracle: invariant.
//! A signed statement of atomos's held apart from its signatures, as the
//! writer holds an update's manifest apart before it checks a signature
//! (decision 0067, §7: every parser boundary; REQ-SIGN-215): any bytes, the
//! statement's lines unread, the signatures after the first line that
//! begins one read within the manifest's bound. Whatever the bytes are, the
//! split refuses them or holds them apart -- never a crash; the statement
//! is the bytes before the signatures, and no line of it begins one; the
//! signatures are no longer than their bound and, written out again, are
//! held apart from nothing the same. The bytes come from whoever hands the
//! machine a version -- the administrator's `atomos publish`, or whoever
//! stands between it and the machine (decisions 0067, 0098).
//!
//! Checksums: none: the split checks no signature, which the verifier does
//! after it (`read_update_manifest` applies it).

use atomos_update::manifest::LARGEST_SIGNATURES;
use atomos_vault::administrator::{MARK, Schemed};

/// One run: the bytes held apart from their signatures.
fn exercise(data: &[u8]) {
    let Ok(apart) = Schemed::separated(data, LARGEST_SIGNATURES) else {
        return;
    };
    assert!(data.starts_with(apart.statement));
    assert!(data.len() - apart.statement.len() <= LARGEST_SIGNATURES);
    let mark = MARK.as_bytes();
    assert!(
        !apart.statement.starts_with(mark)
            && !apart
                .statement
                .windows(mark.len() + 1)
                .any(|window| window.first() == Some(&b'\n') && window.ends_with(mark))
    );
    // Written out again, after no statement: the same signatures.
    let again: String = apart.signatures.iter().map(ToString::to_string).collect();
    let read = Schemed::separated(again.as_bytes(), again.len());
    assert!(read.is_ok_and(|read| {
        read.statement.is_empty() && read.signatures.len() == apart.signatures.len()
    }));
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
