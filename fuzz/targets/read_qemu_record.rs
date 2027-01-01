// SPDX-License-Identifier: Apache-2.0

//! A QEMU test's record as its one reader reads it
//! (`atomos_test_record::qemu::Kept`, roadmap M0.781): the input, up to its
//! first NUL byte, as the record's `starts`, and after it as its `claims`.
//! Whatever the bytes, a start read writes back as the line that reads as
//! itself, a claim too, and a record read holds its starts numbered in
//! their order and each claim placed into a start it holds, of that start's
//! transcript.
//!
//! Checksums: none: a record carries none.

use atomos_test_record::qemu::{Claim, Evidence, Kept, Place, Start};

/// One run: each line read as a start and as a claim, and the input as a
/// record's starts and claims.
fn exercise(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    let (starts, claims) = text.split_once('\0').unwrap_or((text.as_ref(), ""));
    for line in text.split(['\n', '\0']) {
        if let Ok(start) = Start::read(line) {
            let written = start.line().expect("a start writes");
            assert_eq!(
                Start::read(&written).ok().as_ref(),
                Some(&start),
                "a start written reads back as itself"
            );
        }
        if let Some(claim) = Claim::read(line) {
            assert_eq!(
                Claim::read(&claim.line()).as_ref(),
                Some(&claim),
                "a claim written reads back as itself"
            );
        }
    }
    let evidence = Evidence::in_directory(std::path::Path::new("record"));
    let Ok(kept) = Kept::of(starts, claims, &evidence) else {
        return;
    };
    for (index, start) in kept.starts().iter().enumerate() {
        assert_eq!(
            usize::try_from(start.number).ok(),
            Some(index + 1),
            "starts numbered in their order"
        );
    }
    for claim in kept.claims() {
        if let Place::Start(_) = claim.place {
            let start = kept.start_of(claim).expect("a claim's start is held");
            assert_eq!(start.transcript, Some(claim.transcript));
        }
    }
    let placed: usize = kept.by_start().iter().map(|(_, said)| said.len()).sum();
    assert_eq!(
        placed,
        kept.claims()
            .iter()
            .filter(|claim| matches!(claim.place, Place::Start(_)))
            .count(),
        "each claim placed into a start handed to it once"
    );
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
