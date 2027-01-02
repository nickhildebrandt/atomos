// SPDX-License-Identifier: Apache-2.0

//! Callgrind's file of the count of `atomos validate`, as `cargo xtask
//! budget verify validate-instructions-reference` reads it for the count's
//! own part (decision 0200, roadmap M15.144,
//! `atomos_ci::bench::instructions::read`): whatever a run cut short, a
//! full disk or another program left in the count's directory.
//! Whatever the bytes, the reader answers each object's own instructions
//! and each function's calls, or refuses -- never a panic -- and what it
//! answers adds up to the file's first `summary:` line, the same each
//! time; the own part of any object it names is that object's count.
//!
//! Verifies: REQ-CI-6223. Technique: fuzz. Oracle: invariant.
//!
//! Checksums: none.

use std::path::Path;

use atomos_ci::bench::instructions::read;

/// One run: the input read as a count's file.
fn exercise(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    let Ok(profile) = read(&text) else {
        return;
    };
    let summary: Option<u64> = text
        .lines()
        .find_map(|line| line.strip_prefix("summary: "))
        .and_then(|count| count.trim().parse().ok());
    let summed = profile
        .objects
        .values()
        .try_fold(0_u64, |summed, own| summed.checked_add(*own));
    assert_eq!(
        summed, summary,
        "the objects' own instructions are not the summary"
    );
    assert_eq!(
        read(&text).as_ref(),
        Ok(&profile),
        "read twice, read otherwise"
    );
    for (object, instructions) in &profile.objects {
        if let Ok(own) = profile.own(Path::new(object)) {
            assert_eq!(
                own.atomos, *instructions,
                "an object's own part not its count"
            );
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
