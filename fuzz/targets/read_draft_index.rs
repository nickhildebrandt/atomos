// SPDX-License-Identifier: Apache-2.0

//! A draft's index, read by `atomos-drafts`' `index::read` (§7: every
//! parser boundary; the desktop's rulebook, R22.13): a file in the
//! person's state directory, which any program of hers may write, read
//! back at every start of its app and by the operations service. What is
//! checked, beside no panic: an index that reads is written again as the
//! very bytes it was read from -- its one deterministic form -- names no
//! part twice and at most the most parts a draft holds.
//!
//! Checksums: none.

use atomos_drafts::index;

/// One run: the input is the index.
fn exercise(data: &[u8]) {
    let Ok(read) = index::read(data) else {
        return;
    };
    assert!(
        read.parts().len() <= index::MOST_PARTS,
        "at most the most parts"
    );
    let mut numbers: Vec<u64> = read.parts().iter().map(|(_, part)| part.number()).collect();
    numbers.sort_unstable();
    numbers.dedup();
    assert_eq!(numbers.len(), read.parts().len(), "no part twice");
    assert_eq!(
        read.bytes().ok().as_deref(),
        Some(data),
        "the index is written as the bytes it was read from"
    );
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
