// SPDX-License-Identifier: Apache-2.0

//! The seam's records as the key's holder and the reader of requests read
//! them from each other (`atomos_s3::signature::seam`; CONTRIBUTING §11d):
//! the input's first byte names the reader -- a claim, as the holder reads
//! what the process that parses unauthenticated bytes sends it, or an
//! answer, as that process reads the holder's -- and the rest is the
//! record. Each ends in a value or a refusal, never in a panic; a value
//! read is written back as the very record it was read from, and within
//! the seam's longest record.
//!
//! Checksums: none: a claim carries a signature and digests, which the
//! holder judges after the record is read; the reader compares none.

use atomos_s3::signature::Claim;
use atomos_s3::signature::seam::{Answer, LONGEST};

/// One run: the record read by the reader its first byte names.
fn exercise(data: &[u8]) {
    let Some((&which, record)) = data.split_first() else {
        return;
    };
    let written = if which % 2 == 0 {
        Claim::read(record).ok().map(|claim| claim.encoded())
    } else {
        Answer::read(record).ok().map(|answer| answer.encoded())
    };
    if let Some(written) = written {
        assert_eq!(written, record, "a record read writes itself again");
        assert!(written.len() <= LONGEST, "a record is within the longest");
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
