// SPDX-License-Identifier: Apache-2.0

//! What the client reads of a printer's answers (§7: every parser
//! boundary; decision 0249), the first byte choosing: its description, in
//! answer to Get-Printer-Attributes, or a job, in answer to Print-Job and
//! Get-Job-Attributes. The reading ends in what the answer says or in a
//! refusal; what is read holds what the readers promise -- an address for
//! every security and authentication said, copies from one, a job's number
//! from one.
//!
//! Checksums: none.

use atomos_ipp::{job, printer};

/// One run: the first byte choosing the reader, the rest the answer.
fn exercise(data: &[u8]) {
    let Some((choice, answer)) = data.split_first() else {
        return;
    };
    if choice % 2 == 0 {
        if let Ok(described) = printer::read(answer) {
            assert!(!described.endpoints.is_empty());
            assert!(
                described
                    .copies
                    .is_none_or(|(lower, upper)| 1 <= lower && lower <= upper)
            );
            assert!(!described.reasons.iter().any(|reason| reason == "none"));
        }
    } else if let Ok(read) = job::read(answer) {
        assert!(read.id >= 1);
        assert!(read.status.is_done());
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
