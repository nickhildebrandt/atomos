// SPDX-License-Identifier: Apache-2.0

//! What the scan service reads of a scanner on the network (SC-6, decision
//! 0224): its `ScannerStatus`, read before and during every job. The
//! scanner may send anything; the reading ends in a status or in a
//! refusal.
//!
//! Checksums: none.

use atomos_escl::status;

/// One run: the bytes as the document the scanner answered.
fn exercise(data: &[u8]) {
    let _ = status::read(data);
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
