// SPDX-License-Identifier: Apache-2.0

//! What the scan service reads of a scanner on the network (SC-6, decision
//! 0224): its `ScannerCapabilities`. The scanner is anybody on the
//! network, and may send anything; the reading ends in capabilities or in
//! a refusal.
//!
//! Checksums: none.

use atomos_escl::capabilities;

/// One run: the bytes as the document the scanner answered.
fn exercise(data: &[u8]) {
    let _ = capabilities::read(data);
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
