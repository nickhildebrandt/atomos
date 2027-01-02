// SPDX-License-Identifier: Apache-2.0

//! A network's statement that the XDP ingress program protects it, as
//! the boot's assessment and the claim `ingress:served` read it (§7: every parser
//! boundary, decision 0086): the index of the port the program judges the
//! network on, from 1, in decimal without a leading nought, and a line
//! break. What it reads is written again as it was read, and read back the
//! same.
//!
//! Checksums: none.

/// One run: the bytes as a statement, and what it reads as again.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(port) = atomos_ingress_definition::protected::read(text) {
        let written = atomos_ingress_definition::protected::written(port);
        assert_eq!(written, text, "{text:?} is read, and written otherwise");
        assert_eq!(
            atomos_ingress_definition::protected::read(&written).ok(),
            Some(port),
            "{written:?} is not read back as it was written"
        );
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
