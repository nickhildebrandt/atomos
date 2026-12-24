// SPDX-License-Identifier: Apache-2.0

//! What a machine's claim of its wires declares of its traffic
//! (`traffic:encrypted`'s field, STD-SEC-59; §7: every parser boundary):
//! the ports it answers on, each with the protocol it answers in, how it
//! asks for names, the links it provides, the resolvers of its project it
//! asks and the zones it asks them for. What it reads is written again and
//! read back the same.
//!
//! Checksums: none.

use atomos_config::expectations::traffic::Declared;

/// One run: the bytes as a declaration, and what it reads as again.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(declared) = Declared::read(text) {
        let written = declared.written();
        assert_eq!(
            Declared::read(&written).as_ref(),
            Ok(&declared),
            "{written:?} is not read back as it was written"
        );
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
