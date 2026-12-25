// SPDX-License-Identifier: Apache-2.0

//! A network's statement that the XDP ingress program protects it, as
//! the boot's assessment and the claim `ingress:served` read it (§7: every parser
//! boundary, decision 0086): the index of the port the program judges the
//! network on, from 1, in decimal without a leading nought, and a line
//! break. What it reads is written again as it was read, and read back the
//! same.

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

/// Under AFL — `cargo afl build` sets this — the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("read_protection: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
