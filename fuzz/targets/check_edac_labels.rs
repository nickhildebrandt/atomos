// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-OBSERVE-4. Technique: syntax, property. Oracle: invariant.
//! A memory module's label and location as EDAC writes them in sysfs
//! (roadmap M7.16, §7: every parser boundary), which the health watch
//! names a module by. Whatever the text is, the reader refuses it or reads
//! a label that is the text's start, printable, never empty and never
//! ending in a space, the same each time, never a crash.

use atomos_hardware::edac;

/// One run: read the text as a label, and hold what is read to what it
/// says.
fn exercise(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    if let Some(label) = edac::label(&text) {
        assert!(!label.is_empty() && !label.ends_with(' '));
        assert!(text.starts_with(label) && text.ends_with('\n'));
        assert!(
            label
                .bytes()
                .all(|byte| byte == b' ' || byte.is_ascii_graphic())
        );
        assert_eq!(edac::label(&text), Some(label));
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
        eprintln!("check_edac_labels: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
