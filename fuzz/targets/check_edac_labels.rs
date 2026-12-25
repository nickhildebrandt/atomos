// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-OBSERVE-4. Technique: syntax, property. Oracle: invariant.
//! A memory module's label and location as EDAC writes them in sysfs
//! (roadmap M7.16, §7: every parser boundary), which the health watch
//! names a module by. Whatever the text is, the reader refuses it or reads
//! a label that is the text's start, printable, never empty and never
//! ending in a space, the same each time, never a crash.
//!
//! Checksums: none.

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

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
