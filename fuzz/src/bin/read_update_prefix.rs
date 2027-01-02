// SPDX-License-Identifier: Apache-2.0

//! The note of a system's beginning a push cut short, as the writer reads
//! it from the ESP (roadmap M9.82, §7: every parser boundary): bytes anyone
//! who reaches the ESP may have written, which is not signed. Whatever they
//! are, the reader refuses them or reads a note whose beginning is shorter
//! than its system and whose system fits its partition -- never a crash --
//! and what it read, written again as the writer notes it, is those very
//! bytes and reads back the same.
//!
//! Checksums: none.

use atomos_update::manifest::Part;
use atomos_update::prefix::Prefix;

/// One run: read the note, and hold what is read to what it says.
fn exercise(data: &[u8]) {
    if let Ok(prefix) = Prefix::read(data) {
        assert!(prefix.written.bytes > 0);
        assert!(prefix.written.bytes < prefix.system.bytes);
        assert!(prefix.system.bytes <= Part::System.largest());
        assert_eq!(prefix.text().as_bytes(), data);
        assert_eq!(Prefix::read(prefix.text().as_bytes()), Ok(prefix));
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
