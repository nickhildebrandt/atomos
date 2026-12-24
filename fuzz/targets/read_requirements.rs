// SPDX-License-Identifier: Apache-2.0

//! What an image needs of a machine's hardware, as a machine reads it from
//! the two lines of an update's manifest before the signature over them is
//! checked (decision 0099, §7: every parser boundary). Whatever the text
//! is, the reader refuses it or reads requirements whose recommended level
//! asks at least the minimum everywhere, written again as the very text
//! they were read from -- never a crash.
//!
//! Checksums: none.

use atomos_hardware::requirements::read;

/// One run: read the requirements, and hold what is read to what it says.
fn exercise(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    if let Ok(requirements) = read(&text) {
        let (minimum, recommended) = (&requirements.minimum, &requirements.recommended);
        assert_eq!(recommended.at_least(minimum), *recommended);
        assert!(minimum.boot <= minimum.memory);
        // Its one way of being written: the text it was read from.
        assert_eq!(requirements.lines(), text);
        assert_eq!(read(&requirements.lines()), Ok(requirements));
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
