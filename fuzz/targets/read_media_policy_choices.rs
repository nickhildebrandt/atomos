// SPDX-License-Identifier: Apache-2.0

//! The person's sound choices as `atomos-media-policy` reads them from its
//! file in the person's home (REQ-MEDIAPOLICY-10; §7: every parser), which
//! anything the person runs may write: any text read into choices, every
//! row it cannot read passed over and said, never a panic; and what is read
//! written as a file that reads back as the same file.
//!
//! Checksums: none.

use atomos_media_policy::choices::Choices;

/// One run: the bytes as the file's text, read, written and read again.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let (read, _passed) = Choices::read(text);
    let (written, _unwritten) = read.written();
    let (again, passed) = Choices::read(&written);
    assert!(passed.is_empty(), "a file written reads whole: {passed:?}");
    assert_eq!(again.written().0, written, "the same file");
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
