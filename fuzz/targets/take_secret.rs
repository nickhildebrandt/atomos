// SPDX-License-Identifier: Apache-2.0

//! A secret's file, or standard input named `-` for it: any bytes a person
//! or a script hands `atomos` for a passphrase, a recovery key's words or a
//! key, read whole within its bound and taken as one line of UTF-8 text, as
//! text, or as bytes -- `atomos_tui::Secret::line_from`, `text_from` and
//! `bytes_from`, the one reading every secret that is not typed goes
//! through (§7: every parser boundary; `docs/test-kinds.md`).
//!
//! Checksums: none.

use std::path::Path;

/// One run: the bytes read as a secret's line, its text and its bytes, each
/// within the bound a passphrase is read in. A line read is a prefix of the
/// bytes and holds no newline.
fn exercise(data: &[u8]) {
    let secret = atomos_tui::Secret::new("a secret", "--passphrase-file", Some(Path::new("-")));
    if let Ok(line) = secret.line_from(&mut &data[..]) {
        let line = line.expose_secret();
        assert!(!line.contains('\n'), "a line read holds no newline");
        assert!(data.starts_with(line.as_bytes()), "a line read is what was handed");
    }
    if let Ok(text) = secret.text_from(&mut &data[..]) {
        assert_eq!(text.expose_secret().as_bytes(), data, "text is read as it is");
    }
    if let Ok(bytes) = secret.bytes_from(&mut &data[..], atomos_tui::LONGEST) {
        assert_eq!(bytes.expose_secret(), data, "bytes are read as they are");
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
