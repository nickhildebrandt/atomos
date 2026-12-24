// SPDX-License-Identifier: Apache-2.0

//! A PNG's framing, read by `atomos-png` from any file a program is handed
//! -- a photo, a layer of a project file -- which anyone may have written
//! (§7: every parser boundary). The reading ends in chunks or a refusal,
//! never in a panic; chunks read are the bytes read, and each framed again
//! is the chunk it was.
//!
//! Checksums: the CRC32 of each chunk's type and data.

/// One run: the bytes read, and a framing read to its end held to them.
fn exercise(data: &[u8]) {
    let Ok(mut chunks) = atomos_png::read(data) else {
        return;
    };
    let mut again = atomos_png::SIGNATURE.to_vec();
    let mut last = None;
    for chunk in chunks.by_ref() {
        let Ok(chunk) = chunk else {
            return;
        };
        assert_eq!(
            atomos_png::framed(chunk.kind, chunk.data).as_deref(),
            Some(chunk.framed),
            "a chunk framed again is the chunk read"
        );
        again.extend_from_slice(chunk.framed);
        last = Some(chunk.kind);
    }
    assert_eq!(
        last.as_ref(),
        Some(b"IEND"),
        "a walk that ends well ends at IEND"
    );
    again.extend_from_slice(chunks.after_end().expect("the end was read"));
    assert_eq!(
        again, data,
        "the chunks and what follows them are the bytes read"
    );
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
