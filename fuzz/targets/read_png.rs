// SPDX-License-Identifier: Apache-2.0

//! A PNG's framing, read by `atomos-png` from any file a program is handed
//! -- a photo, a layer of a project file -- which anyone may have written
//! (§7: every parser boundary). The reading ends in chunks or a refusal,
//! never in a panic; chunks read are the bytes read, and each framed again
//! is the chunk it was. A first chunk `IHDR` is read as the one PNG
//! header, `atomos_png::Header::read`, and a header read is framed again as
//! the chunk it was read from. And the same bytes read as a picture by
//! `atomos_png::picture::read`, within a bound of 64 pixels a side: a
//! picture of its header's size or a refusal, never a panic.
//!
//! Checksums: the CRC32 of each chunk's type and data.

/// The widest and tallest picture a run reads: a picture's whole budget is
/// its header's, so a small one keeps every run quick.
const LARGEST: u32 = 64;

/// One run: the bytes read as a picture, held to its size, and as a
/// framing read to its end, held to them.
fn exercise(data: &[u8]) {
    if let Ok(picture) = atomos_png::picture::read(data, LARGEST) {
        assert_eq!(
            picture.rgba.len() as u64,
            u64::from(picture.width) * u64::from(picture.height) * 4,
            "a picture read is four bytes a pixel of its size"
        );
    }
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
        if last.is_none()
            && &chunk.kind == b"IHDR"
            && let Ok(header) = atomos_png::Header::read(chunk.data)
        {
            assert_eq!(
                header.framed(),
                chunk.framed,
                "a header read is framed as the chunk it was read from"
            );
        }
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
