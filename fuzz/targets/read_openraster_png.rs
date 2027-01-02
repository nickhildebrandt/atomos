// SPDX-License-Identifier: Apache-2.0

//! A layer's PNG framing, read by `atomos-openraster` before any picture of
//! a project file is decoded (§7: every parser boundary): its signature,
//! its chunks and their CRC-32s, its header, its palette and the order of
//! its chunks. The reading ends in a header or a refusal, never in a panic;
//! a header read says a picture of at least a pixel whose decoding costs
//! what its sides say, is the header its first bytes alone say, as a
//! project's reader judges a picture before it holds the rest, and says a
//! file at least as large as its image data.
//!
//! Checksums: the CRC32 of each PNG chunk's type and data.

use atomos_openraster::png;

/// One run: the bytes read, its head read, and a header read checked.
fn exercise(data: &[u8]) {
    let head = &data[..data.len().min(png::HEAD)];
    let judged = png::head(head);
    if let Ok(header) = png::read(data) {
        assert!(
            header.width > 0 && header.height > 0,
            "a picture of a pixel at least"
        );
        assert!(
            header.decoded_bytes() >= u64::from(header.width) * u64::from(header.height) * 4,
            "four samples a pixel at least"
        );
        assert_eq!(judged, Ok(header), "the header its first bytes say");
        assert!(
            header.file_bytes() > png::ALLOWANCE,
            "a file of its image data and the allowance beside it"
        );
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
