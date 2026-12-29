// SPDX-License-Identifier: Apache-2.0

//! A pack as a person's build or a machine fetches it (decision 0306,
//! roadmap M2.23; CONTRIBUTING.md 7: every parser boundary): its table of
//! contents, then its runs, from whichever server, mirror, medium or cache
//! served it. Whatever the bytes are, the table is read or refused -- never
//! a crash, never an allocation the bytes could not fill -- and a pack read
//! whole is its table and its runs exactly, every run verified by both its
//! digests, each block through the one bounded decoder.
//!
//! What is checked, and nothing more:
//!
//! - a table read lies within the bytes, each run's blocks are its length's
//!   in 64 KiB, and its runs lie one after another from its end;
//! - a pack is unpacked only under its own table's digest, and refused
//!   under any other before a run is read;
//! - a pack unpacked holds a tree the image's writer writes.
//!
//! Checksums: the SHA-256 of each run's stored bytes and of its uncompressed
//! bytes, recomputed by `sealed`.

use atomos_cryptography::digest;
use atomos_image::squashfs::pack::{self, Contents, Refused};
use atomos_image::squashfs::{self, Decompressor as _, Zstd};

/// The bit of a block's word that says it is kept uncompressed.
const UNCOMPRESSED: u32 = 1 << 24;

/// One run: read the input as a pack, and again with its digests sealed.
fn exercise(data: &[u8]) {
    checked(data);
    if let Some(sealed) = sealed(data) {
        checked(&sealed);
    }
}

/// The checks of one input.
fn checked(data: &[u8]) {
    let Ok(contents) = pack::read(data) else {
        return;
    };
    assert!(contents.length() <= data.len());
    let mut at = 0;
    for run in contents.runs() {
        assert_eq!(run.blocks.len() as u64, run.length.div_ceil(65_536));
        assert_eq!(run.at, at);
        at += run.stored_length();
    }
    assert_eq!(contents.stored_length(), at);
    let named = digest::content(&data[..contents.length()]);
    let mut other = named;
    other[0] ^= 1;
    assert!(matches!(
        pack::unpack(data, &other),
        Err(Refused::Unnamed { .. })
    ));
    if let Ok(unpacked) = pack::unpack(data, &named) {
        assert_eq!(unpacked.digest(), named);
        let tree = unpacked.tree().expect("a pack's tree");
        let mut image = std::io::Cursor::new(Vec::new());
        squashfs::write(&tree, &mut image, &Zstd::at(1)).expect("an image of a pack's tree");
    }
}

/// `data` with each run's two digests taken anew where the run lies within
/// it -- the SHA-256 of its stored bytes, and where its blocks decompress,
/// of what they decompress to -- as the format's specification computes
/// them: the harness's sealing, so that what lies behind the digests is
/// reached.
fn sealed(data: &[u8]) -> Option<Vec<u8>> {
    let contents: Contents = pack::read(data).ok()?;
    let mut sealed = data.to_vec();
    // The runs' table begins after the magic, the block size, the
    // compressor's number and its description with its length.
    let described = usize::from(u16::from_le_bytes([*data.get(14)?, *data.get(15)?]));
    let mut place = 16 + described + 4;
    for run in contents.runs() {
        let range = run.range(contents.length());
        let start = usize::try_from(range.start).ok()?;
        let end = usize::try_from(range.end).ok()?;
        if let Some(stored) = data.get(start..end) {
            sealed[place + 32..place + 64].copy_from_slice(&digest::content(stored));
            if let Some(bytes) = decompressed(stored, &run.blocks, run.length) {
                sealed[place..place + 32].copy_from_slice(&digest::content(&bytes));
            }
        }
        place += 32 + 32 + 8 + 4 * run.blocks.len();
    }
    Some(sealed)
}

/// What a run's `stored` bytes decompress to, block by block, as squashfs
/// reads them.
fn decompressed(stored: &[u8], words: &[u32], length: u64) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut rest = stored;
    let mut left = length;
    for word in words {
        let lies = usize::try_from(word & !UNCOMPRESSED).ok()?;
        let place = left.min(65_536);
        let (body, after) = rest.split_at_checked(lies)?;
        rest = after;
        if word & UNCOMPRESSED == 0 {
            out.extend(
                Zstd::default()
                    .decompress(body, usize::try_from(place).ok()?)
                    .ok()?,
            );
        } else {
            out.extend_from_slice(body);
        }
        left -= place;
    }
    Some(out)
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
